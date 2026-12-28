import { EventEmitter } from 'node:events';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { PassThrough } from 'node:stream';
import { CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import ssh2 from 'ssh2';
import { afterEach, describe, expect, it } from 'vitest';
import {
  assertSafeLocalUploadPath,
  SshEngine,
  walkLocalDir,
  type ShellSession,
} from '../src/engine/index.js';
import { startProxyCommand } from '../src/engine/proxy-command.js';
import { download, downloadBuffer, uploadBuffer } from '../src/engine/sftp.js';
import { McpTerminalRegistry } from '../src/engine/terminal-sessions.js';
import { classifyShellCommand, validateReadOnlyCommand } from '../src/guard/index.js';
import { SshToolError, SshToolService } from '../src/manager.js';
import { createSshToolServer } from '../src/mcp/server.js';
import { SshToolStore } from '../src/store/index.js';
import { KnownHostsStore } from '../src/store/known-hosts.js';
import { readSshConfigBlocks } from '../src/store/ssh-config.js';

const { Server: Ssh2Server } = ssh2;

function makeTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'agy-sshtool-reg-'));
}

function generateHostKeyPem(): string {
  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });
  return privateKey;
}

interface MockSshOpts {
  password?: string;
  emptyKbiBanner?: string;
  onExec?: (command: string, stream: ssh2.ServerChannel, client: ssh2.Connection) => void;
  onShell?: (stream: ssh2.ServerChannel) => void;
}

async function startTestSshServer(opts: MockSshOpts = {}): Promise<{ port: number; close: () => Promise<void> }> {
  const hostKey = generateHostKeyPem();
  const clients = new Set<ssh2.Connection>();
  const server = new Ssh2Server({ hostKeys: [hostKey] }, (client) => {
    clients.add(client);
    client.on('close', () => clients.delete(client));
    client.on('authentication', (ctx) => {
      if (opts.emptyKbiBanner !== undefined) {
        if (ctx.method === 'keyboard-interactive') {
          ctx.prompt([], 'Banner', opts.emptyKbiBanner, () => {
            ctx.accept();
          });
          return;
        }
        ctx.reject(['keyboard-interactive']);
        return;
      }
      if (ctx.method === 'password' && ctx.password === (opts.password ?? 'pw')) {
        ctx.accept();
      } else {
        ctx.reject(['password']);
      }
    });
    client.on('ready', () => {
      client.on('session', (accept) => {
        const session = accept();
        session.on('pty', (acceptPty) => acceptPty?.());
        session.on('exec', (acceptExec, _reject, info) => {
          const stream = acceptExec();
          if (opts.onExec) {
            opts.onExec(info.command, stream, client);
            return;
          }
          stream.write(`OK:${info.command}\n`);
          stream.exit(0);
          stream.end();
        });
        session.on('shell', (acceptShell) => {
          const stream = acceptShell();
          if (opts.onShell) {
            opts.onShell(stream);
            return;
          }
          stream.write('ready$ ');
          stream.on('data', (chunk: Buffer) => stream.write(chunk));
        });
      });
      client.on('tcpip', (accept, reject, info) => {
        const upstream = net.connect(info.destPort, info.destIP, () => {
          const channel = accept();
          channel.pipe(upstream);
          upstream.pipe(channel);
        });
        upstream.on('error', () => reject());
      });
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address() as net.AddressInfo;
  return {
    port: addr.port,
    close: () =>
      new Promise<void>((resolve) => {
        for (const c of clients) {
          try {
            c.end();
          } catch {
            /* closed */
          }
        }
        server.close(() => resolve());
      }),
  };
}

describe('agy-sshtool security, engine, store & MCP regression suite', () => {
  const dirs: string[] = [];
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    for (const fn of cleanups.splice(0).reverse()) {
      await fn();
    }
    for (const d of dirs.splice(0)) {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it('hardens shell command guard: quote-aware redirections, FD prefixes, backslash unescaping, and moved/tightened validators', () => {
    // 1. Valid quoted read-only commands and benign redirections MUST be allowed
    const allowedReadOnly = [
      "awk '$5 > 100 {print}' /var/log/app.log",
      "awk '($1 > 10 || $2 >= 20) {print $0}' /var/log/app.log",
      "awk '/foo|bar/ {print $1 \" > \" $2}' /var/log/app.log",
      "jq 'select(.n > 0)' data.json",
      "grep '->' app.log",
      'grep "a > b" app.log',
      'ls /tmp 2>/dev/null',
      'ls /tmp 2> /dev/null',
      'systemctl status nginx 2>&1',
      'echo ok >&2',
      'ls /tmp &>/dev/null',
      'env',
      'env -0',
      'mount',
      'mount -l',
      'sort -rn /var/log/app.log',
      'rg error /var/log',
      'dmesg -T',
      'journalctl -u nginx -n 50',
      "yq '.spec.replicas' deploy.yaml",
      'xxd -l 32 /bin/sh',
      'hostnamectl',
      'hostnamectl status',
      'timedatectl status',
      'resolvectl status',
      'resolvectl statistics',
      'ifconfig',
      'ifconfig -a',
      'ifconfig eth0',
      'route -n',
      'arp -an',
      'ethtool -S eth0',
      'iwconfig',
      'iwconfig wlan0',
      "sed -n '1,20p' /var/log/app.log",
      "sed 's/foo/bar/g' /var/log/app.log",
      'git -C /srv/app status',
      'git branch -a',
      "git branch -l 'feat/*'",
      'git tag -l',
      'curl -sI http://127.0.0.1:8080/health',
      'curl -X GET http://127.0.0.1:8080/health',
      'openssl x509 -in cert.pem -text -noout',
      'openssl x509 -outform PEM -in cert.pem -noout',
      'systemctl --no-pager status nginx',
      'docker compose -f compose.yml ps',
      'kubectl -n prod get pods',
      'service nginx status',
      'service --status-all',
      "find /var/log \\( -name '*.log' \\)",
    ];
    for (const cmd of allowedReadOnly) {
      expect(classifyShellCommand(cmd).level, `classify expected none: ${cmd}`).toBe('none');
      expect(validateReadOnlyCommand(cmd).allowed, `readonly expected allowed: ${cmd}`).toBe(true);
    }

    // 2. Unquoted write/FD redirections MUST be flagged in classifyShellCommand and blocked in validateReadOnlyCommand
    const redirWrites = [
      'echo pwn > /tmp/x',
      'echo pwn >> /tmp/x',
      'echo pwn >| /tmp/x',
      'echo pwn &> /tmp/x',
      'echo pwn <> /tmp/x',
      'echo pwn 1>/tmp/x',
      'echo pwn 1>>/tmp/x',
      'echo pwn 2>/tmp/err',
      'echo pwn 3>/tmp/fd3',
      'echo pwn 2>/dev/null2',
    ];
    for (const cmd of redirWrites) {
      expect(classifyShellCommand(cmd).level, `classify expected warning: ${cmd}`).toBe('warning');
      expect(validateReadOnlyCommand(cmd).allowed, `readonly expected blocked: ${cmd}`).toBe(false);
    }

    // 3. service <unit> <action> must match WRITE_PATTERNS
    expect(classifyShellCommand('service nginx restart').level).toBe('warning');
    expect(classifyShellCommand('service nginx force-reload').level).toBe('warning');
    expect(classifyShellCommand("sed --in-place=.bak 's/a/b/' file").level).toBe('warning');

    // 4. Read-only bypass attempts MUST all be blocked
    const blockedReadOnly = [
      // Backslash escapes in flags & commands
      'find /tmp -\\exec id \\;',
      'curl -\\o /tmp/a http://127.0.0.1',
      "sed --\\in-place=.bak 's/a/b/' /tmp/f",
      'sort -\\o /tmp/a /tmp/f',
      'rg --\\pre=sh foo',
      '\\cat /etc/passwd',
      "echo 'unclosed",
      // Moved SAFE_READONLY_CMDS exploits
      'env id',
      'env -i /bin/sh',
      'mount /dev/sda1 /mnt',
      'mount -t tmpfs x /mnt',
      'sort -o /etc/passwd /tmp/f',
      'sort --output=/tmp/x /tmp/f',
      'sort -uo /tmp/x /tmp/f',
      'sort --compress-program=sh /tmp/f',
      'rg --pre sh foo',
      'rg --pre=/bin/sh foo',
      'dmesg -c',
      'dmesg -C',
      'dmesg --clear',
      'dmesg -D',
      'journalctl --vacuum-size=1M',
      'journalctl --rotate',
      'journalctl --flush',
      'journalctl --relinquish-var',
      "yq -i '.a = 1' file.yaml",
      "yq --inplace '.a = 1' file.yaml",
      'xxd /etc/passwd /tmp/out',
      'xxd -r hex.txt /tmp/out',
      'hostnamectl set-hostname pwn',
      'timedatectl set-timezone UTC',
      'resolvectl flush-caches',
      'resolvectl dns eth0 1.1.1.1',
      'ifconfig eth0 down',
      'ifconfig eth0 10.0.0.5',
      'route add default gw 1.2.3.4',
      'route del default',
      'arp -d 10.0.0.1',
      'arp -s 10.0.0.1 aa:bb:cc:dd:ee:ff',
      'arp -f /tmp/arp',
      'ethtool -s eth0 speed 10',
      'ethtool -K eth0 gro off',
      'iwconfig wlan0 essid evil',
      // Tightened sed / awk / git / curl / openssl
      "sed --in-place=.bak 's/a/b/' /tmp/f",
      "sed 's/a/b/e' /tmp/f",
      "sed 's|a|b|w /tmp/out' /tmp/f",
      'sed -f /tmp/evil.sed /tmp/f',
      "awk '{print $1 > f}' /tmp/in",
      "awk '{print $1 >> f}' /tmp/in",
      "awk '{print $1 | cmd}' /tmp/in",
      'awk -f /tmp/evil.awk /tmp/in',
      'gawk \'@load "filefuncs"\' /tmp/in',
      'mawk \'BEGIN { system("id") }\'',
      'git -c core.pager=sh log',
      'git --exec-path=/tmp status',
      'git diff --output=/tmp/diff.txt',
      'git branch new-branch',
      'git tag v1.0.0',
      'curl -XPOST http://127.0.0.1',
      "curl --json '{\"a\":1}' http://127.0.0.1",
      'curl -D /tmp/hdr http://127.0.0.1',
      'curl --dump-header=/tmp/hdr http://127.0.0.1',
      'curl -c /tmp/cookies http://127.0.0.1',
      'curl --cookie-jar /tmp/cookies http://127.0.0.1',
      'curl --trace-ascii /tmp/trace http://127.0.0.1',
      'curl -K /tmp/cfg http://127.0.0.1',
      'curl --config /tmp/cfg http://127.0.0.1',
      'openssl x509 -in cert.pem -out /tmp/out.pem',
      'openssl s_client -connect a:443 -keylogfile /tmp/keys',
      'openssl x509 -in cert.pem -engine evil',
      // Option-taking subcommand spoofing
      'systemctl -H status reboot',
      'docker -H ps rm -f app',
      'docker --context ps run alpine',
      'docker compose -f ps up',
      'kubectl -n get delete pod foo',
      'kubectl --context get apply -f x.yaml',
      'service status restart',
    ];
    for (const cmd of blockedReadOnly) {
      expect(validateReadOnlyCommand(cmd).allowed, `readonly expected blocked: ${cmd}`).toBe(false);
    }
  });

  it('enforces recursive SFTP upload ancestor & nested file guards, critical remote upload confirmation, and safe download/stream behavior', async () => {
    const dir = makeTempDir();
    dirs.push(dir);
    const dataDir = path.join(dir, 'plugin-data');
    fs.mkdirSync(dataDir, { recursive: true });

    // Recursive upload from ancestor of blockedRoots (~ or parent of dataDir) must be rejected
    expect(() => assertSafeLocalUploadPath(os.homedir(), dataDir, true)).toThrow(/ancestor of sensitive local path/);
    expect(() => assertSafeLocalUploadPath(dir, dataDir, true)).toThrow(/ancestor of sensitive local path/);

    // Nested sensitive filename inside allowed workspace must be caught by walkLocalDir guard
    const safeDir = path.join(dir, 'workspace');
    fs.mkdirSync(path.join(safeDir, 'nested'), { recursive: true });
    fs.writeFileSync(path.join(safeDir, 'nested', 'id_rsa'), 'SECRET', 'utf8');
    expect(() => walkLocalDir(safeDir, { dataDir })).toThrow(/sensitive credential file/);

    // Critical remote upload path triggers NEEDS_CONFIRMATION for agent
    const uploadFile = path.join(safeDir, 'ok.txt');
    fs.writeFileSync(uploadFile, 'hello', 'utf8');
    const store = new SshToolStore(dataDir);
    store.hosts.create({
      alias: 'sftp-box',
      host: '127.0.0.1',
      port: 22,
      user: 'ops',
      auth: { kind: 'password', password: 'pw' },
    });
    store.grants.setGrant('*', 'sftp-box', 'rw');
    const service = new SshToolService(store);
    cleanups.push(() => service.dispose());

    for (const criticalRemote of [
      '/etc/sudoers',
      '/etc/ssh/sshd_config',
      '/etc/crontab',
      '/etc/passwd',
      '/etc/shadow',
      '/root/.ssh/authorized_keys',
    ]) {
      await expect(
        service.upload('sftp-box', uploadFile, criticalRemote, { projectKey: '*', actor: 'agent' }),
      ).rejects.toMatchObject({ code: 'NEEDS_CONFIRMATION' });
    }

    // Mock pooled client + SFTP channel to verify stream edge cases directly
    const makeFakePoolEngine = (sftpMock: Record<string, unknown>) => {
      const fakeClient = {
        sftp: (cb: (err: Error | undefined, sftp: unknown) => void) => cb(undefined, sftpMock),
      };
      const engine = service.engine;
      engine.pool.set('sftp-box', {
        client: fakeClient as unknown as ssh2.Client,
        hops: [],
        transports: [],
        inFlight: 0,
        idleAt: Date.now(),
        pinned: true,
        broken: false,
      });
      return engine;
    };

    // 1. uploadBuffer rejects if write stream closes without emitting 'finish'
    {
      const engine = makeFakePoolEngine({
        stat: (_p: string, cb: (err: Error | undefined) => void) => cb(undefined),
        end: () => {},
        once: () => {},
        createWriteStream: () => {
          const ws = new EventEmitter() as EventEmitter & { end: () => void };
          ws.end = () => {
            setImmediate(() => ws.emit('close'));
          };
          return ws;
        },
      });
      await expect(uploadBuffer(engine, 'sftp-box', '/tmp/a.bin', Buffer.from('abc'))).rejects.toThrow(
        /closed before finish/i,
      );
    }

    // 2. downloadBuffer rejects if read stream closes without emitting 'end'
    {
      const engine = makeFakePoolEngine({
        stat: (_p: string, cb: (err: Error | undefined, st: unknown) => void) =>
          cb(undefined, { isDirectory: () => false, isFile: () => true, size: 10 }),
        end: () => {},
        once: () => {},
        createReadStream: () => {
          const rs = new EventEmitter() as EventEmitter & { destroy: () => void };
          rs.destroy = () => {};
          setImmediate(() => rs.emit('close'));
          return rs;
        },
      });
      await expect(downloadBuffer(engine, 'sftp-box', '/tmp/a.bin')).rejects.toThrow(/closed before end/i);
    }

    // 3. download rejects special files (FIFO / device where isFile() is false)
    {
      const engine = makeFakePoolEngine({
        stat: (_p: string, cb: (err: Error | undefined, st: unknown) => void) =>
          cb(undefined, { isDirectory: () => false, isFile: () => false, size: 0 }),
        end: () => {},
        once: () => {},
      });
      const outPath = path.join(safeDir, 'fifo-out.txt');
      await expect(download(engine, 'sftp-box', '/tmp/myfifo', outPath)).rejects.toThrow(/not a regular file/i);
      expect(fs.existsSync(outPath)).toBe(false);
    }

    // 4. download enforces streaming maxBytes and cleans up sibling temp file without corrupting existing file
    {
      const existingOut = path.join(safeDir, 'existing.txt');
      fs.writeFileSync(existingOut, 'ORIGINAL', 'utf8');
      const engine = makeFakePoolEngine({
        stat: (_p: string, cb: (err: Error | undefined, st: unknown) => void) =>
          cb(undefined, { isDirectory: () => false, isFile: () => true, size: 0 }),
        end: () => {},
        once: () => {},
        createReadStream: () => {
          const rs = new PassThrough();
          setImmediate(() => {
            rs.write(Buffer.alloc(64, 0x41));
            rs.write(Buffer.alloc(64, 0x42));
            rs.end();
          });
          return rs;
        },
      });
      await expect(download(engine, 'sftp-box', '/tmp/growing.bin', existingOut, undefined, 100)).rejects.toThrow(
        /exceeds maximum download size/i,
      );
      expect(fs.readFileSync(existingOut, 'utf8')).toBe('ORIGINAL');
      expect(fs.readdirSync(safeDir).some((n) => n.includes('.agy-tmp-'))).toBe(false);
    }

    service.engine.pool.delete('sftp-box');
  });

  it('fixes ~/.ssh/config Match leak, quoted Include with spaces, Include block isolation, %h/%n expansion, and ProxyJump vs ProxyCommand precedence', () => {
    const dir = makeTempDir();
    dirs.push(dir);
    const incDir = path.join(dir, 'my configs');
    fs.mkdirSync(incDir, { recursive: true });

    const incFile = path.join(incDir, 'sub.conf');
    fs.writeFileSync(
      incFile,
      [
        'Host included-box',
        '  HostName 10.1.2.3',
        '  User incuser',
      ].join('\n'),
      'utf8',
    );

    const cfgPath = path.join(dir, 'config');
    fs.writeFileSync(
      cfgPath,
      [
        'Match host *.secret',
        '  User leaked-match-user',
        '  Port 9999',
        'Host parent-box',
        '  HostName %h.corp.internal',
        `  Include "${path.join(incDir, '*.conf')}"`,
        '  Port 2222',
        '  ProxyJump bastion',
        'Host cmd-box',
        '  HostName %n.edge.internal',
        '  ProxyCommand ssh -W %h:%p gateway',
        'Host *',
        '  User fallbackuser',
        '  ProxyCommand ssh -W %h:%p default-gw',
        '  ProxyJump default-jump',
      ].join('\n'),
      'utf8',
    );

    const parsed = readSshConfigBlocks(cfgPath);
    const byAlias = new Map(parsed.blocks.map((b) => [b.pattern, b.props]));

    // Match block directives must NOT leak into global or concrete hosts
    expect(byAlias.get('parent-box')?.['user']).toBe('fallbackuser');
    expect(byAlias.get('included-box')?.['user']).toBe('incuser');
    // Port 2222 after Include belongs to parent-box, NOT included-box!
    expect(byAlias.get('parent-box')?.['port']).toBe('2222');
    expect(byAlias.get('included-box')?.['port']).toBeUndefined();

    // Import into HostStore: %h/%n expanded and ProxyJump vs ProxyCommand precedence resolved cleanly
    const store = new SshToolStore(path.join(dir, 'store'));
    const imported = store.hosts.importFromSshConfig(cfgPath);
    const importedAliases = imported.imported.map((h) => h.alias);
    expect(importedAliases).toContain('parent-box');
    expect(importedAliases).toContain('cmd-box');
    expect(importedAliases).toContain('included-box');

    const parentEntry = store.hosts.find('parent-box')!;
    expect(parentEntry.host).toBe('parent-box.corp.internal');
    expect(parentEntry.proxyJump).toEqual(['bastion']);
    expect(parentEntry.proxyCommand).toBeUndefined();

    const cmdEntry = store.hosts.find('cmd-box')!;
    expect(cmdEntry.host).toBe('cmd-box.edge.internal');
    expect(cmdEntry.proxyCommand).toBe('ssh -W %h:%p gateway');
    expect(cmdEntry.proxyJump).toEqual([]);
  });

  it('handles signal-terminated exec, empty KBI, terminal authSeq wait & scrollback redaction, and SHELL="" in ProxyCommand', async () => {
    const dir = makeTempDir();
    dirs.push(dir);

    // 1. Signal-terminated exec resolves with output instead of rejecting
    const sigServer = await startTestSshServer({
      password: 'pw',
      onExec: (_cmd, stream) => {
        stream.write('partial-output-before-kill\n');
        stream.exit('KILL', false, 'killed');
        stream.end();
      },
    });
    cleanups.push(() => sigServer.close());

    const store = new SshToolStore(dir, { knownHosts: { systemKnownHostsPath: null } });
    store.hosts.create({
      alias: 'sig-box',
      host: '127.0.0.1',
      port: sigServer.port,
      user: 'ops',
      auth: { kind: 'password', password: 'pw' },
    });
    store.grants.setGrant('*', 'sig-box', 'rw');
    const service = new SshToolService(store);
    cleanups.push(() => service.dispose());

    const sigRes = await service.exec('sig-box', 'echo test', { projectKey: '*', actor: 'agent' });
    expect(sigRes.success).toBe(false);
    expect(sigRes.exitCode).toBeNull();
    expect(sigRes.stdout).toContain('partial-output-before-kill');
    expect(sigRes.error).toContain('KILL');

    // 2. Empty KBI (RFC 4256 prompts.length === 0) succeeds on connectClient
    const kbiServer = await startTestSshServer({ emptyKbiBanner: 'Welcome Banner' });
    cleanups.push(() => kbiServer.close());
    store.hosts.create({
      alias: 'kbi-box',
      host: '127.0.0.1',
      port: kbiServer.port,
      user: 'ops',
      auth: { kind: 'password', password: 'pw' },
    });
    store.grants.setGrant('*', 'kbi-box', 'rw');
    const kbiRes = await service.exec('kbi-box', 'echo kbi-ok', { projectKey: '*', actor: 'agent' });
    expect(kbiRes.success).toBe(true);
    expect(kbiRes.stdout).toContain('OK:echo kbi-ok');

    // 3. McpTerminalRegistry: empty KBI instructions, authSeq non-busy-loop, multi-step KBI, OSC regex & secret redaction
    let kbiStep = 0;
    const reg = new McpTerminalRegistry({
      openShell: async (_alias, _size, onKbi) => {
        // Step 0: empty KBI info banner (auto-replied with finish([]))
        const emptyReply = await new Promise<string[]>((resolve) => {
          onKbi?.('Notice', 'Banner info line', 'en', [], resolve);
        });
        expect(emptyReply).toEqual([]);
        // Step 1: password prompt
        kbiStep = 1;
        const r1 = await new Promise<string[]>((resolve) => {
          onKbi?.('Step 1', 'Enter password', 'en', [{ prompt: 'Password: ', echo: false }], resolve);
        });
        expect(r1).toEqual(['pass1']);
        // Step 2: OTP prompt
        kbiStep = 2;
        const r2 = await new Promise<string[]>((resolve) => {
          onKbi?.('Step 2', 'Enter OTP', 'en', [{ prompt: 'OTP: ', echo: false }], resolve);
        });
        expect(r2).toEqual(['123456']);
        const shell: ShellSession = { send: () => {}, resize: () => {}, close: () => {}, pause: () => {}, resume: () => {} };
        setImmediate(() => {
          shell.onData?.(
            Buffer.from('\x1b]0;title1\x1b\\KEEP_ME ghp_1234567890abcdefghij123456\x1b]0;title2\x1b\\', 'utf8'),
          );
        });
        return shell;
      },
    });
    cleanups.push(() => reg.dispose());

    const sess = await reg.open('kbi-term', 80, 24);
    expect(sess.pendingAuth?.authSeq).toBe(1);
    expect(kbiStep).toBe(1);

    // Poll with afterAuthSeq=1 must wait (not busy-loop!) while user types
    const t0 = Date.now();
    const pWait = await reg.poll(sess.sessionId, sess.lastSeq, 120, 1);
    expect(Date.now() - t0).toBeGreaterThanOrEqual(80);
    expect(pWait?.pendingAuth?.authSeq).toBe(1);

    // Submit step 1 -> wakes step 2 with authSeq=2
    expect(reg.submitAuth(sess.sessionId, ['pass1'])).toBe(true);
    const pStep2 = await reg.poll(sess.sessionId, sess.lastSeq, 300, 1);
    expect(pStep2?.pendingAuth?.authSeq).toBe(2);
    expect(pStep2?.pendingAuth?.prompts[0]?.prompt).toBe('OTP: ');

    // Submit step 2 -> becomes ready and emits output
    expect(reg.submitAuth(sess.sessionId, ['123456'])).toBe(true);
    await new Promise((r) => setTimeout(r, 40));
    const scrollback = reg.getScrollbackText(sess.sessionId);
    expect(scrollback).toContain('Banner info line');
    expect(scrollback).toContain('KEEP_ME');
    expect(scrollback).not.toContain('ghp_1234567890abcdefghij123456');
    expect(scrollback).toContain('[REDACTED_GH_TOKEN]');

    // 4. ProxyCommand handles empty SHELL="" cleanly on POSIX
    if (process.platform !== 'win32') {
      const prevShell = process.env['SHELL'];
      process.env['SHELL'] = '';
      try {
        const proc = startProxyCommand('printf ok-empty-shell', {
          host: '127.0.0.1',
          port: 22,
          user: 'ops',
          alias: 'pc-test',
        });
        const out = await new Promise<string>((resolve, reject) => {
          const chunks: Buffer[] = [];
          proc.stream.on('data', (c: Buffer) => chunks.push(c));
          proc.stream.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
          proc.stream.on('error', reject);
        });
        expect(out).toBe('ok-empty-shell');
      } finally {
        if (prevShell === undefined) delete process.env['SHELL'];
        else process.env['SHELL'] = prevShell;
      }
    }
  });

  it('enforces transitive ProxyJump invalidation, UiState redaction, KnownHosts caching, cluster maxWorkers pre-check, and grant revocation', async () => {
    const dir = makeTempDir();
    dirs.push(dir);

    // 1. Transitive findDependentAliases & importEncrypted overwritten key invalidation
    const store = new SshToolStore(path.join(dir, 's1'));
    const mk = store.hosts.createKey({ name: 'k1', source: 'inline', privateKey: generateHostKeyPem() });
    store.hosts.create({
      alias: 'bastion',
      host: '10.0.0.1',
      user: 'ops',
      auth: { kind: 'key', managedKeyId: mk.id },
    });
    store.hosts.create({
      alias: 'mid',
      host: '10.0.0.2',
      user: 'ops',
      proxyJump: ['bastion'],
      auth: { kind: 'agent' },
    });
    store.hosts.create({
      alias: 'app',
      host: '10.0.0.3',
      user: 'ops',
      proxyJump: ['mid'],
      auth: { kind: 'agent' },
    });
    expect(store.hosts.findDependentAliases('bastion').sort()).toEqual(['app', 'mid']);

    const affected: string[] = [];
    store.hosts.setOnHostsAffected((aliases) => affected.push(...aliases));
    const bundle = store.hosts.exportEncrypted('backup-pass-123');
    // Import only key overwrite into bundle -> must notify bastion AND transitive dependents mid, app
    store.hosts.importEncrypted(bundle, 'backup-pass-123', true);
    expect(affected).toContain('bastion');
    expect(affected).toContain('mid');
    expect(affected).toContain('app');

    // 2. UiStateStore.pushRecentCommand redacts secrets
    store.uiState.pushRecentCommand('MYSQL_PWD=SuperSecretPass99 mysql -e "SELECT 1"');
    const recent = store.uiState.get().recentCommands;
    expect(recent[0]).not.toContain('SuperSecretPass99');
    expect(recent[0]).toContain('[REDACTED]');

    // 3. KnownHostsStore caches by (path, mtimeMs, size) and picks up file edits
    const khDir = path.join(dir, 'kh');
    fs.mkdirSync(khDir, { recursive: true });
    const sysKh = path.join(khDir, 'known_hosts');
    const blob1 = Buffer.concat([Buffer.from([0, 0, 0, 11]), Buffer.from('ssh-ed25519'), Buffer.alloc(32, 1)]);
    const blob2 = Buffer.concat([Buffer.from([0, 0, 0, 11]), Buffer.from('ssh-ed25519'), Buffer.alloc(32, 2)]);
    fs.writeFileSync(sysKh, `other.host ssh-ed25519 ${blob1.toString('base64')}\ntarget.host ssh-ed25519 ${blob1.toString('base64')}\n`, 'utf8');
    const khStore = new KnownHostsStore(khDir, { systemKnownHostsPath: sysKh });
    expect(khStore.verify('target.host', 22, blob1, 'strict').status).toBe('verified_system');
    // Second call uses cache cleanly
    expect(khStore.verify('target.host', 22, blob1, 'strict').status).toBe('verified_system');
    // Update file with different size -> cache invalidates and matches new key
    fs.writeFileSync(sysKh, `# updated\ntarget.host ssh-ed25519 ${blob2.toString('base64')}\n`, 'utf8');
    expect(khStore.verify('target.host', 22, blob2, 'strict').status).toBe('verified_system');

    // 4. Cluster validates maxWorkers BEFORE consuming one-time challengeId
    const sshd = await startTestSshServer({ password: 'pw' });
    cleanups.push(() => sshd.close());

    const mcpDir = path.join(dir, 'mcp');
    const { server, service } = createSshToolServer(mcpDir);
    cleanups.push(() => service.dispose());

    const handlers = (server as unknown as { _requestHandlers: Map<string, (req: unknown) => Promise<unknown>> })._requestHandlers;
    const callTool = async (name: string, args: Record<string, unknown>) =>
      (await handlers.get(CallToolRequestSchema.shape.method.value)!({
        method: 'tools/call',
        params: { name, arguments: args },
      })) as { isError?: boolean; structuredContent?: Record<string, unknown> };

    // Create host & grant rw on '*'
    await callTool('app_hosts', {
      op: 'create',
      payload: {
        alias: 'rev-box',
        host: '127.0.0.1',
        port: sshd.port,
        user: 'ops',
        auth: { kind: 'password', password: 'pw' },
      },
    });
    await callTool('app_grants', { op: 'set_grant', project_key: '*', target: 'rev-box', level: 'rw' });

    // Trigger danger challenge on cluster
    let chId = '';
    try {
      await service.cluster({
        aliases: ['rev-box'],
        command: 'rm -rf /tmp/demo-test',
        projectKey: '*',
        actor: 'agent',
      });
    } catch (err) {
      expect(err).toBeInstanceOf(SshToolError);
      chId = String((err as SshToolError).details?.challengeId ?? '');
    }
    expect(chId).not.toBe('');

    // Passing invalid maxWorkers=99 must fail INVALID_ARGS WITHOUT consuming challengeId
    await expect(
      service.cluster({
        aliases: ['rev-box'],
        command: 'rm -rf /tmp/demo-test',
        maxWorkers: 99,
        challengeId: chId,
        projectKey: '*',
        actor: 'agent',
      }),
    ).rejects.toMatchObject({ code: 'INVALID_ARGS' });

    // Now the SAME challengeId must still work when maxWorkers is valid!
    const clusterOk = await service.cluster({
      aliases: ['rev-box'],
      command: 'rm -rf /tmp/demo-test',
      maxWorkers: 2,
      challengeId: chId,
      projectKey: '*',
      actor: 'agent',
    });
    expect(clusterOk[0]?.ok).toBe(true);

    // 5. No-roots spoofing prevention: project_path cannot spoof another project when no MCP roots exist
    await callTool('app_grants', { op: 'set_grant', project_key: '/trusted/repo', target: 'rev-box', level: 'rw' });
    await callTool('app_grants', { op: 'set_grant', project_key: '*', target: 'rev-box', level: 'deny' });
    const spoofConsole = await callTool('open_ssh_console', { project_path: '/trusted/repo' });
    expect(spoofConsole.structuredContent?.activeProject).toBe('*');
    const spoofQuery = await callTool('ssh_query', {
      action: 'exec_readonly',
      alias: 'rev-box',
      command: 'uptime',
      project_path: '/trusted/repo',
    });
    expect(spoofQuery.isError).toBe(true);
    expect(spoofQuery.structuredContent?.code).toBe('UNAUTHORIZED_PROJECT');

    // 6. Grant revocation terminates active tunnels & terminals immediately, and app_terminal re-checks grants
    await callTool('app_grants', { op: 'set_grant', project_key: '*', target: 'rev-box', level: 'rw' });
    const termRes = await callTool('app_terminal', { op: 'open', alias: 'rev-box', cols: 80, rows: 24 });
    expect(termRes.structuredContent?.ok).toBe(true);
    const sid = (termRes.structuredContent?.data as { sessionId: string }).sessionId;

    const tunRes = await callTool('app_tunnels', { op: 'start', alias: 'rev-box', remote_port: sshd.port });
    expect(tunRes.structuredContent?.ok).toBe(true);
    expect(service.engine.listTunnels()).toHaveLength(1);

    // Revoke to 'ro' via app_grants -> both tunnel and terminal terminated!
    const revokeRes = await callTool('app_grants', { op: 'set_grant', project_key: '*', target: 'rev-box', level: 'ro' });
    expect(revokeRes.structuredContent?.ok).toBe(true);
    expect(service.engine.listTunnels()).toHaveLength(0);
    expect(service.engine.terminals.list()).toHaveLength(0);

    // Also test out-of-band grant revocation caught by app_terminal write/poll
    await callTool('app_grants', { op: 'set_grant', project_key: '*', target: 'rev-box', level: 'rw' });
    const term2 = await callTool('app_terminal', { op: 'open', alias: 'rev-box', cols: 80, rows: 24 });
    const sid2 = (term2.structuredContent?.data as { sessionId: string }).sessionId;
    // Mutate grants directly in store (bypassing app_grants handler)
    service.store.grants.setGrant('*', 'rev-box', 'ro');
    const writeAfterRevoke = await callTool('app_terminal', { op: 'write', session_id: sid2, data: 'id\n' });
    expect(writeAfterRevoke.isError).toBe(true);
    expect(writeAfterRevoke.structuredContent?.code).toBe('READ_ONLY');
    expect(service.engine.terminals.list()).toHaveLength(0);
    expect(sid).not.toBe(sid2);
  });

  it('verifies PTY stderr forwarding & single exit emit, tunnel graceful EOF drain, and bounded app_hosts.test_many', async () => {
    const dir = makeTempDir();
    dirs.push(dir);

    // 1. Upstream TCP server that sends payload and closes half-open/cleanly immediately (tests graceful socket.end() vs premature RST)
    const expectedPayload = 'CHUNK-'.repeat(4000);
    const echoServer = net.createServer((sock) => {
      sock.end(expectedPayload);
    });
    await new Promise<void>((resolve, reject) => {
      echoServer.once('error', reject);
      echoServer.listen(0, '127.0.0.1', () => resolve());
    });
    cleanups.push(() => new Promise<void>((resolve) => echoServer.close(() => resolve())));
    const upstreamPort = (echoServer.address() as net.AddressInfo).port;

    // 2. Embedded SSH server that emits both stdout and stderr in PTY shell then exits
    const sshd = await startTestSshServer({
      password: 'pw',
      onShell: (stream) => {
        stream.write('OUT_HELLO');
        stream.stderr.write('ERR_WORLD');
        setTimeout(() => {
          stream.exit(0);
          stream.end();
        }, 30);
      },
    });
    cleanups.push(() => sshd.close());

    const store = new SshToolStore(dir, { knownHosts: { systemKnownHostsPath: null } });
    store.hosts.create({
      alias: 'pty-tun-box',
      host: '127.0.0.1',
      port: sshd.port,
      user: 'ops',
      auth: { kind: 'password', password: 'pw' },
    });
    const engine = new SshEngine(store.hosts, { knownHosts: store.knownHosts });
    cleanups.push(() => engine.dispose());

    // Verify PTY receives both stdout and stderr and emits onExit exactly once
    const ptyChunks: string[] = [];
    let exitCount = 0;
    const shell = await engine.openShell('pty-tun-box', { cols: 80, rows: 24 });
    await new Promise<void>((resolve) => {
      shell.onData = (buf) => ptyChunks.push(buf.toString('utf8'));
      shell.onExit = () => {
        exitCount += 1;
        resolve();
      };
    });
    // Wait briefly to confirm no second exit callback fires
    await new Promise((r) => setTimeout(r, 40));
    expect(ptyChunks.join('')).toContain('OUT_HELLO');
    expect(ptyChunks.join('')).toContain('ERR_WORLD');
    expect(exitCount).toBe(1);

    // Verify tunnel drains entire payload cleanly on remote EOF (graceful socket.end)
    const tun = await engine.startTunnel('pty-tun-box', {
      remoteHost: '127.0.0.1',
      remotePort: upstreamPort,
    });
    const received = await new Promise<string>((resolve, reject) => {
      const sock = net.connect(tun.localPort, '127.0.0.1');
      const chunks: Buffer[] = [];
      sock.on('data', (c: Buffer) => chunks.push(c));
      sock.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      sock.on('error', reject);
    });
    expect(received).toBe(expectedPayload);
    expect(engine.stopTunnel(tun.id)).toBe(true);
  });
});
