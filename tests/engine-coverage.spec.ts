import { createHmac } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  assertSafeLocalDownloadPath,
  assertSafeLocalUploadPath,
  findMissingClusterAliases,
  hasClusterSelector,
  normalizeAbsoluteRemotePath,
  resolveClusterTargets,
  SshEngine,
  type ShellSession,
} from '../src/engine/index.js';
import { expandProxyTokens, startProxyCommand } from '../src/engine/proxy-command.js';
import { McpTerminalRegistry } from '../src/engine/terminal-sessions.js';
import { SshToolStore } from '../src/store/index.js';
import {
  canonicalHostPort,
  computeKeyFingerprint,
  KnownHostsStore,
  parseSshKeyType,
} from '../src/store/known-hosts.js';
import { readSshConfigBlocks } from '../src/store/ssh-config.js';

const tmpDirs: string[] = [];

function mkTmp(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-sshtool-eng-'));
  tmpDirs.push(dir);
  return dir;
}

function makeFakeSshKeyBlob(keyType: string, payloadSeed: string): Buffer {
  const typeBuf = Buffer.from(keyType, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(typeBuf.length, 0);
  const body = Buffer.from(payloadSeed.padEnd(32, 'x'), 'utf8');
  return Buffer.concat([lenBuf, typeBuf, body]);
}

function makeHashedHostToken(hostname: string, saltStr = '0123456789abcdef'): string {
  const salt = Buffer.from(saltStr, 'utf8');
  const digest = createHmac('sha1', salt).update(hostname, 'utf8').digest('base64');
  return `|1|${salt.toString('base64')}|${digest}`;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe('KnownHostsStore verification & OpenSSH known_hosts parsing', () => {
  it('parses SSH key types, fingerprints, and canonical host:port keys safely', () => {
    const blob = makeFakeSshKeyBlob('ssh-ed25519', 'key-a');
    expect(parseSshKeyType(blob)).toBe('ssh-ed25519');
    expect(parseSshKeyType(Buffer.from([0, 0]))).toBe('unknown');
    expect(parseSshKeyType(Buffer.from([0, 0, 0, 200, 65]))).toBe('unknown');
    expect(computeKeyFingerprint(blob)).toMatch(/^SHA256:[A-Za-z0-9+/]+$/);
    expect(canonicalHostPort('  PROD.Example.COM ', 2222)).toBe('prod.example.com:2222');
  });

  it('hard-blocks @revoked system keys even under tofu policy', () => {
    const dir = mkTmp();
    const sysPath = path.join(dir, 'known_hosts');
    const revokedBlob = makeFakeSshKeyBlob('ssh-ed25519', 'compromised-key');
    fs.writeFileSync(
      sysPath,
      `@revoked db.internal ssh-ed25519 ${revokedBlob.toString('base64')}\n`,
      'utf8',
    );

    const store = new KnownHostsStore(dir, { systemKnownHostsPath: sysPath });
    const res = store.verify('db.internal', 22, revokedBlob, 'tofu');
    expect(res.ok).toBe(false);
    expect(res.status).toBe('revoked');
    expect(res.error).toContain('REVOKED');
  });

  it('matches OpenSSH HMAC-SHA1 hashed hosts (port 22 and custom port) plus wildcard/negation patterns', () => {
    const dir = mkTmp();
    const sysPath = path.join(dir, 'known_hosts');
    const key22 = makeFakeSshKeyBlob('ssh-ed25519', 'hashed-port-22');
    const key2222 = makeFakeSshKeyBlob('ssh-ed25519', 'hashed-port-2222');
    const wildcardKey = makeFakeSshKeyBlob('ssh-rsa', 'wildcard-prod');

    const lines = [
      `${makeHashedHostToken('app.example.com')} ssh-ed25519 ${key22.toString('base64')}`,
      `${makeHashedHostToken('[bastion.example.com]:2222')} ssh-ed25519 ${key2222.toString('base64')}`,
      `*.prod.local,!excluded.prod.local ssh-rsa ${wildcardKey.toString('base64')}`,
    ];
    fs.writeFileSync(sysPath, lines.join('\n') + '\n', 'utf8');

    const store = new KnownHostsStore(dir, { systemKnownHostsPath: sysPath });
    expect(store.verify('app.example.com', 22, key22, 'strict')).toMatchObject({
      ok: true,
      status: 'verified_system',
    });
    expect(store.verify('bastion.example.com', 2222, key2222, 'strict')).toMatchObject({
      ok: true,
      status: 'verified_system',
    });
    expect(store.verify('api.prod.local', 22, wildcardKey, 'strict')).toMatchObject({
      ok: true,
      status: 'verified_system',
    });
    // Negated host must NOT match the wildcard entry
    expect(store.verify('excluded.prod.local', 22, wildcardKey, 'strict')).toMatchObject({
      ok: false,
      status: 'unknown_strict',
    });
  });

  it('enforces strict, off, tofu recording, system-vs-presented MITM mismatch, and remove()', () => {
    const dir = mkTmp();
    const sysPath = path.join(dir, 'known_hosts');
    const trustedKey = makeFakeSshKeyBlob('ssh-ed25519', 'trusted-key-1');
    const attackerKey = makeFakeSshKeyBlob('ssh-ed25519', 'attacker-key-2');
    fs.writeFileSync(sysPath, `sys.host ssh-ed25519 ${trustedKey.toString('base64')}\n`, 'utf8');

    const store = new KnownHostsStore(dir, { systemKnownHostsPath: sysPath });

    // Policy off skips verification
    expect(store.verify('any.host', 22, attackerKey, 'off')).toMatchObject({ ok: true, status: 'skipped' });

    // System mismatch blocks even on first tofu connect
    expect(store.verify('sys.host', 22, attackerKey, 'tofu')).toMatchObject({ ok: false, status: 'mismatch' });

    // Strict rejects unknown host
    expect(store.verify('new.host', 22, trustedKey, 'strict')).toMatchObject({ ok: false, status: 'unknown_strict' });

    // TOFU records then verifies local, blocks rotated key, and allows re-trust after remove()
    expect(store.verify('new.host', 22, trustedKey, 'tofu')).toMatchObject({ ok: true, status: 'tofu_recorded' });
    expect(store.verify('new.host', 22, trustedKey, 'strict')).toMatchObject({ ok: true, status: 'verified_local' });
    expect(store.verify('new.host', 22, attackerKey, 'tofu')).toMatchObject({ ok: false, status: 'mismatch' });
    expect(store.list().map((r) => r.hostPort)).toEqual(['new.host:22']);

    expect(store.remove('new.host', 22)).toBe(true);
    expect(store.remove('new.host', 22)).toBe(false);
    expect(store.verify('new.host', 22, attackerKey, 'tofu')).toMatchObject({ ok: true, status: 'tofu_recorded' });
  });
});

describe('ProxyCommand token expansion & child Duplex lifecycle', () => {
  it('expands %h %p %r %n %% and rejects control chars or invalid host/port/user/alias', () => {
    const target = { host: '10.0.0.5', port: 2222, user: 'ops', alias: 'web-1' };
    expect(expandProxyTokens('ssh -W %h:%p %r@bastion # %n %%', target)).toBe(
      'ssh -W 10.0.0.5:2222 ops@bastion # web-1 %',
    );
    expect(() => expandProxyTokens('nc %h %p\nrm -rf /', target)).toThrow(/control/);
    expect(() => expandProxyTokens('nc %h %p', { ...target, host: 'a;whoami' })).toThrow(/host/);
    expect(() => expandProxyTokens('nc %h %p', { ...target, port: 0 })).toThrow(/port/);
    expect(() => expandProxyTokens('nc %h %p', { ...target, port: 70000 })).toThrow(/port/);
    expect(() => expandProxyTokens('nc %h %p', { ...target, user: 'root;id' })).toThrow(/username/);
    expect(() => expandProxyTokens('nc %h %p', { ...target, alias: 'bad alias!' })).toThrow(/alias/);
  });

  it('pipes stdio cleanly through startProxyCommand and surfaces non-zero exit stderr', async () => {
    const target = { host: '127.0.0.1', port: 22, user: 'ops', alias: 'echo-host' };
    const nodeBin = JSON.stringify(process.execPath);

    // 1. Clean stdio round-trip
    const okProc = startProxyCommand(`${nodeBin} -e "process.stdin.pipe(process.stdout)"`, target);
    const received = await new Promise<string>((resolve, reject) => {
      const chunks: Buffer[] = [];
      okProc.stream.on('data', (c: Buffer) => chunks.push(c));
      okProc.stream.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      okProc.stream.on('error', reject);
      okProc.stream.end('ping-proxy-ok');
    });
    expect(received).toBe('ping-proxy-ok');

    // 2. Non-zero exit surfaces stderr detail
    const failProc = startProxyCommand(
      `${nodeBin} -e "process.stderr.write('proxy denied'); process.exit(2)"`,
      target,
    );
    const err = await new Promise<Error>((resolve) => {
      failProc.stream.on('error', resolve);
      failProc.stream.resume();
    });
    expect(err.message).toContain('code 2');
    expect(err.message).toContain('proxy denied');

    // 3. Destroying stream terminates long-lived child cleanly
    const sleeper = startProxyCommand(`${nodeBin} -e "setInterval(() => {}, 10000)"`, target);
    const exited = new Promise<void>((resolve) => sleeper.child.once('exit', () => resolve()));
    sleeper.stream.destroy();
    await exited;
  });
});

describe('OpenSSH config parser edge cases (ssh-config.ts)', () => {
  it('terminates on circular Include chains and honors negated wildcards, pre-Host globals, and Match skips', () => {
    const dir = mkTmp();
    const cfgA = path.join(dir, 'config');
    const cfgB = path.join(dir, 'extra.conf');

    fs.writeFileSync(
      cfgA,
      [
        'User globaluser',
        `Include ${cfgB}`,
        'Host *.prod !bastion.prod',
        '  Port 2200',
        'Host app.prod bastion.prod',
        '  HostName 10.0.0.10',
        'Match host *.internal',
        '  User matchuser',
      ].join('\n'),
      'utf8',
    );
    // Circular include back to cfgA
    fs.writeFileSync(
      cfgB,
      [
        `Include ${cfgA}`,
        'Host quoted-host',
        '  HostName "10.0.0.99"',
        '  IdentityFile "/tmp/my key/id_ed25519"',
      ].join('\n'),
      'utf8',
    );

    const parsed = readSshConfigBlocks(cfgA);
    const byAlias = new Map(parsed.blocks.map((b) => [b.pattern, b.props]));

    expect(byAlias.get('app.prod')).toMatchObject({ user: 'globaluser', port: '2200', hostname: '10.0.0.10' });
    // bastion.prod is excluded by !bastion.prod so it must NOT inherit Port 2200
    expect(byAlias.get('bastion.prod')?.port).toBeUndefined();
    expect(byAlias.get('bastion.prod')?.user).toBe('globaluser');
    expect(byAlias.get('quoted-host')).toMatchObject({
      hostname: '10.0.0.99',
      identityfile: '/tmp/my key/id_ed25519',
    });
    expect(parsed.skipped.some((s) => s.reason === 'match')).toBe(true);
    expect(parsed.skipped.some((s) => s.reason === 'wildcard')).toBe(true);
  });
});

describe('SFTP path normalization & sensitive local path boundaries (sftp.ts)', () => {
  it('normalizes remote paths and rejects relative, empty, and NUL paths', () => {
    expect(normalizeAbsoluteRemotePath('/var//log///app/')).toBe('/var/log/app');
    expect(normalizeAbsoluteRemotePath('/tmp/..')).toBe('/');
    expect(normalizeAbsoluteRemotePath('/a/b/../c')).toBe('/a/c');
    expect(() => normalizeAbsoluteRemotePath('')).toThrow();
    expect(() => normalizeAbsoluteRemotePath('relative/path')).toThrow(/absolute/);
    expect(() => normalizeAbsoluteRemotePath('/tmp/bad\0name')).toThrow(/NUL/);
  });

  it('blocks sensitive upload/download paths including symlinks into plugin dataDir', () => {
    const dir = mkTmp();
    const dataDir = path.join(dir, 'plugin-data');
    const safeDir = path.join(dir, 'workspace');
    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(safeDir, { recursive: true });
    const secretFile = path.join(dataDir, 'secrets.json');
    fs.writeFileSync(secretFile, '{}', 'utf8');
    const safeFile = path.join(safeDir, 'notes.txt');
    fs.writeFileSync(safeFile, 'ok', 'utf8');

    expect(assertSafeLocalUploadPath(safeFile, dataDir)).toBe(fs.realpathSync(safeFile));
    expect(assertSafeLocalDownloadPath(path.join(safeDir, 'out.txt'), dataDir)).toContain('out.txt');

    expect(() => assertSafeLocalUploadPath('~/.ssh/id_rsa', dataDir)).toThrow(/sensitive/);
    expect(() => assertSafeLocalUploadPath('~/.aws/credentials', dataDir)).toThrow(/sensitive/);
    expect(() => assertSafeLocalUploadPath(path.join(safeDir, '.master.key'), dataDir)).toThrow(/sensitive/);
    expect(() => assertSafeLocalUploadPath(secretFile, dataDir)).toThrow(/sensitive/);

    expect(() => assertSafeLocalDownloadPath('~/.zshrc', dataDir)).toThrow(/sensitive/);
    expect(() => assertSafeLocalDownloadPath('~/.ssh/authorized_keys', dataDir)).toThrow(/sensitive/);
    expect(() => assertSafeLocalDownloadPath(path.join(dataDir, 'pwn.json'), dataDir)).toThrow(/sensitive/);
    if (process.platform !== 'win32') {
      expect(() => assertSafeLocalDownloadPath('/etc/hosts', dataDir)).toThrow(/sensitive/);
    }

    // Symlink inside safe workspace pointing to plugin dataDir must still be caught via realpath
    const linkPath = path.join(safeDir, 'sneaky-link.json');
    let symlinkCreated = false;
    try {
      fs.symlinkSync(secretFile, linkPath);
      symlinkCreated = true;
    } catch {
      // Unprivileged Windows environments may deny file symlinks
    }
    if (symlinkCreated) {
      expect(() => assertSafeLocalUploadPath(linkPath, dataDir)).toThrow(/sensitive/);
      expect(() => assertSafeLocalDownloadPath(linkPath, dataDir)).toThrow(/sensitive/);
    }
  });
});

describe('Cluster target selection, validation & denial isolation (cluster.ts)', () => {
  it('filters by aliases/environment/tags intersection, validates maxWorkers, and isolates denials', async () => {
    const dir = mkTmp();
    const store = new SshToolStore(dir);
    store.hosts.create({
      alias: 'web-1',
      host: '127.0.0.1',
      port: 22,
      user: 'ops',
      environment: 'prod',
      tags: ['web', 'eu'],
      auth: { type: 'agent' },
    });
    store.hosts.create({
      alias: 'web-2',
      host: '127.0.0.1',
      port: 22,
      user: 'ops',
      environment: 'prod',
      tags: ['web', 'us'],
      auth: { type: 'agent' },
    });
    store.hosts.create({
      alias: 'db-1',
      host: '127.0.0.1',
      port: 22,
      user: 'ops',
      environment: 'staging',
      tags: ['db', 'eu'],
      auth: { type: 'agent' },
    });

    const engine = new SshEngine(store.hosts, { knownHosts: store.knownHosts });
    try {
      expect(hasClusterSelector({})).toBe(false);
      expect(hasClusterSelector({ aliases: ['  '] })).toBe(false);
      expect(hasClusterSelector({ tags: ['web'] })).toBe(true);
      expect(() => resolveClusterTargets(engine, {})).toThrow(/requires aliases/);

      expect(resolveClusterTargets(engine, { environment: 'prod', tags: ['web', 'eu'] })).toEqual(['web-1']);
      expect(findMissingClusterAliases(engine, ['web-1', 'ghost', 'ghost'])).toEqual(['ghost']);

      await expect(
        engine.cluster({ aliases: ['ghost-only'], command: 'uptime' }),
      ).rejects.toThrow(/Unknown host alias/);
      await expect(
        engine.cluster({ aliases: ['web-1'], command: 'uptime', maxWorkers: 0 }),
      ).rejects.toThrow(/maxWorkers/);
      await expect(
        engine.cluster({ aliases: ['web-1'], command: 'uptime', maxWorkers: 33 }),
      ).rejects.toThrow(/maxWorkers/);

      // Partial unknown alias + allowAlias denial returns sorted structured errors without hanging
      const results = await engine.cluster({
        aliases: ['web-2', 'missing-box', 'web-1'],
        command: 'uptime',
        allowAlias: () => false,
      });
      expect(results.map((r) => r.alias)).toEqual(['missing-box', 'web-1', 'web-2']);
      expect(results.find((r) => r.alias === 'missing-box')?.error).toContain('not found');
      expect(results.find((r) => r.alias === 'web-1')?.error).toContain('denied');
    } finally {
      engine.dispose();
    }
  });
});

describe('McpTerminalRegistry scrollback, UTF-8 decoding, ANSI strip, and KBI auth', () => {
  it('evicts old chunks at maxBufferBytes, decodes split UTF-8 cleanly, and strips ANSI in scrollback', async () => {
    let activeShell!: ShellSession & { emitData: (b: Buffer) => void; emitExit: (code: number) => void };
    const resizedTo: Array<{ cols: number; rows: number }> = [];

    const registry = new McpTerminalRegistry({
      maxBufferBytes: 24,
      openShell: async (_alias, _size) => {
        activeShell = {
          send: () => {},
          resize: (cols, rows) => resizedTo.push({ cols, rows }),
          close: () => {},
          emitData(b: Buffer) {
            this.onData?.(b);
          },
          emitExit(code: number) {
            this.onExit?.(code);
          },
        };
        return activeShell;
      },
    });

    try {
      const info = await registry.open('demo', 80, 24);
      expect(info.state).toBe('ready');

      // Split 3-byte UTF-8 character '你' (0xe4 0xbd 0xa0) across two chunks
      const utf8Bytes = Buffer.from('\x1b[32m你好\x1b[0m', 'utf8');
      activeShell.emitData(utf8Bytes.subarray(0, 7)); // inside '你'
      activeShell.emitData(utf8Bytes.subarray(7));
      const p1 = await registry.poll(info.sessionId, 0, 0);
      const joined = p1!.chunks.map((c) => c.data).join('');
      expect(joined).toContain('你好');
      expect(joined).not.toContain('\uFFFD');
      expect(registry.getScrollbackText(info.sessionId)).toBe('你好');

      // Overflow ring buffer (24 bytes) -> old chunks evicted and truncated flag set
      activeShell.emitData(Buffer.from('12345678901234567890', 'utf8'));
      activeShell.emitData(Buffer.from('abcdefghij1234567890', 'utf8'));
      const p2 = await registry.poll(info.sessionId, 1, 0);
      expect(p2!.truncated).toBe(true);

      // Resize clamps out-of-bounds dimensions into [20..400] x [4..200]
      expect(registry.resize(info.sessionId, 5, 999)).toBe(true);
      expect(resizedTo[resizedTo.length - 1]).toEqual({ cols: 20, rows: 200 });

      expect(registry.closeAlias('demo')).toBe(1);
      expect(registry.list()).toEqual([]);
    } finally {
      registry.dispose();
    }
  });

  it('surfaces keyboard-interactive auth prompt, accepts submitAuth, and cancels cleanly on close', async () => {
    let submitted: string[] | null = null;
    const registry = new McpTerminalRegistry({
      openShell: async (_alias, _size, onKbi) => {
        const answers = await new Promise<string[]>((resolve) => {
          onKbi?.('OTP', 'Enter 2FA code', 'en', [{ prompt: 'Code: ', echo: false }], resolve);
        });
        submitted = answers;
        if (answers.length === 0) throw new Error('auth cancelled');
        return { send: () => {}, resize: () => {}, close: () => {} };
      },
    });

    try {
      const s1 = await registry.open('otp-host', 80, 24);
      expect(s1.state).toBe('connecting');
      expect(s1.pendingAuth?.prompts[0]?.prompt).toBe('Code: ');

      expect(registry.submitAuth(s1.sessionId, ['123456'])).toBe(true);
      const ready = await registry.poll(s1.sessionId, 0, 200);
      expect(ready?.state).toBe('ready');
      expect(submitted).toEqual(['123456']);

      // Opening another session and closing before auth submits empty array to unblock KBI callback
      const s2 = await registry.open('otp-host-2', 80, 24);
      expect(s2.pendingAuth?.name).toBe('OTP');
      expect(registry.close(s2.sessionId)).toBe(true);
      await new Promise((r) => setImmediate(r));
      expect(submitted).toEqual([]);
    } finally {
      registry.dispose();
    }
  });
});
