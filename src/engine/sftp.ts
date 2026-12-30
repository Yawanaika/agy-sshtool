/**
 * SFTP operations over the pooled SSH connection:
 * - ls / lsDetailed (resolves symlink targets via stat + entry cap metadata)
 * - mkdir, remove (posix.normalize protected against `/tmp/..` root traversal)
 * - upload / download (strict absolute remote path validation + Agent local sensitive path boundaries)
 * - uploadBuffer / downloadBuffer (strict 5 MiB cap for MCP App inline transfers)
 */
import { randomBytes } from 'node:crypto';
import {
  createWriteStream,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join, posix, relative, resolve as resolvePath } from 'node:path';
import type { Client, SFTPWrapper } from 'ssh2';
import type { RemoteDirEntry, TransferProgress } from '../protocol.js';
import { expandHome } from '../store/hosts.js';
import { withClient, type PoolEngine } from './connection-pool.js';

export const MAX_INLINE_TRANSFER_BYTES = 5 * 1024 * 1024; // 5 MiB
export const DEFAULT_AGENT_DOWNLOAD_MAX_BYTES = 256 * 1024 * 1024; // 256 MiB

const CRITICAL_REMOTE_ROOTS = new Set([
  '/',
  '/etc',
  '/usr',
  '/bin',
  '/sbin',
  '/lib',
  '/lib64',
  '/boot',
  '/dev',
  '/proc',
  '/sys',
  '/root',
]);

const SENSITIVE_FILENAMES = new Set([
  '.master.key',
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  'id_dsa',
  'authorized_keys',
]);

const CRITICAL_REMOTE_UPLOAD_FILES = new Set([
  '/etc/sudoers',
  '/etc/ssh/sshd_config',
  '/etc/crontab',
  '/etc/passwd',
  '/etc/shadow',
  '/etc/ld.so.preload',
]);

const CRITICAL_REMOTE_UPLOAD_PREFIXES = [
  '/etc/sudoers.d/',
  '/etc/ssh/sshd_config.d/',
  '/etc/cron.d/',
  '/etc/systemd/system/',
  '/etc/pam.d/',
  '/etc/profile.d/',
];

export function getCriticalRemoteUploadReason(remotePath: string, recursive = false): string | undefined {
  const normalized = normalizeAbsoluteRemotePath(remotePath);
  if (CRITICAL_REMOTE_UPLOAD_FILES.has(normalized)) {
    return `Uploading to critical remote system/auth file '${normalized}'`;
  }
  if (CRITICAL_REMOTE_UPLOAD_PREFIXES.some((prefix) => normalized.startsWith(prefix))) {
    return `Uploading to critical remote privilege/system config path '${normalized}'`;
  }
  if (
    normalized === '/.ssh/authorized_keys' ||
    normalized.endsWith('/.ssh/authorized_keys') ||
    normalized === '/.ssh/authorized_keys2' ||
    normalized.endsWith('/.ssh/authorized_keys2')
  ) {
    return `Uploading to remote SSH authorized_keys file '${normalized}'`;
  }
  if (
    recursive &&
    (normalized === '/' ||
      normalized === '/etc' ||
      normalized === '/etc/ssh' ||
      normalized === '/etc/sudoers.d' ||
      normalized === '/etc/ssh/sshd_config.d' ||
      normalized === '/etc/cron.d' ||
      normalized === '/etc/systemd' ||
      normalized === '/etc/systemd/system' ||
      normalized === '/etc/pam.d' ||
      normalized === '/etc/profile.d' ||
      normalized === '/.ssh' ||
      normalized.endsWith('/.ssh'))
  ) {
    return `Recursive upload targeting critical remote system/auth directory '${normalized}'`;
  }
  return undefined;
}

export function normalizeAbsoluteRemotePath(remotePath: string): string {
  if (typeof remotePath !== 'string' || remotePath.trim() === '') {
    throw new Error('remotePath is required');
  }
  if (remotePath.includes('\0')) {
    throw new Error('remotePath must not contain NUL bytes');
  }
  const trimmed = remotePath.trim();
  if (!trimmed.startsWith('/')) {
    throw new Error(`remotePath must be an absolute path (got '${remotePath}')`);
  }
  const normalized = posix.normalize(trimmed);
  if (!normalized.startsWith('/')) {
    throw new Error(`Invalid normalized remotePath '${normalized}'`);
  }
  return normalized.length > 1 ? normalized.replace(/\/+$/, '') : '/';
}

function resolveWithExistingRealpath(rawPath: string): string {
  const expanded = expandHome(rawPath.trim());
  const abs = resolvePath(expanded);
  // Walk up until an existing ancestor is found, resolve symlinks on that ancestor, then re-append tail
  const tail: string[] = [];
  let cur = abs;
  while (true) {
    if (existsSync(cur)) {
      try {
        const real = realpathSync(cur);
        return tail.length > 0 ? join(real, ...tail.reverse()) : real;
      } catch {
        return abs;
      }
    }
    const parent = dirname(cur);
    if (parent === cur) return abs;
    tail.push(basename(cur));
    cur = parent;
  }
}

function canonicalLocalForCompare(p: string): string {
  let norm = p.replace(/\\/g, '/');
  while (norm.length > 1 && norm.endsWith('/') && !/^[a-zA-Z]:\/$/.test(norm)) {
    norm = norm.slice(0, -1);
  }
  if (process.platform === 'win32' || process.platform === 'darwin') {
    norm = norm.toLowerCase();
  }
  return norm;
}

function isLocalPathInside(candidate: string, blockedRoot: string): boolean {
  const cand = canonicalLocalForCompare(resolveWithExistingRealpath(candidate));
  const root = canonicalLocalForCompare(resolveWithExistingRealpath(blockedRoot));
  if (cand === root) return true;
  const prefix = root.endsWith('/') ? root : `${root}/`;
  return cand.startsWith(prefix);
}

function getBlockedLocalUploadRoots(dataDir?: string): string[] {
  const home = homedir();
  const blockedRoots: string[] = [
    join(home, '.ssh'),
    join(home, '.aws'),
    join(home, '.gnupg'),
    join(home, '.npmrc'),
    join(home, '.netrc'),
    join(home, '.pypirc'),
    join(home, '.kube'),
    join(home, '.docker', 'config.json'),
    join(home, '.config', 'gh'),
    join(home, '.gemini', 'config'),
    join(home, '.gemini', 'antigravity', 'plugin_data'),
  ];
  if (dataDir) blockedRoots.push(dataDir);
  return blockedRoots;
}

function assertResolvedPathNotSensitive(resolved: string, displayPath: string, blockedRoots: string[]): void {
  for (const blocked of blockedRoots) {
    if (isLocalPathInside(resolved, blocked)) {
      throw new Error(`Refusing agent SFTP upload from sensitive local path: '${displayPath}'`);
    }
  }
  const base = basename(resolved).toLowerCase();
  if (SENSITIVE_FILENAMES.has(base)) {
    throw new Error(`Refusing agent SFTP upload of sensitive credential file: '${base}'`);
  }
}

/**
 * Guard against an AI agent exfiltrating sensitive local credentials/configs via SFTP upload.
 */
export function assertSafeLocalUploadPath(localPath: string, dataDir?: string, recursive = false): string {
  if (!localPath || localPath.trim() === '' || localPath.includes('\0')) {
    throw new Error('Invalid localPath');
  }
  const resolved = resolveWithExistingRealpath(localPath);
  const blockedRoots = getBlockedLocalUploadRoots(dataDir);

  assertResolvedPathNotSensitive(resolved, localPath, blockedRoots);

  if (recursive) {
    for (const blocked of blockedRoots) {
      if (isLocalPathInside(blocked, resolved)) {
        throw new Error(
          `Refusing recursive agent SFTP upload from ancestor of sensitive local path: '${localPath}'`,
        );
      }
    }
  }
  return resolved;
}

/**
 * Guard against an AI agent overwriting sensitive local shell configs, SSH keys, or system files via SFTP download.
 */
export function assertSafeLocalDownloadPath(localPath: string, dataDir?: string): string {
  if (!localPath || localPath.trim() === '' || localPath.includes('\0')) {
    throw new Error('Invalid localPath');
  }
  const resolved = resolveWithExistingRealpath(localPath);
  const home = homedir();
  const blockedTargets: string[] = [
    join(home, '.ssh'),
    join(home, '.gnupg'),
    join(home, '.aws'),
    join(home, '.npmrc'),
    join(home, '.netrc'),
    join(home, '.zshrc'),
    join(home, '.zprofile'),
    join(home, '.zshenv'),
    join(home, '.bashrc'),
    join(home, '.bash_profile'),
    join(home, '.profile'),
    join(home, '.gitconfig'),
    join(home, '.gemini', 'config'),
    join(home, '.gemini', 'antigravity', 'plugin_data'),
  ];
  if (dataDir) blockedTargets.push(dataDir);
  if (process.platform === 'win32') {
    blockedTargets.push('C:\\Windows', 'C:\\Program Files', 'C:\\Program Files (x86)');
  } else {
    blockedTargets.push('/etc', '/usr', '/bin', '/sbin', '/boot', '/System', '/Library');
  }

  for (const blocked of blockedTargets) {
    if (isLocalPathInside(resolved, blocked)) {
      throw new Error(`Refusing agent SFTP download into sensitive local path: '${localPath}'`);
    }
  }
  return resolved;
}

export interface LocalUploadGuard {
  dataDir?: string;
}

export function walkLocalDir(root: string, guard?: LocalUploadGuard): string[] {
  const files: string[] = [];
  const blockedRoots = guard ? getBlockedLocalUploadRoots(guard.dataDir) : undefined;
  const checkEntry = (entryPath: string): void => {
    if (!blockedRoots) return;
    const real = realpathSync(entryPath);
    assertResolvedPathNotSensitive(real, entryPath, blockedRoots);
    const base = basename(entryPath).toLowerCase();
    if (SENSITIVE_FILENAMES.has(base)) {
      throw new Error(`Refusing agent SFTP upload of sensitive credential file: '${base}'`);
    }
  };
  const visit = (dir: string): void => {
    checkEntry(dir);
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      const stat = lstatSync(full);
      if (stat.isSymbolicLink()) continue;
      checkEntry(full);
      if (stat.isDirectory()) visit(full);
      else if (stat.isFile()) files.push(relative(root, full).replaceAll('\\', '/'));
    }
  };
  visit(root);
  return files;
}

async function withSftp<T>(
  client: Client,
  markStarted: () => void,
  run: (sftp: SFTPWrapper) => Promise<T>,
): Promise<T> {
  const sftp = await new Promise<SFTPWrapper>((resolve, reject) => {
    client.sftp((error, channel) => (error !== undefined ? reject(error) : resolve(channel)));
  });
  markStarted();
  let ended = false;
  const endOnce = (): void => {
    if (ended) return;
    ended = true;
    try {
      sftp.end();
    } catch {
      /* closed */
    }
  };
  sftp.once('close', endOnce);
  try {
    return await run(sftp);
  } finally {
    endOnce();
  }
}

function normalizeRemoteDir(remote: string): string {
  const cleaned = posix.normalize(remote).replace(/\/+$/, '');
  return cleaned === '' ? '/' : cleaned;
}

function statRemote(sftp: SFTPWrapper, remotePath: string): Promise<boolean> {
  return new Promise((resolve) => {
    sftp.stat(remotePath, (err) => resolve(err === undefined));
  });
}

function mkdirRemote(sftp: SFTPWrapper, remotePath: string): Promise<void> {
  return new Promise((resolve, reject) => {
    sftp.mkdir(remotePath, (err) => (err !== undefined ? reject(err) : resolve()));
  });
}

export async function ensureRemoteDir(sftp: SFTPWrapper, remote: string, ensuredDirs?: Set<string>): Promise<void> {
  const normalized = normalizeRemoteDir(remote);
  if (normalized === '/' || ensuredDirs?.has(normalized) === true) return;
  const segments = normalized
    .slice(1)
    .split('/')
    .filter((s) => s !== '');
  if (segments.length === 0) return;

  if (segments.length > 1 && (await statRemote(sftp, normalized))) {
    if (ensuredDirs) {
      for (let i = 0; i < segments.length; i += 1) {
        ensuredDirs.add('/' + segments.slice(0, i + 1).join('/'));
      }
    }
    return;
  }

  for (let i = 0; i < segments.length; i += 1) {
    const current = '/' + segments.slice(0, i + 1).join('/');
    if (ensuredDirs?.has(current) === true) continue;
    const isLastAfterMissedFastPath = segments.length > 1 && i === segments.length - 1;
    if (!isLastAfterMissedFastPath && (await statRemote(sftp, current))) {
      ensuredDirs?.add(current);
      continue;
    }
    try {
      await mkdirRemote(sftp, current);
    } catch (error) {
      if (!(await statRemote(sftp, current))) throw error;
    }
    ensuredDirs?.add(current);
  }
}

function fastTransfer(
  sftp: SFTPWrapper,
  kind: 'put' | 'get',
  src: string,
  dst: string,
  concurrency: number,
  onProgress?: (progress: TransferProgress) => void,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const file = kind === 'put' ? dst : src;
    let last = 0;
    let lastEmit = 0;
    let prevEmit = Date.now();
    const finalSize = (): number => {
      try {
        return statSync(kind === 'put' ? src : dst).size;
      } catch {
        return last;
      }
    };
    if (kind === 'put') {
      let initialTotal = 0;
      try {
        initialTotal = statSync(src).size;
      } catch (err) {
        onProgress?.({ phase: 'error', file, transferred: 0, total: 0, percent: 0, error: String(err) });
        reject(err);
        return;
      }
      onProgress?.({ phase: 'transferring', file, transferred: 0, total: initialTotal, percent: 0 });
    }
    const step = (transferred: number, _chunk: number, total: number): void => {
      const now = Date.now();
      if (now - lastEmit < 100 && transferred < total) return;
      lastEmit = now;
      const windowSec = (now - prevEmit) / 1000;
      onProgress?.({
        phase: 'transferring',
        file,
        transferred,
        total,
        percent: total > 0 ? Math.round((transferred / total) * 1000) / 10 : 0,
        speedBps: windowSec > 0 ? Math.round((transferred - last) / windowSec) : undefined,
      });
      prevEmit = now;
      last = transferred;
    };
    const done = (error: unknown): void => {
      if (error !== undefined && error !== null) {
        onProgress?.({ phase: 'error', file, transferred: 0, total: 0, percent: 0, error: String(error) });
        reject(error);
      } else {
        const size = finalSize();
        onProgress?.({ phase: 'done', file, transferred: size, total: size, percent: 100 });
        resolve();
      }
    };
    if (kind === 'put') sftp.fastPut(src, dst, { concurrency, step }, done);
    else sftp.fastGet(src, dst, { concurrency, step }, done);
  });
}

function isRemoteRegularFile(stat: { isDirectory: () => boolean; isFile?: () => boolean; mode?: number }): boolean {
  if (typeof stat.isFile === 'function') return stat.isFile();
  if (typeof stat.mode === 'number') return (stat.mode & 0o170000) === 0o100000;
  return !stat.isDirectory();
}

export async function upload(
  engine: PoolEngine,
  alias: string,
  localPath: string,
  remotePath: string,
  recursive: boolean,
  onProgress?: (progress: TransferProgress) => void,
  guard?: LocalUploadGuard,
): Promise<{ bytes: number; files: number }> {
  const normalizedRemote = normalizeAbsoluteRemotePath(remotePath);
  const local = guard ? assertSafeLocalUploadPath(localPath, guard.dataDir, recursive) : resolvePath(expandHome(localPath));
  if (!existsSync(local)) throw new Error(`local path not found: '${localPath}'`);
  const blockedRoots = guard ? getBlockedLocalUploadRoots(guard.dataDir) : undefined;

  return withClient(engine, alias, (client, markStarted) =>
    withSftp(client, markStarted, async (sftp) => {
      const stat = statSync(local);
      const ensuredDirs = new Set<string>();
      let files: string[];
      let existedBefore = true;
      if (stat.isDirectory()) {
        if (!recursive) throw new Error(`'${localPath}' is a directory — enable recursive upload`);
        files = walkLocalDir(local, guard);
        await ensureRemoteDir(sftp, normalizedRemote, ensuredDirs);
      } else {
        if (!stat.isFile()) {
          throw new Error(`'${localPath}' is not a regular file`);
        }
        files = [''];
        await ensureRemoteDir(sftp, posix.dirname(normalizedRemote), ensuredDirs);
        existedBefore = await statRemote(sftp, normalizedRemote);
      }
      let bytes = 0;
      const baseRemote = normalizedRemote.replace(/\/$/, '');
      for (const rel of files) {
        const src = rel === '' ? local : join(local, rel);
        if (blockedRoots) {
          const lstat = lstatSync(src);
          if (rel !== '' && lstat.isSymbolicLink()) {
            throw new Error(`Refusing agent SFTP upload of symlink: '${src}'`);
          }
          const real = realpathSync(src);
          assertResolvedPathNotSensitive(real, src, blockedRoots);
        }
        const remoteRel = rel.split(/[\\/]/).join('/');
        const dst = rel === '' ? normalizedRemote : `${baseRemote}/${remoteRel}`;
        if (rel !== '') await ensureRemoteDir(sftp, posix.dirname(dst), ensuredDirs);
        try {
          await fastTransfer(sftp, 'put', src, dst, engine.opts.sftpConcurrency, onProgress);
        } catch (err) {
          if (rel === '' && !existedBefore) {
            await new Promise<void>((resolve) => {
              let settled = false;
              const done = (): void => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                resolve();
              };
              const timer = setTimeout(done, 2_000);
              timer.unref?.();
              try {
                sftp.unlink(dst, done);
              } catch {
                done();
              }
            });
          }
          throw err;
        }
        try {
          bytes += statSync(src).size;
        } catch {
          /* file removed after transfer */
        }
      }
      return { bytes, files: files.length };
    }),
  );
}

export async function download(
  engine: PoolEngine,
  alias: string,
  remotePath: string,
  localPath: string,
  onProgress?: (progress: TransferProgress) => void,
  maxBytes?: number,
): Promise<{ bytes: number }> {
  const normalizedRemote = normalizeAbsoluteRemotePath(remotePath);
  return withClient(engine, alias, (client, markStarted) =>
    withSftp(client, markStarted, async (sftp) => {
      const stat = await new Promise<{ isDirectory: () => boolean; isFile?: () => boolean; mode?: number; size?: number }>(
        (resolve, reject) => {
          sftp.stat(normalizedRemote, (err, stats) => (err !== undefined ? reject(err) : resolve(stats)));
        },
      );
      if (stat.isDirectory()) {
        throw new Error(`'${normalizedRemote}' is a directory — download individual files instead`);
      }
      if (!isRemoteRegularFile(stat)) {
        throw new Error(`'${normalizedRemote}' is not a regular file (special files, FIFOs, and devices cannot be downloaded)`);
      }
      if (maxBytes !== undefined && typeof stat.size === 'number' && stat.size > maxBytes) {
        throw new Error(`remote file exceeds maximum download size (${stat.size} > ${maxBytes} bytes)`);
      }
      const local = resolvePath(expandHome(localPath));
      if (!existsSync(dirname(local))) mkdirSync(dirname(local), { recursive: true });
      const tmpPath = join(dirname(local), `.${basename(local)}.agy-tmp-${process.pid}-${randomBytes(6).toString('hex')}`);

      const expectedTotal = typeof stat.size === 'number' ? stat.size : 0;
      let transferred = 0;
      let last = 0;
      let lastEmit = 0;
      let prevEmit = Date.now();
      onProgress?.({ phase: 'transferring', file: normalizedRemote, transferred: 0, total: expectedTotal, percent: 0 });

      try {
        await new Promise<void>((resolve, reject) => {
          const rs = sftp.createReadStream(normalizedRemote);
          const ws = createWriteStream(tmpPath);
          let rsEnded = false;
          let wsFinished = false;
          let settled = false;

          const fail = (err: unknown): void => {
            if (settled) return;
            settled = true;
            try {
              rs.destroy();
            } catch {
              /* closed */
            }
            try {
              ws.destroy();
            } catch {
              /* closed */
            }
            reject(err instanceof Error ? err : new Error(String(err)));
          };

          rs.on('data', (chunk: Buffer) => {
            if (settled) return;
            transferred += chunk.length;
            if (maxBytes !== undefined && transferred > maxBytes) {
              fail(new Error(`remote file exceeds maximum download size (${transferred} > ${maxBytes} bytes)`));
              return;
            }
            const now = Date.now();
            if (now - lastEmit >= 100 || (expectedTotal > 0 && transferred >= expectedTotal)) {
              lastEmit = now;
              const windowSec = (now - prevEmit) / 1000;
              const total = Math.max(expectedTotal, transferred);
              onProgress?.({
                phase: 'transferring',
                file: normalizedRemote,
                transferred,
                total,
                percent: total > 0 ? Math.round((transferred / total) * 1000) / 10 : 0,
                speedBps: windowSec > 0 ? Math.round((transferred - last) / windowSec) : undefined,
              });
              prevEmit = now;
              last = transferred;
            }
            if (!ws.write(chunk)) {
              rs.pause();
              ws.once('drain', () => {
                if (!settled) rs.resume();
              });
            }
          });

          rs.on('error', fail);
          ws.on('error', fail);
          rs.on('end', () => {
            rsEnded = true;
            ws.end();
          });
          rs.on('close', () => {
            if (!rsEnded && !settled) {
              fail(new Error('SFTP download stream closed before end'));
            }
          });
          ws.on('finish', () => {
            wsFinished = true;
          });
          ws.on('close', () => {
            if (settled) return;
            if (rsEnded && wsFinished) {
              settled = true;
              resolve();
            } else {
              fail(new Error('Local write stream closed before finish'));
            }
          });
        });

        renameSync(tmpPath, local);
        onProgress?.({ phase: 'done', file: normalizedRemote, transferred, total: transferred, percent: 100 });
        return { bytes: transferred };
      } catch (error) {
        try {
          rmSync(tmpPath, { force: true });
        } catch {
          /* best effort cleanup */
        }
        onProgress?.({ phase: 'error', file: normalizedRemote, transferred: 0, total: 0, percent: 0, error: String(error) });
        throw error;
      }
    }),
  );
}

export async function uploadBuffer(
  engine: PoolEngine,
  alias: string,
  remotePath: string,
  content: Buffer,
  maxBytes = MAX_INLINE_TRANSFER_BYTES,
): Promise<{ bytes: number }> {
  const normalizedRemote = normalizeAbsoluteRemotePath(remotePath);
  if (content.length > maxBytes) {
    throw new Error(
      `Inline upload exceeds ${(maxBytes / 1024 / 1024).toFixed(1)} MiB limit (${content.length} > ${maxBytes} bytes); use local path upload instead`,
    );
  }
  return withClient(engine, alias, (client, markStarted) =>
    withSftp(client, markStarted, async (sftp) => {
      await ensureRemoteDir(sftp, posix.dirname(normalizedRemote));
      await new Promise<void>((resolve, reject) => {
        let finished = false;
        let settled = false;
        const ws = sftp.createWriteStream(normalizedRemote);
        ws.on('finish', () => {
          finished = true;
        });
        ws.on('error', (err: Error) => {
          if (settled) return;
          settled = true;
          reject(err);
        });
        ws.on('close', () => {
          if (settled) return;
          settled = true;
          if (finished) resolve();
          else reject(new Error('SFTP upload stream closed before finish'));
        });
        ws.end(content);
      });
      return { bytes: content.length };
    }),
  );
}

export async function downloadBuffer(
  engine: PoolEngine,
  alias: string,
  remotePath: string,
  maxBytes = MAX_INLINE_TRANSFER_BYTES,
): Promise<{ data: Buffer; bytes: number }> {
  const normalizedRemote = normalizeAbsoluteRemotePath(remotePath);
  return withClient(engine, alias, (client, markStarted) =>
    withSftp(client, markStarted, async (sftp) => {
      const stat = await new Promise<{ isDirectory: () => boolean; isFile?: () => boolean; mode?: number; size?: number }>(
        (resolve, reject) => {
          sftp.stat(normalizedRemote, (err, stats) => (err !== undefined ? reject(err) : resolve(stats)));
        },
      );
      if (stat.isDirectory()) {
        throw new Error(`'${normalizedRemote}' is a directory — download individual files instead`);
      }
      if (!isRemoteRegularFile(stat)) {
        throw new Error(`'${normalizedRemote}' is not a regular file (special files, FIFOs, and devices cannot be downloaded)`);
      }
      if (typeof stat.size === 'number' && stat.size > maxBytes) {
        throw new Error(
          `File is ${(stat.size / 1024 / 1024).toFixed(2)} MB (exceeds ${(maxBytes / 1024 / 1024).toFixed(1)} MB inline browser download limit; use Save to Local Path instead)`,
        );
      }
      const chunks: Buffer[] = [];
      let total = 0;
      await new Promise<void>((resolve, reject) => {
        let ended = false;
        let settled = false;
        const rs = sftp.createReadStream(normalizedRemote);
        rs.on('data', (chunk: Buffer) => {
          if (settled) return;
          total += chunk.length;
          if (total > maxBytes) {
            rs.destroy(new Error(`File exceeds ${maxBytes} bytes limit`));
            return;
          }
          chunks.push(chunk);
        });
        rs.on('error', (err: Error) => {
          if (settled) return;
          settled = true;
          reject(err);
        });
        rs.on('end', () => {
          ended = true;
          if (settled) return;
          settled = true;
          resolve();
        });
        rs.on('close', () => {
          if (settled) return;
          settled = true;
          if (ended) resolve();
          else reject(new Error('SFTP download stream closed before end'));
        });
      });
      const data = Buffer.concat(chunks);
      return { data, bytes: data.length };
    }),
  );
}

export interface LsDetailedResult {
  path: string;
  entries: RemoteDirEntry[];
  total: number;
  truncated: boolean;
}

export async function lsDetailed(
  engine: PoolEngine,
  alias: string,
  remotePath: string,
  maxEntries = 0,
): Promise<LsDetailedResult> {
  const normalizedRemote = normalizeAbsoluteRemotePath(remotePath);
  return withClient(engine, alias, (client, markStarted) =>
    withSftp(client, markStarted, async (sftp) => {
      const rawList = await new Promise<Array<{ filename: string; attrs: { isDirectory(): boolean; isFile(): boolean; isSymbolicLink?: () => boolean; size: number; mtime: number; mode: number } }>>(
        (resolve, reject) => {
          sftp.readdir(normalizedRemote, (error, list) => {
            if (error !== undefined) reject(error);
            else resolve(list);
          });
        },
      );

      const entries: RemoteDirEntry[] = rawList.map((item) => {
        const isSymlink =
          typeof item.attrs.isSymbolicLink === 'function'
            ? item.attrs.isSymbolicLink()
            : (item.attrs.mode & 0o170000) === 0o120000;
        const type: RemoteDirEntry['type'] = item.attrs.isDirectory()
          ? 'dir'
          : item.attrs.isFile()
            ? 'file'
            : 'other';
        return {
          name: item.filename,
          type,
          size: item.attrs.size,
          mtimeMs: item.attrs.mtime * 1000,
          mode: item.attrs.mode,
          ...(isSymlink ? { isSymlink: true } : {}),
        };
      });

      // Resolve symlink targets via sftp.stat (bounded concurrency, capped at 200 symlinks per dir)
      const symlinks = entries.filter((e) => e.isSymlink === true).slice(0, 200);
      if (symlinks.length > 0) {
        const queue = [...symlinks];
        const workers = Math.min(16, queue.length);
        await Promise.all(
          Array.from({ length: workers }, async () => {
            while (queue.length > 0) {
              const entry = queue.shift()!;
              const full = posix.join(normalizedRemote, entry.name);
              const targetStats = await new Promise<{ isDirectory(): boolean; isFile(): boolean; size: number } | null>(
                (resolve) => {
                  sftp.stat(full, (err, stats) => (err !== undefined || !stats ? resolve(null) : resolve(stats)));
                },
              );
              if (targetStats) {
                if (targetStats.isDirectory()) {
                  entry.type = 'dir';
                } else if (targetStats.isFile()) {
                  entry.type = 'file';
                  entry.size = targetStats.size;
                }
              }
            }
          }),
        );
      }

      entries.sort((a, b) => {
        if (a.type === 'dir' && b.type !== 'dir') return -1;
        if (a.type !== 'dir' && b.type === 'dir') return 1;
        return a.name.localeCompare(b.name);
      });

      const total = entries.length;
      const truncated = maxEntries > 0 && total > maxEntries;
      return {
        path: normalizedRemote,
        entries: truncated ? entries.slice(0, maxEntries) : entries,
        total,
        truncated,
      };
    }),
  );
}

export async function ls(engine: PoolEngine, alias: string, remotePath: string): Promise<RemoteDirEntry[]> {
  const res = await lsDetailed(engine, alias, remotePath, 0);
  return res.entries;
}

export async function mkdir(engine: PoolEngine, alias: string, remotePath: string): Promise<void> {
  const normalizedRemote = normalizeAbsoluteRemotePath(remotePath);
  await withClient(engine, alias, (client, markStarted) =>
    withSftp(client, markStarted, async (sftp) => {
      await ensureRemoteDir(sftp, normalizedRemote);
    }),
  );
}

export async function removeRemote(engine: PoolEngine, alias: string, remotePath: string, isDir: boolean): Promise<void> {
  const normalizedRemote = normalizeAbsoluteRemotePath(remotePath);
  if (CRITICAL_REMOTE_ROOTS.has(normalizedRemote)) {
    throw new Error(`Refusing to remove protected system root path '${normalizedRemote}'`);
  }
  await withClient(engine, alias, (client, markStarted) =>
    withSftp(client, markStarted, async (sftp) => {
      await new Promise<void>((resolve, reject) => {
        if (isDir) {
          sftp.rmdir(normalizedRemote, (err) => (err !== undefined ? reject(err) : resolve()));
        } else {
          sftp.unlink(normalizedRemote, (err) => (err !== undefined ? reject(err) : resolve()));
        }
      });
    }),
  );
}
