/**
 * SFTP operations over the pooled SSH connection:
 * - ls, mkdir, remove (file/empty dir)
 * - upload (local file or recursive directory -> remote absolute path)
 * - download (remote file -> local path, optional maxBytes)
 * - uploadBuffer / downloadBuffer (for direct MCP App browser file transfers over MCP)
 */
import { existsSync, lstatSync, mkdirSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, posix, relative, resolve as resolvePath } from 'node:path';
import type { Client, SFTPWrapper } from 'ssh2';
import type { RemoteDirEntry, TransferProgress } from '../protocol.js';
import { withClient, type PoolEngine } from './connection-pool.js';

export function walkLocalDir(root: string): string[] {
  const files: string[] = [];
  const visit = (dir: string): void => {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      const stat = lstatSync(full);
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) visit(full);
      else if (stat.isFile()) files.push(relative(root, full).replaceAll('\\', '/'));
    }
  };
  visit(root);
  return files;
}

async function withSftp<T>(client: Client, run: (sftp: SFTPWrapper) => Promise<T>): Promise<T> {
  const sftp = await new Promise<SFTPWrapper>((resolve, reject) => {
    client.sftp((error, channel) => (error !== undefined ? reject(error) : resolve(channel)));
  });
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
  const cleaned = remote.replace(/\/+$/, '');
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
    const finalSize = (): number => statSync(kind === 'put' ? src : dst).size;
    let last = 0;
    let lastEmit = 0;
    let prevEmit = Date.now();
    if (kind === 'put') {
      onProgress?.({ phase: 'transferring', file, transferred: 0, total: statSync(src).size, percent: 0 });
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

export async function upload(
  engine: PoolEngine,
  alias: string,
  localPath: string,
  remotePath: string,
  recursive: boolean,
  onProgress?: (progress: TransferProgress) => void,
): Promise<{ bytes: number; files: number }> {
  if (!remotePath.startsWith('/')) {
    throw new Error(`remotePath must be an absolute path (got '${remotePath}')`);
  }
  const local = resolvePath(localPath);
  if (!existsSync(local)) throw new Error(`local path not found: '${localPath}'`);

  return withClient(engine, alias, (client) =>
    withSftp(client, async (sftp) => {
      const stat = statSync(local);
      const ensuredDirs = new Set<string>();
      let files: string[];
      if (stat.isDirectory()) {
        if (!recursive) throw new Error(`'${localPath}' is a directory — enable recursive upload`);
        files = walkLocalDir(local);
        await ensureRemoteDir(sftp, remotePath, ensuredDirs);
      } else {
        files = [''];
        await ensureRemoteDir(sftp, posix.dirname(remotePath), ensuredDirs);
      }
      let bytes = 0;
      const baseRemote = remotePath.replace(/\/$/, '');
      for (const rel of files) {
        const src = rel === '' ? local : join(local, rel);
        const remoteRel = rel.split(/[\\/]/).join('/');
        const dst = rel === '' ? remotePath : `${baseRemote}/${remoteRel}`;
        if (rel !== '') await ensureRemoteDir(sftp, posix.dirname(dst), ensuredDirs);
        await fastTransfer(sftp, 'put', src, dst, engine.opts.sftpConcurrency, onProgress);
        bytes += statSync(src).size;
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
  return withClient(engine, alias, (client) =>
    withSftp(client, async (sftp) => {
      const stat = await new Promise<{ isDirectory: () => boolean; size?: number }>((resolve, reject) => {
        sftp.stat(remotePath, (err, stats) => (err !== undefined ? reject(err) : resolve(stats)));
      });
      if (stat.isDirectory()) {
        throw new Error(`'${remotePath}' is a directory — download individual files instead`);
      }
      if (maxBytes !== undefined && typeof stat.size === 'number' && stat.size > maxBytes) {
        throw new Error(`remote file exceeds maximum download size (${stat.size} > ${maxBytes} bytes)`);
      }
      const local = resolvePath(localPath);
      if (!existsSync(dirname(local))) mkdirSync(dirname(local), { recursive: true });
      await fastTransfer(sftp, 'get', remotePath, local, engine.opts.sftpConcurrency, onProgress);
      const bytes = statSync(local).size;
      return { bytes };
    }),
  );
}

export async function uploadBuffer(
  engine: PoolEngine,
  alias: string,
  remotePath: string,
  content: Buffer,
): Promise<{ bytes: number }> {
  if (!remotePath.startsWith('/')) {
    throw new Error(`remotePath must be an absolute path (got '${remotePath}')`);
  }
  return withClient(engine, alias, (client) =>
    withSftp(client, async (sftp) => {
      await ensureRemoteDir(sftp, posix.dirname(remotePath));
      await new Promise<void>((resolve, reject) => {
        const ws = sftp.createWriteStream(remotePath);
        ws.on('error', reject);
        ws.on('close', () => resolve());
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
  maxBytes = 5 * 1024 * 1024,
): Promise<{ data: Buffer; bytes: number }> {
  return withClient(engine, alias, (client) =>
    withSftp(client, async (sftp) => {
      const stat = await new Promise<{ isDirectory: () => boolean; size?: number }>((resolve, reject) => {
        sftp.stat(remotePath, (err, stats) => (err !== undefined ? reject(err) : resolve(stats)));
      });
      if (stat.isDirectory()) {
        throw new Error(`'${remotePath}' is a directory — download individual files instead`);
      }
      if (typeof stat.size === 'number' && stat.size > maxBytes) {
        throw new Error(
          `File is ${(stat.size / 1024 / 1024).toFixed(2)} MB (exceeds ${(maxBytes / 1024 / 1024).toFixed(1)} MB inline browser download limit; use Save to Local Path instead)`,
        );
      }
      const chunks: Buffer[] = [];
      let total = 0;
      await new Promise<void>((resolve, reject) => {
        const rs = sftp.createReadStream(remotePath);
        rs.on('data', (chunk: Buffer) => {
          total += chunk.length;
          if (total > maxBytes) {
            rs.destroy(new Error(`File exceeds ${maxBytes} bytes limit`));
            return;
          }
          chunks.push(chunk);
        });
        rs.on('error', reject);
        rs.on('end', () => resolve());
      });
      const data = Buffer.concat(chunks);
      return { data, bytes: data.length };
    }),
  );
}

export async function ls(engine: PoolEngine, alias: string, remotePath: string): Promise<RemoteDirEntry[]> {
  return withClient(engine, alias, (client) =>
    withSftp(client, async (sftp) => {
      return await new Promise<RemoteDirEntry[]>((resolve, reject) => {
        sftp.readdir(remotePath, (error, list) => {
          if (error !== undefined) {
            reject(error);
            return;
          }
          const entries: RemoteDirEntry[] = list
            .map((item) => ({
              name: item.filename,
              type: (item.attrs.isDirectory() ? 'dir' : item.attrs.isFile() ? 'file' : 'other') as RemoteDirEntry['type'],
              size: item.attrs.size,
              mtimeMs: item.attrs.mtime * 1000,
              mode: item.attrs.mode,
            }))
            .sort((a, b) => {
              if (a.type === 'dir' && b.type !== 'dir') return -1;
              if (a.type !== 'dir' && b.type === 'dir') return 1;
              return a.name.localeCompare(b.name);
            });
          resolve(entries);
        });
      });
    }),
  );
}

export async function mkdir(engine: PoolEngine, alias: string, remotePath: string): Promise<void> {
  if (!remotePath.startsWith('/')) {
    throw new Error(`remotePath must be an absolute path (got '${remotePath}')`);
  }
  await withClient(engine, alias, (client) =>
    withSftp(client, async (sftp) => {
      await ensureRemoteDir(sftp, remotePath);
    }),
  );
}

export async function removeRemote(engine: PoolEngine, alias: string, remotePath: string, isDir: boolean): Promise<void> {
  if (!remotePath.startsWith('/') || remotePath === '/') {
    throw new Error(`Refusing to remove invalid path '${remotePath}'`);
  }
  await withClient(engine, alias, (client) =>
    withSftp(client, async (sftp) => {
      await new Promise<void>((resolve, reject) => {
        if (isDir) {
          sftp.rmdir(remotePath, (err) => (err !== undefined ? reject(err) : resolve()));
        } else {
          sftp.unlink(remotePath, (err) => (err !== undefined ? reject(err) : resolve()));
        }
      });
    }),
  );
}
