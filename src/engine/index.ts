/** Unified SSH Engine coordinating connection pool, PTY sessions, SFTP, tunnels, and cluster execution. */
import * as path from 'node:path';
import type {
  ClusterResult,
  ExecResult,
  RemoteDirEntry,
  SshHostSummary,
  TestResult,
  TransferProgress,
  TunnelInfo,
} from '../protocol.js';
import type { HostStore } from '../store/hosts.js';
import { KnownHostsStore } from '../store/known-hosts.js';
import { cluster, findMissingClusterAliases, type ClusterOptions } from './cluster.js';
import {
  DEFAULTS,
  disposeRecord,
  execCommand,
  invalidateAlias,
  markPoolDisposed,
  sweepPool,
  type EngineOptions,
  type KeyboardInteractiveHandler,
  type PoolRecord,
  type ResolvedEngineOptions,
} from './connection-pool.js';
import { openShell, type ShellSession } from './pty.js';
import {
  download,
  downloadBuffer,
  ls,
  lsDetailed,
  mkdir,
  removeRemote,
  upload,
  uploadBuffer,
  type LocalUploadGuard,
  type LsDetailedResult,
} from './sftp.js';
import { McpTerminalRegistry } from './terminal-sessions.js';
import { listTunnels, startTunnel, stopAllTunnels, stopTunnel, type TunnelRecord } from './tunnel.js';

export type { EngineOptions, KeyboardInteractiveHandler, PoolRecord, ResolvedEngineOptions } from './connection-pool.js';
export { resolveJumpChain } from './connection-pool.js';
export type { ShellSession } from './pty.js';
export type { TunnelRecord } from './tunnel.js';
export type { LocalUploadGuard, LsDetailedResult } from './sftp.js';
export {
  assertSafeLocalDownloadPath,
  assertSafeLocalUploadPath,
  DEFAULT_AGENT_DOWNLOAD_MAX_BYTES,
  getCriticalRemoteUploadReason,
  MAX_INLINE_TRANSFER_BYTES,
  normalizeAbsoluteRemotePath,
  walkLocalDir,
} from './sftp.js';
export {
  findMissingClusterAliases,
  hasClusterSelector,
  MAX_CLUSTER_WORKERS,
  resolveClusterTargets,
} from './cluster.js';

export class SshEngine {
  readonly store: HostStore;
  readonly knownHosts: KnownHostsStore;
  readonly opts: ResolvedEngineOptions;
  readonly pool = new Map<string, PoolRecord>();
  readonly acquireQueue = new Map<string, Promise<PoolRecord>>();
  readonly tunnels = new Map<string, TunnelRecord>();
  readonly terminals: McpTerminalRegistry;
  nextTunnelId = 1;
  private sweepTimer: NodeJS.Timeout | undefined;

  constructor(store: HostStore, options?: EngineOptions) {
    this.store = store;
    const { knownHosts, ...restOpts } = options ?? {};
    this.knownHosts = knownHosts ?? new KnownHostsStore(path.dirname(store.storeFilePath));
    this.opts = { ...DEFAULTS, ...restOpts };
    this.sweepTimer = setInterval(() => sweepPool(this), Math.max(10_000, this.opts.idleTimeoutMs / 4));
    this.sweepTimer.unref?.();
    this.terminals = new McpTerminalRegistry({
      openShell: (alias, size, onKbi) => this.openShell(alias, size, onKbi),
    });
  }

  setConnectTimeout(timeoutMs: number): void {
    this.opts.connectTimeoutMs = timeoutMs;
  }

  list(query?: string): SshHostSummary[] {
    return this.store.list(query).map((entry) => this.store.summarize(entry));
  }

  find(alias: string): SshHostSummary | undefined {
    const entry = this.store.find(alias);
    return entry === undefined ? undefined : this.store.summarize(entry);
  }

  async exec(alias: string, command: string, timeoutMs?: number, signal?: AbortSignal): Promise<ExecResult> {
    return execCommand(this, alias, command, timeoutMs, signal);
  }

  async cluster(options: ClusterOptions): Promise<ClusterResult[]> {
    return cluster(this, options);
  }

  async openShell(
    alias: string,
    size: { cols: number; rows: number },
    onKeyboardInteractive?: KeyboardInteractiveHandler,
  ): Promise<ShellSession> {
    return openShell(this, alias, size, onKeyboardInteractive);
  }

  async upload(
    alias: string,
    localPath: string,
    remotePath: string,
    recursive: boolean,
    onProgress?: (progress: TransferProgress) => void,
    guard?: LocalUploadGuard,
  ): Promise<{ bytes: number; files: number }> {
    return upload(this, alias, localPath, remotePath, recursive, onProgress, guard);
  }

  async download(
    alias: string,
    remotePath: string,
    localPath: string,
    onProgress?: (progress: TransferProgress) => void,
    maxBytes?: number,
  ): Promise<{ bytes: number }> {
    return download(this, alias, remotePath, localPath, onProgress, maxBytes);
  }

  async uploadBuffer(alias: string, remotePath: string, content: Buffer): Promise<{ bytes: number }> {
    return uploadBuffer(this, alias, remotePath, content);
  }

  async downloadBuffer(alias: string, remotePath: string, maxBytes?: number): Promise<{ data: Buffer; bytes: number }> {
    return downloadBuffer(this, alias, remotePath, maxBytes);
  }

  async ls(alias: string, remotePath: string): Promise<RemoteDirEntry[]> {
    return ls(this, alias, remotePath);
  }

  async lsDetailed(alias: string, remotePath: string, maxEntries = 0): Promise<LsDetailedResult> {
    return lsDetailed(this, alias, remotePath, maxEntries);
  }

  async mkdir(alias: string, remotePath: string): Promise<void> {
    return mkdir(this, alias, remotePath);
  }

  async removeRemote(alias: string, remotePath: string, isDir: boolean): Promise<void> {
    return removeRemote(this, alias, remotePath, isDir);
  }

  async startTunnel(
    alias: string,
    options: { remotePort: number; remoteHost?: string; localPort?: number },
  ): Promise<TunnelInfo> {
    return startTunnel(this, alias, options);
  }

  listTunnels(): TunnelInfo[] {
    return listTunnels(this);
  }

  stopTunnel(id: string): boolean {
    return stopTunnel(this, id);
  }

  stopAllTunnels(alias?: string): number {
    return stopAllTunnels(this, alias);
  }

  dropAlias(alias: string): void {
    invalidateAlias(this, alias);
    stopAllTunnels(this, alias);
    this.terminals.closeAlias(alias);
    disposeRecord(this, alias);
  }

  async test(alias: string): Promise<TestResult> {
    const started = Date.now();
    try {
      const result = await this.exec(alias, 'echo ok', Math.min(this.opts.connectTimeoutMs, 15_000));
      if (!result.success) {
        return {
          ok: false,
          latencyMs: result.durationMs,
          error: result.error ?? `remote exit code ${result.exitCode}`,
        };
      }
      const entry = this.store.find(alias);
      const pooledKey = this.pool.get(alias)?.hostKey;
      const storedKey =
        pooledKey === undefined && entry && entry.hostKeyPolicy !== 'off'
          ? this.knownHosts.get(entry.host, entry.port)
          : undefined;
      const hostKeyType = pooledKey?.keyType ?? storedKey?.keyType;
      const hostKeyFingerprint = pooledKey?.fingerprint ?? storedKey?.fingerprint;
      return {
        ok: true,
        latencyMs: result.durationMs,
        ...(hostKeyType ? { hostKeyType } : {}),
        ...(hostKeyFingerprint ? { hostKeyFingerprint } : {}),
      };
    } catch (error) {
      return {
        ok: false,
        latencyMs: Date.now() - started,
        error: error instanceof Error ? error.message : String(error),
      };
    }
  }

  dispose(): void {
    markPoolDisposed(this);
    if (this.sweepTimer !== undefined) clearInterval(this.sweepTimer);
    this.terminals.dispose();
    for (const id of [...this.tunnels.keys()]) stopTunnel(this, id);
    for (const alias of [...this.pool.keys()]) disposeRecord(this, alias);
  }
}
