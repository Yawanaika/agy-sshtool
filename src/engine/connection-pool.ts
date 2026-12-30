/**
 * Persistent ssh2 connection pool with multi-hop ProxyJump, ProxyCommand,
 * opt-in agent forwarding, keyboard-interactive support, idle sweep,
 * generation-based invalidation, auto-reconnect, and UTF-8 safe truncation.
 */
import { existsSync, readFileSync } from 'node:fs';
import type { Duplex } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';
import { truncateUtf8 } from 'agy-plugin-kit/mcp';
import { Client, type ConnectConfig, type ServerHostKeyAlgorithm } from 'ssh2';
import type { ExecResult, SshHostAuth, SshHostEntry } from '../protocol.js';
import {
  expandHome,
  isSafeHostname,
  isSafeUsername,
  normalizeAgentPath,
  normalizeHostKeyPolicy,
  type HostStore,
} from '../store/hosts.js';
import type { KnownHostsStore } from '../store/known-hosts.js';
import { startProxyCommand, type ProxyTarget } from './proxy-command.js';

export interface EngineOptions {
  idleTimeoutMs?: number;
  connectTimeoutMs?: number;
  keepaliveIntervalMs?: number;
  maxOutputBytes?: number;
  defaultExecTimeoutMs?: number;
  defaultMaxWorkers?: number;
  sftpConcurrency?: number;
  knownHosts?: KnownHostsStore;
}

export type ResolvedEngineOptions = Required<Omit<EngineOptions, 'knownHosts'>>;

export const DEFAULT_CONNECT_TIMEOUT_MS = 30_000;

export const DEFAULTS: ResolvedEngineOptions = {
  idleTimeoutMs: 30 * 60_000,
  connectTimeoutMs: DEFAULT_CONNECT_TIMEOUT_MS,
  keepaliveIntervalMs: 15_000,
  maxOutputBytes: 2 * 1024 * 1024,
  defaultExecTimeoutMs: 60_000,
  defaultMaxWorkers: 8,
  sftpConcurrency: 8,
};

export interface PoolRecord {
  client: Client;
  hops: Client[];
  transports: Duplex[];
  idleAt: number;
  pinned: boolean;
  broken: boolean;
  inFlight: number;
  hostKey?: { fingerprint: string; keyType: string };
}

export interface PoolEngine {
  readonly store: HostStore;
  readonly knownHosts?: KnownHostsStore;
  readonly opts: ResolvedEngineOptions;
  readonly pool: Map<string, PoolRecord>;
  readonly acquireQueue: Map<string, Promise<PoolRecord>>;
}

export const WINDOWS_AGENT_PIPE = '\\\\.\\pipe\\openssh-ssh-agent';

export function resolveAgentPath(agentPath?: string): string | undefined {
  const explicit = normalizeAgentPath(agentPath);
  if (explicit !== undefined) return explicit;
  const sock = process.env['SSH_AUTH_SOCK'];
  if (sock !== undefined && sock !== '') return sock;
  if (process.platform === 'win32') return WINDOWS_AGENT_PIPE;
  return undefined;
}

export interface BuildConnectContext {
  store?: HostStore;
  knownHosts?: KnownHostsStore;
  onHostVerifyError?: (message: string) => void;
  onHostVerified?: (info: { fingerprint: string; keyType: string }) => void;
}

const DEFAULT_SERVER_HOST_KEY_ALGORITHMS: readonly ServerHostKeyAlgorithm[] = [
  'ssh-ed25519',
  'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'rsa-sha2-512',
  'rsa-sha2-256',
  'ssh-rsa',
];

const SUPPORTED_SERVER_HOST_KEY_SET = new Set<string>([
  ...DEFAULT_SERVER_HOST_KEY_ALGORITHMS,
  'ssh-dss',
]);

function expandKnownHostKeyAlgorithms(knownTypes: readonly string[]): ServerHostKeyAlgorithm[] {
  const ordered: ServerHostKeyAlgorithm[] = [];
  const seen = new Set<string>();
  const push = (algo: ServerHostKeyAlgorithm): void => {
    if (seen.has(algo)) return;
    seen.add(algo);
    ordered.push(algo);
  };

  for (const kt of knownTypes) {
    if (kt === 'ssh-rsa') {
      push('rsa-sha2-512');
      push('rsa-sha2-256');
      push('ssh-rsa');
    } else if (SUPPORTED_SERVER_HOST_KEY_SET.has(kt)) {
      push(kt as ServerHostKeyAlgorithm);
    }
  }

  if (ordered.length === 0) return [];
  for (const def of DEFAULT_SERVER_HOST_KEY_ALGORITHMS) {
    push(def);
  }
  return ordered;
}

export function buildConnectConfig(
  entry: SshHostEntry,
  sock: ConnectConfig['sock'] | undefined,
  opts: ResolvedEngineOptions,
  ctx?: BuildConnectContext,
): ConnectConfig {
  const effectiveAuth: SshHostAuth = ctx?.store ? ctx.store.resolveEffectiveAuth(entry) : entry.auth;
  const config: ConnectConfig = {
    host: entry.host,
    port: entry.port,
    username: entry.user,
    readyTimeout: opts.connectTimeoutMs,
    keepaliveInterval: opts.keepaliveIntervalMs,
    keepaliveCountMax: 3,
    tryKeyboard: true,
  };
  if (sock !== undefined) config.sock = sock;

  // SSH Host Key verification (TOFU / strict / off) against ~/.ssh/known_hosts + local known-hosts.json
  const policy = normalizeHostKeyPolicy(entry.hostKeyPolicy);
  if (ctx?.knownHosts && policy !== 'off') {
    const preferredAlgos = expandKnownHostKeyAlgorithms(ctx.knownHosts.knownAlgorithmsFor(entry.host, entry.port));
    if (preferredAlgos.length > 0) {
      config.algorithms = { ...config.algorithms, serverHostKey: preferredAlgos };
    }
    config.hostVerifier = (key: Buffer | string) => {
      const keyBuf = Buffer.isBuffer(key) ? key : Buffer.from(key, 'binary');
      const check = ctx.knownHosts!.verify(entry.host, entry.port, keyBuf, policy);
      if (!check.ok) {
        ctx.onHostVerifyError?.(check.error ?? `SSH host key verification failed for ${entry.host}:${entry.port}`);
        return false;
      }
      ctx.onHostVerified?.({ fingerprint: check.fingerprint, keyType: check.keyType });
      return true;
    };
  }

  if (effectiveAuth.kind === 'password') {
    config.password = effectiveAuth.password;
  } else if (effectiveAuth.kind === 'agent') {
    const agentPath = resolveAgentPath(effectiveAuth.agentPath);
    if (agentPath === undefined) {
      throw new Error(
        "ssh-agent is not available: set SSH_AUTH_SOCK or configure an agent path (use 'pageant' on Windows)",
      );
    }
    config.agent = agentPath;
  } else {
    if (effectiveAuth.privateKey !== undefined && effectiveAuth.privateKey !== '') {
      config.privateKey = effectiveAuth.privateKey;
    } else {
      const keyPath = effectiveAuth.keyPath === undefined ? undefined : expandHome(effectiveAuth.keyPath);
      if (keyPath === undefined || !existsSync(keyPath)) {
        throw new Error('private key not found: ' + (effectiveAuth.keyPath ?? '(unset)'));
      }
      config.privateKey = readFileSync(keyPath, 'utf8');
    }
    if (effectiveAuth.passphrase !== undefined && effectiveAuth.passphrase !== '') {
      config.passphrase = effectiveAuth.passphrase;
    }
  }

  if (entry.forwardAgent === true) {
    const agentPath = typeof config.agent === 'string' ? config.agent : resolveAgentPath(effectiveAuth.agentPath);
    if (agentPath === undefined) {
      throw new Error(
        'agent forwarding is enabled for this host but no ssh-agent endpoint is available: set SSH_AUTH_SOCK or configure an agent path',
      );
    }
    config.agent = agentPath;
    config.agentForward = true;
  }

  return config;
}

export type KeyboardInteractiveHandler = (
  name: string,
  instructions: string,
  instructionsLang: string,
  prompts: Array<{ prompt: string; echo: boolean }>,
  finish: (responses: string[]) => void,
) => void;

export function readyTimeoutMessage(timeoutMs: number | undefined, handshakeComplete: boolean): string {
  const budget = typeof timeoutMs === 'number' && timeoutMs > 0 ? ' after ' + timeoutMs + ' ms' : '';
  const hint = ' — raise connectTimeoutMs in AGY SSH Tool settings if this host is slow';
  return handshakeComplete
    ? 'SSH authentication timed out' +
        budget +
        ': TCP connect and key exchange completed, but user authentication did not finish' +
        hint
    : 'SSH connection timed out' + budget + ' before key exchange completed' + hint;
}

export function isReadyTimeout(error: Error): boolean {
  return (error as Error & { level?: unknown }).level === 'client-timeout';
}

export function connectClient(
  config: ConnectConfig,
  onKeyboardInteractive?: KeyboardInteractiveHandler,
  getHostVerifyError?: () => string | undefined,
): Promise<Client> {
  return new Promise((resolve, reject) => {
    const client = new Client();
    let settled = false;
    let handshakeComplete = false;

    const fail = (error: unknown): void => {
      if (settled) return;
      settled = true;
      const sock = config.sock;
      if (sock !== undefined && typeof (sock as { destroy?: unknown }).destroy === 'function') {
        try {
          (sock as { destroy: () => void }).destroy();
        } catch {
          /* already closed */
        }
      }
      try {
        client.destroy();
      } catch {
        /* already closed */
      }
      const hostVerifyErr = getHostVerifyError?.();
      if (hostVerifyErr) {
        reject(new Error(hostVerifyErr));
        return;
      }
      const cause = error instanceof Error ? error : new Error(String(error));
      reject(isReadyTimeout(cause) ? new Error(readyTimeoutMessage(config.readyTimeout, handshakeComplete)) : cause);
    };

    const onPreReadyClose = (): void => {
      fail(new Error('SSH connection closed before ready'));
    };

    client.once('handshake', () => {
      handshakeComplete = true;
    });
    client.once('ready', () => {
      if (settled) return;
      settled = true;
      client.removeListener?.('close', onPreReadyClose);
      resolve(client);
    });
    client.once('close', onPreReadyClose);
    client.on('keyboard-interactive', (name, instructions, instructionsLang, prompts, finish) => {
      if (onKeyboardInteractive !== undefined) {
        onKeyboardInteractive(
          name,
          instructions,
          instructionsLang,
          prompts.map((p) => ({ prompt: p.prompt, echo: Boolean(p.echo) })),
          finish,
        );
        return;
      }
      if (prompts.length === 0) {
        finish([]);
        return;
      }
      if (config.password !== undefined && prompts.length > 0 && prompts.every((p) => /password/i.test(p.prompt))) {
        finish(prompts.map(() => config.password as string));
        return;
      }
      fail(
        new Error(
          'Authentication failed (keyboard-interactive): ' +
            (prompts.map((p) => p.prompt.trim()).join(', ') || 'unsupported interactive challenge'),
        ),
      );
    });
    client.on('error', fail);
    try {
      client.connect(config);
    } catch (error) {
      fail(error);
    }
  });
}

function appendDecodedOutput(
  target: { text: string; truncated: boolean; bytes?: number },
  decoded: string,
  maxBytes: number,
): void {
  if (target.truncated || decoded === '') return;
  const usedBytes = target.bytes ?? Buffer.byteLength(target.text, 'utf8');
  const decodedBytes = Buffer.byteLength(decoded, 'utf8');
  if (usedBytes + decodedBytes > maxBytes) {
    const cut = truncateUtf8(decoded, maxBytes - usedBytes).text;
    target.text += cut + '…[output truncated]';
    target.bytes = maxBytes;
    target.truncated = true;
    return;
  }
  target.text += decoded;
  target.bytes = usedBytes + decodedBytes;
}

export function appendOutput(
  target: { text: string; truncated: boolean; bytes?: number },
  chunk: Buffer,
  maxBytes: number,
  decoder?: StringDecoder,
): void {
  if (target.truncated) return;
  const decoded = decoder !== undefined ? decoder.write(chunk) : chunk.toString('utf8');
  appendDecodedOutput(target, decoded, maxBytes);
}

function proxyTargetOf(entry: SshHostEntry): ProxyTarget {
  return { host: entry.host, port: entry.port, user: entry.user, alias: entry.alias };
}

export function parseJumpSpec(spec: string): { host: string; port?: number; user?: string } | undefined {
  const trimmed = spec.trim();
  if (trimmed === '') return undefined;
  const at = trimmed.lastIndexOf('@');
  const user = at >= 0 ? trimmed.slice(0, at) : undefined;
  const rest = at >= 0 ? trimmed.slice(at + 1) : trimmed;
  if (rest === '') return undefined;
  let host = rest;
  let portText: string | undefined;
  if (rest.startsWith('[')) {
    const end = rest.indexOf(']');
    if (end < 0) return undefined;
    host = rest.slice(1, end);
    const tail = rest.slice(end + 1);
    if (tail.startsWith(':')) portText = tail.slice(1);
    else if (tail !== '') return undefined;
  } else {
    const colon = rest.indexOf(':');
    if (colon >= 0) {
      host = rest.slice(0, colon);
      portText = rest.slice(colon + 1);
    }
  }
  if (!isSafeHostname(host)) return undefined;
  if (user !== undefined && user !== '' && !isSafeUsername(user)) return undefined;
  let port: number | undefined;
  if (portText !== undefined) {
    port = Number(portText);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return undefined;
  }
  return {
    host,
    ...(port !== undefined ? { port } : {}),
    ...(user !== undefined && user !== '' ? { user } : {}),
  };
}

export function resolveHop(engine: PoolEngine, entry: SshHostEntry, spec: string): SshHostEntry {
  const configured = engine.store.find(spec);
  if (configured !== undefined) return configured;
  const parsed = parseJumpSpec(spec);
  if (parsed === undefined) {
    throw new Error(`proxyJump '${spec}' is neither a configured alias nor a [user@]host[:port] address`);
  }
  if (entry.auth.kind === 'password') {
    throw new Error(
      `proxyJump hop '${spec}' is not configured as a host alias and will not inherit password credentials from '${entry.alias}'. Add '${spec}' as a configured host with its own credentials first.`,
    );
  }
  const now = Date.now();
  return {
    alias: spec,
    host: parsed.host,
    port: parsed.port ?? 22,
    user: parsed.user ?? process.env['USER'] ?? process.env['USERNAME'] ?? entry.user,
    auth: entry.auth,
    hostKeyPolicy: normalizeHostKeyPolicy(entry.hostKeyPolicy),
    proxyJump: [],
    tags: [],
    createdAt: now,
    updatedAt: now,
  };
}

const MAX_JUMP_HOPS = 16;

/**
 * Flatten transitive configured hop `proxyJump` chains (depth-first, outermost jump first)
 * while detecting cycles and bounding total hop depth.
 */
export function resolveJumpChain(
  engine: PoolEngine,
  entry: SshHostEntry,
): Array<{ spec: string; hop: SshHostEntry }> {
  const flat: Array<{ spec: string; hop: SshHostEntry }> = [];
  const visiting = new Set<string>([entry.alias]);

  const expand = (owner: SshHostEntry, specs: readonly string[]): void => {
    for (const spec of specs) {
      const configured = engine.store.find(spec);
      if (configured !== undefined) {
        if (visiting.has(configured.alias)) {
          throw new Error(`proxyJump cycle detected involving '${configured.alias}'`);
        }
        if (configured.proxyJump.length > 0 && configured.proxyCommand !== undefined) {
          throw new Error(
            `entry '${configured.alias}' declares both proxyCommand and proxyJump — pick one transport per host`,
          );
        }
        visiting.add(configured.alias);
        if (configured.proxyJump.length > 0) {
          expand(configured, configured.proxyJump);
        }
        visiting.delete(configured.alias);
        if (flat.length >= MAX_JUMP_HOPS) {
          throw new Error(`proxyJump chain exceeds maximum depth of ${MAX_JUMP_HOPS} hops`);
        }
        flat.push({ spec, hop: configured });
      } else {
        if (flat.length >= MAX_JUMP_HOPS) {
          throw new Error(`proxyJump chain exceeds maximum depth of ${MAX_JUMP_HOPS} hops`);
        }
        flat.push({ spec, hop: resolveHop(engine, owner, spec) });
      }
    }
  };

  expand(entry, entry.proxyJump);
  return flat;
}

export async function connectChain(
  engine: PoolEngine,
  entry: SshHostEntry,
  onKeyboardInteractive?: KeyboardInteractiveHandler,
): Promise<{
  client: Client;
  hops: Client[];
  transports: Duplex[];
  hostKey?: { fingerprint: string; keyType: string };
}> {
  const hops: Client[] = [];
  if (entry.proxyJump.length > 0 && entry.proxyCommand !== undefined) {
    throw new Error(`entry '${entry.alias}' declares both proxyCommand and proxyJump — pick one transport per host`);
  }
  const flatChain = entry.proxyJump.length > 0 ? resolveJumpChain(engine, entry) : [];

  const transports: Duplex[] = [];
  const startTransport = (owner: SshHostEntry): ConnectConfig['sock'] => {
    const { stream } = startProxyCommand(owner.proxyCommand as string, proxyTargetOf(owner));
    transports.push(stream);
    return stream;
  };

  let sock: ConnectConfig['sock'] = entry.proxyCommand !== undefined ? startTransport(entry) : undefined;
  try {
    for (let index = 0; index < flatChain.length; index += 1) {
      const { spec, hop } = flatChain[index]!;
      if (index > 0 && hop.proxyCommand !== undefined) {
        throw new Error(`proxyJump hop '${spec}' declares a proxyCommand, which is only supported on the first hop`);
      }
      const hopSock = index === 0 && hop.proxyCommand !== undefined ? startTransport(hop) : sock;
      let hopClient: Client;
      let hopVerifyError: string | undefined;
      try {
        hopClient = await connectClient(
          buildConnectConfig(hop, hopSock, engine.opts, {
            store: engine.store,
            knownHosts: engine.knownHosts,
            onHostVerifyError: (msg) => {
              hopVerifyError = msg;
            },
          }),
          onKeyboardInteractive,
          () => hopVerifyError,
        );
      } catch (error) {
        throw new Error(
          `proxyJump hop '${spec}' (${hop.user}@${hop.host}:${hop.port}): ` +
            (error instanceof Error ? error.message : String(error)),
          { cause: error },
        );
      }
      hops.push(hopClient);
      const next = index + 1 < flatChain.length ? flatChain[index + 1]!.hop : undefined;
      const nextHost = next !== undefined ? next.host : entry.host;
      const nextPort = next !== undefined ? next.port : entry.port;
      sock = await new Promise<ConnectConfig['sock']>((resolve, reject) => {
        let settled = false;
        const onHopClose = (): void => {
          finishFail(new Error(`proxyJump hop '${spec}' closed while forwarding to ${nextHost}:${nextPort}`));
        };
        const onHopError = (err: Error): void => {
          finishFail(
            new Error(
              `proxyJump hop '${spec}' errored while forwarding to ${nextHost}:${nextPort}: ${err.message}`,
            ),
          );
        };
        const cleanup = (): void => {
          clearTimeout(timer);
          hopClient.removeListener?.('close', onHopClose);
          hopClient.removeListener?.('error', onHopError);
        };
        const finishFail = (err: Error): void => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(err);
        };
        const timer = setTimeout(() => {
          finishFail(
            new Error(
              `proxyJump hop '${spec}' timed out forwarding to ${nextHost}:${nextPort} after ${engine.opts.connectTimeoutMs} ms`,
            ),
          );
        }, engine.opts.connectTimeoutMs);
        timer.unref?.();
        hopClient.once('close', onHopClose);
        hopClient.once('error', onHopError);

        hopClient.forwardOut('127.0.0.1', 0, nextHost, nextPort, (error, stream) => {
          if (settled) {
            if (stream) {
              try {
                stream.destroy();
              } catch {
                /* closed */
              }
            }
            return;
          }
          if (error !== undefined) {
            finishFail(new Error(`proxyJump hop '${spec}' could not forward to ${nextHost}:${nextPort}: ${error.message}`));
          } else {
            settled = true;
            cleanup();
            resolve(stream);
          }
        });
      });
    }
  } catch (error) {
    for (const c of hops) c.end();
    for (const s of transports) {
      try {
        s.destroy();
      } catch {
        /* closed */
      }
    }
    throw error;
  }

  let target: Client | undefined;
  let targetVerifyError: string | undefined;
  let targetHostKey: { fingerprint: string; keyType: string } | undefined;
  try {
    target = await connectClient(
      buildConnectConfig(entry, sock, engine.opts, {
        store: engine.store,
        knownHosts: engine.knownHosts,
        onHostVerifyError: (msg) => {
          targetVerifyError = msg;
        },
        onHostVerified: (info) => {
          targetHostKey = info;
        },
      }),
      onKeyboardInteractive,
      () => targetVerifyError,
    );
    return { client: target, hops, transports, ...(targetHostKey ? { hostKey: targetHostKey } : {}) };
  } catch (error) {
    for (const c of hops) c.end();
    for (const s of transports) {
      try {
        s.destroy();
      } catch {
        /* closed */
      }
    }
    if (target !== undefined) {
      try {
        target.destroy();
      } catch {
        /* closed */
      }
    }
    throw error;
  }
}

interface PoolLifecycle {
  disposed: boolean;
  generations: Map<string, number>;
}

const poolLifecycles = new WeakMap<PoolEngine, PoolLifecycle>();

function lifecycleOf(engine: PoolEngine): PoolLifecycle {
  let state = poolLifecycles.get(engine);
  if (state === undefined) {
    state = { disposed: false, generations: new Map() };
    poolLifecycles.set(engine, state);
  }
  return state;
}

export function invalidateAlias(engine: PoolEngine, alias: string): void {
  const state = lifecycleOf(engine);
  state.generations.set(alias, (state.generations.get(alias) ?? 0) + 1);
  engine.acquireQueue.delete(alias);
}

export function markPoolDisposed(engine: PoolEngine): void {
  const state = lifecycleOf(engine);
  state.disposed = true;
  engine.acquireQueue.clear();
}

export async function acquire(engine: PoolEngine, alias: string): Promise<PoolRecord> {
  const state = lifecycleOf(engine);
  if (state.disposed) throw new Error('ssh engine has been disposed');
  const pending = engine.acquireQueue.get(alias);
  if (pending !== undefined) return pending;
  const task = doAcquire(engine, alias);
  engine.acquireQueue.set(alias, task);
  try {
    return await task;
  } finally {
    if (engine.acquireQueue.get(alias) === task) engine.acquireQueue.delete(alias);
  }
}

async function doAcquire(engine: PoolEngine, alias: string): Promise<PoolRecord> {
  const state = lifecycleOf(engine);
  if (state.disposed) throw new Error('ssh engine has been disposed');
  const gen = state.generations.get(alias) ?? 0;
  const entry = engine.store.find(alias);
  if (entry === undefined) throw new Error(`alias '${alias}' not found — add it first`);
  const { client, hops, transports, hostKey } = await connectChain(engine, entry);
  const record: PoolRecord = {
    client,
    hops,
    transports,
    idleAt: Date.now(),
    pinned: false,
    broken: false,
    inFlight: 0,
    ...(hostKey ? { hostKey } : {}),
  };
  if (state.disposed || (state.generations.get(alias) ?? 0) !== gen) {
    endRecordChain(record);
    throw new Error(
      state.disposed
        ? `ssh engine disposed while connecting '${alias}'`
        : `host '${alias}' configuration changed while connecting`,
    );
  }
  const markBroken = (): void => {
    record.broken = true;
  };
  const onTargetClosed = (): void => {
    record.broken = true;
    for (const hop of record.hops) {
      try {
        hop.end();
      } catch {
        /* closed */
      }
    }
    for (const transport of record.transports) {
      try {
        transport.destroy();
      } catch {
        /* closed */
      }
    }
  };
  client.on('error', markBroken);
  client.on('close', onTargetClosed);
  for (const hop of hops) {
    hop.on('error', markBroken);
    hop.on('close', markBroken);
  }
  engine.pool.set(alias, record);
  return record;
}

export function disposeRecord(engine: PoolEngine, alias: string, record?: PoolRecord): void {
  const current = engine.pool.get(alias);
  if (record !== undefined && current !== record) return;
  if (current === undefined) return;
  engine.pool.delete(alias);
  endRecordChain(current);
}

export function endRecordChain(record: PoolRecord): void {
  try {
    record.client.end();
  } catch {
    /* closed */
  }
  for (const hop of record.hops) {
    try {
      hop.end();
    } catch {
      /* closed */
    }
  }
  for (const transport of record.transports) {
    try {
      transport.destroy();
    } catch {
      /* closed */
    }
  }
}

export function sweepPool(engine: PoolEngine): void {
  const cutoff = Date.now() - engine.opts.idleTimeoutMs;
  for (const [alias, record] of engine.pool) {
    if (!record.pinned && record.inFlight === 0 && record.idleAt < cutoff) {
      disposeRecord(engine, alias, record);
    }
  }
}

function isAborted(signal?: AbortSignal): boolean {
  return signal?.aborted === true;
}

function waitWithSignal<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (signal === undefined) return promise;
  if (signal.aborted) {
    promise.catch(() => undefined);
    return Promise.reject(new Error('command cancelled by the caller'));
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => {
      promise.catch(() => undefined);
      reject(new Error('command cancelled by the caller'));
    };
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (error) => {
        signal.removeEventListener('abort', onAbort);
        reject(error);
      },
    );
  });
}

export async function withClient<T>(
  engine: PoolEngine,
  alias: string,
  fn: (client: Client, markStarted: () => void) => Promise<T>,
  attempts = 2,
  signal?: AbortSignal,
): Promise<T> {
  let lastError: unknown;
  const maxAttempts = Math.max(1, attempts);
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    if (isAborted(signal)) throw new Error('command cancelled by the caller');
    let record = engine.pool.get(alias);
    let wasReused = true;
    if (record === undefined || record.broken) {
      if (record !== undefined) disposeRecord(engine, alias, record);
      record = await waitWithSignal(acquire(engine, alias), signal);
      wasReused = false;
    }
    record.idleAt = Date.now();
    record.inFlight += 1;
    let started = false;
    const markStarted = (): void => {
      started = true;
    };
    try {
      const result = await fn(record.client, markStarted);
      record.idleAt = Date.now();
      return result;
    } catch (error) {
      lastError = error;
      if (isAborted(signal)) throw error;
      if (record.broken) {
        disposeRecord(engine, alias, record);
      }
      // Only retry once when a stale reused connection failed BEFORE opening the remote channel.
      // Never auto-retry commands/transfers that are already in-flight (prevents non-idempotent re-runs),
      // and never dispose a healthy pooled record that has pinned tunnels or other concurrent ops in-flight.
      if (started || !wasReused || attempt >= maxAttempts) {
        throw error;
      }
      if (!record.broken && (record.pinned || record.inFlight > 1)) {
        throw error;
      }
      disposeRecord(engine, alias, record);
    } finally {
      record.inFlight -= 1;
    }
  }
  throw lastError instanceof Error ? lastError : new Error(String(lastError));
}

export async function execCommand(
  engine: PoolEngine,
  alias: string,
  command: string,
  timeoutMs?: number,
  signal?: AbortSignal,
): Promise<ExecResult> {
  const started = Date.now();
  if (isAborted(signal)) {
    return {
      success: false,
      exitCode: null,
      timedOut: false,
      stdout: '',
      stderr: '',
      durationMs: Date.now() - started,
      error: 'command cancelled by the caller',
    };
  }
  const budget = timeoutMs !== undefined && timeoutMs > 0 ? timeoutMs : engine.opts.defaultExecTimeoutMs;
  try {
    return await withClient(
      engine,
      alias,
      async (client, markStarted) => {
        return await new Promise<ExecResult>((resolve, reject) => {
          let aborted = signal !== undefined && signal.aborted;
          let settled = false;
          let timedOut = false;
          const stdout = { text: '', truncated: false, bytes: 0 };
          const stderr = { text: '', truncated: false, bytes: 0 };
          const stdoutDecoder = new StringDecoder('utf8');
          const stderrDecoder = new StringDecoder('utf8');

          const flushDecoders = (): void => {
            const outTail = stdoutDecoder.end();
            if (outTail !== '') appendDecodedOutput(stdout, outTail, engine.opts.maxOutputBytes);
            const errTail = stderrDecoder.end();
            if (errTail !== '') appendDecodedOutput(stderr, errTail, engine.opts.maxOutputBytes);
          };

          let timer: ReturnType<typeof setTimeout> | undefined;
          let kill = (): void => {};

          const cancelledResult = (): ExecResult => ({
            success: false,
            exitCode: null,
            timedOut: false,
            stdout: stdout.text,
            stderr: stderr.text,
            durationMs: Date.now() - started,
            error: 'command cancelled by the caller',
          });

          const settleCancelled = (): void => {
            if (settled) return;
            settled = true;
            if (timer !== undefined) clearTimeout(timer);
            signal?.removeEventListener('abort', onAbort);
            flushDecoders();
            resolve(cancelledResult());
          };

          const finishTimeout = (): void => {
            if (settled) return;
            settled = true;
            if (timer !== undefined) clearTimeout(timer);
            signal?.removeEventListener('abort', onAbort);
            flushDecoders();
            resolve({
              success: false,
              exitCode: null,
              timedOut: true,
              stdout: stdout.text,
              stderr: stderr.text,
              durationMs: Date.now() - started,
              error: `command timed out after ${budget} ms`,
            });
          };

          const onAbort = (): void => {
            aborted = true;
            kill();
            settleCancelled();
          };

          if (aborted) {
            settleCancelled();
            return;
          }
          if (signal !== undefined) signal.addEventListener('abort', onAbort, { once: true });

          // Start timeout BEFORE client.exec so stalled channel-open requests also respect the timeout budget
          timer = setTimeout(() => {
            timedOut = true;
            kill();
            finishTimeout();
          }, budget);
          timer.unref?.();

          client.exec(command, (error, stream) => {
            if (error !== undefined) {
              if (timer !== undefined) clearTimeout(timer);
              signal?.removeEventListener('abort', onAbort);
              if (settled) return;
              if (aborted) {
                settleCancelled();
                return;
              }
              settled = true;
              reject(error);
              return;
            }
            // Remote exec channel is now open and running; do not allow auto-rerun on mid-flight disconnect
            markStarted();
            kill = (): void => {
              try {
                stream.signal('KILL');
              } catch {
                /* gone */
              }
              try {
                stream.close();
              } catch {
                /* gone */
              }
            };
            if (settled || aborted || timedOut) {
              kill();
              if (!settled && aborted) settleCancelled();
              return;
            }

            stream.on('data', (chunk: Buffer) => appendOutput(stdout, chunk, engine.opts.maxOutputBytes, stdoutDecoder));
            stream.stderr.on('data', (chunk: Buffer) =>
              appendOutput(stderr, chunk, engine.opts.maxOutputBytes, stderrDecoder),
            );
            stream.on('close', (code: number | null | undefined, signalName?: string) => {
              if (settled) return;
              settled = true;
              if (timer !== undefined) clearTimeout(timer);
              signal?.removeEventListener('abort', onAbort);
              flushDecoders();
              if (aborted) {
                resolve(cancelledResult());
                return;
              }
              const normalizedSignal =
                typeof signalName === 'string' && signalName.trim() !== '' ? signalName.trim() : undefined;
              if (typeof code !== 'number' && normalizedSignal === undefined && !timedOut) {
                reject(new Error('ssh: connection lost mid-flight (channel closed without an exit status)'));
                return;
              }
              resolve({
                success: code === 0 && normalizedSignal === undefined,
                exitCode: typeof code === 'number' ? code : null,
                timedOut,
                stdout: stdout.text,
                stderr: stderr.text,
                durationMs: Date.now() - started,
                ...(normalizedSignal !== undefined
                  ? { error: `remote process terminated by signal ${normalizedSignal}` }
                  : {}),
              });
            });
            stream.on('error', (streamError: Error) => {
              if (settled) return;
              settled = true;
              if (timer !== undefined) clearTimeout(timer);
              signal?.removeEventListener('abort', onAbort);
              flushDecoders();
              if (aborted) {
                resolve(cancelledResult());
                return;
              }
              reject(streamError);
            });
          });
        });
      },
      2,
      signal,
    );
  } catch (error) {
    if (isAborted(signal)) {
      return {
        success: false,
        exitCode: null,
        timedOut: false,
        stdout: '',
        stderr: '',
        durationMs: Date.now() - started,
        error: 'command cancelled by the caller',
      };
    }
    throw error;
  }
}
