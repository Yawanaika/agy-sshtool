/**
 * Persistent SSH Host & Managed Key Store (`hosts.json`, mode 0600).
 * Passwords, passphrases, and imported private-key bodies are AES-256-GCM encrypted
 * before reaching disk and never returned in public/panel summaries.
 */
import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import { isIP } from 'node:net';
import { homedir } from 'node:os';
import * as path from 'node:path';
import type {
  HostKeyPolicy,
  HostPayload,
  ImportConfigResult,
  ImportSkipBlock,
  SshAuthKind,
  SshHostAuth,
  SshHostEntry,
  SshHostSummary,
  SshKeyEntry,
  SshKeyPayload,
  SshKeySummary,
  SshPanelHostSummary,
} from '../protocol.js';
import { readJson, writeJsonAtomic } from './io.js';
import { readSshConfigBlocks } from './ssh-config.js';
import {
  decryptExportBundle,
  encryptExportBundle,
  isSecretEnvelope,
  type EncryptedExportBundle,
  type SecretEnvelope,
  type SecretVault,
} from './vault.js';

const ALIAS_RE = /^[A-Za-z0-9._-]+$/;
const SAFE_HOSTNAME_RE = /^[A-Za-z0-9._-]+$/;
const SAFE_USERNAME_RE = /^[A-Za-z0-9._@-]+$/;
const SAFE_KEY_ID_RE = /^[A-Za-z0-9._-]+$/;

export function isSafeAlias(alias: string): boolean {
  if (!alias || alias.length > 128) return false;
  if (alias.startsWith('-')) return false;
  return ALIAS_RE.test(alias);
}

export function isSafeHostname(host: string): boolean {
  if (!host || host.length > 253) return false;
  if (isIP(host) !== 0) return true;
  if (host.startsWith('-') || host.includes('..')) return false;
  return SAFE_HOSTNAME_RE.test(host);
}

export function isSafeUsername(user: string): boolean {
  if (!user || user.length > 128) return false;
  if (user.startsWith('-')) return false;
  return SAFE_USERNAME_RE.test(user);
}

export function normalizeHostKeyPolicy(policy?: unknown): HostKeyPolicy {
  if (policy === 'strict' || policy === 'off' || policy === 'tofu') return policy;
  return 'tofu';
}

function isSafeProxyJumpToken(spec: string): boolean {
  if (!spec || spec.length > 320 || /[\s;&|`$<>\\'"\r\n\0]/.test(spec)) return false;
  if (isSafeAlias(spec)) return true;
  const at = spec.lastIndexOf('@');
  const user = at >= 0 ? spec.slice(0, at) : undefined;
  const rest = at >= 0 ? spec.slice(at + 1) : spec;
  if (user !== undefined && !isSafeUsername(user)) return false;
  let host = rest;
  let portText: string | undefined;
  if (rest.startsWith('[')) {
    const end = rest.indexOf(']');
    if (end < 0) return false;
    host = rest.slice(1, end);
    const tail = rest.slice(end + 1);
    if (tail.startsWith(':')) portText = tail.slice(1);
    else if (tail !== '') return false;
  } else {
    const colon = rest.indexOf(':');
    if (colon >= 0) {
      host = rest.slice(0, colon);
      portText = rest.slice(colon + 1);
    }
  }
  if (!isSafeHostname(host)) return false;
  if (portText !== undefined) {
    const p = Number(portText);
    if (!Number.isInteger(p) || p < 1 || p > 65535) return false;
  }
  return true;
}

interface PersistedHostAuth {
  kind: SshAuthKind;
  keyPath?: string;
  passphrase?: SecretEnvelope | string;
  password?: SecretEnvelope | string;
  privateKey?: SecretEnvelope | string;
  managedKeyId?: string;
  agentPath?: string;
}

interface PersistedHostEntry extends Omit<SshHostEntry, 'auth'> {
  auth: PersistedHostAuth;
}

interface PersistedKeyEntry extends Omit<SshKeyEntry, 'privateKey' | 'passphrase'> {
  privateKey?: SecretEnvelope | string;
  passphrase?: SecretEnvelope | string;
}

interface StoreFile {
  version: 1;
  hosts: PersistedHostEntry[];
  keys?: PersistedKeyEntry[];
}

export function expandHome(filePath: string): string {
  if (filePath === '~') return homedir();
  if (filePath.startsWith('~/') || filePath.startsWith('~\\')) {
    return path.join(homedir(), filePath.slice(2));
  }
  return filePath;
}

export function normalizeAgentPath(value?: string): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  if (trimmed === '' || trimmed.toLowerCase() === 'none') return undefined;
  return trimmed;
}

function normalizeProxyCommand(value?: string | null): string | undefined {
  if (value === null || value === undefined) return undefined;
  const trimmed = value.trim();
  if (trimmed === '' || trimmed.toLowerCase() === 'none') return undefined;
  return trimmed;
}

function normalizeTags(tags?: string[]): string[] {
  if (!Array.isArray(tags)) return [];
  const clean = tags
    .filter((t): t is string => typeof t === 'string')
    .map((t) => t.trim())
    .filter((t) => t !== '');
  return [...new Set(clean)];
}

function normalizeProxyJump(jumps?: string[]): string[] {
  if (!Array.isArray(jumps)) return [];
  return jumps
    .filter((j): j is string => typeof j === 'string')
    .map((j) => j.trim())
    .filter((j) => j !== '' && j.toLowerCase() !== 'none');
}

function parseForwardAgent(val?: string): boolean {
  if (!val) return false;
  const lower = val.trim().toLowerCase();
  return lower === 'yes' || lower === 'true' || lower === 'on';
}

function isWildcardPattern(pattern: string): boolean {
  return /[*?!]/.test(pattern);
}

function fileExistsSafe(filePath?: string): boolean {
  if (!filePath || filePath.trim() === '') return false;
  try {
    return fs.statSync(expandHome(filePath)).isFile();
  } catch {
    return false;
  }
}

export class HostStore {
  private readonly filePath: string;
  private readonly vault: SecretVault;
  private hosts = new Map<string, SshHostEntry>();
  private keys = new Map<string, SshKeyEntry>();
  private loaded = false;
  private onHostsAffected?: (aliases: string[]) => void;

  constructor(dataDir: string, vault: SecretVault) {
    this.filePath = path.join(dataDir, 'hosts.json');
    this.vault = vault;
  }

  get storeFilePath(): string {
    return this.filePath;
  }

  setOnHostsAffected(cb: ((aliases: string[]) => void) | undefined): void {
    this.onHostsAffected = cb;
  }

  private ensureLoaded(): void {
    if (this.loaded) return;
    this.reload();
  }

  reload(): void {
    const raw = readJson<StoreFile>(this.filePath, { version: 1, hosts: [], keys: [] });
    const nextHosts = new Map<string, SshHostEntry>();
    const nextKeys = new Map<string, SshKeyEntry>();
    let needsMigration = false;

    for (const k of raw.keys ?? []) {
      const entry: SshKeyEntry = {
        id: k.id,
        name: k.name,
        source: k.source === 'inline' ? 'inline' : 'path',
        ...(k.path !== undefined ? { path: k.path } : {}),
        ...(k.note !== undefined ? { note: k.note } : {}),
        createdAt: k.createdAt || Date.now(),
        updatedAt: k.updatedAt || Date.now(),
      };
      if (k.privateKey !== undefined) {
        if (isSecretEnvelope(k.privateKey)) {
          entry.privateKey = this.vault.decrypt(k.privateKey, `key:${k.id}:privateKey`);
        } else if (typeof k.privateKey === 'string') {
          entry.privateKey = k.privateKey;
          needsMigration = true;
        }
      }
      if (k.passphrase !== undefined) {
        if (isSecretEnvelope(k.passphrase)) {
          entry.passphrase = this.vault.decrypt(k.passphrase, `key:${k.id}:passphrase`);
        } else if (typeof k.passphrase === 'string') {
          entry.passphrase = k.passphrase;
          needsMigration = true;
        }
      }
      nextKeys.set(entry.id, entry);
    }

    for (const h of raw.hosts ?? []) {
      const auth: SshHostEntry['auth'] = {
        kind: h.auth?.kind ?? 'key',
        ...(h.auth?.keyPath !== undefined ? { keyPath: h.auth.keyPath } : {}),
        ...(h.auth?.managedKeyId !== undefined ? { managedKeyId: h.auth.managedKeyId } : {}),
        ...(h.auth?.agentPath !== undefined ? { agentPath: h.auth.agentPath } : {}),
      };
      if (h.auth?.password !== undefined) {
        if (isSecretEnvelope(h.auth.password)) {
          auth.password = this.vault.decrypt(h.auth.password, `host:${h.alias}:password`);
        } else if (typeof h.auth.password === 'string') {
          auth.password = h.auth.password;
          needsMigration = true;
        }
      }
      if (h.auth?.passphrase !== undefined) {
        if (isSecretEnvelope(h.auth.passphrase)) {
          auth.passphrase = this.vault.decrypt(h.auth.passphrase, `host:${h.alias}:passphrase`);
        } else if (typeof h.auth.passphrase === 'string') {
          auth.passphrase = h.auth.passphrase;
          needsMigration = true;
        }
      }
      if (h.auth?.privateKey !== undefined) {
        if (isSecretEnvelope(h.auth.privateKey)) {
          auth.privateKey = this.vault.decrypt(h.auth.privateKey, `host:${h.alias}:privateKey`);
        } else if (typeof h.auth.privateKey === 'string') {
          auth.privateKey = h.auth.privateKey;
          needsMigration = true;
        }
      }

      const entry: SshHostEntry = {
        alias: h.alias,
        host: h.host,
        port: Number.isInteger(h.port) ? h.port : 22,
        user: h.user,
        auth,
        proxyJump: Array.isArray(h.proxyJump) ? h.proxyJump : [],
        ...(h.proxyCommand !== undefined ? { proxyCommand: h.proxyCommand } : {}),
        ...(h.description !== undefined ? { description: h.description } : {}),
        ...(h.environment !== undefined ? { environment: h.environment } : {}),
        tags: Array.isArray(h.tags) ? h.tags : [],
        ...(h.location !== undefined ? { location: h.location } : {}),
        ...(h.forwardAgent === true ? { forwardAgent: true } : {}),
        ...(h.hostKeyPolicy ? { hostKeyPolicy: normalizeHostKeyPolicy(h.hostKeyPolicy) } : {}),
        createdAt: h.createdAt || Date.now(),
        updatedAt: h.updatedAt || Date.now(),
      };
      nextHosts.set(entry.alias, entry);
    }

    this.hosts = nextHosts;
    this.keys = nextKeys;
    this.loaded = true;
    if (needsMigration) this.save();
  }

  private save(): void {
    const persistedHosts: PersistedHostEntry[] = [...this.hosts.values()].map((h) => {
      const auth: PersistedHostAuth = {
        kind: h.auth.kind,
        ...(h.auth.keyPath !== undefined ? { keyPath: h.auth.keyPath } : {}),
        ...(h.auth.managedKeyId !== undefined ? { managedKeyId: h.auth.managedKeyId } : {}),
        ...(h.auth.agentPath !== undefined ? { agentPath: h.auth.agentPath } : {}),
      };
      if (h.auth.password !== undefined && h.auth.password !== '') {
        auth.password = this.vault.encrypt(h.auth.password, `host:${h.alias}:password`);
      }
      if (h.auth.passphrase !== undefined && h.auth.passphrase !== '') {
        auth.passphrase = this.vault.encrypt(h.auth.passphrase, `host:${h.alias}:passphrase`);
      }
      if (h.auth.privateKey !== undefined && h.auth.privateKey !== '') {
        auth.privateKey = this.vault.encrypt(h.auth.privateKey, `host:${h.alias}:privateKey`);
      }
      return { ...h, auth };
    });

    const persistedKeys: PersistedKeyEntry[] = [...this.keys.values()].map((k) => {
      const out: PersistedKeyEntry = {
        id: k.id,
        name: k.name,
        source: k.source,
        ...(k.path !== undefined ? { path: k.path } : {}),
        ...(k.note !== undefined ? { note: k.note } : {}),
        createdAt: k.createdAt,
        updatedAt: k.updatedAt,
      };
      if (k.privateKey !== undefined && k.privateKey !== '') {
        out.privateKey = this.vault.encrypt(k.privateKey, `key:${k.id}:privateKey`);
      }
      if (k.passphrase !== undefined && k.passphrase !== '') {
        out.passphrase = this.vault.encrypt(k.passphrase, `key:${k.id}:passphrase`);
      }
      return out;
    });

    const file: StoreFile = {
      version: 1,
      hosts: persistedHosts,
      ...(persistedKeys.length > 0 ? { keys: persistedKeys } : {}),
    };
    writeJsonAtomic(this.filePath, file);
  }

  list(query?: string): SshHostEntry[] {
    this.ensureLoaded();
    let entries = [...this.hosts.values()];
    if (query && query.trim() !== '') {
      const q = query.trim().toLowerCase();
      entries = entries.filter(
        (h) =>
          h.alias.toLowerCase().includes(q) ||
          h.host.toLowerCase().includes(q) ||
          h.user.toLowerCase().includes(q) ||
          (h.description?.toLowerCase().includes(q) ?? false) ||
          (h.environment?.toLowerCase().includes(q) ?? false) ||
          (h.location?.toLowerCase().includes(q) ?? false) ||
          h.tags.some((t) => t.toLowerCase().includes(q)),
      );
    }
    return entries.sort((a, b) => a.alias.localeCompare(b.alias));
  }

  find(alias: string): SshHostEntry | undefined {
    this.ensureLoaded();
    return this.hosts.get(alias);
  }

  /**
   * Transitively find all stored host aliases whose `proxyJump` chain depends on `alias`.
   */
  findDependentAliases(alias: string): string[] {
    this.ensureLoaded();
    const visited = new Set<string>([alias]);
    const queue: string[] = [alias];
    const dependents: string[] = [];
    while (queue.length > 0) {
      const target = queue.shift()!;
      for (const host of this.hosts.values()) {
        if (visited.has(host.alias)) continue;
        if (host.proxyJump.includes(target)) {
          visited.add(host.alias);
          dependents.push(host.alias);
          queue.push(host.alias);
        }
      }
    }
    return dependents;
  }

  private expandAffectedAliases(aliases: Iterable<string>): string[] {
    const out = new Set<string>();
    for (const alias of aliases) {
      out.add(alias);
      for (const dep of this.findDependentAliases(alias)) {
        out.add(dep);
      }
    }
    return [...out];
  }

  /**
   * Dynamically resolve effective authentication credentials for a host entry.
   * When `managedKeyId` is bound, always resolves live from the managed key store so
   * key rotations/passphrase changes take effect immediately without stale copies.
   */
  resolveEffectiveAuth(entry: SshHostEntry): SshHostAuth {
    this.ensureLoaded();
    if (entry.auth.kind === 'key' && entry.auth.managedKeyId) {
      const managed = this.keys.get(entry.auth.managedKeyId);
      if (!managed) {
        throw new Error(
          `Managed key '${entry.auth.managedKeyId}' referenced by host '${entry.alias}' was not found`,
        );
      }
      const out: SshHostAuth = {
        kind: 'key',
        managedKeyId: managed.id,
      };
      if (managed.source === 'inline') {
        out.privateKey = managed.privateKey;
      } else {
        out.keyPath = managed.path;
      }
      if (managed.passphrase !== undefined && managed.passphrase !== '') {
        out.passphrase = managed.passphrase;
      }
      return out;
    }
    return entry.auth;
  }

  isKeyReady(entry: SshHostEntry): boolean {
    if (entry.auth.kind === 'password') return Boolean(entry.auth.password);
    if (entry.auth.kind === 'agent') return true;
    if (entry.auth.managedKeyId) {
      const managed = this.keys.get(entry.auth.managedKeyId);
      if (!managed) return false;
      return managed.source === 'inline' ? Boolean(managed.privateKey?.trim()) : fileExistsSafe(managed.path);
    }
    if (entry.auth.privateKey && entry.auth.privateKey.trim() !== '') return true;
    return fileExistsSafe(entry.auth.keyPath);
  }

  summarize(entry: SshHostEntry): SshHostSummary {
    return {
      alias: entry.alias,
      host: entry.host,
      port: entry.port,
      user: entry.user,
      auth: entry.auth.kind,
      keyReady: this.isKeyReady(entry),
      proxyJump: [...entry.proxyJump],
      proxyCommandConfigured: entry.proxyCommand !== undefined,
      forwardAgent: entry.forwardAgent === true,
      hostKeyPolicy: normalizeHostKeyPolicy(entry.hostKeyPolicy),
      ...(entry.description !== undefined ? { description: entry.description } : {}),
      ...(entry.environment !== undefined ? { environment: entry.environment } : {}),
      tags: [...entry.tags],
      ...(entry.location !== undefined ? { location: entry.location } : {}),
      createdAt: entry.createdAt,
      updatedAt: entry.updatedAt,
    };
  }

  panelSummarize(entry: SshHostEntry): SshPanelHostSummary {
    const managed = entry.auth.kind === 'key' && entry.auth.managedKeyId ? this.keys.get(entry.auth.managedKeyId) : undefined;
    const effectiveKeyPath = managed ? (managed.source === 'path' ? managed.path : undefined) : entry.auth.keyPath;
    const hasPrivateKey = managed ? Boolean(managed.source === 'inline' && managed.privateKey) : Boolean(entry.auth.privateKey);
    const hasPassphrase = managed ? Boolean(managed.passphrase) : Boolean(entry.auth.passphrase);
    return {
      ...this.summarize(entry),
      ...(effectiveKeyPath !== undefined ? { keyPath: effectiveKeyPath } : {}),
      ...(entry.auth.managedKeyId !== undefined ? { managedKeyId: entry.auth.managedKeyId } : {}),
      ...(entry.auth.agentPath !== undefined ? { agentPath: entry.auth.agentPath } : {}),
      ...(entry.proxyCommand !== undefined ? { proxyCommand: entry.proxyCommand } : {}),
      hasPassword: Boolean(entry.auth.password),
      hasPassphrase,
      hasPrivateKey,
    };
  }

  private validateHostFields(
    alias: string,
    host: string,
    port: number,
    user: string,
    proxyJump: string[],
    proxyCommand?: string,
  ): void {
    if (!isSafeAlias(alias)) {
      throw new Error(
        `Invalid alias '${alias}': must not start with '-' and may only use letters, digits, '.', '_', or '-'`,
      );
    }
    if (!isSafeHostname(host)) {
      throw new Error(
        `Invalid host address '${host}': must be a valid hostname, IPv4, or IPv6 address without shell metacharacters or whitespace`,
      );
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('Port must be an integer between 1 and 65535');
    }
    if (!isSafeUsername(user)) {
      throw new Error(
        `Invalid username '${user}': must not start with '-' and may only use [a-zA-Z0-9._@-]`,
      );
    }
    if (proxyCommand !== undefined && /[\r\n\0]/.test(proxyCommand)) {
      throw new Error('proxyCommand must not contain newline or NUL control characters');
    }
    if (proxyJump.length > 0 && proxyCommand !== undefined) {
      throw new Error('proxyJump and proxyCommand cannot be combined on the same host');
    }
    if (proxyJump.includes(alias)) {
      throw new Error(`proxyJump for '${alias}' cannot reference itself`);
    }
    for (const hop of proxyJump) {
      if (!isSafeProxyJumpToken(hop)) {
        throw new Error(`Invalid proxyJump hop '${hop}': must be a valid alias or [user@]host[:port]`);
      }
    }
  }

  private resolveAuthPayload(
    payloadAuth: HostPayload['auth'],
    existing?: SshHostEntry['auth'],
  ): SshHostEntry['auth'] {
    const kind: SshAuthKind = payloadAuth?.kind ?? existing?.kind ?? 'key';
    if (kind === 'password') {
      const password =
        payloadAuth?.password !== undefined && payloadAuth.password !== ''
          ? payloadAuth.password
          : existing?.kind === 'password'
            ? existing.password
            : undefined;
      if (!password) throw new Error('Password is required for password authentication');
      return { kind: 'password', password };
    }
    if (kind === 'agent') {
      const agentPath =
        payloadAuth && 'agentPath' in payloadAuth
          ? normalizeAgentPath(payloadAuth.agentPath)
          : existing?.kind === 'agent'
            ? existing.agentPath
            : undefined;
      return { kind: 'agent', ...(agentPath !== undefined ? { agentPath } : {}) };
    }

    // kind === 'key'
    const hasManagedKeyField = Boolean(payloadAuth && 'managedKeyId' in payloadAuth);
    const managedKeyId = hasManagedKeyField
      ? typeof payloadAuth?.managedKeyId === 'string' && payloadAuth.managedKeyId.trim() !== ''
        ? payloadAuth.managedKeyId.trim()
        : undefined
      : existing?.kind === 'key'
        ? existing.managedKeyId
        : undefined;

    if (managedKeyId) {
      const managed = this.keys.get(managedKeyId);
      if (!managed) throw new Error(`Managed key '${managedKeyId}' not found`);
      // Store reference only; credentials resolve dynamically in resolveEffectiveAuth()
      return {
        kind: 'key',
        managedKeyId: managed.id,
      };
    }

    const wasManaged = Boolean(existing?.kind === 'key' && existing.managedKeyId);
    const existingInlineKey = !wasManaged && existing?.kind === 'key' ? existing.privateKey : undefined;
    const existingKeyPath = !wasManaged && existing?.kind === 'key' ? existing.keyPath : undefined;

    const explicitPrivateKey =
      typeof payloadAuth?.privateKey === 'string' && payloadAuth.privateKey.trim() !== ''
        ? payloadAuth.privateKey.trim()
        : undefined;
    const explicitKeyPath =
      typeof payloadAuth?.keyPath === 'string' && payloadAuth.keyPath.trim() !== ''
        ? payloadAuth.keyPath.trim()
        : undefined;

    const privateKey =
      payloadAuth?.privateKey === null
        ? undefined
        : explicitPrivateKey !== undefined
          ? explicitPrivateKey
          : explicitKeyPath !== undefined
            ? undefined
            : existingInlineKey;

    const keyPath =
      privateKey !== undefined
        ? undefined
        : explicitKeyPath !== undefined
          ? explicitKeyPath
          : existingKeyPath ?? (existing && !wasManaged ? undefined : '~/.ssh/id_ed25519');

    const passphrase =
      payloadAuth && 'passphrase' in payloadAuth
        ? payloadAuth.passphrase === null || payloadAuth.passphrase === ''
          ? undefined
          : payloadAuth.passphrase
        : !wasManaged && existing?.kind === 'key'
          ? existing.passphrase
          : undefined;

    return {
      kind: 'key',
      ...(keyPath !== undefined ? { keyPath } : {}),
      ...(privateKey !== undefined ? { privateKey } : {}),
      ...(passphrase !== undefined ? { passphrase } : {}),
    };
  }

  create(payload: HostPayload): SshHostEntry {
    this.ensureLoaded();
    const alias = (payload.alias ?? '').trim();
    if (this.hosts.has(alias)) {
      throw new Error(`Host alias '${alias}' already exists`);
    }
    const host = (payload.host ?? '').trim();
    const port = payload.port ?? 22;
    const user = (payload.user ?? '').trim();
    const proxyJump = normalizeProxyJump(payload.proxyJump);
    const proxyCommand = normalizeProxyCommand(payload.proxyCommand);
    this.validateHostFields(alias, host, port, user, proxyJump, proxyCommand);

    const auth = this.resolveAuthPayload(payload.auth);
    const hostKeyPolicy = normalizeHostKeyPolicy(payload.hostKeyPolicy);
    const now = Date.now();
    const entry: SshHostEntry = {
      alias,
      host,
      port,
      user,
      auth,
      proxyJump,
      ...(proxyCommand !== undefined ? { proxyCommand } : {}),
      ...(payload.description?.trim() ? { description: payload.description.trim() } : {}),
      ...(payload.environment?.trim() ? { environment: payload.environment.trim() } : {}),
      tags: normalizeTags(payload.tags),
      ...(payload.location?.trim() ? { location: payload.location.trim() } : {}),
      ...(payload.forwardAgent === true ? { forwardAgent: true } : {}),
      hostKeyPolicy,
      createdAt: now,
      updatedAt: now,
    };
    this.hosts.set(alias, entry);
    this.save();
    return entry;
  }

  update(alias: string, payload: HostPayload): { entry: SshHostEntry; connectionChanged: boolean } {
    this.ensureLoaded();
    const existing = this.hosts.get(alias);
    if (!existing) throw new Error(`Host alias '${alias}' not found`);

    const host = (payload.host ?? existing.host).trim();
    const port = payload.port ?? existing.port;
    const user = (payload.user ?? existing.user).trim();
    const proxyJump = payload.proxyJump !== undefined ? normalizeProxyJump(payload.proxyJump) : existing.proxyJump;
    const proxyCommand =
      'proxyCommand' in payload ? normalizeProxyCommand(payload.proxyCommand) : existing.proxyCommand;
    this.validateHostFields(alias, host, port, user, proxyJump, proxyCommand);

    const auth = payload.auth ? this.resolveAuthPayload(payload.auth, existing.auth) : existing.auth;
    const forwardAgent = payload.forwardAgent !== undefined ? payload.forwardAgent === true : existing.forwardAgent === true;
    const hostKeyPolicy =
      payload.hostKeyPolicy !== undefined
        ? normalizeHostKeyPolicy(payload.hostKeyPolicy)
        : normalizeHostKeyPolicy(existing.hostKeyPolicy);

    const connectionChanged =
      host !== existing.host ||
      port !== existing.port ||
      user !== existing.user ||
      JSON.stringify(auth) !== JSON.stringify(existing.auth) ||
      JSON.stringify(proxyJump) !== JSON.stringify(existing.proxyJump) ||
      proxyCommand !== existing.proxyCommand ||
      forwardAgent !== (existing.forwardAgent === true) ||
      hostKeyPolicy !== normalizeHostKeyPolicy(existing.hostKeyPolicy);

    const entry: SshHostEntry = {
      alias,
      host,
      port,
      user,
      auth,
      proxyJump,
      ...(proxyCommand !== undefined ? { proxyCommand } : {}),
      ...(payload.description !== undefined
        ? payload.description.trim()
          ? { description: payload.description.trim() }
          : {}
        : existing.description !== undefined
          ? { description: existing.description }
          : {}),
      ...(payload.environment !== undefined
        ? payload.environment.trim()
          ? { environment: payload.environment.trim() }
          : {}
        : existing.environment !== undefined
          ? { environment: existing.environment }
          : {}),
      tags: payload.tags !== undefined ? normalizeTags(payload.tags) : existing.tags,
      ...(payload.location !== undefined
        ? payload.location.trim()
          ? { location: payload.location.trim() }
          : {}
        : existing.location !== undefined
          ? { location: existing.location }
          : {}),
      ...(forwardAgent ? { forwardAgent: true } : {}),
      hostKeyPolicy,
      createdAt: existing.createdAt,
      updatedAt: Date.now(),
    };
    this.hosts.set(alias, entry);
    this.save();
    return { entry, connectionChanged };
  }

  delete(alias: string): boolean {
    this.ensureLoaded();
    if (!this.hosts.has(alias)) return false;
    this.hosts.delete(alias);
    this.save();
    return true;
  }

  // --- Managed Keys ---

  listKeys(): SshKeySummary[] {
    this.ensureLoaded();
    const hosts = [...this.hosts.values()];
    return [...this.keys.values()]
      .sort((a, b) => a.name.localeCompare(b.name))
      .map((k) => this.summarizeKey(k, hosts));
  }

  findKey(id: string): SshKeyEntry | undefined {
    this.ensureLoaded();
    return this.keys.get(id);
  }

  private summarizeKey(k: SshKeyEntry, hosts: SshHostEntry[]): SshKeySummary {
    const usedBy = hosts
      .filter((h) => {
        if (h.auth.kind !== 'key') return false;
        if (h.auth.managedKeyId === k.id) return true;
        if (k.source === 'path' && k.path && h.auth.keyPath && expandHome(h.auth.keyPath) === expandHome(k.path)) {
          return true;
        }
        return false;
      })
      .map((h) => h.alias);

    return {
      id: k.id,
      name: k.name,
      source: k.source,
      ...(k.path !== undefined ? { path: k.path } : {}),
      hasPrivateKey: Boolean(k.privateKey),
      hasPassphrase: Boolean(k.passphrase),
      ...(k.note !== undefined ? { note: k.note } : {}),
      exists: k.source === 'inline' ? Boolean(k.privateKey) : fileExistsSafe(k.path),
      usedBy,
      createdAt: k.createdAt,
      updatedAt: k.updatedAt,
    };
  }

  createKey(payload: SshKeyPayload): SshKeySummary {
    this.ensureLoaded();
    const name = (payload.name ?? '').trim();
    if (!name) throw new Error('Key name is required');
    const source = payload.source === 'inline' ? 'inline' : 'path';
    if (source === 'path') {
      const keyPath = (payload.path ?? '').trim();
      if (!keyPath) throw new Error('Key path is required for path-backed keys');
      const now = Date.now();
      const entry: SshKeyEntry = {
        id: 'key_' + randomBytes(6).toString('hex'),
        name,
        source: 'path',
        path: keyPath,
        ...(payload.passphrase ? { passphrase: payload.passphrase } : {}),
        ...(payload.note?.trim() ? { note: payload.note.trim() } : {}),
        createdAt: now,
        updatedAt: now,
      };
      this.keys.set(entry.id, entry);
      this.save();
      return this.summarizeKey(entry, [...this.hosts.values()]);
    }
    const privateKey = (payload.privateKey ?? '').trim();
    if (!privateKey) throw new Error('Private key body is required for inline keys');
    const now = Date.now();
    const entry: SshKeyEntry = {
      id: 'key_' + randomBytes(6).toString('hex'),
      name,
      source: 'inline',
      privateKey,
      ...(payload.passphrase ? { passphrase: payload.passphrase } : {}),
      ...(payload.note?.trim() ? { note: payload.note.trim() } : {}),
      createdAt: now,
      updatedAt: now,
    };
    this.keys.set(entry.id, entry);
    this.save();
    return this.summarizeKey(entry, [...this.hosts.values()]);
  }

  updateKey(id: string, payload: SshKeyPayload): SshKeySummary {
    this.ensureLoaded();
    const existing = this.keys.get(id);
    if (!existing) throw new Error(`Managed key '${id}' not found`);
    const name = payload.name !== undefined ? payload.name.trim() : existing.name;
    if (!name) throw new Error('Key name cannot be empty');
    const source = payload.source ?? existing.source;

    const updated: SshKeyEntry = {
      id,
      name,
      source,
      createdAt: existing.createdAt,
      updatedAt: Date.now(),
    };

    if (source === 'path') {
      const p = payload.path !== undefined ? payload.path.trim() : existing.path;
      if (!p) throw new Error('Key path is required for path-backed keys');
      updated.path = p;
    } else {
      const pk =
        payload.privateKey === null
          ? undefined
          : payload.privateKey !== undefined && payload.privateKey.trim() !== ''
            ? payload.privateKey.trim()
            : existing.privateKey;
      if (!pk) throw new Error('Private key body is required for inline keys');
      updated.privateKey = pk;
    }

    if (payload.passphrase === null || payload.passphrase === '') {
      // explicitly cleared
    } else if (payload.passphrase !== undefined) {
      updated.passphrase = payload.passphrase;
    } else if (existing.passphrase !== undefined) {
      updated.passphrase = existing.passphrase;
    }

    if (payload.note !== undefined) {
      if (payload.note.trim() !== '') updated.note = payload.note.trim();
    } else if (existing.note !== undefined) {
      updated.note = existing.note;
    }

    this.keys.set(id, updated);
    this.save();
    const summary = this.summarizeKey(updated, [...this.hosts.values()]);
    if (summary.usedBy.length > 0) {
      this.onHostsAffected?.(this.expandAffectedAliases(summary.usedBy));
    }
    return summary;
  }

  deleteKey(id: string, options?: { force?: boolean }): boolean {
    this.ensureLoaded();
    const existing = this.keys.get(id);
    if (!existing) return false;

    const allHosts = [...this.hosts.values()];
    const boundHosts = allHosts.filter((h) => h.auth.kind === 'key' && h.auth.managedKeyId === id);
    const affectedAliases = this.summarizeKey(existing, allHosts).usedBy;

    if (boundHosts.length > 0 && options?.force !== true) {
      throw new Error(
        `Managed key '${existing.name}' is still referenced by host(s): ${boundHosts.map((h) => h.alias).join(', ')}. Unbind them first or use force delete.`,
      );
    }

    if (boundHosts.length > 0) {
      for (const h of boundHosts) {
        const nextAuth: SshHostAuth = { kind: 'key', keyPath: '~/.ssh/id_ed25519' };
        this.hosts.set(h.alias, { ...h, auth: nextAuth, updatedAt: Date.now() });
      }
    }

    this.keys.delete(id);
    this.save();
    if (affectedAliases.length > 0) {
      this.onHostsAffected?.(this.expandAffectedAliases(affectedAliases));
    }
    return true;
  }

  // --- ~/.ssh/config Import ---

  importFromSshConfig(customPath?: string): ImportConfigResult {
    this.ensureLoaded();
    const configPath = customPath && customPath.trim() !== '' ? expandHome(customPath.trim()) : path.join(homedir(), '.ssh', 'config');
    if (!fs.existsSync(configPath)) {
      throw new Error(`SSH config file not found: ${configPath}`);
    }
    const { blocks, skipped: rawSkipped } = readSshConfigBlocks(configPath);
    const skipped: ImportSkipBlock[] = [...rawSkipped];
    const imported: SshPanelHostSummary[] = [];
    const proxyCommandAliases: string[] = [];
    const forwardAgentAliases: string[] = [];

    for (const block of blocks) {
      const firstPattern = block.pattern.trim().split(/\s+/)[0] ?? '';
      if (!firstPattern || isWildcardPattern(firstPattern)) {
        skipped.push({ name: block.pattern, reason: 'wildcard' });
        continue;
      }
      if (!isSafeAlias(firstPattern)) {
        skipped.push({ name: firstPattern, reason: 'invalid', detail: 'unsupported alias characters' });
        continue;
      }
      if (this.hosts.has(firstPattern)) {
        skipped.push({ name: firstPattern, reason: 'duplicate' });
        continue;
      }

      const rawHostName = (block.props['hostname'] ?? firstPattern).trim();
      const hostName = rawHostName.replace(/%[hn%]/g, (tok) => (tok === '%%' ? '%' : firstPattern));
      const portRaw = block.props['port'];
      const port = portRaw ? Number(portRaw) : 22;
      const user = (block.props['user'] ?? process.env['USER'] ?? process.env['USERNAME'] ?? 'root').trim();
      const identityFile = block.props['identityfile'];
      const identityAgent = normalizeAgentPath(block.props['identityagent']);
      const forwardAgent = parseForwardAgent(block.props['forwardagent']);
      const proxyJumpRaw = block.props['proxyjump'];
      let proxyJump =
        proxyJumpRaw && proxyJumpRaw.toLowerCase() !== 'none'
          ? proxyJumpRaw
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean)
          : [];
      let proxyCommand = normalizeProxyCommand(block.props['proxycommand']);
      // OpenSSH first-match-wins precedence between ProxyJump and ProxyCommand (including explicit 'none')
      const propKeys = Object.keys(block.props);
      const pjIdx = propKeys.indexOf('proxyjump');
      const pcIdx = propKeys.indexOf('proxycommand');
      if (pjIdx !== -1 && pcIdx !== -1) {
        if (pjIdx < pcIdx) {
          proxyCommand = undefined;
        } else {
          proxyJump = [];
        }
      }

      try {
        this.validateHostFields(firstPattern, hostName, port, user, proxyJump, proxyCommand);
      } catch (err) {
        skipped.push({
          name: firstPattern,
          reason: 'invalid',
          detail: err instanceof Error ? err.message : String(err),
        });
        continue;
      }

      let auth: SshHostEntry['auth'];
      if (identityFile) {
        auth = { kind: 'key', keyPath: identityFile };
      } else if (identityAgent) {
        auth = { kind: 'agent', agentPath: identityAgent };
      } else {
        auth = { kind: 'agent' };
      }

      const now = Date.now();
      const entry: SshHostEntry = {
        alias: firstPattern,
        host: hostName,
        port,
        user,
        auth,
        proxyJump,
        ...(proxyCommand !== undefined ? { proxyCommand } : {}),
        tags: ['imported'],
        ...(forwardAgent ? { forwardAgent: true } : {}),
        hostKeyPolicy: 'tofu',
        createdAt: now,
        updatedAt: now,
      };
      this.hosts.set(firstPattern, entry);
      if (proxyCommand !== undefined) proxyCommandAliases.push(firstPattern);
      if (forwardAgent) forwardAgentAliases.push(firstPattern);
      imported.push(this.panelSummarize(entry));
    }

    if (imported.length > 0) this.save();
    return {
      imported,
      skipped,
      configPath,
      securityWarnings: {
        proxyCommandAliases,
        forwardAgentAliases,
      },
    };
  }

  // --- Encrypted Backup Export / Import ---

  exportEncrypted(passphrase: string): EncryptedExportBundle {
    this.ensureLoaded();
    return encryptExportBundle(
      {
        hosts: [...this.hosts.values()],
        keys: [...this.keys.values()],
      },
      passphrase,
    );
  }

  importEncrypted(
    bundle: unknown,
    passphrase: string,
    overwrite = false,
  ): { importedHosts: number; importedKeys: number; skippedHosts: string[] } {
    this.ensureLoaded();
    const decoded = decryptExportBundle<unknown>(bundle, passphrase);
    if (typeof decoded !== 'object' || decoded === null) {
      throw new Error('Decrypted backup payload must be an object');
    }
    const obj = decoded as Record<string, unknown>;
    if (obj.keys !== undefined && !Array.isArray(obj.keys)) {
      throw new Error('Decrypted backup "keys" field must be an array');
    }
    if (obj.hosts !== undefined && !Array.isArray(obj.hosts)) {
      throw new Error('Decrypted backup "hosts" field must be an array');
    }

    const now = Date.now();
    const validatedKeys: SshKeyEntry[] = [];
    for (const rawKey of (obj.keys as unknown[] | undefined) ?? []) {
      if (typeof rawKey !== 'object' || rawKey === null) {
        throw new Error('Invalid managed key entry in backup bundle');
      }
      const k = rawKey as Record<string, unknown>;
      const id = typeof k.id === 'string' ? k.id.trim() : '';
      const name = typeof k.name === 'string' ? k.name.trim() : '';
      const source = k.source;
      if (!id || !SAFE_KEY_ID_RE.test(id)) {
        throw new Error(`Invalid managed key ID '${id}' in backup bundle`);
      }
      if (!name) {
        throw new Error(`Managed key '${id}' is missing a valid name`);
      }
      if (source !== 'path' && source !== 'inline') {
        throw new Error(`Managed key '${id}' has invalid source '${String(source)}'`);
      }
      if (source === 'path') {
        const keyPath = typeof k.path === 'string' ? k.path.trim() : '';
        if (!keyPath || keyPath.includes('\0')) {
          throw new Error(`Managed key '${id}' has invalid path`);
        }
        validatedKeys.push({
          id,
          name,
          source: 'path',
          path: keyPath,
          ...(typeof k.passphrase === 'string' && k.passphrase !== '' ? { passphrase: k.passphrase } : {}),
          ...(typeof k.note === 'string' && k.note.trim() !== '' ? { note: k.note.trim() } : {}),
          createdAt: typeof k.createdAt === 'number' && Number.isFinite(k.createdAt) ? k.createdAt : now,
          updatedAt: now,
        });
      } else {
        const privateKey = typeof k.privateKey === 'string' ? k.privateKey.trim() : '';
        if (!privateKey) {
          throw new Error(`Inline managed key '${id}' is missing privateKey content`);
        }
        validatedKeys.push({
          id,
          name,
          source: 'inline',
          privateKey,
          ...(typeof k.passphrase === 'string' && k.passphrase !== '' ? { passphrase: k.passphrase } : {}),
          ...(typeof k.note === 'string' && k.note.trim() !== '' ? { note: k.note.trim() } : {}),
          createdAt: typeof k.createdAt === 'number' && Number.isFinite(k.createdAt) ? k.createdAt : now,
          updatedAt: now,
        });
      }
    }

    const validatedHosts: SshHostEntry[] = [];
    for (const rawHost of (obj.hosts as unknown[] | undefined) ?? []) {
      if (typeof rawHost !== 'object' || rawHost === null) {
        throw new Error('Invalid host entry in backup bundle');
      }
      const h = rawHost as Record<string, unknown>;
      const alias = typeof h.alias === 'string' ? h.alias.trim() : '';
      const host = typeof h.host === 'string' ? h.host.trim() : '';
      const port = typeof h.port === 'number' ? h.port : 22;
      const user = typeof h.user === 'string' ? h.user.trim() : '';
      const proxyJump = normalizeProxyJump(h.proxyJump as string[] | undefined);
      const proxyCommand =
        typeof h.proxyCommand === 'string' ? normalizeProxyCommand(h.proxyCommand) : undefined;

      this.validateHostFields(alias, host, port, user, proxyJump, proxyCommand);

      if (typeof h.auth !== 'object' || h.auth === null) {
        throw new Error(`Host '${alias}' in backup bundle is missing auth configuration`);
      }
      const rawAuth = h.auth as Record<string, unknown>;
      const authKind = rawAuth.kind;
      if (authKind !== 'key' && authKind !== 'password' && authKind !== 'agent') {
        throw new Error(`Host '${alias}' in backup bundle has invalid auth.kind '${String(authKind)}'`);
      }
      let cleanAuth: SshHostAuth;
      if (authKind === 'password') {
        if (typeof rawAuth.password !== 'string' || rawAuth.password === '') {
          throw new Error(`Host '${alias}' with password auth is missing password`);
        }
        cleanAuth = { kind: 'password', password: rawAuth.password };
      } else if (authKind === 'agent') {
        const agentPath = typeof rawAuth.agentPath === 'string' ? normalizeAgentPath(rawAuth.agentPath) : undefined;
        cleanAuth = { kind: 'agent', ...(agentPath !== undefined ? { agentPath } : {}) };
      } else {
        const managedKeyId =
          typeof rawAuth.managedKeyId === 'string' && rawAuth.managedKeyId.trim() !== ''
            ? rawAuth.managedKeyId.trim()
            : undefined;
        const keyPath =
          typeof rawAuth.keyPath === 'string' && rawAuth.keyPath.trim() !== '' && !rawAuth.keyPath.includes('\0')
            ? rawAuth.keyPath.trim()
            : undefined;
        const privateKey =
          typeof rawAuth.privateKey === 'string' && rawAuth.privateKey.trim() !== ''
            ? rawAuth.privateKey.trim()
            : undefined;
        const passphrase =
          typeof rawAuth.passphrase === 'string' && rawAuth.passphrase !== '' ? rawAuth.passphrase : undefined;
        if (!managedKeyId && !keyPath && !privateKey) {
          throw new Error(`Host '${alias}' with key auth must specify managedKeyId, keyPath, or privateKey`);
        }
        cleanAuth = {
          kind: 'key',
          ...(managedKeyId !== undefined ? { managedKeyId } : {}),
          ...(keyPath !== undefined ? { keyPath } : {}),
          ...(privateKey !== undefined ? { privateKey } : {}),
          ...(passphrase !== undefined ? { passphrase } : {}),
        };
      }

      if (
        h.hostKeyPolicy !== undefined &&
        h.hostKeyPolicy !== 'tofu' &&
        h.hostKeyPolicy !== 'strict' &&
        h.hostKeyPolicy !== 'off'
      ) {
        throw new Error(`Host '${alias}' has invalid hostKeyPolicy '${String(h.hostKeyPolicy)}'`);
      }

      validatedHosts.push({
        alias,
        host,
        port,
        user,
        auth: cleanAuth,
        proxyJump,
        ...(proxyCommand !== undefined ? { proxyCommand } : {}),
        ...(typeof h.description === 'string' && h.description.trim() !== '' ? { description: h.description.trim() } : {}),
        ...(typeof h.environment === 'string' && h.environment.trim() !== '' ? { environment: h.environment.trim() } : {}),
        tags: normalizeTags(h.tags as string[] | undefined),
        ...(typeof h.location === 'string' && h.location.trim() !== '' ? { location: h.location.trim() } : {}),
        ...(h.forwardAgent === true ? { forwardAgent: true } : {}),
        hostKeyPolicy: normalizeHostKeyPolicy(h.hostKeyPolicy),
        createdAt: typeof h.createdAt === 'number' && Number.isFinite(h.createdAt) ? h.createdAt : now,
        updatedAt: now,
      });
    }

    let importedKeys = 0;
    let importedHosts = 0;
    const skippedHosts: string[] = [];
    const affectedSet = new Set<string>();
    const overwrittenKeyIds = new Set<string>();

    for (const k of validatedKeys) {
      if (this.keys.has(k.id) && !overwrite) continue;
      if (this.keys.has(k.id)) overwrittenKeyIds.add(k.id);
      this.keys.set(k.id, k);
      importedKeys += 1;
    }

    for (const h of validatedHosts) {
      if (this.hosts.has(h.alias) && !overwrite) {
        skippedHosts.push(h.alias);
        continue;
      }
      if (this.hosts.has(h.alias)) affectedSet.add(h.alias);
      this.hosts.set(h.alias, h);
      importedHosts += 1;
    }

    if (overwrittenKeyIds.size > 0) {
      for (const h of this.hosts.values()) {
        if (h.auth.kind !== 'key') continue;
        if (h.auth.managedKeyId && overwrittenKeyIds.has(h.auth.managedKeyId)) {
          affectedSet.add(h.alias);
          continue;
        }
        if (h.auth.keyPath) {
          const hostKeyPath = expandHome(h.auth.keyPath);
          for (const kid of overwrittenKeyIds) {
            const k = this.keys.get(kid);
            if (k?.source === 'path' && k.path && expandHome(k.path) === hostKeyPath) {
              affectedSet.add(h.alias);
              break;
            }
          }
        }
      }
    }

    if (importedHosts > 0 || importedKeys > 0) {
      this.save();
      if (affectedSet.size > 0) {
        this.onHostsAffected?.(this.expandAffectedAliases(affectedSet));
      }
    }
    return { importedHosts, importedKeys, skippedHosts };
  }
}
