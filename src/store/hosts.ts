/**
 * Persistent SSH Host & Managed Key Store (`hosts.json`, mode 0600).
 * Passwords, passphrases, and imported private-key bodies are AES-256-GCM encrypted
 * before reaching disk and never returned in public/panel summaries.
 */
import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import { homedir } from 'node:os';
import * as path from 'node:path';
import type {
  HostPayload,
  ImportConfigResult,
  ImportSkipBlock,
  SshAuthKind,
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

  constructor(dataDir: string, vault: SecretVault) {
    this.filePath = path.join(dataDir, 'hosts.json');
    this.vault = vault;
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

  isKeyReady(entry: SshHostEntry): boolean {
    if (entry.auth.kind === 'password') return Boolean(entry.auth.password);
    if (entry.auth.kind === 'agent') return true;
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
      ...(entry.description !== undefined ? { description: entry.description } : {}),
      ...(entry.environment !== undefined ? { environment: entry.environment } : {}),
      tags: [...entry.tags],
      ...(entry.location !== undefined ? { location: entry.location } : {}),
      createdAt: entry.createdAt,
      updatedAt: entry.updatedAt,
    };
  }

  panelSummarize(entry: SshHostEntry): SshPanelHostSummary {
    return {
      ...this.summarize(entry),
      ...(entry.auth.keyPath !== undefined ? { keyPath: entry.auth.keyPath } : {}),
      ...(entry.auth.managedKeyId !== undefined ? { managedKeyId: entry.auth.managedKeyId } : {}),
      ...(entry.auth.agentPath !== undefined ? { agentPath: entry.auth.agentPath } : {}),
      ...(entry.proxyCommand !== undefined ? { proxyCommand: entry.proxyCommand } : {}),
      hasPassword: Boolean(entry.auth.password),
      hasPassphrase: Boolean(entry.auth.passphrase),
      hasPrivateKey: Boolean(entry.auth.privateKey),
    };
  }

  private validateHostFields(alias: string, host: string, port: number, user: string, proxyJump: string[], proxyCommand?: string): void {
    if (!alias || !ALIAS_RE.test(alias)) {
      throw new Error(`Invalid alias '${alias}': use letters, digits, '.', '_', or '-'`);
    }
    if (!host || host.trim() === '' || /\s/.test(host)) {
      throw new Error('Host address is required and must not contain whitespace');
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('Port must be an integer between 1 and 65535');
    }
    if (!user || user.trim() === '' || /\s/.test(user)) {
      throw new Error('Username is required and must not contain whitespace');
    }
    if (proxyJump.length > 0 && proxyCommand !== undefined) {
      throw new Error('proxyJump and proxyCommand cannot be combined on the same host');
    }
    if (proxyJump.includes(alias)) {
      throw new Error(`proxyJump for '${alias}' cannot reference itself`);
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
    const managedKeyId =
      payloadAuth && 'managedKeyId' in payloadAuth
        ? payloadAuth.managedKeyId?.trim() || undefined
        : existing?.kind === 'key'
          ? existing.managedKeyId
          : undefined;

    if (managedKeyId) {
      const managed = this.keys.get(managedKeyId);
      if (!managed) throw new Error(`Managed key '${managedKeyId}' not found`);
      const out: SshHostEntry['auth'] = {
        kind: 'key',
        managedKeyId: managed.id,
      };
      if (managed.source === 'inline') {
        out.privateKey = managed.privateKey;
      } else {
        out.keyPath = managed.path;
      }
      if (managed.passphrase) out.passphrase = managed.passphrase;
      return out;
    }

    const privateKey =
      payloadAuth?.privateKey !== undefined && payloadAuth.privateKey.trim() !== ''
        ? payloadAuth.privateKey
        : payloadAuth?.keyPath !== undefined && payloadAuth.keyPath.trim() !== ''
          ? undefined
          : existing?.kind === 'key'
            ? existing.privateKey
            : undefined;

    const keyPath =
      privateKey !== undefined
        ? undefined
        : payloadAuth?.keyPath !== undefined && payloadAuth.keyPath.trim() !== ''
          ? payloadAuth.keyPath.trim()
          : existing?.kind === 'key'
            ? existing.keyPath
            : '~/.ssh/id_ed25519';

    const passphrase =
      payloadAuth?.passphrase !== undefined
        ? payloadAuth.passphrase === ''
          ? undefined
          : payloadAuth.passphrase
        : existing?.kind === 'key'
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

    const connectionChanged =
      host !== existing.host ||
      port !== existing.port ||
      user !== existing.user ||
      JSON.stringify(auth) !== JSON.stringify(existing.auth) ||
      JSON.stringify(proxyJump) !== JSON.stringify(existing.proxyJump) ||
      proxyCommand !== existing.proxyCommand ||
      forwardAgent !== (existing.forwardAgent === true);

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
    return this.summarizeKey(updated, [...this.hosts.values()]);
  }

  deleteKey(id: string): boolean {
    this.ensureLoaded();
    if (!this.keys.has(id)) return false;
    this.keys.delete(id);
    this.save();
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

    for (const block of blocks) {
      const firstPattern = block.pattern.trim().split(/\s+/)[0] ?? '';
      if (!firstPattern || isWildcardPattern(firstPattern)) {
        skipped.push({ name: block.pattern, reason: 'wildcard' });
        continue;
      }
      if (!ALIAS_RE.test(firstPattern)) {
        skipped.push({ name: firstPattern, reason: 'invalid', detail: 'unsupported alias characters' });
        continue;
      }
      if (this.hosts.has(firstPattern)) {
        skipped.push({ name: firstPattern, reason: 'duplicate' });
        continue;
      }

      const hostName = block.props['hostname'] ?? firstPattern;
      const portRaw = block.props['port'];
      const port = portRaw ? Number(portRaw) : 22;
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        skipped.push({ name: firstPattern, reason: 'invalid', detail: `invalid port '${portRaw}'` });
        continue;
      }
      const user = block.props['user'] ?? process.env['USER'] ?? process.env['USERNAME'] ?? 'root';
      const identityFile = block.props['identityfile'];
      const identityAgent = normalizeAgentPath(block.props['identityagent']);
      const forwardAgent = parseForwardAgent(block.props['forwardagent']);
      const proxyJumpRaw = block.props['proxyjump'];
      const proxyJump =
        proxyJumpRaw && proxyJumpRaw.toLowerCase() !== 'none'
          ? proxyJumpRaw
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean)
          : [];
      const proxyCommand = normalizeProxyCommand(block.props['proxycommand']);

      if (proxyJump.length > 0 && proxyCommand !== undefined) {
        skipped.push({ name: firstPattern, reason: 'invalid', detail: 'both ProxyJump and ProxyCommand present' });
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
        createdAt: now,
        updatedAt: now,
      };
      this.hosts.set(firstPattern, entry);
      imported.push(this.panelSummarize(entry));
    }

    if (imported.length > 0) this.save();
    return { imported, skipped, configPath };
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

  importEncrypted(bundle: unknown, passphrase: string, overwrite = false): { importedHosts: number; importedKeys: number; skippedHosts: string[] } {
    this.ensureLoaded();
    const decoded = decryptExportBundle<{ hosts?: SshHostEntry[]; keys?: SshKeyEntry[] }>(bundle, passphrase);
    let importedKeys = 0;
    let importedHosts = 0;
    const skippedHosts: string[] = [];

    for (const k of decoded.keys ?? []) {
      if (!k?.id || !k?.name) continue;
      if (this.keys.has(k.id) && !overwrite) continue;
      this.keys.set(k.id, { ...k, updatedAt: Date.now() });
      importedKeys += 1;
    }

    for (const h of decoded.hosts ?? []) {
      if (!h?.alias || !h?.host || !h?.user) continue;
      if (this.hosts.has(h.alias) && !overwrite) {
        skippedHosts.push(h.alias);
        continue;
      }
      this.hosts.set(h.alias, { ...h, updatedAt: Date.now() });
      importedHosts += 1;
    }

    if (importedHosts > 0 || importedKeys > 0) this.save();
    return { importedHosts, importedKeys, skippedHosts };
  }
}
