/**
 * SSH Host Key Verification Store (`known-hosts.json`, mode 0600) + `~/.ssh/known_hosts` reader.
 *
 * Defends against Man-in-the-Middle (MITM) attacks on both direct connections and ProxyJump hops:
 * - `'tofu'` (default): trusts & persists a host's SHA-256 public-key fingerprint on first connect
 *   (unless `~/.ssh/known_hosts` already contains a conflicting key), and hard-blocks any subsequent
 *   fingerprint mismatch with an explicit MITM warning.
 * - `'strict'`: requires the key to be pre-trusted in `~/.ssh/known_hosts` or `known-hosts.json`.
 * - `'off'`: bypasses host key verification (explicit opt-in only).
 */
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import * as fs from 'node:fs';
import { homedir } from 'node:os';
import * as path from 'node:path';
import type { HostKeyPolicy, KnownHostRecord } from '../protocol.js';
import { readJson, writeJsonAtomic } from './io.js';

interface KnownHostsFile {
  version: 1;
  entries: Record<string, KnownHostRecord>;
}

interface ParsedSystemKnownHost {
  marker?: string;
  patterns: string[];
  keyType: string;
  keyBase64: string;
  fingerprint?: string;
}

interface CachedKnownHosts {
  mtimeMs: number;
  size: number;
  entries: ParsedSystemKnownHost[];
}

const SYSTEM_KNOWN_HOSTS_CACHE_LIMIT = 16;
const systemKnownHostsCache = new Map<string, CachedKnownHosts>();

export interface HostKeyVerifyResult {
  ok: boolean;
  status: 'skipped' | 'verified_system' | 'verified_local' | 'tofu_recorded' | 'mismatch' | 'unknown_strict' | 'revoked';
  fingerprint: string;
  keyType: string;
  error?: string;
}

function normalizeHostName(host: string): string {
  const trimmed = host.trim().toLowerCase();
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

export function canonicalHostPort(host: string, port: number): string {
  const cleanHost = normalizeHostName(host);
  return cleanHost.includes(':') ? `[${cleanHost}]:${port}` : `${cleanHost}:${port}`;
}

function legacyHostPort(host: string, port: number): string {
  return `${normalizeHostName(host)}:${port}`;
}

export function computeKeyFingerprint(keyBlob: Buffer): string {
  const b64 = createHash('sha256').update(keyBlob).digest('base64').replace(/=+$/, '');
  return `SHA256:${b64}`;
}

export function parseSshKeyType(keyBlob: Buffer): string {
  if (keyBlob.length < 4) return 'unknown';
  const len = keyBlob.readUInt32BE(0);
  if (len === 0 || len > 128 || 4 + len > keyBlob.length) return 'unknown';
  const type = keyBlob.subarray(4, 4 + len).toString('ascii');
  return /^[a-z0-9@._-]+$/i.test(type) ? type : 'unknown';
}

function wildcardToRegex(pattern: string): RegExp {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  return new RegExp('^' + escaped.replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i');
}

function matchesHashedHost(hashedPattern: string, candidate: string): boolean {
  // OpenSSH hashed hostname format: |1|<base64-salt>|<base64-hmac-sha1>
  const parts = hashedPattern.split('|');
  if (parts.length !== 4 || parts[0] !== '' || parts[1] !== '1') return false;
  try {
    const salt = Buffer.from(parts[2]!, 'base64');
    const expected = Buffer.from(parts[3]!, 'base64');
    if (salt.length === 0 || expected.length !== 20) return false;
    const actual = createHmac('sha1', salt).update(candidate, 'utf8').digest();
    return actual.length === expected.length && timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function hostMatchesPattern(pattern: string, candidates: string[]): boolean {
  if (pattern.startsWith('|1|')) {
    return candidates.some((c) => matchesHashedHost(pattern, c));
  }
  const re = wildcardToRegex(pattern);
  return candidates.some((c) => re.test(c));
}

function hostMatchesPatternList(patterns: string[], host: string, port: number): boolean {
  const lower = normalizeHostName(host);
  const candidates = port === 22 ? [lower, `[${lower}]:22`] : [`[${lower}]:${port}`];
  let matchedPositive = false;
  for (const raw of patterns) {
    if (!raw) continue;
    if (raw.startsWith('!')) {
      const inner = raw.slice(1);
      if (inner && hostMatchesPattern(inner, candidates)) return false;
    } else if (hostMatchesPattern(raw, candidates)) {
      matchedPositive = true;
    }
  }
  return matchedPositive;
}

function resolveEntryFingerprint(entry: ParsedSystemKnownHost): string | undefined {
  if (entry.fingerprint !== undefined) return entry.fingerprint;
  try {
    const blob = Buffer.from(entry.keyBase64, 'base64');
    if (blob.length < 16) return undefined;
    entry.fingerprint = computeKeyFingerprint(blob);
    return entry.fingerprint;
  } catch {
    return undefined;
  }
}

function parseSystemKnownHostsFile(filePath: string): ParsedSystemKnownHost[] {
  let stat: fs.Stats;
  try {
    stat = fs.statSync(filePath);
  } catch {
    systemKnownHostsCache.delete(filePath);
    return [];
  }
  if (!stat.isFile() || stat.size > 4 * 1024 * 1024) {
    systemKnownHostsCache.delete(filePath);
    return [];
  }
  const cached = systemKnownHostsCache.get(filePath);
  if (cached && cached.mtimeMs === stat.mtimeMs && cached.size === stat.size) {
    return cached.entries;
  }

  let raw: string;
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch {
    systemKnownHostsCache.delete(filePath);
    return [];
  }

  const out: ParsedSystemKnownHost[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const parts = trimmed.split(/\s+/);
    let idx = 0;
    let marker: string | undefined;
    if (parts[0]?.startsWith('@')) {
      marker = parts[0].toLowerCase();
      idx = 1;
    }
    const hostField = parts[idx];
    const keyType = parts[idx + 1];
    const keyBase64 = parts[idx + 2];
    if (!hostField || !keyType || !keyBase64) continue;
    out.push({
      ...(marker ? { marker } : {}),
      patterns: hostField.split(',').map((p) => p.trim()).filter(Boolean),
      keyType,
      keyBase64,
    });
  }

  if (systemKnownHostsCache.size >= SYSTEM_KNOWN_HOSTS_CACHE_LIMIT && !systemKnownHostsCache.has(filePath)) {
    const oldest = systemKnownHostsCache.keys().next().value;
    if (oldest !== undefined) systemKnownHostsCache.delete(oldest);
  }
  systemKnownHostsCache.set(filePath, { mtimeMs: stat.mtimeMs, size: stat.size, entries: out });
  return out;
}

export interface KnownHostsStoreOptions {
  /** Override path to OpenSSH known_hosts file (defaults to `~/.ssh/known_hosts`). Pass `null` to disable system lookup. */
  systemKnownHostsPath?: string | null;
}

export class KnownHostsStore {
  private readonly filePath: string;
  private readonly systemKnownHostsPath: string | null;

  constructor(dataDir: string, options?: KnownHostsStoreOptions) {
    this.filePath = path.join(dataDir, 'known-hosts.json');
    this.systemKnownHostsPath =
      options && 'systemKnownHostsPath' in options
        ? (options.systemKnownHostsPath ?? null)
        : path.join(homedir(), '.ssh', 'known_hosts');
  }

  private load(): KnownHostsFile {
    const raw = readJson<Partial<KnownHostsFile>>(this.filePath, { version: 1, entries: {} });
    const entries: Record<string, KnownHostRecord> = {};
    if (raw.entries && typeof raw.entries === 'object') {
      for (const [k, v] of Object.entries(raw.entries)) {
        if (v && typeof v === 'object' && typeof v.fingerprint === 'string' && typeof v.host === 'string') {
          entries[k] = v;
        }
      }
    }
    return { version: 1, entries };
  }

  private save(data: KnownHostsFile): void {
    writeJsonAtomic(this.filePath, data);
  }

  list(): KnownHostRecord[] {
    const data = this.load();
    return Object.values(data.entries).sort((a, b) => a.hostPort.localeCompare(b.hostPort));
  }

  get(host: string, port: number): KnownHostRecord | undefined {
    const data = this.load();
    const key = canonicalHostPort(host, port);
    if (key in data.entries) return data.entries[key];
    const legacy = legacyHostPort(host, port);
    return legacy !== key ? data.entries[legacy] : undefined;
  }

  knownAlgorithmsFor(host: string, port: number): string[] {
    const algos: string[] = [];
    const seen = new Set<string>();
    const add = (keyType: string | undefined): void => {
      if (!keyType || keyType === 'unknown' || seen.has(keyType)) return;
      seen.add(keyType);
      algos.push(keyType);
    };

    if (this.systemKnownHostsPath !== null) {
      const systemEntries = parseSystemKnownHostsFile(this.systemKnownHostsPath).filter(
        (e) => !e.marker && hostMatchesPatternList(e.patterns, host, port),
      );
      for (const e of systemEntries) {
        add(e.keyType);
      }
    }

    const localRecord = this.get(host, port);
    if (localRecord) {
      add(localRecord.keyType);
    }

    return algos;
  }

  trust(host: string, port: number, keyType: string, fingerprint: string, source: 'tofu' | 'manual' = 'manual'): KnownHostRecord {
    const data = this.load();
    const key = canonicalHostPort(host, port);
    const legacy = legacyHostPort(host, port);
    const now = Date.now();
    const existing = data.entries[key] ?? (legacy !== key ? data.entries[legacy] : undefined);
    const record: KnownHostRecord = {
      hostPort: key,
      host: normalizeHostName(host),
      port,
      keyType,
      fingerprint,
      addedAt: existing?.addedAt ?? now,
      updatedAt: now,
      source,
    };
    data.entries[key] = record;
    if (legacy !== key && legacy in data.entries) {
      delete data.entries[legacy];
    }
    this.save(data);
    return record;
  }

  remove(host: string, port: number): boolean {
    const data = this.load();
    const key = canonicalHostPort(host, port);
    const legacy = legacyHostPort(host, port);
    let removed = false;
    if (key in data.entries) {
      delete data.entries[key];
      removed = true;
    }
    if (legacy !== key && legacy in data.entries) {
      delete data.entries[legacy];
      removed = true;
    }
    if (removed) this.save(data);
    return removed;
  }

  removeByHostPort(hostPort: string): boolean {
    const data = this.load();
    const key = hostPort.trim().toLowerCase();
    let removed = false;
    if (key in data.entries) {
      delete data.entries[key];
      removed = true;
    }
    const bracketedMatch = /^\[(.+)\]:(\d+)$/.exec(key);
    if (bracketedMatch) {
      const legacy = `${bracketedMatch[1]}:${bracketedMatch[2]}`;
      if (legacy in data.entries) {
        delete data.entries[legacy];
        removed = true;
      }
    }
    if (removed) this.save(data);
    return removed;
  }

  verify(
    host: string,
    port: number,
    presentedKey: Buffer,
    policy: HostKeyPolicy = 'tofu',
  ): HostKeyVerifyResult {
    const fingerprint = computeKeyFingerprint(presentedKey);
    const keyType = parseSshKeyType(presentedKey);

    if (policy === 'off') {
      return { ok: true, status: 'skipped', fingerprint, keyType };
    }

    const hostPort = canonicalHostPort(host, port);

    // 1. Check ~/.ssh/known_hosts (compute SHA-256 only for host-matching entries)
    const systemEntries =
      this.systemKnownHostsPath !== null
        ? parseSystemKnownHostsFile(this.systemKnownHostsPath)
            .filter((e) => hostMatchesPatternList(e.patterns, host, port))
            .map((e) => {
              const fp = resolveEntryFingerprint(e);
              return fp !== undefined ? { marker: e.marker, keyType: e.keyType, fingerprint: fp } : null;
            })
            .filter((e): e is { marker: string | undefined; keyType: string; fingerprint: string } => e !== null)
        : [];

    const revokedMatch = systemEntries.find((e) => e.marker === '@revoked' && e.fingerprint === fingerprint);
    if (revokedMatch) {
      return {
        ok: false,
        status: 'revoked',
        fingerprint,
        keyType,
        error: `SSH host key for ${hostPort} is REVOKED in known_hosts (${keyType} ${fingerprint}). Connection aborted.`,
      };
    }

    const activeSystemEntries = systemEntries.filter((e) => !e.marker);
    const matchedSystem = activeSystemEntries.find((e) => e.fingerprint === fingerprint);

    const localData = this.load();
    const legacy = legacyHostPort(host, port);
    const localRecord = localData.entries[hostPort] ?? (legacy !== hostPort ? localData.entries[legacy] : undefined);

    // If ~/.ssh/known_hosts has entries for this host:port and NONE match the presented key -> MITM conflict!
    if (activeSystemEntries.length > 0 && !matchedSystem) {
      const expectedList = activeSystemEntries.map((e) => `${e.keyType} ${e.fingerprint}`).join(', ');
      return {
        ok: false,
        status: 'mismatch',
        fingerprint,
        keyType,
        error: `WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED (possible MITM attack) for ${hostPort}! Presented ${keyType} ${fingerprint}, but ~/.ssh/known_hosts expects [${expectedList}].`,
      };
    }

    // Check local TOFU / trusted store for mismatch even if system known_hosts matched
    if (localRecord && localRecord.fingerprint !== fingerprint) {
      return {
        ok: false,
        status: 'mismatch',
        fingerprint,
        keyType,
        error: `WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED (possible MITM attack) for ${hostPort}! Expected ${localRecord.keyType} ${localRecord.fingerprint}, got ${keyType} ${fingerprint}. Reset the stored host key if this change was intentional.`,
      };
    }

    if (matchedSystem) {
      return { ok: true, status: 'verified_system', fingerprint, keyType };
    }

    if (localRecord && localRecord.fingerprint === fingerprint) {
      return { ok: true, status: 'verified_local', fingerprint, keyType };
    }

    // Host key not yet seen in system or local store
    if (policy === 'strict') {
      return {
        ok: false,
        status: 'unknown_strict',
        fingerprint,
        keyType,
        error: `Strict host key verification rejected unknown host ${hostPort} (${keyType} ${fingerprint}). Add it to ~/.ssh/known_hosts or switch hostKeyPolicy to 'tofu'.`,
      };
    }

    // TOFU: trust on first use and persist fingerprint
    this.trust(host, port, keyType, fingerprint, 'tofu');
    return { ok: true, status: 'tofu_recorded', fingerprint, keyType };
  }
}
