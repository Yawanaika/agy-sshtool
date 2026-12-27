/** Unified AGY SSH Tool persistent store. */
import * as path from 'node:path';
import { resolvePluginDataDir } from 'agy-plugin-kit/mcp';
import { AuditLog } from './audit.js';
import { GrantsStore } from './grants.js';
import { HostStore } from './hosts.js';
import { ensureDir } from './io.js';
import { KnownHostsStore, type KnownHostsStoreOptions } from './known-hosts.js';
import { UiStateStore } from './ui-state.js';
import { FileSecretVault, type SecretVault } from './vault.js';

export { GLOBAL_PROJECT_KEY, normalizeProjectKey } from './grants.js';
export {
  expandHome,
  isSafeAlias,
  isSafeHostname,
  isSafeUsername,
  normalizeAgentPath,
  normalizeHostKeyPolicy,
  HostStore,
} from './hosts.js';
export {
  KnownHostsStore,
  canonicalHostPort,
  computeKeyFingerprint,
  parseSshKeyType,
  type HostKeyVerifyResult,
  type KnownHostsStoreOptions,
} from './known-hosts.js';
export { FileSecretVault, encryptExportBundle, decryptExportBundle, type SecretVault } from './vault.js';

export function resolveDefaultDataDir(): string {
  return resolvePluginDataDir('agy-sshtool', { envVar: 'AGY_SSHTOOL_DATA_DIR' });
}

export interface SshToolStoreOptions {
  vault?: SecretVault;
  knownHosts?: KnownHostsStoreOptions;
  auditMaxBytes?: number;
}

export class SshToolStore {
  readonly dataDir: string;
  readonly vault: SecretVault;
  readonly hosts: HostStore;
  readonly knownHosts: KnownHostsStore;
  readonly grants: GrantsStore;
  readonly audit: AuditLog;
  readonly uiState: UiStateStore;

  constructor(dataDir?: string, vaultOrOptions?: SecretVault | SshToolStoreOptions) {
    this.dataDir = path.resolve(dataDir || resolveDefaultDataDir());
    ensureDir(this.dataDir);
    const opts: SshToolStoreOptions =
      vaultOrOptions && typeof (vaultOrOptions as SecretVault).encrypt === 'function'
        ? { vault: vaultOrOptions as SecretVault }
        : ((vaultOrOptions as SshToolStoreOptions | undefined) ?? {});
    this.vault = opts.vault ?? new FileSecretVault(this.dataDir);
    this.hosts = new HostStore(this.dataDir, this.vault);
    this.knownHosts = new KnownHostsStore(this.dataDir, opts.knownHosts);
    this.grants = new GrantsStore(this.dataDir);
    this.audit = new AuditLog(this.dataDir, { maxBytes: opts.auditMaxBytes });
    this.uiState = new UiStateStore(this.dataDir);
  }
}
