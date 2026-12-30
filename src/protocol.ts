/** Shared wire types for AGY SSH Tool server, engine, store, and MCP App. */

export type SshAuthKind = 'key' | 'password' | 'agent';
export type HostKeyPolicy = 'tofu' | 'strict' | 'off';

export interface SshHostAuth {
  kind: SshAuthKind;
  keyPath?: string;
  passphrase?: string;
  password?: string;
  /** Imported private-key body; encrypted at rest and never returned to UI or model. */
  privateKey?: string;
  /** Managed key record ID selected for this host. */
  managedKeyId?: string;
  /** Agent socket path, `pageant`, or undefined for auto-detect (SSH_AUTH_SOCK / Windows pipe). */
  agentPath?: string;
}

export interface SshHostEntry {
  alias: string;
  host: string;
  port: number;
  user: string;
  auth: SshHostAuth;
  /** Jump host aliases or [user@]host[:port] specs connected through in order. */
  proxyJump: string[];
  /** OpenSSH ProxyCommand (%h, %p, %r, %n, %%). Mutually exclusive with proxyJump. */
  proxyCommand?: string;
  description?: string;
  environment?: string;
  tags: string[];
  location?: string;
  /** Opt-in agent forwarding (ssh -A); off by default. */
  forwardAgent?: boolean;
  /** SSH host-key verification policy (default: 'tofu'). */
  hostKeyPolicy?: HostKeyPolicy;
  createdAt: number;
  updatedAt: number;
}

/** Secret-free host projection safe for the model. */
export interface SshHostSummary {
  alias: string;
  host: string;
  port: number;
  user: string;
  auth: SshAuthKind;
  keyReady: boolean;
  proxyJump: string[];
  proxyCommandConfigured: boolean;
  forwardAgent: boolean;
  hostKeyPolicy: HostKeyPolicy;
  description?: string;
  environment?: string;
  tags: string[];
  location?: string;
  effectiveGrant?: GrantLevel;
  createdAt: number;
  updatedAt: number;
}

/** Panel-only host projection carrying editable non-secret fields (never passwords/passphrases/privateKey). */
export interface SshPanelHostSummary extends SshHostSummary {
  keyPath?: string;
  managedKeyId?: string;
  agentPath?: string;
  proxyCommand?: string;
  hasPassword: boolean;
  hasPassphrase: boolean;
  hasPrivateKey: boolean;
}

export interface SshKeyEntry {
  id: string;
  name: string;
  source: 'path' | 'inline';
  path?: string;
  privateKey?: string;
  passphrase?: string;
  note?: string;
  createdAt: number;
  updatedAt: number;
}

/** Secret-free managed-key summary for UI. */
export interface SshKeySummary {
  id: string;
  name: string;
  source: 'path' | 'inline';
  path?: string;
  hasPrivateKey: boolean;
  hasPassphrase: boolean;
  note?: string;
  exists: boolean;
  usedBy: string[];
  createdAt: number;
  updatedAt: number;
}

export interface SshKeyPayload {
  name?: string;
  source?: 'path' | 'inline';
  path?: string;
  privateKey?: string | null;
  passphrase?: string | null;
  note?: string;
}

export interface HostAuthPayload {
  kind?: SshAuthKind;
  keyPath?: string;
  passphrase?: string | null;
  password?: string;
  privateKey?: string | null;
  managedKeyId?: string | null;
  agentPath?: string;
}

export interface HostPayload {
  alias?: string;
  host: string;
  port?: number;
  user: string;
  auth?: HostAuthPayload;
  proxyJump?: string[];
  proxyCommand?: string | null;
  description?: string;
  environment?: string;
  tags?: string[];
  location?: string;
  forwardAgent?: boolean;
  hostKeyPolicy?: HostKeyPolicy;
}

export interface ImportSkipBlock {
  name: string;
  reason: 'wildcard' | 'duplicate' | 'match' | 'invalid';
  detail?: string;
}

export interface ImportSecurityWarnings {
  proxyCommandAliases: string[];
  forwardAgentAliases: string[];
}

export interface ImportConfigResult {
  imported: SshPanelHostSummary[];
  skipped: ImportSkipBlock[];
  configPath: string;
  securityWarnings?: ImportSecurityWarnings;
}

export interface KnownHostRecord {
  hostPort: string;
  host: string;
  port: number;
  keyType: string;
  fingerprint: string;
  addedAt: number;
  updatedAt: number;
  source: 'tofu' | 'manual';
}

export interface ExecResult {
  success: boolean;
  exitCode: number | null;
  timedOut: boolean;
  stdout: string;
  stderr: string;
  durationMs: number;
  error?: string;
}

export interface ClusterResult {
  alias: string;
  ok: boolean;
  exitCode?: number | null;
  timedOut?: boolean;
  stdout?: string;
  stderr?: string;
  durationMs?: number;
  error?: string;
}

export interface TransferProgress {
  phase: 'connecting' | 'transferring' | 'done' | 'error';
  file: string;
  transferred: number;
  total: number;
  percent: number;
  speedBps?: number;
  error?: string;
}

export interface TunnelInfo {
  id: string;
  alias: string;
  localPort: number;
  remoteHost: string;
  remotePort: number;
  state: 'forwarding' | 'connecting' | 'failed';
  error?: string;
  startedAt: number;
}

export interface RemoteDirEntry {
  name: string;
  type: 'dir' | 'file' | 'other';
  size: number;
  mtimeMs: number;
  mode?: number;
  isSymlink?: boolean;
}

export interface TestResult {
  ok: boolean;
  latencyMs?: number;
  hostKeyType?: string;
  hostKeyFingerprint?: string;
  error?: string;
}

export type GrantLevel = 'rw' | 'ro' | 'none';
export type GrantRuleValue = 'rw' | 'ro' | 'deny';

export interface GrantsConfig {
  /** Default access level when no explicit project or host override matches (default: 'ro'; prod hosts default to 'none'). */
  globalDefault: GrantLevel;
  /** Per-project or global '*' overrides: map of projectKey -> (alias | '*') -> 'rw' | 'ro' | 'deny'. */
  projects: Record<string, Record<string, GrantRuleValue>>;
}

export type DangerLevel = 'danger' | 'warning' | 'none';

export interface AuditEntry {
  id: string;
  ts: number;
  actor: 'agent' | 'console';
  projectKey: string;
  action: string;
  alias?: string;
  command?: string;
  dangerLevel: DangerLevel;
  outcome: 'ok' | 'denied' | 'needs_confirmation' | 'error';
  durationMs?: number;
  detail?: string;
}

export interface TerminalAuthPrompt {
  authSeq: number;
  name: string;
  instructions: string;
  prompts: Array<{ prompt: string; echo: boolean }>;
}

export interface TerminalSessionInfo {
  sessionId: string;
  alias: string;
  state: 'connecting' | 'ready' | 'exited';
  createdAt: number;
  lastSeq: number;
  exitCode?: number | null;
  exitError?: string;
  pendingAuth?: TerminalAuthPrompt;
}

export interface TerminalPollResult {
  sessionId: string;
  alias: string;
  state: 'connecting' | 'ready' | 'exited';
  chunks: Array<{ seq: number; data: string }>;
  lastSeq: number;
  truncated?: boolean;
  exitCode?: number | null;
  exitError?: string;
  pendingAuth?: TerminalAuthPrompt;
}

export interface UiState {
  lang: 'zh' | 'en';
  activeTab: 'hosts' | 'terminal' | 'transfer' | 'tunnels' | 'cluster' | 'keys' | 'grants' | 'audit';
  activeProject: string;
  connectTimeoutMs: number;
  terminalFontFamily: string;
  recentCommands: string[];
}
