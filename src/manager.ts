/**
 * SshToolService — core orchestrator enforcing:
 * - Hybrid workspace/global ro/rw/deny grants (default 'ro'; 'prod' hosts default to 'none' until explicitly granted)
 * - Strict read-only command allowlist for 'ro' grants and `ssh_query` (`exec_readonly` / `cluster_readonly`)
 * - Remote shell danger classification + SHA-256 scope-bound one-time confirmation challenges
 * - Agent SFTP local sensitive-path & remote traversal boundaries
 * - Rotating, secret-redacting audit log for every agent & console operation
 * - Connection pool (with TOFU/strict host-key verification), PTY sessions, SFTP, port-forward tunnels, and cluster execution
 */
import { PluginError, truncateUtf8 } from 'agy-plugin-kit/mcp';
import {
  assertSafeLocalDownloadPath,
  assertSafeLocalUploadPath,
  DEFAULT_AGENT_DOWNLOAD_MAX_BYTES,
  findMissingClusterAliases,
  getCriticalRemoteUploadReason,
  MAX_CLUSTER_WORKERS,
  MAX_INLINE_TRANSFER_BYTES,
  normalizeAbsoluteRemotePath,
  resolveClusterTargets,
  SshEngine,
  type LsDetailedResult,
} from './engine/index.js';
import { ChallengeStore, classifyShellCommand, validateReadOnlyCommand } from './guard/index.js';
import type {
  ClusterResult,
  DangerLevel,
  ExecResult,
  GrantLevel,
  RemoteDirEntry,
  SshHostSummary,
  TerminalSessionInfo,
  TestResult,
  TunnelInfo,
} from './protocol.js';
import type { AuditInput } from './store/audit.js';
import { GLOBAL_PROJECT_KEY, normalizeProjectKey, SshToolStore } from './store/index.js';

export const MODEL_EXEC_MAX_BYTES = 24 * 1024;
export const MODEL_CLUSTER_HOST_MAX_BYTES = 6 * 1024;
export const MODEL_CLUSTER_TOTAL_MAX_BYTES = 48 * 1024;
export const MODEL_LS_MAX_ENTRIES = 300;

export type SshErrorCode =
  | 'UNAUTHORIZED_PROJECT'
  | 'READ_ONLY'
  | 'NEEDS_CONFIRMATION'
  | 'NOT_FOUND'
  | 'INVALID_ARGS'
  | 'SSH_ERROR';

export class SshToolError extends PluginError {
  declare readonly code: SshErrorCode;

  constructor(code: SshErrorCode, message: string, details?: Record<string, unknown>) {
    super(code, message, details);
    this.name = 'SshToolError';
  }
}

export interface SshQueryActionArgs {
  action: 'list_hosts' | 'ls' | 'test' | 'tunnel_list' | 'exec_readonly' | 'cluster_readonly';
  project_path?: string;
  query?: string;
  alias?: string;
  remote_path?: string;
  command?: string;
  timeout_ms?: number;
  aliases?: string[];
  environment?: string;
  tags?: string[];
  max_workers?: number;
}

export interface SshExecuteActionArgs {
  action: 'exec' | 'cluster' | 'upload' | 'download' | 'tunnel';
  project_path?: string;
  alias?: string;
  command?: string;
  timeout_ms?: number;
  aliases?: string[];
  environment?: string;
  tags?: string[];
  max_workers?: number;
  local_path?: string;
  remote_path?: string;
  recursive?: boolean;
  tunnel_action?: 'start' | 'list' | 'stop';
  remote_port?: number;
  remote_host?: string;
  local_port?: number;
  tunnel_id?: string;
  challenge_id?: string;
}

export type SshToolActionArgs =
  | SshQueryActionArgs
  | SshExecuteActionArgs
  | {
      action: 'list_hosts' | 'exec' | 'cluster' | 'upload' | 'download' | 'ls' | 'tunnel' | 'test';
      project_path?: string;
      query?: string;
      alias?: string;
      command?: string;
      timeout_ms?: number;
      aliases?: string[];
      environment?: string;
      tags?: string[];
      max_workers?: number;
      local_path?: string;
      remote_path?: string;
      recursive?: boolean;
      tunnel_action?: 'start' | 'list' | 'stop';
      remote_port?: number;
      remote_host?: string;
      local_port?: number;
      tunnel_id?: string;
      challenge_id?: string;
    };

export interface ModelActionResult {
  text: string;
  /** Compact metadata summary for structuredContent (never duplicates large stdout/entries). */
  summary: Record<string, unknown>;
}

export class SshToolService {
  readonly store: SshToolStore;
  readonly engine: SshEngine;
  readonly challenges: ChallengeStore;
  private readonly tunnelProjects = new Map<string, string>();
  private readonly terminalProjects = new Map<string, string>();

  constructor(store?: SshToolStore) {
    this.store = store ?? new SshToolStore();
    const ui = this.store.uiState.get();
    this.engine = new SshEngine(this.store.hosts, {
      connectTimeoutMs: ui.connectTimeoutMs,
      knownHosts: this.store.knownHosts,
    });
    // Recycle pooled connections/tunnels/terminals (including ProxyJump dependents) whenever managed keys or imported hosts change
    this.store.hosts.setOnHostsAffected((aliases) => {
      const unique = new Set<string>();
      for (const alias of aliases) {
        unique.add(alias);
        for (const dep of this.store.hosts.findDependentAliases(alias)) {
          unique.add(dep);
        }
      }
      for (const alias of unique) {
        this.dropSingleAlias(alias);
      }
    });
    this.challenges = new ChallengeStore();
  }

  private collectHostSecrets(aliasOrAliases?: string | readonly string[]): string[] | undefined {
    if (!aliasOrAliases) return undefined;
    const rawList = typeof aliasOrAliases === 'string' ? aliasOrAliases.split(',') : aliasOrAliases;
    const secrets = new Set<string>();
    for (const raw of rawList) {
      const alias = raw.trim();
      if (!alias) continue;
      const entry = this.store.hosts.find(alias);
      if (!entry) continue;
      let auth = entry.auth;
      try {
        auth = this.store.hosts.resolveEffectiveAuth(entry);
      } catch {
        /* fallback to direct entry auth if managed key was removed */
      }
      if (auth.password && auth.password.length >= 4) secrets.add(auth.password);
      if (auth.passphrase && auth.passphrase.length >= 4) secrets.add(auth.passphrase);
    }
    return secrets.size > 0 ? [...secrets] : undefined;
  }

  private recordAudit(input: AuditInput, extraAliases?: readonly string[]): void {
    const aliases = extraAliases ?? (input.alias ? input.alias.split(',') : undefined);
    this.store.audit.record(input, this.collectHostSecrets(aliases));
  }

  private dropSingleAlias(alias: string): void {
    for (const [id, tun] of this.engine.tunnels) {
      if (tun.alias === alias) this.tunnelProjects.delete(id);
    }
    for (const sess of this.engine.terminals.list()) {
      if (sess.alias === alias) this.terminalProjects.delete(sess.sessionId);
    }
    this.engine.dropAlias(alias);
  }

  dropAliasAndDependents(alias: string): string[] {
    const affected = [alias, ...this.store.hosts.findDependentAliases(alias)];
    for (const a of affected) {
      this.dropSingleAlias(a);
    }
    return affected;
  }

  closeTerminalsForAlias(alias: string): number {
    for (const sess of this.engine.terminals.list()) {
      if (sess.alias === alias) this.terminalProjects.delete(sess.sessionId);
    }
    return this.engine.terminals.closeAlias(alias);
  }

  stopTunnelsForAlias(alias: string): number {
    for (const [id, tun] of this.engine.tunnels) {
      if (tun.alias === alias) this.tunnelProjects.delete(id);
    }
    return this.engine.stopAllTunnels(alias);
  }

  /**
   * Terminate active tunnels and interactive PTY terminals whose required 'rw' grant was revoked.
   */
  enforceGrantRevocations(
    activeProject: string,
    changedProjectKey?: string,
  ): { stoppedTunnels: number; closedTerminals: number } {
    const normActive = normalizeProjectKey(activeProject);
    const normChanged = changedProjectKey ? normalizeProjectKey(changedProjectKey) : undefined;
    let stoppedTunnels = 0;
    let closedTerminals = 0;

    // Prune closed IDs
    for (const id of [...this.tunnelProjects.keys()]) {
      if (!this.engine.tunnels.has(id)) this.tunnelProjects.delete(id);
    }

    for (const [id, tun] of [...this.engine.tunnels]) {
      const ownerProject = this.tunnelProjects.get(id) ?? normActive;
      const ownerLostRw = this.effectiveGrant(ownerProject, tun.alias) !== 'rw';
      const activeLostRw =
        (normChanged === GLOBAL_PROJECT_KEY || normChanged === normActive) &&
        this.effectiveGrant(normActive, tun.alias) !== 'rw';
      if (ownerLostRw || activeLostRw) {
        this.engine.stopTunnel(id);
        this.tunnelProjects.delete(id);
        stoppedTunnels += 1;
        this.recordAudit({
          actor: 'console',
          projectKey: ownerProject,
          action: 'tunnel_revoked',
          alias: tun.alias,
          command: id,
          dangerLevel: 'warning',
          outcome: 'denied',
          detail: 'Tunnel terminated because host grant no longer allows rw',
        });
      }
    }

    const activeSessions = this.engine.terminals.list();
    const activeSessionIds = new Set(activeSessions.map((s) => s.sessionId));
    for (const sid of [...this.terminalProjects.keys()]) {
      if (!activeSessionIds.has(sid)) this.terminalProjects.delete(sid);
    }

    for (const sess of activeSessions) {
      const ownerProject = this.terminalProjects.get(sess.sessionId) ?? normActive;
      const ownerLostRw = this.effectiveGrant(ownerProject, sess.alias) !== 'rw';
      const activeLostRw =
        (normChanged === GLOBAL_PROJECT_KEY || normChanged === normActive) &&
        this.effectiveGrant(normActive, sess.alias) !== 'rw';
      if (ownerLostRw || activeLostRw) {
        this.engine.terminals.close(sess.sessionId);
        this.terminalProjects.delete(sess.sessionId);
        closedTerminals += 1;
        this.recordAudit({
          actor: 'console',
          projectKey: ownerProject,
          action: 'terminal_revoked',
          alias: sess.alias,
          command: sess.sessionId,
          dangerLevel: 'warning',
          outcome: 'denied',
          detail: 'Terminal session closed because host grant no longer allows rw',
        });
      }
    }

    return { stoppedTunnels, closedTerminals };
  }

  /**
   * Synchronous hot-path grant re-check for interactive terminal ops (`write`/`attach`/`poll`/`resize`/`auth_response`)
   * without triggering an MCP `roots/list` RPC. Closes the session immediately if grant was revoked.
   */
  assertTerminalGrant(sessionId: string, required: 'ro' | 'rw', fallbackProjectKey: string): void {
    const alias = this.engine.terminals.getAlias(sessionId);
    if (!alias) return;
    const projectKey = this.terminalProjects.get(sessionId) ?? normalizeProjectKey(fallbackProjectKey);
    const grant = this.effectiveGrant(projectKey, alias);
    if (grant === 'none') {
      this.engine.terminals.close(sessionId);
      this.terminalProjects.delete(sessionId);
      throw new SshToolError(
        'UNAUTHORIZED_PROJECT',
        `Access to SSH host '${alias}' was revoked for project '${projectKey}'; terminal session closed.`,
        { alias, projectKey },
      );
    }
    if (required === 'rw' && grant !== 'rw') {
      this.engine.terminals.close(sessionId);
      this.terminalProjects.delete(sessionId);
      throw new SshToolError(
        'READ_ONLY',
        `Host '${alias}' is now read-only (ro) for project '${projectKey}'; interactive terminal closed.`,
        { alias, projectKey, grant },
      );
    }
  }

  effectiveGrant(projectKey: string, alias: string): GrantLevel {
    const entry = this.store.hosts.find(alias);
    return this.store.grants.effectiveGrant(projectKey, alias, {
      environment: entry?.environment,
    });
  }

  private assertHostExists(alias: string): void {
    if (!alias || !this.store.hosts.find(alias)) {
      throw new SshToolError(
        'NOT_FOUND',
        `SSH host alias '${alias}' not found. Configure it in AGY SSH Tool console first.`,
      );
    }
  }

  private assertGrant(
    projectKey: string,
    alias: string,
    required: 'ro' | 'rw',
    actor: 'agent' | 'console',
    action: string,
    command?: string,
  ): GrantLevel {
    const grant = this.effectiveGrant(projectKey, alias);
    if (grant === 'none') {
      const env = this.store.hosts.find(alias)?.environment;
      const prodHint =
        env && /^(prod|production)$/i.test(env.trim())
          ? " Production hosts ('prod') default to denied until explicitly granted."
          : '';
      this.recordAudit({
        actor,
        projectKey,
        action,
        alias,
        command,
        dangerLevel: 'none',
        outcome: 'denied',
        detail: `No grant for project '${projectKey}' on host '${alias}'`,
      });
      throw new SshToolError(
        'UNAUTHORIZED_PROJECT',
        `Access to SSH host '${alias}' is denied for project '${projectKey}'.${prodHint} Open the SSH Tool console (open_ssh_console) -> Grants tab to adjust access.`,
        { alias, projectKey, ...(env ? { environment: env } : {}) },
      );
    }
    if (required === 'rw' && grant === 'ro') {
      this.recordAudit({
        actor,
        projectKey,
        action,
        alias,
        command,
        dangerLevel: 'warning',
        outcome: 'denied',
        detail: `Write operation blocked on read-only (ro) grant for '${alias}'`,
      });
      throw new SshToolError(
        'READ_ONLY',
        `Host '${alias}' is granted read-only (ro) for project '${projectKey}'. Write/mutating operations require 'rw' grant.`,
        { alias, projectKey, grant },
      );
    }
    return grant;
  }

  private enforceCommandGuard(
    command: string,
    scopeKey: string,
    grant: GrantLevel,
    actor: 'agent' | 'console',
    projectKey: string,
    action: string,
    alias?: string,
    challengeId?: string,
    forceReadOnly = false,
  ): DangerLevel {
    const verdict = classifyShellCommand(command);

    if (forceReadOnly || grant === 'ro') {
      const roCheck = validateReadOnlyCommand(command);
      if (!roCheck.allowed) {
        const dangerLevel: DangerLevel = verdict.level === 'none' ? 'warning' : verdict.level;
        this.recordAudit({
          actor,
          projectKey,
          action,
          alias,
          command,
          dangerLevel,
          outcome: 'denied',
          detail: roCheck.reason ?? 'Command blocked in read-only mode',
        });
        const guidance = forceReadOnly
          ? `Command is not allowed by read-only ssh_query (${roCheck.reason ?? 'not in safe read-only allowlist'}). Use ssh_execute if write/mutating execution is intended and authorized.`
          : `Command blocked under read-only (ro) grant for '${alias ?? scopeKey}' (${roCheck.reason ?? 'not in safe read-only allowlist'}). Grant 'rw' access in open_ssh_console -> Grants and use ssh_execute.`;
        throw new SshToolError('READ_ONLY', guidance, {
          alias,
          projectKey,
          grant,
          forceReadOnly,
          reason: roCheck.reason,
        });
      }
      return 'none';
    }

    if (verdict.level === 'danger') {
      if (challengeId && this.challenges.consume(challengeId, command, scopeKey)) {
        return 'danger';
      }
      const ch = this.challenges.issue(command, scopeKey);
      this.recordAudit({
        actor,
        projectKey,
        action,
        alias,
        command,
        dangerLevel: 'danger',
        outcome: 'needs_confirmation',
        detail: verdict.reason,
      });
      throw new SshToolError(
        'NEEDS_CONFIRMATION',
        `Dangerous remote command requires explicit user confirmation: ${verdict.reason ?? 'destructive operation'}. Ask the user to confirm, then retry with challenge_id="${ch.id}".`,
        {
          challengeId: ch.id,
          reason: verdict.reason,
          command,
          expiresAt: ch.expiresAt,
        },
      );
    }
    return verdict.level;
  }

  listHosts(projectKey: string, query?: string): SshHostSummary[] {
    const normProject = normalizeProjectKey(projectKey);
    return this.engine.list(query).map((h) => ({
      ...h,
      effectiveGrant: this.effectiveGrant(normProject, h.alias),
    }));
  }

  async exec(
    alias: string,
    command: string,
    options: {
      projectKey: string;
      actor: 'agent' | 'console';
      timeoutMs?: number;
      challengeId?: string;
      signal?: AbortSignal;
      forceReadOnly?: boolean;
    },
  ): Promise<ExecResult> {
    this.assertHostExists(alias);
    const projectKey = normalizeProjectKey(options.projectKey);
    const actionName = options.forceReadOnly ? 'exec_readonly' : 'exec';
    const grant = this.assertGrant(projectKey, alias, 'ro', options.actor, actionName, command);
    const scopeKey = `exec:${projectKey}:${alias}`;
    const dangerLevel = this.enforceCommandGuard(
      command,
      scopeKey,
      grant,
      options.actor,
      projectKey,
      actionName,
      alias,
      options.challengeId,
      options.forceReadOnly === true,
    );

    const started = Date.now();
    try {
      const result = await this.engine.exec(alias, command, options.timeoutMs, options.signal);
      this.store.uiState.pushRecentCommand(command);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: actionName,
        alias,
        command,
        dangerLevel,
        outcome: result.success ? 'ok' : 'error',
        durationMs: result.durationMs,
        detail: result.error ?? `exitCode=${result.exitCode ?? 'null'}`,
      });
      return result;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: actionName,
        alias,
        command,
        dangerLevel,
        outcome: 'error',
        durationMs: Date.now() - started,
        detail: msg,
      });
      throw new SshToolError('SSH_ERROR', msg);
    }
  }

  async cluster(options: {
    command: string;
    aliases?: string[];
    environment?: string;
    tags?: string[];
    timeoutMs?: number;
    maxWorkers?: number;
    projectKey: string;
    actor: 'agent' | 'console';
    challengeId?: string;
    signal?: AbortSignal;
    forceReadOnly?: boolean;
  }): Promise<ClusterResult[]> {
    const projectKey = normalizeProjectKey(options.projectKey);
    const actionName = options.forceReadOnly ? 'cluster_readonly' : 'cluster';
    if (
      options.maxWorkers !== undefined &&
      (!Number.isInteger(options.maxWorkers) || options.maxWorkers < 1 || options.maxWorkers > MAX_CLUSTER_WORKERS)
    ) {
      throw new SshToolError(
        'INVALID_ARGS',
        `maxWorkers must be an integer between 1 and ${MAX_CLUSTER_WORKERS}`,
      );
    }
    const missingAliases = findMissingClusterAliases(this.engine, options.aliases);

    let targets: string[];
    try {
      targets = resolveClusterTargets(this.engine, {
        aliases: options.aliases,
        environment: options.environment,
        tags: options.tags,
      });
    } catch (err) {
      throw new SshToolError('INVALID_ARGS', err instanceof Error ? err.message : String(err));
    }
    if (targets.length === 0) {
      if (missingAliases.length > 0) {
        const msg = `Unknown host alias(es): ${missingAliases.join(', ')}`;
        this.recordAudit({
          actor: options.actor,
          projectKey,
          action: actionName,
          alias: missingAliases.join(','),
          command: options.command,
          dangerLevel: 'none',
          outcome: 'error',
          detail: msg,
        });
        throw new SshToolError('NOT_FOUND', msg, { missingAliases });
      }
      return [];
    }

    // Strict read-only guard for ssh_query cluster_readonly regardless of host rw grants
    if (options.forceReadOnly) {
      const roCheck = validateReadOnlyCommand(options.command);
      if (!roCheck.allowed) {
        const verdict = classifyShellCommand(options.command);
        this.recordAudit({
          actor: options.actor,
          projectKey,
          action: actionName,
          alias: targets.join(','),
          command: options.command,
          dangerLevel: verdict.level === 'none' ? 'warning' : verdict.level,
          outcome: 'denied',
          detail: roCheck.reason ?? 'Command blocked by read-only ssh_query guard',
        });
        throw new SshToolError(
          'READ_ONLY',
          `Command is not allowed by read-only ssh_query (${roCheck.reason ?? 'not in safe read-only allowlist'}). Use ssh_execute if write/mutating execution is intended and authorized.`,
          { targets, projectKey, forceReadOnly: true, reason: roCheck.reason },
        );
      }
    }

    // Check aggregate permission & command danger guard before dispatching to cluster
    const grants = targets.map((a) => ({ alias: a, grant: this.effectiveGrant(projectKey, a) }));
    const allowedAliases = new Set(grants.filter((g) => g.grant !== 'none').map((g) => g.alias));
    if (allowedAliases.size === 0) {
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: actionName,
        alias: targets.join(','),
        command: options.command,
        dangerLevel: 'none',
        outcome: 'denied',
        detail: `No authorized hosts among [${targets.join(', ')}] for project '${projectKey}'`,
      });
      throw new SshToolError(
        'UNAUTHORIZED_PROJECT',
        `None of the matched hosts (${targets.join(', ')}) are authorized for project '${projectKey}'.`,
      );
    }

    const roCheck = validateReadOnlyCommand(options.command);
    const needsRw = !roCheck.allowed;
    const runnableAliases = new Set(
      grants.filter((g) => (needsRw ? g.grant === 'rw' : g.grant !== 'none')).map((g) => g.alias),
    );
    if (runnableAliases.size === 0) {
      const verdict = classifyShellCommand(options.command);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: actionName,
        alias: targets.join(','),
        command: options.command,
        dangerLevel: verdict.level === 'none' ? 'warning' : verdict.level,
        outcome: 'denied',
        detail: `Write/non-read-only command blocked: matched hosts lack 'rw' grant (${roCheck.reason ?? ''})`,
      });
      throw new SshToolError(
        'READ_ONLY',
        `Command requires 'rw' grant (${roCheck.reason ?? 'not strictly read-only'}), but matched hosts only have 'ro' or 'none' for project '${projectKey}'.`,
      );
    }

    const scopeKey = `cluster:${projectKey}:${[...runnableAliases].sort().join(',')}`;
    const dangerLevel = this.enforceCommandGuard(
      options.command,
      scopeKey,
      needsRw ? 'rw' : 'ro',
      options.actor,
      projectKey,
      actionName,
      [...runnableAliases].join(','),
      options.challengeId,
      options.forceReadOnly === true,
    );

    const started = Date.now();
    let results: ClusterResult[];
    try {
      results = await this.engine.cluster({
        command: options.command,
        aliases: options.aliases,
        environment: options.environment,
        tags: options.tags,
        timeoutMs: options.timeoutMs,
        maxWorkers: options.maxWorkers,
        signal: options.signal,
        allowAlias: (alias) => runnableAliases.has(alias),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: actionName,
        alias: targets.join(','),
        command: options.command,
        dangerLevel,
        outcome: 'error',
        durationMs: Date.now() - started,
        detail: msg,
      });
      throw new SshToolError('INVALID_ARGS', msg);
    }

    this.store.uiState.pushRecentCommand(options.command);
    const okCount = results.filter((r) => r.ok).length;
    this.recordAudit({
      actor: options.actor,
      projectKey,
      action: actionName,
      alias: [...targets, ...missingAliases].join(','),
      command: options.command,
      dangerLevel,
      outcome: okCount === results.length ? 'ok' : 'error',
      durationMs: Date.now() - started,
      detail: `${okCount}/${results.length} succeeded`,
    });
    return results;
  }

  async upload(
    alias: string,
    localPath: string,
    remotePath: string,
    options: { recursive?: boolean; projectKey: string; actor: 'agent' | 'console'; challengeId?: string },
  ): Promise<{ bytes: number; files: number }> {
    this.assertHostExists(alias);
    const projectKey = normalizeProjectKey(options.projectKey);
    this.assertGrant(projectKey, alias, 'rw', options.actor, 'upload', `${localPath} -> ${remotePath}`);

    const recursive = options.recursive === true;
    let normalizedRemote: string;
    try {
      normalizedRemote = normalizeAbsoluteRemotePath(remotePath);
      if (options.actor === 'agent') {
        assertSafeLocalUploadPath(localPath, this.store.dataDir, recursive);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'upload',
        alias,
        command: `${localPath} -> ${remotePath}`,
        dangerLevel: 'danger',
        outcome: 'denied',
        detail: msg,
      });
      throw new SshToolError('INVALID_ARGS', msg);
    }

    let dangerLevel: DangerLevel = 'warning';
    if (options.actor === 'agent') {
      const criticalReason = getCriticalRemoteUploadReason(normalizedRemote, recursive);
      if (criticalReason) {
        const scopeKey = `upload:${projectKey}:${alias}`;
        const challengeTarget = `${localPath.trim()} -> ${normalizedRemote}`;
        if (options.challengeId && this.challenges.consume(options.challengeId, challengeTarget, scopeKey)) {
          dangerLevel = 'danger';
        } else {
          const ch = this.challenges.issue(challengeTarget, scopeKey);
          this.recordAudit({
            actor: options.actor,
            projectKey,
            action: 'upload',
            alias,
            command: `${localPath} -> ${normalizedRemote}`,
            dangerLevel: 'danger',
            outcome: 'needs_confirmation',
            detail: criticalReason,
          });
          throw new SshToolError(
            'NEEDS_CONFIRMATION',
            `Critical remote SFTP upload requires explicit user confirmation: ${criticalReason}. Ask the user to confirm, then retry with challenge_id="${ch.id}".`,
            {
              challengeId: ch.id,
              reason: criticalReason,
              remotePath: normalizedRemote,
              expiresAt: ch.expiresAt,
            },
          );
        }
      }
    }

    const started = Date.now();
    try {
      const guard = options.actor === 'agent' ? { dataDir: this.store.dataDir } : undefined;
      const res = await this.engine.upload(alias, localPath, normalizedRemote, recursive, undefined, guard);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'upload',
        alias,
        command: `${localPath} -> ${normalizedRemote}`,
        dangerLevel,
        outcome: 'ok',
        durationMs: Date.now() - started,
        detail: `${res.files} file(s), ${res.bytes} bytes`,
      });
      return res;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'upload',
        alias,
        command: `${localPath} -> ${normalizedRemote}`,
        dangerLevel,
        outcome: 'error',
        durationMs: Date.now() - started,
        detail: msg,
      });
      throw new SshToolError('SSH_ERROR', msg);
    }
  }

  async download(
    alias: string,
    remotePath: string,
    localPath: string,
    options: { projectKey: string; actor: 'agent' | 'console'; maxBytes?: number },
  ): Promise<{ bytes: number }> {
    this.assertHostExists(alias);
    const projectKey = normalizeProjectKey(options.projectKey);
    this.assertGrant(projectKey, alias, 'ro', options.actor, 'download', `${remotePath} -> ${localPath}`);

    try {
      normalizeAbsoluteRemotePath(remotePath);
      if (options.actor === 'agent') {
        assertSafeLocalDownloadPath(localPath, this.store.dataDir);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'download',
        alias,
        command: `${remotePath} -> ${localPath}`,
        dangerLevel: 'danger',
        outcome: 'denied',
        detail: msg,
      });
      throw new SshToolError('INVALID_ARGS', msg);
    }

    const started = Date.now();
    const maxBytes =
      options.maxBytes !== undefined
        ? options.maxBytes
        : options.actor === 'agent'
          ? DEFAULT_AGENT_DOWNLOAD_MAX_BYTES
          : undefined;
    try {
      const res = await this.engine.download(alias, remotePath, localPath, undefined, maxBytes);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'download',
        alias,
        command: `${remotePath} -> ${localPath}`,
        dangerLevel: 'none',
        outcome: 'ok',
        durationMs: Date.now() - started,
        detail: `${res.bytes} bytes`,
      });
      return res;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'download',
        alias,
        command: `${remotePath} -> ${localPath}`,
        dangerLevel: 'none',
        outcome: 'error',
        durationMs: Date.now() - started,
        detail: msg,
      });
      throw new SshToolError('SSH_ERROR', msg);
    }
  }

  async lsDetailed(
    alias: string,
    remotePath: string,
    options: { projectKey: string; actor: 'agent' | 'console'; maxEntries?: number },
  ): Promise<LsDetailedResult> {
    this.assertHostExists(alias);
    const projectKey = normalizeProjectKey(options.projectKey);
    this.assertGrant(projectKey, alias, 'ro', options.actor, 'ls', remotePath);
    const started = Date.now();
    try {
      const res = await this.engine.lsDetailed(alias, remotePath, options.maxEntries ?? 0);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'ls',
        alias,
        command: res.path,
        dangerLevel: 'none',
        outcome: 'ok',
        durationMs: Date.now() - started,
        detail: `${res.entries.length}/${res.total} entries${res.truncated ? ' (truncated)' : ''}`,
      });
      return res;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'ls',
        alias,
        command: remotePath,
        dangerLevel: 'none',
        outcome: 'error',
        durationMs: Date.now() - started,
        detail: msg,
      });
      throw new SshToolError('SSH_ERROR', msg);
    }
  }

  async ls(
    alias: string,
    remotePath: string,
    options: { projectKey: string; actor: 'agent' | 'console' },
  ): Promise<RemoteDirEntry[]> {
    const res = await this.lsDetailed(alias, remotePath, options);
    return res.entries;
  }

  async mkdir(
    alias: string,
    remotePath: string,
    options: { projectKey: string; actor: 'agent' | 'console' },
  ): Promise<string> {
    this.assertHostExists(alias);
    const projectKey = normalizeProjectKey(options.projectKey);
    this.assertGrant(projectKey, alias, 'rw', options.actor, 'sftp_mkdir', remotePath);
    const started = Date.now();
    try {
      const normalized = normalizeAbsoluteRemotePath(remotePath);
      await this.engine.mkdir(alias, normalized);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'sftp_mkdir',
        alias,
        command: normalized,
        dangerLevel: 'warning',
        outcome: 'ok',
        durationMs: Date.now() - started,
      });
      return normalized;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'sftp_mkdir',
        alias,
        command: remotePath,
        dangerLevel: 'warning',
        outcome: 'error',
        durationMs: Date.now() - started,
        detail: msg,
      });
      throw new SshToolError('SSH_ERROR', msg);
    }
  }

  async removeRemote(
    alias: string,
    remotePath: string,
    isDir: boolean,
    options: { projectKey: string; actor: 'agent' | 'console' },
  ): Promise<string> {
    this.assertHostExists(alias);
    const projectKey = normalizeProjectKey(options.projectKey);
    this.assertGrant(projectKey, alias, 'rw', options.actor, 'sftp_remove', remotePath);
    const started = Date.now();
    try {
      const normalized = normalizeAbsoluteRemotePath(remotePath);
      await this.engine.removeRemote(alias, normalized, isDir);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'sftp_remove',
        alias,
        command: normalized,
        dangerLevel: 'warning',
        outcome: 'ok',
        durationMs: Date.now() - started,
        detail: isDir ? 'rmdir' : 'unlink',
      });
      return normalized;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'sftp_remove',
        alias,
        command: remotePath,
        dangerLevel: 'warning',
        outcome: 'error',
        durationMs: Date.now() - started,
        detail: msg,
      });
      throw new SshToolError('SSH_ERROR', msg);
    }
  }

  async uploadBuffer(
    alias: string,
    remotePath: string,
    contentBase64: string,
    options: { projectKey: string; actor: 'agent' | 'console' },
  ): Promise<{ bytes: number }> {
    this.assertHostExists(alias);
    const projectKey = normalizeProjectKey(options.projectKey);
    this.assertGrant(projectKey, alias, 'rw', options.actor, 'upload', `browser -> ${remotePath}`);

    // Pre-check base64 string length before decoding to avoid OOM DoS
    const maxBase64Chars = Math.ceil((MAX_INLINE_TRANSFER_BYTES * 4) / 3) + 64;
    if (contentBase64.length > maxBase64Chars) {
      const msg = `Inline upload exceeds ${(MAX_INLINE_TRANSFER_BYTES / 1024 / 1024).toFixed(1)} MiB limit; use local path upload instead`;
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'upload',
        alias,
        command: `browser -> ${remotePath}`,
        dangerLevel: 'warning',
        outcome: 'denied',
        detail: msg,
      });
      throw new SshToolError('INVALID_ARGS', msg);
    }

    const buf = Buffer.from(contentBase64, 'base64');
    if (buf.length > MAX_INLINE_TRANSFER_BYTES) {
      const msg = `Inline upload exceeds ${(MAX_INLINE_TRANSFER_BYTES / 1024 / 1024).toFixed(1)} MiB limit (${buf.length} bytes)`;
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'upload',
        alias,
        command: `browser -> ${remotePath}`,
        dangerLevel: 'warning',
        outcome: 'denied',
        detail: msg,
      });
      throw new SshToolError('INVALID_ARGS', msg);
    }

    const started = Date.now();
    try {
      const res = await this.engine.uploadBuffer(alias, remotePath, buf);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'upload',
        alias,
        command: `browser -> ${remotePath}`,
        dangerLevel: 'warning',
        outcome: 'ok',
        durationMs: Date.now() - started,
        detail: `${res.bytes} bytes`,
      });
      return res;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'upload',
        alias,
        command: `browser -> ${remotePath}`,
        dangerLevel: 'warning',
        outcome: 'error',
        durationMs: Date.now() - started,
        detail: msg,
      });
      throw new SshToolError('SSH_ERROR', msg);
    }
  }

  async downloadBuffer(
    alias: string,
    remotePath: string,
    options: { projectKey: string; actor: 'agent' | 'console'; maxBytes?: number },
  ): Promise<{ data: Buffer; bytes: number }> {
    this.assertHostExists(alias);
    const projectKey = normalizeProjectKey(options.projectKey);
    this.assertGrant(projectKey, alias, 'ro', options.actor, 'download', `${remotePath} -> browser`);
    const started = Date.now();
    try {
      const res = await this.engine.downloadBuffer(alias, remotePath, options.maxBytes ?? MAX_INLINE_TRANSFER_BYTES);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'download',
        alias,
        command: `${remotePath} -> browser`,
        dangerLevel: 'none',
        outcome: 'ok',
        durationMs: Date.now() - started,
        detail: `${res.bytes} bytes`,
      });
      return res;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'download',
        alias,
        command: `${remotePath} -> browser`,
        dangerLevel: 'none',
        outcome: 'error',
        durationMs: Date.now() - started,
        detail: msg,
      });
      throw new SshToolError('SSH_ERROR', msg);
    }
  }

  async openTerminal(
    alias: string,
    cols: number,
    rows: number,
    options: { projectKey: string; actor: 'agent' | 'console' },
  ): Promise<TerminalSessionInfo> {
    this.assertHostExists(alias);
    const projectKey = normalizeProjectKey(options.projectKey);
    this.assertGrant(projectKey, alias, 'rw', options.actor, 'terminal_open');
    try {
      const info = await this.engine.terminals.open(alias, cols, rows);
      this.terminalProjects.set(info.sessionId, projectKey);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'terminal_open',
        alias,
        dangerLevel: 'none',
        outcome: 'ok',
        detail: info.sessionId,
      });
      return info;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.recordAudit({
        actor: options.actor,
        projectKey,
        action: 'terminal_open',
        alias,
        dangerLevel: 'none',
        outcome: 'error',
        detail: msg,
      });
      throw new SshToolError('SSH_ERROR', msg);
    }
  }

  closeTerminal(sessionId: string, options: { projectKey: string; actor: 'agent' | 'console' }): boolean {
    const projectKey = normalizeProjectKey(options.projectKey);
    const existing = this.engine.terminals.list().find((s) => s.sessionId === sessionId);
    const closed = this.engine.terminals.close(sessionId);
    this.terminalProjects.delete(sessionId);
    this.recordAudit({
      actor: options.actor,
      projectKey,
      action: 'terminal_close',
      alias: existing?.alias,
      dangerLevel: 'none',
      outcome: closed ? 'ok' : 'error',
      detail: sessionId,
    });
    return closed;
  }

  listTunnels(projectKey: string, options?: { includeAllForConsole?: boolean }): TunnelInfo[] {
    if (options?.includeAllForConsole) {
      return this.engine.listTunnels();
    }
    const normProject = normalizeProjectKey(projectKey);
    return this.engine.listTunnels().filter((t) => this.effectiveGrant(normProject, t.alias) !== 'none');
  }

  async startTunnel(
    alias: string,
    opts: { remotePort: number; remoteHost?: string; localPort?: number; projectKey: string; actor: 'agent' | 'console' },
  ): Promise<TunnelInfo> {
    this.assertHostExists(alias);
    const projectKey = normalizeProjectKey(opts.projectKey);
    this.assertGrant(
      projectKey,
      alias,
      'rw',
      opts.actor,
      'tunnel_start',
      `${opts.remoteHost ?? '127.0.0.1'}:${opts.remotePort}`,
    );
    try {
      const info = await this.engine.startTunnel(alias, {
        remotePort: opts.remotePort,
        remoteHost: opts.remoteHost,
        localPort: opts.localPort,
      });
      this.tunnelProjects.set(info.id, projectKey);
      this.recordAudit({
        actor: opts.actor,
        projectKey,
        action: 'tunnel_start',
        alias,
        command: `127.0.0.1:${info.localPort} -> ${info.remoteHost}:${info.remotePort}`,
        dangerLevel: 'none',
        outcome: 'ok',
        detail: info.id,
      });
      return info;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.recordAudit({
        actor: opts.actor,
        projectKey,
        action: 'tunnel_start',
        alias,
        dangerLevel: 'none',
        outcome: 'error',
        detail: msg,
      });
      throw new SshToolError('SSH_ERROR', msg);
    }
  }

  stopTunnel(id: string, projectKey: string, actor: 'agent' | 'console'): boolean {
    const normProject = normalizeProjectKey(projectKey);
    const existing = this.engine.tunnels.get(id);
    if (existing && actor === 'agent') {
      this.assertGrant(normProject, existing.alias, 'rw', actor, 'tunnel_stop', id);
    }
    const stopped = this.engine.stopTunnel(id);
    this.tunnelProjects.delete(id);
    this.recordAudit({
      actor,
      projectKey: normProject,
      action: 'tunnel_stop',
      alias: existing?.alias,
      command: id,
      dangerLevel: 'none',
      outcome: stopped ? 'ok' : 'error',
      detail: stopped ? 'stopped' : 'tunnel not found',
    });
    return stopped;
  }

  async testHost(alias: string, projectKey: string, actor: 'agent' | 'console'): Promise<TestResult> {
    this.assertHostExists(alias);
    const normProject = normalizeProjectKey(projectKey);
    this.assertGrant(normProject, alias, 'ro', actor, 'test');
    const result = await this.engine.test(alias);
    this.recordAudit({
      actor,
      projectKey: normProject,
      action: 'test',
      alias,
      dangerLevel: 'none',
      outcome: result.ok ? 'ok' : 'error',
      durationMs: result.latencyMs,
      detail: result.ok
        ? result.hostKeyFingerprint
          ? `connected (${result.hostKeyType ?? 'unknown'} ${result.hostKeyFingerprint})`
          : 'connected'
        : result.error,
    });
    return result;
  }

  dispose(): void {
    this.challenges.dispose();
    this.engine.dispose();
  }
}

function renderHostsTable(hosts: SshHostSummary[]): string {
  if (hosts.length === 0) {
    return 'No SSH hosts configured. Use `open_ssh_console` to add hosts or import from ~/.ssh/config.';
  }
  const header = 'alias | host | port | user | auth | hostKey | proxy | forward | grant | env | tags | description';
  const sep = '--- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | ---';
  const rows = hosts.map((h) =>
    [
      h.alias,
      h.host,
      String(h.port),
      h.user,
      h.auth,
      h.hostKeyPolicy,
      h.proxyJump.length > 0 ? 'jump:' + h.proxyJump.join(',') : h.proxyCommandConfigured ? 'proxy-command' : '-',
      h.forwardAgent ? 'yes' : '-',
      h.effectiveGrant ?? 'ro',
      h.environment ?? '-',
      h.tags.length > 0 ? h.tags.join(',') : '-',
      h.description ?? '',
    ].join(' | '),
  );
  return [header, sep, ...rows].join('\n');
}

function renderExecResultSlim(result: ExecResult): { text: string; truncated: boolean } {
  const marker = result.timedOut ? '[timed out]' : `[exit code: ${result.exitCode ?? 'null'}]`;
  const parts: string[] = [marker];
  let truncated = false;
  let remaining = MODEL_EXEC_MAX_BYTES;

  if (result.stdout !== '') {
    const out = truncateUtf8(result.stdout, remaining);
    remaining = Math.max(0, remaining - out.keptBytes);
    if (out.truncated) truncated = true;
    parts.push(
      'stdout:\n' +
        out.text +
        (out.truncated ? `\n...[stdout truncated: kept ${out.keptBytes}/${out.originalBytes} bytes]` : ''),
    );
  }
  if (result.stderr !== '') {
    const budget = Math.max(2048, remaining);
    const err = truncateUtf8(result.stderr, budget);
    if (err.truncated) truncated = true;
    parts.push(
      'stderr:\n' +
        err.text +
        (err.truncated ? `\n...[stderr truncated: kept ${err.keptBytes}/${err.originalBytes} bytes]` : ''),
    );
  }
  if (result.error !== undefined) parts.push('error: ' + result.error);
  parts.push(`duration: ${result.durationMs} ms`);
  return { text: parts.join('\n'), truncated };
}

function renderClusterResultsSlim(results: ClusterResult[]): { text: string; truncated: boolean } {
  if (results.length === 0) return { text: 'No hosts matched the cluster selector.', truncated: false };
  let anyTruncated = false;
  const blocks = results.map((r) => {
    const status = r.ok ? 'ok' : r.timedOut ? 'timed out' : 'failed';
    const head = `### ${r.alias} — ${status} [exit code: ${r.exitCode ?? 'null'}]${r.durationMs !== undefined ? ` (${r.durationMs} ms)` : ''}`;
    const body: string[] = [head];
    let hostRemaining = MODEL_CLUSTER_HOST_MAX_BYTES;
    if (r.error) body.push(`error: ${r.error}`);
    if (r.stdout) {
      const out = truncateUtf8(r.stdout, hostRemaining);
      hostRemaining = Math.max(0, hostRemaining - out.keptBytes);
      if (out.truncated) anyTruncated = true;
      body.push(
        `stdout:\n${out.text}${out.truncated ? `\n...[truncated ${out.keptBytes}/${out.originalBytes} bytes]` : ''}`,
      );
    }
    if (r.stderr) {
      const err = truncateUtf8(r.stderr, Math.max(1024, hostRemaining));
      if (err.truncated) anyTruncated = true;
      body.push(
        `stderr:\n${err.text}${err.truncated ? `\n...[truncated ${err.keptBytes}/${err.originalBytes} bytes]` : ''}`,
      );
    }
    return body.join('\n');
  });

  const joined = blocks.join('\n\n');
  const capped = truncateUtf8(joined, MODEL_CLUSTER_TOTAL_MAX_BYTES);
  if (capped.truncated) {
    anyTruncated = true;
    return {
      text: `${capped.text}\n\n...[cluster output truncated at ${capped.keptBytes}/${capped.originalBytes} bytes]`,
      truncated: true,
    };
  }
  return { text: joined, truncated: anyTruncated };
}

export async function handleSshQueryAction(
  service: SshToolService,
  args: SshQueryActionArgs,
  projectKey: string = GLOBAL_PROJECT_KEY,
  signal?: AbortSignal,
): Promise<ModelActionResult> {
  switch (args.action) {
    case 'list_hosts': {
      const hosts = service.listHosts(projectKey, args.query);
      return {
        text: renderHostsTable(hosts),
        summary: { action: 'list_hosts', count: hosts.length, projectKey },
      };
    }
    case 'ls': {
      if (!args.alias) {
        throw new SshToolError('INVALID_ARGS', 'action "ls" requires "alias".');
      }
      const remotePath = args.remote_path?.trim() || '/';
      const res = await service.lsDetailed(args.alias, remotePath, {
        projectKey,
        actor: 'agent',
        maxEntries: MODEL_LS_MAX_ENTRIES,
      });
      const lines =
        res.entries.length === 0
          ? `(empty directory: ${res.path})`
          : res.entries
              .map(
                (e) =>
                  `${e.type === 'dir' ? 'd' : e.type === 'file' ? '-' : '?'}${e.isSymlink ? '@' : ' '} ${String(e.size).padStart(10)} ${e.name}`,
              )
              .join('\n');
      const footer = res.truncated
        ? `\n... (showing ${res.entries.length} of ${res.total} entries; refine path or use open_ssh_console SFTP tab)`
        : '';
      return {
        text: `${args.alias}:${res.path}\n${lines}${footer}`,
        summary: {
          action: 'ls',
          alias: args.alias,
          path: res.path,
          count: res.entries.length,
          total: res.total,
          truncated: res.truncated,
        },
      };
    }
    case 'test': {
      if (!args.alias) {
        throw new SshToolError('INVALID_ARGS', 'action "test" requires "alias".');
      }
      const res = await service.testHost(args.alias, projectKey, 'agent');
      const keyPart = res.hostKeyFingerprint
        ? `, hostKey=${res.hostKeyType ?? 'unknown'} ${res.hostKeyFingerprint}`
        : '';
      return {
        text: res.ok
          ? `Host '${args.alias}' reachable (${res.latencyMs ?? 0} ms${keyPart}).`
          : `Host '${args.alias}' connection failed: ${res.error ?? 'unknown error'}`,
        summary: {
          action: 'test',
          alias: args.alias,
          ok: res.ok,
          latencyMs: res.latencyMs,
          ...(res.hostKeyType ? { hostKeyType: res.hostKeyType } : {}),
          ...(res.hostKeyFingerprint ? { hostKeyFingerprint: res.hostKeyFingerprint } : {}),
        },
      };
    }
    case 'tunnel_list': {
      const tunnels = service.listTunnels(projectKey);
      const text =
        tunnels.length === 0
          ? 'No active SSH port-forward tunnels authorized for this project.'
          : tunnels
              .map((t) => `${t.id} | ${t.alias} | 127.0.0.1:${t.localPort} -> ${t.remoteHost}:${t.remotePort} [${t.state}]`)
              .join('\n');
      return {
        text,
        summary: { action: 'tunnel_list', count: tunnels.length },
      };
    }
    case 'exec_readonly': {
      if (!args.alias || !args.command) {
        throw new SshToolError('INVALID_ARGS', 'action "exec_readonly" requires both "alias" and "command".');
      }
      const res = await service.exec(args.alias, args.command, {
        projectKey,
        actor: 'agent',
        timeoutMs: args.timeout_ms,
        signal,
        forceReadOnly: true,
      });
      const rendered = renderExecResultSlim(res);
      return {
        text: rendered.text,
        summary: {
          action: 'exec_readonly',
          alias: args.alias,
          success: res.success,
          exitCode: res.exitCode,
          timedOut: res.timedOut,
          durationMs: res.durationMs,
          truncated: rendered.truncated,
        },
      };
    }
    case 'cluster_readonly': {
      if (!args.command) {
        throw new SshToolError(
          'INVALID_ARGS',
          'action "cluster_readonly" requires "command" and at least one of aliases / environment / tags.',
        );
      }
      const results = await service.cluster({
        command: args.command,
        aliases: args.aliases,
        environment: args.environment,
        tags: args.tags,
        timeoutMs: args.timeout_ms,
        maxWorkers: args.max_workers,
        projectKey,
        actor: 'agent',
        signal,
        forceReadOnly: true,
      });
      const rendered = renderClusterResultsSlim(results);
      const succeeded = results.filter((r) => r.ok).length;
      return {
        text: rendered.text,
        summary: {
          action: 'cluster_readonly',
          total: results.length,
          succeeded,
          failed: results.length - succeeded,
          truncated: rendered.truncated,
        },
      };
    }
    default:
      throw new SshToolError('INVALID_ARGS', `Unknown ssh_query action: ${String((args as { action?: unknown }).action)}`);
  }
}

export async function handleSshExecuteAction(
  service: SshToolService,
  args: SshExecuteActionArgs,
  projectKey: string = GLOBAL_PROJECT_KEY,
  signal?: AbortSignal,
): Promise<ModelActionResult> {
  switch (args.action) {
    case 'exec': {
      if (!args.alias || !args.command) {
        throw new SshToolError('INVALID_ARGS', 'action "exec" requires both "alias" and "command".');
      }
      const res = await service.exec(args.alias, args.command, {
        projectKey,
        actor: 'agent',
        timeoutMs: args.timeout_ms,
        challengeId: args.challenge_id,
        signal,
      });
      const rendered = renderExecResultSlim(res);
      return {
        text: rendered.text,
        summary: {
          action: 'exec',
          alias: args.alias,
          success: res.success,
          exitCode: res.exitCode,
          timedOut: res.timedOut,
          durationMs: res.durationMs,
          truncated: rendered.truncated,
        },
      };
    }
    case 'cluster': {
      if (!args.command) {
        throw new SshToolError(
          'INVALID_ARGS',
          'action "cluster" requires "command" and at least one of aliases / environment / tags.',
        );
      }
      const results = await service.cluster({
        command: args.command,
        aliases: args.aliases,
        environment: args.environment,
        tags: args.tags,
        timeoutMs: args.timeout_ms,
        maxWorkers: args.max_workers,
        projectKey,
        actor: 'agent',
        challengeId: args.challenge_id,
        signal,
      });
      const rendered = renderClusterResultsSlim(results);
      const succeeded = results.filter((r) => r.ok).length;
      return {
        text: rendered.text,
        summary: {
          action: 'cluster',
          total: results.length,
          succeeded,
          failed: results.length - succeeded,
          truncated: rendered.truncated,
        },
      };
    }
    case 'upload': {
      if (!args.alias || !args.local_path || !args.remote_path) {
        throw new SshToolError('INVALID_ARGS', 'action "upload" requires "alias", "local_path", and "remote_path".');
      }
      const res = await service.upload(args.alias, args.local_path, args.remote_path, {
        recursive: args.recursive,
        projectKey,
        actor: 'agent',
        challengeId: args.challenge_id,
      });
      return {
        text: `Uploaded ${res.files} file(s) (${res.bytes} bytes) from ${args.local_path} to ${args.alias}:${args.remote_path}`,
        summary: { action: 'upload', alias: args.alias, files: res.files, bytes: res.bytes },
      };
    }
    case 'download': {
      if (!args.alias || !args.remote_path || !args.local_path) {
        throw new SshToolError('INVALID_ARGS', 'action "download" requires "alias", "remote_path", and "local_path".');
      }
      const res = await service.download(args.alias, args.remote_path, args.local_path, {
        projectKey,
        actor: 'agent',
      });
      return {
        text: `Downloaded ${res.bytes} bytes from ${args.alias}:${args.remote_path} to ${args.local_path}`,
        summary: { action: 'download', alias: args.alias, bytes: res.bytes },
      };
    }
    case 'tunnel': {
      const sub = args.tunnel_action ?? 'list';
      if (sub === 'list') {
        return handleSshQueryAction(service, { action: 'tunnel_list' }, projectKey, signal);
      }
      if (sub === 'start') {
        if (!args.alias || !args.remote_port) {
          throw new SshToolError('INVALID_ARGS', 'tunnel start requires "alias" and "remote_port".');
        }
        const info = await service.startTunnel(args.alias, {
          remotePort: args.remote_port,
          remoteHost: args.remote_host,
          localPort: args.local_port,
          projectKey,
          actor: 'agent',
        });
        return {
          text: `Tunnel ${info.id} started: 127.0.0.1:${info.localPort} -> ${info.alias} (${info.remoteHost}:${info.remotePort})`,
          summary: {
            action: 'tunnel_start',
            id: info.id,
            alias: info.alias,
            localPort: info.localPort,
            remoteHost: info.remoteHost,
            remotePort: info.remotePort,
          },
        };
      }
      if (sub === 'stop') {
        if (!args.tunnel_id) {
          throw new SshToolError('INVALID_ARGS', 'tunnel stop requires "tunnel_id".');
        }
        const stopped = service.stopTunnel(args.tunnel_id, projectKey, 'agent');
        return {
          text: stopped ? `Tunnel ${args.tunnel_id} stopped.` : `Tunnel ${args.tunnel_id} not found.`,
          summary: { action: 'tunnel_stop', tunnel_id: args.tunnel_id, stopped },
        };
      }
      throw new SshToolError('INVALID_ARGS', `Unknown tunnel_action: ${String(sub)}`);
    }
    default:
      throw new SshToolError('INVALID_ARGS', `Unknown ssh_execute action: ${String((args as { action?: unknown }).action)}`);
  }
}

/** Unified backward-compatible dispatcher delegating to `handleSshQueryAction` / `handleSshExecuteAction`. */
export async function handleSshToolAction(
  service: SshToolService,
  args: SshToolActionArgs,
  projectKey: string = GLOBAL_PROJECT_KEY,
  signal?: AbortSignal,
): Promise<{ text: string; data: unknown }> {
  if (
    args.action === 'list_hosts' ||
    args.action === 'ls' ||
    args.action === 'test' ||
    args.action === 'tunnel_list' ||
    args.action === 'exec_readonly' ||
    args.action === 'cluster_readonly'
  ) {
    const res = await handleSshQueryAction(service, args as SshQueryActionArgs, projectKey, signal);
    return { text: res.text, data: res.summary };
  }
  const res = await handleSshExecuteAction(service, args as SshExecuteActionArgs, projectKey, signal);
  return { text: res.text, data: res.summary };
}
