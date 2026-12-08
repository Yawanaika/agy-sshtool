/**
 * SshToolService — core orchestrator enforcing:
 * - Optional project/global ro/rw grants (defaults to global 'rw', overridable per workspace/host)
 * - Remote shell danger classification + SHA-256 scope-bound one-time confirmation challenges
 * - Append-only audit log for every agent & console operation
 * - Connection pool, PTY sessions, SFTP, port-forward tunnels, and cluster execution
 */
import { SshEngine, resolveClusterTargets } from './engine/index.js';
import { ChallengeStore, classifyShellCommand } from './guard/index.js';
import type {
  ClusterResult,
  DangerLevel,
  ExecResult,
  GrantLevel,
  RemoteDirEntry,
  SshHostSummary,
  TestResult,
  TunnelInfo,
} from './protocol.js';
import { GLOBAL_PROJECT_KEY, normalizeProjectKey, SshToolStore } from './store/index.js';

export type SshErrorCode =
  | 'UNAUTHORIZED_PROJECT'
  | 'READ_ONLY'
  | 'NEEDS_CONFIRMATION'
  | 'NOT_FOUND'
  | 'INVALID_ARGS'
  | 'SSH_ERROR';

export class SshToolError extends Error {
  readonly code: SshErrorCode;
  readonly details?: Record<string, unknown>;

  constructor(code: SshErrorCode, message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = 'SshToolError';
    this.code = code;
    this.details = details;
  }
}

export interface SshToolActionArgs {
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
}

export class SshToolService {
  readonly store: SshToolStore;
  readonly engine: SshEngine;
  readonly challenges: ChallengeStore;

  constructor(store?: SshToolStore) {
    this.store = store ?? new SshToolStore();
    const ui = this.store.uiState.get();
    this.engine = new SshEngine(this.store.hosts, {
      connectTimeoutMs: ui.connectTimeoutMs,
    });
    this.challenges = new ChallengeStore();
  }

  effectiveGrant(projectKey: string, alias: string): GrantLevel {
    return this.store.grants.effectiveGrant(projectKey, alias);
  }

  private assertHostExists(alias: string): void {
    if (!alias || !this.store.hosts.find(alias)) {
      throw new SshToolError('NOT_FOUND', `SSH host alias '${alias}' not found. Configure it in AGY SSH Tool console first.`);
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
      this.store.audit.record({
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
        `Access to SSH host '${alias}' is denied for project '${projectKey}'. Open the SSH Tool console (open_ssh_console) -> Grants tab to adjust access.`,
        { alias, projectKey },
      );
    }
    if (required === 'rw' && grant === 'ro') {
      this.store.audit.record({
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
  ): DangerLevel {
    const verdict = classifyShellCommand(command);
    if (verdict.level === 'warning' && grant === 'ro') {
      this.store.audit.record({
        actor,
        projectKey,
        action,
        alias,
        command,
        dangerLevel: 'warning',
        outcome: 'denied',
        detail: verdict.reason ?? 'Write command blocked on ro grant',
      });
      throw new SshToolError(
        'READ_ONLY',
        `Command appears to modify remote state (${verdict.reason ?? 'write operation'}), which is blocked under read-only (ro) grant for '${alias ?? scopeKey}'.`,
        { alias, projectKey, grant, reason: verdict.reason },
      );
    }
    if (verdict.level === 'danger') {
      if (grant === 'ro') {
        this.store.audit.record({
          actor,
          projectKey,
          action,
          alias,
          command,
          dangerLevel: 'danger',
          outcome: 'denied',
          detail: `Dangerous command blocked on ro grant: ${verdict.reason ?? ''}`,
        });
        throw new SshToolError(
          'READ_ONLY',
          `Dangerous command blocked under read-only (ro) grant: ${verdict.reason ?? ''}`,
          { alias, projectKey, grant, reason: verdict.reason },
        );
      }
      if (challengeId && this.challenges.consume(challengeId, command, scopeKey)) {
        return 'danger';
      }
      const ch = this.challenges.issue(command, scopeKey);
      this.store.audit.record({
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
    },
  ): Promise<ExecResult> {
    this.assertHostExists(alias);
    const projectKey = normalizeProjectKey(options.projectKey);
    const grant = this.assertGrant(projectKey, alias, 'ro', options.actor, 'exec', command);
    const scopeKey = `exec:${projectKey}:${alias}`;
    const dangerLevel = this.enforceCommandGuard(
      command,
      scopeKey,
      grant,
      options.actor,
      projectKey,
      'exec',
      alias,
      options.challengeId,
    );

    const started = Date.now();
    try {
      const result = await this.engine.exec(alias, command, options.timeoutMs, options.signal);
      this.store.uiState.pushRecentCommand(command);
      this.store.audit.record({
        actor: options.actor,
        projectKey,
        action: 'exec',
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
      this.store.audit.record({
        actor: options.actor,
        projectKey,
        action: 'exec',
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
  }): Promise<ClusterResult[]> {
    const projectKey = normalizeProjectKey(options.projectKey);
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
    if (targets.length === 0) return [];

    // Check aggregate permission & command danger guard before dispatching to cluster
    const grants = targets.map((a) => ({ alias: a, grant: this.effectiveGrant(projectKey, a) }));
    const allowedAliases = new Set(grants.filter((g) => g.grant !== 'none').map((g) => g.alias));
    if (allowedAliases.size === 0) {
      throw new SshToolError(
        'UNAUTHORIZED_PROJECT',
        `None of the matched hosts (${targets.join(', ')}) are authorized for project '${projectKey}'.`,
      );
    }

    const verdict = classifyShellCommand(options.command);
    const needsRw = verdict.level === 'warning' || verdict.level === 'danger';
    const runnableAliases = new Set(
      grants.filter((g) => (needsRw ? g.grant === 'rw' : g.grant !== 'none')).map((g) => g.alias),
    );
    if (runnableAliases.size === 0) {
      throw new SshToolError(
        'READ_ONLY',
        `Command requires 'rw' grant, but matched hosts only have 'ro' or 'none' for project '${projectKey}'.`,
      );
    }

    const scopeKey = `cluster:${projectKey}:${[...runnableAliases].sort().join(',')}`;
    const dangerLevel = this.enforceCommandGuard(
      options.command,
      scopeKey,
      'rw',
      options.actor,
      projectKey,
      'cluster',
      [...runnableAliases].join(','),
      options.challengeId,
    );

    const started = Date.now();
    const results = await this.engine.cluster({
      command: options.command,
      aliases: options.aliases,
      environment: options.environment,
      tags: options.tags,
      timeoutMs: options.timeoutMs,
      maxWorkers: options.maxWorkers,
      signal: options.signal,
      allowAlias: (alias) => runnableAliases.has(alias),
    });

    this.store.uiState.pushRecentCommand(options.command);
    const okCount = results.filter((r) => r.ok).length;
    this.store.audit.record({
      actor: options.actor,
      projectKey,
      action: 'cluster',
      alias: targets.join(','),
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
    options: { recursive?: boolean; projectKey: string; actor: 'agent' | 'console' },
  ): Promise<{ bytes: number; files: number }> {
    this.assertHostExists(alias);
    const projectKey = normalizeProjectKey(options.projectKey);
    this.assertGrant(projectKey, alias, 'rw', options.actor, 'upload', `${localPath} -> ${remotePath}`);
    const started = Date.now();
    try {
      const res = await this.engine.upload(alias, localPath, remotePath, options.recursive === true);
      this.store.audit.record({
        actor: options.actor,
        projectKey,
        action: 'upload',
        alias,
        command: `${localPath} -> ${remotePath}`,
        dangerLevel: 'warning',
        outcome: 'ok',
        durationMs: Date.now() - started,
        detail: `${res.files} file(s), ${res.bytes} bytes`,
      });
      return res;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.store.audit.record({
        actor: options.actor,
        projectKey,
        action: 'upload',
        alias,
        command: `${localPath} -> ${remotePath}`,
        dangerLevel: 'warning',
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
    options: { projectKey: string; actor: 'agent' | 'console' },
  ): Promise<{ bytes: number }> {
    this.assertHostExists(alias);
    const projectKey = normalizeProjectKey(options.projectKey);
    this.assertGrant(projectKey, alias, 'ro', options.actor, 'download', `${remotePath} -> ${localPath}`);
    const started = Date.now();
    try {
      const res = await this.engine.download(alias, remotePath, localPath);
      this.store.audit.record({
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
      this.store.audit.record({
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

  async ls(
    alias: string,
    remotePath: string,
    options: { projectKey: string; actor: 'agent' | 'console' },
  ): Promise<RemoteDirEntry[]> {
    this.assertHostExists(alias);
    const projectKey = normalizeProjectKey(options.projectKey);
    this.assertGrant(projectKey, alias, 'ro', options.actor, 'ls', remotePath);
    try {
      return await this.engine.ls(alias, remotePath);
    } catch (err) {
      throw new SshToolError('SSH_ERROR', err instanceof Error ? err.message : String(err));
    }
  }

  async startTunnel(
    alias: string,
    opts: { remotePort: number; remoteHost?: string; localPort?: number; projectKey: string; actor: 'agent' | 'console' },
  ): Promise<TunnelInfo> {
    this.assertHostExists(alias);
    const projectKey = normalizeProjectKey(opts.projectKey);
    this.assertGrant(projectKey, alias, 'rw', opts.actor, 'tunnel_start', `${opts.remoteHost ?? '127.0.0.1'}:${opts.remotePort}`);
    try {
      const info = await this.engine.startTunnel(alias, {
        remotePort: opts.remotePort,
        remoteHost: opts.remoteHost,
        localPort: opts.localPort,
      });
      this.store.audit.record({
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
      this.store.audit.record({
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
    const stopped = this.engine.stopTunnel(id);
    this.store.audit.record({
      actor,
      projectKey: normalizeProjectKey(projectKey),
      action: 'tunnel_stop',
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
    this.store.audit.record({
      actor,
      projectKey: normProject,
      action: 'test',
      alias,
      dangerLevel: 'none',
      outcome: result.ok ? 'ok' : 'error',
      durationMs: result.latencyMs,
      detail: result.ok ? 'connected' : result.error,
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
  const header = 'alias | host | port | user | auth | proxy | forward | grant | env | tags | description';
  const sep = '--- | --- | --- | --- | --- | --- | --- | --- | --- | --- | ---';
  const rows = hosts.map((h) =>
    [
      h.alias,
      h.host,
      String(h.port),
      h.user,
      h.auth,
      h.proxyJump.length > 0 ? 'jump:' + h.proxyJump.join(',') : h.proxyCommandConfigured ? 'proxy-command' : '-',
      h.forwardAgent ? 'yes' : '-',
      h.effectiveGrant ?? 'rw',
      h.environment ?? '-',
      h.tags.length > 0 ? h.tags.join(',') : '-',
      h.description ?? '',
    ].join(' | '),
  );
  return [header, sep, ...rows].join('\n');
}

function renderExecResult(result: ExecResult): string {
  const marker = result.timedOut ? '[timed out]' : `[exit code: ${result.exitCode ?? 'null'}]`;
  const parts = [marker];
  if (result.stdout !== '') parts.push('stdout:\n' + result.stdout);
  if (result.stderr !== '') parts.push('stderr:\n' + result.stderr);
  if (result.error !== undefined) parts.push('error: ' + result.error);
  parts.push(`duration: ${result.durationMs} ms`);
  return parts.join('\n');
}

function renderClusterResults(results: ClusterResult[]): string {
  if (results.length === 0) return 'No hosts matched the cluster selector.';
  return results
    .map((r) => {
      const status = r.ok ? 'ok' : r.timedOut ? 'timed out' : 'failed';
      const head = `### ${r.alias} — ${status} [exit code: ${r.exitCode ?? 'null'}]${r.durationMs !== undefined ? ` (${r.durationMs} ms)` : ''}`;
      const body: string[] = [head];
      if (r.error) body.push(`error: ${r.error}`);
      if (r.stdout) body.push(`stdout:\n${r.stdout}`);
      if (r.stderr) body.push(`stderr:\n${r.stderr}`);
      return body.join('\n');
    })
    .join('\n\n');
}

export async function handleSshToolAction(
  service: SshToolService,
  args: SshToolActionArgs,
  projectKey: string = GLOBAL_PROJECT_KEY,
): Promise<{ text: string; data: unknown }> {
  switch (args.action) {
    case 'list_hosts': {
      const hosts = service.listHosts(projectKey, args.query);
      return { text: renderHostsTable(hosts), data: { hosts, projectKey } };
    }
    case 'exec': {
      if (!args.alias || !args.command) {
        throw new SshToolError('INVALID_ARGS', 'action "exec" requires both "alias" and "command".');
      }
      const res = await service.exec(args.alias, args.command, {
        projectKey,
        actor: 'agent',
        timeoutMs: args.timeout_ms,
        challengeId: args.challenge_id,
      });
      return { text: renderExecResult(res), data: res };
    }
    case 'cluster': {
      if (!args.command) {
        throw new SshToolError('INVALID_ARGS', 'action "cluster" requires "command" and at least one of aliases / environment / tags.');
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
      });
      return { text: renderClusterResults(results), data: { results } };
    }
    case 'upload': {
      if (!args.alias || !args.local_path || !args.remote_path) {
        throw new SshToolError('INVALID_ARGS', 'action "upload" requires "alias", "local_path", and "remote_path".');
      }
      const res = await service.upload(args.alias, args.local_path, args.remote_path, {
        recursive: args.recursive,
        projectKey,
        actor: 'agent',
      });
      return {
        text: `Uploaded ${res.files} file(s) (${res.bytes} bytes) from ${args.local_path} to ${args.alias}:${args.remote_path}`,
        data: res,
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
        data: res,
      };
    }
    case 'ls': {
      if (!args.alias) {
        throw new SshToolError('INVALID_ARGS', 'action "ls" requires "alias".');
      }
      const remotePath = args.remote_path?.trim() || '/';
      const entries = await service.ls(args.alias, remotePath, { projectKey, actor: 'agent' });
      const lines =
        entries.length === 0
          ? `(empty directory: ${remotePath})`
          : entries.map((e) => `${e.type === 'dir' ? 'd' : e.type === 'file' ? '-' : '?'} ${String(e.size).padStart(10)} ${e.name}`).join('\n');
      return { text: `${args.alias}:${remotePath}\n${lines}`, data: { path: remotePath, entries } };
    }
    case 'tunnel': {
      const sub = args.tunnel_action ?? 'list';
      if (sub === 'list') {
        const tunnels = service.engine.listTunnels();
        const text =
          tunnels.length === 0
            ? 'No active SSH port-forward tunnels.'
            : tunnels
                .map((t) => `${t.id} | ${t.alias} | 127.0.0.1:${t.localPort} -> ${t.remoteHost}:${t.remotePort} [${t.state}]`)
                .join('\n');
        return { text, data: { tunnels } };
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
          data: info,
        };
      }
      if (sub === 'stop') {
        if (!args.tunnel_id) {
          throw new SshToolError('INVALID_ARGS', 'tunnel stop requires "tunnel_id".');
        }
        const stopped = service.stopTunnel(args.tunnel_id, projectKey, 'agent');
        return {
          text: stopped ? `Tunnel ${args.tunnel_id} stopped.` : `Tunnel ${args.tunnel_id} not found.`,
          data: { stopped, tunnel_id: args.tunnel_id },
        };
      }
      throw new SshToolError('INVALID_ARGS', `Unknown tunnel_action: ${String(sub)}`);
    }
    case 'test': {
      if (!args.alias) {
        throw new SshToolError('INVALID_ARGS', 'action "test" requires "alias".');
      }
      const res = await service.testHost(args.alias, projectKey, 'agent');
      return {
        text: res.ok
          ? `Host '${args.alias}' reachable (${res.latencyMs ?? 0} ms).`
          : `Host '${args.alias}' connection failed: ${res.error ?? 'unknown error'}`,
        data: res,
      };
    }
    default:
      throw new SshToolError('INVALID_ARGS', `Unknown action: ${String((args as { action?: unknown }).action)}`);
  }
}
