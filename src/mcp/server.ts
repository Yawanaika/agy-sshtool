#!/usr/bin/env node
/**
 * agy-sshtool Native Antigravity MCP Server + MCP App (SEP-1865)
 *
 * Exposes:
 *  - Model tools (3 clean, role-separated tools):
 *      1. `ssh_query`   (read-only): list_hosts, ls, test, tunnel_list, exec_readonly, cluster_readonly
 *      2. `ssh_execute` (mutating):  exec, cluster, upload, download, tunnel
 *      3. `open_ssh_console`: opens the interactive AGY SSH Tool MCP App (aux_pane + global entrypoints)
 *  - App-only tools (`_meta.ui.visibility = ["app"]`, hidden from model):
 *      `app_state`, `app_hosts`, `app_keys`, `app_terminal`, `app_sftp`, `app_tunnels`, `app_cluster`, `app_grants`
 *  - UI Resource:
 *      `ui://agy-sshtool/app.html` (`text/html;profile=mcp-app`)
 */
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  ReadResourceRequestSchema,
  type Tool,
} from '@modelcontextprotocol/sdk/types.js';
import {
  APP_MIME_TYPE,
  APP_ONLY_META,
  createAppErr,
  createAppHtmlReader,
  createAppOk,
  createRootsResolver,
  isDirectEntrypoint,
  parseCliFlag,
  readPackageVersion,
  resolveModelProjectPath,
  setupGracefulShutdown,
  truncateUtf8,
} from 'agy-plugin-kit/mcp';
import { z } from 'zod';
import {
  handleSshExecuteAction,
  handleSshQueryAction,
  SshToolError,
  SshToolService,
  type SshExecuteActionArgs,
  type SshQueryActionArgs,
} from '../manager.js';
import type { ClusterResult, ExecResult, HostPayload, SshKeyPayload, UiState } from '../protocol.js';
import { GLOBAL_PROJECT_KEY, SshToolStore } from '../store/index.js';

export const APP_RESOURCE_URI = 'ui://agy-sshtool/app.html';
export { APP_MIME_TYPE };

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_APP_HTML_PATH = path.resolve(__dirname, '../app/index.html');
const PKG_VERSION = readPackageVersion(import.meta.url, '../../package.json', '1.2.2');

const CONSOLE_EXEC_MAX_BYTES = 256 * 1024;
const CONSOLE_CLUSTER_HOST_MAX_BYTES = 64 * 1024;
const CONSOLE_CLUSTER_TOTAL_MAX_BYTES = 512 * 1024;

const readAppHtml = createAppHtmlReader(DEFAULT_APP_HTML_PATH, 'AGY_SSHTOOL_APP_HTML', 'AGY SSH Tool');

// --- Zod Schemas ---

const SshQueryArgsSchema = z.object({
  action: z.enum(['list_hosts', 'ls', 'test', 'tunnel_list', 'exec_readonly', 'cluster_readonly']),
  project_path: z.string().optional(),
  query: z.string().optional(),
  alias: z.string().optional(),
  remote_path: z.string().optional(),
  command: z.string().optional(),
  timeout_ms: z.number().int().min(100).max(600_000).optional(),
  aliases: z.array(z.string()).optional(),
  environment: z.string().optional(),
  tags: z.array(z.string()).optional(),
  max_workers: z.number().int().min(1).max(32).optional(),
});

const SshExecuteArgsSchema = z.object({
  action: z.enum(['exec', 'cluster', 'upload', 'download', 'tunnel']),
  project_path: z.string().optional(),
  alias: z.string().optional(),
  command: z.string().optional(),
  timeout_ms: z.number().int().min(100).max(600_000).optional(),
  aliases: z.array(z.string()).optional(),
  environment: z.string().optional(),
  tags: z.array(z.string()).optional(),
  max_workers: z.number().int().min(1).max(32).optional(),
  local_path: z.string().optional(),
  remote_path: z.string().optional(),
  recursive: z.boolean().optional(),
  tunnel_action: z.enum(['start', 'list', 'stop']).optional(),
  remote_port: z.number().int().min(1).max(65535).optional(),
  remote_host: z.string().optional(),
  local_port: z.number().int().min(0).max(65535).optional(),
  tunnel_id: z.string().optional(),
  challenge_id: z.string().optional(),
});

const OpenConsoleArgsSchema = z.object({
  tab: z.enum(['hosts', 'terminal', 'transfer', 'tunnels', 'cluster', 'keys', 'grants', 'audit']).optional(),
  alias: z.string().optional(),
  remote_path: z.string().optional(),
  project_path: z.string().optional(),
});

const AppStateArgsSchema = z.object({
  op: z.enum(['get', 'patch']),
  patch: z.record(z.string(), z.unknown()).optional(),
});

const AppHostsArgsSchema = z.object({
  op: z.enum([
    'list',
    'create',
    'update',
    'delete',
    'test',
    'test_many',
    'import_ssh_config',
    'export_bundle',
    'import_bundle',
    'known_hosts_list',
    'known_hosts_remove',
  ]),
  alias: z.string().optional(),
  aliases: z.array(z.string()).optional(),
  query: z.string().optional(),
  payload: z.record(z.string(), z.unknown()).optional(),
  config_path: z.string().optional(),
  passphrase: z.string().optional(),
  bundle: z.unknown().optional(),
  overwrite: z.boolean().optional(),
  host_port: z.string().optional(),
});

const AppKeysArgsSchema = z.object({
  op: z.enum(['list', 'create', 'update', 'delete']),
  id: z.string().optional(),
  payload: z.record(z.string(), z.unknown()).optional(),
  force: z.boolean().optional(),
});

const AppTerminalArgsSchema = z.object({
  op: z.enum(['list', 'open', 'attach', 'write', 'poll', 'resize', 'close', 'auth_response', 'snapshot']),
  alias: z.string().optional(),
  session_id: z.string().optional(),
  cols: z.number().optional(),
  rows: z.number().optional(),
  data: z.string().optional(),
  after_seq: z.number().optional(),
  after_auth_seq: z.number().int().min(0).optional(),
  wait_ms: z.number().optional(),
  responses: z.array(z.string()).optional(),
});

const AppSftpArgsSchema = z.object({
  op: z.enum(['ls', 'mkdir', 'remove', 'upload_local', 'upload_base64', 'download_local', 'download_base64']),
  alias: z.string(),
  remote_path: z.string().optional(),
  local_path: z.string().optional(),
  recursive: z.boolean().optional(),
  is_dir: z.boolean().optional(),
  content_base64: z.string().optional(),
});

const AppTunnelsArgsSchema = z.object({
  op: z.enum(['list', 'start', 'stop']),
  alias: z.string().optional(),
  remote_port: z.number().int().min(1).max(65535).optional(),
  remote_host: z.string().optional(),
  local_port: z.number().int().min(0).max(65535).optional(),
  tunnel_id: z.string().optional(),
});

const AppClusterArgsSchema = z.object({
  op: z.enum(['run', 'exec_single']),
  alias: z.string().optional(),
  command: z.string(),
  aliases: z.array(z.string()).optional(),
  environment: z.string().optional(),
  tags: z.array(z.string()).optional(),
  timeout_ms: z.number().int().min(100).max(600_000).optional(),
  max_workers: z.number().int().min(1).max(32).optional(),
  challenge_id: z.string().optional(),
  project_path: z.string().optional(),
});

const AppGrantsArgsSchema = z.discriminatedUnion('op', [
  z.object({ op: z.literal('get') }),
  z.object({ op: z.literal('set_global_default'), level: z.enum(['rw', 'ro', 'none']) }),
  z.object({
    op: z.literal('set_grant'),
    project_key: z.string().default('*'),
    target: z.string().default('*'),
    level: z.enum(['rw', 'ro', 'deny']),
  }),
  z.object({
    op: z.literal('remove_grant'),
    project_key: z.string().default('*'),
    target: z.string().default('*'),
  }),
  z.object({
    op: z.literal('audit_list'),
    limit: z.number().int().min(1).max(1000).optional(),
    alias: z.string().optional(),
    outcome: z.enum(['ok', 'denied', 'needs_confirmation', 'error']).optional(),
    danger_level: z.enum(['danger', 'warning', 'none']).optional(),
    query: z.string().optional(),
  }),
]);

function parseArgs<T>(schema: z.ZodType<T>, raw: unknown, toolName: string): T {
  const parsed = schema.safeParse(raw);
  if (!parsed.success) {
    const details = parsed.error.issues
      .map((i) => `${i.path.length > 0 ? i.path.join('.') + ': ' : ''}${i.message}`)
      .join('; ');
    throw new SshToolError('INVALID_ARGS', `Invalid arguments for ${toolName}: ${details}`);
  }
  return parsed.data;
}

const APP_TOOL_META = APP_ONLY_META as unknown as Tool['_meta'];

const TOOLS: Tool[] = [
  {
    name: 'ssh_query',
    description: `AGY SSH Tool (Read-Only Inspect) — inspect configured remote SSH hosts, browse SFTP directories, test reachability, list active tunnels, and run strictly read-only diagnostics.

Security Model:
- New installs default to 'ro' (read-only), and 'prod' hosts default to 'none' (denied) until explicitly authorized in open_ssh_console -> Grants.
- 'exec_readonly' and 'cluster_readonly' ALWAYS enforce the strict read-only command allowlist even on 'rw'-granted hosts; any write/mutating or dangerous command is rejected and must use 'ssh_execute'.
- All operations target REMOTE SSH hosts only, never local files/shells.

Actions:
- list_hosts: list configured SSH hosts with effective grant (query?).
- ls: list entries in a remote directory via SFTP (alias, remote_path?, capped at 300 entries).
- test: verify SSH connectivity, host key fingerprint (when host key verification is enabled), and measure latency (alias).
- tunnel_list: list active 127.0.0.1 port-forward tunnels authorized for this project.
- exec_readonly: run a read-only inspection command on one host (alias, command, timeout_ms?).
- cluster_readonly: run a read-only inspection command concurrently across hosts (command, aliases?/environment?/tags?, timeout_ms?, max_workers?).`,
    annotations: {
      title: 'SSH Inspect (Read-Only)',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        action: {
          type: 'string',
          enum: ['list_hosts', 'ls', 'test', 'tunnel_list', 'exec_readonly', 'cluster_readonly'],
          description: 'Read-only SSH inspection action.',
        },
        project_path: {
          type: 'string',
          description: 'Optional workspace path for grant scoping (converged to active MCP root).',
        },
        query: { type: 'string', description: 'Optional fuzzy filter for list_hosts.' },
        alias: { type: 'string', description: 'Configured SSH host alias from list_hosts.' },
        remote_path: { type: 'string', description: 'Absolute path on the REMOTE host (for ls, defaults to /).' },
        command: { type: 'string', description: 'Read-only shell command (for exec_readonly / cluster_readonly).' },
        timeout_ms: { type: 'number', description: 'Remote command timeout in ms (default 60000).' },
        aliases: { type: 'array', items: { type: 'string' }, description: 'Target host aliases (for cluster_readonly).' },
        environment: { type: 'string', description: 'Target environment filter (for cluster_readonly).' },
        tags: { type: 'array', items: { type: 'string' }, description: 'Target tag filters, all must match.' },
        max_workers: { type: 'number', description: 'Max concurrent hosts for cluster_readonly (1..32, default 8).' },
      },
      required: ['action'],
    },
  },
  {
    name: 'ssh_execute',
    description: `AGY SSH Tool (Write / Transfer / Tunnel) — execute mutating remote shell commands, cluster operations, SFTP uploads/downloads, and local 127.0.0.1 port-forward tunnels.

Security & Authorization Model:
- Requires 'rw' grant for write commands, uploads, and tunnels (new installs default to 'ro'; 'prod' hosts default to 'none' until explicitly granted in Grants tab).
- Destructive shell commands (rm -rf, split rm -r -f, mkfs, dd of=/dev/, shutdown/reboot, firewall flush, inline python/perl/node/sh -c, eval, find -delete, rsync --delete, curl -d/-F/-T/--json, etc.) and uploads targeting critical remote system/auth paths (/etc/sudoers, /etc/sudoers.d/, /etc/ssh/sshd_config, /etc/ssh/sshd_config.d/, /etc/crontab, /etc/cron.d/, /etc/systemd/system/, /etc/ld.so.preload, /etc/pam.d/, /etc/profile.d/, /etc/passwd, /etc/shadow, */.ssh/authorized_keys, */.ssh/authorized_keys2) return NEEDS_CONFIRMATION with a one-time SHA-256 challengeId (5-min TTL). NEVER retry without explicit user approval!
- Agent SFTP upload/download blocks sensitive local credential and system paths (~/.ssh, ~/.aws, ~/.gnupg, plugin dataDir, ~/.zshrc, /etc, etc.).
- Operates exclusively on configured REMOTE SSH hosts, never local shells.

Actions:
- exec: run a shell command on one remote host (alias, command, timeout_ms?, challenge_id?).
- cluster: run one command concurrently across multiple hosts (command, aliases?/environment?/tags?, timeout_ms?, max_workers?, challenge_id?).
- upload: upload local file or directory to an absolute remote path (alias, local_path, remote_path, recursive?, challenge_id?). Critical remote paths require NEEDS_CONFIRMATION approval.
- download: download a remote file from an absolute remote path to a local path (alias, remote_path, local_path).
- tunnel: manage local 127.0.0.1 port-forward tunnels (tunnel_action: start|list|stop, alias?, remote_port?, remote_host?, local_port?, tunnel_id?).`,
    annotations: {
      title: 'SSH Execute (Write / Transfer / Tunnel)',
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        action: {
          type: 'string',
          enum: ['exec', 'cluster', 'upload', 'download', 'tunnel'],
          description: 'Mutating SSH operation to perform.',
        },
        project_path: {
          type: 'string',
          description: 'Optional workspace path for grant scoping (converged to active MCP root).',
        },
        alias: { type: 'string', description: 'Configured SSH host alias from ssh_query(list_hosts).' },
        command: { type: 'string', description: 'Shell command to execute remotely (for exec / cluster).' },
        timeout_ms: { type: 'number', description: 'Remote command timeout in ms (default 60000).' },
        aliases: { type: 'array', items: { type: 'string' }, description: 'Target host aliases (for cluster).' },
        environment: { type: 'string', description: 'Target environment filter (for cluster).' },
        tags: { type: 'array', items: { type: 'string' }, description: 'Target tag filters, all must match (for cluster).' },
        max_workers: { type: 'number', description: 'Max concurrent hosts for cluster (1..32, default 8).' },
        local_path: { type: 'string', description: 'Absolute local file or directory path on THIS machine (upload/download).' },
        remote_path: { type: 'string', description: 'Absolute path on the REMOTE host (upload/download).' },
        recursive: { type: 'boolean', description: 'Upload a local directory recursively (default false).' },
        tunnel_action: { type: 'string', enum: ['start', 'list', 'stop'], description: 'Tunnel sub-action.' },
        remote_port: { type: 'number', description: 'Remote target port (1..65535) for tunnel start.' },
        remote_host: { type: 'string', description: 'Remote target host (default 127.0.0.1) for tunnel start.' },
        local_port: { type: 'number', description: 'Optional local 127.0.0.1 listen port (0/omit for ephemeral).' },
        tunnel_id: { type: 'string', description: 'Tunnel ID (e.g. tun-1) for tunnel stop.' },
        challenge_id: {
          type: 'string',
          description: 'One-time challengeId from NEEDS_CONFIRMATION after explicit user confirmation.',
        },
      },
      required: ['action'],
    },
  },
  {
    name: 'open_ssh_console',
    description:
      'Open the interactive AGY SSH Tool console in the side pane (or global sidebar): manage SSH hosts & ~/.ssh/config import, multi-tab xterm.js PTY terminal over MCP, visual SFTP browser & transfer, local port-forward tunnels, cluster execution, managed keys, project grants, and audit log.',
    annotations: {
      title: 'Open SSH Console',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        tab: {
          type: 'string',
          enum: ['hosts', 'terminal', 'transfer', 'tunnels', 'cluster', 'keys', 'grants', 'audit'],
          description: 'Optional initial console tab.',
        },
        alias: { type: 'string', description: 'Optional host alias to pre-select.' },
        remote_path: { type: 'string', description: 'Optional remote directory path for SFTP tab.' },
        project_path: { type: 'string', description: 'Optional workspace path to focus.' },
      },
    },
    _meta: {
      ui: { resourceUri: APP_RESOURCE_URI },
      'com.google.antigravity/ui': {
        entrypoints: [
          { type: 'aux_pane', title: 'SSH Tool', hideFloatingComposer: true },
          { type: 'global', title: 'SSH Tool' },
        ],
      },
    },
  },
  // --- App-only tools (hidden from model) ---
  {
    name: 'app_state',
    description: 'Get or update AGY SSH Tool MCP App UI state and runtime settings.',
    annotations: {
      title: 'App UI State',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        op: { type: 'string', enum: ['get', 'patch'] },
        patch: { type: 'object' },
      },
      required: ['op'],
    },
    _meta: APP_TOOL_META,
  },
  {
    name: 'app_hosts',
    description: 'Manage SSH hosts, known host fingerprints, connection tests, ~/.ssh/config import, and encrypted export/import.',
    annotations: {
      title: 'Manage SSH Hosts',
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        op: {
          type: 'string',
          enum: [
            'list',
            'create',
            'update',
            'delete',
            'test',
            'test_many',
            'import_ssh_config',
            'export_bundle',
            'import_bundle',
            'known_hosts_list',
            'known_hosts_remove',
          ],
        },
        alias: { type: 'string' },
        aliases: { type: 'array', items: { type: 'string' } },
        query: { type: 'string' },
        payload: { type: 'object' },
        config_path: { type: 'string' },
        passphrase: { type: 'string' },
        bundle: { type: 'object' },
        overwrite: { type: 'boolean' },
        host_port: { type: 'string' },
      },
      required: ['op'],
    },
    _meta: APP_TOOL_META,
  },
  {
    name: 'app_keys',
    description: 'Manage stored SSH private keys.',
    annotations: {
      title: 'Manage SSH Keys',
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        op: { type: 'string', enum: ['list', 'create', 'update', 'delete'] },
        id: { type: 'string' },
        payload: { type: 'object' },
        force: { type: 'boolean' },
      },
      required: ['op'],
    },
    _meta: APP_TOOL_META,
  },
  {
    name: 'app_terminal',
    description: 'Pure-MCP interactive PTY terminal session control (open, attach, write, poll, resize, close, auth_response, list, snapshot).',
    annotations: {
      title: 'Interactive PTY Terminal',
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        op: {
          type: 'string',
          enum: ['list', 'open', 'attach', 'write', 'poll', 'resize', 'close', 'auth_response', 'snapshot'],
        },
        alias: { type: 'string' },
        session_id: { type: 'string' },
        cols: { type: 'number' },
        rows: { type: 'number' },
        data: { type: 'string' },
        after_seq: { type: 'number' },
        after_auth_seq: { type: 'number' },
        wait_ms: { type: 'number' },
        responses: { type: 'array', items: { type: 'string' } },
      },
      required: ['op'],
    },
    _meta: APP_TOOL_META,
  },
  {
    name: 'app_sftp',
    description: 'Visual SFTP directory browsing and file upload/download.',
    annotations: {
      title: 'SFTP File Browser & Transfer',
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        op: {
          type: 'string',
          enum: ['ls', 'mkdir', 'remove', 'upload_local', 'upload_base64', 'download_local', 'download_base64'],
        },
        alias: { type: 'string' },
        remote_path: { type: 'string' },
        local_path: { type: 'string' },
        recursive: { type: 'boolean' },
        is_dir: { type: 'boolean' },
        content_base64: { type: 'string' },
      },
      required: ['op', 'alias'],
    },
    _meta: APP_TOOL_META,
  },
  {
    name: 'app_tunnels',
    description: 'Manage local 127.0.0.1 SSH port-forward tunnels.',
    annotations: {
      title: 'SSH Port-Forward Tunnels',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        op: { type: 'string', enum: ['list', 'start', 'stop'] },
        alias: { type: 'string' },
        remote_port: { type: 'number' },
        remote_host: { type: 'string' },
        local_port: { type: 'number' },
        tunnel_id: { type: 'string' },
      },
      required: ['op'],
    },
    _meta: APP_TOOL_META,
  },
  {
    name: 'app_cluster',
    description: 'Run single-host or cluster shell commands from the console with danger guard enforcement.',
    annotations: {
      title: 'Cluster Command Execution',
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        op: { type: 'string', enum: ['run', 'exec_single'] },
        alias: { type: 'string' },
        command: { type: 'string' },
        aliases: { type: 'array', items: { type: 'string' } },
        environment: { type: 'string' },
        tags: { type: 'array', items: { type: 'string' } },
        timeout_ms: { type: 'number' },
        max_workers: { type: 'number' },
        challenge_id: { type: 'string' },
        project_path: { type: 'string' },
      },
      required: ['op', 'command'],
    },
    _meta: APP_TOOL_META,
  },
  {
    name: 'app_grants',
    description: 'Manage project/global grants and inspect audit logs.',
    annotations: {
      title: 'Manage Project Grants & Audit',
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        op: { type: 'string', enum: ['get', 'set_global_default', 'set_grant', 'remove_grant', 'audit_list'] },
        level: { type: 'string' },
        project_key: { type: 'string' },
        target: { type: 'string' },
        limit: { type: 'number' },
        alias: { type: 'string' },
        outcome: { type: 'string' },
        danger_level: { type: 'string' },
        query: { type: 'string' },
      },
      required: ['op'],
    },
    _meta: APP_TOOL_META,
  },
];

function okApp(data: unknown) {
  return createAppOk(data);
}

/**
 * Avoid double-serializing large binary/cluster payloads into `content[0].text`;
 * `AgyAppBridge.callTool` consumes `structuredContent` directly while `text` stays compact.
 */
function okAppSummary(data: unknown, summary: Record<string, unknown>) {
  return {
    content: [{ type: 'text' as const, text: JSON.stringify({ ok: true, summary }) }],
    structuredContent: { ok: true, data },
  };
}

function capExecResultForConsole(res: ExecResult): { result: ExecResult; truncated: boolean } {
  const out = truncateUtf8(res.stdout, CONSOLE_EXEC_MAX_BYTES);
  const err = truncateUtf8(res.stderr, CONSOLE_EXEC_MAX_BYTES);
  const truncated = out.truncated || err.truncated;
  if (!truncated) return { result: res, truncated: false };
  return {
    result: {
      ...res,
      stdout: out.truncated ? `${out.text}\n...[stdout truncated: kept ${out.keptBytes}/${out.originalBytes} bytes]` : res.stdout,
      stderr: err.truncated ? `${err.text}\n...[stderr truncated: kept ${err.keptBytes}/${err.originalBytes} bytes]` : res.stderr,
    },
    truncated: true,
  };
}

function capClusterResultsForConsole(results: ClusterResult[]): { results: ClusterResult[]; truncated: boolean } {
  let remainingTotal = CONSOLE_CLUSTER_TOTAL_MAX_BYTES;
  let anyTruncated = false;
  const capped = results.map((r) => {
    let hostBudget = Math.min(CONSOLE_CLUSTER_HOST_MAX_BYTES, remainingTotal);
    let stdout = r.stdout;
    let stderr = r.stderr;

    if (stdout) {
      const out = truncateUtf8(stdout, hostBudget);
      hostBudget = Math.max(0, hostBudget - out.keptBytes);
      remainingTotal = Math.max(0, remainingTotal - out.keptBytes);
      if (out.truncated) {
        anyTruncated = true;
        stdout = `${out.text}\n...[truncated ${out.keptBytes}/${out.originalBytes} bytes]`;
      }
    }
    if (stderr) {
      const errBudget = Math.min(Math.max(hostBudget, Math.min(4096, remainingTotal)), remainingTotal);
      const err = truncateUtf8(stderr, errBudget);
      remainingTotal = Math.max(0, remainingTotal - err.keptBytes);
      if (err.truncated) {
        anyTruncated = true;
        stderr = `${err.text}\n...[truncated ${err.keptBytes}/${err.originalBytes} bytes]`;
      }
    }
    return {
      ...r,
      ...(stdout !== undefined ? { stdout } : {}),
      ...(stderr !== undefined ? { stderr } : {}),
    };
  });
  return { results: capped, truncated: anyTruncated };
}

function errApp(err: unknown) {
  if (err instanceof SshToolError) {
    return createAppErr(err.code, err.message, {
      ...(err.details ? { details: err.details } : {}),
      ...(err.details?.challengeId ? { challengeId: err.details.challengeId } : {}),
      ...(err.details?.reason ? { reason: err.details.reason } : {}),
    });
  }
  const msg = err instanceof Error ? err.message : String(err);
  return createAppErr('SSH_ERROR', msg);
}

function buildFullPanelState(
  service: SshToolService,
  roots: string[],
  activeProject: string,
  initial?: Record<string, unknown>,
) {
  const uiState = service.store.uiState.get();
  const hosts = service.store.hosts.list().map((h) => ({
    ...service.store.hosts.panelSummarize(h),
    effectiveGrant: service.effectiveGrant(activeProject, h.alias),
  }));
  return {
    hosts,
    keys: service.store.hosts.listKeys(),
    tunnels: service.listTunnels(activeProject, { includeAllForConsole: true }),
    terminals: service.engine.terminals.list(),
    grants: service.store.grants.getConfig(),
    uiState,
    roots,
    activeProject,
    dataDir: service.store.dataDir,
    ...(initial ? { initial } : {}),
  };
}

export function createSshToolServer(dataDir?: string): { server: Server; service: SshToolService } {
  const store = new SshToolStore(dataDir);
  const service = new SshToolService(store);

  const server = new Server(
    { name: 'agy-sshtool', version: PKG_VERSION },
    { capabilities: { tools: {}, resources: {} } },
  );

  const rootsResolver = createRootsResolver(server);

  const resolveActiveProject = async (requested?: string): Promise<{ roots: string[]; projectKey: string }> => {
    const roots = await rootsResolver.getRoots();
    const ui = service.store.uiState.get();
    const projectKey = resolveModelProjectPath(requested, roots, {
      envProject: process.env['AGY_SSHTOOL_PROJECT'],
      fallbackActive: ui.activeProject,
      trustRequestedWhenNoRoots: false,
    });
    return { roots, projectKey };
  };

  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));

  server.setRequestHandler(ListResourcesRequestSchema, async () => ({
    resources: [
      {
        uri: APP_RESOURCE_URI,
        name: 'AGY SSH Tool Console',
        description: 'Interactive SSH host manager, xterm.js terminal, SFTP browser, tunnels, cluster & audit console',
        mimeType: APP_MIME_TYPE,
        _meta: { ui: { prefersBorder: false } },
      },
    ],
  }));

  server.setRequestHandler(ReadResourceRequestSchema, async (req) => {
    if (req.params.uri !== APP_RESOURCE_URI) {
      throw new Error(`Unknown resource URI: ${req.params.uri}`);
    }
    return {
      contents: [
        {
          uri: APP_RESOURCE_URI,
          mimeType: APP_MIME_TYPE,
          text: readAppHtml(),
          _meta: { ui: { prefersBorder: false } },
        },
      ],
    };
  });

  server.setRequestHandler(CallToolRequestSchema, async (req, extra) => {
    const name = req.params.name;
    const rawArgs = (req.params.arguments ?? {}) as Record<string, unknown>;
    const signal = extra?.signal;

    try {
      // --- Model tools ---
      if (name === 'ssh_query') {
        const parsed = parseArgs(SshQueryArgsSchema, rawArgs, 'ssh_query');
        const { projectKey } = await resolveActiveProject(parsed.project_path);
        const res = await handleSshQueryAction(service, parsed as SshQueryActionArgs, projectKey, signal);
        return {
          content: [{ type: 'text' as const, text: res.text }],
          structuredContent: { ok: true, ...res.summary },
        };
      }

      if (name === 'ssh_execute') {
        const parsed = parseArgs(SshExecuteArgsSchema, rawArgs, 'ssh_execute');
        const { projectKey } = await resolveActiveProject(parsed.project_path);
        const res = await handleSshExecuteAction(service, parsed as SshExecuteActionArgs, projectKey, signal);
        return {
          content: [{ type: 'text' as const, text: res.text }],
          structuredContent: { ok: true, ...res.summary },
        };
      }

      if (name === 'open_ssh_console') {
        const parsed = parseArgs(OpenConsoleArgsSchema, rawArgs, 'open_ssh_console');
        const { roots, projectKey } = await resolveActiveProject(parsed.project_path);
        const state = buildFullPanelState(service, roots, projectKey, parsed as Record<string, unknown>);
        return {
          content: [
            {
              type: 'text' as const,
              text: `Opened AGY SSH Tool console (${state.hosts.length} hosts, ${state.tunnels.length} active tunnels, ${state.terminals.length} terminal sessions).`,
            },
          ],
          structuredContent: state,
        };
      }

      // --- App-only tool handlers ---
      if (name === 'app_state') {
        const parsed = parseArgs(AppStateArgsSchema, rawArgs, 'app_state');
        if (parsed.op === 'patch' && parsed.patch) {
          const updated = service.store.uiState.patch(parsed.patch as Partial<UiState>);
          service.engine.setConnectTimeout(updated.connectTimeoutMs);
        }
        const { roots, projectKey } = await resolveActiveProject();
        return okApp(buildFullPanelState(service, roots, projectKey));
      }

      if (name === 'app_hosts') {
        const parsed = parseArgs(AppHostsArgsSchema, rawArgs, 'app_hosts');
        const { projectKey: activeProject } = await resolveActiveProject();

        if (parsed.op === 'list') {
          const hosts = service.store.hosts.list(parsed.query).map((h) => ({
            ...service.store.hosts.panelSummarize(h),
            effectiveGrant: service.effectiveGrant(activeProject, h.alias),
          }));
          return okApp({ hosts });
        }
        if (parsed.op === 'create') {
          const entry = service.store.hosts.create((parsed.payload ?? {}) as unknown as HostPayload);
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'host_create',
            alias: entry.alias,
            dangerLevel: 'none',
            outcome: 'ok',
            detail: `${entry.user}@${entry.host}:${entry.port}`,
          });
          return okApp({ host: service.store.hosts.panelSummarize(entry) });
        }
        if (parsed.op === 'update') {
          const alias = parsed.alias ?? '';
          const { entry, connectionChanged } = service.store.hosts.update(
            alias,
            (parsed.payload ?? {}) as unknown as HostPayload,
          );
          if (connectionChanged) service.dropAliasAndDependents(alias);
          const revoked = service.enforceGrantRevocations(activeProject);
          const revokeDetail =
            revoked.stoppedTunnels > 0 || revoked.closedTerminals > 0
              ? `; revoked ${revoked.stoppedTunnels} tunnel(s), ${revoked.closedTerminals} terminal(s)`
              : '';
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'host_update',
            alias,
            dangerLevel: 'none',
            outcome: 'ok',
            detail: (connectionChanged ? 'connection config updated (pool recycled)' : 'metadata updated') + revokeDetail,
          });
          return okApp({ host: service.store.hosts.panelSummarize(entry), connectionChanged, revoked });
        }
        if (parsed.op === 'delete') {
          const alias = parsed.alias ?? '';
          service.dropAliasAndDependents(alias);
          const deleted = service.store.hosts.delete(alias);
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'host_delete',
            alias,
            dangerLevel: 'warning',
            outcome: deleted ? 'ok' : 'error',
          });
          return okApp({ deleted });
        }
        if (parsed.op === 'test') {
          const alias = parsed.alias ?? '';
          const result = await service.testHost(alias, activeProject, 'console');
          return okApp({ alias, result });
        }
        if (parsed.op === 'test_many') {
          const aliases = [...new Set(parsed.aliases ?? [])];
          const results: Record<string, unknown> = {};
          const queue = [...aliases];
          const workers = Math.min(8, queue.length);
          await Promise.all(
            Array.from({ length: workers }, async () => {
              while (queue.length > 0) {
                const a = queue.shift()!;
                try {
                  results[a] = await service.testHost(a, activeProject, 'console');
                } catch (err) {
                  results[a] = { ok: false, error: err instanceof Error ? err.message : String(err) };
                }
              }
            }),
          );
          return okApp({ results });
        }
        if (parsed.op === 'import_ssh_config') {
          const res = service.store.hosts.importFromSshConfig(parsed.config_path);
          const warnParts: string[] = [];
          if (res.securityWarnings && res.securityWarnings.proxyCommandAliases.length > 0) {
            warnParts.push(`proxyCommand=[${res.securityWarnings.proxyCommandAliases.join(',')}]`);
          }
          if (res.securityWarnings && res.securityWarnings.forwardAgentAliases.length > 0) {
            warnParts.push(`forwardAgent=[${res.securityWarnings.forwardAgentAliases.join(',')}]`);
          }
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'import_ssh_config',
            dangerLevel: warnParts.length > 0 ? 'warning' : 'none',
            outcome: 'ok',
            detail: `imported=${res.imported.length}, skipped=${res.skipped.length}${warnParts.length > 0 ? '; warnings: ' + warnParts.join(' ') : ''}`,
          });
          return okApp(res);
        }
        if (parsed.op === 'export_bundle') {
          const bundle = service.store.hosts.exportEncrypted(parsed.passphrase ?? '');
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'export_bundle',
            dangerLevel: 'warning',
            outcome: 'ok',
            detail: `exported encrypted backup (${service.store.hosts.list().length} hosts, ${service.store.hosts.listKeys().length} keys)`,
          });
          return okApp({ bundle });
        }
        if (parsed.op === 'import_bundle') {
          const res = service.store.hosts.importEncrypted(parsed.bundle, parsed.passphrase ?? '', parsed.overwrite === true);
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'import_bundle',
            dangerLevel: 'warning',
            outcome: 'ok',
            detail: `importedHosts=${res.importedHosts}, importedKeys=${res.importedKeys}, skipped=${res.skippedHosts.length}`,
          });
          return okApp(res);
        }
        if (parsed.op === 'known_hosts_list') {
          return okApp({ entries: service.store.knownHosts.list() });
        }
        if (parsed.op === 'known_hosts_remove') {
          const hostPort = parsed.host_port ?? '';
          const removed = service.store.knownHosts.removeByHostPort(hostPort);
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'known_host_remove',
            command: hostPort,
            dangerLevel: 'warning',
            outcome: removed ? 'ok' : 'error',
          });
          return okApp({ removed });
        }
      }

      if (name === 'app_keys') {
        const parsed = parseArgs(AppKeysArgsSchema, rawArgs, 'app_keys');
        if (parsed.op === 'list') return okApp({ keys: service.store.hosts.listKeys() });

        const { projectKey: activeProject } = await resolveActiveProject();
        if (parsed.op === 'create') {
          const key = service.store.hosts.createKey((parsed.payload ?? {}) as unknown as SshKeyPayload);
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'key_create',
            command: key.name,
            dangerLevel: 'none',
            outcome: 'ok',
            detail: `${key.id} (${key.source})`,
          });
          return okApp({ key });
        }
        if (parsed.op === 'update') {
          const key = service.store.hosts.updateKey(parsed.id ?? '', (parsed.payload ?? {}) as unknown as SshKeyPayload);
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'key_update',
            command: key.name,
            dangerLevel: 'warning',
            outcome: 'ok',
            detail: `${key.id} (affected hosts: ${key.usedBy.join(',') || 'none'})`,
          });
          return okApp({ key });
        }
        if (parsed.op === 'delete') {
          const keyId = parsed.id ?? '';
          const deleted = service.store.hosts.deleteKey(keyId, { force: parsed.force === true });
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'key_delete',
            command: keyId,
            dangerLevel: 'warning',
            outcome: deleted ? 'ok' : 'error',
          });
          return okApp({ deleted });
        }
      }

      if (name === 'app_terminal') {
        const parsed = parseArgs(AppTerminalArgsSchema, rawArgs, 'app_terminal');
        const fallbackProject = service.store.uiState.get().activeProject;

        // Hot-path optimization: NEVER invoke roots/list on keystrokes (write) or 450ms polls;
        // still synchronously re-verify grants using the session's recorded projectKey.
        if (parsed.op === 'list') return okApp({ sessions: service.engine.terminals.list() });
        if (parsed.op === 'attach') {
          const sid = parsed.session_id ?? '';
          service.assertTerminalGrant(sid, 'rw', fallbackProject);
          const res = service.engine.terminals.attach(sid, parsed.cols, parsed.rows);
          if (!res) throw new SshToolError('NOT_FOUND', 'Terminal session expired or closed');
          return okApp(res);
        }
        if (parsed.op === 'write') {
          const sid = parsed.session_id ?? '';
          service.assertTerminalGrant(sid, 'rw', fallbackProject);
          const ok = service.engine.terminals.write(sid, parsed.data ?? '');
          return okApp({ written: ok });
        }
        if (parsed.op === 'poll') {
          const sid = parsed.session_id ?? '';
          service.assertTerminalGrant(sid, 'rw', fallbackProject);
          const res = await service.engine.terminals.poll(
            sid,
            parsed.after_seq ?? 0,
            parsed.wait_ms ?? 400,
            parsed.after_auth_seq,
          );
          if (!res) throw new SshToolError('NOT_FOUND', 'Terminal session expired or closed');
          return okApp(res);
        }
        if (parsed.op === 'resize') {
          const sid = parsed.session_id ?? '';
          service.assertTerminalGrant(sid, 'rw', fallbackProject);
          const ok = service.engine.terminals.resize(sid, parsed.cols ?? 100, parsed.rows ?? 28);
          return okApp({ resized: ok });
        }
        if (parsed.op === 'auth_response') {
          const sid = parsed.session_id ?? '';
          service.assertTerminalGrant(sid, 'rw', fallbackProject);
          const ok = service.engine.terminals.submitAuth(sid, parsed.responses ?? []);
          return okApp({ submitted: ok });
        }
        if (parsed.op === 'snapshot') {
          const sid = parsed.session_id ?? '';
          service.assertTerminalGrant(sid, 'rw', fallbackProject);
          const text = service.engine.terminals.getScrollbackText(sid);
          return okApp({ text });
        }

        // Only open/close need projectKey resolution for grants & audit
        const { projectKey: activeProject } = await resolveActiveProject();
        if (parsed.op === 'open') {
          const info = await service.openTerminal(parsed.alias ?? '', parsed.cols ?? 100, parsed.rows ?? 28, {
            projectKey: activeProject,
            actor: 'console',
          });
          return okApp(info);
        }
        if (parsed.op === 'close') {
          const closed = service.closeTerminal(parsed.session_id ?? '', {
            projectKey: activeProject,
            actor: 'console',
          });
          return okApp({ closed });
        }
      }

      if (name === 'app_sftp') {
        const parsed = parseArgs(AppSftpArgsSchema, rawArgs, 'app_sftp');
        const { projectKey: activeProject } = await resolveActiveProject();

        if (parsed.op === 'ls') {
          const remotePath = parsed.remote_path?.trim() || '/';
          const res = await service.lsDetailed(parsed.alias, remotePath, {
            projectKey: activeProject,
            actor: 'console',
            maxEntries: 2000,
          });
          return okApp(res);
        }
        if (parsed.op === 'mkdir') {
          const created = await service.mkdir(parsed.alias, parsed.remote_path ?? '', {
            projectKey: activeProject,
            actor: 'console',
          });
          return okApp({ created });
        }
        if (parsed.op === 'remove') {
          const removed = await service.removeRemote(parsed.alias, parsed.remote_path ?? '', parsed.is_dir === true, {
            projectKey: activeProject,
            actor: 'console',
          });
          return okApp({ removed });
        }
        if (parsed.op === 'upload_local') {
          const res = await service.upload(parsed.alias, parsed.local_path ?? '', parsed.remote_path ?? '', {
            recursive: parsed.recursive === true,
            projectKey: activeProject,
            actor: 'console',
          });
          return okApp(res);
        }
        if (parsed.op === 'upload_base64') {
          const res = await service.uploadBuffer(parsed.alias, parsed.remote_path ?? '', parsed.content_base64 ?? '', {
            projectKey: activeProject,
            actor: 'console',
          });
          return okApp(res);
        }
        if (parsed.op === 'download_local') {
          const res = await service.download(parsed.alias, parsed.remote_path ?? '', parsed.local_path ?? '', {
            projectKey: activeProject,
            actor: 'console',
          });
          return okApp(res);
        }
        if (parsed.op === 'download_base64') {
          const res = await service.downloadBuffer(parsed.alias, parsed.remote_path ?? '', {
            projectKey: activeProject,
            actor: 'console',
          });
          return okAppSummary(
            { bytes: res.bytes, content_base64: res.data.toString('base64') },
            { op: 'download_base64', alias: parsed.alias, remotePath: parsed.remote_path ?? '', bytes: res.bytes },
          );
        }
      }

      if (name === 'app_tunnels') {
        const parsed = parseArgs(AppTunnelsArgsSchema, rawArgs, 'app_tunnels');
        const { projectKey: activeProject } = await resolveActiveProject();
        if (parsed.op === 'list') {
          return okApp({ tunnels: service.listTunnels(activeProject, { includeAllForConsole: true }) });
        }
        if (parsed.op === 'start') {
          if (!parsed.alias || parsed.remote_port === undefined) {
            throw new SshToolError('INVALID_ARGS', 'app_tunnels start requires alias and remote_port');
          }
          const info = await service.startTunnel(parsed.alias, {
            remotePort: parsed.remote_port,
            remoteHost: parsed.remote_host,
            localPort: parsed.local_port,
            projectKey: activeProject,
            actor: 'console',
          });
          return okApp({ tunnel: info });
        }
        if (parsed.op === 'stop') {
          const stopped = service.stopTunnel(parsed.tunnel_id ?? '', activeProject, 'console');
          return okApp({ stopped });
        }
      }

      if (name === 'app_cluster') {
        const parsed = parseArgs(AppClusterArgsSchema, rawArgs, 'app_cluster');
        const { projectKey } = await resolveActiveProject(parsed.project_path);
        if (parsed.op === 'exec_single') {
          const res = await service.exec(parsed.alias ?? '', parsed.command, {
            projectKey,
            actor: 'console',
            timeoutMs: parsed.timeout_ms,
            challengeId: parsed.challenge_id,
            signal,
          });
          const { result, truncated } = capExecResultForConsole(res);
          return okAppSummary(result, {
            op: 'exec_single',
            alias: parsed.alias ?? '',
            success: result.success,
            exitCode: result.exitCode,
            durationMs: result.durationMs,
            truncated,
          });
        }
        if (parsed.op === 'run') {
          const rawResults = await service.cluster({
            command: parsed.command,
            aliases: parsed.aliases,
            environment: parsed.environment,
            tags: parsed.tags,
            timeoutMs: parsed.timeout_ms,
            maxWorkers: parsed.max_workers,
            projectKey,
            actor: 'console',
            challengeId: parsed.challenge_id,
            signal,
          });
          const { results, truncated } = capClusterResultsForConsole(rawResults);
          const succeeded = results.filter((r) => r.ok).length;
          return okAppSummary(
            { results, truncated },
            { op: 'run', total: results.length, succeeded, failed: results.length - succeeded, truncated },
          );
        }
      }

      if (name === 'app_grants') {
        const parsed = parseArgs(AppGrantsArgsSchema, rawArgs, 'app_grants');
        if (parsed.op === 'get') return okApp({ grants: service.store.grants.getConfig() });
        if (parsed.op === 'audit_list') {
          const entries = service.store.audit.list({
            limit: parsed.limit ?? 200,
            alias: parsed.alias,
            outcome: parsed.outcome,
            dangerLevel: parsed.danger_level,
            query: parsed.query,
          });
          return okApp({ entries });
        }

        const { projectKey: activeProject } = await resolveActiveProject();
        if (parsed.op === 'set_global_default') {
          const grants = service.store.grants.setGlobalDefault(parsed.level);
          const revoked = service.enforceGrantRevocations(activeProject, GLOBAL_PROJECT_KEY);
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'grant_global_default',
            command: parsed.level,
            dangerLevel: parsed.level === 'rw' ? 'warning' : 'none',
            outcome: 'ok',
            ...(revoked.stoppedTunnels > 0 || revoked.closedTerminals > 0
              ? { detail: `revoked ${revoked.stoppedTunnels} tunnel(s), ${revoked.closedTerminals} terminal(s)` }
              : {}),
          });
          return okApp({ grants, revoked });
        }
        if (parsed.op === 'set_grant') {
          const grants = service.store.grants.setGrant(parsed.project_key, parsed.target, parsed.level);
          const revoked = service.enforceGrantRevocations(activeProject, parsed.project_key);
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'grant_set',
            alias: parsed.target,
            command: `${parsed.project_key} -> ${parsed.target} = ${parsed.level}`,
            dangerLevel: parsed.level === 'rw' ? 'warning' : 'none',
            outcome: 'ok',
            ...(revoked.stoppedTunnels > 0 || revoked.closedTerminals > 0
              ? { detail: `revoked ${revoked.stoppedTunnels} tunnel(s), ${revoked.closedTerminals} terminal(s)` }
              : {}),
          });
          return okApp({ grants, revoked });
        }
        if (parsed.op === 'remove_grant') {
          const grants = service.store.grants.removeGrant(parsed.project_key, parsed.target);
          const revoked = service.enforceGrantRevocations(activeProject, parsed.project_key);
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'grant_remove',
            alias: parsed.target,
            command: `${parsed.project_key} -> ${parsed.target}`,
            dangerLevel: 'none',
            outcome: 'ok',
            ...(revoked.stoppedTunnels > 0 || revoked.closedTerminals > 0
              ? { detail: `revoked ${revoked.stoppedTunnels} tunnel(s), ${revoked.closedTerminals} terminal(s)` }
              : {}),
          });
          return okApp({ grants, revoked });
        }
      }

      throw new SshToolError('INVALID_ARGS', `Unknown tool: ${name}`);
    } catch (err) {
      return errApp(err);
    }
  });

  return { server, service };
}

async function main(): Promise<void> {
  const dataDir = parseCliFlag(process.argv.slice(2), '--data-dir');
  const { server, service } = createSshToolServer(dataDir);
  const transport = new StdioServerTransport();

  setupGracefulShutdown(() => {
    service.dispose();
  });

  await server.connect(transport);
}

if (isDirectEntrypoint(process.argv[1], import.meta.url)) {
  main().catch((err) => {
    console.error('[agy-sshtool] Fatal server error:', err);
    process.exit(1);
  });
}
