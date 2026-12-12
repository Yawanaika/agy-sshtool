#!/usr/bin/env node
/**
 * agy-sshtool Native Antigravity MCP Server + MCP App (SEP-1865)
 *
 * Exposes:
 *  - Model tools (2 clean tools):
 *      1. `ssh_manager`: multi-action remote SSH tool (list_hosts, exec, cluster, upload, download, ls, tunnel, test)
 *      2. `open_ssh_console`: opens the interactive AGY SSH Tool MCP App (aux_pane + global entrypoints)
 *  - App-only tools (`_meta.ui.visibility = ["app"]`, hidden from model):
 *      `app_state`, `app_hosts`, `app_keys`, `app_terminal`, `app_sftp`, `app_tunnels`, `app_cluster`, `app_grants`
 *  - UI Resource:
 *      `ui://agy-sshtool/app.html` (`text/html;profile=mcp-app`)
 */
import * as fs from 'node:fs';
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
import { handleSshToolAction, SshToolError, SshToolService, type SshToolActionArgs } from '../manager.js';
import type { GrantLevel, GrantRuleValue, HostPayload, SshKeyPayload, UiState } from '../protocol.js';
import { GLOBAL_PROJECT_KEY, normalizeProjectKey, SshToolStore } from '../store/index.js';

export const APP_RESOURCE_URI = 'ui://agy-sshtool/app.html';
export const APP_MIME_TYPE = 'text/html;profile=mcp-app';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_APP_HTML_PATH = path.resolve(__dirname, '../app/index.html');

function normalizeCliDataDir(raw: string): string | undefined {
  const val = raw.trim();
  if (val === '' || /^\$\{[A-Z0-9_]+\}$/.test(val)) return undefined;
  return val;
}

function parseCliDataDir(argv: string[]): string | undefined {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg.startsWith('--data-dir=')) {
      const val = normalizeCliDataDir(arg.slice('--data-dir='.length));
      if (val !== undefined) return val;
    } else if (arg === '--data-dir' && argv[i + 1]) {
      const val = normalizeCliDataDir(argv[i + 1]!);
      if (val !== undefined) return val;
    }
  }
  return undefined;
}

function readAppHtml(): string {
  const overridePath = process.env['AGY_SSHTOOL_APP_HTML'];
  const filePath = overridePath && overridePath.trim() !== '' ? overridePath.trim() : DEFAULT_APP_HTML_PATH;
  if (!fs.existsSync(filePath)) {
    return `<!doctype html><html><body style="font-family:system-ui;padding:24px;">
      <h2>AGY SSH Tool UI not built</h2>
      <p>Expected bundle at <code>${filePath}</code>. Run <code>npm run build</code> inside the plugin directory.</p>
    </body></html>`;
  }
  return fs.readFileSync(filePath, 'utf8');
}

function fileUriToPath(uri: string): string | null {
  try {
    if (!uri.startsWith('file://')) return null;
    return fileURLToPath(uri);
  } catch {
    return null;
  }
}

async function listClientRoots(server: Server): Promise<string[]> {
  try {
    const caps = server.getClientCapabilities();
    if (!caps?.roots) return [];
    const res = await Promise.race([
      server.listRoots(),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), 1500)),
    ]);
    if (!res || !Array.isArray(res.roots)) return [];
    const paths: string[] = [];
    for (const r of res.roots) {
      const p = typeof r?.uri === 'string' ? fileUriToPath(r.uri) : null;
      if (p) paths.push(normalizeProjectKey(p));
    }
    return [...new Set(paths)];
  } catch {
    return [];
  }
}

function resolveModelProjectPath(requested: string | undefined, roots: string[], fallbackActive?: string): string {
  const reqTrim = typeof requested === 'string' ? requested.trim() : '';
  if (roots.length > 0) {
    if (reqTrim !== '' && reqTrim !== GLOBAL_PROJECT_KEY) {
      const norm = normalizeProjectKey(reqTrim);
      const matched = roots.find((r) => norm === r || norm.startsWith(r + '/'));
      if (matched) return norm;
      return roots[0]!;
    }
    return roots[0]!;
  }
  if (reqTrim !== '') return normalizeProjectKey(reqTrim);
  const envProj = process.env['AGY_SSHTOOL_PROJECT']?.trim();
  if (envProj) return normalizeProjectKey(envProj);
  if (fallbackActive && fallbackActive.trim() !== '') return normalizeProjectKey(fallbackActive);
  return GLOBAL_PROJECT_KEY;
}

const APP_ONLY_META = { ui: { visibility: ['app'] } };

const TOOLS: Tool[] = [
  {
    name: 'ssh_manager',
    description: `AGY SSH Tool (agy-sshtool) — operate configured remote Linux/SSH servers safely.

Security & Authorization Model:
- Hosts must first be configured in the AGY SSH Tool console (or imported from ~/.ssh/config).
- Credentials (passwords, passphrases, imported private keys) are AES-256-GCM encrypted at rest and never exposed.
- Access defaults to global 'rw', with optional per-workspace/per-host ro/rw/deny overrides in the Grants tab.
- Destructive remote shell commands (rm -rf, mkfs, dd to /dev/, shutdown/reboot, firewall flush, etc.) return NEEDS_CONFIRMATION with a one-time SHA-256 challengeId (5-min TTL). NEVER retry without explicit user approval!
- All operations execute on REMOTE SSH hosts, never locally. For local commands/files, use local tools.

Actions:
- list_hosts: list configured SSH hosts with effective grant (query?).
- exec: run a shell command on one remote host (alias, command, timeout_ms?, challenge_id?).
- cluster: run one command concurrently across multiple hosts (command, aliases?/environment?/tags?, timeout_ms?, max_workers?, challenge_id?).
- upload: upload local file or directory to an absolute remote path (alias, local_path, remote_path, recursive?).
- download: download a remote file to a local path (alias, remote_path, local_path).
- ls: list entries in a remote directory via SFTP (alias, remote_path?).
- tunnel: manage local 127.0.0.1 port-forward tunnels (tunnel_action: start|list|stop, alias?, remote_port?, remote_host?, local_port?, tunnel_id?).
- test: test SSH reachability and measure latency (alias).`,
    annotations: {
      title: 'SSH Manager',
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
          enum: ['list_hosts', 'exec', 'cluster', 'upload', 'download', 'ls', 'tunnel', 'test'],
          description: 'SSH operation to perform.',
        },
        project_path: {
          type: 'string',
          description: 'Optional workspace path for grant scoping (auto-resolved from MCP roots).',
        },
        query: { type: 'string', description: 'Optional fuzzy filter for list_hosts.' },
        alias: { type: 'string', description: 'Configured SSH host alias from list_hosts.' },
        command: { type: 'string', description: 'Shell command to execute remotely (for exec / cluster).' },
        timeout_ms: { type: 'number', description: 'Remote command timeout in ms (default 60000).' },
        aliases: { type: 'array', items: { type: 'string' }, description: 'Target host aliases (for cluster).' },
        environment: { type: 'string', description: 'Target environment filter (for cluster).' },
        tags: { type: 'array', items: { type: 'string' }, description: 'Target tag filters, all must match (for cluster).' },
        max_workers: { type: 'number', description: 'Max concurrent hosts for cluster (default 8).' },
        local_path: { type: 'string', description: 'Absolute local file or directory path on THIS machine (upload/download).' },
        remote_path: { type: 'string', description: 'Absolute path on the REMOTE host (upload/download/ls).' },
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
          { type: 'aux_pane', title: 'SSH Tool' },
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
    _meta: APP_ONLY_META,
  },
  {
    name: 'app_hosts',
    description: 'Manage SSH hosts, connection tests, ~/.ssh/config import, and encrypted export/import.',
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
          enum: ['list', 'create', 'update', 'delete', 'test', 'test_many', 'import_ssh_config', 'export_bundle', 'import_bundle'],
        },
        alias: { type: 'string' },
        aliases: { type: 'array', items: { type: 'string' } },
        query: { type: 'string' },
        payload: { type: 'object' },
        config_path: { type: 'string' },
        passphrase: { type: 'string' },
        bundle: { type: 'object' },
        overwrite: { type: 'boolean' },
      },
      required: ['op'],
    },
    _meta: APP_ONLY_META,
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
      },
      required: ['op'],
    },
    _meta: APP_ONLY_META,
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
        wait_ms: { type: 'number' },
        responses: { type: 'array', items: { type: 'string' } },
      },
      required: ['op'],
    },
    _meta: APP_ONLY_META,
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
    _meta: APP_ONLY_META,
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
    _meta: APP_ONLY_META,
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
    _meta: APP_ONLY_META,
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
    _meta: APP_ONLY_META,
  },
];

function okApp(data: unknown) {
  const payload = { ok: true, data };
  return {
    content: [{ type: 'text' as const, text: JSON.stringify(payload) }],
    structuredContent: payload,
  };
}

function errApp(err: unknown) {
  if (err instanceof SshToolError) {
    const payload = { ok: false, code: err.code, error: err.message, details: err.details };
    return {
      isError: true,
      content: [{ type: 'text' as const, text: JSON.stringify(payload) }],
      structuredContent: payload,
    };
  }
  const msg = err instanceof Error ? err.message : String(err);
  const payload = { ok: false, code: 'SSH_ERROR', error: msg };
  return {
    isError: true,
    content: [{ type: 'text' as const, text: JSON.stringify(payload) }],
    structuredContent: payload,
  };
}

function buildFullPanelState(service: SshToolService, roots: string[], initial?: Record<string, unknown>) {
  const uiState = service.store.uiState.get();
  const activeProject =
    typeof initial?.['project_path'] === 'string' && initial['project_path'].trim() !== ''
      ? normalizeProjectKey(initial['project_path'])
      : roots[0] ?? uiState.activeProject;
  const hosts = service.store.hosts.list().map((h) => ({
    ...service.store.hosts.panelSummarize(h),
    effectiveGrant: service.effectiveGrant(activeProject, h.alias),
  }));
  return {
    hosts,
    keys: service.store.hosts.listKeys(),
    tunnels: service.engine.listTunnels(),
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
    { name: 'agy-sshtool', version: '1.0.4' },
    { capabilities: { tools: {}, resources: {} } },
  );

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

  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const name = req.params.name;
    const args = (req.params.arguments ?? {}) as Record<string, unknown>;

    try {
      if (name === 'ssh_manager') {
        const roots = await listClientRoots(server);
        const ui = service.store.uiState.get();
        const projectKey = resolveModelProjectPath(args['project_path'] as string | undefined, roots, ui.activeProject);
        const res = await handleSshToolAction(service, args as unknown as SshToolActionArgs, projectKey);
        return {
          content: [{ type: 'text' as const, text: res.text }],
          structuredContent: { ok: true, data: res.data },
        };
      }

      if (name === 'open_ssh_console') {
        const roots = await listClientRoots(server);
        const state = buildFullPanelState(service, roots, args);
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
        const roots = await listClientRoots(server);
        if (args['op'] === 'patch' && args['patch'] && typeof args['patch'] === 'object') {
          const updated = service.store.uiState.patch(args['patch'] as Partial<UiState>);
          service.engine.setConnectTimeout(updated.connectTimeoutMs);
        }
        return okApp(buildFullPanelState(service, roots));
      }

      if (name === 'app_hosts') {
        const op = String(args['op']);
        const roots = await listClientRoots(server);
        const activeProject = roots[0] ?? service.store.uiState.get().activeProject;

        if (op === 'list') {
          const hosts = service.store.hosts.list(args['query'] as string | undefined).map((h) => ({
            ...service.store.hosts.panelSummarize(h),
            effectiveGrant: service.effectiveGrant(activeProject, h.alias),
          }));
          return okApp({ hosts });
        }
        if (op === 'create') {
          const entry = service.store.hosts.create(args['payload'] as HostPayload);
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
        if (op === 'update') {
          const alias = String(args['alias'] ?? '');
          const { entry, connectionChanged } = service.store.hosts.update(alias, args['payload'] as HostPayload);
          if (connectionChanged) service.engine.dropAlias(alias);
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'host_update',
            alias,
            dangerLevel: 'none',
            outcome: 'ok',
            detail: connectionChanged ? 'connection config updated (pool recycled)' : 'metadata updated',
          });
          return okApp({ host: service.store.hosts.panelSummarize(entry), connectionChanged });
        }
        if (op === 'delete') {
          const alias = String(args['alias'] ?? '');
          service.engine.dropAlias(alias);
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
        if (op === 'test') {
          const alias = String(args['alias'] ?? '');
          const result = await service.testHost(alias, activeProject, 'console');
          return okApp({ alias, result });
        }
        if (op === 'test_many') {
          const aliases = Array.isArray(args['aliases']) ? (args['aliases'] as string[]) : [];
          const results: Record<string, unknown> = {};
          await Promise.all(
            aliases.map(async (a) => {
              results[a] = await service.testHost(a, activeProject, 'console');
            }),
          );
          return okApp({ results });
        }
        if (op === 'import_ssh_config') {
          const res = service.store.hosts.importFromSshConfig(args['config_path'] as string | undefined);
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'import_ssh_config',
            dangerLevel: 'none',
            outcome: 'ok',
            detail: `imported=${res.imported.length}, skipped=${res.skipped.length}`,
          });
          return okApp(res);
        }
        if (op === 'export_bundle') {
          const bundle = service.store.hosts.exportEncrypted(String(args['passphrase'] ?? ''));
          return okApp({ bundle });
        }
        if (op === 'import_bundle') {
          const res = service.store.hosts.importEncrypted(
            args['bundle'],
            String(args['passphrase'] ?? ''),
            args['overwrite'] === true,
          );
          return okApp(res);
        }
        throw new SshToolError('INVALID_ARGS', `Unknown app_hosts op: ${op}`);
      }

      if (name === 'app_keys') {
        const op = String(args['op']);
        if (op === 'list') return okApp({ keys: service.store.hosts.listKeys() });
        if (op === 'create') return okApp({ key: service.store.hosts.createKey(args['payload'] as SshKeyPayload) });
        if (op === 'update') {
          return okApp({ key: service.store.hosts.updateKey(String(args['id'] ?? ''), args['payload'] as SshKeyPayload) });
        }
        if (op === 'delete') return okApp({ deleted: service.store.hosts.deleteKey(String(args['id'] ?? '')) });
        throw new SshToolError('INVALID_ARGS', `Unknown app_keys op: ${op}`);
      }

      if (name === 'app_terminal') {
        const op = String(args['op']);
        const roots = await listClientRoots(server);
        const activeProject = roots[0] ?? service.store.uiState.get().activeProject;

        if (op === 'list') return okApp({ sessions: service.engine.terminals.list() });
        if (op === 'open') {
          const alias = String(args['alias'] ?? '');
          if (!service.store.hosts.find(alias)) {
            throw new SshToolError('NOT_FOUND', `Host '${alias}' not found`);
          }
          const info = await service.engine.terminals.open(
            alias,
            typeof args['cols'] === 'number' ? args['cols'] : 100,
            typeof args['rows'] === 'number' ? args['rows'] : 28,
          );
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'terminal_open',
            alias,
            dangerLevel: 'none',
            outcome: 'ok',
            detail: info.sessionId,
          });
          return okApp(info);
        }
        if (op === 'attach') {
          const res = service.engine.terminals.attach(
            String(args['session_id'] ?? ''),
            typeof args['cols'] === 'number' ? args['cols'] : undefined,
            typeof args['rows'] === 'number' ? args['rows'] : undefined,
          );
          if (!res) throw new SshToolError('NOT_FOUND', 'Terminal session expired or closed');
          return okApp(res);
        }
        if (op === 'write') {
          const ok = service.engine.terminals.write(String(args['session_id'] ?? ''), String(args['data'] ?? ''));
          return okApp({ written: ok });
        }
        if (op === 'poll') {
          const res = await service.engine.terminals.poll(
            String(args['session_id'] ?? ''),
            typeof args['after_seq'] === 'number' ? args['after_seq'] : 0,
            typeof args['wait_ms'] === 'number' ? args['wait_ms'] : 400,
          );
          if (!res) throw new SshToolError('NOT_FOUND', 'Terminal session expired or closed');
          return okApp(res);
        }
        if (op === 'resize') {
          const ok = service.engine.terminals.resize(
            String(args['session_id'] ?? ''),
            Number(args['cols'] ?? 100),
            Number(args['rows'] ?? 28),
          );
          return okApp({ resized: ok });
        }
        if (op === 'auth_response') {
          const responses = Array.isArray(args['responses']) ? (args['responses'] as string[]) : [];
          const ok = service.engine.terminals.submitAuth(String(args['session_id'] ?? ''), responses);
          return okApp({ submitted: ok });
        }
        if (op === 'close') {
          const sid = String(args['session_id'] ?? '');
          const closed = service.engine.terminals.close(sid);
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'terminal_close',
            dangerLevel: 'none',
            outcome: 'ok',
            detail: sid,
          });
          return okApp({ closed });
        }
        if (op === 'snapshot') {
          const text = service.engine.terminals.getScrollbackText(String(args['session_id'] ?? ''));
          return okApp({ text });
        }
        throw new SshToolError('INVALID_ARGS', `Unknown app_terminal op: ${op}`);
      }

      if (name === 'app_sftp') {
        const op = String(args['op']);
        const alias = String(args['alias'] ?? '');
        const roots = await listClientRoots(server);
        const activeProject = roots[0] ?? service.store.uiState.get().activeProject;

        if (op === 'ls') {
          const remotePath = String(args['remote_path'] ?? '/').trim() || '/';
          const entries = await service.ls(alias, remotePath, { projectKey: activeProject, actor: 'console' });
          return okApp({ path: remotePath, entries });
        }
        if (op === 'mkdir') {
          const remotePath = String(args['remote_path'] ?? '');
          await service.engine.mkdir(alias, remotePath);
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'sftp_mkdir',
            alias,
            command: remotePath,
            dangerLevel: 'warning',
            outcome: 'ok',
          });
          return okApp({ created: remotePath });
        }
        if (op === 'remove') {
          const remotePath = String(args['remote_path'] ?? '');
          await service.engine.removeRemote(alias, remotePath, args['is_dir'] === true);
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'sftp_remove',
            alias,
            command: remotePath,
            dangerLevel: 'warning',
            outcome: 'ok',
          });
          return okApp({ removed: remotePath });
        }
        if (op === 'upload_local') {
          const res = await service.upload(alias, String(args['local_path'] ?? ''), String(args['remote_path'] ?? ''), {
            recursive: args['recursive'] === true,
            projectKey: activeProject,
            actor: 'console',
          });
          return okApp(res);
        }
        if (op === 'upload_base64') {
          const remotePath = String(args['remote_path'] ?? '');
          const buf = Buffer.from(String(args['content_base64'] ?? ''), 'base64');
          const res = await service.engine.uploadBuffer(alias, remotePath, buf);
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'upload',
            alias,
            command: `browser -> ${remotePath}`,
            dangerLevel: 'warning',
            outcome: 'ok',
            detail: `${res.bytes} bytes`,
          });
          return okApp(res);
        }
        if (op === 'download_local') {
          const res = await service.download(alias, String(args['remote_path'] ?? ''), String(args['local_path'] ?? ''), {
            projectKey: activeProject,
            actor: 'console',
          });
          return okApp(res);
        }
        if (op === 'download_base64') {
          const remotePath = String(args['remote_path'] ?? '');
          const res = await service.engine.downloadBuffer(alias, remotePath);
          service.store.audit.record({
            actor: 'console',
            projectKey: activeProject,
            action: 'download',
            alias,
            command: `${remotePath} -> browser`,
            dangerLevel: 'none',
            outcome: 'ok',
            detail: `${res.bytes} bytes`,
          });
          return okApp({ bytes: res.bytes, content_base64: res.data.toString('base64') });
        }
        throw new SshToolError('INVALID_ARGS', `Unknown app_sftp op: ${op}`);
      }

      if (name === 'app_tunnels') {
        const op = String(args['op']);
        const roots = await listClientRoots(server);
        const activeProject = roots[0] ?? service.store.uiState.get().activeProject;
        if (op === 'list') return okApp({ tunnels: service.engine.listTunnels() });
        if (op === 'start') {
          const info = await service.startTunnel(String(args['alias'] ?? ''), {
            remotePort: Number(args['remote_port']),
            remoteHost: args['remote_host'] as string | undefined,
            localPort: typeof args['local_port'] === 'number' ? args['local_port'] : undefined,
            projectKey: activeProject,
            actor: 'console',
          });
          return okApp({ tunnel: info });
        }
        if (op === 'stop') {
          const stopped = service.stopTunnel(String(args['tunnel_id'] ?? ''), activeProject, 'console');
          return okApp({ stopped });
        }
        throw new SshToolError('INVALID_ARGS', `Unknown app_tunnels op: ${op}`);
      }

      if (name === 'app_cluster') {
        const op = String(args['op']);
        const roots = await listClientRoots(server);
        const projectKey = resolveModelProjectPath(
          args['project_path'] as string | undefined,
          roots,
          service.store.uiState.get().activeProject,
        );
        if (op === 'exec_single') {
          const res = await service.exec(String(args['alias'] ?? ''), String(args['command'] ?? ''), {
            projectKey,
            actor: 'console',
            timeoutMs: typeof args['timeout_ms'] === 'number' ? args['timeout_ms'] : undefined,
            challengeId: args['challenge_id'] as string | undefined,
          });
          return okApp(res);
        }
        if (op === 'run') {
          const results = await service.cluster({
            command: String(args['command'] ?? ''),
            aliases: args['aliases'] as string[] | undefined,
            environment: args['environment'] as string | undefined,
            tags: args['tags'] as string[] | undefined,
            timeoutMs: typeof args['timeout_ms'] === 'number' ? args['timeout_ms'] : undefined,
            maxWorkers: typeof args['max_workers'] === 'number' ? args['max_workers'] : undefined,
            projectKey,
            actor: 'console',
            challengeId: args['challenge_id'] as string | undefined,
          });
          return okApp({ results });
        }
        throw new SshToolError('INVALID_ARGS', `Unknown app_cluster op: ${op}`);
      }

      if (name === 'app_grants') {
        const op = String(args['op']);
        if (op === 'get') return okApp({ grants: service.store.grants.getConfig() });
        if (op === 'set_global_default') {
          const level = String(args['level'] ?? 'rw') as GrantLevel;
          return okApp({ grants: service.store.grants.setGlobalDefault(level) });
        }
        if (op === 'set_grant') {
          const pk = String(args['project_key'] ?? '*');
          const target = String(args['target'] ?? '*');
          const level = String(args['level'] ?? 'rw') as GrantRuleValue;
          return okApp({ grants: service.store.grants.setGrant(pk, target, level) });
        }
        if (op === 'remove_grant') {
          const pk = String(args['project_key'] ?? '*');
          const target = String(args['target'] ?? '*');
          return okApp({ grants: service.store.grants.removeGrant(pk, target) });
        }
        if (op === 'audit_list') {
          const entries = service.store.audit.list({
            limit: typeof args['limit'] === 'number' ? args['limit'] : 200,
            alias: args['alias'] as string | undefined,
            outcome: args['outcome'] as 'ok' | 'denied' | 'needs_confirmation' | 'error' | undefined,
            dangerLevel: args['danger_level'] as 'danger' | 'warning' | 'none' | undefined,
            query: args['query'] as string | undefined,
          });
          return okApp({ entries });
        }
        throw new SshToolError('INVALID_ARGS', `Unknown app_grants op: ${op}`);
      }

      throw new SshToolError('INVALID_ARGS', `Unknown tool: ${name}`);
    } catch (err) {
      return errApp(err);
    }
  });

  return { server, service };
}

async function main(): Promise<void> {
  const dataDir = parseCliDataDir(process.argv.slice(2));
  const { server, service } = createSshToolServer(dataDir);
  const transport = new StdioServerTransport();

  const cleanup = (): void => {
    service.dispose();
  };
  process.on('SIGINT', () => {
    cleanup();
    process.exit(0);
  });
  process.on('SIGTERM', () => {
    cleanup();
    process.exit(0);
  });

  await server.connect(transport);
}

function isDirectEntrypoint(argv1: string | undefined, metaUrl: string): boolean {
  if (!argv1) return false;
  const selfPath = path.resolve(fileURLToPath(metaUrl));
  const resolvedArgv = path.resolve(argv1);
  if (resolvedArgv === selfPath) return true;
  try {
    return fs.realpathSync(resolvedArgv) === fs.realpathSync(selfPath);
  } catch {
    return false;
  }
}

if (isDirectEntrypoint(process.argv[1], import.meta.url)) {
  main().catch((err) => {
    console.error('[agy-sshtool] Fatal server error:', err);
    process.exit(1);
  });
}
