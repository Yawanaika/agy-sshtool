# agy-sshtool · Native SSH & SFTP MCP Server & Interactive Console for Antigravity (AGY)

English | [中文](README.zh.md)

[![npm version](https://img.shields.io/npm/v/agy-sshtool.svg)](https://www.npmjs.com/package/agy-sshtool)
[![npm downloads](https://img.shields.io/npm/dm/agy-sshtool.svg)](https://www.npmjs.com/package/agy-sshtool)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >= 22.5](https://img.shields.io/badge/node-%3E%3D22.5.0-brightgreen.svg)](https://nodejs.org)
[![MCP App SEP-1865](https://img.shields.io/badge/MCP%20App-SEP--1865-0ea5e9.svg)](https://github.com/modelcontextprotocol/ext-apps)
[![M8ven_Score](https://m8ven.ai/badge/mcp/yawanaika/agy-sshtool)](https://m8ven.ai/mcp/yawanaika/agy-sshtool?s=readme)

A native **Google Antigravity (AGY)** SSH & SFTP plugin, MCP server, and interactive **SEP-1865 MCP App** console for remote Linux server operations — featuring a persistent `ssh2` connection pool, multi-hop `ProxyJump` / `ProxyCommand`, opt-in agent forwarding, multi-tab `xterm.js` web terminal over pure MCP (zero local ports), visual SFTP browser & transfer, `127.0.0.1` port-forward tunnels, concurrent cluster execution, managed keys, `~/.ssh/config` import, danger confirmation, optional project grants, and append-only audit logs.

---

## Console Preview

**Pure-MCP Multi-Tab `xterm.js` Terminal** — interactive PTY sessions tunneled strictly over MCP (zero local HTTP/WebSocket ports), with `ProxyJump` support, scrollback replay, and one-click snapshot attachment:

![AGY SSH Tool — Pure-MCP xterm.js Terminal](https://raw.githubusercontent.com/Yawanaika/agy-sshtool/main/docs/images/screenshot-terminal.png)

**Visual SFTP Browser & File Transfer** — remote directory navigation, browser & local-path uploads/downloads, and `@ssh:<alias>:<path>` chat context references:

![AGY SSH Tool — Visual SFTP Browser](https://raw.githubusercontent.com/Yawanaika/agy-sshtool/main/docs/images/screenshot-sftp.png)

---

## Capabilities

| Capability | Description |
| :--- | :--- |
| **Host Inventory** | CRUD, search, collapsible grouping by environment, single & per-group batch latency tests, AES-256-GCM encrypted credentials at rest (`0600`), encrypted export/import backup (`scrypt` + AES-256-GCM). Supports key, managed key, password, and SSH agent auth, multi-hop `ProxyJump`, `ProxyCommand` (`%h %p %r %n %%`), and opt-in `ForwardAgent` (`ssh -A`). |
| **Managed Keys** | Register path-backed local keys (live stat readiness check) or import inline private keys (AES-256-GCM encrypted at rest) with optional passphrase and note, showing referencing host aliases. |
| **`~/.ssh/config` Import** | One-click import supporting `Host`, `HostName`, `User`, `Port`, `IdentityFile`, `IdentityAgent`, `ForwardAgent`, `ProxyJump`, `ProxyCommand`, and recursive `Include` globs (with cycle guard). Skipped blocks (`wildcard`, `duplicate`, `match`, `invalid`) are reported clearly. |
| **Persistent Connection Pool** | Reuses long-lived connections per alias, auto-sweeps after 30 min idle, pins tunnel links, auto-reconnects up to 3 times on mid-flight drops, and immediately recycles connections/tunnels/terminals when a host is edited or deleted. |
| **Pure-MCP xterm.js Terminal** | Multi-tab interactive PTY web terminal (`@xterm/xterm` + `@xterm/addon-fit`) tunneled **purely over MCP `app_terminal` tool calls — zero local HTTP/WebSocket ports**. Survives tab switches and panel close/reopen with 256 KB UTF-8 scrollback replay, adaptive long-polling, keyboard-interactive prompts, live font switching, and one-click snapshot attachment to chat. |
| **Visual SFTP Browser & Transfer** | Remote directory navigation, create folder, delete, browser file upload/download, host-local file & recursive directory upload, save-to-local download, and `@ssh:<alias>:<path>` chat context attachment. |
| **Local Port Forwarding** | Forward remote intranet/database ports strictly to `127.0.0.1` (auto or fixed local port), auto-refreshing every 5s when visible and retiring automatically if the underlying SSH link drops. |
| **Cluster Execution** | Execute one shell command concurrently across hosts filtered by `aliases`, `environment`, or `tags` (default concurrency 8) with expandable per-host output cards and chat summary export. |
| **Hybrid Security & Audit** | AES-256-GCM encrypted store, SHA-256 scope-bound one-time `NEEDS_CONFIRMATION` challenges for destructive remote shell commands (`rm -rf`, `mkfs`, `dd of=/dev/...`, `shutdown`/`reboot`, firewall flushes, etc.), optional per-workspace/per-host `rw`/`ro`/`deny` grants (defaults to global `rw` out of the box), and append-only `audit.jsonl`. |

---

## Quick Install

### Option 1: One-Click Install as an Antigravity Plugin (Recommended)

Requires Node.js `>= 22.5.0`. Run the following command to deploy the full AGY plugin bundle (`plugin.json`, `mcp_config.json`, `rules/AGENTS.md`, `skills/ssh-admin`, MCP server, and single-file MCP App UI) to `~/.gemini/config/plugins/agy-sshtool`:

```bash
npx -y agy-sshtool install
```

After installing, open **Customizations / Plugins** in Antigravity (or refresh MCP servers) — **AGY SSH Tool** appears in the side-pane `+` menu and global sidebar automatically.

Useful CLI commands:

```bash
npx -y agy-sshtool status       # Show install status and data directory
npx -y agy-sshtool uninstall    # Remove plugin bundle (preserves user hosts & audit data)
```

### Option 2: Standalone MCP Server

If you only want to mount the MCP / MCP App (SEP-1865) server in a compatible host:

```json
{
  "mcpServers": {
    "agy-sshtool": {
      "command": "npx",
      "args": ["-y", "agy-sshtool", "serve"]
    }
  }
}
```

You can override the persistent data directory via `--data-dir=/path/to/data` or `AGY_SSHTOOL_DATA_DIR`.

### Option 3: Install from Source (Development)

```bash
git clone https://github.com/Yawanaika/agy-sshtool.git
cd agy-sshtool
npm install
npm run build
node bin/cli.mjs install --link
```

---

## MCP Architecture

### Model-Facing Tools (2 tools, minimal context overhead)

| Tool | Purpose |
| :--- | :--- |
| `ssh_manager` | Unified 8-action remote SSH tool: `list_hosts`, `exec`, `cluster`, `upload`, `download`, `ls`, `tunnel` (`start` / `list` / `stop`), `test`. |
| `open_ssh_console` | Opens the interactive MCP App (`ui://agy-sshtool/app.html`) in `aux_pane` or `global` sidebar, with optional `tab`, `alias`, and `remote_path`. |

### App-Only Tools (`_meta.ui.visibility: ["app"]`, hidden from model)

`app_state`, `app_hosts`, `app_keys`, `app_terminal`, `app_sftp`, `app_tunnels`, `app_cluster`, `app_grants` — invoked strictly by the sandboxed MCP App iframe over JSON-RPC `postMessage`, requiring **no local HTTP/WebSocket listener** and zero CORS/CSRF surface.

---

## Security Model

1. **Encryption at Rest**: Passwords, key passphrases, and imported private keys are encrypted with AES-256-GCM (AAD context-bound per host/key field) before writing `hosts.json` (`0600`). The 32-byte master key lives in `<dataDir>/.master.key` (`0600`) or `AGY_SSHTOOL_MASTER_KEY`. Secrets are never returned to the model or frontend UI.
2. **Danger Command Gate**: Destructive commands (`rm -rf`, `mkfs`, `dd of=/dev/...`, `shutdown`/`reboot`, `iptables -F`, `chmod -R ... /`, piped remote shell execution, etc.) return `NEEDS_CONFIRMATION` with a one-time SHA-256 scope-bound `challengeId` (5-minute TTL). Both Agent and Console share the same non-bypassable gate.
3. **Flexible Project Grants**: Defaults to global `rw` so configured hosts work immediately; switch global default to `ro` or `none` (or add per-workspace / per-host `rw` / `ro` / `deny` overrides) in the **Grants & Settings** tab.
4. **Loopback-Only Tunnels**: Port-forward listeners bind exclusively to `127.0.0.1` and retire automatically when the SSH connection closes.
5. **Opt-in Agent Forwarding**: Disabled by default per host. When enabled, fails explicitly if no local agent socket is available instead of silently downgrading.
6. **Full Audit Trail**: Every operation (exec, cluster, SFTP, tunnels, terminal open/close, danger challenges, denials) is appended to `audit.jsonl`.

---

## Project Layout

```text
agy-sshtool/
├── plugin.json             # Antigravity plugin manifest
├── mcp_config.json         # MCP server startup config (${PLUGIN_ROOT} / ${PLUGIN_DATA})
├── assets/logo.svg         # Plugin icon
├── rules/AGENTS.md         # Antigravity agent rules
├── skills/ssh-admin/       # SSH operations skill (SKILL.md)
├── bin/cli.mjs             # CLI (install / uninstall / status / serve)
├── src/
│   ├── engine/             # ssh2 pool, ProxyCommand, PTY, pure-MCP terminal registry, SFTP, tunnel, cluster
│   ├── guard/              # Shell command danger classifier & SHA-256 one-time challenge store
│   ├── store/              # AES-256-GCM vault, hosts/keys store, ~/.ssh/config parser, grants, audit, ui-state
│   ├── mcp/                # Native MCP stdio server + SEP-1865 resource provider
│   ├── app/                # React + xterm.js single-file MCP App UI (light/dark, ZH/EN)
│   ├── manager.ts          # Service orchestrator & model action dispatcher
│   └── protocol.ts         # Shared wire types
└── tests/                  # Vitest unit & embedded SSH server integration tests
```

---

## Data Directory

Defaults to `${PLUGIN_DATA}` (typically `~/.gemini/antigravity/plugin_data/agy-sshtool`):

- `.master.key` (`0600`) — 32-byte AES-256-GCM master key
- `hosts.json` (`0600`) — hosts & managed keys (credentials encrypted)
- `grants.json` (`0600`) — global default & per-workspace/host grant rules
- `ui-state.json` (`0600`) — language, active tab, `connectTimeoutMs`, `terminalFontFamily`, recent commands
- `audit.jsonl` (`0600`) — append-only operation audit log

---

## Development & Testing

```bash
npm install
npm run typecheck   # Type-check both server & app tsconfigs
npm run build       # Build dist/mcp/server.js & single-file dist/app/index.html
npm test            # Run Vitest unit & embedded ssh2 server integration tests
```

---

## Related AGY Plugins

- **[agy-dbtool](https://github.com/Yawanaika/agy-dbtool)** — Safe multi-database MCP server & interactive MCP App console for Antigravity (AGY), supporting MySQL, PostgreSQL, SQLite, Redis, and MongoDB with SQL editor, `ro`/`rw` grants, danger confirmation, and cross-DB data transfer.

---

## Acknowledgements & License

- Inspired by [dsh-ssh](https://github.com/zhu1090093659/dsh-web) and [agy-dbtool](https://github.com/Yawanaika/agy-dbtool), re-architected natively for the Antigravity plugin system and SEP-1865 MCP App protocol.
- Licensed under the [MIT License](LICENSE).
