# agy-sshtool · Native SSH & SFTP MCP Server & Interactive Console for Antigravity (AGY)

English | [中文](README.zh.md)

[![npm version](https://img.shields.io/npm/v/agy-sshtool.svg)](https://www.npmjs.com/package/agy-sshtool)
[![npm downloads](https://img.shields.io/npm/dm/agy-sshtool.svg)](https://www.npmjs.com/package/agy-sshtool)
[![CI](https://github.com/Yawanaika/agy-sshtool/actions/workflows/ci.yml/badge.svg)](https://github.com/Yawanaika/agy-sshtool/actions/workflows/ci.yml)
[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-blue.svg)](LICENSE)
[![Node.js >= 22.5](https://img.shields.io/badge/node-%3E%3D22.5.0-brightgreen.svg)](https://nodejs.org)
[![MCP App SEP-1865](https://img.shields.io/badge/MCP%20App-SEP--1865-0ea5e9.svg)](https://github.com/modelcontextprotocol/ext-apps)
[![M8ven_Score](https://m8ven.ai/badge/mcp/yawanaika/agy-sshtool)](https://m8ven.ai/mcp/yawanaika/agy-sshtool?s=readme)

A native **Google Antigravity (AGY)** SSH & SFTP plugin, MCP server, and interactive **SEP-1865 MCP App** console for remote Linux server operations — featuring a persistent `ssh2` connection pool with TOFU/strict host-key verification, multi-hop `ProxyJump` / `ProxyCommand`, opt-in agent forwarding, multi-tab `xterm.js` web terminal over pure MCP (zero local ports), visual SFTP browser & transfer, `127.0.0.1` port-forward tunnels, concurrent cluster execution, managed keys, `~/.ssh/config` import, danger confirmation, least-privilege workspace grants, and secret-redacted rotating audit logs.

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
| **Host Inventory** | CRUD, search, collapsible grouping by environment, single & per-group batch latency tests, AES-256-GCM encrypted credentials at rest (`0600`), encrypted export/import backup (`scrypt-v2` + AES-256-GCM with schema & hostname validation). Supports key, dynamically resolved managed keys, password, and SSH agent auth, per-host `hostKeyPolicy` (`tofu` / `strict` / `off`), multi-hop `ProxyJump`, `ProxyCommand` (`%h %p %r %n %%`), and opt-in `ForwardAgent` (`ssh -A`). |
| **Managed Keys** | Register path-backed local keys (live stat readiness check) or import inline private keys (AES-256-GCM encrypted at rest) with optional passphrase and note. Keys resolve dynamically at connect time and automatically recycle affected pooled connections on update or delete. |
| **`~/.ssh/config` Import** | OpenSSH-faithful parser supporting `Host *` inheritance, multi-alias splitting (`Host web1 web2`), first-match-wins precedence, `IdentityFile`, `IdentityAgent`, `ForwardAgent`, `ProxyJump`, `ProxyCommand`, and bounded recursive `Include` globs (cycle, depth, file-count & size guards). Explicitly warns on imported `ProxyCommand` / `ForwardAgent` hosts. |
| **Persistent Connection Pool** | Reuses long-lived connections per alias, verifies host keys via TOFU (`known-hosts.json`) + `~/.ssh/known_hosts` on both direct hosts and jump hops, auto-sweeps after 30 min idle, pins tunnel links, retries stale pre-channel connections once without ever re-running in-flight commands, cleans up `ProxyCommand` process groups, and recycles connections/tunnels/terminals on host or key edits. |
| **Pure-MCP xterm.js Terminal** | Multi-tab interactive PTY web terminal (`@xterm/xterm` + `@xterm/addon-fit`) tunneled **purely over MCP `app_terminal` tool calls — zero local HTTP/WebSocket ports**. Survives tab switches and panel close/reopen with 256 KB UTF-8 scrollback replay, adaptive long-polling, light/dark host theme sync, keyboard-interactive prompts, live font switching, multi-pill context attachment, and one-click "Send Output to AI" diagnostics. |
| **Visual SFTP Browser & Transfer** | Remote directory navigation with symlink target resolution and directory filter, create folder, traversal-safe delete, 5 MiB browser file upload/download, host-local file & recursive directory upload (with Agent sensitive-path guards), save-to-local download, and `@ssh:<alias>:<path>` chat context pills. |
| **Local Port Forwarding** | Forward remote intranet/database ports strictly to `127.0.0.1` (auto or fixed local port), grant-scoped per project, auto-refreshing every 5s when visible, and retiring automatically if the underlying SSH link drops. |
| **Cluster Execution** | Execute one shell command concurrently across hosts filtered by `aliases`, `environment`, or `tags` (configurable up to 32 workers, default 8) with expandable per-host output cards, unknown-alias reporting, and chat summary export. |
| **Defense-in-Depth Security & Audit** | AES-256-GCM encrypted store, anti-MITM TOFU/strict host-key pinning, hardened shell guard (line continuations, split `-r -f`, obfuscation & inline interpreter detection + strict read-only allowlist), one-time SHA-256 `NEEDS_CONFIRMATION` challenges, least-privilege workspace grants (fresh default **`ro`**, **`prod`** hosts default **`none`**, deepest-ancestor matching), and 10 MiB rotating secret-redacted `audit.jsonl`. |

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

### Model-Facing Tools (3 role-separated tools, slim UTF-8 truncated outputs)

| Tool | Annotations | Purpose |
| :--- | :--- | :--- |
| `ssh_query` | `readOnlyHint: true`, `destructiveHint: false` | Read-only remote inspection: `list_hosts`, `ls` (capped at 300 entries), `test`, `tunnel_list`, `exec_readonly`, `cluster_readonly` (strict read-only allowlist enforced even on `rw` hosts). |
| `ssh_execute` | `readOnlyHint: false`, `destructiveHint: true` | Mutating & transfer operations: `exec`, `cluster` (up to 32 workers), `upload`, `download`, `tunnel` (`start` / `list` / `stop`). |
| `open_ssh_console` | `readOnlyHint: true`, `openWorldHint: false` | Opens the interactive MCP App (`ui://agy-sshtool/app.html`) in `aux_pane` (`hideFloatingComposer: true`) or `global` sidebar, with optional `tab`, `alias`, and `remote_path`. |

### App-Only Tools (`_meta.ui.visibility: ["app"]`, hidden from model)

`app_state`, `app_hosts`, `app_keys`, `app_terminal`, `app_sftp`, `app_tunnels`, `app_cluster`, `app_grants` — invoked strictly by the sandboxed MCP App iframe over JSON-RPC `postMessage`, requiring **no local HTTP/WebSocket listener** and zero CORS/CSRF surface.

---

## Security Model

1. **Encryption at Rest**: Passwords, key passphrases, and imported private keys are encrypted with AES-256-GCM (AAD context-bound per host/key field) before writing `hosts.json` (`0600`). The 32-byte master key lives in `<dataDir>/.master.key` (`0600`, created atomically with `wx`) or `AGY_SSHTOOL_MASTER_KEY`. Secrets are never returned to the model or frontend UI.
2. **SSH Host Key Verification (Anti-MITM)**: Both direct connections and `ProxyJump` hops verify server public keys against `~/.ssh/known_hosts` (plain, wildcard, `@revoked`, and HMAC-SHA1 hashed hosts) plus local TOFU SHA-256 fingerprints (`known-hosts.json`). Key mismatches immediately abort with an explicit MITM warning. Configurable per host (`tofu` default, `strict`, or `off`).
3. **Least-Privilege Workspace Grants & Production Protection**: Fresh installs default to global **`ro` (read-only)** (existing saved `grants.json` preferences are preserved). Hosts tagged `environment: "prod"` default to **`none` (denied)** until explicitly authorized in **Grants & Settings**. Workspace matching resolves the **deepest matching ancestor path**, and MCP tool calls converge subpaths to active workspace roots.
4. **Hardened Command Guard & Danger Gate**: Preprocesses line continuations, quote/backslash/ANSI-C obfuscations, and split flags (`rm -r -f`, `--recursive --force`). Blocks `find -delete`, `rsync --delete`, `xargs rm`, inline interpreters (`python -c`, `perl -e`, `node -e`, `bash -c`, `eval`, `base64 -d | sh`), and outbound uploads (`curl -d/-F/-T`) behind one-time SHA-256 scope-bound `NEEDS_CONFIRMATION` challenges (5-minute TTL, `timingSafeEqual`). Enforces a strict read-only allowlist for `ro` grants and `ssh_query`.
5. **SFTP & ProxyCommand Injection Boundaries**: Strict allowlist validation on `host`, `user`, `alias`, and `proxyJump` blocks shell metacharacters in `ProxyCommand`. Agent SFTP blocks reading sensitive local credentials (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.npmrc`, plugin `dataDir`) and overwriting sensitive shell/system paths (`~/.ssh`, `~/.zshrc`, `~/.bashrc`, `/etc`), and normalizes all remote paths (`path.posix.normalize`) to block `/tmp/..` traversal.
6. **Loopback-Only Tunnels & Opt-in Agent Forwarding**: Port-forward listeners bind exclusively to `127.0.0.1`, enforce host grants on list/start/stop, and retire when the SSH link closes. Agent forwarding (`-A`) is opt-in per host and never silently downgrades.
7. **Redacted Rotating Audit Trail**: Every operation (including keys, grants, SFTP, terminals, tunnels, backups, challenges, and denials) is scrubbed for passwords/tokens/URL credentials and written to `audit.jsonl` (10 MiB auto-rotation, reverse chunked tail search).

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
- `known-hosts.json` (`0600`) — TOFU & trusted SSH host key SHA-256 fingerprints
- `grants.json` (`0600`) — global default (`ro` on new installs) & per-workspace/host grant rules
- `ui-state.json` (`0600`) — language, active tab, `connectTimeoutMs`, `terminalFontFamily`, recent commands
- `audit.jsonl` (`0600`) — secret-redacted, 10 MiB rotating operation audit log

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
- Licensed under the [MIT + No Capture License (MITNC-1.1)](LICENSE) (`SEE LICENSE IN LICENSE`).
