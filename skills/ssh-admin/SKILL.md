---
name: ssh-admin
description: Operate remote Linux/SSH servers safely via the agy-sshtool plugin (`ssh_manager` & `open_ssh_console`). Use for listing configured SSH hosts, executing remote shell commands, running concurrent cluster commands, transferring files via SFTP, managing 127.0.0.1 port-forward tunnels, handling NEEDS_CONFIRMATION danger challenges, interpreting @ssh context references, and opening the interactive SSH Tool console (with embedded xterm.js terminal).
---

# AGY SSH Tool (`ssh-admin`)

Operate remote Linux servers, clusters, SFTP transfers, and port-forward tunnels through the native Antigravity plugin `agy-sshtool` (`agy-sshtool_sshtool` MCP server).

## Available MCP Tools

1. **`ssh_manager`** — unified remote SSH tool with 8 actions:
   - `list_hosts` (`query?`): list configured host aliases, connection info (redacted), proxy/agent-forwarding flags, environment, tags, and effective grant (`rw`/`ro`/`none`).
   - `exec` (`alias`, `command`, `timeout_ms?`, `challenge_id?`): run a shell command on one remote host via the persistent connection pool. Prefer combining independent read-only checks into a single command.
   - `cluster` (`command`, `aliases?` | `environment?` | `tags?`, `timeout_ms?`, `max_workers?`, `challenge_id?`): run one command concurrently across filtered hosts (default concurrency 8). At least one selector (`aliases`, `environment`, or `tags`) is required.
   - `upload` (`alias`, `local_path`, `remote_path`, `recursive?`): upload a local file or directory (`recursive: true`) to an absolute remote path.
   - `download` (`alias`, `remote_path`, `local_path`): download a remote file to a local path.
   - `ls` (`alias`, `remote_path?`): list a remote directory over SFTP (defaults to `/`).
   - `tunnel` (`tunnel_action`: `"start"` | `"list"` | `"stop"`, `alias?`, `remote_port?`, `remote_host?`, `local_port?`, `tunnel_id?`): manage local `127.0.0.1` port-forward tunnels.
   - `test` (`alias`): verify SSH connectivity and round-trip latency.

2. **`open_ssh_console`** — opens the interactive MCP App console (`aux_pane` side pane or `global` sidebar) with tabs:
   - `hosts`, `terminal`, `transfer`, `tunnels`, `cluster`, `keys`, `grants`, `audit`.

## Standard Workflows

### Inspecting Servers & Running Diagnostics
1. Call `ssh_manager(action="list_hosts")` to confirm available aliases and environments.
2. Combine independent read-only checks into one `exec` call (e.g., `uname -a && uptime && df -h && free -h`) to reduce round trips.
3. For fleet checks across an environment or tag, use `cluster` with `environment` or `tags`.

### Handling `NEEDS_CONFIRMATION`
Destructive commands (`rm -rf`, `mkfs`, `dd of=/dev/...`, `shutdown`/`reboot`, firewall flushes, piped remote shell installs, etc.) return `code: "NEEDS_CONFIRMATION"` with a SHA-256 scope-bound one-time `challengeId` (5-minute TTL).
1. Stop immediately — do NOT invent or guess a `challenge_id`.
2. Show the user the exact command, target alias(es), and reason.
3. Only after explicit user confirmation, re-invoke `ssh_manager` with the exact same command, scope, and `challenge_id`.

### Port Forwarding to Remote Internal Services
1. Start a tunnel: `ssh_manager(action="tunnel", tunnel_action="start", alias="prod-bastion", remote_host="127.0.0.1", remote_port=5432)`.
2. Note the bound `127.0.0.1:<localPort>` returned in the result.
3. Stop it when finished: `ssh_manager(action="tunnel", tunnel_action="stop", tunnel_id="tun-1")`.

### Opening the Visual Console
Call `open_ssh_console(tab="terminal", alias="web-01")` whenever the user asks for an interactive terminal, visual SFTP browser, `~/.ssh/config` import, managed key configuration, grant adjustment, or audit inspection.
