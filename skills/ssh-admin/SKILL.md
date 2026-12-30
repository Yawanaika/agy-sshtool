---
name: ssh-admin
description: Operate remote Linux/SSH servers safely via the agy-sshtool plugin (`ssh_query`, `ssh_execute`, & `open_ssh_console`). Use for listing configured SSH hosts, running read-only diagnostics or authorized remote shell commands, concurrent cluster execution, SFTP transfers, managing 127.0.0.1 port-forward tunnels, handling NEEDS_CONFIRMATION danger challenges, interpreting @ssh context references, and opening the interactive SSH Tool console (with embedded xterm.js terminal).
---

# AGY SSH Tool (`ssh-admin`)

Operate remote Linux servers, clusters, SFTP transfers, and port-forward tunnels through the native Antigravity plugin `agy-sshtool` (`agy-sshtool_sshtool` MCP server).

## Available MCP Tools

1. **`ssh_query`** *(Read-Only, `readOnlyHint: true`)* — safe inspection & diagnostics:
   - `list_hosts` (`query?`): list configured host aliases, connection info (redacted), `hostKeyPolicy`, proxy/agent-forwarding flags, environment, tags, and effective grant (`rw`/`ro`/`none`).
   - `ls` (`alias`, `remote_path?`): list a remote directory over SFTP (defaults to `/`, resolves symlinks, capped at 300 entries).
   - `test` (`alias`): verify SSH connectivity, host key fingerprint (when host key verification is enabled), and round-trip latency.
   - `tunnel_list`: list active `127.0.0.1` port-forward tunnels authorized for the active workspace.
   - `exec_readonly` (`alias`, `command`, `timeout_ms?`): run a strictly read-only diagnostic command on one host (enforces the safe read-only allowlist even on `rw`-granted hosts; combine independent checks into one call).
   - `cluster_readonly` (`command`, `aliases?` | `environment?` | `tags?`, `timeout_ms?`, `max_workers?`): run a strictly read-only inspection command concurrently across filtered hosts (up to 32 workers, default 8).

2. **`ssh_execute`** *(Mutating / Transfer / Tunnel, `destructiveHint: true`)* — authorized state-changing operations:
   - `exec` (`alias`, `command`, `timeout_ms?`, `challenge_id?`): run a shell command on one remote host (`rw` grant required for mutating/non-read-only commands).
   - `cluster` (`command`, `aliases?` | `environment?` | `tags?`, `timeout_ms?`, `max_workers?`, `challenge_id?`): run one command concurrently across filtered hosts (`1..32` workers, default 8). At least one selector (`aliases`, `environment`, or `tags`) is required.
   - `upload` (`alias`, `local_path`, `remote_path`, `recursive?`, `challenge_id?`): upload a local file or directory (`recursive: true`) to an absolute remote path (blocks sensitive local credential paths such as `~/.ssh`, `~/.aws`, `~/.gnupg`, and plugin `dataDir`; targeting critical remote system/auth paths such as `/etc/sudoers`, `/etc/sudoers.d/`, `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/`, `/etc/crontab`, `/etc/cron.d/`, `/etc/systemd/system/`, `/etc/ld.so.preload`, `/etc/pam.d/`, `/etc/profile.d/`, `/etc/passwd`, `/etc/shadow`, or `*/.ssh/authorized_keys{,2}` returns `NEEDS_CONFIRMATION` requiring explicit user approval and `challenge_id`).
   - `download` (`alias`, `remote_path`, `local_path`): download a remote file from an absolute remote path to a local path (blocks overwriting sensitive local shell/SSH/system paths).
   - `tunnel` (`tunnel_action`: `"start"` | `"list"` | `"stop"`, `alias?`, `remote_port?`, `remote_host?`, `local_port?`, `tunnel_id?`): manage local `127.0.0.1` port-forward tunnels (`start`/`stop` require `rw` grant on the target host).

3. **`open_ssh_console`** — opens the interactive MCP App console (`aux_pane` side pane with `hideFloatingComposer: true` or `global` sidebar) with tabs:
   - `hosts`, `terminal`, `transfer`, `tunnels`, `cluster`, `keys`, `grants`, `audit`.

## Security Defaults & Standard Workflows

### Default Least-Privilege Grants
- Fresh installs default to **`ro` (read-only)** globally (preserving any existing `grants.json` preference).
- Hosts tagged `environment: "prod"` default to **`none` (denied)** until explicitly authorized in **Grants & Settings** for a workspace or globally.
- Workspace matching uses **deepest-ancestor path matching**, and MCP tool calls automatically converge subdirectories to the active workspace root.

### Inspecting Servers & Running Diagnostics
1. Call `ssh_query(action="list_hosts")` to confirm available aliases, environments, and effective grants.
2. Combine independent read-only checks into one `ssh_query(action="exec_readonly", ...)` call (e.g., `uname -a && uptime && df -h && free -h`).
3. For fleet checks across an environment or tag, use `ssh_query(action="cluster_readonly", ...)` with `environment` or `tags`.

### Handling `NEEDS_CONFIRMATION`
Destructive or obfuscated commands (`rm -rf`, split `rm -r -f`, `find -delete`, `rsync --delete`, `xargs rm`, `mkfs`, `dd of=/dev/...`, `shutdown`/`reboot`, firewall flushes, piped remote shell / `base64 -d | sh`, inline `python -c` / `perl -e` / `node -e` / `bash -c` / `eval`, `curl -d/-F/-T/--json` exfiltration, etc.) as well as `upload` targeting critical remote system/auth paths (`/etc/sudoers*`, `/etc/ssh/sshd_config*`, `/etc/crontab`, `/etc/cron.d/`, `/etc/systemd/system/`, `/etc/ld.so.preload`, `/etc/pam.d/`, `/etc/profile.d/`, `/etc/passwd`, `/etc/shadow`, `*/.ssh/authorized_keys{,2}`) return `code: "NEEDS_CONFIRMATION"` with a SHA-256 scope-bound one-time `challengeId` (5-minute TTL).
1. Stop immediately — do NOT invent or guess a `challenge_id`.
2. Show the user the exact command or upload target, alias(es), and reason.
3. Only after explicit user confirmation, re-invoke `ssh_execute` with the exact same arguments, scope, and `challenge_id`.

### Port Forwarding to Remote Internal Services
1. Start a tunnel: `ssh_execute(action="tunnel", tunnel_action="start", alias="prod-bastion", remote_host="127.0.0.1", remote_port=5432)`.
2. Inspect active authorized tunnels with `ssh_query(action="tunnel_list")`.
3. Stop it when finished: `ssh_execute(action="tunnel", tunnel_action="stop", tunnel_id="tun-1")`.

### Opening the Visual Console
Call `open_ssh_console(tab="terminal", alias="web-01")` whenever the user asks for an interactive terminal, visual SFTP browser, `~/.ssh/config` import, managed key configuration, grant adjustment, or audit inspection.
