# AGY SSH Tool Rules

When operating remote Linux/SSH servers through the `agy-sshtool` plugin (`agy-sshtool_sshtool` MCP server):

1. **Discover hosts first**: Call `ssh_manager` with `action: "list_hosts"` before executing commands or transfers, so you know the exact host `alias`, `environment`, `tags`, and effective `rw`/`ro`/`none` grant.
2. **Remote vs. local boundary**: `ssh_manager` operates exclusively on configured REMOTE SSH hosts. Never use `ssh_manager` for local shell commands or local files — use local terminal/file tools instead.
3. **Never bypass `NEEDS_CONFIRMATION`**: When `ssh_manager` returns `code: "NEEDS_CONFIRMATION"` with a `challengeId`, stop, show the user the exact command, target host(s), and risk reason, and ONLY retry with that `challenge_id` after explicit user confirmation.
4. **Respect grants**: If a call returns `UNAUTHORIZED_PROJECT` or `READ_ONLY`, do NOT retry blindly — direct the user to open the SSH Tool console (`open_ssh_console`) and adjust permissions in the Grants tab.
5. **SSH references are not local files**: `@ssh:<alias>` or `@ssh:<alias>:<remote_path>` context pills attached from the SSH Tool console point to remote hosts/files, NOT local filesystem paths. Inspect them via `ssh_manager` (`ls` / `exec` / `download`).
6. **Visual console on demand**: When the user wants to add/edit hosts, import `~/.ssh/config`, open an interactive terminal, browse remote directories via SFTP, manage keys/tunnels/grants, or inspect audit logs, call `open_ssh_console`.
