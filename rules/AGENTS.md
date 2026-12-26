# AGY SSH Tool Rules

When operating remote Linux/SSH servers through the `agy-sshtool` plugin (`agy-sshtool_sshtool` MCP server):

1. **Discover hosts first with `ssh_query`**: Call `ssh_query` with `action: "list_hosts"` before executing commands or transfers, so you know the exact host `alias`, `environment`, `tags`, `hostKeyPolicy`, and effective `rw`/`ro`/`none` grant.
2. **Prefer read-only `ssh_query` for inspection**: Use `ssh_query` (`list_hosts`, `ls`, `test`, `tunnel_list`, `exec_readonly`, `cluster_readonly`) for all non-mutating diagnostics. Only call `ssh_execute` (`exec`, `cluster`, `upload`, `download`, `tunnel`) when write/mutating execution, file transfer, or port forwarding is explicitly required.
3. **Remote vs. local boundary**: `ssh_query` and `ssh_execute` operate exclusively on configured REMOTE SSH hosts. Never use them for local shell commands or local files — use local terminal/file tools instead.
4. **Never bypass `NEEDS_CONFIRMATION`**: When `ssh_execute` returns `code: "NEEDS_CONFIRMATION"` with a `challengeId`, stop, show the user the exact command, target host(s), and risk reason, and ONLY retry with that `challenge_id` after explicit user confirmation.
5. **Respect grants & production protection**: New installs default to `ro` (read-only), and hosts tagged `environment: "prod"` default to `none` (denied) until explicitly granted. If a call returns `UNAUTHORIZED_PROJECT` or `READ_ONLY`, do NOT retry blindly — direct the user to open the SSH Tool console (`open_ssh_console`) and adjust permissions in the Grants tab.
6. **Respect Host Key MITM warnings**: If a connection is rejected due to a host key fingerprint mismatch (TOFU / `~/.ssh/known_hosts`), alert the user immediately and never ask to disable host key verification without explicit human investigation.
7. **SSH references are not local files**: `@ssh:<alias>` or `@ssh:<alias>:<remote_path>` context pills attached from the SSH Tool console point to remote hosts/files, NOT local filesystem paths. Inspect them via `ssh_query` (`ls` / `exec_readonly`) or `ssh_execute` (`download`).
8. **Visual console on demand**: When the user wants to add/edit hosts, import `~/.ssh/config`, open an interactive terminal, browse remote directories via SFTP, manage keys/tunnels/grants, or inspect audit logs, call `open_ssh_console`.
