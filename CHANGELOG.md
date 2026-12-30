# Changelog

All notable changes to `agy-sshtool` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.3] - 2026-12-30

### Security
- **Read-Only & Shell Command Guard Hardening**: Blocked ANSI-C `$'...'` quoting in read-only mode, made redirection/segment/token scanners `$'...'`-aware, and expanded ANSI-C danger detection (`\'`, `\U........`); restricted leading env assignments to a strict safe allowlist (`LANG`/`LC_*`/`TZ`/`TERM`/`NO_COLOR`/`CLICOLOR`/`COLUMNS`/`LINES`); fixed positional/flag bypasses in `command`, `pip`/`pip3`/`npm`, `apt`/`apt-cache`, `dpkg`, and `rpm`; hardened `sed` (`[...]` bracket tracking + fail-closed unterminated delimiters) and `awk`/`gawk`/`mawk` (blocked `-W`/`-o`/`-p`/`-D`/unknown flags and fixed postfix `++`/`--` regex desync); removed boolean flags (`--warnings-as-errors`, `--marked`, `--legend`) from value-flag sets and tightened `WRITE_PATTERNS`; added dedicated read-only validators for `ip`, `sysctl`, `openssl` (`-provider` etc.), `hostname`, `date`, `less`, `ack`, `docker compose config`, and `crontab`; looped multi-quote token deobfuscation and added `curl --json` to `DANGER_PATTERNS`.
- **Grant Revocation, SFTP & Audit Hardening**: Enforced `enforceGrantRevocations` on `app_hosts(op="update")` (e.g., when re-tagging a host to `prod`); enforced `assertTerminalGrant` on `app_terminal(op="snapshot")`; required regular files (`stat.isFile()`) on single-file SFTP `upload()` with best-effort partial cleanup on failure; expanded critical remote upload confirmation paths (`/etc/cron.d/`, `/etc/systemd/system/`, `/etc/ld.so.preload`, `/etc/pam.d/`, `/etc/profile.d/`, `authorized_keys2`); passed configured host `password`/`passphrase` as `extraSecrets` into audit records.

### Fixed & Changed
- **Shared Core (`agy-plugin-kit` ^1.2.5)**: Upgraded `agy-plugin-kit` to `^1.2.5` (including deepest-child grant precedence where child `'*': 'deny'` overrides shallower ancestor `'rw'`) and adopted shared MCP helpers (`APP_MIME_TYPE`, `APP_ONLY_META`, `PluginError`, `readPackageVersion`, `createAppOk`, `createAppErr`, `truncateUtf8`).
- **SSH Engine, Pool & Config**: Registered `child.stdin.on('error')` in `startProxyCommand` to prevent uncaught `EPIPE` MCP server crashes; prevented `withClient` pre-channel failures from tearing down pinned/shared pooled clients; prioritized known host-key algorithms from `KnownHostsStore` in `buildConnectConfig` to avoid false MITM mismatches against `~/.ssh/known_hosts`; flattened transitive `ProxyJump` hop chains with cycle detection; fixed `~/.ssh/config` reused `Include` tracking and conditional `Host *` scoping; bracketed IPv6 in `KnownHostsStore` with backward-compatible lookup; replaced `Array.shift()` with a head-index ring buffer in `McpTerminalRegistry`.
- **MCP App UI & Performance**: Avoided double-serializing large `app_sftp(download_base64)` and `app_cluster` payloads in `content[0].text` and capped cluster output; surfaced poll/write errors and truncation notices in `TerminalPanel`; fixed `detectInitialTheme` light-mode detection in `App.tsx`; bounded `ClusterPanel` chat context attachment; added monotonic request sequencing in `AuditPanel`; added `resolve.dedupe` in `vite.config.ts` and updated `SKILL.md` / tool descriptions.
- **Tests**: Added `tests/audit-fixes-regression.spec.ts` (44 tests total).

## [1.2.2] - 2026-12-29

### Changed
- **Shared Core (`agy-plugin-kit` ^1.2.3)**: Upgraded `agy-plugin-kit` dependency to `^1.2.3`.
- **Release Workflow & Changelog**: Updated `.github/workflows/release.yml` to automatically extract the matching version section from `CHANGELOG.md` (with automatic compare link and `--generate-notes` fallback) when publishing GitHub Releases, and aligned historical `1.0.x` changelog dates with git tags.

## [1.2.1] - 2026-12-28

### Security
- **Quote-Aware Read-Only Command Guard**: Replaced raw redirection regexes with quote-aware scanning to block numeric FD redirections (`1>`, `1>>`, `2>`) while allowing valid quoted expressions (`awk '$5 > 100'`, `jq 'select(.n > 0)'`); consistently unescaped backslash-obfuscated arguments; moved mutating/exec-capable utilities (`env`, `mount`, `sort`, `rg`, `journalctl`, `yq`, `dmesg`, `hostnamectl`, etc.) into dedicated read-only validators; tightened `sed`, `awk`, `git`, `curl`, `openssl`, and `service <unit>` rules.
- **Recursive SFTP Boundary & Download Safety**: Blocked recursive agent uploads from ancestors of sensitive local directories (`~`, `.ssh`, `.aws`, `.gemini`, `dataDir`) with per-entry `lstat`/`realpath` checks; gated agent uploads to critical remote system/auth files behind `NEEDS_CONFIRMATION`; enforced regular-file, streaming byte-cap, and atomic temp-file writes on downloads.
- **Grant Revocation & Redaction**: Automatically closed active tunnels and terminals when host grants are revoked; redacted `recentCommands` in `ui-state.json` and terminal scrollback sent to AI; defaulted `resolveModelProjectPath` to `trustRequestedWhenNoRoots: false`.

### Fixed
- **SSH Config, Engine, Terminal & Tunnels**: Fixed `~/.ssh/config` `Match` directives leaking as `Host *`, quoted `Include` paths with spaces, and `%h`/`%n` expansion; preserved output on signal-terminated `execCommand` (`SIGKILL`/OOM); handled RFC 4256 empty KBI (`prompts.length === 0`); added monotonic `authSeq` to stop KBI polling storms and support multi-step 2FA; added `ProxyJump` `forwardOut` timeout and cascading pool invalidation on bastion/key updates; fixed `uploadBuffer`/`downloadBuffer` abrupt-close races, `pty.ts` pending shell timeout, `startTunnel` listen-drop race, and graceful `socket.end()`.
- **Console UI & Shared Kit**: Upgraded to `agy-plugin-kit@^1.2.2`, added `mtime/size` caching to `KnownHostsStore`, surfaced Known Hosts management in `HostsPanel`, added `clearPassphrase` in `KeysPanel`, and fixed `TunnelsPanel` host selector lock, `TerminalPanel` attach/session pruning, `AuditPanel` stale query closure, and `TransferPanel` request sequencing.
- **CI / Release**: Aligned CI to `npm ci --ignore-scripts` and updated `release.yml` to use `agy-plugin-kit/cli` `assertVersionAlignment({ expectedTag })` with prerelease dist-tag support.

### Tests
- Added `tests/security-regression.spec.ts` (37 total tests) covering command guard bypasses, recursive SFTP exfiltration, `Match` isolation, signal-terminated exec, empty/multi-step KBI, and tunnel/stream edge cases.

## [1.2.0] - 2026-12-27

### Changed
- **Shared Core (`agy-plugin-kit` v1.2.0)**: Migrated `GrantsStore` (`PolicyGrantStore`), `UiStateStore` (`JsonStateStore`), `resolveDefaultDataDir` (`resolvePluginDataDir`), and `bridge` (`AgyAppBridge`) to `agy-plugin-kit@1.2.0`, removing ~108 lines of duplicated store/bridge code while preserving 100% on-disk compatibility.
- **CI & Docs**: Added `timeout-minutes: 20` and `npm run release:check` (`assertVersionAlignment`) to CI, and added the CI status badge to `README.md` / `README.zh.md`.

### Tests
- Added `tests/engine-coverage.spec.ts` (+12 tests; 31 total) covering `KnownHostsStore` (`@revoked`, HMAC-SHA1 hashed hosts, wildcards/negation, `strict`/`tofu`/`off`, MITM conflicts), `ProxyCommand` token expansion & real child Duplex lifecycle, circular `Include` & negated wildcards in `~/.ssh/config`, SFTP path normalization & symlink local-boundary guards, `cluster` selectors/isolation, and `McpTerminalRegistry` scrollback eviction, split UTF-8 decoding, ANSI stripping, and KBI auth flows.

## [1.1.1] - 2026-12-26

### Fixed
- **Windows Test Compatibility**: Normalized workspace drive-letter expectations and switched mock MCP root URIs to `pathToFileURL` in `tests/security-hardening.spec.ts`.
- **CI**: Switched macOS matrix runner to `macos-15` and verified cross-platform matrix.

## [1.1.0] - 2026-12-26

### Breaking / Security Default Changes
- **Model Tool Split**: Replaced monolithic `ssh_manager` with role-separated **`ssh_query`** (`readOnlyHint: true`: `list_hosts`, `ls`, `test`, `tunnel_list`, `exec_readonly`, `cluster_readonly`) and **`ssh_execute`** (`destructiveHint: true`: `exec`, `cluster`, `upload`, `download`, `tunnel`). `exec_readonly` and `cluster_readonly` always enforce the strict read-only command allowlist even on `rw`-granted hosts.
- **Least-Privilege Default Grants**: Tightened fresh-install `DEFAULT_GRANTS.globalDefault` from `'rw'` to **`'ro'`** (existing `grants.json` preferences on disk are preserved verbatim). Hosts tagged `environment: "prod"` now default to **`'none'`** until explicitly granted in a workspace or global rule.
- **License Update**: Switched project license to **MIT + No Capture License (MITNC-1.1)** (`SEE LICENSE IN LICENSE`).

### Security Hardening
- **SSH Host Key Verification (Anti-MITM)**: Added `KnownHostsStore` (`known-hosts.json` + `~/.ssh/known_hosts` lookup supporting plain, wildcard, negated, `@revoked`, and HMAC-SHA1 hashed hosts) with per-host `hostKeyPolicy` (`tofu` default, `strict`, `off`) enforced on both direct hosts and `ProxyJump` hops.
- **ProxyCommand Injection Prevention & Encrypted Backup Validation**: Enforced strict allowlist validation on `host`, `user`, `alias`, and `proxyJump` in both `HostStore` and `expandProxyTokens`; validated every host/key record inside `importEncrypted` atomically before import; surfaced `securityWarnings` (`proxyCommand` / `forwardAgent`) on `~/.ssh/config` import.
- **Hardened Shell Guard**: Added line-continuation joining, backslash/quote/ANSI-C token de-obfuscation (`\rm`, `r''m`, `$'rm'`, hex escapes), split `rm -r -f` / `--recursive --force`, `find -delete`, `rsync --delete`, `xargs rm`, inline interpreters (`python -c`, `perl -e`, `node -e`, `bash/sh -c`, `eval`, `base64 -d | sh`), and outbound upload patterns (`curl -d/-F/-T/--data`); added strict read-only allowlist validator.
- **SFTP Path Boundaries & Size Caps**: Blocked agent uploads from sensitive local paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.npmrc`, plugin `dataDir`, etc.) and agent downloads into sensitive local/system paths (`~/.ssh`, `~/.zshrc`, `~/.bashrc`, `~/.gemini/config`, `/etc`, etc.); normalized all remote paths with `path.posix.normalize` to prevent `/tmp/..` root-deletion bypass; enforced 5 MiB limit on inline `upload_base64`/`download_base64`; resolved symlink targets via `sftp.stat`.
- **Unified Authorization & Complete Audit Trail**: Routed `app_sftp`, `app_terminal(open/close)`, `tunnel(list/stop)` through `SshToolService` grant & audit checks; added Zod schema validation across all MCP tools; completed audit logging for `ls`, `cluster` denials, `app_keys`, `app_grants`, and encrypted export/import; integrated `RotatingAuditLog` (10 MiB rotation + automatic secret redaction + reverse chunked tail search).
- **Deepest-Ancestor Grant Matching**: Fixed `GrantsStore.effectiveGrant` to resolve deepest matching workspace ancestor paths and converged MCP model `project_path` to active roots via `agy-plugin-kit/mcp`.

### Reliability, Performance & Data Integrity
- **Integrated `agy-plugin-kit` Core**: Migrated CLI (`runPluginCli` with atomic staging + Windows Node 22 `npm.cmd` fix), atomic JSON/JSONL IO (`.corrupt.*.bak` recovery), `FileSecretVault` (`wx` race-free master key creation + `scrypt-v2` export encryption with legacy bundle compatibility), `ChallengeStore` (bounded capacity + `timingSafeEqual`), and `AgyAppBridge`.
- **Inline Private Key Preservation & Dynamic Managed Keys**: Fixed host editing so inline private keys are never overwritten by default `~/.ssh/id_ed25519`; dynamically resolved `managedKeyId` at connection time and automatically dropped pooled connections on `updateKey`/`deleteKey` (blocking deletion of referenced keys unless forced).
- **Engine & Pool Stability**: Prevented non-idempotent command re-execution after a channel is opened (`withClient` only retries stale pooled connections pre-channel); destroyed `ProxyCommand` transport streams on close/teardown to eliminate zombie child processes; started `execCommand` timeout before `client.exec` with `.unref()`; blocked implicit target password inheritance onto unconfigured `ProxyJump` hops; raised `cluster` `max_workers` independent cap to 32 and reported unknown aliases; upgraded `~/.ssh/config` parser with `Host *` inheritance, multi-alias splitting, OpenSSH first-match-wins, and `Include` file/size limits.
- **MCP Terminal Hot-Path & Output Slimming**: Eliminated `roots/list` RPCs on `app_terminal` `write`/`poll`/`attach`/`resize`; stopped empty polls from extending the 15-minute idle timer and added a 12-session concurrency cap; truncated model `exec`/`cluster`/`ls` output safely with UTF-8 boundary truncation and removed duplicate `structuredContent` payload serialization; added graceful shutdown on `stdin` close.

### MCP App Console (UI)
- Migrated frontend bridge to `AgyAppBridge` with retryable connect, accumulating multi-pill `@ssh` references, and `sendChatMessage`.
- Added `hideFloatingComposer: true` for `aux_pane` entrypoint, restored persisted `activeTab`, and applied incoming `initial.alias` across all applicable tabs.
- Terminal panel: cleared xterm screen on closing last tab, synced xterm palette with host light/dark theme, fixed KBI state-updater anti-pattern, added KBI Cancel button, and added one-click "Send Output to AI" diagnostics.
- Hosts panel: fixed inline key preservation, explicit managed key unbind, clear-passphrase option, `hostKeyPolicy` selector, strict port validation, backup modal credential cleanup, and `~/.ssh/config` security warnings.
- SFTP, Tunnels, Grants, Audit & Cluster panels: added O(N) chunked base64 upload with 5 MiB check, delayed `URL.revokeObjectURL`, symlink badges & directory filter, live top-bar tunnel counter sync, full date/time + hover tooltips in Audit, and updated Grants policy guidance.

### CI/CD
- Added cross-platform GitHub Actions CI (`ubuntu-latest`, `macos-latest`, `windows-latest`) and tag-triggered npm/GitHub release workflow.

## [1.0.4] - 2026-12-12
- Added complete MCP tool annotations across all model and app-only tools.
- Added full end-to-end tool test coverage and patched transitive dependency CVEs.

## [1.0.3] - 2026-12-09
- Synchronized npm metadata, keywords, and bilingual README showcase with sanitized screenshots.

## [1.0.2] - 2026-12-09
- Fixed PTY resize synchronization across connecting state and hidden `FitAddon` layout metrics.

## [1.0.1] - 2026-12-08
- Replaced native browser `confirm`/`prompt` dialogs with in-app modals for sandboxed MCP App iframes.

## [1.0.0] - 2026-12-08
- Initial release of `agy-sshtool` native Antigravity SSH & SFTP MCP plugin and SEP-1865 MCP App console.
