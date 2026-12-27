# Changelog

All notable changes to `agy-sshtool` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

## [1.0.4] - 2026-04-12
- Added complete MCP tool annotations across all model and app-only tools.
- Added full end-to-end tool test coverage and patched transitive dependency CVEs.

## [1.0.3] - 2026-04-10
- Synchronized npm metadata, keywords, and bilingual README showcase with sanitized screenshots.

## [1.0.2] - 2026-04-08
- Fixed PTY resize synchronization across connecting state and hidden `FitAddon` layout metrics.

## [1.0.1] - 2026-04-07
- Replaced native browser `confirm`/`prompt` dialogs with in-app modals for sandboxed MCP App iframes.

## [1.0.0] - 2026-04-06
- Initial release of `agy-sshtool` native Antigravity SSH & SFTP MCP plugin and SEP-1865 MCP App console.
