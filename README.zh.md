# agy-sshtool · Antigravity (AGY) 原生 SSH & SFTP MCP 插件与交互式控制台

[English](README.md) | 中文

[![npm version](https://img.shields.io/npm/v/agy-sshtool.svg)](https://www.npmjs.com/package/agy-sshtool)
[![npm downloads](https://img.shields.io/npm/dm/agy-sshtool.svg)](https://www.npmjs.com/package/agy-sshtool)
[![CI](https://github.com/Yawanaika/agy-sshtool/actions/workflows/ci.yml/badge.svg)](https://github.com/Yawanaika/agy-sshtool/actions/workflows/ci.yml)
[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-blue.svg)](LICENSE)
[![Node.js >= 22.5](https://img.shields.io/badge/node-%3E%3D22.5.0-brightgreen.svg)](https://nodejs.org)
[![MCP App SEP-1865](https://img.shields.io/badge/MCP%20App-SEP--1865-0ea5e9.svg)](https://github.com/modelcontextprotocol/ext-apps)
[![M8ven_Score](https://m8ven.ai/badge/mcp/yawanaika/agy-sshtool)](https://m8ven.ai/mcp/yawanaika/agy-sshtool?s=readme)

专用于 **Google Antigravity (AGY)** 的原生 SSH & SFTP 远程运维插件、MCP 服务端与 **SEP-1865 MCP App** 可视化控制台：内置持久化 `ssh2` 连接池与防 MITM 主机公钥 TOFU/Strict 校验、多跳 `ProxyJump` / `ProxyCommand`、可选 `ForwardAgent`、**纯 MCP 通道零本地端口的 `xterm.js` 多标签 Web 终端**、可视化 SFTP 文件浏览与传输、`127.0.0.1` 本地端口转发隧道、多机并发集群执行、托管密钥库、`~/.ssh/config` 一键导入、高危命令二次确认、最小权限默认授权与脱敏轮转审计日志。

---

## 控制台预览

**纯 MCP 通道多标签 `xterm.js` 终端** — 全程通过 MCP 隧道驱动交互式 PTY（零本地 HTTP/WebSocket 端口），支持多跳 `ProxyJump`、256 KB 滚动回放与一键快照附加到对话：

![AGY SSH Tool — 纯 MCP 通道 xterm.js 终端](https://raw.githubusercontent.com/Yawanaika/agy-sshtool/main/docs/images/screenshot-terminal.png)

**可视化 SFTP 文件浏览与传输** — 远端目录浏览、浏览器与本机路径上传下载，以及一键附加 `@ssh:<alias>:<path>` 引用：

![AGY SSH Tool — 可视化 SFTP 文件浏览](https://raw.githubusercontent.com/Yawanaika/agy-sshtool/main/docs/images/screenshot-sftp.png)

---

## 核心能力

| 能力 | 说明 |
| :--- | :--- |
| **主机清单管理** | 主机增删改查、模糊搜索、按环境折叠分组、单机与分组批量连通性测试（带延迟显示）；支持私钥 / 动态解析托管密钥 / 密码 / SSH Agent 认证、按主机配置 `hostKeyPolicy`（`tofu` / `strict` / `off`）、多级 `ProxyJump` 跳板机、`ProxyCommand`（防注入校验，支持 `%h %p %r %n %%`）以及按主机开启的 `ForwardAgent`（`ssh -A`）；支持 `scrypt-v2 + AES-256-GCM` 加密导出与全量校验导入恢复。 |
| **托管密钥库** | 统一登记本地路径密钥（实时 `stat` 检查就绪状态）或加密导入私钥正文（AES-256-GCM 落盘），连接时实时动态解析并在更新/删除密钥时自动回收所有引用主机的连接池。 |
| **`~/.ssh/config` 一键导入** | 严格遵循 OpenSSH 规则，支持 `Host *` 默认指令继承、多别名拆分（`Host web1 web2`）、first-match-wins 优先规则与带数量/大小/深度上限的递归 `Include` 通配符展开；导入结果显式提示含 `ProxyCommand` 或 `ForwardAgent` 的安全风险主机。 |
| **持久化连接池** | 按别名复用长连接，直连与跳板机均执行 TOFU / `~/.ssh/known_hosts` 主机公钥校验，空闲 30 分钟自动回收，隧道连接自动钉住，仅在建通道前针对陈旧连接自动重连一次（严禁对已发出命令非幂等重跑），断链/关闭时自动清理 `ProxyCommand` 进程组。 |
| **纯 MCP 通道 xterm.js 终端** | 内置 `@xterm/xterm` + `@xterm/addon-fit` 多标签交互式 PTY 终端，**全程走 MCP `app_terminal` 通道，无需开放任何本地 HTTP/WebSocket 端口**；支持自适应长轮询、面板关闭重开后 256 KB UTF-8 历史回放、亮/暗主题实时同步、Keyboard-Interactive 弹窗（含取消）、多条 `@ssh` 上下文叠加与「一键发送输出给 AI 诊断」。 |
| **可视化 SFTP 浏览与传输** | 远端目录浏览（识别软链接目标类型 + 大目录筛选过滤）、新建文件夹、防穿越删除、5 MiB 浏览器分块上传/下载、本机绝对路径上传（含 Agent 侧敏感路径边界保护）与保存到本机路径，支持多条 `@ssh:<alias>:<path>` 上下文引用。 |
| **本地端口转发隧道** | 将远端内网/数据库端口转发至本机 `127.0.0.1`（自动或指定端口），列表与启停均按项目权限隔离校验，面板可见时每 5 秒自动刷新并同步顶栏计数，底层 SSH 断链即自动释放监听端口。 |
| **集群并发执行** | 按 `aliases` / `environment` / `tags` 筛选多台主机并发执行命令（支持 1–32 并发，默认 8），明确报告未知别名，逐主机展示退出码、耗时与输出，支持一键附加集群摘要到对话。 |
| **纵深安全与脱敏审计** | AES-256-GCM 静态加密、抗 MITM 主机公钥校验、防绕过 Shell 护栏（续行/拆词/分拆 `-r -f`/内联解释器/外泄拦截 + 严格只读白名单）、一次性 SHA-256 二次确认、最小权限默认授权（新安装默认 **`ro`**，**`prod`** 生产机默认 **`none`** 需显式授权，最深祖先路径匹配）与 10 MiB 轮转自动脱敏 `audit.jsonl`。 |

---

## 快速安装

### 方式一：一键安装为 Antigravity 原生插件（推荐）

要求 Node.js `>= 22.5.0`。运行以下命令即可自动部署完整 AGY 插件包（包含 `plugin.json`、`mcp_config.json`、`rules/AGENTS.md`、`skills/ssh-admin`、MCP 服务端与单文件 MCP App UI）至 `~/.gemini/config/plugins/agy-sshtool`：

```bash
npx -y agy-sshtool install
```

安装完成后，在 Antigravity 的 **Customizations / Plugins** 页面确认启用 **AGY SSH Tool**（或刷新 MCP Servers），即可在侧边栏 `+` 菜单与左侧全局导航栏打开可视化 SSH 控制台。

常用 CLI 命令：

```bash
npx -y agy-sshtool status       # 查看安装状态与数据目录
npx -y agy-sshtool uninstall    # 卸载插件（自动保留用户主机与审计数据）
```

### 方式二：作为独立 MCP Server 挂载

如果你只需要在支持 MCP / MCP App（SEP-1865）的宿主中单独挂载服务端，可直接配置：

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

可通过 `--data-dir=/path/to/data` 或环境变量 `AGY_SSHTOOL_DATA_DIR` 指定数据持久化目录。

### 方式三：从源码开发安装

```bash
git clone https://github.com/Yawanaika/agy-sshtool.git
cd agy-sshtool
npm install
npm run build
node bin/cli.mjs install --link
```

---

## MCP 架构设计

### 面向模型的工具（3 个职责分离工具，UTF-8 安全截断瘦身）

| 工具 | 注解 | 作用 |
| :--- | :--- | :--- |
| `ssh_query` | `readOnlyHint: true`, `destructiveHint: false` | 只读巡检工具：`list_hosts` / `ls`（最多 300 条并报截断） / `test` / `tunnel_list` / `exec_readonly` / `cluster_readonly`（即使主机为 `rw` 授权仍强制执行严格只读白名单） |
| `ssh_execute` | `readOnlyHint: false`, `destructiveHint: true` | 写操作与传输工具：`exec` / `cluster`（1–32 并发） / `upload` / `download` / `tunnel`（`start` / `list` / `stop`） |
| `open_ssh_console` | `readOnlyHint: true`, `openWorldHint: false` | 打开交互式 MCP App 控制台（`ui://agy-sshtool/app.html`），`aux_pane` 入口启用 `hideFloatingComposer: true`，可选传入初始 `tab` / `alias` / `remote_path` |

### App 专用工具（`_meta.ui.visibility: ["app"]`，对模型不可见）

内置 `app_state`、`app_hosts`、`app_keys`、`app_terminal`、`app_sftp`、`app_tunnels`、`app_cluster`、`app_grants` 共 8 个专用工具，供单文件沙箱 iframe 通过标准 MCP JSON-RPC 通道调用，**零本地端口、零 CORS/CSRF 暴露面**。

---

## 安全模型

1. **静态加密与最小暴露**：密码、私钥口令与导入的私钥正文在落盘 `hosts.json`（`0600`）前均经 AES-256-GCM（按字段上下文绑定 AAD）加密；32 字节主密钥以无竞态 `wx` 方式保存于 `<dataDir>/.master.key`（`0600`）或通过 `AGY_SSHTOOL_MASTER_KEY` 注入。凭据明文与 `proxyCommand` 文本永不暴露给模型。
2. **SSH Host Key 抗 MITM 校验**：直连主机与跳板机均校验服务端公钥指纹，结合 `~/.ssh/known_hosts`（支持通配符、`@revoked` 与 HMAC-SHA1 哈希主机名）和本地 TOFU 持久化库（`known-hosts.json`）；公钥指纹发生变更时立即强拦截并弹出明确 MITM 告警。支持按主机设置 `tofu`（默认）/ `strict` / `off`。
3. **最小权限默认授权与生产隔离**：新安装全局默认收紧为 **`ro`（只读）**（已有磁盘上的 `grants.json` 自定义配置自动保留）；标记为 `environment: "prod"` 的生产主机在未于「权限与设置」显式授权前默认返回 **`none`（拒绝）**；支持最深祖先工作区路径匹配，模型传入子路径会自动收敛至活跃工作区根目录。
4. **防绕过命令护栏与高危确认闸门**：预处理合并续行 `\\\n`、反斜杠/引号/ANSI-C 拆词混淆与分拆 `-r -f`/`--recursive --force`，拦截 `find -delete`、`rsync --delete`、`xargs rm`、`python -c`、`perl -e`、`node -e`、`bash -c`、`eval`、`base64 -d | sh`、`curl -d/-F/-T` 外泄等模式，需一次性 SHA-256 + `timingSafeEqual` 的 `NEEDS_CONFIRMATION` 确认；`ro` 授权与 `ssh_query` 强制启用严格只读白名单。
5. **SFTP 边界与 `ProxyCommand` 防注入**：严格校验 `host` / `user` / `alias` / `proxyJump` 禁止一切 Shell 元字符；Agent 侧禁止上传敏感凭据目录（`~/.ssh`、`~/.aws`、`~/.gnupg`、`~/.npmrc`、插件 `dataDir`），禁止下载覆盖敏感配置/系统路径（`~/.ssh`、`~/.zshrc`、`~/.bashrc`、`/etc`），并经 `path.posix.normalize` 阻断 `/tmp/..` 穿越。
6. **仅限回环的端口转发与显式 Agent Forwarding**：隧道严格绑定 `127.0.0.1` 且按项目权限过滤与鉴权，SSH 断链即自动关闭监听；Agent Forwarding 默认关闭且绝不静默降级。
7. **自动脱敏与 10 MiB 轮转审计**：全量操作（含密钥、权限、备份、SFTP、终端、隧道、确认与拒绝）在写入 `audit.jsonl` 前自动通过 `redactText` 脱敏密码/Token/URL 凭据，支持 10 MiB 轮转与尾部倒序分块扫描。

---

## 目录结构

```text
agy-sshtool/
├── plugin.json             # Antigravity 插件清单
├── mcp_config.json         # MCP 服务端启动配置（${PLUGIN_ROOT} / ${PLUGIN_DATA}）
├── assets/logo.svg         # 插件图标
├── rules/AGENTS.md         # Antigravity 代理行为规范
├── skills/ssh-admin/       # SSH 运维 Skill（SKILL.md）
├── bin/cli.mjs             # CLI 入口（install / uninstall / status / serve）
├── src/
│   ├── engine/             # ssh2 连接池、ProxyCommand、PTY、纯 MCP 终端会话注册表、SFTP、隧道、集群
│   ├── guard/              # 远端 Shell 风险分级与 SHA-256 一次性确认挑战存储
│   ├── store/              # AES-256-GCM 凭据库、主机/密钥存储、~/.ssh/config 解析器、授权、审计、UI 状态
│   ├── mcp/                # 原生 MCP stdio 服务端与 SEP-1865 资源提供方
│   ├── app/                # React + xterm.js 单文件 MCP App UI（亮/暗主题自适应、中英双语）
│   ├── manager.ts          # 核心服务编排与模型动作分发
│   └── protocol.ts         # 共享协议类型定义
└── tests/                  # Vitest 单元测试与内嵌 ssh2 Server 集成测试
```

---

## 数据目录

Antigravity 运行时默认保存在 `${PLUGIN_DATA}`（通常为 `~/.gemini/antigravity/plugin_data/agy-sshtool`）：

- `.master.key` (`0600`) — 32 字节 AES-256-GCM 主密钥
- `hosts.json` (`0600`) — 主机与托管密钥（敏感凭据已加密）
- `known-hosts.json` (`0600`) — TOFU 与受信 SSH 主机公钥 SHA-256 指纹库
- `grants.json` (`0600`) — 全局默认（新安装为 `ro`）与工作区/主机授权规则
- `ui-state.json` (`0600`) — 语言、当前页签、`connectTimeoutMs`、`terminalFontFamily` 与最近命令
- `audit.jsonl` (`0600`) — 自动脱敏与 10 MiB 轮转的全量审计日志

---

## 本地开发与测试

```bash
npm install
npm run typecheck   # 校验服务端与前端双 tsconfig
npm run build       # 构建 dist/mcp/server.js 与单文件 dist/app/index.html
npm test            # 运行 Vitest 单元与内嵌 ssh2 Server 集成测试
```

---

## 相关 AGY 插件

- **[agy-dbtool](https://github.com/Yawanaika/agy-dbtool)** — 专用于 Antigravity (AGY) 的安全多数据库 MCP 服务端与可视化控制台，支持 MySQL、PostgreSQL、SQLite、Redis 与 MongoDB，提供 SQL 控制台、`ro`/`rw` 授权、高危二次确认与跨库数据传输。

---

## 致谢与协议

- 能力与工程设计参考自开源项目 [dsh-ssh](https://github.com/zhu1090093659/dsh-web) 与 [agy-dbtool](https://github.com/Yawanaika/agy-dbtool)，并面向 Antigravity 原生插件体系与 SEP-1865 MCP App 协议进行了全面重构。
- 本项目基于 [MIT + No Capture License (MITNC-1.1)](LICENSE) 协议发布（`SEE LICENSE IN LICENSE`）。
