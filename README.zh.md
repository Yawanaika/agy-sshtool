# agy-sshtool · Antigravity (AGY) 原生 SSH & SFTP MCP 插件与交互式控制台

[English](README.md) | 中文

[![npm version](https://img.shields.io/npm/v/agy-sshtool.svg)](https://www.npmjs.com/package/agy-sshtool)
[![npm downloads](https://img.shields.io/npm/dm/agy-sshtool.svg)](https://www.npmjs.com/package/agy-sshtool)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >= 22.5](https://img.shields.io/badge/node-%3E%3D22.5.0-brightgreen.svg)](https://nodejs.org)
[![MCP App SEP-1865](https://img.shields.io/badge/MCP%20App-SEP--1865-0ea5e9.svg)](https://github.com/modelcontextprotocol/ext-apps)
[![M8ven_Score](https://m8ven.ai/badge/mcp/yawanaika/agy-sshtool)](https://m8ven.ai/mcp/yawanaika/agy-sshtool?s=readme)

专用于 **Google Antigravity (AGY)** 的原生 SSH & SFTP 远程运维插件、MCP 服务端与 **SEP-1865 MCP App** 可视化控制台：内置持久化 `ssh2` 连接池、多跳 `ProxyJump` / `ProxyCommand`、可选 `ForwardAgent`、**纯 MCP 通道零本地端口的 `xterm.js` 多标签 Web 终端**、可视化 SFTP 文件浏览与传输、`127.0.0.1` 本地端口转发隧道、多机并发集群执行、托管密钥库、`~/.ssh/config` 一键导入、高危命令二次确认、可选项目级授权与全量审计日志。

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
| **主机清单管理** | 主机增删改查、模糊搜索、按环境折叠分组、单机与分组批量连通性测试（带延迟显示）；支持私钥 / 托管密钥 / 密码 / SSH Agent 认证、多级 `ProxyJump` 跳板机、`ProxyCommand`（支持 `%h %p %r %n %%`）以及按主机开启的 `ForwardAgent`（`ssh -A`）；支持 `scrypt + AES-256-GCM` 加密导出与导入备份。 |
| **托管密钥库** | 统一登记本地路径密钥（实时 `stat` 检查就绪状态）或加密导入私钥正文（AES-256-GCM 落盘），支持可选口令与备注，清晰展示引用该密钥的主机列表。 |
| **`~/.ssh/config` 一键导入** | 解析标准 `~/.ssh/config`（`Host` / `HostName` / `User` / `Port` / `IdentityFile` / `IdentityAgent` / `ForwardAgent` / `ProxyJump` / `ProxyCommand` 与递归 `Include` 通配符展开，内置循环保护），并明细展示被跳过项的原因（通配符、重名、Match 块、非法配置）。 |
| **持久化连接池** | 按别名复用长连接，空闲 30 分钟自动回收，隧道连接自动钉住不回收，链路中断自动重连（最多 3 次）；修改连接参数或删除主机时立即回收旧连接、隧道与终端会话，防止凭据残留。 |
| **纯 MCP 通道 xterm.js 终端** | 内置 `@xterm/xterm` + `@xterm/addon-fit` 多标签交互式 PTY 终端，**全程走 MCP `app_terminal` 通道，无需开放任何本地 HTTP/WebSocket 端口**；支持自适应长轮询、面板关闭重开后 256 KB UTF-8 历史回放、Keyboard-Interactive 交互式认证弹窗、实时切换终端字体，以及一键把终端输出快照附加到对话上下文。 |
| **可视化 SFTP 浏览与传输** | 远端目录浏览、新建文件夹、删除文件/目录、浏览器直接上传/下载、本机绝对路径上传（支持目录递归上传）与保存到本机路径，支持一键附加 `@ssh:<alias>:<path>` 引用到对话。 |
| **本地端口转发隧道** | 将远端内网/数据库端口转发至本机 `127.0.0.1`（自动或指定端口），面板可见时每 5 秒自动刷新，底层 SSH 断链时自动退役释放监听端口。 |
| **集群并发执行** | 按 `aliases` / `environment` / `tags` 筛选多台主机并发执行命令（默认并发度 8），逐主机展示退出码、耗时与 stdout/stderr，并支持一键把集群摘要附加到对话。 |
| **融合纵深安全与审计** | AES-256-GCM 静态凭据加密、高危远端命令 SHA-256 绑定一次性 `NEEDS_CONFIRMATION` 二次确认（5 分钟有效）、默认全局 `rw` 开箱即用且支持按工作区/主机细粒度配置 `rw`/`ro`/`deny` 授权，全量操作追加写入 `audit.jsonl`。 |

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

### 面向模型的工具（仅 2 个，低上下文开销）

| 工具 | 作用 |
| :--- | :--- |
| `ssh_manager` | 统一 8 合 1 远端运维工具：`list_hosts` / `exec` / `cluster` / `upload` / `download` / `ls` / `tunnel`（`start` / `list` / `stop`） / `test` |
| `open_ssh_console` | 打开交互式 MCP App 控制台（`ui://agy-sshtool/app.html`），同时注册 `aux_pane`（侧边栏）与 `global`（全局导航）双入口，可选传入初始 `tab` / `alias` / `remote_path` |

### App 专用工具（`_meta.ui.visibility: ["app"]`，对模型不可见）

内置 `app_state`、`app_hosts`、`app_keys`、`app_terminal`、`app_sftp`、`app_tunnels`、`app_cluster`、`app_grants` 共 8 个专用工具，供单文件沙箱 iframe 通过标准 MCP JSON-RPC 通道调用，**零本地端口、零 CORS/CSRF 暴露面**。

---

## 安全模型

1. **静态加密与最小暴露**：密码、私钥口令与导入的私钥正文在落盘 `hosts.json`（`0600`）前均经 AES-256-GCM（按字段上下文绑定 AAD）加密；32 字节主密钥保存于 `<dataDir>/.master.key`（`0600`）或通过 `AGY_SSHTOOL_MASTER_KEY` 注入。凭据明文与 `proxyCommand` 文本永不暴露给模型。
2. **高危命令闸门**：`rm -rf`、`mkfs`、`dd of=/dev/...`、`shutdown`/`reboot`、防火墙清空、`chmod -R ... /`、管道直跑远程脚本等高危操作统一返回 `NEEDS_CONFIRMATION` 及一次性 SHA-256 作用域绑定 `challengeId`（5 分钟有效、用后即废），对话代理与控制台共用同一套闸门，无法绕过。
3. **灵活项目授权**：默认全局 `rw` 开箱即用；可在「权限与设置」页将全局默认调整为 `ro` 或 `none`（严格隔离），并针对特定工作区路径或特定主机配置 `rw` / `ro` / `deny` 覆盖规则。
4. **仅限回环的端口转发**：隧道严格绑定 `127.0.0.1`，SSH 断链即自动关闭监听。
5. **显式开启 Agent Forwarding**：默认关闭；开启后若本机无可用 Agent Socket 会明确报错，绝不静默降级。
6. **全量操作审计**：所有命令执行、集群运行、文件传输、隧道启停、终端开关、高危确认与拒绝事件均追加记录到 `audit.jsonl`。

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
- `grants.json` (`0600`) — 全局默认与工作区/主机授权规则
- `ui-state.json` (`0600`) — 语言、当前页签、`connectTimeoutMs`、`terminalFontFamily` 与最近命令
- `audit.jsonl` (`0600`) — 追加写入的全量审计日志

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
- 本项目基于 [MIT License](LICENSE) 开源。
