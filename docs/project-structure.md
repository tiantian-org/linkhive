# 工程目录说明

本文解释仓库里每个目录的职责，以及历史上几个容易误解的命名。写它的目的不是改名，
而是让人第一次看仓库时不再猜错。

## 一、仓库结构

```text
zju-connect/                        # 本地目录名（历史 fork 自 zju-connect）
├── go.mod / go.sum                 # module github.com/tiantian-org/linkhive，Go 1.25+
├── main.go / init.go               # package main：VPN 内核 CLI 入口与启动编排
├── config.toml.example             # CLI 单实例 TOML 配置样例（用户本地 config.toml 已 gitignore）
├── Dockerfile / docker-compose.yml # 容器版构建与运行（go build 根包 .）
├── linkhive.plist                  # macOS launchd 守护配置
├── client/                         # 协议客户端：atrust/、easyconnect/、authchallenge/
├── dial/                           # 出站拨号器（代理链 / 超时控制）
├── stack/                          # 数据面转发栈：gvisor/、tcptunnel/、tun/
├── service/                        # 本地对外提供的服务：socks.go、http.go、dns.go、shadowsocks.go…
├── resolve/                        # 域名解析、缓存与域名分流索引
├── underlay/                       # 底层网络出口 / 直连通道
├── internal/                       # 内核内部包：hook_func/、ippool/、ipresource/、keylog/、ping/…
├── configs/                        # Go 包：TOML 配置结构体解析（不是放配置文件的目录）
├── log/                            # 内核日志封装
├── mobile/                         # gomobile 安卓入口
├── docs/                           # 项目文档与实施计划
├── .github/workflows/              # 内核多平台编译、安卓、Docker、桌面打包
└── desktop/                        # 桌面壳（Wails v2 + Go 主进程 + 原生前端）
```

### 几个容易误解的地方

| 目录 / 文件 | 真实职责 | 常见误解 |
|---|---|---|
| `main.go`、`init.go` | `package main`，VPN 内核的 CLI 入口 | 以为是某个库的主程序 |
| `configs/` | Go 包，放的是 **代码**（TOML 结构体解析） | 以为是放 `.toml` 配置文件的目录 |
| `service/` | 本地对客户端提供的 SOCKS/HTTP/DNS 等代理服务 | 以为是 Windows 系统服务 |
| `internal/` | 仅内核内部可用的包（含各平台网卡绑定、pcap 等） | 以为是第三方内部依赖 |
| `stack/`、`dial/`、`underlay/` | 数据面：转发栈、出站拨号、直连旁路 | 以为是业务逻辑 |

内核仍然编译根包 `.`：

```bash
go build -trimpath -ldflags "-s -w -X main.linkhiveVersion=<tag>" .
```

## 二、名称对照表

| 含义 | 实际名称 | 说明 |
|---|---|---|
| 本地仓库目录 | `zju-connect` | 历史 fork 名，**不代表产品名**，可随时改 |
| Go module | `github.com/tiantian-org/linkhive` | 改它会动全仓 import，本次不动 |
| 内核二进制 | `linkhive`（Windows: `linkhive.exe`） | 旧名 `zju-connect.exe` 已废弃 |
| 桌面产品名 | `VPN Hub` | 窗口标题、安装包名 |
| 安装快捷方式名 | `多VPN聚合助手` | 与 Windows「多 VPN 聚合助手」保持一致 |
| 桌面 AppId | `cn.zhaojiale.vpnhub` | Wails 单实例锁与托盘身份 |
| 用户数据目录 | `%APPDATA%\VPN Hub` | 可用 `VPN_HUB_DATA_DIR` 覆盖 |

## 三、桌面壳（`desktop/`）

桌面壳从 Electron 迁移到 **Wails v2** 后，`desktop/` 是一个独立的 Go 子模块：

```text
desktop/
├── go.mod / go.sum            # 独立子模块 github.com/tiantian-org/linkhive/desktop
├── wails.json                 # Wails 工程配置（frontend:build = node ../scripts/prepare-frontend.mjs，在 frontend/ 下执行）
├── main.go                    # embed 前端资源、窗口参数、单实例锁
├── app.go                     # App 门面：37 个导出方法，委托给 internal/* 各服务
├── internal/                  # Go 主进程业务
│   ├── config/                # config.json 读写、归一化、导入导出
│   ├── secret/                # plain: / dpapi: / v1: 加解密
│   ├── instance/              # 多实例进程管理、看护、重试退避
│   ├── prelogin/              # uTLS Chrome 指纹预登录、TOTP
│   ├── sysproxy/              # PAC 服务、Windows 系统代理备份恢复
│   ├── routing/               # CIDR / 域名解析、PAC 规则生成
│   ├── hardid/                # 设备特征码（HID）提取与导入
│   ├── mcp/                   # 本机 MCP 调试服务
│   ├── diagnostics/           # 脱敏诊断包
│   └── desktoputil/           # 原子写、脱敏、端口探测等通用工具
├── src/renderer/              # 前端源码（原生 HTML/CSS/JS，Electron 与 Wails 共用）
├── scripts/
│   ├── hub-bridge.js           # window.hub ↔ Wails 绑定桥接
│   ├── prepare-frontend.mjs    # 拷贝前端到 frontend/dist 并注入桥接脚本
│   ├── version.mjs             # 版本归一化、产物路径与 PowerShell 打包辅助函数
│   └── build-windows.mjs       # 一键出 Setup + portable zip（均内置内核）
├── frontend/dist/             # 前端构建产物（gitignore，保留 .gitkeep）
├── build/                     # 图标与 NSIS 脚本（user-scope 免管理员安装，安装包内置 resources/bin/linkhive.exe）
└── resources/bin/             # 内核二进制（构建产物，gitignore；安装包与绿色版 zip 均打包此文件）
```

**内核完全不动**：桌面壳始终以子进程方式拉起 `linkhive`，两者只通过生成的 TOML
配置、环境变量（`LINKHIVE_TWF_ID` / `LINKHIVE_PASSWORD` / `LINKHIVE_TOTP_SECRET`）
和本地代理端口通信。

## 四、常用开发命令

| 目的 | 命令 |
|---|---|
| 编译内核 | `go build -trimpath -ldflags "-s -w" -o desktop/resources/bin/linkhive.exe .` |
| 内核单测 | `go test ./...` |
| 桌面壳单测 | `cd desktop && go test ./...` |
| 桌面壳竞态检查 | `cd desktop && go test -race ./...` |
| 桥接层单测 | `cd desktop && node --test scripts/hub-bridge.test.mjs` |
| 准备前端产物 | `cd desktop && node scripts/prepare-frontend.mjs`（`wails.json` 的 `frontend:build` 为 `node ../scripts/prepare-frontend.mjs`，由 Wails 在 `frontend/` 目录执行） |
| 本地调试桌面壳 | 先在仓库根目录编译内核到 `desktop/resources/bin/linkhive.exe`，再 `cd desktop && wails dev`（内核查找回退到 `<cwd>/resources/bin` 与 `desktop/resources/bin`） |
| 打 Windows 安装包与绿色版 | `cd desktop && node scripts/build-windows.mjs`（自动编译内核到 `desktop/resources/bin/linkhive.exe`，产出 user-scope NSIS 安装包和内置内核的 `VPNHub-*-portable.zip`） |

> 桌面壳联调前请先退出正在运行的旧版本，并按需要设置 `VPN_HUB_DATA_DIR` 指向一份
> 配置副本，避免抢占 `18091`（PAC）、`1080/8888`（实例代理）和 `18666`（MCP）端口。
