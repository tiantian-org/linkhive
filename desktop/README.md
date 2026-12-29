# VPN Hub · 多 VPN 聚合助手

把多个深信服 EasyConnect / aTrust 网关聚合到一个桌面应用里：每个网关一个独立代理进程，按登录后返回的内网资源自动生成 PAC，浏览器/系统自动分流。不用再装多个客户端、不用手动切代理。

> 仅限在你有合法授权的网络与账号上使用。第三方客户端可能不符合单位网络管理规定，请自行评估。

## 功能

- 多实例同时在线：每个网关独立 SOCKS5 / HTTP 代理，只监听 `127.0.0.1`
- 少配置：常用网关一键预设；粘贴登录地址自动解析主机/端口；端口、名称、优先级自动分配；保存后自动连接
- 自动登录：账号密码、设备特征码（HID / hardid，连接时自动从官方客户端读取）、TOTP 动态令牌（专用 OTP App 无法导出密钥时，连接会自动弹窗要求输入）
- 自动分流：读取网关资源列表生成 PAC，写入系统代理（Windows 注册表 PAC / macOS 各网络服务自动代理）；退出时恢复原设置
- 代理切换：首页「网络代理」右侧的「系统代理」开关可接管或恢复原系统代理设置
- 网段冲突可控：范围更具体优先；同样范围时按实例优先级（0-100）决出；也可用「手动路由」强制指定
- 托盘常驻（Windows）/ Dock 常驻（macOS 点红叉隐藏整个应用，点 Dock 图标恢复）/ 开机自启 / 关窗不断线
- 端口转发：把内网数据库等 TCP/UDP 服务映射到本机端口
- 分发友好：导出/导入配置包（不含密码与设备特征码）；安装版 / 绿色版
- AI 诊断：一键生成脱敏诊断包 + 排障提示词，粘贴给任意 AI 分析
- MCP 调试：在本机暴露只读 MCP 接口，把地址和令牌交给 Agent 直接排查

## 安装

- **Windows 安装版**：运行 `VPNHub-Setup-x.y.z.exe`，按向导安装（当前用户目录，无需管理员）。
- **Windows 绿色版**：解压 `VPNHub-x.y.z-portable.zip` 后直接运行 `VPNHub.exe`（压缩包内已包含 `resources/bin/linkhive.exe` 内核，请整目录解压使用）。
- **macOS**：打开 `VPNHub-x.y.z-<arch>-mac.dmg`，把「VPN Hub」拖入「应用程序」（或解压 `.zip` 后使用）。内核已内置在 `VPN Hub.app/Contents/Resources/bin/linkhive`。安装包未做 Apple 开发者签名/公证，首次打开需放行一次（DMG 窗口内附双击可看的 `首次打开说明.html`）：macOS 15 起请双击一次后到 **系统设置 → 隐私与安全性 → 底部「安全性」→「仍要打开」**，或在终端执行 `xattr -dr com.apple.quarantine "/Applications/VPN Hub.app"`（无需 sudo）。
- 系统要求：Windows 10 1803+ / Windows 11 x64（WebView2 运行时，安装包会引导安装）；macOS 11+（Apple Silicon arm64 或 Intel amd64，使用系统自带 WebKit，无需额外运行时）。

## 快速上手

1. 打开应用后，已配置的网关直接显示在首页。添加新网关时可在首页空列表中选择常用网关，或在「更多设置 → 常用配置」左侧点「+ 添加」。
2. **设备特征码（HID）不用手动配置**：连接时如果网关要求，优先使用官方 EasyConnect 客户端已生成的值（Windows 读取 `C:\ProgramData\Sangfor\SSL\hardid.xml` 及客户端日志；macOS 读取 `hardid.xml` 或 `/Library/Logs/Sangfor/EasyConnect/ECAgent.log`）。
   - Windows 本机没装官方客户端时按原算法计算：硬盘序列号 → 默认路由网卡 MAC → 卷序列号 → 主机名。
   - macOS 未装官方客户端时按官方 Mac 客户端算法本地计算：硬件序列号（IOKit）MD5 与 `networksetup -getmacaddress` 硬件 MAC 的 MD5 混合后再取 MD5（已验证与官方 `ECAgent` 输出完全一致）。
   - 特征码与电脑绑定，不能复制到别的电脑；换电脑会在新电脑上重新获取或计算。
3. 在添加窗口点「保存并连接」，或在首页点某条网关的「连接」。启用自动接管时，连接成功后浏览器可按规则访问内网。
4. 需要暂停浏览器分流时，关闭首页的「系统代理」开关。已连接的 VPN 和端口转发继续工作。

「更多设置 → 常用配置」可编辑网关与转发端口，并查看所选网关的连接日志；「分流与优先级」独立管理各网关优先级与资源、网段冲突、手动路由和路由测试；「设置」保留系统代理、启动常驻、AI 诊断与调试等全局选项。升级到 0.3.0 后会自动读取原配置目录与原有加密密码，无需重新导入或重新填写密码。

> 网关还要求短信或图形验证码时，本工具不接管这类验证：可先用官方客户端登录，在实例「高级」里粘贴会话 TWFID 作为手动会话（会过期，需更新）。动态口令（OTP）支持连接时弹窗输入。

## 给其他同事使用

1. 把安装包（或绿色版 zip 压缩包，需让对方先解压）发给对方。
2. 对方打开后从常用网关里选一个，填自己的账号密码即可；如果网关要求设备特征码，应用会自动读取官方客户端；没装客户端则按官方算法本机计算（建议先用**自己的电脑**上的官方客户端登录一次，保证与网关已登记的值一致）。
3. 也可以由你「导出配置包」发给对方导入（只含网关地址、账号、端口、优先级等，不含密码和特征码）。

## AI 诊断（推荐）

出问题时不用手动截图、翻日志：

1. 打开「更多设置 → 设置」→ **AI 诊断与调试**。
2. 可选填写「问题描述」（例如“兆维显示已连接，但 GitLab 打不开”）。
3. 点 **复制诊断提示词**，粘贴到任意 AI 对话（ChatGPT、Claude、Qoder 等）即可；也可以「保存 .md」保留一份。

诊断包包含：应用/内核版本、实例状态与错误、系统代理与 PAC 摘要、脱敏设置、各实例最近日志，以及一段固定的排障提示词（要求 AI 先给结论、再给证据和可执行步骤）。

- 密码、TWFID、设备特征码会自动隐藏；内网 IP 会保留（排障需要）。
- 实例错误提示上也有「复制诊断给 AI」按钮，一键带上下文。
- 诊断包只在你点击时生成，不会自动上传到任何地方。

## MCP 调试（高级，可交给 Agent）

1. 「更多设置 → 设置」→ AI 诊断与调试 → 打开 **MCP 调试接口**。
2. 点「复制 Agent 配置」，粘贴到支持 MCP 的 Agent（Qoder、Claude Code、Cursor 等）。
   配置形如：

   ```json
   {
     "mcpServers": {
       "vpn-hub": {
         "url": "http://127.0.0.1:18666/mcp",
         "headers": { "Authorization": "Bearer <令牌>" }
       }
     }
   }
   ```

3. 默认只读工具：`vpn_state`、`vpn_diagnostics`、`vpn_logs`、`vpn_test_route`、`vpn_pac`。
4. 需要 Agent 帮你连接/断开/刷新资源时，再打开「允许 Agent 执行连接/断开」。

安全约束：仅监听 `127.0.0.1`；所有请求需 Bearer 令牌（可重置）；输出中的密码/会话令牌/设备特征码已打码。令牌等同于本机调试权限，不要发到公开场合。

## 路由与优先级

规则生效顺序：

1. **本机直连**：`127.0.0.0/8`、`169.254.0.0/16`、本机所有网卡所在网段（避免局域网设备被送进 VPN）。
2. **手动路由**：在「分流与优先级 → 手动路由」里配置的网段/域名，可指定某个实例或直连。
3. **自动资源**：网关返回的资源网段/域名；**范围更具体者优先**（`/24` 优先于 `/8`），范围相同时**优先级数值大**的实例优先。

「网段冲突检测」会列出两个实例声明的重叠网段以及当前实际生效的一方。例如「兆维」声明了大范围 `10.x`，但「履职」的 `10.40.10.x` 更具体，所以后者优先。

## 与其他 VPN / 零信任客户端共存

- 本应用只修改「系统代理 PAC」：不装驱动、不改路由表、不改 DNS，因此不会破坏已安装的零信任客户端。
- 对方客户端如果是全局 TUN 接管流量，会优先于 PAC，两者目标网段可能冲突；建议只启用一个，或用「手动路由」明确分流。
- 若需避开其他 VPN 的虚拟网卡，可在设置里「绑定物理网卡」（全局）或实例「高级」中单独指定。
- 「保护代理设置」会在 PAC 被其他程序改动时自动改回；如与其他客户端互相覆盖，可关闭该选项。

### 与 Clash / mihomo 共存

Windows 只有一份系统代理设置：Clash 写「代理服务器 `127.0.0.1:7897`」，本应用写「自动配置脚本（PAC）」，两边都开着就会互相覆盖，表现为分流时好时坏。推荐让本应用做总入口：

1. 设置 →「上游代理（Clash 等）」填 Clash 的混合端口，例如 `127.0.0.1:7897`。
2. 在 Clash 里关闭「系统代理」开关，只保留本应用接管系统代理。
3. 之后未命中任何 VPN 资源的流量返回 `PROXY 127.0.0.1:7897; DIRECT`（上游没启动时自动退回直连），内网资源仍按各实例分流。

## 数据与安全

- Windows 下密码、TOTP 密钥、手动会话、设备特征码使用 DPAPI 加密保存（同时兼容旧版 Electron `safeStorage` / OSCrypt 的 `v1:` 密文）。macOS 版本目前使用本地混淆/明文标记存储（尚未接入钥匙串 Keychain），请妥善保管数据目录。
- 所有代理只监听 `127.0.0.1`，不对外开放。
- 运行日志自动对会话令牌打码；日常关闭「调试日志」，避免记录敏感内容。
- 数据目录：Windows 为 `%APPDATA%\VPN Hub`，macOS 为 `~/Library/Application Support/VPN Hub`（可用环境变量 `VPN_HUB_DATA_DIR` 覆盖）。卸载或删除该目录即可清除配置。
- 「恢复原设置」按钮可随时还原系统代理；异常退出后下次启动也会自动恢复上次接管前的设置。

## 开发与构建

桌面壳是独立的 Go 子模块（`desktop/go.mod`），界面沿用原生 HTML/CSS/JS，无需 npm 依赖。

```bash
# 1. 校验
go test ./...                   # 仓库根目录：内核单测

cd desktop
go test ./...                   # 桌面壳单测
node --test scripts/hub-bridge.test.mjs   # window.hub 契约测试

# 2. 本地调试（需先安装 Wails CLI: go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.4）
# 以下在仓库根目录执行：编译内核到 desktop/resources/bin/linkhive.exe（. 为仓库根 Go 包，勿在 desktop/ 子模块内构建 ..）
go build -trimpath -ldflags "-s -w" -o desktop/resources/bin/linkhive.exe .
cd desktop && wails dev

# 3. 一键构建 Windows 安装包 + 绿色版（输出到 desktop/dist；支持 --version v0.3.1 或 VERSION 环境变量）
cd desktop && node scripts/build-windows.mjs

# 4. 一键构建 macOS DMG + ZIP（当前机器原生架构；可加 --arch arm64 或 --arch amd64）
#    需要本机安装 Go >= 1.26 与 Xcode 命令行工具（xcode-select --install）
cd desktop && node scripts/build-macos.mjs
```

- 界面：Wails v2 + 原生 HTML/CSS/JS，无远程内容；`scripts/hub-bridge.js` 把 `window.hub` 桥接到 `window.go.main.App`。
- 代理核心：内置本项目 [LinkHive](../README.md)（AGPL-3.0）可执行文件，以独立进程启动。Windows 从 `VPNHub.exe` 旁的 `resources/bin/linkhive.exe` 加载；macOS `.app` 从 `Contents/Resources/bin/linkhive` 加载；`wails dev` 下回退查找 `<cwd>/resources/bin`（macOS 构建命令 `CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -o desktop/resources/bin/linkhive .`）。
- macOS 平台细节：界面用系统 WKWebView（与 Windows 的 WebView2 同属 Wails v2，非 Electron）；系统代理通过 `networksetup` 对全部启用网络服务写入 PAC 并备份/恢复原静态代理开关，冲突保护基于 `scutil --proxy`；开机自启通过用户 LaunchAgent（仅对已安装的非临时 `.app` 生效）；因 `getlantern/systray` 与 Wails 的 `NSApplication` 冲突，macOS 下不启用托盘图标，改用原生应用隐藏 + Dock 恢复。
- 兼容网关 TLS 指纹：登录阶段使用 uTLS（Chrome ClientHello + X25519MLKEM768），不再依赖系统 `curl.exe`。

## 免责声明

本程序按原样提供，不对正确性或可靠性作保证。使用本程序造成的问题或后果由使用者自行承担。请遵守所在单位的网络与信息安全规定。
