# VPN Hub

> 多 VPN 聚合桌面端 · 内置 LinkHive 内核（深信服 EasyConnect / aTrust）

> 🚫 **免责声明**
>
> 本程序**按原样提供**，作者**不对程序的正确性或可靠性提供保证**，请使用者自行判断具体场景是否适合使用该程序，**使用该程序造成的问题或后果由使用者自行承担**！

---

中文 | [English](README_en.md)

### 关于 VPN Hub

VPN Hub 是一个桌面应用（支持 Windows 与 macOS）：把多个 EasyConnect / aTrust 网关聚合到一个应用里——每个网关一个独立代理进程（只监听 `127.0.0.1`），按登录后返回的内网资源自动生成 PAC，浏览器与系统自动分流。不用装多个客户端，也不用手动切代理。

- **下载**：Windows 获取 `VPNHub-Setup-x.y.z.exe`（安装版）或 `VPNHub-x.y.z-portable.zip`（绿色版）；macOS 获取 `VPNHub-x.y.z-arm64-mac.dmg` / `.zip` 或 `-amd64-mac.dmg` / `.zip`（Apple Silicon / Intel，均已内置内核；未做 Apple 公证，首次打开放行方法见 DMG 内的「首次打开说明.html」或 `desktop/README.md`）
- **详细文档**：[desktop/README.md](desktop/README.md)（快速上手、HID 设备特征码、端口转发、诊断包等）
- **系统要求**：Windows 10 1803+ / Windows 11（x64，WebView2）或 macOS 11+（Apple Silicon / Intel，原生 WebKit）

> 仅限在你有合法授权的网络与账号上使用。使用第三方客户端可能不符合单位网络管理规定，请自行评估。

### LinkHive 内核（命令行）

VPN Hub 内置的代理内核 `linkhive.exe` 由本仓库源码构建，也可独立运行：支持 EasyConnect / aTrust 双协议，覆盖 Windows / Linux / macOS / Android / Docker / OpenWrt，提供 SOCKS5、HTTP、Shadowsocks、端口转发、TUN 等能力。内核在 [zju-connect](https://github.com/mythologyli/zju-connect)（AGPL-3.0）基础上持续演进，上游又基于 [EasierConnect](https://github.com/lyc8503/EasierConnect)（现已停止维护，感谢原作者 [lyc8503](https://github.com/lyc8503)）。

- 本项目与上游 zju-connect、浙江大学、深信服均无隶属关系；相关名称与商标归各自权利人所有。
- 问题反馈请使用本仓库的 [Issues](https://github.com/tiantian-org/linkhive/issues)。
- Linux/macOS 图形客户端可尝试 [EZ4Connect](https://github.com/chenx-dust/EZ4Connect)（支持 aTrust）或 [hitsz-connect-verge](https://github.com/kowyo/hitsz-connect-verge)；ZJU 用户请将服务器地址设为 `rvpn.zju.edu.cn:443`。

**从上游 zju-connect 迁移**：可执行文件名由 `zju-connect` 改为 `linkhive`；环境变量前缀由 `ZJU_CONNECT_` 改为 `LINKHIVE_`（如 `ZJU_CONNECT_PASSWORD` → `LINKHIVE_PASSWORD`）；命令行参数名与配置文件键名保持不变。

### 使用方法

#### 直接运行

##### 使用 EasyConnect 协议

+ 如果你是来自 ZJU 的用户：

  1. 在 [Release](https://github.com/tiantian-org/linkhive/releases) 页面下载对应平台的最新版本。

  2. 以 macOS 为例，解压出可执行文件 `linkhive`。

  3. macOS 需要先解除安全限制。命令行运行：`sudo xattr -rd com.apple.quarantine linkhive`。

  4. 命令行运行：`./linkhive -protocol easyconnect -username <上网账户> -password <密码>`。

  5. 此时 `1080` 端口为 Socks5 代理，`1081` 端口为 HTTP 代理。如需更改默认端口，请参考参数说明。

+ 如果你是非 ZJU 的用户：

  其他步骤与上述相同，运行参数请尝试设置为：

  `./linkhive -server <服务器地址> -port <服务器端口> -username xxx -password xxx -disable-zju-config -skip-domain-resource -remote-dns-server auto`

  如果你的服务器需要输入图形验证码，运行参数请尝试设置为：

  `./linkhive -server <服务器地址> -port <服务器端口> -username xxx -password xxx -disable-zju-config -skip-domain-resource -remote-dns-server auto -disable-multi-line -graph-code-file graph_code.jpg`

  登录时会将图片保存至 `graph_code.jpg` 文件，请查看并手动输入验证码。

  *详情见此[链接](https://github.com/Mythologyli/zju-connect/issues/65#issuecomment-2650185322)*

##### 使用 aTrust 协议

+ 如果你是来自 ZJU 的用户：

  其他步骤与 EasyConnect 相同，运行参数请设置为：

  `./linkhive -protocol atrust -username <上网账户> -password <密码> -client-data-file client_data.json`

  之后按照提示操作。如果你不希望保存登录状态，可以不填 `-client-data-file` 参数。

+ 如果你是非 ZJU 的用户：

  其他步骤与 ZJU 用户相同，请根据情况指定登录域及协议。

  **如何确定登录域及协议？**

  1. 运行 `./linkhive -protocol atrust -server <服务器地址> -port <服务器端口> -auth-info`。
  2. 该命令会获取可用的认证方式，例如
     ```json
     [{"loginDomain":"Radius","authType":"auth/psw","authName":"上网账号","loginUrl":""},{"loginDomain":"local","authType":"auth/psw","authName":"IDC运维账号","loginUrl":""},{"loginDomain":"radius93482","authType":"auth/psw","authName":"INTL ID","loginUrl":""}]
     ```
     包含三个登录方式。方式一的登录域为 `Radius`，认证类型为 `auth/psw`。如果要使用方式一登录，则需要在运行参数中添加 `-login-domain Radius -auth-type "auth/psw"`。
  3. 目前支持的认证类型包括 `auth/psw`（密码验证）、`auth/cas`（CAS 验证）、`auth/smsCheckCode`（短信验证码验证）。

#### 作为服务运行

[链接](docs/service.md)

#### Docker 运行

[链接](docs/docker.md)

### 警告

1. 当使用其他开启了 TUN 模式的代理工具，同时配合 linkhive 作为下游代理时，请注意务必提供正确的分流规则，参考[此 issue](https://github.com/Mythologyli/zju-connect/issues/57)

### TUN 模式注意事项

1. 需要管理员权限运行

2. Windows 系统需要前往 [Wintun 官网](https://www.wintun.net)下载 `wintun.dll` 并放置于可执行文件同目录下

3. EasyConnect 协议下的推荐配置为 `-tun-mode -add-route -dns-hijack`

4. aTrust 协议下的推荐配置为 `-tun-mode -add-route -dns-hijack -fake-ip`。在使用 aTrust 协议时，如果不使用 DNS劫持/Fake IP，直接通过 TUN 网卡的涉及域名的 TCP 流量可能会出错

### 参数说明

#### 通用参数

+ `protocol`: 登录协议，支持 `easyconnect`/`atrust`，默认为 `easyconnect`

+ `server`: VPN 服务端地址，默认为 `rvpn.zju.edu.cn`/`vpn.zju.edu.cn`

+ `port`: VPN 服务端端口，默认为 `443`

+ `username`: 网络账户。例如：学号

+ `password`: 网络账户密码（敏感信息建议使用环境变量 `LINKHIVE_PASSWORD` 给定）

+ `graph-code-file`: 图形验证码文件路径。默认为空。在 aTrust 模式下，留空时使用浏览器完成验证码，设置路径则登录时会将图形验证码保存至该文件，由用户手动输入 JSON

+ `totp-secret`: TOTP 密钥，可用于自动完成 TOTP 验证。如服务端无需 TOTP 验证或希望手动输入验证码，可不填（敏感信息建议使用环境变量 `LINKHIVE_TOTP_SECRET` 给定）

+ `disable-remote-dns`: 禁用远端 DNS 改用本地 DNS，一般不需要加此参数

+ `disable-server-config`: 禁用服务端配置，一般不需要加此参数

+ `socks-bind`: SOCKS5 代理监听地址，默认为 `:1080`

+ `socks-user`: SOCKS5 代理用户名，不填则不需要认证

+ `socks-passwd`: SOCKS5 代理密码，不填则不需要认证

+ `http-bind`: HTTP 代理监听地址，默认为 `:1081`。为 `""` 时不启用 HTTP 代理

+ `shadowsocks-url`: Shadowsocks 服务端 URL。例如：`ss://aes-128-gcm:password@server:port`。格式[参考此处](https://github.com/shadowsocks/go-shadowsocks2)

+ `dial-direct-proxy`: 当 URL 未命中规则，切换到直连时使用代理，常用于与其他代理工具配合的场景，目前仅支持 http 代理。例如：`http://127.0.0.1:7890"`，为 `""` 时不启用

+ `tcp-tunnel-mode`: TCP 隧道模式，默认为 `false`。启用后仅可通过 TCP 隧道代理 TCP 流量。由于只有 aTrust 支持 TCP 隧道，此模式在 EasyConnect 下无效。启用后会禁用 TUN 模式

+ `tun-mode`: TUN 模式（实验性）。请阅读 TUN 模式注意事项

+ `add-route`: 启用 TUN 模式时根据服务端下发配置添加路由

+ `dns-ttl`: DNS 缓存时间，默认为 `3600` 秒

+ `disable-keep-alive`: 禁用定时保活，一般不需要加此参数

+ `keep-alive-url`: 使用 HTTP 保活，适用于服务端不下发 DNS 的情况。填写要访问的 URL，例如 `https://www.cnki.net/favicon.ico` 。默认为空，此时使用服务端下发的 DNS 保活

+ `remote-dns-server`: 远端 DNS 服务器地址，默认为 `auto`。设置为 auto 时使用从服务端获取的 DNS 服务器，如果未能获取则禁用远端 DNS

+ `secondary-dns-server`: 当远端 DNS 无法解析时使用的备用服务器。默认值 `auto` 优先采用 VPN 策略下发的第二 DNS，否则回退到 `114.114.114.114`。留空则使用系统默认 DNS，但在开启 `dns-hijack` 时必须设置

+ `dns-server-bind`: DNS 服务器监听地址，默认为空即禁用。例如，设置为 `127.0.0.1:53`，则可向 `127.0.0.1:53` 发起 DNS 请求

+ `local-dns-server`: 指定用于解析 VPN 服务器域名的本地 DNS，格式为 IP 或 IP:port；留空时使用系统 DNS，可路由的 DNS 地址在探测成功后绑定到底层网卡，本地 DNS stub 保持 loopback 路由

+ `dns-hijack`: 启用 TUN 模式时劫持 DNS 请求，建议在启用 TUN 模式时添加此参数

+ `fake-ip`: 启用 Fake IP 功能，与 dns-hijack 配合使用，建议在使用 aTrust 协议并启用 TUN 模式时添加此参数。此参数在 EasyConnect 协议下无效

+ `debug-dump`: 是否开启调试，一般不需要加此参数

+ `debug-pcap-file`: 根据 VPN 底层 TCP 连接实际收发的数据重建 PCAP 文件，仅用于调试；捕获队列满时会阻塞网络读写，不包含内核握手和重传，TLS 内容仍为密文

+ `debug-tls-log-file`: 将 TLS 会话密钥导出为 NSS key log 格式，可配合 `debug-pcap-file` 在 Wireshark 中解密 TLS 流量。该文件包含会话密钥，仅用于调试并应妥善保管

+ `bind-interface`: 手动指定 VPN 底层连接使用的网卡接口，支持 EasyConnect 和 aTrust。非空时优先使用该接口，不再自动探测

+ `auto-detect-interface`: 自动探测并绑定 VPN 底层网卡，默认为 `false`。设为 `true` 时启用自动探测；未启用且未指定 `bind-interface` 时，底层连接使用系统路由。**若同时使用其他启用了 Fake IP 的 VPN，此功能可能无法正常工作**

+ `tcp-port-forwarding`: TCP 端口转发，格式为 `本地地址-远程地址,本地地址-远程地址,...`，例如 `127.0.0.1:9898-10.10.98.98:80,0.0.0.0:9899-10.10.98.98:80`。多个转发用 `,` 分隔

+ `udp-port-forwarding`: UDP 端口转发，格式为 `本地地址-远程地址,本地地址-远程地址,...`，例如 `127.0.0.1:53-10.10.0.21:53`。多个转发用 `,` 分隔

+ `custom-dns`: 指定自定义 DNS 解析结果，格式为 `域名:IP,域名:IP,...`，例如 `www.cc98.org:10.10.98.98,appservice.zju.edu.cn:10.203.8.198`。多个解析用 `,` 分隔

+ `proxy-all`: 是否代理所有流量，一般不需要加此参数

+ `config`: 指定配置文件，内容参考 `config.toml.example`

配置按“内置默认值 < TOML 配置文件 < 环境变量 < 命令行参数”的优先级合并。只有显式提供的命令行参数会覆盖其他来源，例如 `-tun-mode=false` 可以关闭配置文件或环境变量中启用的选项。

配置项均可使用带 `LINKHIVE_` 前缀的大写环境变量设置，例如 `server_address` 对应 `LINKHIVE_SERVER_ADDRESS`，`tun_mode` 对应 `LINKHIVE_TUN_MODE`。集合项使用与命令行参数相同的语法和名称，例如 `LINKHIVE_TCP_PORT_FORWARDING=127.0.0.1:9898-10.10.98.98:80`、`LINKHIVE_CUSTOM_DNS=www.cc98.org:10.10.98.98` 和 `LINKHIVE_CUSTOM_PROXY_DOMAIN=nature.com,science.org`。

旧名称 `disable_zju_dns`、`zju_dns_server` 及其命令行参数和环境变量仍然兼容，但已弃用；请改用 `disable_remote_dns` 和 `remote_dns_server`。

#### EasyConnect 相关参数

+ `cert-file`: p12 证书文件路径，如果服务器要求证书验证，需要配置此参数

+ `cert-password`: 证书密码 (敏感信息建议使用环境变量 `LINKHIVE_CERT_PASSWORD` 给定)

+ `skip-domain-resource`: 不使用服务端下发的域名资源分流，一般不需要加此参数

+ `disable-multi-line`: 禁用自动根据延时选择线路。加此参数后，使用 `server` 参数指定的线路

+ `disable-zju-config`: 禁用 ZJU 相关配置，非 ZJU 用户可能需要添加此参数

+ `custom-proxy-domain`: 指定自定义域名使用 RVPN 代理，格式为 `域名,域名,...`，例如 `nature.com,science.org`。多个域名用 `,` 分隔

+ `twf-id`: twfID 登录，调试用途，一般不需要加此参数

#### aTrust 相关参数

+ `auth-type`: aTrust 登录验证类型，支持 `auth/psw`（密码验证）、`auth/cas`（CAS 验证）、`auth/smsCheckCode`（短信验证码验证），默认为自动检测

+ `login-domain`: 登录域，默认为 `Radius`

+ `client-data-file`: 客户端数据文件路径，可用于保存登录状态，避免重复验证

+ `cas-ticket`: CAS 验证票据，默认为空，此时进入交互式验证

+ `phone`: 短信验证码登录时使用的手机号

+ `update-best-nodes-interval`: 自动选择最优线路的更新间隔，单位为秒，默认为 `300` 秒。设置为 `0` 则禁用自动选择最优线路

+ `session-refresh-interval`: aTrust SID 刷新间隔，单位为秒，默认为 `1800`。设置为 `0` 则禁用定时刷新。

+ `auth-info`: 仅获取 aTrust 验证信息而不登录，一般不需要加此参数。可用于查看服务端支持的验证方式

+ `trust-device`: 设置当前设备为授信终端（需要已登录的 `-client-data-file`），不启用隧道

+ `untrust-device`: 从授信终端中移除当前设备（需要已登录的 `-client-data-file`），不启用隧道

+ `sid`: aTrust SID，调试用途，一般不需要加此参数

+ `device-id`: aTrust 设备 ID，调试用途，一般不需要加此参数

+ `sign-key`: aTrust 签名密钥，调试用途，一般不需要加此参数

+ `resource-file`: aTrust 资源文件，调试用途，一般不需要加此参数

### 计划表

#### 已完成

- [x] 代理 TCP 流量
- [x] 代理 UDP 流量
- [x] SOCKS5 代理服务
- [x] HTTP 代理服务
- [x] Shadowsocks 代理服务
- [x] 远端 DNS 解析
- [x] ZJU 规则添加
- [x] 支持 IPv6 直连
- [x] DNS 缓存加速
- [x] 自动选择线路
- [x] TCP 端口转发功能
- [x] UDP 端口转发功能
- [x] 通过配置文件启动
- [x] 定时保活
- [x] TUN 模式
- [x] 自动劫持 DNS
- [x] 短信验证
- [x] TOTP 验证
- [x] 证书验证
- [x] aTrust 协议支持
- [x] Fake IP

#### To Do

### 致谢

+ [zju-connect](https://github.com/mythologyli/zju-connect)：本项目的上游项目

+ [EasierConnect](https://github.com/lyc8503/EasierConnect)

+ [socks2http](https://github.com/zenhack/socks2http)

### 许可证

本项目按 [AGPL-3.0](LICENSE) 授权。二进制分发或网络服务部署时，请遵守 AGPL-3.0 的源码开放义务，并保留对上游项目的署名。
