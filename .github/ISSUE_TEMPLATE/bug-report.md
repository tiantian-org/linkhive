---
name: Bug Report
about: 报告 LinkHive 中存在的错误
title: ''
labels: bug
assignees: ''

---

**提交之前**

在提交报告之前，请确保：
+ 你正在使用 [Release](https://github.com/tiantian-org/linkhive/releases) 中的最新版本（或本仓库最新构建）
+ 如果你使用 VPN Hub 桌面端，请注明桌面端版本与内核（`linkhive -version`）版本
+ 如果你是非 ZJU 用户，请确保你使用如下启动参数时仍然有误：`linkhive -server <服务器地址> -port <服务器端口> -username xxx -password xxx -disable-keep-alive -disable-zju-config -skip-domain-resource -remote-dns-server auto`
+ 你已搜索过现有的 [Issues](https://github.com/tiantian-org/linkhive/issues?q=is%3Aissue) 并且未发现重复

**确认无误后，请删除下方横线及以上内容。之后，请修改下方的模版并提交报告**

---

**软件版本**
（例如 `v0.1.0`，桌面端请同时注明 VPN Hub 版本）

**使用环境**
Windows 10 x64/Windows 11/Ubuntu 22.04/OpenWrt 22.03/Docker/...

**服务端地址**
（例如 `rvpn.zju.edu.cn:443`）

**服务端版本** (例如 `M7.6.8R2`。查看日志中的 `VPN server version`)


**故障描述** (建议结合图片说明)


**重现方法**


**预期行为**


**日志**
```
在此粘贴
```

**配置文件或启动参数** (请去除敏感信息)
```
在此粘贴
```
