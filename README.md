# 本地双网策略

## 安装和更新

在 Windows 10/11 x64 上，从发布页下载 `LocalNetworkPolicyManager-Setup-*-win-x64.exe`，运行安装程序后从开始菜单打开。也可以下载免安装 ZIP，解压到可写目录使用。 [GitHub Releases](https://github.com/kllin8154-arch/windows-local-network-policy-manager/releases/latest)

程序启动时自动检查正式版本，也可在窗口底部手动「检查更新」。发现新版后点击「下载」，浏览器会打开 GitHub 上对应的安装包或免安装包。安装版在原安装位置更新，用户规则和运行数据保存在当前用户的 `%LOCALAPPDATA%\LocalNetworkPolicyManager`。免安装版通过解压新版 ZIP 更新。 [免安装版说明](NetworkPolicyManager/README-免安装.md)

## 从源码构建

从 GitHub 克隆源码后，先在 PowerShell 中运行
`powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\NetworkPolicyManager\build.ps1"`，
即可在根目录生成 `本地网络策略管理器.exe`。编译产物和本机运行状态不纳入版本控制。

在仓库根目录运行 `NetworkPolicyManager\package-portable.ps1` 生成免安装 ZIP。安装 Inno Setup 后可运行 `NetworkPolicyManager\package-installer.ps1` 生成安装包。产物位于 `dist`，版本由 `NetworkPolicyManager\version.txt` 提供。

管理器只维护精确路由和选定的系统代理绕过，不修改默认路由、IP、DHCP 或网卡跃点。
详细说明见 `NetworkPolicyManager/README.md`。

AI / Agent 调用入口位于 `NetworkPolicyManager/mcp`，通过 MCP 暴露自动发现、规则读取/保存、测试、应用和撤销能力。涉及实际修改 Windows 路由或代理时仍要求明确批准及管理员权限。

> 开始使用管理器后，不要再交叉运行旧脚本的 `Apply/Rollback`；旧脚本继续保留作历史备份。

> 历史脚本 `特殊地址直连.ps1`、`MSTSC外接主网线.ps1` 和 `本地网络策略.ps1` 仅保留作备份；不要再运行它们的 `Apply/Rollback`，其中旧版 `本地网络策略.ps1 -Action Apply` 还包含修改静态 IP/DHCP 的历史方案。

## 目标

两张网卡可同时启用：互联网网卡保留默认路由；离线网卡不设默认网关，只通过精确路由访问需要的内网网段。SSH 客户端未单独配置代理时，连接按 Windows 路由表选择网卡。

## 双网卡配置示例（虚构）

以下地址采用 [RFC 5737 文档专用网段](https://www.rfc-editor.org/info/rfc5737/)，仅用于说明，不是实际部署配置，请勿直接应用。

| 用途 | 网卡 | 示例 IPv4 | 默认网关 / 路由下一跳 |
| --- | --- | --- | --- |
| 互联网 | 互联网网卡 | `192.0.2.10/24` | 默认网关：`192.0.2.1` |
| 内网专线 | 离线网卡 | `198.51.100.10/24` | 无默认网关；内网路由下一跳：`198.51.100.1` |
| 目标内网 | 经离线网卡到达 | `203.0.113.0/24` | 经 `198.51.100.1` |

Windows 对目标内网优先匹配更具体的 `/24` 路由；没有更具体路由的流量仍使用互联网默认路由。示例中的离线网卡地址为预先配置的条件，不是管理器会修改的设置。

## 使用与验证

1. 打开可视化管理器，检查已识别的网卡、默认路由和现有目标路由。若导入已有策略，先核对，再决定是否接管。
2. 使用部署环境中经批准的目标网段、离线网卡和下一跳配置精确路由。只添加实际需要的网段，不要用过大的地址范围代替。
3. 应用前核对规则；应用后分别验证互联网仍走原默认出口、目标内网经选定的离线网卡到达。需要撤销时，通过管理器撤销本次应用的规则，再复查路由和连通性。

## 使用系统代理时

“绕过局域网”只影响遵循系统代理设置的应用，不能替代网卡 IPv4 配置或 Windows 路由。SSH 客户端如配置了独立代理，应同时检查客户端设置。
