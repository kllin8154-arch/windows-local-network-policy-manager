# 本地网络策略管理器

从 GitHub Releases 下载 Windows x64 安装包，安装后从开始菜单打开。源码构建和免安装版也可双击 `本地网络策略管理器.exe`。应用网络策略时需要 Windows 管理员权限。 [正式版下载](https://github.com/kllin8154-arch/windows-local-network-policy-manager/releases/latest)

启动时自动检查正式版。底部「检查更新」可立即查询，有新版时下载按钮会打开官方 GitHub 包地址。安装版可运行新版安装包覆盖升级，数据目录保留用户规则、运行状态和日志。

如果是从 GitHub 克隆的源码，请先在仓库根目录运行：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\NetworkPolicyManager\build.ps1"
```

构建完成后会在仓库根目录生成 `本地网络策略管理器.exe`。

需要免安装 ZIP 时，在仓库根目录运行：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\NetworkPolicyManager\package-portable.ps1"
```

压缩包位于 `dist/`，内含启动程序、管理器脚本、默认规则模板和使用说明。首次启动从空规则模板生成 `network-rules.json`。更新时先关闭程序，再在原目录解压新版。 [免安装版说明](README-免安装.md)

程序支持：

- 启动时自动扫描当前 IPv4 网卡、默认路由、特定目标路由和 IPv4 代理绕过项；
- 首屏概览展示规则状态、已连接实体网卡、当前默认出口和待处理现有策略；
- 对未纳入管理的现有路由进行只读展示，并支持 Ctrl / Shift 多选后批量“导入”或“导入并接管”；
- 自动识别窗口按“特定路由 / 网卡概览 / 代理绕过”三个视角展示，并可导出完整诊断快照；
- 主规则列表支持名称、目标地址、网卡、网关和状态搜索，以及按“已应用 / 未应用 / 异常 / 已禁用”过滤；
- 右侧规则详情区集中展示期望出口、实际状态、代理绕过和所有权，并提供应用、诊断、修改、撤销、删除与复制详情；
- 新增、修改、删除 IPv4 主机或 CIDR 网段规则；
- 按网卡硬件 GUID 识别设备，不依赖会变化的接口编号或“网络 235”名称；
- 使用网卡当前默认网关，或手动指定离线网络网关；自动模式可填写同网段备用网关，在该网卡没有默认网关时使用；
- 为浏览器访问的精确 IPv4 地址增加/移除系统代理绕过；
- 支持增强诊断：检查期望网卡、实际选路、下一跳、代理绕过和管理状态；
- 支持规则备份与安全导入；导入前自动备份当前规则，且导入不会立即修改 Windows 网络；
- 支持 15 秒可选自动刷新、已接管自动网关规则的窗口内自动修复、日志折叠和 F5 / Ctrl+F / Ctrl+N / Ctrl+D 快捷键；
- 只管理精确路由，不修改默认路由、IP、DHCP 或接口跃点。

安装版的数据目录是 `%LOCALAPPDATA%\LocalNetworkPolicyManager`。免安装版的数据位于解压目录下的 `NetworkPolicyManager` 文件夹。

- `network-rules.json` 保存用户规则。
- `manager-state.json` 保存程序实际应用的路由状态。
- `network-policy-manager.log` 保存操作日志。

旧脚本仍保留作历史备份。开始使用管理器后，不要再交叉运行旧脚本的 `Apply/Rollback`，避免双方状态不一致。


## 命令行 / MCP 接口

主脚本同时提供供程序调用的命令入口：

```powershell
.\本地网络策略管理器.ps1 -Command Discover
.\本地网络策略管理器.ps1 -Command ListRules
.\本地网络策略管理器.ps1 -Command TestRule -RuleId <id>
```

`ApplyRule` 和 `RemoveRule` 会修改系统网络，除管理员权限外还必须显式带 `-Approved`。

MCP 服务位于 `mcp/`，使用官方 MCP TypeScript SDK，通过 stdio 向 AI 客户端提供上述能力。详见 `mcp/README.md`。

## 界面视觉规范

界面采用浅灰背景、白色内容区和蓝色操作按钮。后续 UI 修改请复用主脚本内的主题变量与控件样式。 [界面视觉规范](UI_STYLE.md)


## 常用快捷键

- `F5`：刷新当前规则和网络状态；
- `Ctrl+F`：定位到规则搜索框；
- `Ctrl+N`：新增规则；
- `Ctrl+D`：重新识别当前 Windows 网络策略。

自动识别在启动时执行，但不会强制弹窗或自动接管已有系统路由；主界面的“待处理现有策略”卡片会提示数量，点击后再由用户决定是否导入或接管。

### 换网线后的一键使用

1. 保持上网网卡和“外接主网线”同时启用，先完成 Windows 网卡的 IP 设置。
2. 重新打开管理器，点击右上角“适配当前外接网线”。核对弹窗里的本机 IP 与当前网关，点击“是”。
3. 出现“适配完成”后访问原来的服务器。下一次换线或换 IP，再点同一个按钮即可。

适配功能保留服务器目的地址，把这组规则改为使用当前外接网关。服务器与本机处于同一网段时，使用 Windows 的直连路由。适配范围是同一外接网卡上由管理器接管的精确路由。

外接主网线在不同 IP 网段间切换后，请打开管理器，选择对应规则并点击“应用”；需要查看最新状态时点击刷新或按 F5。底部“15 秒自动刷新”和“网关变化时自动修复”默认均关闭，只有你主动勾选后才会在窗口运行期间执行。没有默认网关时，仅当备用网关与该网卡当前 IPv4 地址同网段才使用备用值。不会切换 Windows 默认路由或网卡 IP。

## 本机站点配置

在数据目录创建 `network-site.json`，可启用目标的公司 VPN 切换和 OA 自动选路。只填写需要的配置段，示例使用文档专用地址，使用前替换为现场值。

```json
{
  "VpnSwitch": {
    "Destination": "203.0.113.22/32",
    "RoutePrefix": "203.0.113.0/24",
    "AdapterDescription": "VPN 网卡的设备描述"
  },
  "Oa": {
    "Address": "192.0.2.80",
    "Port": 8080,
    "AdapterName": "外接主网线",
    "Subnet": "198.51.100.0/24",
    "Gateway": "198.51.100.1",
    "ProbeAddress": "198.51.100.20",
    "ProbePort": 80,
    "ProbePath": "/health",
    "ProbeResponsePattern": "site-ready"
  }
}
```

VPN 切换需已有对应目标的管理器规则。OA 自动选路在窗口运行期间每 15 秒检查一次。仅当指定有线网卡位于配置子网、使用对应网关、且通过站点与 OA 探测时，才应用 OA 临时有线路由。换线或检查失败后由 Windows 选择现有出口。

## 只读验证

日常开发后可直接运行：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\NetworkPolicyManager\test.ps1"
```

增加 `-Ui` 会生成 `ui-smoke-test.png` 检查真实 WinForms 布局；增加 `-Mcp` 会同时执行 MCP TypeScript 类型检查。测试流程只读取网络状态，不应用或撤销路由。

`build.ps1` 现在也会在编译启动 EXE 前自动执行管理器 `SelfTest`，配置或 PowerShell 语法异常时会直接停止构建。
