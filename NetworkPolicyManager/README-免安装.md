# 本地网络策略管理器 · Windows 免安装版

适用于 Windows 10/11 x64。解压整个 ZIP 到可写的文件夹，双击 `本地网络策略管理器.exe`，在系统的管理员权限提示中选择“是”。需要系统自带的 Windows PowerShell 5.1 和 .NET Framework 4.x；无需安装 Node.js 或运行构建脚本。

首次启动时，程序从 `NetworkPolicyManager/network-rules.default.json` 生成空的 `network-rules.json`。新增和修改的规则保存在 `network-rules.json`，已应用的规则状态保存在 `manager-state.json`，操作记录保存在 `network-policy-manager.log`。

程序启动时会检查正式版本，也可在底部点击「检查更新」。下载新版 ZIP 后，先关闭程序，再解压到原目录。已有规则、运行状态和本机站点配置继续随原目录使用。

首次使用可在界面新增规则，或查看并选择需要接管的现有 Windows 策略。改用安装版时，可通过「备份规则」和「导入备份」迁移规则定义。

如要移除程序，先在界面撤销由它管理的规则，再删除解压文件夹；已应用的持久路由不会因删除文件夹而自动消失。

此包只包含可视化管理器。MCP 开发组件位于源码仓库，不是免安装版运行所需内容。
