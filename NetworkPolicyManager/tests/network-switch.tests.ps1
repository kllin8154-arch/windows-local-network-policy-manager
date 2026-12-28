[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# 只提取函数定义，禁止执行管理器的启动、配置读写及 UI 代码。
$managerPath = Join-Path (Split-Path -Parent $PSScriptRoot) '本地网络策略管理器.ps1'
$tokens = $null
$parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($managerPath, [ref]$tokens, [ref]$parseErrors)
if (@($parseErrors).Count -gt 0) { throw '管理器语法检查失败。' }
$functionNames = @('Get-NormalizedGuid', 'ConvertTo-NormalizedPrefix', 'Test-IPv4Address',
    'Test-IPv4InPrefix', 'Resolve-Adapter', 'Get-RuleGateway', 'Get-ExactRoutes', 'Read-SiteConfiguration',
    'Get-StateEntry', 'Set-StateEntry', 'Remove-StateEntry', 'Get-ProxyTokenForRule', 'Apply-RulePolicy',
    'Get-SelectedRoute', 'Get-CompanyVpnRoute', 'Get-CompanyVpnSuspension', 'Switch-CompanyVpnPolicy',
    'Sync-CompanyOaRoute', 'Set-CompanyOaEnabled')
foreach ($name in $functionNames) {
    $definition = @($ast.FindAll({ param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst]
    }, $true) | Where-Object Name -eq $name)
    if ($definition.Count -ne 1) { throw "无法唯一提取函数：$name" }
    . ([scriptblock]::Create($definition[0].Extent.Text))
}

$script:Adapter = [pscustomobject]@{
    Index = 10; Name = '外接主网线'; Status = 'Up'
    Guid = '{11111111-1111-4111-8111-111111111111}'
    Description = '测试有线网卡'; Hardware = $true
}
$script:CompanyVpnDestination = '192.0.2.27/32'
$script:CompanyOaAddress = '198.51.100.7'
$script:CompanyOaStateId = 'company-oa-auto'
$script:VpnAdapter = [pscustomobject]@{
    Index = 30; Name = '以太网 3'; Status = 'Up'
    Guid = '{22222222-2222-4222-8222-222222222222}'
    Description = '测试 VPN 虚拟网卡'; Hardware = $false
}

$script:CompanyVpnSite = [pscustomobject]@{
    Destination = $script:CompanyVpnDestination; RoutePrefix = '192.0.2.0/24'
    AdapterDescription = $script:VpnAdapter.Description
}
$script:CompanyOa = [pscustomobject]@{
    Address = $script:CompanyOaAddress; Port = 8443; AdapterName = $script:Adapter.Name
    Subnet = '192.0.2.0/24'; Gateway = '192.0.2.1'
    ProbeAddress = '192.0.2.80'; ProbePort = 80; ProbePath = '/health'; ProbeResponse = [regex]'healthy'
}

# 以下所有网络变更、管理员、日志及状态保存均为内存桩。
function Test-IsAdministrator { $true }
function Get-Adapters {
    $script:Adapter
    if ($script:VpnConnected) { $script:VpnAdapter }
}
function Get-NetIPAddress {
    [CmdletBinding()] param($InterfaceIndex, $AddressFamily)
    [pscustomobject]@{ InterfaceIndex = 10; IPAddress = $script:CurrentAddress; PrefixLength = 24; AddressState = 'Preferred' }
}
function Get-NetRoute {
    [CmdletBinding()] param($AddressFamily, $PolicyStore = 'ActiveStore', $DestinationPrefix, $InterfaceIndex)
    $rows = @($script:Routes | Where-Object PolicyStore -eq $PolicyStore)
    if ($PSBoundParameters.ContainsKey('DestinationPrefix')) { $rows = @($rows | Where-Object DestinationPrefix -eq $DestinationPrefix) }
    if ($PSBoundParameters.ContainsKey('InterfaceIndex')) { $rows = @($rows | Where-Object InterfaceIndex -eq $InterfaceIndex) }
    $rows
}
function Remove-NetRoute {
    [CmdletBinding(SupportsShouldProcess)]
    param($InputObject, $DestinationPrefix, $InterfaceIndex, $NextHop, $RouteMetric, $PolicyStore = 'ActiveStore')
    if ($null -ne $InputObject) {
        $DestinationPrefix = $InputObject.DestinationPrefix
        $InterfaceIndex = $InputObject.InterfaceIndex
        $NextHop = $InputObject.NextHop
        $RouteMetric = $InputObject.RouteMetric
        $PolicyStore = $InputObject.PolicyStore
    }
    $script:Operations += "REMOVE $DestinationPrefix $NextHop $InterfaceIndex"
    $script:Routes = @($script:Routes | Where-Object {
        -not ($_.DestinationPrefix -eq $DestinationPrefix -and $_.InterfaceIndex -eq $InterfaceIndex -and
            $_.NextHop -eq $NextHop -and $_.RouteMetric -eq $RouteMetric -and $_.PolicyStore -eq $PolicyStore)
    })
}
function Find-NetRoute {
    [CmdletBinding()] param($RemoteIPAddress)
    if ($null -ne $script:SelectedRouteOverride) { return $script:SelectedRouteOverride }
    @($script:Routes | Where-Object {
        $_.PolicyStore -eq 'ActiveStore' -and (Test-IPv4InPrefix -Address $RemoteIPAddress -Prefix $_.DestinationPrefix)
    } | Sort-Object @{ Expression = { [int]$_.DestinationPrefix.Split('/')[1] }; Descending = $true }, RouteMetric) |
        Select-Object -First 1
}
function Save-State {
    $script:SaveCount++
    if ($script:FailSaveOnce) {
        $script:FailSaveOnce = $false
        throw '注入保存状态失败。'
    }
}
function Write-AppLog { param($Message, $Level) }
function Get-ProxyTokens { $script:ProxyTokens }
function Set-ProxyTokens { param($Tokens) throw '本组用例不应修改代理。' }
function Test-CompanyOaPort {
    param([int]$InterfaceIndex, [string]$Address, [int]$Port, [string]$CompanyCheckPath = '', [regex]$ResponsePattern)
    if ($InterfaceIndex -ne $script:Adapter.Index) { throw 'OA 探测未绑定到外接主网线。' }
    $script:OaProbeCount++
    if ($Address -eq '192.0.2.80' -and $Port -eq 80 -and $CompanyCheckPath -eq '/health' -and $ResponsePattern.IsMatch('healthy')) {
        return $script:CompanyCheckOnline
    }
    if ($Address -eq $script:CompanyOaAddress -and $Port -eq 8443 -and $CompanyCheckPath -eq '') {
        return $script:OaPortOnline
    }
    throw 'OA 探测目标与测试预期不符。'
}
function Add-ExactRoute {
    param([string]$Prefix, [string]$Gateway, [int]$InterfaceIndex, [switch]$ActiveOnly, [int]$Metric = 5)
    $script:Operations += "ADD $Prefix $Gateway $InterfaceIndex"
    if ($script:FailAddGateway -eq $Gateway) { throw '注入新增路由失败。' }
    Add-MemoryRoute -Prefix $Prefix -Gateway $Gateway -Index $InterfaceIndex -Store 'ActiveStore' -Metric $Metric
    if (-not $ActiveOnly) { Add-MemoryRoute -Prefix $Prefix -Gateway $Gateway -Index $InterfaceIndex -Store 'PersistentStore' -Metric $Metric }
}
function Remove-ExactRoute {
    param([string]$Prefix, [string]$Gateway, [int]$InterfaceIndex = 0)
    $script:Operations += "REMOVE $Prefix $Gateway $InterfaceIndex"
    $script:Routes = @($script:Routes | Where-Object {
        -not ($_.DestinationPrefix -eq $Prefix -and $_.NextHop -eq $Gateway -and
            ($InterfaceIndex -eq 0 -or $_.InterfaceIndex -eq $InterfaceIndex))
    })
}
function Add-MemoryRoute {
    param([string]$Prefix, [string]$Gateway, [int]$Index = 10, [string]$Store = 'ActiveStore', [int]$Metric = 5)
    $script:Routes += [pscustomobject]@{
        DestinationPrefix = $Prefix; NextHop = $Gateway; InterfaceIndex = $Index
        InterfaceAlias = if ($Index -eq $script:Adapter.Index) { $script:Adapter.Name }
            elseif ($Index -eq $script:VpnAdapter.Index) { $script:VpnAdapter.Name } else { '其他网卡' }
        PolicyStore = $Store; RouteMetric = $Metric
    }
}
function Reset-MemoryNetwork {
    param([string]$Address = '10.240.23.248', [string]$Gateway = '10.240.23.254')
    $script:CurrentAddress = $Address
    $script:Routes = @()
    $script:Rules = @()
    $script:State = @()
    $script:Operations = @()
    $script:SaveCount = 0
    $script:FailAddGateway = ''
    $script:FailSaveOnce = $false
    $script:VpnConnected = $false
    $script:SelectedRouteOverride = $null
    $script:ProxyTokens = @()
    $script:CompanyCheckOnline = $true
    $script:OaPortOnline = $true
    $script:OaProbeCount = 0
    Add-MemoryRoute -Prefix '0.0.0.0/0' -Gateway $Gateway -Metric 500
    Add-MemoryRoute -Prefix (ConvertTo-NormalizedPrefix -Value "$Address/24") -Gateway '0.0.0.0' -Metric 256
}
function New-TestRule {
    param([string]$Destination = '203.0.113.33/32', [bool]$OwnExistingRoute = $true)
    [pscustomobject]@{
        Id = 'test-rule'; Name = '测试服务器'; Destination = $Destination
        AdapterGuid = $script:Adapter.Guid; AdapterDescription = $script:Adapter.Description
        GatewayMode = 'Auto'; Gateway = '10.240.21.254'; Enabled = $true
        OwnExistingRoute = $OwnExistingRoute; BypassProxy = $false; OwnExistingProxy = $false
    }
}
function Add-PreviousState {
    param([string]$Destination, [string]$Gateway)
    $script:State = @([pscustomobject]@{
        Id = 'test-rule'; Destination = $Destination; AdapterGuid = $script:Adapter.Guid
        AdapterDescription = $script:Adapter.Description; InterfaceIndex = 10
        Gateway = $Gateway; RouteOwned = $true; ProxyToken = ''; ProxyOwned = $false; AppliedAt = 'before'
    })
}
function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}
function Get-MemoryJson { param($Value) ConvertTo-Json -InputObject @($Value) -Depth 8 -Compress }
function Add-PreviousRoute {
    param([string]$Destination, [string]$Gateway, [int]$Index = 10, [int]$Metric = 5)
    Add-MemoryRoute -Prefix $Destination -Gateway $Gateway -Index $Index -Store 'ActiveStore' -Metric $Metric
    Add-MemoryRoute -Prefix $Destination -Gateway $Gateway -Index $Index -Store 'PersistentStore' -Metric $Metric
}

function Add-CompanyVpnSubnetRoute {
    $script:VpnConnected = $true
    Add-MemoryRoute -Prefix '192.0.2.0/24' -Gateway '10.8.0.1' -Index $script:VpnAdapter.Index -Metric 3
}

function Start-MemoryOaPolicy {
    Reset-MemoryNetwork -Address '192.0.2.41' -Gateway '192.0.2.1'
    Add-MemoryRoute -Prefix '0.0.0.0/0' -Gateway '10.0.0.1' -Index 42 -Metric 10
    $script:ProxyTokens = @('<local>', $script:CompanyOaAddress)
    Set-CompanyOaEnabled -Enabled $true
}

Reset-MemoryNetwork
$rule = New-TestRule
Add-PreviousRoute -Destination $rule.Destination -Gateway '10.240.18.254'
Apply-RulePolicy -Rule $rule -AdaptOwnedRoute
$migrated = @($script:Routes | Where-Object DestinationPrefix -eq $rule.Destination)
Assert-True ($migrated.Count -eq 2 -and @($migrated | Where-Object NextHop -ne '10.240.23.254').Count -eq 0) '旧网关迁移后未同时更新活动和持久路由。'
Assert-True ($script:State.Count -eq 1 -and $script:State[0].RouteOwned -and $script:State[0].Gateway -eq '10.240.23.254') '迁移后状态不正确。'
Write-Host 'PASS 1/5 已接管旧网关 10.240.18.254 迁移到当前网关。'

Reset-MemoryNetwork
$rule = New-TestRule
Add-PreviousRoute -Destination $rule.Destination -Gateway '10.240.18.254' -Index 99
$beforeRoutes = Get-MemoryJson $script:Routes
$rejected = $false
try { Apply-RulePolicy -Rule $rule -AdaptOwnedRoute } catch { $rejected = $true }
Assert-True ($rejected -and $script:Operations.Count -eq 0 -and $script:SaveCount -eq 0) '其他网卡冲突未拒绝，或拒绝前已产生写入。'
Assert-True ((Get-MemoryJson $script:Routes) -eq $beforeRoutes) '其他网卡冲突改变了内存路由。'
Write-Host 'PASS 2/5 其他网卡同目标冲突被拒绝，未产生写入。'

Reset-MemoryNetwork
$rule = New-TestRule -OwnExistingRoute $false
Add-PreviousRoute -Destination $rule.Destination -Gateway '10.240.21.254' -Metric 7
Add-PreviousState -Destination $rule.Destination -Gateway '10.240.21.254'
$beforeState = Get-MemoryJson $script:State
$script:FailAddGateway = '10.240.23.254'
$failed = $false
try { Apply-RulePolicy -Rule $rule -AdaptOwnedRoute } catch { $failed = $true }
$restored = @($script:Routes | Where-Object DestinationPrefix -eq $rule.Destination)
Assert-True ($failed -and $restored.Count -eq 2) '新增失败后未恢复活动和持久旧路由。'
Assert-True (@($restored | Where-Object { $_.NextHop -ne '10.240.21.254' -or $_.RouteMetric -ne 7 }).Count -eq 0) '新增失败后旧网关或跃点未恢复。'
Assert-True ((Get-MemoryJson $script:State) -eq $beforeState) '新增失败后旧管理状态未恢复。'
Write-Host 'PASS 3/5 新增失败后恢复旧路由、跃点及旧状态。'

Reset-MemoryNetwork
$rule = New-TestRule -Destination '10.240.23.120/32' -OwnExistingRoute $false
Add-PreviousRoute -Destination $rule.Destination -Gateway '10.240.21.254'
Add-PreviousState -Destination $rule.Destination -Gateway '10.240.21.254'
Apply-RulePolicy -Rule $rule -AdaptOwnedRoute
Assert-True (@($script:Routes | Where-Object DestinationPrefix -eq $rule.Destination).Count -eq 0) '同网段目标仍保留旧主机路由。'
Assert-True (@($script:Routes | Where-Object { $_.DestinationPrefix -eq '10.240.23.0/24' -and $_.NextHop -eq '0.0.0.0' }).Count -eq 1) '同网段适配删除或修改了系统直连路由。'
Assert-True (@($script:Operations | Where-Object { $_ -like 'ADD *' -or $_ -like 'REMOVE 10.240.23.0/24 *' }).Count -eq 0) '同网段适配创建了多余路由或删除系统直连路由。'
Assert-True ($script:State[0].Gateway -eq '0.0.0.0' -and -not $script:State[0].RouteOwned) '系统直连路由被错误认领。'
Write-Host 'PASS 4/5 同网段目标使用系统直连路由，且未取得系统路由所有权。'
Reset-MemoryNetwork -Address '10.240.21.252' -Gateway '10.240.21.254'
$rule = New-TestRule -Destination '10.240.11.0/24'
Add-PreviousRoute -Destination $rule.Destination -Gateway '10.240.23.254'
Add-PreviousState -Destination $rule.Destination -Gateway '10.240.23.254'
Apply-RulePolicy -Rule $rule -AdaptOwnedRoute
$returned = @($script:Routes | Where-Object DestinationPrefix -eq $rule.Destination)
Assert-True ($returned.Count -eq 2 -and @($returned | Where-Object NextHop -ne '10.240.21.254').Count -eq 0) '换回原网段后未恢复使用 10.240.21.254 网关。'
Write-Host 'PASS 5/5 换回原 10.240.21.x 网段后再次适配成功。'

Reset-MemoryNetwork
$rule = New-TestRule -Destination $script:CompanyVpnDestination -OwnExistingRoute $false
$rule.BypassProxy = $true
$script:ProxyTokens = @('<local>', '192.0.2.27')
Add-PreviousRoute -Destination $rule.Destination -Gateway '10.240.21.254' -Metric 17
Add-PreviousState -Destination $rule.Destination -Gateway '10.240.21.254'
$script:State[0].ProxyToken = '192.0.2.27'
$script:State[0].ProxyOwned = $true
# 网卡重新枚举后，管理记录的接口索引可能与同一网卡的当前索引不同。
$script:State[0].InterfaceIndex = 9
Add-CompanyVpnSubnetRoute
Add-MemoryRoute -Prefix '192.0.2.80/32' -Gateway '10.240.21.254'
$beforeOtherRoutes = Get-MemoryJson ($script:Routes | Where-Object DestinationPrefix -ne $rule.Destination)
$null = Switch-CompanyVpnPolicy -Rule $rule
$suspension = Get-CompanyVpnSuspension -Rule $rule
Assert-True ($null -ne $suspension -and $suspension.Metric -eq 17 -and $suspension.Persistent) '进入公司 VPN 时未保留外接网线路由参数。'
Assert-True (@($script:Routes | Where-Object DestinationPrefix -eq $rule.Destination).Count -eq 0) '进入公司 VPN 后仍有覆盖 VPN 的外接网线主机路由。'
Assert-True ((Find-NetRoute -RemoteIPAddress '192.0.2.27').InterfaceIndex -eq $script:VpnAdapter.Index) '进入公司 VPN 后测试目标未选中 VPN 子网路由。'
Assert-True ((Get-MemoryJson ($script:Routes | Where-Object DestinationPrefix -ne $rule.Destination)) -eq $beforeOtherRoutes) '进入公司 VPN 改变了其他路径。'
Assert-True ($script:Operations[0] -eq 'REMOVE 192.0.2.27/32 10.240.21.254 10') '暂停主机路由时使用了过时的网卡索引。'
$rejected = $false
try { Apply-RulePolicy -Rule $rule } catch { $rejected = $true }
Assert-True ($rejected -and $script:Operations.Count -eq 1) '公司 VPN 状态下，常规应用仍可重建外接网线路由。'
Assert-True ('192.0.2.27' -in $script:ProxyTokens) '进入公司 VPN 时改变了现有代理绕过。'
# 模拟 Hiddify 在公司 VPN 使用期间刷新系统代理绕过，移除了精确条目。
$script:ProxyTokens = @('<local>', '10.*')
$beforeProxy = Get-MemoryJson $script:ProxyTokens
$null = Switch-CompanyVpnPolicy -Rule $rule
$restored = @($script:Routes | Where-Object DestinationPrefix -eq $rule.Destination)
Assert-True ($restored.Count -eq 2 -and @($restored | Where-Object { $_.NextHop -ne '10.240.23.254' -or $_.RouteMetric -ne 17 }).Count -eq 0) '退出公司 VPN 未用当前网关恢复原跃点。'
Assert-True ($null -eq (Get-CompanyVpnSuspension -Rule $rule)) '退出公司 VPN 后仍保留暂停标记。'
Assert-True ((Get-MemoryJson $script:ProxyTokens) -eq $beforeProxy) '退出公司 VPN 时覆盖了 Hiddify 更新后的代理绕过。'
Assert-True ($script:State[0].ProxyToken -eq '192.0.2.27' -and $script:State[0].ProxyOwned) '退出公司 VPN 时改变了代理绕过管理记录。'
Write-Host 'PASS VPN 1/6 来回切换保留原路由跃点和 Hiddify 更新后的代理设置。'

Reset-MemoryNetwork
$rule = New-TestRule -Destination $script:CompanyVpnDestination -OwnExistingRoute $false
Add-PreviousRoute -Destination $rule.Destination -Gateway '10.240.21.254'
Add-PreviousState -Destination $rule.Destination -Gateway '10.240.21.254'
Add-MemoryRoute -Prefix '192.0.2.0/24' -Gateway '10.8.0.1' -Index 99
$beforeRoutes = Get-MemoryJson $script:Routes
$rejected = $false
try { $null = Switch-CompanyVpnPolicy -Rule $rule } catch { $rejected = $true }
Assert-True ($rejected -and $script:Operations.Count -eq 0 -and $script:SaveCount -eq 0) '未识别到公司 VPN 时仍执行切换或产生了写入。'
Assert-True ((Get-MemoryJson $script:Routes) -eq $beforeRoutes) '未识别到公司 VPN 时修改了路由。'
Write-Host 'PASS VPN 2/6 缺少公司 VPN 时保留当前路由。'

Reset-MemoryNetwork
$rule = New-TestRule -Destination $script:CompanyVpnDestination -OwnExistingRoute $true
Add-PreviousRoute -Destination $rule.Destination -Gateway '10.240.21.254' -Index 99
Add-CompanyVpnSubnetRoute
$beforeRoutes = Get-MemoryJson $script:Routes
$rejected = $false
try { $null = Switch-CompanyVpnPolicy -Rule $rule } catch { $rejected = $true }
Assert-True ($rejected -and $script:Operations.Count -eq 0 -and $script:SaveCount -eq 0) '只有认领设置时错误撤销未确认所有权的路由。'
Assert-True ((Get-MemoryJson $script:Routes) -eq $beforeRoutes) '错误删除了其他网卡的路由。'
Write-Host 'PASS VPN 3/6 保留未接管的精确主机路由。'

Reset-MemoryNetwork
$rule = New-TestRule -Destination $script:CompanyVpnDestination -OwnExistingRoute $false
Add-MemoryRoute -Prefix $rule.Destination -Gateway '10.240.21.254' -Metric 17
Add-PreviousState -Destination $rule.Destination -Gateway '10.240.21.254'
Add-CompanyVpnSubnetRoute
$script:SelectedRouteOverride = $script:Routes | Where-Object DestinationPrefix -eq '0.0.0.0/0'
$beforeState = Get-MemoryJson $script:State
$failed = $false
try { $null = Switch-CompanyVpnPolicy -Rule $rule } catch { $failed = $true }
$restored = @($script:Routes | Where-Object DestinationPrefix -eq $rule.Destination)
Assert-True ($failed -and $script:Operations.Count -eq 2 -and $restored.Count -eq 1) '验证 VPN 选路失败后未恢复仅活动路由。'
Assert-True ($restored[0].PolicyStore -eq 'ActiveStore' -and $restored[0].RouteMetric -eq 17 -and $restored[0].NextHop -eq '10.240.21.254') '回滚改变了原路由的跃点、下一跳或持久化范围。'
Assert-True ((Get-MemoryJson $script:State) -eq $beforeState) '验证 VPN 选路失败后未恢复原管理状态。'
Write-Host 'PASS VPN 4/6 VPN 选路验证失败时恢复仅活动路由。'

Reset-MemoryNetwork
$rule = New-TestRule -Destination $script:CompanyVpnDestination -OwnExistingRoute $false
Add-PreviousRoute -Destination $rule.Destination -Gateway '10.240.21.254' -Metric 17
Add-PreviousState -Destination $rule.Destination -Gateway '10.240.21.254'
Add-CompanyVpnSubnetRoute
$beforeState = Get-MemoryJson $script:State
$script:FailSaveOnce = $true
$failed = $false
try { $null = Switch-CompanyVpnPolicy -Rule $rule } catch { $failed = $true }
$restored = @($script:Routes | Where-Object DestinationPrefix -eq $rule.Destination)
Assert-True ($failed -and $restored.Count -eq 2 -and @($restored | Where-Object { $_.NextHop -ne '10.240.21.254' -or $_.RouteMetric -ne 17 }).Count -eq 0) '保存公司 VPN 状态失败后未恢复完整原路由。'
Assert-True ((Get-MemoryJson $script:State) -eq $beforeState) '保存公司 VPN 状态失败后未恢复原管理状态。'
Write-Host 'PASS VPN 5/6 保存 VPN 状态失败时恢复原路由及管理状态。'

Reset-MemoryNetwork
$rule = New-TestRule -Destination $script:CompanyVpnDestination -OwnExistingRoute $false
Add-PreviousRoute -Destination $rule.Destination -Gateway '10.240.23.254'
Add-PreviousState -Destination $rule.Destination -Gateway '10.240.23.254'
Add-CompanyVpnSubnetRoute
$null = Switch-CompanyVpnPolicy -Rule $rule
$beforeState = Get-MemoryJson $script:State
$script:FailAddGateway = '10.240.23.254'
$failed = $false
try { $null = Switch-CompanyVpnPolicy -Rule $rule } catch { $failed = $true }
Assert-True ($failed -and (Get-MemoryJson $script:State) -eq $beforeState) '退出 VPN 失败后未保留可重试状态。'
Assert-True ((Find-NetRoute -RemoteIPAddress '192.0.2.27').InterfaceIndex -eq $script:VpnAdapter.Index) '退出 VPN 失败后影响了原 VPN 选路。'
$script:FailAddGateway = ''
$null = Switch-CompanyVpnPolicy -Rule $rule
Assert-True ($null -eq (Get-CompanyVpnSuspension -Rule $rule) -and (Find-NetRoute -RemoteIPAddress '192.0.2.27').InterfaceIndex -eq $script:Adapter.Index) '退出 VPN 重试成功后未恢复外接网线状态。'
Write-Host 'PASS VPN 6/6 退出 VPN 失败后保持可重试并能恢复外接网线路由。'

$oaPrefix = "$script:CompanyOaAddress/32"
Start-MemoryOaPolicy
Sync-CompanyOaRoute
$exactOa = @(Get-ExactRoutes -Prefix $oaPrefix -IncludePersistent)
Assert-True ($exactOa.Count -eq 1 -and $exactOa[0].PolicyStore -eq 'ActiveStore' -and
    $exactOa[0].InterfaceIndex -eq $script:Adapter.Index -and $exactOa[0].NextHop -eq '192.0.2.1') '公司有线未安装单条精确活动路由。'
Assert-True (@(Get-NetRoute -PolicyStore PersistentStore -DestinationPrefix $oaPrefix).Count -eq 0) '公司 OA 自动策略写入了持久路由。'
Assert-True ((Get-StateEntry -Id $script:CompanyOaStateId).RouteOwned -and
    (Find-NetRoute -RemoteIPAddress $script:CompanyOaAddress).DestinationPrefix -eq $oaPrefix) 'OA 未在有线命中或未记录路由归属。'
$beforeChanges = $script:Operations.Count
$beforeSaves = $script:SaveCount
Sync-CompanyOaRoute
Assert-True ($script:Operations.Count -eq $beforeChanges -and $script:SaveCount -eq $beforeSaves) 'OA 选路无变化时仍重复写入。'
Write-Host 'PASS OA 1/6 公司有线仅新增一条活动路由，重复同步零写入。'

Add-MemoryRoute -Prefix '198.51.100.0/24' -Gateway '10.8.0.1' -Index $script:VpnAdapter.Index -Metric 3
$otherRoutes = Get-MemoryJson ($script:Routes | Where-Object DestinationPrefix -ne $oaPrefix)
$script:CurrentAddress = '203.0.113.41'
$beforeProbes = $script:OaProbeCount
Sync-CompanyOaRoute
Assert-True (@(Get-ExactRoutes -Prefix $oaPrefix -IncludePersistent).Count -eq 0 -and
    -not (Get-StateEntry -Id $script:CompanyOaStateId).RouteOwned) '外接网卡换到非公司网络后仍保留 OA 有线主机路由。'
Assert-True ((Find-NetRoute -RemoteIPAddress $script:CompanyOaAddress).InterfaceIndex -eq $script:VpnAdapter.Index -and
    (Get-MemoryJson ($script:Routes | Where-Object DestinationPrefix -ne $oaPrefix)) -eq $otherRoutes -and
    $script:OaProbeCount -eq $beforeProbes) '非公司网络没有保留 Windows VPN 选路，或仍发起了公司有线探测。'
Write-Host 'PASS OA 2/6 非公司网段释放有线精确路由并保留 VPN 选路。'

Start-MemoryOaPolicy
Sync-CompanyOaRoute
$script:CompanyCheckOnline = $false
Sync-CompanyOaRoute
Assert-True ((Find-NetRoute -RemoteIPAddress $script:CompanyOaAddress).InterfaceIndex -eq 42) '公司内网识别失败后未回到 Windows 默认出口。'
$script:CompanyCheckOnline = $true
Sync-CompanyOaRoute
$script:OaPortOnline = $false
Sync-CompanyOaRoute
Assert-True ((Find-NetRoute -RemoteIPAddress $script:CompanyOaAddress).InterfaceIndex -eq 42 -and
    @(Get-ExactRoutes -Prefix $oaPrefix -IncludePersistent).Count -eq 0) 'OA 端口探测失败后未移除有线活动路由。'
Write-Host 'PASS OA 3/6 公司身份或 OA 端口探测失败后回到 Windows 默认出口。'

Start-MemoryOaPolicy
Add-PreviousRoute -Destination $oaPrefix -Gateway '10.20.0.1' -Index 99 -Metric 2
$beforeRoutes = Get-MemoryJson $script:Routes
$beforeSaves = $script:SaveCount
$rejected = $false
try { Sync-CompanyOaRoute } catch { $rejected = $true }
Assert-True ($rejected -and $script:Operations.Count -eq 0 -and $script:SaveCount -eq $beforeSaves -and
    (Get-MemoryJson $script:Routes) -eq $beforeRoutes) '公司 OA 自动策略改动了不归自己管理的精确路由。'
Write-Host 'PASS OA 4/6 发现外部精确路由时保留活动与持久路由。'

Start-MemoryOaPolicy
Sync-CompanyOaRoute
$beforeProbes = $script:OaProbeCount
Sync-CompanyOaRoute -Release
Assert-True (@(Get-ExactRoutes -Prefix $oaPrefix -IncludePersistent).Count -eq 0 -and
    $script:OaProbeCount -eq $beforeProbes -and -not (Get-StateEntry -Id $script:CompanyOaStateId).RouteOwned) '显式释放 OA 路由未清除所有权或错误进行了网络探测。'
Set-CompanyOaEnabled -Enabled $false
Assert-True ($null -eq (Get-StateEntry -Id $script:CompanyOaStateId) -and
    $script:CompanyOaAddress -in $script:ProxyTokens) '关闭 OA 自动策略未清理自身状态，或修改了外部代理例外。'
Write-Host 'PASS OA 5/6 显式释放跳过探测，关闭后保留外部代理例外。'

Start-MemoryOaPolicy
$script:SelectedRouteOverride = $script:Routes | Where-Object InterfaceIndex -eq 42
$failed = $false
try { Sync-CompanyOaRoute } catch { $failed = $true }
Assert-True ($failed -and @(Get-ExactRoutes -Prefix $oaPrefix -IncludePersistent).Count -eq 0 -and
    -not (Get-StateEntry -Id $script:CompanyOaStateId).RouteOwned) 'OA 选路验证失败后未回滚自身活动路由。'
$script:SelectedRouteOverride = $null
Sync-CompanyOaRoute
Assert-True ((Find-NetRoute -RemoteIPAddress $script:CompanyOaAddress).DestinationPrefix -eq $oaPrefix) 'OA 选路回滚后未能正常重试。'
Write-Host 'PASS OA 6/6 选路验证失败后回滚活动路由并可重试。'

# 读取站点文件和关闭配置都使用测试地址及临时文件。
$fixturePath = Join-Path ([IO.Path]::GetTempPath()) ("network-site-test-" + [Guid]::NewGuid().ToString('N') + '.json')
try {
    $script:CompanyVpnSite = $null
    $script:CompanyOa = $null
    Read-SiteConfiguration -Path $fixturePath
    Assert-True ($null -eq $script:CompanyVpnSite -and $null -eq $script:CompanyOa) '缺少站点文件时启用了公司网络功能。'
    ConvertTo-Json -Depth 5 -InputObject @{
        VpnSwitch = @{ Destination = '192.0.2.27'; RoutePrefix = '192.0.2.0/24'; AdapterDescription = 'Test VPN' }
        Oa = @{
            Address = '198.51.100.7'; Port = 8443; AdapterName = 'Test Wired'
            Subnet = '192.0.2.0/24'; Gateway = '192.0.2.1'
            ProbeAddress = '192.0.2.80'; ProbePort = 80; ProbePath = '/health'; ProbeResponsePattern = 'healthy'
        }
    } | Set-Content -LiteralPath $fixturePath -Encoding UTF8
    Read-SiteConfiguration -Path $fixturePath
    Assert-True ($script:CompanyVpnSite.Destination -eq '192.0.2.27/32' -and
        $script:CompanyOa.ProbeResponse.IsMatch('healthy')) '站点配置未规范化目标或编译 OA 探测模式。'
} finally {
    Remove-Item -LiteralPath $fixturePath -Force -ErrorAction SilentlyContinue
}
Write-Host 'PASS 站点配置可省略，传入配置时验证目标和探测参数。'
Write-Host 'NETWORK_SWITCH_MEMORY_TESTS_OK cases=18 network_writes=0'
