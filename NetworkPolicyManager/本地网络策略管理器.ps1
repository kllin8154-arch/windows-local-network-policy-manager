[CmdletBinding()]
param(
    [switch]$SelfTest,
    [switch]$DumpStatus,
    [switch]$UiSmokeTest,
    [ValidateSet('ListRules', 'Discover', 'SaveRule', 'ApplyRule', 'RemoveRule', 'TestRule', 'PlanExternalNetwork', 'AdaptExternalNetwork')]
    [string]$Command,
    [string]$RuleId,
    [string]$RuleJson,
    [string]$DataDirectory,
    [switch]$Approved
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:AppRoot = $PSScriptRoot
$script:IsInstalled = Test-Path -LiteralPath (Join-Path $script:AppRoot 'installed.mode') -PathType Leaf
$script:DataRoot = if (-not [string]::IsNullOrWhiteSpace($DataDirectory)) {
    [IO.Path]::GetFullPath($DataDirectory)
} elseif ($script:IsInstalled) {
    Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'LocalNetworkPolicyManager'
} else {
    $script:AppRoot
}
[void][IO.Directory]::CreateDirectory($script:DataRoot)
$script:RulesPath = Join-Path $script:DataRoot 'network-rules.json'
$script:DefaultRulesPath = Join-Path $script:AppRoot 'network-rules.default.json'
$script:StatePath = Join-Path $script:DataRoot 'manager-state.json'
$script:LogPath = Join-Path $script:DataRoot 'network-policy-manager.log'
$script:SitePath = Join-Path $script:DataRoot 'network-site.json'
$script:Rules = @()
$script:State = @()
$script:LogControl = $null
$script:CompanyVpnSite = $null
$script:CompanyOa = $null
$script:CompanyOaStateId = 'company-oa-auto'

function Write-AppLog {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )

    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8
    if ($null -ne $script:LogControl -and -not $script:LogControl.IsDisposed) {
        $script:LogControl.AppendText($line + [Environment]::NewLine)
        $script:LogControl.SelectionStart = $script:LogControl.TextLength
        $script:LogControl.ScrollToCaret()
    }
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Read-JsonArray {
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        return @()
    }
    $text = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($text)) {
        return @()
    }
    $parsed = ConvertFrom-Json -InputObject $text
    if ($parsed -isnot [array] -and $parsed -isnot [pscustomobject]) {
        throw "JSON 根节点必须是数组或单个对象：$Path"
    }
    foreach ($item in $parsed) { $item }
}

function Save-Rules {
    ConvertTo-Json -InputObject @($script:Rules) -Depth 8 |
        Set-Content -LiteralPath $script:RulesPath -Encoding UTF8
}

function Save-State {
    ConvertTo-Json -InputObject @($script:State) -Depth 8 |
        Set-Content -LiteralPath $script:StatePath -Encoding UTF8
}

function Get-NormalizedGuid {
    param([AllowEmptyString()][string]$Value)

    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    try { ([Guid]$Value).ToString('B').ToUpperInvariant() } catch { $Value.ToUpperInvariant() }
}

function ConvertTo-NormalizedPrefix {
    param([Parameter(Mandatory)][string]$Value)

    $trimmed = $Value.Trim()
    if ($trimmed -notmatch '/') {
        $trimmed += '/32'
    }
    $parts = $trimmed.Split('/')
    if ($parts.Count -ne 2) {
        throw "无效的 IPv4/CIDR：$Value"
    }
    $address = $null
    if (-not [Net.IPAddress]::TryParse($parts[0], [ref]$address) -or $address.AddressFamily -ne 'InterNetwork') {
        throw "无效的 IPv4 地址：$Value"
    }
    $prefixLength = 0
    if (-not [int]::TryParse($parts[1], [ref]$prefixLength) -or $prefixLength -lt 0 -or $prefixLength -gt 32) {
        throw "无效的 IPv4 前缀长度：$Value"
    }

    $bytes = $address.GetAddressBytes()
    $network = [byte[]]::new(4)
    for ($i = 0; $i -lt 4; $i++) {
        $remaining = $prefixLength - ($i * 8)
        $mask = if ($remaining -ge 8) { 255 } elseif ($remaining -le 0) { 0 } else {
            [int](256 - [Math]::Pow(2, 8 - $remaining))
        }
        $network[$i] = [byte]($bytes[$i] -band $mask)
    }
    '{0}/{1}' -f ([Net.IPAddress]::new($network)).ToString(), $prefixLength
}

function ConvertTo-RouteParts {
    param([Parameter(Mandatory)][string]$Prefix)

    $normalized = ConvertTo-NormalizedPrefix -Value $Prefix
    $parts = $normalized.Split('/')
    $prefixLength = [int]$parts[1]
    $maskBytes = [byte[]]::new(4)
    for ($i = 0; $i -lt 4; $i++) {
        $remaining = $prefixLength - ($i * 8)
        $maskBytes[$i] = if ($remaining -ge 8) { 255 } elseif ($remaining -le 0) { 0 } else {
            [byte](256 - [Math]::Pow(2, 8 - $remaining))
        }
    }
    [pscustomobject]@{
        Destination = $parts[0]
        Mask = ([Net.IPAddress]::new($maskBytes)).ToString()
        PrefixLength = $prefixLength
    }
}

function Test-IPv4Address {
    param([Parameter(Mandatory)][string]$Value)

    $address = $null
    [Net.IPAddress]::TryParse($Value, [ref]$address) -and $address.AddressFamily -eq 'InterNetwork'
}

function Test-IPv4InPrefix {
    param([string]$Address, [string]$Prefix)

    if (-not (Test-IPv4Address -Value $Address)) { return $false }
    $length = (ConvertTo-NormalizedPrefix -Value $Prefix).Split('/')[1]
    (ConvertTo-NormalizedPrefix -Value "$Address/$length") -eq
        (ConvertTo-NormalizedPrefix -Value $Prefix)
}

function Get-Adapters {
    @(
        Get-NetAdapter -IncludeHidden -ErrorAction Stop |
            Where-Object { $_.Status -ne 'Not Present' -and $_.InterfaceDescription -notmatch '^WAN Miniport' } |
            Sort-Object @{ Expression = { if ($_.HardwareInterface) { 0 } else { 1 } } }, Name |
            ForEach-Object {
                [pscustomobject]@{
                    Name = [string]$_.Name
                    Description = [string]$_.InterfaceDescription
                    Guid = Get-NormalizedGuid -Value ([string]$_.InterfaceGuid)
                    Index = [int]$_.ifIndex
                    Status = [string]$_.Status
                    Hardware = [bool]$_.HardwareInterface
                    Display = '{0}  |  {1}  |  {2}' -f $_.Name, $_.InterfaceDescription, $_.Status
                }
            }
    )
}

function Resolve-Adapter {
    param(
        [Parameter(Mandatory)]$Rule,
        [object[]]$Adapters = $(Get-Adapters)
    )

    $guid = Get-NormalizedGuid -Value ([string]$Rule.AdapterGuid)
    $matches = @($Adapters | Where-Object Guid -eq $guid)
    if ($matches.Count -eq 1) { return $matches[0] }

    $matches = @($Adapters | Where-Object Description -eq ([string]$Rule.AdapterDescription))
    if ($matches.Count -eq 1) { return $matches[0] }
    if ($matches.Count -eq 0) { throw "找不到网卡：$($Rule.AdapterDescription)" }
    throw "网卡设备不唯一：$($Rule.AdapterDescription)"
}

function Get-RuleGateway {
    param(
        [Parameter(Mandatory)]$Rule,
        [Parameter(Mandatory)]$Adapter,
        [object[]]$Routes = $null,
        [object[]]$Addresses = $null
    )

    if ([string]$Rule.GatewayMode -eq 'Manual') {
        if (-not (Test-IPv4Address -Value ([string]$Rule.Gateway))) {
            throw "规则「$($Rule.Name)」的手动网关无效。"
        }
        return [string]$Rule.Gateway
    }

    if ($null -eq $Addresses) {
        $Addresses = @(Get-NetIPAddress -InterfaceIndex $Adapter.Index -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    }
    if ($Rule.PSObject.Properties.Name -contains 'Destination') {
        $target = (ConvertTo-NormalizedPrefix -Value ([string]$Rule.Destination)).Split('/')
        $direct = @($Addresses | Where-Object {
            [int]$target[1] -ge [int]$_.PrefixLength -and
            (Test-IPv4InPrefix -Address $target[0] -Prefix "$($_.IPAddress)/$($_.PrefixLength)")
        })
        if ($direct.Count -gt 0) { return '0.0.0.0' }
    }

    if ($null -eq $Routes) {
        $Routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
    }
    $route = $Routes |
        Where-Object {
            $_.DestinationPrefix -eq '0.0.0.0/0' -and
            $_.InterfaceIndex -eq $Adapter.Index -and $_.NextHop -ne '0.0.0.0'
        } |
        Sort-Object RouteMetric |
        Select-Object -First 1
    if ($null -eq $route) {
        $fallback = [string]$Rule.Gateway
        if (-not [string]::IsNullOrWhiteSpace($fallback) -and (Test-IPv4Address -Value $fallback)) {
            if ($null -eq $Addresses) {
                $Addresses = @(Get-NetIPAddress -InterfaceIndex $Adapter.Index -AddressFamily IPv4 -ErrorAction SilentlyContinue)
            }
            $onLink = @($Addresses |
                Where-Object { Test-IPv4InPrefix -Address $fallback -Prefix "$($_.IPAddress)/$($_.PrefixLength)" })
            if ($onLink.Count -gt 0) { return $fallback }
        }
        throw "网卡「$($Adapter.Name)」当前没有 IPv4 默认网关。"
    }
    [string]$route.NextHop
}

function Get-StateEntry {
    param([Parameter(Mandatory)][string]$Id)
    @($script:State | Where-Object Id -eq $Id) | Select-Object -First 1
}

function Set-StateEntry {
    param([Parameter(Mandatory)]$Entry)

    $script:State = @($script:State | Where-Object Id -ne $Entry.Id)
    $script:State += $Entry
    Save-State
}

function Remove-StateEntry {
    param([Parameter(Mandatory)][string]$Id)

    $script:State = @($script:State | Where-Object Id -ne $Id)
    Save-State
}

function Get-ProxyTokens {
    $settings = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $override = if ($null -ne $settings.PSObject.Properties['ProxyOverride']) { [string]$settings.ProxyOverride } else { '' }
    @(($override -split ';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
}

function Set-ProxyTokens {
    param([Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Tokens)

    $registryPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $value = (@($Tokens | Select-Object -Unique) -join ';')
    Set-ItemProperty -LiteralPath $registryPath -Name ProxyOverride -Value $value

    if (-not ('NetworkPolicyManagerWinInet' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class NetworkPolicyManagerWinInet {
    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int option, IntPtr buffer, int length);
    public static void Refresh() {
        InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0);
    }
}
'@
    }
    [NetworkPolicyManagerWinInet]::Refresh()
}

function Get-ProxyTokenForRule {
    param([Parameter(Mandatory)]$Rule)

    if (-not [bool]$Rule.BypassProxy) { return '' }
    $parts = (ConvertTo-NormalizedPrefix -Value ([string]$Rule.Destination)).Split('/')
    if ([int]$parts[1] -ne 32) {
        throw '系统代理绕过仅支持单个 IPv4（/32），不支持 CIDR 网段。'
    }
    [string]$parts[0]
}

function Get-ExactRoutes {
    param([Parameter(Mandatory)][string]$Prefix, [switch]$IncludePersistent)
    $routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix $Prefix -ErrorAction SilentlyContinue)
    if ($IncludePersistent) {
        $routes += @(Get-NetRoute -AddressFamily IPv4 -PolicyStore PersistentStore -DestinationPrefix $Prefix -ErrorAction SilentlyContinue)
    }
    @($routes | Sort-Object InterfaceIndex, NextHop -Unique)
}

function Add-ExactRoute {
    param(
        [Parameter(Mandatory)][string]$Prefix,
        [Parameter(Mandatory)][string]$Gateway,
        [Parameter(Mandatory)][int]$InterfaceIndex,
        [switch]$ActiveOnly,
        [int]$Metric = 5
    )

    $parts = ConvertTo-RouteParts -Prefix $Prefix
    $arguments = @()
    if (-not $ActiveOnly) { $arguments += '-p' }
    $arguments += @('add', $parts.Destination, 'mask', $parts.Mask, $Gateway, 'metric', [string]$Metric, 'if', [string]$InterfaceIndex)
    $output = & route.exe @arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "添加持久路由失败：$Prefix -> $Gateway`n$($output -join "`n")"
    }
}

function Remove-ExactRoute {
    param(
        [Parameter(Mandatory)][string]$Prefix,
        [Parameter(Mandatory)][string]$Gateway,
        [int]$InterfaceIndex = 0
    )

    $parts = ConvertTo-RouteParts -Prefix $Prefix
    $arguments = @('delete', $parts.Destination, 'mask', $parts.Mask, $Gateway)
    if ($InterfaceIndex -gt 0) { $arguments += @('if', [string]$InterfaceIndex) }
    $output = & route.exe @arguments 2>&1
    $stillExists = @(Get-ExactRoutes -Prefix $Prefix -IncludePersistent | Where-Object {
        $_.NextHop -eq $Gateway -and ($InterfaceIndex -eq 0 -or $_.InterfaceIndex -eq $InterfaceIndex)
    }).Count -gt 0
    if ($stillExists) {
        throw "删除路由失败：$Prefix -> $Gateway`n$($output -join "`n")"
    }
}

function Get-SystemSnapshot {
    $adapters = Get-Adapters
    $routes = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    [pscustomobject]@{
        Adapters = $adapters
        Routes = $routes
        Addresses = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)
        ProxyTokens = @(Get-ProxyTokens)
    }
}

function Get-SelectedRoute {
    param([Parameter(Mandatory)][string]$Address)

    Find-NetRoute -RemoteIPAddress $Address -ErrorAction SilentlyContinue |
        Where-Object { $null -ne $_.PSObject.Properties['DestinationPrefix'] } |
        Select-Object -First 1
}

function Read-SiteConfiguration {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    $site = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($site -isnot [pscustomobject]) { throw 'network-site.json 的根节点必须是对象。' }

    if ($null -ne $site.PSObject.Properties['VpnSwitch']) {
        $vpn = $site.VpnSwitch
        $destination = ConvertTo-NormalizedPrefix -Value ([string]$vpn.Destination)
        $prefix = ConvertTo-NormalizedPrefix -Value ([string]$vpn.RoutePrefix)
        if (-not $destination.EndsWith('/32') -or $prefix -eq '0.0.0.0/0' -or
            -not (Test-IPv4InPrefix -Address ($destination.Split('/')[0]) -Prefix $prefix) -or
            [string]::IsNullOrWhiteSpace([string]$vpn.AdapterDescription)) {
            throw 'network-site.json 的 VpnSwitch 需要在 VPN 路由范围内的单一目标和网卡描述。'
        }
        $vpn.Destination = $destination
        $vpn.RoutePrefix = $prefix
        $script:CompanyVpnSite = $vpn
    }

    if ($null -ne $site.PSObject.Properties['Oa']) {
        $oa = $site.Oa
        $subnet = ConvertTo-NormalizedPrefix -Value ([string]$oa.Subnet)
        if (-not (Test-IPv4Address -Value ([string]$oa.Address)) -or $subnet -eq '0.0.0.0/0' -or
            [string]::IsNullOrWhiteSpace([string]$oa.AdapterName) -or
            -not (Test-IPv4InPrefix -Address ([string]$oa.Gateway) -Prefix $subnet) -or
            -not (Test-IPv4InPrefix -Address ([string]$oa.ProbeAddress) -Prefix $subnet) -or
            [int]$oa.Port -lt 1 -or [int]$oa.Port -gt 65535 -or
            [int]$oa.ProbePort -lt 1 -or [int]$oa.ProbePort -gt 65535 -or
            [string]$oa.ProbePath -notmatch '\A/[!-~]*\z' -or
            [string]::IsNullOrWhiteSpace([string]$oa.ProbeResponsePattern)) {
            throw 'network-site.json 的 Oa 地址、端口、内网子网或探测配置无效。'
        }
        $oa.Subnet = $subnet
        $oa | Add-Member -NotePropertyName ProbeResponse -NotePropertyValue (
            [regex]::new([string]$oa.ProbeResponsePattern, 'None', [TimeSpan]::FromMilliseconds(100)))
        $script:CompanyOa = $oa
    }
}

function Test-CompanyOaPort {
    param([int]$InterfaceIndex, [string]$Address, [int]$Port, [string]$CompanyCheckPath = '', [regex]$ResponsePattern)

    $client = [Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    try {
        # IP_UNICAST_IF 把这次探测限定在指定网卡，避免被其他默认路由或 VPN 接走。
        $client.Client.SetSocketOption([Net.Sockets.SocketOptionLevel]::IP, [Net.Sockets.SocketOptionName]31,
            [Net.IPAddress]::HostToNetworkOrder($InterfaceIndex))
        $connect = $client.ConnectAsync([Net.IPAddress]::Parse($Address), $Port)
        if (-not $connect.Wait(1200)) { return $false }
        if ($CompanyCheckPath -eq '') { return $true }

        $stream = $client.GetStream()
        $stream.WriteTimeout = 600
        $eol = [string][char]13 + [char]10
        $request = @("GET $CompanyCheckPath HTTP/1.1", "Host: $Address", 'Connection: close', '', '') -join $eol
        $bytes = [Text.Encoding]::ASCII.GetBytes($request)
        $stream.Write($bytes, 0, $bytes.Length)
        $deadline = [Diagnostics.Stopwatch]::StartNew()
        $buffer = [byte[]]::new(1024)
        $response = ''
        while ($deadline.ElapsedMilliseconds -lt 1200 -and $response.Length -lt 2048) {
            $stream.ReadTimeout = [Math]::Max(1, 1200 - [int]$deadline.ElapsedMilliseconds)
            $length = $stream.Read($buffer, 0, $buffer.Length)
            if ($length -eq 0) { break }
            $response += [Text.Encoding]::ASCII.GetString($buffer, 0, $length)
            $headerEnd = $response.IndexOf($eol + $eol)
            if ($headerEnd -ge 0 -and $response -match '^HTTP/1\.[01] 200\b' -and
                $ResponsePattern.IsMatch($response.Substring($headerEnd + 4))) { return $true }
        }
        $false
    } catch {
        $false
    } finally {
        $client.Dispose()
    }
}

function Sync-CompanyOaRoute {
    param([switch]$Release)

    $entry = Get-StateEntry -Id $script:CompanyOaStateId
    if ($null -eq $entry) { return }
    $adapter = Get-Adapters | Where-Object { $_.Guid -eq $entry.AdapterGuid -and $_.Hardware } | Select-Object -First 1
    $routes = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -DestinationPrefix $entry.Destination -ErrorAction SilentlyContinue)
    $ownedRoute = if ($entry.RouteOwned -and $null -ne $adapter) {
        $routes | Where-Object { $_.InterfaceIndex -eq $adapter.Index -and $_.NextHop -eq $entry.Gateway -and $_.RouteMetric -eq 5 } |
            Select-Object -First 1
    }
    $useWired = $false
    $oa = $script:CompanyOa
    if (-not $Release -and $null -ne $oa -and $entry.Destination -eq "$($oa.Address)/32" -and
        $entry.Gateway -eq $oa.Gateway -and $null -ne $adapter -and $adapter.Status -eq 'Up') {
        $addresses = @(Get-NetIPAddress -InterfaceIndex $adapter.Index -AddressFamily IPv4 -ErrorAction SilentlyContinue)
        $companyAddress = @($addresses | Where-Object {
            [string]$_.AddressState -eq 'Preferred' -and (Test-IPv4InPrefix -Address $_.IPAddress -Prefix $oa.Subnet)
        }).Count -gt 0
        $gateway = @(Get-NetRoute -InterfaceIndex $adapter.Index -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
            Where-Object NextHop -eq $entry.Gateway).Count -gt 0
        $useWired = $companyAddress -and $gateway -and
            (Test-CompanyOaPort -InterfaceIndex $adapter.Index -Address $oa.ProbeAddress -Port $oa.ProbePort -CompanyCheckPath $oa.ProbePath -ResponsePattern $oa.ProbeResponse) -and
            (Test-CompanyOaPort -InterfaceIndex $adapter.Index -Address $oa.Address -Port $oa.Port)
    }
    if (-not $useWired) {
        if ($null -ne $ownedRoute) {
            $persistentMatch = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore PersistentStore -DestinationPrefix $entry.Destination -ErrorAction SilentlyContinue |
                Where-Object { $_.InterfaceIndex -eq $ownedRoute.InterfaceIndex -and $_.NextHop -eq $ownedRoute.NextHop }).Count -gt 0
            if (-not $persistentMatch) {
                Remove-NetRoute -InputObject $ownedRoute -Confirm:$false -ErrorAction Stop
                Write-AppLog -Message '已释放公司 OA 有线路由，使用 Windows 当前出口。'
            }
        }
        if ($entry.RouteOwned) {
            $entry = $entry.PSObject.Copy()
            $entry.RouteOwned = $false
            Set-StateEntry -Entry $entry
        }
        return
    }
    if ($null -ne $ownedRoute) { return }

    if (@(Get-ExactRoutes -Prefix $entry.Destination -IncludePersistent).Count -gt 0) {
        throw 'OA 已有其他精确路由。请检查该路由的出口。'
    }
    $newState = $entry.PSObject.Copy()
    $newState.RouteOwned = $true
    $newState.InterfaceIndex = [int]$adapter.Index
    $created = $false
    try {
        Set-StateEntry -Entry $newState
        Add-ExactRoute -Prefix $entry.Destination -Gateway $entry.Gateway -InterfaceIndex $adapter.Index -ActiveOnly
        $created = $true
        $selected = Get-SelectedRoute -Address $oa.Address
        if ($null -eq $selected -or $selected.DestinationPrefix -ne $entry.Destination -or
            $selected.InterfaceIndex -ne $adapter.Index -or $selected.NextHop -ne $entry.Gateway) {
            throw 'Windows 未选中公司 OA 有线路由。'
        }
    } catch {
        if ($created) {
            Remove-NetRoute -DestinationPrefix $entry.Destination -InterfaceIndex $adapter.Index -NextHop $entry.Gateway `
                -RouteMetric 5 -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop
        }
        Set-StateEntry -Entry $entry
        throw
    }
    Write-AppLog -Message '公司 OA 已优先走外接主网线。'
}

function Set-CompanyOaEnabled {
    param([bool]$Enabled)

    if (-not (Test-IsAdministrator)) { throw '公司 OA 自动选路需要管理员权限。' }
    $entry = Get-StateEntry -Id $script:CompanyOaStateId
    if ($Enabled -eq ($null -ne $entry)) { return }
    if (-not $Enabled) {
        Sync-CompanyOaRoute -Release
        if ($entry.ProxyOwned) {
            Set-ProxyTokens -Tokens @((Get-ProxyTokens) | Where-Object { $_ -ne $entry.ProxyToken })
        }
        Remove-StateEntry -Id $entry.Id
        return
    }

    $oa = $script:CompanyOa
    if ($null -eq $oa) { throw '请先在 network-site.json 中配置 OA。' }
    $wired = @(Get-Adapters | Where-Object { $_.Name -eq $oa.AdapterName -and $_.Hardware })
    if ($wired.Count -ne 1) { throw '找不到 OA 配置指定的唯一实体网卡。' }
    $prefix = "$($oa.Address)/32"
    if (@($script:Rules | Where-Object { (ConvertTo-NormalizedPrefix -Value $_.Destination) -eq $prefix }).Count -gt 0) {
        throw 'OA 已配置为通用规则。请先撤销并删除该规则，再启用 OA 自动选路。'
    }
    $tokens = @(Get-ProxyTokens)
    $entry = [pscustomobject]@{
        Id = $script:CompanyOaStateId; Destination = $prefix; Gateway = [string]$oa.Gateway
        AdapterGuid = $wired[0].Guid; AdapterDescription = $wired[0].Description; InterfaceIndex = [int]$wired[0].Index
        RouteOwned = $false; ProxyToken = [string]$oa.Address; ProxyOwned = $oa.Address -notin $tokens
        AppliedAt = (Get-Date).ToString('o')
    }
    Set-StateEntry -Entry $entry
    if ($entry.ProxyOwned) {
        try { Set-ProxyTokens -Tokens @($tokens + $entry.ProxyToken) } catch {
            Remove-StateEntry -Id $entry.Id
            throw
        }
    }
}

function Sync-CompanyOaProxy {
    $entry = Get-StateEntry -Id $script:CompanyOaStateId
    $oa = $script:CompanyOa
    if ($null -eq $entry -or $null -eq $oa -or $entry.ProxyToken -ne $oa.Address -or $entry.Gateway -ne $oa.Gateway) { return }
    $tokens = @(Get-ProxyTokens)
    if ($entry.ProxyToken -in $tokens) { return }
    if (-not $entry.ProxyOwned) {
        $entry = $entry.PSObject.Copy()
        $entry.ProxyOwned = $true
        Set-StateEntry -Entry $entry
    }
    Set-ProxyTokens -Tokens @($tokens + $entry.ProxyToken)
}

function Get-CompanyVpnRoute {
    param(
        [object[]]$Adapters = $(Get-Adapters),
        [object[]]$Routes = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    )

    $vpn = $script:CompanyVpnSite
    if ($null -eq $vpn) { return }
    $vpnIndexes = @($Adapters | Where-Object { $_.Status -eq 'Up' -and $_.Description -eq $vpn.AdapterDescription } |
        ForEach-Object Index)
    $matches = @($Routes | Where-Object {
        $_.DestinationPrefix -eq $vpn.RoutePrefix -and $_.InterfaceIndex -in $vpnIndexes
    })
    if ($matches.Count -eq 1) { $matches[0] }
}

function Get-CompanyVpnSuspension {
    param($Rule)

    if ($null -eq $Rule) { return }
    $state = Get-StateEntry -Id $Rule.Id
    if ($null -ne $state -and $null -ne $state.PSObject.Properties['VpnSuspendedRoute']) {
        $state.VpnSuspendedRoute
    }
}

function Switch-CompanyVpnPolicy {
    param([Parameter(Mandatory)]$Rule)

    if (-not (Test-IsAdministrator)) { throw '切换公司 VPN 策略需要管理员权限。' }
    $prefix = ConvertTo-NormalizedPrefix -Value $Rule.Destination
    if ($null -ne (Get-CompanyVpnSuspension -Rule $Rule)) {
        Apply-RulePolicy -Rule $Rule -RestoreCompanyVpn
        return
    }
    if ($null -eq $script:CompanyVpnSite -or $prefix -ne $script:CompanyVpnSite.Destination -or -not [bool]$Rule.Enabled) {
        throw '请在 network-site.json 配置 VPN 切换，并启用对应的目标规则。'
    }

    $adapters = @(Get-Adapters)
    $vpn = Get-CompanyVpnRoute -Adapters $adapters
    if ($null -eq $vpn) { throw '未找到配置指定的公司 VPN 路由，请连接公司 VPN 后重试。' }
    $wired = Resolve-Adapter -Rule $Rule -Adapters $adapters
    $state = Get-StateEntry -Id $Rule.Id
    if ($null -eq $state -or -not [bool]$state.RouteOwned -or $state.Destination -ne $prefix -or
        (Get-NormalizedGuid -Value $state.AdapterGuid) -ne $wired.Guid -or
        $wired.Index -eq $vpn.InterfaceIndex -or $state.Gateway -eq '0.0.0.0') {
        throw '找不到由管理器接管的 目标的外接网线路由。'
    }

    $exact = @(Get-ExactRoutes -Prefix $prefix -IncludePersistent)
    if ($exact.Count -ne 1 -or $exact[0].InterfaceIndex -ne $wired.Index -or $exact[0].NextHop -ne $state.Gateway) {
        throw '目标主机路由与管理记录不符，请先检查现有路由。'
    }
    $persistent = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore PersistentStore -DestinationPrefix $prefix -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceIndex -eq $wired.Index -and $_.NextHop -eq $state.Gateway })
    $suspension = [pscustomobject]@{ Metric = [int]$exact[0].RouteMetric; Persistent = $persistent.Count -gt 0 }
    $updated = $state.PSObject.Copy()
    $updated | Add-Member -NotePropertyName VpnSuspendedRoute -NotePropertyValue $suspension
    $oldState = @($script:State)
    $saveAttempted = $false
    try {
        Remove-ExactRoute -Prefix $prefix -Gateway $state.Gateway -InterfaceIndex $wired.Index
        $selected = Get-SelectedRoute -Address ($prefix.Split('/')[0])
        if ($null -eq $selected -or $selected.InterfaceIndex -ne $vpn.InterfaceIndex -or
            $selected.DestinationPrefix -ne $vpn.DestinationPrefix -or $selected.NextHop -ne $vpn.NextHop) {
            throw '移开外接网线路由后，Windows 未选中公司 VPN。'
        }
        $saveAttempted = $true
        Set-StateEntry -Entry $updated
    } catch {
        $failure = $_.Exception.Message
        $script:State = $oldState
        try {
            $remaining = @(Get-ExactRoutes -Prefix $prefix -IncludePersistent | Where-Object {
                $_.InterfaceIndex -eq $wired.Index -and $_.NextHop -eq $state.Gateway
            })
            if ($remaining.Count -eq 0) {
                Add-ExactRoute -Prefix $prefix -Gateway $state.Gateway -InterfaceIndex $wired.Index `
                    -Metric $suspension.Metric -ActiveOnly:(-not $suspension.Persistent)
            }
            if ($saveAttempted) { Save-State }
        } catch {
            throw "切换失败：$failure。恢复外接网线策略时出错：$($_.Exception.Message)"
        }
        throw
    }
    Write-AppLog -Message "已切换公司 VPN：$prefix -> $($vpn.InterfaceAlias) / $($vpn.NextHop)"
}

function Get-NetworkPolicyDiscovery {
    param([object]$Snapshot = $null)

    $snapshot = if ($null -eq $Snapshot) { Get-SystemSnapshot } else { $Snapshot }
    $ipRows = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)

    $adapterRows = foreach ($adapter in $snapshot.Adapters) {
        $addresses = @($ipRows | Where-Object InterfaceIndex -eq $adapter.Index |
            ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
        [pscustomobject]@{
            Name = $adapter.Name
            Description = $adapter.Description
            Guid = $adapter.Guid
            Index = $adapter.Index
            Status = $adapter.Status
            Hardware = $adapter.Hardware
            IPv4 = @($addresses)
        }
    }

    $defaultRoutes = @($snapshot.Routes | Where-Object {
        $_.DestinationPrefix -eq '0.0.0.0/0' -and $_.NextHop -ne '0.0.0.0'
    } | Sort-Object RouteMetric | ForEach-Object {
        [pscustomobject]@{
            Destination = [string]$_.DestinationPrefix
            InterfaceIndex = [int]$_.InterfaceIndex
            InterfaceAlias = [string]$_.InterfaceAlias
            Gateway = [string]$_.NextHop
            Metric = [int]$_.RouteMetric
        }
    })

    $oaState = Get-StateEntry -Id $script:CompanyOaStateId
    $oaAdapter = if ($null -ne $oaState) {
        $snapshot.Adapters | Where-Object Guid -eq $oaState.AdapterGuid | Select-Object -First 1
    }
    $specificRoutes = @($snapshot.Routes | Where-Object {
        $_.DestinationPrefix -ne '0.0.0.0/0' -and
        $_.NextHop -ne '0.0.0.0' -and
        $_.DestinationPrefix -notlike '224.*' -and
        $_.DestinationPrefix -notlike '255.*'
    } | Sort-Object DestinationPrefix, InterfaceIndex, RouteMetric | ForEach-Object {
        $route = $_
        $prefix = ConvertTo-NormalizedPrefix -Value ([string]$route.DestinationPrefix)
        $managedOa = $null -ne $oaAdapter -and $oaState.RouteOwned -and $prefix -eq $oaState.Destination -and
            $route.InterfaceIndex -eq $oaAdapter.Index -and $route.NextHop -eq $oaState.Gateway -and $route.RouteMetric -eq 5
        $matchedRule = $null
        foreach ($rule in $script:Rules) {
            try {
                if ((ConvertTo-NormalizedPrefix -Value ([string]$rule.Destination)) -ne $prefix) { continue }
                $adapter = Resolve-Adapter -Rule $rule -Adapters $snapshot.Adapters
                if ($adapter.Index -ne [int]$route.InterfaceIndex) { continue }
                $expectedGateway = Get-RuleGateway -Rule $rule -Adapter $adapter -Routes $snapshot.Routes
                if ($expectedGateway -ne [string]$route.NextHop) { continue }
                $matchedRule = $rule
                break
            } catch { }
        }
        $stateEntry = if ($null -eq $matchedRule) { $null } else { Get-StateEntry -Id ([string]$matchedRule.Id) }
        [pscustomobject]@{
            Destination = $prefix
            InterfaceIndex = [int]$route.InterfaceIndex
            InterfaceAlias = [string]$route.InterfaceAlias
            Gateway = [string]$route.NextHop
            Metric = [int]$route.RouteMetric
            Managed = $managedOa -or $null -ne $matchedRule
            RuleId = if ($managedOa) { $script:CompanyOaStateId } elseif ($null -ne $matchedRule) { [string]$matchedRule.Id } else { '' }
            RuleName = if ($managedOa) { '公司 OA 自动选路' } elseif ($null -ne $matchedRule) { [string]$matchedRule.Name } else { '' }
            Owned = $managedOa -or ($null -ne $stateEntry -and [bool]$stateEntry.RouteOwned)
        }
    })

    $proxyRows = foreach ($token in $snapshot.ProxyTokens) {
        $managedOa = $null -ne $oaState -and $token -eq $oaState.ProxyToken
        $matchingRule = @($script:Rules | Where-Object {
            if (-not [bool]$_.BypassProxy) { return $false }
            try { (Get-ProxyTokenForRule -Rule $_) -eq $token } catch { $false }
        } | Select-Object -First 1)
        $actionable = Test-IPv4Address -Value ([string]$token)
        [pscustomobject]@{
            Token = [string]$token
            Actionable = [bool]$actionable
            Managed = $managedOa -or $matchingRule.Count -gt 0
            RuleId = if ($managedOa) { $script:CompanyOaStateId } elseif ($matchingRule.Count -gt 0) { [string]$matchingRule[0].Id } else { '' }
        }
    }

    [pscustomobject]@{
        GeneratedAt = (Get-Date).ToString('o')
        Adapters = @($adapterRows)
        DefaultRoutes = @($defaultRoutes)
        SpecificRoutes = @($specificRoutes)
        ProxyBypass = @($proxyRows)
        UnmanagedSpecificRouteCount = @($specificRoutes | Where-Object { -not $_.Managed }).Count
        UnmanagedProxyBypassCount = @($proxyRows | Where-Object { $_.Actionable -and -not $_.Managed }).Count
    }
}

function Get-RuleById {
    param([Parameter(Mandatory)][string]$Id)
    $rule = @($script:Rules | Where-Object Id -eq $Id | Select-Object -First 1)
    if ($rule.Count -eq 0) { throw "找不到规则：$Id" }
    $rule[0]
}

function Get-RuleStatus {
    param(
        [Parameter(Mandatory)]$Rule,
        [Parameter(Mandatory)]$Snapshot
    )

    if (-not [bool]$Rule.Enabled) {
        return [pscustomobject]@{ State = 'Disabled'; Text = '已禁用'; Actual = ''; Color = 'Gray' }
    }
    try {
        if ($null -ne (Get-CompanyVpnSuspension -Rule $Rule)) {
            $vpn = Get-CompanyVpnRoute -Adapters $Snapshot.Adapters -Routes $Snapshot.Routes
            if ($null -eq $vpn) {
                return [pscustomobject]@{ State = 'Unavailable'; Text = '公司 VPN · 未检测到内网路由'; Actual = ''; Color = 'Orange' }
            }
            $selected = Get-SelectedRoute -Address ($prefix.Split('/')[0])
            $actual = if ($null -ne $selected) { "$($selected.InterfaceAlias) / $($selected.NextHop)" } else { '' }
            if ($null -eq $selected -or $selected.InterfaceIndex -ne $vpn.InterfaceIndex -or
                $selected.DestinationPrefix -ne $vpn.DestinationPrefix -or $selected.NextHop -ne $vpn.NextHop) {
                return [pscustomobject]@{ State = 'Conflict'; Text = '公司 VPN · Windows 选中了其他路由'; Actual = $actual; Color = 'Red' }
            }
            if ([bool]$Rule.BypassProxy -and (Get-ProxyTokenForRule -Rule $Rule) -notin $Snapshot.ProxyTokens) {
                return [pscustomobject]@{ State = 'ProxyMissing'; Text = '公司 VPN · 代理绕过缺失'; Actual = $actual; Color = 'Orange' }
            }
            return [pscustomobject]@{ State = 'Applied'; Text = '公司 VPN · 路由已生效'; Actual = $actual; Color = 'Green' }
        }
        $adapter = Resolve-Adapter -Rule $Rule -Adapters $Snapshot.Adapters
        $prefix = ConvertTo-NormalizedPrefix -Value ([string]$Rule.Destination)
        $gateway = Get-RuleGateway -Rule $Rule -Adapter $adapter -Routes $Snapshot.Routes -Addresses @($Snapshot.Addresses | Where-Object InterfaceIndex -eq $adapter.Index)
        $exact = @($Snapshot.Routes | Where-Object DestinationPrefix -eq $prefix)
        $matching = @($exact | Where-Object {
            $_.InterfaceIndex -eq $adapter.Index -and $_.NextHop -eq $gateway
        })
        if ($exact.Count -gt 0 -and $matching.Count -eq 0) {
            $actual = ($exact | ForEach-Object { "$($_.InterfaceAlias) / $($_.NextHop)" }) -join ', '
            return [pscustomobject]@{
                State = 'Conflict'; Text = "存在冲突路由（期望 $($adapter.Name) / $gateway）"
                Actual = $actual; Color = 'Red'
            }
        }
        $direct = $gateway -eq '0.0.0.0' -and @($Snapshot.Routes | Where-Object {
            $_.InterfaceIndex -eq $adapter.Index -and $_.NextHop -eq '0.0.0.0' -and
            (Test-IPv4InPrefix -Address $prefix.Split('/')[0] -Prefix $_.DestinationPrefix)
        }).Count -gt 0
        if ($matching.Count -eq 0 -and -not $direct) {
            return [pscustomobject]@{ State = 'Missing'; Text = '未应用'; Actual = ''; Color = 'Orange' }
        }
        if ([bool]$Rule.BypassProxy) {
            $token = Get-ProxyTokenForRule -Rule $Rule
            if ($token -notin $Snapshot.ProxyTokens) {
                return [pscustomobject]@{
                    State = 'ProxyMissing'; Text = '路由已应用，代理绕过缺失'
                    Actual = "$($adapter.Name) / $gateway"; Color = 'Orange'
                }
            }
        }
        $text = if ($adapter.Status -ne 'Up') { '已配置（网卡未连接）' } elseif ($direct) { '已应用（同网段直连）' } else { '已应用' }
        [pscustomobject]@{
            State = 'Applied'; Text = $text; Actual = "$($adapter.Name) / $gateway"
            Color = if ($adapter.Status -eq 'Up') { 'Green' } else { 'Gray' }
        }
    } catch {
        [pscustomobject]@{ State = 'Unavailable'; Text = $_.Exception.Message; Actual = ''; Color = 'Red' }
    }
}

function Apply-RulePolicy {
    param([Parameter(Mandatory)]$Rule, [switch]$AdaptOwnedRoute, [switch]$RestoreCompanyVpn)

    if (-not (Test-IsAdministrator)) {
        throw '应用规则需要管理员权限。请通过桌面快捷方式启动。'
    }
    if (-not [bool]$Rule.Enabled) {
        throw "规则「$($Rule.Name)」已禁用。"
    }
    $suspension = Get-CompanyVpnSuspension -Rule $Rule
    if ($null -ne $suspension -and -not $RestoreCompanyVpn) {
        throw '该目标当前使用公司 VPN，请先切回外接网线。'
    }

    $adapters = Get-Adapters
    $adapter = Resolve-Adapter -Rule $Rule -Adapters $adapters
    if ($adapter.Status -ne 'Up') {
        throw "网卡「$($adapter.Name)」当前未连接，请插好网线后再应用。"
    }
    $prefix = ConvertTo-NormalizedPrefix -Value ([string]$Rule.Destination)
    $addresses = @(Get-NetIPAddress -InterfaceIndex $adapter.Index -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    if ($addresses.Count -eq 0) { throw '外接网卡尚未取得 IPv4 地址，请先完成网卡 IP 设置。' }
    if ($prefix.EndsWith('/32') -and $prefix.Split('/')[0] -in @($addresses | ForEach-Object IPAddress)) {
        throw '目标填写的是本机 IP。请填写需要访问的服务器 IP 或网段。'
    }
    $gateway = Get-RuleGateway -Rule $Rule -Adapter $adapter
    $activeOnly = $null -ne $suspension -and -not [bool]$suspension.Persistent
    $previous = Get-StateEntry -Id ([string]$Rule.Id)
    $exact = @(Get-ExactRoutes -Prefix $prefix -IncludePersistent)
    $matching = @($exact | Where-Object {
        $_.InterfaceIndex -eq $adapter.Index -and $_.NextHop -eq $gateway
    })
    $conflicts = @($exact | Where-Object {
        $_.InterfaceIndex -ne $adapter.Index -or $_.NextHop -ne $gateway
    })

    $removedRoutes = @()
    if ($conflicts.Count -gt 0) {
        if (@($conflicts | Where-Object NextHop -eq '0.0.0.0').Count -gt 0) {
            throw "目标 $prefix 存在系统直连路由，未覆盖。"
        }
        $previousOwnsAdapter = $null -ne $previous -and
            (Get-NormalizedGuid -Value ([string]$previous.AdapterGuid)) -eq $adapter.Guid
        $canReplacePrevious = $previousOwnsAdapter -and [bool]$previous.RouteOwned -and
            @($conflicts | Where-Object {
                $_.NextHop -ne ([string]$previous.Gateway) -or $_.InterfaceIndex -ne $adapter.Index
            }).Count -eq 0
        $fallback = [string]$Rule.Gateway
        $canReplaceFallback = [bool]$Rule.OwnExistingRoute -and
            [string]$Rule.GatewayMode -eq 'Auto' -and -not [string]::IsNullOrWhiteSpace($fallback) -and
            (Test-IPv4Address -Value $fallback) -and
            @($conflicts | Where-Object { $_.InterfaceIndex -ne $adapter.Index -or $_.NextHop -ne $fallback }).Count -eq 0
        $canAdaptOwned = $AdaptOwnedRoute -and
            ([bool]$Rule.OwnExistingRoute -or ($previousOwnsAdapter -and [bool]$previous.RouteOwned)) -and
            @($conflicts | Where-Object { $_.InterfaceIndex -ne $adapter.Index -or $_.NextHop -eq '0.0.0.0' }).Count -eq 0
        if (-not ($canReplacePrevious -or $canReplaceFallback -or $canAdaptOwned)) {
            $details = ($conflicts | ForEach-Object { "$($_.InterfaceAlias) / $($_.NextHop)" }) -join ', '
            throw "目标 $prefix 已有其他路由：$details。为避免覆盖，未做修改。"
        }
    }

    $routeCreated = $false
    $proxyAdded = $false
    try {
        $persistent = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore PersistentStore -DestinationPrefix $prefix -ErrorAction SilentlyContinue)
        foreach ($oldRoute in $conflicts) {
            $backup = [pscustomobject]@{
                Destination = $prefix; Gateway = [string]$oldRoute.NextHop; InterfaceIndex = [int]$oldRoute.InterfaceIndex
                Metric = [int]$oldRoute.RouteMetric
                Persistent = @($persistent | Where-Object { $_.NextHop -eq $oldRoute.NextHop -and $_.InterfaceIndex -eq $oldRoute.InterfaceIndex }).Count -gt 0
            }
            Remove-ExactRoute -Prefix $prefix -Gateway $backup.Gateway -InterfaceIndex $backup.InterfaceIndex
            $removedRoutes += $backup
        }
        if ($gateway -ne '0.0.0.0' -and $matching.Count -eq 0) {
            $metric = if ($null -ne $suspension) { [int]$suspension.Metric } else { 5 }
            Add-ExactRoute -Prefix $prefix -Gateway $gateway -InterfaceIndex $adapter.Index -Metric $metric -ActiveOnly:$activeOnly
            $routeCreated = $true
        }

        $routeOwned = $gateway -ne '0.0.0.0' -and ($routeCreated -or [bool]$Rule.OwnExistingRoute -or
            ($null -ne $previous -and [bool]$previous.RouteOwned))
        # 目标在两种出口间切换时保留代理记录，由系统代理客户端管理当前例外列表。
        $proxyToken = if ($null -ne $suspension) { [string]$previous.ProxyToken } else { Get-ProxyTokenForRule -Rule $Rule }
        $proxyOwned = $null -ne $suspension -and [bool]$previous.ProxyOwned
        if ($null -eq $suspension -and -not [string]::IsNullOrWhiteSpace($proxyToken)) {
            $tokens = @(Get-ProxyTokens)
            if ($proxyToken -notin $tokens) {
                Set-ProxyTokens -Tokens @($tokens + $proxyToken)
                $proxyAdded = $true
                $proxyOwned = $true
            } else {
                $proxyOwned = [bool]$Rule.OwnExistingProxy -or
                    ($null -ne $previous -and [bool]$previous.ProxyOwned)
            }
        }

        $entry = [pscustomobject]@{
            Id = [string]$Rule.Id
            Destination = $prefix
            AdapterGuid = [string]$adapter.Guid
            AdapterDescription = [string]$adapter.Description
            InterfaceIndex = [int]$adapter.Index
            Gateway = $gateway
            RouteOwned = [bool]$routeOwned
            ProxyToken = $proxyToken
            ProxyOwned = [bool]$proxyOwned
            AppliedAt = (Get-Date).ToString('o')
        }
        $verified = @(if ($gateway -eq '0.0.0.0') {
            @(Get-NetRoute -InterfaceIndex $adapter.Index -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {
                $_.NextHop -eq '0.0.0.0' -and
                (Test-IPv4InPrefix -Address ($prefix.Split('/')[0]) -Prefix $_.DestinationPrefix)
            })
        } else {
            @(Get-ExactRoutes -Prefix $prefix | Where-Object {
                $_.InterfaceIndex -eq $adapter.Index -and $_.NextHop -eq $gateway
            })
        })
        if ($verified.Count -eq 0) {
            throw "应用后验证失败：$prefix"
        }
        if ($gateway -ne '0.0.0.0' -and -not $activeOnly -and @(Get-NetRoute -PolicyStore PersistentStore -AddressFamily IPv4 -DestinationPrefix $prefix -ErrorAction SilentlyContinue |
            Where-Object { $_.InterfaceIndex -eq $adapter.Index -and $_.NextHop -eq $gateway }).Count -eq 0) {
            throw "持久路由验证失败：$prefix"
        }
        Set-StateEntry -Entry $entry
        Write-AppLog -Message "已应用：$($Rule.Name) | $prefix -> $($adapter.Name) / $gateway"
    } catch {
        if ($routeCreated) {
            try { Remove-ExactRoute -Prefix $prefix -Gateway $gateway -InterfaceIndex $adapter.Index } catch { }
        }
        if ($proxyAdded) {
            try { Set-ProxyTokens -Tokens @((Get-ProxyTokens) | Where-Object { $_ -ne $proxyToken }) } catch { }
        }
        foreach ($removedRoute in $removedRoutes) {
            try {
                Add-ExactRoute -Prefix ([string]$removedRoute.Destination) -Gateway ([string]$removedRoute.Gateway) `
                    -InterfaceIndex ([int]$removedRoute.InterfaceIndex) -Metric $removedRoute.Metric -ActiveOnly:(-not $removedRoute.Persistent)
            } catch { }
        }
        $script:State = @($script:State | Where-Object Id -ne $Rule.Id)
        if ($null -ne $previous) { $script:State += $previous }
        try { Save-State } catch { }
        throw
    }
}

function Get-ExternalNetworkPlan {
    $adapter = @(Get-Adapters | Where-Object Name -eq '外接主网线')
    if ($adapter.Count -ne 1 -or $adapter[0].Status -ne 'Up') { throw '请先连接并启用「外接主网线」。' }
    $adapter = $adapter[0]
    $rules = @($script:Rules | Where-Object {
        [bool]$_.Enabled -and (Get-NormalizedGuid -Value ([string]$_.AdapterGuid)) -eq $adapter.Guid -and
        $null -eq (Get-CompanyVpnSuspension -Rule $_)
    })
    if ($rules.Count -eq 0) { throw '没有指定到外接主网线的启用规则。' }
    if (@($rules | Where-Object { (ConvertTo-NormalizedPrefix -Value $_.Destination) -eq '0.0.0.0/0' }).Count -gt 0) {
        throw '一键适配仅支持服务器 IP 或网段，不处理默认路由。'
    }
    $probe = [pscustomobject]@{ Name = '当前外接网络'; GatewayMode = 'Auto'; Gateway = [string]$rules[0].Gateway }
    $gateway = Get-RuleGateway -Rule $probe -Adapter $adapter
    $addresses = @(Get-NetIPAddress -InterfaceIndex $adapter.Index -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object { [string]$_.AddressState -eq 'Preferred' } | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
    if ($addresses.Count -eq 0) { throw '外接主网线尚未取得可用 IPv4 地址。' }
    [pscustomobject]@{ Adapter = $adapter; IPv4 = $addresses; Gateway = $gateway; RuleIds = @($rules.Id); RuleCount = $rules.Count }
}

function Adapt-ExternalNetwork {
    if (-not (Test-IsAdministrator)) { throw '适配外接网线需要管理员权限。' }
    $script:Rules = @(Read-JsonArray -Path $script:RulesPath)
    $script:State = @(Read-JsonArray -Path $script:StatePath)
    Assert-Configuration
    $plan = Get-ExternalNetworkPlan
    $errors = @()
    $success = 0
    foreach ($id in $plan.RuleIds) {
        $rule = Get-RuleById -Id $id
        $adapted = $rule.PSObject.Copy()
        $adapted.GatewayMode = 'Auto'
        try {
            Apply-RulePolicy -Rule $adapted -AdaptOwnedRoute
            $script:Rules = @($script:Rules | ForEach-Object { if ($_.Id -eq $id) { $adapted } else { $_ } })
            $success++
        } catch {
            $errors += "$($rule.Name)：$($_.Exception.Message)"
            Write-AppLog -Message $errors[-1] -Level 'ERROR'
        }
    }
    Save-Rules
    Write-AppLog -Message "已适配当前外接网线：$($plan.IPv4 -join ', ') / $($plan.Gateway)；成功=$success，失败=$($errors.Count)"
    [pscustomobject]@{ IPv4 = $plan.IPv4; Gateway = $plan.Gateway; SuccessCount = $success; FailureCount = $errors.Count; Errors = @($errors) }
}

function Repair-ManagedAutoRoutes {
    if (-not (Test-IsAdministrator)) { return }
    foreach ($rule in @($script:Rules | Where-Object { [bool]$_.Enabled -and [string]$_.GatewayMode -eq 'Auto' })) {
        if ($null -ne (Get-CompanyVpnSuspension -Rule $rule)) { continue }
        $state = Get-StateEntry -Id ([string]$rule.Id)
        if ($null -eq $state -or -not [bool]$state.RouteOwned) { continue }
        try {
            $adapter = Resolve-Adapter -Rule $rule
            if ($adapter.Status -ne 'Up') { continue }
            $expected = Get-RuleGateway -Rule $rule -Adapter $adapter
            $prefix = ConvertTo-NormalizedPrefix -Value ([string]$rule.Destination)
            $matching = @(Get-ExactRoutes -Prefix $prefix | Where-Object {
                $_.InterfaceIndex -eq $adapter.Index -and $_.NextHop -eq $expected
            })
            if ($matching.Count -gt 0 -and [string]$state.Gateway -eq $expected) { continue }
            Apply-RulePolicy -Rule $rule
            $script:LastAutoRepairError = ''
            Write-AppLog -Message "已自动修复或同步网关变化：$($rule.Name) -> $expected"
        } catch {
            $message = "自动修复失败：$($rule.Name) | $($_.Exception.Message)"
            if ($message -ne $script:LastAutoRepairError) {
                Write-AppLog -Message $message -Level 'ERROR'
                $script:LastAutoRepairError = $message
            }
        }
    }
}

function Remove-RulePolicy {
    param([Parameter(Mandatory)]$Rule)

    if (-not (Test-IsAdministrator)) {
        throw '撤销规则需要管理员权限。请通过桌面快捷方式启动。'
    }
    if ($null -ne (Get-CompanyVpnSuspension -Rule $Rule)) {
        throw '该目标当前使用公司 VPN，请先切回外接网线。'
    }

    $prefix = ConvertTo-NormalizedPrefix -Value ([string]$Rule.Destination)
    $state = Get-StateEntry -Id ([string]$Rule.Id)
    $adapters = Get-Adapters
    $adapter = $null
    try { $adapter = Resolve-Adapter -Rule $Rule -Adapters $adapters } catch { }

    $routeOwned = if ($null -ne $state) { [bool]$state.RouteOwned } else { [bool]$Rule.OwnExistingRoute }
    if ($routeOwned) {
        $routePrefix = if ($null -ne $state) { [string]$state.Destination } else { $prefix }
        $routes = Get-ExactRoutes -Prefix $routePrefix
        $gateway = if ($null -ne $state) { [string]$state.Gateway } else {
            if ($null -ne $adapter) {
                try { Get-RuleGateway -Rule $Rule -Adapter $adapter } catch { '' }
            } else { '' }
        }
        if ([string]::IsNullOrWhiteSpace($gateway) -and $null -ne $adapter) {
            $gateway = [string](@($routes | Where-Object InterfaceIndex -eq $adapter.Index) | Select-Object -First 1).NextHop
        }
        if (-not [string]::IsNullOrWhiteSpace($gateway) -and $gateway -ne '0.0.0.0') {
            $index = if ($null -ne $adapter) { [int]$adapter.Index } elseif ($null -ne $state) {
                [int]$state.InterfaceIndex
            } else { 0 }
            $managedRoutes = @($routes | Where-Object {
                $_.NextHop -eq $gateway -and ($index -eq 0 -or $_.InterfaceIndex -eq $index)
            })
            if ($managedRoutes.Count -gt 0) {
                Remove-ExactRoute -Prefix $routePrefix -Gateway $gateway -InterfaceIndex $index
            }
        }
    }

    $proxyToken = if ($null -ne $state) { [string]$state.ProxyToken } else {
        try { Get-ProxyTokenForRule -Rule $Rule } catch { '' }
    }
    $proxyOwned = ($null -ne $state -and [bool]$state.ProxyOwned) -or [bool]$Rule.OwnExistingProxy
    if ($proxyOwned -and -not [string]::IsNullOrWhiteSpace($proxyToken)) {
        $otherRuleUsesToken = @($script:Rules | Where-Object {
            $_.Id -ne $Rule.Id -and [bool]$_.BypassProxy -and
            (Get-ProxyTokenForRule -Rule $_) -eq $proxyToken
        }).Count -gt 0
        if (-not $otherRuleUsesToken) {
            Set-ProxyTokens -Tokens @((Get-ProxyTokens) | Where-Object { $_ -ne $proxyToken })
        }
    }

    Remove-StateEntry -Id ([string]$Rule.Id)
    Write-AppLog -Message "已撤销：$($Rule.Name) | $prefix"
}

function Test-RulePolicy {
    param([Parameter(Mandatory)]$Rule)

    $snapshot = Get-SystemSnapshot
    $status = Get-RuleStatus -Rule $Rule -Snapshot $snapshot
    $prefix = ConvertTo-NormalizedPrefix -Value ([string]$Rule.Destination)
    $parts = $prefix.Split('/')
    $testAddress = [string]$parts[0]
    $selected = Get-SelectedRoute -Address $testAddress
    $usingVpn = $null -ne (Get-CompanyVpnSuspension -Rule $Rule)

    $adapter = $null
    $expectedGateway = ''
    if ($usingVpn) {
        $vpn = Get-CompanyVpnRoute -Adapters $snapshot.Adapters -Routes $snapshot.Routes
        if ($null -ne $vpn) {
            $adapter = $snapshot.Adapters | Where-Object Index -eq $vpn.InterfaceIndex | Select-Object -First 1
            $expectedGateway = [string]$vpn.NextHop
        }
    } else {
        try {
            $adapter = Resolve-Adapter -Rule $Rule -Adapters $snapshot.Adapters
            $expectedGateway = Get-RuleGateway -Rule $Rule -Adapter $adapter -Routes $snapshot.Routes -Addresses @($snapshot.Addresses | Where-Object InterfaceIndex -eq $adapter.Index)
        } catch { }
    }

    $proxyToken = ''
    $proxyPresent = $false
    if ([bool]$Rule.BypassProxy) {
        try {
            $proxyToken = Get-ProxyTokenForRule -Rule $Rule
            $proxyPresent = $proxyToken -in $snapshot.ProxyTokens
        } catch { }
    }

    $state = Get-StateEntry -Id ([string]$Rule.Id)
    $routeMatches = $null -ne $selected -and $null -ne $adapter -and
        [int]$selected.InterfaceIndex -eq [int]$adapter.Index -and
        [string]$selected.NextHop -eq [string]$expectedGateway -and
        (-not $usingVpn -or $selected.DestinationPrefix -eq $vpn.DestinationPrefix)
    $healthy = $status.State -eq 'Applied' -and $routeMatches -and
        (-not [bool]$Rule.BypassProxy -or $proxyPresent)

    [pscustomobject]@{
        Id = [string]$Rule.Id
        Name = [string]$Rule.Name
        Destination = $prefix
        Healthy = [bool]$healthy
        StatusCode = [string]$status.State
        Status = [string]$status.Text
        ExpectedAdapter = if ($null -ne $adapter) { [string]$adapter.Name } elseif ($usingVpn) { '公司 VPN' } else { [string]$Rule.AdapterDescription }
        AdapterStatus = if ($null -eq $adapter) { 'Unavailable' } else { [string]$adapter.Status }
        ExpectedGateway = [string]$expectedGateway
        SelectedAdapter = if ($null -eq $selected) { '无可用路由' } else { [string]$selected.InterfaceAlias }
        MatchedRoute = if ($null -eq $selected) { '' } else { [string]$selected.DestinationPrefix }
        NextHop = if ($null -eq $selected) { '' } else { [string]$selected.NextHop }
        RouteMatches = [bool]$routeMatches
        ProxyBypassExpected = [bool]$Rule.BypassProxy
        ProxyBypassToken = [string]$proxyToken
        ProxyBypassPresent = [bool]$proxyPresent
        ManagedStatePresent = $null -ne $state
        RouteOwned = -not $usingVpn -and $null -ne $state -and [bool]$state.RouteOwned
        ProxyOwned = $null -ne $state -and [bool]$state.ProxyOwned
    }
}

function Assert-Configuration {
    $ids = @{}
    $destinations = @{}
    foreach ($rule in $script:Rules) {
        if ([string]::IsNullOrWhiteSpace([string]$rule.Id)) { throw '存在缺少 Id 的规则。' }
        if ($ids.ContainsKey([string]$rule.Id)) { throw "规则 Id 重复：$($rule.Id)" }
        $ids[[string]$rule.Id] = $true
        if ([string]::IsNullOrWhiteSpace([string]$rule.Name)) { throw "规则 $($rule.Id) 缺少名称。" }
        $prefix = ConvertTo-NormalizedPrefix -Value ([string]$rule.Destination)
        if ($destinations.ContainsKey($prefix)) { throw "目标重复：$prefix" }
        $destinations[$prefix] = $true
        if ([string]$rule.GatewayMode -notin @('Auto', 'Manual')) {
            throw "规则「$($rule.Name)」的网关模式无效。"
        }
        if (([string]$rule.GatewayMode -eq 'Manual' -or -not [string]::IsNullOrWhiteSpace([string]$rule.Gateway)) -and
            -not (Test-IPv4Address -Value ([string]$rule.Gateway))) {
            throw "规则「$($rule.Name)」的手动/备用网关无效。"
        }
        if ([string]::IsNullOrWhiteSpace([string]$rule.AdapterGuid) -and
            [string]::IsNullOrWhiteSpace([string]$rule.AdapterDescription)) {
            throw "规则「$($rule.Name)」没有指定网卡。"
        }
        if ([bool]$rule.BypassProxy -and -not $prefix.EndsWith('/32')) {
            throw "规则「$($rule.Name)」启用了代理绕过，但目标不是单个 IPv4。"
        }
    }

    $stateIds = @{}
    foreach ($entry in $script:State) {
        if ($stateIds.ContainsKey([string]$entry.Id)) { throw "状态 Id 重复：$($entry.Id)" }
        $stateIds[[string]$entry.Id] = $true
        ConvertTo-NormalizedPrefix -Value ([string]$entry.Destination) | Out-Null
        if (-not (Test-IPv4Address -Value ([string]$entry.Gateway))) {
            throw "状态 $($entry.Id) 的网关无效。"
        }
        if ($entry.Id -eq $script:CompanyOaStateId) {
            if (-not (Test-IPv4Address -Value ([string]$entry.ProxyToken)) -or $entry.Destination -ne "$($entry.ProxyToken)/32") {
                throw '公司 OA 自动选路的管理记录无效。'
            }
            if ($destinations.ContainsKey($entry.Destination)) {
                throw '请先关闭公司 OA 自动选路，再添加该地址的通用规则。'
            }
        }
        if ($null -ne $entry.PSObject.Properties['VpnSuspendedRoute'] -and $null -ne $entry.VpnSuspendedRoute) {
            $configured = @($script:Rules | Where-Object {
                $_.Id -eq $entry.Id -and [bool]$_.Enabled -and
                (ConvertTo-NormalizedPrefix -Value $_.Destination) -eq $entry.Destination -and
                (Get-NormalizedGuid -Value $_.AdapterGuid) -eq (Get-NormalizedGuid -Value $entry.AdapterGuid)
            })
            if ($configured.Count -ne 1) { throw '请先将 目标切回外接网线，再替换或禁用该规则。' }
        }
    }
}

if (-not (Test-Path -LiteralPath $script:RulesPath)) {
    if (-not (Test-Path -LiteralPath $script:DefaultRulesPath)) {
        throw "缺少规则文件：$($script:RulesPath)。请从备份恢复，或重新解压完整免安装包。"
    }
    try { [IO.File]::Copy($script:DefaultRulesPath, $script:RulesPath, $false) } catch [IO.IOException] {
        if (-not (Test-Path -LiteralPath $script:RulesPath -PathType Leaf)) { throw }
    }
}
$script:Rules = @(Read-JsonArray -Path $script:RulesPath)
$script:State = @(Read-JsonArray -Path $script:StatePath)
Read-SiteConfiguration -Path $script:SitePath
Assert-Configuration

if (-not [string]::IsNullOrWhiteSpace($Command)) {
    switch ($Command) {
        'ListRules' {
            @($script:Rules) | ConvertTo-Json -Depth 8
            exit 0
        }
        'Discover' {
            Get-NetworkPolicyDiscovery | ConvertTo-Json -Depth 8
            exit 0
        }
        'PlanExternalNetwork' {
            Get-ExternalNetworkPlan | ConvertTo-Json -Depth 6
            exit 0
        }
        'AdaptExternalNetwork' {
            if (-not $Approved) { throw '适配外接网线需要显式传入 -Approved。' }
            $result = Adapt-ExternalNetwork
            $result | ConvertTo-Json -Depth 6
            if ($result.FailureCount -gt 0) { exit 1 }
            exit 0
        }
        'SaveRule' {
            if ([string]::IsNullOrWhiteSpace($RuleJson)) { throw 'SaveRule 需要 -RuleJson。' }
            $incoming = $RuleJson | ConvertFrom-Json
            $id = if ([string]::IsNullOrWhiteSpace([string]$incoming.Id)) { [Guid]::NewGuid().ToString('N') } else { [string]$incoming.Id }
            $rule = [pscustomobject]@{
                Id = $id
                Name = [string]$incoming.Name
                Destination = ConvertTo-NormalizedPrefix -Value ([string]$incoming.Destination)
                AdapterGuid = Get-NormalizedGuid -Value ([string]$incoming.AdapterGuid)
                AdapterDescription = [string]$incoming.AdapterDescription
                GatewayMode = if ([string]$incoming.GatewayMode -eq 'Auto') { 'Auto' } else { 'Manual' }
                Gateway = [string]$incoming.Gateway
                BypassProxy = [bool]$incoming.BypassProxy
                Enabled = if ($null -eq $incoming.Enabled) { $true } else { [bool]$incoming.Enabled }
                OwnExistingRoute = [bool]$incoming.OwnExistingRoute
                OwnExistingProxy = [bool]$incoming.OwnExistingProxy
            }
            $oldRules = @($script:Rules)
            try {
                $script:Rules = @($script:Rules | Where-Object Id -ne $id)
                $script:Rules += $rule
                Assert-Configuration
                Save-Rules
                Write-AppLog -Message "CLI 保存规则：$($rule.Name) | $($rule.Destination)"
                $rule | ConvertTo-Json -Depth 8
                exit 0
            } catch {
                $script:Rules = $oldRules
                throw
            }
        }
        'TestRule' {
            if ([string]::IsNullOrWhiteSpace($RuleId)) { throw 'TestRule 需要 -RuleId。' }
            Test-RulePolicy -Rule (Get-RuleById -Id $RuleId) | ConvertTo-Json -Depth 8
            exit 0
        }
        'ApplyRule' {
            if ([string]::IsNullOrWhiteSpace($RuleId)) { throw 'ApplyRule 需要 -RuleId。' }
            if (-not $Approved) { throw 'ApplyRule 会修改 Windows 路由/代理；需要显式传入 -Approved。' }
            $rule = Get-RuleById -Id $RuleId
            Apply-RulePolicy -Rule $rule
            Test-RulePolicy -Rule $rule | ConvertTo-Json -Depth 8
            exit 0
        }
        'RemoveRule' {
            if ([string]::IsNullOrWhiteSpace($RuleId)) { throw 'RemoveRule 需要 -RuleId。' }
            if (-not $Approved) { throw 'RemoveRule 会修改 Windows 路由/代理；需要显式传入 -Approved。' }
            $rule = Get-RuleById -Id $RuleId
            Remove-RulePolicy -Rule $rule
            [pscustomobject]@{ Removed = $true; RuleId = $RuleId } | ConvertTo-Json
            exit 0
        }
    }
}

if ($SelfTest) {
    $testAdapter = [pscustomobject]@{ Index = 711; Name = '测试网卡' }
    $testRule = [pscustomobject]@{ GatewayMode = 'Auto'; Gateway = '172.16.21.254' }
    $testDefault = @([pscustomobject]@{
        DestinationPrefix = '0.0.0.0/0'; InterfaceIndex = 711; NextHop = '172.16.23.254'; RouteMetric = 256
    })
    $testOldAddress = @([pscustomobject]@{ IPAddress = '172.16.21.171'; PrefixLength = 24 })
    if ((Get-RuleGateway -Rule $testRule -Adapter $testAdapter -Routes $testDefault -Addresses $testOldAddress) -ne '172.16.23.254') {
        throw '网关自检失败：未优先使用当前默认网关。'
    }
    if ((Get-RuleGateway -Rule $testRule -Adapter $testAdapter -Routes @() -Addresses $testOldAddress) -ne '172.16.21.254') {
        throw '网关自检失败：未使用同网段备用网关。'
    }
    $testCurrentAddress = @([pscustomobject]@{ IPAddress = '172.16.23.248'; PrefixLength = 24 })
    $testSameSubnet = [pscustomobject]@{ Name = '同网段服务器'; GatewayMode = 'Auto'; Gateway = '172.16.21.254'; Destination = '172.16.23.120/32' }
    if ((Get-RuleGateway -Rule $testSameSubnet -Adapter $testAdapter -Routes $testDefault -Addresses $testCurrentAddress) -ne '0.0.0.0') {
        throw '网关自检失败：同网段服务器未直连。'
    }
    $testRemoteSubnet = [pscustomobject]@{ Name = '所内服务器'; GatewayMode = 'Auto'; Gateway = '172.16.21.254'; Destination = '172.16.11.0/24' }
    if ((Get-RuleGateway -Rule $testRemoteSubnet -Adapter $testAdapter -Routes $testDefault -Addresses $testCurrentAddress) -ne '172.16.23.254') {
        throw '网关自检失败：换线后未使用当前网关访问远端网段。'
    }
    "SELF_TEST_OK rules=$($script:Rules.Count) state=$($script:State.Count)"
    exit 0
}

if ($DumpStatus) {
    $snapshot = Get-SystemSnapshot
    $rows = foreach ($rule in $script:Rules) {
        $status = Get-RuleStatus -Rule $rule -Snapshot $snapshot
        [pscustomobject]@{
            Id = $rule.Id
            Name = $rule.Name
            Destination = $rule.Destination
            Status = $status.Text
            Actual = $status.Actual
        }
    }
    $rows | ConvertTo-Json -Depth 5
    exit 0
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. (Join-Path $script:AppRoot 'Update.ps1')
$script:AppVersion = [version](Get-Content -LiteralPath (Join-Path $script:AppRoot 'version.txt') -Raw -Encoding UTF8).Trim()

[Windows.Forms.Application]::EnableVisualStyles()

# 浅色界面的共享色板，路由状态和操作按钮各自使用对应的语义色。
$script:Theme = @{
    Background = [Drawing.ColorTranslator]::FromHtml('#F3F6FA')
    Surface = [Drawing.Color]::White
    SurfaceAlt = [Drawing.ColorTranslator]::FromHtml('#F8FAFC')
    Text = [Drawing.ColorTranslator]::FromHtml('#172334')
    MutedText = [Drawing.ColorTranslator]::FromHtml('#4B5B70')
    Border = [Drawing.ColorTranslator]::FromHtml('#D6DFEB')
    Accent = [Drawing.ColorTranslator]::FromHtml('#174CB3')
    AccentHover = [Drawing.ColorTranslator]::FromHtml('#164297')
    AccentPressed = [Drawing.ColorTranslator]::FromHtml('#12347A')
    AccentSoft = [Drawing.ColorTranslator]::FromHtml('#EAF2FF')
    AccentBorder = [Drawing.ColorTranslator]::FromHtml('#AEC7F0')
    PositiveText = [Drawing.ColorTranslator]::FromHtml('#17613F')
    PositiveBackground = [Drawing.ColorTranslator]::FromHtml('#EAF6EF')
    WarningText = [Drawing.ColorTranslator]::FromHtml('#875000')
    WarningBackground = [Drawing.ColorTranslator]::FromHtml('#FFF4DA')
    DangerText = [Drawing.ColorTranslator]::FromHtml('#A12638')
    DangerBackground = [Drawing.ColorTranslator]::FromHtml('#FDEEF1')
    DangerBorder = [Drawing.ColorTranslator]::FromHtml('#E8B9BF')
    DisabledText = [Drawing.ColorTranslator]::FromHtml('#64748B')
}

function Set-UiStatusTheme {
    param($Control, [string]$Color)

    $text, $background = switch ($Color) {
        'Green' { $script:Theme.PositiveText; $script:Theme.PositiveBackground }
        'Orange' { $script:Theme.WarningText; $script:Theme.WarningBackground }
        'Red' { $script:Theme.DangerText; $script:Theme.DangerBackground }
        default { $script:Theme.MutedText; $script:Theme.SurfaceAlt }
    }
    $Control.ForeColor = $text
    $Control.BackColor = $background
}

function Set-UiInputTheme {
    param([Parameter(Mandatory)]$Control)

    $Control.BackColor = $script:Theme.Surface
    $Control.ForeColor = $script:Theme.Text
    if ($Control.PSObject.Properties.Name -contains 'BorderStyle') {
        try { $Control.BorderStyle = 'FixedSingle' } catch { }
    }
}

function Initialize-GridTheme {
    param([Parameter(Mandatory)][Windows.Forms.DataGridView]$Grid)

    $Grid.EnableHeadersVisualStyles = $false
    $Grid.BackgroundColor = $script:Theme.Surface
    $Grid.BorderStyle = 'None'
    $Grid.GridColor = $script:Theme.Border
    $Grid.CellBorderStyle = 'SingleHorizontal'
    $Grid.ColumnHeadersBorderStyle = 'None'
    $Grid.ColumnHeadersHeight = 38
    $Grid.ColumnHeadersDefaultCellStyle.BackColor = $script:Theme.SurfaceAlt
    $Grid.ColumnHeadersDefaultCellStyle.ForeColor = $script:Theme.MutedText
    $Grid.ColumnHeadersDefaultCellStyle.Font = [Drawing.Font]::new('Microsoft YaHei UI', 9, [Drawing.FontStyle]::Bold)
    $Grid.ColumnHeadersDefaultCellStyle.Padding = [Windows.Forms.Padding]::new(6, 0, 6, 0)
    $Grid.ColumnHeadersDefaultCellStyle.WrapMode = 'False'
    $Grid.ColumnHeadersDefaultCellStyle.SelectionBackColor = $script:Theme.SurfaceAlt
    $Grid.ColumnHeadersDefaultCellStyle.SelectionForeColor = $script:Theme.MutedText
    $Grid.DefaultCellStyle.BackColor = $script:Theme.Surface
    $Grid.DefaultCellStyle.ForeColor = $script:Theme.Text
    $Grid.DefaultCellStyle.SelectionBackColor = $script:Theme.AccentSoft
    $Grid.DefaultCellStyle.SelectionForeColor = $script:Theme.Text
    $Grid.DefaultCellStyle.Padding = [Windows.Forms.Padding]::new(6, 4, 6, 4)
    $Grid.RowTemplate.Height = 34
}

function New-UiButton {
    param(
        [Parameter(Mandatory)][string]$Text,
        [int]$Width = 100,
        [ValidateSet('Secondary', 'Primary', 'Accent', 'Danger')][string]$Variant = 'Secondary'
    )

    $button = [Windows.Forms.Button]::new()
    $button.Text = $Text
    $button.Width = $Width
    $button.Height = 34
    $button.Margin = [Windows.Forms.Padding]::new(4, 8, 4, 8)
    $button.FlatStyle = 'Flat'
    $button.FlatAppearance.BorderSize = 1
    $button.UseVisualStyleBackColor = $false
    $button.Font = [Drawing.Font]::new('Microsoft YaHei UI', 9, [Drawing.FontStyle]::Bold)

    $colors = switch ($Variant) {
        'Primary' {
            @{ Back = $script:Theme.Accent; Text = $script:Theme.Surface; Border = $script:Theme.Accent
                Hover = $script:Theme.AccentHover; Pressed = $script:Theme.AccentPressed }
        }
        'Accent' {
            @{ Back = $script:Theme.AccentSoft; Text = $script:Theme.Accent; Border = $script:Theme.AccentBorder
                Hover = $script:Theme.Background; Pressed = $script:Theme.AccentBorder }
        }
        'Danger' {
            @{ Back = $script:Theme.Surface; Text = $script:Theme.DangerText; Border = $script:Theme.DangerBorder
                Hover = $script:Theme.DangerBackground; Pressed = $script:Theme.DangerBorder }
        }
        default {
            @{ Back = $script:Theme.Surface; Text = $script:Theme.Text; Border = $script:Theme.Border
                Hover = $script:Theme.SurfaceAlt; Pressed = $script:Theme.AccentSoft }
        }
    }
    $button.BackColor = $colors.Back
    $button.ForeColor = $colors.Text
    $button.FlatAppearance.BorderColor = $colors.Border
    $button.FlatAppearance.MouseOverBackColor = $colors.Hover
    $button.FlatAppearance.MouseDownBackColor = $colors.Pressed
    $button.Tag = $colors
    $button.Add_EnabledChanged({
        param($sender, $eventArgs)
        $sender.BackColor = if ($sender.Enabled) { $sender.Tag.Back } else { $script:Theme.Background }
        $sender.ForeColor = if ($sender.Enabled) { $sender.Tag.Text } else { $script:Theme.DisabledText }
        $sender.FlatAppearance.BorderColor = if ($sender.Enabled) { $sender.Tag.Border } else { $script:Theme.Border }
    })
    $button
}

function Show-RuleEditor {
    param([object]$Rule = $null)

    $isEdit = $null -ne $Rule
    $dialog = [Windows.Forms.Form]::new()
    $dialog.Text = if ($isEdit) { '修改通信规则' } else { '新增通信规则' }
    $dialog.ClientSize = [Drawing.Size]::new(620, 430)
    $dialog.FormBorderStyle = 'FixedDialog'
    $dialog.StartPosition = 'CenterParent'
    $dialog.MaximizeBox = $false
    $dialog.MinimizeBox = $false
    $dialog.ShowInTaskbar = $false
    $dialog.Font = [Drawing.Font]::new('Microsoft YaHei UI', 9)
    $dialog.BackColor = $script:Theme.Surface
    $dialog.ForeColor = $script:Theme.Text

    $labels = @('规则名称', '目标 IPv4 / CIDR', '指定网卡', '网关模式', '手动/备用网关')
    for ($i = 0; $i -lt $labels.Count; $i++) {
        $label = [Windows.Forms.Label]::new()
        $label.Text = $labels[$i]
        $label.AutoSize = $true
        $label.ForeColor = $script:Theme.Text
        $label.Font = [Drawing.Font]::new('Microsoft YaHei UI', 9, [Drawing.FontStyle]::Bold)
        $label.Location = [Drawing.Point]::new(28, 32 + ($i * 58))
        $dialog.Controls.Add($label)
    }

    $nameBox = [Windows.Forms.TextBox]::new()
    $nameBox.AccessibleName = '规则名称'
    $nameBox.Location = [Drawing.Point]::new(170, 28)
    $nameBox.Size = [Drawing.Size]::new(410, 26)
    Set-UiInputTheme -Control $nameBox
    $dialog.Controls.Add($nameBox)

    $destinationBox = [Windows.Forms.TextBox]::new()
    $destinationBox.AccessibleName = '目标 IPv4 或 CIDR'
    $destinationBox.Location = [Drawing.Point]::new(170, 86)
    $destinationBox.Size = [Drawing.Size]::new(410, 26)
    Set-UiInputTheme -Control $destinationBox
    $dialog.Controls.Add($destinationBox)

    $adapterBox = [Windows.Forms.ComboBox]::new()
    $adapterBox.AccessibleName = '指定网卡'
    $adapterBox.Location = [Drawing.Point]::new(170, 144)
    $adapterBox.Size = [Drawing.Size]::new(410, 28)
    $adapterBox.DropDownStyle = 'DropDownList'
    $adapterBox.DisplayMember = 'Display'
    Set-UiInputTheme -Control $adapterBox
    $adapters = Get-Adapters
    foreach ($adapter in $adapters) { [void]$adapterBox.Items.Add($adapter) }
    $dialog.Controls.Add($adapterBox)

    $gatewayModeBox = [Windows.Forms.ComboBox]::new()
    $gatewayModeBox.AccessibleName = '网关模式'
    $gatewayModeBox.Location = [Drawing.Point]::new(170, 202)
    $gatewayModeBox.Size = [Drawing.Size]::new(410, 28)
    $gatewayModeBox.DropDownStyle = 'DropDownList'
    Set-UiInputTheme -Control $gatewayModeBox
    [void]$gatewayModeBox.Items.Add('自动使用该网卡当前默认网关')
    [void]$gatewayModeBox.Items.Add('手动指定网关')
    $dialog.Controls.Add($gatewayModeBox)

    $gatewayBox = [Windows.Forms.TextBox]::new()
    $gatewayBox.AccessibleName = '手动或备用网关'
    $gatewayBox.Location = [Drawing.Point]::new(170, 260)
    $gatewayBox.Size = [Drawing.Size]::new(410, 26)
    Set-UiInputTheme -Control $gatewayBox
    $dialog.Controls.Add($gatewayBox)

    $bypassCheck = [Windows.Forms.CheckBox]::new()
    $bypassCheck.Text = '同时绕过 Windows 系统代理（仅单个 IPv4）'
    $bypassCheck.AutoSize = $true
    $bypassCheck.ForeColor = $script:Theme.MutedText
    $bypassCheck.Location = [Drawing.Point]::new(170, 312)
    $dialog.Controls.Add($bypassCheck)

    $enabledCheck = [Windows.Forms.CheckBox]::new()
    $enabledCheck.Text = '启用此规则'
    $enabledCheck.AutoSize = $true
    $enabledCheck.ForeColor = $script:Theme.MutedText
    $enabledCheck.Location = [Drawing.Point]::new(170, 344)
    $enabledCheck.Checked = $true
    $dialog.Controls.Add($enabledCheck)

    $saveButton = New-UiButton -Text '保存' -Width 92 -Variant 'Primary'
    $saveButton.Location = [Drawing.Point]::new(386, 382)
    $dialog.Controls.Add($saveButton)

    $cancelButton = New-UiButton -Text '取消' -Width 92
    $cancelButton.Location = [Drawing.Point]::new(488, 382)
    $cancelButton.DialogResult = 'Cancel'
    $dialog.CancelButton = $cancelButton
    $dialog.Controls.Add($cancelButton)

    $gatewayBox.Enabled = $true

    if ($isEdit) {
        $nameBox.Text = [string]$Rule.Name
        $destinationBox.Text = [string]$Rule.Destination
        $ruleGuid = Get-NormalizedGuid -Value ([string]$Rule.AdapterGuid)
        for ($i = 0; $i -lt $adapterBox.Items.Count; $i++) {
            if ($adapterBox.Items[$i].Guid -eq $ruleGuid) { $adapterBox.SelectedIndex = $i; break }
        }
        $gatewayModeBox.SelectedIndex = if ([string]$Rule.GatewayMode -eq 'Manual') { 1 } else { 0 }
        $gatewayBox.Text = [string]$Rule.Gateway
        $bypassCheck.Checked = [bool]$Rule.BypassProxy
        $enabledCheck.Checked = [bool]$Rule.Enabled
    } else {
        $realtekIndex = -1
        for ($i = 0; $i -lt $adapterBox.Items.Count; $i++) {
            if ($adapterBox.Items[$i].Description -eq 'Realtek PCIe GbE Family Controller') {
                $realtekIndex = $i
                break
            }
        }
        if ($realtekIndex -ge 0) { $adapterBox.SelectedIndex = $realtekIndex }
        elseif ($adapterBox.Items.Count -gt 0) { $adapterBox.SelectedIndex = 0 }
        $gatewayModeBox.SelectedIndex = 0
    }

    $saveButton.Add_Click({
        try {
            if ([string]::IsNullOrWhiteSpace($nameBox.Text)) { throw '请输入规则名称。' }
            $prefix = ConvertTo-NormalizedPrefix -Value $destinationBox.Text
            if ($null -eq $adapterBox.SelectedItem) { throw '请选择网卡。' }
            $adapter = $adapterBox.SelectedItem
            $mode = if ($gatewayModeBox.SelectedIndex -eq 1) { 'Manual' } else { 'Auto' }
            $gateway = $gatewayBox.Text.Trim()
            if ($mode -eq 'Manual' -and -not (Test-IPv4Address -Value $gateway)) {
                throw '请输入有效的手动 IPv4 网关。'
            }
            if ($mode -eq 'Auto' -and -not [string]::IsNullOrWhiteSpace($gateway) -and
                -not (Test-IPv4Address -Value $gateway)) {
                throw '请输入有效的备用 IPv4 网关，或留空。'
            }
            if ($bypassCheck.Checked -and -not $prefix.EndsWith('/32')) {
                throw '系统代理绕过仅支持单个 IPv4（/32）。'
            }
            $sameManagedIdentity = $isEdit -and
                (ConvertTo-NormalizedPrefix -Value ([string]$Rule.Destination)) -eq $prefix -and
                (Get-NormalizedGuid -Value ([string]$Rule.AdapterGuid)) -eq $adapter.Guid -and
                [string]$Rule.GatewayMode -eq $mode -and [string]$Rule.Gateway -eq $gateway
            $dialog.Tag = [pscustomobject]@{
                Id = if ($isEdit) { [string]$Rule.Id } else { [Guid]::NewGuid().ToString('N') }
                Name = $nameBox.Text.Trim()
                Destination = $prefix
                AdapterGuid = [string]$adapter.Guid
                AdapterDescription = [string]$adapter.Description
                GatewayMode = $mode
                Gateway = $gateway
                BypassProxy = [bool]$bypassCheck.Checked
                Enabled = [bool]$enabledCheck.Checked
                OwnExistingRoute = if ($sameManagedIdentity) { [bool]$Rule.OwnExistingRoute } else { $false }
                OwnExistingProxy = if ($sameManagedIdentity) { [bool]$Rule.OwnExistingProxy } else { $false }
            }
            $dialog.DialogResult = 'OK'
            $dialog.Close()
        } catch {
            [Windows.Forms.MessageBox]::Show($_.Exception.Message, '无法保存', 'OK', 'Warning') | Out-Null
        }
    })


    if ($dialog.ShowDialog() -eq 'OK') { return $dialog.Tag }
    $null
}

function Show-DiscoveryDialog {
    $discovery = Get-NetworkPolicyDiscovery
    $dialog = [Windows.Forms.Form]::new()
    $dialog.Text = '自动识别当前网络策略'
    $dialog.ClientSize = [Drawing.Size]::new(1120, 700)
    $dialog.MinimumSize = [Drawing.Size]::new(940, 600)
    $dialog.StartPosition = 'CenterParent'
    $dialog.Font = [Drawing.Font]::new('Microsoft YaHei UI', 9)
    $dialog.BackColor = $script:Theme.Background
    $dialog.ForeColor = $script:Theme.Text

    $discoveryLayout = [Windows.Forms.TableLayoutPanel]::new()
    $discoveryLayout.Dock = 'Fill'
    $discoveryLayout.ColumnCount = 1
    $discoveryLayout.RowCount = 3
    [void]$discoveryLayout.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Percent', 100))
    [void]$discoveryLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', 94))
    [void]$discoveryLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', 100))
    [void]$discoveryLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', 58))
    $dialog.Controls.Add($discoveryLayout)

    $hero = [Windows.Forms.Panel]::new()
    $hero.Dock = 'Fill'
    $hero.Margin = [Windows.Forms.Padding]::new(0)
    $hero.BackColor = $script:Theme.Background
    $discoveryLayout.Controls.Add($hero, 0, 0)

    $heroTitle = [Windows.Forms.Label]::new()
    $heroTitle.Text = '当前网络策略识别'
    $heroTitle.Font = [Drawing.Font]::new('Microsoft YaHei UI', 15, [Drawing.FontStyle]::Bold)
    $heroTitle.ForeColor = $script:Theme.Text
    $heroTitle.AutoSize = $true
    $heroTitle.Location = [Drawing.Point]::new(20, 12)
    $hero.Controls.Add($heroTitle)

    $heroText = [Windows.Forms.Label]::new()
    $heroText.Text = "网卡 $($discovery.Adapters.Count)  ·  默认路由 $($discovery.DefaultRoutes.Count)  ·  特定路由 $($discovery.SpecificRoutes.Count)  ·  未管理 $($discovery.UnmanagedSpecificRouteCount)" +
        [Environment]::NewLine + '选择需要导入的项目。接管已有路由时需要确认。'
    $heroText.ForeColor = $script:Theme.MutedText
    $heroText.Location = [Drawing.Point]::new(20, 47)
    $heroText.Size = [Drawing.Size]::new(1060, 42)
    $heroText.Anchor = 'Top,Left,Right'
    $hero.Controls.Add($heroText)

    $buttons = [Windows.Forms.FlowLayoutPanel]::new()
    $buttons.Dock = 'Fill'
    $buttons.Margin = [Windows.Forms.Padding]::new(0)
    $buttons.Padding = [Windows.Forms.Padding]::new(8, 4, 12, 4)
    $buttons.FlowDirection = 'RightToLeft'
    $buttons.BackColor = $script:Theme.Background
    $discoveryLayout.Controls.Add($buttons, 0, 2)

    $tabs = [Windows.Forms.TabControl]::new()
    $tabs.Dock = 'Fill'
    $tabs.DrawMode = 'OwnerDrawFixed'
    $tabs.SizeMode = 'Fixed'
    $tabs.ItemSize = [Drawing.Size]::new(150, 34)
    $tabs.Padding = [Drawing.Point]::new(16, 5)
    $tabs.Margin = [Windows.Forms.Padding]::new(16, 0, 16, 0)
    $discoveryLayout.Controls.Add($tabs, 0, 1)

    $tabs.Add_DrawItem({
        param($sender, $eventArgs)
        $tab = $sender.TabPages[$eventArgs.Index]
        $selected = $eventArgs.Index -eq $sender.SelectedIndex
        $back = if ($selected) { $script:Theme.AccentSoft } else { $script:Theme.SurfaceAlt }
        $fore = if ($selected) { $script:Theme.Accent } else { $script:Theme.Text }
        $brush = [Drawing.SolidBrush]::new($back)
        try { $eventArgs.Graphics.FillRectangle($brush, $eventArgs.Bounds) } finally { $brush.Dispose() }
        $flags = [Windows.Forms.TextFormatFlags]'HorizontalCenter,VerticalCenter,SingleLine'
        [Windows.Forms.TextRenderer]::DrawText($eventArgs.Graphics, $tab.Text, $eventArgs.Font, $eventArgs.Bounds, $fore, $flags)
        if ($eventArgs.State -band [Windows.Forms.DrawItemState]::Focus) { $eventArgs.DrawFocusRectangle() }
    })

    $routeTab = [Windows.Forms.TabPage]::new()
    $routeTab.Text = "特定路由  $($discovery.SpecificRoutes.Count)"
    $routeTab.BackColor = $script:Theme.Background
    $tabs.TabPages.Add($routeTab)

    $adapterTab = [Windows.Forms.TabPage]::new()
    $adapterTab.Text = "网卡概览  $($discovery.Adapters.Count)"
    $adapterTab.BackColor = $script:Theme.Background
    $tabs.TabPages.Add($adapterTab)

    $proxyTab = [Windows.Forms.TabPage]::new()
    $proxyTab.Text = "代理绕过  $($discovery.ProxyBypass.Count)"
    $proxyTab.BackColor = $script:Theme.Background
    $tabs.TabPages.Add($proxyTab)

    $grid = [Windows.Forms.DataGridView]::new()
    $grid.Dock = 'Fill'
    $grid.ReadOnly = $true
    $grid.AllowUserToAddRows = $false
    $grid.AllowUserToDeleteRows = $false
    $grid.AllowUserToResizeRows = $false
    $grid.RowHeadersVisible = $false
    $grid.SelectionMode = 'FullRowSelect'
    $grid.MultiSelect = $true
    $grid.AutoGenerateColumns = $false
    Initialize-GridTheme -Grid $grid
    $routeTab.Controls.Add($grid)

    foreach ($spec in @(
        @('Managed','管理状态',95),
        @('Destination','目标 IPv4 / CIDR',175),
        @('Adapter','实际网卡',210),
        @('Gateway','下一跳',150),
        @('Metric','Metric',72),
        @('RuleName','匹配规则',260)
    )) {
        $column = [Windows.Forms.DataGridViewTextBoxColumn]::new()
        $column.Name = $spec[0]
        $column.HeaderText = $spec[1]
        $column.Width = [int]$spec[2]
        if ($spec[0] -eq 'RuleName') { $column.AutoSizeMode = 'Fill' }
        [void]$grid.Columns.Add($column)
    }

    foreach ($route in @($discovery.SpecificRoutes | Sort-Object @{ Expression = { if ($_.Managed) { 1 } else { 0 } } }, Destination)) {
        $stateText = if ($route.Managed) {
            if ($route.Owned) { '已接管' } else { '已匹配' }
        } else { '未管理' }
        $index = $grid.Rows.Add(
            $stateText,
            [string]$route.Destination,
            [string]$route.InterfaceAlias,
            [string]$route.Gateway,
            [string]$route.Metric,
            [string]$route.RuleName
        )
        $row = $grid.Rows[$index]
        $row.Tag = $route
        $color = if ($route.Owned) { 'Green' } elseif (-not $route.Managed) { 'Orange' } else { 'Gray' }
        Set-UiStatusTheme -Control $row.Cells['Managed'].Style -Color $color
    }

    $adapterGrid = [Windows.Forms.DataGridView]::new()
    $adapterGrid.Dock = 'Fill'
    $adapterGrid.ReadOnly = $true
    $adapterGrid.AllowUserToAddRows = $false
    $adapterGrid.AllowUserToDeleteRows = $false
    $adapterGrid.AllowUserToResizeRows = $false
    $adapterGrid.RowHeadersVisible = $false
    $adapterGrid.SelectionMode = 'FullRowSelect'
    $adapterGrid.MultiSelect = $false
    $adapterGrid.AutoGenerateColumns = $false
    Initialize-GridTheme -Grid $adapterGrid
    $adapterTab.Controls.Add($adapterGrid)

    foreach ($spec in @(
        @('Status','状态',82),
        @('Name','网卡名称',150),
        @('Description','硬件 / 驱动描述',300),
        @('IPv4','IPv4',210),
        @('Gateway','默认网关',150),
        @('Guid','硬件 GUID',260)
    )) {
        $column = [Windows.Forms.DataGridViewTextBoxColumn]::new()
        $column.Name = $spec[0]
        $column.HeaderText = $spec[1]
        $column.Width = [int]$spec[2]
        if ($spec[0] -eq 'Guid') { $column.AutoSizeMode = 'Fill' }
        [void]$adapterGrid.Columns.Add($column)
    }

    foreach ($adapter in $discovery.Adapters) {
        $defaultForAdapter = @($discovery.DefaultRoutes | Where-Object InterfaceIndex -eq ([int]$adapter.Index))
        $gatewayText = if ($defaultForAdapter.Count -gt 0) {
            ($defaultForAdapter | ForEach-Object Gateway) -join ' / '
        } else { '—' }
        $rowIndex = $adapterGrid.Rows.Add(
            [string]$adapter.Status,
            [string]$adapter.Name,
            [string]$adapter.Description,
            (@($adapter.IPv4) -join ' / '),
            $gatewayText,
            [string]$adapter.Guid
        )
        if ([string]$adapter.Status -eq 'Up') {
            Set-UiStatusTheme -Control $adapterGrid.Rows[$rowIndex].Cells['Status'].Style -Color 'Green'
        }
    }

    $proxyGrid = [Windows.Forms.DataGridView]::new()
    $proxyGrid.Dock = 'Fill'
    $proxyGrid.ReadOnly = $true
    $proxyGrid.AllowUserToAddRows = $false
    $proxyGrid.AllowUserToDeleteRows = $false
    $proxyGrid.AllowUserToResizeRows = $false
    $proxyGrid.RowHeadersVisible = $false
    $proxyGrid.SelectionMode = 'FullRowSelect'
    $proxyGrid.MultiSelect = $false
    $proxyGrid.AutoGenerateColumns = $false
    Initialize-GridTheme -Grid $proxyGrid
    $proxyTab.Controls.Add($proxyGrid)

    foreach ($spec in @(
        @('Token','代理绕过项',360),
        @('Type','可作为 IPv4 规则',150),
        @('Managed','管理状态',130),
        @('RuleId','匹配规则 ID',320)
    )) {
        $column = [Windows.Forms.DataGridViewTextBoxColumn]::new()
        $column.Name = $spec[0]
        $column.HeaderText = $spec[1]
        $column.Width = [int]$spec[2]
        if ($spec[0] -eq 'RuleId') { $column.AutoSizeMode = 'Fill' }
        [void]$proxyGrid.Columns.Add($column)
    }

    foreach ($proxy in $discovery.ProxyBypass) {
        $rowIndex = $proxyGrid.Rows.Add(
            [string]$proxy.Token,
            $(if ($proxy.Actionable) { '是' } else { '否' }),
            $(if ($proxy.Managed) { '已匹配' } else { '未管理' }),
            [string]$proxy.RuleId
        )
        if ($proxy.Actionable -and -not $proxy.Managed) {
            Set-UiStatusTheme -Control $proxyGrid.Rows[$rowIndex].Cells['Managed'].Style -Color 'Orange'
        }
    }

    $closeButton = New-UiButton -Text '关闭' -Width 88
    $closeButton.DialogResult = 'Cancel'
    $dialog.CancelButton = $closeButton
    $exportButton = New-UiButton -Text '导出诊断快照' -Width 118
    $importButton = New-UiButton -Text '导入所选' -Width 100 -Variant 'Accent'
    $adoptButton = New-UiButton -Text '导入并接管' -Width 112 -Variant 'Primary'
    $buttons.Controls.Add($closeButton)
    $buttons.Controls.Add($exportButton)
    $buttons.Controls.Add($adoptButton)
    $buttons.Controls.Add($importButton)

    $closeButton.Add_Click({ $dialog.Close() })

    $exportButton.Add_Click({
        try {
            $save = [Windows.Forms.SaveFileDialog]::new()
            $save.Title = '导出当前网络诊断快照'
            $save.Filter = 'JSON 文件 (*.json)|*.json'
            $save.FileName = 'network-policy-snapshot-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json'
            if ($save.ShowDialog($dialog) -eq 'OK') {
                $discovery | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $save.FileName -Encoding UTF8
                Write-AppLog -Message "已导出网络诊断快照：$($save.FileName)"
            }
        } catch {
            [Windows.Forms.MessageBox]::Show($_.Exception.Message, '导出失败', 'OK', 'Error') | Out-Null
        }
    })

    $importRoutes = {
        param([bool]$TakeOwnership)

        $selectedRoutes = @(
            $grid.SelectedRows |
                ForEach-Object { $_.Tag } |
                Where-Object { $null -ne $_ -and -not $_.Managed }
        )
        if ($selectedRoutes.Count -eq 0) {
            [Windows.Forms.MessageBox]::Show(
                '请在“特定路由”页选择至少一条“未管理”的路由。可按 Ctrl / Shift 多选。',
                '提示', 'OK', 'Information') | Out-Null
            return
        }

        $oldRules = @($script:Rules)
        $added = [Collections.Generic.List[string]]::new()
        $skipped = [Collections.Generic.List[string]]::new()
        try {
            $adapters = Get-Adapters
            $proxyTokens = @(Get-ProxyTokens)

            foreach ($route in $selectedRoutes) {
                $prefix = ConvertTo-NormalizedPrefix -Value ([string]$route.Destination)
                $alreadyDefined = @($script:Rules | Where-Object {
                    (ConvertTo-NormalizedPrefix -Value ([string]$_.Destination)) -eq $prefix
                }).Count -gt 0
                if ($alreadyDefined) {
                    $skipped.Add("$prefix：已有规则定义")
                    continue
                }

                $adapter = @($adapters | Where-Object Index -eq ([int]$route.InterfaceIndex) | Select-Object -First 1)
                if ($adapter.Count -eq 0) {
                    $skipped.Add("$prefix：无法识别对应网卡")
                    continue
                }

                $proxyToken = $prefix.Split('/')[0]
                $bypass = $prefix.EndsWith('/32') -and $proxyToken -in $proxyTokens
                $newRule = [pscustomobject]@{
                    Id = [Guid]::NewGuid().ToString('N')
                    Name = "识别导入 - $prefix"
                    Destination = $prefix
                    AdapterGuid = [string]$adapter[0].Guid
                    AdapterDescription = [string]$adapter[0].Description
                    GatewayMode = 'Manual'
                    Gateway = [string]$route.Gateway
                    BypassProxy = [bool]$bypass
                    Enabled = $true
                    OwnExistingRoute = [bool]$TakeOwnership
                    OwnExistingProxy = [bool]($TakeOwnership -and $bypass)
                }
                $script:Rules += $newRule
                $added.Add($prefix)
            }

            if ($added.Count -eq 0) {
                $script:Rules = $oldRules
                [Windows.Forms.MessageBox]::Show(
                    "没有可导入的规则。" + [Environment]::NewLine + ($skipped -join [Environment]::NewLine),
                    '未导入', 'OK', 'Information') | Out-Null
                return
            }

            Assert-Configuration
            Save-Rules
            Write-AppLog -Message "从当前系统批量导入 $($added.Count) 条规则；接管=$TakeOwnership"

            $message = "已导入 $($added.Count) 条规则。"
            if ($TakeOwnership) {
                $message += [Environment]::NewLine + '这些已有路由现在由本程序接管，后续撤销时可以删除。'
            } else {
                $message += [Environment]::NewLine + '仅保存规则定义，不取得已有路由所有权。'
            }
            if ($skipped.Count -gt 0) {
                $message += [Environment]::NewLine + [Environment]::NewLine +
                    "跳过 $($skipped.Count) 条：" + [Environment]::NewLine + ($skipped -join [Environment]::NewLine)
            }
            [Windows.Forms.MessageBox]::Show($message, '导入完成', 'OK', 'Information') | Out-Null
            $dialog.Close()
            Refresh-Grid
        } catch {
            $script:Rules = $oldRules
            [Windows.Forms.MessageBox]::Show($_.Exception.Message, '导入失败', 'OK', 'Error') | Out-Null
        }
    }

    $importButton.Add_Click({ & $importRoutes $false })
    $adoptButton.Add_Click({
        $count = @($grid.SelectedRows | ForEach-Object { $_.Tag } | Where-Object { $null -ne $_ -and -not $_.Managed }).Count
        if ($count -eq 0) {
            [Windows.Forms.MessageBox]::Show('请先选择未管理路由。', '提示', 'OK', 'Information') | Out-Null
            return
        }
        $answer = [Windows.Forms.MessageBox]::Show(
            "将接管所选 $count 条已有路由。以后撤销对应规则时，本程序可以删除这些路由。确定继续吗？",
            '确认接管现有策略', 'YesNo', 'Warning')
        if ($answer -eq 'Yes') { & $importRoutes $true }
    })

    [void]$dialog.ShowDialog($form)
}

$form = [Windows.Forms.Form]::new()
$form.Text = "本地网络策略管理器 v$script:AppVersion"
$launcherPath = Join-Path (Split-Path -Parent $script:AppRoot) '本地网络策略管理器.exe'
if (Test-Path -LiteralPath $launcherPath -PathType Leaf) {
    $form.Icon = [Drawing.Icon]::ExtractAssociatedIcon($launcherPath)
}
$form.StartPosition = 'CenterScreen'
$form.Size = [Drawing.Size]::new(1380, 860)
$form.MinimumSize = [Drawing.Size]::new(1120, 700)
$form.Font = [Drawing.Font]::new('Microsoft YaHei UI', 9)
$form.AutoScaleMode = 'Dpi'
$form.BackColor = $script:Theme.Background
$form.ForeColor = $script:Theme.Text
$form.KeyPreview = $true

$header = [Windows.Forms.Panel]::new()
$header.Dock = 'Fill'
$header.BackColor = $script:Theme.Background
$header.Margin = [Windows.Forms.Padding]::new(0)

$titleLabel = [Windows.Forms.Label]::new()
$titleLabel.Text = '本地网络策略管理器'
$titleLabel.Font = [Drawing.Font]::new('Microsoft YaHei UI', 21, [Drawing.FontStyle]::Bold)
$titleLabel.ForeColor = $script:Theme.Text
$titleLabel.AutoSize = $true
$titleLabel.Location = [Drawing.Point]::new(0, 16)
$header.Controls.Add($titleLabel)

$descriptionLabel = [Windows.Forms.Label]::new()
$descriptionLabel.Text = '换网线或本机 IP 变化后，可重新适配外接网络。'
$descriptionLabel.ForeColor = $script:Theme.MutedText
$descriptionLabel.AutoSize = $true
$descriptionLabel.Location = [Drawing.Point]::new(2, 54)
$header.Controls.Add($descriptionLabel)

$summaryLabel = [Windows.Forms.Label]::new()
$summaryLabel.Anchor = 'Top,Right'
$summaryLabel.TextAlign = 'MiddleRight'
$summaryLabel.ForeColor = $script:Theme.MutedText
$summaryLabel.AutoEllipsis = $true
$summaryLabel.Size = [Drawing.Size]::new(472, 34)
$header.Controls.Add($summaryLabel)

$adaptNetworkButton = New-UiButton -Text '适配当前外接网线' -Width 188 -Variant 'Primary'
$companyVpnButton = New-UiButton -Text '目标使用公司 VPN' -Width 146 -Variant 'Accent'
$companyVpnButton.Name = 'companyVpnButton'
$header.Controls.Add($companyVpnButton)
$header.Controls.Add($adaptNetworkButton)
$header.Add_Resize({
    $adaptNetworkButton.Location = [Drawing.Point]::new(($header.ClientSize.Width - $adaptNetworkButton.Width), 16)
    $companyVpnButton.Location = [Drawing.Point]::new(($adaptNetworkButton.Left - $companyVpnButton.Width - 8), 16)
    $summaryLabel.Location = [Drawing.Point]::new(($header.ClientSize.Width - $summaryLabel.Width), 53)
})

function New-MetricCard {
    param(
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][string]$Value,
        [int]$Width = 305
    )
    $panel = [Windows.Forms.Panel]::new()
    $panel.Width = $Width
    $panel.Height = 68
    $panel.Margin = [Windows.Forms.Padding]::new(7, 7, 7, 5)
    $panel.BackColor = $script:Theme.Surface

    $titleLabel = [Windows.Forms.Label]::new()
    $titleLabel.Text = $Title
    $titleLabel.ForeColor = $script:Theme.MutedText
    $titleLabel.Font = [Drawing.Font]::new('Microsoft YaHei UI', 9)
    $titleLabel.AutoSize = $true
    $titleLabel.Location = [Drawing.Point]::new(14, 10)
    $panel.Controls.Add($titleLabel)

    $valueLabel = [Windows.Forms.Label]::new()
    $valueLabel.Text = $Value
    $valueLabel.ForeColor = $script:Theme.Text
    $valueLabel.Font = [Drawing.Font]::new('Microsoft YaHei UI', 12, [Drawing.FontStyle]::Bold)
    $valueLabel.AutoEllipsis = $true
    $valueLabel.Location = [Drawing.Point]::new(13, 31)
    $valueLabel.Size = [Drawing.Size]::new($Width - 26, 25)
    $panel.Controls.Add($valueLabel)

    [pscustomobject]@{ Panel = $panel; Value = $valueLabel; Title = $titleLabel }
}

$metrics = [Windows.Forms.TableLayoutPanel]::new()
$metrics.Dock = 'Fill'
$metrics.ColumnCount = 4
$metrics.RowCount = 1
$metrics.Padding = [Windows.Forms.Padding]::new(1)
$metrics.Margin = [Windows.Forms.Padding]::new(0, 0, 0, 12)
$metrics.BackColor = $script:Theme.Border
1..4 | ForEach-Object {
    [void]$metrics.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Percent', 25))
}
[void]$metrics.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', 100))

$ruleMetric = New-MetricCard -Title '规则状态' -Value '正在读取…'
$adapterMetric = New-MetricCard -Title '已连接实体网卡' -Value '正在识别…'
$routeMetric = New-MetricCard -Title '当前默认出口' -Value '正在识别…'
$pendingMetric = New-MetricCard -Title '待处理现有策略' -Value '正在识别…'
$metricCards = @($ruleMetric, $adapterMetric, $routeMetric, $pendingMetric)
for ($i = 0; $i -lt $metricCards.Count; $i++) {
    $metricCards[$i].Panel.Dock = 'Fill'
    $metricCards[$i].Panel.Margin = [Windows.Forms.Padding]::new([int]($i -ne 0), 0, 0, 0)
    $metricCards[$i].Value.Anchor = 'Top,Left,Right'
    $metricCards[$i].Value.Width = 260
    [void]$metrics.Controls.Add($metricCards[$i].Panel, $i, 0)
}

$toolbar = [Windows.Forms.FlowLayoutPanel]::new()
$toolbar.Dock = 'Fill'
$toolbar.Padding = [Windows.Forms.Padding]::new(8, 0, 8, 0)
$toolbar.Margin = [Windows.Forms.Padding]::new(0)
$toolbar.WrapContents = $false
$toolbar.BackColor = $script:Theme.Surface

$discoverButton = New-UiButton -Text '识别当前策略' -Width 118 -Variant 'Accent'
$addButton = New-UiButton -Text '新增规则' -Width 92
$applyAllButton = New-UiButton -Text '应用全部' -Width 92
$refreshButton = New-UiButton -Text '刷新' -Width 78
$backupButton = New-UiButton -Text '备份规则' -Width 92
$restoreButton = New-UiButton -Text '导入备份' -Width 92

@($discoverButton, $addButton, $applyAllButton, $refreshButton, $backupButton, $restoreButton) |
    ForEach-Object { [void]$toolbar.Controls.Add($_) }

$searchLabel = [Windows.Forms.Label]::new()
$searchLabel.Text = '搜索'
$searchLabel.AutoSize = $true
$searchLabel.ForeColor = $script:Theme.MutedText
$searchLabel.Margin = [Windows.Forms.Padding]::new(16, 14, 4, 0)
$toolbar.Controls.Add($searchLabel)

$searchBox = [Windows.Forms.TextBox]::new()
$searchBox.AccessibleName = '搜索规则'
$searchBox.Width = 174
$searchBox.Height = 26
$searchBox.Margin = [Windows.Forms.Padding]::new(4, 10, 4, 0)
Set-UiInputTheme -Control $searchBox
$toolbar.Controls.Add($searchBox)

$filterBox = [Windows.Forms.ComboBox]::new()
$filterBox.AccessibleName = '筛选规则状态'
$filterBox.Width = 135
$filterBox.DropDownStyle = 'DropDownList'
$filterBox.Margin = [Windows.Forms.Padding]::new(8, 10, 4, 0)
Set-UiInputTheme -Control $filterBox
@('全部状态', '已应用', '未应用', '异常 / 冲突', '已禁用') | ForEach-Object {
    [void]$filterBox.Items.Add($_)
}
$filterBox.SelectedIndex = 0
$toolbar.Controls.Add($filterBox)

$grid = [Windows.Forms.DataGridView]::new()
$grid.AccessibleName = '网络策略规则列表'
$grid.Dock = 'Fill'
$grid.ReadOnly = $true
$grid.AllowUserToAddRows = $false
$grid.AllowUserToDeleteRows = $false
$grid.AllowUserToResizeRows = $false
$grid.MultiSelect = $false
$grid.SelectionMode = 'FullRowSelect'
$grid.RowHeadersVisible = $false
$grid.AutoGenerateColumns = $false
$grid.DefaultCellStyle.WrapMode = 'False'
Initialize-GridTheme -Grid $grid

function Add-GridColumn {
    param([string]$Name, [string]$Header, [int]$Width, [int]$MinimumWidth = 0)
    $column = [Windows.Forms.DataGridViewTextBoxColumn]::new()
    $column.Name = $Name
    $column.HeaderText = $Header
    $column.Width = $Width
    if ($MinimumWidth -gt 0) {
        $column.MinimumWidth = $MinimumWidth
        $column.AutoSizeMode = 'Fill'
        $column.FillWeight = $Width
    } else {
        $column.AutoSizeMode = 'None'
    }
    [void]$grid.Columns.Add($column)
}

Add-GridColumn -Name 'Enabled' -Header '启用' -Width 48
Add-GridColumn -Name 'Name' -Header '规则' -Width 212 -MinimumWidth 100
Add-GridColumn -Name 'Destination' -Header '目标地址' -Width 128
Add-GridColumn -Name 'Adapter' -Header '指定网卡' -Width 133 -MinimumWidth 84
Add-GridColumn -Name 'Gateway' -Header '网关' -Width 115 -MinimumWidth 69
Add-GridColumn -Name 'Proxy' -Header '代理' -Width 48
Add-GridColumn -Name 'Status' -Header '当前状态' -Width 170 -MinimumWidth 118
Add-GridColumn -Name 'Actual' -Header '实际路由' -Width 140 -MinimumWidth 78

$grid.Add_Resize({
    param($sender, $eventArgs)
    $actualColumn = $sender.Columns['Actual']
    if ($sender.ClientSize.Width -lt 800) {
        $actualColumn.AutoSizeMode = 'None'
        $actualColumn.Width = $actualColumn.MinimumWidth
    } else {
        $actualColumn.AutoSizeMode = 'Fill'
    }
})

$detailPanel = [Windows.Forms.TableLayoutPanel]::new()
$detailPanel.Dock = 'Fill'
$detailPanel.BackColor = $script:Theme.Surface
$detailPanel.ColumnCount = 1
$detailPanel.RowCount = 3
[void]$detailPanel.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Percent', 100))
[void]$detailPanel.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', 88))
[void]$detailPanel.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', 100))
[void]$detailPanel.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', 138))

$detailHeader = [Windows.Forms.Panel]::new()
$detailHeader.Dock = 'Fill'
$detailHeader.Margin = [Windows.Forms.Padding]::new(0)
$detailHeader.BackColor = $script:Theme.Surface
$detailPanel.Controls.Add($detailHeader, 0, 0)

$detailNameLabel = [Windows.Forms.Label]::new()
$detailNameLabel.Text = '选择一条规则'
$detailNameLabel.Font = [Drawing.Font]::new('Microsoft YaHei UI', 14, [Drawing.FontStyle]::Bold)
$detailNameLabel.ForeColor = $script:Theme.Text
$detailNameLabel.AutoEllipsis = $true
$detailNameLabel.Location = [Drawing.Point]::new(15, 14)
$detailNameLabel.Anchor = 'Top,Left,Right'
$detailNameLabel.Size = [Drawing.Size]::new(315, 30)
$detailHeader.Controls.Add($detailNameLabel)

$detailStateLabel = [Windows.Forms.Label]::new()
$detailStateLabel.Text = '—'
$detailStateLabel.TextAlign = 'MiddleLeft'
$detailStateLabel.AutoEllipsis = $true
$detailStateLabel.Padding = [Windows.Forms.Padding]::new(8, 0, 8, 0)
$detailStateLabel.Location = [Drawing.Point]::new(16, 52)
$detailStateLabel.Size = [Drawing.Size]::new(280, 26)
Set-UiStatusTheme -Control $detailStateLabel -Color 'Gray'
$detailHeader.Controls.Add($detailStateLabel)

$detailActions = [Windows.Forms.TableLayoutPanel]::new()
$detailActions.Dock = 'Fill'
$detailActions.Margin = [Windows.Forms.Padding]::new(0)
$detailActions.Padding = [Windows.Forms.Padding]::new(12, 4, 12, 8)
$detailActions.ColumnCount = 2
$detailActions.RowCount = 3
1..2 | ForEach-Object { [void]$detailActions.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Percent', 50)) }
1..3 | ForEach-Object { [void]$detailActions.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', (100 / 3))) }
$detailPanel.Controls.Add($detailActions, 0, 2)

$applyButton = New-UiButton -Text '应用' -Width 145 -Variant 'Primary'
$testButton = New-UiButton -Text '诊断' -Width 145 -Variant 'Accent'
$editButton = New-UiButton -Text '修改' -Width 145
$copyDetailButton = New-UiButton -Text '复制详情' -Width 145
$removeButton = New-UiButton -Text '撤销' -Width 145 -Variant 'Danger'
$deleteButton = New-UiButton -Text '删除' -Width 145 -Variant 'Danger'
$ruleActions = @($applyButton, $testButton, $editButton, $copyDetailButton, $removeButton, $deleteButton)
for ($i = 0; $i -lt $ruleActions.Count; $i++) {
    $ruleActions[$i].Dock = 'Fill'
    $ruleActions[$i].Margin = [Windows.Forms.Padding]::new(4)
    $detailActions.Controls.Add($ruleActions[$i], ($i % 2), [int][Math]::Floor($i / 2))
}

$detailBody = [Windows.Forms.Panel]::new()
$detailBody.Dock = 'Fill'
$detailBody.Padding = [Windows.Forms.Padding]::new(16, 8, 16, 8)
$detailBody.BackColor = $script:Theme.Surface
$detailPanel.Controls.Add($detailBody, 0, 1)

$detailBox = [Windows.Forms.RichTextBox]::new()
$detailBox.Dock = 'Fill'
$detailBox.ReadOnly = $true
$detailBox.BorderStyle = 'None'
$detailBox.BackColor = $script:Theme.Surface
$detailBox.ForeColor = $script:Theme.Text
$detailBox.AccessibleName = '当前规则详情'
$detailBox.Font = [Drawing.Font]::new('Microsoft YaHei UI', 9)
$detailBox.Text = "选择左侧规则后，这里会显示期望出口、当前状态和所有权信息。"
$detailBody.Controls.Add($detailBox)

$split = [Windows.Forms.SplitContainer]::new()
$split.Size = [Drawing.Size]::new(1340, 400)
$split.Dock = 'Fill'
$split.Margin = [Windows.Forms.Padding]::new(0, 0, 0, 12)
$split.Orientation = 'Vertical'
$split.FixedPanel = 'Panel2'
$split.SplitterWidth = 6
$split.Panel1MinSize = 650
$split.Panel2MinSize = 330
$split.SplitterDistance = 992
$split.BackColor = $script:Theme.Background
$split.Panel1.BackColor = $script:Theme.Surface
$split.Panel2.BackColor = $script:Theme.Surface
$split.Panel1.Controls.Add($grid)
$split.Panel2.Controls.Add($detailPanel)

$logPanel = [Windows.Forms.Panel]::new()
$logPanel.Dock = 'Fill'
$logPanel.Margin = [Windows.Forms.Padding]::new(0)
$logPanel.BackColor = $script:Theme.Surface
$logHeight = 100

$logLayout = [Windows.Forms.TableLayoutPanel]::new()
$logLayout.Dock = 'Fill'
$logLayout.ColumnCount = 1
$logLayout.RowCount = 2
[void]$logLayout.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Percent', 100))
[void]$logLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', 24))
[void]$logLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', 100))
$logPanel.Controls.Add($logLayout)

$logTitle = [Windows.Forms.Label]::new()
$logTitle.Text = '操作日志'
$logTitle.Dock = 'Fill'
$logTitle.Padding = [Windows.Forms.Padding]::new(12, 4, 0, 0)
$logTitle.ForeColor = $script:Theme.MutedText
$logTitle.Font = [Drawing.Font]::new('Microsoft YaHei UI', 8, [Drawing.FontStyle]::Bold)
$logLayout.Controls.Add($logTitle, 0, 0)

$logBox = [Windows.Forms.RichTextBox]::new()
$logBox.Dock = 'Fill'
$logBox.ReadOnly = $true
$logBox.Margin = [Windows.Forms.Padding]::new(12, 2, 12, 6)
$logBox.BackColor = $script:Theme.Surface
$logBox.ForeColor = $script:Theme.Text
$logBox.BorderStyle = 'None'
$logBox.Font = [Drawing.Font]::new('Consolas', 9)
$logLayout.Controls.Add($logBox, 0, 1)
$script:LogControl = $logBox

$footer = [Windows.Forms.FlowLayoutPanel]::new()
$footer.Dock = 'Fill'
$footer.FlowDirection = 'LeftToRight'
$footer.WrapContents = $false
$footer.Padding = [Windows.Forms.Padding]::new(0, 4, 0, 0)
$footer.Margin = [Windows.Forms.Padding]::new(0)
$footer.BackColor = $script:Theme.Background

$modeLabel = [Windows.Forms.Label]::new()
$modeLabel.AutoSize = $true
$modeLabel.ForeColor = $script:Theme.MutedText
$modeLabel.Margin = [Windows.Forms.Padding]::new(0, 5, 18, 0)
$footer.Controls.Add($modeLabel)

$lastRefreshLabel = [Windows.Forms.Label]::new()
$lastRefreshLabel.Text = '尚未刷新'
$lastRefreshLabel.AutoSize = $true
$lastRefreshLabel.ForeColor = $script:Theme.MutedText
$lastRefreshLabel.Margin = [Windows.Forms.Padding]::new(0, 5, 18, 0)
$footer.Controls.Add($lastRefreshLabel)

$visibleCountLabel = [Windows.Forms.Label]::new()
$visibleCountLabel.AutoSize = $true
$visibleCountLabel.ForeColor = $script:Theme.MutedText
$visibleCountLabel.Margin = [Windows.Forms.Padding]::new(0, 5, 18, 0)
$footer.Controls.Add($visibleCountLabel)

$autoRefreshCheck = [Windows.Forms.CheckBox]::new()
$autoRefreshCheck.Text = '15 秒自动刷新'
$autoRefreshCheck.Checked = $false
$autoRefreshCheck.AutoSize = $true
$autoRefreshCheck.ForeColor = $script:Theme.Text
$autoRefreshCheck.Margin = [Windows.Forms.Padding]::new(0, 3, 16, 0)
$footer.Controls.Add($autoRefreshCheck)

$autoRepairCheck = [Windows.Forms.CheckBox]::new()
$autoRepairCheck.Text = '网关变化时自动修复'
$autoRepairCheck.Checked = $false
$autoRepairCheck.AutoSize = $true
$autoRepairCheck.ForeColor = $script:Theme.Text
$autoRepairCheck.Margin = [Windows.Forms.Padding]::new(0, 3, 16, 0)
$footer.Controls.Add($autoRepairCheck)

$companyOaCheck = [Windows.Forms.CheckBox]::new()
$companyOaCheck.Text = 'OA 自动选路'
$companyOaCheck.AutoEllipsis = $true
$companyOaCheck.Size = [Drawing.Size]::new(174, 22)
$companyOaCheck.ForeColor = $script:Theme.Text
$companyOaCheck.Margin = [Windows.Forms.Padding]::new(0, 3, 16, 0)
$footer.Controls.Add($companyOaCheck)

$toggleLogButton = [Windows.Forms.Button]::new()
$toggleLogButton.Text = '隐藏日志'
$toggleLogButton.AutoSize = $true
$toggleLogButton.FlatStyle = 'Flat'
$toggleLogButton.FlatAppearance.BorderSize = 0
$toggleLogButton.BackColor = $script:Theme.Background
$toggleLogButton.ForeColor = $script:Theme.Accent
$toggleLogButton.Margin = [Windows.Forms.Padding]::new(0, 0, 0, 0)
$footer.Controls.Add($toggleLogButton)

$updateButton = New-UiButton -Text '检查更新' -Width 111
$updateButton.Height = 25
$updateButton.Margin = [Windows.Forms.Padding]::new(8, 0, 0, 0)
$footer.Controls.Add($updateButton)
Initialize-AppUpdateUi -Form $form -Button $updateButton -CurrentVersion $script:AppVersion `
    -Installed:$script:IsInstalled -SkipAutomaticCheck:$UiSmokeTest

$layout = [Windows.Forms.TableLayoutPanel]::new()
$layout.Dock = 'Fill'
$layout.Padding = [Windows.Forms.Padding]::new(16, 0, 16, 4)
$layout.ColumnCount = 1
$layout.RowCount = 6
[void]$layout.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Percent', 100))
[void]$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', 91))
[void]$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', 82))
[void]$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', 50))
[void]$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', 100))
[void]$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', $logHeight))
[void]$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', 34))
$layout.BackColor = $script:Theme.Background
$layout.Controls.Add($header, 0, 0)
$layout.Controls.Add($metrics, 0, 1)
$layout.Controls.Add($toolbar, 0, 2)
$layout.Controls.Add($split, 0, 3)
$layout.Controls.Add($logPanel, 0, 4)
$layout.Controls.Add($footer, 0, 5)
$form.Controls.Add($layout)

$script:RuleViewCache = @()
$script:LogVisible = $true

function Update-LogPanelHeight {
    $height = if (-not $script:LogVisible) { 0 } elseif ($layout.Height -lt 720) { 56 } else { $logHeight }
    if ($layout.RowStyles[4].Height -ne $height) { $layout.RowStyles[4].Height = $height }
}

$layout.Add_Resize({ Update-LogPanelHeight })

function Get-SelectedRule {
    if ($grid.SelectedRows.Count -eq 0) { return $null }
    $grid.SelectedRows[0].Tag
}

function Get-CompanyVpnRule {
    $suspended = $script:Rules | Where-Object { $null -ne (Get-CompanyVpnSuspension -Rule $_) } | Select-Object -First 1
    if ($null -ne $suspended) { return $suspended }
    if ($null -eq $script:CompanyVpnSite) { return }
    $script:Rules | Where-Object { (ConvertTo-NormalizedPrefix -Value $_.Destination) -eq $script:CompanyVpnSite.Destination } |
        Select-Object -First 1
}

function Set-SelectedActionState {
    param([bool]$HasSelection)
    $adminReady = $HasSelection -and (Test-IsAdministrator) -and
        $null -eq (Get-CompanyVpnSuspension -Rule (Get-SelectedRule))
    $editButton.Enabled = $adminReady
    $applyButton.Enabled = $adminReady
    $removeButton.Enabled = $adminReady
    $deleteButton.Enabled = $adminReady
    $testButton.Enabled = $HasSelection
    $copyDetailButton.Enabled = $HasSelection
}

function Update-RuleDetail {
    $rule = Get-SelectedRule
    if ($null -eq $rule) {
        $detailNameLabel.Text = '选择一条规则'
        $detailStateLabel.Text = '—'
        Set-UiStatusTheme -Control $detailStateLabel -Color 'Gray'
        $detailBox.Text = "选择左侧规则后，这里会显示期望出口、当前状态和所有权信息。"
        Set-SelectedActionState -HasSelection $false
        return
    }

    $item = @($script:RuleViewCache | Where-Object { $_.Rule.Id -eq $rule.Id } | Select-Object -First 1)
    $status = if ($item.Count -gt 0) { $item[0].Status } else { $null }
    $state = Get-StateEntry -Id ([string]$rule.Id)
    $usingVpn = $null -ne (Get-CompanyVpnSuspension -Rule $rule)
    $detailNameLabel.Text = [string]$rule.Name
    $detailStateLabel.Text = if ($null -eq $status) { '未知' } else { [string]$status.Text }
    $statusColor = if ($null -eq $status) { 'Gray' } else { [string]$status.Color }
    Set-UiStatusTheme -Control $detailStateLabel -Color $statusColor

    $adapterText = if ($item.Count -gt 0) { [string]$item[0].AdapterName } else { [string]$rule.AdapterDescription }
    $gatewayText = if ($usingVpn) { '由公司 VPN 下发' } elseif ([string]$rule.GatewayMode -eq 'Manual') { [string]$rule.Gateway } else {
        '自动读取当前默认网关' + $(if ([string]::IsNullOrWhiteSpace([string]$rule.Gateway)) { '' } else { "；备用 $($rule.Gateway)" })
    }
    $ownership = if ($usingVpn) {
        '外接网线主机路由已暂停'
    } elseif ($null -ne $state -and [bool]$state.RouteOwned) {
        '由本程序接管'
    } elseif ([bool]$rule.OwnExistingRoute) {
        '配置为接管已有路由'
    } else {
        '仅管理规则定义'
    }
    $actualText = if ($null -ne $status -and -not [string]::IsNullOrWhiteSpace([string]$status.Actual)) {
        [string]$status.Actual
    } else { '—' }

    $detailBox.Text = @(
        "目标        $($rule.Destination)",
        "指定网卡    $adapterText",
        "网关模式    $(if ($usingVpn) { '公司 VPN' } else { $rule.GatewayMode })",
        "期望网关    $gatewayText",
        "代理绕过    $(if ([bool]$rule.BypassProxy) { '是' } else { '否' })",
        "当前实际    $actualText",
        "",
        "所有权      $ownership",
        "规则 ID     $($rule.Id)",
        "",
        $(if ($usingVpn) { '切回外接网线后可编辑此规则。' } else { '双击规则可修改；诊断会检查 Windows 最终选路、代理绕过和管理状态。' })
    ) -join [Environment]::NewLine

    Set-SelectedActionState -HasSelection $true
}

function Test-ItemMatchesFilter {
    param([Parameter(Mandatory)]$Item)

    $query = $searchBox.Text.Trim()
    if (-not [string]::IsNullOrWhiteSpace($query)) {
        $haystack = @(
            [string]$Item.Rule.Name,
            [string]$Item.Rule.Destination,
            [string]$Item.AdapterName,
            [string]$Item.GatewayText,
            [string]$Item.Status.Text,
            [string]$Item.Status.Actual
        ) -join ' '
        if ($haystack.IndexOf($query, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
            return $false
        }
    }

    switch ([string]$filterBox.SelectedItem) {
        '已应用' { return $Item.Status.State -eq 'Applied' }
        '未应用' { return $Item.Status.State -in @('Missing', 'ProxyMissing') }
        '异常 / 冲突' { return $Item.Status.State -in @('Conflict', 'Unavailable') }
        '已禁用' { return $Item.Status.State -eq 'Disabled' }
        default { return $true }
    }
}

function Render-RuleGrid {
    $selectedId = if ($grid.SelectedRows.Count -gt 0 -and $null -ne $grid.SelectedRows[0].Tag) {
        [string]$grid.SelectedRows[0].Tag.Id
    } else { '' }

    $grid.SuspendLayout()
    try {
        $grid.Rows.Clear()
        foreach ($item in $script:RuleViewCache) {
            if (-not (Test-ItemMatchesFilter -Item $item)) { continue }
            $rule = $item.Rule
            $status = $item.Status
            $rowIndex = $grid.Rows.Add(
                $(if ([bool]$rule.Enabled) { '是' } else { '否' }),
                [string]$rule.Name,
                [string]$rule.Destination,
                [string]$item.AdapterName,
                [string]$item.GatewayText,
                $(if ([bool]$rule.BypassProxy) { '是' } else { '否' }),
                [string]$status.Text,
                [string]$status.Actual
            )
            $row = $grid.Rows[$rowIndex]
            $row.Tag = $rule
            Set-UiStatusTheme -Control $row.Cells['Status'].Style -Color $status.Color
            if ([string]$rule.Id -eq $selectedId) {
                $row.Selected = $true
            }
        }

        if ($grid.SelectedRows.Count -eq 0 -and $grid.Rows.Count -gt 0) {
            $grid.Rows[0].Selected = $true
        }
        $visibleCountLabel.Text = "显示 $($grid.Rows.Count) / $($script:Rules.Count) 条"
    } finally {
        $grid.ResumeLayout()
    }
    Update-RuleDetail
}

function Refresh-Grid {
    $form.Cursor = [Windows.Forms.Cursors]::WaitCursor
    try {
        $snapshot = Get-SystemSnapshot
        $cache = foreach ($rule in $script:Rules) {
            $status = Get-RuleStatus -Rule $rule -Snapshot $snapshot
            $usingVpn = $null -ne (Get-CompanyVpnSuspension -Rule $rule)
            $adapter = $null
            if (-not $usingVpn) {
                try { $adapter = Resolve-Adapter -Rule $rule -Adapters $snapshot.Adapters } catch { }
            }
            [pscustomobject]@{
                Rule = $rule
                Status = $status
                AdapterName = if ($usingVpn) { '公司 VPN' } elseif ($null -eq $adapter) { [string]$rule.AdapterDescription } else { [string]$adapter.Name }
                GatewayText = if ($usingVpn) { '由公司 VPN 下发' } elseif ([string]$rule.GatewayMode -eq 'Manual') {
                    [string]$rule.Gateway
                } else { '自动（当前默认网关）' }
            }
        }
        $script:RuleViewCache = @($cache)

        $applied = @($script:RuleViewCache | Where-Object { $_.Status.State -eq 'Applied' }).Count
        $upAdapters = @($snapshot.Adapters | Where-Object { $_.Hardware -and $_.Status -eq 'Up' })
        $defaults = @($snapshot.Routes | Where-Object {
            $_.DestinationPrefix -eq '0.0.0.0/0' -and $_.NextHop -ne '0.0.0.0'
        } | Sort-Object RouteMetric)

        $discovery = Get-NetworkPolicyDiscovery -Snapshot $snapshot
        $script:LastDiscovery = $discovery
        $pending = [int]$discovery.UnmanagedSpecificRouteCount + [int]$discovery.UnmanagedProxyBypassCount

        $ruleMetric.Value.Text = "$applied / $($script:Rules.Count) 已应用"
        $adapterMetric.Value.Text = if ($upAdapters.Count -eq 0) { '未检测到已连接实体网卡' } else {
            ($upAdapters | ForEach-Object Name) -join ' · '
        }
        $routeMetric.Value.Text = if ($defaults.Count -eq 0) { '无 IPv4 默认出口' } else {
            "$($defaults[0].InterfaceAlias) → $($defaults[0].NextHop)"
        }
        $pendingMetric.Value.Text = if ($pending -eq 0) { '0 条待处理' } else { "$pending 条待处理 · 查看" }
        $pendingMetric.Panel.BackColor = if ($pending -gt 0) { $script:Theme.AccentSoft } else { $script:Theme.Surface }
        $pendingMetric.Value.ForeColor = if ($pending -gt 0) { $script:Theme.Accent } else { $script:Theme.Text }

        try {
            $external = Get-ExternalNetworkPlan
            $summaryLabel.Text = "外接 IP：$($external.IPv4 -join ', ')" + [Environment]::NewLine + "当前网关：$($external.Gateway)"
        } catch { $summaryLabel.Text = '连接外接网线后，可手动适配已有策略' }
        $vpnRule = Get-CompanyVpnRule
        $companyVpnButton.Visible = $null -ne $vpnRule
        $companyVpnButton.Enabled = $isAdministrator -and $null -ne $vpnRule -and [bool]$vpnRule.Enabled
        $companyVpnButton.Text = if ($null -ne (Get-CompanyVpnSuspension -Rule $vpnRule)) { '切回外接网线' } else { '目标使用公司 VPN' }
        $lastRefreshLabel.Text = "最后刷新 $(Get-Date -Format 'HH:mm:ss')"
        Render-RuleGrid
    } catch {
        Write-AppLog -Message ("刷新失败：" + $_.Exception.Message) -Level 'ERROR'
        $summaryLabel.Text = '状态刷新失败'
    } finally {
        $form.Cursor = [Windows.Forms.Cursors]::Default
    }
}

function Backup-RulesToFile {
    $dialog = [Windows.Forms.SaveFileDialog]::new()
    $dialog.Title = '备份网络策略规则'
    $dialog.Filter = 'JSON 文件 (*.json)|*.json'
    $dialog.FileName = 'network-rules-backup-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json'
    if ($dialog.ShowDialog($form) -ne 'OK') { return }

    $bundle = [pscustomobject]@{
        Format = 'windows-local-network-policy-manager/rules-backup'
        Version = 1
        ExportedAt = (Get-Date).ToString('o')
        ComputerName = $env:COMPUTERNAME
        Rules = @($script:Rules)
    }
    $bundle | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $dialog.FileName -Encoding UTF8
    Write-AppLog -Message "规则备份完成：$($dialog.FileName)"
}

function Restore-RulesFromFile {
    $dialog = [Windows.Forms.OpenFileDialog]::new()
    $dialog.Title = '导入网络策略规则备份'
    $dialog.Filter = 'JSON 文件 (*.json)|*.json'
    if ($dialog.ShowDialog($form) -ne 'OK') { return }

    $raw = Get-Content -LiteralPath $dialog.FileName -Raw -Encoding UTF8 | ConvertFrom-Json
    $hasRulesProperty = $null -ne $raw -and $raw.PSObject.Properties.Name -contains 'Rules'
    $incoming = if ($hasRulesProperty) { @($raw.Rules) } else { @($raw) }
    if ($incoming.Count -eq 0) {
        [Windows.Forms.MessageBox]::Show('备份中没有规则。', '无法导入', 'OK', 'Warning') | Out-Null
        return
    }

    $answer = [Windows.Forms.MessageBox]::Show(
        "备份包含 $($incoming.Count) 条规则，将替换当前 $($script:Rules.Count) 条规则定义。" +
        [Environment]::NewLine +
        '程序会先自动保存当前规则的安全备份；导入后会清除“接管已有路由/代理”的所有权标记，也不会立即修改 Windows 网络。是否继续？',
        '确认替换当前规则', 'YesNo', 'Warning')
    if ($answer -ne 'Yes') { return }

    $safetyPath = Join-Path $script:DataRoot (
        'network-rules-before-import-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json'
    )
    [pscustomobject]@{
        Format = 'windows-local-network-policy-manager/rules-backup'
        Version = 1
        ExportedAt = (Get-Date).ToString('o')
        ComputerName = $env:COMPUTERNAME
        Reason = 'automatic-backup-before-import'
        Rules = @($script:Rules)
    } | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $safetyPath -Encoding UTF8

    $normalized = foreach ($rule in $incoming) {
        [pscustomobject]@{
            Id = if ([string]::IsNullOrWhiteSpace([string]$rule.Id)) { [Guid]::NewGuid().ToString('N') } else { [string]$rule.Id }
            Name = [string]$rule.Name
            Destination = ConvertTo-NormalizedPrefix -Value ([string]$rule.Destination)
            AdapterGuid = Get-NormalizedGuid -Value ([string]$rule.AdapterGuid)
            AdapterDescription = [string]$rule.AdapterDescription
            GatewayMode = if ([string]$rule.GatewayMode -eq 'Auto') { 'Auto' } else { 'Manual' }
            Gateway = [string]$rule.Gateway
            BypassProxy = [bool]$rule.BypassProxy
            Enabled = [bool]$rule.Enabled
            OwnExistingRoute = $false
            OwnExistingProxy = $false
        }
    }

    $oldRules = @($script:Rules)
    try {
        $script:Rules = @($normalized)
        Assert-Configuration
        Save-Rules
        Write-AppLog -Message "已从备份替换为 $($script:Rules.Count) 条规则定义：$($dialog.FileName)"
        Write-AppLog -Message "导入前安全备份：$safetyPath"
        [Windows.Forms.MessageBox]::Show(
            "规则导入完成。" + [Environment]::NewLine +
            "导入前的规则已自动备份到：" + [Environment]::NewLine + $safetyPath,
            '导入完成', 'OK', 'Information') | Out-Null
        Refresh-Grid
    } catch {
        $script:Rules = $oldRules
        [Windows.Forms.MessageBox]::Show($_.Exception.Message, '导入失败', 'OK', 'Error') | Out-Null
    }
}

function Save-NewRule {
    $newRule = Show-RuleEditor
    if ($null -eq $newRule) { return }
    $oldRules = @($script:Rules)
    try {
        $script:Rules += $newRule
        Assert-Configuration
        Save-Rules
        Write-AppLog -Message "已新增规则：$($newRule.Name)"
        Refresh-Grid
    } catch {
        $script:Rules = $oldRules
        [Windows.Forms.MessageBox]::Show($_.Exception.Message, '新增失败', 'OK', 'Error') | Out-Null
    }
}

function Edit-SelectedRule {
    $oldRule = Get-SelectedRule
    if ($null -eq $oldRule) {
        [Windows.Forms.MessageBox]::Show('请先选择一条规则。', '提示', 'OK', 'Information') | Out-Null
        return
    }
    if ($null -ne (Get-CompanyVpnSuspension -Rule $oldRule)) {
        [Windows.Forms.MessageBox]::Show('该目标当前使用公司 VPN，请先切回外接网线。', '提示', 'OK', 'Information') | Out-Null
        return
    }
    $newRule = Show-RuleEditor -Rule $oldRule
    if ($null -eq $newRule) { return }

    $policyChanged =
        (ConvertTo-NormalizedPrefix -Value ([string]$oldRule.Destination)) -ne [string]$newRule.Destination -or
        (Get-NormalizedGuid -Value ([string]$oldRule.AdapterGuid)) -ne [string]$newRule.AdapterGuid -or
        [string]$oldRule.GatewayMode -ne [string]$newRule.GatewayMode -or
        [string]$oldRule.Gateway -ne [string]$newRule.Gateway -or
        [bool]$oldRule.BypassProxy -ne [bool]$newRule.BypassProxy -or
        ([bool]$oldRule.Enabled -and -not [bool]$newRule.Enabled)

    if ($policyChanged) {
        $answer = [Windows.Forms.MessageBox]::Show(
            '这次修改会改变通信策略。程序将先撤销旧规则；保存后请点击「应用所选」应用新规则。是否继续？',
            '确认修改', 'YesNo', 'Question')
        if ($answer -ne 'Yes') { return }
        try { Remove-RulePolicy -Rule $oldRule } catch {
            [Windows.Forms.MessageBox]::Show($_.Exception.Message, '无法撤销旧规则', 'OK', 'Error') | Out-Null
            return
        }
    }

    $oldRules = @($script:Rules)
    try {
        $script:Rules = @($script:Rules | ForEach-Object {
            if ($_.Id -eq $oldRule.Id) { $newRule } else { $_ }
        })
        Assert-Configuration
        Save-Rules
        Write-AppLog -Message "已修改规则：$($newRule.Name)"
        Refresh-Grid
    } catch {
        $script:Rules = $oldRules
        [Windows.Forms.MessageBox]::Show($_.Exception.Message, '修改失败', 'OK', 'Error') | Out-Null
    }
}

$addButton.Add_Click({ Save-NewRule })
$editButton.Add_Click({ Edit-SelectedRule })
$grid.Add_CellDoubleClick({
    param($sender, $eventArgs)
    if ($eventArgs.RowIndex -ge 0) { Edit-SelectedRule }
})
$grid.Add_SelectionChanged({ Update-RuleDetail })

$searchBox.Add_TextChanged({ Render-RuleGrid })
$filterBox.Add_SelectedIndexChanged({ Render-RuleGrid })

$backupButton.Add_Click({
    try { Backup-RulesToFile } catch {
        Write-AppLog -Message ("备份失败：" + $_.Exception.Message) -Level 'ERROR'
        [Windows.Forms.MessageBox]::Show($_.Exception.Message, '备份失败', 'OK', 'Error') | Out-Null
    }
})

$restoreButton.Add_Click({
    try { Restore-RulesFromFile } catch {
        Write-AppLog -Message ("导入备份失败：" + $_.Exception.Message) -Level 'ERROR'
        [Windows.Forms.MessageBox]::Show($_.Exception.Message, '导入失败', 'OK', 'Error') | Out-Null
    }
})

$copyDetailButton.Add_Click({
    if (-not [string]::IsNullOrWhiteSpace($detailBox.Text)) {
        [Windows.Forms.Clipboard]::SetText(
            $detailNameLabel.Text + [Environment]::NewLine +
            $detailStateLabel.Text + [Environment]::NewLine +
            $detailBox.Text
        )
        Write-AppLog -Message "已复制规则详情：$($detailNameLabel.Text)"
    }
})

$toggleLogButton.Add_Click({
    $script:LogVisible = -not $script:LogVisible
    $toggleLogButton.Text = if ($script:LogVisible) { '隐藏日志' } else { '显示日志' }
    Update-LogPanelHeight
})

$pendingMetric.Panel.Cursor = [Windows.Forms.Cursors]::Hand
$pendingMetric.Value.Cursor = [Windows.Forms.Cursors]::Hand
$pendingMetric.Title.Cursor = [Windows.Forms.Cursors]::Hand
$pendingMetric.Panel.Add_Click({ Show-DiscoveryDialog })
$pendingMetric.Value.Add_Click({ Show-DiscoveryDialog })
$pendingMetric.Title.Add_Click({ Show-DiscoveryDialog })

$deleteButton.Add_Click({
    $rule = Get-SelectedRule
    if ($null -eq $rule) { return }
    $answer = [Windows.Forms.MessageBox]::Show(
        "将删除规则「$($rule.Name)」，并撤销它管理的精确路由和代理绕过。是否继续？",
        '确认删除', 'YesNo', 'Warning')
    if ($answer -ne 'Yes') { return }
    try {
        Remove-RulePolicy -Rule $rule
        $script:Rules = @($script:Rules | Where-Object Id -ne $rule.Id)
        Save-Rules
        Write-AppLog -Message "已删除规则：$($rule.Name)"
        Refresh-Grid
    } catch {
        Write-AppLog -Message ("删除失败：" + $_.Exception.Message) -Level 'ERROR'
        [Windows.Forms.MessageBox]::Show($_.Exception.Message, '删除失败', 'OK', 'Error') | Out-Null
    }
})

$applyButton.Add_Click({
    $rule = Get-SelectedRule
    if ($null -eq $rule) { return }
    $form.Cursor = [Windows.Forms.Cursors]::WaitCursor
    try {
        Apply-RulePolicy -Rule $rule
        Refresh-Grid
    } catch {
        Write-AppLog -Message ("应用失败：" + $_.Exception.Message) -Level 'ERROR'
        [Windows.Forms.MessageBox]::Show($_.Exception.Message, '应用失败', 'OK', 'Error') | Out-Null
    } finally {
        $form.Cursor = [Windows.Forms.Cursors]::Default
    }
})

$companyVpnButton.Add_Click({
    $rule = Get-CompanyVpnRule
    if ($null -eq $rule) { return }
    $form.Cursor = [Windows.Forms.Cursors]::WaitCursor
    try {
        Switch-CompanyVpnPolicy -Rule $rule
    } catch {
        Write-AppLog -Message ("切换公司 VPN 策略失败：" + $_.Exception.Message) -Level 'ERROR'
        [Windows.Forms.MessageBox]::Show($_.Exception.Message, '切换失败', 'OK', 'Error') | Out-Null
    } finally {
        Refresh-Grid
    }
})

$adaptNetworkButton.Add_Click({
    try {
        $plan = Get-ExternalNetworkPlan
        $message = "当前外接 IP：$($plan.IPv4 -join ', ')" + [Environment]::NewLine +
            "当前网关：$($plan.Gateway)" + [Environment]::NewLine +
            "将适配 $($plan.RuleCount) 条原有策略。以后换线后再点击本按钮即可。"
        if ([Windows.Forms.MessageBox]::Show($message, '适配当前外接网线', 'YesNo', 'Question') -ne 'Yes') { return }
        $form.Cursor = [Windows.Forms.Cursors]::WaitCursor
        $result = Adapt-ExternalNetwork
        Refresh-Grid
        if ($result.FailureCount -gt 0) {
            [Windows.Forms.MessageBox]::Show("已适配 $($result.SuccessCount) 条；$($result.FailureCount) 条需要处理：" +
                [Environment]::NewLine + ($result.Errors -join [Environment]::NewLine), '适配结果', 'OK', 'Warning') | Out-Null
        } else {
            [Windows.Forms.MessageBox]::Show("已适配 $($result.SuccessCount) 条策略，可以保持两张网卡同时启用。", '适配完成', 'OK', 'Information') | Out-Null
        }
    } catch {
        Write-AppLog -Message ("适配失败：" + $_.Exception.Message) -Level 'ERROR'
        [Windows.Forms.MessageBox]::Show($_.Exception.Message, '适配失败', 'OK', 'Error') | Out-Null
    } finally { $form.Cursor = [Windows.Forms.Cursors]::Default }
})

$applyAllButton.Add_Click({
    $enabledRules = @($script:Rules | Where-Object { [bool]$_.Enabled -and $null -eq (Get-CompanyVpnSuspension -Rule $_) })
    if ($enabledRules.Count -eq 0) { return }
    $answer = [Windows.Forms.MessageBox]::Show(
        "将应用 $($enabledRules.Count) 条启用规则。未连接、网关异常或存在冲突的规则会单独报告。是否继续？",
        '应用全部', 'YesNo', 'Question')
    if ($answer -ne 'Yes') { return }

    $form.Cursor = [Windows.Forms.Cursors]::WaitCursor
    $errors = [Collections.Generic.List[string]]::new()
    $success = 0
    try {
        foreach ($rule in $enabledRules) {
            try {
                Apply-RulePolicy -Rule $rule
                $success++
            } catch {
                $message = "$($rule.Name)：$($_.Exception.Message)"
                $errors.Add($message)
                Write-AppLog -Message $message -Level 'ERROR'
            }
        }
        Refresh-Grid
    } finally {
        $form.Cursor = [Windows.Forms.Cursors]::Default
    }

    if ($errors.Count -gt 0) {
        [Windows.Forms.MessageBox]::Show(
            "成功 $success 条，失败 $($errors.Count) 条。" + [Environment]::NewLine + [Environment]::NewLine +
            ($errors -join ([Environment]::NewLine + [Environment]::NewLine)),
            '应用完成（部分失败）', 'OK', 'Warning') | Out-Null
    } else {
        [Windows.Forms.MessageBox]::Show(
            "已成功应用 $success 条规则。",
            '应用完成', 'OK', 'Information') | Out-Null
    }
})

$removeButton.Add_Click({
    $rule = Get-SelectedRule
    if ($null -eq $rule) { return }
    $answer = [Windows.Forms.MessageBox]::Show(
        "只撤销规则「$($rule.Name)」当前由本程序管理的路由和代理绕过，保留规则定义。是否继续？",
        '确认撤销', 'YesNo', 'Question')
    if ($answer -ne 'Yes') { return }
    try {
        Remove-RulePolicy -Rule $rule
        Refresh-Grid
    } catch {
        Write-AppLog -Message ("撤销失败：" + $_.Exception.Message) -Level 'ERROR'
        [Windows.Forms.MessageBox]::Show($_.Exception.Message, '撤销失败', 'OK', 'Error') | Out-Null
    }
})

$testButton.Add_Click({
    $rule = Get-SelectedRule
    if ($null -eq $rule) { return }
    try {
        $result = Test-RulePolicy -Rule $rule
        $message = @(
            "规则：$($result.Name)",
            "目标：$($result.Destination)",
            "健康状态：$(if ($result.Healthy) { '正常' } else { '需要检查' })",
            "规则状态：$($result.Status)",
            "",
            "期望网卡：$($result.ExpectedAdapter)  [$($result.AdapterStatus)]",
            "期望网关：$($result.ExpectedGateway)",
            "实际网卡：$($result.SelectedAdapter)",
            "匹配路由：$($result.MatchedRoute)",
            "实际下一跳：$($result.NextHop)",
            "选路符合预期：$(if ($result.RouteMatches) { '是' } else { '否' })",
            "",
            "代理绕过要求：$(if ($result.ProxyBypassExpected) { '是' } else { '否' })",
            "代理绕过存在：$(if (-not $result.ProxyBypassExpected) { '不适用' } elseif ($result.ProxyBypassPresent) { '是' } else { '否' })",
            "管理状态记录：$(if ($result.ManagedStatePresent) { '存在' } else { '不存在' })",
            "路由所有权：$(if ($result.RouteOwned) { '本程序拥有' } else { '未接管' })"
        ) -join [Environment]::NewLine
        [Windows.Forms.MessageBox]::Show($message, '规则诊断', 'OK', 'Information') | Out-Null
    } catch {
        [Windows.Forms.MessageBox]::Show($_.Exception.Message, '诊断失败', 'OK', 'Error') | Out-Null
    }
})

$refreshButton.Add_Click({ Refresh-Grid })
$discoverButton.Add_Click({ Show-DiscoveryDialog })

$script:LastCompanyOaError = ''
function Update-CompanyOaStatus {
    $companyOaCheck.Text = 'OA 自动选路'
    try {
        $script:State = @(Read-JsonArray -Path $script:StatePath)
        $entry = Get-StateEntry -Id $script:CompanyOaStateId
        $companyOaCheck.Visible = $null -ne $script:CompanyOa -or $null -ne $entry
        $companyOaCheck.Checked = $null -ne $entry
        if ($null -eq $entry) { return }

        if ($isAdministrator -and -not $UiSmokeTest) {
            Sync-CompanyOaRoute
            Sync-CompanyOaProxy
        }
        $route = Get-SelectedRoute -Address $entry.ProxyToken
        $exitName = if ($null -eq $route) { '无可用路由' } else { [string]$route.InterfaceAlias }
        $companyOaCheck.Text = "OA 自动选路 · $exitName"
        $script:LastCompanyOaError = ''
    } catch {
        $companyOaCheck.Text = 'OA 自动选路 · 检查日志'
        if ($script:LastCompanyOaError -ne $_.Exception.Message) {
            $script:LastCompanyOaError = $_.Exception.Message
            Write-AppLog -Message "公司 OA：$script:LastCompanyOaError" -Level 'ERROR'
        }
    }
}

$companyOaCheck.Add_Click({
    try {
        $script:State = @(Read-JsonArray -Path $script:StatePath)
        Set-CompanyOaEnabled -Enabled $companyOaCheck.Checked
    } catch {
        [Windows.Forms.MessageBox]::Show($_.Exception.Message, '公司 OA 自动选路', 'OK', 'Error') | Out-Null
    }
    Update-CompanyOaStatus
})

$form.Add_KeyDown({
    param($sender, $eventArgs)
    if ($eventArgs.KeyCode -eq 'F5') {
        Refresh-Grid
        $eventArgs.Handled = $true
    } elseif ($eventArgs.Control -and $eventArgs.KeyCode -eq 'F') {
        $searchBox.Focus()
        $searchBox.SelectAll()
        $eventArgs.Handled = $true
    } elseif ($eventArgs.Control -and $eventArgs.KeyCode -eq 'N') {
        Save-NewRule
        $eventArgs.Handled = $true
    } elseif ($eventArgs.Control -and $eventArgs.KeyCode -eq 'D') {
        Show-DiscoveryDialog
        $eventArgs.Handled = $true
    }
})

$script:RefreshTimer = [Windows.Forms.Timer]::new()
$script:RefreshTimer.Interval = 15000
$script:RefreshTimer.Add_Tick({
    if ($form.Visible -and -not $form.IsDisposed) {
        if ($autoRepairCheck.Checked) { Repair-ManagedAutoRoutes }
        if ($companyOaCheck.Checked) { Update-CompanyOaStatus }
        if ($autoRefreshCheck.Checked) { Refresh-Grid }
    }
})
$script:RefreshTimer.Start()

$toolTip = [Windows.Forms.ToolTip]::new()
$toolTip.SetToolTip($discoverButton, '重新扫描当前 Windows 网卡、路由和代理绕过（Ctrl+D）')
$toolTip.SetToolTip($refreshButton, '刷新规则实际状态（F5）')
$toolTip.SetToolTip($searchBox, '按规则名称、目标地址、网卡、网关或状态搜索（Ctrl+F）')
$toolTip.SetToolTip($backupButton, '导出规则定义备份，不包含系统路由状态')
$toolTip.SetToolTip($restoreButton, '导入规则备份；不会立即修改 Windows 网络')
$toolTip.SetToolTip($applyButton, '应用当前规则到 Windows')
$toolTip.SetToolTip($testButton, '只读诊断 Windows 实际选路和代理状态')
$toolTip.SetToolTip($companyVpnButton, '仅切换本机配置指定的目标出口，需先在公司客户端连接 VPN')
$toolTip.SetToolTip($companyOaCheck, '已配置的 OA 优先用公司网线，其他情况下使用 Windows 当前路由。窗口开启时每 15 秒检查。')
$toolTip.SetToolTip($adaptNetworkButton, '换网线或本机 IP 后点击一次：读取当前外接网关，适配已有服务器策略')
$toolTip.SetToolTip($autoRepairCheck, '仅窗口运行且处于管理员模式时，自动修复本程序已接管的自动网关规则；不会修改网卡 IP 或默认路由')

$isAdministrator = Test-IsAdministrator
$companyOaCheck.Enabled = $isAdministrator
$modeLabel.Text = if ($isAdministrator) { '管理员模式' } else { '只读模式' }
$toolTip.SetToolTip($modeLabel, $(if ($isAdministrator) { '可应用和撤销网络策略' } else { '可识别、搜索、诊断和备份' }))
$modeLabel.ForeColor = if ($isAdministrator) { $script:Theme.Accent } else { $script:Theme.MutedText }

if (-not $isAdministrator) {
    @($addButton, $editButton, $deleteButton, $applyButton, $applyAllButton, $removeButton, $adaptNetworkButton, $companyVpnButton) |
        ForEach-Object { $_.Enabled = $false }
    $autoRepairCheck.Checked = $false
    $autoRepairCheck.Enabled = $false
} else {
    Set-SelectedActionState -HasSelection $false
}

if (Test-Path -LiteralPath $script:LogPath) {
    $previousLog = Get-Content -LiteralPath $script:LogPath -Tail 18 -Encoding UTF8
    if ($previousLog) { $logBox.Text = ($previousLog -join [Environment]::NewLine) + [Environment]::NewLine }
}

$form.Add_Shown({
    Write-AppLog -Message "程序启动；管理员=$isAdministrator"
    if ($autoRepairCheck.Checked) { Repair-ManagedAutoRoutes }
    Update-CompanyOaStatus
    Refresh-Grid

    if ($null -ne $script:LastDiscovery) {
        $pending = [int]$script:LastDiscovery.UnmanagedSpecificRouteCount +
            [int]$script:LastDiscovery.UnmanagedProxyBypassCount
        Write-AppLog -Message "自动识别完成：特定目标路由=$($script:LastDiscovery.SpecificRoutes.Count)，待处理=$pending"
    }

    if ($UiSmokeTest) {
        $script:SmokeTimer = [Windows.Forms.Timer]::new()
        $script:SmokeTimer.Interval = 1400
        $script:SmokeTimer.Add_Tick({
            $script:SmokeTimer.Stop()
            $bitmap = [Drawing.Bitmap]::new($form.Width, $form.Height)
            try {
                $form.DrawToBitmap($bitmap, [Drawing.Rectangle]::new(0, 0, $bitmap.Width, $bitmap.Height))
                $bitmap.Save((Join-Path $script:DataRoot 'ui-smoke-test.png'), [Drawing.Imaging.ImageFormat]::Png)
            } finally {
                $bitmap.Dispose()
            }
            $form.Close()
        })
        $script:SmokeTimer.Start()
    }
})

$form.Add_FormClosing({
    if ($isAdministrator -and -not $UiSmokeTest -and $companyOaCheck.Checked) {
        try {
            $script:State = @(Read-JsonArray -Path $script:StatePath)
            Sync-CompanyOaRoute -Release
        } catch {
            Write-AppLog -Message "关闭时释放公司 OA 路由失败：$($_.Exception.Message)" -Level 'ERROR'
        }
    }
})

[Windows.Forms.Application]::Run($form)
if ($UiSmokeTest) { 'UI_SMOKE_TEST_OK' }
