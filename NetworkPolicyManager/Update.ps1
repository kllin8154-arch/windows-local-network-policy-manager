$script:ReleaseRepository = 'kllin8154-arch/windows-local-network-policy-manager'

function Find-AppReleaseUpdate {
    param(
        [Parameter(Mandatory)]$Release,
        [Parameter(Mandatory)][version]$CurrentVersion,
        [switch]$Installed
    )

    if ($Release.draft -or $Release.prerelease) { return }
    $tag = [string]$Release.tag_name
    if ($tag -cnotmatch '^v(?<version>[0-9]+\.[0-9]+\.[0-9]+)$') { return }
    $latest = [version]$Matches.version
    if ($latest -le $CurrentVersion) { return }

    $distribution = if ($Installed) { 'Setup' } else { 'Portable' }
    $extension = if ($Installed) { 'exe' } else { 'zip' }
    $name = "LocalNetworkPolicyManager-$distribution-$latest-win-x64.$extension"
    $url = "https://github.com/$script:ReleaseRepository/releases/download/$tag/$name"
    $asset = @($Release.assets | Where-Object { $_.name -ceq $name -and $_.state -eq 'uploaded' -and $_.browser_download_url -ceq $url })
    if ($asset.Count -ne 1) { throw '这个版本的 Windows 更新包尚不可用。' }

    [pscustomobject]@{ Version = $latest; DownloadUrl = $url }
}

function Start-AppReleaseRequest {
    Add-Type -AssemblyName System.Net.Http
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $client = [Net.Http.HttpClient]::new($handler)
    try {
        $client.Timeout = [TimeSpan]::FromSeconds(10)
        $client.MaxResponseContentBufferSize = 1MB
        $client.DefaultRequestHeaders.UserAgent.ParseAdd('LocalNetworkPolicyManager')
        $client.DefaultRequestHeaders.Accept.ParseAdd('application/vnd.github+json')
        $uri = "https://api.github.com/repos/$script:ReleaseRepository/releases/latest"
        [pscustomobject]@{ Client = $client; Task = $client.GetAsync($uri) }
    } catch {
        $client.Dispose()
        throw
    }
}

function Complete-AppReleaseRequest {
    param(
        [Parameter(Mandatory)]$Request,
        [Parameter(Mandatory)][version]$CurrentVersion,
        [switch]$Installed
    )

    $response = $null
    try {
        $response = $Request.Task.GetAwaiter().GetResult()
        if ([int]$response.StatusCode -eq 404) { return }
        if (-not $response.IsSuccessStatusCode) { throw "GitHub 返回 HTTP $([int]$response.StatusCode)。" }
        $release = ConvertFrom-Json -InputObject ($response.Content.ReadAsStringAsync().GetAwaiter().GetResult())
        Find-AppReleaseUpdate -Release $release -CurrentVersion $CurrentVersion -Installed:$Installed
    } finally {
        if ($null -ne $response) { $response.Dispose() }
        $Request.Client.Dispose()
    }
}

function Start-AppUpdateUiCheck {
    param([switch]$Interactive)

    $update = $script:AppUpdateUi
    if ($null -ne $update.Request -or $null -ne $update.Available) { return }
    try {
        $update.Request = Start-AppReleaseRequest
        $update.Interactive = [bool]$Interactive
        $update.Button.Enabled = $false
        $update.Button.Text = '正在检查…'
        $update.Poll.Start()
    } catch {
        if ($Interactive) {
            [Windows.Forms.MessageBox]::Show($update.Form, '无法连接 GitHub 检查更新，请稍后重试。', '检查更新', 'OK', 'Warning') | Out-Null
        }
    }
}

function Initialize-AppUpdateUi {
    param($Form, $Button, [version]$CurrentVersion, [switch]$Installed, [switch]$SkipAutomaticCheck)

    $script:AppUpdateUi = [pscustomobject]@{
        Form = $Form; Button = $Button; CurrentVersion = $CurrentVersion; Installed = [bool]$Installed
        Request = $null; Available = $null; Interactive = $false
        Poll = [Windows.Forms.Timer]::new(); Automatic = [Windows.Forms.Timer]::new()
    }
    $script:AppUpdateUi.Poll.Interval = 300
    $script:AppUpdateUi.Poll.Add_Tick({
        $update = $script:AppUpdateUi
        if (-not $update.Request.Task.IsCompleted) { return }
        $update.Poll.Stop()
        $update.Button.Text = '检查更新'
        try {
            $update.Available = Complete-AppReleaseRequest -Request $update.Request -CurrentVersion $update.CurrentVersion -Installed:$update.Installed
            if ($null -ne $update.Available) {
                $update.Button.Text = "下载 v$($update.Available.Version)"
                if ($update.Interactive) {
                    [Windows.Forms.MessageBox]::Show($update.Form, "发现新版 v$($update.Available.Version)。点击下载按钮获取更新包。", '检查更新', 'OK', 'Information') | Out-Null
                }
            } elseif ($update.Interactive) {
                [Windows.Forms.MessageBox]::Show($update.Form, "当前版本 v$($update.CurrentVersion) 暂无可用的正式更新。", '检查更新', 'OK', 'Information') | Out-Null
            }
        } catch {
            if ($update.Interactive) {
                [Windows.Forms.MessageBox]::Show($update.Form, "检查更新失败。$($_.Exception.Message)", '检查更新', 'OK', 'Warning') | Out-Null
            }
        } finally {
            $update.Request = $null
            $update.Button.Enabled = $true
        }
    })

    $Button.Add_Click({
        $update = $script:AppUpdateUi
        if ($null -eq $update.Available) {
            Start-AppUpdateUiCheck -Interactive
            return
        }
        try {
            Start-Process -FilePath $update.Available.DownloadUrl
        } catch {
            [Windows.Forms.MessageBox]::Show($update.Form, "无法打开浏览器。更新包地址为 $($update.Available.DownloadUrl)", '下载更新', 'OK', 'Warning') | Out-Null
        }
    })

    if (-not $SkipAutomaticCheck) {
        $script:AppUpdateUi.Automatic.Interval = 2000
        $script:AppUpdateUi.Automatic.Add_Tick({
            $script:AppUpdateUi.Automatic.Interval = 21600000
            Start-AppUpdateUiCheck
        })
        $Form.Add_Shown({ $script:AppUpdateUi.Automatic.Start() })
    }
    $Form.Add_FormClosed({
        $update = $script:AppUpdateUi
        $update.Automatic.Dispose()
        $update.Poll.Dispose()
        if ($null -ne $update.Request) { $update.Request.Client.Dispose() }
    })
}
