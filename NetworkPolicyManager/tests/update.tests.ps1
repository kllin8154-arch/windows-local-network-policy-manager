$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Update.ps1')

function New-TestRelease {
    param([string]$Tag, [switch]$Preview)
    $base = "https://github.com/$script:ReleaseRepository/releases/download/$Tag"
    $version = $Tag.Substring(1)
    $setup = "LocalNetworkPolicyManager-Setup-$version-win-x64.exe"
    $portable = "LocalNetworkPolicyManager-Portable-$version-win-x64.zip"
    [pscustomobject]@{
        tag_name = $Tag; draft = $false; prerelease = [bool]$Preview
        assets = @(
            [pscustomobject]@{ name = $setup; state = 'uploaded'; browser_download_url = "$base/$setup" }
            [pscustomobject]@{ name = $portable; state = 'uploaded'; browser_download_url = "$base/$portable" }
        )
    }
}

$release = New-TestRelease -Tag 'v0.10.0'
$setup = Find-AppReleaseUpdate -Release $release -CurrentVersion '0.9.0' -Installed
$portable = Find-AppReleaseUpdate -Release $release -CurrentVersion '0.9.0'
if ($setup.DownloadUrl -notlike '*-Setup-0.10.0-win-x64.exe' -or $portable.DownloadUrl -notlike '*-Portable-0.10.0-win-x64.zip') {
    throw '更新检测必须选择与使用方式一致的包。'
}
foreach ($tag in @('v0.9.0', 'v0.8.0')) {
    if ($null -ne (Find-AppReleaseUpdate -Release (New-TestRelease -Tag $tag) -CurrentVersion '0.9.0')) {
        throw '相同或更早的版本不能作为更新。'
    }
}
if ($null -ne (Find-AppReleaseUpdate -Release (New-TestRelease -Tag 'v1.0.0-preview.1' -Preview) -CurrentVersion '0.9.0')) {
    throw '测试版不能作为稳定更新。'
}
$release.assets[0].browser_download_url = 'https://example.invalid/setup.exe'
$blocked = $false
try { Find-AppReleaseUpdate -Release $release -CurrentVersion '0.9.0' -Installed | Out-Null } catch { $blocked = $true }
if (-not $blocked) { throw '更新地址必须属于指定仓库和版本。' }
'UPDATE_TESTS_OK'
