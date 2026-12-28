[CmdletBinding()]
param(
    [string]$IsccPath,
    [string]$ChineseLanguagePath
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
$version = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'version.txt') -Raw -Encoding UTF8).Trim()
if ($version -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$') {
    throw "version.txt 必须是稳定版本号：$version"
}

if ([string]::IsNullOrWhiteSpace($IsccPath)) {
    $compilerCommand = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($null -ne $compilerCommand) {
        $IsccPath = $compilerCommand.Source
    } else {
        foreach ($programDirectory in @([Environment]::GetEnvironmentVariable('ProgramFiles(x86)'), $env:ProgramFiles)) {
            if (-not $programDirectory) { continue }
            foreach ($release in @('Inno Setup 6', 'Inno Setup 7')) {
                $candidate = Join-Path $programDirectory "$release\ISCC.exe"
                if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                    $IsccPath = $candidate
                    break
                }
            }
            if ($IsccPath) { break }
        }
    }
}
if (-not $IsccPath -or -not (Test-Path -LiteralPath $IsccPath -PathType Leaf)) {
    throw '找不到 Inno Setup 编译器。请安装 Inno Setup 6.3 或更新版本，或用 -IsccPath 指定 ISCC.exe。'
}
$IsccPath = (Resolve-Path -LiteralPath $IsccPath).ProviderPath

if (-not $ChineseLanguagePath) {
    $compilerDirectory = Split-Path -Parent $IsccPath
    foreach ($relativePath in @('Languages\ChineseSimplified.isl', 'Languages\Unofficial\ChineseSimplified.isl')) {
        $candidate = Join-Path $compilerDirectory $relativePath
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $ChineseLanguagePath = $candidate
            break
        }
    }
}

$defaults = Join-Path $PSScriptRoot 'network-rules.default.json'
if ((Get-Content -LiteralPath $defaults -Raw -Encoding UTF8) -notmatch '^\s*\[\s*\]\s*$') {
    throw '发行包默认规则必须为空数组。'
}

& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'build.ps1')
if ($LASTEXITCODE -ne 0) { throw '启动程序构建失败。' }

[void](New-Item -ItemType Directory -Path $dist -Force)
$installerFile = Join-Path $PSScriptRoot 'installer\LocalNetworkPolicyManager.iss'
$installer = Join-Path $dist "LocalNetworkPolicyManager-Setup-$version-win-x64.exe"
$compilerArgs = @('/Qp', "/O$dist", "/DAppVersion=$version")
if ($ChineseLanguagePath) {
    $language = (Resolve-Path -LiteralPath $ChineseLanguagePath).ProviderPath
    $compilerArgs += "/DChineseMessages=$language"
}
& $IsccPath @compilerArgs $installerFile
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $installer -PathType Leaf)) {
    throw "安装程序构建失败，ISCC 退出码：$LASTEXITCODE"
}

$checksum = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant()
"$checksum  $([IO.Path]::GetFileName($installer))" | Set-Content -LiteralPath "$installer.sha256" -Encoding ASCII
Write-Host "INSTALLER_OK $installer"
Write-Host "SHA256 $checksum"
