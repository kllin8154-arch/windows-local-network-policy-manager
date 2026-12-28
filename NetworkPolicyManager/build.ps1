[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$source = Join-Path $PSScriptRoot 'Launcher.cs'
$manifest = Join-Path $PSScriptRoot 'app.manifest'
$icon = Join-Path $PSScriptRoot 'assets\app.ico'
$version = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'version.txt') -Raw -Encoding UTF8).Trim()
if ($version -cnotmatch '^\d+\.\d+\.\d+$') { throw 'version.txt 必须采用主版本.次版本.修订版本格式。' }
$managerScript = Join-Path $PSScriptRoot '本地网络策略管理器.ps1'
$output = Join-Path $root '本地网络策略管理器.exe'

if (-not (Test-Path -LiteralPath $compiler)) {
    throw "找不到 C# 编译器：$compiler"
}
if (-not (Test-Path -LiteralPath $managerScript)) {
    throw "找不到管理器脚本：$managerScript"
}

$selfTestOutput = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $managerScript -SelfTest 2>&1
if ($LASTEXITCODE -ne 0 -or ($selfTestOutput -join [Environment]::NewLine) -notmatch 'SELF_TEST_OK') {
    throw "管理器自检失败：$($selfTestOutput -join [Environment]::NewLine)"
}
Write-Host ($selfTestOutput -join [Environment]::NewLine)

$metadata = Join-Path ([IO.Path]::GetTempPath()) ("NetworkPolicyManager-AssemblyInfo-" + [Guid]::NewGuid().ToString('N') + '.cs')
try {
    @"
using System.Reflection;
[assembly: AssemblyTitle("本地网络策略管理器")]
[assembly: AssemblyProduct("本地网络策略管理器")]
[assembly: AssemblyVersion("$version.0")]
[assembly: AssemblyFileVersion("$version.0")]
"@ | Set-Content -LiteralPath $metadata -Encoding UTF8
    & $compiler /nologo /target:winexe /optimize+ `
        /reference:System.Windows.Forms.dll `
        /win32manifest:"$manifest" /win32icon:"$icon" `
        /out:"$output" "$source" "$metadata"
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $output)) {
        throw '启动程序编译失败。'
    }
} finally {
    if (Test-Path -LiteralPath $metadata) { Remove-Item -LiteralPath $metadata }
}

Write-Host "已生成：$output"
