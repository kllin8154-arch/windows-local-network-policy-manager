[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or -not $env:RUNNER_TEMP) {
    throw 'Installer smoke requires an isolated GitHub Actions Windows runner.'
}

$managerSource = Split-Path -Parent $PSScriptRoot
$repoRoot = Split-Path -Parent $managerSource
$version = (Get-Content -LiteralPath (Join-Path $managerSource 'version.txt') -Raw -Encoding UTF8).Trim()
$setup = Join-Path $repoRoot "dist\LocalNetworkPolicyManager-Setup-$version-win-x64.exe"
if (-not (Test-Path -LiteralPath $setup -PathType Leaf)) { throw "Setup package missing: $setup" }

$smokeRoot = Join-Path $env:RUNNER_TEMP ('lnpm-installer-smoke-' + [guid]::NewGuid().ToString('N'))
$installRoot = Join-Path $smokeRoot 'install'
$managerRoot = Join-Path $installRoot 'NetworkPolicyManager'
$userData = Join-Path $smokeRoot 'user-data'
$userRules = Join-Path $userData 'network-rules.json'
$userState = Join-Path $userData 'manager-state.json'
$userLog = Join-Path $userData 'network-policy-manager.log'
$uninstaller = Join-Path $installRoot 'unins000.exe'
$installArgs = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-', '/LANG=chinesesimplified', ('/DIR="' + $installRoot + '"'))
$uninstallArgs = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')

function Invoke-SmokeExecutable {
    param([string]$Path, [string[]]$Arguments)

    $process = Start-Process -FilePath $Path -ArgumentList $Arguments -WindowStyle Hidden -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw "$Path exited with $($process.ExitCode)." }
}

try {
    Invoke-SmokeExecutable -Path $setup -Arguments $installArgs
    foreach ($filename in @('installed.mode', 'Update.ps1', 'version.txt', 'network-rules.default.json')) {
        if (-not (Test-Path -LiteralPath (Join-Path $managerRoot $filename) -PathType Leaf)) {
            throw "Installed file missing: $filename"
        }
    }
    if ((Get-Content -LiteralPath (Join-Path $managerRoot 'version.txt') -Raw -Encoding UTF8).Trim() -ne $version) {
        throw 'Installed version differs from version.txt.'
    }
    if ((Get-Content -LiteralPath (Join-Path $managerRoot 'network-rules.default.json') -Raw -Encoding UTF8) -notmatch '^\s*\[\s*\]\s*$') {
        throw 'Installed defaults are not an empty array.'
    }
    $manager = @(Get-ChildItem -LiteralPath $managerRoot -File -Filter '*.ps1' | Where-Object Name -ne 'Update.ps1')
    if ($manager.Count -ne 1) { throw 'Installed manager script is missing or ambiguous.' }
    $selfTest = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $manager[0].FullName -SelfTest -DataDirectory $userData
    if ($LASTEXITCODE -ne 0 -or ($selfTest -join [Environment]::NewLine) -notmatch 'SELF_TEST_OK') {
        throw 'Installed manager self-test failed.'
    }
    if (-not (Test-Path -LiteralPath $userRules -PathType Leaf) -or
        (Test-Path -LiteralPath (Join-Path $managerRoot 'network-rules.json'))) {
        throw 'Installed manager did not initialize rules in the isolated user data directory.'
    }

    Set-Content -LiteralPath $userRules -Value '[ ]' -Encoding UTF8
    Set-Content -LiteralPath $userState -Value '[ ]' -Encoding UTF8
    Set-Content -LiteralPath $userLog -Value 'installer-smoke' -Encoding UTF8
    $userHashes = Get-FileHash -LiteralPath @($userRules, $userState, $userLog) -Algorithm SHA256

    Invoke-SmokeExecutable -Path $setup -Arguments $installArgs
    Invoke-SmokeExecutable -Path $uninstaller -Arguments $uninstallArgs
    if (Test-Path -LiteralPath (Join-Path $managerRoot 'installed.mode')) {
        throw 'Uninstall did not remove the installed mode marker.'
    }
    foreach ($expected in $userHashes) {
        if (-not (Test-Path -LiteralPath $expected.Path -PathType Leaf) -or
            (Get-FileHash -LiteralPath $expected.Path -Algorithm SHA256).Hash -ne $expected.Hash) {
            throw "Repair or uninstall changed user data: $($expected.Path)"
        }
    }
    Write-Host "INSTALLER_SMOKE_OK version=$version"
} finally {
    if (Test-Path -LiteralPath $uninstaller -PathType Leaf) {
        Invoke-SmokeExecutable -Path $uninstaller -Arguments $uninstallArgs
    }
}
