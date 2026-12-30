<#
.SYNOPSIS
    Release paket klasoru olusturur ve SHA256 checksum uretir.
.DESCRIPTION
    Mevcut release build/publish ciktilarini toplar. Gerekirse once build-release/publish calistirin.
    Kod imzalama yapmaz.
#>
[CmdletBinding()]
param(
    [string]$OutputDir
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $OutputDir) { $OutputDir = Join-Path $repoRoot 'artifacts\package' }
$engineExe = Join-Path $repoRoot 'engine\target\release\secretshadow-engine.exe'
$desktopPublish = Join-Path $repoRoot 'artifacts\desktop\win-x64'
$desktopBuild = Join-Path $repoRoot 'desktop\src\SecretShadow.App\bin\Release\net10.0-windows'

if (-not (Test-Path $engineExe)) { throw "Release engine yok: $engineExe. Once .\scripts\build-release.ps1" }

if (Test-Path $OutputDir) { Remove-Item -Recurse -Force $OutputDir }
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $OutputDir 'engine') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $OutputDir 'desktop') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $OutputDir 'scripts') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $OutputDir 'docs') | Out-Null

Copy-Item $engineExe (Join-Path $OutputDir 'engine\secretshadow-engine.exe') -Force
if (Test-Path $desktopPublish) {
    Copy-Item (Join-Path $desktopPublish '*') (Join-Path $OutputDir 'desktop') -Recurse -Force
} elseif (Test-Path $desktopBuild) {
    Copy-Item (Join-Path $desktopBuild '*') (Join-Path $OutputDir 'desktop') -Recurse -Force
} else {
    throw "Desktop Release cikti yok. Once build-release veya publish-desktop calistirin."
}

Copy-Item (Join-Path $repoRoot 'scripts\install-service.ps1') (Join-Path $OutputDir 'scripts\') -Force
Copy-Item (Join-Path $repoRoot 'scripts\uninstall-service.ps1') (Join-Path $OutputDir 'scripts\') -Force
Copy-Item (Join-Path $repoRoot 'scripts\smoke-console.ps1') (Join-Path $OutputDir 'scripts\') -Force
Copy-Item (Join-Path $repoRoot 'scripts\verify-service-admin.ps1') (Join-Path $OutputDir 'scripts\') -Force
Copy-Item (Join-Path $repoRoot 'docs\operations\stage10-packaging-verification.md') (Join-Path $OutputDir 'docs\') -Force
Copy-Item (Join-Path $repoRoot 'docs\operations\release-readiness.md') (Join-Path $OutputDir 'docs\') -ErrorAction SilentlyContinue
Copy-Item (Join-Path $repoRoot 'README.md') (Join-Path $OutputDir 'README.md') -Force

$checksumPath = Join-Path $OutputDir 'SHA256SUMS.txt'
Get-ChildItem -Path $OutputDir -Recurse -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' } | ForEach-Object {
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLowerInvariant()
    $rel = $_.FullName.Substring($OutputDir.Length).TrimStart('\','/')
    "$hash *$rel"
} | Set-Content -Path $checksumPath -Encoding UTF8

Write-Host "Paket hazir: $OutputDir" -ForegroundColor Green
Write-Host "Checksum: $checksumPath"
