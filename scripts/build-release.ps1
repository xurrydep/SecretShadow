<#
.SYNOPSIS
    SecretShadow motorunu (release) ve desktop istemcisini derler.

.DESCRIPTION
    Yonetici gerekmez. Cikti yollarini yazdirir.

.EXAMPLE
    .\scripts\build-release.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$engineDir = Join-Path $repoRoot 'engine'
$dotnet = if (Get-Command dotnet -ErrorAction SilentlyContinue) { 'dotnet' } elseif (Test-Path (Join-Path $env:USERPROFILE '.dotnet\dotnet.exe')) { Join-Path $env:USERPROFILE '.dotnet\dotnet.exe' } else { throw 'dotnet bulunamadi.' }

Push-Location $engineDir
try {
    cargo build --release -p ss_service
    if ($LASTEXITCODE -ne 0) { throw "cargo build basarisiz ($LASTEXITCODE)" }
}
finally { Pop-Location }

& $dotnet build (Join-Path $repoRoot 'desktop\SecretShadow.slnx') -c Release
if ($LASTEXITCODE -ne 0) { throw "dotnet build basarisiz ($LASTEXITCODE)" }

Write-Host "Release build tamam." -ForegroundColor Green
Write-Host "  Engine : $(Join-Path $engineDir 'target\release\secretshadow-engine.exe')"
Write-Host "  Desktop: $(Join-Path $repoRoot 'desktop\src\SecretShadow.App\bin\Release\net10.0-windows\SecretShadow.exe')"
