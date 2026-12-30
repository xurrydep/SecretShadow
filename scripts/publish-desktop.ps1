<#
.SYNOPSIS
    SecretShadow desktop uygulamasini publish eder (framework-dependent, Release).

.DESCRIPTION
    Self-contained/trim varsayilan olarak KAPALI (WPF uyumlulugu icin guvenli varsayilan).
    Son optimizasyon asamasinda boyut ayarlari ayri degerlendirilir.

.EXAMPLE
    .\scripts\publish-desktop.ps1
    .\scripts\publish-desktop.ps1 -Runtime win-x64 -SelfContained
#>
[CmdletBinding()]
param(
    [string]$Runtime = 'win-x64',
    [switch]$SelfContained
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$dotnet = if (Get-Command dotnet -ErrorAction SilentlyContinue) { 'dotnet' } elseif (Test-Path (Join-Path $env:USERPROFILE '.dotnet\dotnet.exe')) { Join-Path $env:USERPROFILE '.dotnet\dotnet.exe' } else { throw 'dotnet bulunamadi.' }
$project = Join-Path $repoRoot 'desktop\src\SecretShadow.App\SecretShadow.App.csproj'
$out = Join-Path $repoRoot ("artifacts\desktop\" + $Runtime)

$args = @('publish', $project, '-c', 'Release', '-r', $Runtime, '-o', $out)
if ($SelfContained) { $args += @('--self-contained', 'true') } else { $args += @('--self-contained', 'false') }

& $dotnet @args
if ($LASTEXITCODE -ne 0) { throw "dotnet publish basarisiz ($LASTEXITCODE)" }

Write-Host "Desktop publish tamam: $out" -ForegroundColor Green
