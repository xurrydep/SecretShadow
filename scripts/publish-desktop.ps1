<#
.SYNOPSIS
    Publishes the SecretShadow desktop app (framework-dependent, Release).

.DESCRIPTION
    Self-contained/trim is OFF by default (safe default for WPF compatibility).
    Size optimizations can be evaluated separately in a final optimization stage.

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
$dotnet = if (Get-Command dotnet -ErrorAction SilentlyContinue) { 'dotnet' } elseif (Test-Path (Join-Path $env:USERPROFILE '.dotnet\dotnet.exe')) { Join-Path $env:USERPROFILE '.dotnet\dotnet.exe' } else { throw 'dotnet not found.' }
$project = Join-Path $repoRoot 'desktop\src\SecretShadow.App\SecretShadow.App.csproj'
$out = Join-Path $repoRoot ("artifacts\desktop\" + $Runtime)

$args = @('publish', $project, '-c', 'Release', '-r', $Runtime, '-o', $out)
if ($SelfContained) { $args += @('--self-contained', 'true') } else { $args += @('--self-contained', 'false') }

& $dotnet @args
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed ($LASTEXITCODE)" }

Write-Host "Desktop publish complete: $out" -ForegroundColor Green
