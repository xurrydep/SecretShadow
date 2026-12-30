<#
.SYNOPSIS
    Installs and starts SecretShadow Engine as a Windows service.

.DESCRIPTION
    Requires Administrator privileges. Performs:
      1. Validates the engine binary and data directory.
      2. Creates the data directory and restricts access to SYSTEM + Administrators only
         (inherited permissions are removed).
      3. Registers the SecretShadowEngine service (startup: Automatic).
      4. Adds a recovery policy to restart on failure after 5s / 15s / 60s.
      5. Starts the service and waits for it to reach Running state.

.PARAMETER BinaryPath
    Path to secretshadow-engine.exe. Default: engine\target\release\secretshadow-engine.exe

.PARAMETER DataDir
    Engine data directory. Default: %ProgramData%\SecretShadow

.EXAMPLE
    .\scripts\install-service.ps1
    .\scripts\install-service.ps1 -BinaryPath C:\Tools\SecretShadow\secretshadow-engine.exe -DataDir D:\SSData

.NOTES
    To uninstall: .\scripts\uninstall-service.ps1
#>
[CmdletBinding()]
param(
    [string]$BinaryPath,
    [string]$DataDir = (Join-Path $env:ProgramData 'SecretShadow')
)

$ErrorActionPreference = 'Stop'
$serviceName = 'SecretShadowEngine'
$repoRoot = Split-Path -Parent $PSScriptRoot

if (-not $BinaryPath) {
    $BinaryPath = Join-Path $repoRoot 'engine\target\release\secretshadow-engine.exe'
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdministrator)) {
    throw "This script must be run as Administrator (open PowerShell with 'Run as administrator')."
}

if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
    throw "Engine binary not found: $BinaryPath`nRun 'cargo build --release -p ss_service' first or provide -BinaryPath."
}
$BinaryPath = (Resolve-Path -LiteralPath $BinaryPath).Path

if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
    throw "'$serviceName' service is already installed. Run .\scripts\uninstall-service.ps1 first."
}

# 1) Data directory: accessible only by SYSTEM and Administrators.
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
$DataDir = (Resolve-Path -LiteralPath $DataDir).Path
& icacls.exe $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Failed to set data directory permissions: $DataDir"
}

# 2) Service registration. Arguments go directly to the engine, not to service Main.
$quotedBinary = '"' + $BinaryPath + '"'
$quotedDataDir = '"' + $DataDir + '"'
New-Service -Name $serviceName `
    -BinaryPathName "$quotedBinary --data-dir $quotedDataDir" `
    -DisplayName 'SecretShadow Engine' `
    -Description 'SecretShadow real-time security and threat analysis engine.' `
    -StartupType Automatic | Out-Null

# 3) Recovery on failure: restart after 5s, 15s, 60s; reset counter after 1 day.
& sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Warning "Could not configure service recovery policy (service was still installed)."
}

# 4) Start and wait for Running.
try {
    Start-Service -Name $serviceName
    $service = Get-Service -Name $serviceName
    $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(20))
}
catch {
    $svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    $state = if ($svc) { $svc.Status } else { 'unknown' }
    throw "Service failed to start (state: $state). For details: Get-WinEvent -LogName Application -MaxEvents 20 | Where-Object ProviderName -eq 'SecretShadowEngine'`n$($_.Exception.Message)"
}

Write-Host "SecretShadowEngine installed and running." -ForegroundColor Green
Write-Host "  Binary    : $BinaryPath"
Write-Host "  Data dir  : $DataDir"
Write-Host "  Logs      : $(Join-Path $DataDir 'logs')"
Write-Host "  Pipe name : \\.\pipe\SecretShadow.Engine (default)"
