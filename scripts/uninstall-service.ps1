<#
.SYNOPSIS
    Stops and removes the SecretShadowEngine Windows service.

.DESCRIPTION
    Requires Administrator privileges. Stops the service, deletes the SCM
    registration, and waits for removal.

    The data directory (database, logs, configuration) is NOT deleted by default;
    forensic/diagnostic data is preserved. Use -RemoveData to delete it
    (only the data directory recorded in the service command line is removed).

.PARAMETER RemoveData
    Also deletes the data directory after service removal. Default: off.

.EXAMPLE
    .\scripts\uninstall-service.ps1
    .\scripts\uninstall-service.ps1 -RemoveData
#>
[CmdletBinding()]
param(
    [switch]$RemoveData
)

$ErrorActionPreference = 'Stop'
$serviceName = 'SecretShadowEngine'

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdministrator)) {
    throw "This script must be run as Administrator (open PowerShell with 'Run as administrator')."
}

$service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
$dataDir = $null

if ($service) {
    # Read registered data directory from service command line (only for -RemoveData).
    $cim = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
    if ($cim -and $cim.PathName -match '--data-dir\s+"([^"]+)"') {
        $dataDir = $Matches[1]
    }
    elseif ($cim -and $cim.PathName -match '--data-dir\s+(\S+)') {
        $dataDir = $Matches[1]
    }

    if ($service.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        Write-Host "Stopping service..."
        Stop-Service -Name $serviceName -Force
        $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(20))
    }

    Write-Host "Deleting service registration..."
    & sc.exe delete $serviceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe delete failed (exit code $LASTEXITCODE)."
    }

    # SCM registration may take a few seconds to disappear; wait until service is no longer visible.
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Service -Name $serviceName -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 250
    }
    if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
        Write-Warning "Service deletion is pending (open handles may remain). Check later with: sc.exe query $serviceName"
    }
    else {
        Write-Host "SecretShadowEngine removed." -ForegroundColor Green
    }
}
else {
    Write-Host "SecretShadowEngine is not installed; nothing to remove."
}

if ($RemoveData) {
    if ($dataDir -and (Test-Path -LiteralPath $dataDir)) {
        Write-Host "Deleting data directory: $dataDir"
        Remove-Item -LiteralPath $dataDir -Recurse -Force
    }
    else {
        Write-Host "No registered data directory found to delete, or it does not exist."
    }
}
elseif ($dataDir) {
    Write-Host "Data directory preserved: $dataDir (use -RemoveData to delete)."
}
