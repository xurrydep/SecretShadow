<#
.SYNOPSIS
    SCM service verification on an admin machine (ADMIN REQUIRED).
.DESCRIPTION
    Verifies SecretShadowEngine service installation. Not executed in this dev shell;
    run in an Administrator PowerShell.
#>
[CmdletBinding()]
param(
    [string]$ExpectedDataDir = (Join-Path $env:ProgramData 'SecretShadow')
)

$ErrorActionPreference = 'Stop'
function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Test-IsAdministrator)) { throw "Administrator PowerShell required." }

$svc = Get-Service -Name SecretShadowEngine -ErrorAction Stop
Write-Host "Service status: $($svc.Status)"
if ($svc.Status -ne 'Running') { throw "Service is not Running." }

$cim = Get-CimInstance Win32_Service -Filter "Name='SecretShadowEngine'" -ErrorAction Stop
Write-Host "PathName: $($cim.PathName)"
Write-Host "StartMode: $($cim.StartMode)"

if (-not (Test-Path -LiteralPath $ExpectedDataDir)) { throw "Data dir not found: $ExpectedDataDir" }
Write-Host "DataDir OK: $ExpectedDataDir"
Write-Host "Logs: $(Join-Path $ExpectedDataDir 'logs')"

# Named pipe smoke (service running)
$client = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'SecretShadow.Engine', [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::Asynchronous)
$client.Connect(5000)
$sr = New-Object System.IO.StreamReader($client)
$sw = New-Object System.IO.StreamWriter($client); $sw.AutoFlush = $true
$sw.WriteLine('{"v":1,"id":"s1","command":"get_status"}')
$line = $sr.ReadLine()
$client.Dispose()
$r = $line | ConvertFrom-Json
if (-not $r.ok) { throw "get_status failed" }
Write-Host "IPC OK: mode=$($r.payload.mode) version=$($r.payload.engineVersion)" -ForegroundColor Green
Write-Host "SCM verification complete." -ForegroundColor Green
