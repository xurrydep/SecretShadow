<#
.SYNOPSIS
    Admin makinede SCM servis dogrulamasi (YONETICI GEREKIR).
.DESCRIPTION
    Bu betik SecretShadowEngine servis kurulumunu dogrular. Bu gelistirme shell'inde
    calistirilmamistir; yonetici PowerShell'de calistirin.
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
if (-not (Test-IsAdministrator)) { throw "Yonetici PowerShell gerekli." }

$svc = Get-Service -Name SecretShadowEngine -ErrorAction Stop
Write-Host "Service status: $($svc.Status)"
if ($svc.Status -ne 'Running') { throw "Servis Running degil." }

$cim = Get-CimInstance Win32_Service -Filter "Name='SecretShadowEngine'" -ErrorAction Stop
Write-Host "PathName: $($cim.PathName)"
Write-Host "StartMode: $($cim.StartMode)"

if (-not (Test-Path -LiteralPath $ExpectedDataDir)) { throw "Data dir yok: $ExpectedDataDir" }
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
if (-not $r.ok) { throw "get_status basarisiz" }
Write-Host "IPC OK: mode=$($r.payload.mode) version=$($r.payload.engineVersion)" -ForegroundColor Green
Write-Host "SCM dogrulamasi tamam." -ForegroundColor Green
