<#
.SYNOPSIS
    Yerel console smoke testi (yonetici gerekmez).
.DESCRIPTION
    Release (veya Debug) engine'i --console modunda baslatir, Named Pipe uzerinden
    temel komutlari dener ve kapatir.
#>
[CmdletBinding()]
param(
    [string]$EnginePath,
    [string]$PipeName = 'SecretShadowSmoke'
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $EnginePath) {
    $rel = Join-Path $repoRoot 'engine\target\release\secretshadow-engine.exe'
    $dbg = Join-Path $repoRoot 'engine\target\debug\secretshadow-engine.exe'
    if (Test-Path $rel) { $EnginePath = $rel } elseif (Test-Path $dbg) { $EnginePath = $dbg } else { throw 'Engine bulunamadi. Once build alin.' }
}
$EnginePath = (Resolve-Path -LiteralPath $EnginePath).Path
$data = Join-Path $env:TEMP ('opencode\ss-smoke-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $data | Out-Null
$pipe = "\\.\pipe\$PipeName"
$p = Start-Process -FilePath $EnginePath -ArgumentList @('--console','--data-dir',$data,'--pipe',$pipe) -PassThru -WindowStyle Hidden
try {
    Start-Sleep -Milliseconds 800
    $client = New-Object System.IO.Pipes.NamedPipeClientStream('.', $PipeName, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::Asynchronous)
    $client.Connect(5000)
    $sr = New-Object System.IO.StreamReader($client)
    $sw = New-Object System.IO.StreamWriter($client); $sw.AutoFlush = $true
    function Send($obj) { $sw.WriteLine(($obj | ConvertTo-Json -Compress -Depth 8)); return ($sr.ReadLine() | ConvertFrom-Json) }
    $status = Send @{v=1;id='s1';command='get_status'}
    $ping = Send @{v=1;id='p1';command='ping'}
    $policy = Send @{v=1;id='q1';command='get_quarantine_policy'}
    if (-not $status.ok) { throw "get_status basarisiz" }
    if (-not $ping.ok) { throw "ping basarisiz" }
    if (-not $policy.ok) { throw "get_quarantine_policy basarisiz" }
    Write-Host "SMOKE OK" -ForegroundColor Green
    Write-Host ("  status=" + $status.payload.mode + " pipe=" + $status.payload.ipc.pipeName)
    Write-Host ("  policy.autoQuarantine=" + $policy.payload.autoQuarantine + " requireConfirmation=" + $policy.payload.requireConfirmation)
    $client.Dispose()
}
finally {
    if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 200
    Remove-Item -Recurse -Force $data -ErrorAction SilentlyContinue
}
