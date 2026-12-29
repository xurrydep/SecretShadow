<#
.SYNOPSIS
    SecretShadowEngine Windows servisini durdurur ve kaldirir.

.DESCRIPTION
    Yonetici (Administrator) yetkisi gerektirir. Servisi durdurur, SCM
    kaydini siler ve kaydin kaldirilmasini bekler.

    Veri dizini (veritabani, gunlukler, yapilandirma) VARSAYILAN OLARAK
    SILINMEZ; adli/teshis verisi korunur. Silmek icin -RemoveData kullanin
    ( yalnizca servis kaydindaki veri dizini silinir ).

.PARAMETER RemoveData
    Servis kaldirildiktan sonra veri dizinini de siler. Varsayilan: kapali.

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
    throw "Bu betik yonetici olarak calistirilmalidir (PowerShell'i 'Run as administrator' ile acin)."
}

$service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
$dataDir = $null

if ($service) {
    # Kayitli veri dizinini servis komut satirindan oku (yalnizca -RemoveData icin).
    $cim = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
    if ($cim -and $cim.PathName -match '--data-dir\s+"([^"]+)"') {
        $dataDir = $Matches[1]
    }
    elseif ($cim -and $cim.PathName -match '--data-dir\s+(\S+)') {
        $dataDir = $Matches[1]
    }

    if ($service.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        Write-Host "Servis durduruluyor..."
        Stop-Service -Name $serviceName -Force
        $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(20))
    }

    Write-Host "Servis kaydi siliniyor..."
    & sc.exe delete $serviceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe delete basarisiz oldu (cikis kodu $LASTEXITCODE)."
    }

    # SCM kaydi bazen birkac saniye icinde kalkar; servis artik gorunmeyene kadar bekle.
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Service -Name $serviceName -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 250
    }
    if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
        Write-Warning "Servis silme islemi bekliyor (acik dosya tutamaclari olabilir). Biraz sonra 'sc.exe query $serviceName' ile kontrol edin."
    }
    else {
        Write-Host "SecretShadowEngine kaldirildi." -ForegroundColor Green
    }
}
else {
    Write-Host "SecretShadowEngine kurulu degil; kaldirilacak servis yok."
}

if ($RemoveData) {
    if ($dataDir -and (Test-Path -LiteralPath $dataDir)) {
        Write-Host "Veri dizini siliniyor: $dataDir"
        Remove-Item -LiteralPath $dataDir -Recurse -Force
    }
    else {
        Write-Host "Silinecek kayitli veri dizini bulunamadi veya zaten yok."
    }
}
elseif ($dataDir) {
    Write-Host "Veri dizini korundu: $dataDir (silmek icin -RemoveData kullanin)."
}
