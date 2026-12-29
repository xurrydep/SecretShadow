<#
.SYNOPSIS
    SecretShadow Engine'i Windows servisi olarak kurar ve baslatir.

.DESCRIPTION
    Yonetici (Administrator) yetkisi gerektirir. Sunlari yapar:
      1. Motor ikili dosyasini ve veri dizinini dogrular.
      2. Veri dizinini olusturur ve erisimi yalnizca SYSTEM + Administrators
         ile sinirlar (kalitsal izinler kapatilir).
      3. SecretShadowEngine servisini kaydeder (baslangic: Automatic).
      4. Basarisizlikta 5 sn / 15 sn / 60 sn araliklarla yeniden baslatma
         kurtarma politikasi ekler.
      5. Servisi baslatir ve Running durumuna gelmesini bekler.

.PARAMETER BinaryPath
    secretshadow-engine.exe yolu. Varsayilan: engine\target\release\secretshadow-engine.exe

.PARAMETER DataDir
    Motor veri dizini. Varsayilan: %ProgramData%\SecretShadow

.EXAMPLE
    .\scripts\install-service.ps1
    .\scripts\install-service.ps1 -BinaryPath C:\Tools\SecretShadow\secretshadow-engine.exe -DataDir D:\SSData

.NOTES
    Kaldirmak icin: .\scripts\uninstall-service.ps1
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
    throw "Bu betik yonetici olarak calistirilmalidir (PowerShell'i 'Run as administrator' ile acin)."
}

if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
    throw "Motor ikili dosyasi bulunamadi: $BinaryPath`nOnce 'cargo build --release -p ss_service' calistirin veya -BinaryPath verin."
}
$BinaryPath = (Resolve-Path -LiteralPath $BinaryPath).Path

if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
    throw "'$serviceName' servisi zaten kurulu. Once .\scripts\uninstall-service.ps1 calistirin."
}

# 1) Veri dizini: yalnizca SYSTEM ve Administrators erisebilir.
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
$DataDir = (Resolve-Path -LiteralPath $DataDir).Path
& icacls.exe $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Veri dizini izinleri ayarlanamadi: $DataDir"
}

# 2) Servis kaydi. Argumanlar service Main'e degil, dogrudan motora gider.
$quotedBinary = '"' + $BinaryPath + '"'
$quotedDataDir = '"' + $DataDir + '"'
New-Service -Name $serviceName `
    -BinaryPathName "$quotedBinary --data-dir $quotedDataDir" `
    -DisplayName 'SecretShadow Engine' `
    -Description 'SecretShadow gercek zamanli guvenlik ve tehdit analizi motoru.' `
    -StartupType Automatic | Out-Null

# 3) Hata durumunda kurtarma: 5 sn, 15 sn, 60 sn sonra yeniden baslat; sayaci 1 gunde sifirla.
& sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Warning "Servis kurtarma politikasi eklenemedi (servis yine de kuruldu)."
}

# 4) Baslat ve Running olmasini bekle.
try {
    Start-Service -Name $serviceName
    $service = Get-Service -Name $serviceName
    $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(20))
}
catch {
    $svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    $state = if ($svc) { $svc.Status } else { 'bilinmiyor' }
    throw "Servis baslatilamadi (durum: $state). Ayrintilar icin: Get-WinEvent -LogName Application -MaxEvents 20 | Where-Object ProviderName -eq 'SecretShadowEngine'`n$($_.Exception.Message)"
}

Write-Host "SecretShadowEngine kuruldu ve calisiyor." -ForegroundColor Green
Write-Host "  Ikili dosya : $BinaryPath"
Write-Host "  Veri dizini : $DataDir"
Write-Host "  Gunlukler   : $(Join-Path $DataDir 'logs')"
Write-Host "  Boru adi    : \\.\pipe\SecretShadow.Engine (varsayilan)"
