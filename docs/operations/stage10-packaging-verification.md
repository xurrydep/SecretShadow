# Asama 10 - Paketleme, Kurulum ve Dogrulama (Sertlestirme)

## Kapsam
- Release build/publish scriptleri eklendi.
- Servis kurulumu/kaldirma adimlari ve dogrulama kontrol listesi belgelendi.
- Guvenlik/varsayilanlar gozden gecirildi (dokumantasyon).

## Build / Publish (bu shell'de dogrulanabilir)

### Motor (release)
```powershell
cd engine
cargo build --release -p ss_service
# cikti: engine\target\release\secretshadow-engine.exe
```

### Desktop (Release build)
```powershell
dotnet build desktop\SecretShadow.slnx -c Release
```

### Desktop publish (framework-dependent, guvenli varsayilan)
```powershell
.\scripts\publish-desktop.ps1
# cikti: artifacts\desktop\win-x64\
```
Not: Self-contained/trim varsayilan olarak kapali (WPF uyumu). Boyut optimizasyonu "Son Optimizasyon Asamasi"nda.

### Tek komut (release build)
```powershell
.\scripts\build-release.ps1
```

## Windows Servisi Kurulum (YONETICI GEREKIR - bu shell'de calistirilmadi)

> Bu adimlar yonetici PowerShell gerektirir. Bu gelistirme shell'inde SCM dogrulamasi yapilmamistir.

1. Release motoru derle: `.\scripts\build-release.ps1`
2. Servisi kur (Administrator PowerShell): `.\scripts\install-service.ps1`
   - Varsayilan ikili: `engine\target\release\secretshadow-engine.exe`
   - Varsayilan veri dizini: `%ProgramData%\SecretShadow`
3. Durum kontrolu: `Get-Service SecretShadowEngine` / `sc.exe query SecretShadowEngine`
4. Log kontrolu: `%ProgramData%\SecretShadow\logs\`
5. Durdur/kaldir: `.\scripts\uninstall-service.ps1` (veri korunur) / `-RemoveData` (veriyi de siler)

## Guvenlik Varsayilanlari
- Named Pipe: yerel-only, DACL sinirli (SYSTEM/Administrators/Interactive).
- IPC: JSON-lines, boyut siniri, surum kontrolu, strict payload dogrulamasi.
- Karantina: tasima (rename) + cross-volume fallback; otomatik karantina/silme yok; kullanici onayi gerekli.
- DB/log/data: `%ProgramData%\SecretShadow` (servis) / yerel data dir (console); install script ACL kisitlar.
- Bounded channels / backpressure: monitor ve IPC tarafinda mevcut.

## Dogrulama Kontrol Listesi
- [x] `cargo fmt --all`
- [x] `cargo clippy --workspace --all-targets -- -D warnings`
- [x] `cargo test --workspace`
- [x] `dotnet build desktop\SecretShadow.slnx` (Debug)
- [x] `dotnet test desktop\SecretShadow.slnx`
- [x] `cargo build --release -p ss_service`
- [x] `dotnet build desktop\SecretShadow.slnx -c Release`
- [x] `secretshadow-engine.exe --console` smoke (get_status/ping/get_quarantine_policy)
- [ ] SCM install/start/stop (admin gerekli - bu shell'de yapilmadi)

## Son Optimizasyon Asamasi (planlandi, en son)
- `cargo clean` / `bin` `obj` temizligi (disk geri kazanimi).
- Rust release profili optimizasyonu (strip/LTO/codegen-units) - uyumluluk testleriyle.
- .NET publish boyut ayarlari (WPF uyumu test edilerek; trim/single-file opsiyonel).
- Artifact/git hijyeni ve son dokuman gozden gecirme.
