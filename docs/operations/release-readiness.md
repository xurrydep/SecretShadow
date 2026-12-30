# Release Readiness (MVP)

## Tamamlanan (bu repoda dogrulanan)
- Rust engine + WPF desktop + Named Pipe JSON-lines IPC.
- Dosya izleme, statik analiz, risk/korelasyon, surec izleme.
- Karantina (tasi/geri al), kullanici onayi, otomatik karantina/silme yok.
- Push olay altyapisi (file/process/quarantine).
- Testler: `cargo test --workspace` green, `dotnet test` 19/19 green.
- Release build + console smoke dogrulandi.

## Bu ortamda yapilamayan ama gerekli son dogrulama (admin makine)
1. Yonetici PowerShell ile servis kurulumu:
   - `.\scripts\install-service.ps1`
2. Servis dogrulamasi:
   - `.\scripts\verify-service-admin.ps1`
3. Gerekirse kaldirma:
   - `.\scripts\uninstall-service.ps1`

Bu adimlar bu gelistirme shell'inde calistirilmadi (yonetici yok).

## Opsiyonel / dagitim icin onerilen
- Kod imzalama sertifikasi ile engine/exe imzalama (SmartScreen/kurumsal guven).
- Imzali installer/MSIX (opsiyonel).

## Kapsam disi (bilincli)
- Otomatik karantina/silme.
- Kernel driver.
- Ag/registry izleme.
- Bulut/uzaktan yukleme.
