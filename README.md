# SecretShadow

**See What Antivirus Can't.**

SecretShadow, Windows 10/11 için geliştirilmiş yerel (local-only) güvenlik ve tehdit analiz platformudur.
Amaç; antivirüslerin kaçırabildiği şüpheli davranışları/dosyaları görünür kılmak, açıklanabilir risk sinyalleri üretmek ve kullanıcıya kanıt temelli karar desteği sunmaktır.

> **Durum:** MVP geliştirme aşamaları (1–12) tamamlandı. Otomatik karantina/silme yoktur; yüksek riskli aksiyonlar kullanıcı onayı ile çalışır.

## Ne yapar?
- **Rust motoru (Windows servisi / console modu):** dosya izleme, statik analiz, risk/korelasyon, süreç izleme, karantina.
- **WPF masaüstü istemcisi (.NET):** motor durumunu, olayları, riskleri, süreçleri ve karantinayı gösterir.
- **Yerel IPC:** Named Pipe + JSON-lines (yalnızca yerel, DACL kısıtlı).
- **Kalıcı veri:** SQLite (WAL) — olaylar, analizler, risk değerlendirmeleri, süreç/korelasyon, karantina kayıtları.
- **Güvenlik varsayılanı:** otomatik silme yok, otomatik karantina yok, bulut/uzaktan yükleme yok.

## Mimari (özet)
- `engine/` — Rust workspace (`ss_service`, `ss_ipc`, `ss_db`, `ss_file_monitor`, `ss_file_analyzer`, `ss_risk`, `ss_process` vb.)
- `desktop/` — C#/.NET WPF istemcisi + IPC client + contracts
- `scripts/` — build/release/publish/smoke/servis kurulum betikleri
- `docs/` — mimari, IPC protokolü, operasyon notları
- `installer/` — Inno Setup installer kaynağı (imzasız)

## Gereksinimler

| Araç | Sürüm | Not |
| --- | --- | --- |
| İşletim sistemi | Windows 10/11 x64 | Yalnızca Windows hedeflenir |
| Rust | 1.85+ (öneri: stable) | `cargo`, `rustc` PATH'te |
| .NET SDK | 10.0+ | `dotnet` PATH'te |
| Yönetici yetkisi | Yalnızca servis kurulumu için | Console modu admin gerektirmez |

## Hızlı Başlangıç (geliştirici)

```powershell
# 1) Derle (release)
.\scripts\build-release.ps1

# 2) Console smoke testi (admin gerekmez)
.\scripts\smoke-console.ps1
```

Motoru manuel console modda çalıştırmak için:
```powershell
.\engine\target\release\secretshadow-engine.exe --console
```

Desktop UI (geliştirme):
```powershell
dotnet run --project .\desktop\src\SecretShadow.App\SecretShadow.App.csproj
```

## Windows Servisi Kurulumu (Yönetici PowerShell)

```powershell
.\scripts\build-release.ps1
.\scripts\install-service.ps1
.\scripts\verify-service-admin.ps1
```

Kaldırma:
```powershell
.\scripts\uninstall-service.ps1          # veri korunur
.\scripts\uninstall-service.ps1 -RemoveData
```

## Release Paketi / Kurulum

- **GitHub Release (ZIP):** Actions workflow (`.github/workflows/release.yml`) tag (`v*`) ile `SecretShadow-win-x64.zip` + SHA256 üretir.
- **Yerel paket üretimi:**
  ```powershell
  .\scripts\build-release.ps1
  .\scripts\publish-desktop.ps1
  .\scripts\package-release.ps1
  ```
- **Installer (imzasız, kaynak):** `installer/SecretShadow.iss` (Inno Setup 6 ile derlenir).

> Not: Kod imzalama yoktur; SmartScreen uyarısı görülebilir. Servis kurulumu admin ister.

## Güvenlik Notları
- Yerel-only: veri dışarı gönderilmez.
- Named Pipe erişimi DACL ile sınırlandırılır.
- Karantina taşıma işlemidir; geri alma desteklenir; otomatik aksiyon yok.
- Yüksek riskli işlemler kullanıcı onayı ile.

## Dokümanlar
- [IPC Protokolü](docs/api/ipc-protocol.md)
- [Aşama 6 - Karantina](docs/architecture/stage6-quarantine-hardening.md)
- [Aşama 8 - Push/Politika](docs/architecture/stage8-realtime-quarantine-policy.md)
- [Aşama 9 - Push genişletme](docs/architecture/stage9-push-policy-ui.md)
- [Aşama 10 - Paketleme/doğrulama](docs/operations/stage10-packaging-verification.md)
- [Release hazırlık / kurulum](docs/operations/release-readiness.md)

## Kapsam Dışı (MVP)
- Otomatik karantina/silme
- Kernel driver
- Ağ/registry izleme
- Bulut/uzaktan yükleme
## Depo YapÄ±sÄ±

```text
SecretShadow/
â”œâ”€â”€ engine/                       Rust Ã§alÄ±ÅŸma alanÄ± (workspace)
â”‚   â”œâ”€â”€ Cargo.toml
â”‚   â””â”€â”€ crates/
â”‚       â”œâ”€â”€ ss_core/              yapÄ±landÄ±rma, hata, model, bulgu, gÃ¼nlÃ¼kleme, sÃ¼rÃ¼m
â”‚       â”œâ”€â”€ ss_db/                SQLite eriÅŸimi, migration'lar, olay ve dosya deposu
â”‚       â”œâ”€â”€ ss_ipc/               Named Pipe sunucusu, protokol tipleri, DACL/gÃ¼venlik
â”‚       â”œâ”€â”€ ss_magic/             sihirli bayt ile gerÃ§ek dosya tÃ¼rÃ¼ tanÄ±ma
â”‚       â”œâ”€â”€ ss_hash/              SHA-256, SHA-512, BLAKE3 ve entropi
â”‚       â”œâ”€â”€ ss_pe/                PE baÅŸlÄ±k/section/import incelemesi
â”‚       â”œâ”€â”€ ss_signature/         Ã§evrimdÄ±ÅŸÄ± WinVerifyTrust Authenticode kontrolÃ¼
â”‚       â”œâ”€â”€ ss_scripts/           PowerShell, VBScript, batch, JS, LNK/URL analizi
â”‚       â”œâ”€â”€ ss_documents/         Office/OLE, PDF, RTF, MSI/MSIX belge analizi
â”‚       â”œâ”€â”€ ss_archive/           ZIP/TAR/GZIP envanteri (ayÄ±ÅŸtÄ±rma yapmadan)
â”‚       â”œâ”€â”€ ss_file_analyzer/     analiz hattÄ± ve sÄ±nÄ±rlÄ± kaynak denetimi
â”‚       â”œâ”€â”€ ss_file_monitor/      notify tabanlÄ±, debounce'lu dosya izleyici
â”‚       â”œâ”€â”€ ss_correlation/       zamansal/klasÃ¶r bazlÄ± aÃ§Ä±klanabilir korelasyon
â”‚       â”œâ”€â”€ ss_risk/              sÄ±nÄ±rlÄ±, aÃ§Ä±klanabilir risk puanlamasÄ±
â”‚       â”œâ”€â”€ ss_process/          kullanÄ±cÄ± modu sÃ¼reÃ§/oturum izleme (Toolhelp32)
â”‚       â””â”€â”€ ss_service/           secretshadow-engine ikilisi, komut iÅŸleyici, servis/console
â”œâ”€â”€ desktop/                      .NET Ã§Ã¶zÃ¼mÃ¼ (SecretShadow.slnx)
â”‚   â”œâ”€â”€ src/
â”‚   â”‚   â”œâ”€â”€ SecretShadow.Contracts/      IPC DTO'larÄ±, protokol sabitleri, JSON ayarlarÄ±
â”‚   â”‚   â”œâ”€â”€ SecretShadow.Client/         EngineClient (Named Pipe istemcisi)
â”‚   â”‚   â”œâ”€â”€ SecretShadow.ServiceControl/ SCM (ServiceController) sarmalayÄ±cÄ±sÄ±
â”‚   â”‚   â””â”€â”€ SecretShadow.App/            WPF kabuÄŸu (SecretShadow.exe)
â”‚   â””â”€â”€ tests/
â”‚       â””â”€â”€ SecretShadow.Client.Tests/   xUnit istemci testleri (sahte pipe sunucusu)
â”œâ”€â”€ scripts/
â”‚   â”œâ”€â”€ install-service.ps1       servisi kurar, veri dizini izinlerini kilitler, baÅŸlatÄ±r
â”‚   â””â”€â”€ uninstall-service.ps1     servisi durdurur/kaldÄ±rÄ±r (veri dizini korunur)
â”œâ”€â”€ docs/
â”‚   â”œâ”€â”€ architecture/stage2-infrastructure.md
â”‚   â”œâ”€â”€ architecture/stage3-file-analysis.md
â”‚   â”œâ”€â”€ architecture/stage4-correlation-risk.md
â”‚   â”œâ”€â”€ architecture/stage5-process-correlation.md
â”‚   â””â”€â”€ api/ipc-protocol.md
â”œâ”€â”€ .editorconfig
â”œâ”€â”€ .gitignore
â””â”€â”€ README.md
```

## HÄ±zlÄ± BaÅŸlangÄ±Ã§ (GeliÅŸtirme)

### 1. Motoru konsol modunda Ã§alÄ±ÅŸtÄ±rÄ±n

```powershell
cd engine
cargo run -p ss_service -- --console --data-dir "$env:LOCALAPPDATA\SecretShadowDev"
```

- VarsayÄ±lan veri dizini `%ProgramData%\SecretShadow`'dÄ±r; standart kullanÄ±cÄ± buraya
  yazamayabilir. GeliÅŸtirme iÃ§in `--data-dir` ile yazÄ±labilir bir dizin verin.
- VarsayÄ±lan boru adÄ±: `\\.\pipe\SecretShadow.Engine`.
- Durdurmak iÃ§in `Ctrl+C`. Motor `Engine stopped` olayÄ±nÄ± ve denetim kaydÄ±nÄ± yazÄ±p Ã§Ä±kar.
- Ä°lk Ã§alÄ±ÅŸtÄ±rmada veri dizininde `config.json`, `secretshadow.db` ve `logs\` oluÅŸur.

YardÄ±mcÄ± bayraklar: `--help`, `--version`, `--config <yol>`, `--pipe <\\.\pipe\Ad>`.

### 2. MasaÃ¼stÃ¼ kabuÄŸunu Ã§alÄ±ÅŸtÄ±rÄ±n

```powershell
dotnet run --project desktop\src\SecretShadow.App
```

Pencere aÃ§Ä±lÄ±ÅŸta motora baÄŸlanmayÄ± dener, durumu ve son 25 olayÄ± gÃ¶sterir. Motor kapalÄ±ysa
hata mesajÄ± ve `Yenile` dÃ¼ÄŸmesi gÃ¶rÃ¼nÃ¼r; motoru baÅŸlattÄ±ktan sonra `Yenile`'ye basÄ±n.
FarklÄ± bir boruya baÄŸlanmak iÃ§in `SECRETSHADOW_PIPE` ortam deÄŸiÅŸkenini kullanÄ±n.

### 3. Testler

```powershell
# Rust: birim + entegrasyon + uÃ§tan uca (gerÃ§ek motor + gerÃ§ek boru + SQLite)
cd engine
cargo test --workspace
cargo clippy --workspace --all-targets

# .NET: DTO ve EngineClient testleri (sahte Named Pipe sunucusu)
dotnet test desktop\SecretShadow.slnx
```

## Windows Servisi Olarak Kurulum

Ã–nce sÃ¼rÃ¼m derlemesini alÄ±n:

```powershell
cd engine
cargo build --release -p ss_service
```

ArdÄ±ndan **yÃ¶netici** PowerShell'de (ExecutionPolicy kÄ±sÄ±tlÄ±ysa `-ExecutionPolicy Bypass`):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-service.ps1
```

Betik:

1. `engine\target\release\secretshadow-engine.exe` dosyasÄ±nÄ± doÄŸrular,
2. `%ProgramData%\SecretShadow` dizinini oluÅŸturur ve kalÄ±tÄ±mÄ± kapatÄ±p yalnÄ±zca
   `SYSTEM` ve `Administrators` iÃ§in tam eriÅŸim bÄ±rakÄ±r,
3. `SecretShadowEngine` servisini `Automatic` baÅŸlangÄ±Ã§la kaydeder
   (`"<exe>" --data-dir "<dizin>"`),
4. hata durumunda 5 sn / 15 sn / 60 sn sonra yeniden baÅŸlatma politikasÄ± ekler,
5. servisi baÅŸlatÄ±r ve `Running` olmasÄ±nÄ± bekler.

KaldÄ±rma (veri dizini varsayÄ±lan olarak **korunur**):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall-service.ps1
# veri dizinini de silmek iÃ§in:
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall-service.ps1 -RemoveData
```

Kurulum betiÄŸi yÃ¶netici yetkisi ister; yÃ¶netici olmayan kabukta net bir hata verir.
Servis kaydÄ± yoksa `--console` olmadan Ã§alÄ±ÅŸtÄ±rÄ±lan motor SCM'ye baÄŸlanamaz ve
`--console` ipucuyla 1 koduyla Ã§Ä±kar. Bu makinede PowerShell tarafÄ±ndan `-ExecutionPolicy
Bypass` olmadan `.ps1` dosyalarÄ± engellenebilir; yukarÄ±daki Ã§aÄŸrÄ± biÃ§imi bunu aÅŸar.

## YapÄ±landÄ±rma

`<veri_dizini>\config.json` ilk Ã§alÄ±ÅŸtÄ±rmada varsayÄ±lan deÄŸerlerle oluÅŸturulur.
Bilinmeyen alanlar reddedilir; aralÄ±k dÄ±ÅŸÄ± deÄŸerler motoru baÅŸlatmaz.

```json
{
  "ipc": {
    "pipe_name": "\\\\.\\pipe\\SecretShadow.Engine",
    "max_message_bytes": 1048576,
    "max_connections": 8
  },
  "database": {
    "file_name": "secretshadow.db"
  },
  "logging": {
    "level": "info",
    "retention_days": 14
  },
  "monitoring": {
    "enabled": true,
    "watch_default_dirs": true,
    "extra_directories": [],
    "debounce_ms": 500,
    "queue_capacity": 256,
    "ignore_extensions": ["tmp", "temp", "partial", "crdownload", "lock", "ldb", "log", "db", "db-wal", "db-shm", "db-journal"],
    "ignore_prefixes": ["~$"],
    "recursive": true
  },
  "analysis": {
    "max_file_bytes": 134217728,
    "max_archive_expanded_bytes": 536870912,
    "max_archive_entries": 10000,
    "max_archive_depth": 3,
    "max_analysis_secs": 10,
    "concurrency": 2
  },
  "processMonitoring": {
    "enabled": true,
    "poll_interval_ms": 5000,
    "include_system": false,
    "max_processes": 2000
  }
}
```

| Ayar | SÄ±nÄ±r / kural |
| --- | --- |
| `ipc.pipe_name` | `\\.\pipe\` ile baÅŸlamalÄ±; ad kÄ±smÄ±nda `/` veya `\` olamaz. `--pipe` yalnÄ±zca Ã§alÄ±ÅŸma zamanÄ±nda geÃ§ersiz kÄ±lar, dosyaya yazÄ±lmaz. |
| `ipc.max_message_bytes` | 1024 â€“ 8 388 608 (varsayÄ±lan 1 MiB) |
| `ipc.max_connections` | 1 â€“ 64 (varsayÄ±lan 8) |
| `database.file_name` | Yol ayÄ±rÄ±cÄ± iÃ§ermeyen dÃ¼z dosya adÄ± |
| `logging.level` | `tracing` `EnvFilter` sÃ¶zdizimi; geÃ§ersizse `info`'ya dÃ¼ÅŸer |
| `logging.retention_days` | 1 â€“ 365 |
| `monitoring.enabled` | Dosya izleyiciyi aÃ§ar/kapatÄ±r (varsayÄ±lan `true`) |
| `monitoring.watch_default_dirs` | `%USERPROFILE%\Downloads`, `Desktop`, `Documents` ve geÃ§ici dizinleri izler |
| `monitoring.extra_directories` | Ek izlenecek dizin listesi; var olmayanlar atlanÄ±r |
| `monitoring.debounce_ms` | 50 â€“ 10 000 ms (varsayÄ±lan 500) |
| `monitoring.queue_capacity` | 16 â€“ 10 000 (varsayÄ±lan 256); taÅŸmada olay dÃ¼ÅŸÃ¼rÃ¼lÃ¼r ve sayÄ±lÄ±r |
| `monitoring.ignore_extensions` / `ignore_prefixes` | KÃ¼Ã§Ã¼k harf uzantÄ±/dosya adÄ± Ã¶neki filtreleri |
| `monitoring.recursive` | Alt dizinleri de izler (varsayÄ±lan `true`) |
| `analysis.max_file_bytes` | 1024 â€“ 1 GiB (varsayÄ±lan 128 MiB); Ã¼stÃ¼ `too_large` olarak atlanÄ±r, karma hesaplanmaz |
| `analysis.max_archive_expanded_bytes` | 1 MiB â€“ 8 GiB (varsayÄ±lan 512 MiB) |
| `analysis.max_archive_entries` | 1 â€“ 100 000 (varsayÄ±lan 10 000) |
| `analysis.max_archive_depth` | 0 â€“ 10 (varsayÄ±lan 3) |
| `analysis.max_analysis_secs` | 1 â€“ 300 sn (varsayÄ±lan 10) |
| `analysis.concurrency` | 1 â€“ 8 (varsayÄ±lan 2) |
| `processMonitoring.enabled` | KullanÄ±cÄ± modu sÃ¼reÃ§ izleme aÃ§ar/kapatÄ±r (varsayÄ±lan `true`) |
| `processMonitoring.poll_interval_ms` | 1000 â€“ 60000 (varsayÄ±lan 5000) |
| `processMonitoring.include_system` | Sistem sÃ¼reÃ§lerini izler (varsayÄ±lan `false`) |
| `processMonitoring.max_processes` | 100 â€“ 10000 (varsayÄ±lan 2000) |

Ã–ncelik: komut satÄ±rÄ± (`--data-dir`, `--config`, `--pipe`) â†’ ortam deÄŸiÅŸkenleri
(`SECRETSHADOW_DATA_DIR`, `SECRETSHADOW_LOG`) â†’ `config.json` â†’ varsayÄ±lanlar.

## GÃ¼venlik VarsayÄ±lanlarÄ± (AÅŸama 4)

- Boru yereldir: `PIPE_REJECT_REMOTE_CLIENTS` aÃ§Ä±ktÄ±r ve DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`
  ÅŸeklindedir; aÄŸ oturumlarÄ± `IU` grubunda deÄŸildir. BoÅŸ veya DACL'siz SDDL reddedilir.
- Ä°lk boru Ã¶rneÄŸi `first_pipe_instance` ile oluÅŸturulur; aynÄ± adda ikinci bir motor baÅŸlayamaz.
- Ä°stemci kimliÄŸi istek gÃ¶vdesinden deÄŸil, Ã§ekirdekten alÄ±nÄ±r:
  `GetNamedPipeClientProcessId` + `TokenElevation`. YÃ¼kseltilmiÅŸ yetki gerektiren komutlar
  tek bir kontrol noktasÄ±ndan geÃ§er (AÅŸama 2'de liste boÅŸtur).
- Her istek satÄ±rÄ± ayrÄ±ÅŸtÄ±rÄ±lmadan Ã¶nce boyut sÄ±nÄ±rÄ±na tabidir; aÅŸÄ±mda baÄŸlantÄ± kapanÄ±r.
- EÅŸzamanlÄ± baÄŸlantÄ± sayÄ±sÄ± atomik olarak sÄ±nÄ±rlandÄ±rÄ±lÄ±r.
- VeritabanÄ± yalnÄ±zca yapÄ±landÄ±rÄ±lmÄ±ÅŸ veri dizinindedir; servis kurulumunda bu dizine
  yalnÄ±zca `SYSTEM` ve `Administrators` eriÅŸir.
- HiÃ§bir veri dÄ±ÅŸarÄ± yÃ¼klenmez, hiÃ§bir dosya otomatik silinmez veya karantinaya
  alÄ±nmaz; bulgular yalnÄ±zca aÃ§Ä±klayÄ±cÄ± bilgidir, karar kullanÄ±cÄ±dadÄ±r.
- `WinVerifyTrust` tamamen Ã§evrimdÄ±ÅŸÄ±dÄ±r: iptal/CRL/OCSP aÄŸ sorgusu yapÄ±lmaz, yalnÄ±zca
  yerel sertifika deposu ve Ã¶nbellek kullanÄ±lÄ±r (`WTD_CACHE_ONLY_URL_RETRIEVAL`).
- ArÅŸivler diske ayÄ±ÅŸtÄ±rÄ±lmaz; yalnÄ±zca merkezi dizin/meta veri okunur, iÃ§ iÃ§e
  arÅŸivler ve gzip yÃ¼kleri bellek iÃ§inde sÄ±kÄ± sÄ±nÄ±rlarla incelenir.
- Ham dosya iÃ§eriÄŸi veya gizli deÄŸerler veritabanÄ±na yazÄ±lmaz; `file_analysis` yalnÄ±zca
  meta veri, karma, bulgu ve sÄ±nÄ±rlÄ± kanÄ±t Ã¶zeti tutar.
- Risk puanÄ± (0â€“100) kural tabanlÄ±, deterministik ve aÃ§Ä±klanabilir; kÃ¶tÃ¼ amaÃ§lÄ± yazÄ±lÄ±m hÃ¼kmÃ¼ veya
  otomatik mÃ¼dahale deÄŸildir. Her puan katkÄ±sÄ± `ruleId` ve TÃ¼rkÃ§e gerekÃ§e ile dÃ¶ner.

## DokÃ¼mantasyon

- [AÅŸama 2 â€” Temel AltyapÄ± Mimarisi](docs/architecture/stage2-infrastructure.md)
- [AÅŸama 3 â€” Dosya Analiz Motoru](docs/architecture/stage3-file-analysis.md)
- [AÅŸama 4 â€” Korelasyon ve Risk Motoru](docs/architecture/stage4-correlation-risk.md)
- [AÅŸama 5 â€” SÃ¼reÃ§/oturum Ä°zleme ve SÃ¼reÃ§â€“Dosya Korelasyonu](docs/architecture/stage5-process-correlation.md)
- [IPC ProtokolÃ¼ v1](docs/api/ipc-protocol.md)

## AÅŸama Durumu

| AÅŸama | Ä°Ã§erik | Durum |
| --- | --- | --- |
| 1 | Fizibilite ve mimari | TamamlandÄ± |
| 2 | Temel altyapÄ± | TamamlandÄ± |
| 3 | Dosya izleme ve statik dosya analiz motoru | TamamlandÄ± |
| 4 | Korelasyon, aÃ§Ä±klanabilir risk ve WPF risk gÃ¶rÃ¼nÃ¼mÃ¼ (bu depo) | TamamlandÄ± |
| 5 | SÃ¼reÃ§/oturum izleme (user-mode), sÃ¼reÃ§â€“dosya korelasyonu ve WPF sÃ¼reÃ§ gÃ¶rÃ¼nÃ¼mÃ¼ (bu depo) | TamamlandÄ± |
| 5+ | Karantina, tam tehdit arayÃ¼zÃ¼, sertleÅŸtirme | Devam ediyor (AÅŸama 6: karantina + geri alma + WPF uyarÄ±/listesi tamamlandÄ±) |