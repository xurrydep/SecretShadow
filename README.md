# SecretShadow

**See What Antivirus Can't.**

SecretShadow is a local-only security and threat analysis platform for Windows 10/11.
It is designed to surface suspicious files and behaviors that traditional antivirus may miss, produce explainable risk signals, and give users evidence-based decision support.

> **Status:** MVP stages (1–12) completed. No automatic quarantine/delete. No cloud upload. High-risk actions require explicit user confirmation.

## What it does
- **Rust engine (Windows service / console mode):** file monitoring, static analysis, risk/correlation, process monitoring, quarantine.
- **WPF desktop client (.NET):** shows engine status, events, risks, processes, and quarantine state.
- **Local IPC:** Named Pipes + JSON-lines (local only, DACL restricted).
- **Persistent storage:** SQLite (WAL) for events, analyses, risk assessments, process/correlation data, and quarantine records.
- **Safety defaults:** no auto-delete, no auto-quarantine, no remote upload.

## Architecture (overview)
- `engine/` — Rust workspace (`ss_service`, `ss_ipc`, `ss_db`, `ss_file_monitor`, `ss_file_analyzer`, `ss_risk`, `ss_process`, etc.)
- `desktop/` — C#/.NET WPF client + IPC client + contracts
- `scripts/` — build/release/publish/smoke/service scripts
- `docs/` — architecture, IPC protocol, operations notes
- `installer/` — Inno Setup installer source (unsigned)

## Requirements

| Tool | Version | Notes |
| --- | --- | --- |
| OS | Windows 10/11 x64 | Windows-only target |
| Rust | 1.85+ (stable recommended) | `cargo`, `rustc` on PATH |
| .NET SDK | 10.0+ | `dotnet` on PATH |
| Admin rights | Service install only | Console mode does not require admin |

## Quick Start (developer)

```powershell
# 1) Build (release)
.\scripts\build-release.ps1

# 2) Console smoke test (no admin)
.\scripts\smoke-console.ps1
```

Run engine manually (console mode):
```powershell
.\engine\target\release\secretshadow-engine.exe --console
```

Run desktop UI (dev):
```powershell
dotnet run --project .\desktop\src\SecretShadow.App\SecretShadow.App.csproj
```

## Windows Service Install (Administrator PowerShell)

```powershell
.\scripts\build-release.ps1
.\scripts\install-service.ps1
.\scripts\verify-service-admin.ps1
```

Uninstall:
```powershell
.\scripts\uninstall-service.ps1          # keeps data
.\scripts\uninstall-service.ps1 -RemoveData
```

## Release Package / Installer

- **GitHub Release (ZIP):** Actions workflow (`.github/workflows/release.yml`) builds on tag (`v*`) and uploads `SecretShadow-win-x64.zip` + SHA256.
- **Local package build:**
  ```powershell
  .\scripts\build-release.ps1
  .\scripts\publish-desktop.ps1
  .\scripts\package-release.ps1
  ```
- **Installer source (unsigned):** `installer/SecretShadow.iss` (build with Inno Setup 6).

> Note: Binaries are unsigned. SmartScreen may warn. Service install requires admin.

## Security Notes
- Local-only: no cloud upload.
- Named Pipe access restricted by DACL.
- Quarantine is a move (with restore). No auto actions.
- High-risk actions require user confirmation.

## Documentation
- [IPC Protocol](docs/api/ipc-protocol.md)
- [Stage 6 - Quarantine](docs/architecture/stage6-quarantine-hardening.md)
- [Stage 8 - Realtime/Policy](docs/architecture/stage8-realtime-quarantine-policy.md)
- [Stage 9 - Push/Policy UI](docs/architecture/stage9-push-policy-ui.md)
- [Stage 10 - Packaging/Verification](docs/operations/stage10-packaging-verification.md)
- [Release Readiness](docs/operations/release-readiness.md)

## Out of Scope (MVP)
- Automatic quarantine/delete
- Kernel driver
- Network/registry monitoring
- Cloud/remote upload
```

Motoru manuel console modda Ã§alÄ±ÅŸtÄ±rmak iÃ§in:
```powershell
.\engine\target\release\secretshadow-engine.exe --console
```

Desktop UI (geliÅŸtirme):
```powershell
dotnet run --project .\desktop\src\SecretShadow.App\SecretShadow.App.csproj
```

## Windows Servisi Kurulumu (YÃ¶netici PowerShell)

```powershell
.\scripts\build-release.ps1
.\scripts\install-service.ps1
.\scripts\verify-service-admin.ps1
```

KaldÄ±rma:
```powershell
.\scripts\uninstall-service.ps1          # veri korunur
.\scripts\uninstall-service.ps1 -RemoveData
```

## Release Paketi / Kurulum

- **GitHub Release (ZIP):** Actions workflow (`.github/workflows/release.yml`) tag (`v*`) ile `SecretShadow-win-x64.zip` + SHA256 Ã¼retir.
- **Yerel paket Ã¼retimi:**
  ```powershell
  .\scripts\build-release.ps1
  .\scripts\publish-desktop.ps1
  .\scripts\package-release.ps1
  ```
- **Installer (imzasÄ±z, kaynak):** `installer/SecretShadow.iss` (Inno Setup 6 ile derlenir).

> Not: Kod imzalama yoktur; SmartScreen uyarÄ±sÄ± gÃ¶rÃ¼lebilir. Servis kurulumu admin ister.

## GÃ¼venlik NotlarÄ±
- Yerel-only: veri dÄ±ÅŸarÄ± gÃ¶nderilmez.
- Named Pipe eriÅŸimi DACL ile sÄ±nÄ±rlandÄ±rÄ±lÄ±r.
- Karantina taÅŸÄ±ma iÅŸlemidir; geri alma desteklenir; otomatik aksiyon yok.
- YÃ¼ksek riskli iÅŸlemler kullanÄ±cÄ± onayÄ± ile.

## DokÃ¼manlar
- [IPC ProtokolÃ¼](docs/api/ipc-protocol.md)
- [AÅŸama 6 - Karantina](docs/architecture/stage6-quarantine-hardening.md)
- [AÅŸama 8 - Push/Politika](docs/architecture/stage8-realtime-quarantine-policy.md)
- [AÅŸama 9 - Push geniÅŸletme](docs/architecture/stage9-push-policy-ui.md)
- [AÅŸama 10 - Paketleme/doÄŸrulama](docs/operations/stage10-packaging-verification.md)
- [Release hazÄ±rlÄ±k / kurulum](docs/operations/release-readiness.md)

## Kapsam DÄ±ÅŸÄ± (MVP)
- Otomatik karantina/silme
- Kernel driver
- AÄŸ/registry izleme
- Bulut/uzaktan yÃ¼kleme
## Depo YapÃ„Â±sÃ„Â±

```text
SecretShadow/
Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ engine/                       Rust ÃƒÂ§alÃ„Â±Ã…Å¸ma alanÃ„Â± (workspace)
Ã¢â€â€š   Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ Cargo.toml
Ã¢â€â€š   Ã¢â€â€Ã¢â€â‚¬Ã¢â€â‚¬ crates/
Ã¢â€â€š       Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ ss_core/              yapÃ„Â±landÃ„Â±rma, hata, model, bulgu, gÃƒÂ¼nlÃƒÂ¼kleme, sÃƒÂ¼rÃƒÂ¼m
Ã¢â€â€š       Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ ss_db/                SQLite eriÃ…Å¸imi, migration'lar, olay ve dosya deposu
Ã¢â€â€š       Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ ss_ipc/               Named Pipe sunucusu, protokol tipleri, DACL/gÃƒÂ¼venlik
Ã¢â€â€š       Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ ss_magic/             sihirli bayt ile gerÃƒÂ§ek dosya tÃƒÂ¼rÃƒÂ¼ tanÃ„Â±ma
Ã¢â€â€š       Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ ss_hash/              SHA-256, SHA-512, BLAKE3 ve entropi
Ã¢â€â€š       Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ ss_pe/                PE baÃ…Å¸lÃ„Â±k/section/import incelemesi
Ã¢â€â€š       Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ ss_signature/         ÃƒÂ§evrimdÃ„Â±Ã…Å¸Ã„Â± WinVerifyTrust Authenticode kontrolÃƒÂ¼
Ã¢â€â€š       Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ ss_scripts/           PowerShell, VBScript, batch, JS, LNK/URL analizi
Ã¢â€â€š       Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ ss_documents/         Office/OLE, PDF, RTF, MSI/MSIX belge analizi
Ã¢â€â€š       Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ ss_archive/           ZIP/TAR/GZIP envanteri (ayÃ„Â±Ã…Å¸tÃ„Â±rma yapmadan)
Ã¢â€â€š       Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ ss_file_analyzer/     analiz hattÃ„Â± ve sÃ„Â±nÃ„Â±rlÃ„Â± kaynak denetimi
Ã¢â€â€š       Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ ss_file_monitor/      notify tabanlÃ„Â±, debounce'lu dosya izleyici
Ã¢â€â€š       Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ ss_correlation/       zamansal/klasÃƒÂ¶r bazlÃ„Â± aÃƒÂ§Ã„Â±klanabilir korelasyon
Ã¢â€â€š       Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ ss_risk/              sÃ„Â±nÃ„Â±rlÃ„Â±, aÃƒÂ§Ã„Â±klanabilir risk puanlamasÃ„Â±
Ã¢â€â€š       Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ ss_process/          kullanÃ„Â±cÃ„Â± modu sÃƒÂ¼reÃƒÂ§/oturum izleme (Toolhelp32)
Ã¢â€â€š       Ã¢â€â€Ã¢â€â‚¬Ã¢â€â‚¬ ss_service/           secretshadow-engine ikilisi, komut iÃ…Å¸leyici, servis/console
Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ desktop/                      .NET ÃƒÂ§ÃƒÂ¶zÃƒÂ¼mÃƒÂ¼ (SecretShadow.slnx)
Ã¢â€â€š   Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ src/
Ã¢â€â€š   Ã¢â€â€š   Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ SecretShadow.Contracts/      IPC DTO'larÃ„Â±, protokol sabitleri, JSON ayarlarÃ„Â±
Ã¢â€â€š   Ã¢â€â€š   Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ SecretShadow.Client/         EngineClient (Named Pipe istemcisi)
Ã¢â€â€š   Ã¢â€â€š   Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ SecretShadow.ServiceControl/ SCM (ServiceController) sarmalayÃ„Â±cÃ„Â±sÃ„Â±
Ã¢â€â€š   Ã¢â€â€š   Ã¢â€â€Ã¢â€â‚¬Ã¢â€â‚¬ SecretShadow.App/            WPF kabuÃ„Å¸u (SecretShadow.exe)
Ã¢â€â€š   Ã¢â€â€Ã¢â€â‚¬Ã¢â€â‚¬ tests/
Ã¢â€â€š       Ã¢â€â€Ã¢â€â‚¬Ã¢â€â‚¬ SecretShadow.Client.Tests/   xUnit istemci testleri (sahte pipe sunucusu)
Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ scripts/
Ã¢â€â€š   Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ install-service.ps1       servisi kurar, veri dizini izinlerini kilitler, baÃ…Å¸latÃ„Â±r
Ã¢â€â€š   Ã¢â€â€Ã¢â€â‚¬Ã¢â€â‚¬ uninstall-service.ps1     servisi durdurur/kaldÃ„Â±rÃ„Â±r (veri dizini korunur)
Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ docs/
Ã¢â€â€š   Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ architecture/stage2-infrastructure.md
Ã¢â€â€š   Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ architecture/stage3-file-analysis.md
Ã¢â€â€š   Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ architecture/stage4-correlation-risk.md
Ã¢â€â€š   Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ architecture/stage5-process-correlation.md
Ã¢â€â€š   Ã¢â€â€Ã¢â€â‚¬Ã¢â€â‚¬ api/ipc-protocol.md
Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ .editorconfig
Ã¢â€Å“Ã¢â€â‚¬Ã¢â€â‚¬ .gitignore
Ã¢â€â€Ã¢â€â‚¬Ã¢â€â‚¬ README.md
```

## HÃ„Â±zlÃ„Â± BaÃ…Å¸langÃ„Â±ÃƒÂ§ (GeliÃ…Å¸tirme)

### 1. Motoru konsol modunda ÃƒÂ§alÃ„Â±Ã…Å¸tÃ„Â±rÃ„Â±n

```powershell
cd engine
cargo run -p ss_service -- --console --data-dir "$env:LOCALAPPDATA\SecretShadowDev"
```

- VarsayÃ„Â±lan veri dizini `%ProgramData%\SecretShadow`'dÃ„Â±r; standart kullanÃ„Â±cÃ„Â± buraya
  yazamayabilir. GeliÃ…Å¸tirme iÃƒÂ§in `--data-dir` ile yazÃ„Â±labilir bir dizin verin.
- VarsayÃ„Â±lan boru adÃ„Â±: `\\.\pipe\SecretShadow.Engine`.
- Durdurmak iÃƒÂ§in `Ctrl+C`. Motor `Engine stopped` olayÃ„Â±nÃ„Â± ve denetim kaydÃ„Â±nÃ„Â± yazÃ„Â±p ÃƒÂ§Ã„Â±kar.
- Ã„Â°lk ÃƒÂ§alÃ„Â±Ã…Å¸tÃ„Â±rmada veri dizininde `config.json`, `secretshadow.db` ve `logs\` oluÃ…Å¸ur.

YardÃ„Â±mcÃ„Â± bayraklar: `--help`, `--version`, `--config <yol>`, `--pipe <\\.\pipe\Ad>`.

### 2. MasaÃƒÂ¼stÃƒÂ¼ kabuÃ„Å¸unu ÃƒÂ§alÃ„Â±Ã…Å¸tÃ„Â±rÃ„Â±n

```powershell
dotnet run --project desktop\src\SecretShadow.App
```

Pencere aÃƒÂ§Ã„Â±lÃ„Â±Ã…Å¸ta motora baÃ„Å¸lanmayÃ„Â± dener, durumu ve son 25 olayÃ„Â± gÃƒÂ¶sterir. Motor kapalÃ„Â±ysa
hata mesajÃ„Â± ve `Yenile` dÃƒÂ¼Ã„Å¸mesi gÃƒÂ¶rÃƒÂ¼nÃƒÂ¼r; motoru baÃ…Å¸lattÃ„Â±ktan sonra `Yenile`'ye basÃ„Â±n.
FarklÃ„Â± bir boruya baÃ„Å¸lanmak iÃƒÂ§in `SECRETSHADOW_PIPE` ortam deÃ„Å¸iÃ…Å¸kenini kullanÃ„Â±n.

### 3. Testler

```powershell
# Rust: birim + entegrasyon + uÃƒÂ§tan uca (gerÃƒÂ§ek motor + gerÃƒÂ§ek boru + SQLite)
cd engine
cargo test --workspace
cargo clippy --workspace --all-targets

# .NET: DTO ve EngineClient testleri (sahte Named Pipe sunucusu)
dotnet test desktop\SecretShadow.slnx
```

## Windows Servisi Olarak Kurulum

Ãƒâ€“nce sÃƒÂ¼rÃƒÂ¼m derlemesini alÃ„Â±n:

```powershell
cd engine
cargo build --release -p ss_service
```

ArdÃ„Â±ndan **yÃƒÂ¶netici** PowerShell'de (ExecutionPolicy kÃ„Â±sÃ„Â±tlÃ„Â±ysa `-ExecutionPolicy Bypass`):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-service.ps1
```

Betik:

1. `engine\target\release\secretshadow-engine.exe` dosyasÃ„Â±nÃ„Â± doÃ„Å¸rular,
2. `%ProgramData%\SecretShadow` dizinini oluÃ…Å¸turur ve kalÃ„Â±tÃ„Â±mÃ„Â± kapatÃ„Â±p yalnÃ„Â±zca
   `SYSTEM` ve `Administrators` iÃƒÂ§in tam eriÃ…Å¸im bÃ„Â±rakÃ„Â±r,
3. `SecretShadowEngine` servisini `Automatic` baÃ…Å¸langÃ„Â±ÃƒÂ§la kaydeder
   (`"<exe>" --data-dir "<dizin>"`),
4. hata durumunda 5 sn / 15 sn / 60 sn sonra yeniden baÃ…Å¸latma politikasÃ„Â± ekler,
5. servisi baÃ…Å¸latÃ„Â±r ve `Running` olmasÃ„Â±nÃ„Â± bekler.

KaldÃ„Â±rma (veri dizini varsayÃ„Â±lan olarak **korunur**):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall-service.ps1
# veri dizinini de silmek iÃƒÂ§in:
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall-service.ps1 -RemoveData
```

Kurulum betiÃ„Å¸i yÃƒÂ¶netici yetkisi ister; yÃƒÂ¶netici olmayan kabukta net bir hata verir.
Servis kaydÃ„Â± yoksa `--console` olmadan ÃƒÂ§alÃ„Â±Ã…Å¸tÃ„Â±rÃ„Â±lan motor SCM'ye baÃ„Å¸lanamaz ve
`--console` ipucuyla 1 koduyla ÃƒÂ§Ã„Â±kar. Bu makinede PowerShell tarafÃ„Â±ndan `-ExecutionPolicy
Bypass` olmadan `.ps1` dosyalarÃ„Â± engellenebilir; yukarÃ„Â±daki ÃƒÂ§aÃ„Å¸rÃ„Â± biÃƒÂ§imi bunu aÃ…Å¸ar.

## YapÃ„Â±landÃ„Â±rma

`<veri_dizini>\config.json` ilk ÃƒÂ§alÃ„Â±Ã…Å¸tÃ„Â±rmada varsayÃ„Â±lan deÃ„Å¸erlerle oluÃ…Å¸turulur.
Bilinmeyen alanlar reddedilir; aralÃ„Â±k dÃ„Â±Ã…Å¸Ã„Â± deÃ„Å¸erler motoru baÃ…Å¸latmaz.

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

| Ayar | SÃ„Â±nÃ„Â±r / kural |
| --- | --- |
| `ipc.pipe_name` | `\\.\pipe\` ile baÃ…Å¸lamalÃ„Â±; ad kÃ„Â±smÃ„Â±nda `/` veya `\` olamaz. `--pipe` yalnÃ„Â±zca ÃƒÂ§alÃ„Â±Ã…Å¸ma zamanÃ„Â±nda geÃƒÂ§ersiz kÃ„Â±lar, dosyaya yazÃ„Â±lmaz. |
| `ipc.max_message_bytes` | 1024 Ã¢â‚¬â€œ 8 388 608 (varsayÃ„Â±lan 1 MiB) |
| `ipc.max_connections` | 1 Ã¢â‚¬â€œ 64 (varsayÃ„Â±lan 8) |
| `database.file_name` | Yol ayÃ„Â±rÃ„Â±cÃ„Â± iÃƒÂ§ermeyen dÃƒÂ¼z dosya adÃ„Â± |
| `logging.level` | `tracing` `EnvFilter` sÃƒÂ¶zdizimi; geÃƒÂ§ersizse `info`'ya dÃƒÂ¼Ã…Å¸er |
| `logging.retention_days` | 1 Ã¢â‚¬â€œ 365 |
| `monitoring.enabled` | Dosya izleyiciyi aÃƒÂ§ar/kapatÃ„Â±r (varsayÃ„Â±lan `true`) |
| `monitoring.watch_default_dirs` | `%USERPROFILE%\Downloads`, `Desktop`, `Documents` ve geÃƒÂ§ici dizinleri izler |
| `monitoring.extra_directories` | Ek izlenecek dizin listesi; var olmayanlar atlanÃ„Â±r |
| `monitoring.debounce_ms` | 50 Ã¢â‚¬â€œ 10 000 ms (varsayÃ„Â±lan 500) |
| `monitoring.queue_capacity` | 16 Ã¢â‚¬â€œ 10 000 (varsayÃ„Â±lan 256); taÃ…Å¸mada olay dÃƒÂ¼Ã…Å¸ÃƒÂ¼rÃƒÂ¼lÃƒÂ¼r ve sayÃ„Â±lÃ„Â±r |
| `monitoring.ignore_extensions` / `ignore_prefixes` | KÃƒÂ¼ÃƒÂ§ÃƒÂ¼k harf uzantÃ„Â±/dosya adÃ„Â± ÃƒÂ¶neki filtreleri |
| `monitoring.recursive` | Alt dizinleri de izler (varsayÃ„Â±lan `true`) |
| `analysis.max_file_bytes` | 1024 Ã¢â‚¬â€œ 1 GiB (varsayÃ„Â±lan 128 MiB); ÃƒÂ¼stÃƒÂ¼ `too_large` olarak atlanÃ„Â±r, karma hesaplanmaz |
| `analysis.max_archive_expanded_bytes` | 1 MiB Ã¢â‚¬â€œ 8 GiB (varsayÃ„Â±lan 512 MiB) |
| `analysis.max_archive_entries` | 1 Ã¢â‚¬â€œ 100 000 (varsayÃ„Â±lan 10 000) |
| `analysis.max_archive_depth` | 0 Ã¢â‚¬â€œ 10 (varsayÃ„Â±lan 3) |
| `analysis.max_analysis_secs` | 1 Ã¢â‚¬â€œ 300 sn (varsayÃ„Â±lan 10) |
| `analysis.concurrency` | 1 Ã¢â‚¬â€œ 8 (varsayÃ„Â±lan 2) |
| `processMonitoring.enabled` | KullanÃ„Â±cÃ„Â± modu sÃƒÂ¼reÃƒÂ§ izleme aÃƒÂ§ar/kapatÃ„Â±r (varsayÃ„Â±lan `true`) |
| `processMonitoring.poll_interval_ms` | 1000 Ã¢â‚¬â€œ 60000 (varsayÃ„Â±lan 5000) |
| `processMonitoring.include_system` | Sistem sÃƒÂ¼reÃƒÂ§lerini izler (varsayÃ„Â±lan `false`) |
| `processMonitoring.max_processes` | 100 Ã¢â‚¬â€œ 10000 (varsayÃ„Â±lan 2000) |

Ãƒâ€“ncelik: komut satÃ„Â±rÃ„Â± (`--data-dir`, `--config`, `--pipe`) Ã¢â€ â€™ ortam deÃ„Å¸iÃ…Å¸kenleri
(`SECRETSHADOW_DATA_DIR`, `SECRETSHADOW_LOG`) Ã¢â€ â€™ `config.json` Ã¢â€ â€™ varsayÃ„Â±lanlar.

## GÃƒÂ¼venlik VarsayÃ„Â±lanlarÃ„Â± (AÃ…Å¸ama 4)

- Boru yereldir: `PIPE_REJECT_REMOTE_CLIENTS` aÃƒÂ§Ã„Â±ktÃ„Â±r ve DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`
  Ã…Å¸eklindedir; aÃ„Å¸ oturumlarÃ„Â± `IU` grubunda deÃ„Å¸ildir. BoÃ…Å¸ veya DACL'siz SDDL reddedilir.
- Ã„Â°lk boru ÃƒÂ¶rneÃ„Å¸i `first_pipe_instance` ile oluÃ…Å¸turulur; aynÃ„Â± adda ikinci bir motor baÃ…Å¸layamaz.
- Ã„Â°stemci kimliÃ„Å¸i istek gÃƒÂ¶vdesinden deÃ„Å¸il, ÃƒÂ§ekirdekten alÃ„Â±nÃ„Â±r:
  `GetNamedPipeClientProcessId` + `TokenElevation`. YÃƒÂ¼kseltilmiÃ…Å¸ yetki gerektiren komutlar
  tek bir kontrol noktasÃ„Â±ndan geÃƒÂ§er (AÃ…Å¸ama 2'de liste boÃ…Å¸tur).
- Her istek satÃ„Â±rÃ„Â± ayrÃ„Â±Ã…Å¸tÃ„Â±rÃ„Â±lmadan ÃƒÂ¶nce boyut sÃ„Â±nÃ„Â±rÃ„Â±na tabidir; aÃ…Å¸Ã„Â±mda baÃ„Å¸lantÃ„Â± kapanÃ„Â±r.
- EÃ…Å¸zamanlÃ„Â± baÃ„Å¸lantÃ„Â± sayÃ„Â±sÃ„Â± atomik olarak sÃ„Â±nÃ„Â±rlandÃ„Â±rÃ„Â±lÃ„Â±r.
- VeritabanÃ„Â± yalnÃ„Â±zca yapÃ„Â±landÃ„Â±rÃ„Â±lmÃ„Â±Ã…Å¸ veri dizinindedir; servis kurulumunda bu dizine
  yalnÃ„Â±zca `SYSTEM` ve `Administrators` eriÃ…Å¸ir.
- HiÃƒÂ§bir veri dÃ„Â±Ã…Å¸arÃ„Â± yÃƒÂ¼klenmez, hiÃƒÂ§bir dosya otomatik silinmez veya karantinaya
  alÃ„Â±nmaz; bulgular yalnÃ„Â±zca aÃƒÂ§Ã„Â±klayÃ„Â±cÃ„Â± bilgidir, karar kullanÃ„Â±cÃ„Â±dadÃ„Â±r.
- `WinVerifyTrust` tamamen ÃƒÂ§evrimdÃ„Â±Ã…Å¸Ã„Â±dÃ„Â±r: iptal/CRL/OCSP aÃ„Å¸ sorgusu yapÃ„Â±lmaz, yalnÃ„Â±zca
  yerel sertifika deposu ve ÃƒÂ¶nbellek kullanÃ„Â±lÃ„Â±r (`WTD_CACHE_ONLY_URL_RETRIEVAL`).
- ArÃ…Å¸ivler diske ayÃ„Â±Ã…Å¸tÃ„Â±rÃ„Â±lmaz; yalnÃ„Â±zca merkezi dizin/meta veri okunur, iÃƒÂ§ iÃƒÂ§e
  arÃ…Å¸ivler ve gzip yÃƒÂ¼kleri bellek iÃƒÂ§inde sÃ„Â±kÃ„Â± sÃ„Â±nÃ„Â±rlarla incelenir.
- Ham dosya iÃƒÂ§eriÃ„Å¸i veya gizli deÃ„Å¸erler veritabanÃ„Â±na yazÃ„Â±lmaz; `file_analysis` yalnÃ„Â±zca
  meta veri, karma, bulgu ve sÃ„Â±nÃ„Â±rlÃ„Â± kanÃ„Â±t ÃƒÂ¶zeti tutar.
- Risk puanÃ„Â± (0Ã¢â‚¬â€œ100) kural tabanlÃ„Â±, deterministik ve aÃƒÂ§Ã„Â±klanabilir; kÃƒÂ¶tÃƒÂ¼ amaÃƒÂ§lÃ„Â± yazÃ„Â±lÃ„Â±m hÃƒÂ¼kmÃƒÂ¼ veya
  otomatik mÃƒÂ¼dahale deÃ„Å¸ildir. Her puan katkÃ„Â±sÃ„Â± `ruleId` ve TÃƒÂ¼rkÃƒÂ§e gerekÃƒÂ§e ile dÃƒÂ¶ner.

## DokÃƒÂ¼mantasyon

- [AÃ…Å¸ama 2 Ã¢â‚¬â€ Temel AltyapÃ„Â± Mimarisi](docs/architecture/stage2-infrastructure.md)
- [AÃ…Å¸ama 3 Ã¢â‚¬â€ Dosya Analiz Motoru](docs/architecture/stage3-file-analysis.md)
- [AÃ…Å¸ama 4 Ã¢â‚¬â€ Korelasyon ve Risk Motoru](docs/architecture/stage4-correlation-risk.md)
- [AÃ…Å¸ama 5 Ã¢â‚¬â€ SÃƒÂ¼reÃƒÂ§/oturum Ã„Â°zleme ve SÃƒÂ¼reÃƒÂ§Ã¢â‚¬â€œDosya Korelasyonu](docs/architecture/stage5-process-correlation.md)
- [IPC ProtokolÃƒÂ¼ v1](docs/api/ipc-protocol.md)

## AÃ…Å¸ama Durumu

| AÃ…Å¸ama | Ã„Â°ÃƒÂ§erik | Durum |
| --- | --- | --- |
| 1 | Fizibilite ve mimari | TamamlandÃ„Â± |
| 2 | Temel altyapÃ„Â± | TamamlandÃ„Â± |
| 3 | Dosya izleme ve statik dosya analiz motoru | TamamlandÃ„Â± |
| 4 | Korelasyon, aÃƒÂ§Ã„Â±klanabilir risk ve WPF risk gÃƒÂ¶rÃƒÂ¼nÃƒÂ¼mÃƒÂ¼ (bu depo) | TamamlandÃ„Â± |
| 5 | SÃƒÂ¼reÃƒÂ§/oturum izleme (user-mode), sÃƒÂ¼reÃƒÂ§Ã¢â‚¬â€œdosya korelasyonu ve WPF sÃƒÂ¼reÃƒÂ§ gÃƒÂ¶rÃƒÂ¼nÃƒÂ¼mÃƒÂ¼ (bu depo) | TamamlandÃ„Â± |
| 5+ | Karantina, tam tehdit arayÃƒÂ¼zÃƒÂ¼, sertleÃ…Å¸tirme | Devam ediyor (AÃ…Å¸ama 6: karantina + geri alma + WPF uyarÃ„Â±/listesi tamamlandÃ„Â±) |