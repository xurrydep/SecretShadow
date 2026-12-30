# SecretShadow

**See What Antivirus Can't.**

Windows 10/11 için gerçek zamanlı güvenlik ve tehdit analizi platformu. Motor Rust ile
yazılmış bir Windows servisi, masaüstü arayüzü C#/.NET (WPF) ile yazılmış bir istemcidir;
ikisi arasındaki iletişim yerel Named Pipe üzerinden JSON Lines protokolü ile yapılır.

> **Durum: Aşama 5 — Süreç/oturum izleme ve süreç–dosya korelasyonu tamamlandı.**
> Statik dosya analizi ve olay güdümlü izlemenin üzerine zamansal/klasör bazlı
> korelasyon, sınırlı ve açıklanabilir risk puanlaması (kararlı kural kimlikleri ve
> Türkçe gerekçeler), genişletilmiş SQLite deposu (şema v4), dört yeni IPC komutu,
> WPF'te risk görünümü, kullanıcı modu süreç/oturum izleme (Toolhelp32, user-mode
> sadece) ve süreç–dosya korelasyonu eklendi. Karantina ve tam tehdit arayüzü
> sonraki aşamalarda eklenecektir. Ayrıntılar: [Aşama 5 mimari notu](docs/architecture/stage5-process-correlation.md).
> **Aşama 6 güncellemesi:** Kullanıcı onaylı karantina (taşıma), geri alma, karantina listesi ve WPF risk uyarısı/karantina kartı eklendi. Ayrıntılar: [Aşama 6 mimari notu](docs/architecture/stage6-quarantine-hardening.md).
- [Asama 8 - Gercek zamanli olay ve karantina politikasi](docs/architecture/stage8-realtime-quarantine-policy.md)
- [Asama 9 - Push genisletme ve politika gorunumu](docs/architecture/stage9-push-policy-ui.md)
- [Asama 10 - Paketleme ve dogrulama](docs/operations/stage10-packaging-verification.md)
- [Release hazirlik / kurulum](docs/operations/release-readiness.md)
- [Aşama 6 - Karantina ve Sertleştirme](docs/architecture/stage6-quarantine-hardening.md)

## Gereksinimler

| Araç | Sürüm | Not |
| --- | --- | --- |
| İşletim sistemi | Windows 10/11 x64 | Yalnızca Windows hedeflenir |
| Rust | 1.85+ (test: 1.101.0, edition 2024) | `cargo`, `rustc` PATH'te |
| .NET SDK | 10.0 LTS (test: 10.0.405) | `dotnet` PATH'te; bu makinede `%USERPROFILE%\.dotnet\dotnet.exe` altında kurulu |
| Yönetici yetkisi | Yalnızca servis kurulumu için | Geliştirme `--console` modunda yetki istemez |

> **Not:** Aşama 1 raporunda `.NET 8` denmişti; .NET 8 LTS desteği Kasım 2026'da
> sona erdiği için proje **.NET 10 LTS**'e taşındı. Protokol ve mimari kararlar değişmedi.
>
> **Yerel kurulum notu:** Bu geliştirme makinesinde .NET SDK sistem geneline değil,
> `%USERPROFILE%\.dotnet` altına kuruludur. `dotnet run`, `dotnet build` ve `dotnet test`
> bu konumdan çalışır; derlenmiş `SecretShadow.exe` dosyasını doğrudan çalıştırmak için
> `DOTNET_ROOT=%USERPROFILE%\.dotnet` ayarlanmalıdır. .NET'in sistem geneline kurulu
> olduğu makinelerde bu gerekmez.

## Depo Yapısı

```text
SecretShadow/
├── engine/                       Rust çalışma alanı (workspace)
│   ├── Cargo.toml
│   └── crates/
│       ├── ss_core/              yapılandırma, hata, model, bulgu, günlükleme, sürüm
│       ├── ss_db/                SQLite erişimi, migration'lar, olay ve dosya deposu
│       ├── ss_ipc/               Named Pipe sunucusu, protokol tipleri, DACL/güvenlik
│       ├── ss_magic/             sihirli bayt ile gerçek dosya türü tanıma
│       ├── ss_hash/              SHA-256, SHA-512, BLAKE3 ve entropi
│       ├── ss_pe/                PE başlık/section/import incelemesi
│       ├── ss_signature/         çevrimdışı WinVerifyTrust Authenticode kontrolü
│       ├── ss_scripts/           PowerShell, VBScript, batch, JS, LNK/URL analizi
│       ├── ss_documents/         Office/OLE, PDF, RTF, MSI/MSIX belge analizi
│       ├── ss_archive/           ZIP/TAR/GZIP envanteri (ayıştırma yapmadan)
│       ├── ss_file_analyzer/     analiz hattı ve sınırlı kaynak denetimi
│       ├── ss_file_monitor/      notify tabanlı, debounce'lu dosya izleyici
│       ├── ss_correlation/       zamansal/klasör bazlı açıklanabilir korelasyon
│       ├── ss_risk/              sınırlı, açıklanabilir risk puanlaması
│       ├── ss_process/          kullanıcı modu süreç/oturum izleme (Toolhelp32)
│       └── ss_service/           secretshadow-engine ikilisi, komut işleyici, servis/console
├── desktop/                      .NET çözümü (SecretShadow.slnx)
│   ├── src/
│   │   ├── SecretShadow.Contracts/      IPC DTO'ları, protokol sabitleri, JSON ayarları
│   │   ├── SecretShadow.Client/         EngineClient (Named Pipe istemcisi)
│   │   ├── SecretShadow.ServiceControl/ SCM (ServiceController) sarmalayıcısı
│   │   └── SecretShadow.App/            WPF kabuğu (SecretShadow.exe)
│   └── tests/
│       └── SecretShadow.Client.Tests/   xUnit istemci testleri (sahte pipe sunucusu)
├── scripts/
│   ├── install-service.ps1       servisi kurar, veri dizini izinlerini kilitler, başlatır
│   └── uninstall-service.ps1     servisi durdurur/kaldırır (veri dizini korunur)
├── docs/
│   ├── architecture/stage2-infrastructure.md
│   ├── architecture/stage3-file-analysis.md
│   ├── architecture/stage4-correlation-risk.md
│   ├── architecture/stage5-process-correlation.md
│   └── api/ipc-protocol.md
├── .editorconfig
├── .gitignore
└── README.md
```

## Hızlı Başlangıç (Geliştirme)

### 1. Motoru konsol modunda çalıştırın

```powershell
cd engine
cargo run -p ss_service -- --console --data-dir "$env:LOCALAPPDATA\SecretShadowDev"
```

- Varsayılan veri dizini `%ProgramData%\SecretShadow`'dır; standart kullanıcı buraya
  yazamayabilir. Geliştirme için `--data-dir` ile yazılabilir bir dizin verin.
- Varsayılan boru adı: `\\.\pipe\SecretShadow.Engine`.
- Durdurmak için `Ctrl+C`. Motor `Engine stopped` olayını ve denetim kaydını yazıp çıkar.
- İlk çalıştırmada veri dizininde `config.json`, `secretshadow.db` ve `logs\` oluşur.

Yardımcı bayraklar: `--help`, `--version`, `--config <yol>`, `--pipe <\\.\pipe\Ad>`.

### 2. Masaüstü kabuğunu çalıştırın

```powershell
dotnet run --project desktop\src\SecretShadow.App
```

Pencere açılışta motora bağlanmayı dener, durumu ve son 25 olayı gösterir. Motor kapalıysa
hata mesajı ve `Yenile` düğmesi görünür; motoru başlattıktan sonra `Yenile`'ye basın.
Farklı bir boruya bağlanmak için `SECRETSHADOW_PIPE` ortam değişkenini kullanın.

### 3. Testler

```powershell
# Rust: birim + entegrasyon + uçtan uca (gerçek motor + gerçek boru + SQLite)
cd engine
cargo test --workspace
cargo clippy --workspace --all-targets

# .NET: DTO ve EngineClient testleri (sahte Named Pipe sunucusu)
dotnet test desktop\SecretShadow.slnx
```

## Windows Servisi Olarak Kurulum

Önce sürüm derlemesini alın:

```powershell
cd engine
cargo build --release -p ss_service
```

Ardından **yönetici** PowerShell'de (ExecutionPolicy kısıtlıysa `-ExecutionPolicy Bypass`):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-service.ps1
```

Betik:

1. `engine\target\release\secretshadow-engine.exe` dosyasını doğrular,
2. `%ProgramData%\SecretShadow` dizinini oluşturur ve kalıtımı kapatıp yalnızca
   `SYSTEM` ve `Administrators` için tam erişim bırakır,
3. `SecretShadowEngine` servisini `Automatic` başlangıçla kaydeder
   (`"<exe>" --data-dir "<dizin>"`),
4. hata durumunda 5 sn / 15 sn / 60 sn sonra yeniden başlatma politikası ekler,
5. servisi başlatır ve `Running` olmasını bekler.

Kaldırma (veri dizini varsayılan olarak **korunur**):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall-service.ps1
# veri dizinini de silmek için:
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall-service.ps1 -RemoveData
```

Kurulum betiği yönetici yetkisi ister; yönetici olmayan kabukta net bir hata verir.
Servis kaydı yoksa `--console` olmadan çalıştırılan motor SCM'ye bağlanamaz ve
`--console` ipucuyla 1 koduyla çıkar. Bu makinede PowerShell tarafından `-ExecutionPolicy
Bypass` olmadan `.ps1` dosyaları engellenebilir; yukarıdaki çağrı biçimi bunu aşar.

## Yapılandırma

`<veri_dizini>\config.json` ilk çalıştırmada varsayılan değerlerle oluşturulur.
Bilinmeyen alanlar reddedilir; aralık dışı değerler motoru başlatmaz.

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

| Ayar | Sınır / kural |
| --- | --- |
| `ipc.pipe_name` | `\\.\pipe\` ile başlamalı; ad kısmında `/` veya `\` olamaz. `--pipe` yalnızca çalışma zamanında geçersiz kılar, dosyaya yazılmaz. |
| `ipc.max_message_bytes` | 1024 – 8 388 608 (varsayılan 1 MiB) |
| `ipc.max_connections` | 1 – 64 (varsayılan 8) |
| `database.file_name` | Yol ayırıcı içermeyen düz dosya adı |
| `logging.level` | `tracing` `EnvFilter` sözdizimi; geçersizse `info`'ya düşer |
| `logging.retention_days` | 1 – 365 |
| `monitoring.enabled` | Dosya izleyiciyi açar/kapatır (varsayılan `true`) |
| `monitoring.watch_default_dirs` | `%USERPROFILE%\Downloads`, `Desktop`, `Documents` ve geçici dizinleri izler |
| `monitoring.extra_directories` | Ek izlenecek dizin listesi; var olmayanlar atlanır |
| `monitoring.debounce_ms` | 50 – 10 000 ms (varsayılan 500) |
| `monitoring.queue_capacity` | 16 – 10 000 (varsayılan 256); taşmada olay düşürülür ve sayılır |
| `monitoring.ignore_extensions` / `ignore_prefixes` | Küçük harf uzantı/dosya adı öneki filtreleri |
| `monitoring.recursive` | Alt dizinleri de izler (varsayılan `true`) |
| `analysis.max_file_bytes` | 1024 – 1 GiB (varsayılan 128 MiB); üstü `too_large` olarak atlanır, karma hesaplanmaz |
| `analysis.max_archive_expanded_bytes` | 1 MiB – 8 GiB (varsayılan 512 MiB) |
| `analysis.max_archive_entries` | 1 – 100 000 (varsayılan 10 000) |
| `analysis.max_archive_depth` | 0 – 10 (varsayılan 3) |
| `analysis.max_analysis_secs` | 1 – 300 sn (varsayılan 10) |
| `analysis.concurrency` | 1 – 8 (varsayılan 2) |
| `processMonitoring.enabled` | Kullanıcı modu süreç izleme açar/kapatır (varsayılan `true`) |
| `processMonitoring.poll_interval_ms` | 1000 – 60000 (varsayılan 5000) |
| `processMonitoring.include_system` | Sistem süreçlerini izler (varsayılan `false`) |
| `processMonitoring.max_processes` | 100 – 10000 (varsayılan 2000) |

Öncelik: komut satırı (`--data-dir`, `--config`, `--pipe`) → ortam değişkenleri
(`SECRETSHADOW_DATA_DIR`, `SECRETSHADOW_LOG`) → `config.json` → varsayılanlar.

## Güvenlik Varsayılanları (Aşama 4)

- Boru yereldir: `PIPE_REJECT_REMOTE_CLIENTS` açıktır ve DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`
  şeklindedir; ağ oturumları `IU` grubunda değildir. Boş veya DACL'siz SDDL reddedilir.
- İlk boru örneği `first_pipe_instance` ile oluşturulur; aynı adda ikinci bir motor başlayamaz.
- İstemci kimliği istek gövdesinden değil, çekirdekten alınır:
  `GetNamedPipeClientProcessId` + `TokenElevation`. Yükseltilmiş yetki gerektiren komutlar
  tek bir kontrol noktasından geçer (Aşama 2'de liste boştur).
- Her istek satırı ayrıştırılmadan önce boyut sınırına tabidir; aşımda bağlantı kapanır.
- Eşzamanlı bağlantı sayısı atomik olarak sınırlandırılır.
- Veritabanı yalnızca yapılandırılmış veri dizinindedir; servis kurulumunda bu dizine
  yalnızca `SYSTEM` ve `Administrators` erişir.
- Hiçbir veri dışarı yüklenmez, hiçbir dosya otomatik silinmez veya karantinaya
  alınmaz; bulgular yalnızca açıklayıcı bilgidir, karar kullanıcıdadır.
- `WinVerifyTrust` tamamen çevrimdışıdır: iptal/CRL/OCSP ağ sorgusu yapılmaz, yalnızca
  yerel sertifika deposu ve önbellek kullanılır (`WTD_CACHE_ONLY_URL_RETRIEVAL`).
- Arşivler diske ayıştırılmaz; yalnızca merkezi dizin/meta veri okunur, iç içe
  arşivler ve gzip yükleri bellek içinde sıkı sınırlarla incelenir.
- Ham dosya içeriği veya gizli değerler veritabanına yazılmaz; `file_analysis` yalnızca
  meta veri, karma, bulgu ve sınırlı kanıt özeti tutar.
- Risk puanı (0–100) kural tabanlı, deterministik ve açıklanabilir; kötü amaçlı yazılım hükmü veya
  otomatik müdahale değildir. Her puan katkısı `ruleId` ve Türkçe gerekçe ile döner.

## Dokümantasyon

- [Aşama 2 — Temel Altyapı Mimarisi](docs/architecture/stage2-infrastructure.md)
- [Aşama 3 — Dosya Analiz Motoru](docs/architecture/stage3-file-analysis.md)
- [Aşama 4 — Korelasyon ve Risk Motoru](docs/architecture/stage4-correlation-risk.md)
- [Aşama 5 — Süreç/oturum İzleme ve Süreç–Dosya Korelasyonu](docs/architecture/stage5-process-correlation.md)
- [IPC Protokolü v1](docs/api/ipc-protocol.md)

## Aşama Durumu

| Aşama | İçerik | Durum |
| --- | --- | --- |
| 1 | Fizibilite ve mimari | Tamamlandı |
| 2 | Temel altyapı | Tamamlandı |
| 3 | Dosya izleme ve statik dosya analiz motoru | Tamamlandı |
| 4 | Korelasyon, açıklanabilir risk ve WPF risk görünümü (bu depo) | Tamamlandı |
| 5 | Süreç/oturum izleme (user-mode), süreç–dosya korelasyonu ve WPF süreç görünümü (bu depo) | Tamamlandı |
| 5+ | Karantina, tam tehdit arayüzü, sertleştirme | Devam ediyor (Aşama 6: karantina + geri alma + WPF uyarı/listesi tamamlandı) |
