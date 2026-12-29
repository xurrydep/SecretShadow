# Aşama 2 — Temel Altyapı Mimarisi

Bu belge Aşama 2'de kurulan altyapıyı, tasarım kararlarını ve bilinen sınırları anlatır.
Aşama 1'de onaylanan mimari korunmuştur; tek sürüm değişikliği masaüstü tarafında
`.NET 8` yerine **.NET 10 LTS** kullanılmasıdır (.NET 8 LTS desteği Kasım 2026'da sona erdi).

## 1. Kapsam

Aşama 2'de teslim edilenler:

- Git deposu, Rust çalışma alanı ve .NET çözümü
- Windows servisi olarak çalışabilen, `--console` geliştirme modu olan motor ikilisi
- Named Pipe üzerinden JSON Lines IPC (protokol v1: `ping`, `get_status`, `list_events`)
- SQLite şeması, sürümlü migration mekanizması, olay/ayar/denetim deposu
- Yapılandırma (JSON, doğrulama, ilk çalıştırmada oluşturma), günlükleme (günlük dönen dosya)
- Tutarlı hata tipleri (Rust ve .NET) ve IPC hata kodları
- .NET IPC sözleşmeleri, Named Pipe istemci kütüphanesi, SCM sarmalayıcısı, WPF kabuğu
- Birim, entegrasyon ve uçtan uca testler; servis kurulum/kaldırma betikleri

Kapsam dışı (sonraki aşamalar): dosya sistemi/process/registry/ağ izleme, dosya zekâsı,
korelasyon, risk motoru, alarm üretimi, karantina, gerçek zamanlı olay akışı (push),
tam WPF arayüzü, MSI/kod imzalama, çekirdek sürücüsü veya sandbox.

## 2. Bileşen Diyagramı

```text
┌─────────────────────────────── Windows ───────────────────────────────┐
│                                                                       │
│  ┌────────────────────────┐         ┌──────────────────────────────┐   │
│  │ SecretShadow.exe (WPF) │         │ Windows Servisi (SCM)        │   │
│  │  MainWindow            │         │  SecretShadowEngine          │   │
│  │  MainViewModel         │         │  (veya --console süreci)     │   │
│  │    ├─ EngineClient ────┼─────────┼─► ss_service                │   │
│  │    └─ EngineService    │ Named   │    ├─ EngineHandler          │   │
│  │       (SCM durumu)     │ Pipe    │    │   ├─ ss_ipc sunucu      │   │
│  └────────────────────────┘ JSONL   │    │   ├─ ss_db (SQLite)     │   │
│                                    │    │   └─ ss_core (config,    │   │
│  ┌────────────────────────┐         │    │       log, model)       │   │
│  │ windows-service / SCM  │◄────────┼────┘                         │   │
│  └────────────────────────┘         │  %ProgramData%\SecretShadow  │   │
│                                     │   ├─ config.json             │   │
│                                     │   ├─ secretshadow.db (+WAL)  │   │
│                                     │   └─ logs\*.log              │   │
│                                     └──────────────────────────────┘   │
└───────────────────────────────────────────────────────────────────────┘
```

## 3. Rust Çalışma Alanı (`engine/`)

| Crate | Sorumluluk | Windows API'si |
| --- | --- | --- |
| `ss_core` | Sürüm/protokol sabitleri, yapılandırma, hata tipleri, olay modeli, günlükleme | Hayır |
| `ss_db` | SQLite bağlantısı, PRAGMA'lar, migration'lar, olay/ayar/denetim işlemleri | Hayır |
| `ss_ipc` | Protokol tipleri, SDDL/DACL, Named Pipe sunucusu, istemci kimliği | Evet |
| `ss_service` | `secretshadow-engine` ikilisi, komut işleyici, çalışma zamanı, SCM entegrasyonu | Evet |

`ss_ipc` `#![cfg(windows)]` olduğundan çalışma alanı yalnızca Windows'ta derlenir.
Sürüm `0.1.0`, edition 2024, minimum Rust 1.85'tir. Release profili ince LTO, `panic = "abort"`
ve sembol kaldırma kullanır.

### 3.1 `ss_core`

- **Sabitler (`version.rs`):** motor sürümü `CARGO_PKG_VERSION`'dan gelir; protokol sürümü 1,
  servis adı `SecretShadowEngine`, varsayılan boru `\\.\pipe\SecretShadow.Engine`.
- **Yapılandırma (`config.rs`):** `EngineConfig { ipc, database, logging }`. Dosya yoksa
  varsayılanlar yazılır; bilinmeyen alanlar (`deny_unknown_fields`) reddedilir; tüm alanlar
  `validate()` ile sınırlanır. `EnginePaths` veri dizini, config ve log yollarını türetir.
- **Model (`model.rs`):** `Severity` (`info` < `low` < `medium` < `high` < `critical`),
  `EventRecord` (camelCase JSON, `details` serbest JSON), `NewEvent`, `EventPage`, RFC 3339 UTC
  zaman damgaları.
- **Günlükleme (`logging.rs`):** `tracing` abonesi; günlük dönen dosya
  (`logs\secretshadow-engine.YYYY-MM-DD.log`), isteğe bağlı stdout katmanı, `SECRETSHADOW_LOG`
  ortam değişkeni ile filtre geçersiz kılma, başlangıçta eski `secretshadow-engine*.log`
  dosyalarını silme (başka dosyalara dokunulmaz). Yazıcı `tracing-appender`'ın bloklamayan
  kuyruğunu kullanır; `LogGuard` düşürüldüğünde tampon boşaltılır.

### 3.2 `ss_db`

- **Bağlantı:** `Db::open` WAL, `synchronous=NORMAL`, `foreign_keys=ON` ve 5 sn `busy_timeout`
  uygular; tek `Mutex<Connection>` arkasındadır. Ağır çağrılar `ss_service` içinde
  `spawn_blocking` ile Tokio işçi thread'lerinden ayrılır.
- **Migration'lar:** `schema_migrations` tablosu ve gömülü SQL dosyaları
  (`migrations/0001_baseline.sql`). Her migration tek transaction içinde uygulanır; hata
  durumunda geri alınır. Yeni migration eklemek dosya ekleyip listeye kaydetmekten ibarettir.
- **Baseline şema:** Aşama 1 veri modelinin tamamı (dosyalar, hash'ler, analizler, itibar,
  process'ler, registry/ağ/persistence gözlemleri, olaylar, korelasyonlar, risk, alarm,
  karantina, ayarlar, denetim kaydı). Aşama 3–8'in dolduracağı tablolar şimdiden hazırdır.
- **Olaylar:** `insert_event`, `list_events` (en yeniden eskiye, `category` ve `min_severity`
  filtreleri, limit 200'e, offset 1.000.000'e kırpılır; limit 0 varsayılan 50'ye döner).
- **Ayarlar/denetim:** `get_setting`, `set_setting` (değer geçerli JSON olmalı; UPSERT),
  `append_audit`, `audit_count`.
- **Sağlık:** `health()` şema sürümü, beklenen en yüksek sürüm ve olay sayısını döner.

Şema dosya içeriği veya gizli değer saklamaz; `events.details_json` yapısal özet tutar.

### 3.3 `ss_service` Çalışma Zamanı

`run_engine(options, shutdown_rx)` hem konsol hem servis modunun tek giriş noktasıdır:

1. `config.json` yüklenir veya varsayılanlarla oluşturulur; `--pipe` verilmişse çalışma
   zamanı kopyasında geçersiz kılınır ve tüm yapılandırma yeniden doğrulanır
   (geçersiz `--pipe` dosyaya yazılmaz).
2. Veri dizini ve log dizini oluşturulur, günlükleme başlatılır.
3. SQLite açılır, migration'lar uygulanır.
4. `engine` / `info` / `Engine started` olayı (mod, sürüm, boru adı) ve `audit_log` kaydı
   (`engine.start`) yazılır.
5. `IpcServer` oluşturulur ve `shutdown_rx` ile birlikte çalıştırılır.
6. Kapanış sinyali geldiğinde kabul döngüsü durur; `Engine stopped` olayı (`uptimeSecs`) ve
   `engine.stop` / `ok` denetim kaydı yazılır. IPC sunucusu hata ile sonlanırsa (ör. boru
   adı kullanılamaz hale geldi) `Engine stopped with error` (`high`) olayı ve
   `engine.stop` / `error` denetim kaydı yazılır; `run_engine` hatayı geri döndürür.

**Konsol modu (`--console`):** ayrı Tokio çalışma zamanı (2 işçi thread), `Ctrl+C` sinyali
`shutdown_rx`'i tetikler, günlükler stdout'a da yazılır.

**Servis modu:** `windows-service` ile SCM'ye bağlanır. `Stop`/`Shutdown` kontrolü
`shutdown_tx`'i `true` yapar; `Interrogate` kabul edilir. Durum geçişi
`StartPending → Running → Stopped` şeklindedir; hata halinde servis çıkış kodu 1'dir.
`StartPending` aşamasında bekleme ipucu 10 saniyedir; `run_engine` hatası servisi durdurur.

**Komut işleyici (`handler.rs`):**

| Komut | Yetki | Yanıt |
| --- | --- | --- |
| `ping` | Her etkileşimli kullanıcı | `pong`, sürümler, sunucu zamanı, çekirdekten gelen istemci PID ve bağlantı kimliği |
| `get_status` | Her etkileşimli kullanıcı | durum, sürüm, çalışma süresi, mod, veritabanı sağlığı, IPC sayaçları, istemci PID/yükseltme bilgisi |
| `list_events` | Her etkileşimli kullanıcı | filtrelenmiş/sayfalanmış olaylar |

`ADMIN_COMMANDS` listesi ve yükseltme kontrolü tek choke point olarak korunur; Aşama 2'de
liste boştur. `list_events` gövdesi `deny_unknown_fields` ile ayrıştırılır ve kategori
filtresi 64 karakterle sınırlanır. Veritabanı hataları istemciye ayrıntı sızdırmadan
`internal_error` olarak döner; ayrıntı günlüğe yazılır.

### 3.4 IPC Sunucusu ve Güvenlik (`ss_ipc`)

- **Boru adı:** yapılandırmadaki `\\.\pipe\...` yolu. İlk örnek `first_pipe_instance(true)`
  ile açılır; ad başka bir süreçteyse motor başlamaz. Her bağlantı kabul edilir edilmez
  bir sonraki dinleyici örnek oluşturulur.
- **DACL:** `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`. `SYSTEM` ve `Administrators` tam,
  etkileşimli kullanıcılar oku/yaz. Kalıtım kapalıdır (`P`). Boş, DACL'siz veya
  `NO_ACCESS_CONTROL` içeren SDDL reddedilir. `PIPE_REJECT_REMOTE_CLIENTS` açıktır.
- **Bağlantı sınırı:** `active` sayacı compare-exchange döngüsüyle atomik olarak artırılır;
  sınır aşılırsa yeni boru örneği kapatılır. `total` toplam kabul sayısını tutar.
- **İstek işleme:** Bağlantı başına sıralı; bağlantılar arası eşzamanlı. Satırlar `\n` ile
  sonlanır, `max_message_bytes` sınırı okuma sırasında uygulanır (aşımda `message_too_large`
  yanıtı ve bağlantının kapatılması). Geçersiz UTF-8 / bozuk JSON / yanlış protokol sürümü
  bağlantıyı öldürmeden hata yanıtı alır. İstek `id`'si yanıta aynen konur.
- **İstemci bağlamı:** `GetNamedPipeClientProcessId` ile çekirdekten PID, ardından
  `OpenProcess` + `OpenProcessToken` + `GetTokenInformation(TokenElevation)` ile yükseltme
  durumu. PID alınamazsa `None`, yükseltme bilinmiyorsa `false` kullanılır (fail-closed).
- **Kapanış:** kabul döngüsü `watch` sinyaliyle durur, dinleyici örnek kapatılır. Açık
  istemci bağlantıları süreç çıkışında kapanır; ayrı bir "drain" bekleme süresi yoktur
  (bkz. Bilinen Sınırlar).

## 4. .NET Tarafı (`desktop/`)

| Proje | Hedef | Sorumluluk |
| --- | --- | --- |
| `SecretShadow.Contracts` | `net10.0` | `IpcProtocol` sabitleri, istek/yanıt/olay DTO'ları, `IpcJson` (camelCase, null alanları atla) |
| `SecretShadow.Client` | `net10.0` | `EngineClient`: bağlanma, istek/yanıt eşleme, zaman aşımı, okuma döngüsü, push olayları, boyut sınırı, temiz kapanış |
| `SecretShadow.ServiceControl` | `net10.0-windows` | `EngineService`: SCM durumu, başlatma/durdurma; `EngineServiceException` |
| `SecretShadow.App` | `net10.0-windows` (WPF) | Aşama 2 kabuğu: bağlantı durumu, motor/veritabanı özeti, son 25 olay, `Yenile` |
| `SecretShadow.Client.Tests` | `net10.0` (xUnit) | Sahte Named Pipe sunucusuyla istemci ve sözleşme testleri |

Ortak ayarlar `Directory.Build.props` ile gelir: nullable, implicit usings, en son C# dili,
uyarıların hata sayılması, deterministik derleme. Dış MVVM paketi kullanılmadı.

### 4.1 `EngineClient` davranışı

- Boru adı `\\.\pipe\Ad` veya düz `Ad` kabul edilir; sunucu/uzak yollar ve ad kısmındaki
  ayırıcılar reddedilir.
- `ConnectAsync(timeout)` zaman aşımına ve iptale duyarlıdır; başarısızlıkta
  `EngineConnectionException` (veya iptalde `OperationCanceledException`) atar.
- Her istek benzersiz bir `id` taşır; yanıtlar bir okuma döngüsünde `id` ile eşlenir.
  İstek başına zaman aşımı `EngineRequestTimeoutException` üretir ve bağlantı kullanılabilir
  kalır.
- `SendAsync` `ok: false` yanıtını ham olarak döndürür; tipli sarmalayıcılar
  (`PingAsync`, `GetStatusAsync`, `ListEventsAsync`) `EngineRemoteException`'a çevirir.
- `ok` alanı olmayıp `event` alanı olan mesajlar push olayı sayılır ve `EventReceived` ile
  yayılır (protokolde ayrılmıştır; motor v1 henüz push göndermez). Abone istisnası okuma
  döngüsünü öldürmez.
- Gelen satırlar `maxMessageBytes` sınırına tabidir; aşım veya protokol ihlali okuma
  döngüsünü durdurur, bekleyen istekler `EngineProtocolException` ile tamamlanır.
- Bağlantı koptuğunda bekleyen istekler `EngineConnectionException` alır. `DisposeAsync`
  iptal eder, boruyu kapatır, okuma döngüsünü bekler ve kalan istekleri hata ile kapatır.
- Yanıt yükü `JsonElement` olarak taşınır; `details` gibi şeması esnek alanlar istemciyi
  kırmaz.

### 4.2 WPF Kabuğu (Aşama 2)

`MainViewModel` açılışta ve `Yenile` tıklamasında:

1. SCM'den servis durumunu okur (yönetici gerekmez; kurulu değilse "kurulu değil").
2. Boruya bağlanır (yoksa 3 sn bekler), `get_status` ve `list_events(limit=25)` çağırır.
3. Motor sürümü, mod, çalışma süresi, şema sürümü, olay sayısı, veritabanı boyutu ve olay
   listesini gösterir.
4. Bağlantı hatasında istemciyi sıfırlar, alanları temizler ve Türkçe bir ipucu gösterir
   (`cargo run -p ss_service -- --console`).

Bu arayüz bir geliştirme/doğrulama kabuğudur; gerçek pano ve modüller sonraki aşamalarda
gelecektir. Arka planda otomatik yenileme veya canlı olay akışı yoktur.

## 5. Hata Yönetimi

| Katman | Tip | Kullanım |
| --- | --- | --- |
| `ss_core` | `CoreError::{Config, Io, Serde}` | Yapılandırma, dosya, serileştirme |
| `ss_db` | `DbError::{Sqlite, Io, Migration, Data, Poisoned}` | Depolama ve migration |
| `ss_ipc` | `IpcError::{Io, Security, Protocol}` | Boru, SDDL, protokol |
| `ss_service` | `EngineError::{Core, Db, Ipc, Io, Task}` | Çalışma zamanı |
| IPC | `error.code` + `error.message` | İstemciye kararlı, düşük ayrıntılı hata |
| .NET | `EngineClientException` türevleri | Bağlantı, protokol, uzak hata, zaman aşımı |

IPC hata kodları protokol belgesinde listelenmiştir. İstemciye asla SQLite hata metni,
dosya yolu veya yığın izi gönderilmez; bunlar günlüğe yazılır.

## 6. Yapılandırma, Günlükler ve Dosya Yolları

| Öğe | Yol |
| --- | --- |
| Varsayılan veri dizini | `%ProgramData%\SecretShadow` (`SECRETSHADOW_DATA_DIR` veya `--data-dir` ile değişir) |
| Yapılandırma | `<veri>\config.json` (`--config` ile değişir) |
| Veritabanı | `<veri>\<database.file_name>` (varsayılan `secretshadow.db`) |
| Günlükler | `<veri>\logs\secretshadow-engine.YYYY-MM-DD.log` |
| Servis adı | `SecretShadowEngine` |

Günlük dosyası yazıcısı oluşturulamazsa motor çalışmaya devam eder (dosya katmanı olmadan);
diğer başlatma hataları (geçersiz config, açılamayan veritabanı, tutulan boru adı) motoru
durdurur ve konsolda / SCM çıkış kodunda raporlanır.

## 7. Doğrulama Özeti

Aşama 2 sonunda çalıştırılan komutlar ve sonuçları:

| Komut | Sonuç |
| --- | --- |
| `cargo test --workspace` | 42 test geçti, 0 başarısız (birim + entegrasyon + e2e) |
| `cargo clippy --workspace --all-targets` | 0 uyarı, 0 hata |
| `dotnet build desktop\SecretShadow.slnx` | 0 uyarı, 0 hata |
| `dotnet test desktop\SecretShadow.slnx` | 16 test geçti, 0 başarısız |
| Gerçek motor (`--console`) + .NET `EngineClient` duman testi | `ping`, `get_status`, `list_events`, uzak hata ve bilinmeyen komut beklendiği gibi |
| Gerçek motor + WPF kabuğu (`SecretShadow.exe`) duman testi | Pencere açıldı, `SECRETSHADOW_PIPE` ile verilen boruya bağlandı (motor günlüğünde aynı PID), pencere kapatılınca bağlantı temiz kapandı (çıkış kodu 0) |

Kapsanan başlıca senaryolar:

- Yapılandırma varsayılanları, doğrulama sınırları, bilinmeyen alan reddi, dosya oluşturma
- Migration'ların uygulanması, geri alınması ve baseline tabloların varlığı
- WAL modu, yabancı anahtar zorlaması, olay sıralama/filtreleme/sayfalama, ayar ve denetim
- SDDL doğrulama, istemci PID ve yükseltme tespiti
- Boru üzerinden ping, bilinmeyen komut, bozuk JSON, sürüm uyumsuzluğu, aşırı büyük mesaj,
  eşzamanlı bağlantı sayımı, bağlantı sınırı aşımında bağlantının reddedilmesi ve boşalan
  yuvanın yeniden kullanılması, aynı boruya ikinci sunucunun reddi
- Gerçek motor yaşam döngüsü: başlangıç olayı, `get_status`, `list_events`, filtre,
  geçersiz gövde, kapanışta `Engine stopped` ve denetim kayıtları, ikinci motor çakışması
- .NET istemcisi: istek/yanıt, uzak hata eşleme, bağlantı hatası, push olayı, protokol
  ihlali, aşırı yanıt reddi, bekleyen isteklerin hata ile kapanması, zaman aşımı sonrası
  bağlantının kullanılabilir kalması, boru adı normalizasyonu

## 8. Bilinen Sınırlar (Aşama 2)

- **Servis kurulumu bu geliştirme ortamında uçtan uca çalıştırılmadı**: kabuk yönetici
  değildi. Betikler PowerShell ayrıştırıcısından hatasız geçti; yönetici olmayan çağrıda
  kurulum betiğinin net hata verdiği doğrulandı; servis olmayan modda çalıştırmanın hata
  yolu test edildi. Kurulum, yönetici yetkisi olan bir makinede doğrulanmalıdır.
- **Konsol `Ctrl+C` yolu** elle test edilmedi; aynı `run_engine` kapanış yolu e2e testinde
  `watch` sinyaliyle doğrulandı.
- **Push olayları** protokolde ve .NET istemcisinde ayrılmıştır; motor v1 hiçbir push
  mesajı üretmez. Arayüz bu nedenle yalnızca elle yenilenir.
- **Kapanışta bağlantı boşaltma yoktur**: kabul döngüsü durur, açık bağlantılar süreç
  çıkışında kapanır. Aşama 3+'da gerçek zamanlı akış eklenirken kontrollü kapanış
  (bağlantıları sonlandırma ve bekleme) tasarlanmalıdır.
- **Servis başlangıç durumu**: SCM'ye `Running` bildirimi `run_engine` boruyu dinlemeye
  başlamadan hemen önce yapılır; motor hazır olmadan `Running` görünebilir. Başlatma
  hatası servisi kısa süre sonra durdurur.
- **Tek veritabanı bağlantısı**: tüm sorgular bir mutex arkasından sıralanır. Aşama 2
  yükü için yeterlidir; yoğun izleme yükünde okuma/yazma havuzu değerlendirilmelidir.
- **Yapılandırma sıcak yeniden yükleme** yoktur; değişiklik servis yeniden başlatması ister.
- **Günlük dosyası** oluşturulamazsa sessizce dosya katmanı olmadan devam edilir; ayrı bir
  tanılama uyarısı yoktur.
- **Kimlik doğrulama** yalnızca boru DACL'ı ve çekirdekten alınan istemci kimliğine dayanır;
  ayrı bir oturum/anahtar katmanı yoktur. Aynı makinedeki etkileşimli kullanıcılar salt
  okunur komutları çağırabilir.
- **Arayüz** Aşama 2 kabuğudur: tek pencere, elle yenileme, sınırlı hata metni; tam pano,
  ayarlar, bildirimler ve yerelleştirme altyapısı sonraki aşamalarda gelecektir.
- **Paketleme/dağıtım** yoktur (MSI, kod imzalama, otomatik güncelleme).
