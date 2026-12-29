# SecretShadow

**See What Antivirus Can't.**

Windows 10/11 için gerçek zamanlı güvenlik ve tehdit analizi platformu. Motor Rust ile
yazılmış bir Windows servisi, masaüstü arayüzü C#/.NET (WPF) ile yazılmış bir istemcidir;
ikisi arasındaki iletişim yerel Named Pipe üzerinden JSON Lines protokolü ile yapılır.

> **Durum: Aşama 2 — Temel Altyapı tamamlandı.**
> Bu depoda yalnızca altyapı vardır: motor iskeleti, IPC, SQLite, günlükleme,
> yapılandırma, Windows servisi barındırma, .NET istemci kütüphanesi ve WPF kabuğu.
> Dosya/process izleme, analiz kuralları, korelasyon, risk motoru ve tam arayüz
> sonraki aşamalarda eklenecektir. Ayrıntılar: [Aşama 2 mimari notu](docs/architecture/stage2-infrastructure.md).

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
│       ├── ss_core/              yapılandırma, hata, model, günlükleme, sürüm sabitleri
│       ├── ss_db/                SQLite erişimi, migration'lar, olay/denetim deposu
│       ├── ss_ipc/               Named Pipe sunucusu, protokol tipleri, DACL/güvenlik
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

Öncelik: komut satırı (`--data-dir`, `--config`, `--pipe`) → ortam değişkenleri
(`SECRETSHADOW_DATA_DIR`, `SECRETSHADOW_LOG`) → `config.json` → varsayılanlar.

## Güvenlik Varsayılanları (Aşama 2)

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
- Hiçbir veri dışarı yüklenmez, hiçbir dosya otomatik silinmez; Aşama 2'de dosya
  analizi/karantina yoktur.
- Ham dosya içeriği veya gizli değerler veritabanına yazılmaz (şema yorumları ve
  `events` kayıtları yalnızca meta veri/özet tutar).

## Dokümantasyon

- [Aşama 2 — Temel Altyapı Mimarisi](docs/architecture/stage2-infrastructure.md)
- [IPC Protokolü v1](docs/api/ipc-protocol.md)

## Aşama Durumu

| Aşama | İçerik | Durum |
| --- | --- | --- |
| 1 | Fizibilite ve mimari | Tamamlandı |
| 2 | Temel altyapı (bu depo) | Tamamlandı |
| 3+ | İzleme, dosya zekâsı, korelasyon, risk, arayüz, sertleştirme | Başlanmadı |
