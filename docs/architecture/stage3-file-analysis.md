# Aşama 3 — Dosya Analiz Motoru Mimarisi

Bu belge SecretShadow'un **Aşama 3 (Dosya Analiz Motoru)** kapsamını, modül
sınırlarını, veri akışını, kaynak sınırlarını ve bilinçli sınırlamaları açıklar.
Önceki aşamalar için bkz. [Aşama 2 mimari notu](stage2-infrastructure.md) ve
[IPC protokolü](../api/ipc-protocol.md).

## 1. Kapsam ve İlkeler

- **Yalnızca statik, yerel analiz:** Dosya içeriği ağa gönderilmez, şüpheli dosya
  otomatik silinmez/karantinaya alınmaz, kullanıcı dışında hiçbir süreç karar vermez.
- **Açıklanabilir bulgular:** Her bulgunun kararlı bir `ruleId`'si, önem düzeyi
  (`info` … `critical`), Türkçe başlığı/açıklaması ve varsa sınırlı kanıtı vardır.
  Bulgu bir "virüs" hükmü değil, gözlemlenebilir bir göstergedir.
- **Kaynak sınırları:** Her aşama boyut, girdi sayısı, iç içe geçme derinliği,
  süre ve eşzamanlılık sınırlarına tabidir. Sınırlar aşıldığında analiz durdurulur
  ve bunu açıklayan bir bulgu/durum üretilir; sessizce başarısız olunmaz.
- **Çevrimdışı imza:** `WinVerifyTrust` yalnızca yerel sertifika deposu/önbelleği ile
  çağrılır (`WTD_CACHE_ONLY_URL_RETRIEVAL`, iptal denetimi kapalı). Ağ isteği yapılmaz.

## 2. Crate Yapısı

```text
ss_core::analysis     Finding, normalize_findings, max_severity
ss_core::config       MonitoringConfig, AnalysisConfig, varsayılanlar ve doğrulama
ss_magic              sihirli baytlarla gerçek biçim ve MIME tanıma
ss_hash               SHA-256 + SHA-512 + BLAKE3 tek geçişte, Shannon entropisi
ss_pe                 PE başlık, section, import/export, overlay, ikon/ayar sezgileri
ss_signature          çevrimdışı Authenticode (WinVerifyTrust) + imzalayan adı
ss_scripts            PowerShell (-EncodedCommand), VBScript, batch, JS, LNK, URL
ss_documents          OOXML/OLE/VBA makro, PDF/JS, RTF, MSI/MSIX, LNK
ss_archive            ZIP/TAR/GZIP envanteri, 7z/RAR/CAB/ISO kimlik yalnızca
ss_file_analyzer      saf analiz hattı (analyze_path / analyze_bytes)
ss_file_monitor       notify -> debounce -> sınırlı tokio kuyruğu
ss_db::files          migration 0002 + dosya/gözlem/karma/analiz deposu
ss_service            AnalysisService, izleyici bağlantısı, IPC komutları
```

### Destek düzeyleri

| `supportLevel` | Anlamı |
| --- | --- |
| `0` | Bilinmeyen biçim: yalnızca kimlik ve karma/entropi |
| `1` | Kimlik: biçim ve temel yapı doğrulandı, derin kural yok |
| `2` | Statik sezgisel kurallar uygulandı (bulgu üretilebilir) |

## 3. Analiz Hattı (`ss_file_analyzer`)

`analyze_path(path, limits)` ve `analyze_bytes(name, bytes, limits)` aynı saf hattı
çalıştırır; yan etki (veritabanı, günlük, ağ) yoktur:

1. **Boyut kontrolü:** `max_file_bytes` (varsayılan 128 MiB) aşılırsa dosya yalnızca
   sınırlı önekten tanınır; `status = "too_large"` döner, karma hesaplanmaz ve
   `file.too_large` bulgusu eklenir.
2. **Sihirli bayt tanıma (`ss_magic`):** Uzantıya güvenilmez; gerçek biçim baytlardan
   belirlenir. Uzantı ile gerçek biçim uyuşmazsa `file.extension_mismatch` üretilir.
3. **Biçime göre yönlendirme:** `pe`, `script`/`text`, `document`/`ole`/`pdf`/`rtf`,
   `archive` (`zip`/`tar`/`gzip`/desteklenmeyen). Ayrıştırıcı hata verirse
   `file.parse_error` bulgusu eklenir ve analiz güvenli biçimde sürer.
4. **Karma ve entropi (`ss_hash`):** Tam analiz edilen dosyada üç özet tek geçişte
   hesaplanır; yüksek entropi eşiği aşılırsa `file.high_entropy` bulgusu eklenir.
5. **İmza (`ss_signature`):** Yalnızca PE ve MSI için, çevrimdışı doğrulama.
   PE/MSI dışı dosyalarda imza kontrolü çağrılmaz.
6. **Zaman bütçesi:** `max_analysis_secs` (varsayılan 10 sn) aşılırsa `file.time_budget`
   bulgusu eklenir; kalan aşamalar atlanır.

Bulgular önem düzeyine, `ruleId` ve kanıta göre deterministik olarak sıralanır ve
yinelenenler kaldırılır (`normalize_findings`).

### Arşiv güvenliği (`ss_archive`)

- Hiçbir şey diske ayıştırılmaz. ZIP `by_index_raw` ile merkezi dizinden okunur;
  TAR yalnızca 512 baytlık başlıkları inceler.
- Path traversal (`..`), mutlak yol, UNC, NTFS ADS (`:`), çift uzantı, çalıştırılabilir
  veya makrolu belge, şifreli girdi, girdi/boyut sınırı ve yüksek sıkıştırma oranı
  (`≥100:1` ve `≥10 MiB` açılmış) kuralları uygulanır.
- İç içe ZIP/TAR ve sınırlı GZIP yükleri bellek içinde `max_archive_depth`,
  `max_archive_nested_bytes` ve `max_archive_expanded_bytes` altında taranır.
- 7z, RAR, CAB ve ISO yalnızca tanınır; `archive.unsupported_format` ile sınırlama
  açıkça bildirilir (yanlış "temiz" sonucu üretilmez).

## 4. Dosya İzleme (`ss_file_monitor`) ve Servis Bağlantısı

```text
notify::RecommendedWatcher
    -> std::sync::mpsc::sync_channel(4096) (try_send, taşmada düşür+say)
    -> debounce iş parçacığı (path başına, debounce_ms)
    -> tokio::sync::mpsc::channel(queue_capacity) (try_send, taşmada düşür+say)
    -> ss_service: AnalysisService / mark_file_deleted
```

- Varsayılan izlenen dizinler: `%USERPROFILE%\Downloads`, `Desktop`, `Documents` ve
  geçici dizin; `monitoring.extra_directories` ile genişletilebilir.
- Motorun kendi veri dizini `ignore_paths` içindedir; geçici/parçalı uzantılar ve `~$`
  öneki varsayılan olarak atlanır.
- `Created`/`Modified` olayları `AnalysisService::analyze_path` ile analiz edilir ve
  kaydedilir; `Removed` olayı `files.is_deleted = 1` olarak işaretlenir.
- Aynı `AnalysisService` hem izleyici olayları hem de talep üzerine `analyze_path`
  IPC komutu için kullanılır; `tokio::sync::Semaphore` eşzamanlılığı sınırlar,
  analiz `spawn_blocking` ile çalıştırılır.

## 5. Kalıcı Depolama (`ss_db`, migration 0002)

Şema sürümü **2**'dir. `0002_stage3_file_analysis.sql` ile eklenen alanlar:

- `file_analysis.details_json` (yönlendirme + biçim özeti),
- `status` (`analyzed`), `duration_ms`,
- `max_severity`, `max_severity_rank`, `finding_count` ve
  `idx_file_analysis_time` / `idx_file_analysis_severity` indeksleri.

`ss_db::files` deposu: `files`, `file_observations`, `file_hashes`, `file_analysis`
ve `file_events` tablolarını yönetir. Windows `fs::canonicalize` çıktısındaki
`\\?\` öneki veritabanı anahtarlarından temizlenir; `file_name` kanonik yolun son
bileşenidir. Ham dosya içeriği kaydedilmez.

## 6. IPC ve .NET Eşlemesi

Protokol sürümü **1** olarak kaldı (geriye uyumlu ekleme). Yeni komutlar:

| Komut | İstek | Yanıt |
| --- | --- | --- |
| `analyze_path` | `{"path": "..."}` | `FileAnalysisReport` |
| `get_file_analysis` | `{"analysisId": ...}` veya `{"path": "..."}` | `FileAnalysisRecord` veya `not_found` |
| `list_file_analyses` | `limit`, `offset`, `minSeverity` | `FileAnalysisPage` |

Yeni hata kodları: `not_found`, `busy`. .NET tarafında `IpcProtocol.Commands` /
`ErrorCodes`, `SecretShadow.Contracts.Messages` DTO'ları ve `EngineClient` yöntemleri
aynı tel biçimini yansıtır. Ayrıntılar: [IPC protokolü](../api/ipc-protocol.md).

## 7. Güvenlik ve Sınırlamalar

- `analyze_path` yalnızca yerel, mutlak, normal dosya yollarını kabul eder; `\\.\`,
  `\\?\` ve UNC önekleri reddedilir.
- IPC boru DACL ve istemci kimlik doğrulaması Aşama 2'deki gibidir; yeni komutlar
  salt okunur veya yerel dosya analizidir, yükseltilmiş yetki gerektirmez.
- Kötü amaçlı yazılım/zaafiyet hükmü verilmez: kurallar statik göstergelerdir;
  yanlış pozitif ve yanlış negatifler olasıdır. Karar ve müdahale kullanıcıya aittir.
- **Bilinçli sınırlamalar (Aşama 4+ için):**
  - 7z/RAR/CAB/ISO içerik listesi çıkarılmaz (yalnızca kimlik).
  - Şifreli arşivler ve şifreli Office belgeleri içerik düzeyinde incelenemez.
  - Sunucudan istemciye gerçek zamanlı olay akışı (push) henüz yok; olaylar
    `list_events` ile okunur.
  - Korelasyon, risk puanı, süreç izleme, karantina/geri alma ve WPF analiz ekranı
    bu aşamada yoktur.
  - Windows servisi kurulumu/start/stop yalnızca yönetici kabukta denenebilir;
    geliştirme ortamında `--console` ve e2e testleriyle doğrulandı.
