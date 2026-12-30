# Aşama 4 — Korelasyon ve Açıklanabilir Risk Motoru

Bu belge SecretShadow'un **Aşama 4** kapsamını, kurallarını, sınırlarını ve
bilinçli sınırlamaları açıklar. Önceki aşamalar:
[Aşama 3](stage3-file-analysis.md), [IPC protokolü](../api/ipc-protocol.md).

## 1. İlkeler

- **Açıklanabilirlik:** 0–100 arasındaki risk puanının her puanı kararlı bir
  `ruleId`, Türkçe başlık/açıklama ve varsa sınırlı kanıtla döndürülür.
- **Hüküm değil, gösterge:** Puan ve korelasyon kuralları kötü amaçlı yazılım
  hükmü vermez; otomatik silme, karantina veya müdahale yapılmaz.
- **Kural tabanlı ve deterministik:** Opaque model/skorlama yoktur; aynı girdi
  her zaman aynı puanı ve gerekçeleri üretir. `confidence = 1.0` alanı yalnızca
  deterministik kural değerlendirmesini ifade eder, kötü niyet kesinliğini değil.
- **Sınırlı kaynak:** Korelasyon en yeni 200 analiz ve 500 `file` olayıyla,
  en fazla 100 vaka ile sınırlıdır; analiz başına en çok 24 etken saklanır.

## 2. Modüller

| Crate / modül | Görev |
| --- | --- |
| `ss_correlation` | Saf, I/O'suz korelasyon: yol ve klasör bazlı gruplama, zaman penceresi, açıklanabilir vaka kuralları |
| `ss_risk` | Saf risk puanlaması: bulgu önem derecesi + bağlam etkenleri, sınırlı toplam ve Türkçe gerekçe |
| `ss_db::risk` | Baseline `risk_assessments` ve `correlations` tabloları üzerinde depo (migration 0003) |
| `ss_service::risk_service` | Analiz sonrası korelasyon + risk değerlendirmesi, IPC sorguları |
| `.NET` | 4 yeni IPC komutu, DTO'lar, `EngineClient` metotları ve WPF risk görünümü |

### Korelasyon kuralları (`ss_correlation`)

Varsayılan zaman penceresi 300 saniyedir. Tüm kuralların kararlı kimlikleri ve
Türkçe açıklamaları vardır:

| `ruleId` | Tetikleyici | Vaka bonusu |
| --- | --- | --- |
| `corr.rapid_changes` | Aynı yol için pencere içinde ≥3 `file` olayı | +8 |
| `corr.repeated_high_findings` | Aynı dosyada ≥2 yüksek/kritik analiz | +12 |
| `corr.double_ext_execution` | Uzantı uyuşmazlığı/çift uzantı + çalıştırılabilir içerik | +10 |
| `corr.archive_to_executable` | Arşiv analizini pencere içinde aynı klasörde çalıştırılabilir/script izledi | +20 |
| `corr.encoded_script_chain` | Kodlanmış komutlu senaryo + aynı klasörde başka senaryo/PE | +18 |
| `corr.suspicious_bundle` | Aynı klasörde ≥3 farklı dosya puanı ≥25 | +10 |

Vaka bonusu en fazla 35 puanla sınırlıdır; vaka puanı
`min(100, max(analiz puanları) + bonus)` olarak hesaplanır. Vaka kimliği
(`case_key`) kanonik yol ve ilk görülme zamanından türetilen kararlı bir özet
(`case-<16 hex>`) ile oluşturulur; tekrar çalıştırmada aynı vaka güncellenir.

### Risk etkenleri (`ss_risk`)

| `ruleId` | Koşul | Puan |
| --- | --- | --- |
| `risk.finding.<ruleId>` | Her analiz bulgusunun önem derecesi (`low` 4, `medium` 10, `high` 22, `critical` 35); toplam bulgu puanı 55 ile sınırlı | 4–35 |
| `risk.extension_mismatch` | `file.extension_mismatch` | +12 |
| `risk.invalid_signature` | `invalid` / `untrusted` Authenticode | +30 |
| `risk.unsigned_executable` | PE/MSI, `not_signed` / `unverified` | +18 |
| `risk.high_entropy` | Entropi ≥ 7.5 bit/bayt ve içerik taşıyan biçim | +10 |
| `risk.user_writable_executable` | İndirilenler/Masaüstü/Temp/AppData/Public içinde çalıştırılabilir/script | +14 |
| `risk.double_extension` | Belge uzantısı + çalıştırılabilir/script uzantısı | +15 |
| `risk.archive_traversal` | `archive.path_traversal` | +20 |
| `risk.too_large_skipped` | `too_large` kör noktası (puan eklemez) | 0 |
| `risk.correlation_bonus` | Eşleşen korelasyon vakasının bonusu (≤35) | ≤35 |

Puan düzeyi eşlemesi: `0 → info`, `1–24 → low`, `25–49 → medium`,
`50–74 → high`, `75–100 → critical`. Toplam 100 ile sınırlıdır.

## 3. Veri Akışı ve Depolama

```text
AnalysisService::analyze_path
    -> persist (files, file_observations, file_hashes, file_analysis, file_events)
    -> RiskService::assess_and_store
        -> refresh_correlation (son 200 analiz + 500 file olayı -> correlate -> upsert)
        -> ss_risk::assess_analysis + eşleşen vaka bonusu
        -> risk_assessments INSERT
```

Migration **0003** (`0003_stage4_risk.sql`) Aşama 1'de belgelenmiş tabloları
genişletir (çakışan yeni tablo oluşturmaz):

- `risk_assessments`: `analysis_id`, `factors_json`, `rationale`, `case_bonus`
  (mevcut `severity_band`, `reasons_json`, `confidence`, `model_version` alanları
  da doldurulur; `model_version = 'stage4-rules-v1'`).
- `correlations`: `case_key` (benzersiz indeks), `canonical_path`, `file_name`,
  `event_count`, `analysis_count`, `risk_bonus`, `rule_ids_json`, `findings_json`.
- İlgili indeksler.

## 4. IPC ve Arayüz

Protokol sürümü 1'dir (geriye uyumlu komut eklemesi):
`get_risk_summary`, `get_file_risk`, `list_risk_assessments`,
`list_correlation_cases`. Ayrıntılar: [IPC protokolü](../api/ipc-protocol.md).

WPF kabuğu durum kartında ortalama/en yüksek risk, değerlendirme ve vaka
sayılarını; alt kartta en yeni 15 değerlendirmenin zaman, dosya, puan, düzey ve
gerekçesini gösterir (satır ipucunda etken listesi). Risk komutlarını
desteklemeyen eski bir motorda yalnızca risk bölümü "desteklemiyor" mesajına
düşer; bağlantı ve olay görünümü etkilenmez.

## 5. Sınırlamalar

- Zamansal korelasyon birlikte çalıştırma kanıtı değildir; yalnızca gözlemlenen
  yakınlığı bildirir.
- Süreç ağacı, kullanıcı oturumu, ağ/registry/persistence korelasyonu ve
  karantina/geri alma bu aşamada yoktur (Aşama 5+).
- Risk puanı statik analiz bulgularına dayanır; şifreli/ayıştırılamayan içerikte
  eksik kalabilir (`risk.too_large_skipped` ve `archive.unsupported_format`
  bu kör noktaları açıkça bildirir).
- Sunucudan istemciye gerçek zamanlı olay akışı (push) henüz yoktur; yeni
  değerlendirmeler `Yenile` ile görünür.
