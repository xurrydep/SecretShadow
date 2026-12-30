# Aşama 5 — Süreç/oturum İzleme ve Süreç–Dosya Korelasyonu

Bu belge SecretShadow'un **Aşama 5** kapsamını, kurallarını, sınırlarını ve
bilinçli sınırlamaları açıklar. Önceki aşamalar:
[Aşama 4](stage4-correlation-risk.md), [IPC protokolü](../api/ipc-protocol.md).

## 1. İlkeler

- **User-mode yalnız izleme:** Kernel driver/sandbox yoktur; süreç taraması
  `CreateToolhelp32Snapshot` (Toolhelp32) ve process token/session API'leriyle
  yapılır. Yalnızca süreç kimliği, görsel yolu, integrity ipucu ve oturum
  bilgisi toplanır; komut satırı, çalışma belgesi veya Bellek içeriği
  asla okunmaz.
- **Olay merkezi:** İki snapshot arası fark `diff_snapshots` ile
  `Created`/`Exited` olaylarına çevrilir. Monitorin kuyruğu sınırlıdır
  (`queue_capacity`, varsayılan 256); kuyruk taşarsa olay düşer ve
  `dropped_events` sayacıyla raporlanır.
- **Açıklanabilir korelasyon:** Süreç–dosya eşleşmeleri de kararlı
  `ruleId`, Türkçe açıklama ve kanıt bilgisiyle eklenir; puan yok sayılır.

## 2. Modüller

| Crate / modül | Görev |
| --- | --- |
| `ss_process` | Saf diff/filter (`diff_snapshots`, `filter_snapshot`) + Windows snapshot (`collect_snapshot`), `ProcessMonitor` (bounded kuyruk, `Drop` ile durdurma) |
| `ss_db::processes` | Baseline `processes` ve `process_events` tabloları üzerinde depo: `upsert_process`, `mark_process_ended`, `record_process_event`, `get_process_by_pid`, `list_processes`, `list_process_events`, `process_summary` |
| `ss_correlation` | `CorrelationProcess` girişi ve iki yeni kural: `corr.process_executed_analyzed_file`, `corr.process_user_writable_image` |
| `ss_service::process_service` | `ProcessMonitor` olaylarını bridge edip SQLite'a yazar; her olayta korelasyonu yeniden yükler |
| `.NET` | 3 yeni IPC komutu, DTO'lar, `EngineClient` metotları ve WPF süreç/oturum kartı |

### Süreç izleme ayarları (`process_monitoring`)

| Ayar | Varsayılan | Kural |
| --- | --- | --- |
| `enabled` | `true` | Kapalıysa monitör başlatılmaz |
| `poll_interval_ms` | 5000 | 1000 – 60000 |
| `include_system` | `false` | Sistem süreçleri (PID 0/4, System vb.) yalnızca dahil edilir |
| `max_processes` | 2000 | 100 – 10000; her snapshot'te en fazla bu sayı tutulur |

`SnapshotOptions::from_config` her zaman kendi PID'sini (`exclude_pids`)
filtreler; filtre ayrıca sistem adları ve `max_processes` ile sınırlandırılır.

### Süreç–dosya korelasyon kuralları

Varsayılan zaman penceresi 300 sn (`CorrelationOptions.window_secs`).

| `ruleId` | Tetikleyici | Vaka bonusu |
| --- | --- | --- |
| `corr.process_executed_analyzed_file` | Süreç görsel yolu, normalize edilmiş analiz `canonicalPath` ile eşleşir **ve** süreç `start_time`, analiz `analyzed_at` ile pencere içinde yakın | +10 (Medium) |
| `corr.process_user_writable_image` | Eşleşen süreç görsel yolu kullanıcı yazılabilir dizinlerde (İndirilenler/Masaüstü/Temp/AppData/Public) **ve** analiz risk puanı ≥ 25 | +15 (High) |

Bu kurallar yalnızca **eşleşme ve zaman yakınlığı** gösterir; dosyanın o
süreç tarafından başlatıldığı kanıtlanmaz.

## 3. Veri Akışı ve Depolama

```text
ProcessService::start (config.process_monitoring)
    -> SnapshotOptions::from_config(config, std::process::id())
    -> ProcessMonitor::start (ilk snapshot + diff, poll aralığı)
    -> bounded kuyruk -> bridge (tokio mpsc) -> persist_event (spawn_blocking)
    -> Created: upsert_process + record_process_event("created")
      + dosya analizi ile yol eşleşirse file_event'e bağlanır
      + `process` kategorili bir olay yazar (dosya eşleşmediyse)
    -> Exited: mark_process_ended + record_process_event("exited")
      + `process` kategorili bir olay yazar
    -> risk.refresh_correlation() (süreç korelasyon kuralları tekrar uygulanır)
```

`ProcessInfo` alanları: `pid`, `ppid`, `image_path`, `user_sid`,
`integrity` (`high`/`medium` Integrity hint'i), `session_id`,
`session_user` (`WTSQuerySessionInformationW`), `start_time`
(RFC 3339 UTC), `elevated`.

Migration **0004** (`0004_stage5_processes.sql`) mevcut `processes`
tablosuna `session_id`, `session_user`, `seen_at` sütunlarını ekler
(çakışan yeni tablo oluşturmaz) ve `idx_processes_session`,
`idx_process_events_time` indekslerini açar.

## 4. IPC ve Arayüz

Protokol sürümü 1'dir (geriye uyumlu komut eklemesi):
`get_process_summary`, `list_processes`, `list_process_events`.
Ayrıntılar: [IPC protokolü](../api/ipc-protocol.md).

.NET eşlemesi: `EngineClient.GetProcessSummaryAsync()` →
`ProcessSummary`, `EngineClient.ListProcessesAsync(ProcessListRequest)` →
`ProcessPage`, `EngineClient.ListProcessEventsAsync(ProcessEventListRequest)`
→ `ProcessEventPage`.

WPF kabuğunda durum kartında aktif süreç, oturum, yükseltilmiş süreç ve
süreç olay sayıları; alt kartta en yeni 12 süreç yaşam olayı
(zaman, tür, PID, oturum, süreç görünümü) listelenir.

## 5. Sınırlamalar

- Kullanıcı modu yalnız izleme: ağ/registry/persistence korelasyonu, karantina
  ve geri alma bu aşamada yoktur (Aşama 5+).
- Process diff'i anlık süreç yürütme (kill, exec, oturum geçişi) olayları
  üretmez; yalnızca snapshot farkı (created/exited) bildirir.
- Oturum bilgisi yalnızca WTS'ten gelir; oturum geçişi/katılımı yansıtmaz.
- Risk puanı statik analiz puanlarına dayanır; süreç eşleşmesi puanı
  korelasyon vaka bonusuna eklenir.
- Windows hedeflenir; non-Windows platformda `collect_snapshot` `Unsupported`
  hatası döner.
