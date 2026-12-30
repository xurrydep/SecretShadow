# SecretShadow IPC Protokolü — v1

Motor (`secretshadow-engine`) ile masaüstü istemcisi (`SecretShadow.exe`) arasındaki yerel
iletişim protokolü. Bu belge **protokol sürümü 1**'i tanımlar.

Rust tarafı: `engine/crates/ss_ipc/src/protocol.rs` ve `ss_service/src/handler.rs`.
.NET tarafı: `desktop/src/SecretShadow.Contracts/` ve `SecretShadow.Client/EngineClient.cs`.
İki taraf aynı tel biçimini paylaşır; değişiklikler her iki tarafta birlikte yapılmalıdır.

## 1. Taşıma ve Çerçeveleme

- **Taşıma:** Windows yerel Named Pipe, çift yönlü bayt akışı.
- **Varsayılan ad:** `\\.\pipe\SecretShadow.Engine` (yapılandırma: `ipc.pipe_name`; geliştirme
  için `--pipe` veya `SECRETSHADOW_PIPE`).
- **Çerçeveleme:** Her mesaj tek satırlık UTF-8 JSON'dur ve `\n` (LF) ile biter. `\r\n` de
  kabul edilir (sunucu satır sonundaki boşlukları kırpar).
- **Boyut sınırı:** Varsayılan 1 MiB (`ipc.max_message_bytes`, 1 KiB–8 MiB). İstemci
  tarafında `IpcProtocol.MaxMessageBytes` (1 MiB) kullanılır. Sınırı aşan sunucu isteği
  `message_too_large` yanıtı alır ve bağlantı kapatılır. Boş satırlar yok sayılır.
- **Eşzamanlılık:** Bir bağlantıda istekler sıralı işlenir; yanıtlar istek sırasıyla gelir.
  İstemci yine de yanıtları `id` alanıyla eşler ve birden çok bağlantı açabilir.
- **Kodlama:** JSON alan adları `camelCase`'tir. Bilinmeyen alanlar üst düzey zarf
  nesnelerinde yok sayılır; komut gövdesi (payload) şemaları tüm komutlarda katıdır
  (`deny_unknown_fields`). İstemci JSON'u `IpcJson.Options` (camelCase, null alanları yazma)
  ile üretir.

## 2. Zarflar

### 2.1 İstek

```json
{"v":1,"id":"7f3c2a","command":"get_status"}
```

| Alan | Tip | Zorunlu | Açıklama |
| --- | --- | --- | --- |
| `v` | sayı | evet | Protokol sürümü; 1 olmalıdır |
| `id` | dize | hayır | İstemci üretir, yanıtta aynen döner. `EngineClient` her zaman üretir |
| `command` | dize | evet | Komut adı |
| `payload` | nesne | hayır | Komuta özgü gövde; yoksa `null` |

### 2.2 Başarılı yanıt

```json
{"v":1,"id":"7f3c2a","ok":true,"payload":{"pong":true}}
```

### 2.3 Hata yanıtı

```json
{
  "v": 1,
  "id": "7f3c2a",
  "ok": false,
  "error": {"code": "invalid_request", "message": "invalid list_events payload: unknown field `bogus`"}
}
```

| Alan | Tip | Açıklama |
| --- | --- | --- |
| `v` | sayı | Sunucunun protokol sürümü (1) |
| `id` | dize? | İstek ayrıştırılabildiyse istekteki `id`; bozuk JSON'da yoktur |
| `ok` | bool | Başarıda `true`, hatada `false` |
| `payload` | nesne? | Yalnızca `ok: true` iken bulunur |
| `error` | nesne? | Yalnızca `ok: false` iken: `{code, message}` |

`message` insan içindir ve sürümler arasında değişebilir; programatik karar için `code`
kullanılmalıdır.

### 2.4 Hata kodları

| `code` | Anlamı | Tipik tetikleyici |
| --- | --- | --- |
| `invalid_request` | İstek ayrıştırılamadı veya gövde geçersiz | Bozuk JSON, geçersiz UTF-8, bilinmeyen gövde alanı, 64 karakterden uzun `category` |
| `unsupported_version` | `v` desteklenmiyor | `v != 1` |
| `message_too_large` | Satır boyut sınırını aştı | `max_message_bytes` aşımı; bağlantı kapanır |
| `unknown_command` | Komut tanınmıyor | `command` bilinmeyen bir değer |
| `access_denied` | Komut yükseltilmiş istemci istiyor | Ayrılmış; şu anda dönen komut yok |
| `server_busy` | Bağlantı sınırı aşıldı | Ayrılmış; sunucu aşımda bağlantıyı yanıtsız kapatır |
| `server_shutting_down` | Motor kapanıyor | Ayrılmış |
| `internal_error` | Sunucu iç hatası | Veritabanı hatası gibi beklenmeyen durumlar; ayrıntı günlükte |
| `not_found` | İstenen kayıt veya dosya yok | `get_file_analysis` kaydı bulamadı; `analyze_path` yolu normal dosya değil |
| `busy` | İşlem reddedildi / motor kapanıyor | Ayrılmış (Aşama 3'te henüz dönen komut yok) |

## 3. Komutlar

### 3.1 `ping`

Bağlantı ve sürüm doğrulaması. Gövde yoktur.

İstek:

```json
{"v":1,"id":"p1","command":"ping"}
```

Yanıt gövdesi:

```json
{
  "pong": true,
  "engineVersion": "0.1.0",
  "protocolVersion": 1,
  "serverTime": "2026-12-30T10:00:00.000Z",
  "clientPid": 4321,
  "connectionId": 7
}
```

| Alan | Tip | Açıklama |
| --- | --- | --- |
| `pong` | bool | Her zaman `true` |
| `engineVersion` | dize | Motor sürümü |
| `protocolVersion` | sayı | 1 |
| `serverTime` | dize | RFC 3339 UTC, milisaniyeli |
| `clientPid` | sayı? | Çekirdeğin bildirdiği istemci PID'i; alınamazsa `null` |
| `connectionId` | sayı | Sunucu içi artan bağlantı kimliği |

### 3.2 `get_status`

Motor, veritabanı, IPC ve istemci özeti. Gövde yoktur.

İstek:

```json
{"v":1,"id":"s1","command":"get_status"}
```

Yanıt gövdesi:

```json
{
  "state": "running",
  "engineVersion": "0.1.0",
  "protocolVersion": 1,
  "startedAt": "2026-12-30T09:58:12.345Z",
  "uptimeSecs": 108,
  "mode": "service",
  "database": {
    "schemaVersion": 2,
    "latestSchemaVersion": 2,
    "eventCount": 2,
    "sizeBytes": 24576
  },
  "ipc": {
    "pipeName": "\\\\.\\pipe\\SecretShadow.Engine",
    "activeConnections": 1,
    "totalConnections": 3
  },
  "client": {"pid": 4321, "elevated": false}
}
```

| Alan | Tip | Açıklama |
| --- | --- | --- |
| `state` | dize | Şu anda her zaman `running` |
| `engineVersion` | dize | Motor sürümü |
| `protocolVersion` | sayı | 1 |
| `startedAt` | dize | Motorun çalışma zamanı başlangıcı (RFC 3339 UTC) |
| `uptimeSecs` | sayı | Başlangıçtan bu yana geçen saniye |
| `mode` | dize | `console` veya `service` |
| `database.schemaVersion` | sayı | Uygulanmış şema sürümü |
| `database.latestSchemaVersion` | sayı | Motorun beklediği en yüksek şema sürümü |
| `database.eventCount` | sayı | `events` tablosundaki satır sayısı |
| `database.sizeBytes` | sayı | Ana veritabanı dosyasının boyutu (WAL hariç) |
| `ipc.pipeName` | dize | Dinlenen tam boru adı |
| `ipc.activeConnections` | sayı | O an açık bağlantı sayısı (bu bağlantı dahil) |
| `ipc.totalConnections` | sayı | Motor başlangıcından beri kabul edilen bağlantı sayısı |
| `client.pid` | sayı? | Çekirdekten istemci PID'i |
| `client.elevated` | bool | İstemci token'ı yükseltilmiş mi; bilinmiyorsa `false` |

### 3.3 `list_events`

Olay geçmişini en yeniden eskiye sayfalar. Gövde isteğe bağlıdır; `{}` veya yoksa
varsayılanlar kullanılır. Bilinmeyen alanlar `invalid_request` üretir.

İstek:

```json
{"v":1,"id":"e1","command":"list_events","payload":{"limit":25,"offset":0,"category":"engine","minSeverity":"info"}}
```

| Alan | Tip | Varsayılan | Kural |
| --- | --- | --- | --- |
| `limit` | sayı | 50 | `0` → 50; üst sınır 200'e kırpılır |
| `offset` | sayı | 0 | Üst sınır 1.000.000'e kırpılır |
| `category` | dize | yok | Tam eşleşme; kırpılır, boşsa yok sayılır; en fazla 64 karakter |
| `minSeverity` | dize | yok | `info`, `low`, `medium`, `high`, `critical`; bu ve üstünü getirir |

Yanıt gövdesi:

```json
{
  "total": 1,
  "limit": 25,
  "offset": 0,
  "items": [
    {
      "id": 1,
      "occurredAt": "2026-12-30T09:58:12.350Z",
      "category": "engine",
      "severity": "info",
      "source": "ss_service",
      "summary": "Engine started",
      "details": {"mode": "service", "version": "0.1.0", "pipeName": "\\\\.\\pipe\\SecretShadow.Engine"}
    }
  ]
}
```

| Alan | Tip | Açıklama |
| --- | --- | --- |
| `total` | sayı | Filtreye uyan toplam olay sayısı |
| `limit` | sayı | Uygulanan (kırpılmış) limit |
| `offset` | sayı | Uygulanan (kırpılmış) offset |
| `items[].id` | sayı | Olay kimliği |
| `items[].occurredAt` | dize | RFC 3339 UTC |
| `items[].category` | dize | Olay kategorisi (`engine` veya `file`) |
| `items[].severity` | dize | `info` … `critical` |
| `items[].source` | dize | Üreten modül (`ss_service` veya `file-analyzer`) |
| `items[].summary` | dize | Kısa açıklama |
| `items[].details` | nesne | Yapısal ayrıntı; şema kategoriye göre değişir, istemci opsiyonel okumalıdır |

### 3.4 `analyze_path`

Mutlak, yerel bir dosyayı talep üzerine analiz eder ve sonucu SQLite'a yazar.
`\\.\`, `\\?\` ve UNC (`\\`) önekleri, göreli yollar ve dizinler reddedilir
(`invalid_request` veya `not_found`). Eşzamanlılık `analysis.concurrency` ile sınırlıdır.

İstek:

```json
{"v":1,"id":"a1","command":"analyze_path","payload":{"path":"C:\\Users\\exsel\\Downloads\\fatura.pdf"}}
```

Yanıt gövdesi (`FileAnalysisReport`):

```json
{
  "fileName": "fatura.pdf",
  "sizeBytes": 18234,
  "extension": "pdf",
  "realType": "pdf",
  "mimeType": "application/pdf",
  "supportLevel": 2,
  "status": "analyzed",
  "hashes": {
    "sha256": "...",
    "sha512": "...",
    "blake3": "...",
    "sizeBytes": 18234,
    "hashStatus": "complete"
  },
  "entropy": 7.42,
  "findings": [
    {
      "ruleId": "document.pdf_javascript",
      "title": "PDF içinde JavaScript",
      "explanation": "...",
      "severity": "medium",
      "analyzer": "document",
      "evidence": "/JS ..."
    }
  ],
  "details": {"route": "document", "summary": {...}},
  "durationMs": 12
}
```

| Alan | Tip | Açıklama |
| --- | --- | --- |
| `fileName` | dize | Dosya adı |
| `sizeBytes` | sayı | Dosya boyutu |
| `extension` | dize? | Küçük harf uzantı |
| `realType` | dize | Sihirli bayt ile bulunan gerçek biçim (`pe`, `zip`, `pdf`, `text`, `unknown`, …) |
| `mimeType` | dize | Tahmini MIME |
| `supportLevel` | sayı | 0 = yalnızca kimlik, 1 = kimlik, 2 = statik sezgisel kurallar |
| `status` | dize | `analyzed` veya `too_large` (`analysis.max_file_bytes` aşıldıysa karma hesaplanmaz) |
| `hashes` | nesne? | SHA-256, SHA-512, BLAKE3 (yalnızca tam analizde) |
| `entropy` | sayı? | Tüm dosyanın Shannon entropisi (bit/bayt) |
| `signature` | nesne? | Yalnızca PE/MSI: `{status, signer?, trustStatus?, offlineChain}`; `status`: `valid`, `not_signed`, `invalid`, `untrusted`, `unverified` |
| `findings` | dizi | Açıklayıcı bulgular; her biri `{ruleId, title, explanation, severity, analyzer, evidence?}` |
| `details` | nesne | Yönlendirme ve biçime özgü özet (`details_json`) |
| `durationMs` | sayı | Analiz süresi |

Bulgular karar değildir; her bulgunun kararlı bir `ruleId`'si ve Türkçe `title` /
`explanation` metni vardır. Hiçbir dosya otomatik silinmez veya dışarı yüklenmez.

### 3.5 `get_file_analysis`

Kaydedilmiş bir analizi `analysisId` veya kanonik `path` ile döndürür. Kayıt yoksa
`not_found`, ikisi de verilmezse `invalid_request`.

İstek:

```json
{"v":1,"id":"g1","command":"get_file_analysis","payload":{"path":"C:\\Users\\exsel\\Downloads\\fatura.pdf"}}
```

Yanıt gövdesi (`FileAnalysisRecord`): `analysisId`, `fileId`, `canonicalPath`, `fileName`,
`sizeBytes?`, `analyzedAt`, `realType?`, `extension?`, `mimeType?`, `supportLevel?`, `status`,
`maxSeverity`, `signatureStatus?`, `signer?`, `entropy?`, `durationMs?`, `findings`, `details`,
`hashes?` (`{sha256, sha512?, blake3?, hashStatus, computedAt}`).

### 3.6 `list_file_analyses`

Kaydedilmiş analizleri en yeniden eskiye sayfalar. Bilinmeyen alanlar `invalid_request` üretir.

İstek:

```json
{"v":1,"id":"l1","command":"list_file_analyses","payload":{"limit":25,"offset":0,"minSeverity":"medium"}}
```

| Alan | Tip | Varsayılan | Kural |
| --- | --- | --- | --- |
| `limit` | sayı | 50 | `0` → 50; üst sınır 200'e kırpılır |
| `offset` | sayı | 0 | Üst sınır 1.000.000'e kırpılır |
| `minSeverity` | dize | yok | `info`, `low`, `medium`, `high`, `critical`; bu ve üstünü getirir |

Yanıt gövdesi: `{total, limit, offset, items}`; her öğe
`{analysisId, fileId, canonicalPath, fileName, sizeBytes?, realType?, extension?, supportLevel?, status, maxSeverity, findingCount, analyzedAt}`.

### 3.7 `get_risk_summary`

Açıklanabilir risk motorunun toplu sayaçları. Gövde yoktur.

Yanıt gövdesi:

```json
{
  "assessmentCount": 2,
  "avgScore": 41.5,
  "maxScore": 83,
  "levelCounts": {"info": 0, "low": 0, "medium": 1, "high": 1, "critical": 0},
  "caseCount": 1,
  "highRiskCases": 1
}
```

| Alan | Tip | Açıklama |
| --- | --- | --- |
| `assessmentCount` | sayı | Kaydedilmiş risk değerlendirmesi sayısı |
| `avgScore` | sayı | Ortalama risk puanı (0–100) |
| `maxScore` | sayı | En yüksek risk puanı |
| `levelCounts` | nesne | `info`, `low`, `medium`, `high`, `critical` başına değerlendirme sayısı |
| `caseCount` | sayı | Kaydedilmiş korelasyon vakası sayısı |
| `highRiskCases` | sayı | Puanı ≥ 50 olan vaka sayısı |

### 3.8 `get_file_risk`

Bir dosyanın en son kaydedilmiş risk değerlendirmesini `analysisId` veya kanonik
`path` ile döndürür. Kayıt yoksa `not_found`; ikisi de yoksa `invalid_request`.

İstek:

```json
{"v":1,"id":"r1","command":"get_file_risk","payload":{"path":"C:\\Users\\exsel\\Downloads\\fatura.pdf.exe"}}
```

Yanıt gövdesi (`RiskAssessment`):
`assessmentId`, `analysisId`, `fileId`, `canonicalPath`, `fileName`, `assessedAt`,
`score` (0–100), `level` (`info`…`critical`), `factors`
(`[{ruleId, title, explanation, points, evidence?}]`), `rationale`, `caseBonus`.

Puan katkılarının tamamı kararlı `ruleId` ve Türkçe açıklama ile döner; puan bir
kötü amaçlı yazılım hükmü değildir.

### 3.9 `list_risk_assessments`

Risk değerlendirmelerini en yeniden eskiye sayfalar. İstek gövdesi opsiyoneldir
(eksik/`null` → varsayılan sayfa).

| Alan | Tip | Varsayılan | Kural |
| --- | --- | --- | --- |
| `limit` | sayı | 50 | `0` → 50; üst sınır 200 |
| `offset` | sayı | 0 | Üst sınır 1.000.000 |
| `minScore` | sayı | yok | 0–100; bu ve üzeri puan |

Yanıt gövdesi: `{total, limit, offset, items}`; her öğe `RiskAssessment` şeklindedir.

### 3.10 `list_correlation_cases`

Korelasyon vakalarını en yüksek risk puanından başlayarak sayfalar. İstek gövdesi
`list_risk_assessments` ile aynıdır (`minScore` vakanın `totalRiskScore` değerine
uygulanır; istek gövdesi opsiyoneldir).

Yanıt gövdesi: `{total, limit, offset, items}`; her öğe:
`{caseId, canonicalPath, fileName, firstSeenAt, lastSeenAt, eventCount, analysisCount,
riskBonus, totalRiskScore, ruleIds, findings}` (`findings` öğeleri
`{ruleId, severity, title, explanation, evidence?}`).

### 3.11 `get_process_summary`

Kullanıcı modu süreç/oturum özetleri (Aşama 5). Gövde yoktur.

Yanıt gövdesi:

```json
{
  "processCount": 3,
  "activeCount": 2,
  "sessionCount": 1,
  "elevatedCount": 1,
  "eventCount": 4
}
```

| Alan | Tip | Açıklama |
| --- | --- | --- |
| `processCount` | sayı | Kayıtlı süreç sayısı |
| `activeCount` | sayı | `endTime` olmayan (hâlâ çalışan) süreç sayısı |
| `sessionCount` | sayı | Etkileşimli oturum sayısı (`ProcessIdToSessionId`) |
| `elevatedCount` | sayı | Yükseltilmiş (Integrity `high`) süreç sayısı |
| `eventCount` | sayı | Kayıt edilmiş süreç yaşam olay sayısı |

### 3.12 `list_processes`

Gözlemlenen süreçleri sayfalar. İstek gövdesi opsiyoneldir:
`{limit, offset, sessionId, activeOnly}`.

| Alan | Tip | Varsayılan | Kural |
| --- | --- | --- | --- |
| `limit` | sayı | 50 | `0` → 50; üst sınır 2000 |
| `offset` | sayı | 0 | Üst sınır 1.000.000 |
| `sessionId` | sayı | yok | Eşleşen oturum filtresi |
| `activeOnly` | bool | `false` | Sadece `endTime` boş olan süreçler |

Yanıt gövdesi: `{total, limit, offset, items}`; her öğe `ProcessRecord`:
`{procUid, pid, ppid, imagePath, userSid, integrity, sessionId, sessionUser,
startTime, endTime, seenAt}`.

### 3.13 `list_process_events`

Süreç yaşam olaylarını (created/exited) sayfalar. İstek gövdesi
opsiyoneldir: `{limit, offset, eventType}`.

| Alan | Tip | Varsayılan | Kural |
| --- | --- | --- | --- |
| `limit` | sayı | 50 | `0` → 50; üst sınır 2000 |
| `offset` | sayı | 0 | Üst sınır 1.000.000 |
| `eventType` | dize | yok | `created` veya `exited` |

Yanıt gövdesi: `{total, limit, offset, items}`; her öğe `ProcessEventRecord`:
`{eventId, procUid, pid, eventType, occurredAt, imagePath, sessionId, details}`.

## 4. Sunucudan İstemciye Olaylar (Ayrılmış)

Protokol, sunucunun istemciye istek dışı olay itmesine izin verir. Aşama 4 motoru **hiçbir
push mesajı göndermez** (dosya izleyici olayları veritabanına `file` kategorisiyle yazılır;
istemci bunları `list_events` ile okur); .NET istemcisi bu zarfı tanır ve `EventReceived`
olayına iletir.

```json
{
  "v": 1,
  "event": "engine.event",
  "topic": "file",
  "payload": {"summary": "örnek"},
  "emittedAt": "2026-12-30T10:00:05.000Z"
}
```

Ayırt etme kuralı: üst düzeyde `ok` alanı olan mesaj yanıt, `event` alanı olan mesaj push
olayıdır. İkisi de yoksa protokol hatasıdır (`EngineProtocolException`; bağlantı kapanır).
Eşleşmeyen veya tekrarlanan `id` taşıyan yanıtlar yok sayılır. Aşama 3+'da gerçek zamanlı
akış eklendiğinde `event` adları ve `topic` değerleri bu belgede tanımlanacaktır.

### 3.14 `quarantine_file` (Aşama 6)

Yerel bir dosyayı karantina dizinine **taşır** (orijinal yol kaldırılır). Otomatik silme yoktur; geri alma `restore_quarantine` ile yapılır. Bu komut kullanıcı onayı gerektiren bir eylemdir (UI onayı).

İstek gövdesi:

```json
{ "v": 1, "id": "uuid", "command": "quarantine_file", "payload": { "path": "C:\\...\\dosya.exe", "reason": "manual_quarantine" } }
```

- `path` (zorunlu): mutlak yerel dosya yolu (`\\?\`, `\\.\`, UNC reddedilir).
- `reason` (opsiyonel): denetim/gerekçe metni; boşsa `manual_quarantine` kullanılır.

Başarı yanıtı `payload` alanı `QuarantineItem` döner (`qId`, `originalPath`, `quarantinePath`, `fileHashSha256`, `quarantinedAt`, `reason`, `riskId`, `restoredAt`, `integrityHash`).

Hatalar: yol geçersiz/dosya yok/taşıma hatası → `invalid_request`; beklenmeyen iç hata → `internal_error`.

### 3.15 `restore_quarantine` (Aşama 6)

Karantinadaki dosyayı özgün konumuna geri taşır.

```json
{ "v": 1, "id": "uuid", "command": "restore_quarantine", "payload": { "quarantineId": 7 } }
```

Başarı: güncellenmiş `QuarantineItem` (`restoredAt` dolu). Hatalar: kayıt yok → `not_found`; zaten geri alınmış / hedef yol dolu / dosya eksik → `invalid_request`.

### 3.16 `list_quarantine` (Aşama 6)

Karantina kayıtlarını sayfalar (en yeni önce). `payload` yok/null kabul edilir.

```json
{ "v": 1, "id": "uuid", "command": "list_quarantine", "payload": { "limit": 25, "offset": 0 } }
```

Yanıt: `{ "total": <n>, "limit": <n>, "offset": <n>, "items": [ QuarantineItem, ... ] }`.
### 3.17 `get_quarantine_policy` (Asama 8)

Karantina politikasini doner (salt okunur). Varsayilan: otomatik karantina kapali, kullanici onayi gerekli.

```json
{ "v": 1, "id": "uuid", "command": "get_quarantine_policy" }
```

Yanit: `{ "autoQuarantine": false, "requireConfirmation": true, "quarantineDirName": "quarantine", "defaultAction": "move_to_quarantine" }`.

### 3.18 Push olay zarfi (Asama 8)

Motor, komut yanitlarina ek olarak baglanti uzerinde satir bazli olay zarfi gonderebilir. Istemci `ok/id` alani olmayan ve `event` alani olan zarfi push olay olarak ele almalidir.

```json
{ "v": 1, "event": "quarantine.item_quarantined", "topic": "quarantine", "emittedAt": "2026-...", "payload": { "qId": 7 } }
```

Yayimlanan olay ornekleri (Asama 8/9): `quarantine.item_quarantined`, `quarantine.item_restored`, `file.analyzed`, `process.created`, `process.exited`.

## 5. Sürümleme Kuralları

- `v` alanı zorunludur ve sunucu yalnızca 1 kabul eder; farklı sürüm `unsupported_version`
  döner. İstemci `IpcProtocol.Version` sabitini kullanır.
- Geriye uyumlu eklemeler (yeni komut, yeni opsiyonel yanıt alanı) protokol sürümünü
  artırmaz; istemciler bilinmeyen yanıt alanlarını yok saymalıdır.
- Kırıcı değişiklikler (alan kaldırma/yeniden adlandırma, anlam değişikliği) yeni bir `v`
  değeri gerektirir; motor bir süre iki sürümü birlikte sunabilir.
- Hata kodları kararlıdır; yeni kodlar eklenebilir.

## 6. Güvenlik

- Boru yalnızca yereldir; `PIPE_REJECT_REMOTE_CLIENTS` açıktır ve DACL yalnızca `SYSTEM`,
  `Administrators` ve etkileşimli kullanıcılara (`IU`) erişim verir.
- Aynı anda aynı adda ikinci bir sunucu açılamaz (`first_pipe_instance`).
- Sunucu istemci PID'ini `GetNamedPipeClientProcessId` ile çekirdekten alır; istek
  gövdesindeki hiçbir kimlik bilgisine güvenilmez.
- `list_events` salt okunurdur. Gelecekteki yazma/silme/karantina komutları
  `ADMIN_COMMANDS` + `ctx.elevated` kontrolünden geçecek şekilde tasarlanmıştır.
- Hata yanıtları iç ayrıntı sızdırmaz; sunucu tarafı hatalar günlüğe yazılır.
- İstemci gelen satırları `maxMessageBytes` ile sınırlar ve bozuk/çok büyük mesajda
  bağlantıyı kapatır.

## 7. .NET İstemci Eşlemesi

| Protokol | .NET tipi / üye |
| --- | --- |
| İstek | `EngineRequest { V, Id, Command, Payload }` |
| Yanıt | `EngineResponse { V, Id, Ok, Payload, Error }` |
| Hata | `EngineError { Code, Message }` → `EngineRemoteException` |
| Push olayı | `EngineEventEnvelope` → `EngineClient.EventReceived` |
| `ping` | `EngineClient.PingAsync()` → `EnginePingResult` |
| `get_status` | `EngineClient.GetStatusAsync()` → `EngineStatus` |
| `list_events` | `EngineClient.ListEventsAsync(ListEventsRequest)` → `EventPage` |
| `analyze_path` | `EngineClient.AnalyzePathAsync(AnalyzePathRequest)` → `FileAnalysisReport` |
| `get_file_analysis` | `EngineClient.GetFileAnalysisAsync(GetFileAnalysisRequest)` → `FileAnalysisRecord` |
| `list_file_analyses` | `EngineClient.ListFileAnalysesAsync(ListFileAnalysesRequest)` → `FileAnalysisPage` |
| `get_risk_summary` | `EngineClient.GetRiskSummaryAsync()` → `RiskSummary` |
| `get_file_risk` | `EngineClient.GetFileRiskAsync(GetFileRiskRequest)` → `RiskAssessment` |
| `list_risk_assessments` | `EngineClient.ListRiskAssessmentsAsync(RiskPageRequest)` → `RiskAssessmentPage` |
| `list_correlation_cases` | `EngineClient.ListCorrelationCasesAsync(RiskPageRequest)` → `CorrelationCasePage` |
| `get_process_summary` | `EngineClient.GetProcessSummaryAsync()` → `ProcessSummary` |
| `list_processes` | `EngineClient.ListProcessesAsync(ProcessListRequest)` → `ProcessPage` |
| `list_process_events` | `EngineClient.ListProcessEventsAsync(ProcessEventListRequest)` → `ProcessEventPage` |
| Bulgu / karma / imza | `Finding`, `FileHashes`, `SignatureInfo`, `FileHashRecord`, `StoredSignature` |
| Risk / korelasyon | `RiskFactor`, `CorrelationFinding`, `RiskAssessment`, `CorrelationCase` |
| Bağlantı kopması | `EngineConnectionException` |
| Protokol ihlali | `EngineProtocolException` |
| Zaman aşımı | `EngineRequestTimeoutException` |

`EngineRequest.Payload` bir `JsonElement?`'dır; tipli komut sarmalayıcıları gövdeyi
`IpcJson.Options` ile üretir. `SendAsync` ham `EngineResponse` döndürdüğü için `ok: false`
yanıtlarında istisna atmaz; tipli sarmalayıcılar `EngineRemoteException` atar.
