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
  nesnelerinde yok sayılır; komut gövdesi (payload) şemaları `list_events` için katıdır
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
| `unknown_command` | Komut tanınmıyor | `command` değeri `ping`, `get_status`, `list_events` dışında |
| `access_denied` | Komut yükseltilmiş istemci istiyor | Ayrılmış; Aşama 2'de dönen komut yok |
| `server_busy` | Bağlantı sınırı aşıldı | Ayrılmış; sunucu aşımda bağlantıyı yanıtsız kapatır |
| `server_shutting_down` | Motor kapanıyor | Ayrılmış |
| `internal_error` | Sunucu iç hatası | Veritabanı hatası gibi beklenmeyen durumlar; ayrıntı günlükte |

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
    "schemaVersion": 1,
    "latestSchemaVersion": 1,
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
| `items[].category` | dize | Olay kategorisi (Aşama 2: `engine`) |
| `items[].severity` | dize | `info` … `critical` |
| `items[].source` | dize | Üreten modül (Aşama 2: `ss_service`) |
| `items[].summary` | dize | Kısa açıklama |
| `items[].details` | nesne | Yapısal ayrıntı; şema kategoriye göre değişir, istemci opsiyonel okumalıdır |

## 4. Sunucudan İstemciye Olaylar (Ayrılmış)

Protokol, sunucunun istemciye istek dışı olay itmesine izin verir. Aşama 2 motoru **hiçbir
push mesajı göndermez**; .NET istemcisi bu zarfı tanır ve `EventReceived` olayına iletir.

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
| Bağlantı kopması | `EngineConnectionException` |
| Protokol ihlali | `EngineProtocolException` |
| Zaman aşımı | `EngineRequestTimeoutException` |

`EngineRequest.Payload` bir `JsonElement?`'dır; tipli komut sarmalayıcıları gövdeyi
`IpcJson.Options` ile üretir. `SendAsync` ham `EngineResponse` döndürdüğü için `ok: false`
yanıtlarında istisna atmaz; tipli sarmalayıcılar `EngineRemoteException` atar.
