# SecretShadow IPC Protocol - v1

Local communication protocol between the engine (`secretshadow-engine`) and desktop client (`SecretShadow.exe`). This document defines **protocol version 1**.

Rust side: `engine/crates/ss_ipc/src/protocol.rs` and `ss_service/src/handler.rs`.
.NET side: `desktop/src/SecretShadow.Contracts/` and `SecretShadow.Client/EngineClient.cs`.
Both sides share the same wire format; changes must be made on both sides together.

## 1. Transport and Framing

- **Transport:** Windows local Named Pipe, duplex byte stream.
- **Default name:** `\\.\pipe\SecretShadow.Engine` (config: `ipc.pipe_name`; for development use `--pipe` or `SECRETSHADOW_PIPE`).
- **Framing:** Each message is a single-line UTF-8 JSON object terminated by `\n` (LF). `\r\n` is also accepted (server trims line ending whitespace).
- **Size limit:** Default 1 MiB (`ipc.max_message_bytes`, 1 KiB-8 MiB). Client uses `IpcProtocol.MaxMessageBytes` (1 MiB). Oversized server request gets `message_too_large` response and connection is closed. Empty lines are ignored.
- **Concurrency:** Requests on one connection are processed sequentially; responses arrive in request order. Client still matches responses by `id` and may open multiple connections.
- **Encoding:** JSON field names are `camelCase`. Unknown fields are ignored in top-level envelope objects; command payload schemas are strict (`deny_unknown_fields`) for all commands. Client serializes with `IpcJson.Options` (camelCase, omit nulls).

## 2. Envelopes

### 2.1 Request

```json
{"v":1,"id":"7f3c2a","command":"get_status"}
```

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `v` | number | yes | Protocol version; must be 1 |
| `id` | string | no | Client-generated, echoed in response. `EngineClient` always generates it |
| `command` | string | yes | Command name |
| `payload` | object | no | Command-specific body; omitted or `null` when not needed |

### 2.2 Success response

```json
{"v":1,"id":"7f3c2a","ok":true,"payload":{"pong":true}}
```

### 2.3 Error response

```json
{
  "v": 1,
  "id": "7f3c2a",
  "ok": false,
  "error": {"code": "invalid_request", "message": "invalid list_events payload: unknown field `bogus`"}
}
```

| Field | Type | Description |
| --- | --- | --- |
| `v` | number | Server protocol version (1) |
| `id` | string? | Request `id` if request could be parsed; absent on malformed JSON |
| `ok` | bool | `true` on success, `false` on error |
| `payload` | object? | Present only when `ok: true` |
| `error` | object? | Present only when `ok: false`: `{code, message}` |

`message` is human-readable and may change across versions; use `code` for programmatic decisions.

### 2.4 Error codes

| `code` | Meaning | Typical trigger |
| --- | --- | --- |
| `invalid_request` | Request could not be parsed or payload is invalid | Malformed JSON, invalid UTF-8, unknown payload field, `category` longer than 64 chars |
| `unsupported_version` | `v` is not supported | `v != 1` |
| `message_too_large` | Line exceeded size limit | `max_message_bytes` exceeded; connection closes |
| `unknown_command` | Command not recognized | Unknown `command` value |
| `access_denied` | Command requires elevated client | Reserved; no current command returns it |
| `server_busy` | Connection limit exceeded | Reserved; server currently closes connection on overflow |
| `server_shutting_down` | Engine is shutting down | Reserved |
| `internal_error` | Server-side internal error | Unexpected failures such as DB error; details are logged |
| `not_found` | Requested record or file not found | `get_file_analysis` found nothing; `analyze_path` path is not a regular file |
| `busy` | Operation rejected / engine shutting down | Reserved (no command returns it in Stage 3) |

## 3. Commands

### 3.1 `ping`

Connection and version check. No payload.

Request:

```json
{"v":1,"id":"p1","command":"ping"}
```

Response payload:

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

| Field | Type | Description |
| --- | --- | --- |
| `pong` | bool | Always `true` |
| `engineVersion` | string | Engine version |
| `protocolVersion` | number | 1 |
| `serverTime` | string | RFC 3339 UTC, millisecond precision |
| `clientPid` | number? | Kernel-reported client PID; `null` if unavailable |
| `connectionId` | number | Server-side incrementing connection ID |

### 3.2 `get_status`

Engine, database, IPC, and client summary. No payload.

Request:

```json
{"v":1,"id":"s1","command":"get_status"}
```

Response payload:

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

| Field | Type | Description |
| --- | --- | --- |
| `state` | string | Currently always `running` |
| `engineVersion` | string | Engine version |
| `protocolVersion` | number | 1 |
| `startedAt` | string | Engine runtime start time (RFC 3339 UTC) |
| `uptimeSecs` | number | Seconds since start |
| `mode` | string | `console` or `service` |
| `database.schemaVersion` | number | Applied schema version |
| `database.latestSchemaVersion` | number | Highest schema version expected by engine |
| `database.eventCount` | number | Row count in `events` table |
| `database.sizeBytes` | number | Main DB file size (WAL excluded) |
| `ipc.pipeName` | string | Full pipe name being listened on |
| `ipc.activeConnections` | number | Current open connections (including this one) |
| `ipc.totalConnections` | number | Connections accepted since engine start |
| `client.pid` | number? | Kernel-reported client PID |
| `client.elevated` | bool | Whether client token is elevated; `false` if unknown |

### 3.3 `list_events`

Pages event history newest-first. Payload is optional; `{}` or missing uses defaults. Unknown fields produce `invalid_request`.

Request:

```json
{"v":1,"id":"e1","command":"list_events","payload":{"limit":25,"offset":0,"category":"engine","minSeverity":"info"}}
```

| Field | Type | Default | Rule |
| --- | --- | --- | --- |
| `limit` | number | 50 | `0` -> 50; max clamped to 200 |
| `offset` | number | 0 | Max clamped to 1,000,000 |
| `category` | string | none | Exact match; trimmed, empty ignored; max 64 chars |
| `minSeverity` | string | none | `info`, `low`, `medium`, `high`, `critical`; returns this level and above |

Response payload:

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

| Field | Type | Description |
| --- | --- | --- |
| `total` | number | Total events matching filter |
| `limit` | number | Applied (clamped) limit |
| `offset` | number | Applied (clamped) offset |
| `items[].id` | number | Event ID |
| `items[].occurredAt` | string | RFC 3339 UTC |
| `items[].category` | string | Event category (`engine` or `file`) |
| `items[].severity` | string | `info` to `critical` |
| `items[].source` | string | Producing module (`ss_service` or `file-analyzer`) |
| `items[].summary` | string | Short description |
| `items[].details` | object | Structural details; schema varies by category, client should read optionally |

### 3.4 `analyze_path`

Analyzes a local absolute file path on demand and stores the result in SQLite.
`\\.\`, `\\?\`, and UNC (`\\`) prefixes, relative paths, and directories are rejected (`invalid_request` or `not_found`). Concurrency is limited by `analysis.concurrency`.

Request:

```json
{"v":1,"id":"a1","command":"analyze_path","payload":{"path":"C:\\Users\\user\\Downloads\\invoice.pdf"}}
```

Response payload (`FileAnalysisReport`): `fileName`, `sizeBytes`, `extension?`, `realType`, `mimeType`, `supportLevel` (0 identity only, 1 identified, 2 heuristic rules), `status` (`analyzed` or `too_large`), `hashes?` (`sha256`, `sha512`, `blake3`, `sizeBytes`, `hashStatus`), `entropy?`, `signature?` (`status`, `signer?`, `trustStatus?`, `offlineChain` for PE/MSI), `findings[]` (`ruleId`, `title`, `explanation`, `severity`, `analyzer`, `evidence?`), `details`, `durationMs`.

Findings are indicators, not verdicts; every finding has a stable `ruleId` and English title/explanation. No file is automatically deleted or uploaded.

### 3.5 `get_file_analysis`

Returns a stored analysis by `analysisId` or canonical `path`. If not found returns `not_found`; if neither provided returns `invalid_request`.

Request:

```json
{"v":1,"id":"g1","command":"get_file_analysis","payload":{"path":"C:\\Users\\user\\Downloads\\invoice.pdf"}}
```

Response payload (`FileAnalysisRecord`): `analysisId`, `fileId`, `canonicalPath`, `fileName`, `sizeBytes?`, `analyzedAt`, `realType?`, `extension?`, `mimeType?`, `supportLevel?`, `status`, `maxSeverity`, `signatureStatus?`, `signer?`, `entropy?`, `durationMs?`, `findings`, `details`, `hashes?` (`sha256`, `sha512?`, `blake3?`, `hashStatus`, `computedAt`).

### 3.6 `list_file_analyses`

Pages stored analyses newest-first. Unknown fields produce `invalid_request`.

Request:

```json
{"v":1,"id":"l1","command":"list_file_analyses","payload":{"limit":25,"offset":0,"minSeverity":"medium"}}
```

| Field | Type | Default | Rule |
| --- | --- | --- | --- |
| `limit` | number | 50 | `0` -> 50; max clamped to 200 |
| `offset` | number | 0 | Max clamped to 1,000,000 |
| `minSeverity` | string | none | `info`, `low`, `medium`, `high`, `critical`; returns this level and above |

Response payload: `{total, limit, offset, items}`; each item is `{analysisId, fileId, canonicalPath, fileName, sizeBytes?, realType?, extension?, supportLevel?, status, maxSeverity, findingCount, analyzedAt}`.

### 3.7 `get_risk_summary`

Aggregate counts for the explainable risk engine. No payload.

Response payload:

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

| Field | Type | Description |
| --- | --- | --- |
| `assessmentCount` | number | Number of stored risk assessments |
| `avgScore` | number | Average risk score (0-100) |
| `maxScore` | number | Highest risk score |
| `levelCounts` | object | Assessment counts per `info/low/medium/high/critical` |
| `caseCount` | number | Number of stored correlation cases |
| `highRiskCases` | number | Cases with score >= 50 |

### 3.8 `get_file_risk`

Returns the latest stored risk assessment for a file by `analysisId` or canonical `path`. Not found -> `not_found`; neither provided -> `invalid_request`.

Request:

```json
{"v":1,"id":"r1","command":"get_file_risk","payload":{"path":"C:\\Users\\user\\Downloads\\invoice.pdf.exe"}}
```

Response payload (`RiskAssessment`): `assessmentId`, `analysisId`, `fileId`, `canonicalPath`, `fileName`, `assessedAt`, `score` (0-100), `level` (`info`..`critical`), `factors` (`[{ruleId, title, explanation, points, evidence?}]`), `rationale`, `caseBonus`.

All score contributions are returned with stable `ruleId` and English explanation; score is not a malware verdict.

### 3.9 `list_risk_assessments`

Pages risk assessments newest-first. Request payload is optional (missing/`null` -> default page).

| Field | Type | Default | Rule |
| --- | --- | --- | --- |
| `limit` | number | 50 | `0` -> 50; max 200 |
| `offset` | number | 0 | Max 1,000,000 |
| `minScore` | number | none | 0-100; returns this score and above |

Response payload: `{total, limit, offset, items}`; each item is a `RiskAssessment`.

### 3.10 `list_correlation_cases`

Pages correlation cases by highest risk score first. Request payload is same shape as `list_risk_assessments` (`minScore` applies to case `totalRiskScore`; payload optional).

Response payload: `{total, limit, offset, items}`; each item: `{caseId, canonicalPath, fileName, firstSeenAt, lastSeenAt, eventCount, analysisCount, riskBonus, totalRiskScore, ruleIds, findings}` (`findings` items: `{ruleId, severity, title, explanation, evidence?}`).

### 3.11 `get_process_summary`

User-mode process/session summary (Stage 5). No payload.

Response payload:

```json
{
  "processCount": 3,
  "activeCount": 2,
  "sessionCount": 1,
  "elevatedCount": 1,
  "eventCount": 4
}
```

| Field | Type | Description |
| --- | --- | --- |
| `processCount` | number | Total tracked processes |
| `activeCount` | number | Processes without `endTime` (still active) |
| `sessionCount` | number | Distinct interactive session count (`ProcessIdToSessionId`) |
| `elevatedCount` | number | Elevated processes (Integrity `high`) |
| `eventCount` | number | Recorded process lifecycle events |

### 3.12 `list_processes`

Pages observed processes. Request payload optional: `{limit, offset, sessionId, activeOnly}`.

| Field | Type | Default | Rule |
| --- | --- | --- | --- |
| `limit` | number | 50 | `0` -> 50; max 2000 |
| `offset` | number | 0 | Max 1,000,000 |
| `sessionId` | number | none | Session filter |
| `activeOnly` | bool | `false` | Only processes with empty `endTime` |

Response payload: `{total, limit, offset, items}`; each item `ProcessRecord`: `{procUid, pid, ppid, imagePath, userSid, integrity, sessionId, sessionUser, startTime, endTime, seenAt}`.

### 3.13 `list_process_events`

Pages process lifecycle events (created/exited). Request payload optional: `{limit, offset, eventType}`.

| Field | Type | Default | Rule |
| --- | --- | --- | --- |
| `limit` | number | 50 | `0` -> 50; max 2000 |
| `offset` | number | 0 | Max 1,000,000 |
| `eventType` | string | none | `created` or `exited` |

Response payload: `{total, limit, offset, items}`; each item `ProcessEventRecord`: `{eventId, procUid, pid, eventType, occurredAt, imagePath, sessionId, details}`.

## 4. Server-to-Client Events (Reserved / Stage 8+)

The protocol allows server-initiated push messages in addition to command responses. Client should treat an envelope without `ok/id` and with `event` as a push event.

```json
{ "v": 1, "event": "quarantine.item_quarantined", "topic": "quarantine", "emittedAt": "2026-...", "payload": { "qId": 7 } }
```

Published event examples (Stage 8/9): `quarantine.item_quarantined`, `quarantine.item_restored`, `file.analyzed`, `process.created`, `process.exited`.

Disambiguation rule: a top-level message with `ok` is a response; with `event` it is a push event. If neither is present, it is a protocol error (`EngineProtocolException`; connection closes). Unmatched or duplicate `id` responses are ignored.

### 3.14 `quarantine_file` (Stage 6)

Moves a local file into the quarantine directory (original path is removed). No automatic deletion; restore is done via `restore_quarantine`. This command requires explicit user confirmation in UI.

Request body:

```json
{ "v": 1, "id": "uuid", "command": "quarantine_file", "payload": { "path": "C:\\...\\file.exe", "reason": "manual_quarantine" } }
```

- `path` (required): absolute local file path (`\\?\`, `\\.\`, UNC rejected).
- `reason` (optional): audit/reason text; defaults to `manual_quarantine` when empty.

Success response payload is a `QuarantineItem` (`qId`, `originalPath`, `quarantinePath`, `fileHashSha256`, `quarantinedAt`, `reason`, `riskId`, `restoredAt`, `integrityHash`).

Errors: invalid path/file/move/state -> `invalid_request`; unexpected internal failure -> `internal_error`.

### 3.15 `restore_quarantine` (Stage 6)

Moves a quarantined file back to its original location.

```json
{ "v": 1, "id": "uuid", "command": "restore_quarantine", "payload": { "quarantineId": 7 } }
```

Success: updated `QuarantineItem` (`restoredAt` set). Errors: record missing -> `not_found`; already restored / target exists / file missing -> `invalid_request`.

### 3.16 `list_quarantine` (Stage 6)

Pages quarantine records (newest first). `payload` may be missing/null.

```json
{ "v": 1, "id": "uuid", "command": "list_quarantine", "payload": { "limit": 25, "offset": 0 } }
```

Response: `{ "total": <n>, "limit": <n>, "offset": <n>, "items": [ QuarantineItem, ... ] }`.

### 3.17 `get_quarantine_policy` (Stage 8)

Returns quarantine policy (read-only). Default: auto-quarantine off, user confirmation required.

```json
{ "v": 1, "id": "uuid", "command": "get_quarantine_policy" }
```

Response: `{ "autoQuarantine": false, "requireConfirmation": true, "quarantineDirName": "quarantine", "defaultAction": "move_to_quarantine" }`.

### 3.18 Push event envelope (Stage 8)

In addition to command responses, engine may send line-delimited event envelopes on the connection. Client should treat envelopes without `ok/id` and with `event` as push events.

```json
{ "v": 1, "event": "quarantine.item_quarantined", "topic": "quarantine", "emittedAt": "2026-...", "payload": { "qId": 7 } }
```

Published event examples (Stage 8/9): `quarantine.item_quarantined`, `quarantine.item_restored`, `file.analyzed`, `process.created`, `process.exited`.

## 5. Versioning Rules

- `v` field is required and server accepts only 1; different version returns `unsupported_version`. Client uses `IpcProtocol.Version` constant.
- Backward-compatible additions (new command, new optional response field) do not bump protocol version; clients must ignore unknown response fields.
- Breaking changes (field removal/rename, semantic change) require a new `v` value; engine may serve two versions for a transition period.
- Error codes are stable; new codes may be added.

## 6. Security

- Pipe is local only; `PIPE_REJECT_REMOTE_CLIENTS` is enabled and DACL allows only `SYSTEM`, `Administrators`, and interactive users (`IU`).
- A second server cannot open the same name (`first_pipe_instance`).
- Server obtains client PID from kernel via `GetNamedPipeClientProcessId`; no identity from request body is trusted.
- `list_events` is read-only. Future write/delete/quarantine commands are designed to pass through `ADMIN_COMMANDS` + `ctx.elevated` check.
- Error responses do not leak internal details; server-side errors are logged.
- Client limits incoming lines with `maxMessageBytes` and closes connection on malformed/oversized messages.

## 7. .NET Client Mapping

| Protocol | .NET type / member |
| --- | --- |
| Request | `EngineRequest { V, Id, Command, Payload }` |
| Response | `EngineResponse { V, Id, Ok, Payload, Error }` |
| Error | `EngineError { Code, Message }` -> `EngineRemoteException` |
| Push event | `EngineEventEnvelope` -> `EngineClient.EventReceived` |
| `ping` | `EngineClient.PingAsync()` -> `EnginePingResult` |
| `get_status` | `EngineClient.GetStatusAsync()` -> `EngineStatus` |
| `list_events` | `EngineClient.ListEventsAsync(ListEventsRequest)` -> `EventPage` |
| `analyze_path` | `EngineClient.AnalyzePathAsync(AnalyzePathRequest)` -> `FileAnalysisReport` |
| `get_file_analysis` | `EngineClient.GetFileAnalysisAsync(GetFileAnalysisRequest)` -> `FileAnalysisRecord` |
| `list_file_analyses` | `EngineClient.ListFileAnalysesAsync(ListFileAnalysesRequest)` -> `FileAnalysisPage` |
| `get_risk_summary` | `EngineClient.GetRiskSummaryAsync()` -> `RiskSummary` |
| `get_file_risk` | `EngineClient.GetFileRiskAsync(GetFileRiskRequest)` -> `RiskAssessment` |
| `list_risk_assessments` | `EngineClient.ListRiskAssessmentsAsync(RiskPageRequest)` -> `RiskAssessmentPage` |
| `list_correlation_cases` | `EngineClient.ListCorrelationCasesAsync(RiskPageRequest)` -> `CorrelationCasePage` |
| `get_process_summary` | `EngineClient.GetProcessSummaryAsync()` -> `ProcessSummary` |
| `list_processes` | `EngineClient.ListProcessesAsync(ProcessListRequest)` -> `ProcessPage` |
| `list_process_events` | `EngineClient.ListProcessEventsAsync(ProcessEventListRequest)` -> `ProcessEventPage` |
| Finding / hashes / signature | `Finding`, `FileHashes`, `SignatureInfo`, `FileHashRecord`, `StoredSignature` |
| Risk / correlation | `RiskFactor`, `CorrelationFinding`, `RiskAssessment`, `CorrelationCase` |
| Disconnect | `EngineConnectionException` |
| Protocol violation | `EngineProtocolException` |
| Timeout | `EngineRequestTimeoutException` |

`EngineRequest.Payload` is a `JsonElement?`; typed command wrappers serialize payload with `IpcJson.Options`. `SendAsync` returns raw `EngineResponse` and does not throw on `ok: false`; typed wrappers throw `EngineRemoteException`.
