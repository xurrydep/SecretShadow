# Stage 3 - File Analysis Engine Architecture

This document describes the scope, module boundaries, data flow, resource limits, and known limitations of SecretShadow **Stage 3 (File Analysis Engine)**.
See also: [Stage 2 architecture](stage2-infrastructure.md), [IPC protocol](../api/ipc-protocol.md).

## 1. Scope and Principles

- **Static, local analysis only:** File contents are not uploaded, suspicious files are not automatically deleted/quarantined, and no process acts without user decision.
- **Explainable findings:** Every finding has a stable `ruleId`, severity (`info` to `critical`), English title/explanation, and limited evidence when available. A finding is an observable indicator, not a "virus" verdict.
- **Resource limits:** Every stage is bounded by size, item count, nesting depth, time, and concurrency limits. When limits are exceeded, analysis stops and reports an explicit finding/state; it does not fail silently.
- **Offline signature checks:** `WinVerifyTrust` is called with local certificate store/cache only (`WTD_CACHE_ONLY_URL_RETRIEVAL`, revocation checks disabled). No network request is made.

## 2. Crate Layout

```text
ss_core::analysis     Finding, normalize_findings, max_severity
ss_core::config       MonitoringConfig, AnalysisConfig, defaults and validation
ss_magic              Real format and MIME detection by magic bytes
ss_hash               SHA-256 + SHA-512 + BLAKE3 in one pass, Shannon entropy
ss_pe                 PE header, sections, imports/exports, overlay, icon/resource heuristics
ss_signature          Offline Authenticode (WinVerifyTrust) + signer name
ss_scripts            PowerShell (-EncodedCommand), VBScript, batch, JS, LNK, URL
ss_documents          OOXML/OLE/VBA macro, PDF/JS, RTF, MSI/MSIX, LNK
ss_archive            ZIP/TAR/GZIP inventory, 7z/RAR/CAB/ISO identification only
ss_file_analyzer      Pure analysis pipeline (analyze_path / analyze_bytes)
ss_file_monitor       notify -> debounce -> bounded tokio queue
ss_db::files          migration 0002 + file/observation/hash/analysis store
ss_service            AnalysisService, watcher wiring, IPC commands
```

### Support levels

| `supportLevel` | Meaning |
| --- | --- |
| `0` | Unknown format: identity and hash/entropy only |
| `1` | Identified: format/basic structure validated, no deep rules |
| `2` | Static heuristic rules applied (findings may be produced) |

## 3. Analysis Pipeline (`ss_file_analyzer`)

`analyze_path(path, limits)` and `analyze_bytes(name, bytes, limits)` run the same pure pipeline; no side effects (no DB, no logs, no network):

1. **Size check:** If `max_file_bytes` (default 128 MiB) is exceeded, the file is identified from a limited sample only; `status = "too_large"` is returned, hashes are not computed, and a `file.too_large` finding is added.
2. **Magic-byte identification (`ss_magic`):** Extension is not trusted; real format is determined from bytes. If extension and real format mismatch, `file.extension_mismatch` is produced.
3. **Format routing:** `pe`, `script`/`text`, `document`/`ole`/`pdf`/`rtf`, `archive` (`zip`/`tar`/`gzip`/unsupported). If a parser fails, a `file.parse_error` finding is added and analysis continues safely.
4. **Hash and entropy (`ss_hash`):** For fully analyzed files, three digests are computed in one pass; high entropy above threshold produces `file.high_entropy`.
5. **Signature (`ss_signature`):** Only for PE and MSI, offline verification. Signature check is not called for non-PE/MSI files.
6. **Time budget:** If `max_analysis_secs` (default 10 s) is exceeded, a `file.time_budget` finding is added and remaining stages are skipped.

Findings are deterministically sorted by severity, `ruleId`, and evidence, and duplicates are removed (`normalize_findings`).

### Archive safety (`ss_archive`)

- Nothing is extracted to disk. ZIP is read via `by_index_raw` from central directory; TAR inspects only 512-byte headers.
- Rules cover path traversal (`..`), absolute paths, UNC, NTFS ADS (`:`), double extension, executable or macro-enabled document entries, encrypted entries, entry/size limits, and high compression ratio (>= 100:1 and >= 10 MiB expanded).
- Nested ZIP/TAR and limited GZIP payloads are scanned in memory under `max_archive_depth`, `max_archive_nested_bytes`, and `max_archive_expanded_bytes`.
- 7z, RAR, CAB, and ISO are identified only; `archive.unsupported_format` reports the limitation explicitly (no false "clean" result).

## 4. File Monitoring (`ss_file_monitor`) and Service Wiring

```text
notify::RecommendedWatcher
    -> std::sync::mpsc::sync_channel(4096) (try_send, drop+count on overflow)
    -> debounce worker thread (per path, debounce_ms)
    -> tokio::sync::mpsc::channel(queue_capacity) (try_send, drop+count on overflow)
    -> ss_service: AnalysisService / mark_file_deleted
```

- Default watched directories: `%USERPROFILE%\Downloads`, `Desktop`, `Documents`, and temp directory; extendable via `monitoring.extra_directories`.
- The engine's own data directory is in `ignore_paths`; temp/partial extensions and `~$` prefix are ignored by default.
- `Created`/`Modified` events are analyzed and persisted via `AnalysisService::analyze_path`; `Removed` marks `files.is_deleted = 1`.
- The same `AnalysisService` is used for watcher events and on-demand `analyze_path` IPC command; `tokio::sync::Semaphore` limits concurrency, analysis runs in `spawn_blocking`.

## 5. Persistent Storage (`ss_db`, migration 0002)

Schema version is **2**. `0002_stage3_file_analysis.sql` adds:

- `file_analysis.details_json` (routing + format summary),
- `status` (`analyzed`), `duration_ms`,
- `max_severity`, `max_severity_rank`, `finding_count` and
  `idx_file_analysis_time` / `idx_file_analysis_severity` indexes.

`ss_db::files` manages `files`, `file_observations`, `file_hashes`, `file_analysis`, and `file_events` tables. The Windows `fs::canonicalize` `\\?\` prefix is stripped from DB keys; `file_name` is the final component of the canonical path. Raw file content is not stored.

## 6. IPC and .NET Mapping

Protocol version remains **1** (backward-compatible additions). New commands:

| Command | Request | Response |
| --- | --- | --- |
| `analyze_path` | `{"path": "..."}` | `FileAnalysisReport` |
| `get_file_analysis` | `{"analysisId": ...}` or `{"path": "..."}` | `FileAnalysisRecord` or `not_found` |
| `list_file_analyses` | `limit`, `offset`, `minSeverity` | `FileAnalysisPage` |

New error codes: `not_found`, `busy`. On the .NET side, `IpcProtocol.Commands` / `ErrorCodes`, `SecretShadow.Contracts.Messages` DTOs, and `EngineClient` methods mirror the same wire format. Details: [IPC protocol](../api/ipc-protocol.md).

## 7. Security and Limitations

- `analyze_path` accepts only local, absolute, regular file paths; `\\.\`, `\\?\`, and UNC prefixes are rejected.
- IPC pipe DACL and client identity verification are the same as Stage 2; new commands are read-only or local-file analysis and do not require elevated privilege.
- No malware/vulnerability verdict is made: rules are static indicators; false positives and false negatives are possible. Decision and action belong to the user.
- **Known limitations (for Stage 4+):**
  - 7z/RAR/CAB/ISO contents are not listed (identification only).
  - Encrypted archives and encrypted Office documents cannot be inspected at content level.
  - No real-time server-to-client push event stream yet; events are read via `list_events`.
  - Correlation, risk scoring, process monitoring, quarantine/restore, and full WPF analysis screen are out of scope for this stage.
  - Windows service install/start/stop can only be tested in an admin shell; dev environment verified via `--console` and e2e tests.
