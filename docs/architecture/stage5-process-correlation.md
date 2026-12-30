# Stage 5 - Process/Session Monitoring and Process-File Correlation

This document describes the scope, rules, limits, and known limitations of SecretShadow **Stage 5**.
Previous stages: [Stage 4](stage4-correlation-risk.md), [IPC protocol](../api/ipc-protocol.md).

## 1. Principles

- **User-mode observation only:** No kernel driver/sandbox. Process scanning uses `CreateToolhelp32Snapshot` (Toolhelp32) and process token/session APIs. Only process identity, image path, integrity hint, and session info are collected; command lines, working documents, and memory contents are never read.
- **Event-centered:** Differences between two snapshots are converted to `Created`/`Exited` events via `diff_snapshots`. The monitor queue is bounded (`queue_capacity`, default 256); overflow drops events and reports `dropped_events`.
- **Explainable correlation:** Process-file matches are added with stable `ruleId`, English explanation, and evidence; score is not guessed.

## 2. Modules

| Crate / module | Role |
| --- | --- |
| `ss_process` | Pure diff/filter (`diff_snapshots`, `filter_snapshot`) + Windows snapshot (`collect_snapshot`), `ProcessMonitor` (bounded queue, stops on `Drop`) |
| `ss_db::processes` | Store over baseline `processes` and `process_events` tables: `upsert_process`, `mark_process_ended`, `record_process_event`, `get_process_by_pid`, `list_processes`, `list_process_events`, `process_summary` |
| `ss_correlation` | `CorrelationProcess` input and two new rules: `corr.process_executed_analyzed_file`, `corr.process_user_writable_image` |
| `ss_service::process_service` | Bridges `ProcessMonitor` events into SQLite; refreshes correlation after each event |
| `.NET` | 3 new IPC commands, DTOs, `EngineClient` methods, and WPF process/session card |

### Process monitoring settings (`process_monitoring`)

| Setting | Default | Rule |
| --- | --- | --- |
| `enabled` | `true` | Monitor is not started when disabled |
| `poll_interval_ms` | 5000 | 1000 - 60000 |
| `include_system` | `false` | System processes (PID 0/4, System etc.) included only when enabled |
| `max_processes` | 2000 | 100 - 10000; max retained per snapshot |

`SnapshotOptions::from_config` always excludes its own PID (`exclude_pids`); filtering is also limited by system names and `max_processes`.

### Process-file correlation rules

Default time window is 300 s (`CorrelationOptions.window_secs`).

| `ruleId` | Trigger | Case bonus |
| --- | --- | --- |
| `corr.process_executed_analyzed_file` | Process image path matches a normalized analyzed `canonicalPath` **and** process `start_time` is within the window of analysis `analyzed_at` | +10 (Medium) |
| `corr.process_user_writable_image` | Matching process image path is in a user-writable directory (Downloads/Desktop/Temp/AppData/Public) **and** analysis risk score >= 25 | +15 (High) |

These rules indicate **path match and temporal proximity only**; they do not prove the file was launched by that process.

## 3. Data Flow and Storage

```text
ProcessService::start (config.process_monitoring)
    -> SnapshotOptions::from_config(config, std::process::id())
    -> ProcessMonitor::start (initial snapshot + diff, poll interval)
    -> bounded queue -> bridge (tokio mpsc) -> persist_event (spawn_blocking)
    -> Created: upsert_process + record_process_event("created")
      + if image path matches a file analysis, link to file_event
      + write a `process` category event (when not file-matched)
    -> Exited: mark_process_ended + record_process_event("exited")
      + write a `process` category event
    -> risk.refresh_correlation() (process correlation rules reapplied)
```

`ProcessInfo` fields: `pid`, `ppid`, `image_path`, `user_sid`, `integrity` (`high`/`medium` hint), `session_id`, `session_user` (`WTSQuerySessionInformationW`), `start_time` (RFC 3339 UTC), `elevated`.

Migration **0004** (`0004_stage5_processes.sql`) extends existing `processes` table with `session_id`, `session_user`, `seen_at` columns (does not create a conflicting new table) and adds `idx_processes_session`, `idx_process_events_time` indexes.

## 4. IPC and UI

Protocol version is 1 (backward-compatible command additions): `get_process_summary`, `list_processes`, `list_process_events`.
Details: [IPC protocol](../api/ipc-protocol.md).

.NET mapping: `EngineClient.GetProcessSummaryAsync()` -> `ProcessSummary`, `EngineClient.ListProcessesAsync(ProcessListRequest)` -> `ProcessPage`, `EngineClient.ListProcessEventsAsync(ProcessEventListRequest)` -> `ProcessEventPage`.

The WPF status card shows active processes, sessions, elevated processes, and process event counts; the lower card lists the newest 12 process lifecycle events (time, type, PID, session, image path).

## 5. Limitations

- User-mode observation only: network/registry/persistence correlation, quarantine, and rollback are out of scope for this stage (Stage 5+).
- Process diff does not produce instant execution/kill/session-switch telemetry; it reports snapshot differences (created/exited) only.
- Session info comes from WTS only; it does not reflect session transitions/logon events.
- Risk score is based on static analysis scores; process matching adds correlation case bonus.
- Windows target only; on non-Windows platforms `collect_snapshot` returns `Unsupported`.
