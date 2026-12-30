# Stage 2 - Core Infrastructure Architecture

This document describes the infrastructure built in Stage 2, key design decisions, and known limitations.
The architecture approved in Stage 1 is preserved; the only version change on the desktop side is using **.NET 10 LTS** instead of .NET 8 (.NET 8 LTS support ended November 2026).

## 1. Scope

Delivered in Stage 2:

- Git repository, Rust workspace, and .NET solution
- Engine binary that can run as a Windows service and in `--console` development mode
- JSON Lines IPC over Named Pipe (protocol v1: `ping`, `get_status`, `list_events`)
- SQLite schema, versioned migration mechanism, event/settings/audit stores
- Configuration (JSON, validation, created on first run), logging (daily rolling file)
- Consistent error types (Rust and .NET) and IPC error codes
- .NET IPC contracts, Named Pipe client library, SCM wrapper, WPF shell
- Unit, integration, and end-to-end tests; service install/uninstall scripts

Out of scope (later stages): filesystem/process/registry/network monitoring, file intelligence, correlation, risk engine, alert generation, quarantine, real-time push event stream, full WPF UI, MSI/code signing, kernel driver or sandbox.

## 2. Component Diagram

```text
+------------------------------------- Windows --------------------------------------+
|                                                                                      |
|  +----------------------------+         +-----------------------------------------+   |
|  | SecretShadow.exe (WPF)     |         | Windows Service (SCM)                   |   |
|  |  MainWindow                |         |  SecretShadowEngine                     |   |
|  |  MainViewModel             |         |  (or --console process)                 |   |
|  |    -> EngineClient  -------+--JSONL--+-> ss_service                           |   |
|  |    -> EngineService        |  Pipe   |    -> EngineHandler                     |   |
|  |       (SCM status)         |         |       -> ss_ipc server                  |   |
|  +----------------------------+         |       -> ss_db (SQLite)                 |   |
|                                         |       -> ss_core (config, log, model)   |   |
|  +----------------------------+         |                                         |   |
|  | windows-service / SCM      |<--------+  %ProgramData%\SecretShadow             |   |
|  +----------------------------+         |   -> config.json                        |   |
|                                         |   -> secretshadow.db (+WAL)             |   |
|                                         |   -> logs\*.log                         |   |
|                                         +-----------------------------------------+   |
+--------------------------------------------------------------------------------------+
```

## 3. Rust Workspace (`engine/`)

| Crate | Responsibility | Windows API |
| --- | --- | --- |
| `ss_core` | Version/protocol constants, config, error types, event model, logging | No |
| `ss_db` | SQLite connection, PRAGMAs, migrations, event/settings/audit operations | No |
| `ss_ipc` | Protocol types, SDDL/DACL, Named Pipe server, client identity | Yes |
| `ss_service` | `secretshadow-engine` binary, command handler, runtime, SCM integration | Yes |

Because `ss_ipc` is `#![cfg(windows)]`, the workspace builds on Windows only.
Version `0.1.0`, edition 2024, minimum Rust 1.85. Release profile uses thin LTO, `panic = "abort"`, and symbol stripping.

### 3.1 `ss_core`

- **Constants (`version.rs`):** engine version comes from `CARGO_PKG_VERSION`; protocol version is 1, service name is `SecretShadowEngine`, default pipe is `\\.\pipe\SecretShadow.Engine`.
- **Configuration (`config.rs`):** `EngineConfig { ipc, database, logging }`. If file is missing, defaults are written; unknown fields are rejected (`deny_unknown_fields`); all fields are validated with `validate()`. `EnginePaths` derives data dir, config, and log paths.
- **Model (`model.rs`):** `Severity` (`info` < `low` < `medium` < `high` < `critical`), `EventRecord` (camelCase JSON, free-form `details` JSON), `NewEvent`, `EventPage`, RFC 3339 UTC timestamps.
- **Logging (`logging.rs`):** `tracing` subscriber; daily rolling file (`logs\secretshadow-engine.YYYY-MM-DD.log`), optional stdout layer, filter override via `SECRETSHADOW_LOG`, old `secretshadow-engine*.log` files cleaned on startup (other files untouched). Writer uses `tracing-appender` non-blocking queue; `LogGuard` flushes on drop.

### 3.2 `ss_db`

- **Connection:** `Db::open` applies WAL, `synchronous=NORMAL`, `foreign_keys=ON`, and 5s `busy_timeout`; single `Mutex<Connection>`. Heavy calls are moved off Tokio worker threads with `spawn_blocking` in `ss_service`.
- **Migrations:** `schema_migrations` table and embedded SQL files (`migrations/0001_baseline.sql`). Each migration runs in a single transaction; on error it rolls back. Adding a new migration means adding a file and registering it in the list.
- **Baseline schema:** Full Stage 1 data model (files, hashes, analyses, reputation, processes, registry/network/persistence observations, events, correlations, risk, alerts, quarantine, settings, audit log). Tables to be populated in Stages 3-8 already exist.
- **Events:** `insert_event`, `list_events` (newest first, `category` and `min_severity` filters, limit clamped to 200, offset clamped to 1,000,000; limit 0 falls back to default 50).
- **Settings/audit:** `get_setting`, `set_setting` (value must be valid JSON; UPSERT), `append_audit`, `audit_count`.
- **Health:** `health()` returns schema version, latest expected version, and event count.

The schema does not store raw file content or secrets; `events.details_json` holds structural summaries.

### 3.3 `ss_service` Runtime

`run_engine(options, shutdown_rx)` is the single entry point for both console and service modes:

1. `config.json` is loaded or created with defaults; if `--pipe` is provided, it overrides the runtime copy and the full config is revalidated (`--pipe` is not written to disk).
2. Data and log directories are created, logging starts.
3. SQLite is opened, migrations are applied.
4. `engine` / `info` / `Engine started` event (mode, version, pipe name) and `audit_log` record (`engine.start`) are written.
5. `IpcServer` is created and runs with `shutdown_rx`.
6. On shutdown signal, accept loop stops; `Engine stopped` event (`uptimeSecs`) and `engine.stop` / `ok` audit record are written. If IPC server exits with error (e.g. pipe name became unavailable), `Engine stopped with error` (`high`) and `engine.stop` / `error` audit record are written; `run_engine` returns the error.

**Console mode (`--console`):** separate Tokio runtime (2 worker threads), `Ctrl+C` triggers `shutdown_rx`, logs also go to stdout.

**Service mode:** connects to SCM via `windows-service`. `Stop`/`Shutdown` controls set `shutdown_tx` to `true`; `Interrogate` is accepted. State transitions are `StartPending -> Running -> Stopped`; on error service exit code is 1. `StartPending` wait hint is 10 seconds; `run_engine` error stops the service.

**Command handler (`handler.rs`):**

| Command | Permission | Response |
| --- | --- | --- |
| `ping` | Any interactive user | `pong`, versions, server time, kernel-provided client PID and connection ID |
| `get_status` | Any interactive user | state, version, uptime, mode, DB health, IPC counters, client PID/elevation info |
| `list_events` | Any interactive user | filtered/paginated events |

`ADMIN_COMMANDS` list and elevation check are kept as a single choke point; in Stage 2 the list is empty. `list_events` payload is parsed with `deny_unknown_fields` and category filter is limited to 64 chars. DB errors are returned to client as `internal_error` without leaking details; details are logged.

### 3.4 IPC Server and Security (`ss_ipc`)

- **Pipe name:** `\\.\pipe\...` path from config. First instance is opened with `first_pipe_instance(true)`; if the name is held by another process, engine fails to start. A next listener instance is created after each accepted connection.
- **DACL:** `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`. `SYSTEM` and `Administrators` get full access, interactive users get read/write. Inheritance is disabled (`P`). Empty/no-DACL/`NO_ACCESS_CONTROL` SDDL is rejected. `PIPE_REJECT_REMOTE_CLIENTS` is enabled.
- **Connection limit:** `active` counter is incremented atomically with compare-exchange loop; when limit is exceeded the new pipe instance is closed. `total` tracks accepted connection count.
- **Request handling:** Sequential per connection; concurrent across connections. Lines end with `\n`, `max_message_bytes` is enforced during read (oversize gets `message_too_large` response and connection closes). Invalid UTF-8 / malformed JSON / wrong protocol version return an error response without killing the connection. Request `id` is echoed back.
- **Client context:** PID from `GetNamedPipeClientProcessId`, then elevation via `OpenProcess` + `OpenProcessToken` + `GetTokenInformation(TokenElevation)`. If PID cannot be obtained, `None` is used; if elevation is unknown, `false` is used (fail-closed).
- **Shutdown:** accept loop stops on `watch` signal, listener instance is closed. Open client connections close on process exit; there is no separate drain timeout (see Known Limitations).

## 4. .NET Side (`desktop/`)

| Project | Target | Responsibility |
| --- | --- | --- |
| `SecretShadow.Contracts` | `net10.0` | `IpcProtocol` constants, request/response/event DTOs, `IpcJson` (camelCase, omit nulls) |
| `SecretShadow.Client` | `net10.0` | `EngineClient`: connect, request/response matching, timeout, read loop, push events, size limit, clean shutdown |
| `SecretShadow.ServiceControl` | `net10.0-windows` | `EngineService`: SCM status, start/stop; `EngineServiceException` |
| `SecretShadow.App` | `net10.0-windows` (WPF) | Stage 2 shell: connection status, engine/db summary, last 25 events, `Refresh` |
| `SecretShadow.Client.Tests` | `net10.0` (xUnit) | Client and contract tests with fake Named Pipe server |

Shared settings come from `Directory.Build.props`: nullable, implicit usings, latest C# language, warnings as errors, deterministic build. No external MVVM package.

### 4.1 `EngineClient` behavior

- Pipe name accepts `\\.\pipe\Name` or plain `Name`; server/remote paths and separators in name part are rejected.
- `ConnectAsync(timeout)` respects timeout and cancellation; on failure throws `EngineConnectionException` (or `OperationCanceledException` on cancel).
- Each request carries a unique `id`; responses are matched by `id` in a read loop. Per-request timeout produces `EngineRequestTimeoutException` and keeps connection usable.
- `SendAsync` returns raw `EngineResponse` for `ok: false`; typed wrappers (`PingAsync`, `GetStatusAsync`, `ListEventsAsync`) convert to `EngineRemoteException`.
- Messages with no `ok` field but with `event` field are treated as push events and emitted via `EventReceived` (reserved in protocol; engine v1 does not emit push yet). Subscriber exceptions do not kill the read loop.
- Incoming lines are subject to `maxMessageBytes`; overflow or protocol violation stops read loop and completes pending requests with `EngineProtocolException`.
- On disconnect, pending requests receive `EngineConnectionException`. `DisposeAsync` cancels, closes pipe, awaits read loop, and completes remaining requests with error.
- Response payload is carried as `JsonElement`; flexible-schema fields like `details` do not break the client.

### 4.2 WPF Shell (Stage 2)

`MainViewModel` on startup and on `Refresh` click:

1. Reads service status from SCM (no admin required; shows "not installed" if absent).
2. Connects to pipe (waits up to 3 s if missing), calls `get_status` and `list_events(limit=25)`.
3. Shows engine version, mode, uptime, schema version, event count, database size, and event list.
4. On connection error, resets client, clears fields, and shows an English hint (`engine\secretshadow-engine.exe --console`).

This UI is a development/verification shell; real dashboard and modules come in later stages. No background auto-refresh or live event stream.

## 5. Error Handling

| Layer | Type | Usage |
| --- | --- | --- |
| `ss_core` | `CoreError::{Config, Io, Serde}` | Config, file, serialization |
| `ss_db` | `DbError::{Sqlite, Io, Migration, Data, Poisoned}` | Storage and migration |
| `ss_ipc` | `IpcError::{Io, Security, Protocol}` | Pipe, SDDL, protocol |
| `ss_service` | `EngineError::{Core, Db, Ipc, Io, Task}` | Runtime |
| IPC | `error.code` + `error.message` | Stable, low-detail client error |
| .NET | `EngineClientException` derivatives | Connection, protocol, remote error, timeout |

IPC error codes are listed in the protocol document. SQLite error text, file paths, or stack traces are never sent to client; they are logged.

## 6. Configuration, Logs, and File Paths

| Item | Path |
| --- | --- |
| Default data dir | `%ProgramData%\SecretShadow` (override with `SECRETSHADOW_DATA_DIR` or `--data-dir`) |
| Config | `<data>\config.json` (override with `--config`) |
| Database | `<data>\<database.file_name>` (default `secretshadow.db`) |
| Logs | `<data>\logs\secretshadow-engine.YYYY-MM-DD.log` |
| Service name | `SecretShadowEngine` |

If the log file writer cannot be created, engine continues (without file layer); other startup errors (invalid config, unopenable DB, held pipe name) stop engine and are reported in console / SCM exit code.

## 7. Verification Summary

Commands run at end of Stage 2 and results:

| Command | Result |
| --- | --- |
| `cargo test --workspace` | 42 tests passed, 0 failed (unit + integration + e2e) |
| `cargo clippy --workspace --all-targets` | 0 warnings, 0 errors |
| `dotnet build desktop\SecretShadow.slnx` | 0 warnings, 0 errors |
| `dotnet test desktop\SecretShadow.slnx` | 16 tests passed, 0 failed |
| Real engine (`--console`) + .NET `EngineClient` smoke test | `ping`, `get_status`, `list_events`, remote error and unknown command behaved as expected |
| Real engine + WPF shell (`SecretShadow.exe`) smoke test | Window opened, connected to pipe given via `SECRETSHADOW_PIPE` (same PID in engine log), connection closed cleanly on window close (exit code 0) |

Key scenarios covered:

- Config defaults, validation bounds, unknown-field rejection, file creation
- Migration apply/rollback and baseline table presence
- WAL mode, foreign key enforcement, event ordering/filtering/pagination, settings and audit
- SDDL validation, client PID and elevation detection
- Pipe ping, unknown command, malformed JSON, version mismatch, oversized message, concurrent connection counting, connection-limit rejection and slot reuse, second server rejection on same pipe
- Real engine lifecycle: startup event, `get_status`, `list_events`, filter, invalid payload, `Engine stopped` and audit records on shutdown, second engine conflict
- .NET client: request/response, remote error mapping, connection error, push event, protocol violation, oversized response rejection, pending request completion on error, connection usable after timeout, pipe name normalization

## 8. Known Limitations (Stage 2)

- **Service install not end-to-end tested in this dev environment**: shell was not admin. Scripts passed PowerShell parsing; non-admin install call produced a clear error; non-service run error path was tested. Install should be verified on an admin-capable machine.
- **Console `Ctrl+C` path** was not manually tested; the same `run_engine` shutdown path was verified by e2e test with `watch` signal.
- **Push events** are reserved in protocol and .NET client; engine v1 emits no push messages. UI is therefore manual-refresh only.
- **No connection drain on shutdown**: accept loop stops, open connections close on process exit. Controlled shutdown (drain/wait) should be designed when real-time stream is added in Stage 3+.
- **Service startup status**: SCM is notified `Running` just before `run_engine` starts listening; it may appear `Running` before fully ready. Startup failure stops service shortly after.
- **Single DB connection**: all queries are serialized behind one mutex. Sufficient for Stage 2 load; read/write pool should be evaluated under heavy monitoring load.
- **No config hot reload**; changes require service restart.
- **Log file fallback**: if log file cannot be created, engine continues without file layer; no separate diagnostic warning.
- **Authentication** relies only on pipe DACL and kernel-provided client identity; no separate session/key layer. Interactive users on the same machine can call read-only commands.
- **UI** is a Stage 2 shell: single window, manual refresh, limited error text; full dashboard, settings, notifications, and localization infrastructure come later.
- **No packaging/distribution** (MSI, code signing, auto-update).
