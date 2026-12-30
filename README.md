# SecretShadow

**See What Antivirus Can't.**

SecretShadow is a local-only security and threat analysis platform for Windows 10/11.
It surfaces suspicious files and behaviors, produces explainable risk signals, and provides evidence-based decision support.

> **Status:** MVP stages (1-12) completed. No automatic quarantine/delete. No cloud upload. High-risk actions require explicit user confirmation.

## What it does
- **Rust engine (Windows service / console mode):** file monitoring, static analysis, risk/correlation, process monitoring, quarantine.
- **WPF desktop client (.NET):** shows engine status, events, risks, processes, and quarantine state.
- **Local IPC:** Named Pipes + JSON-lines (local only, DACL restricted).
- **Persistent storage:** SQLite (WAL) for events, analyses, risk assessments, process/correlation data, and quarantine records.
- **Safety defaults:** no auto-delete, no auto-quarantine, no remote upload.

## Architecture (overview)
- `engine/` - Rust workspace (`ss_service`, `ss_ipc`, `ss_db`, `ss_file_monitor`, `ss_file_analyzer`, `ss_risk`, `ss_process`, etc.)
- `desktop/` - C#/.NET WPF client + IPC client + contracts
- `scripts/` - build/release/publish/smoke/service scripts
- `docs/` - architecture, IPC protocol, operations notes
- `installer/` - Inno Setup installer source (unsigned)

## Requirements

| Tool | Version | Notes |
| --- | --- | --- |
| OS | Windows 10/11 x64 | Windows-only target |
| Rust | 1.85+ (stable recommended) | `cargo`, `rustc` on PATH |
| .NET SDK | 10.0+ | `dotnet` on PATH |
| Admin rights | Service install only | Console mode does not require admin |

## Quick Start (developer)

```powershell
# 1) Build (release)
.\scripts\build-release.ps1

# 2) Console smoke test (no admin)
.\scripts\smoke-console.ps1
```

Run engine manually (console mode):
```powershell
.\engine\target\release\secretshadow-engine.exe --console
```

Run desktop UI (dev):
```powershell
dotnet run --project .\desktop\src\SecretShadow.App\SecretShadow.App.csproj
```

## Windows Service Install (Administrator PowerShell)

```powershell
.\scripts\build-release.ps1
.\scripts\install-service.ps1
.\scripts\verify-service-admin.ps1
```

Uninstall:
```powershell
.\scripts\uninstall-service.ps1          # keeps data
.\scripts\uninstall-service.ps1 -RemoveData
```

## Release Package / Installer

- **GitHub Release (ZIP):** Actions workflow (`.github/workflows/release.yml`) builds on tag (`v*`) and uploads `SecretShadow-win-x64.zip` + SHA256.
- **Local package build:**
  ```powershell
  .\scripts\build-release.ps1
  .\scripts\publish-desktop.ps1
  .\scripts\package-release.ps1
  ```
- **Installer source (unsigned):** `installer/SecretShadow.iss` (build with Inno Setup 6).

> Note: Binaries are unsigned. SmartScreen may warn. Service install requires admin.

## Security Notes
- Local-only: no cloud upload.
- Named Pipe access restricted by DACL.
- Quarantine is a move (with restore). No auto actions.
- High-risk actions require user confirmation.

## Documentation
- [IPC Protocol](docs/api/ipc-protocol.md)
- [Stage 6 - Quarantine](docs/architecture/stage6-quarantine-hardening.md)
- [Stage 8 - Realtime/Policy](docs/architecture/stage8-realtime-quarantine-policy.md)
- [Stage 9 - Push/Policy UI](docs/architecture/stage9-push-policy-ui.md)
- [Stage 10 - Packaging/Verification](docs/operations/stage10-packaging-verification.md)
- [Release Readiness](docs/operations/release-readiness.md)

## Out of Scope (MVP)
- Automatic quarantine/delete
- Kernel driver
- Network/registry monitoring
- Cloud/remote upload
