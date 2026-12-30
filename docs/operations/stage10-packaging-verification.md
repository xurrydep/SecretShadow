# Stage 10 - Packaging, Installation, and Verification (Hardening)

## Scope
- Release build/publish scripts were added.
- Service install/uninstall steps and a verification checklist were documented.
- Security/defaults were reviewed (documentation).

## Build / Publish (verifiable in this shell)

### Engine (release)
```powershell
cd engine
cargo build --release -p ss_service
# output: engine\target\release\secretshadow-engine.exe
```

### Desktop (Release build)
```powershell
dotnet build desktop\SecretShadow.slnx -c Release
```

### Desktop publish (framework-dependent, safe default)
```powershell
.\scripts\publish-desktop.ps1
# output: artifacts\desktop\win-x64\
```
Note: Self-contained/trim is off by default (WPF compatibility). Size optimization is planned for the final optimization stage.

### Single command (release build)
```powershell
.\scripts\build-release.ps1
```

## Windows Service Install (ADMIN REQUIRED - not executed in this shell)

> These steps require an Administrator PowerShell. SCM verification was not performed in this development shell.

1. Build release engine: `.\scripts\build-release.ps1`
2. Install service (Administrator PowerShell): `.\scripts\install-service.ps1`
   - Default binary: `engine\target\release\secretshadow-engine.exe`
   - Default data directory: `%ProgramData%\SecretShadow`
3. Status check: `Get-Service SecretShadowEngine` / `sc.exe query SecretShadowEngine`
4. Log check: `%ProgramData%\SecretShadow\logs\`
5. Stop/remove: `.\scripts\uninstall-service.ps1` (keeps data) / `-RemoveData` (also deletes data)

## Security Defaults
- Named Pipe: local-only, DACL-restricted (SYSTEM/Administrators/Interactive).
- IPC: JSON-lines, size limit, version check, strict payload validation.
- Quarantine: move (rename) + cross-volume fallback; no auto-quarantine/delete; user confirmation required.
- DB/log/data: `%ProgramData%\SecretShadow` (service) / local data dir (console); install script restricts ACL.
- Bounded channels / backpressure: present on monitor and IPC sides.

## Verification Checklist
- [x] `cargo fmt --all`
- [x] `cargo clippy --workspace --all-targets -- -D warnings`
- [x] `cargo test --workspace`
- [x] `dotnet build desktop\SecretShadow.slnx` (Debug)
- [x] `dotnet test desktop\SecretShadow.slnx`
- [x] `cargo build --release -p ss_service`
- [x] `dotnet build desktop\SecretShadow.slnx -c Release`
- [x] `secretshadow-engine.exe --console` smoke (get_status/ping/get_quarantine_policy)
- [ ] SCM install/start/stop (admin required - not done in this shell)

## Final Optimization Stage (planned, last)
- `cargo clean` / `bin` `obj` cleanup (disk reclaim).
- Rust release profile optimization (strip/LTO/codegen-units) with compatibility checks.
- .NET publish size settings (tested for WPF compatibility; trim/single-file optional).
- Artifact/git hygiene and final documentation review.
