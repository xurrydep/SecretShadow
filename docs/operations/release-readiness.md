# Release Readiness (MVP)

## Completed (verified in this repo)
- Rust engine + WPF desktop + Named Pipe JSON-lines IPC.
- File monitoring, static analysis, risk/correlation, process monitoring.
- Quarantine (move/restore), user confirmation, no auto-quarantine/delete.
- Push event infrastructure (file/process/quarantine).
- Tests: `cargo test --workspace` green, `dotnet test` 19/19 green.
- Release build + console smoke verified.

## Final verification required on an admin machine (not possible in this environment)
1. Install service with Administrator PowerShell:
   - `.\scripts\install-service.ps1`
2. Verify service:
   - `.\scripts\verify-service-admin.ps1`
3. Uninstall if needed:
   - `.\scripts\uninstall-service.ps1`

These steps were not executed in this development shell (no admin).

## Optional / recommended for distribution
- Code-sign engine/exe with a signing certificate (SmartScreen/enterprise trust).
- Signed installer/MSIX (optional).

## Out of scope (intentional)
- Automatic quarantine/delete.
- Kernel driver.
- Network/registry monitoring.
- Cloud/remote upload.

## GitHub Release (unsigned)
- Workflow: `.github/workflows/release.yml` (tag `v*` or manual).
- Produces: `SecretShadow-win-x64.zip`, `SecretShadow-win-x64.zip.sha256`, `SHA256SUMS.txt`.
- End user: extract ZIP, test with `scripts\smoke-console.ps1`; for service install use Administrator PowerShell with `scripts\install-service.ps1`.

## Installer (unsigned, source)
- Inno Setup script: `installer\SecretShadow.iss`
- Build: on a machine with Inno Setup 6 installed, run `ISCC.exe installer\SecretShadow.iss`
- Note: No code signing; SmartScreen warning is possible.
