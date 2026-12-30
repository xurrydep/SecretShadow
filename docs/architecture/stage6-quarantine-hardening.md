# Stage 6 - Quarantine, Risk Warnings, and Hardening

## Scope

This stage adds a user-confirmed **quarantine** flow to a system that previously only produced findings/scores. Quarantine does not delete a file; it **moves** the file from its original location into the `quarantine/` folder under the engine data directory and creates a restorable record.

## Components

- `ss_db::quarantine`
  - `quarantine_file(path, reason)`: validates a local absolute path, computes SHA-256, makes the target name unique, moves the file, inserts a `quarantine_items` row. If the DB insert fails, the move is rolled back (best effort).
  - `restore_quarantine(q_id)`: validates record/restore-state/file existence, moves the file back to the original path, updates `restored_at`.
  - `list_quarantine_items` / `get_quarantine_item`.
- `ss_ipc` / `ss_service`
  - `quarantine_file`, `restore_quarantine`, `list_quarantine` commands.
  - Payload validation: absolute local path, unknown fields rejected (`deny_unknown_fields`).
  - Error mapping: invalid request/path/state -> `invalid_request`, missing record -> `not_found`.
- `.NET` (`SecretShadow.Contracts` / `SecretShadow.Client`)
  - `QuarantineFileRequest`, `RestoreQuarantineRequest`, `ListQuarantineRequest`, `QuarantineItem`, `QuarantinePage`.
  - `EngineClient.QuarantineFileAsync/RestoreQuarantineAsync/ListQuarantineAsync`.
- WPF
  - High/critical warning text and per-row "Quarantine" action in the risk card (user MessageBox confirmation).
  - Quarantine list card and "Restore" action (user confirmation).
  - Quarantine count/summary added to status view.

## Security Notes

- Quarantine/restore is triggered only with explicit user confirmation; no automatic deletion.
- Path validation: empty/UNC/`\\?\`/device paths are rejected; only local absolute files are accepted.
- Move + DB record consistency: on DB failure the move is rolled back.
- On target name collisions, a timestamped unique name is used.
- IPC access is limited by the existing Named Pipe DACL model; commands still perform local path and state validation.

## Limits

- The quarantine directory is under the engine data directory; disk-full/permission/cross-volume move cases return OS errors (cross-volume fallback is handled in later hardening where implemented).
- There is no "automatically quarantine all threats"; selection is up to the user.
- `quarantine_*` commands are not behind the `ADMIN_COMMANDS` elevation gate; decision: Named Pipe DACL + strict path/DB validation + explicit UI confirmation. A stricter policy (elevated-only) can be added to `ADMIN_COMMANDS` if desired.
- Service/SCM management and admin elevation flow are out of scope for this stage.
