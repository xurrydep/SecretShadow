# Stage 8 - Real-time Events and Quarantine Policy

## Scope
- IPC push event envelope: `EngineEventEnvelope` (`v,event,topic,emittedAt,payload`).
- Engine-side broadcast channel; sends non-response event lines to connected clients.
- On successful quarantine commands, `quarantine.item_quarantined` / `quarantine.item_restored` are published.
- WPF client receives via `EventReceived` and refreshes the view (push-triggered instead of polling).
- Timeline: for the selected risk, risk/quarantine/process/recent events are shown in one list.
- Quarantine policy settings (default): `quarantine.auto=false`, `quarantine.require_confirmation=true`.
- New IPC command: `get_quarantine_policy` (read-only).

## Security/Policy
- No automatic quarantine/delete.
- Quarantine action requires user confirmation (WPF MessageBox).
- `quarantine_*` commands are not behind the elevated `ADMIN_COMMANDS` gate; boundary is Named Pipe DACL + path/validation + UI confirmation.
- Push envelope contains no secrets; only event name/topic/small payload.

## Limits
- Push currently publishes quarantine actions; can be extended to other event types.
- Timeline is built from currently available data (not a full event-store history query).
- Service SCM verification was not performed in this shell.
