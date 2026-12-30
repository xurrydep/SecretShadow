# Stage 9 - Push Expansion and Policy Visibility

## Scope
- Push publishing expanded: `file.analyzed` (analysis_service) and `process.created`/`process.exited` (process monitor) events are published via IPC event envelope.
- WPF client refreshes the view on these events through the existing `EventReceived` subscription.
- Timeline for the selected risk is shown from available data (risk + quarantine + related process + recent events).
- Added .NET DTO/client method for `get_quarantine_policy`; WPF shows policy value from engine as read-only.

## Security/Policy
- No automatic quarantine/delete; user confirmation required.
- Quarantine commands follow existing policy (DACL + validation + UI confirmation).

## Limits
- Push events carry lightweight summaries; full history comes from DB queries.
- Timeline is a composition of available data, not a full event-store history query.
- Service SCM/installer verification was not performed in this stage (Stage 10).
