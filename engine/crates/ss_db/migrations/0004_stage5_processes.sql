-- Stage 5: user-mode process/session monitoring fields on the baseline tables.
-- No command lines or memory contents are captured.

ALTER TABLE processes ADD COLUMN session_id INTEGER;
ALTER TABLE processes ADD COLUMN session_user TEXT;
ALTER TABLE processes ADD COLUMN seen_at TEXT;

CREATE INDEX IF NOT EXISTS idx_processes_session ON processes(session_id);
CREATE INDEX IF NOT EXISTS idx_process_events_time ON process_events(occurred_at DESC);
