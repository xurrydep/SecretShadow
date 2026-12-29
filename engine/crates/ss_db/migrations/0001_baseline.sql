-- SecretShadow baseline schema (Stage 1 data model, migration version 1).
-- All timestamps are RFC 3339 UTC strings. Raw file contents and secrets are
-- never stored; only metadata, hashes and structured summaries.
-- Columns marked "reserved for Stage 3-8" are part of the documented schema
-- baseline; they are populated when the corresponding module is implemented.

-- ---------------------------------------------------------------------------
-- Files
-- ---------------------------------------------------------------------------
CREATE TABLE files (
    file_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_path  TEXT    NOT NULL,
    volume          TEXT,
    file_ref        TEXT,
    size_bytes      INTEGER,
    created_at      TEXT,
    modified_at     TEXT,
    is_deleted      INTEGER NOT NULL DEFAULT 0,
    first_seen_at   TEXT    NOT NULL,
    last_seen_at    TEXT    NOT NULL
);
CREATE INDEX idx_files_path ON files (canonical_path);
CREATE INDEX idx_files_ref ON files (volume, file_ref);

CREATE TABLE file_observations (
    obs_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id     INTEGER NOT NULL REFERENCES files (file_id) ON DELETE CASCADE,
    seen_at     TEXT    NOT NULL,
    event_type  TEXT    NOT NULL,
    source      TEXT    NOT NULL,
    actor_pid   INTEGER
);
CREATE INDEX idx_file_observations_file ON file_observations (file_id, seen_at);

CREATE TABLE file_hashes (
    hash_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id     INTEGER NOT NULL REFERENCES files (file_id) ON DELETE CASCADE,
    sha256      TEXT    NOT NULL,
    sha512      TEXT,
    blake3      TEXT,
    md5         TEXT,
    sha1        TEXT,
    hash_status TEXT    NOT NULL DEFAULT 'complete',
    computed_at TEXT    NOT NULL
);
CREATE INDEX idx_file_hashes_sha256 ON file_hashes (sha256);
CREATE INDEX idx_file_hashes_file ON file_hashes (file_id);

CREATE TABLE file_analysis (
    analysis_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id          INTEGER NOT NULL REFERENCES files (file_id) ON DELETE CASCADE,
    hash_id          INTEGER REFERENCES file_hashes (hash_id) ON DELETE SET NULL,
    analyzed_at      TEXT    NOT NULL,
    real_type        TEXT,
    extension        TEXT,
    mime_type        TEXT,
    support_level    INTEGER,
    signature_status TEXT,
    signer           TEXT,
    entropy          REAL,
    findings_json    TEXT    NOT NULL DEFAULT '[]'
);
CREATE INDEX idx_file_analysis_file ON file_analysis (file_id, analyzed_at);

CREATE TABLE file_reputation (
    rep_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256           TEXT    NOT NULL,
    source           TEXT    NOT NULL,
    verdict          TEXT    NOT NULL,
    confidence       REAL,
    detail_json      TEXT    NOT NULL DEFAULT '{}',
    checked_at       TEXT    NOT NULL,
    expires_at       TEXT
);
CREATE INDEX idx_file_reputation_sha_source ON file_reputation (sha256, source);

-- ---------------------------------------------------------------------------
-- Processes
-- ---------------------------------------------------------------------------
CREATE TABLE processes (
    proc_uid       INTEGER PRIMARY KEY AUTOINCREMENT,
    pid            INTEGER NOT NULL,
    ppid           INTEGER,
    image_file_id  INTEGER REFERENCES files (file_id) ON DELETE SET NULL,
    image_path     TEXT,
    cmdline        TEXT,
    user_sid       TEXT,
    integrity      TEXT,
    signed_status  TEXT,
    start_time     TEXT    NOT NULL,
    end_time       TEXT
);
CREATE INDEX idx_processes_pid ON processes (pid, start_time);
CREATE INDEX idx_processes_ppid ON processes (ppid);

CREATE TABLE process_events (
    event_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    proc_uid     INTEGER NOT NULL REFERENCES processes (proc_uid) ON DELETE CASCADE,
    event_type   TEXT    NOT NULL,
    occurred_at  TEXT    NOT NULL,
    details_json TEXT    NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_process_events_proc ON process_events (proc_uid, occurred_at);

-- ---------------------------------------------------------------------------
-- Correlations (must exist before events because events.correlation_id
-- references this table)
-- ---------------------------------------------------------------------------
CREATE TABLE correlations (
    correlation_id INTEGER PRIMARY KEY AUTOINCREMENT,
    root_file_id   INTEGER REFERENCES files (file_id) ON DELETE SET NULL,
    root_proc_uid  INTEGER REFERENCES processes (proc_uid) ON DELETE SET NULL,
    started_at     TEXT    NOT NULL,
    last_seen_at   TEXT    NOT NULL,
    score          INTEGER,
    confidence     REAL,
    status         TEXT    NOT NULL DEFAULT 'open'
);
CREATE INDEX idx_correlations_root_file ON correlations (root_file_id);
CREATE INDEX idx_correlations_root_proc ON correlations (root_proc_uid);

-- ---------------------------------------------------------------------------
-- Normalised security events
-- ---------------------------------------------------------------------------
CREATE TABLE events (
    event_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at    TEXT    NOT NULL,
    category       TEXT    NOT NULL,
    severity       TEXT    NOT NULL,
    severity_rank  INTEGER NOT NULL,
    source_module  TEXT    NOT NULL,
    file_id        INTEGER REFERENCES files (file_id) ON DELETE SET NULL,
    proc_uid       INTEGER REFERENCES processes (proc_uid) ON DELETE SET NULL,
    correlation_id INTEGER REFERENCES correlations (correlation_id) ON DELETE SET NULL,
    summary        TEXT    NOT NULL,
    details_json   TEXT    NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_events_time ON events (occurred_at);
CREATE INDEX idx_events_category ON events (category, event_id);
CREATE INDEX idx_events_severity ON events (severity_rank, event_id);
CREATE INDEX idx_events_correlation ON events (correlation_id);

CREATE TABLE correlation_items (
    item_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    correlation_id INTEGER NOT NULL REFERENCES correlations (correlation_id) ON DELETE CASCADE,
    event_id       INTEGER NOT NULL REFERENCES events (event_id) ON DELETE CASCADE,
    role           TEXT    NOT NULL,
    weight         REAL    NOT NULL DEFAULT 1.0,
    UNIQUE (correlation_id, event_id)
);

-- ---------------------------------------------------------------------------
-- Registry / network / persistence observation tables
-- ---------------------------------------------------------------------------
CREATE TABLE registry_events (
    reg_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at       TEXT    NOT NULL,
    actor_proc_uid    INTEGER REFERENCES processes (proc_uid) ON DELETE SET NULL,
    actor_pid         INTEGER,
    key_path          TEXT    NOT NULL,
    value_name        TEXT,
    change_type       TEXT    NOT NULL,
    old_value_summary TEXT,
    new_value_summary TEXT,
    risk_hint         INTEGER,
    details_json      TEXT    NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_registry_events_time ON registry_events (occurred_at);
CREATE INDEX idx_registry_events_key ON registry_events (key_path);

CREATE TABLE network_events (
    net_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at     TEXT    NOT NULL,
    proc_uid        INTEGER REFERENCES processes (proc_uid) ON DELETE SET NULL,
    pid             INTEGER,
    protocol        TEXT    NOT NULL,
    local_addr      TEXT,
    local_port      INTEGER,
    remote_addr     TEXT,
    remote_port     INTEGER,
    remote_domain   TEXT,
    direction       TEXT,
    state           TEXT,
    details_json    TEXT    NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_network_events_time ON network_events (occurred_at);
CREATE INDEX idx_network_events_proc ON network_events (proc_uid);

CREATE TABLE persistence_items (
    persist_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    item_type      TEXT    NOT NULL,
    location       TEXT    NOT NULL,
    target_path    TEXT,
    target_file_id INTEGER REFERENCES files (file_id) ON DELETE SET NULL,
    command_line   TEXT,
    first_seen_at  TEXT    NOT NULL,
    last_seen_at   TEXT    NOT NULL,
    status         TEXT    NOT NULL DEFAULT 'present',
    details_json   TEXT    NOT NULL DEFAULT '{}',
    UNIQUE (item_type, location)
);

-- ---------------------------------------------------------------------------
-- Risk, alerts, quarantine
-- ---------------------------------------------------------------------------
CREATE TABLE risk_assessments (
    risk_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    correlation_id   INTEGER REFERENCES correlations (correlation_id) ON DELETE SET NULL,
    file_id          INTEGER REFERENCES files (file_id) ON DELETE SET NULL,
    assessed_at      TEXT    NOT NULL,
    score            INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
    severity_band    TEXT    NOT NULL,
    confidence       REAL    NOT NULL CHECK (confidence BETWEEN 0.0 AND 1.0),
    reasons_json     TEXT    NOT NULL,
    model_version    TEXT    NOT NULL
);
CREATE INDEX idx_risk_score ON risk_assessments (score DESC, assessed_at DESC);

CREATE TABLE alerts (
    alert_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    risk_id     INTEGER REFERENCES risk_assessments (risk_id) ON DELETE SET NULL,
    created_at  TEXT    NOT NULL,
    channel     TEXT    NOT NULL DEFAULT 'in_app',
    status      TEXT    NOT NULL DEFAULT 'new',
    dedupe_key  TEXT,
    title       TEXT    NOT NULL,
    body        TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX idx_alerts_status ON alerts (status, created_at);
CREATE INDEX idx_alerts_dedupe ON alerts (dedupe_key);

CREATE TABLE quarantine_items (
    q_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    original_path   TEXT    NOT NULL,
    quarantine_path TEXT    NOT NULL,
    file_hash_sha256 TEXT   NOT NULL,
    quarantined_at  TEXT    NOT NULL,
    reason          TEXT    NOT NULL,
    risk_id         INTEGER REFERENCES risk_assessments (risk_id) ON DELETE SET NULL,
    restored_at     TEXT,
    integrity_hash  TEXT    NOT NULL
);

-- ---------------------------------------------------------------------------
-- Engine settings and audit trail
-- ---------------------------------------------------------------------------
CREATE TABLE settings (
    key         TEXT PRIMARY KEY,
    value_json  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE audit_log (
    audit_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at TEXT    NOT NULL,
    actor       TEXT    NOT NULL,
    action      TEXT    NOT NULL,
    target      TEXT,
    result      TEXT    NOT NULL
);
CREATE INDEX idx_audit_log_time ON audit_log (occurred_at);
