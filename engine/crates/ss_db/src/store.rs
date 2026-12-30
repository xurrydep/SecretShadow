//! `Db`: engine storage handle with migrations, events, settings and audit log.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use ss_core::model::{EventPage, EventRecord, NewEvent, Severity, now_rfc3339};

use crate::error::{DbError, Result};
use crate::migrations;

/// Maximum page size accepted by `list_events`.
pub const MAX_EVENT_PAGE_LIMIT: u32 = 200;

/// Default page size for `list_events`.
pub const DEFAULT_EVENT_PAGE_LIMIT: u32 = 50;

/// Filter and pagination options for `Db::list_events`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventFilter {
    pub limit: u32,
    pub offset: u32,
    pub category: Option<String>,
    pub min_severity: Option<Severity>,
}

impl Default for EventFilter {
    fn default() -> Self {
        Self {
            limit: DEFAULT_EVENT_PAGE_LIMIT,
            offset: 0,
            category: None,
            min_severity: None,
        }
    }
}

impl EventFilter {
    /// Clamps limit/offset into safe bounds.
    fn normalized(&self) -> Self {
        Self {
            limit: if self.limit == 0 {
                DEFAULT_EVENT_PAGE_LIMIT
            } else {
                self.limit.min(MAX_EVENT_PAGE_LIMIT)
            },
            offset: self.offset.min(1_000_000),
            category: self
                .category
                .as_ref()
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty()),
            min_severity: self.min_severity,
        }
    }
}

/// Snapshot of database health returned to clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbHealth {
    pub schema_version: i64,
    pub latest_schema_version: i64,
    pub event_count: i64,
}

/// Engine storage handle. Cheap to share behind an `Arc`.
pub struct Db {
    conn: Mutex<Connection>,
    path: Option<PathBuf>,
}

impl Db {
    /// Opens (or creates) the database file, configures pragmas and applies
    /// pending migrations.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let mut conn = Connection::open(path)?;
        configure(&conn, false)?;
        migrations::apply(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            path: Some(path.to_path_buf()),
        })
    }

    /// Opens an in-memory database (tests only).
    pub fn open_in_memory() -> Result<Self> {
        let mut conn = Connection::open_in_memory()?;
        configure(&conn, true)?;
        migrations::apply(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            path: None,
        })
    }

    pub(crate) fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| DbError::Poisoned)
    }

    /// Database file path, if this is a file-backed database.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Current size of the database file in bytes (0 for in-memory databases
    /// or when the file cannot be inspected).
    pub fn file_size_bytes(&self) -> u64 {
        self.path
            .as_ref()
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(0)
    }

    /// Schema version currently applied to this database.
    pub fn schema_version(&self) -> Result<i64> {
        let conn = self.lock()?;
        migrations::current_version(&conn)
    }

    /// Health snapshot: schema version and event count.
    pub fn health(&self) -> Result<DbHealth> {
        let conn = self.lock()?;
        let schema_version = migrations::current_version(&conn)?;
        let event_count: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
        Ok(DbHealth {
            schema_version,
            latest_schema_version: migrations::latest_version(),
            event_count,
        })
    }

    /// Inserts a security event and returns its new id.
    pub fn insert_event(&self, event: &NewEvent) -> Result<i64> {
        let details = serde_json::to_string(&event.details)
            .map_err(|e| DbError::Data(format!("event details: {e}")))?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO events
                (occurred_at, category, severity, severity_rank, source_module, summary, details_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                event.occurred_at,
                event.category,
                event.severity.as_str(),
                i64::from(event.severity.rank()),
                event.source,
                event.summary,
                details,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Lists events newest-first with optional category / minimum severity filters.
    pub fn list_events(&self, filter: &EventFilter) -> Result<EventPage> {
        let filter = filter.normalized();
        let mut clauses = String::new();
        let mut params_vec: Vec<Value> = Vec::new();

        if let Some(category) = &filter.category {
            clauses.push_str(" AND category = ?");
            params_vec.push(Value::Text(category.clone()));
        }
        if let Some(min_severity) = filter.min_severity {
            clauses.push_str(" AND severity_rank >= ?");
            params_vec.push(Value::Integer(i64::from(min_severity.rank())));
        }

        let conn = self.lock()?;

        let count_sql = format!("SELECT COUNT(*) FROM events WHERE 1 = 1{clauses}");
        let total: i64 =
            conn.query_row(&count_sql, params_from_iter(params_vec.iter()), |row| {
                row.get(0)
            })?;

        let page_sql = format!(
            "SELECT event_id, occurred_at, category, severity, source_module, summary, details_json
             FROM events
             WHERE 1 = 1{clauses}
             ORDER BY event_id DESC
             LIMIT ? OFFSET ?"
        );
        let mut page_params = params_vec;
        page_params.push(Value::Integer(i64::from(filter.limit)));
        page_params.push(Value::Integer(i64::from(filter.offset)));

        let mut stmt = conn.prepare(&page_sql)?;
        let raw_rows: Vec<(i64, String, String, String, String, String, String)> = stmt
            .query_map(params_from_iter(page_params.iter()), |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        drop(conn);

        let mut items = Vec::with_capacity(raw_rows.len());
        for (id, occurred_at, category, severity_text, source, summary, details_json) in raw_rows {
            let severity = parse_severity(&severity_text)?;
            let details: serde_json::Value = serde_json::from_str(&details_json)
                .map_err(|e| DbError::Data(format!("event {id} details: {e}")))?;
            items.push(EventRecord {
                id,
                occurred_at,
                category,
                severity,
                source,
                summary,
                details,
            });
        }

        Ok(EventPage {
            total,
            limit: filter.limit,
            offset: filter.offset,
            items,
        })
    }

    /// Reads a setting value (raw JSON text) by key.
    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let conn = self.lock()?;
        let value = conn
            .query_row(
                "SELECT value_json FROM settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value)
    }

    /// Inserts or updates a setting value. `value_json` must be valid JSON.
    pub fn set_setting(&self, key: &str, value_json: &str) -> Result<()> {
        if key.trim().is_empty() {
            return Err(DbError::Data("setting key must not be empty".to_string()));
        }
        if let Err(e) = serde_json::from_str::<serde_json::Value>(value_json) {
            return Err(DbError::Data(format!("setting value must be JSON: {e}")));
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO settings (key, value_json, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            params![key, value_json, now_rfc3339()],
        )?;
        Ok(())
    }

    /// Appends an entry to the engine's own audit trail.
    pub fn append_audit(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        result: &str,
    ) -> Result<i64> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO audit_log (occurred_at, actor, action, target, result) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![now_rfc3339(), actor, action, target, result],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Number of audit rows (tests / diagnostics).
    pub fn audit_count(&self) -> Result<i64> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))?;
        Ok(count)
    }
}

pub(crate) fn parse_severity(text: &str) -> Result<Severity> {
    match text {
        "info" => Ok(Severity::Info),
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        other => Err(DbError::Data(format!("unknown severity '{other}'"))),
    }
}

#[cfg(test)]
impl Db {
    /// Test-only access to the raw connection (used to assert schema and pragmas).
    pub(crate) fn lock_for_tests(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().expect("db mutex poisoned")
    }
}

fn configure(conn: &Connection, in_memory: bool) -> Result<()> {
    if !in_memory {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
    }
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.busy_timeout(Duration::from_secs(5))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn foreign_keys_are_enabled_and_enforced() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_for_tests();
        let fk: i64 = conn
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .unwrap();
        assert_eq!(fk, 1);
        let result = conn.execute(
            "INSERT INTO correlation_items (correlation_id, event_id, role) VALUES (9999, 9999, 'x')",
            [],
        );
        assert!(result.is_err(), "FK violation must be rejected");
    }

    #[test]
    fn baseline_schema_contains_documented_core_tables() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_for_tests();
        for table in [
            "files",
            "file_observations",
            "file_hashes",
            "file_analysis",
            "file_reputation",
            "processes",
            "process_events",
            "registry_events",
            "network_events",
            "persistence_items",
            "events",
            "correlations",
            "correlation_items",
            "risk_assessments",
            "alerts",
            "quarantine_items",
            "settings",
            "audit_log",
            "schema_migrations",
        ] {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    [table],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "missing table {table}");
        }
    }

    #[test]
    fn file_database_uses_wal_mode() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("wal.db")).unwrap();
        let conn = db.lock_for_tests();
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");
    }
}
