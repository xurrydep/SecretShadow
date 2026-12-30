//! Stage 5 storage repository: user-mode process snapshots and process events.
//! Stores metadata only (pid, parent, image path, session, integrity); no
//! command lines, memory or file contents.

use rusqlite::{OptionalExtension, params, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{DbError, Result};
use crate::store::Db;

const PROCESS_SELECT: &str = "SELECT proc_uid, pid, ppid, image_path, user_sid,
        integrity, session_id, session_user, start_time, end_time, seen_at
     FROM processes";

const PROCESS_EVENT_SELECT: &str = "SELECT pe.event_id, pe.proc_uid, p.pid,
        pe.event_type, pe.occurred_at, p.image_path, p.session_id, pe.details_json
     FROM process_events pe JOIN processes p ON p.proc_uid = pe.proc_uid";

/// A stored process snapshot row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessRecord {
    pub proc_uid: i64,
    pub pid: u32,
    pub ppid: Option<u32>,
    pub image_path: Option<String>,
    pub user_sid: Option<String>,
    pub integrity: Option<String>,
    pub session_id: Option<i64>,
    pub session_user: Option<String>,
    pub start_time: String,
    pub end_time: Option<String>,
    pub seen_at: Option<String>,
}

/// A stored process lifecycle event joined with process metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessEventRecord {
    pub event_id: i64,
    pub proc_uid: i64,
    pub pid: u32,
    pub event_type: String,
    pub occurred_at: String,
    pub image_path: Option<String>,
    pub session_id: Option<i64>,
    pub details: Value,
}

/// Aggregate process/session counters for the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessSummary {
    pub process_count: i64,
    pub active_count: i64,
    pub session_count: i64,
    pub elevated_count: i64,
    pub event_count: i64,
}

/// Input for inserting/updating a process row.
#[derive(Debug, Clone)]
pub struct NewProcess<'a> {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub image_path: Option<&'a str>,
    pub user_sid: Option<&'a str>,
    pub integrity: Option<&'a str>,
    pub session_id: Option<i64>,
    pub session_user: Option<&'a str>,
    pub start_time: &'a str,
    pub seen_at: &'a str,
}

/// Input for a process lifecycle event.
#[derive(Debug, Clone)]
pub struct NewProcessEvent<'a> {
    pub proc_uid: i64,
    pub event_type: &'a str,
    pub occurred_at: &'a str,
    pub details: &'a Value,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessFilter {
    pub limit: u32,
    pub offset: u32,
    pub session_id: Option<i64>,
    pub active_only: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessPage {
    pub total: i64,
    pub limit: u32,
    pub offset: u32,
    pub items: Vec<ProcessRecord>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessEventFilter {
    pub limit: u32,
    pub offset: u32,
    pub event_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessEventPage {
    pub total: i64,
    pub limit: u32,
    pub offset: u32,
    pub items: Vec<ProcessEventRecord>,
}

fn map_process(row: &rusqlite::Row) -> rusqlite::Result<ProcessRecord> {
    Ok(ProcessRecord {
        proc_uid: row.get(0)?,
        pid: row.get::<_, i64>(1)? as u32,
        ppid: row.get::<_, Option<i64>>(2)?.map(|v| v as u32),
        image_path: row.get(3)?,
        user_sid: row.get(4)?,
        integrity: row.get(5)?,
        session_id: row.get(6)?,
        session_user: row.get(7)?,
        start_time: row.get(8)?,
        end_time: row.get(9)?,
        seen_at: row.get(10)?,
    })
}

fn map_event(row: &rusqlite::Row) -> rusqlite::Result<ProcessEventRecord> {
    let details_json: String = row.get(7)?;
    Ok(ProcessEventRecord {
        event_id: row.get(0)?,
        proc_uid: row.get(1)?,
        pid: row.get::<_, i64>(2)? as u32,
        event_type: row.get(3)?,
        occurred_at: row.get(4)?,
        image_path: row.get(5)?,
        session_id: row.get(6)?,
        details: serde_json::from_str(&details_json).unwrap_or(Value::Null),
    })
}

impl Db {
    /// Inserts a process or refreshes a previously seen (pid, start_time) row.
    pub fn upsert_process(&self, new: &NewProcess<'_>) -> Result<i64> {
        let conn = self.lock()?;
        let existing: Option<i64> = conn
            .query_row(
                "SELECT proc_uid FROM processes WHERE pid = ?1 AND start_time = ?2",
                params![i64::from(new.pid), new.start_time],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(uid) = existing {
            conn.execute(
                "UPDATE processes
                 SET ppid = ?2, image_path = COALESCE(?3, image_path),
                     user_sid = COALESCE(?4, user_sid),
                     integrity = COALESCE(?5, integrity),
                     session_id = COALESCE(?6, session_id),
                     session_user = COALESCE(?7, session_user),
                     seen_at = ?8, end_time = NULL
                 WHERE proc_uid = ?1",
                params![
                    uid,
                    new.ppid.map(i64::from),
                    new.image_path,
                    new.user_sid,
                    new.integrity,
                    new.session_id,
                    new.session_user,
                    new.seen_at,
                ],
            )?;
            Ok(uid)
        } else {
            conn.execute(
                "INSERT INTO processes
                    (pid, ppid, image_path, user_sid, integrity,
                     session_id, session_user, start_time, seen_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    i64::from(new.pid),
                    new.ppid.map(i64::from),
                    new.image_path,
                    new.user_sid,
                    new.integrity,
                    new.session_id,
                    new.session_user,
                    new.start_time,
                    new.seen_at,
                ],
            )?;
            Ok(conn.last_insert_rowid())
        }
    }

    /// Marks a process as ended at `ended_at` (RFC 3339 UTC).
    pub fn mark_process_ended(&self, proc_uid: i64, ended_at: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE processes SET end_time = ?2 WHERE proc_uid = ?1",
            params![proc_uid, ended_at],
        )?;
        Ok(())
    }

    /// Records a `created` / `exited` process event.
    pub fn record_process_event(&self, new: &NewProcessEvent<'_>) -> Result<i64> {
        let details = serde_json::to_string(new.details)
            .map_err(|e| DbError::Data(format!("process event details: {e}")))?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO process_events (proc_uid, event_type, occurred_at, details_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![new.proc_uid, new.event_type, new.occurred_at, details],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Latest process row for a PID (if still present in the table).
    pub fn get_process_by_pid(&self, pid: u32) -> Result<Option<ProcessRecord>> {
        let conn = self.lock()?;
        conn.query_row(
            &format!("{PROCESS_SELECT} WHERE pid = ?1 ORDER BY proc_uid DESC LIMIT 1"),
            params![i64::from(pid)],
            map_process,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Lists processes (newest first) with optional session/active filter.
    pub fn list_processes(&self, filter: &ProcessFilter) -> Result<ProcessPage> {
        let limit = if filter.limit == 0 {
            50
        } else {
            filter.limit.min(200)
        } as i64;
        let offset = filter.offset.min(1_000_000) as i64;
        let mut where_sql = String::from(" WHERE 1 = 1");
        let mut count_params: Vec<i64> = Vec::new();
        if let Some(session) = filter.session_id {
            where_sql.push_str(" AND session_id = ?");
            count_params.push(session);
        }
        if filter.active_only {
            where_sql.push_str(" AND end_time IS NULL");
        }
        let conn = self.lock()?;
        let count: i64 = conn.query_row(
            &format!("SELECT COUNT(*) FROM processes{where_sql}"),
            params_from_iter(count_params.iter().copied()),
            |r| r.get(0),
        )?;
        let mut params_vec: Vec<i64> = count_params;
        params_vec.push(limit);
        params_vec.push(offset);
        let sql = format!(
            "{PROCESS_SELECT}{where_sql} ORDER BY proc_uid DESC LIMIT ?{} OFFSET ?{}",
            params_vec.len() - 1,
            params_vec.len()
        );
        let mut stmt = conn.prepare(&sql)?;
        let items: Vec<ProcessRecord> = stmt
            .query_map(params_from_iter(params_vec), map_process)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(ProcessPage {
            total: count,
            limit: limit as u32,
            offset: offset as u32,
            items,
        })
    }

    /// Lists process events (newest first) with optional type filter.
    pub fn list_process_events(&self, filter: &ProcessEventFilter) -> Result<ProcessEventPage> {
        let limit = if filter.limit == 0 {
            50
        } else {
            filter.limit.min(200)
        } as i64;
        let offset = filter.offset.min(1_000_000) as i64;
        let conn = self.lock()?;
        let (count, where_sql, prefix): (i64, &str, Vec<i64>) = match &filter.event_type {
            Some(kind) => (
                conn.query_row(
                    "SELECT COUNT(*) FROM process_events WHERE event_type = ?1",
                    params![kind],
                    |r| r.get(0),
                )?,
                " WHERE pe.event_type = ?1",
                vec![limit, offset],
            ),
            None => (
                conn.query_row("SELECT COUNT(*) FROM process_events", [], |r| r.get(0))?,
                "",
                vec![limit, offset],
            ),
        };
        let sql = if where_sql.is_empty() {
            format!("{PROCESS_EVENT_SELECT} ORDER BY pe.event_id DESC LIMIT ?1 OFFSET ?2")
        } else {
            format!(
                "{PROCESS_EVENT_SELECT}{where_sql} ORDER BY pe.event_id DESC LIMIT ?2 OFFSET ?3"
            )
        };
        let mut stmt = conn.prepare(&sql)?;
        let items: Vec<ProcessEventRecord> = stmt
            .query_map(params_from_iter(prefix), map_event)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(ProcessEventPage {
            total: count,
            limit: limit as u32,
            offset: offset as u32,
            items,
        })
    }

    /// Aggregate process/session counters.
    pub fn process_summary(&self) -> Result<ProcessSummary> {
        let conn = self.lock()?;
        let (process_count, active_count, session_count, elevated_count): (i64, i64, i64, i64) =
            conn.query_row(
                "SELECT COUNT(*),
                        COALESCE(SUM(CASE WHEN end_time IS NULL THEN 1 ELSE 0 END), 0),
                        COUNT(DISTINCT session_id),
                        COALESCE(SUM(CASE WHEN integrity = 'high' THEN 1 ELSE 0 END), 0)
                 FROM processes",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
        let event_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM process_events", [], |r| r.get(0))?;
        Ok(ProcessSummary {
            process_count,
            active_count,
            session_count,
            elevated_count,
            event_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_upsert_events_and_filters_roundtrip() {
        let db = Db::open_in_memory().unwrap();
        assert_eq!(crate::migrations::latest_version(), 4);
        let at = "2026-12-30T10:00:00.000Z";
        let uid = db
            .upsert_process(&NewProcess {
                pid: 4242,
                ppid: Some(1),
                image_path: Some(r"C:\Users\exsel\Downloads\app.exe"),
                user_sid: Some("S-1-5-21-..."),
                integrity: Some("medium"),
                session_id: Some(1),
                session_user: Some("exsel"),
                start_time: at,
                seen_at: at,
            })
            .unwrap();
        let again = db
            .upsert_process(&NewProcess {
                pid: 4242,
                ppid: Some(1),
                image_path: Some(r"C:\Users\exsel\Downloads\app.exe"),
                user_sid: None,
                integrity: Some("high"),
                session_id: Some(1),
                session_user: Some("exsel"),
                start_time: at,
                seen_at: "2026-12-30T10:00:05.000Z",
            })
            .unwrap();
        assert_eq!(uid, again);

        let details = serde_json::json!({"pid": 4242, "sessionId": 1});
        db.record_process_event(&NewProcessEvent {
            proc_uid: uid,
            event_type: "created",
            occurred_at: at,
            details: &details,
        })
        .unwrap();

        let proc = db.get_process_by_pid(4242).unwrap().unwrap();
        assert_eq!(proc.integrity.as_deref(), Some("high"));
        assert_eq!(proc.session_user.as_deref(), Some("exsel"));

        let page = db
            .list_processes(&ProcessFilter {
                active_only: true,
                session_id: Some(1),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.total, 1);
        let events = db
            .list_process_events(&ProcessEventFilter::default())
            .unwrap();
        assert_eq!(events.total, 1);
        assert_eq!(events.items[0].event_type, "created");
        assert_eq!(events.items[0].details["pid"], 4242);

        db.mark_process_ended(uid, "2026-12-30T10:01:00.000Z")
            .unwrap();
        let summary = db.process_summary().unwrap();
        assert_eq!(summary.process_count, 1);
        assert_eq!(summary.active_count, 0);
        assert_eq!(summary.elevated_count, 1);
        assert_eq!(summary.event_count, 1);
    }
}
