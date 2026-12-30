//! Embedded schema migrations.
//!
//! Each migration runs inside its own transaction and is recorded in
//! `schema_migrations`. Migrations are append-only: never edit a released
//! migration, add a new one instead.

use rusqlite::{Connection, TransactionBehavior};

use crate::error::{DbError, Result};

/// A single versioned migration.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    pub version: i64,
    pub name: &'static str,
    pub sql: &'static str,
}

/// Ordered list of all migrations embedded in the binary.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "baseline",
        sql: include_str!("../migrations/0001_baseline.sql"),
    },
    Migration {
        version: 2,
        name: "stage3_file_analysis",
        sql: include_str!("../migrations/0002_stage3_file_analysis.sql"),
    },
    Migration {
        version: 3,
        name: "stage4_risk",
        sql: include_str!("../migrations/0003_stage4_risk.sql"),
    },
    Migration {
        version: 4,
        name: "stage5_processes",
        sql: include_str!("../migrations/0004_stage5_processes.sql"),
    },
];

/// Highest migration version known to this build.
pub fn latest_version() -> i64 {
    MIGRATIONS.iter().map(|m| m.version).max().unwrap_or(0)
}

fn ensure_migration_table(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version    INTEGER PRIMARY KEY,
            name       TEXT NOT NULL,
            applied_at TEXT NOT NULL
        );",
    )?;
    Ok(())
}

/// Returns the current schema version (0 when no migration has been applied).
pub fn current_version(conn: &Connection) -> Result<i64> {
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'",
        [],
        |row| row.get(0),
    )?;
    if exists == 0 {
        return Ok(0);
    }
    let version: i64 = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;
    Ok(version)
}

/// Applies all pending migrations in ascending version order.
///
/// Returns the number of migrations applied.
pub fn apply(conn: &mut Connection) -> Result<usize> {
    ensure_migration_table(conn)?;
    let current = current_version(conn)?;
    let mut applied = 0usize;

    let mut ordered: Vec<&Migration> = MIGRATIONS.iter().collect();
    ordered.sort_by_key(|m| m.version);

    for migration in ordered {
        if migration.version <= current {
            continue;
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(migration.sql)
            .map_err(|e| DbError::Migration {
                version: migration.version,
                name: migration.name.to_string(),
                reason: e.to_string(),
            })?;
        tx.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
            rusqlite::params![
                migration.version,
                migration.name,
                ss_core::model::now_rfc3339()
            ],
        )?;
        tx.commit()?;
        applied += 1;
    }
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_are_unique_and_positive() {
        let mut versions: Vec<i64> = MIGRATIONS.iter().map(|m| m.version).collect();
        versions.sort_unstable();
        versions.dedup();
        assert_eq!(versions.len(), MIGRATIONS.len());
        assert!(versions.iter().all(|v| *v > 0));
        assert_eq!(latest_version(), *versions.last().unwrap());
    }

    #[test]
    fn apply_is_idempotent_and_records_rows() {
        let mut conn = Connection::open_in_memory().unwrap();
        assert_eq!(current_version(&conn).unwrap(), 0);
        assert_eq!(apply(&mut conn).unwrap(), MIGRATIONS.len());
        assert_eq!(apply(&mut conn).unwrap(), 0);
        assert_eq!(current_version(&conn).unwrap(), latest_version());

        let recorded: i64 = conn
            .query_row("SELECT COUNT(*) FROM schema_migrations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(recorded as usize, MIGRATIONS.len());
    }

    #[test]
    fn failed_migration_rolls_back() {
        let mut conn = Connection::open_in_memory().unwrap();
        let bad = Migration {
            version: 999,
            name: "bad",
            sql: "CREATE TABLE ok_table (id INTEGER); THIS IS NOT SQL;",
        };
        let tx = conn.transaction().unwrap();
        assert!(tx.execute_batch(bad.sql).is_err());
        drop(tx);
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = 'ok_table'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(exists, 0);
    }
}
