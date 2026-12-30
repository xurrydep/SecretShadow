use std::path::{Path, PathBuf};

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use ss_core::model::now_rfc3339;
use ss_hash::hash_file;

use crate::error::{DbError, Result};
use crate::store::Db;

/// A stored quarantine record (matches the `quarantine_items` table).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarantineItem {
    pub q_id: i64,
    pub original_path: String,
    pub quarantine_path: String,
    pub file_hash_sha256: String,
    pub quarantined_at: String,
    pub reason: String,
    pub risk_id: Option<i64>,
    pub restored_at: Option<String>,
    pub integrity_hash: String,
}

/// Paginated quarantine list (same envelope as the other page types).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarantinePage {
    pub total: i64,
    pub limit: u32,
    pub offset: u32,
    pub items: Vec<QuarantineItem>,
}

const QUARANTINE_SELECT: &str = "SELECT q_id, original_path, quarantine_path, file_hash_sha256,
        quarantined_at, reason, risk_id, restored_at, integrity_hash
     FROM quarantine_items";

fn map_quarantine(row: &rusqlite::Row) -> rusqlite::Result<QuarantineItem> {
    Ok(QuarantineItem {
        q_id: row.get(0)?,
        original_path: row.get(1)?,
        quarantine_path: row.get(2)?,
        file_hash_sha256: row.get(3)?,
        quarantined_at: row.get(4)?,
        reason: row.get(5)?,
        risk_id: row.get(6)?,
        restored_at: row.get(7)?,
        integrity_hash: row.get(8)?,
    })
}

fn is_local_absolute_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    // Reject UNC/device/extended prefixes; accept normal absolute drive paths.
    if path.starts_with(r"\\.\") || path.starts_with(r"\\?\") || path.starts_with(r"\\") {
        return false;
    }
    Path::new(path).is_absolute()
}

fn safe_file_name(path: &str) -> Result<String> {
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_string())
        .ok_or_else(|| DbError::Data(format!("path has no valid file name: {path}")))
}

fn unique_target(base: &Path, file_name: &str) -> PathBuf {
    let candidate = base.join(file_name);
    if !candidate.exists() {
        return candidate;
    }
    let stamp = now_rfc3339().replace(':', "-");
    let p = Path::new(file_name);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = p.extension().and_then(|s| s.to_str());
    let mut name = match ext {
        Some(ext) if !ext.is_empty() => format!("{stem}__{stamp}.{ext}"),
        _ => format!("{stem}__{stamp}"),
    };
    let mut out = base.join(&name);
    let mut n: u32 = 1;
    while out.exists() {
        name = match ext {
            Some(ext) if !ext.is_empty() => format!("{stem}__{stamp}_{n}.{ext}"),
            _ => format!("{stem}__{stamp}_{n}"),
        };
        out = base.join(&name);
        n = n.saturating_add(1);
        if n > 1000 {
            break;
        }
    }
    out
}
fn move_file_cross_volume(src: &Path, dst: &Path) -> Result<()> {
    match std::fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(rename_err) => {
            // Cross-volume moves fail with rename; fallback to copy+verify+remove.
            std::fs::copy(src, dst).map_err(|e| {
                DbError::Data(format!("move failed (rename: {rename_err}; copy: {e})"))
            })?;
            let src_meta = std::fs::metadata(src)?;
            let dst_meta = std::fs::metadata(dst)?;
            if src_meta.len() != dst_meta.len() {
                let _ = std::fs::remove_file(dst);
                return Err(DbError::Data(
                    "move failed: copied size mismatch; source preserved".to_string(),
                ));
            }
            std::fs::remove_file(src).map_err(|e| {
                // Copy exists but source could not be removed; remove copy to avoid orphan/duplicate.
                let _ = std::fs::remove_file(dst);
                DbError::Data(format!(
                    "file copied to quarantine but original could not be removed (copy rolled back): {e}"
                ))
            })?;
            Ok(())
        }
    }
}

impl Db {
    /// Quarantine base directory: `<data_dir>\quarantine`.
    pub fn quarantine_base_dir(&self) -> Option<PathBuf> {
        self.path()
            .and_then(|p| p.parent())
            .map(|p| p.join("quarantine"))
    }

    /// Moves `path` into the quarantine directory and records the item.
    ///
    /// This is a destructive move (the original path is removed). No automatic
    /// delete is performed; the file is preserved under the quarantine directory
    /// until an explicit restore.
    pub fn quarantine_file(&self, path: &str, reason: &str) -> Result<QuarantineItem> {
        if !is_local_absolute_path(path) {
            return Err(DbError::Data(format!(
                "path must be a local absolute path: {path}"
            )));
        }
        let reason = reason.trim();
        if reason.is_empty() {
            return Err(DbError::Data("reason is required".to_string()));
        }
        let meta = std::fs::metadata(path)?;
        if !meta.is_file() {
            return Err(DbError::Data(format!("path is not a file: {path}")));
        }
        let base = self.quarantine_base_dir().ok_or_else(|| {
            DbError::Data(
                "database is not file-backed; quarantine directory is unknown".to_string(),
            )
        })?;
        std::fs::create_dir_all(&base)?;
        let file_name = safe_file_name(path)?;
        let target = unique_target(&base, &file_name);
        let risk_id = self.link_risk_id(path)?;
        let hashes =
            hash_file(Path::new(path), None, false).map_err(|e| DbError::Data(e.to_string()))?;
        let file_hash_sha256 = hashes.sha256.clone();
        let integrity_hash = hashes.sha256.clone();
        // Move (not copy): the original path disappears.
        move_file_cross_volume(Path::new(path), &target)?;
        let now = now_rfc3339();
        let target_str = target.to_string_lossy().to_string();
        let insert = (|| {
            let conn = self.lock()?;
            conn.execute(
                "INSERT INTO quarantine_items
                     (original_path, quarantine_path, file_hash_sha256, quarantined_at, reason, risk_id, integrity_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    path,
                    target_str.as_str(),
                    file_hash_sha256.as_str(),
                    &now,
                    reason,
                    risk_id,
                    integrity_hash.as_str(),
                ],
            )?;
            let q_id: i64 = conn.last_insert_rowid();
            Ok::<i64, DbError>(q_id)
        })();
        let q_id = match insert {
            Ok(id) => id,
            Err(e) => {
                // Best-effort rollback: put the file back.
                let _ = std::fs::rename(&target, path);
                return Err(e);
            }
        };
        Ok(QuarantineItem {
            q_id,
            original_path: path.to_string(),
            quarantine_path: target_str,
            file_hash_sha256,
            quarantined_at: now,
            reason: reason.to_string(),
            risk_id,
            restored_at: None,
            integrity_hash,
        })
    }

    /// Moves a quarantined file back to its original path.
    pub fn restore_quarantine(&self, q_id: i64) -> Result<QuarantineItem> {
        let mut item = self
            .get_quarantine_item(q_id)?
            .ok_or_else(|| DbError::Data(format!("quarantine item not found: {q_id}")))?;
        if item.restored_at.is_some() {
            return Err(DbError::Data(format!(
                "quarantine item {q_id} is already restored"
            )));
        }
        let target = PathBuf::from(&item.original_path);
        if target.exists() {
            return Err(DbError::Data(format!(
                "original path already exists: {}",
                target.display()
            )));
        }
        let src = PathBuf::from(&item.quarantine_path);
        if !src.exists() {
            return Err(DbError::Data(format!(
                "quarantine file is missing: {}",
                src.display()
            )));
        }
        move_file_cross_volume(&src, &target)?;
        let now = now_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "UPDATE quarantine_items SET restored_at = ?1 WHERE q_id = ?2",
            params![now, q_id],
        )?;
        item.restored_at = Some(now);
        Ok(item)
    }

    /// Lists quarantine items, newest first, with pagination.
    pub fn list_quarantine_items(&self, limit: u32, offset: u32) -> Result<QuarantinePage> {
        let limit = if limit == 0 { 50 } else { limit.min(200) };
        let offset = offset.min(1_000_000);
        let conn = self.lock()?;
        let total: i64 =
            conn.query_row("SELECT COUNT(*) FROM quarantine_items", [], |r| r.get(0))?;
        let sql = format!("{QUARANTINE_SELECT} ORDER BY q_id DESC LIMIT ?1 OFFSET ?2");
        let mut stmt = conn.prepare(&sql)?;
        let items: Vec<QuarantineItem> = stmt
            .query_map(params![i64::from(limit), i64::from(offset)], map_quarantine)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(QuarantinePage {
            total,
            limit,
            offset,
            items,
        })
    }

    /// Returns one quarantine item by id, if present.
    pub fn get_quarantine_item(&self, q_id: i64) -> Result<Option<QuarantineItem>> {
        let conn = self.lock()?;
        conn.query_row(
            &format!("{QUARANTINE_SELECT} WHERE q_id = ?1"),
            params![q_id],
            map_quarantine,
        )
        .optional()
        .map_err(Into::into)
    }

    fn link_risk_id(&self, path: &str) -> Result<Option<i64>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT ra.risk_id
             FROM risk_assessments ra
             JOIN file_analysis fa ON fa.analysis_id = ra.analysis_id
             JOIN files f ON f.file_id = fa.file_id
             WHERE f.canonical_path = ?1
             ORDER BY ra.risk_id DESC
             LIMIT 1",
            params![path],
            |r| r.get(0),
        )
        .optional()
        .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Db;

    #[test]
    fn quarantine_moves_file_and_restore_returns_it() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("app.exe");
        std::fs::write(&file, b"hello").unwrap();
        let db = Db::open(&dir.path().join("secretshadow.db")).unwrap();

        let item = db
            .quarantine_file(file.to_str().unwrap(), "risk.high")
            .unwrap();
        assert!(!file.exists());
        assert!(Path::new(&item.quarantine_path).exists());
        assert_eq!(item.reason, "risk.high");
        assert!(item.restored_at.is_none());
        assert!(db.get_quarantine_item(item.q_id).unwrap().is_some());
        assert!(!Path::new(&item.original_path).exists());

        assert!(db.quarantine_file(file.to_str().unwrap(), "x").is_err());

        let restored = db.restore_quarantine(item.q_id).unwrap();
        assert!(Path::new(&restored.original_path).exists());
        assert!(restored.restored_at.is_some());
        assert!(db.restore_quarantine(item.q_id).is_err());
    }

    #[test]
    fn quarantine_rejects_relative_paths() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("secretshadow.db")).unwrap();
        assert!(db.quarantine_file("app.exe", "x").is_err());
        assert!(db.quarantine_file(r"\\server\share\app.exe", "x").is_err());
    }

    #[test]
    fn quarantine_list_and_pagination() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("secretshadow.db")).unwrap();
        for name in ["a.exe", "b.exe"] {
            let file = dir.path().join(name);
            std::fs::write(&file, b"x").unwrap();
            db.quarantine_file(file.to_str().unwrap(), "r").unwrap();
        }
        let page = db.list_quarantine_items(50, 0).unwrap();
        assert_eq!(page.total, 2);
        assert_eq!(page.items.len(), 2);
        let page1 = db.list_quarantine_items(1, 0).unwrap();
        assert_eq!(page1.items.len(), 1);
        let page_off = db.list_quarantine_items(50, 1).unwrap();
        assert_eq!(page_off.total, 2);
        assert_eq!(page_off.items.len(), 1);
    }
}
