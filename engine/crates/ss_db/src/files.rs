//! Stage 3 file storage repository: files, observations, hashes and
//! analyses (real type, extension, mime, support level, signature, hashes,
//! entropy, findings and the analysis `details_json`).

use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use ss_core::analysis::{Finding, max_severity};
use ss_core::model::{NewEvent, Severity, now_rfc3339};

use crate::error::{DbError, Result};
use crate::store::Db;

// ===========================================================================
// Input types
// ===========================================================================

/// Result of `upsert_file`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileUpsert {
    pub file_id: i64,
    pub created: bool,
}

/// A file row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    pub file_id: i64,
    pub canonical_path: String,
    pub size_bytes: Option<i64>,
    pub created_at: Option<String>,
    pub modified_at: Option<String>,
    pub is_deleted: bool,
    pub first_seen_at: String,
    pub last_seen_at: String,
}

/// Data to insert into `file_hashes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewFileHash {
    pub sha256: String,
    pub sha512: Option<String>,
    pub blake3: Option<String>,
    pub hash_status: String,
}

/// Data to insert into `file_analysis`.
///
/// `findings` is serialized into `findings_json`; `details` into
/// `details_json`. The highest finding severity is stored via
/// `max_severity`/`max_severity_rank`.
#[derive(Debug, Clone)]
pub struct NewFileAnalysis<'a> {
    pub file_id: i64,
    pub hash_id: Option<i64>,
    pub analyzed_at: &'a str,
    pub real_type: Option<String>,
    pub extension: Option<String>,
    pub mime_type: Option<String>,
    pub support_level: Option<u8>,
    pub signature_status: Option<String>,
    pub signer: Option<String>,
    pub entropy: Option<f64>,
    pub findings: &'a [Finding],
    pub details: &'a Value,
    pub status: &'a str,
    pub duration_ms: Option<u64>,
}

// ===========================================================================
// Read models
// ===========================================================================

/// A hash row joined from `file_hashes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileHashRecord {
    pub sha256: String,
    pub sha512: Option<String>,
    pub blake3: Option<String>,
    pub hash_status: String,
    pub computed_at: String,
}

/// Offline signature information as stored on an analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredSignature {
    pub status: &'static str,
    pub signer: String,
    pub offline_chain: bool,
}

/// A single analysis with its file context.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileAnalysisRecord {
    pub analysis_id: i64,
    pub file_id: i64,
    pub canonical_path: String,
    pub file_name: String,
    pub size_bytes: Option<u64>,
    pub analyzed_at: String,
    pub real_type: Option<String>,
    pub extension: Option<String>,
    pub mime_type: Option<String>,
    pub support_level: Option<u8>,
    pub status: String,
    pub max_severity: Severity,
    pub signature_status: Option<String>,
    pub signer: Option<String>,
    pub entropy: Option<f64>,
    pub duration_ms: Option<u64>,
    pub findings: Vec<Finding>,
    pub details: Value,
    pub hashes: Option<FileHashRecord>,
}

impl FileAnalysisRecord {
    /// Offline-only signature info for this analysis, if any.
    pub fn stored_signature(&self) -> Option<StoredSignature> {
        let status = match self.signature_status.as_deref()? {
            "valid" => "valid",
            "not_signed" => "not_signed",
            "invalid" => "invalid",
            "untrusted" => "untrusted",
            "unverified" => "unverified",
            _ => return None,
        };
        Some(StoredSignature {
            status,
            signer: self.signer.clone().unwrap_or_default(),
            offline_chain: true,
        })
    }
}

/// Summary used by `list_file_analyses` (avoids deserializing all findings).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileAnalysisSummary {
    pub analysis_id: i64,
    pub file_id: i64,
    pub canonical_path: String,
    pub file_name: String,
    pub size_bytes: Option<u64>,
    pub real_type: Option<String>,
    pub extension: Option<String>,
    pub support_level: Option<u8>,
    pub status: String,
    pub max_severity: Severity,
    pub finding_count: i64,
    pub analyzed_at: String,
}

/// Filter and pagination for `list_file_analyses`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileAnalysisFilter {
    pub limit: u32,
    pub offset: u32,
    pub min_severity: Option<Severity>,
}

impl FileAnalysisFilter {
    fn normalized(&self) -> Self {
        Self {
            limit: if self.limit == 0 {
                50
            } else {
                self.limit.min(200)
            },
            offset: self.offset.min(1_000_000),
            min_severity: self.min_severity,
        }
    }
}

/// Paginated analysis list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileAnalysisPage {
    pub total: i64,
    pub limit: u32,
    pub offset: u32,
    pub items: Vec<FileAnalysisSummary>,
}

// ===========================================================================
// Internal row type and mappers
// ===========================================================================

/// Raw `file_analysis` row.
struct AnalysisRow {
    analysis_id: i64,
    file_id: i64,
    analyzed_at: String,
    real_type: Option<String>,
    extension: Option<String>,
    mime_type: Option<String>,
    support_level: Option<i64>,
    status: String,
    max_severity_rank: i64,
    hash_id: Option<i64>,
    signature_status: Option<String>,
    signer: Option<String>,
    entropy: Option<f64>,
    duration_ms: Option<i64>,
    findings_json: String,
    details_json: String,
}

fn map_analysis_row(row: &rusqlite::Row) -> rusqlite::Result<AnalysisRow> {
    Ok(AnalysisRow {
        analysis_id: row.get::<_, i64>(0)?,
        file_id: row.get::<_, i64>(1)?,
        analyzed_at: row.get::<_, String>(2)?,
        real_type: row.get::<_, Option<String>>(3)?,
        extension: row.get::<_, Option<String>>(4)?,
        mime_type: row.get::<_, Option<String>>(5)?,
        support_level: row.get::<_, Option<i64>>(6)?,
        status: row.get::<_, String>(7)?,
        max_severity_rank: row.get::<_, i64>(9)?,
        hash_id: row.get::<_, Option<i64>>(11)?,
        signature_status: row.get::<_, Option<String>>(12)?,
        signer: row.get::<_, Option<String>>(13)?,
        entropy: row.get::<_, Option<f64>>(14)?,
        duration_ms: row.get::<_, Option<i64>>(15)?,
        findings_json: row.get::<_, String>(16)?,
        details_json: row.get::<_, String>(17)?,
    })
}

fn map_summary_row(row: &rusqlite::Row) -> rusqlite::Result<FileAnalysisSummary> {
    let canonical_path: String = row.get::<_, String>(2)?;
    let size_bytes: Option<i64> = row.get::<_, Option<i64>>(3)?;
    let support_level: Option<i64> = row.get::<_, Option<i64>>(6)?;
    let max_severity_rank: i64 = row.get::<_, i64>(9)?;
    Ok(FileAnalysisSummary {
        analysis_id: row.get::<_, i64>(0)?,
        file_id: row.get::<_, i64>(1)?,
        canonical_path: canonical_path.clone(),
        file_name: std::path::Path::new(&canonical_path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default(),
        size_bytes: size_bytes.map(|v| v as u64),
        real_type: row.get::<_, Option<String>>(4)?,
        extension: row.get::<_, Option<String>>(5)?,
        support_level: support_level.map(|v| v as u8),
        status: row.get::<_, String>(7)?,
        max_severity: Severity::from_rank(max_severity_rank).unwrap_or(Severity::Info),
        finding_count: row.get::<_, i64>(10)?,
        analyzed_at: row.get::<_, String>(11)?,
    })
}

fn file_hash_from_row(row: &rusqlite::Row) -> rusqlite::Result<FileHashRecord> {
    Ok(FileHashRecord {
        sha256: row.get::<_, String>(0)?,
        sha512: row.get::<_, Option<String>>(1)?,
        blake3: row.get::<_, Option<String>>(2)?,
        hash_status: row.get::<_, String>(3)?,
        computed_at: row.get::<_, String>(4)?,
    })
}

fn file_record_from_row(row: &rusqlite::Row) -> rusqlite::Result<FileRecord> {
    Ok(FileRecord {
        file_id: row.get::<_, i64>(0)?,
        canonical_path: row.get::<_, String>(1)?,
        size_bytes: row.get::<_, Option<i64>>(2)?,
        created_at: row.get::<_, Option<String>>(3)?,
        modified_at: row.get::<_, Option<String>>(4)?,
        is_deleted: row.get::<_, i64>(5)? != 0,
        first_seen_at: row.get::<_, String>(6)?,
        last_seen_at: row.get::<_, String>(7)?,
    })
}

// ===========================================================================
// Db methods (files module)
// ===========================================================================

impl Db {
    /// Inserts or updates the file row for `canonical_path`.
    pub fn upsert_file(
        &self,
        canonical_path: &str,
        size_bytes: Option<u64>,
        created_at: Option<&str>,
        modified_at: Option<&str>,
    ) -> Result<FileUpsert> {
        let conn = self.lock()?;
        let size_bytes_sql = size_bytes.map(|v| v as i64);
        let existing: Option<i64> = conn
            .query_row(
                "SELECT file_id FROM files WHERE canonical_path = ?1",
                params![canonical_path],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(file_id) = existing {
            let now = now_rfc3339();
            conn.execute(
                "UPDATE files
                 SET size_bytes = COALESCE(?2, size_bytes),
                     created_at = COALESCE(?3, created_at),
                     modified_at = COALESCE(?4, modified_at),
                     is_deleted = 0,
                     last_seen_at = ?5
                 WHERE file_id = ?1",
                params![file_id, size_bytes_sql, created_at, modified_at, now],
            )?;
            Ok(FileUpsert {
                file_id,
                created: false,
            })
        } else {
            let now = now_rfc3339();
            conn.execute(
                "INSERT INTO files
                    (canonical_path, size_bytes, created_at, modified_at, is_deleted,
                     first_seen_at, last_seen_at)
                 VALUES (?1, ?2, ?3, ?4, 0, ?5, ?5)",
                params![canonical_path, size_bytes_sql, created_at, modified_at, now],
            )?;
            Ok(FileUpsert {
                file_id: conn.last_insert_rowid(),
                created: true,
            })
        }
    }

    /// Loads a file row by canonical path.
    pub fn get_file_by_path(&self, canonical_path: &str) -> Result<Option<FileRecord>> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT file_id, canonical_path, size_bytes, created_at, modified_at,
                        is_deleted, first_seen_at, last_seen_at
                 FROM files WHERE canonical_path = ?1",
                params![canonical_path],
                file_record_from_row,
            )
            .optional()?;
        Ok(row)
    }

    /// Appends a file observation.
    pub fn record_observation(
        &self,
        file_id: i64,
        event_type: &str,
        source: &str,
        actor_pid: Option<i64>,
    ) -> Result<i64> {
        let now = now_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO file_observations (file_id, seen_at, event_type, source, actor_pid)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![file_id, now, event_type, source, actor_pid],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Inserts hash rows (only called for fully analyzed files).
    pub fn insert_file_hashes(&self, file_id: i64, hashes: &NewFileHash) -> Result<i64> {
        let now = now_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO file_hashes
                (file_id, sha256, sha512, blake3, hash_status, computed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                file_id,
                hashes.sha256,
                hashes.sha512,
                hashes.blake3,
                hashes.hash_status,
                now
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Inserts an analysis row.
    pub fn insert_file_analysis(&self, analysis: &NewFileAnalysis<'_>) -> Result<i64> {
        let top_severity = max_severity(analysis.findings.iter());
        let finding_count = analysis.findings.len() as i64;
        let findings_json = serde_json::to_string(analysis.findings)
            .map_err(|e| DbError::Data(format!("findings json: {e}")))?;
        let details_json = serde_json::to_string(analysis.details)
            .map_err(|e| DbError::Data(format!("details json: {e}")))?;
        let max_rank = i64::from(top_severity.rank());
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO file_analysis
                (file_id, hash_id, analyzed_at, real_type, extension, mime_type,
                 support_level, signature_status, signer, entropy, findings_json,
                 status, duration_ms, max_severity, max_severity_rank,
                 finding_count, details_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                analysis.file_id,
                analysis.hash_id,
                analysis.analyzed_at,
                analysis.real_type,
                analysis.extension,
                analysis.mime_type,
                analysis.support_level,
                analysis.signature_status,
                analysis.signer,
                analysis.entropy,
                findings_json,
                analysis.status,
                analysis.duration_ms.map(|v| v as i64),
                top_severity.as_str(),
                max_rank,
                finding_count,
                details_json,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Marks a file as deleted (best effort, case-insensitive path match).
    pub fn mark_file_deleted(&self, canonical_path: &str) -> Result<bool> {
        let conn = self.lock()?;
        let count = conn.execute(
            "UPDATE files SET is_deleted = 1 WHERE lower(canonical_path) = lower(?1)",
            params![canonical_path],
        )?;
        Ok(count > 0)
    }

    /// Inserts an event that belongs to a file.
    pub fn insert_file_event(&self, file_id: i64, event: &NewEvent) -> Result<i64> {
        let details = serde_json::to_string(&event.details)
            .map_err(|e| DbError::Data(format!("event details: {e}")))?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO events
                (occurred_at, category, severity, severity_rank, source_module,
                 file_id, summary, details_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                event.occurred_at,
                event.category,
                event.severity.as_str(),
                i64::from(event.severity.rank()),
                event.source,
                file_id,
                event.summary,
                details,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    // ----- Analysis reads ---------------------------------------------------

    const ANALYSIS_SELECT: &str = "SELECT analysis_id, file_id, analyzed_at, real_type,
        extension, mime_type, support_level, status, max_severity, max_severity_rank,
        finding_count, hash_id, signature_status, signer, entropy, duration_ms,
        findings_json, details_json
    FROM file_analysis";

    /// Loads an analysis by id.
    pub fn get_file_analysis(&self, analysis_id: i64) -> Result<Option<FileAnalysisRecord>> {
        let mut conn = self.lock()?;
        let row = conn
            .query_row(
                &format!("{} WHERE analysis_id = ?1", Self::ANALYSIS_SELECT),
                params![analysis_id],
                map_analysis_row,
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some(row) => self.build_analysis_record(&mut conn, row).map(Some),
        }
    }

    /// Latest analysis for a canonical path.
    pub fn get_file_analysis_by_path(
        &self,
        canonical_path: &str,
    ) -> Result<Option<FileAnalysisRecord>> {
        let mut conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT analysis_id, file_id, analyzed_at, real_type, extension, mime_type,
                        support_level, status, max_severity, max_severity_rank,
                        finding_count, hash_id, signature_status, signer, entropy,
                        duration_ms, findings_json, details_json
                 FROM file_analysis
                 WHERE file_id = (SELECT file_id FROM files WHERE canonical_path = ?1)
                 ORDER BY analysis_id DESC LIMIT 1",
                params![canonical_path],
                map_analysis_row,
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some(row) => self.build_analysis_record(&mut conn, row).map(Some),
        }
    }

    /// Lists analyses with optional minimum severity and pagination.
    pub fn list_file_analyses(&self, filter: &FileAnalysisFilter) -> Result<FileAnalysisPage> {
        let filter = filter.normalized();
        let count_sql = "SELECT COUNT(*) FROM file_analysis WHERE 1 = 1";
        let count: i64 = {
            let conn = self.lock()?;
            if let Some(min_severity) = filter.min_severity {
                let rank = i64::from(min_severity.rank());
                conn.query_row(
                    "SELECT COUNT(*) FROM file_analysis WHERE 1 = 1 AND max_severity_rank >= ?1",
                    params![rank],
                    |r| r.get(0),
                )?
            } else {
                conn.query_row(count_sql, [], |r| r.get(0))?
            }
        };
        let limit = filter.limit as i64;
        let offset = filter.offset as i64;
        let mut sql = String::from(
            "SELECT fa.analysis_id, fa.file_id, f.canonical_path, f.size_bytes,
                    fa.real_type, fa.extension, fa.support_level, fa.status,
                    fa.max_severity, fa.max_severity_rank, fa.finding_count, fa.analyzed_at
             FROM file_analysis fa JOIN files f ON f.file_id = fa.file_id
             WHERE 1 = 1",
        );
        let mut list_params: Vec<i64> = Vec::new();
        if let Some(min_severity) = filter.min_severity {
            sql.push_str(" AND fa.max_severity_rank >= ?1");
            list_params.push(i64::from(min_severity.rank()));
            sql.push_str(" ORDER BY fa.analysis_id DESC LIMIT ?2 OFFSET ?3");
        } else {
            sql.push_str(" ORDER BY fa.analysis_id DESC LIMIT ?1 OFFSET ?2");
        }
        list_params.push(limit);
        list_params.push(offset);
        let conn = self.lock()?;
        let mut stmt = conn.prepare(&sql)?;
        let rows: Vec<FileAnalysisSummary> = stmt
            .query_map(params_from_iter(list_params), map_summary_row)?
            .collect::<rusqlite::Result<Vec<FileAnalysisSummary>>>()?;
        drop(stmt);
        let mut items = Vec::new();
        for row in rows {
            items.push(row);
        }
        Ok(FileAnalysisPage {
            total: count,
            limit: filter.limit,
            offset: filter.offset,
            items,
        })
    }

    /// Converts a raw analysis row into a full record, joining the file row
    /// (path, name, size) and the hash row (when the analysis has a hash_id).
    fn build_analysis_record(
        &self,
        conn: &mut Connection,
        row: AnalysisRow,
    ) -> Result<FileAnalysisRecord> {
        // File context (path, name, size).
        let file: Option<FileRecord> = conn
            .query_row(
                "SELECT file_id, canonical_path, size_bytes, created_at, modified_at,
                        is_deleted, first_seen_at, last_seen_at
                 FROM files WHERE file_id = ?1",
                params![row.file_id],
                file_record_from_row,
            )
            .optional()?;

        // Hash record (when linked).
        let hashes = match row.hash_id {
            Some(hash_id) => {
                let hash_row = conn.query_row(
                    "SELECT sha256, sha512, blake3, hash_status, computed_at
                     FROM file_hashes WHERE hash_id = ?1",
                    params![hash_id],
                    file_hash_from_row,
                )?;
                Some(hash_row)
            }
            None => None,
        };

        let findings: Vec<Finding> = serde_json::from_str(&row.findings_json)
            .map_err(|e| DbError::Data(format!("findings json: {e}")))?;
        let details: Value = serde_json::from_str(&row.details_json)
            .map_err(|e| DbError::Data(format!("details json: {e}")))?;
        let max_severity = Severity::from_rank(row.max_severity_rank).unwrap_or(Severity::Info);

        Ok(FileAnalysisRecord {
            analysis_id: row.analysis_id,
            file_id: row.file_id,
            canonical_path: file
                .as_ref()
                .map(|f| f.canonical_path.clone())
                .unwrap_or_default(),
            file_name: file
                .as_ref()
                .map(|f| {
                    std::path::Path::new(&f.canonical_path)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default()
                })
                .unwrap_or_default(),
            size_bytes: file.and_then(|f| f.size_bytes).map(|v| v as u64),
            analyzed_at: row.analyzed_at,
            real_type: row.real_type,
            extension: row.extension,
            mime_type: row.mime_type,
            support_level: row.support_level.map(|v| v as u8),
            status: row.status,
            max_severity,
            signature_status: row.signature_status,
            signer: row.signer,
            entropy: row.entropy,
            duration_ms: row.duration_ms.map(|v| v as u64),
            findings,
            details,
            hashes,
        })
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use ss_core::model::NewEvent;

    fn db() -> Db {
        Db::open_in_memory().unwrap()
    }

    fn sample_file(db: &Db) -> (i64, FileRecord) {
        let upsert = db
            .upsert_file(r"C:\Data\report.docx", Some(1234), None, None)
            .unwrap();
        assert!(upsert.created);
        let file = db
            .get_file_by_path(r"C:\Data\report.docx")
            .unwrap()
            .unwrap();
        (upsert.file_id, file)
    }

    fn sample_hash(db: &Db, file_id: i64) -> i64 {
        db.insert_file_hashes(
            file_id,
            &NewFileHash {
                sha256: "a".repeat(64),
                sha512: Some("b".repeat(128)),
                blake3: Some("c".repeat(32)),
                hash_status: "complete".to_string(),
            },
        )
        .unwrap()
    }

    fn sample_analysis(db: &Db, file_id: i64, hash_id: i64) -> i64 {
        let findings = vec![
            Finding::new(
                "doc.ooxml_macro",
                "document",
                Severity::High,
                "Makro etkin Office belgesi",
                "word/vbaProject.bin algilandÃ„Â±",
            )
            .with_evidence("word/vbaProject.bin"),
            Finding::new(
                "doc.clean",
                "document",
                Severity::Low,
                "Temiz Office belgesi",
                "ek kontroller yok",
            )
            .with_evidence("x"),
        ];
        let analysis = NewFileAnalysis {
            file_id,
            hash_id: Some(hash_id),
            analyzed_at: "2026-01-01T00:00:00.000Z",
            real_type: Some("zip".to_string()),
            extension: Some("docm".to_string()),
            mime_type: Some(
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                    .to_string(),
            ),
            support_level: Some(2),
            signature_status: None,
            signer: None,
            entropy: Some(1.5),
            findings: &findings,
            details: &json!({ "route": "ooxml", "ooxml": { "hasMacros": true } }),
            status: "analyzed",
            duration_ms: Some(12),
        };
        db.insert_file_analysis(&analysis).unwrap()
    }

    #[test]
    fn upsert_creates_and_reuses_file_rows() {
        let db = db();
        let (file_id, file) = sample_file(&db);
        assert!(!file.is_deleted);
        assert_eq!(file.size_bytes, Some(1234));
        let again = db
            .upsert_file(r"C:\Data\report.docx", Some(999), None, None)
            .unwrap();
        assert!(!again.created);
        assert_eq!(again.file_id, file_id);
        let updated = db
            .get_file_by_path(r"C:\Data\report.docx")
            .unwrap()
            .unwrap();
        assert_eq!(updated.size_bytes, Some(999));
        assert!(
            db.get_file_by_path(r"C:\Data\other.docx")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn observations_and_hashes_are_stored() {
        let db = db();
        let (file_id, _) = sample_file(&db);
        assert!(
            db.record_observation(file_id, "created", "file-monitor", None)
                .unwrap()
                > 0
        );
        let hash_id = sample_hash(&db, file_id);
        assert!(hash_id > 0);
        let analysis_id = sample_analysis(&db, file_id, hash_id);
        assert!(analysis_id > 0);
        let record = db
            .get_file_analysis_by_path(r"C:\Data\report.docx")
            .unwrap()
            .unwrap();
        assert!(record.hashes.is_some());
        assert_eq!(record.hashes.as_ref().unwrap().sha256, "a".repeat(64));
        assert_eq!(record.max_severity, Severity::High);
        assert_eq!(record.findings.len(), 2);
        assert_eq!(record.details["route"], "ooxml");
    }

    #[test]
    fn analysis_roundtrip_includes_findings_details_and_hashes() {
        let db = db();
        let (file_id, file) = sample_file(&db);
        let hash_id = sample_hash(&db, file_id);
        let analysis_id = sample_analysis(&db, file_id, hash_id);
        assert!(analysis_id > 0);

        let by_id = db.get_file_analysis(analysis_id).unwrap().unwrap();
        assert_eq!(by_id.file_id, file_id);
        assert_eq!(by_id.canonical_path, file.canonical_path);
        assert_eq!(by_id.file_name, "report.docx");
        assert_eq!(by_id.size_bytes, file.size_bytes.map(|v| v as u64));
        assert_eq!(by_id.real_type.as_deref(), Some("zip"));
        assert_eq!(by_id.extension.as_deref(), Some("docm"));
        assert_eq!(by_id.support_level, Some(2));
        assert_eq!(by_id.status, "analyzed");
        assert_eq!(by_id.max_severity, Severity::High);
        assert_eq!(by_id.findings.len(), 2);
        assert_eq!(by_id.findings[0].rule_id, "doc.ooxml_macro");
        assert_eq!(by_id.details["route"], "ooxml");
        assert!(by_id.stored_signature().is_none());
        assert_eq!(by_id.hashes.as_ref().unwrap().sha512, Some("b".repeat(128)));

        let by_path = db
            .get_file_analysis_by_path(r"C:\Data\report.docx")
            .unwrap()
            .unwrap();
        assert_eq!(by_path.analysis_id, by_id.analysis_id);

        let page = db
            .list_file_analyses(&FileAnalysisFilter::default())
            .unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].max_severity, Severity::High);
        assert_eq!(page.items[0].file_name, "report.docx");

        // Min severity filtering.
        let page = db
            .list_file_analyses(&FileAnalysisFilter {
                min_severity: Some(Severity::Medium),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.total, 1);
        let page = db
            .list_file_analyses(&FileAnalysisFilter {
                min_severity: Some(Severity::Critical),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.total, 0);
    }

    #[test]
    fn observation_event_links_file_id() {
        let db = db();
        let (file_id, _) = sample_file(&db);
        let event = NewEvent::now(
            "file",
            Severity::Info,
            "file-monitor",
            "Dosya oluÃ…Å¸turuldu",
            json!({}),
        );
        let event_id = db.insert_file_event(file_id, &event).unwrap();
        assert!(event_id > 0);
        let conn = db.lock_for_tests();
        let (linked, total): (i64, i64) = conn
            .query_row(
                "SELECT file_id, COUNT(*) FROM events GROUP BY file_id",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(linked, file_id);
        assert_eq!(total, 1);
    }

    #[test]
    fn missing_file_analysis_returns_none() {
        let db = db();
        assert!(db.get_file_analysis(4242).unwrap().is_none());
        assert!(
            db.get_file_analysis_by_path(r"C:\Data\nope.docx")
                .unwrap()
                .is_none()
        );
        assert!(
            db.list_file_analyses(&FileAnalysisFilter::default())
                .unwrap()
                .items
                .is_empty()
        );
    }

    #[test]
    fn mark_file_deleted_marks_case_insensitive_path() {
        let db = db();
        let (_file_id, file) = sample_file(&db);
        assert!(!file.is_deleted);
        assert!(
            db.mark_file_deleted(&file.canonical_path[..].to_lowercase())
                .unwrap()
        );
        let file = db.get_file_by_path(&file.canonical_path).unwrap().unwrap();
        assert!(file.is_deleted);
        assert_eq!(
            db.list_file_analyses(&FileAnalysisFilter::default())
                .unwrap()
                .total,
            0
        );
    }
}
