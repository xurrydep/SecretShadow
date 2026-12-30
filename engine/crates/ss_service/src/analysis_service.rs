//! Stage 3 analysis service.
//!
//! Runs the pure `ss_file_analyzer` pipeline for one path (bounded by a
//! concurrency semaphore), then persists the resulting
//! [`ss_file_analyzer::FileAnalysisReport`] into the database:
//! file row, observation, hashes (for fully analyzed files) and the
//! analysis row (real type, extension, mime, support level, signature,
//! entropy, findings and `details_json`). A `file` category event records
//! the analysis.

use std::path::Path;
use std::sync::Arc;

use serde_json::json;
use ss_core::model::{NewEvent, categories, now_rfc3339};
use ss_db::files::{FileAnalysisRecord, NewFileAnalysis, NewFileHash};
use ss_db::{Db, DbError};

use crate::risk_service::RiskService;
use ss_file_analyzer::{AnalysisLimits, AnalyzeError, FileAnalysisReport, analyze_path};
use tokio::sync::Semaphore;

/// Normalizes a path for database keys.
///
/// `std::fs::canonicalize` on Windows returns a verbatim path
/// (`\\?\C:\...`). The database stores the ordinary path form.
pub fn canonical_path(path: &Path) -> String {
    if let Ok(canon) = std::fs::canonicalize(path) {
        let s = canon.to_string_lossy().to_string();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{rest}");
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return rest.to_string();
        }
        s
    } else {
        path.to_string_lossy().to_string()
    }
}

/// Analysis service: bounded concurrency + persistence of reports.
pub struct AnalysisService {
    db: Arc<Db>,
    risk: Arc<RiskService>,
    limits: AnalysisLimits,
    semaphore: Arc<Semaphore>,
    event_tx: Option<tokio::sync::broadcast::Sender<String>>,
}

impl AnalysisService {
    pub fn new(db: Arc<Db>, limits: AnalysisLimits, concurrency: usize) -> Self {
        let concurrency = concurrency.max(1);
        let risk = Arc::new(RiskService::new(Arc::clone(&db)));
        Self {
            db,
            risk,
            limits,
            semaphore: Arc::new(Semaphore::new(concurrency)),
            event_tx: None,
        }
    }

    pub fn with_event_tx(mut self, tx: tokio::sync::broadcast::Sender<String>) -> Self {
        self.event_tx = Some(tx);
        self
    }

    pub fn limits(&self) -> &AnalysisLimits {
        &self.limits
    }

    pub fn risk(&self) -> &Arc<RiskService> {
        &self.risk
    }

    /// Analyses `path` (subject to the concurrency limit) and persists the
    /// result.
    pub async fn analyze_path(&self, path: &Path) -> Result<FileAnalysisReport, AnalyzeError> {
        let _permit = self.semaphore.acquire().await;
        let task_path = path.to_path_buf();
        let limits = self.limits.clone();
        let join = tokio::task::spawn_blocking(move || analyze_path(&task_path, &limits));
        let report = match join.await {
            Ok(Ok(report)) => report,
            Ok(Err(e)) => return Err(e),
            Err(e) => return Err(AnalyzeError::Io(e.into())),
        };
        match self.persist(path, &report) {
            Ok(Some(stored)) => {
                self.publish_analysis_event(&stored, &report);
                if let Err(e) = self.risk.assess_and_store(&stored) {
                    tracing::error!(error = %e, "risk assessment could not be stored");
                }
            }
            Ok(None) => {}
            Err(e) => tracing::error!(error = %e, "analysis result could not be persisted"),
        }
        Ok(report)
    }

    fn publish_analysis_event(&self, stored: &FileAnalysisRecord, report: &FileAnalysisReport) {
        let Some(tx) = &self.event_tx else {
            return;
        };
        let envelope = ss_ipc::protocol::EngineEventEnvelope {
            v: ss_ipc::protocol::PROTOCOL_VERSION,
            event: "file.analyzed".to_string(),
            topic: Some("file".to_string()),
            payload: serde_json::json!({
                "analysisId": stored.analysis_id,
                "fileId": stored.file_id,
                "fileName": report.file_name,
                "path": stored.canonical_path,
                "realType": report.real_type,
                "maxSeverity": format!("{:?}", report.max_severity()).to_lowercase(),
            }),
            emitted_at: now_rfc3339(),
        };
        if let Ok(line) = serde_json::to_string(&envelope) {
            let _ = tx.send(line);
        }
    }

    /// Persists a report for a path that already exists on disk; returns the
    /// stored analysis row when one was created.
    pub fn persist(
        &self,
        path: &Path,
        report: &FileAnalysisReport,
    ) -> Result<Option<FileAnalysisRecord>, DbError> {
        let canonical = canonical_path(path);
        let upsert = self
            .db
            .upsert_file(&canonical, Some(report.size_bytes), None, None)?;
        let file_id = upsert.file_id;
        self.db
            .record_observation(file_id, "analyzed", "file-analyzer", None)?;

        let mut stored = None;
        if report.status == "analyzed" {
            let mut hash_id = None;
            if let Some(hashes) = &report.hashes {
                let new_hash = NewFileHash {
                    sha256: hashes.sha256.clone(),
                    sha512: Some(hashes.sha512.clone()),
                    blake3: Some(hashes.blake3.clone()),
                    hash_status: hashes.hash_status.clone(),
                };
                hash_id = Some(self.db.insert_file_hashes(file_id, &new_hash)?);
            }

            let analyzed_at = now_rfc3339();
            let analysis = NewFileAnalysis {
                file_id,
                hash_id,
                analyzed_at: analyzed_at.as_str(),
                real_type: Some(report.real_type.clone()),
                extension: report.extension.clone(),
                mime_type: Some(report.mime_type.clone()),
                support_level: Some(report.support_level),
                signature_status: report
                    .signature
                    .as_ref()
                    .map(|s| s.status.as_str().to_string()),
                signer: report.signature.as_ref().and_then(|s| s.signer.clone()),
                entropy: report.entropy,
                findings: &report.findings,
                details: &report.details,
                status: "analyzed",
                duration_ms: Some(report.duration_ms),
            };
            let analysis_id = self.db.insert_file_analysis(&analysis)?;
            stored = self.db.get_file_analysis(analysis_id)?;
        }

        let summary = format!("Dosya analiz edildi: {}", report.file_name);
        let event = NewEvent::now(
            categories::FILE,
            report.max_severity(),
            "file-analyzer",
            summary,
            json!({
                "path": canonical,
                "status": report.status,
                "findingCount": report.findings.len(),
            }),
        );
        self.db.insert_file_event(file_id, &event)?;
        Ok(stored)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ss_db::Db;

    #[tokio::test]
    async fn analyze_path_persists_report_and_lookup_by_path_works() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("hello.txt");
        std::fs::write(&file, b"hello stage three").unwrap();
        let db = std::sync::Arc::new(Db::open(&dir.path().join("db.sqlite")).unwrap());
        let svc = AnalysisService::new(db.clone(), AnalysisLimits::default(), 1);
        let report = svc
            .analyze_path(&file)
            .await
            .expect("analysis must succeed");
        assert_eq!(report.status, "analyzed");
        assert_eq!(report.file_name, "hello.txt");
        let canonical = canonical_path(&file);
        let stored = db
            .get_file_analysis_by_path(&canonical)
            .unwrap()
            .expect("analysis must be persisted");
        assert_eq!(stored.file_name, "hello.txt");
        assert_eq!(stored.findings.len(), 0);
    }
}
