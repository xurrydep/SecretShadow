//! Stage 4 risk & correlation service.
//!
//! Runs bounded correlation over the newest stored analyses/events, then scores
//! analyses with explainable rules and persists both to the baseline SQLite
//! `correlations` / `risk_assessments` tables. Fully local; no verdicts, no
//! remediation.

use std::sync::Arc;

use ss_core::model::{EventPage, Severity};
use ss_correlation::{
    CorrelationAnalysis, CorrelationCase, CorrelationEvent, CorrelationOptions, CorrelationProcess,
    correlate,
};
use ss_db::files::{FileAnalysisFilter, FileAnalysisRecord};
use ss_db::processes::{ProcessFilter, ProcessRecord};
use ss_db::risk::{
    CorrelationCaseFilter, CorrelationCasePage, CorrelationCaseRecord, CorrelationFindingRecord,
    NewRiskAssessment, RiskAssessmentFilter, RiskAssessmentPage, RiskAssessmentRecord,
    RiskFactorRecord, RiskSummaryRecord,
};
use ss_db::{Db, EventFilter};
use ss_risk::{RiskAssessment, assess_analysis, assess_with_case_bonus};

/// Number of analyses and events considered per correlation run (bounded).
const CORRELATION_ANALYSES: u32 = 200;
const CORRELATION_EVENTS: u32 = 500;

/// Risk and correlation orchestration backed by the single engine database.
pub struct RiskService {
    db: Arc<Db>,
}

impl RiskService {
    pub fn new(db: Arc<Db>) -> Self {
        Self { db }
    }

    /// Recomputes bounded correlation cases and stores them.
    pub fn refresh_correlation(&self) -> ss_db::Result<Vec<CorrelationCaseRecord>> {
        let analyses = self.collect_analyses()?;
        let events = self.collect_events()?;
        let processes = self.collect_processes()?;
        let cases = correlate(
            &analyses,
            &events,
            &processes,
            &CorrelationOptions::default(),
        );
        let records: Vec<CorrelationCaseRecord> = cases.iter().map(to_case_record).collect();
        for case in &records {
            self.db.upsert_correlation_case(case)?;
        }
        Ok(records)
    }

    /// Scores a freshly persisted analysis (including any case-level bonus)
    /// and stores one assessment.
    pub fn assess_and_store(
        &self,
        record: &FileAnalysisRecord,
    ) -> ss_db::Result<Option<RiskAssessmentRecord>> {
        let cases = self.refresh_correlation()?;
        let matching = cases.iter().find(|c| {
            c.canonical_path
                .eq_ignore_ascii_case(&record.canonical_path)
        });
        let bonus = matching.map(|c| c.risk_bonus).unwrap_or(0);
        let correlation_id = match matching {
            Some(c) => self.db.get_correlation_id_by_case_key(&c.case_id)?,
            None => None,
        };
        let base = assess_analysis(record);
        let assessment = assess_with_case_bonus(&base, bonus);
        let factors: Vec<RiskFactorRecord> = assessment
            .factors
            .iter()
            .map(|f| RiskFactorRecord {
                rule_id: f.rule_id.clone(),
                title: f.title.clone(),
                explanation: f.explanation.clone(),
                points: f.points,
                evidence: f.evidence.clone(),
            })
            .collect();
        let assessed_at = ss_core::model::now_rfc3339();
        self.db.insert_risk_assessment(&NewRiskAssessment {
            analysis_id: Some(record.analysis_id),
            correlation_id,
            file_id: Some(record.file_id),
            assessed_at: &assessed_at,
            score: assessment.score,
            level: assessment.level,
            factors: &factors,
            rationale: &assessment.rationale,
            case_bonus: bonus.min(ss_risk::MAX_CORRELATION_BONUS),
        })?;
        self.db.get_latest_risk_for_analysis(record.analysis_id)
    }

    pub fn summary(&self) -> ss_db::Result<RiskSummaryRecord> {
        self.db.risk_summary()
    }

    pub fn get_file_risk(
        &self,
        analysis_id: Option<i64>,
        path: Option<&str>,
    ) -> ss_db::Result<Option<RiskAssessmentRecord>> {
        match (analysis_id, path) {
            (Some(id), _) => self.db.get_latest_risk_for_analysis(id),
            (None, Some(p)) => self.db.get_latest_risk_for_path(p),
            (None, None) => Ok(None),
        }
    }

    pub fn list_assessments(
        &self,
        filter: &RiskAssessmentFilter,
    ) -> ss_db::Result<RiskAssessmentPage> {
        self.db.list_risk_assessments(filter)
    }

    pub fn list_cases(&self, filter: &CorrelationCaseFilter) -> ss_db::Result<CorrelationCasePage> {
        self.db.list_correlation_cases(filter)
    }

    fn collect_analyses(&self) -> ss_db::Result<Vec<CorrelationAnalysis>> {
        let page = self.db.list_file_analyses(&FileAnalysisFilter {
            limit: CORRELATION_ANALYSES,
            ..Default::default()
        })?;
        let mut out = Vec::with_capacity(page.items.len());
        for summary in page.items {
            let Some(rec) = self.db.get_file_analysis(summary.analysis_id)? else {
                continue;
            };
            let base: RiskAssessment = assess_analysis(&rec);
            out.push(CorrelationAnalysis {
                analysis_id: rec.analysis_id,
                canonical_path: rec.canonical_path,
                file_name: rec.file_name,
                analyzed_at: rec.analyzed_at,
                real_type: rec.real_type,
                extension: rec.extension,
                max_severity: rec.max_severity,
                risk_score: base.score,
                findings: rec.findings,
            });
        }
        Ok(out)
    }

    fn collect_processes(&self) -> ss_db::Result<Vec<CorrelationProcess>> {
        let page = self.db.list_processes(&ProcessFilter {
            limit: ss_correlation::MAX_PROCESSES as u32,
            active_only: true,
            ..Default::default()
        })?;
        Ok(page
            .items
            .into_iter()
            .map(|p: ProcessRecord| CorrelationProcess {
                pid: p.pid,
                session_id: p.session_id,
                image_path: p.image_path,
                start_time: p.start_time,
                elevated: p.integrity.as_deref() == Some("high"),
            })
            .collect())
    }

    fn collect_events(&self) -> ss_db::Result<Vec<CorrelationEvent>> {
        let EventPage { items, .. } = self.db.list_events(&EventFilter {
            limit: CORRELATION_EVENTS,
            category: Some("file".to_string()),
            ..Default::default()
        })?;
        Ok(items
            .into_iter()
            .map(|e| CorrelationEvent {
                occurred_at: e.occurred_at,
                category: e.category,
                severity: e.severity,
                source: e.source,
                summary: e.summary,
                details: e.details,
            })
            .collect())
    }
}

fn to_case_record(case: &CorrelationCase) -> CorrelationCaseRecord {
    CorrelationCaseRecord {
        case_id: case.case_id.clone(),
        canonical_path: case.canonical_path.clone(),
        file_name: case.file_name.clone(),
        first_seen_at: case.first_seen_at.clone(),
        last_seen_at: case.last_seen_at.clone(),
        event_count: case.event_count,
        analysis_count: case.analysis_count,
        risk_bonus: case.risk_bonus,
        total_risk_score: case.total_risk_score,
        rule_ids: case.rule_ids.clone(),
        findings: case
            .findings
            .iter()
            .map(|f| CorrelationFindingRecord {
                rule_id: f.rule_id.clone(),
                severity: f.severity,
                title: f.title.clone(),
                explanation: f.explanation.clone(),
                evidence: f.evidence.clone(),
            })
            .collect(),
    }
}

/// Helper used by tests to assert monotonic severity bands.
pub fn severity_of_score(score: u8) -> Severity {
    ss_risk::level_for_score(score)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ss_core::analysis::Finding;
    use ss_core::model::now_rfc3339;
    use ss_db::files::{NewFileAnalysis, NewFileHash};

    #[test]
    fn analysis_is_scored_and_correlated_end_to_end() {
        let db = Arc::new(Db::open_in_memory().unwrap());
        let svc = RiskService::new(db.clone());
        let path = r"C:\Users\exsel\Downloads\fatura.pdf.exe";
        let upsert = db.upsert_file(path, Some(512), None, None).unwrap();
        let hash_id = db
            .insert_file_hashes(
                upsert.file_id,
                &NewFileHash {
                    sha256: "a".repeat(64),
                    sha512: None,
                    blake3: None,
                    hash_status: "complete".to_string(),
                },
            )
            .unwrap();
        let findings = vec![
            Finding::new(
                "file.extension_mismatch",
                "magic",
                Severity::Medium,
                "Extension",
                "Description",
            ),
            Finding::new(
                "file.high_entropy",
                "hash",
                Severity::Low,
                "Entropi",
                "Description",
            ),
        ];
        let details = serde_json::json!({});
        let at = now_rfc3339();
        let analysis_id = db
            .insert_file_analysis(&NewFileAnalysis {
                file_id: upsert.file_id,
                hash_id: Some(hash_id),
                analyzed_at: &at,
                real_type: Some("pe".to_string()),
                extension: Some("exe".to_string()),
                mime_type: Some("application/octet-stream".to_string()),
                support_level: Some(2),
                signature_status: Some("not_signed".to_string()),
                signer: None,
                entropy: Some(8.0),
                findings: &findings,
                details: &details,
                status: "analyzed",
                duration_ms: Some(4),
            })
            .unwrap();
        let rec = db.get_file_analysis(analysis_id).unwrap().unwrap();
        let event = ss_core::model::NewEvent::now(
            ss_core::model::categories::FILE,
            Severity::Info,
            "file-analyzer",
            "Dosya analiz edildi",
            serde_json::json!({"path": path}),
        );
        db.insert_file_event(upsert.file_id, &event).unwrap();

        let assessment = svc.assess_and_store(&rec).unwrap().unwrap();
        assert!(assessment.score > 0);
        assert!(
            assessment
                .factors
                .iter()
                .any(|f| f.rule_id == "risk.double_extension")
        );
        assert_eq!(svc.summary().unwrap().assessment_count, 1);
        assert_eq!(
            svc.list_cases(&CorrelationCaseFilter::default())
                .unwrap()
                .total,
            1
        );
        let by_path = svc.get_file_risk(None, Some(path)).unwrap().unwrap();
        assert_eq!(by_path.assessment_id, assessment.assessment_id);
    }
}
