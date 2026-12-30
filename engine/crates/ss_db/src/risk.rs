//! Stage 4 storage repository: explainable risk assessments and correlated
//! cases. Only metadata, scores and bounded factor/finding summaries are
//! stored; no raw file contents.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, params, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use ss_core::model::Severity;

use crate::error::{DbError, Result};
use crate::store::{Db, parse_severity};

const RISK_SELECT: &str = "SELECT ra.risk_id, COALESCE(ra.analysis_id, 0), COALESCE(ra.file_id, 0),
        COALESCE(f.canonical_path, ''), ra.assessed_at, ra.score, ra.severity_band,
        ra.factors_json, ra.rationale, ra.case_bonus
     FROM risk_assessments ra
     LEFT JOIN files f ON f.file_id = ra.file_id";

const CASE_SELECT: &str = "SELECT COALESCE(case_key, ''), COALESCE(canonical_path, ''),
        COALESCE(file_name, ''), started_at, last_seen_at,
        event_count, analysis_count, risk_bonus, COALESCE(score, 0),
        rule_ids_json, findings_json
     FROM correlations
     WHERE case_key IS NOT NULL";

/// One explainable contribution to a risk score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskFactorRecord {
    pub rule_id: String,
    pub title: String,
    pub explanation: String,
    pub points: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

/// One explainable correlation indicator inside a case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrelationFindingRecord {
    pub rule_id: String,
    pub severity: Severity,
    pub title: String,
    pub explanation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

/// A stored risk assessment joined with its file context.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskAssessmentRecord {
    pub assessment_id: i64,
    pub analysis_id: i64,
    pub file_id: i64,
    pub canonical_path: String,
    pub file_name: String,
    pub assessed_at: String,
    pub score: u8,
    pub level: Severity,
    pub factors: Vec<RiskFactorRecord>,
    pub rationale: String,
    pub case_bonus: u8,
}

/// A stored correlation case.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrelationCaseRecord {
    pub case_id: String,
    pub canonical_path: String,
    pub file_name: String,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub event_count: usize,
    pub analysis_count: usize,
    pub risk_bonus: u8,
    pub total_risk_score: u8,
    pub rule_ids: Vec<String>,
    pub findings: Vec<CorrelationFindingRecord>,
}

/// Aggregate risk counters for the UI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskSummaryRecord {
    pub assessment_count: i64,
    pub avg_score: f64,
    pub max_score: u8,
    pub level_counts: BTreeMap<String, i64>,
    pub case_count: i64,
    pub high_risk_cases: i64,
}

/// Input for inserting a risk assessment.
#[derive(Debug, Clone)]
pub struct NewRiskAssessment<'a> {
    pub analysis_id: Option<i64>,
    pub correlation_id: Option<i64>,
    pub file_id: Option<i64>,
    pub assessed_at: &'a str,
    pub score: u8,
    pub level: Severity,
    pub factors: &'a [RiskFactorRecord],
    pub rationale: &'a str,
    pub case_bonus: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RiskAssessmentFilter {
    pub limit: u32,
    pub offset: u32,
    pub min_score: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskAssessmentPage {
    pub total: i64,
    pub limit: u32,
    pub offset: u32,
    pub items: Vec<RiskAssessmentRecord>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CorrelationCaseFilter {
    pub limit: u32,
    pub offset: u32,
    pub min_score: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrelationCasePage {
    pub total: i64,
    pub limit: u32,
    pub offset: u32,
    pub items: Vec<CorrelationCaseRecord>,
}

fn file_name_of(path: &str) -> String {
    std::path::Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default()
}

fn map_assessment(row: &rusqlite::Row) -> rusqlite::Result<RiskAssessmentRecord> {
    let canonical_path: String = row.get(3)?;
    let level: String = row.get(6)?;
    let factors_json: String = row.get(7)?;
    let level = parse_severity(&level).unwrap_or(Severity::Info);
    let factors: Vec<RiskFactorRecord> = serde_json::from_str(&factors_json).unwrap_or_default();
    Ok(RiskAssessmentRecord {
        assessment_id: row.get(0)?,
        analysis_id: row.get(1)?,
        file_id: row.get(2)?,
        file_name: file_name_of(&canonical_path),
        canonical_path,
        assessed_at: row.get(4)?,
        score: row.get(5)?,
        level,
        factors,
        rationale: row.get(8)?,
        case_bonus: row.get(9)?,
    })
}

fn map_case(row: &rusqlite::Row) -> rusqlite::Result<CorrelationCaseRecord> {
    let rules_json: String = row.get(9)?;
    let findings_json: String = row.get(10)?;
    Ok(CorrelationCaseRecord {
        case_id: row.get(0)?,
        canonical_path: row.get(1)?,
        file_name: row.get(2)?,
        first_seen_at: row.get(3)?,
        last_seen_at: row.get(4)?,
        event_count: row.get::<_, i64>(5)? as usize,
        analysis_count: row.get::<_, i64>(6)? as usize,
        risk_bonus: row.get(7)?,
        total_risk_score: row.get(8)?,
        rule_ids: serde_json::from_str(&rules_json).unwrap_or_default(),
        findings: serde_json::from_str(&findings_json).unwrap_or_default(),
    })
}

impl Db {
    /// Stores one risk assessment linked to a `file_analysis` row.
    pub fn insert_risk_assessment(&self, new: &NewRiskAssessment<'_>) -> Result<i64> {
        let factors = serde_json::to_string(new.factors)
            .map_err(|e| DbError::Data(format!("risk factors json: {e}")))?;
        let reasons: Vec<&str> = new.factors.iter().map(|f| f.title.as_str()).collect();
        let reasons_json = serde_json::to_string(&reasons)
            .map_err(|e| DbError::Data(format!("risk reasons json: {e}")))?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO risk_assessments
                (correlation_id, file_id, assessed_at, score, severity_band,
                 confidence, reasons_json, model_version, analysis_id,
                 factors_json, rationale, case_bonus)
             VALUES (?1, ?2, ?3, ?4, ?5, 1.0, ?6, 'stage4-rules-v1', ?7, ?8, ?9, ?10)",
            params![
                new.correlation_id,
                new.file_id,
                new.assessed_at,
                i64::from(new.score),
                new.level.as_str(),
                reasons_json,
                new.analysis_id,
                factors,
                new.rationale,
                i64::from(new.case_bonus),
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Latest assessment for one analysis id.
    pub fn get_latest_risk_for_analysis(
        &self,
        analysis_id: i64,
    ) -> Result<Option<RiskAssessmentRecord>> {
        let conn = self.lock()?;
        let sql =
            format!("{RISK_SELECT} WHERE ra.analysis_id = ?1 ORDER BY ra.risk_id DESC LIMIT 1");
        conn.query_row(&sql, params![analysis_id], map_assessment)
            .optional()
            .map_err(Into::into)
    }

    /// Latest assessment for a canonical path.
    pub fn get_latest_risk_for_path(
        &self,
        canonical_path: &str,
    ) -> Result<Option<RiskAssessmentRecord>> {
        let conn = self.lock()?;
        let sql =
            format!("{RISK_SELECT} WHERE f.canonical_path = ?1 ORDER BY ra.risk_id DESC LIMIT 1");
        conn.query_row(&sql, params![canonical_path], map_assessment)
            .optional()
            .map_err(Into::into)
    }

    /// Lists assessments (newest first) with an optional minimum score.
    pub fn list_risk_assessments(
        &self,
        filter: &RiskAssessmentFilter,
    ) -> Result<RiskAssessmentPage> {
        let limit = if filter.limit == 0 {
            50
        } else {
            filter.limit.min(200)
        } as i64;
        let offset = filter.offset.min(1_000_000) as i64;
        let conn = self.lock()?;
        let count = if let Some(min) = filter.min_score {
            conn.query_row(
                "SELECT COUNT(*) FROM risk_assessments WHERE score >= ?1",
                params![i64::from(min)],
                |r| r.get(0),
            )?
        } else {
            conn.query_row("SELECT COUNT(*) FROM risk_assessments", [], |r| r.get(0))?
        };
        let (sql, sql_params): (&str, Vec<i64>) = match filter.min_score {
            Some(min) => (
                " AND ra.score >= ?1 ORDER BY ra.risk_id DESC LIMIT ?2 OFFSET ?3",
                vec![i64::from(min), limit, offset],
            ),
            None => (
                " ORDER BY ra.risk_id DESC LIMIT ?1 OFFSET ?2",
                vec![limit, offset],
            ),
        };
        let mut stmt = conn.prepare(&format!("{RISK_SELECT} WHERE 1 = 1{sql}"))?;
        let items: Vec<RiskAssessmentRecord> = stmt
            .query_map(params_from_iter(sql_params), map_assessment)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(RiskAssessmentPage {
            total: count,
            limit: limit as u32,
            offset: offset as u32,
            items,
        })
    }

    /// Numeric correlation id for a deterministic `case_key`, if present.
    pub fn get_correlation_id_by_case_key(&self, case_key: &str) -> Result<Option<i64>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT correlation_id FROM correlations WHERE case_key = ?1",
            params![case_key],
            |r| r.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    /// Inserts or refreshes one correlation case by `case_id`.
    pub fn upsert_correlation_case(&self, case: &CorrelationCaseRecord) -> Result<()> {
        let rules = serde_json::to_string(&case.rule_ids)
            .map_err(|e| DbError::Data(format!("case rules json: {e}")))?;
        let findings = serde_json::to_string(&case.findings)
            .map_err(|e| DbError::Data(format!("case findings json: {e}")))?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO correlations
                (case_key, root_file_id, canonical_path, file_name,
                 started_at, last_seen_at, score, confidence, status,
                 event_count, analysis_count, risk_bonus, rule_ids_json, findings_json)
             VALUES (?1, (SELECT file_id FROM files WHERE canonical_path = ?2), ?2, ?3,
                     ?4, ?5, ?6, 1.0, 'open', ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(case_key) DO UPDATE SET
                 last_seen_at = excluded.last_seen_at,
                 score = excluded.score,
                 event_count = excluded.event_count,
                 analysis_count = excluded.analysis_count,
                 risk_bonus = excluded.risk_bonus,
                 rule_ids_json = excluded.rule_ids_json,
                 findings_json = excluded.findings_json",
            params![
                case.case_id,
                case.canonical_path,
                case.file_name,
                case.first_seen_at,
                case.last_seen_at,
                i64::from(case.total_risk_score),
                case.event_count as i64,
                case.analysis_count as i64,
                i64::from(case.risk_bonus),
                rules,
                findings,
            ],
        )?;
        Ok(())
    }

    /// Lists correlation cases (highest risk first) with optional minimum score.
    pub fn list_correlation_cases(
        &self,
        filter: &CorrelationCaseFilter,
    ) -> Result<CorrelationCasePage> {
        let limit = if filter.limit == 0 {
            50
        } else {
            filter.limit.min(200)
        } as i64;
        let offset = filter.offset.min(1_000_000) as i64;
        let conn = self.lock()?;
        let count = if let Some(min) = filter.min_score {
            conn.query_row(
                "SELECT COUNT(*) FROM correlations WHERE case_key IS NOT NULL AND score >= ?1",
                params![i64::from(min)],
                |r| r.get(0),
            )?
        } else {
            conn.query_row(
                "SELECT COUNT(*) FROM correlations WHERE case_key IS NOT NULL",
                [],
                |r| r.get(0),
            )?
        };
        let (sql, sql_params): (&str, Vec<i64>) = match filter.min_score {
            Some(min) => (
                " AND score >= ?1 ORDER BY score DESC, last_seen_at DESC LIMIT ?2 OFFSET ?3",
                vec![i64::from(min), limit, offset],
            ),
            None => (
                " ORDER BY score DESC, last_seen_at DESC LIMIT ?1 OFFSET ?2",
                vec![limit, offset],
            ),
        };
        let mut stmt = conn.prepare(&format!("{CASE_SELECT}{sql}"))?;
        let items: Vec<CorrelationCaseRecord> = stmt
            .query_map(params_from_iter(sql_params), map_case)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(CorrelationCasePage {
            total: count,
            limit: limit as u32,
            offset: offset as u32,
            items,
        })
    }

    /// Aggregate risk overview for the desktop UI.
    pub fn risk_summary(&self) -> Result<RiskSummaryRecord> {
        let conn = self.lock()?;
        let (count, avg, max): (i64, f64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(AVG(score), 0.0), COALESCE(MAX(score), 0)
             FROM risk_assessments",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let mut stmt = conn.prepare(
            "SELECT severity_band, COUNT(*) FROM risk_assessments GROUP BY severity_band",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        let mut level_counts = BTreeMap::new();
        for level in ["info", "low", "medium", "high", "critical"] {
            level_counts.insert(level.to_string(), 0);
        }
        for row in rows {
            let (level, n) = row?;
            *level_counts.entry(level).or_insert(0) += n;
        }
        let (case_count, high_risk_cases): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN score >= 50 THEN 1 ELSE 0 END), 0)
             FROM correlations WHERE case_key IS NOT NULL",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(RiskSummaryRecord {
            assessment_count: count,
            avg_score: avg,
            max_score: max as u8,
            level_counts,
            case_count,
            high_risk_cases,
        })
    }
}

/// Helper to build a JSON value out of typed records (used by tests and IPC).
pub fn assessment_to_value(record: &RiskAssessmentRecord) -> Result<Value> {
    serde_json::to_value(record).map_err(|e| DbError::Data(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::{NewFileAnalysis, NewFileHash};
    use ss_core::analysis::Finding;

    fn seed(db: &Db) -> (i64, i64) {
        let upsert = db
            .upsert_file(r"C:\Users\exsel\Downloads\paket.exe", Some(123), None, None)
            .unwrap();
        let hash_id = db
            .insert_file_hashes(
                upsert.file_id,
                &NewFileHash {
                    sha256: "a".repeat(64),
                    sha512: Some("b".repeat(128)),
                    blake3: Some("c".repeat(64)),
                    hash_status: "complete".to_string(),
                },
            )
            .unwrap();
        let findings = vec![Finding::new(
            "pe.suspicious_import",
            "pe",
            Severity::High,
            "Suspicious import",
            "Description",
        )];
        let details = Value::Null;
        let analysis_id = db
            .insert_file_analysis(&NewFileAnalysis {
                file_id: upsert.file_id,
                hash_id: Some(hash_id),
                analyzed_at: "2026-12-30T10:00:00.000Z",
                real_type: Some("pe".to_string()),
                extension: Some("exe".to_string()),
                mime_type: Some("application/octet-stream".to_string()),
                support_level: Some(2),
                signature_status: Some("not_signed".to_string()),
                signer: None,
                entropy: Some(7.9),
                findings: &findings,
                details: &details,
                status: "analyzed",
                duration_ms: Some(5),
            })
            .unwrap();
        (upsert.file_id, analysis_id)
    }

    #[test]
    fn assessment_roundtrip_and_filtering_work() {
        let db = Db::open_in_memory().unwrap();
        assert_eq!(crate::migrations::latest_version(), 4);
        let (file_id, analysis_id) = seed(&db);
        let factors = vec![RiskFactorRecord {
            rule_id: "risk.finding.pe.suspicious_import".to_string(),
            title: "Suspicious import".to_string(),
            explanation: "Description".to_string(),
            points: 22,
            evidence: None,
        }];
        let id = db
            .insert_risk_assessment(&NewRiskAssessment {
                analysis_id: Some(analysis_id),
                correlation_id: None,
                file_id: Some(file_id),
                assessed_at: "2026-12-30T10:00:01.000Z",
                score: 58,
                level: Severity::High,
                factors: &factors,
                rationale: "Risk score 58/100 (high).",
                case_bonus: 0,
            })
            .unwrap();
        assert!(id > 0);

        let by_analysis = db
            .get_latest_risk_for_analysis(analysis_id)
            .unwrap()
            .unwrap();
        assert_eq!(by_analysis.score, 58);
        assert_eq!(by_analysis.level, Severity::High);
        assert_eq!(by_analysis.file_name, "paket.exe");
        assert_eq!(by_analysis.factors.len(), 1);

        let by_path = db
            .get_latest_risk_for_path(r"C:\Users\exsel\Downloads\paket.exe")
            .unwrap()
            .unwrap();
        assert_eq!(by_path.assessment_id, id);

        let page = db
            .list_risk_assessments(&RiskAssessmentFilter {
                min_score: Some(60),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.total, 0);
        let page = db
            .list_risk_assessments(&RiskAssessmentFilter {
                min_score: Some(50),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.total, 1);
        let summary = db.risk_summary().unwrap();
        assert_eq!(summary.assessment_count, 1);
        assert_eq!(summary.max_score, 58);
        assert_eq!(summary.level_counts["high"], 1);
    }

    #[test]
    fn correlation_case_upsert_and_list_work() {
        let db = Db::open_in_memory().unwrap();
        let case = CorrelationCaseRecord {
            case_id: "case-0000000000000001".to_string(),
            canonical_path: r"C:\Users\exsel\Downloads\paket.exe".to_string(),
            file_name: "paket.exe".to_string(),
            first_seen_at: "2026-12-30T10:00:00.000Z".to_string(),
            last_seen_at: "2026-12-30T10:01:00.000Z".to_string(),
            event_count: 3,
            analysis_count: 2,
            risk_bonus: 8,
            total_risk_score: 66,
            rule_ids: vec!["corr.rapid_changes".to_string()],
            findings: vec![CorrelationFindingRecord {
                rule_id: "corr.rapid_changes".to_string(),
                severity: Severity::Medium,
                title: "Rapid change".to_string(),
                explanation: "Description".to_string(),
                evidence: Some("3 events".to_string()),
            }],
        };
        db.upsert_correlation_case(&case).unwrap();
        db.upsert_correlation_case(&case).unwrap();
        let page = db
            .list_correlation_cases(&CorrelationCaseFilter {
                min_score: Some(50),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.items[0], case);
        assert_eq!(db.risk_summary().unwrap().high_risk_cases, 1);
    }
}
