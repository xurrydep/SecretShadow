//! Stage 4 correlation engine.
//!
//! Pure, bounded and deterministic: groups file analyses and `file` category
//! events by canonical path and time window, then emits explainable
//! [`CorrelationFinding`]s with stable rule ids and Turkish texts. No I/O, no
//! database, no network; a finding is an indicator, never a verdict.

use std::collections::BTreeMap;
use std::path::Path;

use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use ss_core::analysis::Finding;
use ss_core::model::Severity;

/// Maximum analyses considered in one correlation run.
pub const MAX_ANALYSES: usize = 2000;
/// Maximum events considered in one correlation run.
pub const MAX_EVENTS: usize = 5000;
/// Maximum processes considered in one correlation run.
pub const MAX_PROCESSES: usize = 2000;
/// Maximum cases returned by one correlation run.
pub const MAX_CASES: usize = 100;
/// Default correlation window in seconds.
pub const DEFAULT_WINDOW_SECS: i64 = 300;
/// Upper bound for the case-level risk bonus.
pub const MAX_CASE_BONUS: u8 = 35;

/// A file event fed into correlation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrelationEvent {
    pub occurred_at: String,
    pub category: String,
    pub severity: Severity,
    pub source: String,
    pub summary: String,
    #[serde(default)]
    pub details: Value,
}

/// A stored file analysis fed into correlation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrelationAnalysis {
    pub analysis_id: i64,
    pub canonical_path: String,
    pub file_name: String,
    pub analyzed_at: String,
    pub real_type: Option<String>,
    pub extension: Option<String>,
    pub max_severity: Severity,
    pub risk_score: u8,
    pub findings: Vec<Finding>,
}

/// A process observed by the Stage 5 user-mode monitor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrelationProcess {
    pub pid: u32,
    pub session_id: Option<i64>,
    pub image_path: Option<String>,
    pub start_time: String,
    pub elevated: bool,
}

/// One explainable correlation indicator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrelationFinding {
    pub rule_id: String,
    pub severity: Severity,
    pub title: String,
    pub explanation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

/// Static specification for one correlation rule.
#[derive(Debug, Clone, Copy)]
struct RuleSpec {
    rule_id: &'static str,
    severity: Severity,
    title: &'static str,
    explanation: &'static str,
}

/// A correlated case for one canonical path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrelationCase {
    /// Stable identifier derived from path and first observation time.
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
    pub findings: Vec<CorrelationFinding>,
}

/// Bounds for one correlation run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorrelationOptions {
    pub window_secs: i64,
    pub max_cases: usize,
}

impl Default for CorrelationOptions {
    fn default() -> Self {
        Self {
            window_secs: DEFAULT_WINDOW_SECS,
            max_cases: MAX_CASES,
        }
    }
}

// Stable rule specifications (Turkish, explanatory, never a verdict).
const R_RAPID_CHANGES: RuleSpec = RuleSpec {
    rule_id: "corr.rapid_changes",
    severity: Severity::Medium,
    title: "Kısa sürede tekrarlanan dosya değişiklikleri",
    explanation: "Aynı dosya için kısa bir zaman penceresinde birden çok oluşturma/değiştirme olayı gözlendi. Bu davranış zararsız otomasyon olabileceği gibi hızlı dosya yazma zinciri de olabilir; kaynak doğrulanmalıdır.",
};
const R_REPEATED_HIGH: RuleSpec = RuleSpec {
    rule_id: "corr.repeated_high_findings",
    severity: Severity::High,
    title: "Aynı dosyada yinelenen yüksek önemli bulgular",
    explanation: "Aynı dosya birden fazla kez analiz edildi ve en az iki analizde yüksek veya kritik bulgu üretildi. Dosya içeriği değişmiş olabilir; her analiz ayrıca incelenmelidir.",
};
const R_DOUBLE_EXT_EXEC: RuleSpec = RuleSpec {
    rule_id: "corr.double_ext_execution",
    severity: Severity::Medium,
    title: "Çift uzantılı veya uzantı uyuşmazlıklı çalıştırılabilir",
    explanation: "Dosyanın görünen adı zararsız bir belgeyi andırırken gerçek biçimi veya analiz bulguları çalıştırılabilir içeriğe işaret ediyor. Kullanıcıyı yanıltmak için kullanılabilecek bir tekniktir.",
};
const R_ARCHIVE_TO_EXEC: RuleSpec = RuleSpec {
    rule_id: "corr.archive_to_executable",
    severity: Severity::High,
    title: "Arşiv sonrası aynı klasörde çalıştırılabilir dosya",
    explanation: "Bir arşiv analizini kısa süre sonra aynı klasörde çalıştırılabilir veya script dosya analizi izledi. Arşivden çıkarılan bir dosyanın çalıştırılması olasılığı açısından incelenmelidir; otomatik çalıştırma kanıtı değildir.",
};
const R_ENCODED_CHAIN: RuleSpec = RuleSpec {
    rule_id: "corr.encoded_script_chain",
    severity: Severity::High,
    title: "Kodlanmış komut içeren senaryo ile zincirleme dosya",
    explanation: "Kodlanmış komut veya benzeri senaryo göstergesi taşıyan bir dosyayla aynı klasörde kısa süre içinde başka bir senaryo/çalıştırılabilir dosya görüldü. İlişki zamansaldır; birlikte çalıştırıldıkları kanıtlanmaz.",
};
const R_SUSPICIOUS_BUNDLE: RuleSpec = RuleSpec {
    rule_id: "corr.suspicious_bundle",
    severity: Severity::Medium,
    title: "Aynı klasörde çoklu riskli dosya yoğunluğu",
    explanation: "Aynı klasörde kısa süre içinde birden çok dosya orta ve üzeri risk puanı aldı. Toplu indirme/ayıştırma gibi meşru nedenler de olabilir; bağlamla değerlendirilmelidir.",
};
const R_PROCESS_EXECUTED_FILE: RuleSpec = RuleSpec {
    rule_id: "corr.process_executed_analyzed_file",
    severity: Severity::Medium,
    title: "Analiz edilen dosya bir süreç görüntüsü olarak gözlendi",
    explanation: "Kullanıcı modu süreç anlık görüntüsünde, daha önce analiz edilmiş bir dosyanın yolu çalışan süreç görüntüsü olarak görüldü. Bu zamansal/yol eşleşmesidir; dosyanın o süreç tarafından başlatıldığını kanıtlamaz.",
};
const R_PROCESS_USER_WRITABLE_IMAGE: RuleSpec = RuleSpec {
    rule_id: "corr.process_user_writable_image",
    severity: Severity::High,
    title: "Kullanıcı yazılabilir konumdan çalışan süreç görüntüsü",
    explanation: "Çalışan bir sürecin görüntü yolu İndirilenler/Masaüstü/Geçici/AppData/Public gibi kullanıcı yazılabilir bir klasörde ve aynı dosya orta ve üzeri risk puanı almış. Kaynağın doğrulanması önerilir.",
};

/// Correlates bounded analyses, file events and processes into explainable cases.
pub fn correlate(
    analyses: &[CorrelationAnalysis],
    events: &[CorrelationEvent],
    processes: &[CorrelationProcess],
    options: &CorrelationOptions,
) -> Vec<CorrelationCase> {
    let window = options.window_secs.max(1);
    let mut buckets: BTreeMap<String, Bucket> = BTreeMap::new();

    for event in events.iter().take(MAX_EVENTS) {
        if event.category != "file" {
            continue;
        }
        let Some(path) = event.details.get("path").and_then(Value::as_str) else {
            continue;
        };
        let bucket = buckets
            .entry(normalize_path(path))
            .or_insert_with(|| Bucket::new(path.to_string(), file_name_of(path)));
        bucket.timestamps.push(event.occurred_at.clone());
        bucket.event_count += 1;
    }

    for analysis in analyses.iter().take(MAX_ANALYSES) {
        let bucket = buckets
            .entry(normalize_path(&analysis.canonical_path))
            .or_insert_with(|| {
                Bucket::new(analysis.canonical_path.clone(), analysis.file_name.clone())
            });
        bucket.timestamps.push(analysis.analyzed_at.clone());
        bucket.analyses.push(analysis.clone());
    }

    // Per-path rules.
    for bucket in buckets.values_mut() {
        let span = time_span_secs(&bucket.timestamps);
        if bucket.event_count >= 3 && span.is_some_and(|s| s <= window) {
            bucket.add(
                R_RAPID_CHANGES,
                8,
                Some(format!(
                    "{} olay / {} sn",
                    bucket.event_count,
                    span.unwrap_or(0)
                )),
            );
        }
        let high_analyses = bucket
            .analyses
            .iter()
            .filter(|a| a.max_severity.rank() >= Severity::High.rank())
            .count();
        if high_analyses >= 2 {
            bucket.add(
                R_REPEATED_HIGH,
                12,
                Some(format!("{high_analyses} yüksek/kritik analiz")),
            );
        }
        let has_disguise = bucket.analyses.iter().any(|a| {
            a.findings.iter().any(|f| {
                f.rule_id == "file.extension_mismatch" || f.rule_id == "archive.double_extension"
            })
        });
        let is_exec = bucket.analyses.iter().any(|a| {
            a.real_type.as_deref() == Some("pe")
                || a.extension.as_deref().is_some_and(is_executable_or_script)
        });
        if has_disguise && is_exec {
            bucket.add(R_DOUBLE_EXT_EXEC, 10, None);
        }
    }

    // Process-file correlation (user-mode process snapshots vs. file analyses).
    let mut analyses_by_path: BTreeMap<String, &CorrelationAnalysis> = BTreeMap::new();
    for a in analyses.iter().take(MAX_ANALYSES) {
        analyses_by_path.insert(normalize_path(&a.canonical_path), a);
    }
    for proc in processes.iter().take(MAX_PROCESSES) {
        let Some(path) = proc.image_path.as_deref() else {
            continue;
        };
        let key = normalize_path(path);
        let Some(analysis) = analyses_by_path.get(&key) else {
            continue;
        };
        let close = times_close(
            parse_ts(&proc.start_time),
            parse_ts(&analysis.analyzed_at),
            window,
        );
        if !close {
            continue;
        }
        if let Some(bucket) = buckets.get_mut(&key) {
            bucket.add(
                R_PROCESS_EXECUTED_FILE,
                10,
                Some(format!("PID {} / oturum {:?}", proc.pid, proc.session_id)),
            );
            if is_user_writable(path) && analysis.risk_score >= 25 {
                bucket.add(
                    R_PROCESS_USER_WRITABLE_IMAGE,
                    15,
                    Some(format!("PID {}", proc.pid)),
                );
            }
        }
    }

    // Directory-level rules (archive -> executable, encoded script chain, bundle).
    let mut by_dir: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (key, bucket) in &buckets {
        if let Some(dir) = Path::new(&bucket.canonical_path).parent() {
            by_dir
                .entry(normalize_path(&dir.to_string_lossy()))
                .or_default()
                .push(key.clone());
        }
    }

    // Collect directory-level rule additions first so `buckets` is not borrowed
    // immutably and mutably at the same time.
    let mut pending: Vec<(String, RuleSpec, u8, Option<String>)> = Vec::new();

    for keys in by_dir.values() {
        let mut dir_analyses: Vec<(&String, &CorrelationAnalysis)> = Vec::new();
        for key in keys {
            if let Some(bucket) = buckets.get(key) {
                for a in &bucket.analyses {
                    dir_analyses.push((key, a));
                }
            }
        }
        dir_analyses.sort_by(|a, b| {
            a.1.analyzed_at
                .cmp(&b.1.analyzed_at)
                .then_with(|| a.1.analysis_id.cmp(&b.1.analysis_id))
        });

        // Archive -> executable/script within window; attach the finding to
        // the executable that appeared after the archive.
        for (idx, (later_key, later)) in dir_analyses.iter().enumerate() {
            if !is_executable_analysis(later) {
                continue;
            }
            let later_ts = parse_ts(&later.analyzed_at);
            let archive_before = dir_analyses[..idx].iter().rev().find(|(_, earlier)| {
                is_archive_analysis(earlier)
                    && times_close(earlier_ts(&earlier.analyzed_at), later_ts, window)
            });
            if let Some((_, earlier)) = archive_before {
                pending.push((
                    (*later_key).clone(),
                    R_ARCHIVE_TO_EXEC,
                    20,
                    Some(file_name_of(&earlier.canonical_path)),
                ));
            }
        }

        // Encoded script -> another script/PE in the same directory.
        let encoded: Vec<(&String, &CorrelationAnalysis)> = dir_analyses
            .iter()
            .copied()
            .filter(|(_, a)| {
                a.findings
                    .iter()
                    .any(|f| f.rule_id == "script.encoded_command")
            })
            .collect();
        for (enc_key, enc) in &encoded {
            let enc_ts = parse_ts(&enc.analyzed_at);
            let chained = dir_analyses.iter().find(|(key, other)| {
                *key != *enc_key
                    && is_executable_analysis(other)
                    && times_close(enc_ts, earlier_ts(&other.analyzed_at), window)
            });
            if let Some((target_key, _)) = chained {
                pending.push((
                    (*target_key).clone(),
                    R_ENCODED_CHAIN,
                    18,
                    Some(file_name_of(&enc.canonical_path)),
                ));
            }
        }

        // Several distinct risky files in one directory within the window.
        let risky: Vec<(&String, &CorrelationAnalysis)> = dir_analyses
            .iter()
            .copied()
            .filter(|(_, a)| a.risk_score >= 25)
            .collect();
        let mut distinct: Vec<&String> = Vec::new();
        for (key, a) in &risky {
            if !distinct.contains(key)
                && risky.iter().any(|(_, other)| {
                    times_close(
                        earlier_ts(&a.analyzed_at),
                        earlier_ts(&other.analyzed_at),
                        window,
                    )
                })
            {
                distinct.push(key);
            }
        }
        if distinct.len() >= 3 {
            let count = distinct.len();
            for key in distinct {
                pending.push((
                    key.clone(),
                    R_SUSPICIOUS_BUNDLE,
                    10,
                    Some(format!("{count} dosya")),
                ));
            }
        }
    }

    for (key, spec, points, evidence) in pending {
        if let Some(bucket) = buckets.get_mut(&key) {
            bucket.add(spec, points, evidence);
        }
    }

    let mut cases: Vec<CorrelationCase> = buckets
        .into_values()
        .filter(|b| !b.findings.is_empty() || b.analyses.len() >= 2)
        .map(|b| b.into_case())
        .collect();
    cases.sort_by(|a, b| {
        b.total_risk_score
            .cmp(&a.total_risk_score)
            .then_with(|| a.canonical_path.cmp(&b.canonical_path))
    });
    cases.truncate(options.max_cases.min(MAX_CASES));
    cases
}

struct Bucket {
    canonical_path: String,
    file_name: String,
    timestamps: Vec<String>,
    event_count: usize,
    analyses: Vec<CorrelationAnalysis>,
    findings: Vec<CorrelationFinding>,
    bonus: u8,
}

impl Bucket {
    fn new(canonical_path: String, file_name: String) -> Self {
        Self {
            canonical_path,
            file_name,
            timestamps: Vec::new(),
            event_count: 0,
            analyses: Vec::new(),
            findings: Vec::new(),
            bonus: 0,
        }
    }

    fn add(&mut self, spec: RuleSpec, points: u8, evidence: Option<String>) {
        if self.findings.iter().any(|f| f.rule_id == spec.rule_id) {
            return;
        }
        self.findings.push(CorrelationFinding {
            rule_id: spec.rule_id.to_string(),
            severity: spec.severity,
            title: spec.title.to_string(),
            explanation: spec.explanation.to_string(),
            evidence,
        });
        self.bonus = self.bonus.saturating_add(points).min(MAX_CASE_BONUS);
    }

    fn into_case(self) -> CorrelationCase {
        let mut findings = self.findings;
        findings.sort_by(|a, b| {
            b.severity
                .rank()
                .cmp(&a.severity.rank())
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
        let rule_ids: Vec<String> = findings.iter().map(|f| f.rule_id.to_string()).collect();
        let mut timestamps = self.timestamps;
        timestamps.sort();
        let first_seen_at = timestamps.first().cloned().unwrap_or_default();
        let last_seen_at = timestamps.last().cloned().unwrap_or_default();
        let max_analysis_risk = self
            .analyses
            .iter()
            .map(|a| a.risk_score)
            .max()
            .unwrap_or(0);
        let total_risk_score = max_analysis_risk.saturating_add(self.bonus).min(100);
        let key = format!("{}|{}", normalize_path(&self.canonical_path), first_seen_at);
        let case_id = format!("case-{:016x}", fnv1a64(key.as_bytes()));
        CorrelationCase {
            case_id,
            canonical_path: self.canonical_path,
            file_name: self.file_name,
            first_seen_at,
            last_seen_at,
            event_count: self.event_count,
            analysis_count: self.analyses.len(),
            risk_bonus: self.bonus,
            total_risk_score,
            rule_ids,
            findings,
        }
    }
}

fn normalize_path(path: &str) -> String {
    path.to_ascii_lowercase()
}

fn file_name_of(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.to_string())
}

fn parse_ts(value: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|dt| dt.timestamp())
}

fn earlier_ts(value: &str) -> Option<i64> {
    parse_ts(value)
}

fn times_close(a: Option<i64>, b: Option<i64>, window: i64) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => (a - b).abs() <= window,
        _ => false,
    }
}

fn time_span_secs(timestamps: &[String]) -> Option<i64> {
    let parsed: Vec<i64> = timestamps.iter().filter_map(|t| parse_ts(t)).collect();
    match (parsed.iter().min(), parsed.iter().max()) {
        (Some(min), Some(max)) => Some(max - min),
        _ => None,
    }
}

fn is_executable_or_script(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "exe"
            | "dll"
            | "scr"
            | "com"
            | "cpl"
            | "msi"
            | "ps1"
            | "psm1"
            | "bat"
            | "cmd"
            | "vbs"
            | "vbe"
            | "js"
            | "jse"
            | "hta"
            | "lnk"
            | "url"
    )
}

fn is_executable_analysis(analysis: &CorrelationAnalysis) -> bool {
    analysis.real_type.as_deref() == Some("pe")
        || analysis
            .extension
            .as_deref()
            .is_some_and(is_executable_or_script)
        || analysis.real_type.as_deref() == Some("lnk")
}

fn is_archive_analysis(analysis: &CorrelationAnalysis) -> bool {
    matches!(
        analysis.real_type.as_deref(),
        Some("zip" | "tar" | "gzip" | "7z" | "rar" | "cab" | "iso")
    ) || analysis
        .findings
        .iter()
        .any(|f| f.rule_id.starts_with("archive."))
}

fn is_user_writable(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        "\\downloads\\",
        "\\desktop\\",
        "\\temp\\",
        "\\appdata\\",
        "\\public\\",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn analysis(
        id: i64,
        path: &str,
        at: &str,
        real_type: &str,
        risk: u8,
        findings: Vec<Finding>,
    ) -> CorrelationAnalysis {
        let sev = findings
            .iter()
            .map(|f| f.severity)
            .max_by_key(|s| s.rank())
            .unwrap_or(Severity::Info);
        CorrelationAnalysis {
            analysis_id: id,
            canonical_path: path.to_string(),
            file_name: file_name_of(path),
            analyzed_at: at.to_string(),
            real_type: Some(real_type.to_string()),
            extension: Path::new(path)
                .extension()
                .map(|e| e.to_string_lossy().to_string()),
            max_severity: sev,
            risk_score: risk,
            findings,
        }
    }

    fn event(at: &str, path: &str) -> CorrelationEvent {
        CorrelationEvent {
            occurred_at: at.to_string(),
            category: "file".to_string(),
            severity: Severity::Info,
            source: "file-analyzer".to_string(),
            summary: "Dosya analiz edildi".to_string(),
            details: json!({"path": path}),
        }
    }

    fn finding(rule_id: &str, severity: Severity) -> Finding {
        Finding::new(rule_id, "test", severity, "Başlık", "Açıklama")
    }

    #[test]
    fn rapid_changes_rule_requires_three_events_in_window() {
        let path = r"C:\Users\exsel\Downloads\a.txt";
        let events = vec![
            event("2026-12-30T10:00:00.000Z", path),
            event("2026-12-30T10:00:10.000Z", path),
            event("2026-12-30T10:00:20.000Z", path),
        ];
        let cases = correlate(&[], &events, &[], &CorrelationOptions::default());
        assert_eq!(cases.len(), 1);
        assert!(cases[0].rule_ids.iter().any(|r| r == "corr.rapid_changes"));
        assert_eq!(cases[0].event_count, 3);
        assert!(cases[0].case_id.starts_with("case-"));
    }

    #[test]
    fn repeated_high_findings_increase_case_risk() {
        let path = r"C:\Users\exsel\Downloads\doc.docm";
        let a = analysis(
            1,
            path,
            "2026-12-30T10:00:00.000Z",
            "ole",
            55,
            vec![finding("document.vba_macro", Severity::High)],
        );
        let b = analysis(
            2,
            path,
            "2026-12-30T10:01:00.000Z",
            "ole",
            60,
            vec![finding("document.vba_macro", Severity::High)],
        );
        let cases = correlate(&[a, b], &[], &[], &CorrelationOptions::default());
        assert_eq!(cases.len(), 1);
        assert!(
            cases[0]
                .rule_ids
                .iter()
                .any(|r| r == "corr.repeated_high_findings")
        );
        assert_eq!(cases[0].risk_bonus, 12);
        assert_eq!(cases[0].total_risk_score, 72);
    }

    #[test]
    fn archive_then_executable_in_same_directory_is_correlated() {
        let dir = r"C:\Users\exsel\Downloads\paket";
        let zip = analysis(
            1,
            &format!("{dir}\\arsiv.zip"),
            "2026-12-30T10:00:00.000Z",
            "zip",
            30,
            vec![finding("archive.path_traversal", Severity::High)],
        );
        let exe = analysis(
            2,
            &format!("{dir}\\ kurulum.exe"),
            "2026-12-30T10:01:00.000Z",
            "pe",
            25,
            vec![],
        );
        let cases = correlate(&[zip, exe], &[], &[], &CorrelationOptions::default());
        let exe_case = cases
            .iter()
            .find(|c| c.file_name.contains("kurulum.exe"))
            .expect("executable case must exist");
        assert!(
            exe_case
                .rule_ids
                .iter()
                .any(|r| r == "corr.archive_to_executable")
        );
        assert_eq!(exe_case.total_risk_score, 45);
    }

    #[test]
    fn directory_bundle_and_encoded_chain_produce_explainable_rules() {
        let dir = r"C:\Users\exsel\AppData\Local\Temp\islem";
        let enc = analysis(
            1,
            &format!("{dir}\\a.ps1"),
            "2026-12-30T10:00:00.000Z",
            "script",
            40,
            vec![finding("script.encoded_command", Severity::High)],
        );
        let b = analysis(
            2,
            &format!("{dir}\\b.ps1"),
            "2026-12-30T10:00:30.000Z",
            "script",
            30,
            vec![],
        );
        let c = analysis(
            3,
            &format!("{dir}\\c.exe"),
            "2026-12-30T10:01:00.000Z",
            "pe",
            35,
            vec![],
        );
        let cases = correlate(&[enc, b, c], &[], &[], &CorrelationOptions::default());
        assert_eq!(cases.len(), 3);
        assert!(
            cases
                .iter()
                .any(|c| c.rule_ids.iter().any(|r| r == "corr.encoded_script_chain"))
        );
        assert!(
            cases
                .iter()
                .any(|c| c.rule_ids.iter().any(|r| r == "corr.suspicious_bundle"))
        );
    }

    #[test]
    fn results_are_deterministic_and_bounded() {
        let path = r"C:\Users\exsel\Downloads\x.txt";
        let analyses: Vec<_> = (0..10)
            .map(|i| analysis(i, path, "2026-12-30T10:00:00.000Z", "text", 10, vec![]))
            .collect();
        let a = correlate(&analyses, &[], &[], &CorrelationOptions::default());
        let b = correlate(&analyses, &[], &[], &CorrelationOptions::default());
        assert_eq!(a, b);
        let limited = correlate(
            &analyses,
            &[],
            &[],
            &CorrelationOptions {
                max_cases: 1,
                ..Default::default()
            },
        );
        assert_eq!(limited.len(), 1);
    }

    #[test]
    fn process_image_matching_an_analyzed_file_adds_explainable_rules() {
        let path = r"C:\Users\exsel\Downloads\kurulum.exe";
        let a = analysis(
            1,
            path,
            "2026-12-30T10:00:00.000Z",
            "pe",
            40,
            vec![finding("file.extension_mismatch", Severity::Medium)],
        );
        let proc = CorrelationProcess {
            pid: 8123,
            session_id: Some(1),
            image_path: Some(path.to_string()),
            start_time: "2026-12-30T10:00:20.000Z".to_string(),
            elevated: false,
        };
        let cases = correlate(&[a], &[], &[proc], &CorrelationOptions::default());
        assert_eq!(cases.len(), 1);
        assert!(
            cases[0]
                .rule_ids
                .iter()
                .any(|r| r == "corr.process_executed_analyzed_file")
        );
        assert!(
            cases[0]
                .rule_ids
                .iter()
                .any(|r| r == "corr.process_user_writable_image")
        );
        assert_eq!(cases[0].risk_bonus, 35);
        assert_eq!(cases[0].total_risk_score, 75);
    }
}
