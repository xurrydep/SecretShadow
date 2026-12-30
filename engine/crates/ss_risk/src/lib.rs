//! Stage 4 risk engine.
//!
//! Deterministic, explainable scoring over a stored [`FileAnalysisRecord`].
//! Every point comes from a named [`RiskFactor`] with a stable `ruleId` and
//! Turkish explanation. No verdicts, no auto-remediation, no opaque model.

use serde::{Deserialize, Serialize};
use ss_core::model::Severity;
use ss_db::files::FileAnalysisRecord;

/// Upper bound for points coming from individual findings.
pub const FINDING_POINTS_CAP: u16 = 55;
/// Upper bound for factors retained in an assessment.
pub const MAX_FACTORS: usize = 24;
/// Upper bound for correlation-derived bonus points.
pub const MAX_CORRELATION_BONUS: u8 = 35;
/// Entropy threshold (bits/byte) for the high-entropy context factor.
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.5;

/// One explainable contribution to the risk score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskFactor {
    pub rule_id: String,
    pub title: String,
    pub explanation: String,
    pub points: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

/// Bounded, explainable risk assessment for one analysis (or case).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskAssessment {
    /// 0..=100; higher means more explainable indicators, not a malware verdict.
    pub score: u8,
    pub level: Severity,
    pub factors: Vec<RiskFactor>,
    /// Turkish human-readable summary of the contributing factors.
    pub rationale: String,
}

/// Maps a 0..=100 score onto the shared severity vocabulary.
pub const fn level_for_score(score: u8) -> Severity {
    if score == 0 {
        Severity::Info
    } else if score < 25 {
        Severity::Low
    } else if score < 50 {
        Severity::Medium
    } else if score < 75 {
        Severity::High
    } else {
        Severity::Critical
    }
}

const fn finding_points(severity: Severity) -> u8 {
    match severity {
        Severity::Info => 0,
        Severity::Low => 4,
        Severity::Medium => 10,
        Severity::High => 22,
        Severity::Critical => 35,
    }
}

fn factor(
    rule_id: impl Into<String>,
    title: impl Into<String>,
    explanation: impl Into<String>,
    points: u8,
    evidence: Option<String>,
) -> RiskFactor {
    RiskFactor {
        rule_id: rule_id.into(),
        title: title.into(),
        explanation: explanation.into(),
        points,
        evidence,
    }
}

/// Scores one stored file analysis with bounded, explainable factors.
pub fn assess_analysis(record: &FileAnalysisRecord) -> RiskAssessment {
    let mut factors: Vec<RiskFactor> = Vec::new();
    let mut score: u16 = 0;

    // 1. Finding severities (capped so one file cannot explode the score).
    let mut finding_points_total: u16 = 0;
    for f in &record.findings {
        let pts = u16::from(finding_points(f.severity));
        if pts == 0 || finding_points_total >= FINDING_POINTS_CAP {
            continue;
        }
        let allowed = (FINDING_POINTS_CAP - finding_points_total).min(pts);
        finding_points_total += allowed;
        score += u32::from(allowed) as u16;
        factors.push(factor(
            format!("risk.finding.{}", f.rule_id),
            f.title.clone(),
            f.explanation.clone(),
            allowed as u8,
            f.evidence.clone(),
        ));
    }

    let has = |rule: &str| record.findings.iter().any(|f| f.rule_id == rule);
    let real_type = record.real_type.as_deref().unwrap_or("unknown");
    let ext = record.extension.as_deref().unwrap_or("");
    let name_lower = record.file_name.to_ascii_lowercase();
    let path_lower = record.canonical_path.to_ascii_lowercase();

    // 2. Extension vs. real format mismatch.
    if has("file.extension_mismatch") {
        add(
            &mut factors,
            &mut score,
            factor(
                "risk.extension_mismatch",
                "Dosya uzantısı gerçek biçimle uyuşmuyor",
                "Uzantı, sihirli baytlarla belirlenen gerçek dosya biçimini yansıtmıyor. Bu durum kasıtlı gizleme olabileceği gibi bozuk/yanlış adlandırılmış dosya da olabilir.",
                12,
                Some(format!("{real_type} / .{ext}")),
            ),
        );
    }

    // 3. Signature context (PE/MSI only).
    match record.signature_status.as_deref() {
        Some("invalid") | Some("untrusted") => {
            add(
                &mut factors,
                &mut score,
                factor(
                    "risk.invalid_signature",
                    "İmza geçersiz veya güven zinciri doğrulanamadı",
                    "Çevrimdışı Authenticode kontrolü imzanın bozuk olduğunu veya sertifika zincirinin yerel depoda güvenilmediğini bildirdi. İptal durumu kontrol edilmedi.",
                    30,
                    record.signer.clone(),
                ),
            );
        }
        Some("not_signed") | Some("unverified") if matches!(real_type, "pe" | "msi") => {
            add(
                &mut factors,
                &mut score,
                factor(
                    "risk.unsigned_executable",
                    "Çalıştırılabilir dosyada gömülü imza yok",
                    "PE/MSI dosyasında gömülü Authenticode imzası bulunamadı veya doğrulanamadı. Katalog imzası ayrıca değerlendirilmez; imzasızlık tek başına kötü niyet kanıtı değildir.",
                    18,
                    None,
                ),
            );
        }
        _ => {}
    }

    // 4. High entropy on content-bearing formats.
    if let Some(entropy) = record.entropy {
        if entropy >= HIGH_ENTROPY_THRESHOLD
            && (has("file.high_entropy")
                || matches!(real_type, "pe" | "script" | "ole" | "zip" | "doc" | "pdf"))
        {
            add(
                &mut factors,
                &mut score,
                factor(
                    "risk.high_entropy",
                    "Yüksek bilgi entropisi",
                    "Dosya bayt dağılımı sıkıştırılmış, şifrelenmiş veya kodlanmış içeriğe işaret eden bir entropi düzeyine sahip. Meşru yükleyiciler ve sıkıştırılmış belgeler de yüksek entropi üretebilir.",
                    10,
                    Some(format!("{entropy:.2} bit/bayt")),
                ),
            );
        }
    }

    // 5. Executable/script in a user-writable location.
    let is_executable = real_type == "pe"
        || real_type == "msi"
        || real_type == "script"
        || ss_magic::is_executable_extension(ext)
        || ss_magic::is_script_extension(ext);
    if is_executable
        && [
            "\\downloads\\",
            "\\desktop\\",
            "\\temp\\",
            "\\appdata\\",
            "\\public\\",
        ]
        .iter()
        .any(|needle| path_lower.contains(needle))
    {
        add(
            &mut factors,
            &mut score,
            factor(
                "risk.user_writable_executable",
                "Kullanıcı yazılabilir konumda çalıştırılabilir",
                "Çalıştırılabilir veya script dosya, İndirilenler/Masaüstü/Geçici/AppData gibi kullanıcı tarafından yazılabilen bir klasörde bulunuyor. Bu bağlam, kaynağın doğrulanmasını önemli kılar.",
                14,
                None,
            ),
        );
    }

    // 6. Double extension (benign document name + executable/script tail).
    let double_ext = has("archive.double_extension")
        || (name_lower.ends_with(".exe")
            || name_lower.ends_with(".scr")
            || name_lower.ends_with(".bat")
            || name_lower.ends_with(".cmd")
            || name_lower.ends_with(".ps1")
            || name_lower.ends_with(".vbs")
            || name_lower.ends_with(".js"))
            && {
                let stem = name_lower.rsplit_once('.').map(|(s, _)| s).unwrap_or("");
                [
                    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".png",
                    ".zip", ".txt", ".rtf",
                ]
                .iter()
                .any(|benign| stem.contains(benign))
            };
    if double_ext {
        add(
            &mut factors,
            &mut score,
            factor(
                "risk.double_extension",
                "Çift uzantılı dosya adı",
                "Dosya adı zararsız bir belge uzantısını takip eden çalıştırılabilir/script uzantısı taşıyor. Kullanıcıyı dosya türü konusunda yanıltmak için sık kullanılan bir yöntemdir.",
                15,
                Some(record.file_name.clone()),
            ),
        );
    }

    // 7. Archive path traversal.
    if has("archive.path_traversal") {
        add(
            &mut factors,
            &mut score,
            factor(
                "risk.archive_traversal",
                "Arşivde dizin dışına yazma yolu",
                "Arşiv girdilerinden en az biri '..' bileşeni içeriyor. Bu dosya açıldığında hedef klasör dışına yazma girişimi (Zip Slip) riski oluşturur.",
                20,
                None,
            ),
        );
    }

    // 8. Honest blind spot: oversized files were not deeply analyzed.
    if record.status == "too_large" {
        factors.push(factor(
            "risk.too_large_skipped",
            "Büyük dosya ayrıntılı incelenemedi",
            "Dosya boyut sınırını aştığı için karma ve biçim analizi atlandı; bu değerlendirme eksik olabilir. Dosya otomatik olarak açılmamalıdır.",
            0,
            None,
        ));
    }

    finish(score, factors, record.status == "too_large")
}

/// Adds a correlation-derived, capped bonus to an existing assessment.
pub fn assess_with_case_bonus(base: &RiskAssessment, case_bonus: u8) -> RiskAssessment {
    let bonus = case_bonus.min(MAX_CORRELATION_BONUS);
    if bonus == 0 {
        return base.clone();
    }
    let mut factors = base.factors.clone();
    add(
        &mut factors,
        &mut 0,
        factor(
            "risk.correlation_bonus",
            "Korelasyon kaynaklı ek risk",
            "Aynı dosya veya klasörde kısa süre içinde gözlenen ilişkili analizler/olaylar bu ek puanı oluşturdu. Zamansal ilişki, birlikte çalıştırma kanıtı değildir.",
            bonus,
            None,
        ),
    );
    let score = (u16::from(base.score) + u16::from(bonus)).min(100) as u8;
    finish(u16::from(score), factors, false)
}

fn add(factors: &mut Vec<RiskFactor>, score: &mut u16, f: RiskFactor) {
    *score = (*score + u64::from(f.points) as u16).min(100);
    factors.push(f);
}

fn finish(score: u16, mut factors: Vec<RiskFactor>, truncated_analysis: bool) -> RiskAssessment {
    let score = score.min(100) as u8;
    factors.sort_by(|a, b| {
        b.points
            .cmp(&a.points)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    let mut omitted = 0usize;
    if factors.len() > MAX_FACTORS {
        omitted = factors.len() - MAX_FACTORS;
        factors.truncate(MAX_FACTORS);
    }
    let level = level_for_score(score);
    let level_text = match level {
        Severity::Info => "bilgi",
        Severity::Low => "düşük",
        Severity::Medium => "orta",
        Severity::High => "yüksek",
        Severity::Critical => "kritik",
    };
    let mut rationale = if score == 0 {
        "Risk puanı 0/100 (bilgi): Önemli bir gösterge bulunmadı.".to_string()
    } else {
        let top = factors.first();
        let mut text = format!(
            "Risk puanı {score}/100 ({level_text}): {} etken katkıda bulundu.",
            factors.iter().filter(|f| f.points > 0).count()
        );
        if let Some(f) = top {
            text.push_str(&format!(" En yüksek katkı: {} (+{}).", f.title, f.points));
        }
        text
    };
    if truncated_analysis {
        rationale.push_str(
            " Dosya boyut sınırı nedeniyle ayrıntılı incelenemedi; sonuç eksik olabilir.",
        );
    }
    if omitted > 0 {
        rationale.push_str(&format!(" {omitted} ek etken listelenmedi."));
    }
    RiskAssessment {
        score,
        level,
        factors,
        rationale,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use ss_core::analysis::Finding;
    use ss_db::files::FileAnalysisRecord;

    fn record(
        real_type: &str,
        findings: Vec<Finding>,
        signature_status: Option<&str>,
        entropy: Option<f64>,
        status: &str,
    ) -> FileAnalysisRecord {
        FileAnalysisRecord {
            analysis_id: 1,
            file_id: 1,
            canonical_path: r"C:\Users\exsel\Downloads\fatura.pdf.exe".to_string(),
            file_name: "fatura.pdf.exe".to_string(),
            size_bytes: Some(4096),
            analyzed_at: "2026-12-30T10:00:00.000Z".to_string(),
            real_type: Some(real_type.to_string()),
            extension: Some("exe".to_string()),
            mime_type: Some("application/octet-stream".to_string()),
            support_level: Some(2),
            status: status.to_string(),
            max_severity: Severity::Info,
            signature_status: signature_status.map(str::to_string),
            signer: None,
            entropy,
            duration_ms: Some(3),
            findings,
            details: json!({}),
            hashes: None,
        }
    }

    fn finding(rule: &str, severity: Severity) -> Finding {
        Finding::new(rule, "analiz", severity, "Başlık", "Açıklama").with_evidence("kanıt")
    }

    #[test]
    fn clean_record_scores_zero_with_info_level() {
        let mut r = record("text", vec![], None, Some(3.1), "analyzed");
        r.canonical_path = r"C:\Users\exsel\Documents\notlar.txt".to_string();
        r.file_name = "notlar.txt".to_string();
        r.extension = Some("txt".to_string());
        let a = assess_analysis(&r);
        assert_eq!(a.score, 0);
        assert_eq!(a.level, Severity::Info);
        assert!(a.factors.is_empty());
    }

    #[test]
    fn findings_are_bounded_and_explained_with_stable_rules() {
        let findings: Vec<_> = (0..8)
            .map(|i| finding(&format!("test.rule_{i}"), Severity::High))
            .collect();
        let r = record("pe", findings, Some("not_signed"), Some(8.1), "analyzed");
        let a = assess_analysis(&r);
        assert!(a.score <= 100);
        assert_eq!(a.level, Severity::Critical);
        assert!(
            a.factors
                .iter()
                .any(|f| f.rule_id == "risk.finding.test.rule_0")
        );
        assert!(
            a.factors
                .iter()
                .any(|f| f.rule_id == "risk.unsigned_executable")
        );
        assert!(a.factors.iter().any(|f| f.rule_id == "risk.high_entropy"));
        assert!(
            a.factors
                .iter()
                .any(|f| f.rule_id == "risk.user_writable_executable")
        );
        assert!(
            a.factors
                .iter()
                .any(|f| f.rule_id == "risk.double_extension")
        );
        assert!(a.rationale.contains("Risk puanı"));
    }

    #[test]
    fn invalid_signature_and_traversal_add_context_points() {
        let r = record(
            "pe",
            vec![finding("archive.path_traversal", Severity::High)],
            Some("invalid"),
            None,
            "analyzed",
        );
        let mut a = assess_analysis(&r);
        a = assess_with_case_bonus(&a, 50); // capped at 35
        assert!(
            a.factors
                .iter()
                .any(|f| f.rule_id == "risk.invalid_signature" && f.points == 30)
        );
        assert!(
            a.factors
                .iter()
                .any(|f| f.rule_id == "risk.archive_traversal" && f.points == 20)
        );
        assert!(
            a.factors
                .iter()
                .any(|f| f.rule_id == "risk.correlation_bonus" && f.points == 35)
        );
        assert_eq!(a.score, 100);
    }

    #[test]
    fn oversized_file_records_blind_spot_without_points() {
        let r = record(
            "unknown",
            vec![finding("file.too_large", Severity::Low)],
            None,
            None,
            "too_large",
        );
        let a = assess_analysis(&r);
        assert!(
            a.factors
                .iter()
                .any(|f| f.rule_id == "risk.too_large_skipped" && f.points == 0)
        );
        assert!(a.rationale.contains("eksik"));
    }

    #[test]
    fn level_thresholds_are_monotonic() {
        assert_eq!(level_for_score(0), Severity::Info);
        assert_eq!(level_for_score(1), Severity::Low);
        assert_eq!(level_for_score(24), Severity::Low);
        assert_eq!(level_for_score(25), Severity::Medium);
        assert_eq!(level_for_score(50), Severity::High);
        assert_eq!(level_for_score(75), Severity::Critical);
        assert_eq!(level_for_score(100), Severity::Critical);
    }
}
