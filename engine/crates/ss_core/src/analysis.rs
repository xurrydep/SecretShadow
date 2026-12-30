//! Shared analysis result primitives: explainable findings.
//!
//! Every format analyser (PE, script, document, archive, ...) reports its
//! observations as [`Finding`] values. A finding is never a verdict: it has a
//! stable rule id, a severity, a short title, an explanation and (optionally)
//! the concrete evidence that triggered it. User-facing texts are English
//! because findings are shown in the desktop UI as-is.

use serde::{Deserialize, Serialize};

use crate::model::Severity;

/// A single explainable indicator produced by an analyser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    /// Stable rule identifier, e.g. `script.encoded_command`.
    pub rule_id: String,
    /// Short user-facing title (English).
    pub title: String,
    /// Longer user-facing explanation: what was observed and why it matters.
    pub explanation: String,
    pub severity: Severity,
    /// Producing analyser, e.g. `pe`, `script`, `document`, `archive`, `signature`.
    pub analyzer: String,
    /// Concrete evidence (bounded excerpt, path, API name, URL, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

impl Finding {
    /// Creates a finding without evidence.
    pub fn new(
        rule_id: impl Into<String>,
        analyzer: impl Into<String>,
        severity: Severity,
        title: impl Into<String>,
        explanation: impl Into<String>,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            title: title.into(),
            explanation: explanation.into(),
            severity,
            analyzer: analyzer.into(),
            evidence: None,
        }
    }

    /// Attaches concrete evidence (truncated to a safe display length).
    pub fn with_evidence(mut self, evidence: impl AsRef<str>) -> Self {
        const MAX_EVIDENCE_CHARS: usize = 300;
        let text = evidence.as_ref().trim();
        let bounded: String = text.chars().take(MAX_EVIDENCE_CHARS).collect();
        self.evidence = if bounded.is_empty() {
            None
        } else {
            Some(bounded)
        };
        self
    }
}

/// Highest severity among `findings` (`Info` when there are none).
pub fn max_severity<'a>(findings: impl IntoIterator<Item = &'a Finding>) -> Severity {
    findings
        .into_iter()
        .map(|f| f.severity)
        .max_by_key(|s| s.rank())
        .unwrap_or(Severity::Info)
}

/// Sorts findings by severity (highest first), then rule id and evidence, and
/// removes exact duplicates. The order is deterministic for tests and storage.
pub fn normalize_findings(findings: &mut Vec<Finding>) {
    findings.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.evidence.cmp(&b.evidence))
    });
    findings.dedup_by(|a, b| a.rule_id == b.rule_id && a.evidence == b.evidence);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finding_serializes_as_camel_case_and_bounds_evidence() {
        let f = Finding::new(
            "script.test",
            "script",
            Severity::Medium,
            "Title",
            "Description",
        )
        .with_evidence("x".repeat(1000));
        let v = serde_json::to_value(&f).unwrap();
        assert_eq!(v["ruleId"], "script.test");
        assert_eq!(v["severity"], "medium");
        assert_eq!(v["analyzer"], "script");
        assert_eq!(v["evidence"].as_str().unwrap().chars().count(), 300);
    }

    #[test]
    fn max_severity_and_normalization() {
        assert_eq!(max_severity(std::iter::empty()), Severity::Info);
        let mut findings = vec![
            Finding::new("b", "x", Severity::Low, "t", "e"),
            Finding::new("a", "x", Severity::High, "t", "e"),
            Finding::new("a", "x", Severity::High, "t", "e"),
            Finding::new("c", "x", Severity::Medium, "t", "e"),
        ];
        normalize_findings(&mut findings);
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].rule_id, "a");
        assert_eq!(findings[1].rule_id, "c");
        assert_eq!(findings[2].rule_id, "b");
        assert_eq!(max_severity(&findings), Severity::High);
    }
}
