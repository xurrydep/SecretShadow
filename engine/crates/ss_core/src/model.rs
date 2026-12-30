//! Domain model shared by engine crates and mirrored on the .NET side.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Severity of a recorded security event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Numeric rank used for storage, sorting and `min_severity` filtering.
    pub const fn rank(self) -> u8 {
        match self {
            Severity::Info => 0,
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 3,
            Severity::Critical => 4,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn from_rank(rank: i64) -> Option<Self> {
        match rank {
            0 => Some(Severity::Info),
            1 => Some(Severity::Low),
            2 => Some(Severity::Medium),
            3 => Some(Severity::High),
            4 => Some(Severity::Critical),
            _ => None,
        }
    }
}

/// Event category constants. Categories are plain strings in the database so
/// new modules do not require a schema migration.
pub mod categories {
    /// Engine lifecycle and internal operational events.
    pub const ENGINE: &str = "engine";
    /// File monitoring and file analysis events.
    pub const FILE: &str = "file";
    /// User-mode process/session lifecycle events (Stage 5).
    pub const PROCESS: &str = "process";
}

/// A security event as stored and returned to clients.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventRecord {
    pub id: i64,
    /// RFC 3339 timestamp in UTC.
    pub occurred_at: String,
    pub category: String,
    pub severity: Severity,
    /// Originating module, e.g. `ss_service`.
    pub source: String,
    pub summary: String,
    /// Structured details (never contains raw file contents or secrets).
    pub details: Value,
}

/// Input for inserting a new event.
#[derive(Debug, Clone, PartialEq)]
pub struct NewEvent {
    pub occurred_at: String,
    pub category: String,
    pub severity: Severity,
    pub source: String,
    pub summary: String,
    pub details: Value,
}

impl NewEvent {
    /// Creates an event stamped with the current UTC time.
    pub fn now(
        category: impl Into<String>,
        severity: Severity,
        source: impl Into<String>,
        summary: impl Into<String>,
        details: Value,
    ) -> Self {
        Self {
            occurred_at: crate::model::now_rfc3339(),
            category: category.into(),
            severity,
            source: source.into(),
            summary: summary.into(),
            details,
        }
    }
}

/// Current UTC time as an RFC 3339 string with millisecond precision.
pub fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// Paginated event list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventPage {
    pub total: i64,
    pub limit: u32,
    pub offset: u32,
    pub items: Vec<EventRecord>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ranks_roundtrip() {
        for sev in [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ] {
            assert_eq!(Severity::from_rank(i64::from(sev.rank())), Some(sev));
        }
        assert_eq!(Severity::from_rank(5), None);
        assert_eq!(Severity::from_rank(-1), None);
    }

    #[test]
    fn event_record_serializes_camel_case_with_snake_severity() {
        let record = EventRecord {
            id: 7,
            occurred_at: "2026-01-01T00:00:00.000Z".to_string(),
            category: "engine".to_string(),
            severity: Severity::High,
            source: "ss_service".to_string(),
            summary: "test".to_string(),
            details: serde_json::json!({"k": 1}),
        };
        let value = serde_json::to_value(&record).unwrap();
        assert_eq!(value["occurredAt"], "2026-01-01T00:00:00.000Z");
        assert_eq!(value["severity"], "high");
        assert_eq!(value["details"]["k"], 1);
        assert!(value.get("occurred_at").is_none());
    }
}
