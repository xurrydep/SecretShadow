//! IPC message types and constants.
//!
//! The JSON shape is mirrored by `desktop/src/SecretShadow.Contracts`
//! (`IpcJson` camelCase serialization). Protocol version must be bumped on
//! breaking changes.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Current IPC protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Command names accepted by the engine (`Request::command`).
pub mod commands {
    /// Liveness check.
    pub const PING: &str = "ping";
    /// Engine, database and IPC status snapshot.
    pub const GET_STATUS: &str = "get_status";
    /// Paginated event history (newest first).
    pub const LIST_EVENTS: &str = "list_events";
    /// Analyses a file on demand (path in payload).
    pub const ANALYZE_PATH: &str = "analyze_path";
    /// Loads one stored file analysis (by analysis id or file path).
    pub const GET_FILE_ANALYSIS: &str = "get_file_analysis";
    /// Lists stored file analyses with pagination.
    pub const LIST_FILE_ANALYSES: &str = "list_file_analyses";
    /// Aggregate explainable risk counters.
    pub const GET_RISK_SUMMARY: &str = "get_risk_summary";
    /// Latest risk assessment for a file (by analysis id or canonical path).
    pub const GET_FILE_RISK: &str = "get_file_risk";
    /// Lists stored risk assessments with pagination.
    pub const LIST_RISK_ASSESSMENTS: &str = "list_risk_assessments";
    /// Lists correlated cases with pagination.
    pub const LIST_CORRELATION_CASES: &str = "list_correlation_cases";
    /// Aggregate process/session counters (Stage 5).
    pub const GET_PROCESS_SUMMARY: &str = "get_process_summary";
    /// Lists observed user-mode processes with pagination.
    pub const LIST_PROCESSES: &str = "list_processes";
    /// Lists process lifecycle events with pagination.
    pub const LIST_PROCESS_EVENTS: &str = "list_process_events";
    /// Moves a local file into the quarantine directory (user-confirmed action).
    pub const QUARANTINE_FILE: &str = "quarantine_file";
    /// Restores a quarantined file to its original path.
    pub const RESTORE_QUARANTINE: &str = "restore_quarantine";
    /// Lists quarantine items with pagination.
    pub const LIST_QUARANTINE: &str = "list_quarantine";
    /// Returns quarantine policy settings (Stage 8).
    pub const GET_QUARANTINE_POLICY: &str = "get_quarantine_policy";
}

/// Stable error codes returned in `Response::error.code`.
pub mod error_codes {
    pub const INVALID_REQUEST: &str = "invalid_request";
    pub const UNSUPPORTED_VERSION: &str = "unsupported_version";
    pub const MESSAGE_TOO_LARGE: &str = "message_too_large";
    pub const UNKNOWN_COMMAND: &str = "unknown_command";
    pub const ACCESS_DENIED: &str = "access_denied";
    pub const SERVER_BUSY: &str = "server_busy";
    pub const SERVER_SHUTTING_DOWN: &str = "server_shutting_down";
    pub const INTERNAL_ERROR: &str = "internal_error";
    /// A requested file analysis is not stored.
    pub const NOT_FOUND: &str = "not_found";
    /// The engine is shutting down or the operation was rejected.
    pub const BUSY: &str = "busy";
}

/// A request sent by a client.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    /// Protocol version; must equal [`PROTOCOL_VERSION`].
    pub v: u32,
    /// Client-generated correlation id, echoed in the response.
    #[serde(default)]
    pub id: Option<String>,
    /// Command name, see [`commands`].
    pub command: String,
    /// Command specific payload. Missing payload deserializes as `null`.
    #[serde(default)]
    pub payload: Value,
}

/// A response sent by the engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    pub v: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
}

/// Error details for a failed response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
}

impl Response {
    /// Successful response with a payload.
    pub fn ok(payload: Value) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            id: None,
            ok: true,
            payload: Some(payload),
            error: None,
        }
    }

    /// Failed response with a stable error code.
    pub fn error(code: &str, message: impl Into<String>) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            id: None,
            ok: false,
            payload: None,
            error: Some(ErrorBody {
                code: code.to_string(),
                message: message.into(),
            }),
        }
    }

    /// Attaches a correlation id.
    pub fn with_id(mut self, id: Option<String>) -> Self {
        self.id = id;
        self
    }
}

/// Server-pushed event envelope (Stage 8+ real-time stream).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineEventEnvelope {
    pub v: u32,
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    pub payload: Value,
    pub emitted_at: String,
}

/// Verified facts about the connected client, filled by the IPC server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientContext {
    /// Server-assigned connection id (monotonic, for logs only).
    pub connection_id: u64,
    /// Client process id reported by the kernel for this pipe instance.
    pub client_pid: Option<u32>,
    /// Whether the client process token is elevated. `false` when unknown.
    pub elevated: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_serializes_expected_wire_shape() {
        let ok = Response::ok(serde_json::json!({"pong": true})).with_id(Some("abc".to_string()));
        let v = serde_json::to_value(&ok).unwrap();
        assert_eq!(v["v"], 1);
        assert_eq!(v["id"], "abc");
        assert_eq!(v["ok"], true);
        assert_eq!(v["payload"]["pong"], true);
        assert!(v.get("error").is_none());

        let err = Response::error(error_codes::UNKNOWN_COMMAND, "nope");
        let v = serde_json::to_value(&err).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"]["code"], "unknown_command");
        assert!(v.get("payload").is_none());
        assert!(v.get("id").is_none());
    }

    #[test]
    fn request_accepts_missing_payload() {
        let req: Request = serde_json::from_str(r#"{"v":1,"command":"ping"}"#).unwrap();
        assert!(req.payload.is_null());
        assert!(req.id.is_none());
    }
}
