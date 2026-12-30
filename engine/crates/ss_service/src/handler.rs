//! IPC command handler: lifecycle, events, file analysis and Stage 4 risk/correlation.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use ss_core::model::{EventPage, Severity, now_rfc3339};
use ss_core::version::{ENGINE_VERSION, PROTOCOL_VERSION};
use ss_db::files::FileAnalysisFilter;
use ss_db::{Db, EventFilter, MAX_EVENT_PAGE_LIMIT};
use ss_ipc::{
    ClientContext, CommandHandler, ConnectionStats, Request, Response, commands, error_codes,
};
use tracing::{debug, error};

/// Commands that require an elevated client token.
///
/// Stage 2 exposes only read-only, user-accessible commands; the list is kept
/// so that future privileged commands (e.g. quarantine restore) are checked
/// by the same single choke point.
const ADMIN_COMMANDS: &[&str] = &[];

/// Maximum accepted length for the `category` filter (matches DB conventions).
const MAX_CATEGORY_LEN: usize = 64;

/// Engine command handler.
pub struct EngineHandler {
    db: Arc<Db>,
    stats: Arc<ConnectionStats>,
    analysis: Arc<crate::analysis_service::AnalysisService>,
    risk: Arc<crate::risk_service::RiskService>,
    started_at: DateTime<Utc>,
    pipe_name: String,
    mode: &'static str,
    engine_version: &'static str,
    event_tx: Option<tokio::sync::broadcast::Sender<String>>,
}

impl EngineHandler {
    pub fn new(
        db: Arc<Db>,
        stats: Arc<ConnectionStats>,
        analysis: Arc<crate::analysis_service::AnalysisService>,
        risk: Arc<crate::risk_service::RiskService>,
        pipe_name: String,
        mode: &'static str,
        engine_version: &'static str,
    ) -> Self {
        Self {
            db,
            stats,
            analysis,
            risk,
            started_at: Utc::now(),
            pipe_name,
            mode,
            engine_version,
            event_tx: None,
        }
    }

    pub fn with_event_tx(mut self, tx: tokio::sync::broadcast::Sender<String>) -> Self {
        self.event_tx = Some(tx);
        self
    }

    fn ping(ctx: ClientContext) -> Response {
        Response::ok(json!({
            "pong": true,
            "engineVersion": ENGINE_VERSION,
            "protocolVersion": PROTOCOL_VERSION,
            "serverTime": now_rfc3339(),
            "clientPid": ctx.client_pid,
            "connectionId": ctx.connection_id,
        }))
    }

    async fn get_status(
        db: Arc<Db>,
        stats: Arc<ConnectionStats>,
        started_at: DateTime<Utc>,
        pipe_name: String,
        mode: &'static str,
        engine_version: &'static str,
        ctx: ClientContext,
    ) -> Response {
        let health = match tokio::task::spawn_blocking(move || {
            let health = db.health()?;
            let size_bytes = db.file_size_bytes();
            Ok::<_, ss_db::DbError>((health, size_bytes))
        })
        .await
        {
            Ok(Ok((health, size_bytes))) => (health, size_bytes),
            Ok(Err(e)) => {
                error!(error = %e, "get_status: database health query failed");
                return Response::error(error_codes::INTERNAL_ERROR, "database query failed");
            }
            Err(e) => {
                error!(error = %e, "get_status: database task failed");
                return Response::error(error_codes::INTERNAL_ERROR, "engine internal error");
            }
        };

        let payload = StatusPayload {
            state: "running",
            engine_version,
            protocol_version: PROTOCOL_VERSION,
            started_at: started_at.to_rfc3339_opts(SecondsFormat::Millis, true),
            uptime_secs: Utc::now()
                .signed_duration_since(started_at)
                .num_seconds()
                .max(0),
            mode,
            database: DatabaseStatus {
                schema_version: health.0.schema_version,
                latest_schema_version: health.0.latest_schema_version,
                event_count: health.0.event_count,
                size_bytes: health.1,
            },
            ipc: IpcStatus {
                pipe_name,
                active_connections: stats.active(),
                total_connections: stats.total(),
            },
            client: ClientStatus {
                pid: ctx.client_pid,
                elevated: ctx.elevated,
            },
        };

        match serde_json::to_value(payload) {
            Ok(v) => Response::ok(v),
            Err(e) => {
                error!(error = %e, "get_status: serialization failed");
                Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
            }
        }
    }

    async fn list_events(db: Arc<Db>, payload: Value) -> Response {
        let parsed: ListEventsPayload = match parse_page_payload(payload) {
            Ok(p) => p,
            Err(e) => {
                return Response::error(
                    error_codes::INVALID_REQUEST,
                    format!("invalid list_events payload: {e}"),
                );
            }
        };

        if let Some(category) = &parsed.category
            && category.len() > MAX_CATEGORY_LEN
        {
            return Response::error(
                error_codes::INVALID_REQUEST,
                format!("category filter exceeds {MAX_CATEGORY_LEN} characters"),
            );
        }

        let filter = EventFilter {
            limit: parsed
                .limit
                .unwrap_or(ss_db::store::DEFAULT_EVENT_PAGE_LIMIT),
            offset: parsed.offset.unwrap_or(0),
            category: parsed.category,
            min_severity: parsed.min_severity,
        };

        let query = tokio::task::spawn_blocking(move || db.list_events(&filter)).await;
        let page: EventPage = match query {
            Ok(Ok(page)) => page,
            Ok(Err(e)) => {
                error!(error = %e, "list_events: database query failed");
                return Response::error(error_codes::INTERNAL_ERROR, "database query failed");
            }
            Err(e) => {
                error!(error = %e, "list_events: database task failed");
                return Response::error(error_codes::INTERNAL_ERROR, "engine internal error");
            }
        };

        match serde_json::to_value(page) {
            Ok(v) => Response::ok(v),
            Err(e) => {
                error!(error = %e, "list_events: serialization failed");
                Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
            }
        }
    }

    async fn analyze_path(
        analysis: Arc<crate::analysis_service::AnalysisService>,
        payload: Value,
    ) -> Response {
        let parsed: AnalyzePathPayload = match serde_json::from_value(payload) {
            Ok(p) => p,
            Err(e) => {
                return Response::error(
                    error_codes::INVALID_REQUEST,
                    format!("invalid analyze_path payload: {e}"),
                );
            }
        };
        if !is_local_absolute_path(&parsed.path) {
            return Response::error(
                error_codes::INVALID_REQUEST,
                "path must be an absolute local path",
            );
        }
        let path = std::path::PathBuf::from(&parsed.path);
        match analysis.analyze_path(&path).await {
            Ok(report) => match serde_json::to_value(&report) {
                Ok(v) => Response::ok(v),
                Err(e) => {
                    error!(error = %e, "analyze_path: serialization failed");
                    Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
                }
            },
            Err(e) => match e {
                ss_file_analyzer::AnalyzeError::NotAFile => {
                    Response::error(error_codes::NOT_FOUND, "path is not a file")
                }
                other => Response::error(
                    error_codes::INTERNAL_ERROR,
                    format!("analysis failed: {other}"),
                ),
            },
        }
    }

    async fn get_file_analysis(db: Arc<Db>, payload: Value) -> Response {
        let parsed: GetFileAnalysisPayload = match serde_json::from_value(payload) {
            Ok(p) => p,
            Err(e) => {
                return Response::error(
                    error_codes::INVALID_REQUEST,
                    format!("invalid get_file_analysis payload: {e}"),
                );
            }
        };
        let record = if let Some(analysis_id) = parsed.analysis_id {
            match db.get_file_analysis(analysis_id) {
                Ok(Some(record)) => Some(record),
                Ok(None) => return Response::error(error_codes::NOT_FOUND, "analysis not found"),
                Err(e) => {
                    error!(error = %e, "get_file_analysis: database query failed");
                    return Response::error(error_codes::INTERNAL_ERROR, "database query failed");
                }
            }
        } else if let Some(path) = parsed.path {
            match db.get_file_analysis_by_path(&path) {
                Ok(Some(record)) => Some(record),
                Ok(None) => return Response::error(error_codes::NOT_FOUND, "analysis not found"),
                Err(e) => {
                    error!(error = %e, "get_file_analysis: database query failed");
                    return Response::error(error_codes::INTERNAL_ERROR, "database query failed");
                }
            }
        } else {
            return Response::error(
                error_codes::INVALID_REQUEST,
                "analysis_id or path is required",
            );
        };
        match serde_json::to_value(record.unwrap()) {
            Ok(v) => Response::ok(v),
            Err(e) => {
                error!(error = %e, "get_file_analysis: serialization failed");
                Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
            }
        }
    }

    async fn list_file_analyses(db: Arc<Db>, payload: Value) -> Response {
        let parsed: ListFileAnalysesPayload = match serde_json::from_value(payload) {
            Ok(p) => p,
            Err(e) => {
                return Response::error(
                    error_codes::INVALID_REQUEST,
                    format!("invalid list_file_analyses payload: {e}"),
                );
            }
        };
        let filter = FileAnalysisFilter {
            limit: parsed.limit.unwrap_or(50),
            offset: parsed.offset.unwrap_or(0),
            min_severity: parsed.min_severity,
        };
        let page = match db.list_file_analyses(&filter) {
            Ok(page) => page,
            Err(e) => {
                error!(error = %e, "list_file_analyses: database query failed");
                return Response::error(error_codes::INTERNAL_ERROR, "database query failed");
            }
        };
        match serde_json::to_value(&page) {
            Ok(v) => Response::ok(v),
            Err(e) => {
                error!(error = %e, "list_file_analyses: serialization failed");
                Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
            }
        }
    }

    async fn get_risk_summary(risk: Arc<crate::risk_service::RiskService>) -> Response {
        match tokio::task::spawn_blocking(move || risk.summary()).await {
            Ok(Ok(summary)) => match serde_json::to_value(&summary) {
                Ok(v) => Response::ok(v),
                Err(e) => {
                    error!(error = %e, "get_risk_summary: serialization failed");
                    Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
                }
            },
            Ok(Err(e)) => {
                error!(error = %e, "get_risk_summary: database query failed");
                Response::error(error_codes::INTERNAL_ERROR, "database query failed")
            }
            Err(e) => {
                error!(error = %e, "get_risk_summary: task failed");
                Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
            }
        }
    }

    async fn get_file_risk(
        risk: Arc<crate::risk_service::RiskService>,
        payload: Value,
    ) -> Response {
        let parsed: GetFileRiskPayload = match serde_json::from_value(payload) {
            Ok(p) => p,
            Err(e) => {
                return Response::error(
                    error_codes::INVALID_REQUEST,
                    format!("invalid get_file_risk payload: {e}"),
                );
            }
        };
        if parsed.analysis_id.is_none() && parsed.path.is_none() {
            return Response::error(
                error_codes::INVALID_REQUEST,
                "analysisId or path is required",
            );
        }
        let path = parsed.path.clone();
        let result = tokio::task::spawn_blocking(move || {
            risk.get_file_risk(parsed.analysis_id, path.as_deref())
        })
        .await;
        match result {
            Ok(Ok(Some(record))) => match serde_json::to_value(&record) {
                Ok(v) => Response::ok(v),
                Err(e) => {
                    error!(error = %e, "get_file_risk: serialization failed");
                    Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
                }
            },
            Ok(Ok(None)) => Response::error(error_codes::NOT_FOUND, "risk assessment not found"),
            Ok(Err(e)) => {
                error!(error = %e, "get_file_risk: database query failed");
                Response::error(error_codes::INTERNAL_ERROR, "database query failed")
            }
            Err(e) => {
                error!(error = %e, "get_file_risk: task failed");
                Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
            }
        }
    }

    async fn list_risk_assessments(
        risk: Arc<crate::risk_service::RiskService>,
        payload: Value,
    ) -> Response {
        let parsed: RiskPagePayload = match parse_page_payload(payload) {
            Ok(p) => p,
            Err(e) => {
                return Response::error(
                    error_codes::INVALID_REQUEST,
                    format!("invalid list_risk_assessments payload: {e}"),
                );
            }
        };
        let filter = ss_db::risk::RiskAssessmentFilter {
            limit: parsed.limit.unwrap_or(50),
            offset: parsed.offset.unwrap_or(0),
            min_score: parsed.min_score,
        };
        match tokio::task::spawn_blocking(move || risk.list_assessments(&filter)).await {
            Ok(Ok(page)) => match serde_json::to_value(&page) {
                Ok(v) => Response::ok(v),
                Err(e) => {
                    error!(error = %e, "list_risk_assessments: serialization failed");
                    Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
                }
            },
            Ok(Err(e)) => {
                error!(error = %e, "list_risk_assessments: database query failed");
                Response::error(error_codes::INTERNAL_ERROR, "database query failed")
            }
            Err(e) => {
                error!(error = %e, "list_risk_assessments: task failed");
                Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
            }
        }
    }

    async fn list_correlation_cases(
        risk: Arc<crate::risk_service::RiskService>,
        payload: Value,
    ) -> Response {
        let parsed: RiskPagePayload = match parse_page_payload(payload) {
            Ok(p) => p,
            Err(e) => {
                return Response::error(
                    error_codes::INVALID_REQUEST,
                    format!("invalid list_correlation_cases payload: {e}"),
                );
            }
        };
        let filter = ss_db::risk::CorrelationCaseFilter {
            limit: parsed.limit.unwrap_or(50),
            offset: parsed.offset.unwrap_or(0),
            min_score: parsed.min_score,
        };
        match tokio::task::spawn_blocking(move || risk.list_cases(&filter)).await {
            Ok(Ok(page)) => match serde_json::to_value(&page) {
                Ok(v) => Response::ok(v),
                Err(e) => {
                    error!(error = %e, "list_correlation_cases: serialization failed");
                    Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
                }
            },
            Ok(Err(e)) => {
                error!(error = %e, "list_correlation_cases: database query failed");
                Response::error(error_codes::INTERNAL_ERROR, "database query failed")
            }
            Err(e) => {
                error!(error = %e, "list_correlation_cases: task failed");
                Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
            }
        }
    }

    async fn get_process_summary(db: Arc<Db>) -> Response {
        match tokio::task::spawn_blocking(move || db.process_summary()).await {
            Ok(Ok(summary)) => match serde_json::to_value(&summary) {
                Ok(v) => Response::ok(v),
                Err(e) => {
                    error!(error = %e, "get_process_summary: serialization failed");
                    Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
                }
            },
            Ok(Err(e)) => {
                error!(error = %e, "get_process_summary: database query failed");
                Response::error(error_codes::INTERNAL_ERROR, "database query failed")
            }
            Err(e) => {
                error!(error = %e, "get_process_summary: task failed");
                Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
            }
        }
    }

    async fn list_processes(db: Arc<Db>, payload: Value) -> Response {
        let parsed: ProcessListPayload = match parse_page_payload(payload) {
            Ok(p) => p,
            Err(e) => {
                return Response::error(
                    error_codes::INVALID_REQUEST,
                    format!("invalid list_processes payload: {e}"),
                );
            }
        };
        let filter = ss_db::processes::ProcessFilter {
            limit: parsed.limit.unwrap_or(50),
            offset: parsed.offset.unwrap_or(0),
            session_id: parsed.session_id,
            active_only: parsed.active_only.unwrap_or(false),
        };
        match tokio::task::spawn_blocking(move || db.list_processes(&filter)).await {
            Ok(Ok(page)) => match serde_json::to_value(&page) {
                Ok(v) => Response::ok(v),
                Err(e) => {
                    error!(error = %e, "list_processes: serialization failed");
                    Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
                }
            },
            Ok(Err(e)) => {
                error!(error = %e, "list_processes: database query failed");
                Response::error(error_codes::INTERNAL_ERROR, "database query failed")
            }
            Err(e) => {
                error!(error = %e, "list_processes: task failed");
                Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
            }
        }
    }

    async fn list_process_events(db: Arc<Db>, payload: Value) -> Response {
        let parsed: ProcessEventListPayload = match parse_page_payload(payload) {
            Ok(p) => p,
            Err(e) => {
                return Response::error(
                    error_codes::INVALID_REQUEST,
                    format!("invalid list_process_events payload: {e}"),
                );
            }
        };
        let filter = ss_db::processes::ProcessEventFilter {
            limit: parsed.limit.unwrap_or(50),
            offset: parsed.offset.unwrap_or(0),
            event_type: parsed.event_type,
        };
        match tokio::task::spawn_blocking(move || db.list_process_events(&filter)).await {
            Ok(Ok(page)) => match serde_json::to_value(&page) {
                Ok(v) => Response::ok(v),
                Err(e) => {
                    error!(error = %e, "list_process_events: serialization failed");
                    Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
                }
            },
            Ok(Err(e)) => {
                error!(error = %e, "list_process_events: database query failed");
                Response::error(error_codes::INTERNAL_ERROR, "database query failed")
            }
            Err(e) => {
                error!(error = %e, "list_process_events: task failed");
                Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
            }
        }
    }

    async fn quarantine_file(
        db: Arc<Db>,
        payload: Value,
        event_tx: Option<tokio::sync::broadcast::Sender<String>>,
    ) -> Response {
        let parsed: QuarantineFilePayload = match serde_json::from_value(payload) {
            Ok(p) => p,
            Err(e) => {
                return Response::error(
                    error_codes::INVALID_REQUEST,
                    format!("invalid quarantine_file payload: {e}"),
                );
            }
        };
        if !is_local_absolute_path(&parsed.path) {
            return Response::error(
                error_codes::INVALID_REQUEST,
                "path must be an absolute local path",
            );
        }
        let reason = parsed
            .reason
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("manual_quarantine")
            .to_string();
        let path = parsed.path;
        let result = tokio::task::spawn_blocking(move || db.quarantine_file(&path, &reason)).await;
        match result {
            Ok(Ok(item)) => {
                publish_ipc_event(
                    &event_tx,
                    "quarantine.item_quarantined",
                    "quarantine",
                    serde_json::json!({"qId": item.q_id, "originalPath": item.original_path, "reason": item.reason}),
                );
                match serde_json::to_value(&item) {
                    Ok(v) => Response::ok(v),
                    Err(e) => {
                        error!(error = %e, "quarantine_file: serialization failed");
                        Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
                    }
                }
            }
            Ok(Err(e)) => quarantine_db_error("quarantine_file", e),
            Err(e) => {
                error!(error = %e, "quarantine_file: task failed");
                Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
            }
        }
    }

    async fn restore_quarantine(
        db: Arc<Db>,
        payload: Value,
        event_tx: Option<tokio::sync::broadcast::Sender<String>>,
    ) -> Response {
        let parsed: RestoreQuarantinePayload = match serde_json::from_value(payload) {
            Ok(p) => p,
            Err(e) => {
                return Response::error(
                    error_codes::INVALID_REQUEST,
                    format!("invalid restore_quarantine payload: {e}"),
                );
            }
        };
        let id = parsed.quarantine_id;
        let result = tokio::task::spawn_blocking(move || db.restore_quarantine(id)).await;
        match result {
            Ok(Ok(item)) => {
                publish_ipc_event(
                    &event_tx,
                    "quarantine.item_restored",
                    "quarantine",
                    serde_json::json!({"qId": item.q_id, "originalPath": item.original_path}),
                );
                match serde_json::to_value(&item) {
                    Ok(v) => Response::ok(v),
                    Err(e) => {
                        error!(error = %e, "restore_quarantine: serialization failed");
                        Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
                    }
                }
            }
            Ok(Err(e)) => quarantine_db_error("restore_quarantine", e),
            Err(e) => {
                error!(error = %e, "restore_quarantine: task failed");
                Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
            }
        }
    }

    async fn list_quarantine(db: Arc<Db>, payload: Value) -> Response {
        let parsed: ListQuarantinePayload = match parse_page_payload(payload) {
            Ok(p) => p,
            Err(e) => {
                return Response::error(
                    error_codes::INVALID_REQUEST,
                    format!("invalid list_quarantine payload: {e}"),
                );
            }
        };
        let limit = parsed.limit.unwrap_or(50);
        let offset = parsed.offset.unwrap_or(0);
        match tokio::task::spawn_blocking(move || db.list_quarantine_items(limit, offset)).await {
            Ok(Ok(page)) => match serde_json::to_value(&page) {
                Ok(v) => Response::ok(v),
                Err(e) => {
                    error!(error = %e, "list_quarantine: serialization failed");
                    Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
                }
            },
            Ok(Err(e)) => {
                error!(error = %e, "list_quarantine: database query failed");
                Response::error(error_codes::INTERNAL_ERROR, "database query failed")
            }
            Err(e) => {
                error!(error = %e, "list_quarantine: task failed");
                Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
            }
        }
    }
    async fn get_quarantine_policy(db: Arc<Db>) -> Response {
        let result = tokio::task::spawn_blocking(move || {
            let auto = db
                .get_setting("quarantine.auto")?
                .unwrap_or_else(|| "false".to_string());
            let require_confirmation = db
                .get_setting("quarantine.require_confirmation")?
                .unwrap_or_else(|| "true".to_string());
            Ok::<_, ss_db::DbError>(serde_json::json!({
                "autoQuarantine": auto == "true",
                "requireConfirmation": require_confirmation != "false",
                "quarantineDirName": "quarantine",
                "defaultAction": "move_to_quarantine",
            }))
        })
        .await;
        match result {
            Ok(Ok(v)) => Response::ok(v),
            Ok(Err(e)) => {
                error!(error = %e, "get_quarantine_policy: database query failed");
                Response::error(error_codes::INTERNAL_ERROR, "database query failed")
            }
            Err(e) => {
                error!(error = %e, "get_quarantine_policy: task failed");
                Response::error(error_codes::INTERNAL_ERROR, "engine internal error")
            }
        }
    }
}

fn publish_ipc_event(
    tx: &Option<tokio::sync::broadcast::Sender<String>>,
    event: &str,
    topic: &str,
    payload: Value,
) {
    let Some(tx) = tx else {
        return;
    };
    let envelope = ss_ipc::protocol::EngineEventEnvelope {
        v: PROTOCOL_VERSION,
        event: event.to_string(),
        topic: Some(topic.to_string()),
        payload,
        emitted_at: ss_core::model::now_rfc3339(),
    };
    if let Ok(line) = serde_json::to_string(&envelope) {
        let _ = tx.send(line);
    }
}

fn quarantine_db_error(command: &str, err: ss_db::DbError) -> Response {
    match err {
        ss_db::DbError::Data(msg) => {
            let lower = msg.to_ascii_lowercase();
            let code = if lower.contains("not found") {
                error_codes::NOT_FOUND
            } else {
                error_codes::INVALID_REQUEST
            };
            Response::error(code, msg)
        }
        ss_db::DbError::Io(e) => {
            error!(command, error = %e, "quarantine i/o failed");
            Response::error(error_codes::INVALID_REQUEST, format!("i/o error: {e}"))
        }
        other => {
            error!(command, error = %other, "quarantine database operation failed");
            Response::error(error_codes::INTERNAL_ERROR, "database query failed")
        }
    }
}

/// True when `path` is an absolute local path (drive letter or drive-relative
/// without `\\.\`, `\\?\` or UNC prefixes).
fn is_local_absolute_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    if path.starts_with(r"\\.\") || path.starts_with(r"\\?\") || path.starts_with(r"\\") {
        return false;
    }
    std::path::Path::new(path).is_absolute()
}

impl CommandHandler for EngineHandler {
    fn handle(
        &self,
        request: Request,
        ctx: ClientContext,
    ) -> Pin<Box<dyn Future<Output = Response> + Send>> {
        debug!(
            connection_id = ctx.connection_id,
            client_pid = ?ctx.client_pid,
            elevated = ctx.elevated,
            command = %request.command,
            "ipc request"
        );
        // The future must be `'static`, so everything it needs is cloned out
        // of `self` before the async block.
        let command = request.command.clone();
        let payload = request.payload;
        let db = Arc::clone(&self.db);
        let stats = Arc::clone(&self.stats);
        let analysis = Arc::clone(&self.analysis);
        let risk = Arc::clone(&self.risk);
        let started_at = self.started_at;
        let pipe_name = self.pipe_name.clone();
        let mode = self.mode;
        let engine_version = self.engine_version;
        let event_tx = self.event_tx.clone();
        Box::pin(async move {
            if ADMIN_COMMANDS.contains(&command.as_str()) && !ctx.elevated {
                return Response::error(
                    error_codes::ACCESS_DENIED,
                    "this command requires an elevated client",
                );
            }
            match command.as_str() {
                commands::PING => Self::ping(ctx),
                commands::GET_STATUS => {
                    Self::get_status(db, stats, started_at, pipe_name, mode, engine_version, ctx)
                        .await
                }
                commands::LIST_EVENTS => Self::list_events(db, payload).await,
                commands::ANALYZE_PATH => Self::analyze_path(analysis, payload).await,
                commands::GET_FILE_ANALYSIS => Self::get_file_analysis(db, payload).await,
                commands::LIST_FILE_ANALYSES => Self::list_file_analyses(db, payload).await,
                commands::GET_RISK_SUMMARY => Self::get_risk_summary(risk).await,
                commands::GET_FILE_RISK => Self::get_file_risk(risk, payload).await,
                commands::LIST_RISK_ASSESSMENTS => Self::list_risk_assessments(risk, payload).await,
                commands::LIST_CORRELATION_CASES => {
                    Self::list_correlation_cases(risk, payload).await
                }
                commands::GET_PROCESS_SUMMARY => Self::get_process_summary(db).await,
                commands::LIST_PROCESSES => Self::list_processes(db, payload).await,
                commands::LIST_PROCESS_EVENTS => Self::list_process_events(db, payload).await,
                commands::QUARANTINE_FILE => {
                    Self::quarantine_file(db, payload, event_tx.clone()).await
                }
                commands::RESTORE_QUARANTINE => {
                    Self::restore_quarantine(db, payload, event_tx).await
                }
                commands::LIST_QUARANTINE => Self::list_quarantine(db, payload).await,
                commands::GET_QUARANTINE_POLICY => Self::get_quarantine_policy(db).await,
                other => Response::error(
                    error_codes::UNKNOWN_COMMAND,
                    format!("unknown command: {other}"),
                ),
            }
        })
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusPayload {
    state: &'static str,
    engine_version: &'static str,
    protocol_version: u32,
    started_at: String,
    uptime_secs: i64,
    mode: &'static str,
    database: DatabaseStatus,
    ipc: IpcStatus,
    client: ClientStatus,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DatabaseStatus {
    schema_version: i64,
    latest_schema_version: i64,
    event_count: i64,
    size_bytes: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct IpcStatus {
    pipe_name: String,
    active_connections: usize,
    total_connections: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClientStatus {
    pid: Option<u32>,
    elevated: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ListEventsPayload {
    limit: Option<u32>,
    offset: Option<u32>,
    category: Option<String>,
    min_severity: Option<Severity>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AnalyzePathPayload {
    path: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GetFileAnalysisPayload {
    analysis_id: Option<i64>,
    path: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ListFileAnalysesPayload {
    limit: Option<u32>,
    offset: Option<u32>,
    min_severity: Option<Severity>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GetFileRiskPayload {
    analysis_id: Option<i64>,
    path: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RiskPagePayload {
    limit: Option<u32>,
    offset: Option<u32>,
    min_score: Option<u8>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProcessListPayload {
    limit: Option<u32>,
    offset: Option<u32>,
    session_id: Option<i64>,
    active_only: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProcessEventListPayload {
    limit: Option<u32>,
    offset: Option<u32>,
    event_type: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct QuarantineFilePayload {
    path: String,
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestoreQuarantinePayload {
    quarantine_id: i64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ListQuarantinePayload {
    limit: Option<u32>,
    offset: Option<u32>,
}

/// Parses an optional page/filter payload. A missing (`null`) payload
/// means "use defaults"; unknown fields are still rejected.
fn parse_page_payload<T>(payload: Value) -> Result<T, String>
where
    T: DeserializeOwned + Default,
{
    if payload.is_null() {
        Ok(T::default())
    } else {
        serde_json::from_value(payload).map_err(|e| e.to_string())
    }
}

/// Re-exported for tests that want to assert the documented page cap.
pub const MAX_LIMIT: u32 = MAX_EVENT_PAGE_LIMIT;
