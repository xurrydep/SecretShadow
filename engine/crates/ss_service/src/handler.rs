//! IPC command handler: implements `ping`, `get_status` and `list_events`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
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
    started_at: DateTime<Utc>,
    pipe_name: String,
    mode: &'static str,
    engine_version: &'static str,
}

impl EngineHandler {
    pub fn new(
        db: Arc<Db>,
        stats: Arc<ConnectionStats>,
        analysis: Arc<crate::analysis_service::AnalysisService>,
        pipe_name: String,
        mode: &'static str,
        engine_version: &'static str,
    ) -> Self {
        Self {
            db,
            stats,
            analysis,
            started_at: Utc::now(),
            pipe_name,
            mode,
            engine_version,
        }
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
        let parsed: ListEventsPayload = if payload.is_null() {
            ListEventsPayload::default()
        } else {
            match serde_json::from_value(payload) {
                Ok(p) => p,
                Err(e) => {
                    return Response::error(
                        error_codes::INVALID_REQUEST,
                        format!("invalid list_events payload: {e}"),
                    );
                }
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
        let started_at = self.started_at;
        let pipe_name = self.pipe_name.clone();
        let mode = self.mode;
        let engine_version = self.engine_version;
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

/// Re-exported for tests that want to assert the documented page cap.
pub const MAX_LIMIT: u32 = MAX_EVENT_PAGE_LIMIT;
