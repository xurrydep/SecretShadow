//! Engine runtime: wires configuration, logging, database and IPC together.
//!
//! `run_engine` is the single entry point used by both the console mode and
//! the Windows service host, which keeps the two modes behaviourally identical.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use serde_json::json;
use ss_core::config::{EngineConfig, EnginePaths};
use ss_core::error::CoreError;
use ss_core::logging;
use ss_core::model::{NewEvent, Severity, categories};
use ss_core::version::ENGINE_VERSION;
use ss_db::{Db, DbError};
use ss_ipc::{ConnectionStats, IpcError, IpcLimits, IpcServer};
use tokio::sync::watch;
use tracing::{error, info};

use crate::cli::StartupOptions;
use crate::handler::EngineHandler;

/// Errors returned while running the engine.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error(transparent)]
    Db(#[from] DbError),

    #[error(transparent)]
    Ipc(#[from] IpcError),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("engine task failed: {0}")]
    Task(String),
}

/// Resolved engine runtime options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineOptions {
    pub data_dir: PathBuf,
    pub config_file: PathBuf,
    pub pipe_override: Option<String>,
    /// When true, log records are also written to stdout (console mode).
    pub console_logging: bool,
}

impl EngineOptions {
    pub fn from_startup(startup: &StartupOptions, console_logging: bool) -> Self {
        Self {
            data_dir: startup.data_dir.clone(),
            config_file: startup.config_file.clone(),
            pipe_override: startup.pipe_override.clone(),
            console_logging,
        }
    }
}

/// Runs the engine until `shutdown_rx` carries `true` (or its sender is dropped).
///
/// Lifecycle: load/create config -> init logging -> open & migrate DB ->
/// record `engine.started` -> start IPC server -> wait -> record `engine.stopped`.
pub async fn run_engine(
    options: EngineOptions,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), EngineError> {
    let paths = EnginePaths::new(options.data_dir.clone(), options.config_file.clone());
    let loaded = EngineConfig::load_or_create(&paths.config_file)?;
    let mut config = loaded.config;
    if let Some(pipe) = &options.pipe_override {
        config.ipc.pipe_name = pipe.clone();
        config.validate()?;
    }

    std::fs::create_dir_all(&paths.data_dir)?;
    let _log_guard = logging::init(&config.logging, &paths.logs_dir, options.console_logging)?;

    if loaded.created_default {
        info!(
            path = %paths.config_file.display(),
            "default configuration created"
        );
    }

    let mode: &'static str = if options.console_logging {
        "console"
    } else {
        "service"
    };
    let started = Instant::now();

    let db_path = paths.database_file(&config);
    let db = Arc::new(Db::open(&db_path)?);

    let pipe_name = config.ipc.pipe_name.clone();
    let next_event_id = db.insert_event(&NewEvent::now(
        categories::ENGINE,
        Severity::Info,
        "ss_service",
        "Engine started",
        json!({
            "mode": mode,
            "version": ENGINE_VERSION,
            "pipeName": pipe_name,
        }),
    ))?;
    db.append_audit("ss_service", "engine.start", &pipe_name, "ok")?;
    if db.get_setting("quarantine.auto")?.is_none() {
        db.set_setting("quarantine.auto", "false")?;
    }
    if db.get_setting("quarantine.require_confirmation")?.is_none() {
        db.set_setting("quarantine.require_confirmation", "true")?;
    }

    info!(
        version = ENGINE_VERSION,
        mode,
        pipe = %pipe_name,
        database = %db_path.display(),
        event_id = next_event_id,
        "engine started"
    );

    let stats = ConnectionStats::new();
    let (event_tx, _) = tokio::sync::broadcast::channel::<String>(256);
    let analysis = Arc::new(
        crate::analysis_service::AnalysisService::new(
            Arc::clone(&db),
            ss_file_analyzer::AnalysisLimits::from_config(&config.analysis),
            config.analysis.concurrency,
        )
        .with_event_tx(event_tx.clone()),
    );
    let handler = Arc::new(
        EngineHandler::new(
            Arc::clone(&db),
            Arc::clone(&stats),
            Arc::clone(&analysis),
            Arc::clone(analysis.risk()),
            pipe_name.clone(),
            mode,
            ENGINE_VERSION,
        )
        .with_event_tx(event_tx.clone()),
    );
    let server = Arc::new(
        IpcServer::new(
            pipe_name.clone(),
            IpcLimits {
                max_message_bytes: config.ipc.max_message_bytes,
                max_connections: config.ipc.max_connections,
            },
            handler,
        )
        .with_stats(Arc::clone(&stats))
        .with_event_sender(event_tx.clone()),
    );

    // Stage 3: optional event-driven file monitor. Events are debounced by
    // `ss_file_monitor`; created/modified paths are analysed (and
    // persisted), removed paths are marked deleted.
    if config.monitoring.enabled {
        let monitor_options = ss_file_monitor::MonitorOptions::from_config(
            &config.monitoring,
            vec![paths.data_dir.clone()],
        );
        match ss_file_monitor::FileMonitor::start(monitor_options) {
            Ok((_monitor, mut monitor_rx)) => {
                let (tx, mut bridge_rx) = tokio::sync::mpsc::channel(256);
                tokio::spawn(async move {
                    while let Some(event) = monitor_rx.recv().await {
                        if tx.send(event).await.is_err() {
                            break;
                        }
                    }
                });
                let analysis_for_monitor = Arc::clone(&analysis);
                let db_for_monitor = Arc::clone(&db);
                tokio::spawn(async move {
                    while let Some(event) = bridge_rx.recv().await {
                        match event.kind {
                            ss_file_monitor::FileEventKind::Removed => {
                                let canonical =
                                    crate::analysis_service::canonical_path(&event.path);
                                if let Ok(Some(file)) = db_for_monitor.get_file_by_path(&canonical)
                                {
                                    let _ = db_for_monitor.mark_file_deleted(&file.canonical_path);
                                }
                            }
                            _ => {
                                let _ = analysis_for_monitor.analyze_path(&event.path).await;
                            }
                        }
                    }
                });
            }
            Err(e) => {
                error!(error = %e, "file monitor could not start");
            }
        }
    }

    // Stage 5: user-mode process/session monitor (kept alive until shutdown).
    let _process_service = match crate::process_service::ProcessService::start(
        Arc::clone(&db),
        Arc::clone(analysis.risk()),
        &config.process_monitoring,
        Some(event_tx.clone()),
    ) {
        Ok(service) => Some(service),
        Err(e) => {
            error!(error = %e, "process monitor could not start");
            None
        }
    };

    let server_fut = server.run(shutdown_rx.clone());
    tokio::pin!(server_fut);
    let mut shutdown_requested = false;
    let ipc_result = loop {
        tokio::select! {
            result = &mut server_fut => break result,
            changed = shutdown_rx.changed(), if !shutdown_requested => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    shutdown_requested = true;
                }
            }
        }
    };

    let uptime_secs = started.elapsed().as_secs();
    match ipc_result {
        Ok(()) => {
            db.insert_event(&NewEvent::now(
                categories::ENGINE,
                Severity::Info,
                "ss_service",
                "Engine stopped",
                json!({ "uptimeSecs": uptime_secs }),
            ))?;
            db.append_audit("ss_service", "engine.stop", &pipe_name, "ok")?;
            info!(uptime_secs, "engine stopped");
            Ok(())
        }
        Err(e) => {
            // The IPC server failed after startup (for example the pipe name
            // became unavailable). Record the abnormal stop before returning so
            // the database never shows a start without a matching stop.
            let error_text = e.to_string();
            let _ = db.insert_event(&NewEvent::now(
                categories::ENGINE,
                Severity::High,
                "ss_service",
                "Engine stopped with error",
                json!({ "error": error_text, "uptimeSecs": uptime_secs }),
            ));
            let _ = db.append_audit("ss_service", "engine.stop", &pipe_name, "error");
            error!(error = %error_text, uptime_secs, "engine stopped with error");
            Err(EngineError::Ipc(e))
        }
    }
}
