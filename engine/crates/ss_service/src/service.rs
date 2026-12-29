//! Windows service host (Service Control Manager integration).
//!
//! The service runs the same runtime as `--console` mode. Stop/Shutdown
//! control events flip the watch channel that `run_engine` observes, which
//! stops the IPC accept loop and records the `engine.stopped` event.

use std::ffi::OsString;
use std::sync::OnceLock;
use std::time::Duration;

use ss_core::version::{SERVICE_DISPLAY_NAME, SERVICE_NAME};
use tokio::sync::watch;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

use crate::cli::{Cli, StartupOptions};
use crate::runtime::{EngineError, EngineOptions, run_engine};

define_windows_service!(ffi_service_main, service_main);

static STARTUP: OnceLock<StartupOptions> = OnceLock::new();

/// Stores startup options parsed in `main` before the dispatcher starts.
pub fn set_startup(options: StartupOptions) {
    let _ = STARTUP.set(options);
}

/// Registers the service entry point with the SCM and blocks until stopped.
pub fn dispatch() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

fn status(
    state: ServiceState,
    controls: ServiceControlAccept,
    exit_code: ServiceExitCode,
) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: controls,
        exit_code,
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    }
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_service() {
        // Under SCM, stderr is not visible; errors after logging is initialised
        // are also written to the engine log file.
        eprintln!("{SERVICE_DISPLAY_NAME} failed: {e}");
    }
}

fn run_service() -> windows_service::Result<()> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = shutdown_tx.send(true);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;

    status_handle.set_service_status(status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        ServiceExitCode::NO_ERROR,
    ))?;

    let startup = STARTUP
        .get()
        .cloned()
        .unwrap_or_else(|| StartupOptions::from_cli(&Cli::default()));
    let engine_options = EngineOptions::from_startup(&startup, false);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("ss-engine")
        .enable_all()
        .build();

    status_handle.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        ServiceExitCode::NO_ERROR,
    ))?;

    let result: Result<(), EngineError> = match runtime {
        Ok(rt) => rt.block_on(run_engine(engine_options, shutdown_rx)),
        Err(e) => Err(EngineError::Task(format!("tokio runtime: {e}"))),
    };

    let exit_code = match result {
        Ok(()) => ServiceExitCode::NO_ERROR,
        Err(e) => {
            eprintln!("{SERVICE_DISPLAY_NAME} stopped with error: {e}");
            ServiceExitCode::ServiceSpecific(1)
        }
    };

    let _ = status_handle.set_service_status(status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        exit_code,
    ));

    Ok(())
}
