//! `secretshadow-engine` binary: Windows service host with a console mode for
//! development (`--console`).

use std::ffi::OsString;
use std::process::ExitCode;

use ss_core::version::ENGINE_VERSION;
use ss_service::cli::{Cli, StartupOptions};
use ss_service::runtime::{EngineOptions, run_engine};
use ss_service::service;
use tokio::sync::watch;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let cli = match Cli::parse(args) {
        Ok(cli) => cli,
        Err(e) => {
            eprintln!("error: {e}\n");
            eprintln!("{}", Cli::help_text());
            return ExitCode::from(2);
        }
    };

    if cli.show_help {
        println!("{}", Cli::help_text());
        return ExitCode::SUCCESS;
    }
    if cli.show_version {
        println!("SecretShadow Engine {ENGINE_VERSION}");
        return ExitCode::SUCCESS;
    }

    let startup = StartupOptions::from_cli(&cli);
    if cli.console {
        run_console(startup)
    } else {
        service::set_startup(startup);
        match service::dispatch() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                // `windows_service::Error`'s Display is terse ("IO error in
                // winapi call"); include the underlying OS error when present
                // (e.g. 1063 when launched from a normal shell instead of SCM).
                let detail = match std::error::Error::source(&e) {
                    Some(source) => format!("{e}: {source}"),
                    None => e.to_string(),
                };
                eprintln!(
                    "could not start as a Windows service: {detail}\n\
                     Hint: run with --console for foreground mode."
                );
                ExitCode::from(1)
            }
        }
    }
}

/// Foreground mode: runs the engine and stops cleanly on Ctrl+C.
fn run_console(startup: StartupOptions) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("ss-engine")
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("could not create async runtime: {e}");
            return ExitCode::from(1);
        }
    };

    runtime.block_on(async move {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let ctrl_c = tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = shutdown_tx.send(true);
            }
        });

        let options = EngineOptions::from_startup(&startup, true);
        let result = run_engine(options, shutdown_rx).await;
        ctrl_c.abort();

        match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("engine error: {e}");
                ExitCode::from(1)
            }
        }
    })
}
