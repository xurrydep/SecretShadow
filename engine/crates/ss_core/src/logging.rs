//! Logging initialisation: rolling daily file logs plus optional console output.

use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::Rotation;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::config::LoggingConfig;
use crate::error::Result;
use crate::version::ENV_LOG_FILTER;

/// Keeps the non-blocking file writer alive; drop it at shutdown to flush logs.
pub struct LogGuard {
    _file_guard: Option<WorkerGuard>,
}

/// Builds the effective tracing filter.
///
/// Precedence: `SECRETSHADOW_LOG` environment variable, then `config.level`.
pub fn resolve_filter(level: &str) -> EnvFilter {
    let spec = std::env::var(ENV_LOG_FILTER).unwrap_or_else(|_| level.to_string());
    EnvFilter::try_new(&spec).unwrap_or_else(|_| EnvFilter::new("info"))
}

/// Initialises global tracing logging.
///
/// * Always writes daily rolling files to `logs_dir` (prefix `secretshadow-engine`).
/// * Also writes to stdout when `console` is true (used by `--console` mode).
///
/// Calling this more than once in the same process is a no-op error that is
/// intentionally ignored by callers (the global subscriber can only be set once).
pub fn init(config: &LoggingConfig, logs_dir: &Path, console: bool) -> Result<LogGuard> {
    fs::create_dir_all(logs_dir)?;
    cleanup_old_logs(logs_dir, config.retention_days);

    let filter = resolve_filter(&config.level);
    let file_appender = tracing_appender::rolling::Builder::new()
        .rotation(Rotation::DAILY)
        .filename_prefix("secretshadow-engine")
        .filename_suffix("log")
        .max_log_files(usize::try_from(config.retention_days).unwrap_or(14).max(1))
        .build(logs_dir);

    let (file_writer, file_guard) = match file_appender {
        Ok(appender) => {
            let (writer, guard) = tracing_appender::non_blocking(appender);
            (Some(writer), Some(guard))
        }
        Err(_) => (None, None),
    };

    let file_layer = file_writer.map(|writer| {
        tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .with_ansi(false)
            .with_target(true)
    });

    let registry = tracing_subscriber::registry().with(filter).with(file_layer);

    let init_result = if console {
        registry
            .with(tracing_subscriber::fmt::layer().with_writer(std::io::stdout))
            .try_init()
    } else {
        registry.try_init()
    };

    // A second initialisation (e.g. several engines in one test process) is ignored.
    let _ = init_result;

    Ok(LogGuard {
        _file_guard: file_guard,
    })
}

/// Deletes rolling log files older than `retention_days` from `logs_dir`.
/// Best-effort: failures are ignored (log files may be locked by another process).
pub fn cleanup_old_logs(logs_dir: &Path, retention_days: u32) {
    let max_age = Duration::from_secs(u64::from(retention_days.max(1)) * 86_400);
    let Ok(entries) = fs::read_dir(logs_dir) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("secretshadow-engine") || !name.ends_with(".log") {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let Ok(age) = now.duration_since(modified) else {
            continue;
        };
        if age > max_age {
            let _ = fs::remove_file(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn filter_falls_back_to_info_on_invalid_spec() {
        // SAFETY: test-only environment mutation; this test does not rely on other env vars.
        unsafe {
            std::env::remove_var(ENV_LOG_FILTER);
        }
        let f = resolve_filter("not a valid filter [[[");
        assert_eq!(f.to_string(), "info");
    }

    #[test]
    fn cleanup_removes_only_old_engine_logs() {
        let dir = tempfile::tempdir().unwrap();
        let old_log = dir.path().join("secretshadow-engine.2020-01-01.log");
        let new_log = dir.path().join("secretshadow-engine.2999-01-01.log");
        let other = dir.path().join("unrelated.log");
        for p in [&old_log, &new_log, &other] {
            let mut f = fs::File::create(p).unwrap();
            f.write_all(b"x").unwrap();
        }
        // Backdate old_log and other to 60 days ago.
        let sixty_days_ago = SystemTime::now() - Duration::from_secs(60 * 86_400);
        for p in [&old_log, &other] {
            let f = fs::OpenOptions::new().write(true).open(p).unwrap();
            f.set_modified(sixty_days_ago).unwrap();
        }

        cleanup_old_logs(dir.path(), 14);

        assert!(!old_log.exists(), "old engine log should be removed");
        assert!(new_log.exists(), "recent engine log must remain");
        assert!(other.exists(), "unrelated files must never be touched");
    }
}
