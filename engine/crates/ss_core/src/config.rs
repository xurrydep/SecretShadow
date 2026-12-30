//! Engine configuration: defaults, validation and JSON persistence.
//!
//! The config file lives in the engine data directory (default
//! `%ProgramData%\SecretShadow\config.json`). Missing files are created with
//! defaults on first load. Unknown fields are rejected so that typos in
//! security-relevant settings never get silently ignored.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::version::{DATABASE_FILE_NAME, DEFAULT_PIPE_NAME, LOG_DIR_NAME, PIPE_PREFIX};

/// Minimum accepted value for `ipc.max_message_bytes` (1 KiB).
pub const MIN_MESSAGE_BYTES: usize = 1024;

/// Maximum accepted value for `ipc.max_message_bytes` (8 MiB).
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;

/// Upper bound for concurrent IPC connections.
pub const MAX_CONNECTIONS_LIMIT: usize = 64;

/// Default extensions ignored by the file monitor (temporary, lock and
/// database files that would only create noise).
pub const DEFAULT_MONITOR_IGNORE_EXTENSIONS: &[&str] = &[
    "tmp",
    "temp",
    "partial",
    "crdownload",
    "lock",
    "ldb",
    "log",
    "db",
    "db-wal",
    "db-shm",
    "db-journal",
];

/// Default file name prefixes ignored by the file monitor (Office lock files).
pub const DEFAULT_MONITOR_IGNORE_PREFIXES: &[&str] = &["~$"];

/// Default quiet period before a monitored path produces an event.
pub const DEFAULT_MONITOR_DEBOUNCE_MS: u64 = 500;

/// Default capacity of the bounded monitor event queue.
pub const DEFAULT_MONITOR_QUEUE_CAPACITY: usize = 256;

/// Default maximum file size for deep analysis (128 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// Default maximum declared archive expanded size (512 MiB).
pub const DEFAULT_MAX_ARCHIVE_EXPANDED_BYTES: u64 = 512 * 1024 * 1024;

/// Default maximum archive entries inspected.
pub const DEFAULT_MAX_ARCHIVE_ENTRIES: usize = 10_000;

/// Default maximum nested archive depth.
pub const DEFAULT_MAX_ARCHIVE_DEPTH: usize = 3;

/// Default soft analysis time budget per file (seconds).
pub const DEFAULT_MAX_ANALYSIS_SECS: u64 = 10;

/// Default number of analyses that may run concurrently.
pub const DEFAULT_ANALYSIS_CONCURRENCY: usize = 2;

/// Default interval between user-mode process snapshots (milliseconds).
pub const DEFAULT_PROCESS_POLL_MS: u64 = 5000;
/// Default maximum number of processes retained per snapshot.
pub const DEFAULT_MAX_PROCESSES: usize = 2000;

/// Root engine configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EngineConfig {
    pub ipc: IpcConfig,
    pub database: DatabaseConfig,
    pub logging: LoggingConfig,
    pub monitoring: MonitoringConfig,
    pub analysis: AnalysisConfig,
    pub process_monitoring: ProcessMonitoringConfig,
}

/// User-mode process/session monitoring settings (Stage 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProcessMonitoringConfig {
    /// Enables bounded process snapshot polling.
    pub enabled: bool,
    /// Interval between snapshots (1000-60000 ms).
    pub poll_interval_ms: u64,
    /// Include system processes (PID 0/4, System, etc.).
    pub include_system: bool,
    /// Maximum processes retained per snapshot (100-10000).
    pub max_processes: usize,
}

impl Default for ProcessMonitoringConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            poll_interval_ms: DEFAULT_PROCESS_POLL_MS,
            include_system: false,
            max_processes: DEFAULT_MAX_PROCESSES,
        }
    }
}

impl ProcessMonitoringConfig {
    pub fn validate(&self) -> Result<()> {
        if !(1000..=60_000).contains(&self.poll_interval_ms) {
            return Err(CoreError::Config(
                "process_monitoring.poll_interval_ms must be between 1000 and 60000".to_string(),
            ));
        }
        if !(100..=10_000).contains(&self.max_processes) {
            return Err(CoreError::Config(
                "process_monitoring.max_processes must be between 100 and 10000".to_string(),
            ));
        }
        Ok(())
    }
}

/// Named pipe / IPC settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IpcConfig {
    /// Full local pipe path, must start with `\\.\pipe\`.
    pub pipe_name: String,
    /// Maximum accepted size of a single JSON line (request or response).
    pub max_message_bytes: usize,
    /// Maximum concurrent client connections.
    pub max_connections: usize,
}

impl Default for IpcConfig {
    fn default() -> Self {
        Self {
            pipe_name: DEFAULT_PIPE_NAME.to_string(),
            max_message_bytes: 1024 * 1024,
            max_connections: 8,
        }
    }
}

/// SQLite settings. The file name is always relative to the data directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DatabaseConfig {
    pub file_name: String,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            file_name: DATABASE_FILE_NAME.to_string(),
        }
    }
}

/// Logging settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    /// Default tracing filter (e.g. `info`, `ss_service=debug,warn`).
    pub level: String,
    /// Log files older than this many days are deleted at startup.
    pub retention_days: u32,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            retention_days: 14,
        }
    }
}

/// Real-time file monitoring settings (Stage 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MonitoringConfig {
    /// When false the file monitor is not started (on-demand analysis still works).
    pub enabled: bool,
    /// Watch the current user's Downloads, Desktop, Documents, %TEMP% and
    /// Startup folder (whichever exist).
    pub watch_default_dirs: bool,
    /// Additional directories to watch recursively (must be absolute).
    pub extra_directories: Vec<PathBuf>,
    /// Quiet period (ms) used to coalesce rapid create/modify bursts per path.
    pub debounce_ms: u64,
    /// Capacity of the bounded monitor event queue; overflow drops + counts.
    pub queue_capacity: usize,
    /// Lowercase extensions (without dot) that are ignored.
    pub ignore_extensions: Vec<String>,
    /// Lowercase file name prefixes that are ignored.
    pub ignore_prefixes: Vec<String>,
    /// Watch sub-directories recursively.
    pub recursive: bool,
}

impl Default for MonitoringConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            watch_default_dirs: true,
            extra_directories: Vec::new(),
            debounce_ms: DEFAULT_MONITOR_DEBOUNCE_MS,
            queue_capacity: DEFAULT_MONITOR_QUEUE_CAPACITY,
            ignore_extensions: DEFAULT_MONITOR_IGNORE_EXTENSIONS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            ignore_prefixes: DEFAULT_MONITOR_IGNORE_PREFIXES
                .iter()
                .map(|s| s.to_string())
                .collect(),
            recursive: true,
        }
    }
}

impl MonitoringConfig {
    /// Standard user directories derived from the environment. Only existing
    /// directories are returned. This is evaluated at runtime so that a
    /// profile change (or a test environment override) is honoured.
    pub fn default_directories() -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        let profile = std::env::var_os("USERPROFILE").map(PathBuf::from);
        if let Some(profile) = &profile {
            for name in ["Downloads", "Desktop", "Documents"] {
                dirs.push(profile.join(name));
            }
        }
        let temp = std::env::var_os("TEMP")
            .or_else(|| std::env::var_os("TMP"))
            .map(PathBuf::from)
            .or_else(|| {
                profile
                    .as_ref()
                    .map(|p| p.join("AppData").join("Local").join("Temp"))
            });
        if let Some(temp) = temp {
            dirs.push(temp);
        }
        if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
            dirs.push(
                appdata
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs")
                    .join("Startup"),
            );
        }
        dirs
    }

    /// Directories that should actually be watched: existing default user
    /// directories (when enabled) plus existing `extra_directories`,
    /// de-duplicated case-insensitively.
    pub fn resolved_directories(&self) -> Vec<PathBuf> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut out = Vec::new();
        let defaults = if self.watch_default_dirs {
            Self::default_directories()
        } else {
            Vec::new()
        };
        for dir in defaults
            .into_iter()
            .chain(self.extra_directories.iter().cloned())
        {
            if !dir.is_dir() {
                continue;
            }
            let key = dir.to_string_lossy().to_lowercase();
            if seen.insert(key) {
                out.push(dir);
            }
        }
        out
    }

    pub fn validate(&self) -> Result<()> {
        if !(50..=10_000).contains(&self.debounce_ms) {
            return Err(CoreError::Config(
                "monitoring.debounce_ms must be between 50 and 10000".to_string(),
            ));
        }
        if !(16..=10_000).contains(&self.queue_capacity) {
            return Err(CoreError::Config(
                "monitoring.queue_capacity must be between 16 and 10000".to_string(),
            ));
        }
        for dir in &self.extra_directories {
            if dir.as_os_str().is_empty() || !dir.is_absolute() {
                return Err(CoreError::Config(format!(
                    "monitoring.extra_directories entries must be absolute paths: {}",
                    dir.display()
                )));
            }
            if dir.to_string_lossy().contains('\0') {
                return Err(CoreError::Config(
                    "monitoring.extra_directories entries must not contain NUL".to_string(),
                ));
            }
        }
        for ext in &self.ignore_extensions {
            let valid = !ext.is_empty()
                && ext.len() <= 24
                && ext
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
            if !valid {
                return Err(CoreError::Config(format!(
                    "monitoring.ignore_extensions entries must be lowercase extensions without a dot: {ext:?}"
                )));
            }
        }
        for prefix in &self.ignore_prefixes {
            let valid = !prefix.is_empty()
                && prefix.chars().count() <= 32
                && !prefix.contains(['/', '\\', '\0', '*', '?']);
            if !valid {
                return Err(CoreError::Config(format!(
                    "monitoring.ignore_prefixes entries must be plain name prefixes: {prefix:?}"
                )));
            }
        }
        Ok(())
    }

    /// True when `path` (or its directory prefix) is excluded by the config.
    pub fn is_ignored_path(&self, path: &Path) -> bool {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return true;
        };
        let lower_name = name.to_lowercase();
        if self
            .ignore_prefixes
            .iter()
            .any(|prefix| lower_name.starts_with(&prefix.to_lowercase()))
        {
            return true;
        }
        if let Some(ext) = ss_extension_lower(&lower_name)
            && self
                .ignore_extensions
                .iter()
                .any(|e| e.eq_ignore_ascii_case(ext))
        {
            return true;
        }
        false
    }
}

/// Lowercase extension (without dot) of a lowercased file name.
fn ss_extension_lower(file_name_lower: &str) -> Option<&str> {
    let idx = file_name_lower.rfind('.')?;
    if idx == 0 || idx + 1 >= file_name_lower.len() {
        return None;
    }
    Some(&file_name_lower[idx + 1..])
}

/// Resource limits for file analysis (Stage 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AnalysisConfig {
    /// Files larger than this are only identified by their prefix (no hash,
    /// no deep analysis).
    pub max_file_bytes: u64,
    /// Maximum declared total expanded bytes inspected inside archives.
    pub max_archive_expanded_bytes: u64,
    /// Maximum archive entries inspected across all nesting levels.
    pub max_archive_entries: usize,
    /// Maximum nested archive depth that is opened in memory.
    pub max_archive_depth: usize,
    /// Soft wall-clock budget for one file analysis (seconds).
    pub max_analysis_secs: u64,
    /// Number of analyses allowed to run concurrently.
    pub concurrency: usize,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_archive_expanded_bytes: DEFAULT_MAX_ARCHIVE_EXPANDED_BYTES,
            max_archive_entries: DEFAULT_MAX_ARCHIVE_ENTRIES,
            max_archive_depth: DEFAULT_MAX_ARCHIVE_DEPTH,
            max_analysis_secs: DEFAULT_MAX_ANALYSIS_SECS,
            concurrency: DEFAULT_ANALYSIS_CONCURRENCY,
        }
    }
}

impl AnalysisConfig {
    pub fn validate(&self) -> Result<()> {
        if !(1024..=(1024 * 1024 * 1024)).contains(&self.max_file_bytes) {
            return Err(CoreError::Config(
                "analysis.max_file_bytes must be between 1024 and 1073741824".to_string(),
            ));
        }
        if !(1024 * 1024..=(8 * 1024 * 1024 * 1024)).contains(&self.max_archive_expanded_bytes) {
            return Err(CoreError::Config(
                "analysis.max_archive_expanded_bytes must be between 1048576 and 8589934592"
                    .to_string(),
            ));
        }
        if !(1..=100_000).contains(&self.max_archive_entries) {
            return Err(CoreError::Config(
                "analysis.max_archive_entries must be between 1 and 100000".to_string(),
            ));
        }
        if self.max_archive_depth > 10 {
            return Err(CoreError::Config(
                "analysis.max_archive_depth must be at most 10".to_string(),
            ));
        }
        if !(1..=300).contains(&self.max_analysis_secs) {
            return Err(CoreError::Config(
                "analysis.max_analysis_secs must be between 1 and 300".to_string(),
            ));
        }
        if !(1..=8).contains(&self.concurrency) {
            return Err(CoreError::Config(
                "analysis.concurrency must be between 1 and 8".to_string(),
            ));
        }
        Ok(())
    }
}

/// Concrete filesystem locations derived from the data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnginePaths {
    pub data_dir: PathBuf,
    pub config_file: PathBuf,
    pub logs_dir: PathBuf,
}

impl EnginePaths {
    pub fn new(data_dir: PathBuf, config_file: PathBuf) -> Self {
        let logs_dir = data_dir.join(LOG_DIR_NAME);
        Self {
            data_dir,
            config_file,
            logs_dir,
        }
    }

    pub fn database_file(&self, config: &EngineConfig) -> PathBuf {
        self.data_dir.join(&config.database.file_name)
    }
}

/// Outcome of loading a configuration file.
#[derive(Debug)]
pub struct LoadedConfig {
    pub config: EngineConfig,
    /// True when the file did not exist and defaults were written.
    pub created_default: bool,
}

impl EngineConfig {
    /// Loads configuration from `path`, creating it with defaults when missing.
    pub fn load_or_create(path: &Path) -> Result<LoadedConfig> {
        match fs::read_to_string(path) {
            Ok(text) => {
                let config: EngineConfig = serde_json::from_str(&text)
                    .map_err(|e| CoreError::Config(format!("{}: {e}", path.display())))?;
                config.validate()?;
                Ok(LoadedConfig {
                    config,
                    created_default: false,
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let config = EngineConfig::default();
                config.validate()?;
                config.save(path)?;
                Ok(LoadedConfig {
                    config,
                    created_default: true,
                })
            }
            Err(e) => Err(CoreError::Io(e)),
        }
    }

    /// Serializes configuration as pretty JSON and writes it to `path`
    /// (creating parent directories as needed).
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut body = serde_json::to_string_pretty(self)?;
        body.push('\n');
        fs::write(path, body)?;
        Ok(())
    }

    /// Validates all security-relevant constraints.
    pub fn validate(&self) -> Result<()> {
        self.ipc.validate()?;
        self.database.validate()?;
        self.logging.validate()?;
        self.monitoring.validate()?;
        self.analysis.validate()?;
        self.process_monitoring.validate()?;
        Ok(())
    }
}

impl IpcConfig {
    pub fn validate(&self) -> Result<()> {
        if !self.pipe_name.starts_with(PIPE_PREFIX) {
            return Err(CoreError::Config(format!(
                "ipc.pipe_name must start with {PIPE_PREFIX}"
            )));
        }
        let name = self.pipe_name.strip_prefix(PIPE_PREFIX).unwrap_or_default();
        if name.is_empty() || name.contains(['/', '\\']) {
            return Err(CoreError::Config(
                "ipc.pipe_name must name a local pipe without path separators".to_string(),
            ));
        }
        if !(MIN_MESSAGE_BYTES..=MAX_MESSAGE_BYTES).contains(&self.max_message_bytes) {
            return Err(CoreError::Config(format!(
                "ipc.max_message_bytes must be between {MIN_MESSAGE_BYTES} and {MAX_MESSAGE_BYTES}"
            )));
        }
        if !(1..=MAX_CONNECTIONS_LIMIT).contains(&self.max_connections) {
            return Err(CoreError::Config(format!(
                "ipc.max_connections must be between 1 and {MAX_CONNECTIONS_LIMIT}"
            )));
        }
        Ok(())
    }
}

impl DatabaseConfig {
    pub fn validate(&self) -> Result<()> {
        let name = &self.file_name;
        let valid = !name.is_empty()
            && name != "."
            && name != ".."
            && !name.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
            && Path::new(name).components().count() == 1;
        if !valid {
            return Err(CoreError::Config(
                "database.file_name must be a plain file name without path separators".to_string(),
            ));
        }
        Ok(())
    }
}

impl LoggingConfig {
    pub fn validate(&self) -> Result<()> {
        if self.level.trim().is_empty() {
            return Err(CoreError::Config(
                "logging.level must not be empty".to_string(),
            ));
        }
        if !(1..=365).contains(&self.retention_days) {
            return Err(CoreError::Config(
                "logging.retention_days must be between 1 and 365".to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        EngineConfig::default().validate().unwrap();
    }

    fn ipc_with(pipe_name: &str) -> IpcConfig {
        IpcConfig {
            pipe_name: pipe_name.to_string(),
            ..IpcConfig::default()
        }
    }

    #[test]
    fn pipe_name_must_be_local_pipe() {
        ipc_with(r"\\.\pipe\Other").validate().unwrap();
        assert!(ipc_with(r"\\server\pipe\Other").validate().is_err());
        assert!(ipc_with(r"\\.\pipe\").validate().is_err());
        assert!(ipc_with(r"\\.\pipe\bad/name").validate().is_err());
        assert!(ipc_with(r"\\.\pipe\bad\name").validate().is_err());
    }

    #[test]
    fn message_size_and_connections_are_bounded() {
        let cfg = IpcConfig {
            max_message_bytes: MIN_MESSAGE_BYTES - 1,
            ..IpcConfig::default()
        };
        assert!(cfg.validate().is_err());

        let cfg = IpcConfig {
            max_message_bytes: MAX_MESSAGE_BYTES + 1,
            ..IpcConfig::default()
        };
        assert!(cfg.validate().is_err());

        let cfg = IpcConfig {
            max_message_bytes: MIN_MESSAGE_BYTES,
            max_connections: 0,
            ..IpcConfig::default()
        };
        assert!(cfg.validate().is_err());

        let cfg = IpcConfig {
            max_connections: MAX_CONNECTIONS_LIMIT + 1,
            ..IpcConfig::default()
        };
        assert!(cfg.validate().is_err());

        let cfg = IpcConfig {
            max_connections: MAX_CONNECTIONS_LIMIT,
            ..IpcConfig::default()
        };
        cfg.validate().unwrap();
    }

    #[test]
    fn database_file_name_rejects_traversal() {
        for bad in [
            "",
            "..",
            r"..\evil.db",
            r"sub/evil.db",
            r"C:\evil.db",
            "a:b",
        ] {
            let cfg = DatabaseConfig {
                file_name: bad.to_string(),
            };
            assert!(cfg.validate().is_err(), "expected rejection for {bad:?}");
        }
        DatabaseConfig::default().validate().unwrap();
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let text = r#"{"ipc":{"pipe_name":"\\\\.\\pipe\\X","max_message_bytes":2048,"max_connections":2,"extra":true}}"#;
        assert!(serde_json::from_str::<EngineConfig>(text).is_err());
    }

    #[test]
    fn missing_file_is_created_with_defaults_and_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let loaded = EngineConfig::load_or_create(&path).unwrap();
        assert!(loaded.created_default);
        assert_eq!(loaded.config, EngineConfig::default());
        assert!(path.exists());

        let again = EngineConfig::load_or_create(&path).unwrap();
        assert!(!again.created_default);
        assert_eq!(again.config, EngineConfig::default());
    }

    #[test]
    fn invalid_config_file_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        fs::write(&path, r#"{"database":{"file_name":"../escape.db"}}"#).unwrap();
        let err = EngineConfig::load_or_create(&path).unwrap_err();
        assert!(matches!(err, CoreError::Config(_)));
    }

    #[test]
    fn logging_retention_is_bounded() {
        let cfg = LoggingConfig {
            retention_days: 0,
            ..LoggingConfig::default()
        };
        assert!(cfg.validate().is_err());
        let cfg = LoggingConfig {
            retention_days: 366,
            ..LoggingConfig::default()
        };
        assert!(cfg.validate().is_err());
        let cfg = LoggingConfig {
            retention_days: 30,
            ..LoggingConfig::default()
        };
        cfg.validate().unwrap();
    }

    #[test]
    fn stage3_sections_default_and_roundtrip() {
        let cfg = EngineConfig::default();
        assert!(cfg.monitoring.enabled);
        assert!(cfg.monitoring.watch_default_dirs);
        assert_eq!(cfg.monitoring.debounce_ms, 500);
        assert_eq!(cfg.monitoring.queue_capacity, 256);
        assert_eq!(cfg.monitoring.ignore_prefixes, vec!["~$".to_string()]);
        assert!(
            cfg.monitoring
                .ignore_extensions
                .iter()
                .any(|e| e == "crdownload")
        );
        assert_eq!(cfg.analysis.max_file_bytes, 128 * 1024 * 1024);
        assert_eq!(cfg.analysis.max_archive_expanded_bytes, 512 * 1024 * 1024);
        assert_eq!(cfg.analysis.max_archive_entries, 10_000);
        assert_eq!(cfg.analysis.max_archive_depth, 3);
        assert_eq!(cfg.analysis.max_analysis_secs, 10);
        assert_eq!(cfg.analysis.concurrency, 2);

        let json = serde_json::to_string(&cfg).unwrap();
        let back: EngineConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cfg);

        // A Stage 2 config file without the new sections still loads with defaults.
        let old = r#"{"ipc":{"pipe_name":"\\\\.\\pipe\\SecretShadow.Engine","max_message_bytes":1048576,"max_connections":8}}"#;
        let parsed: EngineConfig = serde_json::from_str(old).unwrap();
        assert_eq!(parsed.monitoring, MonitoringConfig::default());
        assert_eq!(parsed.analysis, AnalysisConfig::default());
    }

    #[test]
    fn monitoring_limits_are_validated() {
        let base = MonitoringConfig::default();
        base.validate().unwrap();

        let mut cfg = base.clone();
        cfg.debounce_ms = 49;
        assert!(cfg.validate().is_err());
        cfg.debounce_ms = 10_001;
        assert!(cfg.validate().is_err());

        let mut cfg = base.clone();
        cfg.queue_capacity = 15;
        assert!(cfg.validate().is_err());
        cfg.queue_capacity = 10_001;
        assert!(cfg.validate().is_err());

        let mut cfg = base.clone();
        cfg.extra_directories = vec![PathBuf::from("relative/dir")];
        assert!(cfg.validate().is_err());
        cfg.extra_directories = vec![PathBuf::from(r"C:\Absolute\Dir")];
        cfg.validate().unwrap();

        let mut cfg = base.clone();
        cfg.ignore_extensions = vec![".tmp".to_string()];
        assert!(cfg.validate().is_err());
        cfg.ignore_extensions = vec!["TMP".to_string()];
        assert!(cfg.validate().is_err());
        cfg.ignore_extensions = vec!["crdownload".to_string()];
        cfg.validate().unwrap();

        let mut cfg = base.clone();
        cfg.ignore_prefixes = vec!["~$".to_string(), "bad/prefix".to_string()];
        assert!(cfg.validate().is_err());
        cfg.ignore_prefixes = vec!["~$".to_string()];
        cfg.validate().unwrap();

        // Unknown nested fields are rejected.
        let text = r#"{"monitoring":{"enabled":true,"extra":1}}"#;
        assert!(serde_json::from_str::<EngineConfig>(text).is_err());
    }

    #[test]
    fn analysis_limits_are_validated() {
        AnalysisConfig::default().validate().unwrap();

        let mut cfg = AnalysisConfig {
            max_file_bytes: 1023,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        cfg.max_file_bytes = 1024 * 1024 * 1024 + 1;
        assert!(cfg.validate().is_err());
        cfg.max_file_bytes = 1024;
        cfg.validate().unwrap();

        let mut cfg = AnalysisConfig {
            max_archive_expanded_bytes: 1024,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        cfg.max_archive_expanded_bytes = 8 * 1024 * 1024 * 1024 + 1;
        assert!(cfg.validate().is_err());

        let mut cfg = AnalysisConfig {
            max_archive_entries: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        cfg.max_archive_entries = 100_001;
        assert!(cfg.validate().is_err());

        let mut cfg = AnalysisConfig {
            max_archive_depth: 11,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        cfg.max_archive_depth = 0;
        cfg.validate().unwrap();

        let mut cfg = AnalysisConfig {
            max_analysis_secs: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        cfg.max_analysis_secs = 301;
        assert!(cfg.validate().is_err());

        let mut cfg = AnalysisConfig {
            concurrency: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        cfg.concurrency = 9;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn resolved_directories_only_exist_and_dedupe() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("watched");
        fs::create_dir_all(&a).unwrap();
        let missing = dir.path().join("missing");
        let cfg = MonitoringConfig {
            watch_default_dirs: false,
            extra_directories: vec![
                a.clone(),
                missing,
                a.clone(),
                PathBuf::from(a.to_string_lossy().to_uppercase()),
            ],
            ..MonitoringConfig::default()
        };
        let resolved = cfg.resolved_directories();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0], a);
        assert!(cfg.extra_directories.iter().all(|d| d.is_absolute()));

        let none = MonitoringConfig {
            watch_default_dirs: false,
            ..MonitoringConfig::default()
        };
        assert!(none.resolved_directories().is_empty());
    }

    #[test]
    fn process_monitoring_bounds_are_validated() {
        ProcessMonitoringConfig::default().validate().unwrap();
        let mut cfg = ProcessMonitoringConfig {
            poll_interval_ms: 999,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        cfg.poll_interval_ms = 60_001;
        assert!(cfg.validate().is_err());
        cfg.poll_interval_ms = 1000;
        cfg.max_processes = 99;
        assert!(cfg.validate().is_err());
        cfg.max_processes = 10_001;
        assert!(cfg.validate().is_err());
        cfg.max_processes = 100;
        cfg.validate().unwrap();
    }
}
