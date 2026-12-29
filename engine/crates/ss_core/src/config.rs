//! Engine configuration: defaults, validation and JSON persistence.
//!
//! The config file lives in the engine data directory (default
//! `%ProgramData%\SecretShadow\config.json`). Missing files are created with
//! defaults on first load. Unknown fields are rejected so that typos in
//! security-relevant settings never get silently ignored.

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

/// Root engine configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EngineConfig {
    pub ipc: IpcConfig,
    pub database: DatabaseConfig,
    pub logging: LoggingConfig,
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
}
