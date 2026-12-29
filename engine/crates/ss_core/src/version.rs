//! Version and product identity constants.

/// Engine crate version (from Cargo.toml).
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// IPC protocol version. Must match `SecretShadow.Contracts.IpcProtocol.Version` (.NET).
pub const PROTOCOL_VERSION: u32 = 1;

/// Windows service name used with the Service Control Manager.
pub const SERVICE_NAME: &str = "SecretShadowEngine";

/// Human readable service display name.
pub const SERVICE_DISPLAY_NAME: &str = "SecretShadow Engine";

/// Default local named pipe used for engine <-> desktop communication.
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\SecretShadow.Engine";

/// Prefix that every local named pipe path must start with.
pub const PIPE_PREFIX: &str = r"\\.\pipe\";

/// Sub-directory created under `%ProgramData%` for engine state.
pub const DATA_DIR_NAME: &str = "SecretShadow";

/// Default config file name inside the data directory.
pub const CONFIG_FILE_NAME: &str = "config.json";

/// Default SQLite database file name inside the data directory.
pub const DATABASE_FILE_NAME: &str = "secretshadow.db";

/// Default log directory inside the data directory.
pub const LOG_DIR_NAME: &str = "logs";

/// Environment variable that overrides the data directory.
pub const ENV_DATA_DIR: &str = "SECRETSHADOW_DATA_DIR";

/// Environment variable that overrides the log filter (tracing `EnvFilter` syntax).
pub const ENV_LOG_FILTER: &str = "SECRETSHADOW_LOG";
