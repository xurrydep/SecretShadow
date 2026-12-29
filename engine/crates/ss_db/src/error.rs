//! Database error type.

/// Errors returned by the storage layer.
#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("migration {version} ({name}) failed: {reason}")]
    Migration {
        version: i64,
        name: String,
        reason: String,
    },

    #[error("database mutex poisoned")]
    Poisoned,

    #[error("invalid data in database: {0}")]
    Data(String),
}

/// Convenience result alias for `ss_db`.
pub type Result<T> = std::result::Result<T, DbError>;
