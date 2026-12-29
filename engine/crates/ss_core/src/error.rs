//! Core error type.

/// Errors produced by `ss_core` primitives.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("invalid configuration: {0}")]
    Config(String),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Convenience result alias for `ss_core`.
pub type Result<T> = std::result::Result<T, CoreError>;
