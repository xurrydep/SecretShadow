//! IPC error type.

/// Errors returned by the IPC server/security helpers.
#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("ipc i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("ipc security error: {0}")]
    Security(String),

    #[error("ipc protocol error: {0}")]
    Protocol(String),
}
