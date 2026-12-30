//! Engine <-> desktop IPC over a local named pipe.
//!
//! Wire format: newline-delimited JSON (one JSON object per line, UTF-8).
//! * Request:  `{"v":1,"id":"<uuid>","command":"ping","payload":{...}}`
//! * Response: `{"v":1,"id":"<uuid>","ok":true,"payload":{...}}`
//! * Error:    `{"v":1,"id":"<uuid>","ok":false,"error":{"code":"...","message":"..."}}`
//!
//! The pipe is created with an explicit DACL (`DEFAULT_PIPE_SDDL`): SYSTEM and
//! Administrators get full access, interactive logon sessions get read/write.
//! Remote clients are rejected (`PIPE_REJECT_REMOTE_CLIENTS`).

#![cfg(windows)]

pub mod error;
pub mod protocol;
pub mod security;
pub mod server;

pub use error::IpcError;
pub use protocol::{
    ClientContext, EngineEventEnvelope, ErrorBody, PROTOCOL_VERSION, Request, Response, commands,
    error_codes,
};
pub use server::{CommandHandler, ConnectionStats, IpcLimits, IpcServer};
