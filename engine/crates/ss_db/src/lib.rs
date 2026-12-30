//! SQLite storage layer for the SecretShadow engine.
//!
//! * [`migrations`] applies embedded, versioned schema migrations.
//! * [`store::Db`] is the single write/read entry point used by the engine.
//!
//! Concurrency model: one `rusqlite::Connection` guarded by a mutex (SQLite
//! WAL mode allows concurrent UI readers via separate connections later). The
//! engine is the only writer.

pub mod error;
pub mod files;
pub mod migrations;
pub mod processes;
pub mod quarantine;
pub mod risk;
pub mod store;

pub use error::{DbError, Result};
pub use files::{
    FileAnalysisFilter, FileAnalysisPage, FileAnalysisRecord, FileAnalysisSummary, FileHashRecord,
    FileRecord, FileUpsert, NewFileAnalysis, NewFileHash,
};
pub use store::{Db, DbHealth, EventFilter, MAX_EVENT_PAGE_LIMIT};
