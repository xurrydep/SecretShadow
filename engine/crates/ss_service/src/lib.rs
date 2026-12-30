//! SecretShadow engine service crate.
//!
//! Exposed as a library so integration tests can drive the same engine
//! runtime that the `secretshadow-engine` binary runs.

pub mod analysis_service;
pub mod cli;
pub mod handler;
pub mod process_service;
pub mod risk_service;
pub mod runtime;
pub mod service;
