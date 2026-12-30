//! SecretShadow engine core primitives shared by all engine crates.
//!
//! This crate intentionally contains no Windows API calls and no analysis logic;
//! it only holds configuration, error, logging and shared domain model
//! definitions (events, severity and explainable findings).

pub mod analysis;
pub mod config;
pub mod error;
pub mod logging;
pub mod model;
pub mod version;
