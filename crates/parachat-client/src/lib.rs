//! ParaChat client library.
//!
//! The CLI is deliberately thin; all protocol operations live here so the
//! integration harness can drive three independent nodes in-process.

pub mod api;
pub mod app;
pub mod lock;
pub mod paths;
pub mod qr;
pub mod state;

pub use state::{Client, State};
