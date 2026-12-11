//! ParaChat relay library. The `parachat-server` binary is a thin wrapper; the
//! library is exposed so integration tests can run an in-process relay.

pub mod config;
pub mod db;
pub mod error;
pub mod limits;
pub mod routes;
pub mod state;

pub use config::{example_config, Config};
pub use error::ApiError;
pub use state::AppState;
