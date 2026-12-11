//! ParaChat wire types and validation.
//!
//! Nothing in this crate performs cryptography beyond hashing. It defines the
//! exact bytes that cross the wire so that the client and relay cannot drift.

pub mod api;
pub mod bundle;
pub mod envelope;
pub mod ids;
pub mod pad;
pub mod payload;
pub mod pow;
pub mod types;

pub use api::*;
pub use bundle::*;
pub use envelope::*;
pub use ids::*;
pub use payload::*;
pub use types::*;

use serde::de::DeserializeOwned;
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

/// Wire protocol version. Unknown versions are rejected, never guessed.
pub const PROTOCOL_VERSION: u8 = 1;

/// Epoch length in seconds. Epoch keys rotate hourly.
pub const EPOCH_SECS: u64 = 3600;

#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    #[error("cbor: {0}")]
    Cbor(String),
    #[error("invalid id: {0}")]
    Id(#[from] IdError),
    #[error("invalid value: {0}")]
    Invalid(String),
    #[error("size limit exceeded")]
    TooLarge,
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u8),
}

pub type Result<T> = std::result::Result<T, ProtoError>;

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn epoch_of(t: u64) -> u32 {
    (t / EPOCH_SECS) as u32
}

pub fn current_epoch() -> u32 {
    epoch_of(now_unix())
}

/// Hash an authentication bearer token for storage. The server never stores the
/// token itself, only this digest.
pub fn auth_hash(token: &[u8]) -> Key32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ParaChat-auth-v1");
    hasher.update(token);
    Key32(*hasher.finalize().as_bytes())
}

pub fn to_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).map_err(|e| ProtoError::Cbor(e.to_string()))?;
    Ok(out)
}

pub fn from_cbor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    // `ciborium` tolerates trailing bytes; reject them explicitly so an
    // attacker cannot smuggle a second object past validation.
    let mut cursor = std::io::Cursor::new(bytes);
    let value = ciborium::from_reader(&mut cursor).map_err(|e| ProtoError::Cbor(e.to_string()))?;
    if (cursor.position() as usize) != bytes.len() {
        return Err(ProtoError::Invalid(
            "trailing bytes after cbor value".into(),
        ));
    }
    Ok(value)
}

/// Constant-time equality for MACs and short secrets.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
