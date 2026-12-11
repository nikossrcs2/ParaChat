//! ParaChat cryptography.
//!
//! We never invent primitives. Identity/epoch logic composes audited crates;
//! message confidentiality and forward secrecy come from `vodozemac`'s Olm and
//! Megolm implementations.

pub mod aead;
pub mod bundle;
pub mod epoch;
pub mod keys;
pub mod megolm;
pub mod olm;
pub mod sas;
pub mod seal;

pub use bundle::{
    build_account_bundle, merge_bundles, verify_bundle, verify_bundle_signatures, VerifiedBundle,
};
pub use epoch::EpochChain;
pub use keys::{
    device_ed_from_seed, device_x_from_seed, ed_public, master_from_seed, sign, verify, x_public,
};

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("invalid key: {0}")]
    Key(String),
    #[error("signature verification failed")]
    Signature,
    #[error("decryption failed")]
    Decrypt,
    #[error("encryption failed")]
    Encrypt,
    #[error("invalid encoding: {0}")]
    Encoding(String),
    #[error("epoch regression: local epoch {local}, requested {requested}")]
    EpochRegression { local: u32, requested: u32 },
    #[error("epoch jump too large: {0}")]
    EpochJump(u32),
    #[error("bundle is stale or from the future (epoch {epoch}, local {local})")]
    EpochWindow { epoch: u32, local: u32 },
    #[error("account id does not match master key")]
    AccountMismatch,
    #[error("device id does not match device key")]
    DeviceMismatch,
    #[error("pinned master key mismatch")]
    PinMismatch,
    #[error("proto: {0}")]
    Proto(#[from] parachat_proto::ProtoError),
}

pub type Result<T> = std::result::Result<T, CryptoError>;
