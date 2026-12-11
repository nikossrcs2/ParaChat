use crate::{CryptoError, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use parachat_proto::{Key32, Sig64};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

pub fn master_from_seed(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed)
}

pub fn device_ed_from_seed(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed)
}

pub fn device_x_from_seed(seed: &[u8; 32]) -> StaticSecret {
    StaticSecret::from(*seed)
}

pub fn ed_public(key: &SigningKey) -> Key32 {
    Key32(key.verifying_key().to_bytes())
}

pub fn x_public(key: &StaticSecret) -> Key32 {
    Key32(PublicKey::from(key).to_bytes())
}

pub fn sign(key: &SigningKey, message: &[u8]) -> Sig64 {
    Sig64(key.sign(message).to_bytes())
}

pub fn verify(public: &Key32, message: &[u8], signature: &Sig64) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(public.as_bytes()) else {
        return false;
    };
    let sig = Signature::from_bytes(signature.as_bytes());
    key.verify_strict(message, &sig).is_ok()
}

pub fn verifying_key(public: &Key32) -> Result<VerifyingKey> {
    VerifyingKey::from_bytes(public.as_bytes())
        .map_err(|e| CryptoError::Key(format!("ed25519: {e}")))
}

/// Generate 32 random bytes with the OS CSPRNG.
pub fn random_seed() -> [u8; 32] {
    use rand::RngCore;
    let mut out = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

pub fn random_nonce_24() -> [u8; 24] {
    use rand::RngCore;
    let mut out = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

/// Zeroize a secret byte array in place.
pub fn wipe(bytes: &mut [u8; 32]) {
    bytes.zeroize();
}
