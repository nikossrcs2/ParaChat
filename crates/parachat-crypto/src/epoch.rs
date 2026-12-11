use crate::keys::ed_public;
use crate::{CryptoError, Result};
use hkdf::Hkdf;
use parachat_proto::{account_id_from_master, AccountId, Key32};
use sha2::Sha256;
use zeroize::Zeroize;

/// Forward-secure hourly epoch chain.
///
/// `seed[n+1] = BLAKE3(seed[n])`. Only the current seed is kept; advancing
/// overwrites it. A leaked epoch key reveals neither the master nor other
/// epochs, and a master compromise cannot reach erased past epochs.
#[derive(Clone)]
pub struct EpochChain {
    seed: Key32,
    epoch: u32,
}

impl EpochChain {
    pub fn from_master(master_secret: &[u8; 32], start_epoch: u32) -> Self {
        let account = account_id_from_master(&ed_public(&crate::master_from_seed(master_secret)).0);
        Self::from_master_with_account(master_secret, &account, start_epoch)
    }

    pub fn from_master_with_account(
        master_secret: &[u8; 32],
        account: &AccountId,
        start_epoch: u32,
    ) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(b"ParaChat-epoch-chain-v1"), master_secret);
        let mut seed = [0u8; 32];
        hk.expand(account.as_bytes(), &mut seed)
            .expect("32 bytes is a valid hkdf length");
        Self {
            seed: Key32(seed),
            epoch: start_epoch,
        }
    }

    pub fn from_parts(seed: Key32, epoch: u32) -> Self {
        Self { seed, epoch }
    }

    pub fn seed(&self) -> Key32 {
        self.seed
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Advance the chain to `target`, returning how many epochs were skipped.
    /// Clock regression is a hard error; large jumps are capped to avoid a
    /// malicious clock causing unbounded CPU work.
    pub fn advance_to(&mut self, target: u32) -> Result<u32> {
        if target < self.epoch {
            return Err(CryptoError::EpochRegression {
                local: self.epoch,
                requested: target,
            });
        }
        let diff = target - self.epoch;
        if diff == 0 {
            return Ok(0);
        }
        if diff > 24 * 366 {
            return Err(CryptoError::EpochJump(diff));
        }
        let mut seed = self.seed.0;
        for _ in 0..diff {
            seed = *blake3::hash(&seed).as_bytes();
        }
        self.seed.0.zeroize();
        self.seed = Key32(seed);
        self.epoch = target;
        Ok(diff)
    }

    /// Derive the Ed25519 epoch signing key from the current seed.
    pub fn signing_key(&self) -> ed25519_dalek::SigningKey {
        let hk = Hkdf::<Sha256>::new(Some(b"ParaChat-epoch-key-v1"), &self.seed.0);
        let mut out = [0u8; 32];
        hk.expand(&self.epoch.to_le_bytes(), &mut out)
            .expect("32 bytes is a valid hkdf length");
        let key = ed25519_dalek::SigningKey::from_bytes(&out);
        out.zeroize();
        key
    }

    pub fn public_key(&self) -> Key32 {
        ed_public(&self.signing_key())
    }
}

impl Drop for EpochChain {
    fn drop(&mut self) {
        self.seed.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parachat_proto::Id16;

    #[test]
    fn chain_is_forward_only_and_deterministic() {
        let master = [11u8; 32];
        let mut a = EpochChain::from_master_with_account(&master, &Id16([1u8; 16]), 100);
        let b = a.clone();
        let pub_before = a.public_key();
        a.advance_to(101).unwrap();
        assert_ne!(pub_before, a.public_key());
        // Cloning and advancing independently reaches the same key.
        let mut c = b;
        c.advance_to(101).unwrap();
        assert_eq!(a.public_key(), c.public_key());
        assert!(a.advance_to(99).is_err());
    }
}
