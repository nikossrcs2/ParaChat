use serde::de::{self, Deserialize, Deserializer, Visitor};
use serde::{Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, thiserror::Error)]
pub enum IdError {
    #[error("expected {expected} hex characters, got {got}")]
    Length { expected: usize, got: usize },
    #[error("invalid hex: {0}")]
    Hex(String),
}

macro_rules! fixed_bytes {
    ($name:ident, $len:expr) => {
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            pub const LEN: usize = $len;

            pub fn new(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            pub fn from_slice(bytes: &[u8]) -> Result<Self, IdError> {
                let arr: [u8; $len] = bytes.try_into().map_err(|_| IdError::Length {
                    expected: $len,
                    got: bytes.len(),
                })?;
                Ok(Self(arr))
            }

            pub fn to_hex(&self) -> String {
                hex::encode(self.0)
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self([0u8; $len])
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_hex())
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.to_hex())
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                if s.len() != $len * 2 {
                    return Err(IdError::Length {
                        expected: $len * 2,
                        got: s.len(),
                    });
                }
                let bytes = hex::decode(s).map_err(|e| IdError::Hex(e.to_string()))?;
                Self::from_slice(&bytes)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.to_hex())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct HexVisitor;
                impl<'de> Visitor<'de> for HexVisitor {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        write!(f, "{} hex characters", $len * 2)
                    }
                    fn visit_str<E: de::Error>(self, v: &str) -> Result<$name, E> {
                        v.parse().map_err(E::custom)
                    }
                }
                deserializer.deserialize_str(HexVisitor)
            }
        }
    };
}

macro_rules! random_16 {
    ($name:ident) => {
        impl $name {
            pub fn random() -> Self {
                use rand::RngCore;
                let mut bytes = [0u8; 16];
                rand::thread_rng().fill_bytes(&mut bytes);
                Self(bytes)
            }
        }
    };
}

pub type AccountId = Id16;
macro_rules! id16 {
    ($name:ident) => {
        fixed_bytes!($name, 16);
        random_16!($name);
    };
}

id16!(Id16);
id16!(MailboxId);
id16!(DeviceId);
id16!(MsgId);
id16!(GroupId);
id16!(Hex16);

fixed_bytes!(Key32, 32);
fixed_bytes!(Sig64, 64);

impl Key32 {
    pub fn random() -> Self {
        use rand::RngCore;
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self(bytes)
    }
}

impl Key32 {
    pub fn zero() -> Self {
        Self([0u8; 32])
    }
}

impl Sig64 {
    pub fn zero() -> Self {
        Self([0u8; 64])
    }
}

/// Account UID is the truncated hash of the master public key. It is
/// self-certifying: no server-side name directory exists.
pub fn account_id_from_master(master_pub: &[u8]) -> AccountId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ParaChat-account-v1");
    hasher.update(master_pub);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    Id16(out)
}

/// Device ID is the truncated hash of the device Ed25519 public key.
pub fn device_id_from_ed25519(ed25519_pub: &[u8]) -> DeviceId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ParaChat-device-v1");
    hasher.update(ed25519_pub);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    DeviceId(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_roundtrip_hex() {
        let id = MsgId::random();
        let text = id.to_string();
        assert_eq!(text.len(), 32);
        assert_eq!(text.parse::<MsgId>().unwrap(), id);
    }

    #[test]
    fn rejects_short_ids() {
        assert!("abcd".parse::<AccountId>().is_err());
    }

    #[test]
    fn account_id_matches_reference_vector() {
        // Shared with the Android prototype's ParaChatCrypto.deriveAccountId
        // (mobile/android CryptoTest) so the two implementations cannot drift.
        let master_pub: [u8; 32] = core::array::from_fn(|i| i as u8);
        assert_eq!(
            account_id_from_master(&master_pub).to_hex(),
            "bdb11d9d72cffc59a8c713a250b7f6db"
        );
    }
}
