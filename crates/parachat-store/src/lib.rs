//! Passphrase-encrypted local state.
//!
//! Format (`PCST1`):
//!
//! ```text
//! magic "PCST1" | version u8 | salt[16] | m_cost u32 | t_cost u32 | p_cost u32
//!               | nonce[24] | XChaCha20-Poly1305(state)
//! ```
//!
//! The header is authenticated as AAD. Argon2id parameters are stored so that
//! future versions can raise the cost without breaking old files. The
//! passphrase is never stored, and the plaintext is wiped after a save.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use fs2::FileExt;
use rand::RngCore;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

const MAGIC: &[u8; 5] = b"PCST1";
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const M_COST: u32 = 19 * 1024;
const T_COST: u32 = 2;
const P_COST: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("io: {0}")]
    Io(String),
    #[error("not a ParaChat state file")]
    BadMagic,
    #[error("unsupported state version {0}")]
    Version(u8),
    #[error("state file is corrupt")]
    Corrupt,
    #[error("wrong passphrase or corrupt state")]
    Decrypt,
    #[error("crypto: {0}")]
    Crypto(String),
}

pub type Result<T> = std::result::Result<T, StoreError>;

fn io_err(e: std::io::Error) -> StoreError {
    StoreError::Io(e.to_string())
}

fn derive_key(
    passphrase: &[u8],
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<[u8; KEY_LEN]> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(KEY_LEN))
        .map_err(|e| StoreError::Crypto(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon
        .hash_password_into(passphrase, salt, &mut key)
        .map_err(|e| StoreError::Crypto(e.to_string()))?;
    Ok(key)
}

fn header_aad(salt: &[u8], m_cost: u32, t_cost: u32, p_cost: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(5 + 1 + SALT_LEN + 12);
    aad.extend_from_slice(MAGIC);
    aad.push(VERSION);
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&m_cost.to_le_bytes());
    aad.extend_from_slice(&t_cost.to_le_bytes());
    aad.extend_from_slice(&p_cost.to_le_bytes());
    aad
}

fn lock_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn backup_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

fn lock_exclusive(path: &Path) -> Result<File> {
    let lock = lock_path(path);
    if let Some(parent) = lock.parent() {
        std::fs::create_dir_all(parent).map_err(io_err)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock)
        .map_err(io_err)?;
    file.try_lock_exclusive()
        .map_err(|e| StoreError::Io(format!("state file is locked: {e}")))?;
    Ok(file)
}

#[cfg(unix)]
fn set_private(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_private(_path: &Path) {}

/// Load and decrypt state. Returns `None` when the file does not exist.
pub fn load(path: &Path, passphrase: &[u8]) -> Result<Option<Vec<u8>>> {
    let _lock = lock_exclusive(path)?;
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err(e)),
    };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(io_err)?;
    if bytes.len() < 5 + 1 + SALT_LEN + 12 + NONCE_LEN + 16 {
        return Err(StoreError::Corrupt);
    }
    if &bytes[..5] != MAGIC {
        return Err(StoreError::BadMagic);
    }
    if bytes[5] != VERSION {
        return Err(StoreError::Version(bytes[5]));
    }
    let mut offset = 6;
    let salt = &bytes[offset..offset + SALT_LEN];
    offset += SALT_LEN;
    let m_cost = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
    offset += 4;
    let t_cost = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
    offset += 4;
    let p_cost = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
    offset += 4;
    let nonce: [u8; NONCE_LEN] = bytes[offset..offset + NONCE_LEN].try_into().unwrap();
    offset += NONCE_LEN;
    let ciphertext = &bytes[offset..];

    let aad = header_aad(salt, m_cost, t_cost, p_cost);
    let mut key = derive_key(passphrase, salt, m_cost, t_cost, p_cost)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| StoreError::Crypto("xchacha".into()))?;
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| StoreError::Decrypt);
    key.zeroize();
    plaintext.map(Some)
}

/// Encrypt and atomically replace state. A `.bak` copy of the previous state is
/// kept so a crash during rename cannot destroy the only copy.
pub fn save(path: &Path, passphrase: &[u8], plaintext: &[u8]) -> Result<()> {
    let _lock = lock_exclusive(path)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(io_err)?;
    }

    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let aad = header_aad(&salt, M_COST, T_COST, P_COST);
    let mut key = derive_key(passphrase, &salt, M_COST, T_COST, P_COST)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| StoreError::Crypto("xchacha".into()))?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| StoreError::Crypto("encrypt failed".into()))?;
    key.zeroize();

    let mut header = Vec::with_capacity(5 + 1 + SALT_LEN + 12 + NONCE_LEN);
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&M_COST.to_le_bytes());
    header.extend_from_slice(&T_COST.to_le_bytes());
    header.extend_from_slice(&P_COST.to_le_bytes());
    header.extend_from_slice(&nonce);

    let tmp = {
        let mut os = path.as_os_str().to_os_string();
        os.push(".tmp");
        PathBuf::from(os)
    };
    {
        let mut file = File::create(&tmp).map_err(io_err)?;
        file.write_all(&header).map_err(io_err)?;
        file.write_all(&ciphertext).map_err(io_err)?;
        file.sync_all().map_err(io_err)?;
    }
    set_private(&tmp);

    if path.exists() {
        let _ = std::fs::copy(path, backup_path(path));
    }
    // On Windows `rename` fails if the destination exists; remove first. The
    // backup above makes this safe enough for a crash window.
    #[cfg(windows)]
    if path.exists() {
        std::fs::remove_file(path).map_err(io_err)?;
    }
    std::fs::rename(&tmp, path).map_err(io_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_wrong_passphrase() {
        let dir = std::env::temp_dir().join(format!("pc-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.pc");
        let secret = b"the quick brown fox";
        save(&path, b"correct horse", secret).unwrap();
        let loaded = load(&path, b"correct horse").unwrap().unwrap();
        assert_eq!(loaded.as_slice(), secret);
        assert!(matches!(load(&path, b"wrong"), Err(StoreError::Decrypt)));
        // A tampered ciphertext must also fail authentication.
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        assert!(load(&path, b"correct horse").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
