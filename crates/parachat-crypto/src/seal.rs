use crate::keys::{random_nonce_24, random_seed};
use crate::{CryptoError, Result};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use parachat_proto::{Key32, MailboxId, MsgId, PROTOCOL_VERSION};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

const MAGIC: &[u8; 4] = b"PCS1";
const HEADER: usize = 4 + 32 + 24;
const TAG: usize = 16;

pub fn envelope_aad(v: u8, mailbox: &MailboxId, msg_id: &MsgId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(40);
    aad.extend_from_slice(b"ParaChat-envelope-v1");
    aad.push(v);
    aad.extend_from_slice(mailbox.as_bytes());
    aad.extend_from_slice(msg_id.as_bytes());
    aad
}

fn derive_key(shared: &[u8; 32], recipient: &Key32, eph: &Key32) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"ParaChat-seal-v1"), shared);
    let mut info = [0u8; 64];
    info[..32].copy_from_slice(recipient.as_bytes());
    info[32..].copy_from_slice(eph.as_bytes());
    let mut key = [0u8; 32];
    hk.expand(&info, &mut key)
        .expect("32 bytes is a valid hkdf length");
    key
}

/// Seal an inner payload to a recipient device's X25519 seal key. The relay
/// sees only opaque bytes; the sender identity is inside.
pub fn seal(
    recipient_seal: &Key32,
    mailbox: &MailboxId,
    msg_id: &MsgId,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let recipient = PublicKey::from(*recipient_seal.as_bytes());
    let eph_secret = StaticSecret::from(random_seed());
    let eph_public = PublicKey::from(&eph_secret);
    let shared = eph_secret.diffie_hellman(&recipient);
    let mut key = derive_key(
        shared.as_bytes(),
        recipient_seal,
        &Key32(eph_public.to_bytes()),
    );

    let nonce = random_nonce_24();
    let aad = envelope_aad(PROTOCOL_VERSION, mailbox, msg_id);
    let cipher =
        XChaCha20Poly1305::new_from_slice(&key).map_err(|_| CryptoError::Key("xchacha".into()))?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Encrypt)?;
    key.zeroize();

    let mut out = Vec::with_capacity(HEADER + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(eph_public.as_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Open a sealed body with our device seal secret.
pub fn open(
    our_seal: &[u8; 32],
    mailbox: &MailboxId,
    msg_id: &MsgId,
    body: &[u8],
) -> Result<Vec<u8>> {
    if body.len() < HEADER + TAG {
        return Err(CryptoError::Encoding("sealed body too short".into()));
    }
    if &body[..4] != MAGIC {
        return Err(CryptoError::Encoding("bad sealed body magic".into()));
    }
    let eph_bytes: [u8; 32] = body[4..36].try_into().expect("length checked");
    let nonce: [u8; 24] = body[36..60].try_into().expect("length checked");
    let ciphertext = &body[60..];

    let secret = StaticSecret::from(*our_seal);
    let recipient_public = PublicKey::from(&secret);
    let eph_public = PublicKey::from(eph_bytes);
    let shared = secret.diffie_hellman(&eph_public);
    let mut key = derive_key(
        shared.as_bytes(),
        &Key32(recipient_public.to_bytes()),
        &Key32(eph_bytes),
    );

    let aad = envelope_aad(PROTOCOL_VERSION, mailbox, msg_id);
    let cipher =
        XChaCha20Poly1305::new_from_slice(&key).map_err(|_| CryptoError::Key("xchacha".into()))?;
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Decrypt)?;
    key.zeroize();
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let secret = random_seed();
        let public = Key32(x25519_dalek::PublicKey::from(&StaticSecret::from(secret)).to_bytes());
        let mailbox = MailboxId::random();
        let msg_id = MsgId::random();
        let body = seal(&public, &mailbox, &msg_id, b"hello").unwrap();
        assert_eq!(open(&secret, &mailbox, &msg_id, &body).unwrap(), b"hello");
        // A different message id must fail the AAD check.
        assert!(open(&secret, &mailbox, &MsgId::random(), &body).is_err());
        // Tampering must fail.
        let mut bad = body.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(open(&secret, &mailbox, &msg_id, &bad).is_err());
    }
}
