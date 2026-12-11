//! Thin wrappers around `vodozemac`'s Megolm group ratchet.

use crate::{CryptoError, Result};
use vodozemac::megolm::{
    GroupSession, GroupSessionPickle, InboundGroupSession, InboundGroupSessionPickle,
    MegolmMessage, SessionConfig, SessionKey,
};

pub fn new_outbound_session() -> GroupSession {
    GroupSession::new(SessionConfig::version_1())
}

pub fn session_key_base64(session: &GroupSession) -> String {
    session.session_key().to_base64()
}

pub fn inbound_from_key(session_key_b64: &str) -> Result<InboundGroupSession> {
    let key = SessionKey::from_base64(session_key_b64)
        .map_err(|e| CryptoError::Encoding(format!("megolm session key: {e}")))?;
    Ok(InboundGroupSession::new(&key, SessionConfig::version_1()))
}

pub fn encrypt(session: &mut GroupSession, plaintext: &[u8]) -> Vec<u8> {
    session.encrypt(plaintext).to_bytes()
}

pub fn decrypt(session: &mut InboundGroupSession, ciphertext: &[u8]) -> Result<(Vec<u8>, u32)> {
    let message = MegolmMessage::from_bytes(ciphertext)
        .map_err(|e| CryptoError::Encoding(format!("megolm message: {e}")))?;
    let decrypted = session
        .decrypt(&message)
        .map_err(|_| CryptoError::Decrypt)?;
    Ok((decrypted.plaintext, decrypted.message_index))
}

pub fn outbound_to_pickle_bytes(session: &GroupSession) -> Result<Vec<u8>> {
    let pickle: GroupSessionPickle = session.pickle();
    let mut out = Vec::new();
    ciborium::into_writer(&pickle, &mut out)
        .map_err(|e| CryptoError::Encoding(format!("group pickle: {e}")))?;
    Ok(out)
}

pub fn outbound_from_pickle_bytes(bytes: &[u8]) -> Result<GroupSession> {
    let pickle: GroupSessionPickle = ciborium::from_reader(bytes)
        .map_err(|e| CryptoError::Encoding(format!("group pickle: {e}")))?;
    Ok(GroupSession::from_pickle(pickle))
}

pub fn inbound_to_pickle_bytes(session: &InboundGroupSession) -> Result<Vec<u8>> {
    let pickle: InboundGroupSessionPickle = session.pickle();
    let mut out = Vec::new();
    ciborium::into_writer(&pickle, &mut out)
        .map_err(|e| CryptoError::Encoding(format!("inbound pickle: {e}")))?;
    Ok(out)
}

pub fn inbound_from_pickle_bytes(bytes: &[u8]) -> Result<InboundGroupSession> {
    let pickle: InboundGroupSessionPickle = ciborium::from_reader(bytes)
        .map_err(|e| CryptoError::Encoding(format!("inbound pickle: {e}")))?;
    Ok(InboundGroupSession::from_pickle(pickle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn megolm_roundtrip() {
        let mut outbound = new_outbound_session();
        let key = session_key_base64(&outbound);
        let mut inbound = inbound_from_key(&key).unwrap();
        let ciphertext = encrypt(&mut outbound, b"group hello");
        let (plain, index) = decrypt(&mut inbound, &ciphertext).unwrap();
        assert_eq!(plain, b"group hello");
        assert_eq!(index, 0);
    }

    #[test]
    fn rejects_tampering() {
        let mut outbound = new_outbound_session();
        let key = session_key_base64(&outbound);
        let mut inbound = inbound_from_key(&key).unwrap();
        let mut ciphertext = encrypt(&mut outbound, b"group hello");
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 1;
        assert!(decrypt(&mut inbound, &ciphertext).is_err());
    }
}
