//! Thin, validated wrappers around `vodozemac`'s Olm implementation.
//!
//! Olm provides the 1:1 double ratchet (forward secrecy, post-compromise
//! security, replay rejection). We only convert between wire types and the
//! crate's keys.

use crate::{CryptoError, Result};
use parachat_proto::{Key32, Otk};
use vodozemac::olm::{Account, AccountPickle, OlmMessage, SessionConfig, SessionPickle};

/// Re-exported so callers can name session values returned by this module.
pub use vodozemac::olm::Session;

pub fn new_account() -> Account {
    Account::new()
}

pub fn identity_curve(account: &Account) -> Key32 {
    Key32(*account.curve25519_key().as_bytes())
}

pub fn identity_ed(account: &Account) -> Key32 {
    Key32(*account.ed25519_key().as_bytes())
}

/// Generate unpublished one-time keys and return them in wire form.
pub fn generate_otks(account: &mut Account, count: usize) -> Vec<Otk> {
    account.generate_one_time_keys(count);
    account
        .one_time_keys()
        .into_iter()
        .map(|(id, key)| Otk {
            id: String::from(id),
            key: Key32(*key.as_bytes()),
        })
        .collect()
}

pub fn mark_published(account: &mut Account) {
    account.mark_keys_as_published();
}

pub fn curve_from_key(key: &Key32) -> vodozemac::Curve25519PublicKey {
    vodozemac::Curve25519PublicKey::from(*key.as_bytes())
}

pub fn outbound_session(account: &Account, their_curve: &Key32, their_otk: &Key32) -> Session {
    account.create_outbound_session(
        SessionConfig::version_2(),
        curve_from_key(their_curve),
        curve_from_key(their_otk),
    )
}

/// Accept a pre-key message and return the new session plus the plaintext that
/// was carried inside it.
pub fn inbound_session(
    account: &mut Account,
    their_curve: &Key32,
    message: &OlmMessage,
) -> Result<(Session, Vec<u8>)> {
    let OlmMessage::PreKey(pre_key) = message else {
        return Err(CryptoError::Encoding(
            "inbound session requires a pre-key message".into(),
        ));
    };
    let result = account
        .create_inbound_session(curve_from_key(their_curve), pre_key)
        .map_err(|e| CryptoError::Encoding(format!("olm inbound: {e}")))?;
    Ok((result.session, result.plaintext))
}

/// Serialize an Olm message for the `SealedInner` header.
pub fn message_to_parts(message: OlmMessage) -> (u8, String) {
    let (kind, body) = message.to_parts();
    (kind as u8, body)
}

pub fn message_from_parts(kind: u8, body: &str) -> Result<OlmMessage> {
    OlmMessage::from_parts(kind as usize, body)
        .map_err(|e| CryptoError::Encoding(format!("olm message: {e}")))
}

/// Return the recipient one-time key referenced by a pre-key message, so the
/// receiver can retire it from its published bundle.
pub fn prekey_one_time_key(message: &OlmMessage) -> Option<Key32> {
    match message {
        OlmMessage::PreKey(pre_key) => Some(Key32(*pre_key.one_time_key().as_bytes())),
        OlmMessage::Normal(_) => None,
    }
}

pub fn account_to_pickle_bytes(account: &Account) -> Result<Vec<u8>> {
    let pickle: AccountPickle = account.pickle();
    let mut out = Vec::new();
    ciborium::into_writer(&pickle, &mut out)
        .map_err(|e| CryptoError::Encoding(format!("account pickle: {e}")))?;
    Ok(out)
}

pub fn account_from_pickle_bytes(bytes: &[u8]) -> Result<Account> {
    let pickle: AccountPickle = ciborium::from_reader(bytes)
        .map_err(|e| CryptoError::Encoding(format!("account pickle: {e}")))?;
    Ok(Account::from_pickle(pickle))
}

pub fn session_to_pickle_bytes(session: &Session) -> Result<Vec<u8>> {
    let pickle: SessionPickle = session.pickle();
    let mut out = Vec::new();
    ciborium::into_writer(&pickle, &mut out)
        .map_err(|e| CryptoError::Encoding(format!("session pickle: {e}")))?;
    Ok(out)
}

pub fn session_from_pickle_bytes(bytes: &[u8]) -> Result<Session> {
    let pickle: SessionPickle = ciborium::from_reader(bytes)
        .map_err(|e| CryptoError::Encoding(format!("session pickle: {e}")))?;
    Ok(Session::from_pickle(pickle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn olm_roundtrip() {
        let alice = new_account();
        let mut bob = new_account();
        let otks = generate_otks(&mut bob, 2);
        let otk = &otks[0];

        let mut alice_session = outbound_session(&alice, &identity_curve(&bob), &otk.key);
        let message = alice_session.encrypt(b"hello bob");
        let (kind, body) = message_to_parts(message);
        let parsed = message_from_parts(kind, &body).unwrap();

        let (mut bob_session, plaintext) =
            inbound_session(&mut bob, &identity_curve(&alice), &parsed).unwrap();
        assert_eq!(plaintext, b"hello bob");
        assert_eq!(alice_session.session_id(), bob_session.session_id());

        let reply = bob_session.encrypt(b"hello alice");
        let plain = alice_session.decrypt(&reply).unwrap();
        assert_eq!(plain, b"hello alice");
    }

    #[test]
    fn pickle_roundtrip() {
        let mut account = new_account();
        let bytes = account_to_pickle_bytes(&account).unwrap();
        let restored = account_from_pickle_bytes(&bytes).unwrap();
        assert_eq!(identity_curve(&account), identity_curve(&restored));
        let _ = account.generate_one_time_keys(1);
    }
}
