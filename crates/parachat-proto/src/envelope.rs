use crate::ids::{AccountId, DeviceId, Key32, MailboxId, MsgId};
use crate::{from_cbor, to_cbor, Result, PROTOCOL_VERSION};
use serde::{Deserialize, Serialize};

/// The only plaintext structure the relay ever stores. It does not contain a
/// sender, a message type, a group, or a filename.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u8,
    pub mailbox: MailboxId,
    pub msg_id: MsgId,
    pub body: Vec<u8>,
}

impl Envelope {
    pub fn new(mailbox: MailboxId, msg_id: MsgId, body: Vec<u8>) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            mailbox,
            msg_id,
            body,
        }
    }

    /// Associated data binds a ciphertext to its routing metadata. The relay
    /// cannot check this, but recipients can.
    pub fn aad(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(40);
        out.extend_from_slice(b"ParaChat-envelope-v1");
        out.push(self.v);
        out.extend_from_slice(self.mailbox.as_bytes());
        out.extend_from_slice(self.msg_id.as_bytes());
        out
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        to_cbor(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        from_cbor(bytes)
    }

    pub fn validate(&self) -> Result<()> {
        if self.v != PROTOCOL_VERSION {
            return Err(crate::ProtoError::UnsupportedVersion(self.v));
        }
        if self.body.is_empty() {
            return Err(crate::ProtoError::Invalid("empty envelope body".into()));
        }
        Ok(())
    }
}

/// Encrypted sender header. This lives *inside* the sealed-sender layer, so the
/// relay never sees the sender's account or device.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SealedInner {
    pub v: u8,
    pub sender_account: AccountId,
    pub sender_device: DeviceId,
    /// Sender's Olm Curve25519 identity key, needed to establish a session.
    pub sender_curve: Key32,
    /// Sender's Ed25519 device key, retained for auditing against the bundle.
    pub sender_ed: Key32,
    /// 0 = pre-key message, 1 = normal Olm message.
    pub olm_type: u8,
    pub olm: String,
}

impl SealedInner {
    pub fn encode(&self) -> Result<Vec<u8>> {
        to_cbor(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let value: Self = from_cbor(bytes)?;
        if value.v != PROTOCOL_VERSION {
            return Err(crate::ProtoError::UnsupportedVersion(value.v));
        }
        if value.olm_type > 1 {
            return Err(crate::ProtoError::Invalid("bad olm message type".into()));
        }
        Ok(value)
    }
}
