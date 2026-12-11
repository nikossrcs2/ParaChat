use crate::ids::{AccountId, GroupId, Key32, MsgId};
use crate::{from_cbor, to_cbor, ProtoError, Result, PROTOCOL_VERSION};
use serde::{Deserialize, Serialize};

/// Authenticated application payload. This is the plaintext handed to Olm.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Payload {
    pub v: u8,
    pub sent_at: u64,
    pub epoch: u32,
    pub kind: PayloadKind,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PayloadKind {
    Text {
        text: String,
    },
    /// A file attachment. The ciphertext lives on the relay under
    /// `attachment`; the key and metadata are only visible to the recipient
    /// inside this end-to-end encrypted payload.
    File {
        file: FileMeta,
        #[serde(default)]
        caption: String,
    },
    GroupText {
        group: GroupId,
        session_id: String,
        #[serde(with = "serde_bytes")]
        megolm: Vec<u8>,
    },
    GroupKey {
        group: GroupId,
        name: String,
        creator: AccountId,
        session_id: String,
        session_key: String,
        members: Vec<AccountId>,
    },
    VerifyRequest {
        #[serde(with = "serde_bytes")]
        nonce: [u8; 16],
    },
    VerifyResponse {
        #[serde(with = "serde_bytes")]
        nonce: [u8; 16],
        accept: bool,
    },
}

/// Metadata and decryption material for an encrypted file attachment.
///
/// The relay only sees the random `attachment` id and ciphertext size. The
/// filename, MIME type and key never leave this authenticated payload.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileMeta {
    pub attachment: MsgId,
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub key: Key32,
    /// 24-byte XChaCha20-Poly1305 nonce, hex encoded.
    pub nonce: String,
}

impl FileMeta {
    pub fn validate(&self) -> Result<()> {
        if self.name.is_empty() || self.name.len() > 255 {
            return Err(ProtoError::Invalid(
                "file name must be 1..=255 bytes".into(),
            ));
        }
        if self.mime.len() > 255 {
            return Err(ProtoError::Invalid("file MIME type is too long".into()));
        }
        if self.size == 0 || self.size > 1024 * 1024 * 1024 {
            return Err(ProtoError::TooLarge);
        }
        if self.nonce.len() != 48 || hex::decode(&self.nonce).map(|v| v.len()) != Ok(24) {
            return Err(ProtoError::Invalid(
                "file nonce must be 24 bytes of hex".into(),
            ));
        }
        Ok(())
    }
}

impl Payload {
    pub fn new(epoch: u32, kind: PayloadKind) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            sent_at: crate::now_unix(),
            epoch,
            kind,
        }
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        to_cbor(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let value: Self = from_cbor(bytes)?;
        if value.v != PROTOCOL_VERSION {
            return Err(crate::ProtoError::UnsupportedVersion(value.v));
        }
        // Hard bounds prevent a malicious peer from making the client allocate
        // absurd strings from otherwise valid CBOR.
        if let PayloadKind::Text { text } = &value.kind {
            if text.len() > 64 * 1024 {
                return Err(crate::ProtoError::TooLarge);
            }
        }
        if let PayloadKind::File { file, caption } = &value.kind {
            if caption.len() > 64 * 1024 {
                return Err(crate::ProtoError::TooLarge);
            }
            file.validate()?;
        }
        if let PayloadKind::GroupKey {
            name,
            session_key,
            session_id,
            members,
            ..
        } = &value.kind
        {
            if name.len() > 1024
                || session_key.len() > 4096
                || session_id.len() > 256
                || members.len() > 4096
            {
                return Err(crate::ProtoError::TooLarge);
            }
        }
        if let PayloadKind::GroupText { megolm, .. } = &value.kind {
            if megolm.len() > 1024 * 1024 {
                return Err(crate::ProtoError::TooLarge);
            }
        }
        Ok(value)
    }
}

/// Plaintext that is encrypted *inside* a Megolm group message. Binding the
/// group id and sender prevents a member from replaying a message into another
/// group or claiming another author.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupInner {
    pub v: u8,
    pub group: GroupId,
    pub sender: AccountId,
    pub sent_at: u64,
    pub text: String,
    /// Present when this group message carries an attachment.
    #[serde(default)]
    pub file: Option<FileMeta>,
}

impl GroupInner {
    pub fn encode(&self) -> Result<Vec<u8>> {
        to_cbor(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let value: Self = from_cbor(bytes)?;
        if value.v != PROTOCOL_VERSION {
            return Err(crate::ProtoError::UnsupportedVersion(value.v));
        }
        if value.text.len() > 64 * 1024 {
            return Err(crate::ProtoError::TooLarge);
        }
        if let Some(file) = &value.file {
            file.validate()?;
        }
        Ok(value)
    }
}
