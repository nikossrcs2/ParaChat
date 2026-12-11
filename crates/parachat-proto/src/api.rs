use crate::ids::{AccountId, Key32, MailboxId, MsgId, Sig64};
use crate::pow::PowSolution;
use crate::types::Tier;
use crate::{to_cbor, Result, PROTOCOL_VERSION};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PowRequest {
    pub purpose: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub v: u8,
    pub account: AccountId,
    pub master_pub: Key32,
    pub mailbox: MailboxId,
    pub auth_hash: Key32,
    pub tier: Tier,
    pub issued_at: u64,
    pub sig: Sig64,
    pub pow: PowSolution,
}

#[derive(Serialize)]
struct RegisterTbs<'a> {
    v: u8,
    account: &'a AccountId,
    master_pub: &'a Key32,
    mailbox: &'a MailboxId,
    auth_hash: &'a Key32,
    tier: Tier,
    issued_at: u64,
}

impl RegisterRequest {
    pub fn tbs(&self) -> Result<Vec<u8>> {
        to_cbor(&RegisterTbs {
            v: self.v,
            account: &self.account,
            master_pub: &self.master_pub,
            mailbox: &self.mailbox,
            auth_hash: &self.auth_hash,
            tier: self.tier,
            issued_at: self.issued_at,
        })
    }

    pub fn validate(&self) -> Result<()> {
        if self.v != PROTOCOL_VERSION {
            return Err(crate::ProtoError::UnsupportedVersion(self.v));
        }
        if self.account != crate::account_id_from_master(self.master_pub.as_bytes()) {
            return Err(crate::ProtoError::Invalid(
                "account id does not match master key".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InboxItem {
    pub msg_id: MsgId,
    pub size: u64,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InboxResponse {
    pub items: Vec<InboxItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AckRequest {
    pub msg_ids: Vec<MsgId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DepositResponse {
    pub stored: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UploadAttachmentResponse {
    pub attachment: MsgId,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminStatusResponse {
    pub initialized: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminLoginRequest {
    pub password: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminSessionResponse {
    /// Bearer token for the admin API. Only the hash is stored server-side.
    pub token: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminAccount {
    pub uid: AccountId,
    pub tier: Tier,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminAccountsResponse {
    pub accounts: Vec<AdminAccount>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminTierRequest {
    pub uid: AccountId,
    pub tier: Tier,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminTierResponse {
    pub updated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HealthResponse {
    pub ok: bool,
    pub version: String,
    pub time: u64,
}

/// Public, unauthenticated relay capabilities. Clients use this to avoid
/// showing storage-tier controls on self-hosted relays, which have one uniform
/// limit set instead of Standard/Premium.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServerInfoResponse {
    pub name: String,
    pub version: String,
    pub tiers_enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
    pub message: String,
}
