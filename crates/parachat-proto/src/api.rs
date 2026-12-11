use crate::ids::{AccountId, DeviceId, Key32, MailboxId, MsgId, Sig64};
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

/// Link an additional device to an existing account. The request is signed
/// with the account master key, which is how the relay knows the linker
/// controls the account; the new device still gets its own device keys,
/// mailbox and bearer token, so it can be revoked independently.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterDeviceRequest {
    pub v: u8,
    pub account: AccountId,
    pub master_pub: Key32,
    pub device_id: DeviceId,
    pub device_ed25519: Key32,
    pub mailbox: MailboxId,
    pub auth_hash: Key32,
    pub issued_at: u64,
    pub sig: Sig64,
    pub pow: PowSolution,
}

#[derive(Serialize)]
struct RegisterDeviceTbs<'a> {
    v: u8,
    account: &'a AccountId,
    master_pub: &'a Key32,
    device_id: &'a DeviceId,
    device_ed25519: &'a Key32,
    mailbox: &'a MailboxId,
    auth_hash: &'a Key32,
    issued_at: u64,
}

impl RegisterDeviceRequest {
    pub fn tbs(&self) -> Result<Vec<u8>> {
        to_cbor(&RegisterDeviceTbs {
            v: self.v,
            account: &self.account,
            master_pub: &self.master_pub,
            device_id: &self.device_id,
            device_ed25519: &self.device_ed25519,
            mailbox: &self.mailbox,
            auth_hash: &self.auth_hash,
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
        if self.device_id != crate::device_id_from_ed25519(self.device_ed25519.as_bytes()) {
            return Err(crate::ProtoError::Invalid(
                "device id does not match device key".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterDeviceResponse {
    pub registered: bool,
    /// The linked account's server-side storage tier.
    pub tier: crate::types::Tier,
}

/// One linked device credential known to the relay.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub device_id: DeviceId,
    pub mailbox: MailboxId,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DevicesResponse {
    pub devices: Vec<DeviceInfo>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MeResponse {
    pub account: AccountId,
    pub tier: crate::types::Tier,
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
