use crate::ids::{AccountId, DeviceId, Key32, MailboxId, Sig64};
use crate::{to_cbor, Result, PROTOCOL_VERSION};
use serde::{Deserialize, Serialize};

/// A published one-time key for Olm session establishment.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Otk {
    pub id: String,
    pub key: Key32,
}

/// Per-device signed public bundle element.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceBundle {
    pub device_id: DeviceId,
    /// Device signing key.
    pub ed25519: Key32,
    /// Olm identity key (Curve25519).
    pub curve25519: Key32,
    /// Sealed-sender X25519 key.
    pub seal: Key32,
    /// Mailbox where this device fetches envelopes.
    pub mailbox: MailboxId,
    pub one_time_keys: Vec<Otk>,
    pub epoch: u32,
    pub epoch_pub: Key32,
    pub issued_at: u64,
    pub sig_device: Sig64,
    pub sig_epoch: Sig64,
}

/// Self-certifying account bundle. `account` must equal the truncated hash of
/// `master_pub`; clients verify this and the signatures themselves.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountBundle {
    pub v: u8,
    pub account: AccountId,
    pub master_pub: Key32,
    pub devices: Vec<DeviceBundle>,
    pub issued_at: u64,
    pub sig_master: Sig64,
}

#[derive(Serialize)]
struct DeviceTbs<'a> {
    v: u8,
    account: &'a AccountId,
    device_id: &'a DeviceId,
    ed25519: &'a Key32,
    curve25519: &'a Key32,
    seal: &'a Key32,
    mailbox: &'a MailboxId,
    one_time_keys: &'a [Otk],
    epoch: u32,
    epoch_pub: &'a Key32,
    issued_at: u64,
}

pub fn device_tbs(account: &AccountId, device: &DeviceBundle) -> Result<Vec<u8>> {
    to_cbor(&DeviceTbs {
        v: PROTOCOL_VERSION,
        account,
        device_id: &device.device_id,
        ed25519: &device.ed25519,
        curve25519: &device.curve25519,
        seal: &device.seal,
        mailbox: &device.mailbox,
        one_time_keys: &device.one_time_keys,
        epoch: device.epoch,
        epoch_pub: &device.epoch_pub,
        issued_at: device.issued_at,
    })
}

#[derive(Serialize)]
struct AccountTbs<'a> {
    v: u8,
    account: &'a AccountId,
    master_pub: &'a Key32,
    devices: &'a [DeviceBundle],
    issued_at: u64,
}

pub fn account_tbs(bundle: &AccountBundle) -> Result<Vec<u8>> {
    to_cbor(&AccountTbs {
        v: bundle.v,
        account: &bundle.account,
        master_pub: &bundle.master_pub,
        devices: &bundle.devices,
        issued_at: bundle.issued_at,
    })
}

impl AccountBundle {
    pub fn encode(&self) -> Result<Vec<u8>> {
        to_cbor(self)
    }
}
