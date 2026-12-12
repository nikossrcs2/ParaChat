use crate::api::Relay;
use anyhow::{bail, Context};
use parachat_crypto::EpochChain;
use parachat_proto::{
    epoch_of, now_unix, AccountId, DeviceBundle, DeviceId, GroupId, Key32, MailboxId, MsgId, Otk,
    Tier, PROTOCOL_VERSION,
};
use parachat_store::{self as store, StoreError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Contact {
    pub account: AccountId,
    pub master_pub: Key32,
    pub alias: String,
    pub verified: bool,
    pub devices: Vec<DeviceBundle>,
    pub bundle_issued_at: u64,
    pub sas: String,
    pub added_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Group {
    pub id: GroupId,
    pub name: String,
    pub creator: AccountId,
    pub members: BTreeSet<AccountId>,
    /// Megolm outbound session pickle. Only present for the creator.
    pub outbound: Option<Vec<u8>>,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Pending {
    /// A sealed envelope from an unverified sender. Kept as ciphertext until the
    /// sender is verified, so nothing is decrypted on unverified keys.
    Sealed {
        msg_id: MsgId,
        body: Vec<u8>,
        at: u64,
        sender_hint: AccountId,
    },
    /// An authenticated payload that could not be opened because the group key
    /// had not arrived yet.
    Payload {
        msg_id: MsgId,
        sender: AccountId,
        payload: Vec<u8>,
        at: u64,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileEntry {
    pub attachment: MsgId,
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub key: Key32,
    /// Hex-encoded 24-byte XChaCha20-Poly1305 nonce.
    pub nonce: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub at: u64,
    pub from: AccountId,
    /// Recipient for direct messages. Older state files do not have this
    /// field, so it defaults to `None`.
    #[serde(default)]
    pub to: Option<AccountId>,
    pub group: Option<GroupId>,
    pub text: String,
    pub sent_at: u64,
    pub warning: Option<String>,
    /// Attachment metadata for file messages. Older state files omit it.
    #[serde(default)]
    pub file: Option<FileEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct State {
    pub v: u8,
    pub profile: String,
    pub server: String,
    pub tier: Tier,
    pub account: AccountId,
    pub master_pub: Key32,
    pub master_secret: [u8; 32],
    pub device_ed_secret: [u8; 32],
    pub device_x_secret: [u8; 32],
    pub device_id: DeviceId,
    pub mailbox: MailboxId,
    /// Hex-encoded 32-byte bearer token.
    pub auth_token: String,
    /// Serde pickle of the vodozemac Olm account (one-time keys etc.).
    pub olm_account: Vec<u8>,
    /// One-time keys currently published in our bundle. Keys are removed when
    /// a pre-key message consumes them so senders never reuse a dead key.
    #[serde(default)]
    pub otks: Vec<Otk>,
    pub epoch_seed: Key32,
    pub epoch: u32,
    pub last_wall_clock: u64,
    pub contacts: BTreeMap<AccountId, Contact>,
    pub groups: BTreeMap<GroupId, Group>,
    /// Olm sessions keyed by `"<account>:<device>"`.
    pub sessions: BTreeMap<String, Vec<u8>>,
    /// Inbound Megolm sessions keyed by session id.
    pub inbound_groups: BTreeMap<String, Vec<u8>>,
    pub seen: BTreeSet<MsgId>,
    pub pending: Vec<Pending>,
    pub history: Vec<HistoryEntry>,
    /// 32-byte recovery key. It is shown to the user and never sent to the
    /// relay in plaintext; only an AEAD-encrypted recovery blob is published.
    #[serde(default)]
    pub recovery_key: Key32,
    /// Unix time of the last successful recovery-blob upload, if any.
    #[serde(default)]
    pub recovery_published_at: u64,
}

pub struct Client {
    pub state: State,
    pub relay: Relay,
    pub data_dir: PathBuf,
    pub passphrase: Zeroizing<Vec<u8>>,
    pub epoch_skipped: u32,
    /// True when the daily PIN rotation window has passed. The GUI blocks
    /// normal use until `rotate_pin` succeeds.
    pub pin_rotation_due: bool,
    /// This account's device records as last fetched from our own published
    /// bundle. Used to authenticate self-sync copies from our other devices.
    /// Transient: never persisted, refreshed on receive/publish.
    pub own_devices: Vec<DeviceBundle>,
    /// Recipient session keys (`"<account>:<device>"`) for which this
    /// client instance has already rotated to a fresh pre-key outbound
    /// session since it was opened. Transient: never persisted. The first
    /// send to each device after every open starts a new Olm session
    /// instead of reusing the stored one, which heals diverged sessions
    /// (e.g. after a race clobbered a saved pickle): the receiver's
    /// pre-key fallback replaces its diverged session on receipt.
    pub outbound_rotated: std::collections::HashSet<String>,
}

pub fn state_path(data_dir: &Path, profile: &str) -> anyhow::Result<PathBuf> {
    crate::lock::state_path(data_dir, profile)
}

impl State {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        profile: String,
        server: String,
        tier: Tier,
        account: AccountId,
        master_pub: Key32,
        master_secret: [u8; 32],
        device_ed_secret: [u8; 32],
        device_x_secret: [u8; 32],
        device_id: DeviceId,
        mailbox: MailboxId,
        auth_token: String,
        olm_account: Vec<u8>,
    ) -> Self {
        let epoch = epoch_of(now_unix());
        Self {
            v: PROTOCOL_VERSION,
            profile,
            server,
            tier,
            account,
            master_pub,
            master_secret,
            device_ed_secret,
            device_x_secret,
            device_id,
            mailbox,
            auth_token,
            olm_account,
            otks: Vec::new(),
            epoch_seed: Key32::zero(),
            epoch,
            last_wall_clock: now_unix(),
            contacts: BTreeMap::new(),
            groups: BTreeMap::new(),
            sessions: BTreeMap::new(),
            inbound_groups: BTreeMap::new(),
            seen: BTreeSet::new(),
            pending: Vec::new(),
            history: Vec::new(),
            recovery_key: Key32::zero(),
            recovery_published_at: 0,
        }
    }

    pub fn contact(&self, account: &AccountId) -> Option<&Contact> {
        self.contacts.get(account)
    }

    pub fn contact_mut(&mut self, account: &AccountId) -> Option<&mut Contact> {
        self.contacts.get_mut(account)
    }

    pub fn group_by_name(&self, name: &str) -> Option<&Group> {
        self.groups.values().find(|group| group.name == name)
    }

    pub fn group_id_by_name(&self, name: &str) -> Option<GroupId> {
        self.groups
            .values()
            .find(|group| group.name == name)
            .map(|group| group.id)
    }

    pub fn advance_epoch(&mut self) -> anyhow::Result<u32> {
        let now = now_unix();
        if self.last_wall_clock != 0 && now.saturating_add(120) < self.last_wall_clock {
            bail!(
                "system clock moved backwards (stored {} , now {}). Fix the clock before continuing; refusing to derive keys.",
                self.last_wall_clock,
                now
            );
        }
        let target = epoch_of(now);
        let mut chain = EpochChain::from_parts(self.epoch_seed, self.epoch);
        let skipped = chain
            .advance_to(target)
            .map_err(|e| anyhow::anyhow!("epoch chain: {e}"))?;
        self.epoch_seed = chain.seed();
        self.epoch = chain.epoch();
        Ok(skipped)
    }
}

impl Client {
    pub fn open(profile: &str, data_dir: &Path, passphrase: Vec<u8>) -> anyhow::Result<Self> {
        let path = state_path(data_dir, profile)?;
        let now = now_unix();
        if let crate::lock::Gate::PanicWipe { overdue_secs } =
            crate::lock::inspect(data_dir, profile, now)?
        {
            crate::lock::panic_wipe(data_dir, profile)?;
            bail!(
                "local profile '{profile}' was panic-wiped because the daily PIN rotation \
                 was missed by {overdue_secs} seconds. Restore it with your saved UID and \
                 recovery key."
            );
        }

        let passphrase = Zeroizing::new(passphrase);
        let loaded = store::load(&path, &passphrase).map_err(store_err);
        let bytes = match loaded {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                bail!(
                    "profile '{profile}' is not initialized (expected {})",
                    path.display()
                );
            }
            Err(err) => {
                if crate::lock::record_failure(data_dir, profile, now)? {
                    crate::lock::panic_wipe(data_dir, profile)?;
                    bail!(
                        "too many failed PIN attempts; local profile '{profile}' was wiped. \
                         Restore it with your saved UID and recovery key."
                    );
                }
                return Err(err);
            }
        };
        let mut state: State = ciborium::from_reader(bytes.as_slice()).context("decode state")?;
        if state.v != PROTOCOL_VERSION {
            bail!("unsupported state version {}", state.v);
        }
        let gate = crate::lock::record_unlock(data_dir, profile, now)?;
        if let crate::lock::Gate::PanicWipe { overdue_secs } = gate {
            crate::lock::panic_wipe(data_dir, profile)?;
            bail!(
                "local profile '{profile}' was panic-wiped because the daily PIN rotation \
                 was missed by {overdue_secs} seconds. Restore it with your saved UID and \
                 recovery key."
            );
        }
        let pin_rotation_due = matches!(gate, crate::lock::Gate::RotationRequired { .. });
        let epoch_skipped = state.advance_epoch()?;
        let relay = Relay::new(state.server.clone());
        Ok(Self {
            state,
            relay,
            data_dir: data_dir.to_path_buf(),
            passphrase,
            epoch_skipped,
            pin_rotation_due,
            own_devices: Vec::new(),
            outbound_rotated: std::collections::HashSet::new(),
        })
    }

    /// Point this profile at a different relay and persist the choice. The
    /// account itself is not migrated: the same UID/token must already exist on
    /// the selected relay.
    pub fn set_server(&mut self, server: &str) -> anyhow::Result<()> {
        let normalized = server.trim().trim_end_matches('/').to_string();
        if normalized.is_empty() {
            bail!("relay URL must not be empty");
        }
        if self.state.server == normalized {
            return Ok(());
        }
        self.state.server = normalized;
        self.relay = Relay::new(self.state.server.clone());
        self.save()?;
        Ok(())
    }

    pub fn create(state: State, data_dir: &Path, passphrase: Vec<u8>) -> anyhow::Result<Self> {
        let passphrase = Zeroizing::new(passphrase);
        let relay = Relay::new(state.server.clone());
        let profile = state.profile.clone();
        let mut client = Self {
            state,
            relay,
            data_dir: data_dir.to_path_buf(),
            passphrase,
            epoch_skipped: 0,
            pin_rotation_due: false,
            own_devices: Vec::new(),
            outbound_rotated: std::collections::HashSet::new(),
        };
        client.save()?;
        crate::lock::initialize(data_dir, &profile, now_unix())?;
        Ok(client)
    }

    /// Rotate the local PIN and re-encrypt the state under it.
    pub fn rotate_pin(&mut self, new_passphrase: Vec<u8>) -> anyhow::Result<()> {
        if new_passphrase.len() < 8 {
            bail!("PIN/passphrase must be at least 8 characters");
        }
        let profile = self.state.profile.clone();
        self.change_passphrase(new_passphrase)?;
        crate::lock::record_rotation(&self.data_dir, &profile, now_unix())?;
        self.pin_rotation_due = false;
        Ok(())
    }

    pub fn save(&mut self) -> anyhow::Result<()> {
        self.state.last_wall_clock = now_unix();
        if self.state.seen.len() > 50_000 {
            self.state.seen.clear();
        }
        if self.state.history.len() > 5_000 {
            let excess = self.state.history.len() - 5_000;
            self.state.history.drain(0..excess);
        }
        let mut bytes = Vec::new();
        ciborium::into_writer(&self.state, &mut bytes).context("encode state")?;
        let path = state_path(&self.data_dir, &self.state.profile)?;
        store::save(&path, &self.passphrase, &bytes).map_err(store_err)?;
        Ok(())
    }

    pub fn state_file(&self) -> anyhow::Result<PathBuf> {
        state_path(&self.data_dir, &self.state.profile)
    }

    /// Re-encrypt the local state under a new PIN/passphrase. Used by the
    /// mandatory daily PIN rotation.
    pub fn change_passphrase(&mut self, new_passphrase: Vec<u8>) -> anyhow::Result<()> {
        if new_passphrase.len() < 8 {
            bail!("PIN/passphrase must be at least 8 characters");
        }
        let new_passphrase = Zeroizing::new(new_passphrase);
        self.passphrase = new_passphrase;
        self.save()
    }
}

fn store_err(err: StoreError) -> anyhow::Error {
    anyhow::anyhow!("local state: {err}")
}
