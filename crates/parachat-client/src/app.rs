use crate::api::{ApiError, Relay};
use crate::state::{Client, Contact, FileEntry, Group, HistoryEntry, Pending, State};
use anyhow::{bail, Context};
use parachat_crypto::bundle::BundleInput;
use parachat_crypto::{
    aead, build_account_bundle, device_ed_from_seed, device_x_from_seed, ed_public,
    master_from_seed, megolm, merge_bundles, olm, sas, seal, sign, verify_bundle,
    verify_bundle_signatures, EpochChain,
};
use parachat_proto::pad::{bucket_len, pad};
use parachat_proto::{
    account_id_from_master, current_epoch, device_id_from_ed25519, epoch_of, from_cbor, now_unix,
    to_cbor, AccountBundle, AccountId, DeviceBundle, DeviceId, DeviceInfo, FileMeta, GroupId,
    GroupInner, Key32, MailboxId, MsgId, Payload, PayloadKind, RegisterDeviceRequest,
    RegisterRequest, SealedInner, Sig64, Tier, PROTOCOL_VERSION,
};
use rand::RngCore;
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroize;

/// Maintain a pool of published one-time keys. A healthy pool means several
/// independent senders can start Olm sessions without racing for one key.
const OTK_POOL: usize = 100;
const OTK_REPLENISH_BELOW: usize = 32;

pub struct InitOptions {
    pub profile: String,
    pub server: String,
}

fn random_32() -> [u8; 32] {
    let mut out = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

pub async fn init(
    options: InitOptions,
    data_dir: &Path,
    passphrase: Vec<u8>,
) -> anyhow::Result<Client> {
    let path = crate::state::state_path(data_dir, &options.profile)?;
    if path.exists() {
        bail!(
            "profile '{}' already exists at {}",
            options.profile,
            path.display()
        );
    }

    let relay = Relay::new(options.server.clone());
    relay
        .health()
        .await
        .context("relay is not reachable; check --server")?;

    let master_secret = random_32();
    let device_ed_secret = random_32();
    let device_x_secret = random_32();
    let master = master_from_seed(&master_secret);
    let device_ed = device_ed_from_seed(&device_ed_secret);
    let master_pub = ed_public(&master);
    let account = account_id_from_master(master_pub.as_bytes());
    let device_id = device_id_from_ed25519(ed_public(&device_ed).as_bytes());
    let mailbox = MailboxId::random();

    let auth_token_bytes = random_32();
    let auth_token = hex::encode(auth_token_bytes);
    let auth_hash = parachat_proto::auth_hash(&auth_token_bytes);

    let challenge = relay.get_pow("register").await?;
    let solution = relay.solve(&challenge).await?;
    let mut request = RegisterRequest {
        v: PROTOCOL_VERSION,
        account,
        master_pub,
        mailbox,
        auth_hash,
        // Registration is always Standard. Premium is an operator action on
        // the relay and cannot be requested by a client.
        tier: Tier::Standard,
        issued_at: now_unix(),
        sig: Sig64::zero(),
        pow: solution,
    };
    let tbs = request.tbs()?;
    request.sig = sign(&master, &tbs);
    relay.register(&request).await?;

    let olm_account = olm::new_account();
    let olm_bytes = olm::account_to_pickle_bytes(&olm_account)?;
    let mut state = State::new(
        options.profile.clone(),
        options.server,
        Tier::Standard,
        account,
        master_pub,
        master_secret,
        device_ed_secret,
        device_x_secret,
        device_id,
        mailbox,
        auth_token,
        olm_bytes,
    );
    let chain =
        EpochChain::from_master_with_account(&master_secret, &account, epoch_of(now_unix()));
    state.epoch_seed = chain.seed();
    state.epoch = chain.epoch();
    state.recovery_key = Key32::random();

    let mut client = Client::create(state, data_dir, passphrase)?;
    refresh_bundle(&mut client).await?;
    client.save()?;
    publish_recovery(&mut client).await?;
    Ok(client)
}

const RECOVERY_MAGIC: &[u8; 5] = b"PCRV1";

fn recovery_aad(account: &AccountId) -> Vec<u8> {
    let mut aad = b"ParaChat-recovery-v1".to_vec();
    aad.extend_from_slice(account.as_bytes());
    aad
}

/// Encrypt the whole local state with the user's recovery key and publish the
/// opaque blob. The relay can serve it back by UID but cannot decrypt it. The
/// user must have saved the UID and recovery key externally.
pub async fn publish_recovery(client: &mut Client) -> anyhow::Result<()> {
    if client.state.recovery_key == Key32::zero() {
        client.state.recovery_key = Key32::random();
    }
    let mut plaintext = Vec::new();
    ciborium::into_writer(&client.state, &mut plaintext).context("encode recovery state")?;
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let aad = recovery_aad(&client.state.account);
    let ciphertext = aead::encrypt(
        client.state.recovery_key.as_bytes(),
        &nonce,
        &aad,
        &plaintext,
    )
    .map_err(|e| anyhow::anyhow!("recovery encryption failed: {e}"))?;
    let mut blob = Vec::with_capacity(5 + nonce.len() + ciphertext.len());
    blob.extend_from_slice(RECOVERY_MAGIC);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);

    client
        .relay
        .put_recovery(&client.state.account, &client.state.auth_token, blob)
        .await?;
    client.state.recovery_published_at = now_unix();
    client.save()?;
    Ok(())
}

/// Restore a wiped profile from the relay using the saved UID and recovery key.
pub async fn restore_from_recovery(
    data_dir: &Path,
    profile: &str,
    uid: &AccountId,
    recovery_key_hex: &str,
    relay_url: &str,
    new_pin: Vec<u8>,
) -> anyhow::Result<Client> {
    if crate::state::state_path(data_dir, profile)?.exists() {
        bail!("profile '{profile}' already exists; choose another profile name");
    }
    let key_bytes = hex::decode(recovery_key_hex.trim())
        .map_err(|_| anyhow::anyhow!("recovery key must be 64 hex characters"))?;
    if key_bytes.len() != 32 {
        bail!("recovery key must be 64 hex characters");
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&key_bytes);

    let relay = Relay::new(relay_url.to_string());
    relay.health().await.context("relay is not reachable")?;
    let blob = relay
        .get_recovery(uid)
        .await
        .context("fetch recovery backup")?;
    if blob.len() < 5 + 24 + 16 || &blob[..5] != RECOVERY_MAGIC {
        bail!("recovery backup has an invalid format");
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&blob[5..29]);
    let plaintext = aead::decrypt(&key, &nonce, &recovery_aad(uid), &blob[29..])
        .map_err(|_| anyhow::anyhow!("recovery key is wrong or the backup is corrupt"))?;
    let mut state: State =
        ciborium::from_reader(plaintext.as_slice()).context("decode recovery state")?;
    if state.account != *uid || account_id_from_master(state.master_pub.as_bytes()) != *uid {
        bail!("recovery backup does not match this UID");
    }
    state.profile = profile.to_string();
    state.server = relay_url.trim_end_matches('/').to_string();
    state.recovery_key = Key32::new(key);
    state.recovery_published_at = now_unix();
    let mut client = Client::create(state, data_dir, new_pin)?;
    // Publish again in case the source blob was from an older client version.
    if let Err(err) = publish_recovery(&mut client).await {
        tracing::warn!(error = %err, "republish recovery backup failed");
    }
    Ok(client)
}

/// Everything a new device needs to join this account, minus anything that
/// belongs to this device alone. It is encrypted under a fresh one-time link
/// key (see [`export_device_link`]); without that key the code is opaque, and
/// the key is never stored. Olm sessions are deliberately not transferred:
/// sessions are per-device-pair, and the new device receives its own copies
/// of messages from now on. History up to the export moment *is* included
/// (the payload is already encrypted and contains the master secret, so
/// this adds no exposure) so the linked device opens with the conversation
/// context instead of blank chats.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct DeviceLinkPayload {
    pub v: u8,
    pub account: AccountId,
    pub master_pub: Key32,
    pub master_secret: [u8; 32],
    pub contacts: Vec<Contact>,
    pub groups: Vec<Group>,
    pub inbound_groups: std::collections::BTreeMap<String, Vec<u8>>,
    pub history: Vec<crate::state::HistoryEntry>,
    pub epoch_seed: Key32,
    pub epoch: u32,
    /// The account's shared recovery key. Every linked device holds the
    /// master secret via the link code anyway, so this adds no privilege;
    /// sharing it keeps the UID+key restore path valid whichever device
    /// published the recovery blob last.
    pub recovery_key: Key32,
}

/// A device-link code plus the one-time key that unlocks it. Both halves are
/// secrets: the code alone is ciphertext, and the key alone decrypts nothing.
pub struct ExportedDeviceLink {
    pub code: String,
    pub key: String,
}

const LINK_AAD: &[u8] = b"ParaChat-device-link-v1";
const LINK_PREFIX: &str = "PCL1-";
const LINK_URI_PREFIX: &str = "parachat://link/v1?";

/// QR/paste form of an exported link: code and key in one URI. Both values
/// are hex (plus the `PCL1-` prefix), so no percent-escaping is needed.
pub fn device_link_uri(code: &str, key: &str) -> String {
    format!("{LINK_URI_PREFIX}code={code}&key={key}")
}

/// Parse a `parachat://link/v1?code=…&key=…` URI into (code, key).
pub fn parse_device_link_uri(text: &str) -> Option<(String, String)> {
    let query = text.trim().strip_prefix(LINK_URI_PREFIX)?;
    let (mut code, mut key) = (None, None);
    for pair in query.split('&') {
        if let Some((name, value)) = pair.split_once('=') {
            match name {
                "code" => code = Some(value.to_string()),
                "key" => key = Some(value.to_string()),
                _ => {}
            }
        }
    }
    Some((code?, key.unwrap_or_default()))
}

/// Inner-URI bytes per QR part for multi-part link QRs. The part URI wraps
/// the chunk as hex (~2x), so 300 bytes of inner URI ≈ 640 QR characters:
/// a mid-size QR a phone camera can read off a desktop screen reliably.
pub const LINK_QR_CHUNK_BYTES: usize = 300;
const LINK_QR_PART_PREFIX: &str = "parachat://linkqr/v1?";

/// A multi-part link QR set: one session id binding the parts of a single
/// export, and each part as a scannable URI.
pub struct LinkQrParts {
    pub sid: String,
    pub parts: Vec<String>,
}

/// Split a full-preset link URI into numbered multi-part QR URIs of the
/// form `parachat://linkqr/v1?sid=…&part=i/n&data=<hex chunk>`, where the
/// chunks reassemble (in index order) into the inner link URI. A single
/// part is returned when the URI fits in one chunk.
pub fn device_link_qr_parts(code: &str, key: &str) -> LinkQrParts {
    let inner = device_link_uri(code, key);
    let bytes = inner.as_bytes();
    let chunks: Vec<&[u8]> = bytes.chunks(LINK_QR_CHUNK_BYTES).collect();
    let total = chunks.len().max(1);
    let mut sid_seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut sid_seed);
    let sid = hex::encode(&sid_seed[..4]);
    let parts = chunks
        .iter()
        .enumerate()
        .map(|(index, chunk)| {
            format!(
                "{LINK_QR_PART_PREFIX}sid={sid}&part={}/{}&data={}",
                index + 1,
                total,
                hex::encode(chunk)
            )
        })
        .collect();
    LinkQrParts { sid, parts }
}

/// One parsed `parachat://linkqr/v1?…` part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkQrPart {
    pub sid: String,
    /// 0-based part index.
    pub index: usize,
    pub total: usize,
    /// Hex-encoded chunk of the inner link URI.
    pub data: String,
}

pub fn parse_link_qr_part(text: &str) -> Option<LinkQrPart> {
    let query = text.trim().strip_prefix(LINK_QR_PART_PREFIX)?;
    let (mut sid, mut part, mut data) = (None, None, None);
    for pair in query.split('&') {
        if let Some((name, value)) = pair.split_once('=') {
            match name {
                "sid" => sid = Some(value.to_string()),
                "part" => part = Some(value.to_string()),
                "data" => data = Some(value.to_string()),
                _ => {}
            }
        }
    }
    let (sid, part, data) = (sid?, part?, data?);
    let (index, total) = part.split_once('/')?;
    let index: usize = index.parse().ok()?;
    let total: usize = total.parse().ok()?;
    if index == 0 || total == 0 || index > total {
        return None;
    }
    Some(LinkQrPart {
        sid,
        index: index - 1,
        total,
        data,
    })
}

/// Reassemble a complete inner link URI from collected parts (any order,
/// duplicates allowed), or `None` if the set is incomplete/inconsistent.
pub fn assemble_link_qr_parts(parts: &[LinkQrPart]) -> Option<String> {
    let first = parts.first()?;
    if parts
        .iter()
        .any(|p| p.sid != first.sid || p.total != first.total)
    {
        return None;
    }
    let mut ordered: Vec<String> = vec![String::new(); first.total];
    let mut seen = vec![false; first.total];
    for part in parts {
        if part.index >= first.total {
            return None;
        }
        ordered[part.index] = part.data.clone();
        seen[part.index] = true;
    }
    if seen.iter().any(|s| !s) {
        return None;
    }
    let mut bytes = Vec::new();
    for chunk in ordered {
        bytes.extend_from_slice(&hex::decode(chunk).ok()?);
    }
    String::from_utf8(bytes).ok()
}

/// Create a one-time link code for another device/profile of this account.
/// The linked device gets fresh device keys, its own mailbox and its own
/// relay credential (registered with a master-signed request), keeps this
/// account's verified contacts and group keys, and can be revoked later
/// without touching this device.
pub fn export_device_link(client: &Client) -> anyhow::Result<ExportedDeviceLink> {
    // Contact device snapshots keep their identity keys (needed to
    // authenticate senders) but drop one-time keys: those are single-use,
    // mostly consumed already, and the sender fetches a fresh bundle
    // before sending anyway.
    let contacts: Vec<Contact> = client
        .state
        .contacts
        .values()
        .cloned()
        .map(|mut contact| {
            for device in &mut contact.devices {
                device.one_time_keys.clear();
            }
            contact
        })
        .collect();
    // Outbound Megolm pickles must never be shared between devices (both
    // would encrypt with the same ratchet counter); a linked device starts
    // its own outbound session when it first sends to a group.
    let groups: Vec<Group> = client
        .state
        .groups
        .values()
        .cloned()
        .map(|mut group| {
            group.outbound = None;
            group
        })
        .collect();
    let payload = DeviceLinkPayload {
        v: PROTOCOL_VERSION,
        account: client.state.account,
        master_pub: client.state.master_pub,
        master_secret: client.state.master_secret,
        contacts,
        groups,
        inbound_groups: client.state.inbound_groups.clone(),
        history: client.state.history.clone(),
        epoch_seed: client.state.epoch_seed,
        epoch: client.state.epoch,
        recovery_key: client.state.recovery_key,
    };
    let plaintext = to_cbor(&payload)?;
    // Compress before encrypting: histories/contacts compress several-fold,
    // which is the difference between a handful of QR parts and a hundred.
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    encoder
        .write_all(&plaintext)
        .context("compress link payload")?;
    let compressed = encoder
        .finish()
        .context("finish link payload compression")?;
    let key = random_32();
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ciphertext = aead::encrypt(&key, &nonce, LINK_AAD, &compressed)
        .map_err(|e| anyhow::anyhow!("link encryption failed: {e}"))?;
    let mut blob = Vec::with_capacity(nonce.len() + ciphertext.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    Ok(ExportedDeviceLink {
        code: format!("{LINK_PREFIX}{}", hex::encode(blob)),
        key: hex::encode(key),
    })
}

/// Join this account on a new device/profile from a link code exported by an
/// existing device. Registers a fresh device credential with the relay
/// (proved with the master key in the payload), then publishes a merged
/// account bundle that includes both devices. Does not touch the existing
/// devices or overwrite the account recovery backup.
pub async fn import_device_link(
    data_dir: &Path,
    profile: &str,
    code: &str,
    link_key_hex: &str,
    relay_url: &str,
    new_pin: Vec<u8>,
) -> anyhow::Result<Client> {
    if crate::state::state_path(data_dir, profile)?.exists() {
        bail!("profile '{profile}' already exists; choose another profile name");
    }
    let code_text = code.trim();
    if code_text.starts_with("MSK-") {
        bail!(
            "that is an old plaintext multi-session key; generate a new PCL1 device link code \
             from an existing device instead (the old format was never registered with the relay)"
        );
    }
    // QR/paste forms: a parachat://link/v1 URI carries both halves, and a
    // whitespace-separated set of parachat://linkqr/v1 parts (scanned one
    // by one on mobile, then joined) reassembles into that URI. An explicit
    // key argument still works for the bare PCL1- form.
    let (mut owned_code, mut owned_key) = (String::new(), String::new());
    if code_text.contains(LINK_QR_PART_PREFIX) {
        let parts: Vec<LinkQrPart> = code_text
            .split_whitespace()
            .filter_map(parse_link_qr_part)
            .collect();
        if parts.is_empty() {
            bail!("no valid multi-part link QR codes found");
        }
        match assemble_link_qr_parts(&parts) {
            Some(inner) => {
                if let Some((uri_code, uri_key)) = parse_device_link_uri(&inner) {
                    owned_code = uri_code;
                    owned_key = uri_key;
                }
            }
            None => {
                let distinct: std::collections::BTreeSet<usize> =
                    parts.iter().map(|p| p.index).collect();
                bail!(
                    "incomplete multi-part link QR: have {} of {} parts (session {}) — \
                     scan the remaining QR codes",
                    distinct.len(),
                    parts[0].total,
                    parts[0].sid
                );
            }
        }
    } else if let Some((uri_code, uri_key)) = parse_device_link_uri(code_text) {
        owned_code = uri_code;
        owned_key = uri_key;
    }
    let code = if owned_code.is_empty() {
        code_text
    } else {
        owned_code.as_str()
    };
    let link_key_hex = if link_key_hex.trim().is_empty() {
        owned_key.as_str()
    } else {
        link_key_hex
    };
    let blob_hex = code
        .strip_prefix(LINK_PREFIX)
        .context("device link code must start with PCL1-")?;
    let blob = hex::decode(blob_hex).context("invalid device link code encoding")?;
    if blob.len() < 24 + 16 {
        bail!("device link code is too short");
    }
    let key_bytes =
        hex::decode(link_key_hex.trim()).context("link key must be 64 hex characters")?;
    if key_bytes.len() != 32 {
        bail!("link key must be 64 hex characters");
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&key_bytes);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&blob[..24]);
    let decrypted = aead::decrypt(&key, &nonce, LINK_AAD, &blob[24..])
        .map_err(|_| anyhow::anyhow!("link key is wrong or the code is corrupt"))?;
    // New exports are zlib-compressed (first byte 0x78); older codes are raw
    // CBOR (map header byte), which never collides with that marker.
    let plaintext: Vec<u8> = if decrypted.first() == Some(&0x78) {
        let mut decoder = flate2::read::ZlibDecoder::new(&decrypted[..]);
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .context("decompress link payload")?;
        out
    } else {
        decrypted
    };
    let payload: DeviceLinkPayload = from_cbor(&plaintext).context("decode device link payload")?;
    if payload.v != PROTOCOL_VERSION {
        bail!("unsupported device link version {}", payload.v);
    }
    let master = master_from_seed(&payload.master_secret);
    let master_pub = ed_public(&master);
    if master_pub != payload.master_pub
        || account_id_from_master(master_pub.as_bytes()) != payload.account
    {
        bail!("device link payload does not match its account UID");
    }

    let relay = Relay::new(relay_url.to_string());
    relay.health().await.context("relay is not reachable")?;

    // Fresh device keys and credential for this device only.
    let device_ed_secret = random_32();
    let device_x_secret = random_32();
    let device_ed = device_ed_from_seed(&device_ed_secret);
    let device_ed_pub = ed_public(&device_ed);
    let device_id = device_id_from_ed25519(device_ed_pub.as_bytes());
    let mailbox = MailboxId::random();
    let auth_token_bytes = random_32();
    let auth_token = hex::encode(auth_token_bytes);
    let auth_hash = parachat_proto::auth_hash(&auth_token_bytes);

    let challenge = relay.get_pow("register").await?;
    let solution = relay.solve(&challenge).await?;
    let mut request = RegisterDeviceRequest {
        v: PROTOCOL_VERSION,
        account: payload.account,
        master_pub,
        device_id,
        device_ed25519: device_ed_pub,
        mailbox,
        auth_hash,
        issued_at: now_unix(),
        sig: Sig64::zero(),
        pow: solution,
    };
    let tbs = request.tbs()?;
    request.sig = sign(&master, &tbs);
    let registered = relay.register_device(&request).await?;

    let olm_account = olm::new_account();
    let olm_bytes = olm::account_to_pickle_bytes(&olm_account)?;
    let mut state = State::new(
        profile.to_string(),
        relay_url.trim_end_matches('/').to_string(),
        registered.tier,
        payload.account,
        master_pub,
        payload.master_secret,
        device_ed_secret,
        device_x_secret,
        device_id,
        mailbox,
        auth_token,
        olm_bytes,
    );
    state.contacts = payload
        .contacts
        .into_iter()
        .map(|contact| (contact.account, contact))
        .collect();
    state.groups = payload
        .groups
        .into_iter()
        .map(|mut group| {
            group.outbound = None;
            (group.id, group)
        })
        .collect();
    state.inbound_groups = payload.inbound_groups;
    state.history = payload.history;
    state.epoch_seed = payload.epoch_seed;
    // A source device with a clock ahead of ours must not wedge the chain.
    state.epoch = payload.epoch.min(current_epoch());
    state.recovery_key = payload.recovery_key;

    let mut client = Client::create(state, data_dir, new_pin)?;
    refresh_bundle(&mut client).await?;
    client.save()?;
    Ok(client)
}

/// Refresh the locally stored storage tier from the relay. The server-side
/// tier is authoritative (clients cannot choose Premium); without this the
/// profile would keep showing Standard after an operator upgrade.
pub async fn refresh_tier(client: &mut Client) -> anyhow::Result<Tier> {
    let me = client.relay.me(&client.state.auth_token).await?;
    if me.account != client.state.account {
        bail!("relay reports a different account for this credential");
    }
    client.state.tier = me.tier;
    client.save()?;
    Ok(me.tier)
}

/// Devices registered for this account on the relay.
pub async fn list_devices(client: &Client) -> anyhow::Result<Vec<DeviceInfo>> {
    Ok(client
        .relay
        .list_devices(&client.state.auth_token)
        .await?
        .devices)
}

/// Revoke another linked device of this account (e.g. a lost phone). The
/// device's credential stops working immediately and its queued envelopes
/// are dropped. This device cannot revoke itself.
pub async fn unlink_device(client: &mut Client, device_id: &DeviceId) -> anyhow::Result<()> {
    if *device_id == client.state.device_id {
        bail!("refusing to unlink this device from itself; delete its profile locally instead");
    }
    client
        .relay
        .delete_device(&client.state.auth_token, device_id)
        .await?;
    // Republish without the removed device's record.
    refresh_bundle(client).await?;
    client.save()?;
    Ok(())
}

/// Fetch this account's currently published bundle, signature-verified
/// against our pinned master key but without the epoch freshness filter
/// (offline linked devices are still listed). `None` when the relay has no
/// bundle yet or the stored one does not verify.
async fn fetch_existing_bundle(client: &Client) -> Option<AccountBundle> {
    match client.relay.get_bundle(&client.state.account).await {
        Ok(bytes) => match from_cbor::<AccountBundle>(&bytes) {
            Ok(bundle) => {
                match verify_bundle_signatures(&bundle, now_unix(), Some(&client.state.master_pub))
                {
                    Ok(_) => Some(bundle),
                    Err(err) => {
                        tracing::warn!(error = %err, "stored account bundle does not verify; merging from scratch");
                        None
                    }
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "stored account bundle does not decode; merging from scratch");
                None
            }
        },
        Err(ApiError::Status { status: 404, .. }) => None,
        Err(err) => {
            tracing::warn!(error = %err, "could not fetch existing bundle; merging from scratch");
            None
        }
    }
}

/// Our own published device records (signatures verified, any epoch age).
/// Lets receiving authenticate self-sync copies from our other devices
/// instead of trusting the sender claim inside the envelope.
pub async fn fetch_own_devices(client: &mut Client) -> anyhow::Result<Vec<DeviceBundle>> {
    let bytes = client.relay.get_bundle(&client.state.account).await?;
    let bundle: AccountBundle = from_cbor(&bytes).context("decode own bundle")?;
    let verified = verify_bundle_signatures(&bundle, now_unix(), Some(&client.state.master_pub))
        .map_err(|e| anyhow::anyhow!("own bundle verification failed: {e}"))?;
    client.own_devices = verified.devices.clone();
    Ok(verified.devices)
}

/// Advance the epoch chain, publish fresh one-time keys, and upload a signed
/// bundle. This is called before sending and receiving so the hourly epoch and
/// prekey pool stay fresh.
///
/// The published bundle always *merges* this device's fresh record into the
/// bundle already on the relay, instead of replacing it. Publishing only
/// ourselves would erase every other linked device from the account bundle
/// and senders would stop delivering to them. Records for devices the relay
/// no longer has registered (unlinked) are dropped.
pub async fn refresh_bundle(client: &mut Client) -> anyhow::Result<()> {
    let skipped = client.state.advance_epoch()?;
    client.epoch_skipped = skipped;

    let master = master_from_seed(&client.state.master_secret);
    let device_ed = device_ed_from_seed(&client.state.device_ed_secret);
    let device_x = device_x_from_seed(&client.state.device_x_secret);

    let mut account =
        olm::account_from_pickle_bytes(&client.state.olm_account).context("load olm account")?;
    if client.state.otks.len() < OTK_REPLENISH_BELOW {
        let needed = OTK_POOL.saturating_sub(client.state.otks.len());
        let fresh = olm::generate_otks(&mut account, needed);
        olm::mark_published(&mut account);
        client.state.otks.extend(fresh);
        client.state.olm_account =
            olm::account_to_pickle_bytes(&account).context("save olm account")?;
    }

    let epoch = EpochChain::from_parts(client.state.epoch_seed, client.state.epoch);
    let own_bundle = build_account_bundle(BundleInput {
        master: &master,
        device_ed: &device_ed,
        device_x: &device_x,
        olm_curve: olm::identity_curve(&account),
        mailbox: client.state.mailbox,
        one_time_keys: client.state.otks.clone(),
        epoch: &epoch,
        now: now_unix(),
    })?;

    // Two attempts: if another of our devices publishes between our fetch
    // and our put, the relay rejects a bundle that would erase it, and the
    // retry merges the newer record instead.
    let mut last_err = None;
    for _attempt in 0..2 {
        let mut existing = fetch_existing_bundle(client).await;
        if let Some(bundle) = existing.as_mut() {
            if let Ok(registered) = client.relay.list_devices(&client.state.auth_token).await {
                if !registered.devices.is_empty() {
                    let known: std::collections::BTreeSet<DeviceId> =
                        registered.devices.iter().map(|d| d.device_id).collect();
                    bundle.devices.retain(|d| known.contains(&d.device_id));
                }
            }
        }
        let merged = merge_bundles(&master, existing, own_bundle.clone())?;
        let bytes = merged.encode()?;
        match client
            .relay
            .put_bundle(&client.state.account, &client.state.auth_token, &bytes)
            .await
        {
            Ok(()) => {
                client.own_devices = merged.devices;
                return Ok(());
            }
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.expect("loop runs at least once").into())
}

pub async fn fetch_contact_bundle(
    client: &mut Client,
    account: &AccountId,
    alias: Option<String>,
) -> anyhow::Result<Contact> {
    if account == &client.state.account {
        bail!("cannot add yourself as a contact");
    }
    let bytes = client.relay.get_bundle(account).await?;
    let bundle: AccountBundle = from_cbor(&bytes).context("decode bundle")?;
    let existing = client.state.contacts.get(account).cloned();
    let pinned = existing.as_ref().map(|contact| contact.master_pub);
    let verified = verify_bundle(&bundle, now_unix(), pinned.as_ref())
        .map_err(|e| anyhow::anyhow!("bundle verification failed: {e}"))?;
    let code = sas::sas_code(
        &client.state.account,
        &client.state.master_pub,
        &verified.account,
        &verified.master_pub,
    );
    let contact = match existing {
        Some(mut contact) => {
            contact.master_pub = verified.master_pub;
            contact.devices = verified.devices;
            contact.bundle_issued_at = verified.issued_at;
            contact.sas = code;
            if let Some(alias) = alias {
                contact.alias = alias;
            }
            contact
        }
        None => Contact {
            account: verified.account,
            master_pub: verified.master_pub,
            alias: alias.unwrap_or_default(),
            verified: false,
            devices: verified.devices,
            bundle_issued_at: verified.issued_at,
            sas: code,
            added_at: now_unix(),
        },
    };
    client.state.contacts.insert(*account, contact.clone());
    client.save()?;
    Ok(contact)
}

pub async fn contact_verify_start(
    client: &mut Client,
    account: &AccountId,
) -> anyhow::Result<Contact> {
    if !client.state.contacts.contains_key(account) {
        bail!("unknown contact; run `contact add <uid>` first");
    }
    fetch_contact_bundle(client, account, None).await
}

pub fn contact_confirm(
    client: &mut Client,
    account: &AccountId,
    code: &str,
) -> anyhow::Result<Vec<String>> {
    let contact = client
        .state
        .contacts
        .get(account)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("unknown contact"))?;
    let expected = normalize_code(&contact.sas);
    if normalize_code(code) != expected {
        bail!("confirmation code does not match; compare the code again in person");
    }
    if let Some(contact) = client.state.contacts.get_mut(account) {
        contact.verified = true;
    }
    let unlocked = retry_pending(client);
    client.save()?;
    Ok(unlocked)
}

fn normalize_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_uppercase())
        .collect()
}

pub fn contact_qr_uri(contact: &Contact) -> String {
    format!(
        "parachat://verify/v1?uid={}&master={}",
        contact.account.to_hex(),
        contact.master_pub.to_hex()
    )
}

pub async fn send_text(client: &mut Client, to: &AccountId, text: &str) -> anyhow::Result<usize> {
    if text.is_empty() {
        bail!("message is empty");
    }
    refresh_bundle(client).await?;
    let contact = fetch_contact_bundle(client, to, None).await?;
    if !contact.verified {
        bail!(
            "contact {} is not verified; verify the SAS in person before sending",
            contact.account
        );
    }
    let mut payload = Payload::new(
        client.state.epoch,
        PayloadKind::Text {
            text: text.to_string(),
        },
    );
    payload.to = Some(*to);
    let sent = send_payload_to_contact(client, &contact, &payload).await?;
    client.state.history.push(HistoryEntry {
        at: now_unix(),
        from: client.state.account,
        to: Some(*to),
        group: None,
        text: text.to_string(),
        sent_at: payload.sent_at,
        warning: None,
        file: None,
    });
    client.save()?;
    Ok(sent)
}

fn guess_mime(name: &str) -> String {
    let ext = name
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "pdf" => "application/pdf",
        "txt" => "text/plain",
        "json" => "application/json",
        "zip" => "application/zip",
        "mp4" => "video/mp4",
        "mp3" => "audio/mpeg",
        _ => "application/octet-stream",
    }
    .to_string()
}

/// Normalize a path typed or pasted into a text field. Windows Explorer's
/// "Copy as path" wraps the path in double quotes, which makes `std::fs` fail
/// with "os error 123" (invalid name). Strip surrounding quotes, a `file://`
/// scheme, and stray whitespace so those pastes work.
pub fn clean_input_path(input: &Path) -> std::path::PathBuf {
    let raw = input.to_string_lossy();
    let trimmed = raw.trim();
    let unquoted = if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    let without_scheme = unquoted
        .trim()
        .strip_prefix("file://")
        .unwrap_or(unquoted.trim());
    // `file:///C:/x` yields `/C:/x`; drop that slash only in front of a drive.
    let cleaned = if cfg!(windows) {
        without_scheme
            .strip_prefix('/')
            .filter(|rest| rest.as_bytes().get(1) == Some(&b':'))
            .unwrap_or(without_scheme)
    } else {
        without_scheme
    };
    std::path::PathBuf::from(cleaned)
}

fn safe_file_name(path: &Path) -> anyhow::Result<String> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("file path has no usable file name"))?;
    if name.is_empty() || name.len() > 255 {
        bail!("file name must be 1..=255 bytes");
    }
    Ok(name.to_string())
}

/// Encrypt and upload one file, returning its metadata. The relay only sees an
/// opaque random attachment id and ciphertext.
async fn prepare_attachment(client: &Client, path: &Path) -> anyhow::Result<FileEntry> {
    let path = clean_input_path(path);
    let path = path.as_path();
    let name = safe_file_name(path)?;
    if path.is_dir() {
        bail!("{} is a directory; choose a file", path.display());
    }
    if !path.exists() {
        bail!("file not found: {}", path.display());
    }
    let data = std::fs::read(path)
        .with_context(|| format!("read {} (check the path and permissions)", path.display()))?;
    if data.is_empty() {
        bail!("file is empty");
    }
    if data.len() > 1024 * 1024 * 1024 {
        bail!("file exceeds the 1 GB maximum attachment size");
    }
    let key = Key32::random();
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ciphertext = aead::encrypt(key.as_bytes(), &nonce, b"ParaChat-file-v1", &data)
        .map_err(|e| anyhow::anyhow!("file encryption failed: {e}"))?;
    let uploaded = client
        .relay
        .upload_attachment(&client.state.auth_token, ciphertext)
        .await?;
    Ok(FileEntry {
        attachment: uploaded.attachment,
        name: name.clone(),
        mime: guess_mime(&name),
        size: data.len() as u64,
        key,
        nonce: hex::encode(nonce),
    })
}

fn file_payload(file: &FileEntry) -> anyhow::Result<FileMeta> {
    let nonce =
        hex::decode(&file.nonce).map_err(|_| anyhow::anyhow!("stored file nonce is invalid"))?;
    if nonce.len() != 24 {
        bail!("stored file nonce is invalid");
    }
    let meta = FileMeta {
        attachment: file.attachment,
        name: file.name.clone(),
        mime: file.mime.clone(),
        size: file.size,
        key: file.key,
        nonce: file.nonce.clone(),
    };
    meta.validate()
        .map_err(|e| anyhow::anyhow!("file metadata: {e}"))?;
    Ok(meta)
}

pub async fn send_file(
    client: &mut Client,
    to: &AccountId,
    path: &Path,
    caption: &str,
) -> anyhow::Result<usize> {
    refresh_bundle(client).await?;
    let contact = fetch_contact_bundle(client, to, None).await?;
    if !contact.verified {
        bail!(
            "contact {} is not verified; verify the SAS in person before sending",
            contact.account
        );
    }
    let file = prepare_attachment(client, path).await?;
    let meta = file_payload(&file)?;
    let mut payload = Payload::new(
        client.state.epoch,
        PayloadKind::File {
            file: meta,
            caption: caption.to_string(),
        },
    );
    payload.to = Some(*to);
    let sent = send_payload_to_contact(client, &contact, &payload).await?;
    let text = if caption.trim().is_empty() {
        file.name.clone()
    } else {
        caption.to_string()
    };
    client.state.history.push(HistoryEntry {
        at: now_unix(),
        from: client.state.account,
        to: Some(*to),
        group: None,
        text,
        sent_at: payload.sent_at,
        warning: None,
        file: Some(file),
    });
    client.save()?;
    Ok(sent)
}

/// Download, authenticate and decrypt an attachment that is referenced by a
/// local history entry.
pub async fn save_attachment(
    client: &Client,
    attachment: &MsgId,
    destination: &Path,
) -> anyhow::Result<std::path::PathBuf> {
    let destination = clean_input_path(destination);
    let destination = destination.as_path();
    let entry = client
        .state
        .history
        .iter()
        .rev()
        .find_map(|entry| entry.file.as_ref())
        .filter(|file| file.attachment == *attachment)
        .or_else(|| {
            client
                .state
                .history
                .iter()
                .filter_map(|entry| entry.file.as_ref())
                .find(|file| file.attachment == *attachment)
        })
        .ok_or_else(|| anyhow::anyhow!("attachment is not referenced by this profile"))?
        .clone();
    let nonce_bytes =
        hex::decode(&entry.nonce).map_err(|_| anyhow::anyhow!("stored file nonce is invalid"))?;
    if nonce_bytes.len() != 24 {
        bail!("stored file nonce is invalid");
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_bytes);
    let ciphertext = client.relay.get_attachment(attachment).await?;
    let plaintext = aead::decrypt(
        entry.key.as_bytes(),
        &nonce,
        b"ParaChat-file-v1",
        &ciphertext,
    )
    .map_err(|_| anyhow::anyhow!("attachment decryption failed"))?;
    if plaintext.len() as u64 != entry.size {
        bail!(
            "attachment size mismatch: payload says {} bytes, decrypted {} bytes",
            entry.size,
            plaintext.len()
        );
    }
    let target = if destination.is_dir() {
        let name = Path::new(&entry.name)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("attachment");
        destination.join(name)
    } else {
        destination.to_path_buf()
    };
    if target.exists() {
        bail!("refusing to overwrite {}", target.display());
    }
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create {}", parent.display()))?;
        }
    }
    std::fs::write(&target, plaintext).with_context(|| format!("write {}", target.display()))?;
    Ok(target)
}

async fn send_payload_to_contact(
    client: &mut Client,
    contact: &Contact,
    payload: &Payload,
) -> anyhow::Result<usize> {
    send_payload_to_contact_inner(client, contact, payload, true).await
}

/// Send one payload to every fresh device of a contact. With `self_sync`,
/// also deliver a copy to this account's other linked devices so they share
/// the conversation. Group fan-out passes `false` per member and syncs to
/// our own devices once for the whole payload, so linked devices do not
/// receive duplicate copies.
async fn send_payload_to_contact_inner(
    client: &mut Client,
    contact: &Contact,
    payload: &Payload,
    self_sync: bool,
) -> anyhow::Result<usize> {
    // Always fetch a fresh bundle: one-time keys are single-use and the relay
    // may have replaced the bundle since our last fetch.
    let account = contact.account;
    let fresh = fetch_contact_bundle(client, &account, None).await?;
    if !fresh.verified {
        bail!("contact {account} is not verified");
    }
    if fresh.devices.is_empty() {
        bail!("contact has no published devices");
    }
    let mut sent = 0;
    for device in fresh.devices.clone() {
        send_payload_to_device(client, &account, &device, payload).await?;
        sent += 1;
    }

    if self_sync && account != client.state.account {
        send_payload_to_own_devices(client, payload).await;
    }

    Ok(sent)
}

/// Best-effort carbon copies to this account's other fresh devices. Failures
/// are logged, not propagated: the primary recipients already have their
/// copies, and failing the whole send would invite a duplicate retry.
async fn send_payload_to_own_devices(client: &mut Client, payload: &Payload) -> usize {
    let my_account = client.state.account;
    let devices = match fetch_own_devices_fresh(client).await {
        Ok(devices) => devices,
        Err(err) => {
            tracing::warn!(error = %err, "self-sync: could not fetch own bundle");
            return 0;
        }
    };
    let mut sent = 0;
    for device in devices {
        if device.device_id == client.state.device_id {
            continue;
        }
        match send_payload_to_device(client, &my_account, &device, payload).await {
            Ok(()) => sent += 1,
            Err(err) => {
                tracing::warn!(error = %err, device = %device.device_id, "self-sync copy failed")
            }
        }
    }
    sent
}

/// Our own fresh device records (strict epoch-filtered bundle).
async fn fetch_own_devices_fresh(client: &mut Client) -> anyhow::Result<Vec<DeviceBundle>> {
    let bytes = client.relay.get_bundle(&client.state.account).await?;
    let bundle: AccountBundle = from_cbor(&bytes).context("decode own bundle")?;
    let verified = verify_bundle(&bundle, now_unix(), Some(&client.state.master_pub))
        .map_err(|e| anyhow::anyhow!("own bundle verification failed: {e}"))?;
    Ok(verified.devices)
}

async fn send_payload_to_device(
    client: &mut Client,
    recipient: &AccountId,
    device: &DeviceBundle,
    payload: &Payload,
) -> anyhow::Result<()> {
    let session_key = format!("{recipient}:{}", device.device_id);
    let olm_account =
        olm::account_from_pickle_bytes(&client.state.olm_account).context("load olm account")?;
    let make_fresh = |device: &DeviceBundle| -> anyhow::Result<parachat_crypto::olm::Session> {
        if device.one_time_keys.is_empty() {
            bail!("contact bundle has no one-time keys; ask them to come online");
        }
        let index = {
            use rand::Rng;
            rand::thread_rng().gen_range(0..device.one_time_keys.len())
        };
        let otk = &device.one_time_keys[index];
        Ok(olm::outbound_session(
            &olm_account,
            &device.curve25519,
            &otk.key,
        ))
    };
    // First send to this device since this client was opened: start a
    // fresh pre-key session instead of reusing the stored one. This heals
    // diverged sessions (the receiver's pre-key fallback replaces its
    // side on receipt) at the cost of one one-time key per device per
    // launch. Later sends in the same launch reuse the stored session.
    let rotate = client.outbound_rotated.insert(session_key.clone());
    let mut session = if rotate {
        make_fresh(device)?
    } else {
        match client.state.sessions.get(&session_key) {
            Some(bytes) => olm::session_from_pickle_bytes(bytes).context("load olm session")?,
            None => make_fresh(device)?,
        }
    };

    let plaintext = payload.encode()?;
    let olm_message = session.encrypt(&plaintext);
    let (olm_type, olm_body) = olm::message_to_parts(olm_message);

    let inner = SealedInner {
        v: PROTOCOL_VERSION,
        sender_account: client.state.account,
        sender_device: client.state.device_id,
        sender_curve: olm::identity_curve(&olm_account),
        sender_ed: ed_public(&device_ed_from_seed(&client.state.device_ed_secret)),
        olm_type,
        olm: olm_body,
    };
    let inner_bytes = inner.encode()?;
    let padded = pad(&inner_bytes, bucket_len(inner_bytes.len()))?;

    // Persist the advanced ratchet before any network operation. If the deposit
    // fails, the next attempt will use a fresh message key rather than reusing
    // one.
    client.state.sessions.insert(
        session_key,
        olm::session_to_pickle_bytes(&session).context("save olm session")?,
    );
    client.save()?;

    let msg_id = MsgId::random();
    let body = seal::seal(&device.seal, &device.mailbox, &msg_id, &padded)?;

    let challenge = client.relay.get_pow("deposit").await?;
    let solution = client.relay.solve(&challenge).await?;
    let response = client
        .relay
        .deposit(&device.mailbox, &msg_id, body, &solution)
        .await?;
    if !response.stored {
        bail!("relay reported a duplicate message id");
    }
    Ok(())
}

pub fn whoami(client: &Client) -> (AccountId, String, String, Tier) {
    (
        client.state.account,
        client.state.master_pub.to_hex(),
        client.state.mailbox.to_hex(),
        client.state.tier,
    )
}

pub async fn group_create(
    client: &mut Client,
    name: &str,
    members: &[AccountId],
) -> anyhow::Result<Group> {
    if client.state.group_by_name(name).is_some() {
        bail!("a group named '{name}' already exists");
    }
    let mut set = std::collections::BTreeSet::new();
    set.insert(client.state.account);
    for member in members {
        if member == &client.state.account {
            continue;
        }
        if !client.state.contacts.contains_key(member) {
            bail!("contact {member} is unknown; add and verify it first");
        }
        set.insert(*member);
    }
    let group = Group {
        id: GroupId::random(),
        name: name.to_string(),
        creator: client.state.account,
        members: set,
        outbound: None,
        created_at: now_unix(),
    };
    client.state.groups.insert(group.id, group.clone());
    rotate_group(client, &group.id).await?;
    client.save()?;
    client
        .state
        .groups
        .get(&group.id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("group disappeared"))
}

/// Create a fresh Megolm session for a group and distribute the key to every
/// verified member. Unverified members are deliberately skipped and remain
/// locked until verification.
pub async fn rotate_group(client: &mut Client, group_id: &GroupId) -> anyhow::Result<Vec<String>> {
    {
        let group = client
            .state
            .groups
            .get(group_id)
            .ok_or_else(|| anyhow::anyhow!("unknown group"))?;
        if group.creator != client.state.account {
            bail!("only the group creator can rotate the group key");
        }
    }
    share_session(client, group_id).await
}

/// Create a fresh Megolm session for a group and distribute the key to every
/// verified member. Any member may start a session (so everyone can send), but
/// only the creator may change membership. Unverified members are deliberately
/// skipped and remain locked until verification.
async fn share_session(client: &mut Client, group_id: &GroupId) -> anyhow::Result<Vec<String>> {
    let mut notes = Vec::new();
    let (name, creator, members) = {
        let group = client
            .state
            .groups
            .get(group_id)
            .ok_or_else(|| anyhow::anyhow!("unknown group"))?;
        (group.name.clone(), group.creator, group.members.clone())
    };

    let outbound = megolm::new_outbound_session();
    let session_id = outbound.session_id();
    let session_key = megolm::session_key_base64(&outbound);
    // Keep the inbound counterpart locally too: this device may receive
    // copies of its own group messages (self-sync to a linked device is
    // sent by this device, but other members can also send into a session
    // this device started), and a linked device exported later inherits
    // the inbound session so it can decrypt this device's group messages.
    let inbound = megolm::inbound_from_key(&session_key)?;
    client.state.inbound_groups.insert(
        session_id.clone(),
        megolm::inbound_to_pickle_bytes(&inbound)?,
    );
    if let Some(group) = client.state.groups.get_mut(group_id) {
        group.outbound = Some(megolm::outbound_to_pickle_bytes(&outbound)?);
    }
    client.save()?;
    let payload = Payload::new(
        client.state.epoch,
        PayloadKind::GroupKey {
            group: *group_id,
            name: name.clone(),
            creator,
            session_id: session_id.clone(),
            session_key,
            members: members.iter().copied().collect(),
        },
    );

    for member in members.iter().copied() {
        if member == client.state.account {
            continue;
        }
        let Some(contact) = client.state.contacts.get(&member).cloned() else {
            notes.push(format!("{member}: unknown contact, key not delivered"));
            continue;
        };
        if !contact.verified {
            notes.push(format!("{member}: UNVERIFIED, key not delivered (locked)"));
            continue;
        }
        match send_payload_to_contact_inner(client, &contact, &payload, false).await {
            Ok(devices) => notes.push(format!("{member}: key delivered to {devices} device(s)")),
            Err(err) => notes.push(format!("{member}: delivery failed: {err}")),
        }
    }

    // Our other linked devices also need this group key.
    send_payload_to_own_devices(client, &payload).await;

    if let Some(group) = client.state.groups.get_mut(group_id) {
        group.outbound = Some(megolm::outbound_to_pickle_bytes(&outbound)?);
    }
    client.save()?;
    Ok(notes)
}

pub async fn group_send(
    client: &mut Client,
    group_name: &str,
    text: &str,
) -> anyhow::Result<usize> {
    let group_id = client
        .state
        .group_id_by_name(group_name)
        .ok_or_else(|| anyhow::anyhow!("unknown group '{group_name}'"))?;
    let (members, _creator) = {
        let group = client
            .state
            .groups
            .get(&group_id)
            .ok_or_else(|| anyhow::anyhow!("unknown group"))?;
        (group.members.clone(), group.creator)
    };
    let pickle = match client
        .state
        .groups
        .get(&group_id)
        .and_then(|group| group.outbound.clone())
    {
        Some(pickle) => pickle,
        None => {
            // First message from this device: start our own Megolm session and
            // hand the key to the other verified members before sending.
            let notes = share_session(client, &group_id).await?;
            for note in &notes {
                if note.contains("failed") || note.contains("UNVERIFIED") {
                    tracing::warn!(note = %note, "group session distribution");
                }
            }
            client
                .state
                .groups
                .get(&group_id)
                .and_then(|group| group.outbound.clone())
                .ok_or_else(|| anyhow::anyhow!("failed to start a group session"))?
        }
    };
    let mut outbound = megolm::outbound_from_pickle_bytes(&pickle)?;
    let session_id = outbound.session_id();
    let inner = GroupInner {
        v: PROTOCOL_VERSION,
        group: group_id,
        sender: client.state.account,
        sent_at: now_unix(),
        text: text.to_string(),
        file: None,
    };
    let ciphertext = megolm::encrypt(&mut outbound, &inner.encode()?);
    let payload = Payload::new(
        client.state.epoch,
        PayloadKind::GroupText {
            group: group_id,
            session_id,
            megolm: ciphertext,
        },
    );
    // Persist the advanced Megolm ratchet before any network operation.
    if let Some(group) = client.state.groups.get_mut(&group_id) {
        group.outbound = Some(megolm::outbound_to_pickle_bytes(&outbound)?);
    }
    client.save()?;

    let mut sent = 0;
    for member in members.iter().copied() {
        if member == client.state.account {
            continue;
        }
        let Some(contact) = client.state.contacts.get(&member).cloned() else {
            continue;
        };
        if !contact.verified {
            continue;
        }
        sent += send_payload_to_contact_inner(client, &contact, &payload, false).await?;
    }
    send_payload_to_own_devices(client, &payload).await;
    client.state.history.push(HistoryEntry {
        at: now_unix(),
        from: client.state.account,
        to: None,
        group: Some(group_id),
        text: text.to_string(),
        sent_at: inner.sent_at,
        warning: None,
        file: None,
    });
    client.save()?;
    Ok(sent)
}

pub async fn group_send_file(
    client: &mut Client,
    group_name: &str,
    path: &Path,
    caption: &str,
) -> anyhow::Result<usize> {
    let group_id = client
        .state
        .group_id_by_name(group_name)
        .ok_or_else(|| anyhow::anyhow!("unknown group '{group_name}'"))?;
    let (members, _creator) = {
        let group = client
            .state
            .groups
            .get(&group_id)
            .ok_or_else(|| anyhow::anyhow!("unknown group"))?;
        (group.members.clone(), group.creator)
    };
    let pickle = match client
        .state
        .groups
        .get(&group_id)
        .and_then(|group| group.outbound.clone())
    {
        Some(pickle) => pickle,
        None => {
            let notes = share_session(client, &group_id).await?;
            for note in &notes {
                if note.contains("failed") || note.contains("UNVERIFIED") {
                    tracing::warn!(note = %note, "group session distribution");
                }
            }
            client
                .state
                .groups
                .get(&group_id)
                .and_then(|group| group.outbound.clone())
                .ok_or_else(|| anyhow::anyhow!("failed to start a group session"))?
        }
    };
    let file = prepare_attachment(client, path).await?;
    let meta = file_payload(&file)?;
    let mut outbound = megolm::outbound_from_pickle_bytes(&pickle)?;
    let session_id = outbound.session_id();
    let inner = GroupInner {
        v: PROTOCOL_VERSION,
        group: group_id,
        sender: client.state.account,
        sent_at: now_unix(),
        text: caption.to_string(),
        file: Some(meta),
    };
    let ciphertext = megolm::encrypt(&mut outbound, &inner.encode()?);
    let payload = Payload::new(
        client.state.epoch,
        PayloadKind::GroupText {
            group: group_id,
            session_id,
            megolm: ciphertext,
        },
    );
    if let Some(group) = client.state.groups.get_mut(&group_id) {
        group.outbound = Some(megolm::outbound_to_pickle_bytes(&outbound)?);
    }
    client.save()?;

    let mut sent = 0;
    for member in members.iter().copied() {
        if member == client.state.account {
            continue;
        }
        let Some(contact) = client.state.contacts.get(&member).cloned() else {
            continue;
        };
        if !contact.verified {
            continue;
        }
        sent += send_payload_to_contact_inner(client, &contact, &payload, false).await?;
    }
    send_payload_to_own_devices(client, &payload).await;
    let text = if caption.trim().is_empty() {
        file.name.clone()
    } else {
        caption.to_string()
    };
    client.state.history.push(HistoryEntry {
        at: now_unix(),
        from: client.state.account,
        to: None,
        group: Some(group_id),
        text,
        sent_at: inner.sent_at,
        warning: None,
        file: Some(file),
    });
    client.save()?;
    Ok(sent)
}

pub async fn group_add(
    client: &mut Client,
    group_name: &str,
    member: &AccountId,
) -> anyhow::Result<Vec<String>> {
    let group_id = client
        .state
        .group_id_by_name(group_name)
        .ok_or_else(|| anyhow::anyhow!("unknown group '{group_name}'"))?;
    {
        let group = client
            .state
            .groups
            .get(&group_id)
            .ok_or_else(|| anyhow::anyhow!("unknown group"))?;
        if group.creator != client.state.account {
            bail!("only the creator can change group membership");
        }
    }
    if !client.state.contacts.contains_key(member) {
        bail!("contact {member} is unknown; add it first");
    }
    if let Some(group) = client.state.groups.get_mut(&group_id) {
        group.members.insert(*member);
    }
    rotate_group(client, &group_id).await
}

pub async fn group_remove(
    client: &mut Client,
    group_name: &str,
    member: &AccountId,
) -> anyhow::Result<Vec<String>> {
    let group_id = client
        .state
        .group_id_by_name(group_name)
        .ok_or_else(|| anyhow::anyhow!("unknown group '{group_name}'"))?;
    {
        let group = client
            .state
            .groups
            .get(&group_id)
            .ok_or_else(|| anyhow::anyhow!("unknown group"))?;
        if group.creator != client.state.account {
            bail!("only the creator can change group membership");
        }
        if group.creator == *member {
            bail!("the creator cannot remove itself");
        }
    }
    if let Some(group) = client.state.groups.get_mut(&group_id) {
        group.members.remove(member);
    }
    rotate_group(client, &group_id).await
}

/// Delete a contact from this profile. The relay and the other person are not
/// touched. Local 1:1 history, Olm sessions and locked pending envelopes for
/// this contact are removed too, so the profile no longer holds message text or
/// file keys for the deleted conversation. Group history is kept.
///
/// Returns the number of local 1:1 messages removed.
pub fn contact_delete(client: &mut Client, account: &AccountId) -> anyhow::Result<usize> {
    if client.state.contacts.remove(account).is_none() {
        bail!("unknown contact {account}");
    }
    let session_prefix = format!("{account}:");
    client
        .state
        .sessions
        .retain(|key, _| !key.starts_with(&session_prefix));
    client.state.pending.retain(|pending| match pending {
        Pending::Sealed { sender_hint, .. } => sender_hint != account,
        Pending::Payload { .. } => true,
    });
    let before = client.state.history.len();
    client.state.history.retain(|entry| {
        entry.group.is_some() || (entry.from != *account && entry.to != Some(*account))
    });
    let removed = before - client.state.history.len();
    client.save()?;
    Ok(removed)
}

/// Leave a group. This is local-only: ParaChat has no leave message, so the
/// creator still lists this member until they remove the UID. The group and its
/// local message history are deleted from this profile.
///
/// Returns the number of local group messages removed.
pub fn group_leave(client: &mut Client, group_name: &str) -> anyhow::Result<usize> {
    let group_id = client
        .state
        .group_id_by_name(group_name)
        .ok_or_else(|| anyhow::anyhow!("unknown group '{group_name}'"))?;
    client
        .state
        .groups
        .remove(&group_id)
        .ok_or_else(|| anyhow::anyhow!("unknown group '{group_name}'"))?;
    let before = client.state.history.len();
    client
        .state
        .history
        .retain(|entry| entry.group != Some(group_id));
    let removed = before - client.state.history.len();
    client.save()?;
    Ok(removed)
}

pub struct Received {
    pub messages: Vec<String>,
    pub locked: usize,
    pub invalid: usize,
}

pub async fn recv(client: &mut Client) -> anyhow::Result<Received> {
    // Best effort: keep our own bundle fresh even if the relay is flaky.
    if let Err(err) = refresh_bundle(client).await {
        tracing::warn!(error = %err, "bundle refresh failed");
    }
    // Authenticate self-sync copies against our published device records.
    if let Err(err) = fetch_own_devices(client).await {
        tracing::warn!(error = %err, "could not fetch own bundle for self-sync authentication");
    }
    let inbox = client.relay.inbox(&client.state.auth_token).await?;
    let mut to_ack = Vec::new();
    let mut messages = Vec::new();
    let mut invalid = 0usize;

    for item in inbox.items {
        if client.state.seen.contains(&item.msg_id) {
            to_ack.push(item.msg_id);
            continue;
        }
        let body = match client
            .relay
            .get_object(&client.state.auth_token, &item.msg_id)
            .await
        {
            Ok(body) => body,
            Err(ApiError::Status { status: 404, .. }) => {
                // The relay expired or lost the blob. Stop advertising it in
                // the inbox instead of retrying forever.
                to_ack.push(item.msg_id);
                continue;
            }
            Err(_) => continue,
        };
        match process_sealed(client, item.msg_id, &body) {
            Outcome::Messages(mut lines) => {
                messages.append(&mut lines);
                to_ack.push(item.msg_id);
            }
            Outcome::Info(line) => {
                messages.push(line);
                to_ack.push(item.msg_id);
            }
            Outcome::LockedSealed { hint, reason } => {
                messages.push(format!(
                    "LOCKED message {} from {}: {reason}",
                    item.msg_id, hint
                ));
                client.state.pending.push(Pending::Sealed {
                    msg_id: item.msg_id,
                    body,
                    at: now_unix(),
                    sender_hint: hint,
                });
                to_ack.push(item.msg_id);
            }
            Outcome::LockedPayload {
                sender,
                payload,
                reason,
            } => {
                messages.push(format!(
                    "LOCKED message {} from {}: {reason}",
                    item.msg_id, sender
                ));
                client.state.pending.push(Pending::Payload {
                    msg_id: item.msg_id,
                    sender,
                    payload,
                    at: now_unix(),
                });
                to_ack.push(item.msg_id);
            }
            Outcome::Invalid(reason) => {
                invalid += 1;
                messages.push(format!(
                    "REJECTED message {}: {reason} (left unacknowledged)",
                    item.msg_id
                ));
                continue;
            }
        }
        client.state.seen.insert(item.msg_id);
    }

    // A sender may have linked a new device since we last fetched their
    // bundle, leaving their messages locked on a device-key mismatch.
    // Refresh verified contacts with locked mail, then retry the buffer
    // (a group key may also have arrived after a group message).
    let mut hints: Vec<AccountId> = Vec::new();
    for item in &client.state.pending {
        if let Pending::Sealed { sender_hint, .. } = item {
            if sender_hint != &client.state.account
                && client
                    .state
                    .contacts
                    .get(sender_hint)
                    .is_some_and(|contact| contact.verified)
                && !hints.contains(sender_hint)
            {
                hints.push(*sender_hint);
            }
        }
    }
    for hint in hints {
        if let Err(err) = fetch_contact_bundle(client, &hint, None).await {
            tracing::warn!(error = %err, contact = %hint, "contact bundle refresh failed");
        }
    }
    messages.append(&mut retry_pending(client));
    // Report what is *still* locked after retries (a group key arriving in
    // the same inbox may have unlocked messages counted during the loop).
    let locked = client.state.pending.len();
    if !to_ack.is_empty() {
        client.relay.ack(&client.state.auth_token, to_ack).await?;
    }
    client.save()?;
    Ok(Received {
        messages,
        locked,
        invalid,
    })
}

enum Outcome {
    Messages(Vec<String>),
    Info(String),
    LockedSealed {
        hint: AccountId,
        reason: String,
    },
    LockedPayload {
        sender: AccountId,
        payload: Vec<u8>,
        reason: String,
    },
    Invalid(String),
}

fn process_sealed(client: &mut Client, msg_id: MsgId, body: &[u8]) -> Outcome {
    let plaintext = match seal::open(
        &client.state.device_x_secret,
        &client.state.mailbox,
        &msg_id,
        body,
    ) {
        Ok(plaintext) => plaintext,
        Err(err) => return Outcome::Invalid(format!("sealed sender authentication failed: {err}")),
    };
    let unpadded = match parachat_proto::pad::unpad(&plaintext) {
        Ok(unpadded) => unpadded,
        Err(err) => return Outcome::Invalid(format!("bad padding: {err}")),
    };
    let inner = match SealedInner::decode(unpadded) {
        Ok(inner) => inner,
        Err(err) => return Outcome::Invalid(format!("bad sealed inner: {err}")),
    };
    let sender = inner.sender_account;

    if sender == client.state.account {
        // Self-sync copy from one of our other devices. The claim inside the
        // envelope is not proof: anyone can seal a message to a published
        // device key. Only accept it if the claimed device keys exactly
        // match a record in our own master-signed bundle.
        if inner.sender_device == client.state.device_id {
            return Outcome::Invalid("self-sync copy claims to originate from this device".into());
        }
        let Some(_device) = client.own_devices.iter().find(|device| {
            device.device_id == inner.sender_device
                && device.curve25519 == inner.sender_curve
                && device.ed25519 == inner.sender_ed
        }) else {
            return Outcome::LockedSealed {
                hint: sender,
                reason: "own device key does not match our published bundle".into(),
            };
        };
    } else {
        let Some(contact) = client.state.contacts.get(&sender).cloned() else {
            return Outcome::LockedSealed {
                hint: sender,
                reason: "unknown sender (not a contact)".into(),
            };
        };
        if !contact.verified {
            return Outcome::LockedSealed {
                hint: sender,
                reason: "sender is not verified".into(),
            };
        }
        let Some(_device) = contact.devices.iter().find(|device| {
            device.device_id == inner.sender_device
                && device.curve25519 == inner.sender_curve
                && device.ed25519 == inner.sender_ed
        }) else {
            return Outcome::LockedSealed {
                hint: sender,
                reason: "sender device key does not match the verified bundle".into(),
            };
        };
    }

    let message = match olm::message_from_parts(inner.olm_type, &inner.olm) {
        Ok(message) => message,
        Err(err) => return Outcome::Invalid(format!("bad olm message: {err}")),
    };
    let used_otk = olm::prekey_one_time_key(&message);
    let session_key = format!("{}:{}", sender, inner.sender_device);

    let mut account = match olm::account_from_pickle_bytes(&client.state.olm_account) {
        Ok(account) => account,
        Err(err) => return Outcome::Invalid(format!("load olm account: {err}")),
    };

    let decrypted = if let Some(pickle) = client.state.sessions.get(&session_key) {
        match olm::session_from_pickle_bytes(pickle) {
            Ok(mut session) => match session.decrypt(&message) {
                Ok(plaintext) => {
                    match olm::session_to_pickle_bytes(&session) {
                        Ok(bytes) => {
                            client.state.sessions.insert(session_key.clone(), bytes);
                        }
                        Err(err) => return Outcome::Invalid(format!("save olm session: {err}")),
                    }
                    Ok(plaintext)
                }
                Err(_) => {
                    // A new session from the same device arrives as a pre-key
                    // message. Fall back to accepting it.
                    if inner.olm_type == 0 {
                        match olm::inbound_session(&mut account, &inner.sender_curve, &message) {
                            Ok((session, plaintext)) => {
                                match olm::session_to_pickle_bytes(&session) {
                                    Ok(bytes) => {
                                        client.state.sessions.insert(session_key.clone(), bytes);
                                    }
                                    Err(err) => {
                                        return Outcome::Invalid(format!("save olm session: {err}"))
                                    }
                                }
                                Ok(plaintext)
                            }
                            Err(err) => Err(err),
                        }
                    } else {
                        Err(parachat_crypto::CryptoError::Decrypt)
                    }
                }
            },
            Err(err) => Err(err),
        }
    } else if inner.olm_type == 0 {
        match olm::inbound_session(&mut account, &inner.sender_curve, &message) {
            Ok((session, plaintext)) => {
                match olm::session_to_pickle_bytes(&session) {
                    Ok(bytes) => {
                        client.state.sessions.insert(session_key.clone(), bytes);
                    }
                    Err(err) => return Outcome::Invalid(format!("save olm session: {err}")),
                }
                Ok(plaintext)
            }
            Err(err) => Err(err),
        }
    } else {
        Err(parachat_crypto::CryptoError::Encoding(
            "normal olm message without a session".into(),
        ))
    };

    let plaintext = match decrypted {
        Ok(plaintext) => plaintext,
        Err(err) => return Outcome::Invalid(format!("olm decryption failed: {err}")),
    };
    if let Some(used) = used_otk {
        client.state.otks.retain(|otk| otk.key != used);
    }
    match olm::account_to_pickle_bytes(&account) {
        Ok(bytes) => client.state.olm_account = bytes,
        Err(err) => return Outcome::Invalid(format!("save olm account: {err}")),
    }

    process_payload(client, sender, &plaintext)
}

fn process_payload(client: &mut Client, sender: AccountId, payload_bytes: &[u8]) -> Outcome {
    let payload = match Payload::decode(payload_bytes) {
        Ok(payload) => payload,
        Err(err) => return Outcome::Invalid(format!("bad payload: {err}")),
    };
    let warning = clock_warning(&payload);
    // Filing recipient for direct messages. A third-party sender payload is
    // always addressed to this device (it was sealed to us), whatever its
    // `to` claim says. A self-sync copy is authenticated against our own
    // published bundle in `process_sealed`, so there the sender device's
    // intended recipient is honored — that is what lets a linked device
    // file a sibling's sent message under the right conversation instead
    // of as addressed to itself.
    let direct_to = if sender == client.state.account {
        payload.to.unwrap_or(client.state.account)
    } else {
        client.state.account
    };
    match payload.kind {
        PayloadKind::Text { text } => {
            let name = display_name(client, &sender);
            let mut lines = Vec::new();
            if let Some(warning) = &warning {
                lines.push(format!("WARNING: {warning}"));
            }
            lines.push(format!("{name}: {text}"));
            client.state.history.push(HistoryEntry {
                at: now_unix(),
                from: sender,
                to: Some(direct_to),
                group: None,
                text,
                sent_at: payload.sent_at,
                warning,
                file: None,
            });
            Outcome::Messages(lines)
        }
        PayloadKind::File { file, caption } => {
            let name = display_name(client, &sender);
            let mut lines = Vec::new();
            if let Some(warning) = &warning {
                lines.push(format!("WARNING: {warning}"));
            }
            lines.push(format!(
                "{name}: [file] {} ({} bytes){}",
                file.name,
                file.size,
                if caption.trim().is_empty() {
                    String::new()
                } else {
                    format!(" — {caption}")
                }
            ));
            let entry = FileEntry {
                attachment: file.attachment,
                name: file.name,
                mime: file.mime,
                size: file.size,
                key: file.key,
                nonce: file.nonce,
            };
            client.state.history.push(HistoryEntry {
                at: now_unix(),
                from: sender,
                to: Some(direct_to),
                group: None,
                text: if caption.trim().is_empty() {
                    entry.name.clone()
                } else {
                    caption
                },
                sent_at: payload.sent_at,
                warning,
                file: Some(entry),
            });
            Outcome::Messages(lines)
        }
        PayloadKind::GroupText {
            group,
            session_id,
            megolm: ciphertext,
        } => {
            let Some(pickle) = client.state.inbound_groups.get(&session_id).cloned() else {
                return Outcome::LockedPayload {
                    sender,
                    payload: payload_bytes.to_vec(),
                    reason: "missing group key (waiting for the creator's key)".into(),
                };
            };
            let mut inbound = match megolm::inbound_from_pickle_bytes(&pickle) {
                Ok(inbound) => inbound,
                Err(err) => return Outcome::Invalid(format!("load inbound group: {err}")),
            };
            let decrypted = match megolm::decrypt(&mut inbound, &ciphertext) {
                Ok((plaintext, _index)) => plaintext,
                Err(err) => return Outcome::Invalid(format!("group authentication failed: {err}")),
            };
            let inner = match GroupInner::decode(&decrypted) {
                Ok(inner) => inner,
                Err(err) => return Outcome::Invalid(format!("bad group payload: {err}")),
            };
            if inner.group != group {
                return Outcome::Invalid("group id mismatch inside megolm message".into());
            }
            if inner.sender != sender {
                return Outcome::Invalid("group sender does not match olm sender".into());
            }
            if let Some(group_record) = client.state.groups.get(&group) {
                if !group_record.members.contains(&sender) {
                    return Outcome::Invalid("sender is not a member of this group".into());
                }
            }
            if let Ok(bytes) = megolm::inbound_to_pickle_bytes(&inbound) {
                client.state.inbound_groups.insert(session_id, bytes);
            }
            let group_name = client
                .state
                .groups
                .get(&group)
                .map(|group| group.name.clone())
                .unwrap_or_else(|| group.to_hex());
            let name = display_name(client, &sender);
            let mut lines = Vec::new();
            if let Some(warning) = &warning {
                lines.push(format!("WARNING: {warning}"));
            }
            let file = inner.file.as_ref().map(|file| FileEntry {
                attachment: file.attachment,
                name: file.name.clone(),
                mime: file.mime.clone(),
                size: file.size,
                key: file.key,
                nonce: file.nonce.clone(),
            });
            let text = if let Some(file) = &file {
                if inner.text.trim().is_empty() {
                    file.name.clone()
                } else {
                    inner.text.clone()
                }
            } else {
                inner.text.clone()
            };
            let shown = if let Some(file) = &file {
                format!("[file] {} ({} bytes)", file.name, file.size)
            } else {
                inner.text.clone()
            };
            lines.push(format!("[{group_name}] {name}: {shown}"));
            client.state.history.push(HistoryEntry {
                at: now_unix(),
                from: sender,
                to: None,
                group: Some(group),
                text,
                sent_at: inner.sent_at,
                warning,
                file,
            });
            Outcome::Messages(lines)
        }
        PayloadKind::GroupKey {
            group,
            name,
            creator,
            session_id,
            session_key,
            members,
        } => {
            let self_account = client.state.account;
            let mut listed: std::collections::BTreeSet<AccountId> = members.into_iter().collect();
            if let Some(existing) = client.state.groups.get(&group) {
                if existing.creator != creator {
                    return Outcome::Invalid("group creator mismatch".into());
                }
                // Only the creator may change membership. Other members can
                // start their own Megolm session, but only for the same set.
                if sender != creator {
                    let mut expected = existing.members.clone();
                    expected.insert(self_account);
                    listed.insert(self_account);
                    if listed != expected {
                        return Outcome::Invalid(
                            "non-creator tried to change group membership".into(),
                        );
                    }
                }
                if !existing.members.contains(&sender) {
                    return Outcome::Invalid("group key sender is not a member".into());
                }
            }
            if !listed.contains(&sender) {
                return Outcome::Invalid("group key omits its own sender".into());
            }
            listed.insert(self_account);
            let inbound = match megolm::inbound_from_key(&session_key) {
                Ok(inbound) => inbound,
                Err(err) => return Outcome::Invalid(format!("bad group session key: {err}")),
            };
            let bytes = match megolm::inbound_to_pickle_bytes(&inbound) {
                Ok(bytes) => bytes,
                Err(err) => return Outcome::Invalid(format!("save group key: {err}")),
            };
            client.state.inbound_groups.insert(session_id, bytes);
            let entry = client.state.groups.entry(group).or_insert_with(|| Group {
                id: group,
                name: name.clone(),
                creator,
                members: std::collections::BTreeSet::new(),
                outbound: None,
                created_at: now_unix(),
            });
            entry.name = name.clone();
            entry.creator = creator;
            entry.members = listed;
            Outcome::Info(format!("group key received for '{name}'"))
        }
        PayloadKind::VerifyRequest { .. } | PayloadKind::VerifyResponse { .. } => Outcome::Info(
            "verification handshake payload received (in-person SAS is authoritative)".into(),
        ),
    }
}

/// Retry messages that were buffered while a contact was unverified or a group
/// key was missing. Used by the CLI after verification and by `recv`.
pub fn retry_pending_public(client: &mut Client) -> Vec<String> {
    let lines = retry_pending(client);
    let _ = client.save();
    lines
}

fn retry_pending(client: &mut Client) -> Vec<String> {
    let pending = std::mem::take(&mut client.state.pending);
    let mut keep = Vec::new();
    let mut lines = Vec::new();
    for item in pending {
        match item {
            Pending::Sealed {
                msg_id,
                body,
                at,
                sender_hint,
            } => {
                let verified = sender_hint == client.state.account
                    || client
                        .state
                        .contacts
                        .get(&sender_hint)
                        .map(|contact| contact.verified)
                        .unwrap_or(false);
                if !verified {
                    keep.push(Pending::Sealed {
                        msg_id,
                        body,
                        at,
                        sender_hint,
                    });
                    continue;
                }
                match process_sealed(client, msg_id, &body) {
                    Outcome::Messages(mut new) => lines.append(&mut new),
                    Outcome::Info(line) => lines.push(line),
                    Outcome::LockedSealed { hint, .. } => {
                        keep.push(Pending::Sealed {
                            msg_id,
                            body,
                            at,
                            sender_hint: hint,
                        });
                        // Still locked: stay quiet. The first LOCKED notice
                        // was shown when the message arrived; repeating it
                        // on every poll would spam the log.
                    }
                    Outcome::LockedPayload {
                        sender,
                        payload,
                        reason: _,
                    } => {
                        keep.push(Pending::Payload {
                            msg_id,
                            sender,
                            payload,
                            at,
                        });
                        // Still locked: stay quiet. The first LOCKED notice
                        // was shown when the message arrived; repeating it
                        // on every poll would spam the log.
                    }
                    Outcome::Invalid(reason) => {
                        lines.push(format!("REJECTED buffered message {msg_id}: {reason}"));
                    }
                }
            }
            Pending::Payload {
                msg_id,
                sender,
                payload,
                at,
            } => match process_payload(client, sender, &payload) {
                Outcome::Messages(mut new) => lines.append(&mut new),
                Outcome::Info(line) => lines.push(line),
                Outcome::LockedPayload {
                    sender,
                    payload,
                    reason: _,
                } => {
                    keep.push(Pending::Payload {
                        msg_id,
                        sender,
                        payload,
                        at,
                    });
                    // Still locked: stay quiet (see above).
                }
                Outcome::LockedSealed { .. } => {
                    // Payload retries cannot produce this; stay quiet.
                }
                Outcome::Invalid(reason) => {
                    lines.push(format!("REJECTED buffered message {msg_id}: {reason}"));
                }
            },
        }
    }
    client.state.pending = keep;
    lines
}

fn clock_warning(payload: &Payload) -> Option<String> {
    let now = now_unix();
    let skew = payload.sent_at.abs_diff(now);
    if skew > 120 {
        return Some(format!(
            "peer clock differs by ~{skew}s; the message is authenticated but timestamps may be wrong"
        ));
    }
    let local = current_epoch();
    let epoch_skew = payload.epoch.abs_diff(local);
    if epoch_skew > 1 {
        return Some(format!(
            "peer epoch {} differs from local epoch {}; check the system clock",
            payload.epoch, local
        ));
    }
    None
}

pub fn display_name(client: &Client, account: &AccountId) -> String {
    client
        .state
        .contacts
        .get(account)
        .map(|contact| {
            if contact.alias.is_empty() {
                short_id(account)
            } else {
                contact.alias.clone()
            }
        })
        .unwrap_or_else(|| short_id(account))
}

pub fn short_id(account: &AccountId) -> String {
    let hex = account.to_hex();
    format!("{}…", &hex[..8])
}

pub fn contact_summary(_client: &Client, contact: &Contact) -> String {
    let status = if contact.verified {
        "verified"
    } else {
        "UNVERIFIED"
    };
    format!(
        "{}  {}  [{}]  master={}  sas={}  devices={}",
        contact.account,
        if contact.alias.is_empty() {
            "-"
        } else {
            &contact.alias
        },
        status,
        contact.master_pub.to_hex(),
        contact.sas,
        contact.devices.len()
    )
}

pub fn group_summary(client: &Client, group: &Group) -> String {
    let members: Vec<String> = group
        .members
        .iter()
        .map(|member| {
            let label = display_name(client, member);
            let status = if member == &client.state.account {
                "self"
            } else {
                match client.state.contacts.get(member) {
                    Some(contact) if contact.verified => "verified",
                    Some(_) => "UNVERIFIED",
                    None => "unknown",
                }
            };
            format!("{label} ({status})")
        })
        .collect();
    format!(
        "{}  id={}  creator={}  members: {}",
        group.name,
        group.id,
        display_name(client, &group.creator),
        members.join(", ")
    )
}

pub fn import_qr_payload(payload: &str) -> anyhow::Result<(AccountId, Key32)> {
    let rest = payload
        .strip_prefix("parachat://verify/v1?")
        .ok_or_else(|| anyhow::anyhow!("not a ParaChat verification QR"))?;
    let mut uid = None;
    let mut master = None;
    for pair in rest.split('&') {
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("malformed QR payload"))?;
        match key {
            "uid" => uid = Some(value.parse::<AccountId>()?),
            "master" => master = Some(value.parse::<Key32>()?),
            _ => {}
        }
    }
    let uid = uid.ok_or_else(|| anyhow::anyhow!("QR payload is missing uid"))?;
    let master = master.ok_or_else(|| anyhow::anyhow!("QR payload is missing master key"))?;
    Ok((uid, master))
}

/// Wipe a temporary secret buffer; used for init-time material.
pub fn wipe(bytes: &mut [u8; 32]) {
    bytes.zeroize();
}

#[cfg(test)]
mod tests {
    use super::{
        assemble_link_qr_parts, clean_input_path, device_link_qr_parts, parse_device_link_uri,
        parse_link_qr_part,
    };
    use std::path::Path;

    #[test]
    fn link_qr_parts_roundtrip_out_of_order() {
        let code = format!("PCL1-{}", "ab".repeat(900));
        let key = "cd".repeat(32);
        let parts = device_link_qr_parts(&code, &key);
        assert!(
            parts.parts.len() > 1,
            "long link splits into multiple parts"
        );
        let parsed: Vec<_> = parts
            .parts
            .iter()
            .map(|p| parse_link_qr_part(p).expect("part parses"))
            .collect();
        assert!(parsed
            .iter()
            .all(|p| p.sid == parts.sid && p.total == parts.parts.len()));
        // Incomplete set does not assemble.
        assert!(assemble_link_qr_parts(&parsed[..parsed.len() - 1]).is_none());
        let mut shuffled = parsed.clone();
        shuffled.reverse();
        let inner = assemble_link_qr_parts(&shuffled).expect("assembles");
        assert_eq!(parse_device_link_uri(&inner), Some((code, key)));
    }

    #[test]
    fn pasted_paths_lose_surrounding_quotes() {
        // Explorer's "Copy as path" is the usual source of os error 123.
        assert_eq!(
            clean_input_path(Path::new("  \"C:\\Users\\me\\a b.txt\"  ")),
            Path::new("C:\\Users\\me\\a b.txt")
        );
        assert_eq!(
            clean_input_path(Path::new("'C:\\tmp\\x.txt'")),
            Path::new("C:\\tmp\\x.txt")
        );
        assert_eq!(
            clean_input_path(Path::new("C:\\tmp\\x.txt")),
            Path::new("C:\\tmp\\x.txt")
        );
        assert_eq!(clean_input_path(Path::new("")), Path::new(""));
    }

    #[test]
    fn file_urls_are_normalized() {
        if cfg!(windows) {
            assert_eq!(
                clean_input_path(Path::new("file:///C:/Users/me/a.txt")),
                Path::new("C:/Users/me/a.txt")
            );
        } else {
            assert_eq!(
                clean_input_path(Path::new("file:///home/me/a.txt")),
                Path::new("/home/me/a.txt")
            );
        }
    }
}
