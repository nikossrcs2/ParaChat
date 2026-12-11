use crate::epoch::EpochChain;
use crate::keys::{ed_public, sign, verifying_key, x_public};
use crate::{CryptoError, Result};
use ed25519_dalek::{Signature, SigningKey};
use parachat_proto::bundle::{account_tbs, device_tbs};
use parachat_proto::{
    account_id_from_master, device_id_from_ed25519, epoch_of, AccountBundle, AccountId,
    DeviceBundle, DeviceId, Key32, MailboxId, Otk, Sig64, PROTOCOL_VERSION,
};
use x25519_dalek::StaticSecret;

pub struct BundleInput<'a> {
    pub master: &'a SigningKey,
    pub device_ed: &'a SigningKey,
    pub device_x: &'a StaticSecret,
    pub olm_curve: Key32,
    pub mailbox: MailboxId,
    pub one_time_keys: Vec<Otk>,
    pub epoch: &'a EpochChain,
    pub now: u64,
}

/// Build and sign a complete account bundle. The master key signs the bundle;
/// the device and epoch keys counter-sign the device record.
pub fn build_account_bundle(input: BundleInput<'_>) -> Result<AccountBundle> {
    let master_pub = ed_public(input.master);
    let account = account_id_from_master(master_pub.as_bytes());
    let device_ed_pub = ed_public(input.device_ed);
    let device_id = device_id_from_ed25519(device_ed_pub.as_bytes());

    let mut device = DeviceBundle {
        device_id,
        ed25519: device_ed_pub,
        curve25519: input.olm_curve,
        seal: x_public(input.device_x),
        mailbox: input.mailbox,
        one_time_keys: input.one_time_keys,
        epoch: input.epoch.epoch(),
        epoch_pub: input.epoch.public_key(),
        issued_at: input.now,
        sig_device: Sig64::zero(),
        sig_epoch: Sig64::zero(),
    };

    let tbs = device_tbs(&account, &device)?;
    device.sig_device = sign(input.device_ed, &tbs);
    device.sig_epoch = sign(&input.epoch.signing_key(), &tbs);

    let mut bundle = AccountBundle {
        v: PROTOCOL_VERSION,
        account,
        master_pub,
        devices: vec![device],
        issued_at: input.now,
        sig_master: Sig64::zero(),
    };
    let account_tbs = account_tbs(&bundle)?;
    bundle.sig_master = sign(input.master, &account_tbs);
    Ok(bundle)
}

#[allow(clippy::too_many_arguments)]
pub fn add_device(
    bundle: &mut AccountBundle,
    master: &SigningKey,
    device_ed: &SigningKey,
    device_x: &StaticSecret,
    olm_curve: Key32,
    mailbox: MailboxId,
    one_time_keys: Vec<Otk>,
    epoch: &EpochChain,
    now: u64,
) -> Result<()> {
    let device_ed_pub = ed_public(device_ed);
    let device_id = device_id_from_ed25519(device_ed_pub.as_bytes());
    let mut device = DeviceBundle {
        device_id,
        ed25519: device_ed_pub,
        curve25519: olm_curve,
        seal: x_public(device_x),
        mailbox,
        one_time_keys,
        epoch: epoch.epoch(),
        epoch_pub: epoch.public_key(),
        issued_at: now,
        sig_device: Sig64::zero(),
        sig_epoch: Sig64::zero(),
    };
    let tbs = device_tbs(&bundle.account, &device)?;
    device.sig_device = sign(device_ed, &tbs);
    device.sig_epoch = sign(&epoch.signing_key(), &tbs);
    bundle.devices.push(device);
    bundle.issued_at = now;
    let tbs = account_tbs(bundle)?;
    bundle.sig_master = sign(master, &tbs);
    Ok(())
}

#[derive(Clone, Debug)]
pub struct VerifiedBundle {
    pub account: AccountId,
    pub master_pub: Key32,
    pub devices: Vec<DeviceBundle>,
    pub issued_at: u64,
}

impl VerifiedBundle {
    pub fn device(&self, id: &DeviceId) -> Option<&DeviceBundle> {
        self.devices.iter().find(|d| &d.device_id == id)
    }
}

const MAX_BUNDLE_AGE_SECS: u64 = 30 * 24 * 3600;
const MAX_FUTURE_SKEW_SECS: u64 = 300;
/// A bundle older than this epoch window is rejected. Clients republish on every
/// network command, so a device that has been offline for more than an hour must
/// come online again before others can send to it. This is fail-closed on
/// purpose: a stale prekey bundle must not silently authorize delivery.
const MAX_EPOCH_AGE: u32 = 1;

/// Merge a freshly built single-device record into the bundle currently
/// published for the account. A device must never publish only itself: that
/// would erase every other linked device from the account bundle. Other
/// devices' records are kept exactly as published (their one-time keys are
/// theirs to rotate), this device's record is replaced, and the master key
/// re-signs the whole bundle. Devices are sorted by id so the result is
/// deterministic.
pub fn merge_bundles(
    master: &SigningKey,
    existing: Option<AccountBundle>,
    own: AccountBundle,
) -> Result<AccountBundle> {
    let own_device = own
        .devices
        .first()
        .cloned()
        .ok_or_else(|| CryptoError::Encoding("own bundle has no device".into()))?;
    let mut devices: Vec<DeviceBundle> = Vec::new();
    if let Some(existing) = existing {
        if existing.account != own.account || existing.master_pub != own.master_pub {
            return Err(CryptoError::AccountMismatch);
        }
        devices.extend(
            existing
                .devices
                .into_iter()
                .filter(|device| device.device_id != own_device.device_id),
        );
    }
    devices.push(own_device);
    devices.sort_by_key(|device| device.device_id.to_hex());
    let mut bundle = AccountBundle {
        v: PROTOCOL_VERSION,
        account: own.account,
        master_pub: own.master_pub,
        devices,
        issued_at: own.issued_at,
        sig_master: Sig64::zero(),
    };
    let tbs = account_tbs(&bundle)?;
    bundle.sig_master = sign(master, &tbs);
    Ok(bundle)
}

/// Verify every signature and binding in a bundle, without the epoch
/// freshness window. `expected_master` is the pinned key for an
/// already-verified contact; if present it must match.
///
/// This is the right check when *publishing or merging*: a merged bundle
/// legitimately contains records for linked devices that are currently
/// offline, and their (stale) epoch must not invalidate the whole bundle.
/// Epochs from the future and duplicate devices are still rejected.
pub fn verify_bundle_signatures(
    bundle: &AccountBundle,
    now: u64,
    expected_master: Option<&Key32>,
) -> Result<VerifiedBundle> {
    if bundle.v != PROTOCOL_VERSION {
        return Err(CryptoError::Proto(
            parachat_proto::ProtoError::UnsupportedVersion(bundle.v),
        ));
    }
    if bundle.devices.is_empty() {
        return Err(CryptoError::Encoding("bundle has no devices".into()));
    }
    if bundle.account != account_id_from_master(bundle.master_pub.as_bytes()) {
        return Err(CryptoError::AccountMismatch);
    }
    if let Some(pinned) = expected_master {
        if pinned != &bundle.master_pub {
            return Err(CryptoError::PinMismatch);
        }
    }
    if bundle.issued_at > now.saturating_add(MAX_FUTURE_SKEW_SECS) {
        return Err(CryptoError::Encoding("bundle issued in the future".into()));
    }
    if now > bundle.issued_at.saturating_add(MAX_BUNDLE_AGE_SECS) {
        return Err(CryptoError::Encoding("bundle is stale".into()));
    }

    let master = verifying_key(&bundle.master_pub)?;
    let tbs = account_tbs(bundle)?;
    let sig = Signature::from_bytes(bundle.sig_master.as_bytes());
    master
        .verify_strict(&tbs, &sig)
        .map_err(|_| CryptoError::Signature)?;

    let now_epoch = epoch_of(now);
    let mut seen = std::collections::BTreeSet::new();
    for device in &bundle.devices {
        if !seen.insert(device.device_id) {
            return Err(CryptoError::Encoding("duplicate device id".into()));
        }
        if device.device_id != device_id_from_ed25519(device.ed25519.as_bytes()) {
            return Err(CryptoError::DeviceMismatch);
        }
        if device.epoch > now_epoch.saturating_add(1) {
            return Err(CryptoError::EpochWindow {
                epoch: device.epoch,
                local: now_epoch,
            });
        }
        if device.issued_at > now.saturating_add(MAX_FUTURE_SKEW_SECS) {
            return Err(CryptoError::Encoding(
                "device record issued in the future".into(),
            ));
        }
        let device_key = verifying_key(&device.ed25519)?;
        let epoch_key = verifying_key(&device.epoch_pub)?;
        let tbs = device_tbs(&bundle.account, device)?;
        let sig_device = Signature::from_bytes(device.sig_device.as_bytes());
        let sig_epoch = Signature::from_bytes(device.sig_epoch.as_bytes());
        device_key
            .verify_strict(&tbs, &sig_device)
            .map_err(|_| CryptoError::Signature)?;
        epoch_key
            .verify_strict(&tbs, &sig_epoch)
            .map_err(|_| CryptoError::Signature)?;
    }

    Ok(VerifiedBundle {
        account: bundle.account,
        master_pub: bundle.master_pub,
        devices: bundle.devices.clone(),
        issued_at: bundle.issued_at,
    })
}

/// Verify a bundle for *sending*: all signatures must pass, and only devices
/// whose epoch record is fresh enough to trust are kept. With several linked
/// devices, one offline phone must not make the whole account bundle
/// unusable, but sending to a device whose record has rotated away must stay
/// fail-closed. If no device is fresh the bundle is rejected.
pub fn verify_bundle(
    bundle: &AccountBundle,
    now: u64,
    expected_master: Option<&Key32>,
) -> Result<VerifiedBundle> {
    let mut verified = verify_bundle_signatures(bundle, now, expected_master)?;
    let now_epoch = epoch_of(now);
    let fresh_epoch = now_epoch.saturating_sub(MAX_EPOCH_AGE);
    verified.devices.retain(|device| {
        device.epoch >= fresh_epoch && device.epoch <= now_epoch.saturating_add(1)
    });
    if verified.devices.is_empty() {
        return Err(CryptoError::Encoding(
            "bundle has no device with a fresh epoch record".into(),
        ));
    }
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::random_seed;
    use crate::olm;
    use parachat_proto::{current_epoch, MailboxId};

    fn make() -> (SigningKey, AccountBundle, StaticSecret) {
        let master = SigningKey::from_bytes(&random_seed());
        let device_ed = SigningKey::from_bytes(&random_seed());
        let device_x = StaticSecret::from(random_seed());
        let mut account = olm::new_account();
        let otks = olm::generate_otks(&mut account, 2);
        let epoch = EpochChain::from_master(&master.to_bytes(), current_epoch());
        let bundle = build_account_bundle(BundleInput {
            master: &master,
            device_ed: &device_ed,
            device_x: &device_x,
            olm_curve: olm::identity_curve(&account),
            mailbox: MailboxId::random(),
            one_time_keys: otks,
            epoch: &epoch,
            now: parachat_proto::now_unix(),
        })
        .unwrap();
        (master, bundle, device_x)
    }

    #[test]
    fn builds_and_verifies() {
        let (_master, bundle, _x) = make();
        let verified = verify_bundle(&bundle, parachat_proto::now_unix(), None).expect("verify");
        assert_eq!(verified.account, bundle.account);
    }

    #[test]
    fn rejects_tampered_master_signature() {
        let (_master, mut bundle, _x) = make();
        bundle.sig_master.0[0] ^= 1;
        assert!(verify_bundle(&bundle, parachat_proto::now_unix(), None).is_err());
    }

    #[test]
    fn rejects_wrong_pin() {
        let (_master, bundle, _x) = make();
        let wrong = Key32::random();
        assert!(matches!(
            verify_bundle(&bundle, parachat_proto::now_unix(), Some(&wrong)),
            Err(CryptoError::PinMismatch)
        ));
    }

    #[test]
    fn merge_keeps_other_devices_and_resigns() {
        let (master, first, _x) = make();
        // A second device for the same master, built as its own bundle.
        let device_ed = SigningKey::from_bytes(&random_seed());
        let device_x = StaticSecret::from(random_seed());
        let mut account = olm::new_account();
        let otks = olm::generate_otks(&mut account, 1);
        let epoch = EpochChain::from_master(&master.to_bytes(), current_epoch());
        let second = build_account_bundle(BundleInput {
            master: &master,
            device_ed: &device_ed,
            device_x: &device_x,
            olm_curve: olm::identity_curve(&account),
            mailbox: MailboxId::random(),
            one_time_keys: otks,
            epoch: &epoch,
            now: parachat_proto::now_unix(),
        })
        .unwrap();

        let merged = merge_bundles(&master, Some(first.clone()), second.clone()).unwrap();
        assert_eq!(merged.devices.len(), 2);
        let verified =
            verify_bundle(&merged, parachat_proto::now_unix(), None).expect("verify merged");
        assert_eq!(verified.devices.len(), 2);

        // Re-publishing the first device replaces only its own record.
        let republished = merge_bundles(&master, Some(merged), first).unwrap();
        assert_eq!(republished.devices.len(), 2);
        assert!(verify_bundle(&republished, parachat_proto::now_unix(), None).is_ok());

        // Signature verification tolerates devices that have gone stale
        // (offline linked devices in a merged bundle), while strict
        // verification for sending rejects them once no device is fresh.
        let later = parachat_proto::now_unix() + 48 * 3600;
        assert!(verify_bundle_signatures(&republished, later, None).is_ok());
        assert!(verify_bundle(&republished, later, None).is_err());
    }
}
