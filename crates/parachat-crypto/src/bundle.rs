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

/// Verify every signature and binding in a bundle. `expected_master` is the
/// pinned key for an already-verified contact; if present it must match.
pub fn verify_bundle(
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
        if device.epoch > now_epoch.saturating_add(1)
            || device.epoch.saturating_add(MAX_EPOCH_AGE) < now_epoch
        {
            return Err(CryptoError::EpochWindow {
                epoch: device.epoch,
                local: now_epoch,
            });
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
}
