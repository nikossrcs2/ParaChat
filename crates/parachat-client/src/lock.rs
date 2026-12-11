//! Local PIN policy and panic wipe.
//!
//! The local profile is already encrypted with the user's PIN/passphrase. This
//! module adds the *policy* around that encryption:
//!
//! * every launch must unlock with the PIN;
//! * the PIN must be rotated once every 24 hours;
//! * after a 24-hour grace period (48 hours since the last change) the next
//!   launch performs a panic wipe of the local profile.
//!
//! The metadata file is deliberately small and contains no secrets. Deleting it
//! does not make the encrypted profile readable; it only removes the rotation
//! reminder. The real confidentiality boundary is the Argon2id + XChaCha20
//! encrypted state file.

use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const ROTATION_SECS: u64 = 24 * 60 * 60;
pub const GRACE_SECS: u64 = 24 * 60 * 60;
pub const MAX_FAILED_ATTEMPTS: u32 = 10;
const LOCK_VERSION: u8 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockState {
    pub v: u8,
    /// When this lock was first created.
    pub created_at: u64,
    /// Last successful PIN rotation.
    pub last_changed_at: u64,
    /// Last successful unlock.
    pub last_unlock_at: u64,
    pub failed_attempts: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// Normal unlock.
    Ok,
    /// The 24-hour rotation window has passed. Decrypt with the old PIN, then
    /// force the user to choose a new one before normal use.
    RotationRequired { overdue_secs: u64 },
    /// A full grace period was missed. The local profile must be wiped before
    /// any decryption is attempted.
    PanicWipe { overdue_secs: u64 },
}

fn valid_profile(profile: &str) -> bool {
    !profile.is_empty()
        && !profile.contains('/')
        && !profile.contains('\\')
        && !profile.contains("..")
        && profile
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// The relay operator's local Admin profile uses a single permanent
/// PIN/password and is exempt from the daily rotation policy.
fn rotation_exempt(profile: &str) -> bool {
    profile.eq_ignore_ascii_case("admin")
}

pub fn profile_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("profiles")
}

pub fn state_path(data_dir: &Path, profile: &str) -> anyhow::Result<PathBuf> {
    if !valid_profile(profile) {
        bail!("profile name may only contain letters, digits, '-' and '_'");
    }
    Ok(profile_dir(data_dir).join(format!("{profile}.pc")))
}

pub fn lock_path(data_dir: &Path, profile: &str) -> anyhow::Result<PathBuf> {
    if !valid_profile(profile) {
        bail!("profile name may only contain letters, digits, '-' and '_'");
    }
    Ok(profile_dir(data_dir).join(format!("{profile}.lock")))
}

pub fn load(data_dir: &Path, profile: &str) -> anyhow::Result<Option<LockState>> {
    let path = lock_path(data_dir, profile)?;
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("read {}", path.display())),
    };
    let state: LockState =
        serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    if state.v != LOCK_VERSION {
        bail!("unsupported local lock version {}", state.v);
    }
    Ok(Some(state))
}

fn save(data_dir: &Path, profile: &str, state: &LockState) -> anyhow::Result<()> {
    let path = lock_path(data_dir, profile)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    let text = serde_json::to_string_pretty(state).context("encode lock state")?;
    let tmp = path.with_extension("lock.tmp");
    std::fs::write(&tmp, text).with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("replace {}", path.display()))?;
    Ok(())
}

/// Evaluate the policy without modifying anything.
pub fn inspect(data_dir: &Path, profile: &str, now: u64) -> anyhow::Result<Gate> {
    if rotation_exempt(profile) {
        return Ok(Gate::Ok);
    }
    let Some(state) = load(data_dir, profile)? else {
        return Ok(Gate::Ok);
    };
    let deadline = state.last_changed_at.saturating_add(ROTATION_SECS);
    if now < deadline {
        return Ok(Gate::Ok);
    }
    let overdue = now.saturating_sub(deadline);
    if overdue >= GRACE_SECS {
        Ok(Gate::PanicWipe {
            overdue_secs: overdue,
        })
    } else {
        Ok(Gate::RotationRequired {
            overdue_secs: overdue,
        })
    }
}

/// Create the first lock for a freshly created profile.
pub fn initialize(data_dir: &Path, profile: &str, now: u64) -> anyhow::Result<()> {
    let state = LockState {
        v: LOCK_VERSION,
        created_at: now,
        last_changed_at: now,
        last_unlock_at: now,
        failed_attempts: 0,
    };
    save(data_dir, profile, &state)
}

/// Record a successful unlock. Existing legacy profiles get a lock created on
/// first open, which starts the rotation clock at that moment.
pub fn record_unlock(data_dir: &Path, profile: &str, now: u64) -> anyhow::Result<Gate> {
    if rotation_exempt(profile) {
        if load(data_dir, profile)?.is_none() {
            initialize(data_dir, profile, now)?;
        }
        return Ok(Gate::Ok);
    }
    let mut state = match load(data_dir, profile)? {
        Some(state) => state,
        None => {
            initialize(data_dir, profile, now)?;
            return Ok(Gate::Ok);
        }
    };
    let deadline = state.last_changed_at.saturating_add(ROTATION_SECS);
    let gate = if now < deadline {
        Gate::Ok
    } else {
        let overdue = now.saturating_sub(deadline);
        if overdue >= GRACE_SECS {
            Gate::PanicWipe {
                overdue_secs: overdue,
            }
        } else {
            Gate::RotationRequired {
                overdue_secs: overdue,
            }
        }
    };
    state.last_unlock_at = now;
    state.failed_attempts = 0;
    save(data_dir, profile, &state)?;
    Ok(gate)
}

/// Record a failed unlock. Returns true when the profile should be wiped.
pub fn record_failure(data_dir: &Path, profile: &str, now: u64) -> anyhow::Result<bool> {
    let mut state = match load(data_dir, profile)? {
        Some(state) => state,
        None => {
            // No lock yet (legacy profile). Do not create one on a failed
            // attempt; the next successful open will start the clock.
            return Ok(false);
        }
    };
    state.failed_attempts = state.failed_attempts.saturating_add(1);
    state.last_unlock_at = state.last_unlock_at.max(now.saturating_sub(ROTATION_SECS));
    let wipe = state.failed_attempts >= MAX_FAILED_ATTEMPTS;
    save(data_dir, profile, &state)?;
    Ok(wipe)
}

/// Reset the rotation clock after a successful PIN change.
pub fn record_rotation(data_dir: &Path, profile: &str, now: u64) -> anyhow::Result<()> {
    let mut state = match load(data_dir, profile)? {
        Some(state) => state,
        None => {
            initialize(data_dir, profile, now)?;
            return Ok(());
        }
    };
    state.last_changed_at = now;
    state.last_unlock_at = now;
    state.failed_attempts = 0;
    save(data_dir, profile, &state)
}

/// Erase all local material for one profile. Used by the missed-rotation panic
/// wipe. This does not touch the relay; a recovery backup can still be fetched
/// with the UID and recovery key.
pub fn panic_wipe(data_dir: &Path, profile: &str) -> anyhow::Result<()> {
    let dir = profile_dir(data_dir);
    let names = [
        format!("{profile}.pc"),
        format!("{profile}.pc.tmp"),
        format!("{profile}.lock"),
        format!("{profile}.lock.tmp"),
        format!("{profile}.recovery"),
    ];
    for name in names {
        let path = dir.join(name);
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err).with_context(|| format!("remove {}", path.display())),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{initialize, inspect, record_rotation, Gate, GRACE_SECS, ROTATION_SECS};
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "parachat-lock-{name}-{}-{}",
            std::process::id(),
            parachat_proto::now_unix()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn policy_rotates_and_then_wipes() {
        let dir = temp_dir("policy");
        initialize(&dir, "main", 1_000).unwrap();
        assert_eq!(
            inspect(&dir, "main", 1_000 + ROTATION_SECS - 1).unwrap(),
            Gate::Ok
        );
        assert!(matches!(
            inspect(&dir, "main", 1_000 + ROTATION_SECS + 10).unwrap(),
            Gate::RotationRequired { .. }
        ));
        assert!(matches!(
            inspect(&dir, "main", 1_000 + ROTATION_SECS + GRACE_SECS).unwrap(),
            Gate::PanicWipe { .. }
        ));
        record_rotation(&dir, "main", 1_000 + ROTATION_SECS + 10).unwrap();
        assert_eq!(
            inspect(&dir, "main", 1_000 + ROTATION_SECS + 11).unwrap(),
            Gate::Ok
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
