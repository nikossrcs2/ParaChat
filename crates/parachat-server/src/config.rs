use anyhow::{bail, Context};
use parachat_proto::{Tier, TierLimits};
use serde::Deserialize;
use std::path::{Path, PathBuf};

fn default_listen() -> String {
    "127.0.0.1:8080".to_string()
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("data")
}

fn default_pow_difficulty() -> u8 {
    16
}

fn default_pow_ttl() -> u64 {
    120
}

fn default_max_bundle() -> usize {
    256 * 1024
}

fn default_max_request() -> usize {
    2 * 1024 * 1024 * 1024
}

fn default_max_recovery() -> usize {
    128 * 1024 * 1024
}

#[derive(Clone, Debug, Deserialize)]
pub struct TierConfig {
    pub retention_secs: u64,
    pub max_upload_bytes: u64,
    pub quota_bytes: u64,
}

impl TierConfig {
    pub fn to_limits(&self) -> TierLimits {
        TierLimits {
            retention_secs: self.retention_secs,
            max_upload_bytes: self.max_upload_bytes,
            quota_bytes: self.quota_bytes,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct LimitsConfig {
    /// Public relays can gate storage with Standard/Premium tiers. Self-hosted
    /// relays default to one uniform limit set so there is no "premium"
    /// concept on an operator's own node.
    #[serde(default)]
    pub tiers_enabled: bool,
    /// The uniform limit set when tiers are disabled, and the Standard tier
    /// when they are enabled.
    pub standard: TierConfig,
    /// Only present on public relays with `tiers_enabled = true`.
    #[serde(default)]
    pub premium: Option<TierConfig>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RateConfig {
    pub deposit_per_min: u32,
    pub fetch_per_min: u32,
    pub bundle_per_min: u32,
    pub register_per_hour: u32,
}

impl Default for RateConfig {
    fn default() -> Self {
        Self {
            deposit_per_min: 120,
            fetch_per_min: 240,
            bundle_per_min: 120,
            register_per_hour: 20,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default = "default_pow_difficulty")]
    pub pow_difficulty: u8,
    #[serde(default = "default_pow_ttl")]
    pub pow_ttl_secs: u64,
    #[serde(default = "default_max_bundle")]
    pub max_bundle_bytes: usize,
    #[serde(default = "default_max_request")]
    pub max_request_bytes: usize,
    #[serde(default = "default_max_recovery")]
    pub max_recovery_bytes: usize,
    #[serde(default)]
    pub log_client_ip: bool,
    /// Only enable behind a reverse proxy bound to loopback. Reads
    /// `X-Real-IP` for rate limiting; never used for content or logging unless
    /// `log_client_ip` is also set.
    #[serde(default)]
    pub trust_proxy: bool,
    /// Optional explicit SQLite database file. Defaults to
    /// `<data_dir>/parachat.db`.
    #[serde(default)]
    pub database_path: Option<PathBuf>,
    /// Optional explicit directory for encrypted blobs. Defaults to
    /// `<data_dir>/blobs`.
    #[serde(default)]
    pub blob_dir: Option<PathBuf>,
    pub limits: LimitsConfig,
    #[serde(default)]
    pub rate: RateConfig,
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read config {}", path.display()))?;
        let config: Config = toml::from_str(&text).context("parse config")?;
        config.validate()?;
        std::fs::create_dir_all(&config.data_dir)
            .with_context(|| format!("create data dir {}", config.data_dir.display()))?;
        std::fs::create_dir_all(config.blob_root()).context("create blob dir")?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.pow_difficulty == 0 || self.pow_difficulty > 28 {
            bail!("pow_difficulty must be between 1 and 28");
        }
        if self
            .database_path
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            bail!("database_path must not be empty");
        }
        if self
            .blob_dir
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            bail!("blob_dir must not be empty");
        }
        if self.max_bundle_bytes == 0 || self.max_bundle_bytes > self.max_request_bytes {
            bail!("max_bundle_bytes must be non-zero and <= max_request_bytes");
        }
        if self.max_recovery_bytes == 0 || self.max_recovery_bytes > self.max_request_bytes {
            bail!("max_recovery_bytes must be non-zero and <= max_request_bytes");
        }
        validate_tier("standard", &self.limits.standard, self.max_request_bytes)?;
        match (&self.limits.premium, self.limits.tiers_enabled) {
            (Some(premium), _) => {
                validate_tier("premium", premium, self.max_request_bytes)?;
            }
            (None, true) => {
                bail!("limits.premium is required when limits.tiers_enabled = true");
            }
            (None, false) => {}
        }
        if self.rate.deposit_per_min == 0
            || self.rate.fetch_per_min == 0
            || self.rate.bundle_per_min == 0
            || self.rate.register_per_hour == 0
        {
            bail!("rate limits must be non-zero");
        }
        Ok(())
    }

    pub fn database_path(&self) -> PathBuf {
        self.database_path
            .clone()
            .unwrap_or_else(|| self.data_dir.join("parachat.db"))
    }

    pub fn blob_root(&self) -> PathBuf {
        self.blob_dir
            .clone()
            .unwrap_or_else(|| self.data_dir.join("blobs"))
    }

    pub fn limits_for(&self, tier: Tier) -> TierLimits {
        if !self.limits.tiers_enabled {
            return self.limits.standard.to_limits();
        }
        match tier {
            Tier::Standard => self.limits.standard.to_limits(),
            Tier::Premium => self
                .limits
                .premium
                .as_ref()
                .unwrap_or(&self.limits.standard)
                .to_limits(),
        }
    }
}

fn validate_tier(name: &str, tier: &TierConfig, max_request_bytes: usize) -> anyhow::Result<()> {
    if tier.max_upload_bytes == 0 || tier.max_upload_bytes > max_request_bytes as u64 {
        bail!("limits.{name}.max_upload_bytes is invalid");
    }
    if tier.quota_bytes < tier.max_upload_bytes {
        bail!("limits.{name}.quota_bytes must be >= max_upload_bytes");
    }
    Ok(())
}

pub fn example_config() -> Config {
    Config {
        listen: "127.0.0.1:0".into(),
        data_dir: PathBuf::from("data"),
        pow_difficulty: 4,
        pow_ttl_secs: 120,
        max_bundle_bytes: 256 * 1024,
        max_request_bytes: 2 * 1024 * 1024 * 1024,
        max_recovery_bytes: 128 * 1024 * 1024,
        log_client_ip: false,
        trust_proxy: false,
        database_path: None,
        blob_dir: None,
        limits: LimitsConfig {
            tiers_enabled: true,
            standard: TierConfig {
                retention_secs: 7 * 24 * 3600,
                max_upload_bytes: 50 * 1024 * 1024,
                quota_bytes: 2 * 1024 * 1024 * 1024,
            },
            premium: Some(TierConfig {
                retention_secs: 0,
                max_upload_bytes: 1024 * 1024 * 1024,
                quota_bytes: 50 * 1024 * 1024 * 1024,
            }),
        },
        rate: RateConfig::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::{example_config, Config};
    use parachat_proto::Tier;
    use std::path::Path;

    #[test]
    fn example_configs_are_valid() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config");
        for name in [
            "server.public.toml",
            "server.selfhosted.toml",
            "server.gui.toml",
        ] {
            let text = std::fs::read_to_string(root.join(name))
                .unwrap_or_else(|e| panic!("read {name}: {e}"));
            let config: Config =
                toml::from_str(&text).unwrap_or_else(|e| panic!("parse {name}: {e}"));
            config
                .validate()
                .unwrap_or_else(|e| panic!("validate {name}: {e}"));
        }
        example_config().validate().expect("in-process test config");
    }

    #[test]
    fn self_hosted_config_has_no_storage_tiers() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config");
        let text = std::fs::read_to_string(root.join("server.selfhosted.toml")).expect("read");
        let config: Config = toml::from_str(&text).expect("parse");
        assert!(!config.limits.tiers_enabled);
        assert!(config.limits.premium.is_none());
        assert_eq!(
            config.limits_for(Tier::Standard),
            config.limits_for(Tier::Premium)
        );
    }

    #[test]
    fn public_config_has_storage_tiers() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config");
        let text = std::fs::read_to_string(root.join("server.public.toml")).expect("read");
        let config: Config = toml::from_str(&text).expect("parse");
        assert!(config.limits.tiers_enabled);
        assert!(config.limits.premium.is_some());
        assert_ne!(
            config.limits_for(Tier::Standard),
            config.limits_for(Tier::Premium)
        );
    }
}
