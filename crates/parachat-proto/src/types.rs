use serde::{Deserialize, Serialize};

/// Structural storage tier. No payment code exists; premium is a server-side
/// flag that can be granted by a self-hosting operator or a future billing
/// integration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Standard,
    Premium,
}

impl Tier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Tier::Standard => "standard",
            Tier::Premium => "premium",
        }
    }
}

impl std::fmt::Display for Tier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Tier {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "standard" => Ok(Tier::Standard),
            "premium" => Ok(Tier::Premium),
            other => Err(format!("unknown tier: {other}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierLimits {
    /// 0 means permanent storage.
    pub retention_secs: u64,
    pub max_upload_bytes: u64,
    pub quota_bytes: u64,
}

impl TierLimits {
    pub fn retention(&self) -> Option<u64> {
        if self.retention_secs == 0 {
            None
        } else {
            Some(self.retention_secs)
        }
    }
}

pub const STANDARD_LIMITS: TierLimits = TierLimits {
    retention_secs: 7 * 24 * 3600,
    max_upload_bytes: 50 * 1024 * 1024,
    quota_bytes: 2 * 1024 * 1024 * 1024,
};

pub const PREMIUM_LIMITS: TierLimits = TierLimits {
    retention_secs: 0,
    max_upload_bytes: 1024 * 1024 * 1024,
    quota_bytes: 50 * 1024 * 1024 * 1024,
};

impl Tier {
    pub fn default_limits(&self) -> TierLimits {
        match self {
            Tier::Standard => STANDARD_LIMITS,
            Tier::Premium => PREMIUM_LIMITS,
        }
    }
}
