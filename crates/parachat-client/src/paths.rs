//! Default client locations and the public relay.
//!
//! The public relay is the default for normal users; self-hosted deployments
//! override it with `--server` or `PARACHAT_RELAY_URL`. Local client state is
//! kept in the platform application-data directory, never in the server data
//! directory.

use std::path::PathBuf;

/// Public Main relay used when the user has not configured a self-hosted one.
///
/// Change this single constant once the production relay hostname is known;
/// every client surface (`parachat`, `parachat-gui`, launch scripts) reads it.
pub const DEFAULT_PUBLIC_RELAY: &str = "https://parachatrelay.tail1982df.ts.net";

/// Override for the client profile directory.
pub const DATA_DIR_ENV: &str = "PARACHAT_DATA_DIR";

/// Override for the default relay URL.
pub const RELAY_ENV: &str = "PARACHAT_RELAY_URL";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Platform {
    Windows,
    MacOs,
    Other,
}

fn current_platform() -> Platform {
    if cfg!(windows) {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::MacOs
    } else {
        Platform::Other
    }
}

fn env_value(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

pub fn default_relay() -> String {
    select_relay(env_value(RELAY_ENV))
}

pub fn default_data_dir() -> PathBuf {
    select_data_dir(
        env_value(DATA_DIR_ENV),
        current_platform(),
        env_value("LOCALAPPDATA"),
        env_value("APPDATA"),
        env_value("XDG_DATA_HOME"),
        env_value("HOME"),
    )
}

fn select_relay(explicit: Option<String>) -> String {
    explicit.unwrap_or_else(|| DEFAULT_PUBLIC_RELAY.to_string())
}

fn select_data_dir(
    explicit: Option<String>,
    platform: Platform,
    local_app_data: Option<String>,
    roaming_app_data: Option<String>,
    xdg_data_home: Option<String>,
    home: Option<String>,
) -> PathBuf {
    if let Some(value) = explicit {
        return PathBuf::from(value);
    }

    match platform {
        Platform::Windows => {
            if let Some(value) = local_app_data {
                return PathBuf::from(value).join("ParaChat");
            }
            if let Some(value) = roaming_app_data {
                return PathBuf::from(value).join("ParaChat");
            }
        }
        Platform::MacOs => {
            if let Some(value) = home {
                return PathBuf::from(value)
                    .join("Library")
                    .join("Application Support")
                    .join("ParaChat");
            }
        }
        Platform::Other => {
            if let Some(value) = xdg_data_home {
                return PathBuf::from(value).join("parachat");
            }
        }
    }

    if let Some(value) = home {
        return PathBuf::from(value).join(".local/share/parachat");
    }
    PathBuf::from("parachat-data")
}

#[cfg(test)]
mod tests {
    use super::{select_data_dir, select_relay, Platform, DEFAULT_PUBLIC_RELAY};
    use std::path::PathBuf;

    #[test]
    fn default_relay_is_public_unless_overridden() {
        assert_eq!(select_relay(None), DEFAULT_PUBLIC_RELAY);
        assert_eq!(
            select_relay(Some("https://relay.example.test".into())),
            "https://relay.example.test"
        );
    }

    #[test]
    fn explicit_data_dir_has_priority() {
        assert_eq!(
            select_data_dir(
                Some("E:/parachat".into()),
                Platform::Windows,
                Some("C:/Users/example/AppData/Local".into()),
                Some("C:/Users/example/AppData/Roaming".into()),
                Some("/srv/xdg".into()),
                Some("/home/example".into()),
            ),
            PathBuf::from("E:/parachat")
        );
    }

    #[test]
    fn windows_uses_local_app_data() {
        assert_eq!(
            select_data_dir(
                None,
                Platform::Windows,
                Some("C:/Users/example/AppData/Local".into()),
                Some("C:/Users/example/AppData/Roaming".into()),
                Some("/srv/xdg".into()),
                Some("/home/example".into()),
            ),
            PathBuf::from("C:/Users/example/AppData/Local/ParaChat")
        );
    }

    #[test]
    fn windows_falls_back_to_roaming_app_data() {
        assert_eq!(
            select_data_dir(
                None,
                Platform::Windows,
                None,
                Some("C:/Users/example/AppData/Roaming".into()),
                None,
                Some("/home/example".into()),
            ),
            PathBuf::from("C:/Users/example/AppData/Roaming/ParaChat")
        );
    }

    #[test]
    fn macos_uses_application_support() {
        assert_eq!(
            select_data_dir(
                None,
                Platform::MacOs,
                None,
                None,
                Some("/srv/xdg".into()),
                Some("/Users/example".into()),
            ),
            PathBuf::from("/Users/example/Library/Application Support/ParaChat")
        );
    }

    #[test]
    fn linux_prefers_xdg_and_then_home() {
        assert_eq!(
            select_data_dir(
                None,
                Platform::Other,
                None,
                None,
                Some("/srv/xdg".into()),
                Some("/home/example".into()),
            ),
            PathBuf::from("/srv/xdg/parachat")
        );
        assert_eq!(
            select_data_dir(
                None,
                Platform::Other,
                None,
                None,
                None,
                Some("/home/example".into())
            ),
            PathBuf::from("/home/example/.local/share/parachat")
        );
    }
}
