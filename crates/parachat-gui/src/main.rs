#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

//! ParaChat desktop GUI.
//!
//! By default it connects to the ParaChat public relay and stores encrypted
//! profiles in the platform application-data directory.
//!
//! Run it against a self-hosted relay:
//!
//! ```text
//! cargo run -p parachat-gui -- --server http://127.0.0.1:8080
//! ```
//!
//! Or let it start a local self-hosted relay first:
//!
//! ```text
//! cargo build -p parachat-server -p parachat-gui
//! target/debug/parachat-gui --launch-server \
//!     --server http://127.0.0.1:8080 --server-config config/server.gui.toml
//! ```

mod brand;
mod ui;
mod worker;

use anyhow::{bail, Context};
use clap::Parser;
use parachat_client::paths;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command as ProcessCommand};
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(
    name = "parachat-gui",
    version,
    about = "ParaChat desktop GUI — security-first end-to-end messaging"
)]
struct Args {
    /// Directory that holds encrypted profiles. Defaults to the platform
    /// application-data directory (for example %LOCALAPPDATA%\ParaChat).
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Relay base URL. Defaults to the ParaChat public relay.
    #[arg(long)]
    server: Option<String>,

    /// Profile (account) name inside the data directory.
    #[arg(long, default_value = "main")]
    profile: String,

    /// Start the local self-hosted relay before opening the GUI.
    #[arg(long)]
    launch_server: bool,

    /// Relay configuration used with --launch-server. Defaults to
    /// config/server.gui.toml on Windows or config/server.selfhosted.toml
    /// elsewhere.
    #[arg(long)]
    server_config: Option<PathBuf>,

    /// Explicit parachat-server executable used with --launch-server.
    #[arg(long)]
    server_bin: Option<PathBuf>,
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let args = Args::parse();
    let data_dir = args
        .data_dir
        .clone()
        .unwrap_or_else(paths::default_data_dir);
    let server = args.server.clone().unwrap_or_else(|| {
        if args.launch_server {
            "http://127.0.0.1:8080".to_string()
        } else {
            paths::default_relay()
        }
    });

    let _server = if args.launch_server {
        let config = args.server_config.clone().unwrap_or_else(|| {
            if cfg!(windows) {
                PathBuf::from("config/server.gui.toml")
            } else {
                PathBuf::from("config/server.selfhosted.toml")
            }
        });
        Some(ServerGuard::start(
            &server,
            &resolve_server_config(&config),
            args.server_bin.clone(),
        )?)
    } else {
        None
    };

    eprintln!("ParaChat GUI profile data: {}", data_dir.display());
    eprintln!("Relay: {server}");

    let dark_mode = brand::load_theme(&data_dir).unwrap_or(true);
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("ParaChat")
            .with_icon(brand::icon(dark_mode))
            .with_inner_size([1120.0, 760.0])
            .with_min_inner_size([820.0, 560.0]),
        ..Default::default()
    };

    let profile = args.profile.clone();
    eframe::run_native(
        "ParaChat",
        options,
        Box::new(move |cc| {
            Ok(Box::new(ui::ParaChatApp::new(
                cc, data_dir, profile, server, dark_mode,
            )))
        }),
    )
    .map_err(|err| anyhow::anyhow!("GUI failed: {err}"))
}

fn resolve_server_config(requested: &Path) -> PathBuf {
    if requested.exists() {
        return requested.to_path_buf();
    }
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let fallback = workspace.join(requested);
    if fallback.exists() {
        fallback
    } else {
        requested.to_path_buf()
    }
}

fn find_server_bin(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    let names: &[&str] = if cfg!(windows) {
        &["parachat-server.exe", "parachat-server"]
    } else {
        &["parachat-server"]
    };

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }

    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for name in names {
        let candidate = root.join("target").join(profile).join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(names[0])
}

/// Keeps a relay process alive for the lifetime of the GUI. If the relay was
/// already running, the guard holds nothing and leaves it alone.
struct ServerGuard {
    child: Option<Child>,
}

impl ServerGuard {
    fn start(url: &str, config: &Path, server_bin: Option<PathBuf>) -> anyhow::Result<Self> {
        if endpoint_open(url) {
            eprintln!("Relay already reachable at {url}; not starting another process.");
            return Ok(Self { child: None });
        }
        if !config.exists() {
            bail!(
                "relay config not found at {} (run from the repository root or pass --server-config)",
                config.display()
            );
        }

        let binary = find_server_bin(server_bin);
        eprintln!(
            "Starting relay: {} --config {}",
            binary.display(),
            config.display()
        );
        let child = ProcessCommand::new(&binary)
            .arg("--config")
            .arg(config)
            .spawn()
            .with_context(|| {
                format!(
                    "start relay {} (build it with `cargo build -p parachat-server`)",
                    binary.display()
                )
            })?;
        let mut guard = Self { child: Some(child) };

        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if endpoint_open(url) {
                eprintln!("Relay ready at {url}.");
                return Ok(guard);
            }
            if let Some(child) = guard.child.as_mut() {
                if let Some(status) = child.try_wait()? {
                    bail!("relay exited during startup with {status}");
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        bail!("relay did not become reachable at {url} within 20 seconds");
    }
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn endpoint_open(url: &str) -> bool {
    let Some((host, port)) = endpoint(url) else {
        return false;
    };
    let Ok(addresses) = (host.as_str(), port).to_socket_addrs() else {
        return false;
    };
    addresses
        .into_iter()
        .any(|address| TcpStream::connect_timeout(&address, Duration::from_millis(350)).is_ok())
}

fn endpoint(url: &str) -> Option<(String, u16)> {
    let url = url.trim();
    let (secure, rest) = if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else {
        (false, url)
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty() {
        return None;
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        let port = port.parse().ok()?;
        Some((host.trim_matches(['[', ']']).to_string(), port))
    } else {
        Some((authority.to_string(), if secure { 443 } else { 80 }))
    }
}

#[cfg(test)]
mod tests {
    use super::endpoint;

    #[test]
    fn parses_loopback_endpoints() {
        assert_eq!(
            endpoint("http://127.0.0.1:8080"),
            Some(("127.0.0.1".to_string(), 8080))
        );
        assert_eq!(
            endpoint("https://example.test"),
            Some(("example.test".to_string(), 443))
        );
        assert_eq!(
            endpoint("example.test:9000/path"),
            Some(("example.test".to_string(), 9000))
        );
    }
}
