//! 3-node integration harness for ParaChat.
//!
//! The relay runs in-process on an ephemeral port so the tests exercise the
//! real HTTP/axum stack, the real SQLite schema, and the real crypto crates
//! without any mocks.

use anyhow::{bail, Context};
use parachat_client::app::{self, InitOptions};
use parachat_client::state::Client;
use parachat_proto::AccountId;
use parachat_server::{example_config, routes, AppState, Config};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::TempDir;
use tokio::task::JoinHandle;

pub const PASSPHRASE: &str = "integration-test-passphrase";

/// An in-process relay plus its temporary data directory.
pub struct TestRelay {
    pub url: String,
    pub addr: SocketAddr,
    pub state: Arc<AppState>,
    dir: TempDir,
    handle: JoinHandle<()>,
}

impl TestRelay {
    pub async fn start() -> anyhow::Result<Self> {
        Self::start_with(example_config()).await
    }

    pub async fn start_with(mut config: Config) -> anyhow::Result<Self> {
        let dir = tempfile::tempdir().context("relay tempdir")?;
        config.data_dir = dir.path().to_path_buf();
        config.listen = "127.0.0.1:0".into();
        config.validate()?;

        let state = Arc::new(AppState::new(config).await?);
        let router = routes::router(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .context("bind test relay")?;
        let addr = listener.local_addr()?;
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        Ok(Self {
            url: format!("http://{addr}"),
            addr,
            state,
            dir,
            handle,
        })
    }

    pub fn data_dir(&self) -> &Path {
        self.dir.path()
    }
}

impl Drop for TestRelay {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Create a fresh profile on the relay.
pub async fn node(relay: &TestRelay, dir: &Path, profile: &str) -> anyhow::Result<Client> {
    let client = app::init(
        InitOptions {
            profile: profile.to_string(),
            server: relay.url.clone(),
        },
        dir,
        PASSPHRASE.as_bytes().to_vec(),
    )
    .await?;
    Ok(client)
}

/// Add each other as contacts and confirm the shared SAS on both sides.
pub async fn verify_pair(a: &mut Client, b: &mut Client) -> anyhow::Result<String> {
    let a_id = a.state.account;
    let b_id = b.state.account;
    let a_contact = app::fetch_contact_bundle(a, &b_id, Some("peer".into())).await?;
    let b_contact = app::fetch_contact_bundle(b, &a_id, Some("peer".into())).await?;
    if a_contact.sas != b_contact.sas {
        bail!("SAS mismatch: {} vs {}", a_contact.sas, b_contact.sas);
    }
    app::contact_confirm(a, &b_id, &a_contact.sas)?;
    app::contact_confirm(b, &a_id, &b_contact.sas)?;
    Ok(a_contact.sas)
}

pub fn account(client: &Client) -> AccountId {
    client.state.account
}

/// A per-test client storage directory that cleans itself up.
pub fn client_dir() -> anyhow::Result<TempDir> {
    tempfile::tempdir().context("client tempdir")
}

pub fn state_file(dir: &Path, profile: &str) -> PathBuf {
    dir.join("profiles").join(format!("{profile}.pc"))
}
