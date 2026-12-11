use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use parachat_proto::{AccountId, Tier};
use parachat_server::{db, routes, AppState, Config};

#[derive(Parser, Debug)]
#[command(name = "parachat-server", version, about = "ParaChat zero-trust relay")]
struct Args {
    /// Path to the server TOML configuration.
    #[arg(long, default_value = "config/server.selfhosted.toml")]
    config: std::path::PathBuf,

    /// Override the SQLite database file path.
    #[arg(long)]
    database: Option<std::path::PathBuf>,

    /// Override the encrypted blob directory.
    #[arg(long = "blob-dir")]
    blob_dir: Option<std::path::PathBuf>,

    /// Override proof-of-work difficulty (leading zero bits).
    #[arg(long = "pow-difficulty")]
    pow_difficulty: Option<u8>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Operator-only: change an existing account's storage tier.
    SetTier {
        /// Account UID (32 lowercase hex characters).
        uid: AccountId,
        /// Tier to assign.
        #[arg(long, default_value = "premium")]
        tier: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();

    let args = Args::parse();
    let mut config = Config::load(&args.config)?;
    if let Some(database) = args.database {
        config.database_path = Some(database);
    }
    if let Some(blob_dir) = args.blob_dir {
        config.blob_dir = Some(blob_dir);
    }
    if let Some(pow_difficulty) = args.pow_difficulty {
        config.pow_difficulty = pow_difficulty;
    }
    config.validate()?;

    if let Some(Command::SetTier { uid, tier }) = &args.command {
        let tier: Tier = tier.parse().map_err(anyhow::Error::msg)?;
        let state = Arc::new(AppState::new(config).await?);
        if db::set_account_tier(&state.db, uid, tier).await? {
            println!("{} is now on the {} tier.", uid, tier.as_str());
            return Ok(());
        }
        bail!("account {uid} was not found in this relay database");
    }

    let state = Arc::new(AppState::new(config).await?);
    let app = routes::router(state.clone());

    let listener = tokio::net::TcpListener::bind(&state.config.listen)
        .await
        .with_context(|| format!("bind {}", state.config.listen))?;
    let local = listener.local_addr()?;
    tracing::info!(listen = %local, "ParaChat relay listening (HTTP; terminate TLS in front of it)");

    let sweep_state = state.clone();
    tokio::spawn(async move {
        parachat_server::db::sweeper(sweep_state).await;
    });

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
