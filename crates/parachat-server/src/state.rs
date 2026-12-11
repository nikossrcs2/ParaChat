use crate::config::Config;
use crate::db;
use crate::limits::RateLimiter;
use anyhow::{bail, Context};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::SqlitePool;
use std::path::PathBuf;

pub struct AppState {
    pub config: Config,
    pub db: SqlitePool,
    pub pow_secret: [u8; 32],
    pub limiter: RateLimiter,
}

impl AppState {
    pub async fn new(config: Config) -> anyhow::Result<Self> {
        std::fs::create_dir_all(&config.data_dir)
            .with_context(|| format!("create data dir {}", config.data_dir.display()))?;
        std::fs::create_dir_all(config.blob_root()).context("create blob dir")?;

        let pow_secret = load_or_create_secret(&config.data_dir.join("pow.key"))?;

        let db_path = config.database_path();
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create database dir {}", parent.display()))?;
        }
        let options = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true)
            .busy_timeout(std::time::Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(options)
            .await
            .context("open sqlite database")?;
        db::init(&pool).await?;

        Ok(Self {
            config,
            db: pool,
            pow_secret,
            limiter: RateLimiter::new(),
        })
    }

    pub fn blob_path(&self, mailbox: &str, msg_id: &str) -> PathBuf {
        self.config
            .blob_root()
            .join(mailbox)
            .join(format!("{msg_id}.bin"))
    }

    pub fn attachment_path(&self, id: &str) -> PathBuf {
        self.config
            .blob_root()
            .join("attachments")
            .join(format!("{id}.bin"))
    }
}

fn load_or_create_secret(path: &std::path::Path) -> anyhow::Result<[u8; 32]> {
    if path.exists() {
        let bytes = std::fs::read(path).context("read pow.key")?;
        if bytes.len() != 32 {
            bail!("pow.key must contain exactly 32 bytes");
        }
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&bytes);
        return Ok(secret);
    }
    use rand::RngCore;
    let mut secret = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    std::fs::write(path, secret).context("write pow.key")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(secret)
}
