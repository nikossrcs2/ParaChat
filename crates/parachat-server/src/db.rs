use crate::error::ApiError;
use crate::state::AppState;
use argon2::password_hash::{
    rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;
use parachat_proto::{
    account_id_from_master, now_unix, AccountId, AdminAccount, Key32, MailboxId, MsgId, Tier,
};
use rand::RngCore;
use sqlx::{Row, SqlitePool};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct AccountRow {
    pub account: AccountId,
    pub master_pub: Key32,
    pub mailbox: MailboxId,
    pub tier: Tier,
}

pub async fn init(pool: &SqlitePool) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS accounts (
            account     TEXT PRIMARY KEY,
            master_pub  TEXT NOT NULL,
            mailbox     TEXT NOT NULL UNIQUE,
            auth_hash   TEXT NOT NULL UNIQUE,
            tier        TEXT NOT NULL,
            created_at  INTEGER NOT NULL,
            bundle      BLOB
        )
        "#,
    )
    .execute(pool)
    .await?;
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS objects (
            mailbox     TEXT NOT NULL,
            msg_id      TEXT NOT NULL,
            size        INTEGER NOT NULL,
            created_at  INTEGER NOT NULL,
            expires_at  INTEGER NOT NULL,
            PRIMARY KEY (mailbox, msg_id)
        )
        "#,
    )
    .execute(pool)
    .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS objects_expiry ON objects(expires_at)")
        .execute(pool)
        .await?;
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS attachments (
            id          TEXT PRIMARY KEY,
            owner       TEXT NOT NULL,
            size        INTEGER NOT NULL,
            created_at  INTEGER NOT NULL,
            expires_at  INTEGER NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS attachments_expiry ON attachments(expires_at)")
        .execute(pool)
        .await?;
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS recovery (
            account     TEXT PRIMARY KEY,
            blob        BLOB NOT NULL,
            updated_at  INTEGER NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS admin (
            id            INTEGER PRIMARY KEY CHECK (id = 1),
            password_hash TEXT NOT NULL,
            created_at    INTEGER NOT NULL,
            updated_at    INTEGER NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS admin_sessions (
            token_hash  TEXT PRIMARY KEY,
            created_at  INTEGER NOT NULL,
            expires_at  INTEGER NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;
    Ok(())
}

fn row_to_account(row: &sqlx::sqlite::SqliteRow) -> Result<AccountRow, ApiError> {
    let account: String = row.try_get("account")?;
    let master_pub: String = row.try_get("master_pub")?;
    let mailbox: String = row.try_get("mailbox")?;
    let tier: String = row.try_get("tier")?;
    Ok(AccountRow {
        account: account.parse().map_err(|_| ApiError::internal())?,
        master_pub: master_pub.parse().map_err(|_| ApiError::internal())?,
        mailbox: mailbox.parse().map_err(|_| ApiError::internal())?,
        tier: tier.parse().map_err(|_| ApiError::internal())?,
    })
}

/// Bearer tokens are opaque 32-byte values encoded as hex by the client. Only
/// the BLAKE3 digest is stored, so a database dump cannot replay tokens.
pub async fn authenticate(
    pool: &SqlitePool,
    token_hex: &str,
) -> Result<Option<AccountRow>, ApiError> {
    let Ok(bytes) = hex::decode(token_hex) else {
        return Ok(None);
    };
    if bytes.len() != 32 {
        return Ok(None);
    }
    let hash = parachat_proto::auth_hash(&bytes).to_hex();
    let row =
        sqlx::query("SELECT account, master_pub, mailbox, tier FROM accounts WHERE auth_hash = ?")
            .bind(hash)
            .fetch_optional(pool)
            .await?;
    match row {
        Some(row) => Ok(Some(row_to_account(&row)?)),
        None => Ok(None),
    }
}

pub async fn account_for_mailbox(
    pool: &SqlitePool,
    mailbox: &MailboxId,
) -> Result<Option<(AccountId, Tier)>, ApiError> {
    let row = sqlx::query("SELECT account, tier FROM accounts WHERE mailbox = ?")
        .bind(mailbox.to_hex())
        .fetch_optional(pool)
        .await?;
    match row {
        Some(row) => {
            let account: String = row.try_get("account")?;
            let tier: String = row.try_get("tier")?;
            Ok(Some((
                account.parse().map_err(|_| ApiError::internal())?,
                tier.parse().map_err(|_| ApiError::internal())?,
            )))
        }
        None => Ok(None),
    }
}

/// Operator-only tier change. This is intentionally not exposed as an HTTP
/// endpoint: a public relay can only be upgraded by someone with local access
/// to the relay process and its database.
pub async fn set_account_tier(
    pool: &SqlitePool,
    account: &AccountId,
    tier: Tier,
) -> Result<bool, ApiError> {
    let result = sqlx::query("UPDATE accounts SET tier = ? WHERE account = ?")
        .bind(tier.as_str())
        .bind(account.to_hex())
        .execute(pool)
        .await?;
    Ok(result.rows_affected() == 1)
}

/// Validate the registration fingerprint invariant independently of the
/// client. This is the only identity check the relay can make.
pub fn check_account_binding(account: &AccountId, master_pub: &Key32) -> bool {
    account_id_from_master(master_pub.as_bytes()) == *account
}

// ---------------------------------------------------------------------------
// Attachments
// ---------------------------------------------------------------------------

pub async fn attachment_usage(pool: &SqlitePool, owner: &str) -> Result<u64, ApiError> {
    let used: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(size), 0) FROM (
             SELECT size FROM objects WHERE mailbox = ?
             UNION ALL
             SELECT size FROM attachments WHERE owner = ?
         )",
    )
    .bind(owner)
    .bind(owner)
    .fetch_one(pool)
    .await?;
    Ok(used.max(0) as u64)
}

pub async fn insert_attachment(
    pool: &SqlitePool,
    id: &MsgId,
    owner: &str,
    size: u64,
    created_at: u64,
    expires_at: u64,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO attachments (id, owner, size, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(id.to_hex())
    .bind(owner)
    .bind(size as i64)
    .bind(created_at as i64)
    .bind(expires_at as i64)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get_attachment(
    pool: &SqlitePool,
    id: &MsgId,
    now: u64,
) -> Result<Option<u64>, ApiError> {
    let row = sqlx::query(
        "SELECT size FROM attachments WHERE id = ? AND (expires_at = 0 OR expires_at > ?)",
    )
    .bind(id.to_hex())
    .bind(now as i64)
    .fetch_optional(pool)
    .await?;
    match row {
        Some(row) => Ok(Some(row.try_get::<i64, _>("size")?.max(0) as u64)),
        None => Ok(None),
    }
}

pub async fn delete_attachment(pool: &SqlitePool, id: &MsgId) -> Result<bool, ApiError> {
    let result = sqlx::query("DELETE FROM attachments WHERE id = ?")
        .bind(id.to_hex())
        .execute(pool)
        .await?;
    Ok(result.rows_affected() > 0)
}

// ---------------------------------------------------------------------------
// Recovery blobs
// ---------------------------------------------------------------------------

pub async fn put_recovery(
    pool: &SqlitePool,
    account: &AccountId,
    blob: &[u8],
    now: u64,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO recovery (account, blob, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(account) DO UPDATE SET blob = excluded.blob, updated_at = excluded.updated_at",
    )
    .bind(account.to_hex())
    .bind(blob)
    .bind(now as i64)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get_recovery(
    pool: &SqlitePool,
    account: &AccountId,
) -> Result<Option<Vec<u8>>, ApiError> {
    let row = sqlx::query("SELECT blob FROM recovery WHERE account = ?")
        .bind(account.to_hex())
        .fetch_optional(pool)
        .await?;
    match row {
        Some(row) => Ok(Some(row.try_get("blob")?)),
        None => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Admin
// ---------------------------------------------------------------------------

pub async fn admin_initialized(pool: &SqlitePool) -> Result<bool, ApiError> {
    let row = sqlx::query("SELECT 1 FROM admin WHERE id = 1")
        .fetch_optional(pool)
        .await?;
    Ok(row.is_some())
}

fn hash_password(password: &str) -> Result<String, ApiError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|err| {
            tracing::error!(error = %err, "admin password hash failed");
            ApiError::internal()
        })
}

fn verify_password(hash: &str, password: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Create the singleton Admin account on first login. Returns false if an admin
/// already exists; the caller must then use `admin_login`.
pub async fn admin_setup(pool: &SqlitePool, password: &str) -> Result<bool, ApiError> {
    let hash = hash_password(password)?;
    let now = now_unix() as i64;
    let result = sqlx::query(
        "INSERT INTO admin (id, password_hash, created_at, updated_at)
         VALUES (1, ?, ?, ?) ON CONFLICT(id) DO NOTHING",
    )
    .bind(hash)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

pub async fn admin_login(pool: &SqlitePool, password: &str) -> Result<Option<String>, ApiError> {
    let row = sqlx::query("SELECT password_hash FROM admin WHERE id = 1")
        .fetch_optional(pool)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let hash: String = row.try_get("password_hash")?;
    if !verify_password(&hash, password) {
        return Ok(None);
    }
    let mut token = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut token);
    let token_hex = hex::encode(token);
    let now = now_unix();
    let expires_at = now + 12 * 3600;
    sqlx::query("INSERT INTO admin_sessions (token_hash, created_at, expires_at) VALUES (?, ?, ?)")
        .bind(parachat_proto::auth_hash(&token).to_hex())
        .bind(now as i64)
        .bind(expires_at as i64)
        .execute(pool)
        .await?;
    Ok(Some(token_hex))
}

pub async fn admin_authenticate(
    pool: &SqlitePool,
    token_hex: &str,
    now: u64,
) -> Result<bool, ApiError> {
    let Ok(bytes) = hex::decode(token_hex) else {
        return Ok(false);
    };
    if bytes.len() != 32 {
        return Ok(false);
    }
    let hash = parachat_proto::auth_hash(&bytes).to_hex();
    let row = sqlx::query("SELECT expires_at FROM admin_sessions WHERE token_hash = ?")
        .bind(hash)
        .fetch_optional(pool)
        .await?;
    let Some(row) = row else {
        return Ok(false);
    };
    let expires_at: i64 = row.try_get("expires_at")?;
    Ok(expires_at as u64 > now)
}

pub async fn admin_logout(pool: &SqlitePool, token_hex: &str) -> Result<(), ApiError> {
    if let Ok(bytes) = hex::decode(token_hex) {
        if bytes.len() == 32 {
            let hash = parachat_proto::auth_hash(&bytes).to_hex();
            let _ = sqlx::query("DELETE FROM admin_sessions WHERE token_hash = ?")
                .bind(hash)
                .execute(pool)
                .await;
        }
    }
    Ok(())
}

pub async fn admin_list_accounts(pool: &SqlitePool) -> Result<Vec<AdminAccount>, ApiError> {
    let rows =
        sqlx::query("SELECT account, tier, created_at FROM accounts ORDER BY created_at ASC")
            .fetch_all(pool)
            .await?;
    let mut accounts = Vec::with_capacity(rows.len());
    for row in rows {
        let account: String = row.try_get("account")?;
        let tier: String = row.try_get("tier")?;
        accounts.push(AdminAccount {
            uid: account.parse().map_err(|_| ApiError::internal())?,
            tier: tier.parse().map_err(|_| ApiError::internal())?,
            created_at: row.try_get::<i64, _>("created_at")?.max(0) as u64,
        });
    }
    Ok(accounts)
}

pub async fn prune_admin_sessions(pool: &SqlitePool, now: u64) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM admin_sessions WHERE expires_at <= ?")
        .bind(now as i64)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn sweeper(state: Arc<AppState>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(30));
    loop {
        ticker.tick().await;
        if let Err(err) = sweep_once(&state).await {
            tracing::warn!(error = %err, "retention sweep failed");
        }
    }
}

async fn sweep_once(state: &AppState) -> Result<(), ApiError> {
    let now = now_unix() as i64;
    let rows =
        sqlx::query("SELECT mailbox, msg_id FROM objects WHERE expires_at > 0 AND expires_at <= ?")
            .bind(now)
            .fetch_all(&state.db)
            .await?;
    for row in rows {
        let mailbox: String = row.try_get("mailbox")?;
        let msg_id: String = row.try_get("msg_id")?;
        sqlx::query("DELETE FROM objects WHERE mailbox = ? AND msg_id = ?")
            .bind(&mailbox)
            .bind(&msg_id)
            .execute(&state.db)
            .await?;
        let path = state.blob_path(&mailbox, &msg_id);
        if let Err(err) = tokio::fs::remove_file(&path).await {
            if err.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(error = %err, "remove expired blob failed");
            }
        }
        let _ = tokio::fs::remove_dir(state.config.blob_root().join(&mailbox)).await;
    }

    let rows = sqlx::query("SELECT id FROM attachments WHERE expires_at > 0 AND expires_at <= ?")
        .bind(now)
        .fetch_all(&state.db)
        .await?;
    for row in rows {
        let id: String = row.try_get("id")?;
        let _ = sqlx::query("DELETE FROM attachments WHERE id = ?")
            .bind(&id)
            .execute(&state.db)
            .await;
        let path = state.attachment_path(&id);
        if let Err(err) = tokio::fs::remove_file(&path).await {
            if err.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(error = %err, "remove expired attachment failed");
            }
        }
    }
    let _ = prune_admin_sessions(&state.db, now as u64).await;
    Ok(())
}
