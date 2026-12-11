use crate::error::ApiError;
use crate::state::AppState;
use argon2::password_hash::{
    rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;
use parachat_proto::bundle::AccountBundle;
use parachat_proto::from_cbor;
use parachat_proto::{
    account_id_from_master, now_unix, AccountId, AdminAccount, DeviceId, DeviceInfo, Key32,
    MailboxId, MsgId, Tier,
};
use rand::RngCore;
use sqlx::{Row, SqlitePool};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct AccountRow {
    pub account: AccountId,
    pub master_pub: Key32,
    /// Mailbox of the credential that authenticated (this device's mailbox).
    pub mailbox: MailboxId,
    /// The account's primary (registration) mailbox.
    pub account_mailbox: MailboxId,
    /// Linked device this credential belongs to, if any. `None` is the legacy
    /// primary credential from the `accounts` row itself.
    pub device_id: Option<DeviceId>,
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
    // One credential per linked device. The account row keeps the primary
    // (first) device's mailbox/token for backwards compatibility; every
    // additional linked device gets a row here with its own mailbox and
    // token hash, all pointing at the same account.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS devices (
            device_id   TEXT PRIMARY KEY,
            account     TEXT NOT NULL,
            mailbox     TEXT NOT NULL UNIQUE,
            auth_hash   TEXT NOT NULL UNIQUE,
            ed25519     TEXT NOT NULL,
            created_at  INTEGER NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS devices_account ON devices(account)")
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
    backfill_primary_devices(pool).await?;
    Ok(())
}

fn row_to_account(row: &sqlx::sqlite::SqliteRow) -> Result<AccountRow, ApiError> {
    let account: String = row.try_get("account")?;
    let master_pub: String = row.try_get("master_pub")?;
    let mailbox: String = row.try_get("mailbox")?;
    let tier: String = row.try_get("tier")?;
    let mailbox: MailboxId = mailbox.parse().map_err(|_| ApiError::internal())?;
    Ok(AccountRow {
        account: account.parse().map_err(|_| ApiError::internal())?,
        master_pub: master_pub.parse().map_err(|_| ApiError::internal())?,
        mailbox,
        account_mailbox: mailbox,
        device_id: None,
        tier: tier.parse().map_err(|_| ApiError::internal())?,
    })
}

/// Bearer tokens are opaque 32-byte values encoded as hex by the client. Only
/// the BLAKE3 digest is stored, so a database dump cannot replay tokens.
/// Linked-device tokens resolve through `devices` first (their mailbox is
/// the device mailbox); the account row's own token is the legacy primary
/// credential and keeps working for profiles created before linking.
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
    let row = sqlx::query(
        r#"
        SELECT d.device_id AS device_id, d.mailbox AS mailbox,
               a.account AS account, a.master_pub AS master_pub,
               a.mailbox AS account_mailbox, a.tier AS tier
        FROM devices d JOIN accounts a ON a.account = d.account
        WHERE d.auth_hash = ?
        "#,
    )
    .bind(&hash)
    .fetch_optional(pool)
    .await?;
    if let Some(row) = row {
        let device_id: String = row.try_get("device_id")?;
        let mailbox: String = row.try_get("mailbox")?;
        let account_mailbox: String = row.try_get("account_mailbox")?;
        return Ok(Some(AccountRow {
            account: row
                .try_get::<String, _>("account")?
                .parse()
                .map_err(|_| ApiError::internal())?,
            master_pub: row
                .try_get::<String, _>("master_pub")?
                .parse()
                .map_err(|_| ApiError::internal())?,
            mailbox: mailbox.parse().map_err(|_| ApiError::internal())?,
            account_mailbox: account_mailbox.parse().map_err(|_| ApiError::internal())?,
            device_id: Some(device_id.parse().map_err(|_| ApiError::internal())?),
            tier: row
                .try_get::<String, _>("tier")?
                .parse()
                .map_err(|_| ApiError::internal())?,
        }));
    }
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

/// Resolve a mailbox (primary or any linked device's) to its account and
/// tier, for anonymous deposits. Index lookups only; bundle contents are
/// never scanned to find an owner.
pub async fn account_for_mailbox(
    pool: &SqlitePool,
    mailbox: &MailboxId,
) -> Result<Option<(AccountId, Tier)>, ApiError> {
    let row = sqlx::query(
        r#"
        SELECT a.account AS account, a.tier AS tier FROM devices d
        JOIN accounts a ON a.account = d.account WHERE d.mailbox = ?
        "#,
    )
    .bind(mailbox.to_hex())
    .fetch_optional(pool)
    .await?;
    if row.is_none() {
        let row = sqlx::query("SELECT account, tier FROM accounts WHERE mailbox = ?")
            .bind(mailbox.to_hex())
            .fetch_optional(pool)
            .await?;
        return match row {
            Some(row) => {
                let account: String = row.try_get("account")?;
                let tier: String = row.try_get("tier")?;
                Ok(Some((
                    account.parse().map_err(|_| ApiError::internal())?,
                    tier.parse().map_err(|_| ApiError::internal())?,
                )))
            }
            None => Ok(None),
        };
    }
    let row = row.expect("checked above");
    let account: String = row.try_get("account")?;
    let tier: String = row.try_get("tier")?;
    Ok(Some((
        account.parse().map_err(|_| ApiError::internal())?,
        tier.parse().map_err(|_| ApiError::internal())?,
    )))
}

/// The linked device (if any) that owns a mailbox: account, device id and
/// the device Ed25519 public key registered for it.
pub async fn device_for_mailbox(
    pool: &SqlitePool,
    mailbox: &MailboxId,
) -> Result<Option<(AccountId, DeviceId, Key32)>, ApiError> {
    let row = sqlx::query("SELECT account, device_id, ed25519 FROM devices WHERE mailbox = ?")
        .bind(mailbox.to_hex())
        .fetch_optional(pool)
        .await?;
    match row {
        Some(row) => Ok(Some((
            row.try_get::<String, _>("account")?
                .parse()
                .map_err(|_| ApiError::internal())?,
            row.try_get::<String, _>("device_id")?
                .parse()
                .map_err(|_| ApiError::internal())?,
            row.try_get::<String, _>("ed25519")?
                .parse()
                .map_err(|_| ApiError::internal())?,
        ))),
        None => Ok(None),
    }
}

pub async fn insert_device(
    pool: &SqlitePool,
    account: &AccountId,
    device_id: &DeviceId,
    device_ed25519: &Key32,
    mailbox: &MailboxId,
    auth_hash: &Key32,
    now: u64,
) -> Result<(), ApiError> {
    let result = sqlx::query(
        r#"
        INSERT INTO devices (device_id, account, mailbox, auth_hash, ed25519, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        "#,
    )
    .bind(device_id.to_hex())
    .bind(account.to_hex())
    .bind(mailbox.to_hex())
    .bind(auth_hash.to_hex())
    .bind(device_ed25519.to_hex())
    .bind(now as i64)
    .execute(pool)
    .await;
    match result {
        Ok(_) => Ok(()),
        Err(err) => {
            if err
                .as_database_error()
                .map(|db| db.is_unique_violation())
                .unwrap_or(false)
            {
                Err(ApiError::conflict(
                    "device id, mailbox or token already registered",
                ))
            } else {
                Err(err.into())
            }
        }
    }
}

/// Register the primary device in `devices` the first time it publishes a
/// bundle record under the account mailbox. From then on it is a normal
/// listable/revocable device row sharing the account token hash, and other
/// devices' publishes preserve it until it is explicitly unlinked.
pub async fn register_primary_device_if_absent(
    pool: &SqlitePool,
    account: &AccountId,
    device_id: &DeviceId,
    device_ed25519: &Key32,
    mailbox: &MailboxId,
) -> Result<(), ApiError> {
    let exists: i64 =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM devices WHERE device_id = ?)")
            .bind(device_id.to_hex())
            .fetch_one(pool)
            .await?;
    if exists != 0 {
        return Ok(());
    }
    let auth_hash: Option<String> =
        sqlx::query_scalar("SELECT auth_hash FROM accounts WHERE account = ?")
            .bind(account.to_hex())
            .fetch_optional(pool)
            .await?;
    let Some(auth_hash) = auth_hash else {
        return Ok(());
    };
    let _ = sqlx::query(
        r#"
        INSERT INTO devices (device_id, account, mailbox, auth_hash, ed25519, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(device_id) DO NOTHING
        "#,
    )
    .bind(device_id.to_hex())
    .bind(account.to_hex())
    .bind(mailbox.to_hex())
    .bind(auth_hash)
    .bind(device_ed25519.to_hex())
    .bind(now_unix() as i64)
    .execute(pool)
    .await;
    Ok(())
}

pub async fn list_devices(
    pool: &SqlitePool,
    account: &AccountId,
) -> Result<Vec<DeviceInfo>, ApiError> {
    let rows = sqlx::query("SELECT device_id, mailbox, created_at FROM devices WHERE account = ? ORDER BY created_at ASC, device_id ASC")
        .bind(account.to_hex())
        .fetch_all(pool)
        .await?;
    let mut devices = Vec::with_capacity(rows.len());
    for row in rows {
        devices.push(DeviceInfo {
            device_id: row
                .try_get::<String, _>("device_id")?
                .parse()
                .map_err(|_| ApiError::internal())?,
            mailbox: row
                .try_get::<String, _>("mailbox")?
                .parse()
                .map_err(|_| ApiError::internal())?,
            created_at: row.try_get::<i64, _>("created_at")?.max(0) as u64,
        });
    }
    Ok(devices)
}

/// Remove a linked device credential. Returns the removed device's mailbox
/// when a row existed. Removing the primary device also rotates the account
/// row's legacy token hash to an unknown value, so the old primary token
/// stops working too (the account itself and other devices are unaffected).
pub async fn delete_device(
    pool: &SqlitePool,
    account: &AccountId,
    device_id: &DeviceId,
) -> Result<Option<MailboxId>, ApiError> {
    let row = sqlx::query("SELECT mailbox FROM devices WHERE device_id = ? AND account = ?")
        .bind(device_id.to_hex())
        .bind(account.to_hex())
        .fetch_optional(pool)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let mailbox: String = row.try_get("mailbox")?;
    let mailbox: MailboxId = mailbox.parse().map_err(|_| ApiError::internal())?;
    sqlx::query("DELETE FROM devices WHERE device_id = ?")
        .bind(device_id.to_hex())
        .execute(pool)
        .await?;
    let primary: Option<String> =
        sqlx::query_scalar("SELECT mailbox FROM accounts WHERE account = ?")
            .bind(account.to_hex())
            .fetch_optional(pool)
            .await?;
    if primary.as_deref() == Some(&mailbox.to_hex()) {
        let mut token = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut token);
        let unknown_hash = parachat_proto::auth_hash(&token).to_hex();
        sqlx::query("UPDATE accounts SET auth_hash = ? WHERE account = ?")
            .bind(unknown_hash)
            .bind(account.to_hex())
            .execute(pool)
            .await?;
    }
    Ok(Some(mailbox))
}

/// Drop every queued envelope for a mailbox (used when a device is removed).
pub async fn delete_mailbox_objects(
    pool: &SqlitePool,
    mailbox: &MailboxId,
) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM objects WHERE mailbox = ?")
        .bind(mailbox.to_hex())
        .execute(pool)
        .await?;
    Ok(())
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

pub async fn attachment_usage(pool: &SqlitePool, account: &str) -> Result<u64, ApiError> {
    // Objects are stored per mailbox while attachments are owned per
    // account, so count mail queued for *every* mailbox of the account
    // (primary + linked devices) plus its attachments.
    let used: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(size), 0) FROM (
             SELECT size FROM objects WHERE mailbox IN (
                 SELECT mailbox FROM accounts WHERE account = ?
                 UNION SELECT mailbox FROM devices WHERE account = ?
             )
             UNION ALL
             SELECT size FROM attachments WHERE owner = ?
         )",
    )
    .bind(account)
    .bind(account)
    .bind(account)
    .fetch_one(pool)
    .await?;
    Ok(used.max(0) as u64)
}

/// Total queued mail size across every mailbox belonging to an account.
pub async fn mailbox_usage_for_account(
    pool: &SqlitePool,
    account: &AccountId,
) -> Result<u64, ApiError> {
    let used: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(size), 0) FROM objects WHERE mailbox IN (
             SELECT mailbox FROM accounts WHERE account = ?
             UNION SELECT mailbox FROM devices WHERE account = ?
         )",
    )
    .bind(account.to_hex())
    .bind(account.to_hex())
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

/// Databases created before linked devices existed only have the account
/// row. When such an account has published a bundle, register its primary
/// device in `devices` (same mailbox and token hash) so it can be listed
/// and revoked like any other device. Idempotent.
async fn backfill_primary_devices(pool: &SqlitePool) -> anyhow::Result<()> {
    let rows = sqlx::query(
        "SELECT account, mailbox, auth_hash, bundle, created_at FROM accounts WHERE bundle IS NOT NULL",
    )
    .fetch_all(pool)
    .await?;
    for row in rows {
        let Ok(bytes) = row.try_get::<Option<Vec<u8>>, _>("bundle") else {
            continue;
        };
        let Some(bytes) = bytes else { continue };
        let Ok(bundle) = from_cbor::<AccountBundle>(&bytes) else {
            continue;
        };
        let account_hex: String = row.try_get("account")?;
        let mailbox_hex: String = row.try_get("mailbox")?;
        let auth_hash: String = row.try_get("auth_hash")?;
        let created_at: i64 = row.try_get("created_at")?;
        let Ok(mailbox) = mailbox_hex.parse::<MailboxId>() else {
            continue;
        };
        let Some(device) = bundle.devices.iter().find(|d| d.mailbox == mailbox) else {
            continue;
        };
        if let Err(err) = sqlx::query(
            r#"
            INSERT INTO devices (device_id, account, mailbox, auth_hash, ed25519, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(device_id) DO NOTHING
            "#,
        )
        .bind(device.device_id.to_hex())
        .bind(&account_hex)
        .bind(&mailbox_hex)
        .bind(&auth_hash)
        .bind(device.ed25519.to_hex())
        .bind(created_at)
        .execute(pool)
        .await
        {
            tracing::warn!(error = %err, "primary device backfill failed");
        }
    }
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
