use crate::db::{self, AccountRow};
use crate::error::ApiError;
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures_util::StreamExt;
use parachat_crypto::verify_bundle;
use parachat_proto::bundle::AccountBundle;
use parachat_proto::pow::{self, PowSolution};
use parachat_proto::{
    from_cbor, now_unix, AccountId, AckRequest, AdminAccountsResponse, AdminLoginRequest,
    AdminSessionResponse, AdminStatusResponse, AdminTierRequest, AdminTierResponse,
    DepositResponse, HealthResponse, Hex16, InboxResponse, MailboxId, MsgId, PowRequest,
    RegisterRequest, ServerInfoResponse, Tier, UploadAttachmentResponse,
};
use sqlx::Row;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;

pub fn router(state: Arc<AppState>) -> Router {
    let max_body = state.config.max_request_bytes;
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/info", get(info))
        .route("/v1/pow", post(pow_challenge))
        .route("/v1/register", post(register))
        .route("/v1/bundle/:account", put(put_bundle).get(get_bundle))
        .route("/v1/deposit", post(deposit))
        .route("/v1/inbox", get(inbox))
        .route("/v1/object/:msg_id", get(get_object))
        .route("/v1/ack", post(ack))
        .route("/v1/attachment", post(upload_attachment))
        .route("/v1/attachment/:id", get(get_attachment))
        .route("/v1/recovery/:account", put(put_recovery).get(get_recovery))
        .route("/v1/admin/status", get(admin_status))
        .route("/v1/admin/setup", post(admin_setup))
        .route("/v1/admin/login", post(admin_login))
        .route("/v1/admin/accounts", get(admin_accounts))
        .route("/v1/admin/tier", post(admin_tier))
        .fallback(not_found)
        .layer(axum::extract::DefaultBodyLimit::max(max_body))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

async fn security_headers(request: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    response
}

async fn not_found() -> ApiError {
    ApiError::not_found()
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        ok: true,
        version: env!("CARGO_PKG_VERSION").to_string(),
        time: now_unix(),
    })
}

async fn info(State(state): State<Arc<AppState>>) -> Json<ServerInfoResponse> {
    Json(ServerInfoResponse {
        name: "ParaChat".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        tiers_enabled: state.config.limits.tiers_enabled,
    })
}

/// Resolve the client IP for rate limiting. When the relay runs behind a
/// reverse proxy, the proxy must set `X-Real-IP` to the actual peer address.
/// Only enable `trust_proxy` when the relay is bound to loopback, otherwise a
/// direct client could spoof the header and bypass rate limits.
fn client_ip(state: &AppState, headers: &HeaderMap, addr: SocketAddr) -> std::net::IpAddr {
    if state.config.trust_proxy {
        // Tailscale Funnel/serve and common reverse proxies set
        // `X-Forwarded-For`; some use `X-Real-IP`. Use the first hop.
        if let Some(value) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            let first = value.split(',').next().unwrap_or("").trim();
            if let Ok(ip) = first.parse() {
                return ip;
            }
        }
        if let Some(value) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            if let Ok(ip) = value.trim().parse() {
                return ip;
            }
        }
    }
    addr.ip()
}

async fn pow_challenge(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<parachat_proto::pow::PowChallenge>, ApiError> {
    if !state.limiter.check_per_min(
        &format!("pow:{}", client_ip(&state, &headers, addr)),
        state.config.rate.deposit_per_min,
    ) {
        return Err(ApiError::rate_limited());
    }
    let bytes = axum::body::to_bytes(body, 8 * 1024)
        .await
        .map_err(|_| ApiError::bad_request("invalid body"))?;
    let request: PowRequest =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::bad_request("invalid json"))?;
    if request.purpose != "register" && request.purpose != "deposit" {
        return Err(ApiError::bad_request("unknown purpose"));
    }
    let challenge = pow::make_challenge(
        &state.pow_secret,
        &request.purpose,
        state.config.pow_ttl_secs,
        state.config.pow_difficulty,
    );
    Ok(Json(challenge))
}

async fn register(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !state.limiter.check_per_hour(
        &format!("register:{}", client_ip(&state, &headers, addr)),
        state.config.rate.register_per_hour,
    ) {
        return Err(ApiError::rate_limited());
    }
    let bytes = axum::body::to_bytes(body, 16 * 1024)
        .await
        .map_err(|_| ApiError::bad_request("invalid body"))?;
    let request: RegisterRequest =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::bad_request("invalid json"))?;
    request
        .validate()
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let now = now_unix();
    if request.issued_at.abs_diff(now) > 300 {
        return Err(ApiError::bad_request(
            "registration timestamp outside window",
        ));
    }
    if !pow::verify_solution(
        &state.pow_secret,
        "register",
        &request.pow,
        state.config.pow_difficulty,
        now,
    ) {
        return Err(ApiError::forbidden("invalid proof of work"));
    }
    let tbs = request
        .tbs()
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if !parachat_crypto::verify(&request.master_pub, &tbs, &request.sig) {
        return Err(ApiError::forbidden("invalid master signature"));
    }
    if !db::check_account_binding(&request.account, &request.master_pub) {
        return Err(ApiError::bad_request("account fingerprint mismatch"));
    }

    // New accounts always start on Standard. Premium is a server-side operator
    // action, never a client-selected registration option.
    let result = sqlx::query(
        r#"
        INSERT INTO accounts (account, master_pub, mailbox, auth_hash, tier, created_at, bundle)
        VALUES (?, ?, ?, ?, ?, ?, NULL)
        "#,
    )
    .bind(request.account.to_hex())
    .bind(request.master_pub.to_hex())
    .bind(request.mailbox.to_hex())
    .bind(request.auth_hash.to_hex())
    .bind(Tier::Standard.as_str())
    .bind(now as i64)
    .execute(&state.db)
    .await;

    match result {
        Ok(_) => Ok(Json(serde_json::json!({ "registered": true }))),
        Err(err) => {
            if err
                .as_database_error()
                .map(|db| db.is_unique_violation())
                .unwrap_or(false)
            {
                Err(ApiError::conflict("account or mailbox already exists"))
            } else {
                Err(err.into())
            }
        }
    }
}

async fn put_bundle(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(account): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<StatusCode, ApiError> {
    let account: AccountId = account
        .parse()
        .map_err(|_| ApiError::bad_request("invalid account id"))?;
    let auth = authenticate(&state, &headers).await?;
    if auth.account != account {
        return Err(ApiError::forbidden("token does not own this account"));
    }
    if !state.limiter.check_per_min(
        &format!("bundle:{}", client_ip(&state, &headers, addr)),
        state.config.rate.bundle_per_min,
    ) {
        return Err(ApiError::rate_limited());
    }

    let limit = state.config.max_bundle_bytes;
    let bytes = axum::body::to_bytes(body, limit + 1)
        .await
        .map_err(|_| ApiError::too_large("bundle exceeds limit"))?;
    if bytes.len() > limit {
        return Err(ApiError::too_large("bundle exceeds limit"));
    }
    let bundle: AccountBundle =
        from_cbor(&bytes).map_err(|e| ApiError::bad_request(format!("invalid bundle: {e}")))?;
    if bundle.account != account {
        return Err(ApiError::bad_request("bundle account mismatch"));
    }
    let verified = verify_bundle(&bundle, now_unix(), None)
        .map_err(|e| ApiError::bad_request(format!("bundle rejected: {e}")))?;
    if verified.master_pub != auth.master_pub {
        return Err(ApiError::forbidden(
            "bundle master key does not match account",
        ));
    }
    if bundle.devices.is_empty()
        || bundle
            .devices
            .iter()
            .any(|device| device.mailbox != auth.mailbox)
    {
        return Err(ApiError::bad_request(
            "Day-1 relay requires every device to use the account mailbox",
        ));
    }

    sqlx::query("UPDATE accounts SET bundle = ? WHERE account = ?")
        .bind(bytes.as_ref())
        .bind(account.to_hex())
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_bundle(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(account): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if !state.limiter.check_per_min(
        &format!("getbundle:{}", client_ip(&state, &headers, addr)),
        state.config.rate.bundle_per_min,
    ) {
        return Err(ApiError::rate_limited());
    }
    let account: AccountId = account
        .parse()
        .map_err(|_| ApiError::bad_request("invalid account id"))?;
    let row = sqlx::query("SELECT bundle FROM accounts WHERE account = ?")
        .bind(account.to_hex())
        .fetch_optional(&state.db)
        .await?;
    let Some(row) = row else {
        return Err(ApiError::not_found());
    };
    let bundle: Option<Vec<u8>> = row.try_get("bundle")?;
    let Some(bundle) = bundle else {
        return Err(ApiError::not_found());
    };
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/cbor"));
    Ok((headers, bundle).into_response())
}

async fn deposit(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<DepositResponse>, ApiError> {
    let mailbox: MailboxId = header_parse(&headers, "x-parachat-mailbox")?;
    let msg_id: MsgId = header_parse(&headers, "x-parachat-msg-id")?;
    let challenge: Hex16 = header_parse(&headers, "x-parachat-pow-challenge")?;
    let mac: Hex16 = header_parse(&headers, "x-parachat-pow-mac")?;
    let expires: u64 = header_parse(&headers, "x-parachat-pow-expires")?;
    let nonce: u64 = header_parse(&headers, "x-parachat-pow-nonce")?;

    if !state.limiter.check_per_min(
        &format!("deposit:{}", client_ip(&state, &headers, addr)),
        state.config.rate.deposit_per_min,
    ) {
        return Err(ApiError::rate_limited());
    }
    if state.config.log_client_ip {
        tracing::debug!(ip = %client_ip(&state, &headers, addr), "deposit");
    }

    let solution = PowSolution {
        challenge,
        expires,
        nonce,
        mac,
    };
    if !pow::verify_solution(
        &state.pow_secret,
        "deposit",
        &solution,
        state.config.pow_difficulty,
        now_unix(),
    ) {
        return Err(ApiError::forbidden("invalid proof of work"));
    }

    let Some((account, tier)) = db::account_for_mailbox(&state.db, &mailbox).await? else {
        return Err(ApiError::not_found());
    };
    let _ = account;
    let limits = state.config.limits_for(tier);

    if let Some(length) = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
    {
        if length > limits.max_upload_bytes {
            return Err(ApiError::too_large("upload exceeds tier limit"));
        }
    }

    let used: i64 =
        sqlx::query_scalar("SELECT COALESCE(SUM(size), 0) FROM objects WHERE mailbox = ?")
            .bind(mailbox.to_hex())
            .fetch_one(&state.db)
            .await?;
    if used < 0 || used as u64 >= limits.quota_bytes {
        return Err(ApiError::too_large("mailbox quota exceeded"));
    }

    let mailbox_hex = mailbox.to_hex();
    let msg_hex = msg_id.to_hex();
    let dir = state.config.blob_root().join(&mailbox_hex);
    tokio::fs::create_dir_all(&dir).await?;
    let final_path = dir.join(format!("{msg_hex}.bin"));
    let tmp_path = dir.join(format!("{msg_hex}.bin.part"));

    let mut file = tokio::fs::File::create(&tmp_path).await?;
    let mut total: u64 = 0;
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| ApiError::bad_request("invalid body stream"))?;
        total = total.saturating_add(chunk.len() as u64);
        if total > limits.max_upload_bytes {
            let _ = file.flush().await;
            drop(file);
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(ApiError::too_large("upload exceeds tier limit"));
        }
        if used.saturating_add(total as i64) > limits.quota_bytes as i64 {
            let _ = file.flush().await;
            drop(file);
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(ApiError::too_large("mailbox quota exceeded"));
        }
        file.write_all(&chunk).await?;
    }
    file.flush().await?;
    file.sync_all().await?;
    drop(file);

    if total == 0 {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(ApiError::bad_request("empty body"));
    }

    let now = now_unix();
    let expires_at = match limits.retention() {
        Some(ttl) => now.saturating_add(ttl) as i64,
        None => 0,
    };
    let insert = sqlx::query(
        r#"
        INSERT INTO objects (mailbox, msg_id, size, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(mailbox, msg_id) DO NOTHING
        "#,
    )
    .bind(&mailbox_hex)
    .bind(&msg_hex)
    .bind(total as i64)
    .bind(now as i64)
    .bind(expires_at)
    .execute(&state.db)
    .await?;

    if insert.rows_affected() == 0 {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Ok(Json(DepositResponse { stored: false }));
    }

    if final_path.exists() {
        let _ = tokio::fs::remove_file(&final_path).await;
    }
    if let Err(err) = tokio::fs::rename(&tmp_path, &final_path).await {
        let _ = sqlx::query("DELETE FROM objects WHERE mailbox = ? AND msg_id = ?")
            .bind(&mailbox_hex)
            .bind(&msg_hex)
            .execute(&state.db)
            .await;
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(err.into());
    }

    Ok(Json(DepositResponse { stored: true }))
}

async fn inbox(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<InboxResponse>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    if !state.limiter.check_per_min(
        &format!("inbox:{}", auth.account.to_hex()),
        state.config.rate.fetch_per_min,
    ) {
        return Err(ApiError::rate_limited());
    }
    let now = now_unix() as i64;
    let rows = sqlx::query(
        r#"
        SELECT msg_id, size, created_at FROM objects
        WHERE mailbox = ? AND (expires_at = 0 OR expires_at > ?)
        ORDER BY created_at ASC
        "#,
    )
    .bind(auth.mailbox.to_hex())
    .bind(now)
    .fetch_all(&state.db)
    .await?;

    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let msg_id: String = row.try_get("msg_id")?;
        items.push(parachat_proto::InboxItem {
            msg_id: msg_id.parse().map_err(|_| ApiError::internal())?,
            size: row.try_get::<i64, _>("size")?.max(0) as u64,
            created_at: row.try_get::<i64, _>("created_at")?.max(0) as u64,
        });
    }
    Ok(Json(InboxResponse { items }))
}

async fn get_object(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(msg_id): Path<String>,
) -> Result<Response, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    if !state.limiter.check_per_min(
        &format!("fetch:{}", auth.account.to_hex()),
        state.config.rate.fetch_per_min,
    ) {
        return Err(ApiError::rate_limited());
    }
    let msg_id: MsgId = msg_id
        .parse()
        .map_err(|_| ApiError::bad_request("invalid message id"))?;
    let row = sqlx::query(
        "SELECT size FROM objects WHERE mailbox = ? AND msg_id = ? AND (expires_at = 0 OR expires_at > ?)",
    )
    .bind(auth.mailbox.to_hex())
    .bind(msg_id.to_hex())
    .bind(now_unix() as i64)
    .fetch_optional(&state.db)
    .await?;
    if row.is_none() {
        return Err(ApiError::not_found());
    }
    let path = state.blob_path(&auth.mailbox.to_hex(), &msg_id.to_hex());
    let bytes = match tokio::fs::read(&path).await {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let _ = sqlx::query("DELETE FROM objects WHERE mailbox = ? AND msg_id = ?")
                .bind(auth.mailbox.to_hex())
                .bind(msg_id.to_hex())
                .execute(&state.db)
                .await;
            return Err(ApiError::not_found());
        }
        Err(err) => return Err(err.into()),
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    Ok((headers, bytes).into_response())
}

async fn ack(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    if !state.limiter.check_per_min(
        &format!("ack:{}", auth.account.to_hex()),
        state.config.rate.fetch_per_min,
    ) {
        return Err(ApiError::rate_limited());
    }
    let bytes = axum::body::to_bytes(body, 64 * 1024)
        .await
        .map_err(|_| ApiError::bad_request("invalid body"))?;
    let request: AckRequest =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::bad_request("invalid json"))?;
    if request.msg_ids.len() > 1024 {
        return Err(ApiError::bad_request("too many acknowledgements"));
    }
    let mut acked = 0u32;
    for msg_id in request.msg_ids {
        let result = sqlx::query("DELETE FROM objects WHERE mailbox = ? AND msg_id = ?")
            .bind(auth.mailbox.to_hex())
            .bind(msg_id.to_hex())
            .execute(&state.db)
            .await?;
        if result.rows_affected() > 0 {
            acked += 1;
            let path = state.blob_path(&auth.mailbox.to_hex(), &msg_id.to_hex());
            if let Err(err) = tokio::fs::remove_file(&path).await {
                if err.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(error = %err, "ack blob removal failed");
                }
            }
        }
    }
    Ok(Json(serde_json::json!({ "acked": acked })))
}

async fn upload_attachment(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<UploadAttachmentResponse>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    if !state.limiter.check_per_min(
        &format!("attachment:{}", client_ip(&state, &headers, addr)),
        state.config.rate.deposit_per_min,
    ) {
        return Err(ApiError::rate_limited());
    }
    let limits = state.config.limits_for(auth.tier);
    let owner = auth.account.to_hex();

    if let Some(length) = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
    {
        if length > limits.max_upload_bytes {
            return Err(ApiError::too_large("upload exceeds tier limit"));
        }
    }

    let used = db::attachment_usage(&state.db, &owner).await?;
    let attachment = MsgId::random();
    let path = state.attachment_path(&attachment.to_hex());
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let tmp = path.with_extension("bin.part");

    let mut file = tokio::fs::File::create(&tmp).await?;
    let mut total: u64 = 0;
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| ApiError::bad_request("invalid body stream"))?;
        total = total.saturating_add(chunk.len() as u64);
        if total > limits.max_upload_bytes {
            file.flush().await.ok();
            drop(file);
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(ApiError::too_large("upload exceeds tier limit"));
        }
        if used.saturating_add(total) > limits.quota_bytes {
            file.flush().await.ok();
            drop(file);
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(ApiError::too_large("account quota exceeded"));
        }
        file.write_all(&chunk).await?;
    }
    file.flush().await?;
    file.sync_all().await?;
    drop(file);
    if total == 0 {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(ApiError::bad_request("empty body"));
    }

    let now = now_unix();
    let expires_at = match limits.retention() {
        Some(ttl) => now.saturating_add(ttl),
        None => 0,
    };
    db::insert_attachment(&state.db, &attachment, &owner, total, now, expires_at).await?;
    if let Err(err) = tokio::fs::rename(&tmp, &path).await {
        let _ = db::delete_attachment(&state.db, &attachment).await;
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(err.into());
    }
    Ok(Json(UploadAttachmentResponse { attachment }))
}

async fn get_attachment(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let id: MsgId = id
        .parse()
        .map_err(|_| ApiError::bad_request("invalid attachment id"))?;
    let now = now_unix();
    if db::get_attachment(&state.db, &id, now).await?.is_none() {
        return Err(ApiError::not_found());
    }
    let path = state.attachment_path(&id.to_hex());
    let bytes = match tokio::fs::read(&path).await {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let _ = db::delete_attachment(&state.db, &id).await;
            return Err(ApiError::not_found());
        }
        Err(err) => return Err(err.into()),
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    Ok((headers, bytes).into_response())
}

async fn put_recovery(
    State(state): State<Arc<AppState>>,
    Path(account): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<StatusCode, ApiError> {
    let account: AccountId = account
        .parse()
        .map_err(|_| ApiError::bad_request("invalid account id"))?;
    let auth = authenticate(&state, &headers).await?;
    if auth.account != account {
        return Err(ApiError::forbidden("token does not own this account"));
    }
    let limit = state.config.max_recovery_bytes;
    let bytes = axum::body::to_bytes(body, limit + 1)
        .await
        .map_err(|_| ApiError::too_large("recovery blob exceeds limit"))?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err(ApiError::too_large("recovery blob exceeds limit"));
    }
    db::put_recovery(&state.db, &account, &bytes, now_unix()).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_recovery(
    State(state): State<Arc<AppState>>,
    Path(account): Path<String>,
) -> Result<Response, ApiError> {
    let account: AccountId = account
        .parse()
        .map_err(|_| ApiError::bad_request("invalid account id"))?;
    let Some(blob) = db::get_recovery(&state.db, &account).await? else {
        return Err(ApiError::not_found());
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    Ok((headers, blob).into_response())
}

async fn admin_status(
    State(state): State<Arc<AppState>>,
) -> Result<Json<AdminStatusResponse>, ApiError> {
    let initialized = db::admin_initialized(&state.db).await?;
    Ok(Json(AdminStatusResponse { initialized }))
}

async fn admin_setup(
    State(state): State<Arc<AppState>>,
    body: Body,
) -> Result<Json<AdminSessionResponse>, ApiError> {
    let request = parse_json_body::<AdminLoginRequest>(body).await?;
    if request.password.len() < 8 {
        return Err(ApiError::bad_request(
            "password must be at least 8 characters",
        ));
    }
    if !db::admin_setup(&state.db, &request.password).await? {
        return Err(ApiError::conflict("admin account is already initialized"));
    }
    let token = db::admin_login(&state.db, &request.password)
        .await?
        .ok_or_else(ApiError::internal)?;
    Ok(Json(AdminSessionResponse {
        token,
        expires_at: now_unix() + 12 * 3600,
    }))
}

async fn admin_login(
    State(state): State<Arc<AppState>>,
    body: Body,
) -> Result<Json<AdminSessionResponse>, ApiError> {
    let request = parse_json_body::<AdminLoginRequest>(body).await?;
    let token = db::admin_login(&state.db, &request.password)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "wrong password"))?;
    Ok(Json(AdminSessionResponse {
        token,
        expires_at: now_unix() + 12 * 3600,
    }))
}

async fn admin_accounts(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<AdminAccountsResponse>, ApiError> {
    let token = admin_token(&headers)?;
    if !db::admin_authenticate(&state.db, &token, now_unix()).await? {
        return Err(ApiError::unauthorized());
    }
    let accounts = db::admin_list_accounts(&state.db).await?;
    Ok(Json(AdminAccountsResponse { accounts }))
}

async fn admin_tier(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<AdminTierResponse>, ApiError> {
    if !state.config.limits.tiers_enabled {
        return Err(ApiError::forbidden(
            "storage tiers are disabled on this self-hosted relay",
        ));
    }
    let token = admin_token(&headers)?;
    if !db::admin_authenticate(&state.db, &token, now_unix()).await? {
        return Err(ApiError::unauthorized());
    }
    let request = parse_json_body::<AdminTierRequest>(body).await?;
    let updated = db::set_account_tier(&state.db, &request.uid, request.tier).await?;
    if !updated {
        return Err(ApiError::not_found());
    }
    Ok(Json(AdminTierResponse { updated }))
}

fn admin_token(headers: &HeaderMap) -> Result<String, ApiError> {
    let value = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(ApiError::unauthorized)?;
    value
        .strip_prefix("Bearer ")
        .map(|s| s.to_string())
        .ok_or_else(ApiError::unauthorized)
}

async fn parse_json_body<T: serde::de::DeserializeOwned>(body: Body) -> Result<T, ApiError> {
    let bytes = axum::body::to_bytes(body, 64 * 1024)
        .await
        .map_err(|_| ApiError::bad_request("invalid body"))?;
    serde_json::from_slice(&bytes).map_err(|_| ApiError::bad_request("invalid json"))
}

async fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<AccountRow, ApiError> {
    let value = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(ApiError::unauthorized)?;
    let token = value
        .strip_prefix("Bearer ")
        .ok_or_else(ApiError::unauthorized)?;
    db::authenticate(&state.db, token)
        .await?
        .ok_or_else(ApiError::unauthorized)
}

fn header_parse<T: FromStr>(headers: &HeaderMap, name: &str) -> Result<T, ApiError> {
    let value = headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::bad_request(format!("missing header {name}")))?;
    value
        .parse()
        .map_err(|_| ApiError::bad_request(format!("invalid header {name}")))
}
