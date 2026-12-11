use parachat_proto::pow::{PowChallenge, PowSolution};
use parachat_proto::{
    AccountId, AckRequest, AdminAccountsResponse, AdminLoginRequest, AdminSessionResponse,
    AdminStatusResponse, AdminTierRequest, AdminTierResponse, DepositResponse, DeviceId,
    DevicesResponse, ErrorResponse, InboxResponse, MailboxId, MsgId, PowRequest,
    RegisterDeviceRequest, RegisterDeviceResponse, RegisterRequest, ServerInfoResponse,
    UploadAttachmentResponse,
};
use reqwest::{Response, StatusCode};
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("network: {0}")]
    Network(String),
    #[error("relay rejected request ({status} {code}): {message}")]
    Status {
        status: u16,
        code: String,
        message: String,
    },
    #[error("encoding: {0}")]
    Encoding(String),
}

pub type Result<T> = std::result::Result<T, ApiError>;

#[derive(Clone)]
pub struct Relay {
    base: String,
    http: reqwest::Client,
}

impl Relay {
    pub fn new(base: String) -> Self {
        let base = base.trim_end_matches('/').to_string();
        let http = reqwest::Client::builder()
            .user_agent(concat!("parachat/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .build()
            .expect("reqwest client");
        Self { base, http }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    async fn parse_error(response: Response) -> ApiError {
        let status = response.status();
        let bytes = response.bytes().await.unwrap_or_default();
        if let Ok(error) = serde_json::from_slice::<ErrorResponse>(&bytes) {
            return ApiError::Status {
                status: status.as_u16(),
                code: error.error,
                message: error.message,
            };
        }
        ApiError::Status {
            status: status.as_u16(),
            code: "http".into(),
            message: format!("unexpected response ({status})"),
        }
    }

    async fn check(response: Response) -> Result<Response> {
        if response.status().is_success() {
            Ok(response)
        } else {
            Err(Self::parse_error(response).await)
        }
    }

    pub async fn health(&self) -> Result<()> {
        let response = self
            .http
            .get(self.url("/v1/health"))
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        Self::check(response).await?;
        Ok(())
    }

    /// Public relay capabilities. Used to hide storage-tier controls on
    /// self-hosted relays, which run one uniform limit set.
    pub async fn info(&self) -> Result<ServerInfoResponse> {
        let response = self
            .http
            .get(self.url("/v1/info"))
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let response = Self::check(response).await?;
        response
            .json()
            .await
            .map_err(|e| ApiError::Encoding(e.to_string()))
    }

    pub async fn get_pow(&self, purpose: &str) -> Result<PowChallenge> {
        let body = serde_json::to_vec(&PowRequest {
            purpose: purpose.to_string(),
        })
        .map_err(|e| ApiError::Encoding(e.to_string()))?;
        let response = self
            .http
            .post(self.url("/v1/pow"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let response = Self::check(response).await?;
        response
            .json()
            .await
            .map_err(|e| ApiError::Encoding(e.to_string()))
    }

    pub async fn register(&self, request: &RegisterRequest) -> Result<()> {
        let body = serde_json::to_vec(request).map_err(|e| ApiError::Encoding(e.to_string()))?;
        let response = self
            .http
            .post(self.url("/v1/register"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        Self::check(response).await?;
        Ok(())
    }

    pub async fn register_device(
        &self,
        request: &RegisterDeviceRequest,
    ) -> Result<RegisterDeviceResponse> {
        let body = serde_json::to_vec(request).map_err(|e| ApiError::Encoding(e.to_string()))?;
        let response = self
            .http
            .post(self.url("/v1/register-device"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let response = Self::check(response).await?;
        response
            .json()
            .await
            .map_err(|e| ApiError::Encoding(e.to_string()))
    }

    /// Linked devices registered for the authenticated account.
    pub async fn me(&self, token: &str) -> Result<parachat_proto::MeResponse> {
        let response = self
            .http
            .get(self.url("/v1/me"))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let response = Self::check(response).await?;
        response
            .json()
            .await
            .map_err(|e| ApiError::Encoding(e.to_string()))
    }

    pub async fn list_devices(&self, token: &str) -> Result<DevicesResponse> {
        let response = self
            .http
            .get(self.url("/v1/devices"))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let response = Self::check(response).await?;
        response
            .json()
            .await
            .map_err(|e| ApiError::Encoding(e.to_string()))
    }

    /// Revoke one linked device of the authenticated account.
    pub async fn delete_device(&self, token: &str, device_id: &DeviceId) -> Result<()> {
        let response = self
            .http
            .delete(self.url(&format!("/v1/device/{}", device_id.to_hex())))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        Self::check(response).await?;
        Ok(())
    }

    pub async fn put_bundle(&self, account: &AccountId, token: &str, bundle: &[u8]) -> Result<()> {
        let response = self
            .http
            .put(self.url(&format!("/v1/bundle/{}", account.to_hex())))
            .bearer_auth(token)
            .header("content-type", "application/cbor")
            .body(bundle.to_vec())
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        Self::check(response).await?;
        Ok(())
    }

    pub async fn get_bundle(&self, account: &AccountId) -> Result<Vec<u8>> {
        let response = self
            .http
            .get(self.url(&format!("/v1/bundle/{}", account.to_hex())))
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let response = Self::check(response).await?;
        Ok(response
            .bytes()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?
            .to_vec())
    }

    pub async fn deposit(
        &self,
        mailbox: &MailboxId,
        msg_id: &MsgId,
        body: Vec<u8>,
        solution: &PowSolution,
    ) -> Result<DepositResponse> {
        let response = self
            .http
            .post(self.url("/v1/deposit"))
            .header("x-parachat-mailbox", mailbox.to_hex())
            .header("x-parachat-msg-id", msg_id.to_hex())
            .header("x-parachat-pow-challenge", solution.challenge.to_hex())
            .header("x-parachat-pow-expires", solution.expires.to_string())
            .header("x-parachat-pow-nonce", solution.nonce.to_string())
            .header("x-parachat-pow-mac", solution.mac.to_hex())
            .header("content-type", "application/octet-stream")
            .body(body)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let response = Self::check(response).await?;
        response
            .json()
            .await
            .map_err(|e| ApiError::Encoding(e.to_string()))
    }

    pub async fn inbox(&self, token: &str) -> Result<InboxResponse> {
        let response = self
            .http
            .get(self.url("/v1/inbox"))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let response = Self::check(response).await?;
        response
            .json()
            .await
            .map_err(|e| ApiError::Encoding(e.to_string()))
    }

    pub async fn get_object(&self, token: &str, msg_id: &MsgId) -> Result<Vec<u8>> {
        let response = self
            .http
            .get(self.url(&format!("/v1/object/{}", msg_id.to_hex())))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        if response.status() == StatusCode::NOT_FOUND {
            return Err(ApiError::Status {
                status: 404,
                code: "not_found".into(),
                message: "object no longer exists".into(),
            });
        }
        let response = Self::check(response).await?;
        Ok(response
            .bytes()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?
            .to_vec())
    }

    pub async fn ack(&self, token: &str, msg_ids: Vec<MsgId>) -> Result<()> {
        let body = serde_json::to_vec(&AckRequest { msg_ids })
            .map_err(|e| ApiError::Encoding(e.to_string()))?;
        let response = self
            .http
            .post(self.url("/v1/ack"))
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        Self::check(response).await?;
        Ok(())
    }

    /// Upload one already-encrypted attachment blob. The relay never learns the
    /// filename or plaintext; only the returned random id is public.
    pub async fn upload_attachment(
        &self,
        token: &str,
        body: Vec<u8>,
    ) -> Result<UploadAttachmentResponse> {
        let response = self
            .http
            .post(self.url("/v1/attachment"))
            .bearer_auth(token)
            .header("content-type", "application/octet-stream")
            .body(body)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let response = Self::check(response).await?;
        response
            .json()
            .await
            .map_err(|e| ApiError::Encoding(e.to_string()))
    }

    /// Attachments are fetched by unguessable capability id. The bytes are
    /// still encrypted; the key only exists inside the E2E message payload.
    pub async fn get_attachment(&self, attachment: &MsgId) -> Result<Vec<u8>> {
        let response = self
            .http
            .get(self.url(&format!("/v1/attachment/{}", attachment.to_hex())))
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        if response.status() == StatusCode::NOT_FOUND {
            return Err(ApiError::Status {
                status: 404,
                code: "not_found".into(),
                message: "attachment expired or does not exist".into(),
            });
        }
        let response = Self::check(response).await?;
        Ok(response
            .bytes()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?
            .to_vec())
    }

    /// Store an encrypted recovery blob. The account bearer token is required,
    /// so another user cannot overwrite it. The relay cannot read it.
    pub async fn put_recovery(
        &self,
        account: &AccountId,
        token: &str,
        body: Vec<u8>,
    ) -> Result<()> {
        let response = self
            .http
            .put(self.url(&format!("/v1/recovery/{}", account.to_hex())))
            .bearer_auth(token)
            .header("content-type", "application/octet-stream")
            .body(body)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        Self::check(response).await?;
        Ok(())
    }

    /// Recovery blobs are public by UID but encrypted with a user-held key.
    pub async fn get_recovery(&self, account: &AccountId) -> Result<Vec<u8>> {
        let response = self
            .http
            .get(self.url(&format!("/v1/recovery/{}", account.to_hex())))
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        if response.status() == StatusCode::NOT_FOUND {
            return Err(ApiError::Status {
                status: 404,
                code: "not_found".into(),
                message: "no recovery backup is published for this UID".into(),
            });
        }
        let response = Self::check(response).await?;
        Ok(response
            .bytes()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?
            .to_vec())
    }

    pub async fn admin_status(&self) -> Result<AdminStatusResponse> {
        let response = self
            .http
            .get(self.url("/v1/admin/status"))
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let response = Self::check(response).await?;
        response
            .json()
            .await
            .map_err(|e| ApiError::Encoding(e.to_string()))
    }

    async fn admin_login_body(&self, path: &str, password: &str) -> Result<AdminSessionResponse> {
        let body = serde_json::to_vec(&AdminLoginRequest {
            password: password.to_string(),
        })
        .map_err(|e| ApiError::Encoding(e.to_string()))?;
        let response = self
            .http
            .post(self.url(path))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let response = Self::check(response).await?;
        response
            .json()
            .await
            .map_err(|e| ApiError::Encoding(e.to_string()))
    }

    pub async fn admin_setup(&self, password: &str) -> Result<AdminSessionResponse> {
        self.admin_login_body("/v1/admin/setup", password).await
    }

    pub async fn admin_login(&self, password: &str) -> Result<AdminSessionResponse> {
        self.admin_login_body("/v1/admin/login", password).await
    }

    pub async fn admin_accounts(&self, token: &str) -> Result<AdminAccountsResponse> {
        let response = self
            .http
            .get(self.url("/v1/admin/accounts"))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let response = Self::check(response).await?;
        response
            .json()
            .await
            .map_err(|e| ApiError::Encoding(e.to_string()))
    }

    pub async fn admin_set_tier(
        &self,
        token: &str,
        uid: &AccountId,
        tier: parachat_proto::Tier,
    ) -> Result<AdminTierResponse> {
        let body = serde_json::to_vec(&AdminTierRequest { uid: *uid, tier })
            .map_err(|e| ApiError::Encoding(e.to_string()))?;
        let response = self
            .http
            .post(self.url("/v1/admin/tier"))
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let response = Self::check(response).await?;
        response
            .json()
            .await
            .map_err(|e| ApiError::Encoding(e.to_string()))
    }

    /// Solve a server challenge. CPU work happens on the blocking pool.
    pub async fn solve(&self, challenge: &PowChallenge) -> Result<PowSolution> {
        let bytes = *challenge.challenge.as_bytes();
        let difficulty = challenge.difficulty;
        let nonce =
            tokio::task::spawn_blocking(move || parachat_proto::pow::solve(&bytes, difficulty))
                .await
                .map_err(|e| ApiError::Network(format!("pow worker: {e}")))?;
        Ok(PowSolution {
            challenge: challenge.challenge,
            expires: challenge.expires,
            nonce,
            mac: challenge.mac,
        })
    }
}
