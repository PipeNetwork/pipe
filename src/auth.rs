use crate::{
    config::Profile,
    error::{bounded_body, response_error},
    keyring::SecretStore,
};
use anyhow::{anyhow, Context, Result};
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use reqwest::{Client, Method, RequestBuilder, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use uuid::Uuid;

#[derive(Clone)]
pub struct ControlClient {
    pub http: Client,
    pub profile: Profile,
    pub secrets: std::sync::Arc<SecretStore>,
    refresh_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
    /// Ephemeral in-memory S3 credential used when `PIPE_CLI_TOKEN` is active so automation
    /// never reads or overwrites the interactive profile's saved keyring S3 credential.
    ephemeral_s3: std::sync::Arc<std::sync::Mutex<Option<StoredS3Credential>>>,
    pub if_match: Option<String>,
    pub if_none_match: Option<String>,
    pub progress: bool,
}

#[derive(Debug, Deserialize)]
struct Challenge {
    challenge_id: Uuid,
    message: String,
    owner_wallet: String,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Session {
    pub access_token: String,
    pub refresh_token: String,
    #[serde(default)]
    pub token_type: String,
    #[serde(default)]
    pub expires_in: u64,
    #[serde(default)]
    pub refresh_expires_in: u64,
    #[serde(default)]
    pub obtained_at_unix: Option<i64>,
    pub owner_wallet: String,
    pub session_id: Uuid,
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

impl Drop for Session {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.access_token.zeroize();
        self.refresh_token.zeroize();
    }
}

#[derive(Clone, Deserialize, Serialize)]
struct StoredS3Credential {
    access_key_id: String,
    secret_access_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_wallet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_id: Option<String>,
}

impl Drop for StoredS3Credential {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.secret_access_key.zeroize();
    }
}

impl ControlClient {
    pub fn new(profile: Profile, profile_name: impl Into<String>) -> Result<Self> {
        pipe_pq::tls::install_default();
        profile.validate()?;
        let http = Client::builder()
            .user_agent(format!("pipe-cli/{}", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(60))
            .build()?;
        let namespace = format!(
            "{}:{}",
            profile_name.into(),
            crate::sigv4::sha256_hex(profile.control_api_url.trim_end_matches('/').as_bytes())
        );
        Ok(Self {
            http,
            profile,
            secrets: std::sync::Arc::new(SecretStore::new(namespace)),
            refresh_lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
            ephemeral_s3: std::sync::Arc::new(std::sync::Mutex::new(None)),
            if_match: None,
            if_none_match: None,
            progress: false,
        })
    }
    #[cfg(test)]
    pub fn for_test(profile: Profile, directory: &Path) -> Result<Self> {
        let mut client = Self::new(profile, "test")?;
        client.secrets =
            std::sync::Arc::new(SecretStore::at(directory.to_owned(), "test".into(), false));
        Ok(client)
    }
    pub(crate) fn session(&self) -> Result<Option<Session>> {
        self.secrets
            .get("session")?
            .map(|s| serde_json::from_str(&s).context("invalid stored session"))
            .transpose()
    }
    pub(crate) fn require_login(&self) -> Result<()> {
        if std::env::var_os("PIPE_CLI_TOKEN").is_some() || self.session()?.is_some() {
            return Ok(());
        }
        Err(crate::error::ApiError {
            status: StatusCode::UNAUTHORIZED,
            code: "login_required".into(),
            message: "No saved login for the selected profile and API endpoint. Run `pipe auth login`, then retry.".into(),
            request_id: None,
        }.into())
    }
    pub fn wallet_signing_key(&self) -> Result<SigningKey> {
        anyhow::ensure!(
            std::env::var_os("PIPE_CLI_TOKEN").is_none(),
            "automation credentials cannot use local wallet signing keys"
        );
        let secret = zeroize::Zeroizing::new(
            self.secrets
                .get("wallet_private_key")?
                .ok_or_else(|| anyhow!("no local wallet; run 'pipe auth login'"))?,
        );
        signing_key(&secret)
    }
    pub fn url(&self, path: &str) -> String {
        format!(
            "{}{}",
            self.profile.control_api_url.trim_end_matches('/'),
            if path.starts_with('/') {
                path.to_owned()
            } else {
                format!("/{path}")
            }
        )
    }
    pub(crate) fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        auth: bool,
    ) -> Result<RequestBuilder> {
        self.request_with_session(method, path, body, auth)
            .map(|(req, _)| req)
    }
    fn request_with_session(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        auth: bool,
    ) -> Result<(RequestBuilder, Option<String>)> {
        let mut request = self
            .http
            .request(method, self.url(path))
            .header("x-request-id", Uuid::new_v4().to_string());
        let mut session_token = None;
        if auth {
            if let Ok(token) = std::env::var("PIPE_CLI_TOKEN") {
                anyhow::ensure!(
                    token.starts_with("pcli_c_")
                        && token.len() == 71
                        && token[7..].bytes().all(|b| b.is_ascii_hexdigit()),
                    "PIPE_CLI_TOKEN requires a scoped automation credential"
                );
                request = request.bearer_auth(token);
            } else if let Some(session) = self.session()? {
                request = request.bearer_auth(&session.access_token);
                session_token = Some(session.access_token.clone());
            }
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        Ok((request, session_token))
    }
    pub async fn get(&self, path: &str) -> Result<Value> {
        self.send(Method::GET, path, None).await
    }
    pub async fn post(&self, path: &str, body: Value) -> Result<Value> {
        self.send(Method::POST, path, Some(body)).await
    }
    pub async fn delete(&self, path: &str) -> Result<Value> {
        self.send(Method::DELETE, path, None).await
    }
    pub async fn post_idempotent(&self, path: &str, body: Value, key: Uuid) -> Result<Value> {
        self.send_with_headers(Method::POST, path, Some(body), Some(key))
            .await
    }
    pub(crate) async fn send_idempotent(
        &self,
        method: Method,
        path: &str,
        body: Value,
        key: Uuid,
        expected_status: StatusCode,
    ) -> Result<Value> {
        self.send_checked(method, path, Some(body), Some(key), Some(expected_status))
            .await
    }
    async fn send(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value> {
        self.send_with_headers(method, path, body, None).await
    }
    async fn send_with_headers(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        idempotency: Option<Uuid>,
    ) -> Result<Value> {
        self.send_checked(method, path, body, idempotency, None)
            .await
    }
    async fn send_checked(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        idempotency: Option<Uuid>,
        expected_status: Option<StatusCode>,
    ) -> Result<Value> {
        let replay_body = body.clone();
        let (mut request, sent_access_token) =
            self.request_with_session(method.clone(), path, body, true)?;
        if let Some(key) = idempotency {
            request = request.header("idempotency-key", key.to_string());
        }
        let response = request
            .send()
            .await
            .map_err(|e| e.without_url())
            .context("control-plane request")?;
        if response.status() == StatusCode::UNAUTHORIZED
            && std::env::var_os("PIPE_CLI_TOKEN").is_none()
            && path != "/v1/customer/cli/auth/refresh"
            && path != "/v1/cli/auth/refresh"
            && self
                .refresh_if_unchanged(sent_access_token.as_deref())
                .await
                .is_ok()
        {
            let mut retry = self.request(method, path, replay_body, true)?;
            if let Some(key) = idempotency {
                retry = retry.header("idempotency-key", key.to_string());
            }
            return self
                .finish_checked(
                    retry
                        .send()
                        .await
                        .map_err(|e| e.without_url())
                        .context("retry control-plane request")?,
                    expected_status,
                )
                .await;
        }
        self.finish_checked(response, expected_status).await
    }
    async fn finish_checked(
        &self,
        response: reqwest::Response,
        expected_status: Option<StatusCode>,
    ) -> Result<Value> {
        if !response.status().is_success() {
            return Err(response_error(response).await);
        }
        anyhow::ensure!(
            expected_status.is_none_or(|s| s == response.status()),
            "response status differs from the pinned contract"
        );
        let bytes = bounded_body(response, 2 * 1024 * 1024).await?;
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes).context("decode control-plane response")
    }
    pub fn auth_base(&self) -> Result<&'static str> {
        Ok(
            if self
                .session()?
                .is_some_and(|s| s.access_token.starts_with("pcli_a_"))
            {
                "/v1/cli/auth"
            } else {
                "/v1/customer/cli/auth"
            },
        )
    }
    pub async fn refresh(&self) -> Result<()> {
        self.refresh_if_unchanged(None).await
    }

    async fn refresh_if_unchanged(&self, failed_access_token: Option<&str>) -> Result<()> {
        // Serialize concurrent refresh attempts (e.g. parallel model part uploads hitting 401
        // together) so only one request rotates the single-use refresh token while siblings
        // observe the freshly stored access token and retry without revoking the session.
        let _guard = self.refresh_lock.lock().await;
        // Reload fresh session from backing store so a concurrent process's refresh is visible.
        self.secrets.invalidate("session");
        let old = self.session()?.ok_or_else(|| anyhow!("not logged in"))?;
        if failed_access_token.is_some_and(|tok| tok != old.access_token) {
            return Ok(());
        }
        let path = if old.access_token.starts_with("pcli_a_") {
            "/v1/cli/auth/refresh"
        } else {
            "/v1/customer/cli/auth/refresh"
        };
        let req = self.request(
            Method::POST,
            path,
            Some(json!({"refresh_token": &old.refresh_token})),
            false,
        )?;
        // Once `POST /refresh` is dispatched, the single-use `old.refresh_token` may already be
        // consumed on the server. Keep an RAII guard armed across `.send()`, body/JSON parsing,
        // `store_session()`, and async task cancellation so a consumed refresh token is never left
        // behind in `SecretStore` to trigger reuse-detection lockouts.
        struct RefreshCleanupGuard<'a> {
            client: &'a ControlClient,
            old_refresh_token: &'a str,
            armed: bool,
        }
        impl Drop for RefreshCleanupGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.client.secrets.invalidate("session");
                    if self
                        .client
                        .session()
                        .ok()
                        .flatten()
                        .is_some_and(|cur| cur.refresh_token == self.old_refresh_token)
                    {
                        let _ = self.client.secrets.delete("session");
                        let _ = self.client.secrets.delete("s3_access_key");
                    }
                }
            }
        }
        let mut cleanup = RefreshCleanupGuard {
            client: self,
            old_refresh_token: &old.refresh_token,
            armed: true,
        };
        let response = req.send().await.map_err(|e| e.without_url())?;
        if !response.status().is_success() {
            return Err(response_error(response).await);
        }
        let body = bounded_body(response, 64 * 1024).await?;
        let session: Session =
            serde_json::from_slice(&body).map_err(|_| anyhow!("invalid session response"))?;
        if session.owner_wallet != old.owner_wallet
            || session.session_id != old.session_id
            || session.account_id != old.account_id
            || session.scope != old.scope
            || session.access_token.starts_with("pcli_a_")
                != old.access_token.starts_with("pcli_a_")
        {
            return Err(anyhow!("refreshed session identity mismatch"));
        }
        self.store_session(&session)?;
        cleanup.armed = false;
        Ok(())
    }
    pub(crate) fn store_session(&self, session: &Session) -> Result<()> {
        if session.access_token.starts_with("pcli_") || session.refresh_token.starts_with("pcli_") {
            crate::wallet_auth::validate_session(
                session,
                session
                    .scope
                    .as_deref()
                    .context("platform session lacks granted scopes")?,
            )?;
        }
        if session.access_token.len() < 32
            || session.refresh_token.len() < 64
            || session.token_type != "Bearer"
            || !(1..=900).contains(&session.expires_in)
            || !(1..=2592000).contains(&session.refresh_expires_in)
        {
            return Err(anyhow!("invalid CLI session response"));
        }
        let prior_wallet_mismatch = self
            .session()?
            .is_some_and(|old| old.owner_wallet != session.owner_wallet);
        let stored_s3_mismatch = self.secrets.get("s3_access_key")?.is_some_and(|raw| {
            serde_json::from_str::<StoredS3Credential>(&raw)
                .ok()
                .and_then(|s| s.owner_wallet.clone())
                .is_some_and(|w| w != session.owner_wallet)
        });
        if prior_wallet_mismatch || stored_s3_mismatch {
            self.secrets.delete("s3_access_key")?;
        }
        let mut to_store = session.clone();
        to_store.obtained_at_unix = Some(chrono::Utc::now().timestamp());
        self.secrets
            .set("session", &serde_json::to_string(&to_store)?)?;
        Ok(())
    }
    pub async fn login(
        &self,
        wallet_argument: Option<&str>,
        device_label: Option<&str>,
    ) -> Result<Value> {
        let secret = zeroize::Zeroizing::new(wallet_secret(&self.secrets, wallet_argument)?);
        let signing = signing_key(&secret)?;
        let wallet = hex::encode(signing.verifying_key().to_bytes());
        let challenge_value = self
            .request(
                Method::POST,
                "/v1/customer/cli/auth/challenge",
                Some(json!({
                    "wallet":wallet,
                    "client_version":env!("CARGO_PKG_VERSION"),
                    "device_label":device_label.unwrap_or("")
                })),
                false,
            )?
            .send()
            .await?;
        if !challenge_value.status().is_success() {
            return Err(response_error(challenge_value).await);
        }
        let challenge: Challenge =
            serde_json::from_slice(&bounded_body(challenge_value, 64 * 1024).await?)
                .map_err(|_| anyhow!("invalid challenge response"))?;
        if challenge.owner_wallet != wallet {
            return Err(anyhow!("server returned a mismatched wallet challenge"));
        }
        validate_challenge(&challenge.message, &wallet)?;
        let signature = hex::encode(signing.sign(challenge.message.as_bytes()).to_bytes());
        let pq_sig =
            crate::wallet_auth::sign_wallet_challenge_pq(&signing, challenge.message.as_bytes())?;
        let response = self
            .request(
                Method::POST,
                "/v1/customer/cli/auth/session",
                Some(json!({
                    "challenge_id":challenge.challenge_id,
                    "signature":signature,
                    "client_version":env!("CARGO_PKG_VERSION"),
                    "device_label":device_label.unwrap_or("")
                })),
                false,
            )?
            .header(crate::wallet_auth::HDR_WALLET_PQ_ALG, &pq_sig.algorithm)
            .header(crate::wallet_auth::HDR_WALLET_PQ_PUBKEY, &pq_sig.pubkey_hex)
            .header(crate::wallet_auth::HDR_WALLET_PQ_SIG, &pq_sig.signature_hex)
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(response_error(response).await);
        }
        let session: Session = serde_json::from_slice(&bounded_body(response, 64 * 1024).await?)
            .map_err(|_| anyhow!("invalid session response"))?;
        if session.owner_wallet != wallet {
            return Err(anyhow!("session wallet mismatch"));
        }
        self.store_session(&session)?;
        Ok(
            json!({"owner_wallet":session.owner_wallet,"wallet_address":bs58::encode(signing.verifying_key().to_bytes()).into_string(),"session_id":session.session_id,"expires_in":session.expires_in,"refresh_expires_in":session.refresh_expires_in}),
        )
    }
    pub async fn logout(&self) -> Result<Value> {
        let value = self
            .post(&format!("{}/logout", self.auth_base()?), json!({}))
            .await?;
        self.secrets.delete("session")?;
        let _ = self.secrets.delete("s3_access_key");
        Ok(value)
    }
    pub fn current_wallet(&self) -> Result<String> {
        anyhow::ensure!(
            std::env::var_os("PIPE_CLI_TOKEN").is_none(),
            "select an explicit wallet for automation; stored wallet context is not inherited"
        );
        if let Some(session) = self.session()? {
            return Ok(session.owner_wallet.clone());
        }
        self.secrets
            .get("owner_wallet")?
            .ok_or_else(|| anyhow!("not logged in; run 'pipe auth login'"))
    }

    /// Explicit write workflows can ask the browser for missing permissions.
    /// Automation never inherits or replaces an interactive session.
    pub(crate) async fn authorize_storage_writes(&self, no_browser: bool) -> Result<()> {
        self.authorize_storage_scopes(no_browser, false).await
    }
    /// Model registry mutations use the storage scopes already on the control-plane session.
    pub(crate) async fn authorize_model_writes(&self, no_browser: bool) -> Result<()> {
        self.ensure_scopes(
            &["storage.read", "storage.write"],
            "model upload",
            "Pipe CLI model upload",
            no_browser,
        )
        .await
    }
    pub(crate) async fn authorize_storage_key_management(&self, no_browser: bool) -> Result<()> {
        self.authorize_storage_scopes(no_browser, true).await
    }

    pub(crate) async fn authorize_compute_writes(
        &self,
        billing: bool,
        no_browser: bool,
    ) -> Result<()> {
        if std::env::var_os("PIPE_CLI_TOKEN").is_some() {
            return Ok(()); // The server validates the automation grant.
        }
        let session = self
            .session()?
            .ok_or_else(|| anyhow!("not logged in; run 'pipe auth login'"))?;
        if !session.access_token.starts_with("pcli_a_") {
            return Ok(()); // Preserve legacy wallet authentication.
        }
        let scope = session.scope.as_deref().unwrap_or_default();
        let required = if billing {
            ["compute.write", "billing.write"]
        } else {
            ["compute.write", ""]
        };
        let required: Vec<&str> = required
            .into_iter()
            .filter(|scope| !scope.is_empty())
            .collect();
        let missing: Vec<&str> = required
            .iter()
            .copied()
            .filter(|required| {
                !scope
                    .split_ascii_whitespace()
                    .any(|current| current == *required)
            })
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        let expanded =
            crate::wallet_auth::normalized_scope(&format!("{scope} {}", missing.join(" ")));
        if crate::output::no_input() {
            return Err(crate::error::ApiError {
                status: StatusCode::FORBIDDEN,
                code: "insufficient_scope".into(),
                message: format!(
                    "VM write access needs browser approval; run 'pipe auth login --scope \"{expanded}\"', then retry"
                ),
                request_id: None,
            }
            .into());
        }
        eprintln!(
            "Approve {} in your browser to continue.",
            missing.join(" and ")
        );
        crate::device::login_for_account(
            self,
            "Pipe CLI VM write access",
            &expanded,
            no_browser,
            Some(&session),
        )
        .await?;
        Ok(())
    }

    async fn authorize_storage_scopes(&self, no_browser: bool, key_management: bool) -> Result<()> {
        if std::env::var_os("PIPE_CLI_TOKEN").is_some() {
            return Ok(()); // The server validates the automation grant.
        }
        let session = self
            .session()?
            .ok_or_else(|| anyhow!("not logged in; run 'pipe auth login'"))?;
        if !session.access_token.starts_with("pcli_a_") {
            return Ok(()); // Preserve legacy wallet authentication.
        }
        let scope = session.scope.as_deref().unwrap_or_default();
        let required = [
            "account.read",
            "storage.read",
            "storage.write",
            "credentials.write",
        ];
        if required
            .iter()
            .all(|required| scope.split_ascii_whitespace().any(|s| s == *required))
        {
            return Ok(());
        }
        let expanded =
            crate::wallet_auth::normalized_scope(&format!("{scope} {}", required.join(" ")));
        let action = if key_management {
            "storage key management"
        } else {
            "storage writes"
        };
        if crate::output::no_input() {
            return Err(crate::error::ApiError {
                status: StatusCode::FORBIDDEN,
                code: "insufficient_scope".into(),
                message: format!("{action} needs browser approval; run 'pipe auth login --scope \"{expanded}\"', then retry setup"),
                request_id: None,
            }.into());
        }
        eprintln!("Approve {action} in your browser to finish setup. Use the same Pipe account as this terminal.");
        crate::device::login_for_account(
            self,
            if key_management {
                "Pipe CLI storage key management"
            } else {
                "Pipe CLI storage write access"
            },
            &expanded,
            no_browser,
            Some(&session),
        )
        .await?;
        Ok(())
    }

    async fn ensure_scopes(
        &self,
        required: &[&str],
        action: &str,
        title: &str,
        no_browser: bool,
    ) -> Result<()> {
        if std::env::var_os("PIPE_CLI_TOKEN").is_some() {
            return Ok(());
        }
        let session = self
            .session()?
            .ok_or_else(|| anyhow!("not logged in; run 'pipe auth login'"))?;
        if !session.access_token.starts_with("pcli_a_") {
            return Ok(());
        }
        let scope = session.scope.as_deref().unwrap_or_default();
        self.finish_scope_approval(&session, scope, required, action, title, no_browser)
            .await
    }

    async fn finish_scope_approval(
        &self,
        session: &Session,
        scope: &str,
        required: &[&str],
        action: &str,
        title: &str,
        no_browser: bool,
    ) -> Result<()> {
        if required.iter().all(|required| {
            scope
                .split_ascii_whitespace()
                .any(|current| current == *required)
        }) {
            return Ok(());
        }
        let expanded =
            crate::wallet_auth::normalized_scope(&format!("{scope} {}", required.join(" ")));
        if crate::output::no_input() {
            return Err(crate::error::ApiError {
                status: StatusCode::FORBIDDEN,
                code: "insufficient_scope".into(),
                message: format!(
                    "{action} needs browser approval; run 'pipe auth login --scope \"{expanded}\"', then retry"
                ),
                request_id: None,
            }
            .into());
        }
        eprintln!(
            "Approve {action} in your browser to continue. Use the same Pipe account as this terminal."
        );
        crate::device::login_for_account(self, title, &expanded, no_browser, Some(session)).await?;
        Ok(())
    }
    /// Token-scoped `SecretStore` key used when `PIPE_CLI_TOKEN` is active so automation
    /// persists its own S3 credential across commands without reading or mutating the
    /// interactive profile's `s3_access_key` slot or colliding with other automation tokens.
    fn s3_token_slot_key() -> Option<String> {
        let token = std::env::var_os("PIPE_CLI_TOKEN")?;
        let digest = crate::sigv4::sha256_hex(token.as_encoded_bytes());
        Some(format!("s3_access_key:token:{digest}"))
    }

    /// Save the active S3 credential as one keyring item. Older profiles that
    /// stored the access key and secret separately remain readable.
    /// When `PIPE_CLI_TOKEN` is active, store under a token-scoped keyring slot (falling back
    /// to process memory in stateless containers) so automation persists across commands without
    /// ever reading or overwriting the interactive profile's saved keyring credential.
    pub fn save_active_s3_credential(&self, access_key: &str, secret: &str) -> Result<()> {
        if let Some(slot_key) = Self::s3_token_slot_key() {
            let stored = StoredS3Credential {
                access_key_id: access_key.to_owned(),
                secret_access_key: secret.to_owned(),
                owner_wallet: None,
                account_id: None,
            };
            let payload = zeroize::Zeroizing::new(serde_json::to_string(&stored)?);
            {
                let mut slot = self
                    .ephemeral_s3
                    .lock()
                    .map_err(|_| anyhow!("ephemeral S3 credential lock poisoned"))?;
                *slot = Some(stored);
            }
            // Best-effort persistence under the token-scoped slot; in stateless containers where
            // no local secret store can be initialized, keep the in-memory copy for this command.
            let _ = self.secrets.set(&slot_key, &payload);
            return Ok(());
        }
        let session = self.session()?;
        let (owner_wallet, account_id) = match session {
            Some(s) => (Some(s.owner_wallet.clone()), s.account_id.clone()),
            None => (None, None),
        };
        let payload = zeroize::Zeroizing::new(serde_json::to_string(&StoredS3Credential {
            access_key_id: access_key.to_owned(),
            secret_access_key: secret.to_owned(),
            owner_wallet,
            account_id,
        })?);
        self.secrets.set("s3_access_key", &payload)
    }

    pub(crate) fn active_s3_access_key(&self) -> Result<Option<String>> {
        if let Some(slot_key) = Self::s3_token_slot_key() {
            if let Some(existing) = self
                .ephemeral_s3
                .lock()
                .map_err(|_| anyhow!("ephemeral S3 credential lock poisoned"))?
                .as_ref()
            {
                return Ok(Some(existing.access_key_id.clone()));
            }
            if let Ok(Some(raw)) = self.secrets.get(&slot_key) {
                let raw = zeroize::Zeroizing::new(raw);
                if let Ok(stored) = serde_json::from_str::<StoredS3Credential>(&raw) {
                    if !stored.access_key_id.is_empty() && !stored.secret_access_key.is_empty() {
                        let id = stored.access_key_id.clone();
                        if let Ok(mut slot) = self.ephemeral_s3.lock() {
                            *slot = Some(stored);
                        }
                        return Ok(Some(id));
                    }
                }
            }
            return Ok(None);
        }
        let Some(active) = self.secrets.get("s3_access_key")? else {
            return Ok(None);
        };
        let active = zeroize::Zeroizing::new(active);
        if let Ok(stored) = serde_json::from_str::<StoredS3Credential>(&active) {
            if !self.s3_credential_matches_session(&stored)? {
                return Ok(None);
            }
            return Ok(Some(stored.access_key_id.clone()));
        }
        Ok(Some(active.as_str().to_owned()))
    }

    fn s3_credential_matches_session(&self, stored: &StoredS3Credential) -> Result<bool> {
        let Some(ref stored_wallet) = stored.owner_wallet else {
            // Imported/legacy credential without a recorded login session owner.
            return Ok(true);
        };
        let Some(session) = self.session()? else {
            // Session-scoped S3 credentials must not outlive logout or session expiry.
            return Ok(false);
        };
        if &session.owner_wallet != stored_wallet {
            return Ok(false);
        }
        if let (Some(stored_acct), Some(sess_acct)) = (&stored.account_id, &session.account_id) {
            if stored_acct != sess_acct {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub fn active_s3_credential(&self) -> Result<Option<(String, String)>> {
        if let Some(slot_key) = Self::s3_token_slot_key() {
            if let Some(existing) = self
                .ephemeral_s3
                .lock()
                .map_err(|_| anyhow!("ephemeral S3 credential lock poisoned"))?
                .as_ref()
            {
                return Ok(Some((
                    existing.access_key_id.clone(),
                    existing.secret_access_key.clone(),
                )));
            }
            if let Ok(Some(raw)) = self.secrets.get(&slot_key) {
                let raw = zeroize::Zeroizing::new(raw);
                if let Ok(stored) = serde_json::from_str::<StoredS3Credential>(&raw) {
                    if !stored.access_key_id.is_empty() && !stored.secret_access_key.is_empty() {
                        let pair = (
                            stored.access_key_id.clone(),
                            stored.secret_access_key.clone(),
                        );
                        if let Ok(mut slot) = self.ephemeral_s3.lock() {
                            *slot = Some(stored);
                        }
                        return Ok(Some(pair));
                    }
                }
            }
            return Ok(None);
        }
        let Some(active_key) = self.active_s3_access_key()? else {
            return Ok(None);
        };
        let active = zeroize::Zeroizing::new(
            self.secrets
                .get("s3_access_key")?
                .ok_or_else(|| anyhow!("active S3 credential disappeared while reading it"))?,
        );
        if let Ok(stored) = serde_json::from_str::<StoredS3Credential>(&active) {
            if !self.s3_credential_matches_session(&stored)? {
                return Ok(None);
            }
            if stored.access_key_id.is_empty() || stored.secret_access_key.is_empty() {
                return Err(anyhow!(
                    "stored active S3 credential is incomplete; create a new credential"
                ));
            }
            return Ok(Some((
                stored.access_key_id.clone(),
                stored.secret_access_key.clone(),
            )));
        }
        let secret = zeroize::Zeroizing::new(self.s3_secret(&active_key)?);
        // Migrate the legacy two-entry layout after a successful read. The
        // first command may touch both old items; later commands use one item.
        if let Err(error) = self.save_active_s3_credential(&active_key, &secret) {
            eprintln!(
                "warning: could not consolidate the legacy S3 credential in the OS keychain ({error}); continuing with the existing credential"
            );
        }
        Ok(Some((active_key, secret.as_str().to_owned())))
    }

    pub fn s3_secret(&self, access_key: &str) -> Result<String> {
        if Self::s3_token_slot_key().is_some() {
            if let Some((active_id, active_secret)) = self.active_s3_credential()? {
                if active_id == access_key {
                    return Ok(active_secret);
                }
            }
            return Err(anyhow!(
                "secret for S3 credential {access_key} is not available under PIPE_CLI_TOKEN"
            ));
        }
        if let Some(active) = self.secrets.get("s3_access_key")? {
            let active = zeroize::Zeroizing::new(active);
            if let Ok(stored) = serde_json::from_str::<StoredS3Credential>(&active) {
                if stored.access_key_id == access_key
                    && self.s3_credential_matches_session(&stored)?
                {
                    return Ok(stored.secret_access_key.clone());
                }
            }
        }
        self.secrets.get(&format!("s3:{access_key}"))?.ok_or_else(|| anyhow!("secret for S3 credential {access_key} is not available; create a new credential"))
    }

    /// Delete any locally cached copy of `access_key_id`. Under `PIPE_CLI_TOKEN`, only clears
    /// the current token's isolated slot and never deletes interactive profile S3 credentials.
    pub fn delete_s3_credential(&self, access_key_id: &str) -> Result<()> {
        if let Some(slot_key) = Self::s3_token_slot_key() {
            if let Ok(mut slot) = self.ephemeral_s3.lock() {
                if slot
                    .as_ref()
                    .is_some_and(|c| c.access_key_id == access_key_id)
                {
                    *slot = None;
                }
            }
            if let Ok(Some(raw)) = self.secrets.get(&slot_key) {
                let raw = zeroize::Zeroizing::new(raw);
                if serde_json::from_str::<StoredS3Credential>(&raw)
                    .ok()
                    .is_some_and(|c| c.access_key_id == access_key_id)
                {
                    self.secrets.delete(&slot_key)?;
                }
            }
            return Ok(());
        }
        let active = self.active_s3_access_key()?;
        self.secrets.delete(&format!("s3:{access_key_id}"))?;
        if active.as_deref() == Some(access_key_id) {
            self.secrets.delete("s3_access_key")?;
        }
        Ok(())
    }
}

pub(crate) fn wallet_secret(secrets: &SecretStore, argument: Option<&str>) -> Result<String> {
    if let Some(value) = argument {
        let value = read_wallet_file(Path::new(value))
            .context("--wallet must name a private wallet file")?;
        let value = value.trim().to_owned();
        signing_key(&value)?;
        secrets.set("wallet_private_key", &value)?;
        return Ok(value);
    }
    if let Some(value) = secrets.get("wallet_private_key")? {
        signing_key(&value)?;
        return Ok(value);
    }
    let signing = SigningKey::generate(&mut OsRng);
    let value = hex::encode(signing.to_bytes());
    secrets.set("wallet_private_key", &value)?;
    eprintln!(
        "Generated wallet {} and stored its private key in the secret store.",
        bs58::encode(signing.verifying_key().to_bytes()).into_string()
    );
    Ok(value)
}

pub(crate) fn signing_key(value: &str) -> Result<SigningKey> {
    let raw = zeroize::Zeroizing::new(
        hex::decode(value.trim()).map_err(|_| anyhow!("wallet private key must be 32-byte hex"))?,
    );
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    if raw.len() != 32 {
        return Err(anyhow!("wallet private key must be 32-byte hex"));
    }
    bytes.copy_from_slice(&raw);
    Ok(SigningKey::from_bytes(&bytes))
}

pub(crate) fn read_wallet_file(path: &Path) -> Result<String> {
    use std::io::Read as _;
    const MAX_WALLET_FILE_BYTES: u64 = 64 * 1024;
    let md = std::fs::symlink_metadata(path)?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err(anyhow!("wallet file must be a regular non-symlink file"));
    }
    if md.len() > MAX_WALLET_FILE_BYTES {
        return Err(anyhow!("wallet file exceeds size limit"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if md.permissions().mode() & 0o077 != 0 {
            eprintln!(
                "warning: wallet file '{}' has overly broad permissions (mode {:04o}); restrict to 0600",
                path.display(),
                md.permissions().mode() & 0o777
            );
        }
    }
    let file = std::fs::File::open(path)?;
    let fmd = file.metadata()?;
    if !fmd.is_file() || fmd.len() > MAX_WALLET_FILE_BYTES {
        return Err(anyhow!(
            "wallet file must be a regular file within size limit"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmd.dev() != md.dev() || fmd.ino() != md.ino() {
            return Err(anyhow!("wallet file changed while opening"));
        }
    }
    let mut raw_bytes = Vec::new();
    file.take(MAX_WALLET_FILE_BYTES + 1)
        .read_to_end(&mut raw_bytes)?;
    if raw_bytes.len() as u64 > MAX_WALLET_FILE_BYTES {
        return Err(anyhow!("wallet file exceeds size limit"));
    }
    let bytes = zeroize::Zeroizing::new(raw_bytes);
    let value: Value = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(_) => {
            Value::String(String::from_utf8(bytes.to_vec()).context("wallet file is not UTF-8")?)
        }
    };
    if let Some(array) = value.as_array() {
        let bytes = zeroize::Zeroizing::new(
            array
                .iter()
                .map(|v| {
                    v.as_u64()
                        .and_then(|v| u8::try_from(v).ok())
                        .ok_or_else(|| anyhow!("invalid wallet byte array"))
                })
                .collect::<Result<Vec<u8>>>()?,
        );
        if bytes.len() != 64 && bytes.len() != 32 {
            return Err(anyhow!("wallet array must contain 32 or 64 bytes"));
        }
        let secret = hex::encode(&bytes[..32]);
        if bytes.len() == 64 && signing_key(&secret)?.verifying_key().as_bytes() != &bytes[32..] {
            return Err(anyhow!("wallet public and private keys disagree"));
        }
        return Ok(secret);
    }
    value
        .get("secret_key_hex")
        .or_else(|| value.get("secret"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| value.as_str().map(str::to_owned))
        .ok_or_else(|| anyhow!("wallet file does not contain secret_key_hex"))
}

fn validate_challenge(message: &str, wallet: &str) -> Result<()> {
    let lines: Vec<_> = message.lines().collect();
    if lines.len() != 8
        || lines[0] != "Pipe Storage authorization"
        || lines[1] != "domain: pipe-cli"
        || lines[2]
            .strip_prefix("mesh: ")
            .is_none_or(|v| Uuid::parse_str(v).is_err())
        || lines[3] != "action: cli_login"
        || lines[4] != format!("owner: {wallet}")
        || !lines[5]
            .strip_prefix("nonce: ")
            .is_some_and(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(anyhow!("invalid pipe-cli authorization challenge"));
    }
    let issued = lines[6]
        .strip_prefix("issued_at: ")
        .and_then(|v| v.parse::<u64>().ok())
        .ok_or_else(|| anyhow!("invalid challenge timestamp"))?;
    let expires = lines[7]
        .strip_prefix("expires_at: ")
        .and_then(|v| v.parse::<u64>().ok())
        .ok_or_else(|| anyhow!("invalid challenge expiry"))?;
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    if issued > now + 60 || expires <= now || expires <= issued || expires - issued > 300 {
        return Err(anyhow!("challenge is expired or has invalid lifetime"));
    }
    Ok(())
}

#[cfg(test)]
#[path = "auth_tests.rs"]
mod contract_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wallet_signature_is_lowercase_hex() {
        let signing = SigningKey::generate(&mut OsRng);
        let signature = hex::encode(signing.sign(b"pipe-cli").to_bytes());
        assert_eq!(signature.len(), 128);
        assert!(signature.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn concurrent_401_requests_serialize_single_refresh() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};

        let server = MockServer::start().await;
        let dir = tempfile::tempdir().unwrap();
        let client = ControlClient::for_test(Profile::new(server.uri()), dir.path()).unwrap();
        let wallet = "a".repeat(64);
        let sid = Uuid::new_v4();
        let old_access = "a".repeat(64);
        let new_access = "b".repeat(64);
        let old_refresh = "r".repeat(128);
        let new_refresh = "s".repeat(128);
        client
            .store_session(&Session {
                access_token: old_access.clone(),
                refresh_token: old_refresh.clone(),
                token_type: "Bearer".into(),
                expires_in: 900,
                refresh_expires_in: 2_592_000,
                obtained_at_unix: None,
                owner_wallet: wallet.clone(),
                session_id: sid,
                account_id: None,
                scope: None,
            })
            .unwrap();

        let refresh_hits = std::sync::Arc::new(AtomicUsize::new(0));
        let refresh_hits_c = refresh_hits.clone();
        let expected_old_refresh = old_refresh.clone();
        let resp_access = new_access.clone();
        let resp_refresh = new_refresh.clone();
        let resp_wallet = wallet.clone();
        Mock::given(method("POST"))
            .and(path("/v1/customer/cli/auth/refresh"))
            .respond_with(move |req: &Request| {
                refresh_hits_c.fetch_add(1, Ordering::SeqCst);
                let body: Value = req.body_json().unwrap();
                assert_eq!(
                    body["refresh_token"].as_str(),
                    Some(expected_old_refresh.as_str())
                );
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(40))
                    .set_body_json(json!({
                        "access_token": resp_access,
                        "refresh_token": resp_refresh,
                        "token_type": "Bearer",
                        "expires_in": 900,
                        "refresh_expires_in": 2_592_000,
                        "owner_wallet": resp_wallet,
                        "session_id": sid,
                    }))
            })
            .mount(&server)
            .await;

        let expected_new_auth = format!("Bearer {new_access}");
        Mock::given(method("GET"))
            .and(path("/v1/customer/ping"))
            .respond_with(move |req: &Request| {
                let auth = req
                    .headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok());
                if auth == Some(expected_new_auth.as_str()) {
                    ResponseTemplate::new(200).set_body_json(json!({"ok": true}))
                } else {
                    ResponseTemplate::new(401).set_body_json(json!({
                        "error": {"code": "unauthorized", "message": "expired"}
                    }))
                }
            })
            .mount(&server)
            .await;

        let futs: Vec<_> = (0..8)
            .map(|_| {
                let c = client.clone();
                async move { c.get("/v1/customer/ping").await }
            })
            .collect();
        let results = futures_util::future::join_all(futs).await;
        for res in results {
            assert_eq!(res.unwrap()["ok"], true);
        }
        assert_eq!(
            refresh_hits.load(Ordering::SeqCst),
            1,
            "8 concurrent 401s must trigger exactly 1 /refresh call"
        );
    }
}
