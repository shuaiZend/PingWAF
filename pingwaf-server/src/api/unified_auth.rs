//! Unified authentication portal.
//!
//! PingWAF can host one central login portal behind a normal site (for example
//! `sso.pingwaf.local` -> `http://127.0.0.1:9081`). Applications keep using the
//! existing per-site `oidc` plugin, but point it at this portal as their OIDC
//! provider. The portal federates to one configured external OIDC provider and
//! also accepts deployment visitor accounts/passwords, so the external IdP only
//! needs a single callback URL (`<portal>/login/oidc/callback`).

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::Duration as StdDuration;

use axum::extract::{Form, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{Duration, Utc};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection,
    EntityTrait, QueryFilter, QueryOrder, Set, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::error::ApiError;
use crate::api::rate_limit;
use crate::api::state::AppState;
use crate::auth::oidc::{self, OidcClientConfig};
use crate::auth::password::verify_password_offloaded;
use crate::auth::AdminUser;
use crate::models::{
    instance_setting, oidc_provider, site, site_oidc, site_ssl, site_visitor,
    visitor_auth_state, visitor_site_grant,
};

/// Key under which the unified-auth settings JSON is stored.
pub const SETTINGS_KEY: &str = "unified_auth";
/// Default internal address the portal listens on. The public auth domain is
/// normally a regular WAF site reverse-proxying this address.
pub const DEFAULT_PORTAL_ADDR: &str = "127.0.0.1:9081";
/// The built-in provider row that application sites reference.
pub fn builtin_provider_id() -> &'static Uuid {
    &BUILTIN_PROVIDER_ID
}

pub const BUILTIN_PROVIDER_NAME: &str = "PingWAF Unified Auth";
pub const PORTAL_CLIENT_ID: &str = "managed-per-site";
pub const SESSION_COOKIE: &str = "pingwaf_sso_session";
const EXTERNAL_STATE_COOKIE: &str = "pingwaf_sso_oidc_state";
const CSRF_COOKIE: &str = "pingwaf_sso_csrf";
const SECURE_COOKIE_PREFIX: &str = "__Host-";
const CSRF_MAX_AGE_SECONDS: i64 = 12 * 3600;
const SESSION_TTL_SECONDS: i64 = 12 * 3600;
const OIDC_STATE_TTL_SECONDS: i64 = 600;
const OIDC_CODE_TTL_SECONDS: i64 = 120;
const STATE_KIND_SESSION: &str = "unified_session";
const STATE_KIND_OIDC_STATE: &str = "unified_oidc_state";
const STATE_KIND_AUTH_CODE: &str = "unified_auth_code";

static BUILTIN_PROVIDER_ID: LazyLock<Uuid> = LazyLock::new(|| {
    Uuid::from_u128(0x9e77_0000_0000_4000_8000_0000_0000_00a1)
});

fn parse_requested_scopes(raw: &str) -> Result<HashSet<String>, ApiError> {
    let mut scopes = HashSet::new();
    for token in raw.split_whitespace() {
        let allowed = matches!(
            token,
            "openid" | "profile" | "email" | "phone" | "address"
        );
        if !allowed {
            return Err(ApiError::BadRequest(format!(
                "unsupported scope '{token}'"
            )));
        }
        scopes.insert(token.to_string());
    }
    if !scopes.contains("openid") {
        return Err(ApiError::BadRequest(
            "openid scope is required".to_string(),
        ));
    }
    Ok(scopes)
}

fn site_extra_claims(oidc: &site_oidc::Model) -> HashSet<String> {
    let mut extra = HashSet::new();
    for value in [&oidc.claims_to_headers, &oidc.access_rules] {
        if let Some(items) = value.as_array() {
            for item in items {
                if let Some(claim) = item.get("claim").and_then(Value::as_str) {
                    if !claim.trim().is_empty() {
                        extra.insert(claim.trim().to_string());
                    }
                }
            }
        }
    }
    extra
}

fn filter_claims(
    claims: &Map<String, Value>,
    scopes: &HashSet<String>,
    extra: &HashSet<String>,
) -> Map<String, Value> {
    let mut allowed: HashSet<&str> = ["sub"].into_iter().collect();
    if scopes.contains("profile") {
        allowed.extend([
            "name",
            "preferred_username",
            "given_name",
            "family_name",
            "middle_name",
            "nickname",
            "profile",
            "picture",
            "website",
            "gender",
            "birthdate",
            "zoneinfo",
            "locale",
            "updated_at",
        ]);
    }
    if scopes.contains("email") {
        allowed.extend(["email", "email_verified"]);
    }
    if scopes.contains("phone") {
        allowed.extend(["phone_number", "phone_number_verified"]);
    }
    if scopes.contains("address") {
        allowed.insert("address");
    }
    let mut filtered = Map::new();
    for (name, value) in claims {
        if allowed.contains(name.as_str()) || extra.contains(name.as_str()) {
            filtered.insert(name.clone(), value.clone());
        }
    }
    filtered
}

fn cookie_prefix(settings: &PortalSettings) -> &'static str {
    if settings.secure_cookie() {
        SECURE_COOKIE_PREFIX
    } else {
        ""
    }
}

fn session_cookie_name(settings: &PortalSettings) -> String {
    format!("{}{}", cookie_prefix(settings), SESSION_COOKIE)
}

fn csrf_cookie_name(settings: &PortalSettings) -> String {
    format!("{}{}", cookie_prefix(settings), CSRF_COOKIE)
}

fn external_state_cookie_name(
    state: &str,
    settings: &PortalSettings,
) -> String {
    let tag: String = state
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    format!(
        "{}{}_{}",
        cookie_prefix(settings),
        EXTERNAL_STATE_COOKIE,
        tag
    )
}

/// Persisted portal configuration. Secrets and key material never leave the
/// control plane through the API.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PortalSettings {
    enabled: bool,
    public_url: String,
    auth_mode: String,
    provider_id: Option<Uuid>,
    client_id: String,
    client_secret: String,
    private_key_der_b64: String,
    jwk_x: String,
    jwk_y: String,
    kid: String,
}

impl PortalSettings {
    fn allows_local(&self) -> bool {
        matches!(self.auth_mode.as_str(), "local" | "both")
    }

    fn allows_oidc(&self) -> bool {
        matches!(self.auth_mode.as_str(), "oidc" | "both")
    }

    fn issuer(&self) -> String {
        self.public_url.trim_end_matches('/').to_string()
    }

    fn secure_cookie(&self) -> bool {
        self.public_url.starts_with("https://")
    }
}

#[derive(Debug, Serialize)]
pub struct UnifiedAuthView {
    pub enabled: bool,
    pub domain: String,
    pub public_url: String,
    pub auth_mode: String,
    pub provider_id: Option<Uuid>,
    pub builtin_provider_id: Uuid,
    /// Sites whose OIDC configuration currently references the built-in
    /// provider, so the console can default visitor grants without guessing.
    pub unified_site_ids: Vec<Uuid>,
    pub callback_url: String,
    pub local_login_enabled: bool,
    pub oidc_login_enabled: bool,
    pub internal_upstream: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateUnifiedAuthRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub auth_mode: Option<String>,
    /// `null` clears the selection; omitting the field keeps the stored one.
    #[serde(
        default,
        deserialize_with = "crate::api::site_oidc::double_option"
    )]
    pub provider_id: Option<Option<Uuid>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PortalSession {
    kind: String,
    visitor_id: Option<Uuid>,
    token_version: Option<i64>,
    #[serde(default)]
    provider_id: Option<Uuid>,
    #[serde(default)]
    provider_issuer: Option<String>,
    sub: String,
    email: String,
    name: String,
    claims: Map<String, Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ExternalOidcState {
    provider_id: Uuid,
    nonce: String,
    verifier: String,
    next: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuthCodePayload {
    client_id: String,
    redirect_uri: String,
    nonce: String,
    code_challenge: String,
    #[serde(default)]
    token_version: Option<i64>,
    claims: Map<String, Value>,
}

/// Routes contributed to `/api/v1` for the console.
pub fn routes() -> Router<AppState> {
    Router::new().route("/unified-auth", get(get_settings).put(update_settings))
}

pub fn portal_upstream() -> String {
    std::env::var("PINGWAF_UNIFIED_AUTH_ADDR")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_PORTAL_ADDR.to_string())
}

fn parse_portal_socket(raw: &str) -> Result<SocketAddr, String> {
    let socket: SocketAddr = raw.parse().map_err(|err| {
        format!("invalid unified auth portal address '{raw}': {err}")
    })?;
    if !socket.ip().is_loopback() {
        return Err(format!(
            "unified auth portal address must be loopback, got {socket}"
        ));
    }
    Ok(socket)
}

struct RunningPortal {
    addr: SocketAddr,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

/// Owns the loopback portal listener. It is started only while unified auth is
/// enabled and stopped when an administrator disables it, so deployments that
/// do not use the portal never reserve its port.
#[derive(Clone, Default)]
pub struct PortalRuntime {
    inner: Arc<tokio::sync::Mutex<Option<RunningPortal>>>,
}

impl PortalRuntime {
    /// Starts the listener if it is not already running. Returns `true` when
    /// this call bound a new listener.
    pub async fn ensure_started(
        &self,
        state: &AppState,
    ) -> Result<bool, String> {
        let mut guard = self.inner.lock().await;
        if let Some(running) = guard.as_ref() {
            if !running.task.is_finished() {
                return Ok(false);
            }
            guard.take();
        }
        let addr = parse_portal_socket(&portal_upstream())?;
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|err| format!("failed to bind {addr}: {err}"))?;
        let router = portal_router().with_state(state.clone());
        let service = router
            .into_make_service_with_connect_info::<crate::tls::ConnInfo>();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let result = axum::serve(listener, service)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
            if let Err(err) = result {
                tracing::error!(error = %err, "unified auth portal error");
            }
        });
        tracing::info!(%addr, "unified auth portal listening (loopback)");
        *guard = Some(RunningPortal {
            addr,
            shutdown: Some(shutdown_tx),
            task,
        });
        Ok(true)
    }

    /// Stops the listener and releases its port, if it is running.
    pub async fn stop(&self) {
        let mut guard = self.inner.lock().await;
        let Some(mut running) = guard.take() else {
            return;
        };
        if let Some(shutdown) = running.shutdown.take() {
            let _ = shutdown.send(());
        }
        if tokio::time::timeout(StdDuration::from_secs(5), &mut running.task)
            .await
            .is_err()
        {
            running.task.abort();
        }
        tracing::info!(addr = %running.addr, "unified auth portal stopped");
    }

    /// Reconciles the listener with the committed `unified_auth` settings
    /// row after a configuration restore. Starts the listener when enabled,
    /// stops it when disabled, and stops it on a settings read failure
    /// (fail-closed). Returns whether the listener is running afterwards.
    pub async fn reconcile(&self, state: &AppState) -> Result<bool, String> {
        match enabled_in_db(&state.db).await {
            Ok(true) => {
                self.ensure_started(state).await?;
                Ok(true)
            },
            Ok(false) => {
                self.stop().await;
                Ok(false)
            },
            Err(err) => {
                self.stop().await;
                Err(format!("could not read unified auth settings: {err}"))
            },
        }
    }
}

/// Router served on the internal loopback portal listener.
pub fn portal_router() -> Router<AppState> {
    Router::new()
        .route("/", get(root_page))
        .route("/login", get(login_page).post(login_post))
        .route("/logout", post(logout))
        .route("/login/oidc/start", get(external_oidc_start))
        .route("/login/oidc/callback", get(external_oidc_callback))
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/oauth2/authorize", get(authorize))
        .route("/oauth2/token", post(token))
        .route("/oauth2/jwks", get(jwks))
        .fallback(portal_not_found)
        .layer(axum::middleware::from_fn(rate_limit::portal_rate_limit))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
}

async fn get_settings(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> Result<Json<UnifiedAuthView>, ApiError> {
    let settings = load_settings_or_default(&state).await?;
    let unified_site_ids = active_unified_sites(&state).await?;
    Ok(Json(view_of(&settings, unified_site_ids)))
}

async fn update_settings(
    State(state): State<AppState>,
    admin: AdminUser,
    Json(payload): Json<UpdateUnifiedAuthRequest>,
) -> Result<Json<UnifiedAuthView>, ApiError> {
    let mut settings = load_settings_or_default(&state).await?;
    let previous_settings = settings.clone();
    let was_enabled = settings.enabled;

    if let Some(domain) = payload.domain {
        let normalized = normalize_public_url(&domain)?;
        if normalized != settings.public_url {
            settings.public_url = normalized;
        }
    }
    if let Some(enabled) = payload.enabled {
        settings.enabled = enabled;
    }
    if let Some(auth_mode) = payload.auth_mode {
        let mode = auth_mode.trim().to_ascii_lowercase();
        if !matches!(mode.as_str(), "local" | "oidc" | "both") {
            return Err(ApiError::BadRequest(
                "auth_mode must be local, oidc or both".to_string(),
            ));
        }
        settings.auth_mode = mode;
    }
    if let Some(provider_id) = payload.provider_id {
        settings.provider_id = provider_id;
    }

    if settings.enabled {
        if settings.public_url.is_empty() {
            return Err(ApiError::BadRequest(
                "domain is required when unified auth is enabled".to_string(),
            ));
        }
        if settings.auth_mode.is_empty() {
            settings.auth_mode = "both".to_string();
        }
        if settings.allows_oidc() {
            let provider_id = settings.provider_id.ok_or_else(|| {
                ApiError::BadRequest(
                    "provider_id is required when OIDC login is enabled"
                        .to_string(),
                )
            })?;
            if provider_id == *BUILTIN_PROVIDER_ID {
                return Err(ApiError::BadRequest(
                    "the unified auth provider cannot be used as the external IdP"
                        .to_string(),
                ));
            }
            let provider = oidc_provider::Entity::find_by_id(provider_id)
                .one(&state.db)
                .await?
                .ok_or_else(|| {
                    ApiError::BadRequest(
                        "the selected OIDC provider does not exist".to_string(),
                    )
                })?;
            if !provider.enabled {
                return Err(ApiError::BadRequest(
                    "the selected OIDC provider is disabled".to_string(),
                ));
            }
            validate_external_idp_issuer(&provider.issuer)?;
        }
    }

    ensure_portal_material(&mut settings)?;
    if was_enabled && !settings.enabled {
        let sites = active_unified_sites(&state).await?;
        if !sites.is_empty() {
            return Err(ApiError::Conflict(format!(
                "{} site(s) still use the unified auth provider; switch or disable their OIDC gate first",
                sites.len()
            )));
        }
    }
    ensure_builtin_provider_name_available(&state).await?;
    // Bind the listener before touching the database so a port conflict leaves
    // the stored configuration untouched. The settings row and the generated
    // built-in provider are written in one transaction, so a partial save (or
    // keeping sessions from a disabled login mode) is impossible.
    let mut started_portal = false;
    if settings.enabled {
        started_portal =
            state.unified_auth.ensure_started(&state).await.map_err(
                |message| {
                    ApiError::Internal(format!(
                        "could not start unified auth portal: {message}"
                    ))
                },
            )?;
    }
    let txn = match state.db.begin().await {
        Ok(txn) => txn,
        Err(err) => {
            if started_portal {
                state.unified_auth.stop().await;
            }
            return Err(err.into());
        },
    };
    let tx_result = async {
        save_settings(&txn, &settings).await?;
        upsert_builtin_provider(&txn, &settings).await?;
        revoke_disallowed_sessions(&txn, &previous_settings, &settings).await?;
        Ok::<(), ApiError>(())
    }
    .await;
    match tx_result {
        Ok(()) => {
            if let Err(err) = txn.commit().await {
                if started_portal {
                    state.unified_auth.stop().await;
                }
                return Err(err.into());
            }
        },
        Err(err) => {
            let _ = txn.rollback().await;
            if started_portal {
                state.unified_auth.stop().await;
            }
            return Err(err);
        },
    }
    if !settings.enabled {
        state.unified_auth.stop().await;
    }

    let unified_site_ids = active_unified_sites(&state).await?;
    for site_id in referencing_sites(&state, *BUILTIN_PROVIDER_ID).await? {
        crate::grpc::notify_config_changed(&state, site_id, Some(&admin.email))
            .await;
    }

    Ok(Json(view_of(&settings, unified_site_ids)))
}

fn view_of(
    settings: &PortalSettings,
    unified_site_ids: Vec<Uuid>,
) -> UnifiedAuthView {
    let issuer = settings.issuer();
    let auth_mode = if settings.auth_mode.is_empty() {
        "both".to_string()
    } else {
        settings.auth_mode.clone()
    };
    let local_login_enabled = matches!(auth_mode.as_str(), "local" | "both");
    let oidc_login_enabled = matches!(auth_mode.as_str(), "oidc" | "both");
    UnifiedAuthView {
        enabled: settings.enabled,
        domain: settings.public_url.clone(),
        public_url: settings.public_url.clone(),
        auth_mode,
        provider_id: settings.provider_id,
        builtin_provider_id: *BUILTIN_PROVIDER_ID,
        unified_site_ids,
        callback_url: if issuer.is_empty() {
            String::new()
        } else {
            format!("{issuer}/login/oidc/callback")
        },
        local_login_enabled,
        oidc_login_enabled,
        internal_upstream: format!("http://{}", portal_upstream()),
    }
}

/// Validates an external IdP issuer used by the portal: absolute http(s), no
/// credentials, no query/fragment, and HTTPS unless the host is loopback.
pub(crate) fn validate_external_idp_issuer(raw: &str) -> Result<(), ApiError> {
    let issuer = raw.trim();
    let url = url::Url::parse(issuer).map_err(|_| {
        ApiError::BadRequest(
            "the selected OIDC provider issuer is invalid".to_string(),
        )
    })?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(ApiError::BadRequest(
            "the selected OIDC provider issuer must use http or https"
                .to_string(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ApiError::BadRequest(
            "the selected OIDC provider issuer must not include credentials"
                .to_string(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(ApiError::BadRequest(
            "the selected OIDC provider issuer must not include a query or fragment"
                .to_string(),
        ));
    }
    if url.scheme() == "http" && !url.host_str().is_some_and(is_loopback_host) {
        return Err(ApiError::BadRequest(
            "the selected OIDC provider issuer must use HTTPS (HTTP is only allowed for localhost)"
                .to_string(),
        ));
    }
    Ok(())
}

fn normalize_public_url(raw: &str) -> Result<String, ApiError> {
    let value = raw.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    if value.len() > 255 {
        return Err(ApiError::BadRequest(
            "domain must be at most 255 characters".to_string(),
        ));
    }
    let candidate =
        if value.starts_with("http://") || value.starts_with("https://") {
            value.to_string()
        } else {
            format!("https://{value}")
        };
    let mut url = url::Url::parse(&candidate).map_err(|_| {
        ApiError::BadRequest(
            "domain must be a domain or absolute http(s) URL".to_string(),
        )
    })?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(ApiError::BadRequest(
            "domain must use http or https".to_string(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ApiError::BadRequest(
            "domain must not include credentials".to_string(),
        ));
    }
    let Some(host) = url.host_str() else {
        return Err(ApiError::BadRequest(
            "domain must include a host".to_string(),
        ));
    };
    if url.scheme() == "http" && !is_loopback_host(host) {
        return Err(ApiError::BadRequest(
            "unified auth portal must use HTTPS (HTTP is only allowed for localhost)"
                .to_string(),
        ));
    }
    if url.path() != "/" && !url.path().is_empty() {
        return Err(ApiError::BadRequest(
            "domain must not include a path".to_string(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(ApiError::BadRequest(
            "domain must not include query or fragment".to_string(),
        ));
    }
    url.set_path("");
    Ok(url.to_string().trim_end_matches('/').to_string())
}

fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

fn host_matches_site_domain(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(base) = pattern.strip_prefix("*.") {
        if base.is_empty() {
            return false;
        }
        let suffix = format!(".{base}");
        return host.len() > suffix.len() && host.ends_with(&suffix);
    }
    host == pattern
}

fn site_matches_host(row: &site::Model, host: &str) -> bool {
    host_matches_site_domain(&row.domain, host)
        || row
            .alternate_domains
            .iter()
            .any(|pattern| host_matches_site_domain(pattern, host))
}

fn redirect_uri_transport_ok(url: &url::Url) -> bool {
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => url.host_str().is_some_and(is_loopback_host),
        _ => false,
    }
}

fn validate_portal_idp_endpoints(
    discovery: &oidc::Discovery,
) -> Result<(), String> {
    for (name, raw) in [
        ("authorization_endpoint", &discovery.authorization_endpoint),
        ("token_endpoint", &discovery.token_endpoint),
        ("jwks_uri", &discovery.jwks_uri),
    ] {
        let parsed = url::Url::parse(raw)
            .map_err(|_| format!("OIDC {name} is not a valid URL"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(format!("OIDC {name} must not include credentials"));
        }
        if !redirect_uri_transport_ok(&parsed) {
            return Err(format!(
                "OIDC {name} must use HTTPS (HTTP is only allowed for loopback)"
            ));
        }
    }
    Ok(())
}

fn is_loopback_http_url(raw: &str) -> bool {
    url::Url::parse(raw)
        .ok()
        .filter(|url| url.scheme() == "http")
        .and_then(|url| url.host_str().map(str::to_string))
        .is_some_and(|host| is_loopback_host(&host))
}

fn random_token(bytes: usize) -> Result<String, ApiError> {
    let mut buf = vec![0u8; bytes];
    let rng = SystemRandom::new();
    ring::rand::SecureRandom::fill(&rng, &mut buf).map_err(|err| {
        tracing::error!(error = %err, "secure random generation failed");
        ApiError::Internal("secure random generation failed".to_string())
    })?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

fn random_token_or_error(bytes: usize) -> Result<String, Response> {
    random_token(bytes).map_err(|_| {
        text_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
    })
}

/// Stable per-application OIDC client id. Applications never share one
/// client credential; the secret is derived from the portal master secret.
pub(crate) fn site_client_id(site_id: Uuid) -> String {
    format!("site-{site_id}")
}

pub(crate) fn site_client_secret(master_secret: &str, site_id: Uuid) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, master_secret.as_bytes());
    let tag = hmac::sign(&key, site_id.as_bytes());
    URL_SAFE_NO_PAD.encode(tag.as_ref())
}

/// An unreachable issuer used only to keep a built-in-provider site gated
/// when the portal is disabled or its settings cannot be read. Failing closed
/// is deliberate: disabling the portal must never turn protected sites public.
const FAIL_CLOSED_PORTAL_ISSUER: &str = "http://127.0.0.1:1";

/// Replaces the built-in provider row values with per-site credentials when
/// generating a site's rule bundle. The master secret never leaves the control
/// plane through the provider row.
pub(crate) async fn configure_builtin_provider(
    db: &DatabaseConnection,
    site_id: Uuid,
    provider: &mut oidc_provider::Model,
) {
    if provider.id != *BUILTIN_PROVIDER_ID {
        return;
    }
    provider.client_id = site_client_id(site_id);
    provider.scopes = json!(["openid", "profile", "email"]);
    let settings = match load_settings_by_db(db).await {
        Ok(settings) => settings,
        Err(err) => {
            // Keep the gate closed instead of falling back to public access.
            tracing::error!(
                site_id = %site_id,
                error = %err,
                "unified auth settings are unreadable; keeping site OIDC fail-closed"
            );
            provider.enabled = true;
            provider.client_secret.clear();
            if provider.issuer.trim().is_empty() {
                provider.issuer = FAIL_CLOSED_PORTAL_ISSUER.to_string();
            }
            return;
        },
    };
    if !settings.enabled || settings.public_url.trim().is_empty() {
        tracing::warn!(
            site_id = %site_id,
            "unified auth is disabled; keeping site OIDC fail-closed"
        );
        provider.enabled = true;
        let issuer = settings.issuer();
        if !issuer.is_empty() {
            provider.issuer = issuer;
        } else if provider.issuer.trim().is_empty() {
            provider.issuer = FAIL_CLOSED_PORTAL_ISSUER.to_string();
        }
        if settings.client_secret.is_empty() {
            provider.client_secret.clear();
        } else {
            provider.client_secret =
                site_client_secret(&settings.client_secret, site_id);
        }
        return;
    }
    provider.enabled = true;
    provider.issuer = settings.issuer();
    provider.client_secret =
        site_client_secret(&settings.client_secret, site_id);
}

fn ensure_portal_material(
    settings: &mut PortalSettings,
) -> Result<(), ApiError> {
    if settings.client_id.is_empty() {
        settings.client_id = PORTAL_CLIENT_ID.to_string();
    }
    if settings.client_secret.is_empty() {
        settings.client_secret = random_token(32)?;
    }
    if settings.private_key_der_b64.is_empty()
        || settings.jwk_x.is_empty()
        || settings.jwk_y.is_empty()
        || settings.kid.is_empty()
    {
        let rng = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                .map_err(ApiError::internal_generic)?;
        let key_pair = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            pkcs8.as_ref(),
            &rng,
        )
        .map_err(ApiError::internal_generic)?;
        let public = key_pair.public_key().as_ref();
        if public.len() != 65 || public[0] != 4 {
            return Err(ApiError::Internal(
                "unexpected EC public key format".to_string(),
            ));
        }
        settings.private_key_der_b64 = URL_SAFE_NO_PAD.encode(pkcs8.as_ref());
        settings.jwk_x = URL_SAFE_NO_PAD.encode(&public[1..33]);
        settings.jwk_y = URL_SAFE_NO_PAD.encode(&public[33..65]);
        settings.kid = random_token(12)?;
    }
    Ok(())
}

async fn ensure_builtin_provider_name_available(
    state: &AppState,
) -> Result<(), ApiError> {
    let rows = oidc_provider::Entity::find().all(&state.db).await?;
    for row in rows {
        if row.id != *BUILTIN_PROVIDER_ID
            && row.name.eq_ignore_ascii_case(BUILTIN_PROVIDER_NAME)
        {
            return Err(ApiError::BadRequest(format!(
                "a provider named '{BUILTIN_PROVIDER_NAME}' already exists; rename it before enabling unified auth"
            )));
        }
    }
    Ok(())
}

/// Reserves the built-in provider's display name for the generated row.
pub(crate) fn is_reserved_builtin_provider_name(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case(BUILTIN_PROVIDER_NAME)
}

async fn load_settings_by_db(
    db: &DatabaseConnection,
) -> Result<PortalSettings, ApiError> {
    let row = instance_setting::Entity::find_by_id(SETTINGS_KEY)
        .one(db)
        .await?;
    let Some(row) = row else {
        return Ok(PortalSettings::default());
    };
    serde_json::from_str(&row.value).map_err(ApiError::internal_generic)
}

pub(crate) async fn enabled_in_db(
    db: &DatabaseConnection,
) -> Result<bool, ApiError> {
    let settings = load_settings_by_db(db).await?;
    Ok(settings.enabled)
}

/// Whether an external provider is referenced by the portal configuration at
/// all, so it cannot be deleted out from under the portal.
pub(crate) async fn provider_is_referenced(
    db: &DatabaseConnection,
    provider_id: Uuid,
) -> Result<bool, ApiError> {
    let settings = load_settings_by_db(db).await?;
    Ok(settings.provider_id == Some(provider_id))
}

/// Whether an external provider is actively used for portal OIDC login, so it
/// cannot be disabled while sessions depend on it.
pub(crate) async fn provider_is_active_external_idp(
    db: &DatabaseConnection,
    provider_id: Uuid,
) -> Result<bool, ApiError> {
    let settings = load_settings_by_db(db).await?;
    let active = settings.enabled
        && settings.allows_oidc()
        && settings.provider_id == Some(provider_id);
    Ok(active)
}

async fn load_settings_or_default(
    state: &AppState,
) -> Result<PortalSettings, ApiError> {
    load_settings_by_db(&state.db).await
}

async fn load_enabled_settings(
    state: &AppState,
) -> Result<PortalSettings, ApiError> {
    let settings = load_settings_or_default(state).await?;
    if !settings.enabled || settings.public_url.is_empty() {
        return Err(ApiError::ServiceUnavailable(
            "unified auth is not enabled".to_string(),
        ));
    }
    Ok(settings)
}

async fn save_settings<C: ConnectionTrait>(
    db: &C,
    settings: &PortalSettings,
) -> Result<(), ApiError> {
    let value =
        serde_json::to_string(settings).map_err(ApiError::internal_generic)?;
    let now = Utc::now();
    let existing = instance_setting::Entity::find_by_id(SETTINGS_KEY)
        .one(db)
        .await?;
    if let Some(row) = existing {
        let mut active: instance_setting::ActiveModel = row.into();
        active.value = Set(value);
        active.updated_at = Set(now);
        active.update(db).await?;
    } else {
        instance_setting::ActiveModel {
            key: Set(SETTINGS_KEY.to_string()),
            value: Set(value),
            updated_at: Set(now),
        }
        .insert(db)
        .await?;
    }
    Ok(())
}

async fn upsert_builtin_provider<C: ConnectionTrait>(
    db: &C,
    settings: &PortalSettings,
) -> Result<(), ApiError> {
    let now = Utc::now();
    let issuer = settings.issuer();
    let scopes = serde_json::json!(["openid", "profile", "email"]);
    let existing = oidc_provider::Entity::find_by_id(*BUILTIN_PROVIDER_ID)
        .one(db)
        .await?;
    if let Some(row) = existing {
        let mut active: oidc_provider::ActiveModel = row.into();
        active.name = Set(BUILTIN_PROVIDER_NAME.to_string());
        active.enabled = Set(settings.enabled && !issuer.is_empty());
        active.issuer = Set(issuer);
        active.client_id = Set(PORTAL_CLIENT_ID.to_string());
        active.client_secret = Set(String::new());
        active.scopes = Set(scopes);
        active.updated_at = Set(now);
        active.update(db).await?;
    } else {
        oidc_provider::ActiveModel {
            id: Set(*BUILTIN_PROVIDER_ID),
            name: Set(BUILTIN_PROVIDER_NAME.to_string()),
            enabled: Set(settings.enabled && !issuer.is_empty()),
            issuer: Set(issuer),
            client_id: Set(PORTAL_CLIENT_ID.to_string()),
            client_secret: Set(String::new()),
            scopes: Set(scopes),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(db)
        .await?;
    }
    Ok(())
}

/// Deletes portal sessions whose login method is no longer allowed and
/// cancels pending external OIDC logins when OIDC is disabled. Runs in the
/// same transaction as the settings write.
async fn revoke_disallowed_sessions<C: ConnectionTrait>(
    db: &C,
    previous: &PortalSettings,
    settings: &PortalSettings,
) -> Result<(), ApiError> {
    let allow_local = settings.enabled && settings.allows_local();
    let allow_oidc = settings.enabled && settings.allows_oidc();
    let provider_changed = previous.provider_id != settings.provider_id;
    let issuer_changed = previous.issuer() != settings.issuer();
    let rows = visitor_auth_state::Entity::find()
        .filter(visitor_auth_state::Column::Kind.eq(STATE_KIND_SESSION))
        .all(db)
        .await?;
    let mut revoke_ids = Vec::new();
    for row in rows {
        let kind = row
            .payload
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let allowed = match kind {
            "local" => allow_local && !issuer_changed,
            "oidc" => allow_oidc && !issuer_changed && !provider_changed,
            _ => false,
        };
        if !allowed {
            revoke_ids.push(row.id);
        }
    }
    if !revoke_ids.is_empty() {
        visitor_auth_state::Entity::delete_many()
            .filter(visitor_auth_state::Column::Id.is_in(revoke_ids))
            .exec(db)
            .await?;
    }
    if !allow_oidc || issuer_changed || provider_changed {
        visitor_auth_state::Entity::delete_many()
            .filter(visitor_auth_state::Column::Kind.eq(STATE_KIND_OIDC_STATE))
            .exec(db)
            .await?;
    }
    Ok(())
}

/// Deletes sessions and pending logins bound to a provider whose issuer is
/// changing, so an old subject can never silently map to a new issuer.
pub(crate) async fn revoke_provider_sessions(
    db: &DatabaseConnection,
    provider_id: Uuid,
) -> Result<(), ApiError> {
    let target = provider_id.to_string();
    for state_kind in [STATE_KIND_SESSION, STATE_KIND_OIDC_STATE] {
        let rows = visitor_auth_state::Entity::find()
            .filter(visitor_auth_state::Column::Kind.eq(state_kind))
            .all(db)
            .await?;
        let mut revoke_ids = Vec::new();
        for row in rows {
            let matches = row
                .payload
                .get("provider_id")
                .and_then(Value::as_str)
                .is_some_and(|value| value == target);
            if matches {
                revoke_ids.push(row.id);
            }
        }
        if !revoke_ids.is_empty() {
            visitor_auth_state::Entity::delete_many()
                .filter(visitor_auth_state::Column::Id.is_in(revoke_ids))
                .exec(db)
                .await?;
        }
    }
    Ok(())
}

async fn referencing_sites(
    state: &AppState,
    provider_id: Uuid,
) -> Result<Vec<Uuid>, ApiError> {
    let rows = site_oidc::Entity::find()
        .filter(site_oidc::Column::ProviderId.eq(provider_id))
        .all(&state.db)
        .await?;
    Ok(rows.into_iter().map(|row| row.site_id).collect())
}

fn uses_unified_auth(
    enabled: bool,
    provider_id: Option<Uuid>,
    auth_mode: &str,
) -> bool {
    enabled
        && provider_id == Some(*BUILTIN_PROVIDER_ID)
        && site_oidc::AuthMode::parse(auth_mode)
            .is_some_and(|mode| mode.allows_oidc())
}

/// Sites that currently enforce the unified-auth portal: enabled OIDC gates
/// whose mode includes the provider flow. Disabled sites and local-only gates
/// that happen to retain the built-in provider id are not included.
async fn active_unified_sites(state: &AppState) -> Result<Vec<Uuid>, ApiError> {
    let rows = site_oidc::Entity::find()
        .filter(site_oidc::Column::ProviderId.eq(*BUILTIN_PROVIDER_ID))
        .order_by_asc(site_oidc::Column::SiteId)
        .all(&state.db)
        .await?;
    Ok(rows
        .into_iter()
        .filter(|row| {
            uses_unified_auth(row.enabled, row.provider_id, &row.auth_mode)
        })
        .map(|row| row.site_id)
        .collect())
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn html_response(status: StatusCode, body: String) -> Response {
    let mut response = (status, Html(body)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

fn text_response(status: StatusCode, body: &str) -> Response {
    let mut response = (status, body.to_string()).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

fn is_auth_portal_path(value: &str) -> bool {
    let path = value.split(['?', '#']).next().unwrap_or(value);
    path == "/login" || path.starts_with("/login/") || path == "/logout"
}

fn safe_next(raw: Option<&str>) -> String {
    let Some(value) = raw.map(str::trim) else {
        return "/".to_string();
    };
    if value.is_empty()
        || value.len() > 4096
        || !value.starts_with('/')
        || value.starts_with("//")
        || value.contains('\\')
        || value.to_ascii_lowercase().contains("%5c")
        || value.bytes().any(|byte| !(0x21..=0x7e).contains(&byte))
        || is_auth_portal_path(value)
    {
        return "/".to_string();
    }
    let base = url::Url::parse("https://portal.invalid")
        .expect("static portal origin must parse");
    let Ok(parsed) = base.join(value) else {
        return "/".to_string();
    };
    if parsed.origin() != base.origin()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return "/".to_string();
    }
    value.to_string()
}

fn valid_csrf_cookie_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
        })
}

fn csrf_cookie(settings: &PortalSettings, value: &str, max_age: i64) -> String {
    let name = csrf_cookie_name(settings);
    let secure = if settings.secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    )
}

fn same_portal_origin(origin: &str, expected_issuer: &str) -> bool {
    let Ok(origin_url) = url::Url::parse(origin.trim()) else {
        return false;
    };
    let Ok(expected_url) = url::Url::parse(expected_issuer) else {
        return false;
    };
    if !origin_url.username().is_empty()
        || origin_url.password().is_some()
        || origin_url.path() != "/"
        || origin_url.query().is_some()
        || origin_url.fragment().is_some()
    {
        return false;
    }
    origin_url.origin() == expected_url.origin()
}

/// Returns the browser's CSRF double-submit cookie value and the matching
/// hidden form token. An existing well-formed cookie is reused so multiple
/// login tabs keep working.
fn portal_csrf_token(
    headers: &HeaderMap,
    settings: &PortalSettings,
) -> Result<(String, bool), Response> {
    let name = csrf_cookie_name(settings);
    if let Some(value) = cookie_value(headers, &name)
        .filter(|value| valid_csrf_cookie_value(value))
    {
        return Ok((value, false));
    }
    let value = random_token_or_error(32)?;
    Ok((value, true))
}

fn portal_origin_ok(headers: &HeaderMap, settings: &PortalSettings) -> bool {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    same_portal_origin(origin, &settings.issuer())
}

fn portal_csrf_ok(
    headers: &HeaderMap,
    settings: &PortalSettings,
    submitted: &str,
) -> bool {
    let name = csrf_cookie_name(settings);
    let Some(cookie) = cookie_value(headers, &name)
        .filter(|value| valid_csrf_cookie_value(value))
    else {
        return false;
    };
    !submitted.is_empty()
        && constant_time_eq(submitted.as_bytes(), cookie.as_bytes())
}

fn set_csrf_cookie_on(
    response: &mut Response,
    settings: &PortalSettings,
    token: &str,
) {
    let cookie = csrf_cookie(settings, token, CSRF_MAX_AGE_SECONDS);
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

/// Reads exactly one cookie of `name`. Duplicate occurrences (for example a
/// parent-domain cookie shadowing the host-only one) fail closed.
fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for header in headers.get_all(header::COOKIE) {
        let Ok(raw) = header.to_str() else {
            return None;
        };
        for part in raw.split(';') {
            let Some((key, value)) = part.trim().split_once('=') else {
                continue;
            };
            if key.trim() != name {
                continue;
            }
            if found.is_some() {
                return None;
            }
            found = Some(value.trim().to_string());
        }
    }
    found
}

fn session_cookie(
    settings: &PortalSettings,
    value: &str,
    max_age: i64,
) -> String {
    let name = session_cookie_name(settings);
    let secure = if settings.secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    )
}

fn external_state_cookie(
    settings: &PortalSettings,
    name: &str,
    value: &str,
    max_age: i64,
) -> String {
    let secure = if settings.secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    )
}

async fn portal_not_found() -> Response {
    text_response(StatusCode::NOT_FOUND, "Not found")
}

async fn root_page(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let Ok(settings) = load_enabled_settings(&state).await else {
        return text_response(
            StatusCode::NOT_FOUND,
            "Unified auth is not enabled",
        );
    };
    if let Ok(Some(session)) = load_session(&state, &settings, &headers).await {
        let (csrf_token, new_cookie) =
            match portal_csrf_token(&headers, &settings) {
                Ok(value) => value,
                Err(response) => return response,
            };
        let mut response = render_portal_home(&session, &csrf_token);
        if new_cookie {
            set_csrf_cookie_on(&mut response, &settings, &csrf_token);
        }
        return response;
    }
    Redirect::to("/login").into_response()
}

async fn login_page(
    State(state): State<AppState>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let Ok(settings) = load_enabled_settings(&state).await else {
        return text_response(
            StatusCode::NOT_FOUND,
            "Unified auth is not enabled",
        );
    };
    let next = safe_next(query.get("next").map(String::as_str));
    if let Ok(Some(_)) = load_session(&state, &settings, &headers).await {
        return Redirect::to(&next).into_response();
    }
    let (csrf_token, set_csrf_cookie) =
        match portal_csrf_token(&headers, &settings) {
            Ok(value) => value,
            Err(response) => return response,
        };
    let mut response =
        render_login_page(&state, &settings, &next, "", &csrf_token)
            .await
            .into_response();
    if set_csrf_cookie {
        set_csrf_cookie_on(&mut response, &settings, &csrf_token);
    }
    response
}

#[derive(Debug, Deserialize)]
struct PasswordForm {
    #[serde(default)]
    email: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    next: String,
    #[serde(default)]
    csrf_token: String,
}

async fn login_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<PasswordForm>,
) -> Response {
    let Ok(settings) = load_enabled_settings(&state).await else {
        return text_response(
            StatusCode::NOT_FOUND,
            "Unified auth is not enabled",
        );
    };
    if !settings.allows_local() {
        return html_response(
            StatusCode::FORBIDDEN,
            "<p>Password login is disabled.</p>".to_string(),
        );
    }
    if !portal_origin_ok(&headers, &settings) {
        return text_response(StatusCode::FORBIDDEN, "Invalid request origin");
    }
    if !portal_csrf_ok(&headers, &settings, &form.csrf_token) {
        return text_response(StatusCode::FORBIDDEN, "Invalid request");
    }
    let next = safe_next(Some(&form.next));
    let email = form.email.trim().to_ascii_lowercase();
    if email.is_empty() || form.password.is_empty() {
        let page = render_login_page(
            &state,
            &settings,
            &next,
            "Email and password are required.",
            &form.csrf_token,
        )
        .await;
        return html_response(StatusCode::BAD_REQUEST, page);
    }
    let visitor = site_visitor::Entity::find()
        .filter(site_visitor::Column::Email.eq(email.as_str()))
        .one(&state.db)
        .await;
    let visitor = match visitor {
        Ok(visitor) => visitor,
        Err(err) => {
            tracing::error!(error = %err, "unified auth visitor lookup failed");
            return html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "<p>Sign-in failed.</p>".to_string(),
            );
        },
    };
    let Some(visitor) = visitor else {
        // Equalise timing with a real bcrypt comparison for unknown accounts.
        let _ = verify_password_offloaded(
            form.password.clone(),
            (*dummy_password_hash()).clone(),
        )
        .await;
        let page = render_login_page(
            &state,
            &settings,
            &next,
            "Email or password is incorrect.",
            &form.csrf_token,
        )
        .await;
        return html_response(StatusCode::UNAUTHORIZED, page);
    };
    let valid = verify_password_offloaded(
        form.password.clone(),
        visitor.password_hash.clone(),
    )
    .await
    .unwrap_or(false);
    // Disabled accounts go through the same hash check and answer exactly like
    // a wrong password, so the response does not reveal account state.
    if visitor.disabled || !valid {
        let page = render_login_page(
            &state,
            &settings,
            &next,
            "Email or password is incorrect.",
            &form.csrf_token,
        )
        .await;
        return html_response(StatusCode::UNAUTHORIZED, page);
    }
    let subject = format!("local:{}", visitor.id);
    let mut claims = Map::new();
    claims.insert("sub".to_string(), Value::String(subject.clone()));
    claims.insert("email".to_string(), Value::String(visitor.email.clone()));
    claims.insert("name".to_string(), Value::String(visitor.name.clone()));
    let session = PortalSession {
        kind: "local".to_string(),
        visitor_id: Some(visitor.id),
        token_version: Some(visitor.token_version),
        provider_id: None,
        provider_issuer: None,
        sub: subject,
        email: visitor.email.clone(),
        name: visitor.name.clone(),
        claims,
    };
    match create_session_cookie(&state, &settings, &session).await {
        Ok(cookie) => {
            let mut response = Redirect::to(&next).into_response();
            if let Ok(value) = HeaderValue::from_str(&cookie) {
                response.headers_mut().append(header::SET_COOKIE, value);
            }
            response
        },
        Err(err) => {
            tracing::error!(error = %err, "unified auth session creation failed");
            html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "<p>Sign-in failed.</p>".to_string(),
            )
        },
    }
}

static DUMMY_HASH: LazyLock<String> = LazyLock::new(|| {
    crate::auth::password::hash_password("\u{0}not-a-submittable-password")
        .unwrap_or_default()
});

fn dummy_password_hash() -> &'static LazyLock<String> {
    &DUMMY_HASH
}

async fn render_login_page(
    state: &AppState,
    settings: &PortalSettings,
    next: &str,
    error: &str,
    csrf_token: &str,
) -> String {
    let mut provider_name = String::new();
    if settings.allows_oidc() {
        if let Ok(Some(provider)) =
            load_external_provider(state, settings).await
        {
            provider_name = provider.name.clone();
        }
    }
    let alert = if error.is_empty() {
        String::new()
    } else {
        format!(
            "<div class=\"alert\" role=\"alert\">{}</div>",
            html_escape(error)
        )
    };
    let password_form = if settings.allows_local() {
        format!(
            r#"<form method="post" action="/login">
  <input type="hidden" name="next" value="{next}">
  <input type="hidden" name="csrf_token" value="{csrf}">
  <label>Email<input name="email" type="email" autocomplete="username" required></label>
  <label>Password<input name="password" type="password" autocomplete="current-password" required></label>
  <button type="submit">Sign in</button>
</form>"#,
            next = html_escape(next),
            csrf = html_escape(csrf_token)
        )
    } else {
        String::new()
    };
    let oidc_button = if settings.allows_oidc() && !provider_name.is_empty() {
        format!(
            r#"<p class="muted">Or continue with {}</p>
<form method="get" action="/login/oidc/start">
  <input type="hidden" name="next" value="{next}">
  <button type="submit">Continue with {}</button>
</form>"#,
            html_escape(&provider_name),
            html_escape(&provider_name),
            next = html_escape(next)
        )
    } else {
        String::new()
    };
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>PingWAF Sign in</title>
<style>body{{font-family:system-ui,sans-serif;background:#f6f7f9;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}}.card{{background:#fff;padding:2rem;border-radius:12px;box-shadow:0 8px 30px rgba(0,0,0,.08);width:min(92vw,380px)}}h1{{margin:0 0 .5rem;font-size:1.5rem}}.muted{{color:#667}}label{{display:block;margin:.8rem 0;font-size:.9rem}}input{{display:block;width:100%;box-sizing:border-box;padding:.55rem;margin-top:.25rem;border:1px solid #ccd;border-radius:6px}}button{{width:100%;padding:.65rem;margin-top:.6rem;border:0;border-radius:6px;background:#f05a28;color:#fff;font-weight:600;cursor:pointer}}.alert{{background:#fee;color:#a00;padding:.6rem;border-radius:6px;margin:.8rem 0}}</style></head>
<body><main class="card"><h1>Sign in to PingWAF</h1><p class="muted">{domain}</p>{alert}{password_form}{oidc_button}</main></body></html>"#,
        domain = html_escape(&settings.public_url),
        alert = alert,
        password_form = password_form,
        oidc_button = oidc_button
    )
}

fn render_portal_home(session: &PortalSession, csrf_token: &str) -> Response {
    let name = if session.name.is_empty() {
        &session.email
    } else {
        &session.name
    };
    let body = format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><title>PingWAF Unified Auth</title></head><body style="font-family:system-ui;padding:2rem"><h1>Signed in</h1><p>{}</p><form method="post" action="/logout"><input type="hidden" name="csrf_token" value="{}"><button type="submit">Sign out</button></form></body></html>"#,
        html_escape(name),
        html_escape(csrf_token)
    );
    html_response(StatusCode::OK, body)
}

async fn load_external_provider(
    state: &AppState,
    settings: &PortalSettings,
) -> Result<Option<oidc_provider::Model>, ApiError> {
    let Some(provider_id) = settings.provider_id else {
        return Ok(None);
    };
    if provider_id == *BUILTIN_PROVIDER_ID {
        return Ok(None);
    }
    Ok(oidc_provider::Entity::find_by_id(provider_id)
        .one(&state.db)
        .await?)
}

#[derive(Debug, Deserialize)]
struct LogoutForm {
    #[serde(default)]
    csrf_token: String,
}

async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<LogoutForm>,
) -> Response {
    let settings = load_settings_or_default(&state).await.unwrap_or_default();
    if !portal_origin_ok(&headers, &settings)
        || !portal_csrf_ok(&headers, &settings, &form.csrf_token)
    {
        return text_response(StatusCode::FORBIDDEN, "Invalid request");
    }
    if let Some(session_id) =
        cookie_value(&headers, &session_cookie_name(&settings))
    {
        let _ = visitor_auth_state::Entity::delete_many()
            .filter(visitor_auth_state::Column::Id.eq(session_id))
            .filter(visitor_auth_state::Column::Kind.eq(STATE_KIND_SESSION))
            .exec(&state.db)
            .await;
    }
    let clear = session_cookie(&settings, "", 0);
    let mut response = Redirect::to("/login").into_response();
    if let Ok(value) = HeaderValue::from_str(&clear) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

async fn create_session_cookie(
    state: &AppState,
    settings: &PortalSettings,
    session: &PortalSession,
) -> Result<String, ApiError> {
    let id = random_token(32)?;
    let now = Utc::now();
    visitor_auth_state::ActiveModel {
        id: Set(id.clone()),
        kind: Set(STATE_KIND_SESSION.to_string()),
        site_id: Set(settings.issuer()),
        visitor_id: Set(session.visitor_id),
        payload: Set(serde_json::to_value(session)
            .map_err(ApiError::internal_generic)?),
        expires_at: Set(now + Duration::seconds(SESSION_TTL_SECONDS)),
        created_at: Set(now),
    }
    .insert(&state.db)
    .await?;
    Ok(session_cookie(settings, &id, SESSION_TTL_SECONDS))
}

async fn load_session(
    state: &AppState,
    settings: &PortalSettings,
    headers: &HeaderMap,
) -> Result<Option<PortalSession>, ApiError> {
    let Some(session_id) =
        cookie_value(headers, &session_cookie_name(settings))
    else {
        return Ok(None);
    };
    let row = visitor_auth_state::Entity::find_by_id(session_id)
        .one(&state.db)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    if row.kind != STATE_KIND_SESSION
        || row.site_id != settings.issuer()
        || row.expires_at <= Utc::now()
    {
        return Ok(None);
    }
    let session: PortalSession = serde_json::from_value(row.payload)
        .map_err(ApiError::internal_generic)?;
    let allowed = match session.kind.as_str() {
        "local" => settings.allows_local(),
        "oidc" => settings.allows_oidc(),
        _ => false,
    };
    if !allowed {
        return Ok(None);
    }
    Ok(Some(session))
}

#[derive(Debug, Deserialize)]
struct OidcStartQuery {
    #[serde(default)]
    next: Option<String>,
}

async fn external_oidc_start(
    State(state): State<AppState>,
    Query(query): Query<OidcStartQuery>,
) -> Response {
    let Ok(settings) = load_enabled_settings(&state).await else {
        return text_response(
            StatusCode::NOT_FOUND,
            "Unified auth is not enabled",
        );
    };
    if !settings.allows_oidc() {
        return text_response(StatusCode::FORBIDDEN, "OIDC login is disabled");
    }
    let next = safe_next(query.next.as_deref());
    let provider = match load_external_provider(&state, &settings).await {
        Ok(Some(provider)) if provider.enabled => provider,
        _ => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                "OIDC provider is not configured",
            );
        },
    };
    let config = OidcClientConfig {
        issuer: provider.issuer.clone(),
        client_id: provider.client_id.clone(),
        client_secret: provider.client_secret.clone(),
        allow_insecure_http: is_loopback_http_url(&provider.issuer),
    };
    let discovery = match oidc::discover_config(&config).await {
        Ok(discovery) => discovery,
        Err(err) => {
            tracing::warn!(error = %err, "unified auth external OIDC discovery failed");
            return text_response(
                StatusCode::BAD_GATEWAY,
                "OIDC discovery failed",
            );
        },
    };
    if let Err(message) = validate_portal_idp_endpoints(&discovery) {
        tracing::warn!(%message, "unified auth external OIDC endpoints rejected");
        return text_response(StatusCode::BAD_GATEWAY, &message);
    }
    let mut url = match url::Url::parse(&discovery.authorization_endpoint) {
        Ok(url) => url,
        Err(_) => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                "Invalid OIDC endpoint",
            );
        },
    };
    let state_value = match random_token_or_error(32) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let nonce = match random_token_or_error(24) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let verifier = match random_token_or_error(32) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let now = Utc::now();
    let payload = ExternalOidcState {
        provider_id: provider.id,
        nonce: nonce.clone(),
        verifier: verifier.clone(),
        next: next.clone(),
    };
    let created_state = visitor_auth_state::ActiveModel {
        id: Set(state_value.clone()),
        kind: Set(STATE_KIND_OIDC_STATE.to_string()),
        site_id: Set(settings.issuer()),
        visitor_id: Set(None),
        payload: Set(serde_json::to_value(payload).unwrap_or(Value::Null)),
        expires_at: Set(now + Duration::seconds(OIDC_STATE_TTL_SECONDS)),
        created_at: Set(now),
    }
    .insert(&state.db)
    .await;
    if let Err(err) = created_state {
        tracing::error!(error = %err, "unified auth could not store OIDC state");
        return text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Login failed",
        );
    }
    let scopes: Vec<String> = serde_json::from_value(provider.scopes.clone())
        .unwrap_or_else(|_| {
            vec![
                "openid".to_string(),
                "profile".to_string(),
                "email".to_string(),
            ]
        });
    let redirect_uri = format!("{}/login/oidc/callback", settings.issuer());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    {
        let mut pairs = url.query_pairs_mut();
        pairs
            .append_pair("response_type", "code")
            .append_pair("client_id", &provider.client_id)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("scope", &scopes.join(" "))
            .append_pair("state", &state_value)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
    }
    let mut response = Redirect::to(url.as_str()).into_response();
    let cookie_name = external_state_cookie_name(&state_value, &settings);
    let cookie = external_state_cookie(
        &settings,
        &cookie_name,
        &state_value,
        OIDC_STATE_TTL_SECONDS,
    );
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

#[derive(Debug, Deserialize)]
struct OidcCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

fn clear_external_state_cookie(
    mut response: Response,
    settings: &PortalSettings,
    cookie_name: &str,
) -> Response {
    let clear = external_state_cookie(settings, cookie_name, "", 0);
    if let Ok(value) = HeaderValue::from_str(&clear) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

async fn external_oidc_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<OidcCallbackQuery>,
) -> Response {
    let Ok(settings) = load_enabled_settings(&state).await else {
        return text_response(
            StatusCode::NOT_FOUND,
            "Unified auth is not enabled",
        );
    };
    let state_value = query.state.clone();
    let response =
        external_oidc_callback_inner(&state, &settings, &headers, query).await;
    if let Some(state_value) = state_value {
        let cookie_name = external_state_cookie_name(&state_value, &settings);
        return clear_external_state_cookie(response, &settings, &cookie_name);
    }
    response
}

async fn external_oidc_callback_inner(
    state: &AppState,
    settings: &PortalSettings,
    headers: &HeaderMap,
    query: OidcCallbackQuery,
) -> Response {
    if !settings.allows_oidc() {
        return text_response(StatusCode::FORBIDDEN, "OIDC login is disabled");
    }
    if let Some(error) = query.error {
        tracing::warn!(%error, "unified auth external OIDC provider returned error");
        return Redirect::to("/login").into_response();
    }
    let (Some(code), Some(state_value)) = (query.code, query.state) else {
        return text_response(StatusCode::BAD_REQUEST, "Missing code or state");
    };
    let cookie_name = external_state_cookie_name(&state_value, settings);
    let Some(cookie_state) = cookie_value(headers, &cookie_name) else {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Missing login state cookie",
        );
    };
    if !constant_time_eq(cookie_state.as_bytes(), state_value.as_bytes()) {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Login state does not match",
        );
    }
    let row = match visitor_auth_state::Entity::find_by_id(state_value.clone())
        .one(&state.db)
        .await
    {
        Ok(Some(row)) => row,
        _ => {
            return text_response(
                StatusCode::BAD_REQUEST,
                "Unknown login state",
            )
        },
    };
    if row.kind != STATE_KIND_OIDC_STATE
        || row.site_id != settings.issuer()
        || row.expires_at <= Utc::now()
    {
        return text_response(StatusCode::BAD_REQUEST, "Expired login state");
    }
    let deleted = visitor_auth_state::Entity::delete_by_id(state_value)
        .exec(&state.db)
        .await;
    match deleted {
        Ok(result) if result.rows_affected == 1 => {},
        _ => {
            return text_response(
                StatusCode::BAD_REQUEST,
                "Login state already used",
            )
        },
    }
    let stored: ExternalOidcState = match serde_json::from_value(row.payload) {
        Ok(value) => value,
        Err(_) => {
            return text_response(
                StatusCode::BAD_REQUEST,
                "Invalid login state",
            )
        },
    };
    if settings.provider_id != Some(stored.provider_id) {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Login provider changed",
        );
    }
    let provider = match oidc_provider::Entity::find_by_id(stored.provider_id)
        .one(&state.db)
        .await
    {
        Ok(Some(provider)) if provider.enabled => provider,
        _ => {
            return text_response(
                StatusCode::FORBIDDEN,
                "OIDC provider is disabled",
            );
        },
    };
    let config = OidcClientConfig {
        issuer: provider.issuer.clone(),
        client_id: provider.client_id.clone(),
        client_secret: provider.client_secret.clone(),
        allow_insecure_http: is_loopback_http_url(&provider.issuer),
    };
    let discovery = match oidc::discover_config(&config).await {
        Ok(discovery) => discovery,
        Err(_) => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                "OIDC discovery failed",
            )
        },
    };
    if let Err(message) = validate_portal_idp_endpoints(&discovery) {
        tracing::warn!(%message, "unified auth external OIDC endpoints rejected");
        return text_response(StatusCode::BAD_GATEWAY, &message);
    }
    let redirect_uri = format!("{}/login/oidc/callback", settings.issuer());
    let tokens = match oidc::exchange_code_config(
        &config,
        &discovery,
        &code,
        &redirect_uri,
        &stored.verifier,
    )
    .await
    {
        Ok(tokens) => tokens,
        Err(err) => {
            tracing::warn!(error = %err, "unified auth OIDC exchange failed");
            return text_response(StatusCode::BAD_GATEWAY, "OIDC login failed");
        },
    };
    let Some(id_token) = tokens.get("id_token").and_then(Value::as_str) else {
        return text_response(StatusCode::BAD_GATEWAY, "No ID token returned");
    };
    let jwks = match oidc::fetch_jwks(&discovery).await {
        Ok(jwks) => jwks,
        Err(_) => {
            return text_response(StatusCode::BAD_GATEWAY, "JWKS fetch failed")
        },
    };
    let claims = match oidc::validate_id_token_config(
        &config,
        &jwks,
        id_token,
        &stored.nonce,
    ) {
        Ok(claims) => claims,
        Err(err) => {
            tracing::warn!(error = %err, "unified auth ID token validation failed");
            return text_response(StatusCode::FORBIDDEN, "Invalid ID token");
        },
    };
    let Some(claims_obj) = claims.as_object() else {
        return text_response(StatusCode::BAD_GATEWAY, "Invalid claims");
    };
    let upstream_sub = claims_obj
        .get("sub")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if upstream_sub.is_empty() {
        return text_response(
            StatusCode::BAD_GATEWAY,
            "ID token has no subject",
        );
    }
    let provider_issuer = provider.issuer.trim_end_matches('/').to_string();
    let issuer_key = URL_SAFE_NO_PAD.encode(provider_issuer.as_bytes());
    let sub = format!("oidc:{}:{issuer_key}:{upstream_sub}", provider.id);
    let mut session_claims = claims_obj.clone();
    session_claims.insert("sub".to_string(), Value::String(sub.clone()));
    let email = claims_obj
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let name = claims_obj
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(email.as_str())
        .to_string();
    let session = PortalSession {
        kind: "oidc".to_string(),
        visitor_id: None,
        token_version: None,
        provider_id: Some(provider.id),
        provider_issuer: Some(provider_issuer),
        sub: sub.clone(),
        email,
        name,
        claims: session_claims,
    };
    match create_session_cookie(state, settings, &session).await {
        Ok(cookie) => {
            let next = safe_next(Some(&stored.next));
            let mut response = Redirect::to(&next).into_response();
            if let Ok(value) = HeaderValue::from_str(&cookie) {
                response.headers_mut().append(header::SET_COOKIE, value);
            }
            response
        },
        Err(err) => {
            tracing::error!(error = %err, "unified auth session create failed");
            text_response(StatusCode::INTERNAL_SERVER_ERROR, "Login failed")
        },
    }
}

async fn discovery(State(state): State<AppState>) -> Response {
    let Ok(settings) = load_enabled_settings(&state).await else {
        return text_response(
            StatusCode::NOT_FOUND,
            "Unified auth is not enabled",
        );
    };
    let issuer = settings.issuer();
    Json(json!({
        "issuer": issuer.clone(),
        "authorization_endpoint": format!("{issuer}/oauth2/authorize"),
        "token_endpoint": format!("{issuer}/oauth2/token"),
        "jwks_uri": format!("{issuer}/oauth2/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["openid", "profile", "email"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "code_challenge_methods_supported": ["S256"]
    }))
    .into_response()
}

async fn jwks(State(state): State<AppState>) -> Response {
    let Ok(settings) = load_enabled_settings(&state).await else {
        return text_response(
            StatusCode::NOT_FOUND,
            "Unified auth is not enabled",
        );
    };
    Json(json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "x": settings.jwk_x,
            "y": settings.jwk_y,
            "alg": "ES256",
            "use": "sig",
            "kid": settings.kid
        }]
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
struct AuthorizeQuery {
    #[serde(default)]
    response_type: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    code_challenge: String,
    #[serde(default)]
    code_challenge_method: String,
}

fn expected_redirect_uri(
    configured_redirect_url: &str,
    scheme: &str,
    authority: &str,
    redirect_path: &str,
) -> Result<String, String> {
    if !configured_redirect_url.is_empty() {
        let configured = url::Url::parse(configured_redirect_url)
            .map_err(|_| "Site redirect_url is invalid".to_string())?;
        if !configured.username().is_empty() || configured.password().is_some()
        {
            return Err(
                "Site redirect_url must not contain credentials".to_string()
            );
        }
        if configured.fragment().is_some() {
            return Err(
                "Site redirect_url must not contain a fragment".to_string()
            );
        }
        if !redirect_uri_transport_ok(&configured) {
            return Err(
                "Site redirect_url must use HTTPS (HTTP is only allowed for loopback)"
                    .to_string(),
            );
        }
        return Ok(configured_redirect_url.to_string());
    }
    let derived = format!("{scheme}://{authority}{redirect_path}");
    let parsed = url::Url::parse(&derived)
        .map_err(|_| "Site redirect_uri is invalid".to_string())?;
    if !redirect_uri_transport_ok(&parsed) {
        return Err(
            "Site redirect_uri must use HTTPS (HTTP is only allowed for loopback)"
                .to_string(),
        );
    }
    Ok(derived)
}

async fn resolve_authorize_target(
    state: &AppState,
    _settings: &PortalSettings,
    query: &AuthorizeQuery,
) -> Result<
    (
        site::Model,
        site_oidc::Model,
        HashSet<String>,
        HashSet<String>,
    ),
    Response,
> {
    if query.response_type != "code" {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "Only response_type=code is supported",
        ));
    }
    if query.code_challenge.is_empty() || query.code_challenge_method != "S256"
    {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "PKCE S256 code_challenge is required",
        ));
    }
    let scopes = parse_requested_scopes(&query.scope).map_err(|err| {
        text_response(StatusCode::BAD_REQUEST, &err.to_string())
    })?;
    let parsed = match url::Url::parse(&query.redirect_uri) {
        Ok(url) => url,
        Err(_) => {
            return Err(text_response(
                StatusCode::BAD_REQUEST,
                "Invalid redirect_uri",
            ));
        },
    };
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "Invalid redirect_uri scheme",
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "redirect_uri must not contain credentials",
        ));
    }
    if parsed.fragment().is_some() {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "redirect_uri must not contain a fragment",
        ));
    }
    if !redirect_uri_transport_ok(&parsed) {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "redirect_uri must use HTTPS (HTTP is only allowed for loopback)",
        ));
    }
    let Some(host) = parsed.host_str().map(str::to_ascii_lowercase) else {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "redirect_uri has no host",
        ));
    };
    let primary = site::Entity::find()
        .filter(site::Column::Domain.eq(host.as_str()))
        .one(&state.db)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "unified auth resolve site failed");
            text_response(StatusCode::INTERNAL_SERVER_ERROR, "Login failed")
        })?;
    let site = match primary {
        Some(site) => Some(site),
        None => {
            let unified = site_oidc::Entity::find()
                .filter(
                    site_oidc::Column::ProviderId.eq(*BUILTIN_PROVIDER_ID),
                )
                .all(&state.db)
                .await
                .map_err(|err| {
                    tracing::error!(error = %err, "unified auth site lookup failed");
                    text_response(StatusCode::INTERNAL_SERVER_ERROR, "Login failed")
                })?;
            let ids: Vec<Uuid> =
                unified.into_iter().map(|row| row.site_id).collect();
            if ids.is_empty() {
                None
            } else {
                let sites = site::Entity::find()
                    .filter(site::Column::Id.is_in(ids))
                    .all(&state.db)
                    .await
                    .map_err(|err| {
                        tracing::error!(error = %err, "unified auth site lookup failed");
                        text_response(StatusCode::INTERNAL_SERVER_ERROR, "Login failed")
                    })?;
                sites.into_iter().find(|row| site_matches_host(row, &host))
            }
        },
    };
    let Some(site) = site else {
        return Err(text_response(
            StatusCode::FORBIDDEN,
            "redirect_uri host is not a configured site",
        ));
    };
    let Some(oidc) = site_oidc::Entity::find()
        .filter(site_oidc::Column::SiteId.eq(site.id))
        .one(&state.db)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "unified auth site oidc lookup failed");
            text_response(StatusCode::INTERNAL_SERVER_ERROR, "Login failed")
        })?
    else {
        return Err(text_response(
            StatusCode::FORBIDDEN,
            "Site does not use unified auth",
        ));
    };
    if !oidc.enabled
        || oidc.provider_id != Some(*BUILTIN_PROVIDER_ID)
        || !matches!(oidc.auth_mode.as_str(), "oidc" | "both")
    {
        return Err(text_response(
            StatusCode::FORBIDDEN,
            "Site does not use unified auth",
        ));
    }
    if query.client_id != site_client_id(site.id) {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "Unknown client_id",
        ));
    }
    let scheme = if oidc.redirect_url.is_empty() {
        let ssl = site_ssl::Entity::find()
            .filter(site_ssl::Column::SiteId.eq(site.id))
            .one(&state.db)
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "unified auth site ssl lookup failed");
                text_response(StatusCode::INTERNAL_SERVER_ERROR, "Login failed")
            })?;
        if ssl.is_some_and(|row| row.https_enabled) {
            "https"
        } else {
            "http"
        }
    } else {
        "https"
    };
    let expected = expected_redirect_uri(
        &oidc.redirect_url,
        scheme,
        parsed.authority(),
        &oidc.redirect_path,
    )
    .map_err(|message| text_response(StatusCode::BAD_REQUEST, &message))?;
    if query.redirect_uri != expected {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "redirect_uri does not exactly match the site configuration",
        ));
    }
    let extra = site_extra_claims(&oidc);
    Ok((site, oidc, scopes, extra))
}

async fn authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    let Ok(settings) = load_enabled_settings(&state).await else {
        return text_response(
            StatusCode::NOT_FOUND,
            "Unified auth is not enabled",
        );
    };
    let (site, _oidc, scopes, extra_claims) =
        match resolve_authorize_target(&state, &settings, &query).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    let session = match load_session(&state, &settings, &headers).await {
        Ok(Some(session)) => session,
        _ => {
            let next = format!(
                "/login?next={}",
                urlencoding::encode(&format!(
                    "/oauth2/authorize?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
                    urlencoding::encode(&query.client_id),
                    urlencoding::encode(&query.redirect_uri),
                    urlencoding::encode(&query.scope),
                    urlencoding::encode(&query.state),
                    urlencoding::encode(&query.nonce),
                    urlencoding::encode(&query.code_challenge)
                ))
            );
            return Redirect::to(&next).into_response();
        },
    };
    let mut raw_claims = Map::new();
    if session.kind == "local" {
        if !settings.allows_local() {
            return text_response(StatusCode::UNAUTHORIZED, "Session expired");
        }
        let Some(visitor_id) = session.visitor_id else {
            return text_response(StatusCode::UNAUTHORIZED, "Invalid session");
        };
        let visitor = match site_visitor::Entity::find_by_id(visitor_id)
            .one(&state.db)
            .await
        {
            Ok(Some(visitor)) => visitor,
            _ => {
                return text_response(
                    StatusCode::UNAUTHORIZED,
                    "Account not found",
                )
            },
        };
        if visitor.disabled
            || session.token_version != Some(visitor.token_version)
        {
            return text_response(StatusCode::UNAUTHORIZED, "Session expired");
        }
        let granted = visitor_site_grant::Entity::find()
            .filter(visitor_site_grant::Column::VisitorId.eq(visitor.id))
            .filter(visitor_site_grant::Column::SiteId.eq(site.id))
            .one(&state.db)
            .await
            .ok()
            .flatten()
            .is_some();
        if !granted {
            return text_response(
                StatusCode::FORBIDDEN,
                "This account is not authorized for this site",
            );
        }
        raw_claims.insert(
            "sub".to_string(),
            Value::String(format!("local:{}", visitor.id)),
        );
        raw_claims
            .insert("email".to_string(), Value::String(visitor.email.clone()));
        raw_claims
            .insert("name".to_string(), Value::String(visitor.name.clone()));
    } else if session.kind == "oidc" {
        if !settings.allows_oidc()
            || session.provider_id != settings.provider_id
        {
            return text_response(StatusCode::UNAUTHORIZED, "Session expired");
        }
        let Some(provider_id) = settings.provider_id else {
            return text_response(StatusCode::UNAUTHORIZED, "Session expired");
        };
        let provider = match oidc_provider::Entity::find_by_id(provider_id)
            .one(&state.db)
            .await
        {
            Ok(Some(provider)) if provider.enabled => provider,
            _ => {
                return text_response(
                    StatusCode::UNAUTHORIZED,
                    "Session expired",
                )
            },
        };
        let current_issuer = provider.issuer.trim_end_matches('/').to_string();
        if session.provider_id != Some(provider.id)
            || session.provider_issuer.as_deref()
                != Some(current_issuer.as_str())
        {
            return text_response(StatusCode::UNAUTHORIZED, "Session expired");
        }
        raw_claims = session.claims.clone();
        if !raw_claims.contains_key("sub")
            || raw_claims
                .get("sub")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .is_empty()
        {
            raw_claims
                .insert("sub".to_string(), Value::String(session.sub.clone()));
        }
    } else {
        return text_response(StatusCode::UNAUTHORIZED, "Invalid session");
    }
    let claims = filter_claims(&raw_claims, &scopes, &extra_claims);
    if !claims.contains_key("sub") {
        return text_response(StatusCode::BAD_REQUEST, "Missing subject");
    }
    let code = match random_token_or_error(32) {
        Ok(code) => code,
        Err(response) => return response,
    };
    let code_hash = sha256_hex(&code);
    let payload = AuthCodePayload {
        client_id: site_client_id(site.id),
        redirect_uri: query.redirect_uri.clone(),
        nonce: query.nonce.clone(),
        code_challenge: query.code_challenge.clone(),
        token_version: session.token_version,
        claims,
    };
    let now = Utc::now();
    let inserted_code = visitor_auth_state::ActiveModel {
        id: Set(code_hash),
        kind: Set(STATE_KIND_AUTH_CODE.to_string()),
        site_id: Set(site.id.to_string()),
        visitor_id: Set(session.visitor_id),
        payload: Set(serde_json::to_value(payload).unwrap_or(Value::Null)),
        expires_at: Set(now + Duration::seconds(OIDC_CODE_TTL_SECONDS)),
        created_at: Set(now),
    }
    .insert(&state.db)
    .await;
    if let Err(err) = inserted_code {
        tracing::error!(error = %err, "unified auth code insert failed");
        return text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Login failed",
        );
    }
    let Ok(mut redirect) = url::Url::parse(&query.redirect_uri) else {
        return text_response(StatusCode::BAD_REQUEST, "Invalid redirect_uri");
    };
    {
        let mut pairs = redirect.query_pairs_mut();
        pairs.append_pair("code", &code);
        if !query.state.is_empty() {
            pairs.append_pair("state", &query.state);
        }
    }
    Redirect::to(redirect.as_str()).into_response()
}
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in a.iter().zip(b.iter()) {
        diff |= left ^ right;
    }
    diff == 0
}

fn sha256_hex(value: &str) -> String {
    Sha256::digest(value.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn parse_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = raw
        .strip_prefix("Basic ")
        .or_else(|| raw.strip_prefix("basic "))?;
    let decoded = STANDARD.decode(encoded.trim()).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (id, secret) = text.split_once(':')?;
    Some((
        urlencoding::decode(id).ok()?.into_owned(),
        urlencoding::decode(secret).ok()?.into_owned(),
    ))
}

#[derive(Debug, Deserialize)]
struct TokenForm {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    client_secret: String,
    #[serde(default)]
    code_verifier: String,
}

async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let Ok(settings) = load_enabled_settings(&state).await else {
        return text_response(
            StatusCode::NOT_FOUND,
            "Unified auth is not enabled",
        );
    };
    if form.grant_type != "authorization_code" || form.code.is_empty() {
        return text_response(StatusCode::BAD_REQUEST, "Unsupported grant");
    }
    let (client_id, client_secret) =
        if let Some((id, secret)) = parse_basic_auth(&headers) {
            (id, secret)
        } else {
            (form.client_id.clone(), form.client_secret.clone())
        };
    let code_hash = sha256_hex(&form.code);
    let row = match visitor_auth_state::Entity::find_by_id(code_hash.clone())
        .one(&state.db)
        .await
    {
        Ok(Some(row)) => row,
        _ => {
            return text_response(
                StatusCode::BAD_REQUEST,
                "Invalid authorization code",
            )
        },
    };
    if row.kind != STATE_KIND_AUTH_CODE || row.expires_at <= Utc::now() {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Expired authorization code",
        );
    }
    let Ok(site_id) = Uuid::parse_str(row.site_id.trim()) else {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Invalid authorization code",
        );
    };
    let code_visitor_id = row.visitor_id;
    let expected_client_id = site_client_id(site_id);
    let expected_secret = site_client_secret(&settings.client_secret, site_id);
    let valid_client_id = client_id == expected_client_id;
    let valid_secret =
        constant_time_eq(client_secret.as_bytes(), expected_secret.as_bytes());
    if !valid_client_id || !valid_secret {
        return text_response(
            StatusCode::UNAUTHORIZED,
            "Invalid client credentials",
        );
    }
    let payload: AuthCodePayload = match serde_json::from_value(row.payload) {
        Ok(value) => value,
        Err(_) => {
            return text_response(
                StatusCode::BAD_REQUEST,
                "Invalid authorization code",
            )
        },
    };
    if payload.client_id != client_id
        || payload.redirect_uri != form.redirect_uri
    {
        return text_response(
            StatusCode::BAD_REQUEST,
            "redirect_uri or client mismatch",
        );
    }
    if form.code_verifier.is_empty() {
        return text_response(StatusCode::BAD_REQUEST, "Missing code_verifier");
    }
    let challenge =
        URL_SAFE_NO_PAD.encode(Sha256::digest(form.code_verifier.as_bytes()));
    if !constant_time_eq(
        challenge.as_bytes(),
        payload.code_challenge.as_bytes(),
    ) {
        return text_response(
            StatusCode::BAD_REQUEST,
            "PKCE verification failed",
        );
    }
    // Re-check account, site grant and site OIDC configuration before signing
    // any token: an administrator may have revoked them since authorize().
    let site_oidc = match site_oidc::Entity::find()
        .filter(site_oidc::Column::SiteId.eq(site_id))
        .one(&state.db)
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            return text_response(
                StatusCode::BAD_REQUEST,
                "Application authorization is no longer valid",
            )
        },
        Err(err) => {
            tracing::error!(error = %err, "unified auth token site lookup failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Login failed",
            );
        },
    };
    if !site_oidc.enabled
        || site_oidc.provider_id != Some(*BUILTIN_PROVIDER_ID)
        || !matches!(site_oidc.auth_mode.as_str(), "oidc" | "both")
    {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Application authorization is no longer valid",
        );
    }
    if let Some(visitor_id) = code_visitor_id {
        let visitor = match site_visitor::Entity::find_by_id(visitor_id)
            .one(&state.db)
            .await
        {
            Ok(Some(visitor)) => visitor,
            Ok(None) => {
                return text_response(
                    StatusCode::BAD_REQUEST,
                    "Account authorization is no longer valid",
                )
            },
            Err(err) => {
                tracing::error!(error = %err, "unified auth token visitor lookup failed");
                return text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Login failed",
                );
            },
        };
        if visitor.disabled
            || payload.token_version != Some(visitor.token_version)
        {
            return text_response(
                StatusCode::BAD_REQUEST,
                "Account authorization is no longer valid",
            );
        }
        let granted = visitor_site_grant::Entity::find()
            .filter(visitor_site_grant::Column::VisitorId.eq(visitor.id))
            .filter(visitor_site_grant::Column::SiteId.eq(site_id))
            .one(&state.db)
            .await;
        match granted {
            Ok(Some(_)) => {},
            Ok(None) => {
                return text_response(
                    StatusCode::BAD_REQUEST,
                    "Account authorization is no longer valid",
                )
            },
            Err(err) => {
                tracing::error!(error = %err, "unified auth token grant lookup failed");
                return text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Login failed",
                );
            },
        }
    }
    let private_der =
        match URL_SAFE_NO_PAD.decode(&settings.private_key_der_b64) {
            Ok(bytes) => bytes,
            Err(_) => {
                tracing::error!("unified auth private key is corrupt");
                return text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Token signing failed",
                );
            },
        };
    let signing_key = EncodingKey::from_ec_der(&private_der);
    let mut id_claims = payload.claims;
    id_claims.insert("iss".to_string(), Value::String(settings.issuer()));
    id_claims.insert("aud".to_string(), Value::String(client_id));
    id_claims.insert("iat".to_string(), json!(Utc::now().timestamp()));
    id_claims.insert(
        "exp".to_string(),
        json!((Utc::now() + Duration::hours(1)).timestamp()),
    );
    if !payload.nonce.is_empty() {
        id_claims.insert("nonce".to_string(), Value::String(payload.nonce));
    }
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(settings.kid.clone());
    let id_token = match encode(
        &header,
        &Value::Object(id_claims),
        &signing_key,
    ) {
        Ok(token) => token,
        Err(err) => {
            tracing::error!(error = %err, "unified auth token signing failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Token signing failed",
            );
        },
    };
    let access_token = match random_token_or_error(32) {
        Ok(token) => token,
        Err(response) => return response,
    };
    // Consume only after all validation and token preparation succeed. The
    // delete is atomic: concurrent valid exchanges still yield one winner.
    match visitor_auth_state::Entity::delete_by_id(code_hash)
        .exec(&state.db)
        .await
    {
        Ok(result) if result.rows_affected == 1 => {},
        Ok(_) => {
            return text_response(
                StatusCode::BAD_REQUEST,
                "Authorization code already used",
            )
        },
        Err(err) => {
            tracing::error!(error = %err, "unified auth code consume failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Login failed",
            );
        },
    }
    let mut response = Json(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 3600,
        "id_token": id_token
    }))
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_url_normalization_accepts_domain_or_origin() {
        assert_eq!(
            normalize_public_url("sso.pingwaf.local").unwrap(),
            "https://sso.pingwaf.local"
        );
        assert_eq!(
            normalize_public_url(" https://sso.pingwaf.local/ ").unwrap(),
            "https://sso.pingwaf.local"
        );
        assert_eq!(
            normalize_public_url("http://127.0.0.1:18080").unwrap(),
            "http://127.0.0.1:18080"
        );
        assert!(normalize_public_url("sso.pingwaf.local/path").is_err());
        assert!(normalize_public_url("ftp://sso.pingwaf.local").is_err());
        assert!(normalize_public_url("http://sso.pingwaf.local").is_err());
        assert!(normalize_public_url("https://u:p@sso.pingwaf.local").is_err());
    }

    #[test]
    fn redirect_uri_requires_exact_origin_port_and_path() {
        let expected = expected_redirect_uri(
            "",
            "https",
            "app1.example.com",
            "/oauth2/callback",
        )
        .unwrap();
        assert_eq!("https://app1.example.com/oauth2/callback", expected);
        assert_ne!("http://app1.example.com/oauth2/callback", expected);
        assert_ne!("https://app1.example.com:8443/oauth2/callback", expected);
        assert_ne!("https://user@app1.example.com/oauth2/callback", expected);
        assert_ne!("https://app1.example.com/oauth2/callback?x=1", expected);
        assert!(expected_redirect_uri(
            "https://u:p@app1.example.com/cb",
            "https",
            "app1.example.com",
            "/cb",
        )
        .is_err());
        assert!(expected_redirect_uri(
            "http://app1.example.com/cb",
            "https",
            "app1.example.com",
            "/cb",
        )
        .is_err());
        assert!(expected_redirect_uri(
            "",
            "http",
            "app1.example.com",
            "/oauth2/callback",
        )
        .is_err());
        assert_eq!(
            expected_redirect_uri("", "http", "127.0.0.1", "/cb").unwrap(),
            "http://127.0.0.1/cb"
        );
    }

    #[test]
    fn redirect_uri_derivation_keeps_request_authority_port() {
        let parsed =
            url::Url::parse("https://app1.example.com:8443/oauth2/callback")
                .unwrap();
        assert_eq!("app1.example.com:8443", parsed.authority());
        assert_eq!(
            expected_redirect_uri(
                "",
                "https",
                parsed.authority(),
                "/oauth2/callback",
            )
            .unwrap(),
            "https://app1.example.com:8443/oauth2/callback"
        );
        assert_eq!(
            expected_redirect_uri("", "https", parsed.authority(), "/other")
                .unwrap(),
            "https://app1.example.com:8443/other"
        );
        let default_port =
            url::Url::parse("https://app1.example.com:443/cb").unwrap();
        assert_eq!("app1.example.com", default_port.authority());
        assert_eq!(
            expected_redirect_uri(
                "",
                "https",
                default_port.authority(),
                "/cb",
            )
            .unwrap(),
            "https://app1.example.com/cb"
        );
        let ipv6 = url::Url::parse("https://[2001:db8::1]:8443/cb").unwrap();
        assert_eq!("[2001:db8::1]:8443", ipv6.authority());
        assert_eq!(
            expected_redirect_uri("", "https", ipv6.authority(), "/cb")
                .unwrap(),
            "https://[2001:db8::1]:8443/cb"
        );
    }

    #[test]
    fn wildcard_site_domains_match_only_real_subdomains() {
        assert!(host_matches_site_domain(
            "*.example.com",
            "app1.example.com"
        ));
        assert!(host_matches_site_domain(
            "*.example.com",
            "APP1.Example.COM."
        ));
        assert!(!host_matches_site_domain("*.example.com", "example.com"));
        assert!(!host_matches_site_domain(
            "*.example.com",
            "evil-example.com"
        ));
        assert!(!host_matches_site_domain("*.example.com", ".example.com"));
        assert!(host_matches_site_domain(
            "app.example.com",
            "app.example.com"
        ));
        assert!(!host_matches_site_domain(
            "app.example.com",
            "other.example.com"
        ));
    }

    #[test]
    fn portal_origin_and_csrf_checks_reject_mismatches() {
        assert!(same_portal_origin(
            "https://sso.pingwaf.local",
            "https://sso.pingwaf.local"
        ));
        assert!(same_portal_origin(
            "http://127.0.0.1:18080",
            "http://127.0.0.1:18080"
        ));
        assert!(!same_portal_origin(
            "https://evil.example.com",
            "https://sso.pingwaf.local"
        ));
        assert!(!same_portal_origin("", "https://sso.pingwaf.local"));
        assert!(!same_portal_origin(
            "https://sso.pingwaf.local/path",
            "https://sso.pingwaf.local"
        ));

        let settings = PortalSettings {
            public_url: "https://sso.pingwaf.local".into(),
            auth_mode: "both".into(),
            ..Default::default()
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("__Host-pingwaf_sso_csrf=csrf_ABC-123"),
        );
        assert!(portal_csrf_ok(&headers, &settings, "csrf_ABC-123"));
        assert!(!portal_csrf_ok(&headers, &settings, "wrong"));
        assert!(!portal_csrf_ok(&headers, &settings, ""));
        assert!(!portal_csrf_ok(
            &HeaderMap::new(),
            &settings,
            "csrf_ABC-123"
        ));

        let mut duplicated = HeaderMap::new();
        duplicated.insert(
            header::COOKIE,
            HeaderValue::from_static(
                "__Host-pingwaf_sso_csrf=victim; __Host-pingwaf_sso_csrf=attacker",
            ),
        );
        assert!(!portal_csrf_ok(&duplicated, &settings, "attacker"));
        assert!(cookie_value(&duplicated, "__Host-pingwaf_sso_csrf").is_none());
    }

    #[test]
    fn secure_cookies_use_host_prefix_and_http_dev_does_not() {
        let https = PortalSettings {
            public_url: "https://sso.pingwaf.local".into(),
            ..Default::default()
        };
        let cookie = session_cookie(&https, "abc", 60);
        assert!(cookie.starts_with("__Host-pingwaf_sso_session=abc;"));
        assert!(cookie.contains("Path=/;"));
        assert!(cookie.contains("; Secure"));
        assert!(!cookie.contains("Domain="));
        let csrf = csrf_cookie(&https, "token", 60);
        assert!(csrf.starts_with("__Host-pingwaf_sso_csrf=token;"));
        assert!(csrf.contains("; Secure"));
        let state_name = external_state_cookie_name("abc12345-wxyz", &https);
        assert_eq!(state_name, "__Host-pingwaf_sso_oidc_state_abc12345");
        let state = external_state_cookie(&https, &state_name, "v", 60);
        assert!(state.contains("Path=/;"));
        assert!(state.contains("; Secure"));

        let http = PortalSettings {
            public_url: "http://127.0.0.1:9081".into(),
            ..Default::default()
        };
        let cookie = session_cookie(&http, "abc", 60);
        assert!(cookie.starts_with("pingwaf_sso_session=abc;"));
        assert!(!cookie.contains("; Secure"));
    }

    #[test]
    fn external_issuer_validation_rejects_unsafe_shapes() {
        assert!(validate_external_idp_issuer(
            "https://idp.example.com/realms/main"
        )
        .is_ok());
        assert!(validate_external_idp_issuer("http://127.0.0.1:18082").is_ok());
        assert!(validate_external_idp_issuer("http://idp.example.com").is_err());
        assert!(validate_external_idp_issuer(
            "https://user:pass@idp.example.com"
        )
        .is_err());
        assert!(validate_external_idp_issuer(
            "https://idp.example.com/tenant?realm=x"
        )
        .is_err());
        assert!(validate_external_idp_issuer(
            "https://idp.example.com/tenant#frag"
        )
        .is_err());
    }

    #[test]
    fn default_view_reports_both_login_methods() {
        let view = view_of(&PortalSettings::default(), Vec::new());
        assert_eq!(view.auth_mode, "both");
        assert!(view.local_login_enabled);
        assert!(view.oidc_login_enabled);
        assert!(view.unified_site_ids.is_empty());
    }

    #[test]
    fn active_unified_sites_require_enabled_oidc_capable_mode() {
        let builtin = Some(*BUILTIN_PROVIDER_ID);
        assert!(uses_unified_auth(true, builtin, "oidc"));
        assert!(uses_unified_auth(true, builtin, "both"));
        assert!(!uses_unified_auth(false, builtin, "oidc"));
        assert!(!uses_unified_auth(true, builtin, "local"));
        assert!(!uses_unified_auth(true, Some(Uuid::new_v4()), "oidc"));
        assert!(!uses_unified_auth(true, None, "both"));
    }

    #[test]
    fn portal_socket_must_be_loopback() {
        assert_eq!(
            parse_portal_socket("127.0.0.1:9081").unwrap(),
            "127.0.0.1:9081".parse::<SocketAddr>().unwrap()
        );
        assert!(parse_portal_socket("0.0.0.0:9081").is_err());
        assert!(parse_portal_socket("192.168.1.5:9081").is_err());
        assert!(parse_portal_socket("not-a-socket").is_err());
    }

    #[test]
    fn claims_are_filtered_by_requested_scope_and_site_claims() {
        let mut claims = Map::new();
        for (name, value) in [
            ("sub", "user-1"),
            ("email", "u@example.com"),
            ("email_verified", "true"),
            ("name", "User"),
            ("groups", "admin"),
            ("secret", "hidden"),
        ] {
            claims.insert(name.to_string(), Value::String(value.to_string()));
        }
        let scopes = parse_requested_scopes("openid email").unwrap();
        let extra = HashSet::from(["groups".to_string()]);
        let filtered = filter_claims(&claims, &scopes, &extra);
        assert_eq!(filtered.get("sub"), Some(&Value::String("user-1".into())));
        assert_eq!(
            filtered.get("email"),
            Some(&Value::String("u@example.com".into()))
        );
        assert_eq!(
            filtered.get("groups"),
            Some(&Value::String("admin".into()))
        );
        assert!(!filtered.contains_key("name"));
        assert!(!filtered.contains_key("secret"));
        assert!(parse_requested_scopes("openid unknown").is_err());
        assert!(parse_requested_scopes("profile").is_err());
    }

    #[test]
    fn per_site_client_secret_is_stable_and_unique() {
        let site_a = Uuid::new_v4();
        let site_b = Uuid::new_v4();
        let a1 = site_client_secret("master", site_a);
        let a2 = site_client_secret("master", site_a);
        let b = site_client_secret("master", site_b);
        assert_eq!(a1, a2);
        assert_ne!(a1, b);
        assert_ne!(site_client_id(site_a), site_client_id(site_b));
    }

    #[test]
    fn state_cookies_are_distinct_per_login_transaction() {
        let settings = PortalSettings {
            public_url: "https://sso.pingwaf.local".into(),
            ..Default::default()
        };
        let a = external_state_cookie_name("state-aaaa-1111", &settings);
        let b = external_state_cookie_name("state-bbbb-2222", &settings);
        assert_ne!(a, b);
        assert!(a.starts_with(SECURE_COOKIE_PREFIX));
        assert_ne!(a, EXTERNAL_STATE_COOKIE);
    }

    #[test]
    fn next_is_restricted_to_portal_relative_paths() {
        assert_eq!(
            safe_next(Some("/oauth2/authorize?x=1")),
            "/oauth2/authorize?x=1"
        );
        assert_eq!(safe_next(Some("https://evil.example.com")), "/");
        assert_eq!(safe_next(Some("//evil.example.com")), "/");
        assert_eq!(safe_next(Some("/\\evil.example.com")), "/");
        assert_eq!(safe_next(Some("/%5Cevil.example.com")), "/");
        assert_eq!(safe_next(Some("/%5cevil.example.com")), "/");
        assert_eq!(safe_next(Some("/line\r\nbreak")), "/");
        assert_eq!(safe_next(Some("/login")), "/");
        assert_eq!(safe_next(Some("/login?next=/x")), "/");
        assert_eq!(safe_next(Some("/logout")), "/");
    }

    #[test]
    fn external_idp_endpoints_require_https_or_loopback_http() {
        let mut discovery = oidc::Discovery {
            issuer: "http://127.0.0.1:18082".to_string(),
            authorization_endpoint: "http://127.0.0.1:18082/authorize".into(),
            token_endpoint: "http://127.0.0.1:18082/token".into(),
            jwks_uri: "http://127.0.0.1:18082/jwks".into(),
            end_session_endpoint: None,
        };
        assert!(validate_portal_idp_endpoints(&discovery).is_ok());
        discovery.token_endpoint = "http://idp.example.com/token".into();
        assert!(validate_portal_idp_endpoints(&discovery).is_err());
        discovery.token_endpoint = "https://idp.example.com/token".into();
        assert!(validate_portal_idp_endpoints(&discovery).is_ok());
    }

    #[test]
    fn generated_key_material_is_complete_and_es256_ready() {
        let mut settings = PortalSettings::default();
        ensure_portal_material(&mut settings).unwrap();
        assert_eq!(settings.client_id, PORTAL_CLIENT_ID);
        assert!(!settings.client_secret.is_empty());
        assert_eq!(settings.jwk_x.len(), 43);
        assert_eq!(settings.jwk_y.len(), 43);
        let der = URL_SAFE_NO_PAD
            .decode(&settings.private_key_der_b64)
            .unwrap();
        let key = EncodingKey::from_ec_der(&der);
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(settings.kid.clone());
        let token = encode(
            &header,
            &json!({"iss": "https://sso.pingwaf.local", "sub": "test", "exp": 4102444800u64}),
            &key,
        )
        .unwrap();
        assert!(!token.is_empty());
    }

    #[tokio::test]
    #[ignore = "requires PostgreSQL via PINGWAF_TEST_DATABASE_URL"]
    async fn disable_conflict_and_unified_site_ids_follow_enabled_oidc_capable_gates(
    ) {
        use crate::auth::AuthUser;
        use crate::models::role;
        use sea_orm::{ConnectOptions, Database};

        let url = std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap();
        let mut opts = ConnectOptions::new(url);
        opts.max_connections(1)
            .min_connections(1)
            .sqlx_logging(false);
        let db = Database::connect(opts).await.unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE instance_settings (
                key text PRIMARY KEY, value text NOT NULL,
                updated_at timestamptz NOT NULL
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE oidc_providers (
                id uuid PRIMARY KEY, name text NOT NULL,
                enabled boolean NOT NULL, issuer text NOT NULL,
                client_id text NOT NULL, client_secret text NOT NULL,
                scopes jsonb NOT NULL, created_at timestamptz NOT NULL,
                updated_at timestamptz NOT NULL
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE visitor_auth_states (
                id text PRIMARY KEY, kind text NOT NULL,
                site_id text NOT NULL, visitor_id uuid,
                payload jsonb NOT NULL, expires_at timestamptz NOT NULL,
                created_at timestamptz NOT NULL
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE site_oidc (
                id uuid PRIMARY KEY, site_id uuid NOT NULL UNIQUE,
                enabled boolean NOT NULL, provider_id uuid,
                cookie_secret text NOT NULL, redirect_path text NOT NULL,
                logout_path text NOT NULL, redirect_url text NOT NULL,
                cookie_name text NOT NULL, session_ttl_seconds integer NOT NULL,
                claims_to_headers jsonb NOT NULL, auth_mode text NOT NULL,
                access_mode text NOT NULL, access_rules jsonb NOT NULL,
                created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL,
                path text NOT NULL, match_type text NOT NULL
            )",
        )
        .await
        .unwrap();

        let settings = PortalSettings {
            enabled: true,
            public_url: "https://sso.pingwaf.local".into(),
            auth_mode: "local".into(),
            ..Default::default()
        };
        save_settings(&db, &settings).await.unwrap();

        let insert_site = |site_id: Uuid,
                           enabled: bool,
                           provider_id: Option<Uuid>,
                           auth_mode: &str| {
            let now = Utc::now();
            site_oidc::ActiveModel {
                id: Set(Uuid::new_v4()),
                site_id: Set(site_id),
                enabled: Set(enabled),
                provider_id: Set(provider_id),
                cookie_secret: Set("0123456789abcdef".to_string()),
                redirect_path: Set("/oauth2/callback".to_string()),
                logout_path: Set(String::new()),
                redirect_url: Set(String::new()),
                cookie_name: Set("pingap_oidc".to_string()),
                session_ttl_seconds: Set(43_200),
                claims_to_headers: Set(json!([])),
                auth_mode: Set(auth_mode.to_string()),
                access_mode: Set("allow_all".to_string()),
                access_rules: Set(json!([])),
                created_at: Set(now),
                updated_at: Set(now),
                path: Set(String::new()),
                match_type: Set("prefix".to_string()),
            }
        };

        let builtin = Some(*BUILTIN_PROVIDER_ID);
        let enabled_oidc = Uuid::new_v4();
        let enabled_both = Uuid::new_v4();
        let disabled_oidc = Uuid::new_v4();
        let local_oidc = Uuid::new_v4();
        let foreign_provider = Uuid::new_v4();
        let enabled_oidc_row = insert_site(enabled_oidc, true, builtin, "oidc")
            .insert(&db)
            .await
            .unwrap();
        let enabled_both_row = insert_site(enabled_both, true, builtin, "both")
            .insert(&db)
            .await
            .unwrap();
        for row in [
            insert_site(disabled_oidc, false, builtin, "oidc"),
            insert_site(local_oidc, true, builtin, "local"),
            insert_site(Uuid::new_v4(), true, Some(foreign_provider), "oidc"),
        ] {
            row.insert(&db).await.unwrap();
        }

        let state = AppState::new(
            db.clone(),
            crate::config::ServerConfig::default(),
            crate::grpc::AgentRegistry::new(),
        );
        let admin = AdminUser(AuthUser::new(
            Uuid::new_v4(),
            "admin@example.com",
            role::ADMIN,
        ));

        let Json(view) = get_settings(State(state.clone()), admin.clone())
            .await
            .unwrap();
        assert_eq!(view.unified_site_ids.len(), 2);
        assert!(view.unified_site_ids.contains(&enabled_oidc));
        assert!(view.unified_site_ids.contains(&enabled_both));

        let blocked = update_settings(
            State(state.clone()),
            admin.clone(),
            Json(UpdateUnifiedAuthRequest {
                enabled: Some(false),
                domain: None,
                auth_mode: None,
                provider_id: None,
            }),
        )
        .await;
        assert!(
            matches!(blocked, Err(ApiError::Conflict(_))),
            "enabled oidc/both gates must still block disabling the portal"
        );

        // Make the remaining built-in references non-blocking: one disabled
        // gate and one enabled local-only gate.
        let mut active: site_oidc::ActiveModel = enabled_oidc_row.into();
        active.enabled = Set(false);
        active.update(&db).await.unwrap();
        let mut active: site_oidc::ActiveModel = enabled_both_row.into();
        active.auth_mode = Set("local".to_string());
        active.update(&db).await.unwrap();
        let Json(empty_view) =
            get_settings(State(state.clone()), admin.clone())
                .await
                .unwrap();
        assert!(empty_view.unified_site_ids.is_empty());

        let Json(disabled) = update_settings(
            State(state.clone()),
            admin.clone(),
            Json(UpdateUnifiedAuthRequest {
                enabled: Some(false),
                domain: None,
                auth_mode: None,
                provider_id: None,
            }),
        )
        .await
        .expect("disabled and local gates must not block disabling the portal");
        assert!(!disabled.enabled);
        assert!(disabled.unified_site_ids.is_empty());
        // Keep the still referencing rows clear of the notify task's path by
        // ensuring they remain filtered; temp tables disappear with `db`.
        drop(db);
    }
}
