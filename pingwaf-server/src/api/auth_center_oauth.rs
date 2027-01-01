//! OIDC Provider facade for the unified authentication platform.
//!
//! Consumers act as standard OIDC clients of the platform; the platform hides
//! the upstream provider plugins behind `/auth-center/oauth2/*`. Login state
//! and one-time codes are short-lived database rows, and ID tokens are signed
//! with the platform's ES256 key.

use std::collections::{BTreeMap, HashSet};

use axum::extract::{Form, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{Duration, Utc};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter,
    QuerySelect, Set, TransactionTrait,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::api::rate_limit;
use crate::api::state::AppState;
use crate::auth_center::runtime;
use crate::auth_center::{
    plugin_for, CredentialAuthError, ExternalIdentity, LoginCallbackContext,
    LoginMode, StartLoginContext,
};
use crate::models::{
    auth_center_code, auth_center_flow, auth_center_setting, auth_provider,
    auth_provider_binding, instance_setting, site, site_oidc, site_ssl,
};

const STATE_COOKIE_BASE: &str = "pingwaf_auth_center_state";
const FLOW_TTL_SECONDS: i64 = 600;
const CODE_TTL_SECONDS: i64 = 120;
const MAX_CREDENTIAL_USERNAME_BYTES: usize = 256;
const MAX_CREDENTIAL_PASSWORD_BYTES: usize = 1024;
const MAX_LOG_FIELD_CHARS: usize = 256;

/// Bounds and neutralises untrusted text before it enters structured logs.
/// Upstream query parameters and provider errors must not inject control
/// characters or unbounded data into log lines.
fn sanitize_log_value(raw: &str) -> String {
    let mut sanitized = String::new();
    for (index, ch) in raw.chars().enumerate() {
        if index >= MAX_LOG_FIELD_CHARS {
            sanitized.push_str("...");
            break;
        }
        if ch.is_control() || ch == '\u{2028}' || ch == '\u{2029}' {
            sanitized.push('?');
        } else {
            sanitized.push(ch);
        }
    }
    sanitized
}

/// Router served on the center's loopback listener.
pub fn oauth_router() -> Router<AppState> {
    Router::new()
        .route(
            "/auth-center/.well-known/openid-configuration",
            get(discovery),
        )
        .route("/auth-center/oauth2/authorize", get(authorize))
        .route("/auth-center/oauth2/callback", get(callback))
        .route("/auth-center/oauth2/token", post(token))
        .route("/auth-center/oauth2/jwks", get(jwks))
        .route("/auth-center/login", get(login_page).post(login_submit))
        .fallback(not_found)
        .layer(axum::middleware::from_fn(rate_limit::portal_rate_limit))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
}

fn apply_no_store_headers(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static("pragma"),
        HeaderValue::from_static("no-cache"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
}

fn text_response(status: StatusCode, body: &str) -> Response {
    let mut response = (status, body.to_string()).into_response();
    apply_no_store_headers(&mut response);
    response
        .headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut response = (
        status,
        Json(json!({ "error": error, "error_description": description })),
    )
        .into_response();
    apply_no_store_headers(&mut response);
    response
}

async fn not_found() -> Response {
    text_response(StatusCode::NOT_FOUND, "Not found")
}

async fn load_enabled_settings(
    state: &AppState,
) -> Result<auth_center_setting::Model, Response> {
    let row = auth_center_setting::Entity::find_by_id(1)
        .one(&state.db)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "unified authentication platform settings read failed");
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unified authentication platform unavailable",
            )
        })?;
    let Some(row) = row else {
        return Err(text_response(
            StatusCode::NOT_FOUND,
            "Unified authentication platform is not enabled",
        ));
    };
    if !row.enabled || row.public_url.trim().is_empty() {
        return Err(text_response(
            StatusCode::NOT_FOUND,
            "Unified authentication platform is not enabled",
        ));
    }
    let row = crate::auth_center::secrets::decrypt_settings_row(row).map_err(
        |err| {
            tracing::error!(error = %err, "unified authentication platform settings decryption failed");
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unified authentication platform signing material could not be decrypted",
            )
        },
    )?;
    if row.master_secret.is_empty()
        || row.private_key_der_b64.is_empty()
        || row.jwk_x.is_empty()
        || row.jwk_y.is_empty()
        || row.kid.is_empty()
    {
        tracing::error!(
            "unified authentication platform is enabled but its signing material is missing"
        );
        return Err(text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Unified authentication platform signing material is not configured",
        ));
    }
    Ok(row)
}

async fn discovery(State(state): State<AppState>) -> Response {
    let settings = match load_enabled_settings(&state).await {
        Ok(settings) => settings,
        Err(response) => return response,
    };
    let issuer = runtime::issuer(&settings.public_url);
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth2/authorize"),
        "token_endpoint": format!("{issuer}/oauth2/token"),
        "jwks_uri": format!("{issuer}/oauth2/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["openid", "profile", "email", "phone", "address"],
        "token_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "client_secret_post"
        ],
        "code_challenge_methods_supported": ["S256"]
    }))
    .into_response()
}

async fn jwks(State(state): State<AppState>) -> Response {
    let settings = match load_enabled_settings(&state).await {
        Ok(settings) => settings,
        Err(response) => return response,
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

// ─── Authorize flow ────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Default)]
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

struct ResolvedClient {
    binding: auth_provider_binding::Model,
    provider: auth_provider::Model,
    secrets: BTreeMap<String, String>,
    config: Value,
    scopes: HashSet<String>,
}

async fn resolve_client(
    state: &AppState,
    client_id: &str,
) -> Result<ResolvedClient, Response> {
    let Some((kind, binding_id)) = runtime::parse_client_id(client_id) else {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "Unknown client_id",
        ));
    };
    let binding = auth_provider_binding::Entity::find_by_id(binding_id)
        .one(&state.db)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "unified authentication platform binding lookup failed");
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unified authentication platform unavailable",
            )
        })?
        .ok_or_else(|| {
            text_response(StatusCode::UNAUTHORIZED, "Unknown client_id")
        })?;
    if !binding.enabled || binding.consumer_kind != kind {
        return Err(text_response(
            StatusCode::UNAUTHORIZED,
            "Unknown client_id",
        ));
    }
    let provider = auth_provider::Entity::find_by_id(binding.provider_id)
        .one(&state.db)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "unified authentication platform provider lookup failed");
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unified authentication platform unavailable",
            )
        })?
        .ok_or_else(|| {
            text_response(StatusCode::UNAUTHORIZED, "Unknown client_id")
        })?;
    if !provider.enabled {
        return Err(text_response(
            StatusCode::UNAUTHORIZED,
            "Unknown client_id",
        ));
    }
    let Some(plugin) = plugin_for(&provider.kind) else {
        return Err(text_response(
            StatusCode::BAD_GATEWAY,
            "Unsupported identity provider kind",
        ));
    };
    let secrets = crate::auth_center::secrets::load_binding_secrets(
        &state.db,
        binding.id,
    )
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "unified authentication platform secrets lookup failed");
        text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Unified authentication platform unavailable",
        )
    })?;
    plugin
        .validate_provider_config(&provider.config)
        .map_err(|err| {
            tracing::error!(error = %err, "unified authentication platform provider config invalid");
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unified authentication platform misconfigured",
            )
        })?;
    let config = plugin
        .validate_binding_config(&binding.config, &secrets)
        .map_err(|err| {
            tracing::error!(error = %err, "unified authentication platform binding config invalid");
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unified authentication platform misconfigured",
            )
        })?;
    let scopes = config["scopes"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect::<HashSet<_>>()
        })
        .unwrap_or_default();
    Ok(ResolvedClient {
        binding,
        provider,
        secrets,
        config,
        scopes,
    })
}

fn redirect_uri_transport_ok(url: &url::Url) -> bool {
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => url
            .host_str()
            .is_some_and(crate::net_policy::is_loopback_host),
        _ => false,
    }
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

fn site_host_allowed(
    site_domain: &str,
    alternate_domains: &[String],
    host: &str,
) -> bool {
    host_matches_site_domain(site_domain, host)
        || alternate_domains
            .iter()
            .any(|pattern| host_matches_site_domain(pattern, host))
}

fn validate_site_redirect_uri(
    site_domain: &str,
    alternate_domains: &[String],
    configured_redirect_url: &str,
    redirect_path: &str,
    https_enabled: bool,
    redirect_uri: &str,
) -> Result<(), String> {
    if crate::auth::oidc_http::raw_url_has_whitespace_or_control(redirect_uri) {
        return Err("Site redirect_uri is invalid".to_string());
    }
    let parsed = url::Url::parse(redirect_uri)
        .map_err(|_| "Site redirect_uri is invalid".to_string())?;
    if crate::auth::oidc_http::url_has_userinfo(redirect_uri, &parsed) {
        return Err(
            "Site redirect_uri must not contain credentials".to_string()
        );
    }
    if parsed.fragment().is_some() {
        return Err("Site redirect_uri must not contain a fragment".to_string());
    }
    if !redirect_uri_transport_ok(&parsed) {
        return Err(
            "Site redirect_uri must use HTTPS (HTTP is only allowed for loopback)"
                .to_string(),
        );
    }
    if !configured_redirect_url.is_empty() {
        if crate::auth::oidc_http::raw_url_has_whitespace_or_control(
            configured_redirect_url,
        ) {
            return Err("Site redirect_url is invalid".to_string());
        }
        let configured = url::Url::parse(configured_redirect_url)
            .map_err(|_| "Site redirect_url is invalid".to_string())?;
        if crate::auth::oidc_http::url_has_userinfo(
            configured_redirect_url,
            &configured,
        ) {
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
        let Some(configured_host) = configured.host_str() else {
            return Err("Site redirect_url host is invalid".to_string());
        };
        if !site_host_allowed(site_domain, alternate_domains, configured_host) {
            return Err(
                "Site redirect_url host does not match the site domain"
                    .to_string(),
            );
        }
        if redirect_uri != configured_redirect_url {
            return Err(
                "Site redirect_uri does not exactly match the site redirect_url"
                    .to_string(),
            );
        }
        return Ok(());
    }
    let expected_scheme = if https_enabled { "https" } else { "http" };
    if parsed.scheme() != expected_scheme {
        return Err(
            "Site redirect_uri scheme does not match the site HTTPS setting"
                .to_string(),
        );
    }
    let Some(host) = parsed.host_str() else {
        return Err("Site redirect_uri host is invalid".to_string());
    };
    if !site_host_allowed(site_domain, alternate_domains, host) {
        return Err(
            "Site redirect_uri host does not match the site domain".to_string()
        );
    }
    if parsed.port().is_some() {
        return Err(
            "Site redirect_uri must not include an explicit port".to_string()
        );
    }
    if parsed.query().is_some() {
        return Err("Site redirect_uri must not contain a query".to_string());
    }
    if !redirect_path.starts_with('/') || parsed.path() != redirect_path {
        return Err(
            "Site redirect_uri path does not match the site redirect_path"
                .to_string(),
        );
    }
    Ok(())
}

async fn validate_consumer_redirect<C: ConnectionTrait>(
    state: &AppState,
    db: &C,
    binding: &auth_provider_binding::Model,
    redirect_uri: &str,
) -> Result<(), Response> {
    if crate::auth::oidc_http::raw_url_has_whitespace_or_control(redirect_uri) {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "Invalid redirect_uri",
        ));
    }
    let parsed = url::Url::parse(redirect_uri).map_err(|_| {
        text_response(StatusCode::BAD_REQUEST, "Invalid redirect_uri")
    })?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "Invalid redirect_uri scheme",
        ));
    }
    if crate::auth::oidc_http::url_has_userinfo(redirect_uri, &parsed) {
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
    let expected = match binding.consumer_kind.as_str() {
        "site" => {
            let Some(site_id) = binding.consumer_id else {
                return Err(text_response(
                    StatusCode::BAD_REQUEST,
                    "Site binding has no consumer_id",
                ));
            };
            let row = site_oidc::Entity::find()
                .filter(site_oidc::Column::SiteId.eq(site_id))
                .lock_shared()
                .one(db)
                .await
                .map_err(|err| {
                    tracing::error!(error = %err, "unified authentication platform site oidc lookup failed");
                    text_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Unified authentication platform unavailable",
                    )
                })?;
            let Some(oidc) = row else {
                return Err(text_response(
                    StatusCode::FORBIDDEN,
                    "Site does not have an OIDC configuration",
                ));
            };
            let site_row = site::Entity::find_by_id(site_id)
                .lock_shared()
                .one(db)
                .await
                .map_err(|err| {
                    tracing::error!(error = %err, "unified authentication platform site lookup failed");
                    text_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Unified authentication platform unavailable",
                    )
                })?;
            let Some(site) = site_row else {
                return Err(text_response(
                    StatusCode::FORBIDDEN,
                    "Site not found",
                ));
            };
            let https_enabled = if oidc.redirect_url.is_empty() {
                let ssl = site_ssl::Entity::find()
                    .filter(site_ssl::Column::SiteId.eq(site_id))
                    .lock_shared()
                    .one(db)
                    .await
                    .map_err(|err| {
                        tracing::error!(error = %err, "unified authentication platform site ssl lookup failed");
                        text_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Unified authentication platform unavailable",
                        )
                    })?;
                ssl.is_some_and(|row| row.https_enabled)
            } else {
                true
            };
            validate_site_redirect_uri(
                &site.domain,
                &site.alternate_domains,
                &oidc.redirect_url,
                &oidc.redirect_path,
                https_enabled,
                redirect_uri,
            )
            .map_err(|message| {
                text_response(StatusCode::BAD_REQUEST, &message)
            })?;
            return Ok(());
        },
        "console" => {
            let base = state
                .config
                .public_url
                .as_deref()
                .or(state.config.passkey_origin.as_deref())
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| value.trim_end_matches('/'))
                .ok_or_else(|| {
                    text_response(
                        StatusCode::FORBIDDEN,
                        "Console public URL is not configured",
                    )
                })?;
            format!("{base}/api/v1/auth/oidc/{}/callback", binding.id)
        },
        "portal" => {
            let row = instance_setting::Entity::find_by_id("unified_auth")
                .lock_shared()
                .one(db)
                .await
                .map_err(|err| {
                    tracing::error!(error = %err, "unified authentication platform portal settings lookup failed");
                    text_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Unified authentication platform unavailable",
                    )
                })?;
            let Some(row) = row else {
                return Err(text_response(
                    StatusCode::FORBIDDEN,
                    "Portal public URL is not configured",
                ));
            };
            let parsed_settings: Value = serde_json::from_str(&row.value)
                .map_err(|_| {
                    text_response(
                        StatusCode::FORBIDDEN,
                        "Portal public URL is not configured",
                    )
                })?;
            let base = parsed_settings
                .get("public_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| value.trim_end_matches('/'))
                .ok_or_else(|| {
                    text_response(
                        StatusCode::FORBIDDEN,
                        "Portal public URL is not configured",
                    )
                })?;
            format!("{base}/login/oidc/callback")
        },
        _ => {
            return Err(text_response(
                StatusCode::BAD_REQUEST,
                "Unsupported consumer kind",
            ));
        },
    };
    if redirect_uri != expected {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "redirect_uri does not exactly match the consumer configuration",
        ));
    }
    Ok(())
}

fn parse_requested_scopes(
    raw: &str,
    allowed: &HashSet<String>,
) -> Result<Vec<String>, String> {
    let mut scopes = Vec::new();
    for token in raw.split_whitespace() {
        if !allowed.contains(token) {
            return Err(format!("unsupported scope '{token}'"));
        }
        if !scopes.contains(&token.to_string()) {
            scopes.push(token.to_string());
        }
    }
    if !scopes.contains(&"openid".to_string()) {
        return Err("openid scope is required".to_string());
    }
    Ok(scopes)
}

fn verify_pkce_s256(verifier: &str, challenge: &str) -> bool {
    if !(43..=128).contains(&verifier.len()) {
        return false;
    }
    let valid_chars = verifier.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~')
    });
    if !valid_chars {
        return false;
    }
    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    runtime::constant_time_eq(computed.as_bytes(), challenge.as_bytes())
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

fn cookie_prefix(settings: &auth_center_setting::Model) -> &'static str {
    if settings.public_url.starts_with("https://") {
        "__Host-"
    } else {
        ""
    }
}

fn state_cookie_name(
    state: &str,
    settings: &auth_center_setting::Model,
) -> String {
    let tag = runtime::sha256_hex(state);
    format!("{}{}_{}", cookie_prefix(settings), STATE_COOKIE_BASE, tag)
}

fn state_cookie(
    settings: &auth_center_setting::Model,
    name: &str,
    value: &str,
    max_age: i64,
) -> String {
    let secure = if settings.public_url.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    )
}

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

fn append_cookie(response: &mut Response, cookie: &str) {
    if let Ok(value) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

fn clear_state_cookie(
    mut response: Response,
    settings: &auth_center_setting::Model,
    state: &str,
) -> Response {
    let name = state_cookie_name(state, settings);
    let clear = state_cookie(settings, &name, "", 0);
    append_cookie(&mut response, &clear);
    response
}

async fn authorize(
    State(state): State<AppState>,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    let settings = match load_enabled_settings(&state).await {
        Ok(settings) => settings,
        Err(response) => return response,
    };
    if query.response_type != "code" {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Only response_type=code is supported",
        );
    }
    if query.code_challenge.is_empty() || query.code_challenge_method != "S256"
    {
        return text_response(
            StatusCode::BAD_REQUEST,
            "PKCE S256 code_challenge is required",
        );
    }
    let client = match resolve_client(&state, &query.client_id).await {
        Ok(client) => client,
        Err(response) => return response,
    };
    if let Err(response) = validate_consumer_redirect(
        &state,
        &state.db,
        &client.binding,
        &query.redirect_uri,
    )
    .await
    {
        return response;
    }
    let scopes = match parse_requested_scopes(&query.scope, &client.scopes) {
        Ok(scopes) => scopes,
        Err(message) => {
            return text_response(StatusCode::BAD_REQUEST, &message);
        },
    };
    let Some(plugin) = plugin_for(&client.provider.kind) else {
        return text_response(
            StatusCode::BAD_GATEWAY,
            "Unsupported identity provider kind",
        );
    };
    if plugin.login_mode() == LoginMode::CredentialsForm {
        let flow_token = match runtime::random_token(32) {
            Ok(value) => value,
            Err(_) => return internal_error(),
        };
        let state_hash = runtime::sha256_hex(&flow_token);
        let now = Utc::now();
        let flow = auth_center_flow::ActiveModel {
            state_hash: Set(state_hash),
            binding_id: Set(client.binding.id),
            settings_version: Set(settings.config_version),
            provider_version: Set(client.provider.config_version),
            binding_version: Set(client.binding.config_version),
            processing_at: Set(None),
            nonce: Set(query.nonce.clone()),
            pkce_verifier: Set(String::new()),
            redirect_uri: Set(query.redirect_uri.clone()),
            client_id: Set(query.client_id.clone()),
            next: Set(String::new()),
            link_user_id: Set(None),
            scope: Set(scopes.join(" ")),
            code_challenge: Set(query.code_challenge.clone()),
            upstream_nonce: Set(String::new()),
            downstream_state: Set(query.state.clone()),
            created_at: Set(now),
            expires_at: Set(now + Duration::seconds(FLOW_TTL_SECONDS)),
        }
        .insert(&state.db)
        .await;
        if let Err(err) = flow {
            tracing::error!(error = %err, "unified authentication platform flow insert failed");
            return internal_error();
        }
        let cookie_name = state_cookie_name(&flow_token, &settings);
        let cookie = state_cookie(
            &settings,
            &cookie_name,
            &flow_token,
            FLOW_TTL_SECONDS,
        );
        let login_url = format!(
            "{}/login?flow={}",
            runtime::issuer(&settings.public_url),
            urlencoding::encode(&flow_token)
        );
        let mut response = Redirect::to(&login_url).into_response();
        append_cookie(&mut response, &cookie);
        return response;
    }
    let upstream_state = match runtime::random_token(32) {
        Ok(value) => value,
        Err(_) => {
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    let upstream_nonce = match runtime::random_token(24) {
        Ok(value) => value,
        Err(_) => {
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    let callback_uri = runtime::callback_uri(&settings.public_url);
    let start = match plugin
        .start_login(
            &client.provider.config,
            &client.config,
            &client.secrets,
            &StartLoginContext {
                redirect_uri: &callback_uri,
                state: &upstream_state,
                nonce: &upstream_nonce,
            },
        )
        .await
    {
        Ok(start) => start,
        Err(err) => {
            let error = sanitize_log_value(&err);
            tracing::warn!(%error, "unified authentication platform provider login start failed");
            return text_response(
                StatusCode::BAD_GATEWAY,
                "Identity provider login failed",
            );
        },
    };
    let state_hash = runtime::sha256_hex(&upstream_state);
    let now = Utc::now();
    let flow = auth_center_flow::ActiveModel {
        state_hash: Set(state_hash.clone()),
        binding_id: Set(client.binding.id),
        settings_version: Set(settings.config_version),
        provider_version: Set(client.provider.config_version),
        binding_version: Set(client.binding.config_version),
        processing_at: Set(None),
        nonce: Set(query.nonce.clone()),
        pkce_verifier: Set(start.pkce_verifier.unwrap_or_default()),
        redirect_uri: Set(query.redirect_uri.clone()),
        client_id: Set(query.client_id.clone()),
        next: Set(String::new()),
        link_user_id: Set(None),
        scope: Set(scopes.join(" ")),
        code_challenge: Set(query.code_challenge.clone()),
        upstream_nonce: Set(upstream_nonce),
        downstream_state: Set(query.state.clone()),
        created_at: Set(now),
        expires_at: Set(now + Duration::seconds(FLOW_TTL_SECONDS)),
    }
    .insert(&state.db)
    .await;
    if let Err(err) = flow {
        tracing::error!(error = %err, "unified authentication platform flow insert failed");
        return text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal error",
        );
    }
    let cookie_name = state_cookie_name(&upstream_state, &settings);
    let cookie = state_cookie(
        &settings,
        &cookie_name,
        &upstream_state,
        FLOW_TTL_SECONDS,
    );
    let mut response = Redirect::to(&start.redirect_url).into_response();
    append_cookie(&mut response, &cookie);
    response
}

#[derive(Debug, Deserialize, Default)]
struct CallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Response {
    let settings = match load_enabled_settings(&state).await {
        Ok(settings) => settings,
        Err(response) => return response,
    };
    let state_value = query.state.clone();
    let response = callback_inner(&state, &settings, &headers, query).await;
    if let Some(state_value) = state_value {
        return clear_state_cookie(response, &settings, &state_value);
    }
    response
}

async fn callback_inner(
    state: &AppState,
    settings: &auth_center_setting::Model,
    headers: &HeaderMap,
    query: CallbackQuery,
) -> Response {
    if let Some(error) = query.error {
        let error = sanitize_log_value(&error);
        tracing::warn!(%error, "unified authentication platform upstream provider returned error");
        return text_response(
            StatusCode::BAD_REQUEST,
            "Identity provider login was not completed",
        );
    }
    let (Some(code), Some(state_value)) = (query.code, query.state) else {
        return text_response(StatusCode::BAD_REQUEST, "Missing code or state");
    };
    let cookie_name = state_cookie_name(&state_value, settings);
    let Some(cookie_state) = cookie_value(headers, &cookie_name) else {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Missing login state cookie",
        );
    };
    if !runtime::constant_time_eq(
        cookie_state.as_bytes(),
        state_value.as_bytes(),
    ) {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Login state does not match",
        );
    }
    let state_hash = runtime::sha256_hex(&state_value);
    let row = match auth_center_flow::Entity::find_by_id(state_hash.clone())
        .one(&state.db)
        .await
    {
        Ok(Some(row)) => row,
        _ => {
            return text_response(
                StatusCode::BAD_REQUEST,
                "Unknown login state",
            );
        },
    };
    if row.expires_at <= Utc::now() {
        return text_response(StatusCode::BAD_REQUEST, "Expired login state");
    }
    let claimed = state
        .db
        .execute(sea_orm::Statement::from_sql_and_values(
            state.db.get_database_backend(),
            "UPDATE auth_center_flows SET processing_at = now() \
             WHERE state_hash = $1 AND processing_at IS NULL AND expires_at > now()",
            [state_hash.clone().into()],
        ))
        .await;
    match claimed {
        Ok(result) if result.rows_affected() == 1 => {},
        Ok(_) => {
            return text_response(
                StatusCode::BAD_REQUEST,
                "Login state already used",
            );
        },
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform flow claim failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    }
    if row.settings_version != settings.config_version {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Login state is no longer valid",
        );
    }
    let binding = match auth_provider_binding::Entity::find_by_id(
        row.binding_id,
    )
    .one(&state.db)
    .await
    {
        Ok(Some(binding)) if binding.enabled => binding,
        Ok(_) => {
            return text_response(
                StatusCode::FORBIDDEN,
                "Consumer binding is disabled",
            );
        },
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform binding lookup failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    let provider = match auth_provider::Entity::find_by_id(binding.provider_id)
        .one(&state.db)
        .await
    {
        Ok(Some(provider)) if provider.enabled => provider,
        Ok(_) => {
            return text_response(
                StatusCode::FORBIDDEN,
                "Identity provider is disabled",
            );
        },
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform provider lookup failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    if binding.config_version != row.binding_version
        || provider.config_version != row.provider_version
    {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Login state is no longer valid",
        );
    }
    if let Err(response) = validate_consumer_redirect(
        state,
        &state.db,
        &binding,
        &row.redirect_uri,
    )
    .await
    {
        if response.status() == StatusCode::INTERNAL_SERVER_ERROR {
            return response;
        }
        return text_response(
            StatusCode::BAD_REQUEST,
            "Consumer redirect_uri is no longer valid",
        );
    }
    let Some(plugin) = plugin_for(&provider.kind) else {
        return text_response(
            StatusCode::BAD_GATEWAY,
            "Unsupported identity provider kind",
        );
    };
    let secrets = match crate::auth_center::secrets::load_binding_secrets(
        &state.db, binding.id,
    )
    .await
    {
        Ok(secrets) => secrets,
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform secrets lookup failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    let normalized = match plugin
        .validate_binding_config(&binding.config, &secrets)
    {
        Ok(config) => config,
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform binding config invalid");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Identity provider misconfigured",
            );
        },
    };
    let callback_uri = runtime::callback_uri(&settings.public_url);
    let identity = match plugin
        .complete_login(
            &provider.config,
            &normalized,
            &secrets,
            &LoginCallbackContext {
                code: &code,
                redirect_uri: &callback_uri,
                nonce: &row.upstream_nonce,
                pkce_verifier: &row.pkce_verifier,
            },
        )
        .await
    {
        Ok(identity) => identity,
        Err(err) => {
            let error = sanitize_log_value(&err);
            tracing::warn!(%error, "unified authentication platform provider login failed");
            return text_response(
                StatusCode::BAD_GATEWAY,
                "Identity provider login failed",
            );
        },
    };
    finish_login_flow(
        state,
        &binding,
        &provider,
        &normalized,
        &row,
        identity,
        false,
    )
    .await
}

fn login_state_invalid() -> Response {
    text_response(StatusCode::BAD_REQUEST, "Login state is no longer valid")
}

fn internal_error() -> Response {
    text_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
}

async fn finish_login_flow(
    state: &AppState,
    binding: &auth_provider_binding::Model,
    provider: &auth_provider::Model,
    normalized: &Value,
    flow: &auth_center_flow::Model,
    identity: ExternalIdentity,
    credential_form: bool,
) -> Response {
    let scopes: HashSet<String> =
        flow.scope.split_whitespace().map(str::to_string).collect();
    let extra_claims: Vec<String> = normalized["extra_claims"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let mut claims = filter_claims(&identity.claims, &scopes, &extra_claims);
    let subject = runtime::normalize_subject(
        &provider.kind,
        provider.id,
        identity.issuer.as_deref(),
        &identity.subject,
    );
    claims.insert("sub".to_string(), Value::String(subject));
    let code_value = match runtime::random_token(32) {
        Ok(value) => value,
        Err(_) => return internal_error(),
    };
    let code_hash = runtime::sha256_hex(&code_value);
    let now = Utc::now();
    let txn = match state.db.begin().await {
        Ok(txn) => txn,
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform code transaction failed");
            return internal_error();
        },
    };
    // Lock consumer configuration first (shared) so the order matches site
    // deletion (site -> binding/flow) and cannot deadlock with it.
    if let Err(response) =
        validate_consumer_redirect(state, &txn, binding, &flow.redirect_uri)
            .await
    {
        if response.status() == StatusCode::INTERNAL_SERVER_ERROR {
            return response;
        }
        return text_response(
            StatusCode::BAD_REQUEST,
            "Consumer redirect_uri is no longer valid",
        );
    }
    // Lock order: consumer config -> settings (shared) -> provider -> binding
    // -> flow, so admin updates and code issuance serialize without blocking
    // unrelated logins on the singleton settings row.
    let current_settings = match auth_center_setting::Entity::find_by_id(1)
        .lock_shared()
        .one(&txn)
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return login_state_invalid(),
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform settings lock failed");
            return internal_error();
        },
    };
    if !current_settings.enabled
        || current_settings.public_url.trim().is_empty()
    {
        return login_state_invalid();
    }
    let current_provider = match auth_provider::Entity::find_by_id(provider.id)
        .lock_exclusive()
        .one(&txn)
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return login_state_invalid(),
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform provider lock failed");
            return internal_error();
        },
    };
    if !current_provider.enabled {
        return login_state_invalid();
    }
    let current_binding = match auth_provider_binding::Entity::find_by_id(
        binding.id,
    )
    .lock_exclusive()
    .one(&txn)
    .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return login_state_invalid(),
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform binding lock failed");
            return internal_error();
        },
    };
    if !current_binding.enabled
        || current_binding.provider_id != current_provider.id
    {
        return login_state_invalid();
    }
    let current_flow = match auth_center_flow::Entity::find_by_id(
        flow.state_hash.clone(),
    )
    .lock_exclusive()
    .one(&txn)
    .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return login_state_invalid(),
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform flow lock failed");
            return internal_error();
        },
    };
    if current_flow.processing_at.is_none()
        || current_flow.expires_at <= now
        || current_flow.binding_id != current_binding.id
        || current_flow.settings_version != current_settings.config_version
        || current_flow.provider_version != current_provider.config_version
        || current_flow.binding_version != current_binding.config_version
    {
        return login_state_invalid();
    }
    if let Err(err) =
        auth_center_flow::Entity::delete_by_id(current_flow.state_hash.clone())
            .exec(&txn)
            .await
    {
        tracing::error!(error = %err, "unified authentication platform flow delete failed");
        return internal_error();
    }
    let inserted = auth_center_code::ActiveModel {
        code_hash: Set(code_hash),
        binding_id: Set(current_binding.id),
        settings_version: Set(current_flow.settings_version),
        provider_version: Set(current_flow.provider_version),
        binding_version: Set(current_flow.binding_version),
        client_id: Set(current_flow.client_id.clone()),
        redirect_uri: Set(current_flow.redirect_uri.clone()),
        nonce: Set(current_flow.nonce.clone()),
        code_challenge: Set(current_flow.code_challenge.clone()),
        identity_claims: Set(Value::Object(claims)),
        created_at: Set(now),
        expires_at: Set(now + Duration::seconds(CODE_TTL_SECONDS)),
        used_at: Set(None),
    }
    .insert(&txn)
    .await;
    if let Err(err) = inserted {
        tracing::error!(error = %err, "unified authentication platform code insert failed");
        return internal_error();
    }
    if let Err(err) = txn.commit().await {
        tracing::error!(error = %err, "unified authentication platform code commit failed");
        return internal_error();
    }
    let Ok(mut redirect) = url::Url::parse(&current_flow.redirect_uri) else {
        return text_response(StatusCode::BAD_REQUEST, "Invalid redirect_uri");
    };
    {
        let mut pairs = redirect.query_pairs_mut();
        pairs.append_pair("code", &code_value);
        if !current_flow.downstream_state.is_empty() {
            pairs.append_pair("state", &current_flow.downstream_state);
        }
    }
    if credential_form {
        return html_response(
            StatusCode::OK,
            render_callback_bridge(redirect.as_str()),
        );
    }
    let mut response = Redirect::to(redirect.as_str()).into_response();
    apply_no_store_headers(&mut response);
    response
}

// ─── Credential form (LDAP) ────────────────────────────────────────────────

#[derive(Debug, Deserialize, Default)]
struct LoginQuery {
    #[serde(default)]
    flow: Option<String>,
}

#[derive(Deserialize, Default)]
struct LoginForm {
    #[serde(default)]
    flow: String,
    #[serde(default)]
    csrf_token: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
}

struct CredentialFlow {
    plugin: &'static dyn crate::auth_center::AuthProviderPlugin,
    binding: auth_provider_binding::Model,
    provider: auth_provider::Model,
    secrets: BTreeMap<String, String>,
    normalized: Value,
    flow: auth_center_flow::Model,
}

async fn load_credential_flow(
    state: &AppState,
    settings: &auth_center_setting::Model,
    headers: &HeaderMap,
    flow_token: &str,
) -> Result<CredentialFlow, Response> {
    let cookie_name = state_cookie_name(flow_token, settings);
    let Some(cookie_state) = cookie_value(headers, &cookie_name) else {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "Missing login state cookie",
        ));
    };
    if !runtime::constant_time_eq(
        cookie_state.as_bytes(),
        flow_token.as_bytes(),
    ) {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "Login state does not match",
        ));
    }
    let state_hash = runtime::sha256_hex(flow_token);
    let flow = match auth_center_flow::Entity::find_by_id(state_hash)
        .one(&state.db)
        .await
    {
        Ok(Some(flow)) if flow.expires_at > Utc::now() => flow,
        Ok(_) => {
            return Err(text_response(
                StatusCode::BAD_REQUEST,
                "Unknown or expired login state",
            ));
        },
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform flow lookup failed");
            return Err(internal_error());
        },
    };
    if flow.processing_at.is_some() {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "Login state already used",
        ));
    }
    let binding = match auth_provider_binding::Entity::find_by_id(
        flow.binding_id,
    )
    .one(&state.db)
    .await
    {
        Ok(Some(binding)) if binding.enabled => binding,
        Ok(_) => {
            return Err(text_response(
                StatusCode::FORBIDDEN,
                "Consumer binding is disabled",
            ));
        },
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform binding lookup failed");
            return Err(internal_error());
        },
    };
    let provider = match auth_provider::Entity::find_by_id(binding.provider_id)
        .one(&state.db)
        .await
    {
        Ok(Some(provider)) if provider.enabled => provider,
        Ok(_) => {
            return Err(text_response(
                StatusCode::FORBIDDEN,
                "Identity provider is disabled",
            ));
        },
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform provider lookup failed");
            return Err(internal_error());
        },
    };
    let Some(plugin) = plugin_for(&provider.kind) else {
        return Err(text_response(
            StatusCode::BAD_GATEWAY,
            "Unsupported identity provider kind",
        ));
    };
    if plugin.login_mode() != LoginMode::CredentialsForm {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "Identity provider does not use a credential form",
        ));
    }
    if flow.settings_version != settings.config_version
        || flow.provider_version != provider.config_version
        || flow.binding_version != binding.config_version
    {
        return Err(login_state_invalid());
    }
    let secrets = crate::auth_center::secrets::load_binding_secrets(
        &state.db,
        binding.id,
    )
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "unified authentication platform secrets lookup failed");
        internal_error()
    })?;
    plugin
        .validate_provider_config(&provider.config)
        .map_err(|err| {
            tracing::error!(error = %err, "unified authentication platform provider config invalid");
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Identity provider misconfigured",
            )
        })?;
    let normalized = plugin
        .validate_binding_config(&binding.config, &secrets)
        .map_err(|err| {
            tracing::error!(error = %err, "unified authentication platform binding config invalid");
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Identity provider misconfigured",
            )
        })?;
    if let Err(response) = validate_consumer_redirect(
        state,
        &state.db,
        &binding,
        &flow.redirect_uri,
    )
    .await
    {
        if response.status() == StatusCode::INTERNAL_SERVER_ERROR {
            return Err(response);
        }
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "Consumer redirect_uri is no longer valid",
        ));
    }
    Ok(CredentialFlow {
        plugin,
        binding,
        provider,
        secrets,
        normalized,
        flow,
    })
}

fn same_center_origin(
    headers: &HeaderMap,
    settings: &auth_center_setting::Model,
) -> bool {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .trim();
    if crate::auth::oidc_http::raw_url_has_whitespace_or_control(origin) {
        return false;
    }
    let Ok(origin_url) = url::Url::parse(origin) else {
        return false;
    };
    let expected_raw = settings.public_url.trim_end_matches('/');
    let Ok(expected) = url::Url::parse(expected_raw) else {
        return false;
    };
    if crate::auth::oidc_http::url_has_userinfo(origin, &origin_url)
        || crate::auth::oidc_http::url_has_userinfo(expected_raw, &expected)
        || origin_url.query().is_some()
        || origin_url.fragment().is_some()
        || (origin_url.path() != "/" && !origin_url.path().is_empty())
    {
        return false;
    }
    origin_url.origin() == expected.origin()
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
    let mut response = body.into_response();
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    apply_no_store_headers(&mut response);
    response
        .headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    response
}

fn render_consumer_context(
    binding: &auth_provider_binding::Model,
    redirect_uri: &str,
) -> String {
    let application = match binding.consumer_kind.as_str() {
        "console" => "PingWAF Console",
        "portal" => "PingWAF Portal",
        "site" => "PingWAF Site",
        _ => "PingWAF",
    };
    match url::Url::parse(redirect_uri)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
    {
        Some(host) => format!("{application} ({host})"),
        None => application.to_string(),
    }
}

/// Bridges a successful credential-form POST (a same-origin form submission)
/// to the cross-origin consumer callback. Under a strict `form-action 'self'`
/// CSP a form POST that directly answers 303 to another origin is blocked by
/// Chromium because the redirect belongs to the form submission navigation;
/// this same-origin HTML page continues with a normal meta-refresh navigation
/// that is not governed by form-action.
fn render_callback_bridge(target: &str) -> String {
    let escaped = html_escape(target);
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><meta http-equiv="refresh" content="0;url={escaped}"><title>Continue sign-in</title></head><body><p>Continuing sign-in…</p><p><a href="{escaped}">Continue</a></p></body></html>"#
    )
}

fn render_login_page(
    provider: &auth_provider::Model,
    flow_token: &str,
    error: &str,
    consumer_context: &str,
) -> String {
    let alert = if error.is_empty() {
        String::new()
    } else {
        format!(
            "<div class=\"alert\" role=\"alert\">{}</div>",
            html_escape(error)
        )
    };
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="origin"><title>PingWAF Sign in</title>
<style>body{{font-family:system-ui,sans-serif;background:#f6f7f9;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}}.card{{background:#fff;padding:2rem;border-radius:12px;box-shadow:0 8px 30px rgba(0,0,0,.08);width:min(92vw,380px)}}h1{{margin:0 0 .5rem;font-size:1.5rem}}.muted{{color:#667}}label{{display:block;margin:.8rem 0;font-size:.9rem}}input{{display:block;width:100%;box-sizing:border-box;padding:.55rem;margin-top:.25rem;border:1px solid #ccd;border-radius:6px}}button{{width:100%;padding:.65rem;margin-top:.6rem;border:0;border-radius:6px;background:#f05a28;color:#fff;font-weight:600;cursor:pointer}}.alert{{background:#fee;color:#a00;padding:.6rem;border-radius:6px;margin:.8rem 0}}</style></head>
<body><main class="card"><h1>Sign in</h1><p class="muted">{consumer}</p><p class="muted">{provider}</p>{alert}<form method="post" action="/auth-center/login">
<input type="hidden" name="flow" value="{flow}">
<input type="hidden" name="csrf_token" value="{flow}">
<label>Username<input name="username" type="text" autocomplete="username" required></label>
<label>Password<input name="password" type="password" autocomplete="current-password" required></label>
<button type="submit">Sign in</button>
</form></main></body></html>"#,
        consumer = html_escape(consumer_context),
        provider = html_escape(&provider.name),
        alert = alert,
        flow = html_escape(flow_token)
    )
}

async fn login_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Response {
    let settings = match load_enabled_settings(&state).await {
        Ok(settings) => settings,
        Err(response) => return response,
    };
    let Some(flow_token) = query
        .flow
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return text_response(StatusCode::BAD_REQUEST, "Missing login flow");
    };
    let loaded =
        match load_credential_flow(&state, &settings, &headers, flow_token)
            .await
        {
            Ok(loaded) => loaded,
            Err(response) => return response,
        };
    let context =
        render_consumer_context(&loaded.binding, &loaded.flow.redirect_uri);
    let html = render_login_page(&loaded.provider, flow_token, "", &context);
    html_response(StatusCode::OK, html)
}

async fn login_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let settings = match load_enabled_settings(&state).await {
        Ok(settings) => settings,
        Err(response) => return response,
    };
    if !same_center_origin(&headers, &settings) {
        return text_response(StatusCode::FORBIDDEN, "Invalid request origin");
    }
    if form.flow.trim().is_empty()
        || !runtime::constant_time_eq(
            form.csrf_token.as_bytes(),
            form.flow.as_bytes(),
        )
    {
        return text_response(StatusCode::FORBIDDEN, "Invalid request");
    }
    let flow_token = form.flow.trim();
    let loaded =
        match load_credential_flow(&state, &settings, &headers, flow_token)
            .await
        {
            Ok(loaded) => loaded,
            Err(response) => return response,
        };
    let context =
        render_consumer_context(&loaded.binding, &loaded.flow.redirect_uri);
    let username = form.username.trim();
    if username.is_empty()
        || form.password.is_empty()
        || username.len() > MAX_CREDENTIAL_USERNAME_BYTES
        || form.password.len() > MAX_CREDENTIAL_PASSWORD_BYTES
    {
        return html_response(
            StatusCode::UNAUTHORIZED,
            render_login_page(
                &loaded.provider,
                flow_token,
                "Invalid username or password",
                &context,
            ),
        );
    }
    let identity = match loaded
        .plugin
        .authenticate_credentials(
            &loaded.provider.config,
            &loaded.normalized,
            &loaded.secrets,
            username,
            &form.password,
        )
        .await
    {
        Ok(identity) => identity,
        Err(CredentialAuthError::InvalidCredentials) => {
            tracing::debug!(
                binding_id = %loaded.binding.id,
                "unified authentication platform credential login rejected"
            );
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            return html_response(
                StatusCode::UNAUTHORIZED,
                render_login_page(
                    &loaded.provider,
                    flow_token,
                    "Invalid username or password",
                    &context,
                ),
            );
        },
        Err(CredentialAuthError::Unavailable(err)) => {
            let error = sanitize_log_value(&err);
            tracing::warn!(
                %error,
                binding_id = %loaded.binding.id,
                "unified authentication platform credential provider unavailable"
            );
            return text_response(
                StatusCode::BAD_GATEWAY,
                "Identity provider unavailable",
            );
        },
    };
    let state_hash = runtime::sha256_hex(flow_token);
    let claimed = state
        .db
        .execute(sea_orm::Statement::from_sql_and_values(
            state.db.get_database_backend(),
            "UPDATE auth_center_flows SET processing_at = now() \
             WHERE state_hash = $1 AND processing_at IS NULL AND expires_at > now()",
            [state_hash.into()],
        ))
        .await;
    match claimed {
        Ok(result) if result.rows_affected() == 1 => {},
        Ok(_) => {
            return text_response(
                StatusCode::BAD_REQUEST,
                "Login state already used",
            );
        },
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform flow claim failed");
            return internal_error();
        },
    }
    let response = finish_login_flow(
        &state,
        &loaded.binding,
        &loaded.provider,
        &loaded.normalized,
        &loaded.flow,
        identity,
        true,
    )
    .await;
    clear_state_cookie(response, &settings, flow_token)
}

// ─── Token endpoint ────────────────────────────────────────────────────────

#[derive(Deserialize, Default)]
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
    let settings = match load_enabled_settings(&state).await {
        Ok(settings) => settings,
        Err(response) => return response,
    };
    if form.grant_type != "authorization_code" || form.code.is_empty() {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "Only authorization_code is supported",
        );
    }
    let (client_id, client_secret) =
        if let Some((id, secret)) = parse_basic_auth(&headers) {
            (id, secret)
        } else {
            (form.client_id.clone(), form.client_secret.clone())
        };
    let code_hash = runtime::sha256_hex(&form.code);
    let txn = match state.db.begin().await {
        Ok(txn) => txn,
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform token transaction failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    let locked_settings = match auth_center_setting::Entity::find_by_id(1)
        .lock_shared()
        .one(&txn)
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "Application authorization is no longer valid",
            );
        },
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform token settings lock failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    if !locked_settings.enabled
        || locked_settings.public_url.trim().is_empty()
        || locked_settings.config_version != settings.config_version
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Application authorization is no longer valid",
        );
    }
    let preview_code = match auth_center_code::Entity::find_by_id(
        code_hash.clone(),
    )
    .one(&txn)
    .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "Invalid authorization code",
            );
        },
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform token code lookup failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    if preview_code.expires_at <= Utc::now() || preview_code.used_at.is_some() {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Expired authorization code",
        );
    }
    let preview_binding = match auth_provider_binding::Entity::find_by_id(
        preview_code.binding_id,
    )
    .one(&txn)
    .await
    {
        Ok(Some(binding)) => binding,
        Ok(None) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "Application authorization is no longer valid",
            );
        },
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform token binding lookup failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    let provider_row = match auth_provider::Entity::find_by_id(
        preview_binding.provider_id,
    )
    .lock_exclusive()
    .one(&txn)
    .await
    {
        Ok(Some(provider)) => provider,
        Ok(None) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "Application authorization is no longer valid",
            );
        },
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform token provider lock failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    let binding = match auth_provider_binding::Entity::find_by_id(
        preview_binding.id,
    )
    .lock_exclusive()
    .one(&txn)
    .await
    {
        Ok(Some(binding)) => binding,
        Ok(None) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "Application authorization is no longer valid",
            );
        },
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform token binding lock failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    let row = match auth_center_code::Entity::find_by_id(code_hash.clone())
        .lock_exclusive()
        .one(&txn)
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "Invalid authorization code",
            );
        },
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform token code lock failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    if !provider_row.enabled
        || !binding.enabled
        || binding.provider_id != provider_row.id
        || row.binding_id != binding.id
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Application authorization is no longer valid",
        );
    }
    if row.expires_at <= Utc::now() || row.used_at.is_some() {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Expired authorization code",
        );
    }
    if row.settings_version != locked_settings.config_version
        || row.provider_version != provider_row.config_version
        || row.binding_version != binding.config_version
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Application authorization is no longer valid",
        );
    }
    let expected_client_id = runtime::client_id_for_model(&binding);
    let expected_secret =
        runtime::client_secret_for_binding(&settings.master_secret, binding.id);
    let valid_client_id = client_id == expected_client_id;
    let valid_secret = runtime::constant_time_eq(
        client_secret.as_bytes(),
        expected_secret.as_bytes(),
    );
    if row.client_id != expected_client_id || !valid_client_id || !valid_secret
    {
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Invalid client credentials",
        );
    }
    if form.redirect_uri != row.redirect_uri {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "redirect_uri mismatch",
        );
    }
    if form.code_verifier.is_empty() {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Missing code_verifier",
        );
    }
    if !verify_pkce_s256(&form.code_verifier, &row.code_challenge) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "PKCE verification failed",
        );
    }
    let private_der =
        match URL_SAFE_NO_PAD.decode(&settings.private_key_der_b64) {
            Ok(bytes) => bytes,
            Err(_) => {
                tracing::error!(
                    "unified authentication platform signing key is corrupt"
                );
                return oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "Token signing failed",
                );
            },
        };
    let signing_key = EncodingKey::from_ec_der(&private_der);
    let mut id_claims = match row.identity_claims {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    let issuer = runtime::issuer(&settings.public_url);
    id_claims.insert("iss".to_string(), Value::String(issuer));
    id_claims.insert("aud".to_string(), Value::String(client_id.clone()));
    id_claims.insert("iat".to_string(), json!(Utc::now().timestamp()));
    id_claims.insert(
        "exp".to_string(),
        json!((Utc::now() + Duration::hours(1)).timestamp()),
    );
    if !row.nonce.is_empty() {
        id_claims.insert("nonce".to_string(), Value::String(row.nonce));
    } else {
        id_claims.remove("nonce");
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
            tracing::error!(error = %err, "unified authentication platform token signing failed");
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Token signing failed",
            );
        },
    };
    let access_token = match runtime::random_token(32) {
        Ok(token) => token,
        Err(_) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Token signing failed",
            );
        },
    };
    let consumed = txn
        .execute(sea_orm::Statement::from_sql_and_values(
            state.db.get_database_backend(),
            "UPDATE auth_center_codes SET used_at = now() \
             WHERE code_hash = $1 AND used_at IS NULL AND expires_at > now()",
            [code_hash.into()],
        ))
        .await;
    match consumed {
        Ok(result) if result.rows_affected() == 1 => {},
        Ok(_) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "Authorization code already used",
            );
        },
        Err(err) => {
            tracing::error!(error = %err, "unified authentication platform code consume failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    }
    if let Err(err) = txn.commit().await {
        tracing::error!(error = %err, "unified authentication platform token commit failed");
        return text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal error",
        );
    }
    let mut response = Json(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 3600,
        "id_token": id_token
    }))
    .into_response();
    apply_no_store_headers(&mut response);
    response
}

fn filter_claims(
    claims: &Map<String, Value>,
    scopes: &HashSet<String>,
    extra: &[String],
) -> Map<String, Value> {
    let mut allowed: HashSet<String> =
        ["sub".to_string()].into_iter().collect();
    if scopes.contains("profile") {
        for claim in [
            "name",
            "family_name",
            "given_name",
            "middle_name",
            "nickname",
            "preferred_username",
            "profile",
            "picture",
            "website",
            "gender",
            "birthdate",
            "zoneinfo",
            "locale",
            "updated_at",
        ] {
            allowed.insert(claim.to_string());
        }
    }
    if scopes.contains("email") {
        allowed.insert("email".to_string());
        allowed.insert("email_verified".to_string());
    }
    if scopes.contains("phone") {
        allowed.insert("phone_number".to_string());
        allowed.insert("phone_number_verified".to_string());
    }
    if scopes.contains("address") {
        allowed.insert("address".to_string());
    }
    for claim in extra {
        allowed.insert(claim.clone());
    }
    let mut filtered = Map::new();
    for (name, value) in claims {
        if allowed.contains(name) {
            filtered.insert(name.clone(), value.clone());
        }
    }
    filtered
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requested_scopes_require_openid_and_configured_scopes() {
        let allowed: HashSet<String> = ["openid", "email", "profile"]
            .into_iter()
            .map(str::to_string)
            .collect();
        assert_eq!(
            parse_requested_scopes("openid email email", &allowed).unwrap(),
            vec!["openid".to_string(), "email".to_string()]
        );
        assert!(parse_requested_scopes("email", &allowed)
            .unwrap_err()
            .contains("openid"));
        assert!(parse_requested_scopes("openid admin", &allowed)
            .unwrap_err()
            .contains("unsupported scope"));
    }

    #[test]
    fn claims_are_filtered_by_scope_and_extra_claims() {
        let claims = Map::from_iter([
            ("sub".to_string(), json!("alice")),
            ("email".to_string(), json!("a@example.com")),
            ("name".to_string(), json!("Alice")),
            ("groups".to_string(), json!(["admins"])),
            ("secret".to_string(), json!("hidden")),
        ]);
        let scopes: HashSet<String> = ["openid", "email"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let filtered = filter_claims(&claims, &scopes, &["groups".to_string()]);
        assert_eq!(filtered.get("sub"), Some(&json!("alice")));
        assert_eq!(filtered.get("email"), Some(&json!("a@example.com")));
        assert_eq!(filtered.get("groups"), Some(&json!(["admins"])));
        assert!(!filtered.contains_key("name"));
        assert!(!filtered.contains_key("secret"));
    }

    #[test]
    fn pkce_s256_verification_matches_runtime_hashes() {
        let verifier = "a".repeat(43);
        let challenge =
            URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert!(verify_pkce_s256(&verifier, &challenge));
        assert!(!verify_pkce_s256("other", &challenge));
        assert!(!verify_pkce_s256(&verifier, ""));
        let too_short = "short-verifier";
        let short_challenge =
            URL_SAFE_NO_PAD.encode(Sha256::digest(too_short.as_bytes()));
        assert!(!verify_pkce_s256(too_short, &short_challenge));
        let long_verifier = "a".repeat(129);
        let long_challenge =
            URL_SAFE_NO_PAD.encode(Sha256::digest(long_verifier.as_bytes()));
        assert!(!verify_pkce_s256(&long_verifier, &long_challenge));
        let invalid_chars = format!("{}!", "a".repeat(42));
        let invalid_challenge =
            URL_SAFE_NO_PAD.encode(Sha256::digest(invalid_chars.as_bytes()));
        assert!(!verify_pkce_s256(&invalid_chars, &invalid_challenge));
    }

    #[test]
    fn site_redirect_uri_matches_configured_site_domain_only() {
        let alternate = vec!["alt.example.com".to_string()];
        let validate = |redirect_uri: &str| {
            validate_site_redirect_uri(
                "app.example.com",
                &alternate,
                "",
                "/oauth2/callback",
                true,
                redirect_uri,
            )
        };
        assert!(validate("https://app.example.com/oauth2/callback").is_ok());
        assert!(validate("https://alt.example.com/oauth2/callback").is_ok());
        for rejected in [
            "https://attacker.example.com/oauth2/callback",
            "https://sub.app.example.com/oauth2/callback",
            "https://app.example.com:8443/oauth2/callback",
            "https://app.example.com/oauth2/other",
            "http://app.example.com/oauth2/callback",
            "https://app.example.com/oauth2/callback?next=https://evil.test",
            "https://app.example.com.evil.test/oauth2/callback",
            "https://@app.example.com/oauth2/callback",
            "https://app.example.com/oauth2/callback\n",
        ] {
            assert!(
                validate(rejected).is_err(),
                "expected redirect_uri to be rejected: {rejected}"
            );
        }
        assert!(validate_site_redirect_uri(
            "127.0.0.1",
            &[],
            "",
            "/cb",
            false,
            "http://127.0.0.1/cb",
        )
        .is_ok());
    }

    #[test]
    fn site_redirect_uri_supports_wildcard_alternate_domains() {
        let alternate = vec!["*.example.com".to_string()];
        assert!(validate_site_redirect_uri(
            "app.example.com",
            &alternate,
            "",
            "/cb",
            true,
            "https://tenant.example.com/cb",
        )
        .is_ok());
        assert!(validate_site_redirect_uri(
            "app.example.com",
            &alternate,
            "",
            "/cb",
            true,
            "https://example.com/cb",
        )
        .is_err());
        assert!(validate_site_redirect_uri(
            "app.example.com",
            &alternate,
            "",
            "/cb",
            true,
            "https://evil-example.com/cb",
        )
        .is_err());
    }

    #[test]
    fn site_redirect_uri_explicit_url_requires_exact_match_and_site_host() {
        let configured = "https://app.example.com/oauth2/callback";
        assert!(validate_site_redirect_uri(
            "app.example.com",
            &[],
            configured,
            "/ignored",
            true,
            configured,
        )
        .is_ok());
        assert!(validate_site_redirect_uri(
            "app.example.com",
            &[],
            configured,
            "/ignored",
            true,
            "https://attacker.example.com/oauth2/callback",
        )
        .is_err());
        assert!(validate_site_redirect_uri(
            "app.example.com",
            &[],
            configured,
            "/ignored",
            true,
            "https://app.example.com:8443/oauth2/callback",
        )
        .is_err());
        assert!(validate_site_redirect_uri(
            "app.example.com",
            &[],
            "https://attacker.example.com/callback",
            "/ignored",
            true,
            "https://attacker.example.com/callback",
        )
        .is_err());
        assert!(validate_site_redirect_uri(
            "app.example.com",
            &[],
            "http://app.example.com/callback",
            "/ignored",
            true,
            "http://app.example.com/callback",
        )
        .is_err());
        assert!(validate_site_redirect_uri(
            "app.example.com",
            &[],
            "https://@app.example.com/oauth2/callback",
            "/ignored",
            true,
            "https://@app.example.com/oauth2/callback",
        )
        .is_err());
        assert!(validate_site_redirect_uri(
            "app.example.com",
            &[],
            configured,
            "/ignored",
            true,
            "https://@app.example.com/oauth2/callback",
        )
        .is_err());
    }

    #[test]
    fn center_origin_rejects_userinfo() {
        let settings = auth_center_setting::Model {
            id: 1,
            enabled: true,
            public_url: "https://auth.example.com".to_string(),
            master_secret: String::new(),
            private_key_der_b64: String::new(),
            jwk_x: String::new(),
            jwk_y: String::new(),
            kid: String::new(),
            config_version: 1,
            updated_at: Utc::now(),
        };
        let origin = |value: &str| {
            HeaderMap::from_iter([(
                header::ORIGIN,
                HeaderValue::from_str(value).unwrap(),
            )])
        };
        assert!(same_center_origin(
            &origin("https://auth.example.com"),
            &settings
        ));
        assert!(!same_center_origin(
            &origin("https://@auth.example.com"),
            &settings
        ));
        assert!(!same_center_origin(
            &origin("https://user@auth.example.com"),
            &settings
        ));
        assert!(!same_center_origin(
            &origin("https://evil.example.com"),
            &settings
        ));
    }

    #[test]
    fn basic_auth_parser_handles_url_encoded_credentials() {
        let headers = HeaderMap::from_iter([(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic Y2xpZW50OnMzY3JldA=="),
        )]);
        assert_eq!(
            parse_basic_auth(&headers),
            Some(("client".to_string(), "s3cret".to_string()))
        );
    }
    #[test]
    fn login_page_consumer_context_is_escaped() {
        let response = html_response(StatusCode::OK, "<html></html>".into());
        assert_eq!(
            response
                .headers()
                .get("referrer-policy")
                .and_then(|value| value.to_str().ok()),
            Some("no-referrer")
        );
        let csp = response
            .headers()
            .get("content-security-policy")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        assert!(
            csp.contains("form-action 'self';"),
            "login HTML must keep form-action restricted to self: {csp}"
        );
        assert!(
            !csp.contains("console.example.com"),
            "consumer callback origins must not be added to form-action: {csp}"
        );
        let binding = auth_provider_binding::Model {
            id: uuid::Uuid::new_v4(),
            provider_id: uuid::Uuid::new_v4(),
            consumer_kind: "console".into(),
            consumer_id: None,
            enabled: true,
            config: json!({}),
            config_version: 1,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let context = render_consumer_context(
            &binding,
            "https://console.example.com/api/v1/auth/oidc/x/callback",
        );
        assert_eq!(context, "PingWAF Console (console.example.com)");
        let provider = auth_provider::Model {
            id: uuid::Uuid::new_v4(),
            name: "Dex <script>".into(),
            kind: "oidc".into(),
            enabled: true,
            config: json!({}),
            config_version: 1,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let html = render_login_page(&provider, "flow-token", "", "<unsafe>");
        assert!(html.contains("&lt;unsafe&gt;"));
        assert!(html.contains("Dex &lt;script&gt;"));
        assert!(!html.contains("<unsafe>"));
        assert!(html.contains("action=\"/auth-center/login\""));
        assert!(html.contains("<meta name=\"referrer\" content=\"origin\">"));
        let bridge =
            render_callback_bridge("https://console.example.com/cb?a=1&b=2");
        assert!(bridge.contains("http-equiv=\"refresh\""));
        assert!(bridge.contains(
            "content=\"0;url=https://console.example.com/cb?a=1&amp;b=2\""
        ));
        assert!(bridge.contains("name=\"referrer\" content=\"no-referrer\""));
    }

    #[test]
    fn untrusted_log_values_are_sanitized_and_bounded() {
        assert_eq!(sanitize_log_value("invalid_client"), "invalid_client");
        assert_eq!(sanitize_log_value("bad\nvalue\r\t"), "bad?value??");
        let long = "x".repeat(MAX_LOG_FIELD_CHARS + 32);
        let sanitized = sanitize_log_value(&long);
        assert_eq!(sanitized.chars().count(), MAX_LOG_FIELD_CHARS + 3);
        assert!(sanitized.ends_with("..."));
    }
}
