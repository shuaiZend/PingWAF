//! Portal as an OIDC relying party for one external identity provider.

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration, Utc};
use sea_orm::{ActiveModelTrait, EntityTrait, Set};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::auth::oidc::{self, OidcClientConfig};
use crate::models::{oidc_provider, visitor_auth_state};

use super::settings::{
    is_loopback_host, load_enabled_settings, redirect_uri_transport_ok,
    PortalSettings,
};
use super::web::{
    cookie_value, create_session_cookie, external_state_cookie,
    external_state_cookie_name, safe_next, text_response, PortalSession,
};
use super::{
    constant_time_eq, random_token_or_error, BUILTIN_PROVIDER_ID,
    STATE_KIND_OIDC_STATE,
};

const OIDC_STATE_TTL_SECONDS: i64 = 600;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ExternalOidcState {
    provider_id: Uuid,
    nonce: String,
    verifier: String,
    next: String,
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

pub(super) async fn load_external_provider(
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
pub(super) struct OidcStartQuery {
    #[serde(default)]
    next: Option<String>,
}

pub(super) async fn external_oidc_start(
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
pub(super) struct OidcCallbackQuery {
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

pub(super) async fn external_oidc_callback(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::oidc;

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
}
