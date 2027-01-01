//! Portal as an OIDC provider: metadata, JWKS, authorize and site validation.

use std::collections::HashSet;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use chrono::{Duration, Utc};
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::models::{
    oidc_provider, site, site_oidc, site_ssl, site_visitor, visitor_auth_state,
    visitor_site_grant,
};

use super::settings::{
    load_enabled_settings, redirect_uri_transport_ok, PortalSettings,
};
use super::web::{load_session, text_response};
use super::{
    random_token_or_error, sha256_hex, site_client_id, AuthCodePayload,
    BUILTIN_PROVIDER_ID, STATE_KIND_AUTH_CODE,
};

const OIDC_CODE_TTL_SECONDS: i64 = 120;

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

pub(super) async fn discovery(State(state): State<AppState>) -> Response {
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

pub(super) async fn jwks(State(state): State<AppState>) -> Response {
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
pub(super) struct AuthorizeQuery {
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
    if crate::auth::oidc_http::raw_url_has_whitespace_or_control(
        &query.redirect_uri,
    ) {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "Invalid redirect_uri",
        ));
    }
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
    if crate::auth::oidc_http::url_has_userinfo(&query.redirect_uri, &parsed) {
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

pub(super) async fn authorize(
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
        if session.provider_id != Some(provider.id)
            || session.provider_issuer.as_deref()
                != Some(provider.issuer.as_str())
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

#[cfg(test)]
mod tests {
    use super::*;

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
            "https://@app1.example.com/cb",
            "https",
            "app1.example.com",
            "/cb",
        )
        .is_err());
        assert!(expected_redirect_uri(
            "https://app1.example.com/cb\n",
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
}
