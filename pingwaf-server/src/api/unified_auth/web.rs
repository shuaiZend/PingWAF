//! Portal browser/session primitives: cookies, CSRF, responses and session storage.

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use chrono::{Duration, Utc};
use sea_orm::{ActiveModelTrait, EntityTrait, Set};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::models::visitor_auth_state;

use super::settings::PortalSettings;
use super::{
    constant_time_eq, random_token, random_token_or_error, SESSION_COOKIE,
    STATE_KIND_SESSION,
};

const EXTERNAL_STATE_COOKIE: &str = "pingwaf_sso_oidc_state";
const CSRF_COOKIE: &str = "pingwaf_sso_csrf";
const SECURE_COOKIE_PREFIX: &str = "__Host-";
const CSRF_MAX_AGE_SECONDS: i64 = 12 * 3600;
const SESSION_TTL_SECONDS: i64 = 12 * 3600;

fn cookie_prefix(settings: &PortalSettings) -> &'static str {
    if settings.secure_cookie() {
        SECURE_COOKIE_PREFIX
    } else {
        ""
    }
}

pub(super) fn session_cookie_name(settings: &PortalSettings) -> String {
    format!("{}{}", cookie_prefix(settings), SESSION_COOKIE)
}

fn csrf_cookie_name(settings: &PortalSettings) -> String {
    format!("{}{}", cookie_prefix(settings), CSRF_COOKIE)
}

pub(super) fn external_state_cookie_name(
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct PortalSession {
    pub(super) kind: String,
    pub(super) visitor_id: Option<Uuid>,
    pub(super) token_version: Option<i64>,
    #[serde(default)]
    pub(super) provider_id: Option<Uuid>,
    #[serde(default)]
    pub(super) provider_issuer: Option<String>,
    pub(super) sub: String,
    pub(super) email: String,
    pub(super) name: String,
    pub(super) claims: Map<String, Value>,
}

pub(super) fn html_response(status: StatusCode, body: String) -> Response {
    let mut response = (status, Html(body)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

pub(super) fn text_response(status: StatusCode, body: &str) -> Response {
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

pub(super) fn safe_next(raw: Option<&str>) -> String {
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
        || crate::auth::oidc_http::url_has_userinfo(value, &parsed)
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
    if crate::auth::oidc_http::raw_url_has_whitespace_or_control(origin)
        || crate::auth::oidc_http::raw_url_has_whitespace_or_control(
            expected_issuer.trim(),
        )
    {
        return false;
    }
    let origin = origin.trim();
    let Ok(origin_url) = url::Url::parse(origin) else {
        return false;
    };
    let Ok(expected_url) = url::Url::parse(expected_issuer.trim()) else {
        return false;
    };
    if crate::auth::oidc_http::url_has_userinfo(origin, &origin_url)
        || crate::auth::oidc_http::url_has_userinfo(
            expected_issuer.trim(),
            &expected_url,
        )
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
pub(super) fn portal_csrf_token(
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

pub(super) fn portal_origin_ok(
    headers: &HeaderMap,
    settings: &PortalSettings,
) -> bool {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    same_portal_origin(origin, &settings.issuer())
}

pub(super) fn portal_csrf_ok(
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

pub(super) fn set_csrf_cookie_on(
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
pub(super) fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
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

pub(super) fn session_cookie(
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

pub(super) fn external_state_cookie(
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

pub(super) async fn create_session_cookie(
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

pub(super) async fn load_session(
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(!same_portal_origin(
            "https://@sso.pingwaf.local",
            "https://sso.pingwaf.local"
        ));
        assert!(!same_portal_origin(
            "https://user@sso.pingwaf.local",
            "https://sso.pingwaf.local"
        ));
        assert!(!same_portal_origin(
            "https://sso.pingwaf.local\n",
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
}
