//! Portal login/logout pages and local visitor password authentication.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use axum::extract::{Form, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::api::state::AppState;
use crate::auth::password::verify_password_offloaded;
use crate::models::{site_visitor, visitor_auth_state};

use super::external_oidc::load_external_provider;
use super::settings::{
    load_enabled_settings, load_settings_or_default, PortalSettings,
};
use super::web::{
    cookie_value, create_session_cookie, html_response, load_session,
    portal_csrf_ok, portal_csrf_token, portal_origin_ok, safe_next,
    session_cookie, session_cookie_name, set_csrf_cookie_on, text_response,
    PortalSession,
};
use super::STATE_KIND_SESSION;

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub(super) async fn portal_not_found() -> Response {
    text_response(StatusCode::NOT_FOUND, "Not found")
}

pub(super) async fn root_page(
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

pub(super) async fn login_page(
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
pub(super) struct PasswordForm {
    #[serde(default)]
    email: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    next: String,
    #[serde(default)]
    csrf_token: String,
}

pub(super) async fn login_post(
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

#[derive(Debug, Deserialize)]
pub(super) struct LogoutForm {
    #[serde(default)]
    csrf_token: String,
}

pub(super) async fn logout(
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
