//! Portal as an OIDC provider: token exchange, PKCE, client auth and signing.

use axum::extract::{Form, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{Duration, Utc};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::state::AppState;
use crate::models::{
    site_oidc, site_visitor, visitor_auth_state, visitor_site_grant,
};

use super::settings::load_enabled_settings;
use super::web::text_response;
use super::{
    constant_time_eq, random_token_or_error, sha256_hex, site_client_id,
    site_client_secret, AuthCodePayload, BUILTIN_PROVIDER_ID,
    STATE_KIND_AUTH_CODE,
};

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
pub(super) struct TokenForm {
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

pub(super) async fn token(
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
