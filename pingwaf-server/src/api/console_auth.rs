//! Console authentication policy and break-glass administration.
//!
//! The console has its own login policy, separate from any site's access
//! control: local password, Passkey and console-only OIDC can each be turned
//! off, and "only OIDC" is guarded by a local break-glass administrator plus at
//! least one working OIDC administrator identity.

use std::collections::HashSet;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, put};
use axum::{Json, Router};
use chrono::Utc;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, Set, Statement,
    TransactionTrait,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::auth::middleware::AdminUser;
use crate::auth_center::consumer as auth_center_consumer;
use crate::models::{
    auth_source, console_auth_center_identity, console_auth_setting,
    console_oidc_provider, console_role_mapping, console_user_identity, role,
    user,
};

/// Substituted for a stored console OIDC client secret in every API response.
pub const CONSOLE_OIDC_SECRET_MASK: &str = "***";
const MAX_PROVIDER_NAME: usize = 128;
const MAX_ISSUER: usize = 512;
const MAX_CLIENT_ID: usize = 255;
const MAX_CLIENT_SECRET: usize = 1024;
const MAX_SCOPES: usize = 32;
const MAX_SCOPE: usize = 128;
const MAX_CLAIM: usize = 256;
const MAX_MAPPING_VALUE: usize = 512;

/// Default policy used when the singleton row is absent (for example during a
/// test that builds a bare schema). Migration 000128 seeds the real row.
fn defaults() -> console_auth_setting::Model {
    console_auth_setting::Model {
        id: 1,
        password_enabled: true,
        passkey_enabled: true,
        oidc_enabled: false,
        updated_at: Utc::now(),
    }
}

/// Loads the singleton policy, creating the default row if a test or an
/// out-of-band restore removed it.
pub async fn load_settings(
    state: &AppState,
) -> Result<console_auth_setting::Model, ApiError> {
    if let Some(row) = console_auth_setting::Entity::find_by_id(1)
        .one(&state.db)
        .await?
    {
        return Ok(row);
    }
    let row = defaults();
    console_auth_setting::ActiveModel {
        id: Set(row.id),
        password_enabled: Set(row.password_enabled),
        passkey_enabled: Set(row.passkey_enabled),
        oidc_enabled: Set(row.oidc_enabled),
        updated_at: Set(row.updated_at),
    }
    .insert(&state.db)
    .await?;
    Ok(row)
}

/// Fixed PostgreSQL advisory transaction lock key shared by every write that
/// can change whether OIDC-only Console login still has a valid administrator
/// authentication path. All such paths acquire this lock first, inside their
/// transaction, before any row/table lock.
pub(crate) const CONSOLE_OIDC_POLICY_LOCK_KEY: i64 = 0x434f_4e53_4f4c_454f;

/// Acquires the shared Console OIDC-only advisory transaction lock. Must be
/// called inside a transaction; callers lock rows only afterwards.
pub(crate) async fn lock_console_oidc_policy_guard<C: ConnectionTrait>(
    conn: &C,
) -> Result<(), ApiError> {
    conn.execute(Statement::from_sql_and_values(
        conn.get_database_backend(),
        "SELECT pg_advisory_xact_lock($1)",
        [CONSOLE_OIDC_POLICY_LOCK_KEY.into()],
    ))
    .await?;
    Ok(())
}

/// The local administrator that may still sign in when local login is off.
pub async fn break_glass_admin(
    state: &AppState,
) -> Result<Option<user::Model>, ApiError> {
    break_glass_admin_with(&state.db).await
}

async fn break_glass_admin_with<C: ConnectionTrait>(
    conn: &C,
) -> Result<Option<user::Model>, ApiError> {
    Ok(user::Entity::find()
        .filter(user::Column::BreakGlass.eq(true))
        .filter(user::Column::Disabled.eq(false))
        .filter(user::Column::Role.eq(role::ADMIN))
        .filter(user::Column::AuthSource.eq(auth_source::LOCAL))
        .one(conn)
        .await?)
}

async fn legacy_oidc_admin_user_ids<C: ConnectionTrait>(
    conn: &C,
) -> Result<HashSet<uuid::Uuid>, ApiError> {
    let sql = "SELECT DISTINCT u.id AS user_id \
               FROM console_user_identities i \
               JOIN users u ON u.id = i.user_id \
               JOIN console_oidc_providers p ON p.id = i.provider_id \
               WHERE u.role = $1 AND u.disabled = false \
                 AND p.enabled = true";
    let rows = conn
        .query_all(Statement::from_sql_and_values(
            conn.get_database_backend(),
            sql,
            [role::ADMIN.into()],
        ))
        .await?;
    let mut ids = HashSet::with_capacity(rows.len());
    for row in rows {
        ids.insert(row.try_get::<uuid::Uuid>("", "user_id")?);
    }
    Ok(ids)
}

/// Number of distinct enabled administrators reachable through an active
/// OIDC administrator identity (legacy Console OIDC union Auth Center when
/// enabled). A user with identities from both paths counts once.
async fn oidc_admin_count_with<C: ConnectionTrait>(
    state: &AppState,
    conn: &C,
) -> Result<i64, ApiError> {
    let mut ids = legacy_oidc_admin_user_ids(conn).await?;
    if state.config.console_auth_center_enabled {
        let auth_center_ids =
            crate::auth_center::consumer::console_oidc_admin_user_ids(conn)
                .await
                .map_err(ApiError::internal_generic)?;
        ids.extend(auth_center_ids);
    }
    Ok(ids.len() as i64)
}

/// Number of enabled administrators reachable through an enabled console OIDC
/// identity. This is the second half of the "only OIDC" guard.
pub async fn oidc_admin_count(state: &AppState) -> Result<i64, ApiError> {
    oidc_admin_count_with(state, &state.db).await
}

/// Count enabled console OIDC login paths: legacy providers plus eligible
/// Auth Center Console bindings when the feature is enabled.
async fn enabled_provider_count_with<C: ConnectionTrait>(
    state: &AppState,
    conn: &C,
) -> Result<i64, ApiError> {
    let legacy = console_oidc_provider::Entity::find()
        .filter(console_oidc_provider::Column::Enabled.eq(true))
        .count(conn)
        .await? as i64;
    if !state.config.console_auth_center_enabled {
        return Ok(legacy);
    }
    let auth_center =
        crate::auth_center::consumer::console_enabled_binding_count(conn)
            .await
            .map_err(ApiError::internal_generic)?;
    Ok(legacy + auth_center)
}

/// Count enabled console OIDC providers.
pub async fn enabled_provider_count(state: &AppState) -> Result<i64, ApiError> {
    enabled_provider_count_with(state, &state.db).await
}

/// Recomputes the OIDC-only invariant against the current transaction state.
/// Callers must already hold the advisory lock and have applied their change
/// in `conn`. Returns a 409 error when the invariant is violated.
pub(crate) async fn enforce_oidc_only_invariant<C: ConnectionTrait>(
    state: &AppState,
    conn: &C,
) -> Result<(), ApiError> {
    let Some(settings) = console_auth_setting::Entity::find_by_id(1)
        .one(conn)
        .await?
    else {
        return Ok(());
    };
    if settings.password_enabled
        || settings.passkey_enabled
        || !settings.oidc_enabled
    {
        return Ok(());
    }
    if break_glass_admin_with(conn).await?.is_none() {
        return Err(ApiError::Conflict(
            "OIDC-only login requires an enabled local break-glass administrator"
                .into(),
        ));
    }
    if enabled_provider_count_with(state, conn).await? == 0 {
        return Err(ApiError::Conflict(
            "OIDC-only login requires an enabled console OIDC provider".into(),
        ));
    }
    if oidc_admin_count_with(state, conn).await? == 0 {
        return Err(ApiError::Conflict(
            "OIDC-only login requires an enabled OIDC administrator identity"
                .into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct BreakGlassView {
    pub id: uuid::Uuid,
    pub email: String,
}

#[derive(Debug, Serialize)]
pub struct PolicyView {
    pub password_enabled: bool,
    pub passkey_enabled: bool,
    pub oidc_enabled: bool,
    pub oidc_only: bool,
    pub break_glass_admin: Option<BreakGlassView>,
    pub oidc_admin_count: i64,
    pub enabled_provider_count: i64,
    pub can_enable_oidc_only: bool,
    /// Human-readable reasons OIDC-only is currently refused.
    pub blockers: Vec<&'static str>,
}

async fn view(state: &AppState) -> Result<PolicyView, ApiError> {
    let settings = load_settings(state).await?;
    let break_glass = break_glass_admin(state).await?;
    let oidc_admin_count = oidc_admin_count(state).await?;
    let enabled_provider_count = enabled_provider_count(state).await?;
    let mut blockers = Vec::new();
    if enabled_provider_count == 0 {
        blockers.push("no enabled console OIDC provider");
    }
    if break_glass.is_none() {
        blockers.push("no enabled local break-glass administrator");
    }
    if oidc_admin_count == 0 {
        blockers.push("no enabled OIDC administrator identity");
    }
    Ok(PolicyView {
        password_enabled: settings.password_enabled,
        passkey_enabled: settings.passkey_enabled,
        oidc_enabled: settings.oidc_enabled,
        oidc_only: !settings.password_enabled
            && !settings.passkey_enabled
            && settings.oidc_enabled,
        break_glass_admin: break_glass.map(|account| BreakGlassView {
            id: account.id,
            email: account.email,
        }),
        oidc_admin_count,
        enabled_provider_count,
        can_enable_oidc_only: blockers.is_empty(),
        blockers,
    })
}

#[derive(Debug, Deserialize, Default)]
pub struct PolicyUpdate {
    #[serde(default)]
    pub password_enabled: Option<bool>,
    #[serde(default)]
    pub passkey_enabled: Option<bool>,
    #[serde(default)]
    pub oidc_enabled: Option<bool>,
}

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/console-auth/policy", get(show_policy).put(update_policy))
        .route(
            "/console-auth/providers",
            get(list_providers).post(create_provider),
        )
        .route(
            "/console-auth/providers/{provider_id}",
            get(show_provider)
                .put(update_provider)
                .delete(delete_provider),
        )
        .route(
            "/console-auth/providers/{provider_id}/role-mappings",
            get(list_role_mappings).post(create_role_mapping),
        )
        .route(
            "/console-auth/providers/{provider_id}/role-mappings/{mapping_id}",
            put(update_role_mapping).delete(delete_role_mapping),
        )
        .route(
            "/console-auth/users/{user_id}/identities",
            get(list_identities),
        )
        .route(
            "/console-auth/users/{user_id}/identities/{identity_id}",
            axum::routing::delete(delete_identity),
        )
        .route(
            "/console-auth/users/{user_id}/link/{provider_id}",
            axum::routing::post(start_link),
        )
        .route(
            "/console-auth/users/{user_id}/auth-center-identities",
            get(list_auth_center_identities),
        )
        .route(
            "/console-auth/users/{user_id}/auth-center-identities/{identity_id}",
            axum::routing::delete(delete_auth_center_identity),
        )
}

async fn show_policy(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> Result<Json<PolicyView>, ApiError> {
    Ok(Json(view(&state).await?))
}

async fn update_policy(
    State(state): State<AppState>,
    _admin: AdminUser,
    Json(payload): Json<PolicyUpdate>,
) -> Result<Json<PolicyView>, ApiError> {
    let txn = state.db.begin().await?;
    lock_console_oidc_policy_guard(&txn).await?;
    let current = match console_auth_setting::Entity::find_by_id(1)
        .lock_exclusive()
        .one(&txn)
        .await?
    {
        Some(row) => row,
        None => {
            let row = defaults();
            console_auth_setting::ActiveModel {
                id: Set(row.id),
                password_enabled: Set(row.password_enabled),
                passkey_enabled: Set(row.passkey_enabled),
                oidc_enabled: Set(row.oidc_enabled),
                updated_at: Set(row.updated_at),
            }
            .insert(&txn)
            .await?;
            row
        },
    };
    let password_enabled =
        payload.password_enabled.unwrap_or(current.password_enabled);
    let passkey_enabled =
        payload.passkey_enabled.unwrap_or(current.passkey_enabled);
    let oidc_enabled = payload.oidc_enabled.unwrap_or(current.oidc_enabled);

    if !password_enabled && !passkey_enabled && !oidc_enabled {
        return Err(ApiError::BadRequest(
            "at least one console sign-in method must stay enabled".into(),
        ));
    }

    let local_was_enabled = current.password_enabled || current.passkey_enabled;
    let local_now_enabled = password_enabled || passkey_enabled;
    let oidc_was_enabled = current.oidc_enabled;
    let revoke_local = local_was_enabled && !local_now_enabled;
    let revoke_oidc = oidc_was_enabled && !oidc_enabled;

    let mut active: console_auth_setting::ActiveModel = current.into();
    active.password_enabled = Set(password_enabled);
    active.passkey_enabled = Set(passkey_enabled);
    active.oidc_enabled = Set(oidc_enabled);
    active.updated_at = Set(Utc::now());
    active.update(&txn).await?;

    enforce_oidc_only_invariant(&state, &txn).await?;

    // Enforce the new policy on existing sessions immediately. Local sessions
    // are revoked only when every local method is off; the break-glass account
    // is exempt so the emergency path keeps working.
    if revoke_local {
        user::Entity::update_many()
            .col_expr(
                user::Column::TokenVersion,
                Expr::col(user::Column::TokenVersion).add(1),
            )
            .filter(user::Column::AuthSource.eq(auth_source::LOCAL))
            .filter(user::Column::BreakGlass.eq(false))
            .exec(&txn)
            .await?;
    }
    if revoke_oidc {
        user::Entity::update_many()
            .col_expr(
                user::Column::TokenVersion,
                Expr::col(user::Column::TokenVersion).add(1),
            )
            .filter(user::Column::AuthSource.eq(auth_source::OIDC))
            .exec(&txn)
            .await?;
    }
    txn.commit().await?;

    tracing::info!(
        password_enabled,
        passkey_enabled,
        oidc_enabled,
        "console login policy updated"
    );
    Ok(Json(view(&state).await?))
}

/// True when a user may use a local factor under the current policy.
pub async fn local_login_allowed(
    state: &AppState,
    account: &user::Model,
) -> Result<bool, ApiError> {
    if account.break_glass {
        return Ok(true);
    }
    let settings = load_settings(state).await?;
    Ok(settings.password_enabled || settings.passkey_enabled)
}

/// True when the password form is allowed for this account.
pub async fn password_login_allowed(
    state: &AppState,
    account: &user::Model,
) -> Result<bool, ApiError> {
    if account.break_glass {
        return Ok(true);
    }
    Ok(load_settings(state).await?.password_enabled)
}

/// True when a passkey ceremony is allowed for this account.
pub async fn passkey_login_allowed(
    state: &AppState,
    account: &user::Model,
) -> Result<bool, ApiError> {
    if account.break_glass {
        return Ok(true);
    }
    Ok(load_settings(state).await?.passkey_enabled)
}

/// Test-only helper: the number of break-glass rows (partial unique index is
/// the real guard, this gives the API a clear error first).
pub async fn break_glass_exists(
    state: &AppState,
    except: Option<uuid::Uuid>,
) -> Result<bool, ApiError> {
    break_glass_exists_with(&state.db, except).await
}

pub(crate) async fn break_glass_exists_with<C: ConnectionTrait>(
    conn: &C,
    except: Option<uuid::Uuid>,
) -> Result<bool, ApiError> {
    let mut query =
        user::Entity::find().filter(user::Column::BreakGlass.eq(true));
    if let Some(id) = except {
        query = query.filter(user::Column::Id.ne(id));
    }
    Ok(query.one(conn).await?.is_some())
}

pub(crate) async fn oidc_only_active_with<C: ConnectionTrait>(
    conn: &C,
) -> Result<bool, ApiError> {
    let Some(settings) = console_auth_setting::Entity::find_by_id(1)
        .one(conn)
        .await?
    else {
        return Ok(false);
    };
    Ok(!settings.password_enabled
        && !settings.passkey_enabled
        && settings.oidc_enabled)
}

// ─── Console OIDC providers ───────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct ProviderView {
    pub id: uuid::Uuid,
    pub name: String,
    pub enabled: bool,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: Vec<String>,
    pub auto_provision: bool,
    pub allow_private_network: bool,
    pub allow_insecure_http: bool,
    pub callback_url: Option<String>,
    pub created_at: chrono::DateTime<Utc>,
    pub updated_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct CreateProviderRequest {
    pub name: String,
    #[serde(default)]
    pub enabled: Option<bool>,
    pub issuer: String,
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    #[serde(default)]
    pub auto_provision: Option<bool>,
    #[serde(default)]
    pub allow_private_network: Option<bool>,
    #[serde(default)]
    pub allow_insecure_http: Option<bool>,
}

#[derive(Debug, Deserialize, Default)]
pub struct UpdateProviderRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    /// `"***"` keeps the stored secret; `""` clears it.
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    #[serde(default)]
    pub auto_provision: Option<bool>,
    #[serde(default)]
    pub allow_private_network: Option<bool>,
    #[serde(default)]
    pub allow_insecure_http: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct RoleMappingRequest {
    pub claim: String,
    pub operator: String,
    #[serde(default)]
    pub value: String,
    pub role: String,
    #[serde(default = "default_mapping_priority")]
    pub priority: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Serialize)]
pub struct RoleMappingView {
    pub id: uuid::Uuid,
    pub provider_id: uuid::Uuid,
    pub claim: String,
    pub operator: String,
    pub value: String,
    pub role: String,
    pub priority: i32,
    pub enabled: bool,
}

fn default_mapping_priority() -> i32 {
    100
}

fn default_true() -> bool {
    true
}

fn callback_url(state: &AppState, provider_id: uuid::Uuid) -> Option<String> {
    let base = state
        .config
        .public_url
        .as_deref()
        .or(state.config.passkey_origin.as_deref())?
        .trim_end_matches('/');
    Some(format!("{base}/api/v1/auth/oidc/{provider_id}/callback"))
}

fn view_provider(
    state: &AppState,
    row: console_oidc_provider::Model,
) -> Result<ProviderView, ApiError> {
    let scopes: Vec<String> = serde_json::from_value(row.scopes.clone())
        .map_err(|err| ApiError::Internal(err.to_string()))?;
    Ok(ProviderView {
        id: row.id,
        name: row.name,
        enabled: row.enabled,
        issuer: row.issuer,
        client_id: row.client_id,
        client_secret: if row.client_secret.is_empty() {
            String::new()
        } else {
            CONSOLE_OIDC_SECRET_MASK.to_string()
        },
        scopes,
        auto_provision: row.auto_provision,
        allow_private_network: row.allow_private_network,
        allow_insecure_http: row.allow_insecure_http,
        callback_url: callback_url(state, row.id),
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

fn normalise_scopes(raw: Option<Vec<String>>) -> Result<Vec<String>, ApiError> {
    let mut scopes = raw.unwrap_or_else(|| {
        vec!["openid".into(), "email".into(), "profile".into()]
    });
    for scope in &mut scopes {
        *scope = scope.trim().to_string();
        if scope.is_empty() || scope.len() > MAX_SCOPE {
            return Err(ApiError::BadRequest(
                "a scope must be 1-128 characters".into(),
            ));
        }
    }
    scopes.sort();
    scopes.dedup();
    if !scopes.iter().any(|scope| scope == "openid") {
        scopes.insert(0, "openid".into());
    }
    if scopes.len() > MAX_SCOPES {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_SCOPES} scopes are allowed"
        )));
    }
    Ok(scopes)
}

fn validate_issuer(
    raw: &str,
    allow_private: bool,
    allow_insecure: bool,
) -> Result<String, ApiError> {
    let issuer = raw.trim();
    if issuer.is_empty() || issuer.len() > MAX_ISSUER {
        return Err(ApiError::BadRequest("an issuer URL is required".into()));
    }
    if crate::auth::oidc_http::raw_url_has_whitespace_or_control(issuer) {
        return Err(ApiError::BadRequest("issuer is not a valid URL".into()));
    }
    let url = Url::parse(issuer).map_err(|_| {
        ApiError::BadRequest("issuer is not a valid URL".into())
    })?;
    let scheme = url.scheme();
    if scheme != "https" && !(allow_insecure && scheme == "http") {
        return Err(ApiError::BadRequest(
            "issuer must use https; http requires allow_insecure_http".into(),
        ));
    }
    if crate::auth::oidc_http::url_has_userinfo(issuer, &url) {
        return Err(ApiError::BadRequest(
            "issuer must not contain credentials".into(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(ApiError::BadRequest(
            "issuer must not contain a query or fragment".into(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| ApiError::BadRequest("issuer has no host".into()))?;
    if !allow_private {
        let private = match host.parse::<std::net::IpAddr>() {
            Ok(ip) => crate::notify::login_anomaly::is_private(ip),
            Err(_) => crate::notify::login_anomaly::is_private_hostname(host),
        };
        if private {
            return Err(ApiError::BadRequest(
                "issuer points at a private network; enable allow_private_network explicitly"
                    .into(),
            ));
        }
    }
    if host.parse::<std::net::IpAddr>().is_ok_and(|ip| {
        matches!(ip, std::net::IpAddr::V4(v4) if v4.is_link_local())
            || matches!(ip, std::net::IpAddr::V6(v6) if v6.is_unicast_link_local())
    }) {
        return Err(ApiError::BadRequest(
            "issuer must not point at a link-local/metadata address".into(),
        ));
    }
    Ok(issuer.to_string())
}

fn validate_provider_name(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > MAX_PROVIDER_NAME {
        return Err(ApiError::BadRequest(
            "a provider name of 1-128 characters is required".into(),
        ));
    }
    Ok(name.to_string())
}

fn validate_client_id(raw: &str) -> Result<String, ApiError> {
    let id = raw.trim();
    if id.is_empty() || id.len() > MAX_CLIENT_ID {
        return Err(ApiError::BadRequest(
            "a client id of 1-255 characters is required".into(),
        ));
    }
    Ok(id.to_string())
}

fn validate_secret(raw: Option<String>) -> Result<Option<String>, ApiError> {
    match raw {
        None => Ok(None),
        Some(secret) if secret == CONSOLE_OIDC_SECRET_MASK => Ok(None),
        Some(secret) => {
            let secret = secret.trim().to_string();
            if secret.len() > MAX_CLIENT_SECRET {
                return Err(ApiError::BadRequest(
                    "client secret is too long".into(),
                ));
            }
            Ok(Some(secret))
        },
    }
}

async fn provider_row(
    state: &AppState,
    provider_id: &str,
) -> Result<console_oidc_provider::Model, ApiError> {
    let id = uuid::Uuid::parse_str(provider_id)
        .map_err(|_| ApiError::BadRequest("invalid provider id".into()))?;
    console_oidc_provider::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("provider not found".into()))
}

async fn enabled_mapping_count<C: ConnectionTrait>(
    conn: &C,
    provider_id: uuid::Uuid,
) -> Result<u64, ApiError> {
    Ok(console_role_mapping::Entity::find()
        .filter(console_role_mapping::Column::ProviderId.eq(provider_id))
        .filter(console_role_mapping::Column::Enabled.eq(true))
        .count(conn)
        .await?)
}

async fn revoke_provider_sessions<C: ConnectionTrait>(
    conn: &C,
    provider_id: uuid::Uuid,
) -> Result<(), ApiError> {
    let user_ids: Vec<uuid::Uuid> = console_user_identity::Entity::find()
        .filter(console_user_identity::Column::ProviderId.eq(provider_id))
        .all(conn)
        .await?
        .into_iter()
        .map(|row| row.user_id)
        .collect();
    if user_ids.is_empty() {
        return Ok(());
    }
    user::Entity::update_many()
        .col_expr(
            user::Column::TokenVersion,
            Expr::col(user::Column::TokenVersion).add(1),
        )
        .filter(user::Column::Id.is_in(user_ids))
        .exec(conn)
        .await?;
    Ok(())
}

async fn provider_row_for_update<C: ConnectionTrait>(
    conn: &C,
    provider_id: &str,
) -> Result<console_oidc_provider::Model, ApiError> {
    let id = uuid::Uuid::parse_str(provider_id)
        .map_err(|_| ApiError::BadRequest("invalid provider id".into()))?;
    console_oidc_provider::Entity::find_by_id(id)
        .lock_exclusive()
        .one(conn)
        .await?
        .ok_or_else(|| ApiError::NotFound("provider not found".into()))
}

async fn list_providers(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> Result<Json<Vec<ProviderView>>, ApiError> {
    let rows = console_oidc_provider::Entity::find()
        .order_by_asc(console_oidc_provider::Column::Name)
        .all(&state.db)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(view_provider(&state, row)?);
    }
    Ok(Json(out))
}

async fn create_provider(
    State(state): State<AppState>,
    _admin: AdminUser,
    Json(payload): Json<CreateProviderRequest>,
) -> Result<(StatusCode, Json<ProviderView>), ApiError> {
    let name = validate_provider_name(&payload.name)?;
    let allow_private = payload.allow_private_network.unwrap_or(false);
    let allow_insecure = payload.allow_insecure_http.unwrap_or(false);
    if allow_insecure && !allow_private {
        return Err(ApiError::BadRequest(
            "allow_insecure_http requires allow_private_network".into(),
        ));
    }
    let issuer =
        validate_issuer(&payload.issuer, allow_private, allow_insecure)?;
    let client_id = validate_client_id(&payload.client_id)?;
    let client_secret =
        validate_secret(payload.client_secret)?.unwrap_or_default();
    let scopes = normalise_scopes(payload.scopes)?;
    let auto_provision = payload.auto_provision.unwrap_or(false);
    if auto_provision {
        return Err(ApiError::Conflict(
            "create the provider first, add a role mapping, then enable auto-provisioning"
                .into(),
        ));
    }
    let txn = state.db.begin().await?;
    lock_console_oidc_policy_guard(&txn).await?;
    let now = Utc::now();
    let row = console_oidc_provider::ActiveModel {
        id: Set(uuid::Uuid::new_v4()),
        name: Set(name),
        enabled: Set(payload.enabled.unwrap_or(false)),
        issuer: Set(issuer),
        client_id: Set(client_id),
        client_secret: Set(client_secret),
        scopes: Set(serde_json::json!(scopes)),
        auto_provision: Set(auto_provision),
        allow_private_network: Set(allow_private),
        allow_insecure_http: Set(allow_insecure),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await?;
    enforce_oidc_only_invariant(&state, &txn).await?;
    txn.commit().await?;
    tracing::info!(provider_id = %row.id, "console OIDC provider created");
    Ok((StatusCode::CREATED, Json(view_provider(&state, row)?)))
}

async fn show_provider(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path(provider_id): axum::extract::Path<String>,
) -> Result<Json<ProviderView>, ApiError> {
    Ok(Json(view_provider(
        &state,
        provider_row(&state, &provider_id).await?,
    )?))
}

async fn update_provider(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path(provider_id): axum::extract::Path<String>,
    Json(payload): Json<UpdateProviderRequest>,
) -> Result<Json<ProviderView>, ApiError> {
    let txn = state.db.begin().await?;
    lock_console_oidc_policy_guard(&txn).await?;
    let provider_id = uuid::Uuid::parse_str(&provider_id)
        .map_err(|_| ApiError::BadRequest("invalid provider id".into()))?;
    let row = console_oidc_provider::Entity::find_by_id(provider_id)
        .lock_exclusive()
        .one(&txn)
        .await?
        .ok_or_else(|| ApiError::NotFound("provider not found".into()))?;
    let allow_private = payload
        .allow_private_network
        .unwrap_or(row.allow_private_network);
    let allow_insecure = payload
        .allow_insecure_http
        .unwrap_or(row.allow_insecure_http);
    if allow_insecure && !allow_private {
        return Err(ApiError::BadRequest(
            "allow_insecure_http requires allow_private_network".into(),
        ));
    }
    let provider_id = row.id;
    let row_enabled = row.enabled;
    let row_auto_provision = row.auto_provision;
    let row_scopes = row.scopes.clone();
    let name = match payload.name {
        Some(name) => validate_provider_name(&name)?,
        None => row.name.clone(),
    };
    let issuer = match payload.issuer {
        Some(issuer) => {
            validate_issuer(&issuer, allow_private, allow_insecure)?
        },
        None => validate_issuer(&row.issuer, allow_private, allow_insecure)?,
    };
    let client_id = match payload.client_id {
        Some(id) => validate_client_id(&id)?,
        None => row.client_id.clone(),
    };
    let client_secret = match validate_secret(payload.client_secret)? {
        Some(secret) => secret,
        None => row.client_secret.clone(),
    };
    let scopes = match payload.scopes {
        Some(scopes) => normalise_scopes(Some(scopes))?,
        None => serde_json::from_value(row_scopes.clone())
            .map_err(|err| ApiError::Internal(err.to_string()))?,
    };
    let auto_provision = payload.auto_provision.unwrap_or(row_auto_provision);
    if auto_provision && enabled_mapping_count(&txn, provider_id).await? == 0 {
        return Err(ApiError::Conflict(
            "auto-provisioning requires at least one enabled role mapping"
                .into(),
        ));
    }
    let mut active: console_oidc_provider::ActiveModel = row.into();
    active.name = Set(name);
    active.enabled = Set(payload.enabled.unwrap_or(row_enabled));
    active.issuer = Set(issuer);
    active.client_id = Set(client_id);
    active.client_secret = Set(client_secret);
    active.scopes = Set(serde_json::json!(scopes));
    active.auto_provision = Set(auto_provision);
    active.allow_private_network = Set(allow_private);
    active.allow_insecure_http = Set(allow_insecure);
    active.updated_at = Set(Utc::now());
    let updated = active.update(&txn).await?;
    enforce_oidc_only_invariant(&state, &txn).await?;
    txn.commit().await?;
    tracing::info!(provider_id = %updated.id, "console OIDC provider updated");
    Ok(Json(view_provider(&state, updated)?))
}

async fn delete_provider(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path(provider_id): axum::extract::Path<String>,
) -> Result<StatusCode, ApiError> {
    let txn = state.db.begin().await?;
    lock_console_oidc_policy_guard(&txn).await?;
    let provider_id = uuid::Uuid::parse_str(&provider_id)
        .map_err(|_| ApiError::BadRequest("invalid provider id".into()))?;
    let row = console_oidc_provider::Entity::find_by_id(provider_id)
        .lock_exclusive()
        .one(&txn)
        .await?
        .ok_or_else(|| ApiError::NotFound("provider not found".into()))?;
    let identities = console_user_identity::Entity::find()
        .filter(console_user_identity::Column::ProviderId.eq(row.id))
        .count(&txn)
        .await?;
    if identities > 0 {
        return Err(ApiError::Conflict(
            "unlink every console identity from this provider first".into(),
        ));
    }
    console_oidc_provider::Entity::delete_by_id(row.id)
        .exec(&txn)
        .await?;
    enforce_oidc_only_invariant(&state, &txn).await?;
    txn.commit().await?;
    tracing::info!(provider_id = %row.id, "console OIDC provider deleted");
    Ok(StatusCode::NO_CONTENT)
}

async fn list_role_mappings(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path(provider_id): axum::extract::Path<String>,
) -> Result<Json<Vec<RoleMappingView>>, ApiError> {
    let provider = provider_row(&state, &provider_id).await?;
    let rows = console_role_mapping::Entity::find()
        .filter(console_role_mapping::Column::ProviderId.eq(provider.id))
        .order_by_asc(console_role_mapping::Column::Priority)
        .order_by_asc(console_role_mapping::Column::Id)
        .all(&state.db)
        .await?;
    Ok(Json(rows.into_iter().map(mapping_view).collect()))
}

fn mapping_view(row: console_role_mapping::Model) -> RoleMappingView {
    RoleMappingView {
        id: row.id,
        provider_id: row.provider_id,
        claim: row.claim,
        operator: row.operator,
        value: row.value,
        role: row.role,
        priority: row.priority,
        enabled: row.enabled,
    }
}

fn validate_mapping(payload: &RoleMappingRequest) -> Result<(), ApiError> {
    if payload.claim.trim().is_empty() || payload.claim.len() > MAX_CLAIM {
        return Err(ApiError::BadRequest(
            "a claim of 1-256 characters is required".into(),
        ));
    }
    if !crate::models::console_auth::role_mapping_operator::is_valid(
        &payload.operator,
    ) {
        return Err(ApiError::BadRequest("invalid mapping operator".into()));
    }
    if !role::is_valid(&payload.role) {
        return Err(ApiError::BadRequest("invalid mapping role".into()));
    }
    if payload.value.len() > MAX_MAPPING_VALUE {
        return Err(ApiError::BadRequest("mapping value is too long".into()));
    }
    if payload.operator != "exists" && payload.value.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "a mapping value is required unless operator is exists".into(),
        ));
    }
    Ok(())
}

async fn create_role_mapping(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path(provider_id): axum::extract::Path<String>,
    Json(payload): Json<RoleMappingRequest>,
) -> Result<(StatusCode, Json<RoleMappingView>), ApiError> {
    validate_mapping(&payload)?;
    let txn = state.db.begin().await?;
    lock_console_oidc_policy_guard(&txn).await?;
    let provider = provider_row_for_update(&txn, &provider_id).await?;
    let now = Utc::now();
    let row = console_role_mapping::ActiveModel {
        id: Set(uuid::Uuid::new_v4()),
        provider_id: Set(provider.id),
        claim: Set(payload.claim.trim().to_string()),
        operator: Set(payload.operator),
        value: Set(payload.value.trim().to_string()),
        role: Set(payload.role),
        priority: Set(payload.priority),
        enabled: Set(payload.enabled),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await?;
    revoke_provider_sessions(&txn, provider.id).await?;
    enforce_oidc_only_invariant(&state, &txn).await?;
    txn.commit().await?;
    Ok((StatusCode::CREATED, Json(mapping_view(row))))
}

async fn update_role_mapping(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path((provider_id, mapping_id)): axum::extract::Path<(
        String,
        String,
    )>,
    Json(payload): Json<RoleMappingRequest>,
) -> Result<Json<RoleMappingView>, ApiError> {
    validate_mapping(&payload)?;
    let mapping_id = uuid::Uuid::parse_str(&mapping_id)
        .map_err(|_| ApiError::BadRequest("invalid mapping id".into()))?;
    let txn = state.db.begin().await?;
    lock_console_oidc_policy_guard(&txn).await?;
    let provider = provider_row_for_update(&txn, &provider_id).await?;
    let row = console_role_mapping::Entity::find_by_id(mapping_id)
        .lock_exclusive()
        .one(&txn)
        .await?
        .filter(|row: &console_role_mapping::Model| {
            row.provider_id == provider.id
        })
        .ok_or_else(|| ApiError::NotFound("mapping not found".into()))?;
    if provider.auto_provision
        && row.enabled
        && !payload.enabled
        && enabled_mapping_count(&txn, provider.id).await? <= 1
    {
        return Err(ApiError::Conflict(
            "auto-provisioning needs at least one enabled role mapping".into(),
        ));
    }
    let provider_id = provider.id;
    let mut active: console_role_mapping::ActiveModel = row.into();
    active.claim = Set(payload.claim.trim().to_string());
    active.operator = Set(payload.operator);
    active.value = Set(payload.value.trim().to_string());
    active.role = Set(payload.role);
    active.priority = Set(payload.priority);
    active.enabled = Set(payload.enabled);
    active.updated_at = Set(Utc::now());
    let updated = active.update(&txn).await?;
    revoke_provider_sessions(&txn, provider_id).await?;
    enforce_oidc_only_invariant(&state, &txn).await?;
    txn.commit().await?;
    Ok(Json(mapping_view(updated)))
}

async fn delete_role_mapping(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path((provider_id, mapping_id)): axum::extract::Path<(
        String,
        String,
    )>,
) -> Result<StatusCode, ApiError> {
    let mapping_id = uuid::Uuid::parse_str(&mapping_id)
        .map_err(|_| ApiError::BadRequest("invalid mapping id".into()))?;
    let txn = state.db.begin().await?;
    lock_console_oidc_policy_guard(&txn).await?;
    let provider = provider_row_for_update(&txn, &provider_id).await?;
    let row = console_role_mapping::Entity::find_by_id(mapping_id)
        .lock_exclusive()
        .one(&txn)
        .await?
        .filter(|row: &console_role_mapping::Model| {
            row.provider_id == provider.id
        })
        .ok_or_else(|| ApiError::NotFound("mapping not found".into()))?;
    if provider.auto_provision
        && row.enabled
        && enabled_mapping_count(&txn, provider.id).await? <= 1
    {
        return Err(ApiError::Conflict(
            "auto-provisioning needs at least one enabled role mapping".into(),
        ));
    }
    let provider_id = provider.id;
    console_role_mapping::Entity::delete_by_id(row.id)
        .exec(&txn)
        .await?;
    revoke_provider_sessions(&txn, provider_id).await?;
    enforce_oidc_only_invariant(&state, &txn).await?;
    txn.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ─── Console identities ───────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct IdentityView {
    pub id: uuid::Uuid,
    pub provider_id: uuid::Uuid,
    pub provider_name: String,
    pub issuer: String,
    pub subject: String,
    pub email_at_link: Option<String>,
    pub created_at: chrono::DateTime<Utc>,
    pub last_login_at: Option<chrono::DateTime<Utc>>,
}

async fn list_identities(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path(user_id): axum::extract::Path<String>,
) -> Result<Json<Vec<IdentityView>>, ApiError> {
    let user_id = uuid::Uuid::parse_str(&user_id)
        .map_err(|_| ApiError::BadRequest("invalid user id".into()))?;
    let rows = console_user_identity::Entity::find()
        .filter(console_user_identity::Column::UserId.eq(user_id))
        .all(&state.db)
        .await?;
    let providers: std::collections::HashMap<uuid::Uuid, String> =
        console_oidc_provider::Entity::find()
            .all(&state.db)
            .await?
            .into_iter()
            .map(|row| (row.id, row.name))
            .collect();
    Ok(Json(
        rows.into_iter()
            .map(|row| IdentityView {
                id: row.id,
                provider_id: row.provider_id,
                provider_name: providers
                    .get(&row.provider_id)
                    .cloned()
                    .unwrap_or_else(|| "deleted provider".into()),
                issuer: row.issuer,
                subject: row.subject,
                email_at_link: row.email_at_link,
                created_at: row.created_at,
                last_login_at: row.last_login_at,
            })
            .collect(),
    ))
}

async fn delete_identity(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path((user_id, identity_id)): axum::extract::Path<(
        String,
        String,
    )>,
) -> Result<StatusCode, ApiError> {
    let user_id = uuid::Uuid::parse_str(&user_id)
        .map_err(|_| ApiError::BadRequest("invalid user id".into()))?;
    let identity_id = uuid::Uuid::parse_str(&identity_id)
        .map_err(|_| ApiError::BadRequest("invalid identity id".into()))?;
    let txn = state.db.begin().await?;
    lock_console_oidc_policy_guard(&txn).await?;
    let identity = match console_user_identity::Entity::find_by_id(identity_id)
        .lock_exclusive()
        .one(&txn)
        .await?
    {
        Some(row) if row.user_id == user_id => row,
        _ => return Err(ApiError::NotFound("identity not found".into())),
    };
    console_user_identity::Entity::delete_by_id(identity.id)
        .exec(&txn)
        .await?;

    let account = user::Entity::find_by_id(user_id)
        .lock_exclusive()
        .one(&txn)
        .await?
        .ok_or_else(|| ApiError::NotFound("user not found".into()))?;
    let is_oidc = account.auth_source == auth_source::OIDC;
    let remaining = console_user_identity::Entity::find()
        .filter(console_user_identity::Column::UserId.eq(user_id))
        .count(&txn)
        .await?;
    let mut active: user::ActiveModel = account.into();
    active.token_version = Set(active.token_version.unwrap() + 1);
    if is_oidc && remaining == 0 {
        active.disabled = Set(true);
    }
    active.updated_at = Set(Utc::now());
    active.update(&txn).await?;
    enforce_oidc_only_invariant(&state, &txn).await?;
    txn.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn start_link(
    State(state): State<AppState>,
    admin: AdminUser,
    axum::extract::Path((user_id, provider_id)): axum::extract::Path<(
        String,
        String,
    )>,
    headers: HeaderMap,
) -> Result<axum::response::Response, ApiError> {
    let user_id = uuid::Uuid::parse_str(&user_id)
        .map_err(|_| ApiError::BadRequest("invalid user id".into()))?;
    let account = match user::Entity::find_by_id(user_id).one(&state.db).await?
    {
        Some(row) if row.role != role::SYSTEM => row,
        _ => return Err(ApiError::NotFound("user not found".into())),
    };
    if let Ok(id) = uuid::Uuid::parse_str(&provider_id) {
        let legacy_exists = console_oidc_provider::Entity::find_by_id(id)
            .one(&state.db)
            .await?
            .is_some();
        let binding_exists =
            auth_center_consumer::auth_center_binding_exists(&state.db, id)
                .await
                .map_err(ApiError::internal_generic)?;
        if legacy_exists && binding_exists {
            tracing::error!(
                provider_id = %id,
                "console OIDC provider id collides with auth-center binding"
            );
            return Err(ApiError::Conflict(
                "OIDC provider id is ambiguous".into(),
            ));
        }
        if !legacy_exists
            && binding_exists
            && state.config.console_auth_center_enabled
        {
            return crate::api::oidc_login::start_auth_center_link_response(
                &state,
                admin.id(),
                user_id,
                id,
                &headers,
            )
            .await;
        }
    }
    if account.auth_source != auth_source::LOCAL || account.disabled {
        return Err(ApiError::BadRequest(
            "only an enabled local account can be linked".into(),
        ));
    }
    let provider = provider_row(&state, &provider_id).await?;
    if !provider.enabled {
        return Err(ApiError::Conflict("provider is disabled".into()));
    }
    crate::api::oidc_login::start_link_response(&state, &provider, user_id)
        .await
}

#[derive(Debug, Serialize)]
pub struct AuthCenterIdentityView {
    pub id: uuid::Uuid,
    pub binding_id: uuid::Uuid,
    pub issuer: String,
    pub subject: String,
    pub email_at_link: Option<String>,
    pub created_at: chrono::DateTime<Utc>,
    pub last_login_at: Option<chrono::DateTime<Utc>>,
}

async fn list_auth_center_identities(
    State(state): State<AppState>,
    _admin: AdminUser,
    axum::extract::Path(user_id): axum::extract::Path<String>,
) -> Result<Json<Vec<AuthCenterIdentityView>>, ApiError> {
    let user_id = uuid::Uuid::parse_str(&user_id)
        .map_err(|_| ApiError::BadRequest("invalid user id".into()))?;
    let rows = console_auth_center_identity::Entity::find()
        .filter(console_auth_center_identity::Column::UserId.eq(user_id))
        .order_by_asc(console_auth_center_identity::Column::CreatedAt)
        .all(&state.db)
        .await?;
    Ok(Json(
        rows.into_iter()
            .map(|row| AuthCenterIdentityView {
                id: row.id,
                binding_id: row.binding_id,
                issuer: row.issuer,
                subject: row.subject,
                email_at_link: row.email_at_link,
                created_at: row.created_at,
                last_login_at: row.last_login_at,
            })
            .collect(),
    ))
}

pub(crate) async fn delete_auth_center_identity(
    State(state): State<AppState>,
    admin: AdminUser,
    axum::extract::Path((user_id, identity_id)): axum::extract::Path<(
        String,
        String,
    )>,
) -> Result<StatusCode, ApiError> {
    let user_id = uuid::Uuid::parse_str(&user_id)
        .map_err(|_| ApiError::BadRequest("invalid user id".into()))?;
    let identity_id = uuid::Uuid::parse_str(&identity_id)
        .map_err(|_| ApiError::BadRequest("invalid identity id".into()))?;
    let txn = state.db.begin().await?;
    lock_console_oidc_policy_guard(&txn).await?;
    let identity =
        match console_auth_center_identity::Entity::find_by_id(identity_id)
            .lock_exclusive()
            .one(&txn)
            .await?
        {
            Some(row) if row.user_id == user_id => row,
            _ => return Err(ApiError::NotFound("identity not found".into())),
        };
    console_auth_center_identity::Entity::delete_by_id(identity.id)
        .exec(&txn)
        .await?;
    let account = user::Entity::find_by_id(user_id)
        .lock_exclusive()
        .one(&txn)
        .await?
        .ok_or_else(|| ApiError::NotFound("user not found".into()))?;
    let mut active: user::ActiveModel = account.into();
    active.token_version = Set(active.token_version.unwrap() + 1);
    active.updated_at = Set(Utc::now());
    active.update(&txn).await?;
    enforce_oidc_only_invariant(&state, &txn).await?;
    txn.commit().await?;
    tracing::info!(
        event = "console_auth_center_identity_unlinked",
        initiator_admin_user_id = %admin.id(),
        link_user_id = %user_id,
        binding_id = %identity.binding_id,
        identity_id = %identity_id,
        "console Auth Center identity unlinked"
    );
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuers_require_https_unless_insecure_is_opted_in() {
        assert!(
            validate_issuer("https://idp.example.com", false, false).is_ok()
        );
        assert!(
            validate_issuer("http://idp.example.com", false, false).is_err()
        );
        assert!(validate_issuer("http://idp.example.com", true, true).is_ok());
        assert_eq!(
            validate_issuer("https://idp.example.com/", false, false).unwrap(),
            "https://idp.example.com/"
        );
        assert!(validate_issuer(
            "https://user:pass@idp.example.com",
            false,
            false
        )
        .is_err());
        assert!(
            validate_issuer("https://@idp.example.com", false, false).is_err()
        );
        assert!(validate_issuer("http://@localhost", true, true).is_err());
        assert!(validate_issuer("https://idp.example.com\n/x", false, false)
            .is_err());
        assert!(validate_issuer("https://idp.example.com?x=1", false, false)
            .is_err());
    }

    #[test]
    fn private_issuers_need_an_explicit_opt_in() {
        assert!(validate_issuer("https://127.0.0.1", false, false).is_err());
        assert!(validate_issuer("https://127.0.0.1", true, false).is_ok());
        assert!(validate_issuer("https://localhost", false, false).is_err());
        assert!(validate_issuer("https://localhost", true, false).is_ok());
        assert!(
            validate_issuer("https://169.254.169.254", true, false).is_err()
        );
    }

    #[test]
    fn scopes_always_include_openid_and_are_deduplicated() {
        let scopes = normalise_scopes(Some(vec![
            "profile".into(),
            " openid ".into(),
            "profile".into(),
        ]))
        .unwrap();
        assert_eq!(scopes, vec!["openid", "profile"]);
        let scopes = normalise_scopes(None).unwrap();
        assert!(scopes.iter().any(|scope| scope == "openid"));
    }

    #[test]
    fn role_mapping_validation_rejects_empty_and_unknown_values() {
        let mut payload = RoleMappingRequest {
            claim: "groups".into(),
            operator: "contains".into(),
            value: "".into(),
            role: "viewer".into(),
            priority: 100,
            enabled: true,
        };
        assert!(validate_mapping(&payload).is_err());
        payload.value = "admins".into();
        assert!(validate_mapping(&payload).is_ok());
        payload.operator = "exists".into();
        payload.value.clear();
        assert!(validate_mapping(&payload).is_ok());
        payload.role = "owner".into();
        assert!(validate_mapping(&payload).is_err());
        payload.role = "admin".into();
        payload.operator = "unknown".into();
        assert!(validate_mapping(&payload).is_err());
    }
}

#[cfg(test)]
mod pg_tests {
    use super::*;
    use crate::api::state::AppState;
    use crate::auth::{AdminUser, AuthUser};
    use crate::config::ServerConfig;
    use crate::grpc::AgentRegistry;
    use crate::migration::Migrator;
    use crate::models::{
        auth_center_setting, auth_provider, auth_provider_binding,
        console_auth_center_code, console_auth_center_identity,
        console_auth_center_state, console_oidc_provider, console_role_mapping,
        console_user_identity,
    };
    use sea_orm::{
        ActiveModelTrait, ConnectionTrait, Database, EntityTrait,
        TransactionTrait,
    };
    use sea_orm_migration::MigratorTrait;
    use std::sync::Arc;
    use tokio::sync::Barrier;

    fn admin_user(id: uuid::Uuid) -> AdminUser {
        AdminUser(AuthUser::new(id, "admin@example.com", "admin"))
    }

    #[tokio::test]
    #[ignore = "needs PINGWAF_TEST_DATABASE_URL pointing at a throwaway PostgreSQL"]
    async fn console_oidc_only_guard_and_cleanup_are_concurrency_safe() {
        let url = std::env::var("PINGWAF_TEST_DATABASE_URL").expect(
            "set PINGWAF_TEST_DATABASE_URL to a throwaway PostgreSQL database",
        );
        let db = Database::connect(&url).await.unwrap();
        Migrator::up(&db, None).await.unwrap();

        // Clear singleton/global rows that may exist from a previous run of
        // this throwaway database test.
        db.execute_unprepared("DELETE FROM console_auth_center_identities")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_auth_center_states")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_auth_center_codes")
            .await
            .unwrap();
        db.execute_unprepared(
            "UPDATE users SET break_glass = false WHERE break_glass = true",
        )
        .await
        .unwrap();

        let now = Utc::now();
        let break_glass_id = uuid::Uuid::new_v4();
        let admin_id = uuid::Uuid::new_v4();
        for (id, break_glass) in [(break_glass_id, true), (admin_id, false)] {
            user::ActiveModel {
                id: Set(id),
                email: Set(format!("{id}@example.com")),
                password_hash: Set("hash".into()),
                auth_source: Set(auth_source::LOCAL.into()),
                break_glass: Set(break_glass),
                name: Set(None),
                role: Set(role::ADMIN.into()),
                disabled: Set(false),
                must_change_password: Set(false),
                token_version: Set(0),
                created_at: Set(now),
                updated_at: Set(now),
            }
            .insert(&db)
            .await
            .unwrap();
        }

        // Console policy starts as local-enabled, OIDC-enabled.
        let policy = console_auth_setting::Entity::find_by_id(1)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let mut active: console_auth_setting::ActiveModel = policy.into();
        active.password_enabled = Set(true);
        active.passkey_enabled = Set(false);
        active.oidc_enabled = Set(true);
        active.updated_at = Set(now);
        active.update(&db).await.unwrap();

        // Auth Center platform, provider and Console binding.
        let settings = auth_center_setting::Entity::find_by_id(1)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let mut settings_active: auth_center_setting::ActiveModel =
            settings.into();
        settings_active.enabled = Set(true);
        settings_active.public_url = Set("https://console.test".into());
        settings_active.master_secret = Set("legacy-master".into());
        settings_active.private_key_der_b64 = Set("legacy-key".into());
        settings_active.jwk_x = Set("x".into());
        settings_active.jwk_y = Set("y".into());
        settings_active.kid = Set("kid".into());
        settings_active.config_version = Set(1);
        settings_active.updated_at = Set(now);
        settings_active.update(&db).await.unwrap();

        let provider_id = uuid::Uuid::new_v4();
        auth_provider::ActiveModel {
            id: Set(provider_id),
            name: Set(format!("provider-{provider_id}")),
            kind: Set("oidc".into()),
            enabled: Set(true),
            config: Set(serde_json::json!({
                "issuer": "https://idp.example.com"
            })),
            config_version: Set(1),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&db)
        .await
        .unwrap();
        let binding_id = uuid::Uuid::new_v4();
        auth_provider_binding::ActiveModel {
            id: Set(binding_id),
            provider_id: Set(provider_id),
            consumer_kind: Set("console".into()),
            consumer_id: Set(None),
            enabled: Set(true),
            config: Set(serde_json::json!({"client_id": "client"})),
            config_version: Set(1),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&db)
        .await
        .unwrap();
        let identity_id = uuid::Uuid::new_v4();
        console_auth_center_identity::ActiveModel {
            id: Set(identity_id),
            user_id: Set(admin_id),
            binding_id: Set(binding_id),
            issuer: Set("https://console.test/auth-center".into()),
            subject: Set("subject-admin".into()),
            email_at_link: Set(None),
            created_at: Set(now),
            last_login_at: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();

        let state = AppState::new(
            db.clone(),
            ServerConfig {
                console_auth_center_enabled: true,
                ..Default::default()
            },
            AgentRegistry::new(),
        );

        // S5: the same user reachable through two Auth Center bindings and a
        // legacy OIDC identity must still count as one OIDC administrator.
        let second_provider_id = uuid::Uuid::new_v4();
        let second_binding_id = uuid::Uuid::new_v4();
        auth_provider::ActiveModel {
            id: Set(second_provider_id),
            name: Set(format!("provider-{second_provider_id}")),
            kind: Set("oidc".into()),
            enabled: Set(true),
            config: Set(serde_json::json!({
                "issuer": "https://idp.example.com"
            })),
            config_version: Set(1),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&db)
        .await
        .unwrap();
        auth_provider_binding::ActiveModel {
            id: Set(second_binding_id),
            provider_id: Set(second_provider_id),
            consumer_kind: Set("console".into()),
            consumer_id: Set(None),
            enabled: Set(true),
            config: Set(serde_json::json!({"client_id": "client"})),
            config_version: Set(1),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&db)
        .await
        .unwrap();
        let second_identity_id = uuid::Uuid::new_v4();
        console_auth_center_identity::ActiveModel {
            id: Set(second_identity_id),
            user_id: Set(admin_id),
            binding_id: Set(second_binding_id),
            issuer: Set("https://console.test/auth-center".into()),
            subject: Set("subject-admin-2".into()),
            email_at_link: Set(None),
            created_at: Set(now),
            last_login_at: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();
        let legacy_provider_id = uuid::Uuid::new_v4();
        console_oidc_provider::ActiveModel {
            id: Set(legacy_provider_id),
            name: Set(format!("legacy-{legacy_provider_id}")),
            enabled: Set(true),
            issuer: Set("https://legacy.example.com".into()),
            client_id: Set("legacy-client".into()),
            client_secret: Set(String::new()),
            scopes: Set(serde_json::json!(["openid"])),
            auto_provision: Set(false),
            allow_private_network: Set(false),
            allow_insecure_http: Set(false),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&db)
        .await
        .unwrap();
        let legacy_identity_id = uuid::Uuid::new_v4();
        console_user_identity::ActiveModel {
            id: Set(legacy_identity_id),
            user_id: Set(admin_id),
            provider_id: Set(legacy_provider_id),
            issuer: Set("https://legacy.example.com".into()),
            subject: Set("legacy-subject".into()),
            email_at_link: Set(None),
            created_at: Set(now),
            last_login_at: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();
        let ac_ids =
            crate::auth_center::consumer::console_oidc_admin_user_ids(&db)
                .await
                .unwrap();
        assert_eq!(ac_ids, vec![admin_id]);
        assert_eq!(
            oidc_admin_count(&state).await.unwrap(),
            1,
            "multiple identity paths for one user must be de-duplicated"
        );
        console_auth_center_identity::Entity::delete_by_id(second_identity_id)
            .exec(&db)
            .await
            .unwrap();
        auth_provider_binding::Entity::delete_by_id(second_binding_id)
            .exec(&db)
            .await
            .unwrap();
        auth_provider::Entity::delete_by_id(second_provider_id)
            .exec(&db)
            .await
            .unwrap();
        console_user_identity::Entity::delete_by_id(legacy_identity_id)
            .exec(&db)
            .await
            .unwrap();
        console_oidc_provider::Entity::delete_by_id(legacy_provider_id)
            .exec(&db)
            .await
            .unwrap();

        // Cleanup expires/consumes state/code rows only; identities survive.
        console_auth_center_state::ActiveModel {
            state_hash: Set("expired-state".into()),
            binding_id: Set(binding_id),
            settings_config_version: Set(1),
            provider_config_version: Set(1),
            binding_config_version: Set(1),
            nonce: Set("n".into()),
            pkce_verifier: Set("enc:v1:expired".into()),
            redirect_after: Set("/dashboard".into()),
            link_user_id: Set(None),
            initiator_admin_user_id: Set(None),
            initiator_token_version: Set(None),
            created_at: Set(now - chrono::Duration::minutes(5)),
            expires_at: Set(now - chrono::Duration::minutes(1)),
        }
        .insert(&db)
        .await
        .unwrap();
        console_auth_center_state::ActiveModel {
            state_hash: Set("live-state".into()),
            binding_id: Set(binding_id),
            settings_config_version: Set(1),
            provider_config_version: Set(1),
            binding_config_version: Set(1),
            nonce: Set("n".into()),
            pkce_verifier: Set("enc:v1:live".into()),
            redirect_after: Set("/dashboard".into()),
            link_user_id: Set(None),
            initiator_admin_user_id: Set(None),
            initiator_token_version: Set(None),
            created_at: Set(now),
            expires_at: Set(now + chrono::Duration::minutes(5)),
        }
        .insert(&db)
        .await
        .unwrap();
        console_auth_center_code::ActiveModel {
            code_hash: Set("expired-code".into()),
            user_id: Set(admin_id),
            binding_id: Set(binding_id),
            identity_id: Set(identity_id),
            settings_config_version: Set(1),
            provider_config_version: Set(1),
            binding_config_version: Set(1),
            token_version: Set(0),
            redirect_after: Set("/dashboard".into()),
            created_at: Set(now - chrono::Duration::minutes(5)),
            expires_at: Set(now - chrono::Duration::minutes(1)),
            used_at: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();
        console_auth_center_code::ActiveModel {
            code_hash: Set("used-code".into()),
            user_id: Set(admin_id),
            binding_id: Set(binding_id),
            identity_id: Set(identity_id),
            settings_config_version: Set(1),
            provider_config_version: Set(1),
            binding_config_version: Set(1),
            token_version: Set(0),
            redirect_after: Set("/dashboard".into()),
            created_at: Set(now),
            expires_at: Set(now + chrono::Duration::minutes(1)),
            used_at: Set(Some(now)),
        }
        .insert(&db)
        .await
        .unwrap();
        console_auth_center_code::ActiveModel {
            code_hash: Set("live-code".into()),
            user_id: Set(admin_id),
            binding_id: Set(binding_id),
            identity_id: Set(identity_id),
            settings_config_version: Set(1),
            provider_config_version: Set(1),
            binding_config_version: Set(1),
            token_version: Set(0),
            redirect_after: Set("/dashboard".into()),
            created_at: Set(now),
            expires_at: Set(now + chrono::Duration::minutes(1)),
            used_at: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();
        let (states, codes) =
            crate::auth_center::consumer::cleanup_console_auth_center_state(
                &db,
            )
            .await
            .unwrap();
        assert_eq!((states, codes), (1, 2));
        assert!(
            console_auth_center_state::Entity::find_by_id("live-state")
                .one(&db)
                .await
                .unwrap()
                .is_some(),
            "live state must survive cleanup"
        );
        assert!(
            console_auth_center_code::Entity::find_by_id("live-code")
                .one(&db)
                .await
                .unwrap()
                .is_some(),
            "live code must survive cleanup"
        );
        assert!(
            console_auth_center_identity::Entity::find_by_id(identity_id)
                .one(&db)
                .await
                .unwrap()
                .is_some(),
            "cleanup must never delete identity mappings"
        );

        // Enabling OIDC-only with a valid break-glass, enabled Auth Center
        // binding and linked admin identity succeeds.
        let response = update_policy(
            State(state.clone()),
            admin_user(admin_id),
            Json(PolicyUpdate {
                password_enabled: Some(false),
                passkey_enabled: Some(false),
                oidc_enabled: Some(true),
            }),
        )
        .await
        .unwrap();
        assert!(response.0.oidc_only);

        // Unlinking the only linked admin identity must be refused and rolled
        // back atomically so the OIDC-only configuration stays reachable.
        let unlink = delete_auth_center_identity(
            State(state.clone()),
            admin_user(admin_id),
            axum::extract::Path((
                admin_id.to_string(),
                identity_id.to_string(),
            )),
        )
        .await;
        assert!(unlink.is_err(), "last OIDC admin unlink must fail closed");
        assert!(
            console_auth_center_identity::Entity::find_by_id(identity_id)
                .one(&db)
                .await
                .unwrap()
                .is_some(),
            "failed unlink must roll back"
        );

        // Concurrent: enable OIDC-only vs disable the last valid binding using
        // two independent PostgreSQL connections and the same advisory lock.
        let current = console_auth_setting::Entity::find_by_id(1)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let mut active: console_auth_setting::ActiveModel = current.into();
        active.password_enabled = Set(true);
        active.oidc_enabled = Set(true);
        active.updated_at = Set(now);
        active.update(&db).await.unwrap();

        let db_a = Database::connect(&url).await.unwrap();
        let db_b = Database::connect(&url).await.unwrap();
        let state_a = state.clone();
        let state_b = state.clone();
        let barrier = Arc::new(Barrier::new(2));
        let barrier_a = barrier.clone();
        let barrier_b = barrier.clone();
        let a = tokio::spawn(async move {
            let txn = db_a.begin().await.unwrap();
            lock_console_oidc_policy_guard(&txn).await.unwrap();
            barrier_a.wait().await;
            let current = console_auth_setting::Entity::find_by_id(1)
                .lock_exclusive()
                .one(&txn)
                .await
                .unwrap()
                .unwrap();
            let mut active: console_auth_setting::ActiveModel = current.into();
            active.password_enabled = Set(false);
            active.passkey_enabled = Set(false);
            active.oidc_enabled = Set(true);
            active.updated_at = Set(Utc::now());
            active.update(&txn).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let outcome = enforce_oidc_only_invariant(&state_a, &txn).await;
            if outcome.is_ok() {
                txn.commit().await.unwrap();
            }
            outcome.is_ok()
        });
        let b = tokio::spawn(async move {
            // Let task A acquire the advisory lock first.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            barrier_b.wait().await;
            let txn = db_b.begin().await.unwrap();
            lock_console_oidc_policy_guard(&txn).await.unwrap();
            let binding = auth_provider_binding::Entity::find_by_id(binding_id)
                .lock_exclusive()
                .one(&txn)
                .await
                .unwrap()
                .unwrap();
            let mut active: auth_provider_binding::ActiveModel = binding.into();
            active.enabled = Set(false);
            active.updated_at = Set(Utc::now());
            active.update(&txn).await.unwrap();
            let outcome = enforce_oidc_only_invariant(&state_b, &txn).await;
            if outcome.is_ok() {
                txn.commit().await.unwrap();
            }
            outcome.is_ok()
        });
        let a_ok = tokio::time::timeout(std::time::Duration::from_secs(5), a)
            .await
            .expect("policy transaction deadlocked")
            .unwrap();
        let b_ok = tokio::time::timeout(std::time::Duration::from_secs(5), b)
            .await
            .expect("binding transaction deadlocked")
            .unwrap();
        assert!(a_ok, "enabling OIDC-only should succeed first");
        assert!(!b_ok, "disabling the last valid binding must be rejected");
        let final_policy = console_auth_setting::Entity::find_by_id(1)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let final_binding =
            auth_provider_binding::Entity::find_by_id(binding_id)
                .one(&db)
                .await
                .unwrap()
                .unwrap();
        assert!(final_policy.oidc_enabled);
        assert!(!final_policy.password_enabled);
        assert!(
            final_binding.enabled,
            "rejected binding disable must roll back"
        );
    }

    async fn reset_console_pg_rows(db: &sea_orm::DatabaseConnection) {
        db.execute_unprepared(
            "UPDATE console_auth_settings SET password_enabled = true, \
             passkey_enabled = true, oidc_enabled = false WHERE id = 1",
        )
        .await
        .unwrap();
        db.execute_unprepared("DELETE FROM console_auth_center_identities")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_auth_center_states")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_auth_center_codes")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_role_mappings")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_user_identities")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_oidc_states")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_oidc_codes")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_oidc_providers")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM auth_provider_bindings")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM auth_providers")
            .await
            .unwrap();
    }

    async fn enable_console_auth_center(db: &sea_orm::DatabaseConnection) {
        let now = Utc::now();
        let settings = auth_center_setting::Entity::find_by_id(1)
            .one(db)
            .await
            .unwrap()
            .unwrap();
        let mut active: auth_center_setting::ActiveModel = settings.into();
        active.enabled = Set(true);
        active.public_url = Set("https://console.test".into());
        active.master_secret = Set("legacy-master".into());
        active.private_key_der_b64 = Set("legacy-key".into());
        active.jwk_x = Set("x".into());
        active.jwk_y = Set("y".into());
        active.kid = Set("kid".into());
        active.updated_at = Set(now);
        active.update(db).await.unwrap();
    }

    async fn seed_console_provider_and_binding(
        db: &sea_orm::DatabaseConnection,
    ) -> (auth_provider::Model, auth_provider_binding::Model) {
        let now = Utc::now();
        let provider_id = uuid::Uuid::new_v4();
        let provider = auth_provider::ActiveModel {
            id: Set(provider_id),
            name: Set(format!("provider-{provider_id}")),
            kind: Set("oidc".into()),
            enabled: Set(true),
            config: Set(serde_json::json!({
                "issuer": "https://idp.example.com"
            })),
            config_version: Set(1),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(db)
        .await
        .unwrap();
        let binding_id = uuid::Uuid::new_v4();
        let binding = auth_provider_binding::ActiveModel {
            id: Set(binding_id),
            provider_id: Set(provider_id),
            consumer_kind: Set("console".into()),
            consumer_id: Set(None),
            enabled: Set(true),
            config: Set(serde_json::json!({"client_id": "client"})),
            config_version: Set(1),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(db)
        .await
        .unwrap();
        (provider, binding)
    }

    #[tokio::test]
    #[ignore = "needs PINGWAF_TEST_DATABASE_URL pointing at a throwaway PostgreSQL"]
    async fn binding_delete_requires_unlink_and_admin_count_validates_config() {
        let url = std::env::var("PINGWAF_TEST_DATABASE_URL").expect(
            "set PINGWAF_TEST_DATABASE_URL to a throwaway PostgreSQL database",
        );
        let db = Database::connect(&url).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        reset_console_pg_rows(&db).await;
        enable_console_auth_center(&db).await;

        let now = Utc::now();
        let admin_id = uuid::Uuid::new_v4();
        user::ActiveModel {
            id: Set(admin_id),
            email: Set(format!("{admin_id}@example.com")),
            password_hash: Set("hash".into()),
            auth_source: Set(auth_source::LOCAL.into()),
            break_glass: Set(false),
            name: Set(None),
            role: Set(role::ADMIN.into()),
            disabled: Set(false),
            must_change_password: Set(false),
            token_version: Set(0),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&db)
        .await
        .unwrap();
        let (provider, binding) = seed_console_provider_and_binding(&db).await;
        let identity_id = uuid::Uuid::new_v4();
        console_auth_center_identity::ActiveModel {
            id: Set(identity_id),
            user_id: Set(admin_id),
            binding_id: Set(binding.id),
            issuer: Set("https://console.test/auth-center".into()),
            subject: Set("subject-admin".into()),
            email_at_link: Set(None),
            created_at: Set(now),
            last_login_at: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();
        let state = AppState::new(
            db.clone(),
            ServerConfig {
                console_auth_center_enabled: true,
                public_url: Some("https://console.test".into()),
                ..Default::default()
            },
            AgentRegistry::new(),
        );

        // P2-02: valid config counts; invalid local provider config fails closed.
        assert_eq!(oidc_admin_count(&state).await.unwrap(), 1);
        let mut invalid_provider: auth_provider::ActiveModel =
            provider.clone().into();
        invalid_provider.config = Set(serde_json::json!({
            "issuer": "http://idp.example.com"
        }));
        invalid_provider.updated_at = Set(Utc::now());
        invalid_provider.update(&db).await.unwrap();
        assert!(
            oidc_admin_count(&state).await.is_err(),
            "invalid provider config must fail closed"
        );
        let mut restored_provider: auth_provider::ActiveModel =
            provider.clone().into();
        restored_provider.config = Set(serde_json::json!({
            "issuer": "https://idp.example.com"
        }));
        restored_provider.updated_at = Set(Utc::now());
        restored_provider.update(&db).await.unwrap();
        assert_eq!(oidc_admin_count(&state).await.unwrap(), 1);

        // P2-01: deleting a binding with linked identities is refused; after
        // explicit unlink the deletion succeeds.
        let refused = crate::api::auth_center::delete_binding(
            State(state.clone()),
            admin_user(admin_id),
            axum::extract::Path(binding.id.to_string()),
        )
        .await;
        assert!(
            refused.is_err(),
            "binding with identities must not be deleted"
        );
        assert!(auth_provider_binding::Entity::find_by_id(binding.id)
            .one(&db)
            .await
            .unwrap()
            .is_some());
        assert!(
            console_auth_center_identity::Entity::find_by_id(identity_id)
                .one(&db)
                .await
                .unwrap()
                .is_some()
        );
        console_auth_center_identity::Entity::delete_by_id(identity_id)
            .exec(&db)
            .await
            .unwrap();
        let _ = crate::api::auth_center::delete_binding(
            State(state.clone()),
            admin_user(admin_id),
            axum::extract::Path(binding.id.to_string()),
        )
        .await
        .unwrap();
        assert!(auth_provider_binding::Entity::find_by_id(binding.id)
            .one(&db)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    #[ignore = "needs PINGWAF_TEST_DATABASE_URL pointing at a throwaway PostgreSQL"]
    async fn role_mapping_crud_waits_for_shared_lock_and_revokes_sessions() {
        let url = std::env::var("PINGWAF_TEST_DATABASE_URL").expect(
            "set PINGWAF_TEST_DATABASE_URL to a throwaway PostgreSQL database",
        );
        let db = Database::connect(&url).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        reset_console_pg_rows(&db).await;

        let now = Utc::now();
        let admin_id = uuid::Uuid::new_v4();
        user::ActiveModel {
            id: Set(admin_id),
            email: Set(format!("{admin_id}@example.com")),
            password_hash: Set("hash".into()),
            auth_source: Set(auth_source::LOCAL.into()),
            break_glass: Set(false),
            name: Set(None),
            role: Set(role::ADMIN.into()),
            disabled: Set(false),
            must_change_password: Set(false),
            token_version: Set(0),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&db)
        .await
        .unwrap();
        let provider_id = uuid::Uuid::new_v4();
        let provider = console_oidc_provider::ActiveModel {
            id: Set(provider_id),
            name: Set(format!("legacy-{provider_id}")),
            enabled: Set(true),
            issuer: Set("https://legacy.example.com".into()),
            client_id: Set("legacy-client".into()),
            client_secret: Set(String::new()),
            scopes: Set(serde_json::json!(["openid"])),
            auto_provision: Set(false),
            allow_private_network: Set(false),
            allow_insecure_http: Set(false),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&db)
        .await
        .unwrap();
        let oidc_user_id = uuid::Uuid::new_v4();
        user::ActiveModel {
            id: Set(oidc_user_id),
            email: Set(format!("{oidc_user_id}@example.com")),
            password_hash: Set("hash".into()),
            auth_source: Set(auth_source::OIDC.into()),
            break_glass: Set(false),
            name: Set(None),
            role: Set(role::VIEWER.into()),
            disabled: Set(false),
            must_change_password: Set(false),
            token_version: Set(0),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&db)
        .await
        .unwrap();
        console_user_identity::ActiveModel {
            id: Set(uuid::Uuid::new_v4()),
            user_id: Set(oidc_user_id),
            provider_id: Set(provider.id),
            issuer: Set(provider.issuer.clone()),
            subject: Set("subject-1".into()),
            email_at_link: Set(None),
            created_at: Set(now),
            last_login_at: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();
        let state = AppState::new(
            db.clone(),
            ServerConfig::default(),
            AgentRegistry::new(),
        );

        // Create waits for the shared lock and bumps sessions in its txn.
        let db_a = Database::connect(&url).await.unwrap();
        let txn_a = db_a.begin().await.unwrap();
        lock_console_oidc_policy_guard(&txn_a).await.unwrap();
        let state_create = state.clone();
        let provider_id_text = provider.id.to_string();
        let create_task = tokio::spawn(async move {
            create_role_mapping(
                State(state_create),
                admin_user(admin_id),
                axum::extract::Path(provider_id_text),
                Json(RoleMappingRequest {
                    claim: "role".into(),
                    operator: "eq".into(),
                    value: "admins".into(),
                    role: role::ADMIN.into(),
                    priority: 1,
                    enabled: true,
                }),
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(
            !create_task.is_finished(),
            "create role mapping must wait for the shared lock"
        );
        txn_a.commit().await.unwrap();
        let (_, Json(created)) = create_task.await.unwrap().unwrap();
        let mapping_id = created.id;
        assert_eq!(
            user::Entity::find_by_id(oidc_user_id)
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .token_version,
            1
        );

        // Update waits for the shared lock and bumps sessions atomically.
        let db_a = Database::connect(&url).await.unwrap();
        let txn_a = db_a.begin().await.unwrap();
        lock_console_oidc_policy_guard(&txn_a).await.unwrap();
        let state_update = state.clone();
        let provider_id_text = provider.id.to_string();
        let mapping_id_text = mapping_id.to_string();
        let update_task = tokio::spawn(async move {
            update_role_mapping(
                State(state_update),
                admin_user(admin_id),
                axum::extract::Path((provider_id_text, mapping_id_text)),
                Json(RoleMappingRequest {
                    claim: "role".into(),
                    operator: "eq".into(),
                    value: "admins".into(),
                    role: role::VIEWER.into(),
                    priority: 1,
                    enabled: true,
                }),
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(
            !update_task.is_finished(),
            "update role mapping must wait for the shared lock"
        );
        txn_a.commit().await.unwrap();
        let Json(updated) = update_task.await.unwrap().unwrap();
        assert_eq!(updated.role, role::VIEWER);
        assert_eq!(
            user::Entity::find_by_id(oidc_user_id)
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .token_version,
            2
        );

        // Delete waits for the shared lock and bumps sessions atomically.
        let db_a = Database::connect(&url).await.unwrap();
        let txn_a = db_a.begin().await.unwrap();
        lock_console_oidc_policy_guard(&txn_a).await.unwrap();
        let state_delete = state.clone();
        let provider_id_text = provider.id.to_string();
        let mapping_id_text = mapping_id.to_string();
        let delete_task = tokio::spawn(async move {
            delete_role_mapping(
                State(state_delete),
                admin_user(admin_id),
                axum::extract::Path((provider_id_text, mapping_id_text)),
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(
            !delete_task.is_finished(),
            "delete role mapping must wait for the shared lock"
        );
        txn_a.commit().await.unwrap();
        delete_task.await.unwrap().unwrap();
        assert_eq!(
            user::Entity::find_by_id(oidc_user_id)
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .token_version,
            3
        );
        assert!(console_role_mapping::Entity::find_by_id(mapping_id)
            .one(&db)
            .await
            .unwrap()
            .is_none());
    }
}
