//! Unified authentication platform management API.
//!
//! Admin routes manage the platform singleton settings, built-in provider
//! plugins, external providers and consumer bindings. Secrets are stored in
//! `auth_binding_secrets`, masked on every read, and never included in logs.
//! Site consumers can read only their own enabled bindings with site read
//! permission; console/portal selection is admin-only.

use std::collections::{BTreeMap, HashMap, HashSet};

use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection,
    EntityTrait, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, Set,
    TransactionTrait,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::api::common::load_site_read;
use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::auth::AdminUser;
use crate::auth_center::secrets::{
    binding_secret_aad, encryption_configured, is_sealed, seal_secret,
    MASTER_SECRET_AAD, PRIVATE_KEY_AAD,
};
use crate::auth_center::settings::{
    ensure_material, normalize_public_url, MaterialInput,
};
use crate::auth_center::{plugin_for, plugin_info, plugins, SECRET_MASK};
use crate::models::{
    auth_binding_secret, auth_center_code, auth_center_flow,
    auth_center_setting, auth_provider, auth_provider_binding,
    console_auth_center_code, console_auth_center_identity,
    console_auth_center_state, site,
};

const MAX_PROVIDER_NAME_LEN: usize = 128;
const CONSUMER_KINDS: [&str; 3] = ["console", "portal", "site"];

fn empty_object() -> Value {
    json!({})
}

fn bump_config_version(current: i64) -> Result<i64, ApiError> {
    current.checked_add(1).ok_or_else(|| {
        ApiError::Internal(
            "unified authentication platform configuration version limit reached"
                .to_string(),
        )
    })
}

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/auth-center/settings",
            get(get_settings).put(update_settings),
        )
        .route("/auth-center/plugins", get(list_plugins))
        .route(
            "/auth-center/providers",
            get(list_providers).post(create_provider),
        )
        .route(
            "/auth-center/providers/{provider_id}",
            get(show_provider)
                .put(update_provider)
                .delete(delete_provider),
        )
        .route(
            "/auth-center/providers/{provider_id}/test",
            post(test_provider),
        )
        .route(
            "/auth-center/bindings",
            get(list_bindings).post(create_binding),
        )
        .route(
            "/auth-center/bindings/{binding_id}",
            get(show_binding).put(update_binding).delete(delete_binding),
        )
        .route(
            "/auth-center/bindings/{binding_id}/test",
            post(test_binding),
        )
        .route(
            "/auth-center/consumers/site/{site_id}/bindings",
            get(site_consumer_bindings),
        )
        .route(
            "/auth-center/consumers/console/bindings",
            get(console_consumer_bindings),
        )
        .route(
            "/auth-center/consumers/portal/bindings",
            get(portal_consumer_bindings),
        )
}

// ─── Settings ─────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
struct SettingsView {
    enabled: bool,
    listener_running: bool,
    public_url: String,
    master_secret_configured: bool,
    key_configured: bool,
    kid: String,
    updated_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Deserialize, Default)]
struct UpdateSettingsRequest {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    public_url: Option<String>,
}

fn default_settings() -> auth_center_setting::Model {
    auth_center_setting::Model {
        id: 1,
        enabled: false,
        public_url: String::new(),
        master_secret: String::new(),
        private_key_der_b64: String::new(),
        jwk_x: String::new(),
        jwk_y: String::new(),
        kid: String::new(),
        config_version: 1,
        updated_at: Utc::now(),
    }
}

fn decrypt_settings_row(
    row: auth_center_setting::Model,
) -> Result<auth_center_setting::Model, ApiError> {
    crate::auth_center::secrets::decrypt_settings_row(row).map_err(|err| {
        tracing::error!(error = %err, "unified authentication platform settings decryption failed");
        ApiError::Internal(
            "Unified authentication platform settings could not be decrypted; check PINGWAF_SECRET_KEY"
                .to_string(),
        )
    })
}

async fn load_settings(
    db: &DatabaseConnection,
) -> Result<auth_center_setting::Model, ApiError> {
    let row = auth_center_setting::Entity::find_by_id(1)
        .one(db)
        .await?
        .unwrap_or_else(default_settings);
    decrypt_settings_row(row)
}

fn settings_view(
    row: &auth_center_setting::Model,
    listener_running: bool,
) -> SettingsView {
    SettingsView {
        enabled: row.enabled,
        listener_running,
        public_url: row.public_url.clone(),
        master_secret_configured: !row.master_secret.is_empty(),
        key_configured: !row.private_key_der_b64.is_empty()
            && !row.jwk_x.is_empty()
            && !row.jwk_y.is_empty()
            && !row.kid.is_empty(),
        kid: row.kid.clone(),
        updated_at: row.updated_at,
    }
}

async fn get_settings(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> Result<Json<SettingsView>, ApiError> {
    let row = load_settings(&state.db).await?;
    let listener_running = state.auth_center_runtime.is_running().await;
    Ok(Json(settings_view(&row, listener_running)))
}

async fn update_settings(
    State(state): State<AppState>,
    _admin: AdminUser,
    Json(payload): Json<UpdateSettingsRequest>,
) -> Result<Json<SettingsView>, ApiError> {
    let txn = state.db.begin().await?;
    crate::api::console_auth::lock_console_oidc_policy_guard(&txn).await?;
    let raw_existing = auth_center_setting::Entity::find_by_id(1)
        .lock_exclusive()
        .one(&txn)
        .await?;
    let current = match raw_existing.as_ref() {
        Some(row) => decrypt_settings_row(row.clone())?,
        None => default_settings(),
    };
    let enabled = payload.enabled.unwrap_or(current.enabled);
    let public_url = match payload.public_url {
        Some(raw) => {
            normalize_public_url(&raw).map_err(ApiError::BadRequest)?
        },
        None => current.public_url.clone(),
    };
    if enabled && public_url.is_empty() {
        return Err(ApiError::BadRequest(
            "public_url is required when the unified authentication platform is enabled"
                .to_string(),
        ));
    }
    let material = ensure_material(MaterialInput {
        master_secret: current.master_secret.clone(),
        private_key_der_b64: current.private_key_der_b64.clone(),
        jwk_x: current.jwk_x.clone(),
        jwk_y: current.jwk_y.clone(),
        kid: current.kid.clone(),
    })
    .map_err(ApiError::internal_generic)?;
    let material_changed = material.master_secret != current.master_secret
        || material.private_key_der_b64 != current.private_key_der_b64
        || material.jwk_x != current.jwk_x
        || material.jwk_y != current.jwk_y
        || material.kid != current.kid;
    let (stored_master_secret, stored_private_key) = if material_changed {
        let sealed_master =
            seal_secret(&material.master_secret, MASTER_SECRET_AAD)
                .map_err(ApiError::BadRequest)?;
        let sealed_key =
            seal_secret(&material.private_key_der_b64, PRIVATE_KEY_AAD)
                .map_err(ApiError::BadRequest)?;
        (sealed_master, sealed_key)
    } else if let Some(raw) = raw_existing.as_ref() {
        let master = if raw.master_secret.is_empty()
            || is_sealed(&raw.master_secret)
            || !encryption_configured()
        {
            raw.master_secret.clone()
        } else {
            seal_secret(&raw.master_secret, MASTER_SECRET_AAD)
                .map_err(ApiError::BadRequest)?
        };
        let key = if raw.private_key_der_b64.is_empty()
            || is_sealed(&raw.private_key_der_b64)
            || !encryption_configured()
        {
            raw.private_key_der_b64.clone()
        } else {
            seal_secret(&raw.private_key_der_b64, PRIVATE_KEY_AAD)
                .map_err(ApiError::BadRequest)?
        };
        (master, key)
    } else {
        return Err(ApiError::internal_generic(
            "unified authentication platform material missing",
        ));
    };
    let now = Utc::now();
    let settings_changed = public_url != current.public_url
        || enabled != current.enabled
        || material_changed;
    let next_config_version = if settings_changed {
        bump_config_version(current.config_version)?
    } else {
        current.config_version.max(1)
    };
    let row = if let Some(existing) = raw_existing {
        let mut active: auth_center_setting::ActiveModel = existing.into();
        active.enabled = Set(enabled);
        active.public_url = Set(public_url);
        active.master_secret = Set(stored_master_secret);
        active.private_key_der_b64 = Set(stored_private_key);
        active.jwk_x = Set(material.jwk_x);
        active.jwk_y = Set(material.jwk_y);
        active.kid = Set(material.kid);
        active.config_version = Set(next_config_version);
        active.updated_at = Set(now);
        active.update(&txn).await?
    } else {
        let insert = auth_center_setting::ActiveModel {
            id: Set(1),
            enabled: Set(enabled),
            public_url: Set(public_url),
            master_secret: Set(stored_master_secret),
            private_key_der_b64: Set(stored_private_key),
            jwk_x: Set(material.jwk_x),
            jwk_y: Set(material.jwk_y),
            kid: Set(material.kid),
            config_version: Set(1),
            updated_at: Set(now),
        };
        insert.insert(&txn).await?
    };
    if settings_changed {
        auth_center_flow::Entity::delete_many().exec(&txn).await?;
        auth_center_code::Entity::delete_many().exec(&txn).await?;
    }
    crate::api::console_auth::enforce_oidc_only_invariant(&state, &txn).await?;
    txn.commit().await?;
    let listener_running = state.auth_center_runtime.is_running().await;
    Ok(Json(settings_view(&row, listener_running)))
}

// ─── Plugins ──────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
struct PluginListView {
    plugins: Vec<crate::auth_center::PluginInfo>,
}

async fn list_plugins(_admin: AdminUser) -> Json<PluginListView> {
    Json(PluginListView {
        plugins: plugins().into_iter().map(plugin_info).collect(),
    })
}

// ─── Providers ────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Default, Serialize)]
struct ProviderUsage {
    console: u64,
    portal: u64,
    site: u64,
}

#[derive(Debug, Serialize)]
struct ProviderView {
    id: Uuid,
    name: String,
    kind: String,
    enabled: bool,
    config: Value,
    usage: ProviderUsage,
    created_at: chrono::DateTime<Utc>,
    updated_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct CreateProviderRequest {
    name: String,
    kind: String,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default = "empty_object")]
    config: Value,
}

#[derive(Debug, Deserialize, Default)]
struct UpdateProviderRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    config: Option<Value>,
}

fn validate_provider_name(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > MAX_PROVIDER_NAME_LEN {
        return Err(ApiError::BadRequest(format!(
            "name must be 1-{MAX_PROVIDER_NAME_LEN} characters"
        )));
    }
    if crate::api::unified_auth::is_reserved_builtin_provider_name(name) {
        return Err(ApiError::BadRequest(format!(
            "'{name}' is reserved for the unified auth provider"
        )));
    }
    Ok(name.to_string())
}

fn provider_plugin(
    kind: &str,
) -> Result<&'static dyn crate::auth_center::AuthProviderPlugin, ApiError> {
    plugin_for(kind).ok_or_else(|| {
        let supported = crate::auth_center::plugins()
            .into_iter()
            .map(|plugin| plugin.kind())
            .collect::<Vec<_>>()
            .join(", ");
        ApiError::BadRequest(format!(
            "unsupported provider kind '{kind}'; supported kinds: {supported}"
        ))
    })
}

fn provider_view(
    row: auth_provider::Model,
    usage: ProviderUsage,
) -> ProviderView {
    ProviderView {
        id: row.id,
        name: row.name,
        kind: row.kind,
        enabled: row.enabled,
        config: row.config,
        usage,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

async fn load_provider(
    state: &AppState,
    id: Uuid,
) -> Result<auth_provider::Model, ApiError> {
    auth_provider::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("provider not found".to_string()))
}

async fn provider_usage(
    state: &AppState,
    provider_id: Option<Uuid>,
) -> Result<HashMap<Uuid, ProviderUsage>, ApiError> {
    let mut query = auth_provider_binding::Entity::find();
    if let Some(provider_id) = provider_id {
        query = query
            .filter(auth_provider_binding::Column::ProviderId.eq(provider_id));
    }
    let rows = query.all(&state.db).await?;
    let mut usage: HashMap<Uuid, ProviderUsage> = HashMap::new();
    for row in rows {
        let entry = usage.entry(row.provider_id).or_default();
        match row.consumer_kind.as_str() {
            "console" => entry.console += 1,
            "portal" => entry.portal += 1,
            "site" => entry.site += 1,
            _ => {},
        }
    }
    Ok(usage)
}

fn parse_uuid(value: &str, label: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(value)
        .map_err(|_| ApiError::BadRequest(format!("{label} is not a uuid")))
}

fn pg_sqlstate(err: &sea_orm::DbErr) -> Option<String> {
    match err {
        sea_orm::DbErr::Exec(sea_orm::RuntimeErr::SqlxError(
            sea_orm::sqlx::Error::Database(db_err),
        ))
        | sea_orm::DbErr::Query(sea_orm::RuntimeErr::SqlxError(
            sea_orm::sqlx::Error::Database(db_err),
        )) => db_err.code().map(|code| code.into_owned()),
        _ => None,
    }
}

fn is_db_unique_violation(err: &sea_orm::DbErr) -> bool {
    pg_sqlstate(err).as_deref() == Some("23505")
}

fn is_db_foreign_key_violation(err: &sea_orm::DbErr) -> bool {
    pg_sqlstate(err).as_deref() == Some("23503")
}

fn map_provider_create_error(err: sea_orm::DbErr, name: &str) -> ApiError {
    if is_db_unique_violation(&err) {
        ApiError::BadRequest(format!(
            "a provider named '{name}' already exists"
        ))
    } else {
        err.into()
    }
}

fn map_binding_create_error(err: sea_orm::DbErr, kind: &str) -> ApiError {
    if is_db_unique_violation(&err) {
        return if kind == "site" {
            ApiError::Conflict(
                "this site already has an identity provider binding; update or remove it first"
                    .to_string(),
            )
        } else {
            ApiError::BadRequest(
                "a binding for this provider and consumer already exists"
                    .to_string(),
            )
        };
    }
    if is_db_foreign_key_violation(&err) {
        return if kind == "site" {
            ApiError::NotFound("site not found".to_string())
        } else {
            ApiError::Conflict("provider no longer exists".to_string())
        };
    }
    err.into()
}

fn map_provider_delete_error(err: sea_orm::DbErr) -> ApiError {
    if is_db_foreign_key_violation(&err) {
        ApiError::Conflict(
            "provider is still referenced by bindings; remove them first"
                .to_string(),
        )
    } else {
        err.into()
    }
}

async fn list_providers(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> Result<Json<Vec<ProviderView>>, ApiError> {
    let rows = auth_provider::Entity::find()
        .order_by_asc(auth_provider::Column::Name)
        .all(&state.db)
        .await?;
    let usage = provider_usage(&state, None).await?;
    let views = rows
        .into_iter()
        .map(|row| {
            let usage = usage.get(&row.id).cloned().unwrap_or_default();
            provider_view(row, usage)
        })
        .collect();
    Ok(Json(views))
}

async fn create_provider(
    State(state): State<AppState>,
    admin: AdminUser,
    Json(payload): Json<CreateProviderRequest>,
) -> Result<Json<ProviderView>, ApiError> {
    let name = validate_provider_name(&payload.name)?;
    let kind = payload.kind.trim().to_ascii_lowercase();
    let plugin = provider_plugin(&kind)?;
    let config = plugin
        .validate_provider_config(&payload.config)
        .map_err(ApiError::BadRequest)?;
    let txn = state.db.begin().await?;
    crate::api::console_auth::lock_console_oidc_policy_guard(&txn).await?;
    if auth_provider::Entity::find()
        .filter(auth_provider::Column::Name.eq(name.as_str()))
        .one(&txn)
        .await?
        .is_some()
    {
        return Err(ApiError::BadRequest(format!(
            "a provider named '{name}' already exists"
        )));
    }
    let now = Utc::now();
    let row = auth_provider::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set(name.clone()),
        kind: Set(kind.clone()),
        enabled: Set(payload.enabled.unwrap_or(true)),
        config: Set(config),
        config_version: Set(1),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await
    .map_err(|err| map_provider_create_error(err, &name))?;
    crate::api::console_auth::enforce_oidc_only_invariant(&state, &txn).await?;
    txn.commit().await?;
    tracing::info!(
        provider_id = %row.id,
        provider = %name,
        kind = %kind,
        by = %admin.email,
        "unified authentication platform provider created"
    );
    Ok(Json(provider_view(row, ProviderUsage::default())))
}

async fn show_provider(
    State(state): State<AppState>,
    _admin: AdminUser,
    Path(provider_id): Path<String>,
) -> Result<Json<ProviderView>, ApiError> {
    let id = parse_uuid(&provider_id, "provider id")?;
    let row = load_provider(&state, id).await?;
    let usage = provider_usage(&state, Some(id))
        .await?
        .remove(&id)
        .unwrap_or_default();
    Ok(Json(provider_view(row, usage)))
}

/// Invalidates unfinished login flows and already-issued authorization codes
/// for the given bindings. Changing a provider/binding (or its secrets) must
/// not let an old flow or code finish with stale configuration/claims;
/// consumers simply start a fresh login.
async fn invalidate_flows_for_bindings<C: ConnectionTrait>(
    db: &C,
    binding_ids: &[Uuid],
) -> Result<(), ApiError> {
    if binding_ids.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = binding_ids.to_vec();
    auth_center_flow::Entity::delete_many()
        .filter(auth_center_flow::Column::BindingId.is_in(ids.iter().copied()))
        .exec(db)
        .await?;
    auth_center_code::Entity::delete_many()
        .filter(auth_center_code::Column::BindingId.is_in(ids.iter().copied()))
        .exec(db)
        .await?;
    Ok(())
}

async fn update_provider(
    State(state): State<AppState>,
    admin: AdminUser,
    Path(provider_id): Path<String>,
    Json(payload): Json<UpdateProviderRequest>,
) -> Result<Json<ProviderView>, ApiError> {
    let id = parse_uuid(&provider_id, "provider id")?;
    let txn = state.db.begin().await?;
    crate::api::console_auth::lock_console_oidc_policy_guard(&txn).await?;
    let row = auth_provider::Entity::find_by_id(id)
        .lock_exclusive()
        .one(&txn)
        .await?
        .ok_or_else(|| ApiError::NotFound("provider not found".to_string()))?;
    if let Some(kind) = payload.kind.as_deref() {
        if !kind.trim().eq_ignore_ascii_case(&row.kind) {
            return Err(ApiError::BadRequest(
                "provider kind cannot be changed".to_string(),
            ));
        }
    }
    let plugin = provider_plugin(&row.kind)?;
    let name = match payload.name {
        Some(raw) => validate_provider_name(&raw)?,
        None => row.name.clone(),
    };
    if name != row.name
        && auth_provider::Entity::find()
            .filter(auth_provider::Column::Name.eq(name.as_str()))
            .one(&txn)
            .await?
            .is_some()
    {
        return Err(ApiError::BadRequest(format!(
            "a provider named '{name}' already exists"
        )));
    }
    let config = match payload.config {
        Some(raw) => plugin
            .validate_provider_config(&raw)
            .map_err(ApiError::BadRequest)?,
        None => row.config.clone(),
    };
    let enabled = payload.enabled.unwrap_or(row.enabled);
    let next_config_version = bump_config_version(row.config_version)?;
    let mut active: auth_provider::ActiveModel = row.into();
    active.name = Set(name.clone());
    active.enabled = Set(enabled);
    active.config = Set(config);
    active.config_version = Set(next_config_version);
    active.updated_at = Set(Utc::now());
    let updated = active
        .update(&txn)
        .await
        .map_err(|err| map_provider_create_error(err, &name))?;
    let affected: Vec<Uuid> = auth_provider_binding::Entity::find()
        .filter(auth_provider_binding::Column::ProviderId.eq(updated.id))
        .all(&txn)
        .await?
        .into_iter()
        .map(|binding| binding.id)
        .collect();
    invalidate_flows_for_bindings(&txn, &affected).await?;
    crate::api::console_auth::enforce_oidc_only_invariant(&state, &txn).await?;
    txn.commit().await?;
    tracing::info!(
        provider_id = %updated.id,
        provider = %name,
        enabled,
        by = %admin.email,
        "unified authentication platform provider updated"
    );
    let usage = provider_usage(&state, Some(id))
        .await?
        .remove(&id)
        .unwrap_or_default();
    Ok(Json(provider_view(updated, usage)))
}

async fn delete_provider(
    State(state): State<AppState>,
    admin: AdminUser,
    Path(provider_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let id = parse_uuid(&provider_id, "provider id")?;
    let txn = state.db.begin().await?;
    crate::api::console_auth::lock_console_oidc_policy_guard(&txn).await?;
    let row = auth_provider::Entity::find_by_id(id)
        .lock_exclusive()
        .one(&txn)
        .await?
        .ok_or_else(|| ApiError::NotFound("provider not found".to_string()))?;
    let count = auth_provider_binding::Entity::find()
        .filter(auth_provider_binding::Column::ProviderId.eq(id))
        .all(&txn)
        .await?
        .len();
    if count > 0 {
        return Err(ApiError::Conflict(format!(
            "{count} binding(s) still use this provider; remove them first"
        )));
    }
    auth_provider::Entity::delete_by_id(id)
        .exec(&txn)
        .await
        .map_err(map_provider_delete_error)?;
    crate::api::console_auth::enforce_oidc_only_invariant(&state, &txn).await?;
    txn.commit().await?;
    tracing::info!(
        provider_id = %id,
        provider = %row.name,
        by = %admin.email,
        "unified authentication platform provider deleted"
    );
    Ok(Json(json!({ "deleted": true })))
}

async fn test_provider(
    State(state): State<AppState>,
    _admin: AdminUser,
    Path(provider_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let id = parse_uuid(&provider_id, "provider id")?;
    let row = load_provider(&state, id).await?;
    let plugin = provider_plugin(&row.kind)?;
    plugin
        .validate_provider_config(&row.config)
        .map_err(ApiError::BadRequest)?;
    let details = plugin
        .test_connection(&row.config, None, None)
        .await
        .map_err(|err| {
            ApiError::BadGateway(format!("connection test failed: {err}"))
        })?;
    Ok(Json(json!({
        "ok": true,
        "kind": row.kind,
        "details": details,
    })))
}

// ─── Bindings ─────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
struct BindingView {
    id: Uuid,
    provider_id: Uuid,
    provider_name: String,
    provider_kind: String,
    consumer_kind: String,
    consumer_id: Option<Uuid>,
    enabled: bool,
    config: Value,
    secrets: Map<String, Value>,
    created_at: chrono::DateTime<Utc>,
    updated_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Serialize)]
struct ConsumerBindingView {
    id: Uuid,
    provider_id: Uuid,
    provider_name: String,
    provider_kind: String,
}

#[derive(Debug, Deserialize, Default)]
struct BindingQuery {
    #[serde(default)]
    consumer_kind: Option<String>,
    #[serde(default)]
    consumer_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateBindingRequest {
    provider_id: Uuid,
    consumer_kind: String,
    #[serde(default)]
    consumer_id: Option<Uuid>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default = "empty_object")]
    config: Value,
    #[serde(default)]
    secrets: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, Default)]
struct UpdateBindingRequest {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    config: Option<Value>,
    #[serde(default)]
    secrets: BTreeMap<String, String>,
}

fn normalize_consumer_kind(raw: &str) -> Result<String, ApiError> {
    let kind = raw.trim().to_ascii_lowercase();
    if !CONSUMER_KINDS.contains(&kind.as_str()) {
        return Err(ApiError::BadRequest(
            "consumer_kind must be console, portal or site".to_string(),
        ));
    }
    Ok(kind)
}

fn validate_consumer_target(
    consumer_kind: &str,
    consumer_id: Option<Uuid>,
) -> Result<String, ApiError> {
    let kind = normalize_consumer_kind(consumer_kind)?;
    match kind.as_str() {
        "site" => {
            if consumer_id.is_none() {
                return Err(ApiError::BadRequest(
                    "consumer_id is required for site bindings".to_string(),
                ));
            }
        },
        _ => {
            if consumer_id.is_some() {
                return Err(ApiError::BadRequest(
                    "consumer_id must be omitted for console/portal bindings"
                        .to_string(),
                ));
            }
        },
    }
    Ok(kind)
}

fn mask_binding_secrets(
    plugin: &dyn crate::auth_center::AuthProviderPlugin,
    secrets: &BTreeMap<String, String>,
) -> Map<String, Value> {
    let mut masked = Map::new();
    for field in plugin.secret_fields() {
        let value = secrets
            .get(*field)
            .filter(|value| !value.is_empty())
            .map(|_| SECRET_MASK)
            .unwrap_or("");
        masked.insert((*field).to_string(), Value::String(value.to_string()));
    }
    masked
}

/// Applies mask round-trip semantics to submitted binding secrets:
/// omitted keeps stored, `"***"` keeps a stored secret (and is refused when
/// none exists), `""` clears, any other value replaces.
fn merge_binding_secrets(
    plugin: &dyn crate::auth_center::AuthProviderPlugin,
    submitted: &BTreeMap<String, String>,
    existing: &BTreeMap<String, String>,
    creating: bool,
) -> Result<BTreeMap<String, String>, ApiError> {
    for key in submitted.keys() {
        if !plugin.secret_fields().contains(&key.as_str()) {
            return Err(ApiError::BadRequest(format!(
                "unknown secret field '{key}'"
            )));
        }
    }
    let mut merged = existing.clone();
    for field in plugin.secret_fields() {
        let Some(raw) = submitted.get(*field) else {
            continue;
        };
        if raw == SECRET_MASK {
            let has_stored =
                existing.get(*field).is_some_and(|value| !value.is_empty());
            if creating || !has_stored {
                return Err(ApiError::BadRequest(format!(
                    "secret field '{field}' is masked but no stored value exists"
                )));
            }
            continue;
        }
        if raw.is_empty() {
            merged.remove(*field);
        } else {
            merged.insert((*field).to_string(), raw.clone());
        }
    }
    Ok(merged)
}

async fn load_binding_secrets<C: ConnectionTrait>(
    db: &C,
    binding_id: Uuid,
) -> Result<BTreeMap<String, String>, ApiError> {
    crate::auth_center::secrets::load_binding_secrets(db, binding_id)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, binding_id = %binding_id, "unified authentication platform binding secret loading failed");
            ApiError::Internal(
                "Stored unified authentication platform secret could not be decrypted; check PINGWAF_SECRET_KEY"
                    .to_string(),
            )
        })
}

async fn replace_binding_secrets<C: ConnectionTrait>(
    db: &C,
    binding_id: Uuid,
    plugin: &dyn crate::auth_center::AuthProviderPlugin,
    secrets: &BTreeMap<String, String>,
) -> Result<(), ApiError> {
    auth_binding_secret::Entity::delete_many()
        .filter(auth_binding_secret::Column::BindingId.eq(binding_id))
        .exec(db)
        .await?;
    for field in plugin.secret_fields() {
        let Some(value) = secrets.get(*field) else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        let aad = binding_secret_aad(binding_id, field);
        let sealed = seal_secret(value, &aad).map_err(ApiError::BadRequest)?;
        auth_binding_secret::ActiveModel {
            binding_id: Set(binding_id),
            field: Set((*field).to_string()),
            value: Set(sealed),
        }
        .insert(db)
        .await?;
    }
    Ok(())
}

fn binding_view(
    row: auth_provider_binding::Model,
    provider: &auth_provider::Model,
    plugin: &dyn crate::auth_center::AuthProviderPlugin,
    secrets: &BTreeMap<String, String>,
) -> BindingView {
    BindingView {
        id: row.id,
        provider_id: row.provider_id,
        provider_name: provider.name.clone(),
        provider_kind: provider.kind.clone(),
        consumer_kind: row.consumer_kind,
        consumer_id: row.consumer_id,
        enabled: row.enabled,
        config: row.config,
        secrets: mask_binding_secrets(plugin, secrets),
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

async fn load_binding(
    state: &AppState,
    id: Uuid,
) -> Result<auth_provider_binding::Model, ApiError> {
    auth_provider_binding::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("binding not found".to_string()))
}

async fn find_target_binding<C: ConnectionTrait>(
    db: &C,
    provider_id: Uuid,
    consumer_kind: &str,
    consumer_id: Option<Uuid>,
) -> Result<Option<auth_provider_binding::Model>, ApiError> {
    let mut query = auth_provider_binding::Entity::find()
        .filter(auth_provider_binding::Column::ProviderId.eq(provider_id))
        .filter(auth_provider_binding::Column::ConsumerKind.eq(consumer_kind));
    query = match consumer_id {
        Some(id) => {
            query.filter(auth_provider_binding::Column::ConsumerId.eq(id))
        },
        None => {
            query.filter(auth_provider_binding::Column::ConsumerId.is_null())
        },
    };
    Ok(query.one(db).await?)
}

async fn list_bindings(
    State(state): State<AppState>,
    _admin: AdminUser,
    Query(query): Query<BindingQuery>,
) -> Result<Json<Vec<BindingView>>, ApiError> {
    let mut find = auth_provider_binding::Entity::find();
    if let Some(raw) = query.consumer_kind.as_deref() {
        let kind = normalize_consumer_kind(raw)?;
        find =
            find.filter(auth_provider_binding::Column::ConsumerKind.eq(kind));
    }
    if let Some(raw) = query.consumer_id.as_deref() {
        let id = parse_uuid(raw, "consumer id")?;
        find = find.filter(auth_provider_binding::Column::ConsumerId.eq(id));
    }
    let rows = find
        .order_by_asc(auth_provider_binding::Column::ConsumerKind)
        .order_by_asc(auth_provider_binding::Column::CreatedAt)
        .order_by_asc(auth_provider_binding::Column::Id)
        .all(&state.db)
        .await?;
    let providers: HashMap<Uuid, auth_provider::Model> =
        auth_provider::Entity::find()
            .all(&state.db)
            .await?
            .into_iter()
            .map(|row| (row.id, row))
            .collect();
    let mut views = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(provider) = providers.get(&row.provider_id) else {
            continue;
        };
        let plugin = provider_plugin(&provider.kind)?;
        let secrets = load_binding_secrets(&state.db, row.id).await?;
        views.push(binding_view(row, provider, plugin, &secrets));
    }
    Ok(Json(views))
}

async fn create_binding(
    State(state): State<AppState>,
    admin: AdminUser,
    Json(payload): Json<CreateBindingRequest>,
) -> Result<Json<BindingView>, ApiError> {
    let kind =
        validate_consumer_target(&payload.consumer_kind, payload.consumer_id)?;
    if kind == "site" {
        let site_id = payload.consumer_id.expect("validated site id");
        if site::Entity::find_by_id(site_id)
            .one(&state.db)
            .await?
            .is_none()
        {
            return Err(ApiError::NotFound("site not found".to_string()));
        }
    }
    let provider = load_provider(&state, payload.provider_id).await?;
    let enabled = payload.enabled.unwrap_or(false);
    if enabled && !provider.enabled {
        return Err(ApiError::BadRequest(
            "cannot enable a binding for a disabled provider".to_string(),
        ));
    }
    let plugin = provider_plugin(&provider.kind)?;
    if plugin.validate_provider_config(&provider.config).is_err() {
        return Err(ApiError::BadRequest(
            "provider configuration is invalid; update it first".to_string(),
        ));
    }
    let merged_secrets = merge_binding_secrets(
        plugin,
        &payload.secrets,
        &BTreeMap::new(),
        true,
    )?;
    let config = plugin
        .validate_binding_config(&payload.config, &merged_secrets)
        .map_err(ApiError::BadRequest)?;
    let now = Utc::now();
    let binding_id = Uuid::new_v4();
    let txn = state.db.begin().await?;
    crate::api::console_auth::lock_console_oidc_policy_guard(&txn).await?;
    let locked_provider = auth_provider::Entity::find_by_id(provider.id)
        .lock_exclusive()
        .one(&txn)
        .await?
        .ok_or_else(|| ApiError::NotFound("provider not found".to_string()))?;
    if enabled && !locked_provider.enabled {
        return Err(ApiError::BadRequest(
            "cannot enable a binding for a disabled provider".to_string(),
        ));
    }
    if plugin
        .validate_provider_config(&locked_provider.config)
        .is_err()
    {
        return Err(ApiError::BadRequest(
            "provider configuration is invalid; update it first".to_string(),
        ));
    }
    if find_target_binding(&txn, locked_provider.id, &kind, payload.consumer_id)
        .await?
        .is_some()
    {
        return Err(ApiError::BadRequest(
            "a binding for this provider and consumer already exists"
                .to_string(),
        ));
    }
    if kind == "site" {
        let occupied = auth_provider_binding::Entity::find()
            .filter(auth_provider_binding::Column::ConsumerKind.eq("site"))
            .filter(
                auth_provider_binding::Column::ConsumerId
                    .eq(payload.consumer_id.expect("validated site id")),
            )
            .one(&txn)
            .await?;
        if occupied.is_some() {
            return Err(ApiError::Conflict(
                "this site already has an identity provider binding; update or remove it first"
                    .to_string(),
            ));
        }
    }
    let row = auth_provider_binding::ActiveModel {
        id: Set(binding_id),
        provider_id: Set(locked_provider.id),
        consumer_kind: Set(kind.clone()),
        consumer_id: Set(payload.consumer_id),
        enabled: Set(enabled),
        config: Set(config),
        config_version: Set(1),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await
    .map_err(|err| map_binding_create_error(err, &kind))?;
    replace_binding_secrets(&txn, binding_id, plugin, &merged_secrets).await?;
    crate::api::console_auth::enforce_oidc_only_invariant(&state, &txn).await?;
    txn.commit().await?;
    tracing::info!(
        binding_id = %binding_id,
        provider_id = %locked_provider.id,
        consumer_kind = %kind,
        by = %admin.email,
        "unified authentication platform binding created"
    );
    Ok(Json(binding_view(
        row,
        &locked_provider,
        plugin,
        &merged_secrets,
    )))
}

async fn show_binding(
    State(state): State<AppState>,
    _admin: AdminUser,
    Path(binding_id): Path<String>,
) -> Result<Json<BindingView>, ApiError> {
    let id = parse_uuid(&binding_id, "binding id")?;
    let row = load_binding(&state, id).await?;
    let provider = load_provider(&state, row.provider_id).await?;
    let plugin = provider_plugin(&provider.kind)?;
    let secrets = load_binding_secrets(&state.db, id).await?;
    Ok(Json(binding_view(row, &provider, plugin, &secrets)))
}

async fn update_binding(
    State(state): State<AppState>,
    admin: AdminUser,
    Path(binding_id): Path<String>,
    Json(payload): Json<UpdateBindingRequest>,
) -> Result<Json<BindingView>, ApiError> {
    let id = parse_uuid(&binding_id, "binding id")?;
    let txn = state.db.begin().await?;
    crate::api::console_auth::lock_console_oidc_policy_guard(&txn).await?;
    let preview = auth_provider_binding::Entity::find_by_id(id)
        .one(&txn)
        .await?
        .ok_or_else(|| ApiError::NotFound("binding not found".to_string()))?;
    let locked_provider =
        auth_provider::Entity::find_by_id(preview.provider_id)
            .lock_exclusive()
            .one(&txn)
            .await?
            .ok_or_else(|| {
                ApiError::NotFound("provider not found".to_string())
            })?;
    let row = auth_provider_binding::Entity::find_by_id(id)
        .lock_exclusive()
        .one(&txn)
        .await?
        .ok_or_else(|| ApiError::NotFound("binding not found".to_string()))?;
    if row.provider_id != locked_provider.id {
        return Err(ApiError::Internal(
            "binding provider changed during update".to_string(),
        ));
    }
    let plugin = provider_plugin(&locked_provider.kind)?;
    let existing = load_binding_secrets(&txn, id).await?;
    let merged_secrets =
        merge_binding_secrets(plugin, &payload.secrets, &existing, false)?;
    let config = match payload.config {
        Some(raw) => raw,
        None => row.config.clone(),
    };
    let config = plugin
        .validate_binding_config(&config, &merged_secrets)
        .map_err(ApiError::BadRequest)?;
    let enabled = payload.enabled.unwrap_or(row.enabled);
    if enabled && !locked_provider.enabled {
        return Err(ApiError::BadRequest(
            "cannot enable a binding for a disabled provider".to_string(),
        ));
    }
    let next_config_version = bump_config_version(row.config_version)?;
    let now = Utc::now();
    let mut active: auth_provider_binding::ActiveModel = row.into();
    active.enabled = Set(enabled);
    active.config = Set(config);
    active.config_version = Set(next_config_version);
    active.updated_at = Set(now);
    let updated = active.update(&txn).await?;
    if merged_secrets != existing {
        replace_binding_secrets(&txn, id, plugin, &merged_secrets).await?;
    }
    invalidate_flows_for_bindings(&txn, &[id]).await?;
    crate::api::console_auth::enforce_oidc_only_invariant(&state, &txn).await?;
    txn.commit().await?;
    tracing::info!(
        binding_id = %id,
        provider_id = %locked_provider.id,
        enabled,
        by = %admin.email,
        "unified authentication platform binding updated"
    );
    Ok(Json(binding_view(
        updated,
        &locked_provider,
        plugin,
        &merged_secrets,
    )))
}

pub(crate) async fn delete_binding(
    State(state): State<AppState>,
    admin: AdminUser,
    Path(binding_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let id = parse_uuid(&binding_id, "binding id")?;
    let row = load_binding(&state, id).await?;
    let txn = state.db.begin().await?;
    crate::api::console_auth::lock_console_oidc_policy_guard(&txn).await?;
    let locked = auth_provider_binding::Entity::find_by_id(id)
        .lock_exclusive()
        .one(&txn)
        .await?;
    if locked
        .as_ref()
        .is_some_and(|row| row.consumer_kind == "console")
    {
        let linked_identities = console_auth_center_identity::Entity::find()
            .filter(console_auth_center_identity::Column::BindingId.eq(id))
            .count(&txn)
            .await?;
        if linked_identities > 0 {
            return Err(ApiError::Conflict(
                "unlink every Auth Center console identity from this binding first"
                    .into(),
            ));
        }
        console_auth_center_state::Entity::delete_many()
            .filter(console_auth_center_state::Column::BindingId.eq(id))
            .exec(&txn)
            .await?;
        console_auth_center_code::Entity::delete_many()
            .filter(console_auth_center_code::Column::BindingId.eq(id))
            .exec(&txn)
            .await?;
    }
    invalidate_flows_for_bindings(&txn, &[id]).await?;
    auth_provider_binding::Entity::delete_by_id(id)
        .exec(&txn)
        .await?;
    crate::api::console_auth::enforce_oidc_only_invariant(&state, &txn).await?;
    txn.commit().await?;
    tracing::info!(
        binding_id = %id,
        provider_id = %row.provider_id,
        by = %admin.email,
        "unified authentication platform binding deleted"
    );
    Ok(Json(json!({ "deleted": true })))
}

async fn test_binding(
    State(state): State<AppState>,
    _admin: AdminUser,
    Path(binding_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let id = parse_uuid(&binding_id, "binding id")?;
    let row = load_binding(&state, id).await?;
    let provider = load_provider(&state, row.provider_id).await?;
    let plugin = provider_plugin(&provider.kind)?;
    let secrets = load_binding_secrets(&state.db, id).await?;
    plugin
        .validate_binding_config(&row.config, &secrets)
        .map_err(ApiError::BadRequest)?;
    let details = plugin
        .test_connection(&provider.config, Some(&row.config), Some(&secrets))
        .await
        .map_err(|err| {
            ApiError::BadGateway(format!("connection test failed: {err}"))
        })?;
    Ok(Json(json!({
        "ok": true,
        "kind": provider.kind,
        "details": details,
    })))
}

async fn consumer_binding_views(
    state: &AppState,
    consumer_kind: &str,
    consumer_id: Option<Uuid>,
) -> Result<Vec<ConsumerBindingView>, ApiError> {
    let mut query = auth_provider_binding::Entity::find()
        .filter(auth_provider_binding::Column::ConsumerKind.eq(consumer_kind))
        .filter(auth_provider_binding::Column::Enabled.eq(true));
    query = match consumer_id {
        Some(id) => {
            query.filter(auth_provider_binding::Column::ConsumerId.eq(id))
        },
        None => {
            query.filter(auth_provider_binding::Column::ConsumerId.is_null())
        },
    };
    let rows = query
        .order_by_asc(auth_provider_binding::Column::CreatedAt)
        .order_by_asc(auth_provider_binding::Column::Id)
        .all(&state.db)
        .await?;
    let provider_ids: HashSet<Uuid> =
        rows.iter().map(|row| row.provider_id).collect();
    if provider_ids.is_empty() {
        return Ok(Vec::new());
    }
    let providers: HashMap<Uuid, auth_provider::Model> =
        auth_provider::Entity::find()
            .filter(auth_provider::Column::Id.is_in(provider_ids))
            .filter(auth_provider::Column::Enabled.eq(true))
            .all(&state.db)
            .await?
            .into_iter()
            .map(|row| (row.id, row))
            .collect();
    let mut views = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(provider) = providers.get(&row.provider_id) else {
            continue;
        };
        views.push(ConsumerBindingView {
            id: row.id,
            provider_id: row.provider_id,
            provider_name: provider.name.clone(),
            provider_kind: provider.kind.clone(),
        });
    }
    Ok(views)
}

async fn site_consumer_bindings(
    State(state): State<AppState>,
    current: crate::auth::AuthUser,
    Path(site_id): Path<String>,
) -> Result<Json<Vec<ConsumerBindingView>>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_read(&state.db, id, &current).await?;
    let views = consumer_binding_views(&state, "site", Some(id)).await?;
    Ok(Json(views))
}

async fn console_consumer_bindings(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> Result<Json<Vec<ConsumerBindingView>>, ApiError> {
    let views = consumer_binding_views(&state, "console", None).await?;
    Ok(Json(views))
}

async fn portal_consumer_bindings(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> Result<Json<Vec<ConsumerBindingView>>, ApiError> {
    let views = consumer_binding_views(&state, "portal", None).await?;
    Ok(Json(views))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_center::plugin_for;

    fn oidc() -> &'static dyn crate::auth_center::AuthProviderPlugin {
        plugin_for("oidc").unwrap()
    }

    #[test]
    fn config_version_increment_reports_overflow() {
        assert_eq!(bump_config_version(1).unwrap(), 2);
        assert!(bump_config_version(i64::MAX).is_err());
    }

    #[test]
    fn provider_names_are_trimmed_bounded_and_reserved_names_rejected() {
        assert_eq!(validate_provider_name("  keycloak  ").unwrap(), "keycloak");
        assert!(validate_provider_name("   ").is_err());
        assert!(
            validate_provider_name(&"x".repeat(MAX_PROVIDER_NAME_LEN + 1))
                .is_err()
        );
        assert!(validate_provider_name("PingWAF Unified Auth").is_err());
    }

    #[test]
    fn consumer_target_shapes_are_validated() {
        assert_eq!(
            validate_consumer_target("CONSOLE", None).unwrap(),
            "console"
        );
        assert_eq!(validate_consumer_target("portal", None).unwrap(), "portal");
        let site_id = Uuid::new_v4();
        assert_eq!(
            validate_consumer_target("site", Some(site_id)).unwrap(),
            "site"
        );
        assert!(validate_consumer_target("console", Some(site_id)).is_err());
        assert!(validate_consumer_target("portal", Some(site_id)).is_err());
        assert!(validate_consumer_target("site", None).is_err());
        assert!(validate_consumer_target("unknown", None).is_err());
    }

    #[test]
    fn secret_masks_never_echo_stored_values() {
        let secrets = BTreeMap::from([(
            "client_secret".to_string(),
            "super-secret".to_string(),
        )]);
        let masked = mask_binding_secrets(oidc(), &secrets);
        assert_eq!(masked.get("client_secret"), Some(&json!(SECRET_MASK)));
        assert!(!format!("{masked:?}").contains("super-secret"));

        let empty = mask_binding_secrets(oidc(), &BTreeMap::new());
        assert_eq!(empty.get("client_secret"), Some(&json!("")));
    }

    #[test]
    fn secret_merge_supports_mask_clear_and_replacement() {
        let existing = BTreeMap::from([(
            "client_secret".to_string(),
            "old-secret".to_string(),
        )]);
        let keep = merge_binding_secrets(
            oidc(),
            &BTreeMap::from([(
                "client_secret".to_string(),
                SECRET_MASK.to_string(),
            )]),
            &existing,
            false,
        )
        .unwrap();
        assert_eq!(
            keep.get("client_secret").map(String::as_str),
            Some("old-secret")
        );

        let clear = merge_binding_secrets(
            oidc(),
            &BTreeMap::from([("client_secret".to_string(), String::new())]),
            &existing,
            false,
        )
        .unwrap();
        assert!(clear.is_empty());

        let replace = merge_binding_secrets(
            oidc(),
            &BTreeMap::from([(
                "client_secret".to_string(),
                "new-secret".to_string(),
            )]),
            &existing,
            false,
        )
        .unwrap();
        assert_eq!(
            replace.get("client_secret").map(String::as_str),
            Some("new-secret")
        );

        let create_mask = merge_binding_secrets(
            oidc(),
            &BTreeMap::from([(
                "client_secret".to_string(),
                SECRET_MASK.to_string(),
            )]),
            &BTreeMap::new(),
            true,
        );
        assert!(create_mask.is_err());
    }

    #[test]
    fn unknown_secret_fields_are_rejected() {
        let result = merge_binding_secrets(
            oidc(),
            &BTreeMap::from([("password".to_string(), "x".to_string())]),
            &BTreeMap::new(),
            true,
        );
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("unknown secret field"));
    }
    #[tokio::test]
    #[ignore = "requires PostgreSQL via PINGWAF_TEST_DATABASE_URL"]
    async fn settings_providers_and_bindings_round_trip_with_masked_secrets() {
        use crate::auth::{AdminUser, AuthUser};
        use crate::config::ServerConfig;
        use crate::grpc::AgentRegistry;
        use sea_orm::{ConnectOptions, Database};

        let url = std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap();
        let mut opts = ConnectOptions::new(url);
        opts.max_connections(1)
            .min_connections(1)
            .sqlx_logging(false);
        let db = Database::connect(opts).await.unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE auth_center_settings (
                id integer PRIMARY KEY,
                enabled boolean NOT NULL DEFAULT false,
                public_url text NOT NULL DEFAULT '',
                master_secret text NOT NULL DEFAULT '',
                private_key_der_b64 text NOT NULL DEFAULT '',
                jwk_x text NOT NULL DEFAULT '',
                jwk_y text NOT NULL DEFAULT '',
                kid text NOT NULL DEFAULT '',
                config_version bigint NOT NULL DEFAULT 1,
                updated_at timestamptz NOT NULL
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE auth_providers (
                id uuid PRIMARY KEY,
                name text NOT NULL UNIQUE,
                kind text NOT NULL,
                enabled boolean NOT NULL DEFAULT true,
                config jsonb NOT NULL DEFAULT '{}'::jsonb,
                config_version bigint NOT NULL DEFAULT 1,
                created_at timestamptz NOT NULL,
                updated_at timestamptz NOT NULL
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE auth_provider_bindings (
                id uuid PRIMARY KEY,
                provider_id uuid NOT NULL,
                consumer_kind text NOT NULL,
                consumer_id uuid,
                enabled boolean NOT NULL DEFAULT false,
                config jsonb NOT NULL DEFAULT '{}'::jsonb,
                config_version bigint NOT NULL DEFAULT 1,
                created_at timestamptz NOT NULL,
                updated_at timestamptz NOT NULL
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE auth_binding_secrets (
                binding_id uuid NOT NULL,
                field text NOT NULL,
                value text NOT NULL DEFAULT '',
                PRIMARY KEY (binding_id, field)
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE auth_center_flows (
                state_hash text PRIMARY KEY,
                binding_id uuid NOT NULL,
                settings_version bigint NOT NULL DEFAULT 1,
                provider_version bigint NOT NULL DEFAULT 1,
                binding_version bigint NOT NULL DEFAULT 1,
                processing_at timestamptz,
                nonce text NOT NULL DEFAULT '',
                pkce_verifier text NOT NULL DEFAULT '',
                redirect_uri text NOT NULL DEFAULT '',
                client_id text NOT NULL DEFAULT '',
                next text NOT NULL DEFAULT '',
                link_user_id uuid,
                scope text NOT NULL DEFAULT '',
                code_challenge text NOT NULL DEFAULT '',
                upstream_nonce text NOT NULL DEFAULT '',
                downstream_state text NOT NULL DEFAULT '',
                created_at timestamptz NOT NULL,
                expires_at timestamptz NOT NULL
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE console_auth_settings (
                id integer PRIMARY KEY,
                password_enabled boolean NOT NULL DEFAULT true,
                passkey_enabled boolean NOT NULL DEFAULT true,
                oidc_enabled boolean NOT NULL DEFAULT false,
                updated_at timestamptz NOT NULL
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO console_auth_settings
             (id, password_enabled, passkey_enabled, oidc_enabled, updated_at)
             VALUES (1, true, true, false, now())",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE console_auth_center_identities (
                id uuid PRIMARY KEY,
                user_id uuid NOT NULL,
                binding_id uuid NOT NULL,
                issuer text NOT NULL,
                subject text NOT NULL,
                email_at_link text,
                created_at timestamptz NOT NULL,
                last_login_at timestamptz
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE console_auth_center_states (
                state_hash text PRIMARY KEY,
                binding_id uuid NOT NULL,
                settings_config_version bigint NOT NULL DEFAULT 1,
                provider_config_version bigint NOT NULL DEFAULT 1,
                binding_config_version bigint NOT NULL DEFAULT 1,
                nonce text NOT NULL,
                pkce_verifier text NOT NULL,
                redirect_after text NOT NULL,
                link_user_id uuid,
                initiator_admin_user_id uuid,
                initiator_token_version bigint,
                created_at timestamptz NOT NULL,
                expires_at timestamptz NOT NULL
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE console_auth_center_codes (
                code_hash text PRIMARY KEY,
                user_id uuid NOT NULL,
                binding_id uuid NOT NULL,
                identity_id uuid NOT NULL,
                settings_config_version bigint NOT NULL DEFAULT 1,
                provider_config_version bigint NOT NULL DEFAULT 1,
                binding_config_version bigint NOT NULL DEFAULT 1,
                token_version bigint NOT NULL,
                redirect_after text NOT NULL,
                created_at timestamptz NOT NULL,
                expires_at timestamptz NOT NULL,
                used_at timestamptz
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE auth_center_codes (
                code_hash text PRIMARY KEY,
                binding_id uuid NOT NULL,
                settings_version bigint NOT NULL DEFAULT 1,
                provider_version bigint NOT NULL DEFAULT 1,
                binding_version bigint NOT NULL DEFAULT 1,
                client_id text NOT NULL,
                redirect_uri text NOT NULL,
                nonce text NOT NULL DEFAULT '',
                code_challenge text NOT NULL DEFAULT '',
                identity_claims jsonb NOT NULL DEFAULT '{}'::jsonb,
                created_at timestamptz NOT NULL,
                expires_at timestamptz NOT NULL,
                used_at timestamptz
            )",
        )
        .await
        .unwrap();

        std::env::set_var(
            "PINGWAF_SECRET_KEY",
            "auth-center-pg-integration-test-key",
        );
        let state = AppState::new(
            db.clone(),
            ServerConfig::default(),
            AgentRegistry::new(),
        );
        let admin = || {
            AdminUser(AuthUser::new(
                Uuid::new_v4(),
                "admin@example.com",
                "admin",
            ))
        };

        let Json(view) =
            get_settings(State(state.clone()), admin()).await.unwrap();
        assert!(!view.enabled);
        assert!(!view.key_configured);

        let Json(updated) = update_settings(
            State(state.clone()),
            admin(),
            Json(UpdateSettingsRequest {
                enabled: Some(true),
                public_url: Some("auth.pingwaf.local/".to_string()),
            }),
        )
        .await
        .unwrap();
        assert_eq!(updated.public_url, "https://auth.pingwaf.local");
        assert!(updated.master_secret_configured);
        assert!(updated.key_configured);
        let kid = updated.kid.clone();
        assert!(!kid.is_empty());

        let raw_settings = auth_center_setting::Entity::find_by_id(1)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(raw_settings.master_secret.starts_with("enc:v1:"));
        assert!(raw_settings.private_key_der_b64.starts_with("enc:v1:"));

        let Json(again) = update_settings(
            State(state.clone()),
            admin(),
            Json(UpdateSettingsRequest {
                enabled: Some(true),
                public_url: Some("auth.pingwaf.local".to_string()),
            }),
        )
        .await
        .unwrap();
        assert_eq!(again.kid, kid, "material must stay stable on later saves");

        let Json(plugin_list) = list_plugins(admin()).await;
        assert!(plugin_list.plugins.iter().any(|p| p.kind == "oidc"));

        let Json(provider) = create_provider(
            State(state.clone()),
            admin(),
            Json(CreateProviderRequest {
                name: "keycloak".to_string(),
                kind: "oidc".to_string(),
                enabled: None,
                config: json!({"issuer": "https://idp.example.com/realms/main"}),
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            provider.config["issuer"],
            "https://idp.example.com/realms/main"
        );
        assert_eq!(provider.usage.console, 0);

        let duplicate = create_provider(
            State(state.clone()),
            admin(),
            Json(CreateProviderRequest {
                name: "keycloak".to_string(),
                kind: "oidc".to_string(),
                enabled: None,
                config: json!({"issuer": "https://idp.example.com/realms/main"}),
            }),
        )
        .await;
        assert!(duplicate.is_err());

        let Json(binding) = create_binding(
            State(state.clone()),
            admin(),
            Json(CreateBindingRequest {
                provider_id: provider.id,
                consumer_kind: "console".to_string(),
                consumer_id: None,
                enabled: Some(true),
                config: json!({
                    "client_id": "pingwaf",
                    "scopes": ["email"]
                }),
                secrets: BTreeMap::from([(
                    "client_secret".to_string(),
                    "top-secret".to_string(),
                )]),
            }),
        )
        .await
        .unwrap();
        assert_eq!(binding.consumer_kind, "console");
        assert_eq!(binding.secrets["client_secret"], SECRET_MASK);
        assert!(!format!("{binding:?}").contains("top-secret"));
        assert_eq!(binding.config["scopes"], json!(["openid", "email"]));

        let raw_secret = auth_binding_secret::Entity::find()
            .filter(auth_binding_secret::Column::BindingId.eq(binding.id))
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(raw_secret.value.starts_with("enc:v1:"));
        assert!(!raw_secret.value.contains("top-secret"));
        let stored = load_binding_secrets(&db, binding.id).await.unwrap();
        assert_eq!(
            stored.get("client_secret").map(String::as_str),
            Some("top-secret")
        );

        let duplicate_binding = create_binding(
            State(state.clone()),
            admin(),
            Json(CreateBindingRequest {
                provider_id: provider.id,
                consumer_kind: "console".to_string(),
                consumer_id: None,
                enabled: Some(true),
                config: json!({"client_id": "pingwaf"}),
                secrets: BTreeMap::new(),
            }),
        )
        .await;
        assert!(duplicate_binding.is_err());

        db.execute_unprepared(&format!(
            "INSERT INTO auth_center_flows (state_hash, binding_id, created_at, expires_at) \
             VALUES ('flow-before-binding-update', '{}', now(), now() + interval '10 minutes')",
            binding.id
        ))
        .await
        .unwrap();
        db.execute_unprepared(&format!(
            "INSERT INTO auth_center_codes (code_hash, binding_id, client_id, redirect_uri, created_at, expires_at) \
             VALUES ('code-before-binding-update', '{}', 'pingwaf', 'https://app.example.com/cb', now(), now() + interval '2 minutes')",
            binding.id
        ))
        .await
        .unwrap();
        let Json(kept) = update_binding(
            State(state.clone()),
            admin(),
            Path(binding.id.to_string()),
            Json(UpdateBindingRequest {
                enabled: Some(true),
                config: None,
                secrets: BTreeMap::from([(
                    "client_secret".to_string(),
                    SECRET_MASK.to_string(),
                )]),
            }),
        )
        .await
        .unwrap();
        assert_eq!(kept.secrets["client_secret"], SECRET_MASK);
        assert!(
            auth_center_flow::Entity::find()
                .filter(auth_center_flow::Column::BindingId.eq(binding.id))
                .all(&db)
                .await
                .unwrap()
                .is_empty(),
            "updating a binding must invalidate its unfinished login flows"
        );
        assert!(
            auth_center_code::Entity::find()
                .filter(auth_center_code::Column::BindingId.eq(binding.id))
                .all(&db)
                .await
                .unwrap()
                .is_empty(),
            "updating a binding must invalidate its issued authorization codes"
        );
        let stored = load_binding_secrets(&db, binding.id).await.unwrap();
        assert_eq!(
            stored.get("client_secret").map(String::as_str),
            Some("top-secret")
        );

        db.execute_unprepared(&format!(
            "INSERT INTO auth_center_flows (state_hash, binding_id, created_at, expires_at) \
             VALUES ('flow-before-provider-update', '{}', now(), now() + interval '10 minutes')",
            binding.id
        ))
        .await
        .unwrap();
        db.execute_unprepared(&format!(
            "INSERT INTO auth_center_codes (code_hash, binding_id, client_id, redirect_uri, created_at, expires_at) \
             VALUES ('code-before-provider-update', '{}', 'pingwaf', 'https://app.example.com/cb', now(), now() + interval '2 minutes')",
            binding.id
        ))
        .await
        .unwrap();
        let Json(provider_updated) = update_provider(
            State(state.clone()),
            admin(),
            Path(provider.id.to_string()),
            Json(UpdateProviderRequest::default()),
        )
        .await
        .unwrap();
        assert_eq!(provider_updated.id, provider.id);
        assert!(
            auth_center_flow::Entity::find()
                .filter(auth_center_flow::Column::BindingId.eq(binding.id))
                .all(&db)
                .await
                .unwrap()
                .is_empty(),
            "updating a provider must invalidate flows of its bindings"
        );
        assert!(
            auth_center_code::Entity::find()
                .filter(auth_center_code::Column::BindingId.eq(binding.id))
                .all(&db)
                .await
                .unwrap()
                .is_empty(),
            "updating a provider must invalidate codes of its bindings"
        );

        let blocked_delete = delete_provider(
            State(state.clone()),
            admin(),
            Path(provider.id.to_string()),
        )
        .await;
        assert!(blocked_delete.is_err());

        let Json(cleared) = update_binding(
            State(state.clone()),
            admin(),
            Path(binding.id.to_string()),
            Json(UpdateBindingRequest {
                enabled: Some(true),
                config: None,
                secrets: BTreeMap::from([(
                    "client_secret".to_string(),
                    String::new(),
                )]),
            }),
        )
        .await
        .unwrap();
        assert_eq!(cleared.secrets["client_secret"], "");
        let stored = load_binding_secrets(&db, binding.id).await.unwrap();
        assert!(!stored.contains_key("client_secret"));

        db.execute_unprepared(&format!(
            "INSERT INTO auth_center_flows (state_hash, binding_id, created_at, expires_at) \
             VALUES ('flow-before-settings-url', '{}', now(), now() + interval '10 minutes')",
            binding.id
        ))
        .await
        .unwrap();
        db.execute_unprepared(&format!(
            "INSERT INTO auth_center_codes (code_hash, binding_id, client_id, redirect_uri, created_at, expires_at) \
             VALUES ('code-before-settings-url', '{}', 'pingwaf', 'https://app.example.com/cb', now(), now() + interval '2 minutes')",
            binding.id
        ))
        .await
        .unwrap();
        let Json(url_updated) = update_settings(
            State(state.clone()),
            admin(),
            Json(UpdateSettingsRequest {
                enabled: Some(true),
                public_url: Some("auth2.pingwaf.local".to_string()),
            }),
        )
        .await
        .unwrap();
        assert_eq!(url_updated.public_url, "https://auth2.pingwaf.local");
        assert!(
            auth_center_flow::Entity::find()
                .filter(auth_center_flow::Column::BindingId.eq(binding.id))
                .all(&db)
                .await
                .unwrap()
                .is_empty(),
            "changing public_url must invalidate all unfinished login flows"
        );
        assert!(
            auth_center_code::Entity::find()
                .filter(auth_center_code::Column::BindingId.eq(binding.id))
                .all(&db)
                .await
                .unwrap()
                .is_empty(),
            "changing public_url must invalidate issued authorization codes"
        );

        db.execute_unprepared(&format!(
            "INSERT INTO auth_center_flows (state_hash, binding_id, created_at, expires_at) \
             VALUES ('flow-before-settings-disable', '{}', now(), now() + interval '10 minutes')",
            binding.id
        ))
        .await
        .unwrap();
        db.execute_unprepared(&format!(
            "INSERT INTO auth_center_codes (code_hash, binding_id, client_id, redirect_uri, created_at, expires_at) \
             VALUES ('code-before-settings-disable', '{}', 'pingwaf', 'https://app.example.com/cb', now(), now() + interval '2 minutes')",
            binding.id
        ))
        .await
        .unwrap();
        let Json(disabled) = update_settings(
            State(state.clone()),
            admin(),
            Json(UpdateSettingsRequest {
                enabled: Some(false),
                public_url: Some("auth2.pingwaf.local".to_string()),
            }),
        )
        .await
        .unwrap();
        assert!(!disabled.enabled);
        assert!(
            auth_center_flow::Entity::find()
                .filter(auth_center_flow::Column::BindingId.eq(binding.id))
                .all(&db)
                .await
                .unwrap()
                .is_empty(),
            "changing platform enabled state must invalidate all unfinished login flows"
        );
        assert!(
            auth_center_code::Entity::find()
                .filter(auth_center_code::Column::BindingId.eq(binding.id))
                .all(&db)
                .await
                .unwrap()
                .is_empty(),
            "changing platform enabled state must invalidate issued authorization codes"
        );

        std::env::remove_var("PINGWAF_SECRET_KEY");
        let refused = update_binding(
            State(state.clone()),
            admin(),
            Path(binding.id.to_string()),
            Json(UpdateBindingRequest {
                enabled: Some(true),
                config: None,
                secrets: BTreeMap::from([(
                    "client_secret".to_string(),
                    "must-not-store-plaintext".to_string(),
                )]),
            }),
        )
        .await;
        assert!(refused.is_err(), "secret writes must require a key");
        let stored = load_binding_secrets(&db, binding.id).await.unwrap();
        assert!(!stored.contains_key("client_secret"));
        std::env::set_var(
            "PINGWAF_SECRET_KEY",
            "auth-center-pg-integration-test-key",
        );

        db.execute_unprepared(
            "INSERT INTO auth_center_flows (state_hash, binding_id, created_at, expires_at) \
             VALUES ('expired-flow', '00000000-0000-0000-0000-000000000001', now() - interval '2 minutes', now() - interval '1 minute'), \
                    ('live-flow', '00000000-0000-0000-0000-000000000001', now(), now() + interval '10 minutes')",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO auth_center_codes (code_hash, binding_id, client_id, redirect_uri, created_at, expires_at) \
             VALUES ('expired-code', '00000000-0000-0000-0000-000000000001', 'client', 'https://app.example.com/cb', now() - interval '2 minutes', now() - interval '1 minute'), \
                    ('live-code', '00000000-0000-0000-0000-000000000001', 'client', 'https://app.example.com/cb', now(), now() + interval '2 minutes')",
        )
        .await
        .unwrap();
        let (flows, codes) = crate::auth_center::runtime::cleanup_expired(&db)
            .await
            .unwrap();
        assert_eq!((flows, codes), (1, 1));

        let raw_settings = auth_center_setting::Entity::find_by_id(1)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(
            raw_settings.config_version >= 2,
            "settings changes must bump config_version"
        );
        let raw_provider = auth_provider::Entity::find_by_id(provider.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(
            raw_provider.config_version >= 2,
            "provider updates must bump config_version"
        );
        let raw_binding = auth_provider_binding::Entity::find_by_id(binding.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(
            raw_binding.config_version >= 2,
            "binding updates must bump config_version"
        );

        let Json(consumer_list) =
            console_consumer_bindings(State(state.clone()), admin())
                .await
                .unwrap();
        assert_eq!(consumer_list.len(), 1);
        assert_eq!(consumer_list[0].id, binding.id);

        let Json(provider_disabled) = update_provider(
            State(state.clone()),
            admin(),
            Path(provider.id.to_string()),
            Json(UpdateProviderRequest {
                enabled: Some(false),
                ..UpdateProviderRequest::default()
            }),
        )
        .await
        .unwrap();
        assert!(!provider_disabled.enabled);
        let Json(consumer_list) =
            console_consumer_bindings(State(state.clone()), admin())
                .await
                .unwrap();
        assert!(
            consumer_list.is_empty(),
            "disabled providers must not appear in consumer binding lists"
        );
        let enable_binding = update_binding(
            State(state.clone()),
            admin(),
            Path(binding.id.to_string()),
            Json(UpdateBindingRequest {
                enabled: Some(true),
                config: None,
                secrets: BTreeMap::new(),
            }),
        )
        .await;
        assert!(
            enable_binding.is_err(),
            "enabling a binding for a disabled provider must be rejected"
        );
        let create_for_disabled = create_binding(
            State(state.clone()),
            admin(),
            Json(CreateBindingRequest {
                provider_id: provider.id,
                consumer_kind: "portal".to_string(),
                consumer_id: None,
                enabled: Some(true),
                config: json!({"client_id": "portal-client"}),
                secrets: BTreeMap::new(),
            }),
        )
        .await;
        assert!(
            create_for_disabled.is_err(),
            "creating an enabled binding for a disabled provider must be rejected"
        );

        let _ = delete_binding(
            State(state.clone()),
            admin(),
            Path(binding.id.to_string()),
        )
        .await
        .unwrap();
        let _ = delete_provider(
            State(state.clone()),
            admin(),
            Path(provider.id.to_string()),
        )
        .await
        .unwrap();
    }
    #[derive(Debug)]
    struct FakeDatabaseError {
        code: &'static str,
    }

    impl std::fmt::Display for FakeDatabaseError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("fake database error")
        }
    }

    impl std::error::Error for FakeDatabaseError {}

    impl sea_orm::sqlx::error::DatabaseError for FakeDatabaseError {
        fn message(&self) -> &str {
            "fake database error"
        }

        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            Some(std::borrow::Cow::Borrowed(self.code))
        }

        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(
            &mut self,
        ) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn into_error(
            self: Box<Self>,
        ) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> sea_orm::sqlx::error::ErrorKind {
            sea_orm::sqlx::error::ErrorKind::Other
        }
    }

    fn database_error_with_sqlstate(code: &'static str) -> sea_orm::DbErr {
        sea_orm::DbErr::Exec(sea_orm::RuntimeErr::SqlxError(
            sea_orm::sqlx::Error::Database(Box::new(FakeDatabaseError {
                code,
            })),
        ))
    }

    #[test]
    fn db_conflict_mapping_uses_sqlstate_without_text_or_record_not_inserted() {
        let unique = || database_error_with_sqlstate("23505");
        assert!(matches!(
            map_provider_create_error(unique(), "keycloak"),
            ApiError::BadRequest(message) if message.contains("keycloak")
        ));
        assert!(matches!(
            map_binding_create_error(unique(), "site"),
            ApiError::Conflict(_)
        ));
        assert!(matches!(
            map_binding_create_error(unique(), "console"),
            ApiError::BadRequest(_)
        ));

        let foreign_key = || database_error_with_sqlstate("23503");
        assert!(matches!(
            map_binding_create_error(foreign_key(), "site"),
            ApiError::NotFound(_)
        ));
        assert!(matches!(
            map_binding_create_error(foreign_key(), "console"),
            ApiError::Conflict(_)
        ));
        assert!(matches!(
            map_provider_delete_error(foreign_key()),
            ApiError::Conflict(_)
        ));

        // Generic and text-only errors must not be reclassified as unique/FK
        // constraint violations; RecordNotInserted is likewise not a reliable
        // unique-conflict signal.
        let duplicate_text = sea_orm::DbErr::Custom(
            "duplicate key value violates unique constraint \
             \"auth_providers_name_key\""
                .to_string(),
        );
        let foreign_key_text = sea_orm::DbErr::Custom(
            "update or delete violates foreign key constraint \
             \"auth_provider_bindings_provider_id_fkey\""
                .to_string(),
        );
        for err in [
            sea_orm::DbErr::RecordNotInserted,
            duplicate_text,
            foreign_key_text,
            database_error_with_sqlstate("40001"),
        ] {
            assert!(matches!(
                map_provider_create_error(err, "keycloak"),
                ApiError::Internal(_)
            ));
        }
        assert!(matches!(
            map_provider_delete_error(sea_orm::DbErr::RecordNotInserted),
            ApiError::Internal(_)
        ));
        assert!(matches!(
            map_provider_delete_error(sea_orm::DbErr::Custom(
                "connection reset".to_string(),
            )),
            ApiError::Internal(_)
        ));
    }
}
