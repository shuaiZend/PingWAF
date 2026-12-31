//! Portal settings, validation, persistence and built-in provider integration.

use axum::extract::State;
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use sea_orm::sea_query::OnConflict;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection,
    EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::auth::AdminUser;
use crate::models::{
    instance_setting, oidc_provider, site_oidc, visitor_auth_state,
};

use super::{
    portal_upstream, random_token, BUILTIN_PROVIDER_ID, BUILTIN_PROVIDER_NAME,
    PORTAL_CLIENT_ID, SETTINGS_KEY, STATE_KIND_OIDC_STATE, STATE_KIND_SESSION,
};

/// Persisted portal configuration. Secrets and key material never leave the
/// control plane through the API.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct PortalSettings {
    pub(super) enabled: bool,
    pub(super) public_url: String,
    pub(super) auth_mode: String,
    pub(super) provider_id: Option<Uuid>,
    pub(super) client_id: String,
    pub(super) client_secret: String,
    pub(super) private_key_der_b64: String,
    pub(super) jwk_x: String,
    pub(super) jwk_y: String,
    pub(super) kid: String,
}

impl PortalSettings {
    pub(super) fn allows_local(&self) -> bool {
        matches!(self.auth_mode.as_str(), "local" | "both")
    }

    pub(super) fn allows_oidc(&self) -> bool {
        matches!(self.auth_mode.as_str(), "oidc" | "both")
    }

    pub(super) fn issuer(&self) -> String {
        self.public_url.trim_end_matches('/').to_string()
    }

    pub(super) fn secure_cookie(&self) -> bool {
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

pub(super) async fn get_settings(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> Result<Json<UnifiedAuthView>, ApiError> {
    let settings = load_settings_or_default(&state).await?;
    let unified_site_ids = active_unified_sites(&state).await?;
    Ok(Json(view_of(&settings, unified_site_ids)))
}

pub(super) async fn update_settings(
    State(state): State<AppState>,
    admin: AdminUser,
    Json(payload): Json<UpdateUnifiedAuthRequest>,
) -> Result<Json<UnifiedAuthView>, ApiError> {
    let txn = state.db.begin().await?;
    let mut started_portal = false;
    let tx_result = async {
        // Lock order: unified_auth settings row, then the selected provider.
        // Provider update/delete acquire the same settings lock before the
        // provider row, so a portal selection and a concurrent provider
        // disable/delete serialize instead of validating stale state.
        let settings_row = lock_settings_row(&txn).await?;
        let mut settings = parse_settings_row(&settings_row)?;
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
                    "domain is required when unified auth is enabled"
                        .to_string(),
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
                    .lock_shared()
                    .one(&txn)
                    .await?
                    .ok_or_else(|| {
                        ApiError::BadRequest(
                            "the selected OIDC provider does not exist"
                                .to_string(),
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
            let sites = active_unified_sites_in(&txn).await?;
            if !sites.is_empty() {
                return Err(ApiError::Conflict(format!(
                    "{} site(s) still use the unified auth provider; switch or disable their OIDC gate first",
                    sites.len()
                )));
            }
        }
        ensure_builtin_provider_name_available(&txn).await?;
        // Bind the listener before touching the database so a port conflict
        // leaves the stored configuration untouched. The settings row and the
        // generated built-in provider are written in the same transaction as
        // the validation above.
        if settings.enabled {
            started_portal = state
                .unified_auth
                .ensure_started(&state)
                .await
                .map_err(|message| {
                    ApiError::Internal(format!(
                        "could not start unified auth portal: {message}"
                    ))
                })?;
        }
        save_settings(&txn, &settings).await?;
        upsert_builtin_provider(&txn, &settings).await?;
        revoke_disallowed_sessions(&txn, &previous_settings, &settings).await?;
        Ok::<PortalSettings, ApiError>(settings)
    }
    .await;
    let settings = match tx_result {
        Ok(settings) => {
            if let Err(err) = txn.commit().await {
                if started_portal {
                    state.unified_auth.stop().await;
                }
                return Err(err.into());
            }
            settings
        },
        Err(err) => {
            let _ = txn.rollback().await;
            if started_portal {
                state.unified_auth.stop().await;
            }
            return Err(err);
        },
    };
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
    if crate::auth::oidc_http::url_has_userinfo(issuer, &url) {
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
    if url.scheme() == "http"
        && !url
            .host_str()
            .is_some_and(crate::net_policy::is_loopback_host)
    {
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
    if crate::auth::oidc_http::url_has_userinfo(&candidate, &url) {
        return Err(ApiError::BadRequest(
            "domain must not include credentials".to_string(),
        ));
    }
    let Some(host) = url.host_str() else {
        return Err(ApiError::BadRequest(
            "domain must include a host".to_string(),
        ));
    };
    if url.scheme() == "http" && !crate::net_policy::is_loopback_host(host) {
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

pub(super) fn redirect_uri_transport_ok(url: &url::Url) -> bool {
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => url
            .host_str()
            .is_some_and(crate::net_policy::is_loopback_host),
        _ => false,
    }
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

async fn ensure_builtin_provider_name_available<C: ConnectionTrait>(
    db: &C,
) -> Result<(), ApiError> {
    let rows = oidc_provider::Entity::find().all(db).await?;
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

fn parse_settings_row(
    row: &instance_setting::Model,
) -> Result<PortalSettings, ApiError> {
    serde_json::from_str(&row.value).map_err(ApiError::internal_generic)
}

async fn load_settings_by_db<C: ConnectionTrait>(
    db: &C,
) -> Result<PortalSettings, ApiError> {
    let row = instance_setting::Entity::find_by_id(SETTINGS_KEY)
        .one(db)
        .await?;
    let Some(row) = row else {
        return Ok(PortalSettings::default());
    };
    parse_settings_row(&row)
}

/// Ensures the unified-auth settings row exists and locks it for the rest of
/// the transaction. Used by every path that changes a provider the portal may
/// reference, so settings/provider checks share one lock order.
async fn lock_settings_row<C: ConnectionTrait>(
    db: &C,
) -> Result<instance_setting::Model, ApiError> {
    let insert = instance_setting::ActiveModel {
        key: Set(SETTINGS_KEY.to_string()),
        value: Set(serde_json::to_string(&PortalSettings::default())
            .map_err(ApiError::internal_generic)?),
        updated_at: Set(Utc::now()),
    };
    let conflict = OnConflict::column(instance_setting::Column::Key)
        .do_nothing()
        .to_owned();
    match instance_setting::Entity::insert(insert)
        .on_conflict(conflict)
        .exec(db)
        .await
    {
        Ok(_) | Err(sea_orm::DbErr::RecordNotInserted) => {},
        Err(err) => return Err(err.into()),
    }
    instance_setting::Entity::find_by_id(SETTINGS_KEY)
        .lock_exclusive()
        .one(db)
        .await?
        .ok_or_else(|| {
            ApiError::Internal(
                "unified auth settings row could not be locked".to_string(),
            )
        })
}

/// Locks the unified-auth settings row in the caller's transaction.
pub(crate) async fn lock_unified_auth_settings<C: ConnectionTrait>(
    db: &C,
) -> Result<(), ApiError> {
    lock_settings_row(db).await?;
    Ok(())
}

pub(crate) async fn enabled_in_db(
    db: &DatabaseConnection,
) -> Result<bool, ApiError> {
    let settings = load_settings_by_db(db).await?;
    Ok(settings.enabled)
}

/// Whether an external provider is referenced by the portal configuration at
/// all, so it cannot be deleted out from under the portal.
pub(crate) async fn provider_is_referenced<C: ConnectionTrait>(
    db: &C,
    provider_id: Uuid,
) -> Result<bool, ApiError> {
    let settings = load_settings_by_db(db).await?;
    Ok(settings.provider_id == Some(provider_id))
}

/// Whether an external provider is actively used for portal OIDC login, so it
/// cannot be disabled while sessions depend on it.
pub(crate) async fn provider_is_active_external_idp<C: ConnectionTrait>(
    db: &C,
    provider_id: Uuid,
) -> Result<bool, ApiError> {
    let settings = load_settings_by_db(db).await?;
    let active = settings.enabled
        && settings.allows_oidc()
        && settings.provider_id == Some(provider_id);
    Ok(active)
}

pub(super) async fn load_settings_or_default(
    state: &AppState,
) -> Result<PortalSettings, ApiError> {
    load_settings_by_db(&state.db).await
}

pub(super) async fn load_enabled_settings(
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
        active.allow_private_network = Set(false);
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
            allow_private_network: Set(false),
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
pub(crate) async fn revoke_provider_sessions<C: ConnectionTrait>(
    db: &C,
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
async fn active_unified_sites_in<C: ConnectionTrait>(
    db: &C,
) -> Result<Vec<Uuid>, ApiError> {
    let rows = site_oidc::Entity::find()
        .filter(site_oidc::Column::ProviderId.eq(*BUILTIN_PROVIDER_ID))
        .order_by_asc(site_oidc::Column::SiteId)
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .filter(|row| {
            uses_unified_auth(row.enabled, row.provider_id, &row.auth_mode)
        })
        .map(|row| row.site_id)
        .collect())
}

async fn active_unified_sites(state: &AppState) -> Result<Vec<Uuid>, ApiError> {
    active_unified_sites_in(&state.db).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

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
        assert_eq!(
            normalize_public_url("https://sso.pingwaf.local").unwrap(),
            "https://sso.pingwaf.local"
        );
        assert_eq!(
            normalize_public_url("http://localhost:18080").unwrap(),
            "http://localhost:18080"
        );
        assert!(normalize_public_url("sso.pingwaf.local/path").is_err());
        assert!(normalize_public_url("ftp://sso.pingwaf.local").is_err());
        assert!(normalize_public_url("http://sso.pingwaf.local").is_err());
        assert!(normalize_public_url("https://@sso.pingwaf.local").is_err());
        assert!(normalize_public_url("http://@localhost:18080").is_err());
        assert!(normalize_public_url("https://user@sso.pingwaf.local").is_err());
        assert!(normalize_public_url("https://u:p@sso.pingwaf.local").is_err());
        assert!(normalize_public_url("@sso.pingwaf.local").is_err());
    }

    #[test]
    fn external_issuer_validation_rejects_unsafe_shapes() {
        assert!(validate_external_idp_issuer(
            "https://idp.example.com/realms/main"
        )
        .is_ok());
        assert!(validate_external_idp_issuer("http://127.0.0.1:18082").is_ok());
        assert!(validate_external_idp_issuer("http://localhost:18082").is_ok());
        assert!(validate_external_idp_issuer("http://idp.example.com").is_err());
        assert!(
            validate_external_idp_issuer("https://@idp.example.com").is_err()
        );
        assert!(
            validate_external_idp_issuer("http://@localhost:18082").is_err()
        );
        assert!(validate_external_idp_issuer("https://user@idp.example.com")
            .is_err());
        assert!(validate_external_idp_issuer(
            "https://user:pass@idp.example.com"
        )
        .is_err());
        assert!(validate_external_idp_issuer("https://%40@idp.example.com")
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
                enabled boolean NOT NULL,
                allow_private_network boolean NOT NULL DEFAULT false,
                issuer text NOT NULL,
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
