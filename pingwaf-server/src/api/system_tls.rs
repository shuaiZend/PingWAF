//! The control plane's own HTTPS certificate.
//!
//! The dashboard is served over HTTPS so browsers treat it as a secure origin
//! (WebAuthn passkeys refuse plain `http://` outside localhost), and that means
//! an operator has to be able to see and replace the certificate without
//! editing files: a self-signed pair is generated on first boot, and a real
//! certificate can be uploaded here. Uploads take effect immediately — the
//! running listener picks the new pair up through its reloadable resolver — so
//! this module is the only place that keeps the database and the listener in
//! sync.
//!
//! Everything here is administrator-only: the private key never leaves the
//! server, and the certificate describes how the console itself is secured.

use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, QueryOrder, Set,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::common::host_without_port;
use crate::api::error::ApiError;
use crate::api::mtls::to_utc;
use crate::api::state::AppState;
use crate::auth::AuthUser;
use crate::config::DEFAULT_TLS_COMMON_NAME;
use crate::models::{control_plane_certificate, tls_purpose, tls_source};
use crate::pki::tls::{describe, generate_self_signed, MAX_SERVER_CERT_DAYS};

/// Validity of a generated self-signed certificate, in days. Long enough that
/// an operator does not have to regenerate it, short enough that it is not
/// mistaken for a long-lived trust anchor.
pub const DEFAULT_SELF_SIGNED_DAYS: i64 = 825;

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/system/tls", get(show))
        .route("/system/tls/certificate", get(download).put(upload))
        .route("/system/tls/grpc-certificate", get(download_grpc))
        .route("/system/tls/certificate/self-signed", post(generate))
}

/// The certificate as the dashboard sees it. The private key is never
/// included in a JSON response.
#[derive(Debug, Serialize)]
pub struct TlsCertificateView {
    pub id: Uuid,
    /// `self_signed` or `uploaded`.
    pub source: String,
    pub subject_dn: String,
    pub common_name: Option<String>,
    pub sans: Vec<String>,
    pub serial: String,
    pub fingerprint_sha256: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    /// Days until `not_after`, negative once the certificate has expired.
    pub expires_in_days: i64,
}

impl From<control_plane_certificate::Model> for TlsCertificateView {
    fn from(model: control_plane_certificate::Model) -> Self {
        let sans = serde_json::from_value(model.sans).unwrap_or_default();
        Self {
            id: model.id,
            source: model.source,
            subject_dn: model.subject_dn,
            common_name: model.common_name,
            sans,
            serial: model.serial,
            fingerprint_sha256: model.fingerprint_sha256,
            not_before: model.not_before,
            not_after: model.not_after,
            created_at: model.created_at,
            expires_in_days: (model.not_after - Utc::now()).num_days(),
        }
    }
}

/// `GET /api/v1/system/tls` — administrators only.
#[derive(Debug, Serialize)]
pub struct TlsStatusView {
    /// `--tls-enabled`: whether this process terminates TLS.
    pub enabled: bool,
    /// Whether a certificate is loaded in the running listener.
    pub has_certificate: bool,
    /// The active certificate, when one has been stored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<TlsCertificateView>,
    /// Names the self-signed generator uses for this deployment.
    pub default_sans: Vec<String>,
    /// Longest accepted lifetime for a generated certificate, in days.
    pub max_validity_days: i64,
    /// Whether the agent-facing gRPC listener terminates TLS.
    pub grpc_tls_enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct UploadRequest {
    /// PEM certificate, chain included when the issuer is not a root.
    pub cert_pem: String,
    /// PEM private key (PKCS#8, PKCS#1 or SEC1), matching the certificate.
    pub key_pem: String,
}

#[derive(Debug, Deserialize)]
pub struct SelfSignedRequest {
    /// Subject common name; defaults to this deployment's console name.
    #[serde(default)]
    pub common_name: Option<String>,
    /// Subject alternative names; defaults to the names the control plane
    /// answers on (configured list plus the host name and the relying party).
    #[serde(default)]
    pub sans: Option<Vec<String>>,
    #[serde(default)]
    pub validity_days: Option<i64>,
}

/// `GET /api/v1/system/tls`
async fn show(
    State(state): State<AppState>,
    current: AuthUser,
    headers: HeaderMap,
) -> Result<Json<TlsStatusView>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    Ok(Json(status(&state, &headers).await?))
}

/// `GET /api/v1/system/tls/certificate` — downloads the served certificate.
async fn download(
    State(state): State<AppState>,
    current: AuthUser,
) -> Result<Response, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    let Some(row) = active_certificate(&state).await? else {
        return Err(ApiError::NotFound(
            "no control plane certificate has been stored yet".to_string(),
        ));
    };

    let filename = if row.source == tls_source::SELF_SIGNED {
        "pingwaf-control-plane-self-signed.crt"
    } else {
        "pingwaf-control-plane.crt"
    };
    let disposition =
        HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            .unwrap_or_else(|_| HeaderValue::from_static("attachment"));

    Ok((
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-pem-file"),
            ),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        row.cert_pem,
    )
        .into_response())
}

/// `GET /api/v1/system/tls/grpc-certificate` — downloads the certificate the
/// agent-facing gRPC listener serves.
///
/// This is separate from the console certificate above: it comes from explicit
/// `grpc_tls_cert` files when configured, otherwise from the persisted `grpc`
/// purpose row.
async fn download_grpc(
    State(state): State<AppState>,
    current: AuthUser,
) -> Result<Response, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    let certificate =
        crate::grpc_tls::serving_certificate_info(&state.config, &state.db)
            .await
            .map_err(|err| ApiError::Internal(err.to_string()))?
            .ok_or_else(|| {
                ApiError::NotFound(
                    "gRPC TLS is disabled; there is no gRPC certificate"
                        .to_string(),
                )
            })?;
    let filename = if certificate.source == tls_source::SELF_SIGNED {
        "pingwaf-grpc-self-signed.crt"
    } else {
        "pingwaf-grpc.crt"
    };
    let disposition =
        HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            .unwrap_or_else(|_| HeaderValue::from_static("attachment"));
    Ok((
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-pem-file"),
            ),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        certificate.cert_pem,
    )
        .into_response())
}

/// `PUT /api/v1/system/tls/certificate`
///
/// The pair is validated before anything is written: a mismatched key or an
/// unparsable chain is rejected with `400` and the running listener keeps
/// serving the previous certificate.
async fn upload(
    State(state): State<AppState>,
    current: AuthUser,
    headers: HeaderMap,
    Json(payload): Json<UploadRequest>,
) -> Result<Json<TlsStatusView>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;

    let (meta, sans) = describe(&payload.cert_pem)
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;

    store_and_activate(
        &state,
        NewCertificate {
            actor: Some(current.id),
            purpose: tls_purpose::CONSOLE,
            source: tls_source::UPLOADED,
            cert_pem: &payload.cert_pem,
            key_pem: &payload.key_pem,
            meta: &meta,
            sans,
        },
    )
    .await?;

    tracing::info!(
        requested_by = %current.email,
        subject = %meta.subject_dn,
        fingerprint = %meta.fingerprint_sha256,
        "control plane certificate replaced"
    );
    Ok(Json(status(&state, &headers).await?))
}

/// `POST /api/v1/system/tls/certificate/self-signed`
async fn generate(
    State(state): State<AppState>,
    current: AuthUser,
    headers: HeaderMap,
    Json(payload): Json<SelfSignedRequest>,
) -> Result<Json<TlsStatusView>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;

    let common_name = payload
        .common_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_TLS_COMMON_NAME)
        .to_string();
    let sans = payload
        .sans
        .unwrap_or_else(|| default_sans(&state, &headers));
    let days = payload.validity_days.unwrap_or(DEFAULT_SELF_SIGNED_DAYS);

    let material = generate_self_signed(&common_name, &sans, days)
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let key_pem = material.key_pem.clone().ok_or_else(|| {
        ApiError::Internal("the generated key is missing".to_string())
    })?;

    store_and_activate(
        &state,
        NewCertificate {
            actor: Some(current.id),
            purpose: tls_purpose::CONSOLE,
            source: tls_source::SELF_SIGNED,
            cert_pem: &material.cert_pem,
            key_pem: &key_pem,
            meta: &material.meta,
            sans,
        },
    )
    .await?;

    tracing::info!(
        requested_by = %current.email,
        valid_days = days,
        "generated a self-signed control plane certificate"
    );
    Ok(Json(status(&state, &headers).await?))
}

/// One validated certificate ready to be persisted as the active row for a
/// purpose. Grouped so the store helpers stay readable and within clippy's
/// argument-count limit.
struct NewCertificate<'a> {
    actor: Option<Uuid>,
    purpose: &'a str,
    source: &'a str,
    cert_pem: &'a str,
    key_pem: &'a str,
    meta: &'a crate::pki::mtls::CertMeta,
    sans: Vec<String>,
}

/// Persists a certificate as the active one for its purpose, validating any
/// listener that consumes it.
///
/// The previous rows for the same purpose are kept (only deactivated) so an
/// operator can see what was served before; a restart always picks the newest
/// active row for that purpose. `actor` is `None` for certificates generated at
/// boot, which no account asked for — `created_by` is a foreign key, so a
/// placeholder id would be rejected.
async fn store_and_activate(
    state: &AppState,
    cert: NewCertificate<'_>,
) -> Result<control_plane_certificate::Model, ApiError> {
    if cert.purpose == tls_purpose::CONSOLE {
        // The same builder the listener uses, so an upload that passes here
        // can never fail to load later.
        state
            .control_tls
            .activate(cert.cert_pem, cert.key_pem)
            .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    } else {
        // The gRPC listener uses a separate, static TLS identity; validate the
        // pair with the same key/certificate check before storing it.
        crate::pki::tls::certified_key(cert.cert_pem, cert.key_pem)
            .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    }

    store_active_certificate(&state.db, cert).await
}

/// Inserts a validated certificate as active for its purpose, deactivating
/// older rows only for that same purpose.
async fn store_active_certificate(
    db: &sea_orm::DatabaseConnection,
    cert: NewCertificate<'_>,
) -> Result<control_plane_certificate::Model, ApiError> {
    let row = control_plane_certificate::ActiveModel {
        id: Set(Uuid::new_v4()),
        purpose: Set(cert.purpose.to_string()),
        source: Set(cert.source.to_string()),
        cert_pem: Set(cert.cert_pem.to_string()),
        key_pem: Set(cert.key_pem.to_string()),
        subject_dn: Set(cert.meta.subject_dn.clone()),
        common_name: Set(cert.meta.common_name.clone()),
        sans: Set(serde_json::json!(cert.sans)),
        serial: Set(cert.meta.serial.clone()),
        fingerprint_sha256: Set(cert.meta.fingerprint_sha256.clone()),
        not_before: Set(to_utc(cert.meta.not_before)),
        not_after: Set(to_utc(cert.meta.not_after)),
        is_active: Set(true),
        created_by: Set(cert.actor),
        created_at: Set(Utc::now()),
    }
    .insert(db)
    .await?;

    // Deactivate the previously active rows only once the new one is stored:
    // a failure in between leaves two active rows, and `active_certificate`
    // reads the newest, so the listener and the database still agree.
    deactivate_other_active_rows(cert.purpose, row.id)
        .exec(db)
        .await?;

    Ok(row)
}

/// Scopes deactivation to rows of the same purpose so activating a console
/// certificate never touches the stored gRPC trust anchor.
fn deactivate_other_active_rows(
    purpose: &str,
    keep_id: Uuid,
) -> sea_orm::query::UpdateMany<control_plane_certificate::Entity> {
    control_plane_certificate::Entity::update_many()
        .set(control_plane_certificate::ActiveModel {
            is_active: Set(false),
            ..Default::default()
        })
        .filter(control_plane_certificate::Column::Purpose.eq(purpose))
        .filter(control_plane_certificate::Column::IsActive.eq(true))
        .filter(control_plane_certificate::Column::Id.ne(keep_id))
}

/// Builds the status the dashboard renders.
async fn status(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<TlsStatusView, ApiError> {
    let certificate = active_certificate(state).await?.map(Into::into);
    Ok(TlsStatusView {
        enabled: state.control_tls.is_enabled(),
        has_certificate: state.control_tls.has_certificate(),
        certificate,
        default_sans: default_sans(state, headers),
        max_validity_days: MAX_SERVER_CERT_DAYS,
        grpc_tls_enabled: state.config.grpc_tls_enabled(),
    })
}

/// The names a generated certificate covers.
///
/// The configured list (host name, relying party id, localhost) plus the name
/// the operator actually reached the console under, which is the one a
/// mismatch would break first.
fn default_sans(state: &AppState, headers: &HeaderMap) -> Vec<String> {
    let mut sans = state.config.effective_tls_sans();
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(host_without_port);
    if let Some(host) = host {
        if !sans.iter().any(|san| san == host) {
            sans.push(host.to_string());
        }
    }
    sans
}

/// The newest active certificate for one purpose, if any.
pub async fn active_certificate_in_db(
    db: &sea_orm::DatabaseConnection,
    purpose: &str,
) -> Result<Option<control_plane_certificate::Model>, sea_orm::DbErr> {
    active_certificate_query(purpose).one(db).await
}

fn active_certificate_query(
    purpose: &str,
) -> sea_orm::query::Select<control_plane_certificate::Entity> {
    control_plane_certificate::Entity::find()
        .filter(control_plane_certificate::Column::Purpose.eq(purpose))
        .filter(control_plane_certificate::Column::IsActive.eq(true))
        .order_by_desc(control_plane_certificate::Column::CreatedAt)
}

/// The newest active dashboard HTTPS certificate, if any.
pub(crate) async fn active_certificate(
    state: &AppState,
) -> Result<Option<control_plane_certificate::Model>, ApiError> {
    Ok(active_certificate_in_db(&state.db, tls_purpose::CONSOLE).await?)
}

/// Loads the stored certificate into a listener at boot.
///
/// Returns the certificate that was loaded, if one was on file. Called before
/// the listener starts, so failures are fatal for a TLS deployment: serving
/// plaintext after the operator asked for HTTPS would be worse than not
/// starting.
pub async fn load_active_certificate(
    state: &AppState,
) -> Result<Option<control_plane_certificate::Model>, ApiError> {
    let Some(row) = active_certificate(state).await? else {
        return Ok(None);
    };
    state
        .control_tls
        .activate(&row.cert_pem, &row.key_pem)
        .map_err(|err| {
            ApiError::Internal(format!(
                "the stored control plane certificate cannot be loaded: {err}"
            ))
        })?;
    Ok(Some(row))
}

/// Regenerates and stores a self-signed certificate at boot.
///
/// Used on the very first start, and whenever the stored certificate cannot be
/// loaded while the operator asked for TLS.
pub async fn bootstrap_self_signed(
    state: &AppState,
) -> Result<control_plane_certificate::Model, ApiError> {
    let sans = state.config.effective_tls_sans();
    let material = generate_self_signed(
        DEFAULT_TLS_COMMON_NAME,
        &sans,
        DEFAULT_SELF_SIGNED_DAYS,
    )
    .map_err(|err| ApiError::Internal(err.to_string()))?;
    let key_pem = material.key_pem.clone().ok_or_else(|| {
        ApiError::Internal("the generated key is missing".to_string())
    })?;

    let row = store_and_activate(
        state,
        NewCertificate {
            actor: None,
            purpose: tls_purpose::CONSOLE,
            source: tls_source::SELF_SIGNED,
            cert_pem: &material.cert_pem,
            key_pem: &key_pem,
            meta: &material.meta,
            sans,
        },
    )
    .await?;

    tracing::info!(
        common_name = ?material.meta.common_name,
        expires = %material.meta.not_after,
        "generated the first self-signed control plane certificate"
    );

    Ok(row)
}

/// Loads the gRPC listener's stored certificate, generating and persisting a
/// self-signed pair only when no active gRPC certificate exists yet.
///
/// This certificate is intentionally independent from the dashboard HTTPS
/// certificate: rotating the console pair never changes what agents pin.
///
/// If an active gRPC certificate already exists but cannot be loaded, this
/// returns an error instead of silently generating a new trust anchor: enrolled
/// agents pin the stored certificate, so automatic replacement would turn a
/// certificate-integrity fault into a fleet-wide loss of trust.
pub async fn ensure_grpc_certificate_in_db(
    db: &sea_orm::DatabaseConnection,
    sans: &[String],
) -> Result<control_plane_certificate::Model, ApiError> {
    if let Some(row) = active_certificate_in_db(db, tls_purpose::GRPC).await? {
        return validate_stored_grpc_certificate(row);
    }

    let sans = sans.to_vec();
    let material = generate_self_signed(
        DEFAULT_TLS_COMMON_NAME,
        &sans,
        DEFAULT_SELF_SIGNED_DAYS,
    )
    .map_err(|err| ApiError::Internal(err.to_string()))?;
    let key_pem = material.key_pem.clone().ok_or_else(|| {
        ApiError::Internal("the generated key is missing".to_string())
    })?;
    let row = store_active_certificate(
        db,
        NewCertificate {
            actor: None,
            purpose: tls_purpose::GRPC,
            source: tls_source::SELF_SIGNED,
            cert_pem: &material.cert_pem,
            key_pem: &key_pem,
            meta: &material.meta,
            sans,
        },
    )
    .await?;

    tracing::info!(
        common_name = ?material.meta.common_name,
        expires = %material.meta.not_after,
        "generated a self-signed gRPC control plane certificate"
    );

    Ok(row)
}

/// Validates the stored gRPC certificate pair without mutating the stored
/// trust anchor. A broken active row must stop startup so an operator can
/// repair or explicitly replace it.
fn validate_stored_grpc_certificate(
    row: control_plane_certificate::Model,
) -> Result<control_plane_certificate::Model, ApiError> {
    crate::pki::tls::certified_key(&row.cert_pem, &row.key_pem)
        .map_err(|err| {
            ApiError::Internal(format!(
                "the stored gRPC certificate could not be loaded: {err}; refusing to replace it automatically because enrolled agents trust it — repair the stored certificate, configure grpc_tls_cert and grpc_tls_key explicitly, or deliberately clear the grpc certificate row to generate a new trust anchor and re-enroll agents"
            ))
        })?;
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored_row(
        purpose: &str,
        material: &crate::pki::mtls::KeyMaterial,
        key_pem: String,
    ) -> control_plane_certificate::Model {
        control_plane_certificate::Model {
            id: Uuid::new_v4(),
            purpose: purpose.to_string(),
            source: tls_source::SELF_SIGNED.to_string(),
            cert_pem: material.cert_pem.clone(),
            key_pem,
            subject_dn: material.meta.subject_dn.clone(),
            common_name: material.meta.common_name.clone(),
            sans: serde_json::json!([]),
            serial: material.meta.serial.clone(),
            fingerprint_sha256: material.meta.fingerprint_sha256.clone(),
            not_before: to_utc(material.meta.not_before),
            not_after: to_utc(material.meta.not_after),
            is_active: true,
            created_by: None,
            created_at: Utc::now(),
        }
    }

    fn stored_grpc_row(
        material: &crate::pki::mtls::KeyMaterial,
        key_pem: String,
    ) -> control_plane_certificate::Model {
        stored_row(tls_purpose::GRPC, material, key_pem)
    }

    #[test]
    fn a_corrupt_stored_grpc_certificate_is_not_silently_replaced() {
        let first = generate_self_signed(
            DEFAULT_TLS_COMMON_NAME,
            &["localhost".to_string()],
            DEFAULT_SELF_SIGNED_DAYS,
        )
        .unwrap();
        let other = generate_self_signed(
            DEFAULT_TLS_COMMON_NAME,
            &["localhost".to_string()],
            DEFAULT_SELF_SIGNED_DAYS,
        )
        .unwrap();
        let valid = stored_grpc_row(&first, first.key_pem.clone().unwrap());
        assert!(validate_stored_grpc_certificate(valid).is_ok());

        let corrupt = stored_grpc_row(&first, other.key_pem.unwrap());
        let err = validate_stored_grpc_certificate(corrupt)
            .expect_err("a mismatched stored pair must fail");
        match err {
            ApiError::Internal(message) => {
                assert!(
                    message.contains("refusing to replace it automatically")
                );
                assert!(message.contains("re-enroll agents"));
            },
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn rotating_console_certificate_does_not_touch_grpc_rows() {
        use sea_orm::{query::QueryTrait, DbBackend};

        let console_id = Uuid::new_v4();
        let update =
            deactivate_other_active_rows(tls_purpose::CONSOLE, console_id)
                .build(DbBackend::Postgres);
        assert!(update
            .sql
            .starts_with("UPDATE \"control_plane_certificates\""));
        assert!(update.sql.contains("\"purpose\" = $"));
        assert!(update.sql.contains("\"is_active\" = $"));
        assert!(update.sql.contains("\"id\" <> $"));
        let update_values = format!("{:?}", update.values);
        assert!(update_values.contains("console"));
        assert!(
            !update_values.contains("grpc"),
            "console activation must not deactivate the gRPC row"
        );

        // The active lookup for gRPC is scoped to the grpc purpose, so the
        // console row cannot replace it.
        let select = active_certificate_query(tls_purpose::GRPC)
            .build(DbBackend::Postgres);
        assert!(select.sql.contains("\"purpose\" = $1"));
        assert!(select.sql.contains("\"is_active\" = $2"));
        assert!(format!("{:?}", select.values).contains("grpc"));
    }

    #[test]
    fn default_validity_is_accepted_by_the_generator() {
        // A self-signed pair must be generatable with the module's defaults,
        // otherwise a fresh deployment could not boot.
        let material = generate_self_signed(
            DEFAULT_TLS_COMMON_NAME,
            &["localhost".to_string()],
            DEFAULT_SELF_SIGNED_DAYS,
        )
        .unwrap();
        assert!(material.meta.not_after > time::OffsetDateTime::now_utc());
    }
}
