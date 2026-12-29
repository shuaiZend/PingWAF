//! Unified authentication portal.
//!
//! PingWAF can host one central login portal behind a normal site (for example
//! `sso.pingwaf.local` -> `http://127.0.0.1:9081`). Applications keep using the
//! existing per-site `oidc` plugin, but point it at this portal as their OIDC
//! provider. The portal federates to one configured external OIDC provider and
//! also accepts deployment visitor accounts/passwords, so the external IdP only
//! needs a single callback URL (`<portal>/login/oidc/callback`).

mod external_oidc;
mod oidc_authorize;
mod oidc_token;
mod portal;
mod settings;
mod web;

use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration as StdDuration;

use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::rand::SystemRandom;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::error::ApiError;
use crate::api::rate_limit;
use crate::api::state::AppState;

use self::external_oidc::{external_oidc_callback, external_oidc_start};
use self::oidc_authorize::{authorize, discovery, jwks};
use self::oidc_token::token;
use self::portal::{
    login_page, login_post, logout, portal_not_found, root_page,
};
use self::settings::{get_settings, update_settings};
use self::web::text_response;

pub(crate) use settings::{
    configure_builtin_provider, enabled_in_db,
    is_reserved_builtin_provider_name, provider_is_active_external_idp,
    provider_is_referenced, revoke_provider_sessions, site_client_id,
    site_client_secret, validate_external_idp_issuer,
};
pub use settings::{UnifiedAuthView, UpdateUnifiedAuthRequest};

/// Key under which the unified-auth settings JSON is stored.
pub const SETTINGS_KEY: &str = "unified_auth";

/// Default internal address the portal listens on. The public auth domain is
/// normally a regular WAF site reverse-proxying this address.
pub const DEFAULT_PORTAL_ADDR: &str = "127.0.0.1:9081";

/// The built-in provider row that application sites reference.
pub fn builtin_provider_id() -> &'static Uuid {
    &BUILTIN_PROVIDER_ID
}

pub const BUILTIN_PROVIDER_NAME: &str = "PingWAF Unified Auth";

pub const PORTAL_CLIENT_ID: &str = "managed-per-site";

pub const SESSION_COOKIE: &str = "pingwaf_sso_session";

const STATE_KIND_SESSION: &str = "unified_session";

const STATE_KIND_OIDC_STATE: &str = "unified_oidc_state";

const STATE_KIND_AUTH_CODE: &str = "unified_auth_code";

static BUILTIN_PROVIDER_ID: LazyLock<Uuid> = LazyLock::new(|| {
    Uuid::from_u128(0x9e77_0000_0000_4000_8000_0000_0000_00a1)
});

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct AuthCodePayload {
    pub(super) client_id: String,
    pub(super) redirect_uri: String,
    pub(super) nonce: String,
    pub(super) code_challenge: String,
    #[serde(default)]
    pub(super) token_version: Option<i64>,
    pub(super) claims: Map<String, Value>,
}

fn random_token(bytes: usize) -> Result<String, ApiError> {
    let mut buf = vec![0u8; bytes];
    let rng = SystemRandom::new();
    ring::rand::SecureRandom::fill(&rng, &mut buf).map_err(|err| {
        tracing::error!(error = %err, "secure random generation failed");
        ApiError::Internal("secure random generation failed".to_string())
    })?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

fn random_token_or_error(bytes: usize) -> Result<String, Response> {
    random_token(bytes).map_err(|_| {
        text_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in a.iter().zip(b.iter()) {
        diff |= left ^ right;
    }
    diff == 0
}

fn sha256_hex(value: &str) -> String {
    Sha256::digest(value.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Routes contributed to `/api/v1` for the console.
pub fn routes() -> Router<AppState> {
    Router::new().route("/unified-auth", get(get_settings).put(update_settings))
}

pub fn portal_upstream() -> String {
    std::env::var("PINGWAF_UNIFIED_AUTH_ADDR")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_PORTAL_ADDR.to_string())
}

fn parse_portal_socket(raw: &str) -> Result<SocketAddr, String> {
    let socket: SocketAddr = raw.parse().map_err(|err| {
        format!("invalid unified auth portal address '{raw}': {err}")
    })?;
    if !socket.ip().is_loopback() {
        return Err(format!(
            "unified auth portal address must be loopback, got {socket}"
        ));
    }
    Ok(socket)
}

struct RunningPortal {
    addr: SocketAddr,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

/// Owns the loopback portal listener. It is started only while unified auth is
/// enabled and stopped when an administrator disables it, so deployments that
/// do not use the portal never reserve its port.
#[derive(Clone, Default)]
pub struct PortalRuntime {
    inner: Arc<tokio::sync::Mutex<Option<RunningPortal>>>,
}

impl PortalRuntime {
    /// Starts the listener if it is not already running. Returns `true` when
    /// this call bound a new listener.
    pub async fn ensure_started(
        &self,
        state: &AppState,
    ) -> Result<bool, String> {
        let mut guard = self.inner.lock().await;
        if let Some(running) = guard.as_ref() {
            if !running.task.is_finished() {
                return Ok(false);
            }
            guard.take();
        }
        let addr = parse_portal_socket(&portal_upstream())?;
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|err| format!("failed to bind {addr}: {err}"))?;
        let router = portal_router().with_state(state.clone());
        let service = router
            .into_make_service_with_connect_info::<crate::tls::ConnInfo>();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let result = axum::serve(listener, service)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
            if let Err(err) = result {
                tracing::error!(error = %err, "unified auth portal error");
            }
        });
        tracing::info!(%addr, "unified auth portal listening (loopback)");
        *guard = Some(RunningPortal {
            addr,
            shutdown: Some(shutdown_tx),
            task,
        });
        Ok(true)
    }

    /// Stops the listener and releases its port, if it is running.
    pub async fn stop(&self) {
        let mut guard = self.inner.lock().await;
        let Some(mut running) = guard.take() else {
            return;
        };
        if let Some(shutdown) = running.shutdown.take() {
            let _ = shutdown.send(());
        }
        if tokio::time::timeout(StdDuration::from_secs(5), &mut running.task)
            .await
            .is_err()
        {
            running.task.abort();
        }
        tracing::info!(addr = %running.addr, "unified auth portal stopped");
    }

    /// Reconciles the listener with the committed `unified_auth` settings
    /// row after a configuration restore. Starts the listener when enabled,
    /// stops it when disabled, and stops it on a settings read failure
    /// (fail-closed). Returns whether the listener is running afterwards.
    pub async fn reconcile(&self, state: &AppState) -> Result<bool, String> {
        match enabled_in_db(&state.db).await {
            Ok(true) => {
                self.ensure_started(state).await?;
                Ok(true)
            },
            Ok(false) => {
                self.stop().await;
                Ok(false)
            },
            Err(err) => {
                self.stop().await;
                Err(format!("could not read unified auth settings: {err}"))
            },
        }
    }
}

/// Router served on the internal loopback portal listener.
pub fn portal_router() -> Router<AppState> {
    Router::new()
        .route("/", get(root_page))
        .route("/login", get(login_page).post(login_post))
        .route("/logout", post(logout))
        .route("/login/oidc/start", get(external_oidc_start))
        .route("/login/oidc/callback", get(external_oidc_callback))
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/oauth2/authorize", get(authorize))
        .route("/oauth2/token", post(token))
        .route("/oauth2/jwks", get(jwks))
        .fallback(portal_not_found)
        .layer(axum::middleware::from_fn(rate_limit::portal_rate_limit))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portal_socket_must_be_loopback() {
        assert_eq!(
            parse_portal_socket("127.0.0.1:9081").unwrap(),
            "127.0.0.1:9081".parse::<SocketAddr>().unwrap()
        );
        assert!(parse_portal_socket("0.0.0.0:9081").is_err());
        assert!(parse_portal_socket("192.168.1.5:9081").is_err());
        assert!(parse_portal_socket("not-a-socket").is_err());
    }
}
