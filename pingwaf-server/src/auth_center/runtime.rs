//! Runtime helpers and loopback listener lifecycle for the unified
//! authentication platform OIDC Provider facade.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use ring::hmac;
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter};
use uuid::Uuid;

use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::models::{
    auth_center_code, auth_center_flow, auth_center_setting,
    auth_provider_binding,
};

/// Default loopback listener for the platform's public OIDC endpoints.
pub const DEFAULT_AUTH_CENTER_ADDR: &str = "127.0.0.1:9082";
/// Prefix appended to the configured public origin to form the OIDC issuer.
pub const ISSUER_PATH: &str = "/auth-center";
const CLIENT_ID_PREFIX: &str = "binding-";

pub fn center_upstream() -> String {
    std::env::var("PINGWAF_AUTH_CENTER_ADDR")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_AUTH_CENTER_ADDR.to_string())
}

fn parse_center_socket(raw: &str) -> Result<SocketAddr, String> {
    let socket: SocketAddr = raw.parse().map_err(|err| {
        format!(
            "invalid unified authentication platform address '{raw}': {err}"
        )
    })?;
    if socket.port() == 0 {
        return Err(format!(
            "unified authentication platform address must use a non-zero port, got {socket}"
        ));
    }
    if !socket.ip().is_loopback() {
        return Err(format!(
            "unified authentication platform address must be loopback, got {socket}"
        ));
    }
    Ok(socket)
}

/// Strict loopback socket used by in-process consumers. Rejects DNS names,
/// non-loopback IPs and port 0.
pub fn center_loopback_socket() -> Result<SocketAddr, String> {
    parse_center_socket(&center_upstream())
}

const FLOW_CLEANUP_INTERVAL: StdDuration = StdDuration::from_secs(60);
const LISTENER_RETRY_INTERVAL: StdDuration = StdDuration::from_secs(15);

struct RunningCenter {
    addr: SocketAddr,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
    cleanup_task: tokio::task::JoinHandle<()>,
}

/// Owns the loopback listener serving the platform OIDC facade and login pages.
#[derive(Clone, Default)]
pub struct AuthCenterRuntime {
    inner: Arc<tokio::sync::Mutex<Option<RunningCenter>>>,
}

/// Deletes expired login flows and authorization codes. Consumed codes remain
/// until their original expiry so short replay attempts can still be rejected.
pub async fn cleanup_expired<C: ConnectionTrait>(
    db: &C,
) -> Result<(u64, u64), sea_orm::DbErr> {
    let now = Utc::now();
    let flows = auth_center_flow::Entity::delete_many()
        .filter(auth_center_flow::Column::ExpiresAt.lte(now))
        .exec(db)
        .await?;
    let codes = auth_center_code::Entity::delete_many()
        .filter(auth_center_code::Column::ExpiresAt.lte(now))
        .exec(db)
        .await?;
    Ok((flows.rows_affected, codes.rows_affected))
}

impl AuthCenterRuntime {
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
            if let Some(stale) = guard.take() {
                stale.cleanup_task.abort();
            }
        }
        let addr = parse_center_socket(&center_upstream())?;
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|err| format!("failed to bind {addr}: {err}"))?;
        let router = crate::api::auth_center_oauth::oauth_router()
            .with_state(state.clone());
        let service = router
            .into_make_service_with_connect_info::<crate::tls::ConnInfo>();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let result = axum::serve(listener, service)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
            match result {
                Ok(()) => tracing::warn!(
                    "unified authentication platform listener task exited"
                ),
                Err(err) => {
                    tracing::error!(error = %err, "unified authentication platform portal error")
                },
            }
        });
        let cleanup_db = state.db.clone();
        let cleanup_task = tokio::spawn(async move {
            loop {
                match cleanup_expired(&cleanup_db).await {
                    Ok((flows, codes)) if flows > 0 || codes > 0 => {
                        tracing::debug!(
                            flows,
                            codes,
                            "unified authentication platform expired state pruned"
                        );
                    },
                    Ok(_) => {},
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "unified authentication platform expired state cleanup failed"
                        );
                    },
                }
                tokio::time::sleep(FLOW_CLEANUP_INTERVAL).await;
            }
        });
        tracing::info!(%addr, "unified authentication platform portal listening (loopback)");
        *guard = Some(RunningCenter {
            addr,
            shutdown: Some(shutdown_tx),
            task,
            cleanup_task,
        });
        Ok(true)
    }

    /// Whether the listener task is currently alive.
    pub async fn is_running(&self) -> bool {
        let guard = self.inner.lock().await;
        guard
            .as_ref()
            .is_some_and(|running| !running.task.is_finished())
    }

    /// Spawns a background supervisor that retries binding and restarts the
    /// listener if its task exits unexpectedly. Retries are rate-limited by a
    /// fixed interval and repeated identical bind errors are logged once.
    pub fn spawn_supervisor(
        &self,
        state: AppState,
    ) -> tokio::task::JoinHandle<()> {
        self.spawn_supervisor_with_interval(state, LISTENER_RETRY_INTERVAL)
    }

    fn spawn_supervisor_with_interval(
        &self,
        state: AppState,
        interval: StdDuration,
    ) -> tokio::task::JoinHandle<()> {
        let runtime = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(
                tokio::time::MissedTickBehavior::Skip,
            );
            ticker.tick().await;
            let mut last_error: Option<String> = None;
            loop {
                ticker.tick().await;
                match runtime.ensure_started(&state).await {
                    Ok(true) => {
                        tracing::warn!(
                            "unified authentication platform listener started by supervisor"
                        );
                        last_error = None;
                    },
                    Ok(false) => {
                        last_error = None;
                    },
                    Err(message) => {
                        if last_error.as_deref() != Some(message.as_str()) {
                            tracing::warn!(
                                error = %message,
                                "unified authentication platform listener unavailable; supervisor will retry"
                            );
                            last_error = Some(message);
                        }
                    },
                }
            }
        })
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
        running.cleanup_task.abort();
        tracing::info!(addr = %running.addr, "unified authentication platform portal stopped");
    }
}

/// Whether the platform is enabled with a public origin in the database.
pub async fn enabled_in_db(
    db: &sea_orm::DatabaseConnection,
) -> Result<bool, ApiError> {
    let row = auth_center_setting::Entity::find_by_id(1).one(db).await?;
    Ok(row.is_some_and(|row| row.enabled && !row.public_url.trim().is_empty()))
}

pub fn issuer(public_url: &str) -> String {
    format!("{}{}", public_url.trim_end_matches('/'), ISSUER_PATH)
}

pub fn callback_uri(public_url: &str) -> String {
    format!("{}/oauth2/callback", issuer(public_url))
}

pub fn client_id_for_binding(consumer_kind: &str, binding_id: Uuid) -> String {
    format!("{CLIENT_ID_PREFIX}{consumer_kind}-{binding_id}")
}

pub fn client_id_for_model(binding: &auth_provider_binding::Model) -> String {
    client_id_for_binding(&binding.consumer_kind, binding.id)
}

pub fn parse_client_id(raw: &str) -> Option<(String, Uuid)> {
    let rest = raw.strip_prefix(CLIENT_ID_PREFIX)?;
    let (kind, id) = rest.split_once('-')?;
    if !matches!(kind, "console" | "portal" | "site") {
        return None;
    }
    let binding_id = Uuid::parse_str(id).ok()?;
    Some((kind.to_string(), binding_id))
}

pub fn client_secret_for_binding(
    master_secret: &str,
    binding_id: Uuid,
) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, master_secret.as_bytes());
    let tag = hmac::sign(&key, binding_id.as_bytes());
    URL_SAFE_NO_PAD.encode(tag.as_ref())
}

pub fn random_token(bytes: usize) -> Result<String, String> {
    let data: Vec<u8> = (0..bytes).map(|_| rand::random::<u8>()).collect();
    Ok(URL_SAFE_NO_PAD.encode(data))
}

pub fn sha256_hex(value: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(value.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in a.iter().zip(b.iter()) {
        diff |= left ^ right;
    }
    diff == 0
}

/// Normalises an external subject into a provider-scoped stable identifier.
pub fn normalize_subject(
    provider_kind: &str,
    provider_id: Uuid,
    issuer: Option<&str>,
    raw_subject: &str,
) -> String {
    let issuer_key = issuer
        .map(|value| URL_SAFE_NO_PAD.encode(value.trim_end_matches('/')))
        .unwrap_or_default();
    format!("{provider_kind}:{provider_id}:{issuer_key}:{raw_subject}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn center_socket_requires_explicit_loopback_ip_and_nonzero_port() {
        assert!(parse_center_socket("127.0.0.1:9082").is_ok());
        assert!(parse_center_socket("[::1]:9082").is_ok());
        assert!(parse_center_socket("localhost:9082").is_err());
        assert!(parse_center_socket("192.168.1.2:9082").is_err());
        assert!(parse_center_socket("127.0.0.1:0").is_err());
        assert!(parse_center_socket("https://127.0.0.1:9082").is_err());
    }

    #[test]
    fn client_ids_round_trip_and_reject_malformed_shapes() {
        let binding_id = Uuid::new_v4();
        for kind in ["console", "portal", "site"] {
            let client_id = client_id_for_binding(kind, binding_id);
            assert_eq!(
                parse_client_id(&client_id),
                Some((kind.to_string(), binding_id))
            );
        }
        assert!(parse_client_id("not-a-client").is_none());
        assert!(parse_client_id("binding-admin-x").is_none());
        assert!(parse_client_id(&format!(
            "binding-console-{}",
            Uuid::new_v4()
        ))
        .is_some());
        assert!(parse_client_id("binding-console-not-a-uuid").is_none());
    }

    #[test]
    fn derived_secrets_are_stable_and_binding_scoped() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let s1 = client_secret_for_binding("master", a);
        let s2 = client_secret_for_binding("master", a);
        let other = client_secret_for_binding("master", b);
        assert_eq!(s1, s2);
        assert_ne!(s1, other);
        assert_ne!(client_secret_for_binding("other-master", a), s1);
    }

    #[test]
    fn issuer_and_callback_are_derived_from_trimmed_origin() {
        assert_eq!(
            issuer("https://auth.example.com/"),
            "https://auth.example.com/auth-center"
        );
        assert_eq!(
            callback_uri("https://auth.example.com"),
            "https://auth.example.com/auth-center/oauth2/callback"
        );
    }

    #[test]
    fn subjects_are_scoped_by_provider_and_issuer() {
        let id = Uuid::new_v4();
        let a = normalize_subject(
            "oidc",
            id,
            Some("https://idp.example.com"),
            "alice",
        );
        let b = normalize_subject(
            "oidc",
            id,
            Some("https://idp.example.com/"),
            "alice",
        );
        assert_eq!(a, b);
        assert_ne!(
            a,
            normalize_subject(
                "oidc",
                id,
                Some("https://other.example.com"),
                "alice"
            )
        );
        assert_ne!(
            a,
            normalize_subject(
                "oidc",
                id,
                Some("https://idp.example.com"),
                "bob"
            )
        );
    }

    #[test]
    fn center_socket_must_be_loopback() {
        assert_eq!(
            parse_center_socket("127.0.0.1:9082").unwrap(),
            "127.0.0.1:9082".parse::<SocketAddr>().unwrap()
        );
        assert!(parse_center_socket("0.0.0.0:9082").is_err());
        assert!(parse_center_socket("192.168.1.5:9082").is_err());
        assert!(parse_center_socket("not-a-socket").is_err());
    }

    #[tokio::test]
    async fn supervisor_recovers_listener_after_bind_failure_and_task_exit() {
        let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = blocker.local_addr().unwrap();
        let previous = std::env::var_os("PINGWAF_AUTH_CENTER_ADDR");
        std::env::set_var("PINGWAF_AUTH_CENTER_ADDR", addr.to_string());
        let state = AppState::new(
            sea_orm::DatabaseConnection::Disconnected,
            crate::config::ServerConfig::default(),
            crate::grpc::AgentRegistry::new(),
        );
        let runtime = AuthCenterRuntime::default();
        assert!(runtime.ensure_started(&state).await.is_err());
        assert!(!runtime.is_running().await);
        let supervisor = runtime.spawn_supervisor_with_interval(
            state.clone(),
            StdDuration::from_millis(20),
        );
        drop(blocker);
        let mut started = false;
        for _ in 0..50 {
            if runtime.is_running().await {
                started = true;
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(20)).await;
        }
        assert!(
            started,
            "supervisor should bind the listener after the port frees"
        );
        {
            let mut guard = runtime.inner.lock().await;
            if let Some(running) = guard.as_mut() {
                running.task.abort();
            }
        }
        let mut restarted = false;
        for _ in 0..50 {
            {
                let guard = runtime.inner.lock().await;
                if let Some(running) = guard.as_ref() {
                    if !running.task.is_finished() {
                        restarted = true;
                        break;
                    }
                }
            }
            tokio::time::sleep(StdDuration::from_millis(20)).await;
        }
        assert!(
            restarted,
            "supervisor should restart an exited listener task"
        );
        supervisor.abort();
        runtime.stop().await;
        match previous {
            Some(value) => std::env::set_var("PINGWAF_AUTH_CENTER_ADDR", value),
            None => std::env::remove_var("PINGWAF_AUTH_CENTER_ADDR"),
        }
    }
}
