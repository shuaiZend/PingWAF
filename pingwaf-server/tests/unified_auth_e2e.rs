//! End-to-end and negative security tests for the unified authentication
//! portal, backed by a real PostgreSQL database and loopback stub OIDC IdPs.
//!
//! This test is `#[ignore]`d because it needs a real PostgreSQL database. Run
//! it against a throwaway one (the test runs the migrator and writes data):
//! ```text
//! PINGWAF_TEST_DB_URL=postgres://pingwaf:pingwaf@127.0.0.1:5432/pingwaf_test \
//!   cargo test -p pingwaf-server --test unified_auth_e2e -- --ignored --nocapture
//! ```

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Form, Query, State as AxumState};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::Utc;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{
    decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation,
};
use pingwaf_server::api::build_router;
use pingwaf_server::api::state::AppState;
use pingwaf_server::api::unified_auth::portal_router;
use pingwaf_server::auth::{create_token, hash_password};
use pingwaf_server::config::ServerConfig;
use pingwaf_server::config_history::{self, VersionScope};
use pingwaf_server::grpc::AgentRegistry;
use pingwaf_server::migration::Migrator;
use pingwaf_server::models::{instance_setting, user};
use sea_orm::{
    ActiveModelTrait, ConnectionTrait, Database, DatabaseConnection,
    EntityTrait, Set,
};
use sea_orm_migration::MigratorTrait;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;

const TEST_IDP_KEY: &str = include_str!("fixtures/oidc_test_key.txt");
const TEST_IDP_JWKS: &str = include_str!("fixtures/oidc_test_jwks.json");
const ADMIN_PASSWORD: &str = "TestAdmin!2026";
const VISITOR_PASSWORD: &str = "Visitor!2026";
const COOKIE_SECRET: &str = "0123456789abcdef0123456789abcdef";

#[derive(Clone)]
struct TestResp {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl TestResp {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|err| {
            panic!(
                "response is not JSON ({err}): {}",
                self.text().chars().take(500).collect::<String>()
            )
        })
    }

    fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    }

    fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok().map(str::to_string))
            .collect()
    }

    fn cookie_pair(&self, prefix: &str) -> String {
        let prefix = prefix.trim_end_matches('=');
        self.set_cookies()
            .into_iter()
            .find_map(|cookie| {
                let pair = cookie.split(';').next().unwrap_or_default();
                if let Some(rest) = pair.strip_prefix(prefix) {
                    if !rest.is_empty() && rest.contains('=') {
                        return Some(pair.to_string());
                    }
                }
                None
            })
            .unwrap_or_else(|| {
                panic!(
                    "no Set-Cookie starting with {prefix}: {:?}",
                    self.set_cookies()
                )
            })
    }
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    headers: Vec<(&str, String)>,
    body: axum::body::Body,
) -> TestResp {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let request = builder.body(body).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    TestResp {
        status,
        headers,
        body,
    }
}

async fn admin_call(
    app: &Router,
    token: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> TestResp {
    let mut headers = vec![
        ("authorization", format!("Bearer {token}")),
        ("content-type", "application/json".to_string()),
    ];
    if method == Method::GET {
        headers.pop();
    }
    let body = match body {
        Some(value) => axum::body::Body::from(value.to_string()),
        None => axum::body::Body::empty(),
    };
    call(app, method, &format!("/api/v1{path}"), headers, body).await
}

fn basic_auth(client_id: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{client_id}:{secret}")))
}

fn pkce_pair() -> (String, String) {
    let verifier = URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes().repeat(2));
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

fn authorize_uri(
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    state: &str,
    nonce: &str,
    challenge: &str,
) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", scope)
        .append_pair("state", state)
        .append_pair("nonce", nonce)
        .append_pair("code_challenge", challenge)
        .append_pair("code_challenge_method", "S256")
        .finish();
    format!("/oauth2/authorize?{query}")
}

fn form_body(pairs: &[(&str, &str)]) -> axum::body::Body {
    let encoded = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    axum::body::Body::from(encoded)
}

async fn site_secret(db: &DatabaseConnection, site_id: Uuid) -> String {
    let row = instance_setting::Entity::find_by_id("unified_auth")
        .one(db)
        .await
        .unwrap()
        .expect("unified_auth settings row");
    let settings: Value = serde_json::from_str(&row.value).unwrap();
    let master = settings["client_secret"].as_str().unwrap();
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, master.as_bytes());
    URL_SAFE_NO_PAD.encode(ring::hmac::sign(&key, site_id.as_bytes()).as_ref())
}

async fn verify_id_token(
    portal: &Router,
    token: &str,
    audience: &str,
    issuer: &str,
) -> Value {
    let jwks_resp = call(
        portal,
        Method::GET,
        "/oauth2/jwks",
        vec![],
        axum::body::Body::empty(),
    )
    .await;
    assert_eq!(StatusCode::OK, jwks_resp.status);
    let jwks: JwkSet = serde_json::from_value(jwks_resp.json()).unwrap();
    let jwk = jwks.keys.first().expect("portal JWKS key");
    let key = DecodingKey::from_jwk(jwk).unwrap();
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_audience(&[audience]);
    validation.set_issuer(&[issuer]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    decode::<Value>(token, &key, &validation)
        .expect("portal ID token verifies")
        .claims
}

async fn exchange_code(
    portal: &Router,
    code: &str,
    redirect_uri: &str,
    verifier: &str,
    client_id: &str,
    client_secret: &str,
) -> TestResp {
    call(
        portal,
        Method::POST,
        "/oauth2/token",
        vec![
            ("authorization", basic_auth(client_id, client_secret)),
            (
                "content-type",
                "application/x-www-form-urlencoded".to_string(),
            ),
        ],
        form_body(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier),
        ]),
    )
    .await
}

async fn local_login(
    portal: &Router,
    origin: &str,
    email: &str,
    password: &str,
) -> (TestResp, String, String) {
    let login_page = call(
        portal,
        Method::GET,
        "/login",
        vec![],
        axum::body::Body::empty(),
    )
    .await;
    assert_eq!(StatusCode::OK, login_page.status);
    let csrf_cookie = login_page.cookie_pair("__Host-pingwaf_sso_csrf=");
    let re = regex::Regex::new(r#"name="csrf_token" value="([^"]+)""#).unwrap();
    let csrf = re
        .captures(&login_page.text())
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string())
        .expect("csrf token");
    let resp = call(
        portal,
        Method::POST,
        "/login",
        vec![
            ("origin", origin.to_string()),
            ("cookie", csrf_cookie.clone()),
            (
                "content-type",
                "application/x-www-form-urlencoded".to_string(),
            ),
        ],
        form_body(&[
            ("email", email),
            ("password", password),
            ("next", "/"),
            ("csrf_token", &csrf),
        ]),
    )
    .await;
    assert_eq!(
        StatusCode::SEE_OTHER,
        resp.status,
        "local login failed: {}",
        resp.text()
    );
    let session = resp.cookie_pair("__Host-pingwaf_sso_session=");
    (resp, session, csrf_cookie)
}

async fn authorize_session(
    portal: &Router,
    session_cookie: &str,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    state: &str,
    nonce: &str,
) -> (String, String) {
    let (verifier, challenge) = pkce_pair();
    let resp = call(
        portal,
        Method::GET,
        &authorize_uri(
            client_id,
            redirect_uri,
            scope,
            state,
            nonce,
            &challenge,
        ),
        vec![("cookie", session_cookie.to_string())],
        axum::body::Body::empty(),
    )
    .await;
    assert_eq!(
        StatusCode::SEE_OTHER,
        resp.status,
        "authorize failed: {}",
        resp.text()
    );
    let location = resp.header("location").unwrap();
    assert!(
        location.starts_with(&format!("{redirect_uri}?")),
        "unexpected authorize location {location}"
    );
    let url = Url::parse(&location).unwrap();
    let mut code = None;
    for (key, value) in url.query_pairs() {
        if key == "code" {
            code = Some(value.into_owned());
        } else if key == "state" {
            assert_eq!(state, value.as_ref(), "authorize did not echo state");
        }
    }
    (code.expect("authorization code"), verifier)
}

// ── Loopback external OIDC IdP stub ────────────────────────────────────────

#[derive(Clone, Debug)]
struct StubCode {
    client_id: String,
    redirect_uri: String,
    nonce: String,
    code_challenge: String,
}

#[derive(Clone)]
struct StubState {
    issuer: String,
    client_id: String,
    client_secret: String,
    codes: Arc<Mutex<HashMap<String, StubCode>>>,
}

#[derive(Debug, Deserialize)]
struct StubAuthQuery {
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    code_challenge: String,
    #[serde(default)]
    code_challenge_method: String,
    #[serde(default)]
    response_type: String,
}

async fn stub_discovery(AxumState(state): AxumState<StubState>) -> Json<Value> {
    Json(json!({
        "issuer": state.issuer,
        "authorization_endpoint": format!("{}/authorize", state.issuer),
        "token_endpoint": format!("{}/token", state.issuer),
        "jwks_uri": format!("{}/jwks", state.issuer),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "code_challenge_methods_supported": ["S256"]
    }))
}

async fn stub_jwks() -> Json<Value> {
    Json(serde_json::from_str(TEST_IDP_JWKS).unwrap())
}

async fn stub_authorize(
    AxumState(state): AxumState<StubState>,
    Query(query): Query<StubAuthQuery>,
) -> Response {
    if query.response_type != "code" || query.code_challenge_method != "S256" {
        return (StatusCode::BAD_REQUEST, "unsupported authorize request")
            .into_response();
    }
    let code = format!("stub-code-{}", Uuid::new_v4());
    state.codes.lock().unwrap().insert(
        code.clone(),
        StubCode {
            client_id: query.client_id,
            redirect_uri: query.redirect_uri.clone(),
            nonce: query.nonce,
            code_challenge: query.code_challenge,
        },
    );
    let mut url = Url::parse(&query.redirect_uri).unwrap();
    url.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &query.state);
    Redirect::to(url.as_str()).into_response()
}

#[derive(Debug, Deserialize)]
struct StubTokenForm {
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    client_secret: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    code_verifier: String,
}

async fn stub_token(
    AxumState(state): AxumState<StubState>,
    headers: HeaderMap,
    Form(form): Form<StubTokenForm>,
) -> Response {
    let mut client_id = form.client_id.clone();
    let mut client_secret = form.client_secret.clone();
    if let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Basic "))
    {
        let decoded = STANDARD.decode(raw.trim()).unwrap();
        let text = String::from_utf8(decoded).unwrap();
        if let Some((id, secret)) = text.split_once(':') {
            client_id = id.to_string();
            client_secret = secret.to_string();
        }
    }
    if client_id != state.client_id || client_secret != state.client_secret {
        return (StatusCode::UNAUTHORIZED, "invalid_client").into_response();
    }
    let code = form.code.clone();
    let stored = state.codes.lock().unwrap().remove(&code);
    let Some(stored) = stored else {
        return (StatusCode::BAD_REQUEST, "invalid_grant").into_response();
    };
    if stored.client_id != client_id || stored.redirect_uri != form.redirect_uri
    {
        return (StatusCode::BAD_REQUEST, "invalid_grant").into_response();
    }
    let verifier = form.code_verifier.clone();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    if challenge != stored.code_challenge {
        return (StatusCode::BAD_REQUEST, "invalid_grant").into_response();
    }
    let now = Utc::now().timestamp();
    let claims = json!({
        "iss": state.issuer,
        "sub": "external-alice",
        "aud": client_id,
        "iat": now,
        "exp": now + 300,
        "nonce": stored.nonce,
        "email": "alice@example.com",
        "email_verified": true,
        "name": "Alice External",
        "groups": ["team-a", "admins"]
    });
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test-key".into());
    let id_token = encode(
        &header,
        &claims,
        &EncodingKey::from_rsa_pem(TEST_IDP_KEY.as_bytes()).unwrap(),
    )
    .unwrap();
    Json(json!({
        "access_token": "stub-access-token",
        "token_type": "Bearer",
        "expires_in": 300,
        "id_token": id_token
    }))
    .into_response()
}

async fn spawn_stub() -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://127.0.0.1:{}", addr.port());
    let state = StubState {
        issuer: issuer.clone(),
        client_id: "ext-client".to_string(),
        client_secret: "ext-secret".to_string(),
        codes: Arc::new(Mutex::new(HashMap::new())),
    };
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(stub_discovery))
        .route("/authorize", get(stub_authorize))
        .route("/token", post(stub_token))
        .route("/jwks", get(stub_jwks))
        .with_state(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (issuer, handle)
}

#[derive(Clone, Debug)]
struct ExternalStart {
    authorize_url: String,
    state_cookie: String,
}

async fn external_start(portal: &Router) -> ExternalStart {
    let resp = call(
        portal,
        Method::GET,
        "/login/oidc/start?next=/",
        vec![],
        axum::body::Body::empty(),
    )
    .await;
    assert_eq!(
        StatusCode::SEE_OTHER,
        resp.status,
        "start failed: {}",
        resp.text()
    );
    let authorize_url = resp.header("location").expect("start location");
    let cookie = resp.cookie_pair("__Host-pingwaf_sso_oidc_state_");
    let cookie_header = resp
        .set_cookies()
        .into_iter()
        .find(|cookie| cookie.starts_with("__Host-pingwaf_sso_oidc_state_"))
        .unwrap();
    assert!(cookie_header.contains("Path=/;"));
    assert!(cookie_header.contains("; Secure"));
    ExternalStart {
        authorize_url,
        state_cookie: cookie,
    }
}

async fn stub_callback_url(
    http: &reqwest::Client,
    authorize_url: &str,
    nonce_override: Option<&str>,
) -> String {
    let mut url = Url::parse(authorize_url).unwrap();
    if let Some(nonce) = nonce_override {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        url.set_query(None);
        let mut query = url.query_pairs_mut();
        for (key, value) in pairs {
            if key == "nonce" {
                query.append_pair("nonce", nonce);
            } else {
                query.append_pair(&key, &value);
            }
        }
    }
    let resp = http.get(url.as_str()).send().await.unwrap();
    assert!(
        resp.status().is_redirection(),
        "stub authorize answered {}",
        resp.status()
    );
    resp.headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
}

async fn portal_callback(
    portal: &Router,
    callback_url: &str,
    state_cookie: &str,
) -> TestResp {
    let url = Url::parse(callback_url).unwrap();
    let uri = format!(
        "{}{}",
        url.path(),
        url.query()
            .map(|query| format!("?{query}"))
            .unwrap_or_default()
    );
    call(
        portal,
        Method::GET,
        &uri,
        vec![("cookie", state_cookie.to_string())],
        axum::body::Body::empty(),
    )
    .await
}

async fn external_login(
    http: &reqwest::Client,
    portal: &Router,
    nonce_override: Option<&str>,
) -> (TestResp, String, ExternalStart) {
    let start = external_start(portal).await;
    let callback =
        stub_callback_url(http, &start.authorize_url, nonce_override).await;
    let resp = portal_callback(portal, &callback, &start.state_cookie).await;
    let session = if resp.status == StatusCode::SEE_OTHER {
        resp.cookie_pair("__Host-pingwaf_sso_session=")
    } else {
        String::new()
    };
    (resp, session, start)
}

async fn portal_listening(addr: std::net::SocketAddr) -> bool {
    matches!(
        tokio::time::timeout(
            std::time::Duration::from_millis(500),
            tokio::net::TcpStream::connect(addr),
        )
        .await,
        Ok(Ok(_))
    )
}

async fn test_database() -> DatabaseConnection {
    let url = std::env::var("PINGWAF_TEST_DB_URL")
        .expect("set PINGWAF_TEST_DB_URL to a throwaway PostgreSQL database");
    let db = Database::connect(&url).await.expect("connect test DB");
    Migrator::up(&db, None).await.expect("run migrations");
    db
}

#[tokio::test]
#[ignore = "needs PINGWAF_TEST_DB_URL pointing at a throwaway PostgreSQL"]
async fn unified_auth_end_to_end_and_negative_security_cases() {
    let db = test_database().await;
    let tag = Uuid::new_v4().simple().to_string();
    let short = &tag[..8];
    let portal_origin = format!("https://sso-{short}.example.com");
    let app_origin = format!("https://app-{short}.example.com");
    let app_redirect = format!("{app_origin}/oauth2/callback");
    let app_domain = format!("app-{short}.example.com");

    let config = ServerConfig {
        serve_frontend: false,
        tls_enabled: false,
        jwt_secret: format!("unified-e2e-{tag}"),
        ..ServerConfig::default()
    };
    let admin_id = Uuid::new_v4();
    let admin_email = format!("admin-{short}@example.com");
    user::ActiveModel {
        id: Set(admin_id),
        email: Set(admin_email.clone()),
        password_hash: Set(hash_password(ADMIN_PASSWORD).unwrap()),
        auth_source: Set("local".to_string()),
        break_glass: Set(false),
        name: Set(Some("E2E Admin".to_string())),
        role: Set("admin".to_string()),
        disabled: Set(false),
        must_change_password: Set(false),
        token_version: Set(0),
        created_at: Set(Utc::now()),
        updated_at: Set(Utc::now()),
    }
    .insert(&db)
    .await
    .unwrap();
    let admin_token =
        create_token(admin_id, &admin_email, "admin", 0, &config.jwt_secret, 1)
            .unwrap();

    // Keep the portal runtime listener off the developer's 9081. Use a fixed
    // loopback port so this test can observe the listener start and stop.
    let portal_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let portal_addr = portal_probe.local_addr().unwrap();
    drop(portal_probe);
    std::env::set_var("PINGWAF_UNIFIED_AUTH_ADDR", portal_addr.to_string());
    let state = AppState::new(db.clone(), config, AgentRegistry::new());
    let api = build_router(state.clone());
    let portal = portal_router().with_state(state.clone());

    let (stub1, stub1_handle) = spawn_stub().await;
    let (stub2, stub2_handle) = spawn_stub().await;

    // Admin setup: site, visitor, external provider, site OIDC, unified auth.
    let site_resp = admin_call(
        &api,
        &admin_token,
        Method::POST,
        "/sites",
        Some(json!({
            "name": format!("Unified E2E {short}"),
            "domain": app_domain,
            "upstream_address": "127.0.0.1:18081",
            "forwarded_headers": "replace"
        })),
    )
    .await;
    assert_eq!(
        StatusCode::CREATED,
        site_resp.status,
        "create site: {}",
        site_resp.text()
    );
    let site_id: Uuid =
        serde_json::from_value(site_resp.json()["id"].clone()).unwrap();

    let visitor_resp = admin_call(
        &api,
        &admin_token,
        Method::POST,
        "/visitors",
        Some(json!({
            "email": format!("visitor-{short}@example.com"),
            "password": VISITOR_PASSWORD,
            "name": "E2E Visitor",
            "site_ids": [site_id]
        })),
    )
    .await;
    assert_eq!(
        StatusCode::OK,
        visitor_resp.status,
        "create visitor: {}",
        visitor_resp.text()
    );
    let visitor_id: Uuid =
        serde_json::from_value(visitor_resp.json()["id"].clone()).unwrap();

    let provider_resp = admin_call(
        &api,
        &admin_token,
        Method::POST,
        "/oidc/providers",
        Some(json!({
            "name": format!("E2E Stub {short}"),
            "issuer": stub1,
            "client_id": "ext-client",
            "client_secret": "ext-secret",
            "scopes": ["profile", "email", "groups"]
        })),
    )
    .await;
    assert_eq!(
        StatusCode::OK,
        provider_resp.status,
        "create provider: {}",
        provider_resp.text()
    );
    let provider_id: Uuid =
        serde_json::from_value(provider_resp.json()["id"].clone()).unwrap();

    let settings_resp = admin_call(
        &api,
        &admin_token,
        Method::PUT,
        "/unified-auth",
        Some(json!({
            "enabled": true,
            "domain": portal_origin,
            "auth_mode": "local"
        })),
    )
    .await;
    assert_eq!(
        StatusCode::OK,
        settings_resp.status,
        "enable unified auth: {}",
        settings_resp.text()
    );
    let settings = settings_resp.json();
    let builtin_provider_id = settings["builtin_provider_id"].clone();

    let site_oidc_resp = admin_call(
        &api,
        &admin_token,
        Method::PUT,
        &format!("/sites/{site_id}/oidc"),
        Some(json!({
            "enabled": true,
            "provider_id": builtin_provider_id,
            "cookie_secret": COOKIE_SECRET,
            "redirect_path": "/oauth2/callback",
            "redirect_url": app_redirect,
            "cookie_name": "pingap_oidc_e2e",
            "session_ttl_seconds": 3600,
            "claims_to_headers": [
                {"claim": "email", "header": "X-User-Email"},
                {"claim": "groups", "header": "X-User-Groups"}
            ],
            "auth_mode": "oidc",
            "access_mode": "allow_all",
            "access_rules": [],
            "path": "",
            "match_type": "prefix"
        })),
    )
    .await;
    assert_eq!(
        StatusCode::OK,
        site_oidc_resp.status,
        "configure site oidc: {}",
        site_oidc_resp.text()
    );

    let site_client = format!("site-{site_id}");
    let client_secret = site_secret(&db, site_id).await;
    let visitor_email = format!("visitor-{short}@example.com");

    // ── Local password login + full login → authorize → code → token → verify
    let (_, local_session, csrf_cookie) =
        local_login(&portal, &portal_origin, &visitor_email, VISITOR_PASSWORD)
            .await;
    let home = call(
        &portal,
        Method::GET,
        "/",
        vec![("cookie", local_session.clone())],
        axum::body::Body::empty(),
    )
    .await;
    assert_eq!(StatusCode::OK, home.status);
    assert!(home.text().contains("Signed in"));

    let (code, verifier) = authorize_session(
        &portal,
        &local_session,
        &site_client,
        &app_redirect,
        "openid email profile",
        "state-local",
        "nonce-local",
    )
    .await;

    // Wrong PKCE must not consume the code; replay after success fails.
    let wrong = exchange_code(
        &portal,
        &code,
        &app_redirect,
        "wrong-verifier",
        &site_client,
        &client_secret,
    )
    .await;
    assert_eq!(StatusCode::BAD_REQUEST, wrong.status);
    let token_resp = exchange_code(
        &portal,
        &code,
        &app_redirect,
        &verifier,
        &site_client,
        &client_secret,
    )
    .await;
    assert_eq!(
        StatusCode::OK,
        token_resp.status,
        "token exchange: {}",
        token_resp.text()
    );
    let claims = verify_id_token(
        &portal,
        token_resp.json()["id_token"].as_str().unwrap(),
        &site_client,
        &portal_origin,
    )
    .await;
    assert_eq!(claims["sub"], json!(format!("local:{visitor_id}")));
    assert_eq!(
        claims["email"],
        json!(format!("visitor-{short}@example.com"))
    );
    assert_eq!(claims["nonce"], json!("nonce-local"));
    assert!(!claims.as_object().unwrap().contains_key("groups"));
    let replay = exchange_code(
        &portal,
        &code,
        &app_redirect,
        &verifier,
        &site_client,
        &client_secret,
    )
    .await;
    assert_eq!(StatusCode::BAD_REQUEST, replay.status);

    // Site OIDC disabled between authorize and token rejects the exchange,
    // and leaves the code usable once the site is re-enabled.
    let (code, verifier) = authorize_session(
        &portal,
        &local_session,
        &site_client,
        &app_redirect,
        "openid",
        "state-site-off",
        "nonce-site-off",
    )
    .await;
    let disabled = admin_call(
        &api,
        &admin_token,
        Method::PUT,
        &format!("/sites/{site_id}/oidc"),
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!(StatusCode::OK, disabled.status);
    let rejected = exchange_code(
        &portal,
        &code,
        &app_redirect,
        &verifier,
        &site_client,
        &client_secret,
    )
    .await;
    assert_eq!(StatusCode::BAD_REQUEST, rejected.status);
    let enabled = admin_call(
        &api,
        &admin_token,
        Method::PUT,
        &format!("/sites/{site_id}/oidc"),
        Some(json!({"enabled": true})),
    )
    .await;
    assert_eq!(StatusCode::OK, enabled.status);
    let reused = exchange_code(
        &portal,
        &code,
        &app_redirect,
        &verifier,
        &site_client,
        &client_secret,
    )
    .await;
    assert_eq!(
        StatusCode::OK,
        reused.status,
        "unconsumed code should work after re-enabling site: {}",
        reused.text()
    );

    // Expired authorization code is rejected.
    let (expired_code, expired_verifier) = authorize_session(
        &portal,
        &local_session,
        &site_client,
        &app_redirect,
        "openid",
        "state-expired-code",
        "nonce-expired-code",
    )
    .await;
    db.execute_unprepared(
        "UPDATE visitor_auth_states SET expires_at = now() - interval '1 minute' \
         WHERE kind = 'unified_auth_code'",
    )
    .await
    .unwrap();
    let expired = exchange_code(
        &portal,
        &expired_code,
        &app_redirect,
        &expired_verifier,
        &site_client,
        &client_secret,
    )
    .await;
    assert_eq!(StatusCode::BAD_REQUEST, expired.status);
    assert!(expired.text().contains("Expired"));

    // Logout clears the portal session.
    let home = call(
        &portal,
        Method::GET,
        "/",
        vec![("cookie", format!("{local_session}; {csrf_cookie}"))],
        axum::body::Body::empty(),
    )
    .await;
    let re = regex::Regex::new(r#"name="csrf_token" value="([^"]+)""#).unwrap();
    let logout_csrf = re
        .captures(&home.text())
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap();
    let logout = call(
        &portal,
        Method::POST,
        "/logout",
        vec![
            ("origin", portal_origin.clone()),
            ("cookie", format!("{local_session}; {csrf_cookie}")),
            (
                "content-type",
                "application/x-www-form-urlencoded".to_string(),
            ),
        ],
        form_body(&[("csrf_token", &logout_csrf)]),
    )
    .await;
    assert_eq!(StatusCode::SEE_OTHER, logout.status);
    let after_logout = call(
        &portal,
        Method::GET,
        "/",
        vec![("cookie", local_session.clone())],
        axum::body::Body::empty(),
    )
    .await;
    assert_eq!(StatusCode::SEE_OTHER, after_logout.status);
    assert_eq!(Some("/login".to_string()), after_logout.header("location"));

    // ── External OIDC flow: login, claims, state/nonce/PKCE negatives
    let settings_resp = admin_call(
        &api,
        &admin_token,
        Method::PUT,
        "/unified-auth",
        Some(json!({
            "enabled": true,
            "domain": portal_origin,
            "auth_mode": "both",
            "provider_id": provider_id
        })),
    )
    .await;
    assert_eq!(
        StatusCode::OK,
        settings_resp.status,
        "enable external oidc: {}",
        settings_resp.text()
    );
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let (ext_cb, ext_session, _) = external_login(&http, &portal, None).await;
    assert_eq!(
        StatusCode::SEE_OTHER,
        ext_cb.status,
        "external login failed: {}",
        ext_cb.text()
    );
    let ext_home = call(
        &portal,
        Method::GET,
        "/",
        vec![("cookie", ext_session.clone())],
        axum::body::Body::empty(),
    )
    .await;
    assert_eq!(StatusCode::OK, ext_home.status);
    assert!(ext_home.text().contains("Alice External"));

    let (ext_code, ext_verifier) = authorize_session(
        &portal,
        &ext_session,
        &site_client,
        &app_redirect,
        "openid email profile",
        "state-ext",
        "nonce-ext",
    )
    .await;
    let ext_token_resp = exchange_code(
        &portal,
        &ext_code,
        &app_redirect,
        &ext_verifier,
        &site_client,
        &client_secret,
    )
    .await;
    assert_eq!(
        StatusCode::OK,
        ext_token_resp.status,
        "external token exchange: {}",
        ext_token_resp.text()
    );
    let ext_claims = verify_id_token(
        &portal,
        ext_token_resp.json()["id_token"].as_str().unwrap(),
        &site_client,
        &portal_origin,
    )
    .await;
    let issuer_key = |issuer: &str| {
        URL_SAFE_NO_PAD.encode(issuer.trim_end_matches('/').as_bytes())
    };
    let stub1_sub =
        format!("oidc:{provider_id}:{}:external-alice", issuer_key(&stub1));
    assert_eq!(ext_claims["sub"], json!(stub1_sub));
    assert_eq!(ext_claims["email"], json!("alice@example.com"));
    assert_eq!(ext_claims["groups"], json!(["team-a", "admins"]));

    // Tampered / missing state cookie are rejected; valid state is consumed
    // once and the callback clears its state cookie on failure and replay.
    let start = external_start(&portal).await;
    let callback = stub_callback_url(&http, &start.authorize_url, None).await;
    let (cookie_name, _) = start.state_cookie.split_once('=').unwrap();
    let tampered = format!("{cookie_name}=tampered");
    let bad_cookie = portal_callback(&portal, &callback, &tampered).await;
    assert_eq!(StatusCode::BAD_REQUEST, bad_cookie.status);
    assert!(
        bad_cookie
            .set_cookies()
            .iter()
            .any(|cookie| cookie.contains("Max-Age=0")),
        "failed callback must clear the state cookie"
    );
    let missing = portal_callback(&portal, &callback, "").await;
    assert_eq!(StatusCode::BAD_REQUEST, missing.status);
    let ok = portal_callback(&portal, &callback, &start.state_cookie).await;
    assert_eq!(StatusCode::SEE_OTHER, ok.status);
    let replay = portal_callback(&portal, &callback, &start.state_cookie).await;
    assert_eq!(StatusCode::BAD_REQUEST, replay.status);

    // Nonce mismatch from the upstream IdP is rejected and clears the cookie.
    let (bad_nonce, _, _) =
        external_login(&http, &portal, Some("wrong-nonce")).await;
    assert_eq!(StatusCode::FORBIDDEN, bad_nonce.status);
    assert!(bad_nonce
        .set_cookies()
        .iter()
        .any(|cookie| cookie.contains("__Host-pingwaf_sso_oidc_state_")
            && cookie.contains("Max-Age=0")));

    // Expired external state is rejected.
    let start = external_start(&portal).await;
    let callback = stub_callback_url(&http, &start.authorize_url, None).await;
    db.execute_unprepared(
        "UPDATE visitor_auth_states SET expires_at = now() - interval '1 minute' \
         WHERE kind = 'unified_oidc_state'",
    )
    .await
    .unwrap();
    let expired_state =
        portal_callback(&portal, &callback, &start.state_cookie).await;
    assert_eq!(StatusCode::BAD_REQUEST, expired_state.status);
    assert!(expired_state.text().contains("Expired"));

    // Active external provider cannot be disabled/deleted through the API.
    let disable_active = admin_call(
        &api,
        &admin_token,
        Method::PUT,
        &format!("/oidc/providers/{provider_id}"),
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!(StatusCode::CONFLICT, disable_active.status);
    let delete_active = admin_call(
        &api,
        &admin_token,
        Method::DELETE,
        &format!("/oidc/providers/{provider_id}"),
        None,
    )
    .await;
    assert_eq!(StatusCode::CONFLICT, delete_active.status);

    // Disabling the provider in the database stops new logins and refuses an
    // existing OIDC session.
    db.execute_unprepared(&format!(
        "UPDATE oidc_providers SET enabled = false WHERE id = '{provider_id}'"
    ))
    .await
    .unwrap();
    let start_resp = call(
        &portal,
        Method::GET,
        "/login/oidc/start?next=/",
        vec![],
        axum::body::Body::empty(),
    )
    .await;
    assert_eq!(StatusCode::BAD_GATEWAY, start_resp.status);
    let disabled_authorize = call(
        &portal,
        Method::GET,
        &authorize_uri(
            &site_client,
            &app_redirect,
            "openid",
            "state-disabled",
            "nonce-disabled",
            &pkce_pair().1,
        ),
        vec![("cookie", ext_session.clone())],
        axum::body::Body::empty(),
    )
    .await;
    assert_eq!(StatusCode::UNAUTHORIZED, disabled_authorize.status);
    db.execute_unprepared(&format!(
        "UPDATE oidc_providers SET enabled = true WHERE id = '{provider_id}'"
    ))
    .await
    .unwrap();

    // Invalid issuer updates on a referenced provider are rejected.
    for bad in [
        "http://idp.example.com",
        "https://idp.example.com/tenant?realm=x",
        "https://idp.example.com/tenant#frag",
        "https://user:pass@idp.example.com",
    ] {
        let resp = admin_call(
            &api,
            &admin_token,
            Method::PUT,
            &format!("/oidc/providers/{provider_id}"),
            Some(json!({"issuer": bad})),
        )
        .await;
        assert_eq!(
            StatusCode::BAD_REQUEST,
            resp.status,
            "issuer {bad} should be rejected"
        );
    }

    // Changing the issuer revokes old sessions and changes the subject
    // namespace even when the new IdP reuses the same upstream subject.
    let reissue = admin_call(
        &api,
        &admin_token,
        Method::PUT,
        &format!("/oidc/providers/{provider_id}"),
        Some(json!({"issuer": stub2})),
    )
    .await;
    assert_eq!(
        StatusCode::OK,
        reissue.status,
        "change issuer: {}",
        reissue.text()
    );
    let old_session_authorize = call(
        &portal,
        Method::GET,
        &authorize_uri(
            &site_client,
            &app_redirect,
            "openid",
            "state-old-session",
            "nonce-old-session",
            &pkce_pair().1,
        ),
        vec![("cookie", ext_session.clone())],
        axum::body::Body::empty(),
    )
    .await;
    assert_eq!(StatusCode::SEE_OTHER, old_session_authorize.status);
    assert!(old_session_authorize
        .header("location")
        .unwrap()
        .starts_with("/login?next="));

    let (stub2_cb, stub2_session, _) =
        external_login(&http, &portal, None).await;
    assert_eq!(
        StatusCode::SEE_OTHER,
        stub2_cb.status,
        "stub2 login failed: {}",
        stub2_cb.text()
    );
    let (stub2_code, stub2_verifier) = authorize_session(
        &portal,
        &stub2_session,
        &site_client,
        &app_redirect,
        "openid email",
        "state-ext2",
        "nonce-ext2",
    )
    .await;
    let stub2_token = exchange_code(
        &portal,
        &stub2_code,
        &app_redirect,
        &stub2_verifier,
        &site_client,
        &client_secret,
    )
    .await;
    assert_eq!(StatusCode::OK, stub2_token.status);
    let stub2_claims = verify_id_token(
        &portal,
        stub2_token.json()["id_token"].as_str().unwrap(),
        &site_client,
        &portal_origin,
    )
    .await;
    let stub2_sub =
        format!("oidc:{provider_id}:{}:external-alice", issuer_key(&stub2));
    assert_eq!(stub2_claims["sub"], json!(stub2_sub));
    assert_ne!(stub2_sub, stub1_sub);

    // Auth-mode changes revoke sessions and switching back does not revive
    // them. External session -> local mode.
    let to_local = admin_call(
        &api,
        &admin_token,
        Method::PUT,
        "/unified-auth",
        Some(json!({
            "enabled": true,
            "domain": portal_origin,
            "auth_mode": "local",
            "provider_id": provider_id
        })),
    )
    .await;
    assert_eq!(StatusCode::OK, to_local.status);
    let stale_ext = call(
        &portal,
        Method::GET,
        "/",
        vec![("cookie", stub2_session.clone())],
        axum::body::Body::empty(),
    )
    .await;
    assert_eq!(StatusCode::SEE_OTHER, stale_ext.status);
    assert_eq!(Some("/login".to_string()), stale_ext.header("location"));
    let back_both = admin_call(
        &api,
        &admin_token,
        Method::PUT,
        "/unified-auth",
        Some(json!({
            "enabled": true,
            "domain": portal_origin,
            "auth_mode": "both",
            "provider_id": provider_id
        })),
    )
    .await;
    assert_eq!(StatusCode::OK, back_both.status);
    let still_stale = call(
        &portal,
        Method::GET,
        "/",
        vec![("cookie", stub2_session.clone())],
        axum::body::Body::empty(),
    )
    .await;
    assert_eq!(StatusCode::SEE_OTHER, still_stale.status);

    // Local session -> oidc mode revokes it too.
    let (_, local_session, _) =
        local_login(&portal, &portal_origin, &visitor_email, VISITOR_PASSWORD)
            .await;
    let to_oidc = admin_call(
        &api,
        &admin_token,
        Method::PUT,
        "/unified-auth",
        Some(json!({
            "enabled": true,
            "domain": portal_origin,
            "auth_mode": "oidc",
            "provider_id": provider_id
        })),
    )
    .await;
    assert_eq!(StatusCode::OK, to_oidc.status);
    let stale_local = call(
        &portal,
        Method::GET,
        "/",
        vec![("cookie", local_session.clone())],
        axum::body::Body::empty(),
    )
    .await;
    assert_eq!(StatusCode::SEE_OTHER, stale_local.status);
    let local_auth = call(
        &portal,
        Method::GET,
        &authorize_uri(
            &site_client,
            &app_redirect,
            "openid",
            "state-local-stale",
            "nonce-local-stale",
            &pkce_pair().1,
        ),
        vec![("cookie", local_session)],
        axum::body::Body::empty(),
    )
    .await;
    assert_eq!(StatusCode::SEE_OTHER, local_auth.status);
    assert!(local_auth
        .header("location")
        .unwrap()
        .starts_with("/login?next="));

    // Configuration restore reconciles the portal listener with the restored
    // unified_auth row: disabled stops it, enabled starts it again.
    assert!(
        portal_listening(portal_addr).await,
        "portal listener should be running before restore"
    );
    let live_row: instance_setting::Model =
        instance_setting::Entity::find_by_id("unified_auth")
            .one(&db)
            .await
            .unwrap()
            .expect("unified_auth settings row");
    let live_settings: Value = serde_json::from_str(&live_row.value).unwrap();
    let mut disabled_settings = live_settings.clone();
    disabled_settings["enabled"] = json!(false);
    let mut active: instance_setting::ActiveModel = live_row.clone().into();
    active.value = Set(disabled_settings.to_string());
    active.updated_at = Set(Utc::now());
    active.update(&db).await.unwrap();
    let off_version = config_history::record_version(
        &db,
        VersionScope::Deployment,
        "test-reconcile-off",
        Some("test"),
        "reconcile-off",
    )
    .await
    .unwrap()
    .expect("disabled deployment version");
    let mut active: instance_setting::ActiveModel = live_row.into();
    active.value = Set(live_settings.to_string());
    active.updated_at = Set(Utc::now());
    active.update(&db).await.unwrap();
    let on_version = config_history::record_version(
        &db,
        VersionScope::Deployment,
        "test-reconcile-on",
        Some("test"),
        "reconcile-on",
    )
    .await
    .unwrap()
    .expect("enabled deployment version");

    let off_rollback = admin_call(
        &api,
        &admin_token,
        Method::POST,
        &format!("/config-versions/{off_version}/rollback"),
        None,
    )
    .await;
    assert_eq!(
        StatusCode::OK,
        off_rollback.status,
        "rollback disabled settings: {}",
        off_rollback.text()
    );
    assert_eq!(
        json!([]),
        off_rollback.json()["warnings"],
        "unexpected rollback warnings"
    );
    assert!(
        !portal_listening(portal_addr).await,
        "disabled restored settings should stop the portal listener"
    );

    let on_rollback = admin_call(
        &api,
        &admin_token,
        Method::POST,
        &format!("/config-versions/{on_version}/rollback"),
        None,
    )
    .await;
    assert_eq!(
        StatusCode::OK,
        on_rollback.status,
        "rollback enabled settings: {}",
        on_rollback.text()
    );
    assert!(
        portal_listening(portal_addr).await,
        "enabled restored settings should start the portal listener"
    );

    stub1_handle.abort();
    stub2_handle.abort();
    state.unified_auth.stop().await;
}
