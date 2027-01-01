//! End-to-end OIDC login through the unified authentication platform facade,
//! backed by a real PostgreSQL database and a loopback stub upstream IdP.
//!
//! Run with:
//! ```text
//! PINGWAF_TEST_DATABASE_URL=postgres://... \
//!   cargo test -p pingwaf-server --test auth_center_oidc_e2e -- --ignored --nocapture
//! ```

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Form, State as AxumState};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::Utc;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{
    decode, decode_header, encode, Algorithm, DecodingKey, EncodingKey, Header,
    Validation,
};
use pingwaf_server::api::auth_center_oauth::oauth_router;
use pingwaf_server::api::build_router;
use pingwaf_server::api::state::AppState;
use pingwaf_server::auth::create_token;
use pingwaf_server::auth_center::runtime;
use pingwaf_server::auth_center::settings::{ensure_material, MaterialInput};
use pingwaf_server::config::ServerConfig;
use pingwaf_server::grpc::AgentRegistry;
use pingwaf_server::migration::Migrator;
use pingwaf_server::models::{
    auth_binding_secret, auth_center_code, auth_center_flow,
    auth_center_setting, auth_provider, auth_provider_binding, site, site_oidc,
    site_ssl, user,
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, Database,
    DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter, Set,
    TransactionTrait,
};
use sea_orm_migration::MigratorTrait;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use uuid::Uuid;

const TEST_IDP_KEY: &str = include_str!("fixtures/oidc_test_key.txt");
const TEST_IDP_JWKS: &str = include_str!("fixtures/oidc_test_jwks.json");

#[derive(Clone)]
struct StubState {
    issuer: String,
    nonce_by_code: Arc<Mutex<HashMap<String, String>>>,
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
    }))
}

async fn stub_jwks() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/json")], TEST_IDP_JWKS)
}

async fn stub_token(
    AxumState(state): AxumState<StubState>,
    Form(form): Form<HashMap<String, String>>,
) -> impl IntoResponse {
    let code = form.get("code").cloned().unwrap_or_default();
    let nonce = state
        .nonce_by_code
        .lock()
        .unwrap()
        .remove(&code)
        .unwrap_or_else(|| "missing-nonce".to_string());
    let header = Header::new(Algorithm::RS256);
    let mut header = header;
    header.kid = Some("test-key".to_string());
    let claims = json!({
        "iss": state.issuer,
        "sub": "alice",
        "aud": "upstream-client",
        "iat": Utc::now().timestamp(),
        "exp": (Utc::now() + chrono::Duration::minutes(5)).timestamp(),
        "nonce": nonce,
        "email": "alice@example.com",
        "email_verified": true,
        "name": "Alice Example",
        "groups": ["admins"],
        "secret": "not-for-downstream",
    });
    let key = EncodingKey::from_rsa_pem(TEST_IDP_KEY.as_bytes()).unwrap();
    let id_token = encode(&header, &claims, &key).unwrap();
    Json(json!({
        "access_token": "upstream-access",
        "token_type": "Bearer",
        "id_token": id_token,
    }))
}

async fn spawn_stub() -> (String, Arc<Mutex<HashMap<String, String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let nonce_by_code = Arc::new(Mutex::new(HashMap::new()));
    let state = StubState {
        issuer: issuer.clone(),
        nonce_by_code: nonce_by_code.clone(),
    };
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(stub_discovery))
        .route("/token", post(stub_token))
        .route("/jwks", get(stub_jwks))
        .with_state(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (issuer, nonce_by_code)
}

async fn test_database() -> DatabaseConnection {
    let url = std::env::var("PINGWAF_TEST_DATABASE_URL").expect(
        "set PINGWAF_TEST_DATABASE_URL to a throwaway PostgreSQL database",
    );
    let db = Database::connect(&url).await.expect("connect test DB");
    Migrator::up(&db, None).await.expect("run migrations");
    db
}

async fn request(
    app: &Router,
    method: Method,
    uri: &str,
    headers: Vec<(&str, String)>,
    body: Option<String>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let request = match body {
        Some(body) => builder
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(axum::body::Body::from(body))
            .unwrap(),
        None => builder.body(axum::body::Body::empty()).unwrap(),
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, headers, bytes.to_vec())
}

async fn management_request(
    app: &Router,
    token: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let builder = Request::builder()
        .method(method)
        .uri(format!("/api/v1{path}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    let request = match body {
        Some(body) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap(),
        None => builder.body(axum::body::Body::empty()).unwrap(),
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, headers, bytes.to_vec())
}

async fn anonymous_management_request(
    app: &Router,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let builder = Request::builder()
        .method(method)
        .uri(format!("/api/v1{path}"));
    let request = match body {
        Some(body) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap(),
        None => builder.body(axum::body::Body::empty()).unwrap(),
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, headers, bytes.to_vec())
}

async fn concurrent_management_update(
    db: &DatabaseConnection,
    app: &Router,
    token: &str,
    lock_sql: &str,
    method: Method,
    path: &str,
    body: Value,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let tx = db.begin().await.unwrap();
    tx.execute_unprepared(lock_sql).await.unwrap();
    let app = app.clone();
    let token = token.to_string();
    let path = path.to_string();
    let mut handle = tokio::spawn(async move {
        management_request(&app, &token, method, &path, Some(body)).await
    });
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(200),
            &mut handle
        )
        .await
        .is_err(),
        "management update must wait for the locked row"
    );
    tx.commit().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap()
}

fn parse_cookie_header(headers: &HeaderMap) -> String {
    let raw = headers
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .expect("state cookie");
    raw.split(';').next().unwrap().to_string()
}

fn pkce_pair() -> (String, String) {
    let verifier = runtime::random_token(32).unwrap();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

#[tokio::test]
#[ignore = "needs PINGWAF_TEST_DATABASE_URL pointing at a throwaway PostgreSQL"]
async fn oidc_facade_login_round_trip_and_negative_cases() {
    let db = test_database().await;
    let tag = Uuid::new_v4().simple().to_string();
    let (stub_issuer, nonce_by_code) = spawn_stub().await;

    let material = ensure_material(MaterialInput::default()).unwrap();
    let now = Utc::now();
    let existing = auth_center_setting::Entity::find_by_id(1)
        .one(&db)
        .await
        .unwrap();
    let mut active: auth_center_setting::ActiveModel =
        existing.expect("migration seeds settings").into();
    active.enabled = Set(true);
    active.public_url = Set("https://auth.example.com".to_string());
    active.master_secret = Set(material.master_secret.clone());
    active.private_key_der_b64 = Set(material.private_key_der_b64);
    active.jwk_x = Set(material.jwk_x);
    active.jwk_y = Set(material.jwk_y);
    active.kid = Set(material.kid);
    active.updated_at = Set(now);
    active.update(&db).await.unwrap();

    let provider = auth_provider::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set(format!("stub-{tag}")),
        kind: Set("oidc".to_string()),
        enabled: Set(true),
        config: Set(json!({
            "issuer": stub_issuer,
            "allow_private_network": true,
            "allow_insecure_http": true,
        })),
        config_version: Set(1),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();

    let binding_id = Uuid::new_v4();
    let binding = auth_provider_binding::ActiveModel {
        id: Set(binding_id),
        provider_id: Set(provider.id),
        consumer_kind: Set("console".to_string()),
        consumer_id: Set(None),
        enabled: Set(true),
        config: Set(json!({
            "client_id": "upstream-client",
            "scopes": ["openid", "email", "profile"],
            "extra_claims": ["groups"],
        })),
        config_version: Set(1),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();
    auth_binding_secret::ActiveModel {
        binding_id: Set(binding.id),
        field: Set("client_secret".to_string()),
        value: Set("upstream-secret".to_string()),
    }
    .insert(&db)
    .await
    .unwrap();

    let config = ServerConfig {
        serve_frontend: false,
        tls_enabled: false,
        public_url: Some("https://console.test".to_string()),
        jwt_secret: format!("auth-center-e2e-{tag}"),
        ..ServerConfig::default()
    };
    let state = AppState::new(db.clone(), config, AgentRegistry::new());
    let app = oauth_router().with_state(state.clone());

    let client_id = runtime::client_id_for_binding("console", binding.id);
    let client_secret =
        runtime::client_secret_for_binding(&material.master_secret, binding.id);
    let redirect_uri = format!(
        "https://console.test/api/v1/auth/oidc/{}/callback",
        binding.id
    );
    let issuer = "https://auth.example.com/auth-center";

    // Discovery + JWKS advertise the center issuer and endpoints.
    let (status, _, body) = request(
        &app,
        Method::GET,
        "/auth-center/.well-known/openid-configuration",
        vec![],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let discovery: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(discovery["issuer"], issuer);
    assert_eq!(
        discovery["authorization_endpoint"],
        format!("{issuer}/oauth2/authorize")
    );
    assert_eq!(
        discovery["token_endpoint"],
        format!("{issuer}/oauth2/token")
    );

    let (status, _, body) =
        request(&app, Method::GET, "/auth-center/oauth2/jwks", vec![], None)
            .await;
    assert_eq!(status, StatusCode::OK);
    let jwks: JwkSet = serde_json::from_slice(&body).unwrap();
    assert_eq!(jwks.keys.len(), 1);

    // Wrong redirect_uri is rejected before creating a flow.
    let (verifier, challenge) = pkce_pair();
    let encoded_redirect = urlencoding::encode(&redirect_uri);
    let (status, _, _) = request(
        &app,
        Method::GET,
        &format!(
            "/auth-center/oauth2/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fevil.example.com%2Fcb&scope=openid%20email%20profile&state=s1&nonce=n1&code_challenge={challenge}&code_challenge_method=S256"
        ),
        vec![],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    for spoofed_redirect in [
        format!(
            "https://@console.test/api/v1/auth/oidc/{}/callback",
            binding.id
        ),
        format!(
            "https://user:pass@console.test/api/v1/auth/oidc/{}/callback",
            binding.id
        ),
        format!(
            "https://console.test/api/v1/auth/oidc/{}/callback\n",
            binding.id
        ),
    ] {
        let encoded_spoofed = urlencoding::encode(&spoofed_redirect);
        let (status, _, _) = request(
            &app,
            Method::GET,
            &format!(
                "/auth-center/oauth2/authorize?response_type=code&client_id={client_id}&redirect_uri={encoded_spoofed}&scope=openid%20email%20profile&state=s1&nonce=n1&code_challenge={challenge}&code_challenge_method=S256"
            ),
            vec![],
            None,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "spoofed redirect_uri must be rejected: {spoofed_redirect}"
        );
    }

    // Authorize redirects to the upstream stub with its own state/nonce.
    let (status, headers, body) = request(
        &app,
        Method::GET,
        &format!(
            "/auth-center/oauth2/authorize?response_type=code&client_id={client_id}&redirect_uri={encoded_redirect}&scope=openid%20email%20profile&state=downstream-state&nonce=downstream-nonce&code_challenge={challenge}&code_challenge_method=S256"
        ),
        vec![],
        None,
    )
    .await;
    assert!(
        status.is_redirection(),
        "expected redirect, got {status}: {}",
        String::from_utf8_lossy(&body)
    );
    let location = headers
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("redirect location");
    let upstream = url::Url::parse(location).unwrap();
    let pairs: HashMap<String, String> =
        upstream.query_pairs().into_owned().collect();
    assert_eq!(
        pairs.get("client_id").map(String::as_str),
        Some("upstream-client")
    );
    assert_eq!(
        pairs.get("redirect_uri").map(String::as_str),
        Some("https://auth.example.com/auth-center/oauth2/callback")
    );
    let upstream_state = pairs.get("state").cloned().unwrap();
    let upstream_nonce = pairs.get("nonce").cloned().unwrap();
    assert_ne!(upstream_state, "downstream-state");
    assert_ne!(upstream_nonce, "downstream-nonce");
    assert_eq!(
        pairs.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    let cookie = parse_cookie_header(&headers);

    // Missing/duplicate state cookies are refused without consuming the flow.
    let callback_uri = format!(
        "/auth-center/oauth2/callback?code=upstream-code&state={upstream_state}"
    );
    let (status, _, _) =
        request(&app, Method::GET, &callback_uri, vec![], None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = request(
        &app,
        Method::GET,
        &callback_uri,
        vec![(
            "cookie",
            format!("{cookie}; {}", cookie.replacen('=', "=dup", 1)),
        )],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Upstream token exchange returns an ID token bound to the upstream nonce.
    nonce_by_code
        .lock()
        .unwrap()
        .insert("upstream-code".to_string(), upstream_nonce);
    let (status, headers, body) = request(
        &app,
        Method::GET,
        &callback_uri,
        vec![("cookie", cookie)],
        None,
    )
    .await;
    assert!(
        status.is_redirection(),
        "callback failed: {status} {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        headers.get("pragma").and_then(|value| value.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        headers
            .get("referrer-policy")
            .and_then(|value| value.to_str().ok()),
        Some("no-referrer")
    );
    let down = url::Url::parse(
        headers
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        format!("{}://{}", down.scheme(), down.authority()),
        "https://console.test"
    );
    assert_eq!(
        down.path(),
        format!("/api/v1/auth/oidc/{}/callback", binding.id)
    );
    let down_pairs: HashMap<String, String> =
        down.query_pairs().into_owned().collect();
    assert_eq!(
        down_pairs.get("state").map(String::as_str),
        Some("downstream-state")
    );
    let center_code = down_pairs.get("code").cloned().unwrap();

    // Code row is reusable only with correct client + PKCE; wrong credentials
    // do not consume it, a successful exchange consumes it exactly once.
    let basic = STANDARD.encode(format!("{client_id}:wrong-secret"));
    let token_body = format!(
        "grant_type=authorization_code&code={center_code}&redirect_uri={encoded_redirect}&code_verifier={verifier}"
    );
    let (status, _, _) = request(
        &app,
        Method::POST,
        "/auth-center/oauth2/token",
        vec![("authorization", format!("Basic {basic}"))],
        Some(token_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, _) = request(
        &app,
        Method::POST,
        "/auth-center/oauth2/token",
        vec![(
            "authorization",
            format!(
                "Basic {}",
                STANDARD.encode(format!("{client_id}:{client_secret}"))
            ),
        )],
        Some(format!(
            "grant_type=authorization_code&code={center_code}&redirect_uri={encoded_redirect}&code_verifier=wrong"
        )),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, headers, body) = request(
        &app,
        Method::POST,
        "/auth-center/oauth2/token",
        vec![(
            "authorization",
            format!(
                "Basic {}",
                STANDARD.encode(format!("{client_id}:{client_secret}"))
            ),
        )],
        Some(token_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let token_json: Value = serde_json::from_slice(&body).unwrap();
    let id_token = token_json["id_token"].as_str().unwrap();

    let header = decode_header(id_token).unwrap();
    assert_eq!(header.alg, Algorithm::ES256);
    let key = jwks
        .keys
        .first()
        .and_then(|jwk| DecodingKey::from_jwk(jwk).ok())
        .expect("center signing key");
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[client_id.as_str()]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    let decoded = decode::<Value>(id_token, &key, &validation).unwrap();
    let claims = decoded.claims;
    assert_eq!(claims["iss"], issuer);
    assert_eq!(claims["aud"], client_id);
    assert_eq!(claims["nonce"], "downstream-nonce");
    assert_eq!(claims["email"], "alice@example.com");
    assert_eq!(claims["name"], "Alice Example");
    assert_eq!(claims["groups"], json!(["admins"]));
    assert!(claims.get("secret").is_none());
    let sub = claims["sub"].as_str().unwrap();
    assert!(sub.starts_with(&format!("oidc:{}:", provider.id)));
    assert!(sub.ends_with(":alice"));

    // Replay of the consumed center code is refused.
    let (status, _, body) = request(
        &app,
        Method::POST,
        "/auth-center/oauth2/token",
        vec![(
            "authorization",
            format!(
                "Basic {}",
                STANDARD.encode(format!("{client_id}:{client_secret}"))
            ),
        )],
        Some(token_body),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(error["error"], "invalid_grant");

    // A flow started before a provider config change must not issue a code,
    // and a code issued under an older provider version must not be redeemed.
    let (_, stale_challenge) = pkce_pair();
    let (status, headers, _) = request(
        &app,
        Method::GET,
        &format!(
            "/auth-center/oauth2/authorize?response_type=code&client_id={client_id}&redirect_uri={encoded_redirect}&scope=openid%20email%20profile&state=stale-state&nonce=stale-nonce&code_challenge={stale_challenge}&code_challenge_method=S256"
        ),
        vec![],
        None,
    )
    .await;
    assert!(status.is_redirection());
    let stale_cookie = parse_cookie_header(&headers);
    let stale_upstream = url::Url::parse(
        headers
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap(),
    )
    .unwrap();
    let stale_pairs: HashMap<String, String> =
        stale_upstream.query_pairs().into_owned().collect();
    let stale_upstream_state = stale_pairs.get("state").cloned().unwrap();
    db.execute_unprepared(&format!(
        "UPDATE auth_providers SET config_version = config_version + 1 WHERE id = '{}'",
        provider.id
    ))
    .await
    .unwrap();
    let (status, _, body) = request(
        &app,
        Method::GET,
        &format!(
            "/auth-center/oauth2/callback?code=upstream-stale&state={stale_upstream_state}"
        ),
        vec![("cookie", stale_cookie)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&body).contains("no longer valid"));

    let (token_verifier, token_challenge) = pkce_pair();
    let (status, headers, _) = request(
        &app,
        Method::GET,
        &format!(
            "/auth-center/oauth2/authorize?response_type=code&client_id={client_id}&redirect_uri={encoded_redirect}&scope=openid%20email%20profile&state=stale-token-state&nonce=stale-token-nonce&code_challenge={token_challenge}&code_challenge_method=S256"
        ),
        vec![],
        None,
    )
    .await;
    assert!(status.is_redirection());
    let token_cookie = parse_cookie_header(&headers);
    let token_upstream = url::Url::parse(
        headers
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap(),
    )
    .unwrap();
    let token_pairs: HashMap<String, String> =
        token_upstream.query_pairs().into_owned().collect();
    let token_upstream_state = token_pairs.get("state").cloned().unwrap();
    let token_upstream_nonce = token_pairs.get("nonce").cloned().unwrap();
    nonce_by_code
        .lock()
        .unwrap()
        .insert("upstream-token-stale".to_string(), token_upstream_nonce);
    let (status, headers, body) = request(
        &app,
        Method::GET,
        &format!(
            "/auth-center/oauth2/callback?code=upstream-token-stale&state={token_upstream_state}"
        ),
        vec![("cookie", token_cookie.clone())],
        None,
    )
    .await;
    assert!(
        status.is_redirection(),
        "expected redirect: {status} {}",
        String::from_utf8_lossy(&body)
    );
    let token_down = url::Url::parse(
        headers
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap(),
    )
    .unwrap();
    let token_down_pairs: HashMap<String, String> =
        token_down.query_pairs().into_owned().collect();
    let stale_token_code = token_down_pairs.get("code").cloned().unwrap();
    // Replaying the callback after the flow was consumed must fail.
    let (status, _, _) = request(
        &app,
        Method::GET,
        &format!(
            "/auth-center/oauth2/callback?code=upstream-token-stale&state={token_upstream_state}"
        ),
        vec![("cookie", token_cookie)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    db.execute_unprepared(&format!(
        "UPDATE auth_providers SET config_version = config_version + 1 WHERE id = '{}'",
        provider.id
    ))
    .await
    .unwrap();
    let stale_token_body = format!(
        "grant_type=authorization_code&code={stale_token_code}&redirect_uri={encoded_redirect}&code_verifier={token_verifier}"
    );
    let (status, _, body) = request(
        &app,
        Method::POST,
        "/auth-center/oauth2/token",
        vec![(
            "authorization",
            format!(
                "Basic {}",
                STANDARD.encode(format!("{client_id}:{client_secret}"))
            ),
        )],
        Some(stale_token_body),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(error["error"], "invalid_grant");

    // Site bindings must validate redirect_uri against the site's own domains
    // instead of deriving the expected authority from the request.
    let site_user = user::ActiveModel {
        id: Set(Uuid::new_v4()),
        email: Set(format!("auth-center-site-{tag}@example.com")),
        password_hash: Set("not-a-real-hash".to_string()),
        auth_source: Set("local".to_string()),
        break_glass: Set(false),
        name: Set(None),
        role: Set("user".to_string()),
        disabled: Set(false),
        must_change_password: Set(false),
        token_version: Set(0),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();
    let site_row = site::ActiveModel {
        id: Set(Uuid::new_v4()),
        user_id: Set(site_user.id),
        name: Set("Auth center redirect test".to_string()),
        domain: Set("app.example.com".to_string()),
        alternate_domains: Set(vec!["alt.example.com".to_string()]),
        target_tags: Set(Vec::new()),
        status: Set("active".to_string()),
        plan: Set("free".to_string()),
        cache_quota_mb: Set(1024),
        cache_max_file_size_mb: Set(None),
        cache_type_limits_mb: Set(None),
        cache_type_policy: Set(None),
        image_optimization: Set(None),
        response_compression_enabled: Set(false),
        trust_proxy_headers: Set(false),
        trusted_header: Set("x-forwarded-for".to_string()),
        trust_last_hop: Set(true),
        failover_policy: Set("inherit".to_string()),
        trusted_proxy_ranges: Set(Vec::new()),
        forwarded_headers: Set("append".to_string()),
        trusted_proxy_group_ids: Set(Vec::new()),
        origin_verify_cert: Set(None),
        downstream_timeout_secs: Set(60),
        response_replace: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();
    site_oidc::ActiveModel {
        id: Set(Uuid::new_v4()),
        site_id: Set(site_row.id),
        enabled: Set(true),
        provider_id: Set(None),
        cookie_secret: Set("site-cookie-secret-for-test".to_string()),
        redirect_path: Set("/oauth2/callback".to_string()),
        logout_path: Set("/logout".to_string()),
        redirect_url: Set(String::new()),
        cookie_name: Set("pingwaf_oidc".to_string()),
        session_ttl_seconds: Set(3600),
        claims_to_headers: Set(json!([])),
        auth_mode: Set("all".to_string()),
        access_mode: Set("all".to_string()),
        access_rules: Set(json!([])),
        created_at: Set(now),
        updated_at: Set(now),
        path: Set(String::new()),
        match_type: Set("prefix".to_string()),
    }
    .insert(&db)
    .await
    .unwrap();
    site_ssl::ActiveModel {
        id: Set(Uuid::new_v4()),
        site_id: Set(site_row.id),
        cert_pem: Set(None),
        key_pem: Set(None),
        issuer: Set(None),
        domain: Set("app.example.com".to_string()),
        expires_at: Set(None),
        auto_renew: Set(false),
        acme_email: Set(None),
        acme_challenge_type: Set(Some("http-01".to_string())),
        acme_dns_provider: Set(None),
        acme_dns_config: Set(None),
        https_enabled: Set(true),
        min_tls_version: Set("1.2".to_string()),
        max_tls_version: Set(None),
        self_signed: Set(false),
        certificate_id: Set(None),
        mtls_enabled: Set(false),
        mtls_client_ca: Set(None),
        mtls_organization: Set(None),
        mtls_require_client_cert: Set(false),
        hsts_enabled: Set(false),
        hsts_max_age: Set(0),
        always_use_https: Set(false),
        http1_enabled: Set(true),
        http2_enabled: Set(true),
        pq_mode: Set("prefer".to_string()),
        last_tls_version: Set(None),
        last_kx_group: Set(None),
        last_pq: Set(None),
        last_posture_at: Set(None),
        last_tls_backend: Set(None),
        last_pq_available: Set(None),
        created_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();
    let site_binding = auth_provider_binding::ActiveModel {
        id: Set(Uuid::new_v4()),
        provider_id: Set(provider.id),
        consumer_kind: Set("site".to_string()),
        consumer_id: Set(Some(site_row.id)),
        enabled: Set(true),
        config: Set(json!({
            "client_id": "upstream-client",
            "scopes": ["openid", "email", "profile"],
            "extra_claims": ["groups"],
        })),
        config_version: Set(1),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();
    auth_binding_secret::ActiveModel {
        binding_id: Set(site_binding.id),
        field: Set("client_secret".to_string()),
        value: Set("upstream-secret".to_string()),
    }
    .insert(&db)
    .await
    .unwrap();
    let site_client_id =
        runtime::client_id_for_binding("site", site_binding.id);
    let site_challenge = pkce_pair().1;
    let site_authorize = |redirect_uri: &str| {
        let encoded = urlencoding::encode(redirect_uri);
        format!(
            "/auth-center/oauth2/authorize?response_type=code&client_id={site_client_id}&redirect_uri={encoded}&scope=openid%20email%20profile&state=site-state&nonce=site-nonce&code_challenge={site_challenge}&code_challenge_method=S256"
        )
    };
    let (status, _, body) = request(
        &app,
        Method::GET,
        &site_authorize("https://app.example.com/oauth2/callback"),
        vec![],
        None,
    )
    .await;
    assert!(
        status.is_redirection(),
        "valid site redirect_uri should be accepted: {status}: {}",
        String::from_utf8_lossy(&body)
    );
    let (status, _, _) = request(
        &app,
        Method::GET,
        &site_authorize("https://alt.example.com/oauth2/callback"),
        vec![],
        None,
    )
    .await;
    assert!(status.is_redirection());
    for rejected in [
        "https://attacker.example.com/oauth2/callback",
        "https://sub.app.example.com/oauth2/callback",
        "https://app.example.com:8443/oauth2/callback",
        "https://app.example.com/oauth2/other",
        "http://app.example.com/oauth2/callback",
    ] {
        let (status, _, _) =
            request(&app, Method::GET, &site_authorize(rejected), vec![], None)
                .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "site redirect_uri should be rejected: {rejected}"
        );
    }

    // Successful site callback revalidates the current consumer redirect
    // configuration inside the code-issuance transaction.
    let (status, headers, _) = request(
        &app,
        Method::GET,
        &site_authorize("https://app.example.com/oauth2/callback"),
        vec![],
        None,
    )
    .await;
    assert!(status.is_redirection());
    let site_cookie = parse_cookie_header(&headers);
    let site_upstream = url::Url::parse(
        headers
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap(),
    )
    .unwrap();
    let site_pairs: HashMap<String, String> =
        site_upstream.query_pairs().into_owned().collect();
    let site_upstream_state = site_pairs.get("state").cloned().unwrap();
    let site_upstream_nonce = site_pairs.get("nonce").cloned().unwrap();
    nonce_by_code
        .lock()
        .unwrap()
        .insert("upstream-site-success".to_string(), site_upstream_nonce);
    let (status, headers, body) = request(
        &app,
        Method::GET,
        &format!(
            "/auth-center/oauth2/callback?code=upstream-site-success&state={site_upstream_state}"
        ),
        vec![("cookie", site_cookie)],
        None,
    )
    .await;
    assert!(
        status.is_redirection(),
        "site callback failed: {status} {}",
        String::from_utf8_lossy(&body)
    );
    let site_down = url::Url::parse(
        headers
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(site_down.host_str(), Some("app.example.com"));
    assert_eq!(site_down.path(), "/oauth2/callback");
    assert!(site_down
        .query_pairs()
        .any(|(key, value)| key == "code" && !value.is_empty()));

    // B-08: two site bindings stay isolated: each client_id/secret and
    // redirect_uri configuration is scoped to its own site, a code issued for
    // one site cannot be exchanged by another site's client, and deleting one
    // site leaves the other site's binding untouched.
    let site2_row = site::ActiveModel {
        id: Set(Uuid::new_v4()),
        user_id: Set(site_user.id),
        name: Set("Auth center isolation site two".to_string()),
        domain: Set("other.example.com".to_string()),
        alternate_domains: Set(Vec::new()),
        target_tags: Set(Vec::new()),
        status: Set("active".to_string()),
        plan: Set("free".to_string()),
        cache_quota_mb: Set(1024),
        cache_max_file_size_mb: Set(None),
        cache_type_limits_mb: Set(None),
        cache_type_policy: Set(None),
        image_optimization: Set(None),
        response_compression_enabled: Set(false),
        trust_proxy_headers: Set(false),
        trusted_header: Set("x-forwarded-for".to_string()),
        trust_last_hop: Set(true),
        failover_policy: Set("inherit".to_string()),
        trusted_proxy_ranges: Set(Vec::new()),
        forwarded_headers: Set("append".to_string()),
        trusted_proxy_group_ids: Set(Vec::new()),
        origin_verify_cert: Set(None),
        downstream_timeout_secs: Set(60),
        response_replace: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();
    site_oidc::ActiveModel {
        id: Set(Uuid::new_v4()),
        site_id: Set(site2_row.id),
        enabled: Set(true),
        provider_id: Set(None),
        cookie_secret: Set("site-two-cookie-secret-for-test".to_string()),
        redirect_path: Set("/oauth2/callback".to_string()),
        logout_path: Set("/logout".to_string()),
        redirect_url: Set(String::new()),
        cookie_name: Set("pingwaf_oidc".to_string()),
        session_ttl_seconds: Set(3600),
        claims_to_headers: Set(json!([])),
        auth_mode: Set("all".to_string()),
        access_mode: Set("all".to_string()),
        access_rules: Set(json!([])),
        created_at: Set(now),
        updated_at: Set(now),
        path: Set(String::new()),
        match_type: Set("prefix".to_string()),
    }
    .insert(&db)
    .await
    .unwrap();
    site_ssl::ActiveModel {
        id: Set(Uuid::new_v4()),
        site_id: Set(site2_row.id),
        cert_pem: Set(None),
        key_pem: Set(None),
        issuer: Set(None),
        domain: Set("other.example.com".to_string()),
        expires_at: Set(None),
        auto_renew: Set(false),
        acme_email: Set(None),
        acme_challenge_type: Set(Some("http-01".to_string())),
        acme_dns_provider: Set(None),
        acme_dns_config: Set(None),
        https_enabled: Set(true),
        min_tls_version: Set("1.2".to_string()),
        max_tls_version: Set(None),
        self_signed: Set(false),
        certificate_id: Set(None),
        mtls_enabled: Set(false),
        mtls_client_ca: Set(None),
        mtls_organization: Set(None),
        mtls_require_client_cert: Set(false),
        hsts_enabled: Set(false),
        hsts_max_age: Set(0),
        always_use_https: Set(false),
        http1_enabled: Set(true),
        http2_enabled: Set(true),
        pq_mode: Set("prefer".to_string()),
        last_tls_version: Set(None),
        last_kx_group: Set(None),
        last_pq: Set(None),
        last_posture_at: Set(None),
        last_tls_backend: Set(None),
        last_pq_available: Set(None),
        created_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();
    let site_binding2 = auth_provider_binding::ActiveModel {
        id: Set(Uuid::new_v4()),
        provider_id: Set(provider.id),
        consumer_kind: Set("site".to_string()),
        consumer_id: Set(Some(site2_row.id)),
        enabled: Set(true),
        config: Set(json!({
            "client_id": "upstream-client",
            "scopes": ["openid", "email", "profile"],
            "extra_claims": ["groups"],
        })),
        config_version: Set(1),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();
    auth_binding_secret::ActiveModel {
        binding_id: Set(site_binding2.id),
        field: Set("client_secret".to_string()),
        value: Set("upstream-secret-2".to_string()),
    }
    .insert(&db)
    .await
    .unwrap();
    let site2_client_id =
        runtime::client_id_for_binding("site", site_binding2.id);
    assert_ne!(site_client_id, site2_client_id);
    let (site2_verifier, site2_challenge) = pkce_pair();
    let site2_authorize = |client_id: &str, redirect_uri: &str| {
        let encoded = urlencoding::encode(redirect_uri);
        format!(
            "/auth-center/oauth2/authorize?response_type=code&client_id={client_id}&redirect_uri={encoded}&scope=openid%20email%20profile&state=site2-state&nonce=site2-nonce&code_challenge={site2_challenge}&code_challenge_method=S256"
        )
    };
    let (status, _, _) = request(
        &app,
        Method::GET,
        &site2_authorize(
            &site2_client_id,
            "https://app.example.com/oauth2/callback",
        ),
        vec![],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = request(
        &app,
        Method::GET,
        &site2_authorize(
            &site_client_id,
            "https://other.example.com/oauth2/callback",
        ),
        vec![],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, headers, body) = request(
        &app,
        Method::GET,
        &site2_authorize(
            &site2_client_id,
            "https://other.example.com/oauth2/callback",
        ),
        vec![],
        None,
    )
    .await;
    assert!(
        status.is_redirection(),
        "valid second-site authorize failed: {status}: {}",
        String::from_utf8_lossy(&body)
    );
    let site2_cookie = parse_cookie_header(&headers);
    let site2_upstream = url::Url::parse(
        headers
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap(),
    )
    .unwrap();
    let site2_pairs: HashMap<String, String> =
        site2_upstream.query_pairs().into_owned().collect();
    assert_eq!(
        site2_pairs.get("client_id").map(String::as_str),
        Some("upstream-client")
    );
    let site2_upstream_state = site2_pairs.get("state").cloned().unwrap();
    let site2_upstream_nonce = site2_pairs.get("nonce").cloned().unwrap();
    nonce_by_code
        .lock()
        .unwrap()
        .insert("upstream-site2-success".to_string(), site2_upstream_nonce);
    let (status, headers, body) = request(
        &app,
        Method::GET,
        &format!(
            "/auth-center/oauth2/callback?code=upstream-site2-success&state={site2_upstream_state}"
        ),
        vec![("cookie", site2_cookie)],
        None,
    )
    .await;
    assert!(
        status.is_redirection(),
        "second-site callback failed: {status}: {}",
        String::from_utf8_lossy(&body)
    );
    let site2_down = url::Url::parse(
        headers
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(site2_down.host_str(), Some("other.example.com"));
    assert_eq!(site2_down.path(), "/oauth2/callback");
    let site2_code = site2_down
        .query_pairs()
        .find(|(key, _)| key == "code")
        .map(|(_, value)| value.to_string())
        .unwrap();
    let site2_client_secret = runtime::client_secret_for_binding(
        &material.master_secret,
        site_binding2.id,
    );
    let site_client_secret = runtime::client_secret_for_binding(
        &material.master_secret,
        site_binding.id,
    );
    let site2_encoded_redirect =
        urlencoding::encode("https://other.example.com/oauth2/callback");
    let site2_token_body = format!(
        "grant_type=authorization_code&code={site2_code}&redirect_uri={site2_encoded_redirect}&code_verifier={site2_verifier}"
    );
    let (status, _, _) = request(
        &app,
        Method::POST,
        "/auth-center/oauth2/token",
        vec![(
            "authorization",
            format!(
                "Basic {}",
                STANDARD
                    .encode(format!("{site_client_id}:{site_client_secret}"))
            ),
        )],
        Some(site2_token_body.clone()),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "another site's client must not redeem this site's code"
    );
    let (status, _, body) = request(
        &app,
        Method::POST,
        "/auth-center/oauth2/token",
        vec![(
            "authorization",
            format!(
                "Basic {}",
                STANDARD
                    .encode(format!("{site2_client_id}:{site2_client_secret}"))
            ),
        )],
        Some(site2_token_body),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "second-site token exchange failed: {}",
        String::from_utf8_lossy(&body)
    );
    let site2_token_json: Value = serde_json::from_slice(&body).unwrap();
    let site2_id_token = site2_token_json["id_token"].as_str().unwrap();
    let site2_key = jwks
        .keys
        .first()
        .and_then(|jwk| DecodingKey::from_jwk(jwk).ok())
        .expect("center signing key");
    let mut site2_validation = Validation::new(Algorithm::ES256);
    site2_validation.set_issuer(&[issuer]);
    site2_validation.set_audience(&[site2_client_id.as_str()]);
    site2_validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    let site2_claims =
        decode::<Value>(site2_id_token, &site2_key, &site2_validation)
            .unwrap()
            .claims;
    assert_eq!(site2_claims["iss"], issuer);
    assert_eq!(site2_claims["aud"], site2_client_id);
    assert_eq!(site2_claims["nonce"], "site2-nonce");
    let site2_sub = site2_claims["sub"].as_str().unwrap();
    assert!(site2_sub.starts_with(&format!("oidc:{}:", provider.id)));
    assert!(site2_sub.ends_with(":alice"));

    // Changing the consumer's callback configuration after authorize must
    // invalidate the in-flight flow before any authorization code is issued.
    let (status, headers, _) = request(
        &app,
        Method::GET,
        &site_authorize("https://app.example.com/oauth2/callback"),
        vec![],
        None,
    )
    .await;
    assert!(status.is_redirection());
    let changed_cookie = parse_cookie_header(&headers);
    let changed_upstream = url::Url::parse(
        headers
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap(),
    )
    .unwrap();
    let changed_pairs: HashMap<String, String> =
        changed_upstream.query_pairs().into_owned().collect();
    let changed_upstream_state = changed_pairs.get("state").cloned().unwrap();
    let site_oidc_row = site_oidc::Entity::find()
        .filter(site_oidc::Column::SiteId.eq(site_row.id))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let mut site_oidc_active: site_oidc::ActiveModel = site_oidc_row.into();
    site_oidc_active.redirect_path = Set("/oauth2/changed".to_string());
    site_oidc_active.update(&db).await.unwrap();
    let (status, _, body) = request(
        &app,
        Method::GET,
        &format!(
            "/auth-center/oauth2/callback?code=upstream-changed&state={changed_upstream_state}"
        ),
        vec![("cookie", changed_cookie)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&body).contains("no longer valid"));

    // Deleting a site cascades its binding, stored secrets and short-lived
    // runtime rows so stale codes cannot be redeemed after the consumer is gone.
    auth_center_flow::ActiveModel {
        state_hash: Set(format!("flow-site-cascade-{tag}")),
        binding_id: Set(site_binding.id),
        settings_version: Set(1),
        provider_version: Set(1),
        binding_version: Set(1),
        processing_at: Set(None),
        nonce: Set(String::new()),
        pkce_verifier: Set(String::new()),
        redirect_uri: Set("https://app.example.com/oauth2/callback".to_string()),
        client_id: Set(site_client_id.clone()),
        next: Set(String::new()),
        link_user_id: Set(None),
        scope: Set("openid".to_string()),
        code_challenge: Set(site_challenge.clone()),
        upstream_nonce: Set(String::new()),
        downstream_state: Set(String::new()),
        created_at: Set(now),
        expires_at: Set(now + chrono::Duration::minutes(5)),
    }
    .insert(&db)
    .await
    .unwrap();
    auth_center_code::ActiveModel {
        code_hash: Set(format!("code-site-cascade-{tag}")),
        binding_id: Set(site_binding.id),
        settings_version: Set(1),
        provider_version: Set(1),
        binding_version: Set(1),
        client_id: Set(site_client_id.clone()),
        redirect_uri: Set("https://app.example.com/oauth2/callback".to_string()),
        nonce: Set(String::new()),
        code_challenge: Set(site_challenge),
        identity_claims: Set(json!({})),
        created_at: Set(now),
        expires_at: Set(now + chrono::Duration::minutes(2)),
        used_at: Set(None),
    }
    .insert(&db)
    .await
    .unwrap();
    site::Entity::delete_by_id(site_row.id)
        .exec(&db)
        .await
        .unwrap();
    assert!(
        auth_provider_binding::Entity::find_by_id(site_binding.id)
            .one(&db)
            .await
            .unwrap()
            .is_none(),
        "site deletion must remove its authentication binding"
    );
    assert!(
        auth_provider_binding::Entity::find_by_id(site_binding2.id)
            .one(&db)
            .await
            .unwrap()
            .is_some(),
        "deleting one site must not remove another site's binding"
    );
    assert!(
        auth_binding_secret::Entity::find()
            .filter(auth_binding_secret::Column::BindingId.eq(site_binding.id))
            .all(&db)
            .await
            .unwrap()
            .is_empty(),
        "site deletion must remove binding secrets"
    );
    assert!(
        auth_center_flow::Entity::find()
            .filter(auth_center_flow::Column::BindingId.eq(site_binding.id))
            .all(&db)
            .await
            .unwrap()
            .is_empty(),
        "site deletion must remove pending login flows"
    );
    assert!(
        auth_center_code::Entity::find()
            .filter(auth_center_code::Column::BindingId.eq(site_binding.id))
            .all(&db)
            .await
            .unwrap()
            .is_empty(),
        "site deletion must remove issued authorization codes"
    );

    // Management API updates read and merge inside a transaction while
    // holding the row lock, so a concurrent disable cannot be overwritten by
    // an unrelated field update.
    let admin_id = Uuid::new_v4();
    let admin_email = format!("auth-center-admin-{tag}@example.com");
    user::ActiveModel {
        id: Set(admin_id),
        email: Set(admin_email.clone()),
        password_hash: Set("not-a-real-hash".to_string()),
        auth_source: Set("local".to_string()),
        break_glass: Set(false),
        name: Set(Some("Auth Center Admin".to_string())),
        role: Set("admin".to_string()),
        disabled: Set(false),
        must_change_password: Set(false),
        token_version: Set(0),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();
    let admin_token = create_token(
        admin_id,
        &admin_email,
        "admin",
        0,
        &state.config.jwt_secret,
        1,
    )
    .unwrap();
    let management_app = build_router(state.clone());

    // B-05: every admin-only auth-center management route rejects anonymous
    // callers with 401 and authenticated viewers with 403 before touching the
    // database; the read-only site consumer endpoint keeps site-read rules.
    let viewer_id = Uuid::new_v4();
    let viewer_email = format!("auth-center-viewer-{tag}@example.com");
    user::ActiveModel {
        id: Set(viewer_id),
        email: Set(viewer_email.clone()),
        password_hash: Set("not-a-real-hash".to_string()),
        auth_source: Set("local".to_string()),
        break_glass: Set(false),
        name: Set(Some("Auth Center Viewer".to_string())),
        role: Set("viewer".to_string()),
        disabled: Set(false),
        must_change_password: Set(false),
        token_version: Set(0),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();
    let viewer_token = create_token(
        viewer_id,
        &viewer_email,
        "viewer",
        0,
        &state.config.jwt_secret,
        1,
    )
    .unwrap();
    let providers_before =
        auth_provider::Entity::find().count(&db).await.unwrap();
    let bindings_before = auth_provider_binding::Entity::find()
        .count(&db)
        .await
        .unwrap();
    let provider_before = auth_provider::Entity::find_by_id(provider.id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let binding_before = auth_provider_binding::Entity::find_by_id(binding.id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let settings_before = auth_center_setting::Entity::find_by_id(1)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let admin_routes = vec![
        (Method::GET, "/auth-center/settings".to_string(), None),
        (
            Method::PUT,
            "/auth-center/settings".to_string(),
            Some(json!({
                "enabled": false,
                "public_url": "https://attacker.example.com"
            })),
        ),
        (Method::GET, "/auth-center/plugins".to_string(), None),
        (Method::GET, "/auth-center/providers".to_string(), None),
        (
            Method::POST,
            "/auth-center/providers".to_string(),
            Some(json!({
                "name": format!("viewer-denied-{tag}"),
                "kind": "oidc",
                "config": {"issuer": "https://idp.example.com"}
            })),
        ),
        (
            Method::GET,
            format!("/auth-center/providers/{}", provider.id),
            None,
        ),
        (
            Method::PUT,
            format!("/auth-center/providers/{}", provider.id),
            Some(json!({"name": format!("viewer-renamed-{tag}")})),
        ),
        (
            Method::DELETE,
            format!("/auth-center/providers/{}", provider.id),
            None,
        ),
        (
            Method::POST,
            format!("/auth-center/providers/{}/test", provider.id),
            None,
        ),
        (Method::GET, "/auth-center/bindings".to_string(), None),
        (
            Method::POST,
            "/auth-center/bindings".to_string(),
            Some(json!({
                "provider_id": provider.id.to_string(),
                "consumer_kind": "portal",
                "config": {"client_id": "viewer-denied"}
            })),
        ),
        (
            Method::GET,
            format!("/auth-center/bindings/{}", binding.id),
            None,
        ),
        (
            Method::PUT,
            format!("/auth-center/bindings/{}", binding.id),
            Some(json!({"enabled": false})),
        ),
        (
            Method::DELETE,
            format!("/auth-center/bindings/{}", binding.id),
            None,
        ),
        (
            Method::POST,
            format!("/auth-center/bindings/{}/test", binding.id),
            None,
        ),
        (
            Method::GET,
            "/auth-center/consumers/console/bindings".to_string(),
            None,
        ),
        (
            Method::GET,
            "/auth-center/consumers/portal/bindings".to_string(),
            None,
        ),
    ];
    for (method, path, body) in &admin_routes {
        let (status, _, _) = anonymous_management_request(
            &management_app,
            method.clone(),
            path,
            body.clone(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "anonymous {method} {path} must be 401"
        );
        let (status, _, _) = management_request(
            &management_app,
            &viewer_token,
            method.clone(),
            path,
            body.clone(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "viewer {method} {path} must be 403"
        );
    }
    let (status, _, _) = anonymous_management_request(
        &management_app,
        Method::GET,
        &format!("/auth-center/consumers/site/{}/bindings", site_row.id),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = management_request(
        &management_app,
        &viewer_token,
        Method::GET,
        &format!("/auth-center/consumers/site/{}/bindings", site_row.id),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a non-owner viewer must not discover another user's site bindings"
    );
    assert_eq!(
        providers_before,
        auth_provider::Entity::find().count(&db).await.unwrap()
    );
    assert_eq!(
        bindings_before,
        auth_provider_binding::Entity::find()
            .count(&db)
            .await
            .unwrap()
    );
    let provider_after = auth_provider::Entity::find_by_id(provider.id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(provider_after.name, provider_before.name);
    assert_eq!(provider_after.enabled, provider_before.enabled);
    assert_eq!(provider_after.config, provider_before.config);
    assert_eq!(
        provider_after.config_version,
        provider_before.config_version
    );
    let binding_after = auth_provider_binding::Entity::find_by_id(binding.id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(binding_after.enabled, binding_before.enabled);
    assert_eq!(binding_after.config, binding_before.config);
    assert_eq!(binding_after.config_version, binding_before.config_version);
    let settings_after = auth_center_setting::Entity::find_by_id(1)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(settings_after.enabled, settings_before.enabled);
    assert_eq!(settings_after.public_url, settings_before.public_url);
    assert_eq!(
        settings_after.config_version,
        settings_before.config_version
    );

    let (status, _, body) = management_request(
        &management_app,
        &admin_token,
        Method::POST,
        "/auth-center/providers",
        Some(json!({
            "name": format!("race-provider-{tag}"),
            "kind": "oidc",
            "enabled": true,
            "config": {"issuer": "https://idp.example.com"}
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "create race provider failed: {}",
        String::from_utf8_lossy(&body)
    );
    let race_provider: Value = serde_json::from_slice(&body).unwrap();
    let race_provider_id =
        Uuid::parse_str(race_provider["id"].as_str().unwrap()).unwrap();
    let (status, _, body) = management_request(
        &management_app,
        &admin_token,
        Method::POST,
        "/auth-center/bindings",
        Some(json!({
            "provider_id": race_provider_id.to_string(),
            "consumer_kind": "console",
            "enabled": true,
            "config": {"client_id": "race-client"},
            "secrets": {}
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "create race binding failed: {}",
        String::from_utf8_lossy(&body)
    );
    let race_binding: Value = serde_json::from_slice(&body).unwrap();
    let race_binding_id =
        Uuid::parse_str(race_binding["id"].as_str().unwrap()).unwrap();

    let (status, _, body) = concurrent_management_update(
        &db,
        &management_app,
        &admin_token,
        &format!(
            "UPDATE auth_providers SET enabled = false, config_version = config_version + 1 WHERE id = '{}'",
            race_provider_id
        ),
        Method::PUT,
        &format!("/auth-center/providers/{race_provider_id}"),
        json!({"name": format!("race-renamed-{tag}")}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "provider update failed: {}",
        String::from_utf8_lossy(&body)
    );
    let provider_after: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        provider_after["enabled"], false,
        "provider update must preserve concurrent disable"
    );
    assert_eq!(provider_after["name"], format!("race-renamed-{tag}"));
    assert!(
        !auth_provider::Entity::find_by_id(race_provider_id)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .enabled
    );

    let (status, _, body) = management_request(
        &management_app,
        &admin_token,
        Method::PUT,
        &format!("/auth-center/providers/{race_provider_id}"),
        Some(json!({"enabled": true})),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "re-enable provider failed: {}",
        String::from_utf8_lossy(&body)
    );

    let (status, _, body) = concurrent_management_update(
        &db,
        &management_app,
        &admin_token,
        &format!(
            "UPDATE auth_provider_bindings SET enabled = false, config_version = config_version + 1 WHERE id = '{}'",
            race_binding_id
        ),
        Method::PUT,
        &format!("/auth-center/bindings/{race_binding_id}"),
        json!({"config": {"client_id": "race-client-renamed"}}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "binding update failed: {}",
        String::from_utf8_lossy(&body)
    );
    let binding_after: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        binding_after["enabled"], false,
        "binding update must preserve concurrent disable"
    );
    assert_eq!(binding_after["config"]["client_id"], "race-client-renamed");
    assert!(
        !auth_provider_binding::Entity::find_by_id(race_binding_id)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .enabled
    );

    let (status, _, body) = concurrent_management_update(
        &db,
        &management_app,
        &admin_token,
        "UPDATE auth_center_settings SET enabled = false, config_version = config_version + 1 WHERE id = 1",
        Method::PUT,
        "/auth-center/settings",
        json!({"public_url": "https://auth.example.com"}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "settings update failed: {}",
        String::from_utf8_lossy(&body)
    );
    let settings_after: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        settings_after["enabled"], false,
        "settings update must preserve concurrent disable"
    );
    let (status, _, body) = management_request(
        &management_app,
        &admin_token,
        Method::PUT,
        "/auth-center/settings",
        Some(json!({
            "enabled": true,
            "public_url": "https://auth.example.com"
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "re-enable settings failed: {}",
        String::from_utf8_lossy(&body)
    );

    // B-07: concurrent duplicate creation and provider-delete/binding-create
    // races must map constraint conflicts to explicit 4xx responses instead of
    // 500s, leave no orphan rows, and never bypass the provider row lock.
    let dup_provider_name = format!("race-dup-provider-{tag}");
    let spawn_dup_provider = || {
        let app = management_app.clone();
        let token = admin_token.clone();
        let body = json!({
            "name": dup_provider_name,
            "kind": "oidc",
            "enabled": true,
            "config": {"issuer": "https://idp.example.com"}
        });
        tokio::spawn(async move {
            management_request(
                &app,
                &token,
                Method::POST,
                "/auth-center/providers",
                Some(body),
            )
            .await
        })
    };
    let (first_provider, second_provider) =
        tokio::join!(spawn_dup_provider(), spawn_dup_provider());
    let (first_status, _, first_body) = first_provider.unwrap();
    let (second_status, _, second_body) = second_provider.unwrap();
    let provider_statuses = [first_status, second_status];
    assert_eq!(
        provider_statuses
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count(),
        1,
        "exactly one concurrent provider create must win: {first_status} {} / {second_status} {}",
        String::from_utf8_lossy(&first_body),
        String::from_utf8_lossy(&second_body)
    );
    for status in provider_statuses {
        assert!(
            matches!(
                status,
                StatusCode::OK | StatusCode::BAD_REQUEST | StatusCode::CONFLICT
            ),
            "concurrent provider create returned unexpected {status}"
        );
    }
    let dup_provider_body = if first_status == StatusCode::OK {
        &first_body
    } else {
        &second_body
    };
    let dup_provider_json: Value =
        serde_json::from_slice(dup_provider_body).unwrap();
    let dup_provider_id =
        Uuid::parse_str(dup_provider_json["id"].as_str().unwrap()).unwrap();
    let (status, _, _) = management_request(
        &management_app,
        &admin_token,
        Method::POST,
        "/auth-center/providers",
        Some(json!({
            "name": dup_provider_name,
            "kind": "oidc",
            "enabled": true,
            "config": {"issuer": "https://idp.example.com"}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let spawn_dup_binding = || {
        let app = management_app.clone();
        let token = admin_token.clone();
        let body = json!({
            "provider_id": dup_provider_id.to_string(),
            "consumer_kind": "console",
            "enabled": true,
            "config": {"client_id": "race-duplicate-client"},
            "secrets": {}
        });
        tokio::spawn(async move {
            management_request(
                &app,
                &token,
                Method::POST,
                "/auth-center/bindings",
                Some(body),
            )
            .await
        })
    };
    let (first_binding, second_binding) =
        tokio::join!(spawn_dup_binding(), spawn_dup_binding());
    let (first_status, _, first_body) = first_binding.unwrap();
    let (second_status, _, second_body) = second_binding.unwrap();
    let binding_statuses = [first_status, second_status];
    assert_eq!(
        binding_statuses
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count(),
        1,
        "exactly one concurrent binding create must win: {first_status} {} / {second_status} {}",
        String::from_utf8_lossy(&first_body),
        String::from_utf8_lossy(&second_body)
    );
    for status in binding_statuses {
        assert!(
            matches!(
                status,
                StatusCode::OK | StatusCode::BAD_REQUEST | StatusCode::CONFLICT
            ),
            "concurrent binding create returned unexpected {status}"
        );
    }
    let dup_binding_body = if first_status == StatusCode::OK {
        &first_body
    } else {
        &second_body
    };
    let dup_binding_json: Value =
        serde_json::from_slice(dup_binding_body).unwrap();
    let dup_binding_id =
        Uuid::parse_str(dup_binding_json["id"].as_str().unwrap()).unwrap();
    let _ = auth_provider_binding::Entity::delete_by_id(dup_binding_id)
        .exec(&db)
        .await;
    let _ = auth_provider::Entity::delete_by_id(dup_provider_id)
        .exec(&db)
        .await;

    let (status, _, body) = management_request(
        &management_app,
        &admin_token,
        Method::POST,
        "/auth-center/providers",
        Some(json!({
            "name": format!("race-delete-provider-{tag}"),
            "kind": "oidc",
            "enabled": true,
            "config": {"issuer": "https://idp.example.com"}
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "create disposable provider failed: {}",
        String::from_utf8_lossy(&body)
    );
    let race_delete_provider: Value = serde_json::from_slice(&body).unwrap();
    let race_delete_provider_id =
        Uuid::parse_str(race_delete_provider["id"].as_str().unwrap()).unwrap();
    let delete_app = management_app.clone();
    let delete_token = admin_token.clone();
    let create_app = management_app.clone();
    let create_token = admin_token.clone();
    let delete_handle = tokio::spawn(async move {
        management_request(
            &delete_app,
            &delete_token,
            Method::DELETE,
            &format!("/auth-center/providers/{race_delete_provider_id}"),
            None,
        )
        .await
    });
    let create_handle = tokio::spawn(async move {
        management_request(
            &create_app,
            &create_token,
            Method::POST,
            "/auth-center/bindings",
            Some(json!({
                "provider_id": race_delete_provider_id.to_string(),
                "consumer_kind": "console",
                "enabled": true,
                "config": {"client_id": "race-delete-client"},
                "secrets": {}
            })),
        )
        .await
    });
    let (delete_result, create_result) =
        tokio::join!(delete_handle, create_handle);
    let (delete_status, _, _) = delete_result.unwrap();
    let (create_status, _, _) = create_result.unwrap();
    assert_ne!(delete_status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_ne!(create_status, StatusCode::INTERNAL_SERVER_ERROR);
    let remaining_provider =
        auth_provider::Entity::find_by_id(race_delete_provider_id)
            .one(&db)
            .await
            .unwrap();
    let remaining_bindings = auth_provider_binding::Entity::find()
        .filter(
            auth_provider_binding::Column::ProviderId
                .eq(race_delete_provider_id),
        )
        .all(&db)
        .await
        .unwrap();
    if remaining_provider.is_some() {
        assert_eq!(
            delete_status,
            StatusCode::CONFLICT,
            "delete must lose when a binding races in"
        );
        assert_eq!(create_status, StatusCode::OK);
        assert_eq!(remaining_bindings.len(), 1);
        let _ = auth_provider_binding::Entity::delete_by_id(
            remaining_bindings[0].id,
        )
        .exec(&db)
        .await;
        let _ = auth_provider::Entity::delete_by_id(race_delete_provider_id)
            .exec(&db)
            .await;
    } else {
        assert_eq!(delete_status, StatusCode::OK);
        assert!(matches!(
            create_status,
            StatusCode::BAD_REQUEST
                | StatusCode::NOT_FOUND
                | StatusCode::CONFLICT
        ));
        assert!(remaining_bindings.is_empty());
    }

    // Missing signing material must fail closed instead of advertising an
    // unusable key/issuer.
    let mut active: auth_center_setting::ActiveModel =
        auth_center_setting::Entity::find_by_id(1)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .into();
    active.master_secret = Set(String::new());
    active.update(&db).await.unwrap();
    let (status, _, _) = request(
        &app,
        Method::GET,
        "/auth-center/.well-known/openid-configuration",
        vec![],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    // Clean up rows so repeated local runs keep the database tidy.
    let _ = auth_provider_binding::Entity::delete_by_id(site_binding.id)
        .exec(&db)
        .await;
    let _ = auth_provider_binding::Entity::delete_by_id(race_binding_id)
        .exec(&db)
        .await;
    let _ = auth_provider::Entity::delete_by_id(race_provider_id)
        .exec(&db)
        .await;
    let _ = site::Entity::delete_by_id(site2_row.id).exec(&db).await;
    let _ = user::Entity::delete_by_id(site_user.id).exec(&db).await;
    let _ = user::Entity::delete_by_id(viewer_id).exec(&db).await;
    let _ = user::Entity::delete_by_id(admin_id).exec(&db).await;
    let _ = auth_provider_binding::Entity::delete_by_id(binding.id)
        .exec(&db)
        .await;
    let _ = auth_provider::Entity::delete_by_id(provider.id)
        .exec(&db)
        .await;
}
