//! End-to-end OAuth2 and LDAP login through the authentication center facade
//! backed by a real PostgreSQL database and loopback stubs.

use std::collections::HashMap;

use axum::extract::Form;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::Utc;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use pingwaf_server::api::auth_center_oauth::oauth_router;
use pingwaf_server::api::state::AppState;
use pingwaf_server::auth_center::runtime;
use pingwaf_server::auth_center::settings::{ensure_material, MaterialInput};
use pingwaf_server::config::ServerConfig;
use pingwaf_server::grpc::AgentRegistry;
use pingwaf_server::migration::Migrator;
use pingwaf_server::models::{
    auth_binding_secret, auth_center_setting, auth_provider,
    auth_provider_binding,
};
use sea_orm::{
    ActiveModelTrait, ConnectionTrait, Database, DatabaseConnection,
    EntityTrait, Set,
};
use sea_orm_migration::MigratorTrait;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Clone)]
struct OAuth2Stub;

async fn oauth2_authorize() -> impl IntoResponse {
    "ok"
}

async fn oauth2_token(
    Form(form): Form<HashMap<String, String>>,
) -> impl IntoResponse {
    if form.get("code").map(String::as_str) != Some("oauth2-code")
        || !form.contains_key("code_verifier")
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        );
    }
    if form.get("client_secret").map(String::as_str) != Some("oauth-secret") {
        // Forces the client to fall back from Basic to client_secret_post once.
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_client"})),
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "access_token": "oauth2-access",
            "token_type": "Bearer"
        })),
    )
}

async fn oauth2_userinfo(headers: HeaderMap) -> impl IntoResponse {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if auth != "Bearer oauth2-access" {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid_token"})),
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "id": "bob",
            "mail": "bob@example.com",
            "displayName": "Bob Example",
            "groups": ["staff"],
            "secret": "not-for-downstream",
        })),
    )
}

async fn spawn_oauth2_stub() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/authorize", get(oauth2_authorize))
        .route("/token", post(oauth2_token))
        .route("/userinfo", get(oauth2_userinfo))
        .with_state(OAuth2Stub);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

// ─── Minimal LDAP server for the bind/search test flow ─────────────────────

fn ber_len(len: usize) -> Vec<u8> {
    if len < 128 {
        return vec![len as u8];
    }
    let mut bytes = Vec::new();
    let mut n = len;
    while n > 0 {
        bytes.push((n & 0xff) as u8);
        n >>= 8;
    }
    bytes.reverse();
    let mut out = vec![0x80 | bytes.len() as u8];
    out.extend(bytes);
    out
}

fn ber_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(ber_len(content.len()));
    out.extend(content);
    out
}

fn ber_int(value: i64) -> Vec<u8> {
    if value == 0 {
        return ber_tlv(0x02, &[0]);
    }
    let mut bytes = Vec::new();
    let mut n = value;
    while n > 0 {
        bytes.push((n & 0xff) as u8);
        n >>= 8;
    }
    bytes.reverse();
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    ber_tlv(0x02, &bytes)
}

fn ber_octet(value: &str) -> Vec<u8> {
    ber_tlv(0x04, value.as_bytes())
}

fn ber_enum(value: u8) -> Vec<u8> {
    ber_tlv(0x0a, &[value])
}

fn read_tlv<'a>(buf: &'a [u8], idx: &mut usize) -> Option<(u8, &'a [u8])> {
    if *idx >= buf.len() {
        return None;
    }
    let tag = buf[*idx];
    *idx += 1;
    if *idx >= buf.len() {
        return None;
    }
    let first = buf[*idx];
    *idx += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || *idx + count > buf.len() {
            return None;
        }
        let mut value = 0usize;
        for byte in &buf[*idx..*idx + count] {
            value = (value << 8) | (*byte as usize);
        }
        *idx += count;
        value
    };
    if *idx + len > buf.len() {
        return None;
    }
    let content = &buf[*idx..*idx + len];
    *idx += len;
    Some((tag, content))
}

fn parse_int(bytes: &[u8]) -> i64 {
    bytes
        .iter()
        .fold(0i64, |acc, byte| (acc << 8) | (*byte as i64))
}

async fn read_ber_frame(stream: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await.ok()?;
    if header[0] != 0x30 {
        return None;
    }
    let len = if header[1] & 0x80 == 0 {
        header[1] as usize
    } else {
        let count = (header[1] & 0x7f) as usize;
        let mut len_bytes = vec![0u8; count];
        stream.read_exact(&mut len_bytes).await.ok()?;
        len_bytes
            .iter()
            .fold(0usize, |acc, byte| (acc << 8) | (*byte as usize))
    };
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.ok()?;
    Some(body)
}

fn ldap_message(msg_id: i64, op: Vec<u8>) -> Vec<u8> {
    let mut body = ber_int(msg_id);
    body.extend(op);
    ber_tlv(0x30, &body)
}

fn ldap_result_op(tag: u8, code: u8) -> Vec<u8> {
    let mut content = ber_enum(code);
    content.extend(ber_octet(""));
    content.extend(ber_octet(""));
    ber_tlv(tag, &content)
}

fn ldap_search_entry_op(include_subject: bool) -> Vec<u8> {
    let mut attrs = vec![
        ("mail", "alice@example.com"),
        ("cn", "Alice LDAP"),
        ("memberOf", "cn=staff,ou=groups,dc=example,dc=com"),
    ];
    if include_subject {
        attrs.insert(0, ("uid", "alice"));
    }
    let mut attr_list = Vec::new();
    for (name, value) in attrs {
        let mut vals = ber_octet(value);
        vals = ber_tlv(0x31, &vals);
        let mut partial = ber_octet(name);
        partial.extend(vals);
        attr_list.extend(ber_tlv(0x30, &partial));
    }
    let mut content = ber_octet("uid=alice,ou=people,dc=example,dc=com");
    content.extend(ber_tlv(0x30, &attr_list));
    ber_tlv(0x64, &content)
}

fn parse_bind(content: &[u8]) -> Option<(String, String)> {
    let mut idx = 0;
    let (version_tag, _) = read_tlv(content, &mut idx)?;
    if version_tag != 0x02 {
        return None;
    }
    let (name_tag, name) = read_tlv(content, &mut idx)?;
    if name_tag != 0x04 {
        return None;
    }
    let (auth_tag, password) = read_tlv(content, &mut idx)?;
    if auth_tag != 0x80 {
        return None;
    }
    Some((
        String::from_utf8_lossy(name).to_string(),
        String::from_utf8_lossy(password).to_string(),
    ))
}

#[derive(Clone, Copy)]
enum LdapStubMode {
    Normal,
    MultipleEntries,
    MissingSubject,
    StartTlsReject,
    BindTimeout,
}

async fn handle_ldap_client(
    mut stream: tokio::net::TcpStream,
    mode: LdapStubMode,
) {
    while let Some(body) = read_ber_frame(&mut stream).await {
        let mut idx = 0;
        let Some((id_tag, id_bytes)) = read_tlv(&body, &mut idx) else {
            break;
        };
        if id_tag != 0x02 {
            break;
        }
        let msg_id = parse_int(id_bytes);
        let Some((op_tag, op_content)) = read_tlv(&body, &mut idx) else {
            break;
        };
        match op_tag {
            0x60 => {
                if matches!(mode, LdapStubMode::BindTimeout) {
                    // Accept the connection but never answer the bind response.
                    tokio::time::sleep(std::time::Duration::from_secs(60))
                        .await;
                    break;
                }
                let ok = match parse_bind(op_content) {
                    Some((dn, password)) => {
                        (dn.is_empty() && password.is_empty())
                            || (dn == "cn=svc,dc=example,dc=com"
                                && password == "service-secret")
                            || (dn == "uid=alice,ou=people,dc=example,dc=com"
                                && password == "ldap-pass")
                    },
                    None => false,
                };
                let code = if ok { 0 } else { 49 };
                let response = ldap_message(msg_id, ldap_result_op(0x61, code));
                if stream.write_all(&response).await.is_err() {
                    break;
                }
            },
            0x63 => {
                let include_subject =
                    !matches!(mode, LdapStubMode::MissingSubject);
                let entry =
                    ldap_message(msg_id, ldap_search_entry_op(include_subject));
                let done = ldap_message(msg_id, ldap_result_op(0x65, 0));
                if stream.write_all(&entry).await.is_err() {
                    break;
                }
                if matches!(mode, LdapStubMode::MultipleEntries)
                    && stream.write_all(&entry).await.is_err()
                {
                    break;
                }
                if stream.write_all(&done).await.is_err() {
                    break;
                }
            },
            0x77 if matches!(mode, LdapStubMode::StartTlsReject) => {
                let response = ldap_message(msg_id, ldap_result_op(0x78, 2));
                let _ = stream.write_all(&response).await;
                break;
            },
            0x42 => break,
            _ => break,
        }
    }
}

async fn spawn_ldap_stub(mode: LdapStubMode) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(handle_ldap_client(stream, mode));
        }
    });
    format!("ldap://{addr}")
}

// ─── Test helpers ──────────────────────────────────────────────────────────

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

async fn decode_center_id_token(
    app: &Router,
    id_token: &str,
    client_id: &str,
) -> Value {
    let (status, _, body) =
        request(app, Method::GET, "/auth-center/oauth2/jwks", vec![], None)
            .await;
    assert_eq!(status, StatusCode::OK);
    let jwks: JwkSet = serde_json::from_slice(&body).unwrap();
    let header = decode_header(id_token).unwrap();
    assert_eq!(header.alg, Algorithm::ES256);
    let key = jwks
        .keys
        .first()
        .and_then(|jwk| DecodingKey::from_jwk(jwk).ok())
        .expect("center signing key");
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_issuer(&["https://auth.example.com/auth-center"]);
    validation.set_audience(&[client_id]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    decode::<Value>(id_token, &key, &validation).unwrap().claims
}

async fn seed_center(db: &DatabaseConnection) -> String {
    let material = ensure_material(MaterialInput::default()).unwrap();
    let now = Utc::now();
    let existing = auth_center_setting::Entity::find_by_id(1)
        .one(db)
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
    active.update(db).await.unwrap();
    material.master_secret
}

async fn exchange_center_code(
    app: &Router,
    master_secret: &str,
    binding_id: Uuid,
    code: &str,
    redirect_uri: &str,
    verifier: &str,
) -> (StatusCode, Vec<u8>) {
    let client_id = runtime::client_id_for_binding("console", binding_id);
    let client_secret =
        runtime::client_secret_for_binding(master_secret, binding_id);
    let basic = STANDARD.encode(format!("{client_id}:{client_secret}"));
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={}",
        urlencoding::encode(code),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(verifier)
    );
    let (status, _, body) = request(
        app,
        Method::POST,
        "/auth-center/oauth2/token",
        vec![("authorization", format!("Basic {basic}"))],
        Some(body),
    )
    .await;
    (status, body)
}

fn parse_bridge_location(body: &[u8]) -> url::Url {
    let text = String::from_utf8_lossy(body);
    let marker = "content=\"0;url=";
    let start = text
        .find(marker)
        .map(|index| index + marker.len())
        .expect("bridge refresh URL");
    let end = text[start..]
        .find('"')
        .map(|index| start + index)
        .expect("bridge refresh URL terminator");
    url::Url::parse(&text[start..end].replace("&amp;", "&")).unwrap()
}

fn parse_location(headers: &HeaderMap) -> url::Url {
    url::Url::parse(
        headers
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .expect("redirect location"),
    )
    .unwrap()
}

async fn insert_ldap_provider_binding(
    db: &DatabaseConnection,
    tag: &str,
    suffix: &str,
    ldap_url: &str,
    start_tls: bool,
) -> (Uuid, Uuid) {
    let now = Utc::now();
    let provider_id = Uuid::new_v4();
    auth_provider::ActiveModel {
        id: Set(provider_id),
        name: Set(format!("ldap-{suffix}-{tag}")),
        kind: Set("ldap".to_string()),
        enabled: Set(true),
        config: Set(json!({
            "url": ldap_url,
            "base_dn": "ou=people,dc=example,dc=com",
            "user_filter": "(uid={username})",
            "subject_attribute": "uid",
            "email_attribute": "mail",
            "name_attribute": "cn",
            "group_attribute": "memberOf",
            "start_tls": start_tls,
            "allow_private_network": true,
            "allow_insecure_ldap": true,
        })),
        config_version: Set(1),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await
    .unwrap();
    let binding_id = Uuid::new_v4();
    auth_provider_binding::ActiveModel {
        id: Set(binding_id),
        provider_id: Set(provider_id),
        consumer_kind: Set("console".to_string()),
        consumer_id: Set(None),
        enabled: Set(true),
        config: Set(json!({
            "bind_dn": "cn=svc,dc=example,dc=com",
            "scopes": ["openid", "email", "profile"],
            "extra_claims": ["groups"],
        })),
        config_version: Set(1),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await
    .unwrap();
    auth_binding_secret::ActiveModel {
        binding_id: Set(binding_id),
        field: Set("bind_password".to_string()),
        value: Set("service-secret".to_string()),
    }
    .insert(db)
    .await
    .unwrap();
    (provider_id, binding_id)
}

async fn start_ldap_flow(
    app: &Router,
    binding_id: Uuid,
    state_value: &str,
) -> (String, String, String, String, String) {
    let client_id = runtime::client_id_for_binding("console", binding_id);
    let redirect =
        format!("https://console.test/api/v1/auth/oidc/{binding_id}/callback");
    let (verifier, challenge) = pkce_pair();
    let (status, headers, body) = request(
        app,
        Method::GET,
        &format!(
            "/auth-center/oauth2/authorize?response_type=code&client_id={client_id}&redirect_uri={}&scope=openid%20email%20profile&state={state_value}&nonce=ldap-nonce&code_challenge={challenge}&code_challenge_method=S256",
            urlencoding::encode(&redirect)
        ),
        vec![],
        None,
    )
    .await;
    assert!(
        status.is_redirection(),
        "authorize failed: {status} {}",
        String::from_utf8_lossy(&body)
    );
    let login = parse_location(&headers);
    let flow = login
        .query_pairs()
        .find_map(|(key, value)| (key == "flow").then_some(value.to_string()))
        .expect("flow query");
    let cookie = parse_cookie_header(&headers);
    (client_id, redirect, verifier, flow, cookie)
}

async fn submit_ldap_login(
    app: &Router,
    flow: &str,
    cookie: &str,
    username: &str,
    password: &str,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let body = format!(
        "flow={}&csrf_token={}&username={}&password={}",
        urlencoding::encode(flow),
        urlencoding::encode(flow),
        urlencoding::encode(username),
        urlencoding::encode(password)
    );
    request(
        app,
        Method::POST,
        "/auth-center/login",
        vec![
            ("cookie", cookie.to_string()),
            ("origin", "https://auth.example.com".to_string()),
        ],
        Some(body),
    )
    .await
}

#[tokio::test]
#[ignore = "needs PINGWAF_TEST_DATABASE_URL pointing at a throwaway PostgreSQL"]
async fn oauth2_and_ldap_plugin_login_round_trips() {
    let db = test_database().await;
    let tag = Uuid::new_v4().simple().to_string();
    let master_secret = seed_center(&db).await;
    let config = ServerConfig {
        serve_frontend: false,
        tls_enabled: false,
        public_url: Some("https://console.test".to_string()),
        jwt_secret: format!("auth-center-plugins-e2e-{tag}"),
        ..ServerConfig::default()
    };
    let state = AppState::new(db.clone(), config, AgentRegistry::new());
    let app = oauth_router().with_state(state);
    let now = Utc::now();

    // ── OAuth2 full flow ──────────────────────────────────────────────────
    let oauth_stub = spawn_oauth2_stub().await;
    let oauth_provider = auth_provider::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set(format!("oauth2-{tag}")),
        kind: Set("oauth2".to_string()),
        enabled: Set(true),
        config: Set(json!({
            "authorization_endpoint": format!("{oauth_stub}/authorize"),
            "token_endpoint": format!("{oauth_stub}/token"),
            "userinfo_endpoint": format!("{oauth_stub}/userinfo"),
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
    let oauth_binding_id = Uuid::new_v4();
    auth_provider_binding::ActiveModel {
        id: Set(oauth_binding_id),
        provider_id: Set(oauth_provider.id),
        consumer_kind: Set("console".to_string()),
        consumer_id: Set(None),
        enabled: Set(true),
        config: Set(json!({
            "client_id": "oauth-client",
            "scopes": ["openid", "email", "profile", "read:user"],
            "subject_claim": "id",
            "email_claim": "mail",
            "name_claim": "displayName",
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
        binding_id: Set(oauth_binding_id),
        field: Set("client_secret".to_string()),
        value: Set("oauth-secret".to_string()),
    }
    .insert(&db)
    .await
    .unwrap();

    let oauth_client_id =
        runtime::client_id_for_binding("console", oauth_binding_id);
    let oauth_redirect = format!(
        "https://console.test/api/v1/auth/oidc/{oauth_binding_id}/callback"
    );
    let (verifier, challenge) = pkce_pair();
    let (status, headers, body) = request(
        &app,
        Method::GET,
        &format!(
            "/auth-center/oauth2/authorize?response_type=code&client_id={oauth_client_id}&redirect_uri={}&scope=openid%20email%20profile&state=oauth-state&nonce=oauth-nonce&code_challenge={challenge}&code_challenge_method=S256",
            urlencoding::encode(&oauth_redirect)
        ),
        vec![],
        None,
    )
    .await;
    assert!(
        status.is_redirection(),
        "oauth2 authorize failed: {status} {}",
        String::from_utf8_lossy(&body)
    );
    let upstream = parse_location(&headers);
    let pairs: HashMap<String, String> =
        upstream.query_pairs().into_owned().collect();
    assert_eq!(
        pairs.get("client_id").map(String::as_str),
        Some("oauth-client")
    );
    assert_eq!(
        pairs.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert!(pairs.contains_key("code_challenge"));
    let upstream_state = pairs.get("state").cloned().unwrap();
    let cookie = parse_cookie_header(&headers);
    let (status, headers, body) = request(
        &app,
        Method::GET,
        &format!(
            "/auth-center/oauth2/callback?code=oauth2-code&state={upstream_state}"
        ),
        vec![("cookie", cookie)],
        None,
    )
    .await;
    assert!(
        status.is_redirection(),
        "oauth2 callback failed: {status} {}",
        String::from_utf8_lossy(&body)
    );
    let down = parse_location(&headers);
    let down_pairs: HashMap<String, String> =
        down.query_pairs().into_owned().collect();
    assert_eq!(
        down_pairs.get("state").map(String::as_str),
        Some("oauth-state")
    );
    let code = down_pairs.get("code").cloned().unwrap();
    let (status, body) = exchange_center_code(
        &app,
        &master_secret,
        oauth_binding_id,
        &code,
        &oauth_redirect,
        &verifier,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let token_json: Value = serde_json::from_slice(&body).unwrap();
    let claims = decode_center_id_token(
        &app,
        token_json["id_token"].as_str().unwrap(),
        &oauth_client_id,
    )
    .await;
    assert_eq!(claims["email"], "bob@example.com");
    assert_eq!(claims["name"], "Bob Example");
    assert_eq!(claims["groups"], json!(["staff"]));
    assert_eq!(claims["nonce"], "oauth-nonce");
    assert!(claims.get("secret").is_none());
    let sub = claims["sub"].as_str().unwrap();
    assert!(sub.starts_with(&format!("oauth2:{}:", oauth_provider.id)));
    assert!(sub.ends_with(":bob"));

    // ── LDAP credential form flow ────────────────────────────────────────
    let ldap_url = spawn_ldap_stub(LdapStubMode::Normal).await;
    let ldap_provider = auth_provider::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set(format!("ldap-{tag}")),
        kind: Set("ldap".to_string()),
        enabled: Set(true),
        config: Set(json!({
            "url": ldap_url,
            "base_dn": "ou=people,dc=example,dc=com",
            "user_filter": "(uid={username})",
            "subject_attribute": "uid",
            "email_attribute": "mail",
            "name_attribute": "cn",
            "group_attribute": "memberOf",
            "start_tls": false,
            "allow_private_network": true,
            "allow_insecure_ldap": true,
        })),
        config_version: Set(1),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();
    let ldap_binding_id = Uuid::new_v4();
    auth_provider_binding::ActiveModel {
        id: Set(ldap_binding_id),
        provider_id: Set(ldap_provider.id),
        consumer_kind: Set("console".to_string()),
        consumer_id: Set(None),
        enabled: Set(true),
        config: Set(json!({
            "bind_dn": "cn=svc,dc=example,dc=com",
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
        binding_id: Set(ldap_binding_id),
        field: Set("bind_password".to_string()),
        value: Set("service-secret".to_string()),
    }
    .insert(&db)
    .await
    .unwrap();

    let ldap_client_id =
        runtime::client_id_for_binding("console", ldap_binding_id);
    let ldap_redirect = format!(
        "https://console.test/api/v1/auth/oidc/{ldap_binding_id}/callback"
    );
    let (verifier, challenge) = pkce_pair();
    let (status, headers, body) = request(
        &app,
        Method::GET,
        &format!(
            "/auth-center/oauth2/authorize?response_type=code&client_id={ldap_client_id}&redirect_uri={}&scope=openid%20email%20profile&state=ldap-state&nonce=ldap-nonce&code_challenge={challenge}&code_challenge_method=S256",
            urlencoding::encode(&ldap_redirect)
        ),
        vec![],
        None,
    )
    .await;
    assert!(
        status.is_redirection(),
        "ldap authorize failed: {status} {}",
        String::from_utf8_lossy(&body)
    );
    let login_url = parse_location(&headers);
    assert_eq!(login_url.path(), "/auth-center/login");
    let flow_token = login_url
        .query_pairs()
        .find_map(|(key, value)| (key == "flow").then_some(value.to_string()))
        .expect("flow query");
    let cookie = parse_cookie_header(&headers);

    let login_path = format!(
        "/auth-center/login?flow={}",
        urlencoding::encode(&flow_token)
    );
    let (status, headers, body) = request(
        &app,
        Method::GET,
        &login_path,
        vec![("cookie", cookie.clone())],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        headers
            .get(header::X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers
            .get(header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    let csp = headers
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(csp.contains("form-action 'self';"), "{csp}");
    assert!(!csp.contains("console.example.com"), "{csp}");
    assert!(!csp.contains("auth.example.com"), "{csp}");
    let page = String::from_utf8(body).unwrap();
    assert!(page.contains("action=\"/auth-center/login\""));
    assert!(page.contains("<meta name=\"referrer\" content=\"origin\">"));
    assert!(page.contains("name=\"username\""));
    assert!(page.contains("name=\"password\""));
    assert!(!page.contains("service-secret"));

    let form_body = |username: &str, password: &str| {
        format!(
            "flow={}&csrf_token={}&username={}&password={}",
            urlencoding::encode(&flow_token),
            urlencoding::encode(&flow_token),
            urlencoding::encode(username),
            urlencoding::encode(password)
        )
    };

    // Origin and CSRF checks reject before touching LDAP.
    let (status, _, _) = request(
        &app,
        Method::POST,
        "/auth-center/login",
        vec![
            ("cookie", cookie.clone()),
            ("origin", "https://evil.example.com".to_string()),
        ],
        Some(form_body("alice", "ldap-pass")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = request(
        &app,
        Method::POST,
        "/auth-center/login",
        vec![
            ("cookie", cookie.clone()),
            ("origin", "https://auth.example.com".to_string()),
        ],
        Some(format!(
            "flow={}&csrf_token=wrong&username=alice&password=ldap-pass",
            urlencoding::encode(&flow_token)
        )),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Overlong usernames and passwords are rejected generically before LDAP.
    let (status, _, body) = request(
        &app,
        Method::POST,
        "/auth-center/login",
        vec![
            ("cookie", cookie.clone()),
            ("origin", "https://auth.example.com".to_string()),
        ],
        Some(form_body(&"u".repeat(257), "ldap-pass")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        String::from_utf8_lossy(&body).contains("Invalid username or password")
    );
    let (status, _, body) = request(
        &app,
        Method::POST,
        "/auth-center/login",
        vec![
            ("cookie", cookie.clone()),
            ("origin", "https://auth.example.com".to_string()),
        ],
        Some(form_body("alice", &"p".repeat(1025))),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        String::from_utf8_lossy(&body).contains("Invalid username or password")
    );

    // Wrong password returns a generic error and leaves the flow retryable.
    let (status, headers, body) = request(
        &app,
        Method::POST,
        "/auth-center/login",
        vec![
            ("cookie", cookie.clone()),
            ("origin", "https://auth.example.com".to_string()),
        ],
        Some(form_body("alice", "wrong-password")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        headers
            .get(header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    let error_csp = headers
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(error_csp.contains("form-action 'self';"), "{error_csp}");
    assert!(!error_csp.contains("auth.example.com"), "{error_csp}");
    let error_page = String::from_utf8(body).unwrap();
    assert!(error_page.contains("Invalid username or password"));
    assert!(error_page.contains("<meta name=\"referrer\" content=\"origin\">"));
    assert!(!error_page.contains("wrong-password"));

    // Correct credentials redirect to the downstream callback.
    let (status, headers, body) = request(
        &app,
        Method::POST,
        "/auth-center/login",
        vec![
            ("cookie", cookie.clone()),
            ("origin", "https://auth.example.com".to_string()),
        ],
        Some(form_body("alice", "ldap-pass")),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "ldap login bridge failed: {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(
        headers
            .get(header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    let bridge_csp = headers
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(bridge_csp.contains("form-action 'self';"), "{bridge_csp}");
    assert!(!bridge_csp.contains("console.example.com"), "{bridge_csp}");
    let cleared = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|cookie| cookie.contains("Max-Age=0"));
    assert!(cleared, "flow cookie must be cleared after login");
    let down = parse_bridge_location(&body);
    let down_pairs: HashMap<String, String> =
        down.query_pairs().into_owned().collect();
    assert_eq!(
        down_pairs.get("state").map(String::as_str),
        Some("ldap-state")
    );
    let code = down_pairs.get("code").cloned().unwrap();
    let (status, body) = exchange_center_code(
        &app,
        &master_secret,
        ldap_binding_id,
        &code,
        &ldap_redirect,
        &verifier,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let token_json: Value = serde_json::from_slice(&body).unwrap();
    let claims = decode_center_id_token(
        &app,
        token_json["id_token"].as_str().unwrap(),
        &ldap_client_id,
    )
    .await;
    assert_eq!(claims["email"], "alice@example.com");
    assert_eq!(claims["name"], "Alice LDAP");
    assert_eq!(
        claims["groups"],
        json!(["cn=staff,ou=groups,dc=example,dc=com"])
    );
    assert!(claims.get("secret").is_none());
    let sub = claims["sub"].as_str().unwrap();
    assert!(sub.starts_with(&format!("ldap:{}:", ldap_provider.id)));
    assert!(sub.ends_with(":alice"));

    // Consumed code replay is refused.
    let (status, body) = exchange_center_code(
        &app,
        &master_secret,
        ldap_binding_id,
        &code,
        &ldap_redirect,
        &verifier,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(error["error"], "invalid_grant");

    // Configuration version changes invalidate an in-flight credential-form flow.
    let (_, stale_challenge) = pkce_pair();
    let (status, headers, body) = request(
        &app,
        Method::GET,
        &format!(
            "/auth-center/oauth2/authorize?response_type=code&client_id={ldap_client_id}&redirect_uri={}&scope=openid%20email%20profile&state=ldap-stale-state&nonce=ldap-stale-nonce&code_challenge={stale_challenge}&code_challenge_method=S256",
            urlencoding::encode(&ldap_redirect)
        ),
        vec![],
        None,
    )
    .await;
    assert!(
        status.is_redirection(),
        "stale ldap authorize failed: {status} {}",
        String::from_utf8_lossy(&body)
    );
    let stale_login = parse_location(&headers);
    let stale_flow = stale_login
        .query_pairs()
        .find_map(|(key, value)| (key == "flow").then_some(value.to_string()))
        .expect("stale flow query");
    let stale_cookie = parse_cookie_header(&headers);
    db.execute_unprepared(&format!(
        "UPDATE auth_providers SET config_version = config_version + 1 WHERE id = '{}'",
        ldap_provider.id
    ))
    .await
    .unwrap();
    let (status, _, body) = request(
        &app,
        Method::GET,
        &format!(
            "/auth-center/login?flow={}",
            urlencoding::encode(&stale_flow)
        ),
        vec![("cookie", stale_cookie)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&body).contains("no longer valid"));

    // Multiple matching entries collapse to a generic authentication failure.
    let multiple_url = spawn_ldap_stub(LdapStubMode::MultipleEntries).await;
    let (multiple_provider, multiple_binding) = insert_ldap_provider_binding(
        &db,
        &tag,
        "multiple",
        &multiple_url,
        false,
    )
    .await;
    let (_, _, _, multiple_flow, multiple_cookie) =
        start_ldap_flow(&app, multiple_binding, "ldap-multiple").await;
    let (status, _, body) = submit_ldap_login(
        &app,
        &multiple_flow,
        &multiple_cookie,
        "alice",
        "ldap-pass",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        String::from_utf8_lossy(&body).contains("Invalid username or password")
    );

    // Missing subject attribute falls back to the entry DN.
    let missing_url = spawn_ldap_stub(LdapStubMode::MissingSubject).await;
    let (missing_provider, missing_binding) = insert_ldap_provider_binding(
        &db,
        &tag,
        "no-subject",
        &missing_url,
        false,
    )
    .await;
    let (
        missing_client_id,
        missing_redirect,
        missing_verifier,
        missing_flow,
        missing_cookie,
    ) = start_ldap_flow(&app, missing_binding, "ldap-missing-subject").await;
    let (status, headers, body) = submit_ldap_login(
        &app,
        &missing_flow,
        &missing_cookie,
        "alice",
        "ldap-pass",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "missing-subject login bridge failed: {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(
        headers
            .get(header::REFERRER_POLICY)
            .and_then(|value| value.to_str().ok()),
        Some("no-referrer")
    );
    let missing_csp = headers
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|value| value.to_str().ok())
        .expect("csp");
    assert!(missing_csp.contains("form-action 'self';"), "{missing_csp}");
    assert!(!missing_csp.contains("127.0.0.1"), "{missing_csp}");
    let missing_html = String::from_utf8_lossy(&body);
    assert!(missing_html
        .contains("<meta name=\"referrer\" content=\"no-referrer\">"));
    assert!(missing_html.contains("http-equiv=\"refresh\""));
    let set_cookie = headers
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    assert!(set_cookie.contains("Max-Age=0"));
    let missing_down = parse_bridge_location(&body);
    let missing_code = missing_down
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then_some(value.to_string()))
        .expect("code");
    let (status, body) = exchange_center_code(
        &app,
        &master_secret,
        missing_binding,
        &missing_code,
        &missing_redirect,
        &missing_verifier,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let token_json: Value = serde_json::from_slice(&body).unwrap();
    let missing_claims = decode_center_id_token(
        &app,
        token_json["id_token"].as_str().unwrap(),
        &missing_client_id,
    )
    .await;
    assert!(missing_claims["sub"]
        .as_str()
        .unwrap()
        .ends_with(":uid=alice,ou=people,dc=example,dc=com"));

    // StartTLS rejection fails closed instead of continuing without TLS.
    let starttls_url = spawn_ldap_stub(LdapStubMode::StartTlsReject).await;
    let (starttls_provider, starttls_binding) = insert_ldap_provider_binding(
        &db,
        &tag,
        "starttls-reject",
        &starttls_url,
        true,
    )
    .await;
    let (_, _, _, starttls_flow, starttls_cookie) =
        start_ldap_flow(&app, starttls_binding, "ldap-starttls").await;
    let (status, _, _) = submit_ldap_login(
        &app,
        &starttls_flow,
        &starttls_cookie,
        "alice",
        "ldap-pass",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    // A bind that never receives a response times out and returns upstream error.
    let timeout_url = spawn_ldap_stub(LdapStubMode::BindTimeout).await;
    let (timeout_provider, timeout_binding) = insert_ldap_provider_binding(
        &db,
        &tag,
        "bind-timeout",
        &timeout_url,
        false,
    )
    .await;
    let (_, _, _, timeout_flow, timeout_cookie) =
        start_ldap_flow(&app, timeout_binding, "ldap-timeout").await;
    let (status, _, _) = submit_ldap_login(
        &app,
        &timeout_flow,
        &timeout_cookie,
        "alice",
        "ldap-pass",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    for binding_id in [
        oauth_binding_id,
        ldap_binding_id,
        multiple_binding,
        missing_binding,
        starttls_binding,
        timeout_binding,
    ] {
        let _ = auth_provider_binding::Entity::delete_by_id(binding_id)
            .exec(&db)
            .await;
    }
    for provider_id in [
        oauth_provider.id,
        ldap_provider.id,
        multiple_provider,
        missing_provider,
        starttls_provider,
        timeout_provider,
    ] {
        let _ = auth_provider::Entity::delete_by_id(provider_id)
            .exec(&db)
            .await;
    }
}
