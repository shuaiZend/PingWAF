//! Built-in OAuth2 provider plugin.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oauth2::basic::{
    BasicClient, BasicErrorResponse, BasicTokenResponse, BasicTokenType,
};
use oauth2::{
    AsyncHttpClient, AuthType, AuthUrl, AuthorizationCode, ClientId,
    ClientSecret, CsrfToken, HttpRequest, HttpResponse, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, RequestTokenError, Scope, TokenResponse,
    TokenUrl,
};
use serde_json::{json, Map, Value};

use super::{
    AuthProviderPlugin, ExternalIdentity, LoginCallbackContext, LoginStart,
    PluginFieldInfo, StartLoginContext,
};
use crate::net_policy;

const KIND: &str = "oauth2";
const MAX_URL_LEN: usize = 1024;
const MAX_CLIENT_ID_LEN: usize = 255;
const MAX_CLIENT_SECRET_LEN: usize = 1024;
const MAX_SCOPES: usize = 32;
const MAX_SCOPE_LEN: usize = 128;
const DEFAULT_SCOPES: [&str; 3] = ["openid", "email", "profile"];
const SECRET_FIELDS: [&str; 1] = ["client_secret"];
const MAX_RESPONSE_BYTES: usize = 1_048_576;

pub struct OAuth2Plugin;

impl OAuth2Plugin {
    fn parse_provider_config(config: &Value) -> Result<Value, String> {
        let obj = config
            .as_object()
            .ok_or_else(|| "config must be a JSON object".to_string())?;
        reject_unknown_keys(
            obj,
            &[
                "issuer",
                "authorization_endpoint",
                "token_endpoint",
                "userinfo_endpoint",
                "allow_private_network",
                "allow_insecure_http",
            ],
        )?;
        let allow_private = optional_bool(obj, "allow_private_network", false)?;
        let allow_insecure = optional_bool(obj, "allow_insecure_http", false)?;
        if allow_insecure && !allow_private {
            return Err("allow_insecure_http requires allow_private_network"
                .to_string());
        }
        let issuer = match obj.get("issuer") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(raw)) => {
                let value = raw.trim().trim_end_matches('/');
                if value.is_empty() {
                    String::new()
                } else {
                    validate_url(
                        value,
                        allow_private,
                        allow_insecure,
                        "issuer",
                    )?
                }
            },
            Some(_) => return Err("issuer must be a string".to_string()),
        };
        let authorization_endpoint = required_url(
            obj,
            "authorization_endpoint",
            allow_private,
            allow_insecure,
        )?;
        let token_endpoint =
            required_url(obj, "token_endpoint", allow_private, allow_insecure)?;
        let userinfo_endpoint = required_url(
            obj,
            "userinfo_endpoint",
            allow_private,
            allow_insecure,
        )?;
        Ok(json!({
            "issuer": issuer,
            "authorization_endpoint": authorization_endpoint,
            "token_endpoint": token_endpoint,
            "userinfo_endpoint": userinfo_endpoint,
            "allow_private_network": allow_private,
            "allow_insecure_http": allow_insecure,
        }))
    }

    fn parse_binding_config(config: &Value) -> Result<Value, String> {
        let obj = config
            .as_object()
            .ok_or_else(|| "config must be a JSON object".to_string())?;
        reject_unknown_keys(
            obj,
            &[
                "client_id",
                "scopes",
                "subject_claim",
                "email_claim",
                "name_claim",
                "extra_claims",
            ],
        )?;
        let client_id = obj
            .get("client_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "client_id is required".to_string())?;
        if client_id.len() > MAX_CLIENT_ID_LEN {
            return Err(format!(
                "client_id must be at most {MAX_CLIENT_ID_LEN} characters"
            ));
        }
        let scopes = match obj.get("scopes") {
            None | Some(Value::Null) => DEFAULT_SCOPES
                .iter()
                .map(|scope| scope.to_string())
                .collect(),
            Some(value) => normalize_scopes(value)?,
        };
        let subject_claim = optional_claim_name(obj, "subject_claim", "sub")?;
        let email_claim = optional_claim_name(obj, "email_claim", "email")?;
        let name_claim = optional_claim_name(obj, "name_claim", "name")?;
        let extra_claims = normalize_extra_claims(obj.get("extra_claims"))?;
        Ok(json!({
            "client_id": client_id,
            "scopes": scopes,
            "subject_claim": subject_claim,
            "email_claim": email_claim,
            "name_claim": name_claim,
            "extra_claims": extra_claims,
        }))
    }

    fn validate_secrets(
        secrets: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        for key in secrets.keys() {
            if !SECRET_FIELDS.contains(&key.as_str()) {
                return Err(format!("unknown secret field '{key}' for oauth2"));
            }
        }
        if let Some(secret) = secrets.get("client_secret") {
            if secret.len() > MAX_CLIENT_SECRET_LEN {
                return Err(format!(
                    "client_secret must be at most {MAX_CLIENT_SECRET_LEN} characters"
                ));
            }
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl AuthProviderPlugin for OAuth2Plugin {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn display_name(&self) -> &'static str {
        "OAuth 2.0"
    }

    fn fields(&self) -> Vec<PluginFieldInfo> {
        vec![
            PluginFieldInfo {
                key: "issuer",
                scope: "provider",
                input: "text",
                required: false,
                secret: false,
                default: None,
            },
            PluginFieldInfo {
                key: "authorization_endpoint",
                scope: "provider",
                input: "text",
                required: true,
                secret: false,
                default: None,
            },
            PluginFieldInfo {
                key: "token_endpoint",
                scope: "provider",
                input: "text",
                required: true,
                secret: false,
                default: None,
            },
            PluginFieldInfo {
                key: "userinfo_endpoint",
                scope: "provider",
                input: "text",
                required: true,
                secret: false,
                default: None,
            },
            PluginFieldInfo {
                key: "allow_private_network",
                scope: "provider",
                input: "boolean",
                required: false,
                secret: false,
                default: Some(json!(false)),
            },
            PluginFieldInfo {
                key: "allow_insecure_http",
                scope: "provider",
                input: "boolean",
                required: false,
                secret: false,
                default: Some(json!(false)),
            },
            PluginFieldInfo {
                key: "client_id",
                scope: "binding",
                input: "text",
                required: true,
                secret: false,
                default: None,
            },
            PluginFieldInfo {
                key: "client_secret",
                scope: "binding",
                input: "text",
                required: false,
                secret: true,
                default: None,
            },
            PluginFieldInfo {
                key: "scopes",
                scope: "binding",
                input: "scopes",
                required: false,
                secret: false,
                default: Some(json!(DEFAULT_SCOPES)),
            },
            PluginFieldInfo {
                key: "subject_claim",
                scope: "binding",
                input: "text",
                required: false,
                secret: false,
                default: Some(json!("sub")),
            },
            PluginFieldInfo {
                key: "email_claim",
                scope: "binding",
                input: "text",
                required: false,
                secret: false,
                default: Some(json!("email")),
            },
            PluginFieldInfo {
                key: "name_claim",
                scope: "binding",
                input: "text",
                required: false,
                secret: false,
                default: Some(json!("name")),
            },
            PluginFieldInfo {
                key: "extra_claims",
                scope: "binding",
                input: "text_list",
                required: false,
                secret: false,
                default: Some(json!([])),
            },
        ]
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        &SECRET_FIELDS
    }

    fn validate_provider_config(
        &self,
        config: &Value,
    ) -> Result<Value, String> {
        Self::parse_provider_config(config)
    }

    fn validate_binding_config(
        &self,
        config: &Value,
        secrets: &BTreeMap<String, String>,
    ) -> Result<Value, String> {
        Self::validate_secrets(secrets)?;
        Self::parse_binding_config(config)
    }

    async fn test_connection(
        &self,
        provider_config: &Value,
        binding_config: Option<&Value>,
        secrets: Option<&BTreeMap<String, String>>,
    ) -> Result<Value, String> {
        let provider = Self::parse_provider_config(provider_config)?;
        if let Some(config) = binding_config {
            Self::parse_binding_config(config)?;
        }
        if let Some(secrets) = secrets {
            Self::validate_secrets(secrets)?;
        }
        let authorization_endpoint = provider["authorization_endpoint"]
            .as_str()
            .unwrap_or_default();
        let allow_private =
            provider["allow_private_network"].as_bool().unwrap_or(false);
        let client = http_client(allow_private)?;
        let response = client
            .get(authorization_endpoint)
            .send()
            .await
            .map_err(|err| format!("OAuth2 connection failed: {err}"))?;
        let status = response.status();
        if status.as_u16() == 404 || status.is_server_error() {
            return Err(format!(
                "authorization endpoint returned HTTP {}",
                status.as_u16()
            ));
        }
        Ok(json!({
            "authorization_endpoint": provider["authorization_endpoint"],
            "token_endpoint": provider["token_endpoint"],
            "userinfo_endpoint": provider["userinfo_endpoint"],
            "check": "authorization_endpoint_reachability",
            "reachable": true,
            "status": status.as_u16(),
        }))
    }

    async fn start_login(
        &self,
        provider_config: &Value,
        binding_config: &Value,
        secrets: &BTreeMap<String, String>,
        ctx: &StartLoginContext<'_>,
    ) -> Result<LoginStart, String> {
        let provider = Self::parse_provider_config(provider_config)?;
        Self::validate_secrets(secrets)?;
        let binding = Self::parse_binding_config(binding_config)?;
        let client = build_oauth2_client(
            &provider,
            &binding,
            None,
            ctx.redirect_uri,
            AuthType::BasicAuth,
        )?;
        let (pkce_challenge, pkce_verifier) =
            PkceCodeChallenge::new_random_sha256();
        let mut auth_request = client
            .authorize_url(|| CsrfToken::new(ctx.state.to_string()))
            .set_pkce_challenge(pkce_challenge);
        if let Some(scopes) = binding["scopes"].as_array() {
            for scope in scopes.iter().filter_map(Value::as_str) {
                auth_request =
                    auth_request.add_scope(Scope::new(scope.to_string()));
            }
        }
        let (auth_url, _csrf) = auth_request.url();
        Ok(LoginStart {
            redirect_url: auth_url.to_string(),
            pkce_verifier: Some(pkce_verifier.secret().to_string()),
        })
    }

    async fn complete_login(
        &self,
        provider_config: &Value,
        binding_config: &Value,
        secrets: &BTreeMap<String, String>,
        ctx: &LoginCallbackContext<'_>,
    ) -> Result<ExternalIdentity, String> {
        let provider = Self::parse_provider_config(provider_config)?;
        Self::validate_secrets(secrets)?;
        let binding = Self::parse_binding_config(binding_config)?;
        let client_secret = secrets
            .get("client_secret")
            .map(String::as_str)
            .filter(|secret| !secret.is_empty());
        let userinfo_endpoint =
            provider["userinfo_endpoint"].as_str().unwrap_or_default();
        let allow_private =
            provider["allow_private_network"].as_bool().unwrap_or(false);
        let http = http_client(allow_private)?;
        let oauth_http = PolicyHttpClient::new(http.clone());
        let client = build_oauth2_client(
            &provider,
            &binding,
            client_secret,
            ctx.redirect_uri,
            AuthType::BasicAuth,
        )?;
        let token_result =
            exchange_oauth2_code(&client, &oauth_http, ctx).await;
        let token = match token_result {
            Ok(token) => token,
            Err(error) => {
                let status = oauth_http.last_status();
                if client_secret.is_some()
                    && is_invalid_client_error(&error, status)
                {
                    let fallback_client = build_oauth2_client(
                        &provider,
                        &binding,
                        client_secret,
                        ctx.redirect_uri,
                        AuthType::RequestBody,
                    )?;
                    exchange_oauth2_code(&fallback_client, &oauth_http, ctx)
                        .await
                        .map_err(|retry_error| {
                            oauth2_token_error(
                                &retry_error,
                                oauth_http.last_status(),
                            )
                        })?
                } else {
                    return Err(oauth2_token_error(&error, status));
                }
            },
        };
        if token.token_type() != &BasicTokenType::Bearer {
            return Err(format!(
                "OAuth2 token response has unsupported token_type: {}",
                token.token_type().as_ref()
            ));
        }
        let access_token = token.access_token().secret();
        let response = http
            .get(userinfo_endpoint)
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|_| "OAuth2 userinfo request failed".to_string())?;
        if !response.status().is_success() {
            return Err(format!(
                "OAuth2 userinfo endpoint returned HTTP {}",
                response.status().as_u16()
            ));
        }
        let userinfo_bytes = limited_body(response)
            .await
            .map_err(|_| "OAuth2 userinfo response is invalid".to_string())?;
        let userinfo: Value = serde_json::from_slice(&userinfo_bytes)
            .map_err(|_| "OAuth2 userinfo response is not JSON".to_string())?;
        let Some(claims_obj) = userinfo.as_object() else {
            return Err("OAuth2 userinfo response is not an object".to_string());
        };
        let subject_claim = binding["subject_claim"].as_str().unwrap_or("sub");
        let email_claim = binding["email_claim"].as_str().unwrap_or("email");
        let name_claim = binding["name_claim"].as_str().unwrap_or("name");
        let subject =
            claim_string(claims_obj, subject_claim).ok_or_else(|| {
                "OAuth2 userinfo response has no subject claim".to_string()
            })?;
        let email = claim_string(claims_obj, email_claim);
        let name = claim_string(claims_obj, name_claim);
        let mut claims = Map::new();
        if let Some(extra_claims) = binding["extra_claims"].as_array() {
            for claim in extra_claims.iter().filter_map(Value::as_str) {
                if let Some(value) = claims_obj.get(claim) {
                    claims.insert(claim.to_string(), value.clone());
                }
            }
        }
        claims.insert("sub".to_string(), Value::String(subject.clone()));
        if let Some(email) = email.as_ref() {
            claims.insert("email".to_string(), Value::String(email.clone()));
        }
        if let Some(name) = name.as_ref() {
            claims.insert("name".to_string(), Value::String(name.clone()));
        }
        Ok(ExternalIdentity {
            subject,
            issuer: Some(provider_issuer(&provider)),
            email,
            name,
            claims,
        })
    }
}

type OAuth2Client = BasicClient<
    oauth2::EndpointSet,
    oauth2::EndpointNotSet,
    oauth2::EndpointNotSet,
    oauth2::EndpointNotSet,
    oauth2::EndpointSet,
>;

#[derive(Debug)]
struct OAuth2HttpError(String);

impl std::fmt::Display for OAuth2HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OAuth2HttpError {}

struct PolicyHttpClient {
    client: reqwest::Client,
    last_status: Arc<Mutex<Option<reqwest::StatusCode>>>,
}

impl PolicyHttpClient {
    fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            last_status: Arc::new(Mutex::new(None)),
        }
    }

    fn last_status(&self) -> Option<reqwest::StatusCode> {
        *self
            .last_status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn set_last_status(&self, status: Option<reqwest::StatusCode>) {
        *self
            .last_status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = status;
    }

    async fn execute(
        &self,
        request: HttpRequest,
    ) -> Result<HttpResponse, OAuth2HttpError> {
        self.set_last_status(None);
        let method =
            reqwest::Method::from_bytes(request.method().as_str().as_bytes())
                .map_err(|_| {
                OAuth2HttpError("OAuth2 request method invalid".into())
            })?;
        let url =
            reqwest::Url::parse(&request.uri().to_string()).map_err(|_| {
                OAuth2HttpError("OAuth2 request URL invalid".into())
            })?;
        let mut builder = self.client.request(method, url);
        for (name, value) in request.headers() {
            let header_name = reqwest::header::HeaderName::from_bytes(
                name.as_str().as_bytes(),
            )
            .map_err(|_| {
                OAuth2HttpError("OAuth2 request header invalid".into())
            })?;
            let header_value =
                reqwest::header::HeaderValue::from_bytes(value.as_bytes())
                    .map_err(|_| {
                        OAuth2HttpError("OAuth2 request header invalid".into())
                    })?;
            builder = builder.header(header_name, header_value);
        }
        let response =
            builder
                .body(request.into_body())
                .send()
                .await
                .map_err(|err| {
                    OAuth2HttpError(format!("OAuth2 request failed: {err}"))
                })?;
        let status = response.status();
        self.set_last_status(Some(status));
        let mut headers = oauth2::http::HeaderMap::new();
        for (name, value) in response.headers() {
            let header_name =
                oauth2::http::HeaderName::from_bytes(name.as_str().as_bytes())
                    .map_err(|_| {
                        OAuth2HttpError("OAuth2 response header invalid".into())
                    })?;
            let header_value =
                oauth2::http::HeaderValue::from_bytes(value.as_bytes())
                    .map_err(|_| {
                        OAuth2HttpError("OAuth2 response header invalid".into())
                    })?;
            headers.append(header_name, header_value);
        }
        let body = limited_oauth_response_body(response).await?;
        let mut output = HttpResponse::new(body);
        *output.status_mut() =
            oauth2::http::StatusCode::from_u16(status.as_u16()).map_err(
                |_| OAuth2HttpError("OAuth2 response status invalid".into()),
            )?;
        *output.headers_mut() = headers;
        Ok(output)
    }
}

impl<'c> AsyncHttpClient<'c> for PolicyHttpClient {
    type Error = OAuth2HttpError;
    type Future = Pin<
        Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + 'c>,
    >;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move { self.execute(request).await })
    }
}

async fn limited_oauth_response_body(
    mut response: reqwest::Response,
) -> Result<Vec<u8>, OAuth2HttpError> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        OAuth2HttpError(format!("OAuth2 response read failed: {err}"))
    })? {
        if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(OAuth2HttpError("OAuth2 response is too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn build_oauth2_client(
    provider: &Value,
    binding: &Value,
    client_secret: Option<&str>,
    redirect_uri: &str,
    auth_type: AuthType,
) -> Result<OAuth2Client, String> {
    let authorization_endpoint = provider["authorization_endpoint"]
        .as_str()
        .unwrap_or_default();
    let token_endpoint =
        provider["token_endpoint"].as_str().unwrap_or_default();
    let client_id = binding["client_id"].as_str().unwrap_or_default();
    let auth_url = AuthUrl::new(authorization_endpoint.to_string())
        .map_err(|_| "Invalid OAuth2 authorization endpoint".to_string())?;
    let token_url = TokenUrl::new(token_endpoint.to_string())
        .map_err(|_| "Invalid OAuth2 token endpoint".to_string())?;
    let redirect_url = RedirectUrl::new(redirect_uri.to_string())
        .map_err(|_| "Invalid OAuth2 redirect URI".to_string())?;
    let client = BasicClient::new(ClientId::new(client_id.to_string()))
        .set_auth_uri(auth_url)
        .set_token_uri(token_url)
        .set_redirect_uri(redirect_url)
        .set_auth_type(auth_type);
    let client = match client_secret.filter(|secret| !secret.is_empty()) {
        Some(secret) => {
            client.set_client_secret(ClientSecret::new(secret.to_string()))
        },
        None => client,
    };
    Ok(client)
}

async fn exchange_oauth2_code(
    client: &OAuth2Client,
    http: &PolicyHttpClient,
    ctx: &LoginCallbackContext<'_>,
) -> Result<
    BasicTokenResponse,
    RequestTokenError<OAuth2HttpError, BasicErrorResponse>,
> {
    client
        .exchange_code(AuthorizationCode::new(ctx.code.to_string()))
        .set_pkce_verifier(PkceCodeVerifier::new(ctx.pkce_verifier.to_string()))
        .request_async(http)
        .await
}

fn is_invalid_client_error(
    error: &RequestTokenError<OAuth2HttpError, BasicErrorResponse>,
    status: Option<reqwest::StatusCode>,
) -> bool {
    let Some(status) = status else {
        return false;
    };
    let error_code = match error {
        RequestTokenError::ServerResponse(response) => {
            Some(response.error().as_ref())
        },
        _ => None,
    };
    allows_client_secret_post_fallback(status, error_code)
}

fn oauth2_token_error(
    error: &RequestTokenError<OAuth2HttpError, BasicErrorResponse>,
    status: Option<reqwest::StatusCode>,
) -> String {
    match error {
        RequestTokenError::ServerResponse(response) => {
            let code = response.error().as_ref();
            match status {
                Some(status) => token_http_error(status, Some(code)),
                None => {
                    format!("OAuth2 token endpoint returned an error ({code})")
                },
            }
        },
        RequestTokenError::Request(err) => {
            format!("OAuth2 token request failed: {err}")
        },
        RequestTokenError::Parse(err, _) => {
            format!("OAuth2 token response is invalid: {err}")
        },
        RequestTokenError::Other(message) => {
            format!("OAuth2 token request failed: {message}")
        },
    }
}

fn allows_client_secret_post_fallback(
    status: reqwest::StatusCode,
    error_code: Option<&str>,
) -> bool {
    matches!(status.as_u16(), 400 | 401) && error_code == Some("invalid_client")
}

fn token_http_error(
    status: reqwest::StatusCode,
    error_code: Option<&str>,
) -> String {
    match error_code {
        Some(code) => format!(
            "OAuth2 token endpoint returned HTTP {} ({code})",
            status.as_u16()
        ),
        None => {
            format!("OAuth2 token endpoint returned HTTP {}", status.as_u16())
        },
    }
}

fn provider_issuer(provider: &Value) -> String {
    let configured = provider["issuer"].as_str().unwrap_or_default().trim();
    if !configured.is_empty() {
        return configured.to_string();
    }
    provider["authorization_endpoint"]
        .as_str()
        .and_then(|raw| url::Url::parse(raw).ok())
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or_default()
}

fn http_client(allow_private: bool) -> Result<reqwest::Client, String> {
    net_policy::build_http_client(allow_private, Duration::from_secs(10))
}

async fn limited_body(
    mut response: reqwest::Response,
) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "response read failed".to_string())?
    {
        if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err("response is too large".to_string());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn claim_string(claims: &Map<String, Value>, key: &str) -> Option<String> {
    claims
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn reject_unknown_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
) -> Result<(), String> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown config field '{key}'"));
        }
    }
    Ok(())
}

fn optional_bool(
    obj: &Map<String, Value>,
    key: &str,
    default: bool,
) -> Result<bool, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(format!("{key} must be a boolean")),
    }
}

fn required_url(
    obj: &Map<String, Value>,
    key: &str,
    allow_private: bool,
    allow_insecure: bool,
) -> Result<String, String> {
    let raw = obj
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("{key} is required"))?;
    validate_url(raw, allow_private, allow_insecure, key)
}

fn validate_url(
    raw: &str,
    allow_private: bool,
    allow_insecure: bool,
    label: &str,
) -> Result<String, String> {
    if raw.is_empty() || raw.len() > MAX_URL_LEN {
        return Err(format!("{label} must be 1-{MAX_URL_LEN} characters"));
    }
    if crate::auth::oidc_http::raw_url_has_whitespace_or_control(raw) {
        return Err(format!("{label} must be an absolute http(s) URL"));
    }
    let url = url::Url::parse(raw)
        .map_err(|_| format!("{label} must be an absolute http(s) URL"))?;
    let scheme = url.scheme();
    if scheme != "https" && !(allow_insecure && scheme == "http") {
        return Err(format!(
            "{label} must use https; http requires allow_insecure_http"
        ));
    }
    if crate::auth::oidc_http::url_has_userinfo(raw, &url) {
        return Err(format!("{label} must not contain credentials"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(format!("{label} must not contain a query or fragment"));
    }
    let host = url
        .host_str()
        .ok_or_else(|| format!("{label} has no host"))?;
    validate_host(host, allow_private, label)?;
    Ok(raw.to_string())
}

fn validate_host(
    host: &str,
    allow_private: bool,
    label: &str,
) -> Result<(), String> {
    net_policy::validate_host_literal(host, allow_private, label)
}

fn normalize_scopes(value: &Value) -> Result<Vec<String>, String> {
    let Some(items) = value.as_array() else {
        return Err("scopes must be an array of strings".to_string());
    };
    if items.len() > MAX_SCOPES {
        return Err(format!("at most {MAX_SCOPES} scopes are supported"));
    }
    let mut scopes: Vec<String> = vec!["openid".to_string()];
    for item in items {
        let Some(raw) = item.as_str() else {
            return Err("scopes must be an array of strings".to_string());
        };
        let scope = raw.trim();
        if scope.is_empty() {
            continue;
        }
        if scope.len() > MAX_SCOPE_LEN {
            return Err(format!(
                "scope must be at most {MAX_SCOPE_LEN} characters"
            ));
        }
        if !crate::auth::oidc::is_valid_scope_token(scope) {
            return Err(format!(
                "scope '{scope}' must be a valid scope token (no whitespace or invalid characters)"
            ));
        }
        if !scopes.contains(&scope.to_string()) {
            scopes.push(scope.to_string());
        }
    }
    Ok(scopes)
}

fn normalize_extra_claims(
    value: Option<&Value>,
) -> Result<Vec<String>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let Some(items) = value.as_array() else {
        return Err("extra_claims must be an array of strings".to_string());
    };
    if items.len() > 64 {
        return Err("at most 64 extra_claims are supported".to_string());
    }
    let mut claims = Vec::new();
    for item in items {
        let Some(raw) = item.as_str() else {
            return Err("extra_claims must be an array of strings".to_string());
        };
        let claim = raw.trim();
        if claim.is_empty() {
            continue;
        }
        let claim =
            crate::auth_center::validate_claim_name(claim, "extra claim")?;
        if !claims.contains(&claim) {
            claims.push(claim);
        }
    }
    Ok(claims)
}

fn optional_claim_name(
    obj: &Map<String, Value>,
    key: &str,
    default: &str,
) -> Result<String, String> {
    let value = match obj.get(key) {
        None | Some(Value::Null) => default.to_string(),
        Some(Value::String(raw)) => raw.trim().to_string(),
        Some(_) => return Err(format!("{key} must be a string")),
    };
    crate::auth_center::validate_claim_name(&value, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plugin() -> OAuth2Plugin {
        OAuth2Plugin
    }

    fn provider() -> Value {
        json!({
            "authorization_endpoint": "https://idp.example.com/authorize",
            "token_endpoint": "https://idp.example.com/token",
            "userinfo_endpoint": "https://idp.example.com/userinfo",
        })
    }

    async fn spawn_oauth2_unit_stub(app: axum::Router) -> String {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    async fn oauth2_complete(base: &str) -> Result<ExternalIdentity, String> {
        let provider = json!({
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "userinfo_endpoint": format!("{base}/userinfo"),
            "allow_private_network": true,
            "allow_insecure_http": true,
        });
        let binding = json!({
            "client_id": "client",
            "scopes": ["openid"],
            "subject_claim": "sub",
            "email_claim": "email",
            "name_claim": "name",
            "extra_claims": [],
        });
        let secrets = BTreeMap::from([(
            "client_secret".to_string(),
            "secret".to_string(),
        )]);
        let ctx = LoginCallbackContext {
            code: "code",
            redirect_uri: "https://cb.example.com/callback",
            nonce: "nonce",
            pkce_verifier: "verifier",
        };
        plugin()
            .complete_login(&provider, &binding, &secrets, &ctx)
            .await
    }

    #[tokio::test]
    async fn token_429_and_500_do_not_fallback_to_client_secret_post() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        use axum::http::StatusCode;
        use axum::routing::post;
        use axum::{Json, Router};

        for status in [
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            let attempts = Arc::new(AtomicUsize::new(0));
            let attempts_handler = attempts.clone();
            let app = Router::new().route(
                "/token",
                post(move || {
                    let attempts = attempts_handler.clone();
                    async move {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        (status, Json(json!({"error": "server_error"})))
                    }
                }),
            );
            let base = spawn_oauth2_unit_stub(app).await;
            let err = oauth2_complete(&base).await.unwrap_err();
            assert!(
                err.contains(&format!("HTTP {}", status.as_u16())),
                "unexpected error: {err}"
            );
            assert_eq!(
                attempts.load(Ordering::SeqCst),
                1,
                "token request must not be retried with client_secret_post"
            );
        }
    }

    #[tokio::test]
    async fn oversized_userinfo_response_is_rejected() {
        use axum::http::StatusCode;
        use axum::routing::{get, post};
        use axum::{Json, Router};

        let app = Router::new()
            .route(
                "/token",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "access_token": "token",
                            "token_type": "Bearer"
                        })),
                    )
                }),
            )
            .route(
                "/userinfo",
                get(|| async {
                    let blob = "x".repeat(1_100_000);
                    (
                        StatusCode::OK,
                        Json(json!({"sub": "alice", "blob": blob})),
                    )
                }),
            );
        let base = spawn_oauth2_unit_stub(app).await;
        let err = oauth2_complete(&base).await.unwrap_err();
        assert!(err.contains("userinfo"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn missing_mapped_claims_drop_raw_standard_claims_and_keep_only_extra_claims(
    ) {
        use axum::http::StatusCode;
        use axum::routing::{get, post};
        use axum::{Json, Router};

        let app = Router::new()
            .route(
                "/token",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "access_token": "token",
                            "token_type": "Bearer"
                        })),
                    )
                }),
            )
            .route(
                "/userinfo",
                get(|| async {
                    Json(json!({
                        "id": "alice",
                        "email": "raw-user@example.com",
                        "email_verified": true,
                        "name": "Raw User Name",
                        "corp_email": "",
                        "display_name": "   ",
                        "groups": ["staff"],
                        "secret": "not-for-downstream",
                    }))
                }),
            );
        let base = spawn_oauth2_unit_stub(app).await;
        let provider = json!({
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "userinfo_endpoint": format!("{base}/userinfo"),
            "allow_private_network": true,
            "allow_insecure_http": true,
        });
        let binding = json!({
            "client_id": "client",
            "scopes": ["openid", "email", "profile"],
            "subject_claim": "id",
            "email_claim": "corp_email",
            "name_claim": "display_name",
            "extra_claims": ["groups"],
        });
        let secrets = BTreeMap::from([(
            "client_secret".to_string(),
            "secret".to_string(),
        )]);
        let ctx = LoginCallbackContext {
            code: "code",
            redirect_uri: "https://cb.example.com/callback",
            nonce: "nonce",
            pkce_verifier: "verifier",
        };
        let identity = plugin()
            .complete_login(&provider, &binding, &secrets, &ctx)
            .await
            .unwrap();
        assert_eq!(identity.subject, "alice");
        assert!(identity.email.is_none());
        assert!(identity.name.is_none());
        assert_eq!(identity.claims["sub"], "alice");
        assert_eq!(identity.claims["groups"], json!(["staff"]));
        assert!(!identity.claims.contains_key("email"));
        assert!(!identity.claims.contains_key("email_verified"));
        assert!(!identity.claims.contains_key("name"));
        assert!(!identity.claims.contains_key("secret"));
    }

    #[tokio::test]
    async fn mapped_claims_override_conflicting_raw_values_without_exposing_other_claims(
    ) {
        use axum::http::StatusCode;
        use axum::routing::{get, post};
        use axum::{Json, Router};

        let app = Router::new()
            .route(
                "/token",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "access_token": "token",
                            "token_type": "Bearer"
                        })),
                    )
                }),
            )
            .route(
                "/userinfo",
                get(|| async {
                    Json(json!({
                        "id": "bob",
                        "email": "raw@example.com",
                        "email_verified": true,
                        "name": "Raw Name",
                        "corp_email": "corp@example.com",
                        "display_name": "Corp Name",
                        "groups": ["staff"],
                        "phone_number": "+10000000000",
                    }))
                }),
            );
        let base = spawn_oauth2_unit_stub(app).await;
        let provider = json!({
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "userinfo_endpoint": format!("{base}/userinfo"),
            "allow_private_network": true,
            "allow_insecure_http": true,
        });
        let binding = json!({
            "client_id": "client",
            "scopes": ["openid", "email", "profile"],
            "subject_claim": "id",
            "email_claim": "corp_email",
            "name_claim": "display_name",
            "extra_claims": ["groups"],
        });
        let secrets = BTreeMap::from([(
            "client_secret".to_string(),
            "secret".to_string(),
        )]);
        let ctx = LoginCallbackContext {
            code: "code",
            redirect_uri: "https://cb.example.com/callback",
            nonce: "nonce",
            pkce_verifier: "verifier",
        };
        let identity = plugin()
            .complete_login(&provider, &binding, &secrets, &ctx)
            .await
            .unwrap();
        assert_eq!(identity.email.as_deref(), Some("corp@example.com"));
        assert_eq!(identity.name.as_deref(), Some("Corp Name"));
        assert_eq!(identity.claims["sub"], "bob");
        assert_eq!(identity.claims["email"], "corp@example.com");
        assert_eq!(identity.claims["name"], "Corp Name");
        assert_eq!(identity.claims["groups"], json!(["staff"]));
        assert!(!identity.claims.contains_key("email_verified"));
        assert!(!identity.claims.contains_key("phone_number"));
    }

    #[tokio::test]
    async fn basic_client_auth_omits_client_id_and_fallback_includes_both_credentials(
    ) {
        use std::collections::HashMap;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        };

        use axum::extract::Form;
        use axum::http::{header, HeaderMap, StatusCode};
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        let calls = Arc::new(AtomicUsize::new(0));
        let forms = Arc::new(Mutex::new(Vec::<(
            Option<String>,
            HashMap<String, String>,
        )>::new()));
        let calls_handler = calls.clone();
        let forms_handler = forms.clone();
        let app = Router::new().route(
            "/token",
            post(
                move |headers: HeaderMap,
                      Form(form): Form<HashMap<String, String>>| {
                    let calls = calls_handler.clone();
                    let forms = forms_handler.clone();
                    async move {
                        let auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_string);
                        forms.lock().unwrap().push((auth, form.clone()));
                        let attempt =
                            calls.fetch_add(1, Ordering::SeqCst);
                        if attempt == 0 {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({"error": "invalid_client"})),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "access_token": "token",
                                "token_type": "Bearer"
                            })),
                        )
                    }
                },
            ),
        );
        let app = app.route(
            "/userinfo",
            get(|| async { Json(json!({"sub": "alice"})) }),
        );
        let base = spawn_oauth2_unit_stub(app).await;
        let provider = json!({
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "userinfo_endpoint": format!("{base}/userinfo"),
            "allow_private_network": true,
            "allow_insecure_http": true,
        });
        let client_id = "client +:% 客户";
        let client_secret = "secret +:% 密码";
        let binding = json!({
            "client_id": client_id,
            "scopes": ["openid"],
            "subject_claim": "sub",
            "email_claim": "email",
            "name_claim": "name",
            "extra_claims": [],
        });
        let secrets = BTreeMap::from([(
            "client_secret".to_string(),
            client_secret.to_string(),
        )]);
        let ctx = LoginCallbackContext {
            code: "code",
            redirect_uri: "https://cb.example.com/callback",
            nonce: "nonce",
            pkce_verifier: "verifier",
        };
        let identity = plugin()
            .complete_login(&provider, &binding, &secrets, &ctx)
            .await
            .unwrap();
        assert_eq!(identity.subject, "alice");
        let recorded = forms.lock().unwrap().clone();
        assert_eq!(recorded.len(), 2);
        let encode_form = |value: &str| -> String {
            url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
        };
        let expected_auth = format!(
            "Basic {}",
            STANDARD.encode(format!(
                "{}:{}",
                encode_form(client_id),
                encode_form(client_secret)
            ))
        );
        assert_eq!(
            recorded[0].0.as_deref(),
            Some(expected_auth.as_str()),
            "first request must use HTTP Basic auth"
        );
        assert!(!recorded[0].1.contains_key("client_id"));
        assert!(!recorded[0].1.contains_key("client_secret"));
        assert_eq!(
            recorded[0].1.get("code_verifier").map(String::as_str),
            Some("verifier")
        );
        assert_eq!(
            recorded[1].0, None,
            "fallback must switch to client_secret_post"
        );
        assert_eq!(
            recorded[1].1.get("client_id").map(String::as_str),
            Some(client_id)
        );
        assert_eq!(
            recorded[1].1.get("client_secret").map(String::as_str),
            Some(client_secret)
        );
    }

    #[tokio::test]
    async fn oversized_token_response_is_rejected() {
        use axum::http::StatusCode;
        use axum::routing::post;
        use axum::{Json, Router};

        let app = Router::new().route(
            "/token",
            post(|| async {
                let blob = "x".repeat(1_100_000);
                (
                    StatusCode::OK,
                    Json(json!({
                        "access_token": blob,
                        "token_type": "Bearer"
                    })),
                )
            }),
        );
        let base = spawn_oauth2_unit_stub(app).await;
        let err = oauth2_complete(&base).await.unwrap_err();
        assert!(
            err.contains("too large") || err.contains("token request"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn token_type_must_be_bearer_case_insensitively_and_present() {
        use axum::extract::State as AxumState;
        use axum::http::StatusCode;
        use axum::routing::post;
        use axum::{Json, Router};

        for (token_type, expected_ok) in [
            (Some("Bearer"), true),
            (Some("bearer"), true),
            (Some("MAC"), false),
            (None, false),
        ] {
            let token_type = token_type.map(str::to_string);
            let app = Router::new()
                .route(
                    "/token",
                    post(
                        move |AxumState(token_type): AxumState<
                            Option<String>,
                        >| async move {
                            let mut body = json!({"access_token": "token"});
                            if let Some(token_type) = token_type {
                                body["token_type"] = json!(token_type);
                            }
                            (StatusCode::OK, Json(body))
                        },
                    ),
                )
                .with_state(token_type.clone())
                .route(
                    "/userinfo",
                    axum::routing::get(|| async {
                        Json(json!({"sub": "alice"}))
                    }),
                );
            let base = spawn_oauth2_unit_stub(app).await;
            let result = oauth2_complete(&base).await;
            if expected_ok {
                let identity = result.unwrap_or_else(|err| {
                    panic!("token_type {token_type:?} rejected: {err}")
                });
                assert_eq!(identity.subject, "alice");
            } else {
                let err = result.expect_err("unsupported token_type accepted");
                assert!(
                    err.contains("token_type")
                        || err.contains("token response"),
                    "unexpected error for {token_type:?}: {err}"
                );
            }
        }
    }

    #[test]
    fn token_fallback_only_for_explicit_invalid_client() {
        use reqwest::StatusCode;
        assert!(allows_client_secret_post_fallback(
            StatusCode::BAD_REQUEST,
            Some("invalid_client")
        ));
        assert!(allows_client_secret_post_fallback(
            StatusCode::UNAUTHORIZED,
            Some("invalid_client")
        ));
        assert!(!allows_client_secret_post_fallback(
            StatusCode::BAD_REQUEST,
            Some("invalid_grant")
        ));
        assert!(!allows_client_secret_post_fallback(
            StatusCode::TOO_MANY_REQUESTS,
            Some("invalid_client")
        ));
        assert!(!allows_client_secret_post_fallback(
            StatusCode::INTERNAL_SERVER_ERROR,
            Some("invalid_client")
        ));
        assert!(!allows_client_secret_post_fallback(
            StatusCode::BAD_REQUEST,
            None
        ));
    }

    #[test]
    fn provider_config_requires_all_endpoints_and_normalizes_defaults() {
        let config = plugin().validate_provider_config(&provider()).unwrap();
        assert_eq!(config["allow_private_network"], false);
        assert_eq!(config["allow_insecure_http"], false);
        assert_eq!(config["issuer"], "");

        let mut missing = provider();
        missing.as_object_mut().unwrap().remove("userinfo_endpoint");
        assert!(plugin()
            .validate_provider_config(&missing)
            .unwrap_err()
            .contains("userinfo_endpoint is required"));
    }

    #[test]
    fn provider_config_rejects_unsafe_endpoints() {
        let p = plugin();
        for (endpoint, expected) in [
            ("http://idp.example.com/authorize", "allow_insecure_http"),
            ("https://10.0.0.5/authorize", "private network"),
            ("https://169.254.169.254/authorize", "link-local"),
            ("https://u:p@idp.example.com/authorize", "credentials"),
            ("https://@idp.example.com/authorize", "credentials"),
            ("https://idp.example.com/authorize\nnext", "http(s) URL"),
            ("https://idp.example.com/authorize?x=1", "query"),
        ] {
            let mut config = provider();
            config["authorization_endpoint"] = json!(endpoint);
            let err = p.validate_provider_config(&config).unwrap_err();
            assert!(err.contains(expected), "{endpoint}: {err}");
        }
        let mut private = provider();
        private["authorization_endpoint"] = json!("https://10.0.0.5/authorize");
        private["allow_private_network"] = json!(true);
        assert!(p.validate_provider_config(&private).is_ok());
    }

    #[test]
    fn binding_config_supports_custom_claims_and_secret_bounds() {
        let p = plugin();
        let config = p
            .validate_binding_config(
                &json!({
                    "client_id": "client",
                    "scopes": ["read:user", "email", "email"],
                    "subject_claim": "id",
                    "extra_claims": ["groups"],
                }),
                &BTreeMap::from([(
                    "client_secret".to_string(),
                    "s3cret".to_string(),
                )]),
            )
            .unwrap();
        assert_eq!(config["client_id"], "client");
        assert_eq!(config["scopes"], json!(["openid", "read:user", "email"]));
        assert_eq!(config["subject_claim"], "id");
        assert_eq!(config["email_claim"], "email");
        assert_eq!(config["extra_claims"], json!(["groups"]));

        let mut secrets = BTreeMap::new();
        secrets.insert("client_secret".to_string(), "x".repeat(1025));
        assert!(p
            .validate_binding_config(&json!({"client_id": "client"}), &secrets)
            .unwrap_err()
            .contains("at most 1024"));
    }

    #[test]
    fn binding_config_rejects_bad_claims_and_unknown_fields() {
        let p = plugin();
        assert!(p
            .validate_binding_config(
                &json!({"client_id": "client", "subject_claim": "a b"}),
                &BTreeMap::new()
            )
            .is_err());
        assert!(p
            .validate_binding_config(
                &json!({"client_id": "client", "unknown": 1}),
                &BTreeMap::new()
            )
            .unwrap_err()
            .contains("unknown config field"));
        for scope in ["bad scope", "email\"quoted", "email\\slash", "邮箱"] {
            let err = p
                .validate_binding_config(
                    &json!({"client_id": "client", "scopes": [scope]}),
                    &BTreeMap::new(),
                )
                .unwrap_err();
            assert!(err.contains("scope"), "{scope}: {err}");
        }
        assert!(p
            .validate_binding_config(
                &json!({"client_id": "client", "extra_claims": ["bad claim"]}),
                &BTreeMap::new(),
            )
            .is_err());
    }

    #[test]
    fn provider_issuer_falls_back_to_authorization_origin() {
        let issued = provider_issuer(&json!({
            "issuer": "",
            "authorization_endpoint": "https://idp.example.com/oauth/authorize?x=1"
        }));
        assert_eq!(issued, "https://idp.example.com");
        let configured = provider_issuer(&json!({
            "issuer": "https://issuer.example.com",
            "authorization_endpoint": "https://idp.example.com/authorize"
        }));
        assert_eq!(configured, "https://issuer.example.com");
    }
    #[test]
    fn binding_scope_and_claim_names_use_shared_validation() {
        let p = plugin();
        let config = p
            .validate_binding_config(
                &json!({
                    "client_id": "client",
                    "scopes": ["boundary!#[]~", "api://foo.bar/baz"],
                    "subject_claim": "id",
                    "extra_claims": ["groups", "custom:claim"]
                }),
                &BTreeMap::new(),
            )
            .unwrap();
        assert_eq!(
            config["scopes"],
            json!(["openid", "boundary!#[]~", "api://foo.bar/baz"])
        );
        assert_eq!(config["extra_claims"], json!(["groups", "custom:claim"]));
        assert!(p
            .validate_binding_config(
                &json!({"client_id": "client", "extra_claims": ["bad\nclaim"]}),
                &BTreeMap::new(),
            )
            .is_err());
    }
}
