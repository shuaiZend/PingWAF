//! OpenID Connect relying-party client used by console, portal and the
//! unified authentication platform's external OIDC plugin.
//!
//! Protocol work (discovery, authorization URL/PKCE, token exchange, JWKS
//! parsing and ID token verification) is delegated to `openidconnect`; all
//! outbound requests go through the shared controlled HTTP client in
//! `auth/oidc_http.rs` so `net_policy` remains the single egress boundary.
//! State/nonce/PKCE storage and PingWAF-specific claim checks stay here and in
//! the caller-owned login state tables.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreIdToken, CoreJsonWebKeySet,
    CoreJwsSigningAlgorithm, CoreTokenResponse,
};
use openidconnect::{
    AuthType, AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken,
    EndpointNotSet, EndpointSet, IdTokenVerifier, IssuerUrl, JsonWebKeySetUrl,
    Nonce, OAuth2TokenResponse as OAuth2Response, PkceCodeChallenge,
    PkceCodeVerifier, ProviderMetadataWithLogout, RedirectUrl,
    RequestTokenError, Scope, StandardErrorResponse,
    TokenResponse as OpenIdTokenResponse, TokenUrl,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use url::Url;

use super::oidc_http::{OidcHttpClient, OidcHttpOperation, OidcHttpPolicy};
use crate::models::console_oidc_provider;

const CLOCK_SKEW_SECONDS: i64 = 60;
const ALLOWED_ID_TOKEN_ALGS: [CoreJwsSigningAlgorithm; 3] = [
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
    CoreJwsSigningAlgorithm::EcdsaP256Sha256,
    CoreJwsSigningAlgorithm::RsaSsaPssSha256,
];

type OidcTokenError = RequestTokenError<
    super::oidc_http::OidcHttpError,
    StandardErrorResponse<openidconnect::core::CoreErrorResponseType>,
>;

type OidcExchangeClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointSet,
    EndpointNotSet,
>;

type OidcDiscoveryError =
    openidconnect::DiscoveryError<super::oidc_http::OidcHttpError>;

fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut parts = vec![error.to_string()];
    let mut source = error.source();
    while let Some(cause) = source {
        let detail = cause.to_string();
        if !detail.is_empty()
            && !parts.iter().any(|existing| existing == &detail)
        {
            parts.push(detail);
        }
        source = cause.source();
    }
    parts.join(": ")
}

fn discovery_error_message(error: OidcDiscoveryError) -> String {
    match error {
        openidconnect::DiscoveryError::Request(source) => error_chain(&source),
        openidconnect::DiscoveryError::Validation(message)
            if message.contains("unexpected issuer URI") =>
        {
            format!(
                "{message}. OIDC issuer values must match exactly, including any trailing slash. Providers saved by older PingWAF versions may have had a trailing slash stripped; update the provider issuer to the exact issuer advertised by the provider's discovery document."
            )
        },
        other => other.to_string(),
    }
}

/// Discovery document subset used by PingWAF business callers.
#[derive(Debug, Clone, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
}

/// The provider settings needed by the OIDC client, independent of which
/// table the provider was loaded from (console or site authentication).
#[derive(Clone)]
pub struct OidcClientConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub allow_insecure_http: bool,
    /// When true, plain HTTP endpoints are accepted only on loopback hosts even
    /// if `allow_insecure_http` is enabled. Used by the legacy unified-auth
    /// portal; Console and auth-center keep their explicit insecure-HTTP
    /// escape hatch for non-loopback hosts.
    pub loopback_only_http: bool,
    /// Allows DNS answers in private/loopback ranges while still rejecting
    /// link-local/metadata and special addresses at connection time.
    pub allow_private_network: bool,
}

impl std::fmt::Debug for OidcClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcClientConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("loopback_only_http", &self.loopback_only_http)
            .field("allow_private_network", &self.allow_private_network)
            .finish()
    }
}

impl From<&console_oidc_provider::Model> for OidcClientConfig {
    fn from(provider: &console_oidc_provider::Model) -> Self {
        Self {
            issuer: provider.issuer.clone(),
            client_id: provider.client_id.clone(),
            client_secret: provider.client_secret.clone(),
            allow_insecure_http: provider.allow_insecure_http,
            loopback_only_http: false,
            allow_private_network: provider.allow_private_network,
        }
    }
}

#[derive(Debug)]
pub struct OidcError(pub String);

impl std::fmt::Display for OidcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OidcError {}

impl From<super::oidc_http::OidcHttpError> for OidcError {
    fn from(err: super::oidc_http::OidcHttpError) -> Self {
        Self(err.to_string())
    }
}

/// Validated JWKS carried across business calls. Keys whose `key_ops` do not
/// permit signature verification are filtered before openidconnect sees them.
#[derive(Clone, Debug)]
pub struct OidcJsonWebKeySet {
    inner: CoreJsonWebKeySet,
}

impl OidcJsonWebKeySet {
    pub fn from_json_str(raw: &str) -> Result<Self, OidcError> {
        let value: Value = serde_json::from_str(raw)
            .map_err(|err| OidcError(format!("invalid JWKS: {err}")))?;
        Self::from_json_value(value)
    }

    fn from_json_value(value: Value) -> Result<Self, OidcError> {
        let filtered = filter_jwks_key_ops(value)?;
        let inner: CoreJsonWebKeySet = serde_json::from_value(filtered)
            .map_err(|err| OidcError(format!("invalid JWKS: {err}")))?;
        Ok(Self { inner })
    }

    fn inner(&self) -> &CoreJsonWebKeySet {
        &self.inner
    }
}

/// Authorization URL and PKCE verifier produced by openidconnect.
#[derive(Debug, Clone)]
pub struct OidcAuthorizationRequest {
    pub url: String,
    pub pkce_verifier: String,
}

fn http_policy(config: &OidcClientConfig) -> OidcHttpPolicy {
    OidcHttpPolicy {
        allow_insecure_http: config.allow_insecure_http,
        allow_private_network: config.allow_private_network,
        loopback_only_http: config.loopback_only_http,
    }
}

fn client(config: &OidcClientConfig) -> Result<OidcHttpClient, OidcError> {
    OidcHttpClient::new(http_policy(config)).map_err(OidcError)
}

fn endpoint_ok(
    raw: &str,
    allow_insecure: bool,
    allow_private: bool,
    loopback_only_http: bool,
    label: &str,
) -> Result<Url, OidcError> {
    let policy = OidcHttpPolicy {
        allow_insecure_http: allow_insecure,
        allow_private_network: allow_private,
        loopback_only_http,
    };
    super::oidc_http::validate_endpoint_url(raw, policy, label)
        .map_err(OidcError)
}

pub(crate) fn validate_discovery_endpoints(
    config: &OidcClientConfig,
    discovery: &Discovery,
) -> Result<(), OidcError> {
    endpoint_ok(
        &discovery.authorization_endpoint,
        config.allow_insecure_http,
        config.allow_private_network,
        config.loopback_only_http,
        "authorization_endpoint",
    )?;
    endpoint_ok(
        &discovery.token_endpoint,
        config.allow_insecure_http,
        config.allow_private_network,
        config.loopback_only_http,
        "token_endpoint",
    )?;
    endpoint_ok(
        &discovery.jwks_uri,
        config.allow_insecure_http,
        config.allow_private_network,
        config.loopback_only_http,
        "jwks_uri",
    )?;
    Ok(())
}

/// Binds a Discovery document to the exact provider configuration before it
/// is used for authorization, token exchange or JWKS retrieval. This prevents
/// callers from accidentally mixing Provider A's config with Provider B's
/// endpoints.
pub(crate) fn validate_discovery(
    config: &OidcClientConfig,
    discovery: &Discovery,
) -> Result<(), OidcError> {
    if discovery.issuer != config.issuer {
        return Err(OidcError(
            "OIDC discovery issuer does not match the configured issuer".into(),
        ));
    }
    validate_discovery_endpoints(config, discovery)
}

/// Fetches and validates the provider discovery document.
pub async fn discover(
    provider: &console_oidc_provider::Model,
) -> Result<Discovery, OidcError> {
    discover_config(&OidcClientConfig::from(provider)).await
}

pub async fn discover_config(
    config: &OidcClientConfig,
) -> Result<Discovery, OidcError> {
    let http = client(config)?;
    discover_config_with_http(config, &http).await
}

async fn discover_config_with_http(
    config: &OidcClientConfig,
    http: &OidcHttpClient,
) -> Result<Discovery, OidcError> {
    endpoint_ok(
        &config.issuer,
        config.allow_insecure_http,
        config.allow_private_network,
        config.loopback_only_http,
        "issuer",
    )?;
    let issuer_url = IssuerUrl::new(config.issuer.clone())
        .map_err(|_| OidcError("OIDC issuer is not a valid URL".into()))?;
    // openidconnect 4.1.1 does not expose a metadata-only discovery API:
    // discover_async always performs one bounded JWKS fetch as well. It goes
    // through the same controlled adapter; callbacks fetch JWKS again for key
    // rotation and no cross-transaction cache is kept, so that extra request
    // is an accepted availability/latency cost of the library API.
    let metadata = ProviderMetadataWithLogout::discover_async(issuer_url, http)
        .await
        .map_err(|err| {
            OidcError(format!(
                "OIDC discovery failed: {}",
                discovery_error_message(err)
            ))
        })?;
    let discovery = Discovery {
        issuer: metadata.issuer().to_string(),
        authorization_endpoint: metadata.authorization_endpoint().to_string(),
        token_endpoint: metadata
            .token_endpoint()
            .ok_or_else(|| {
                OidcError("OIDC discovery has no token_endpoint".into())
            })?
            .to_string(),
        jwks_uri: metadata.jwks_uri().to_string(),
        end_session_endpoint: metadata
            .additional_metadata()
            .end_session_endpoint
            .as_ref()
            .map(|value| value.to_string()),
    };
    validate_discovery(config, &discovery)?;
    Ok(discovery)
}

fn is_valid_scope_token(scope: &str) -> bool {
    !scope.is_empty()
        && scope.bytes().all(|byte| {
            byte == 0x21
                || (0x23..=0x5B).contains(&byte)
                || (0x5D..=0x7E).contains(&byte)
        })
}

fn validate_redirect_uri(raw: &str) -> Result<RedirectUrl, OidcError> {
    if raw.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(OidcError("Invalid OIDC redirect URI".into()));
    }
    let url = Url::parse(raw)
        .map_err(|_| OidcError("Invalid OIDC redirect URI".into()))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(OidcError(
            "OIDC redirect URI must use http or https".into(),
        ));
    }
    let prefix = format!("{}://", url.scheme());
    let has_authority_prefix = raw
        .get(..prefix.len())
        .is_some_and(|value| value.eq_ignore_ascii_case(&prefix));
    if !has_authority_prefix {
        return Err(OidcError("Invalid OIDC redirect URI".into()));
    }
    let authority = raw
        .get(prefix.len()..)
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .unwrap_or_default();
    if authority.is_empty() {
        return Err(OidcError("Invalid OIDC redirect URI".into()));
    }
    let host = url
        .host_str()
        .ok_or_else(|| OidcError("Invalid OIDC redirect URI".into()))?;
    if url.scheme() == "http"
        && !crate::auth_center::settings::is_loopback_host(host)
    {
        return Err(OidcError(
            "OIDC redirect URI must use HTTPS unless it targets a loopback address"
                .into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(OidcError(
            "OIDC redirect URI must not include credentials".into(),
        ));
    }
    if url.fragment().is_some() {
        return Err(OidcError(
            "OIDC redirect URI must not include a fragment".into(),
        ));
    }
    RedirectUrl::new(raw.to_string())
        .map_err(|_| OidcError("Invalid OIDC redirect URI".into()))
}

/// Builds a standard OIDC authorization URL and S256 PKCE verifier using
/// openidconnect. The caller remains responsible for storing/binding `state`,
/// `nonce` and the returned verifier in its existing login state table.
pub async fn authorization_url(
    config: &OidcClientConfig,
    discovery: &Discovery,
    scopes: &[String],
    redirect_uri: &str,
    state: &str,
    nonce: &str,
) -> Result<OidcAuthorizationRequest, OidcError> {
    if config.client_id.trim().is_empty() {
        return Err(OidcError("OIDC client_id must not be empty".into()));
    }
    if state.is_empty() || nonce.is_empty() {
        return Err(OidcError("OIDC state and nonce must not be empty".into()));
    }
    validate_discovery(config, discovery)?;
    let client = build_exchange_client(
        config,
        discovery,
        redirect_uri,
        AuthType::BasicAuth,
    )?;
    let (pkce_challenge, pkce_verifier) =
        PkceCodeChallenge::new_random_sha256();
    let state_value = state.to_string();
    let nonce_value = nonce.to_string();
    let mut validated_scopes = Vec::with_capacity(scopes.len());
    for scope in scopes {
        if scope == "openid" {
            continue;
        }
        if !is_valid_scope_token(scope) {
            return Err(OidcError(
                "OIDC scope contains an invalid scope token".into(),
            ));
        }
        validated_scopes.push(scope.clone());
    }
    let mut request = client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            move || CsrfToken::new(state_value),
            move || Nonce::new(nonce_value),
        )
        .set_pkce_challenge(pkce_challenge);
    for scope in validated_scopes {
        request = request.add_scope(Scope::new(scope));
    }
    let (url, _csrf, _nonce) = request.url();
    Ok(OidcAuthorizationRequest {
        url: url.to_string(),
        pkce_verifier: pkce_verifier.secret().to_string(),
    })
}

fn build_exchange_client(
    config: &OidcClientConfig,
    discovery: &Discovery,
    redirect_uri: &str,
    auth_type: AuthType,
) -> Result<OidcExchangeClient, OidcError> {
    let issuer_url = IssuerUrl::new(config.issuer.clone())
        .map_err(|_| OidcError("OIDC issuer is not a valid URL".into()))?;
    let auth_url = AuthUrl::new(discovery.authorization_endpoint.clone())
        .map_err(|_| OidcError("Invalid OIDC authorization endpoint".into()))?;
    let token_url = TokenUrl::new(discovery.token_endpoint.clone())
        .map_err(|_| OidcError("Invalid OIDC token endpoint".into()))?;
    let redirect_url = validate_redirect_uri(redirect_uri)?;
    let mut client = CoreClient::new(
        ClientId::new(config.client_id.clone()),
        issuer_url,
        CoreJsonWebKeySet::new(Vec::new()),
    )
    .set_auth_uri(auth_url)
    .set_token_uri(token_url)
    .set_redirect_uri(redirect_url)
    .set_auth_type(auth_type);
    if !config.client_secret.is_empty() {
        client = client
            .set_client_secret(ClientSecret::new(config.client_secret.clone()));
    }
    Ok(client)
}

async fn request_token(
    client: &OidcExchangeClient,
    http: &OidcHttpOperation,
    code: &str,
    code_verifier: &str,
) -> Result<CoreTokenResponse, OidcTokenError> {
    client
        .exchange_code(AuthorizationCode::new(code.to_string()))
        .set_pkce_verifier(PkceCodeVerifier::new(code_verifier.to_string()))
        .request_async(http)
        .await
}

/// Exchanges an authorization code for tokens.
pub async fn exchange_code(
    provider: &console_oidc_provider::Model,
    discovery: &Discovery,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<Value, OidcError> {
    exchange_code_config(
        &OidcClientConfig::from(provider),
        discovery,
        code,
        redirect_uri,
        code_verifier,
    )
    .await
}

pub async fn exchange_code_config(
    config: &OidcClientConfig,
    discovery: &Discovery,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<Value, OidcError> {
    exchange_code_config_with_factory(
        config,
        discovery,
        code,
        redirect_uri,
        code_verifier,
        || OidcHttpOperation::new(http_policy(config)).map_err(OidcError),
    )
    .await
}

async fn exchange_code_config_with_factory<F>(
    config: &OidcClientConfig,
    discovery: &Discovery,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
    new_http: F,
) -> Result<Value, OidcError>
where
    F: Fn() -> Result<OidcHttpOperation, OidcError>,
{
    validate_discovery(config, discovery)?;
    let basic_client = build_exchange_client(
        config,
        discovery,
        redirect_uri,
        AuthType::BasicAuth,
    )?;
    let http = new_http()?;
    let basic_result =
        request_token(&basic_client, &http, code, code_verifier).await;
    let status = http.last_status();
    let token = match basic_result {
        Ok(token) => token,
        Err(error) => {
            if !config.client_secret.is_empty()
                && is_invalid_client_error(&error, status)
            {
                let fallback_client = build_exchange_client(
                    config,
                    discovery,
                    redirect_uri,
                    AuthType::RequestBody,
                )?;
                let http = new_http()?;
                request_token(&fallback_client, &http, code, code_verifier)
                    .await
                    .map_err(|retry_error| {
                        token_exchange_error(&retry_error, http.last_status())
                    })?
            } else {
                return Err(token_exchange_error(&error, status));
            }
        },
    };
    token_response_to_value(token)
}

fn is_invalid_client_error(
    error: &OidcTokenError,
    status: Option<u16>,
) -> bool {
    let Some(status) = status else {
        return false;
    };
    let code = match error {
        RequestTokenError::ServerResponse(response) => {
            Some(response.error().as_ref())
        },
        _ => None,
    };
    matches!(status, 400 | 401) && code == Some("invalid_client")
}

fn token_exchange_error(
    error: &OidcTokenError,
    status: Option<u16>,
) -> OidcError {
    match error {
        RequestTokenError::ServerResponse(response) => {
            let code = response.error().as_ref();
            match status {
                Some(status) => OidcError(format!(
                    "token endpoint returned HTTP {status} ({code})"
                )),
                None => OidcError(format!(
                    "token endpoint returned OAuth2 error ({code})"
                )),
            }
        },
        RequestTokenError::Request(err) => OidcError(error_chain(err)),
        RequestTokenError::Parse(_, _) => {
            OidcError("invalid token response".into())
        },
        RequestTokenError::Other(message) => {
            OidcError(format!("token request failed: {message}"))
        },
    }
}

fn token_response_to_value(
    token: CoreTokenResponse,
) -> Result<Value, OidcError> {
    let mut map = Map::new();
    map.insert(
        "access_token".to_string(),
        json!(token.access_token().secret()),
    );
    map.insert("token_type".to_string(), json!(token.token_type().as_ref()));
    if let Some(expires_in) = token.expires_in() {
        map.insert("expires_in".to_string(), json!(expires_in.as_secs()));
    }
    if let Some(refresh_token) = token.refresh_token() {
        map.insert("refresh_token".to_string(), json!(refresh_token.secret()));
    }
    if let Some(id_token) = token.id_token() {
        map.insert("id_token".to_string(), json!(id_token.to_string()));
    }
    Ok(Value::Object(map))
}

/// Fetches the provider JWKS.
pub async fn jwks(
    provider: &console_oidc_provider::Model,
    discovery: &Discovery,
) -> Result<OidcJsonWebKeySet, OidcError> {
    let config = OidcClientConfig::from(provider);
    fetch_jwks(&config, discovery).await
}

pub async fn fetch_jwks(
    config: &OidcClientConfig,
    discovery: &Discovery,
) -> Result<OidcJsonWebKeySet, OidcError> {
    validate_discovery(config, discovery)?;
    let jwks_url = endpoint_ok(
        &discovery.jwks_uri,
        config.allow_insecure_http,
        config.allow_private_network,
        config.loopback_only_http,
        "jwks_uri",
    )?;
    let policy = http_policy(config);
    let http = OidcHttpOperation::new_capturing(policy).map_err(OidcError)?;
    let jwks_url = JsonWebKeySetUrl::new(jwks_url.to_string())
        .map_err(|_| OidcError("Invalid OIDC jwks_uri".into()))?;
    let _ = CoreJsonWebKeySet::fetch_async(&jwks_url, &http)
        .await
        .map_err(|err| {
            OidcError(format!(
                "JWKS fetch failed: {}",
                discovery_error_message(err)
            ))
        })?;
    let raw = http
        .take_last_body()
        .ok_or_else(|| OidcError("JWKS response body missing".into()))?;
    let raw = String::from_utf8(raw)
        .map_err(|_| OidcError("invalid JWKS: non-UTF-8 body".into()))?;
    OidcJsonWebKeySet::from_json_str(&raw)
}

fn filter_jwks_key_ops(value: Value) -> Result<Value, OidcError> {
    let mut value = value;
    let keys = value
        .get_mut("keys")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| OidcError("invalid JWKS: missing keys".into()))?;
    let mut filtered = Vec::with_capacity(keys.len());
    for key in keys.iter() {
        if let Some(ops) = key.get("key_ops") {
            let Some(ops) = ops.as_array() else {
                return Err(OidcError(
                    "invalid JWKS: key_ops must be an array".into(),
                ));
            };
            if !ops.iter().any(|op| op.as_str() == Some("verify")) {
                continue;
            }
        }
        filtered.push(key.clone());
    }
    if let Some(obj) = value.as_object_mut() {
        obj.insert("keys".to_string(), Value::Array(filtered));
    }
    Ok(value)
}

/// Validates the ID token and returns its claims.
pub fn validate_id_token(
    provider: &console_oidc_provider::Model,
    jwks: &OidcJsonWebKeySet,
    id_token: &str,
    nonce: &str,
) -> Result<Value, OidcError> {
    validate_id_token_config(
        &OidcClientConfig::from(provider),
        jwks,
        id_token,
        nonce,
    )
}

pub fn validate_id_token_config(
    config: &OidcClientConfig,
    jwks: &OidcJsonWebKeySet,
    id_token: &str,
    nonce: &str,
) -> Result<Value, OidcError> {
    let issuer = IssuerUrl::new(config.issuer.clone())
        .map_err(|_| OidcError("OIDC issuer is not a valid URL".into()))?;
    let id_token_parsed: CoreIdToken = id_token
        .parse()
        .map_err(|_| OidcError("ID token is malformed".into()))?;
    let verifier = IdTokenVerifier::new_public_client(
        ClientId::new(config.client_id.clone()),
        issuer.clone(),
        jwks.inner().clone(),
    )
    .set_allowed_algs(ALLOWED_ID_TOKEN_ALGS)
    .set_time_fn(|| {
        chrono::Utc::now() - chrono::Duration::seconds(CLOCK_SKEW_SECONDS)
    })
    .set_issue_time_verifier_fn(|iat| {
        let limit =
            chrono::Utc::now() + chrono::Duration::seconds(CLOCK_SKEW_SECONDS);
        if iat > limit {
            Err("ID token iat is in the future".into())
        } else {
            Ok(())
        }
    })
    // PingWAF keeps its existing multi-audience policy: additional audiences
    // are accepted only when `azp` names this client (checked below).
    .set_other_audience_verifier_fn(|_| true);
    let nonce_verifier = Nonce::new(nonce.to_string());
    let _ = id_token_parsed
        .claims(&verifier, &nonce_verifier)
        .map_err(id_token_verification_error)?;
    let claims = decode_id_token_payload(id_token)?;
    validate_pingwaf_claims(config, &claims)?;
    Ok(claims)
}

fn id_token_verification_error(
    error: openidconnect::ClaimsVerificationError,
) -> OidcError {
    use openidconnect::{
        ClaimsVerificationError as E, SignatureVerificationError as S,
    };
    match error {
        E::SignatureVerification(sig) => match sig {
            S::NoMatchingKey => OidcError(
                "JWKS contains no key matching the ID token kid".into(),
            ),
            S::AmbiguousKeyId(_) => OidcError(
                "JWKS contains ambiguous or duplicate eligible keys for the ID token"
                    .into(),
            ),
            S::DisallowedAlg(message) => OidcError(format!(
                "ID token uses a disallowed algorithm: {message}"
            )),
            S::CryptoError(_) => {
                OidcError("ID token signature verification failed".into())
            },
            other => OidcError(format!(
                "ID token signature verification failed: {other}"
            )),
        },
        E::InvalidIssuer(_) => OidcError("ID token issuer mismatch".into()),
        E::InvalidAudience(message) => {
            OidcError(format!("ID token audience mismatch: {message}"))
        },
        E::Expired(message) => {
            OidcError(format!("ID token expired: {message}"))
        },
        E::InvalidNonce(_) => {
            OidcError("ID token nonce does not match".into())
        },
        other => OidcError(format!("ID token rejected: {other}")),
    }
}

fn decode_id_token_payload(id_token: &str) -> Result<Value, OidcError> {
    let mut parts = id_token.split('.');
    let _header = parts
        .next()
        .ok_or_else(|| OidcError("ID token is malformed".into()))?;
    let payload = parts
        .next()
        .ok_or_else(|| OidcError("ID token is malformed".into()))?;
    let _signature = parts
        .next()
        .ok_or_else(|| OidcError("ID token is malformed".into()))?;
    if parts.next().is_some() {
        return Err(OidcError("ID token is malformed".into()));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| OidcError("ID token payload is invalid".into()))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| OidcError("ID token payload is invalid".into()))
}

fn validate_pingwaf_claims(
    config: &OidcClientConfig,
    claims: &Value,
) -> Result<(), OidcError> {
    match claims.get("sub").and_then(Value::as_str) {
        Some(subject) if !subject.trim().is_empty() => {},
        _ => {
            return Err(OidcError(
                "ID token subject is missing or blank".into(),
            ));
        },
    }
    let issuer = claims.get("iss").and_then(Value::as_str);
    if issuer != Some(config.issuer.as_str()) {
        return Err(OidcError("ID token issuer mismatch".into()));
    }
    let now = chrono::Utc::now().timestamp();
    if let Some(nbf) = claims.get("nbf") {
        let nbf = nbf
            .as_i64()
            .ok_or_else(|| OidcError("ID token has no valid nbf".into()))?;
        if nbf > now + CLOCK_SKEW_SECONDS {
            return Err(OidcError("ID token nbf is in the future".into()));
        }
    }
    if let Some(iat) = claims.get("iat").and_then(Value::as_i64) {
        if iat > now + CLOCK_SKEW_SECONDS {
            return Err(OidcError("ID token iat is in the future".into()));
        }
    }
    let azp = claims.get("azp");
    if let Some(azp) = azp {
        if azp.as_str() != Some(config.client_id.as_str()) {
            return Err(OidcError("ID token azp does not match".into()));
        }
    }
    if let Some(aud) = claims.get("aud").and_then(Value::as_array) {
        if aud.len() > 1 && azp.is_none() {
            return Err(OidcError("ID token azp is required".into()));
        }
    }
    Ok(())
}

/// Extracts a string claim.
pub fn claim_str<'a>(claims: &'a Value, name: &str) -> Option<&'a str> {
    claims.get(name).and_then(Value::as_str)
}

/// Extracts a boolean claim.
pub fn claim_bool(claims: &Value, name: &str) -> Option<bool> {
    claims.get(name).and_then(Value::as_bool)
}

/// Reads a dotted claim path (for example `realm_access.roles`).
pub fn claim_path<'a>(claims: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = claims;
    for part in path.split('.') {
        current = current.get(part)?;
    }
    Some(current)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use axum::extract::Form;
    use axum::http::{header, StatusCode};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};

    use super::*;

    const TEST_KEY: &str =
        include_str!("../../tests/fixtures/oidc_test_key.txt");

    type RecordedRequests =
        Arc<Mutex<Vec<(Option<String>, HashMap<String, String>)>>>;

    fn provider() -> console_oidc_provider::Model {
        console_oidc_provider::Model {
            id: uuid::Uuid::new_v4(),
            name: "test".into(),
            enabled: true,
            issuer: "https://issuer.test".into(),
            client_id: "console-client".into(),
            client_secret: "secret".into(),
            scopes: json!(["openid", "email", "profile"]),
            auto_provision: false,
            allow_private_network: false,
            allow_insecure_http: false,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    fn jwks_value() -> Value {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/oidc_test_jwks.json"
        ))
        .unwrap()
    }

    fn jwks_from_value(value: Value) -> OidcJsonWebKeySet {
        OidcJsonWebKeySet::from_json_str(&value.to_string()).unwrap()
    }

    fn jwks() -> OidcJsonWebKeySet {
        jwks_from_value(jwks_value())
    }

    fn token_with(
        nonce: &str,
        audience: Value,
        mutate: impl FnOnce(&mut Value),
    ) -> String {
        let mut header = Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some("test-key".into());
        let now = chrono::Utc::now().timestamp();
        let mut claims = json!({
            "iss": "https://issuer.test",
            "aud": audience,
            "sub": "subject-1",
            "nonce": nonce,
            "email": "user@example.com",
            "email_verified": true,
            "groups": ["admins"],
            "realm_access": {"roles": ["ops"]},
            "iat": now,
            "exp": now + 300
        });
        mutate(&mut claims);
        encode(
            &header,
            &claims,
            &EncodingKey::from_rsa_pem(TEST_KEY.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    fn token(nonce: &str, audience: &str) -> String {
        token_with(nonce, json!(audience), |_| {})
    }

    fn token_with_header(
        header: Header,
        nonce: &str,
        audience: Value,
    ) -> String {
        let now = chrono::Utc::now().timestamp();
        let claims = json!({
            "iss": "https://issuer.test",
            "aud": audience,
            "sub": "subject-1",
            "nonce": nonce,
            "iat": now,
            "exp": now + 300
        });
        encode(
            &header,
            &claims,
            &EncodingKey::from_rsa_pem(TEST_KEY.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    fn discovery_for(base: &str) -> Discovery {
        Discovery {
            issuer: "https://issuer.test".into(),
            authorization_endpoint: format!("{base}/authorize"),
            token_endpoint: format!("{base}/token"),
            jwks_uri: format!("{base}/jwks"),
            end_session_endpoint: None,
        }
    }

    fn jwks_config(
        discovery: &Discovery,
        allow_private_network: bool,
        allow_insecure_http: bool,
        loopback_only_http: bool,
    ) -> OidcClientConfig {
        OidcClientConfig {
            issuer: discovery.issuer.clone(),
            client_id: "client".into(),
            client_secret: String::new(),
            allow_insecure_http,
            loopback_only_http,
            allow_private_network,
        }
    }

    fn exchange_config(
        base: &str,
        client_id: &str,
        secret: &str,
    ) -> OidcClientConfig {
        let _ = base;
        OidcClientConfig {
            issuer: "https://issuer.test".into(),
            client_id: client_id.into(),
            client_secret: secret.into(),
            allow_insecure_http: true,
            loopback_only_http: false,
            allow_private_network: true,
        }
    }

    async fn spawn_mock(app: Router) -> String {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    fn discovery_metadata(issuer: &str) -> Value {
        json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks"),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"]
        })
    }

    fn loopback_discovery_config(base: &str) -> OidcClientConfig {
        OidcClientConfig {
            issuer: base.to_string(),
            client_id: "client".into(),
            client_secret: "secret".into(),
            allow_insecure_http: true,
            loopback_only_http: false,
            allow_private_network: true,
        }
    }

    async fn spawn_discovery<F>(build_body: F) -> String
    where
        F: Fn(&str) -> String + Clone + Send + Sync + 'static,
    {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let route_base = base.clone();
        let app = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || {
                    let base = route_base.clone();
                    let build_body = build_body.clone();
                    async move {
                        let body = build_body(&base);
                        ([(header::CONTENT_TYPE, "application/json")], body)
                    }
                }),
            )
            .route(
                "/jwks",
                get(|| async {
                    (
                        [(header::CONTENT_TYPE, "application/json")],
                        jwks_value().to_string(),
                    )
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        base
    }

    fn rfc6749_basic_header(client_id: &str, secret: &str) -> String {
        let encode = |value: &str| -> String {
            url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
        };
        format!(
            "Basic {}",
            STANDARD.encode(format!(
                "{}:{}",
                encode(client_id),
                encode(secret)
            ))
        )
    }

    #[test]
    fn claim_paths_read_nested_values() {
        let claims =
            json!({"groups": ["admins"], "realm_access": {"roles": ["ops"]}});
        assert_eq!(claim_str(&claims, "groups"), None);
        assert_eq!(
            claim_path(&claims, "realm_access.roles")
                .and_then(Value::as_array)
                .map(|v| v.len()),
            Some(1)
        );
        assert_eq!(
            claim_bool(&json!({"email_verified": true}), "email_verified"),
            Some(true)
        );
        assert_eq!(claim_str(&json!({"sub": "abc"}), "sub"), Some("abc"));
    }

    #[test]
    fn endpoints_require_https_unless_insecure_is_allowed() {
        assert!(endpoint_ok(
            "https://idp.example.com/token",
            false,
            false,
            false,
            "token_endpoint"
        )
        .is_ok());
        assert!(endpoint_ok(
            "http://idp.example.com/token",
            false,
            false,
            false,
            "token_endpoint"
        )
        .is_err());
        assert!(endpoint_ok(
            "http://idp.example.com/token",
            true,
            false,
            false,
            "token_endpoint"
        )
        .is_ok());
        assert!(endpoint_ok(
            "http://idp.example.com/token",
            true,
            false,
            true,
            "token_endpoint"
        )
        .is_err());
        assert!(endpoint_ok(
            "http://127.0.0.1:8080/token",
            true,
            true,
            true,
            "token_endpoint"
        )
        .is_ok());
        assert!(endpoint_ok(
            "http://10.0.0.5:8080/token",
            true,
            true,
            true,
            "token_endpoint"
        )
        .is_err());
    }

    #[test]
    fn private_target_literals_require_private_network_opt_in() {
        for private in [
            "https://127.0.0.1/token",
            "https://10.0.0.5/token",
            "https://192.168.1.1/token",
            "https://[fd00::1]/token",
        ] {
            assert!(endpoint_ok(
                private,
                false,
                false,
                false,
                "token_endpoint"
            )
            .is_err());
        }
        assert!(endpoint_ok(
            "https://127.0.0.1/token",
            false,
            true,
            false,
            "token_endpoint"
        )
        .is_ok());
        assert!(endpoint_ok(
            "https://100.100.100.200/token",
            false,
            true,
            false,
            "token_endpoint"
        )
        .is_err());
        assert!(endpoint_ok(
            "https://[fd20:ce::254]/token",
            false,
            true,
            false,
            "token_endpoint"
        )
        .is_err());
        assert!(endpoint_ok(
            "https://user:pass@127.0.0.1/token",
            false,
            true,
            false,
            "token_endpoint"
        )
        .is_err());
    }

    #[test]
    fn discovery_endpoints_allow_http_only_for_loopback_hosts() {
        let config = OidcClientConfig {
            issuer: "http://127.0.0.1:18082".to_string(),
            client_id: "client".to_string(),
            client_secret: String::new(),
            allow_insecure_http: true,
            loopback_only_http: true,
            allow_private_network: true,
        };
        let discovery = Discovery {
            issuer: "http://127.0.0.1:18082".to_string(),
            authorization_endpoint: "http://127.0.0.1:18082/authorize".into(),
            token_endpoint: "http://127.0.0.1:18082/token".into(),
            jwks_uri: "http://127.0.0.1:18082/jwks".into(),
            end_session_endpoint: None,
        };
        assert!(validate_discovery_endpoints(&config, &discovery).is_ok());
        for (label, remote) in [
            (
                "authorization_endpoint",
                "http://attacker.example/authorize",
            ),
            ("token_endpoint", "http://attacker.example/token"),
            ("jwks_uri", "http://attacker.example/jwks"),
        ] {
            let mut mutated = discovery.clone();
            match label {
                "authorization_endpoint" => {
                    mutated.authorization_endpoint = remote.into()
                },
                "token_endpoint" => mutated.token_endpoint = remote.into(),
                _ => mutated.jwks_uri = remote.into(),
            }
            assert!(validate_discovery_endpoints(&config, &mutated).is_err());
        }
    }

    #[test]
    fn discovery_endpoints_reject_private_literals_unless_opted_in() {
        let mut config = OidcClientConfig {
            issuer: "https://idp.example.com".to_string(),
            client_id: "client".to_string(),
            client_secret: String::new(),
            allow_insecure_http: false,
            loopback_only_http: false,
            allow_private_network: false,
        };
        let discovery = Discovery {
            issuer: "https://idp.example.com".to_string(),
            authorization_endpoint: "https://idp.example.com/authorize".into(),
            token_endpoint: "https://127.0.0.1:8443/token".into(),
            jwks_uri: "https://10.0.0.5/jwks".into(),
            end_session_endpoint: None,
        };
        assert!(validate_discovery_endpoints(&config, &discovery).is_err());
        config.allow_private_network = true;
        assert!(validate_discovery_endpoints(&config, &discovery).is_ok());
    }

    #[tokio::test]
    async fn discover_rejects_private_issuer_literal_before_network() {
        let config = OidcClientConfig {
            issuer: "https://127.0.0.1:8443".to_string(),
            client_id: "client".to_string(),
            client_secret: String::new(),
            allow_insecure_http: false,
            loopback_only_http: false,
            allow_private_network: false,
        };
        let err = discover_config(&config).await.unwrap_err();
        assert!(err.0.contains("private network"));
    }

    #[test]
    fn only_strong_asymmetric_algorithms_are_allowed() {
        assert!(ALLOWED_ID_TOKEN_ALGS
            .contains(&CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256));
        assert!(ALLOWED_ID_TOKEN_ALGS
            .contains(&CoreJwsSigningAlgorithm::EcdsaP256Sha256));
        assert!(ALLOWED_ID_TOKEN_ALGS
            .contains(&CoreJwsSigningAlgorithm::RsaSsaPssSha256));
        assert!(!ALLOWED_ID_TOKEN_ALGS
            .contains(&CoreJwsSigningAlgorithm::HmacSha256));
    }

    #[tokio::test]
    async fn authorization_url_uses_s256_pkce_and_existing_state_nonce() {
        let config = OidcClientConfig {
            issuer: "https://issuer.test".into(),
            client_id: "client id".into(),
            client_secret: "secret".into(),
            allow_insecure_http: false,
            loopback_only_http: false,
            allow_private_network: false,
        };
        let discovery = Discovery {
            issuer: "https://issuer.test".into(),
            authorization_endpoint: "https://issuer.test/authorize".into(),
            token_endpoint: "https://issuer.test/token".into(),
            jwks_uri: "https://issuer.test/jwks".into(),
            end_session_endpoint: None,
        };
        let request = authorization_url(
            &config,
            &discovery,
            &["openid".into(), "email".into(), "profile".into()],
            "https://app.example.com/callback",
            "state-1",
            "nonce-1",
        )
        .await
        .unwrap();
        let url = Url::parse(&request.url).unwrap();
        let pairs: HashMap<String, String> =
            url.query_pairs().into_owned().collect();
        assert_eq!(
            pairs.get("response_type").map(String::as_str),
            Some("code")
        );
        assert_eq!(
            pairs.get("client_id").map(String::as_str),
            Some("client id")
        );
        assert_eq!(
            pairs.get("redirect_uri").map(String::as_str),
            Some("https://app.example.com/callback")
        );
        assert_eq!(pairs.get("state").map(String::as_str), Some("state-1"));
        assert_eq!(pairs.get("nonce").map(String::as_str), Some("nonce-1"));
        assert_eq!(
            pairs.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        let expected_challenge = URL_SAFE_NO_PAD
            .encode(Sha256::digest(request.pkce_verifier.as_bytes()));
        assert_eq!(
            pairs.get("code_challenge").map(String::as_str),
            Some(expected_challenge.as_str())
        );
        let scopes: Vec<&str> = pairs
            .get("scope")
            .map(|scope| scope.split(' ').collect())
            .unwrap_or_default();
        assert_eq!(
            scopes.iter().filter(|scope| **scope == "openid").count(),
            1
        );
        assert!(scopes.contains(&"email"));
        assert!(scopes.contains(&"profile"));

        let second = authorization_url(
            &config,
            &discovery,
            &["openid".into(), "email".into(), "profile".into()],
            "https://app.example.com/callback",
            "state-1",
            "nonce-1",
        )
        .await
        .unwrap();
        assert_ne!(second.pkce_verifier, request.pkce_verifier);
        let second_url = Url::parse(&second.url).unwrap();
        let second_pairs: HashMap<String, String> =
            second_url.query_pairs().into_owned().collect();
        assert_ne!(
            second_pairs.get("code_challenge"),
            pairs.get("code_challenge")
        );
    }

    #[tokio::test]
    async fn discovery_and_jwks_use_controlled_client_and_reject_malicious_metadata(
    ) {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let metadata_issuer = issuer.clone();
        let app = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || {
                    let issuer = metadata_issuer.clone();
                    async move {
                        Json(json!({
                            "issuer": issuer,
                            "authorization_endpoint": format!("{issuer}/authorize"),
                            "token_endpoint": format!("{issuer}/token"),
                            "jwks_uri": format!("{issuer}/jwks"),
                            "end_session_endpoint": format!("{issuer}/logout"),
                            "response_types_supported": ["code"],
                            "subject_types_supported": ["public"],
                            "id_token_signing_alg_values_supported": ["RS256"]
                        }))
                    }
                }),
            )
            .route(
                "/jwks",
                get(|| async {
                    let jwks = jwks_value();
                    ([(header::CONTENT_TYPE, "application/json")], jwks.to_string())
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let config = OidcClientConfig {
            issuer: issuer.clone(),
            client_id: "client".into(),
            client_secret: "secret".into(),
            allow_insecure_http: true,
            loopback_only_http: false,
            allow_private_network: true,
        };
        let discovery = discover_config(&config).await.unwrap();
        assert_eq!(discovery.issuer, issuer);
        assert_eq!(discovery.token_endpoint, format!("{issuer}/token"));
        let expected_end_session = format!("{issuer}/logout");
        assert_eq!(
            discovery.end_session_endpoint.as_deref(),
            Some(expected_end_session.as_str())
        );
        let fetched =
            fetch_jwks(&jwks_config(&discovery, true, true, false), &discovery)
                .await
                .unwrap();
        assert!(validate_id_token(
            &provider(),
            &fetched,
            &token("nonce-1", "console-client"),
            "nonce-1"
        )
        .is_ok());

        let malicious_listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let malicious_addr = malicious_listener.local_addr().unwrap();
        let malicious_issuer = format!("http://{malicious_addr}");
        let malicious_metadata_issuer = malicious_issuer.clone();
        let malicious_app = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || {
                    let issuer = malicious_metadata_issuer.clone();
                    async move {
                        Json(json!({
                            "issuer": issuer,
                            "authorization_endpoint": format!("{issuer}/authorize"),
                            "token_endpoint": "https://169.254.169.254/latest/meta-data",
                            "jwks_uri": format!("{issuer}/jwks"),
                            "response_types_supported": ["code"],
                            "subject_types_supported": ["public"],
                            "id_token_signing_alg_values_supported": ["RS256"]
                        }))
                    }
                }),
            )
            .route(
                "/jwks",
                get(|| async {
                    let jwks = jwks_value();
                    ([(header::CONTENT_TYPE, "application/json")], jwks.to_string())
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(malicious_listener, malicious_app).await;
        });
        let malicious = OidcClientConfig {
            issuer: malicious_issuer,
            ..config
        };
        let err = discover_config(&malicious).await.unwrap_err();
        assert!(err.0.contains("link-local"), "{err:?}");
    }

    #[tokio::test]
    async fn discovery_automatic_jwks_fetch_enforces_endpoint_policy() {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let metadata_issuer = issuer.clone();
        let app = Router::new().route(
            "/.well-known/openid-configuration",
            get(move || {
                let issuer = metadata_issuer.clone();
                async move {
                    Json(json!({
                        "issuer": issuer,
                        "authorization_endpoint": format!("{issuer}/authorize"),
                        "token_endpoint": format!("{issuer}/token"),
                        "jwks_uri": "http://192.0.2.1/jwks",
                        "response_types_supported": ["code"],
                        "subject_types_supported": ["public"],
                        "id_token_signing_alg_values_supported": ["RS256"]
                    }))
                }
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let config = OidcClientConfig {
            issuer,
            client_id: "client".into(),
            client_secret: "secret".into(),
            allow_insecure_http: true,
            loopback_only_http: true,
            allow_private_network: true,
        };
        let err = discover_config(&config).await.unwrap_err();
        assert!(err.0.contains("loopback HTTP"), "{err:?}");
    }

    #[tokio::test]
    async fn discovery_does_not_follow_http_redirects() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::response::Redirect;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let target =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_handler = hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = target.accept().await else {
                    break;
                };
                hits_handler.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
            }
        });
        let redirect_target = format!("http://{target_addr}/discovery");
        let app = Router::new().route(
            "/.well-known/openid-configuration",
            get(move || {
                let target = redirect_target.clone();
                async move { Redirect::to(&target) }
            }),
        );
        let base = spawn_mock(app).await;
        let config = OidcClientConfig {
            issuer: base,
            client_id: "client".into(),
            client_secret: "secret".into(),
            allow_insecure_http: true,
            loopback_only_http: false,
            allow_private_network: true,
        };
        let err = discover_config(&config).await.unwrap_err();
        assert!(err.0.contains("discovery failed"), "{err:?}");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "redirect target must not be reached"
        );
    }

    #[tokio::test]
    async fn jwks_response_size_limit_is_enforced() {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let app = Router::new().route(
            "/big-jwks",
            get(|| async {
                let body = format!(
                    "{{\"keys\":[],\"padding\":\"{}\"}}",
                    "x".repeat(1_100_000)
                );
                ([(header::CONTENT_TYPE, "application/json")], body)
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let discovery = Discovery {
            issuer: "https://issuer.test".into(),
            authorization_endpoint: format!("{base}/authorize"),
            token_endpoint: format!("{base}/token"),
            jwks_uri: format!("{base}/big-jwks"),
            end_session_endpoint: None,
        };
        let err =
            fetch_jwks(&jwks_config(&discovery, true, true, false), &discovery)
                .await
                .unwrap_err();
        assert!(
            err.0.contains("too large") || err.0.contains("JWKS fetch failed"),
            "unexpected error: {err:?}"
        );
    }

    #[tokio::test]
    async fn exchange_uses_rfc6749_basic_encoding_and_rejects_client_id_in_body(
    ) {
        let client_id = "client:with space 客户";
        let secret = "s+%:^& 密码";
        let expected_auth = rfc6749_basic_header(client_id, secret);
        let id_token = token("nonce-1", client_id);
        let id_token_for_handler = id_token.clone();
        let requests: RecordedRequests = Arc::new(Mutex::new(Vec::new()));
        let requests_handler = requests.clone();
        let expected_auth_handler = expected_auth.clone();
        let app = Router::new().route(
            "/token",
            post(
                move |headers: axum::http::HeaderMap,
                      Form(form): Form<HashMap<String, String>>| {
                    let requests = requests_handler.clone();
                    let expected_auth = expected_auth_handler.clone();
                    let id_token = id_token_for_handler.clone();
                    async move {
                        let auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_string);
                        requests.lock().unwrap().push((auth.clone(), form.clone()));
                        if auth.as_deref() != Some(expected_auth.as_str())
                            || form.contains_key("client_id")
                            || form.contains_key("client_secret")
                        {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({"error": "invalid_client"})),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "access_token": "token",
                                "token_type": "Bearer",
                                "expires_in": 300,
                                "id_token": id_token
                            })),
                        )
                    }
                },
            ),
        );
        let base = spawn_mock(app).await;
        let config = exchange_config(&base, client_id, secret);
        let discovery = discovery_for(&base);
        let tokens = exchange_code_config(
            &config,
            &discovery,
            "code-1",
            "https://app.example.com/callback",
            "verifier-1",
        )
        .await
        .unwrap();
        assert_eq!(tokens["id_token"], json!(id_token));
        let recorded = requests.lock().unwrap().clone();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0.as_deref(), Some(expected_auth.as_str()));
        assert_eq!(
            recorded[0].1.get("code_verifier").map(String::as_str),
            Some("verifier-1")
        );
    }

    #[tokio::test]
    async fn exchange_falls_back_only_once_on_invalid_client() {
        let client_id = "client:with space 客户";
        let secret = "s+%:^& 密码";
        let id_token = token("nonce-1", client_id);
        let attempts: RecordedRequests = Arc::new(Mutex::new(Vec::new()));
        let attempts_handler = attempts.clone();
        let id_token_handler = id_token.clone();
        let app = Router::new().route(
            "/token",
            post(
                move |headers: axum::http::HeaderMap,
                      Form(form): Form<HashMap<String, String>>| {
                    let attempts = attempts_handler.clone();
                    let id_token = id_token_handler.clone();
                    async move {
                        let auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_string);
                        attempts.lock().unwrap().push((auth.clone(), form.clone()));
                        if auth.is_some() {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({"error": "invalid_client"})),
                            );
                        }
                        if form.get("client_id").map(String::as_str)
                            != Some("client:with space 客户")
                            || form.get("client_secret").map(String::as_str)
                                != Some("s+%:^& 密码")
                        {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({"error": "invalid_request"})),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "access_token": "token",
                                "token_type": "Bearer",
                                "id_token": id_token
                            })),
                        )
                    }
                },
            ),
        );
        let base = spawn_mock(app).await;
        let config = exchange_config(&base, client_id, secret);
        let discovery = discovery_for(&base);
        let tokens = exchange_code_config(
            &config,
            &discovery,
            "code-1",
            "https://app.example.com/callback",
            "verifier-1",
        )
        .await
        .unwrap();
        assert_eq!(tokens["id_token"], json!(id_token));
        let recorded = attempts.lock().unwrap().clone();
        assert_eq!(recorded.len(), 2);
        assert!(recorded[0].0.is_some());
        assert!(recorded[1].0.is_none());
        assert_eq!(
            recorded[1].1.get("client_id").map(String::as_str),
            Some(client_id)
        );
        assert_eq!(
            recorded[1].1.get("client_secret").map(String::as_str),
            Some(secret)
        );
    }

    #[tokio::test]
    async fn exchange_does_not_fallback_on_server_error_or_invalid_grant() {
        for (status, error) in [
            (StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
            (StatusCode::TOO_MANY_REQUESTS, "server_error"),
            (StatusCode::BAD_REQUEST, "invalid_grant"),
        ] {
            let attempts = Arc::new(Mutex::new(0usize));
            let attempts_handler = attempts.clone();
            let app = Router::new().route(
                "/token",
                post(move || {
                    let attempts = attempts_handler.clone();
                    async move {
                        *attempts.lock().unwrap() += 1;
                        (status, Json(json!({"error": error})))
                    }
                }),
            );
            let base = spawn_mock(app).await;
            let config = exchange_config(&base, "client", "secret");
            let discovery = discovery_for(&base);
            let err = exchange_code_config(
                &config,
                &discovery,
                "code-1",
                "https://app.example.com/callback",
                "verifier-1",
            )
            .await
            .unwrap_err();
            assert!(
                err.0.contains(&format!("HTTP {}", status.as_u16())),
                "unexpected error: {err:?}"
            );
            assert_eq!(*attempts.lock().unwrap(), 1);
        }
    }

    #[test]
    fn a_valid_id_token_is_accepted_and_keeps_custom_claims() {
        let claims = validate_id_token(
            &provider(),
            &jwks(),
            &token("nonce-1", "console-client"),
            "nonce-1",
        )
        .unwrap();
        assert_eq!(claim_str(&claims, "sub"), Some("subject-1"));
        assert_eq!(claims["groups"], json!(["admins"]));
        assert_eq!(
            claim_path(&claims, "realm_access.roles")
                .and_then(Value::as_array)
                .map(|v| v.len()),
            Some(1)
        );
    }

    #[tokio::test]
    async fn exchange_does_not_fallback_on_malformed_token_response() {
        let attempts = Arc::new(Mutex::new(0usize));
        let attempts_handler = attempts.clone();
        let app = Router::new().route(
            "/token",
            post(move || {
                let attempts = attempts_handler.clone();
                async move {
                    *attempts.lock().unwrap() += 1;
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        "not-json",
                    )
                }
            }),
        );
        let base = spawn_mock(app).await;
        let config = exchange_config(&base, "client", "secret");
        let discovery = discovery_for(&base);
        let err = exchange_code_config(
            &config,
            &discovery,
            "code-1",
            "https://app.example.com/callback",
            "verifier-1",
        )
        .await
        .unwrap_err();
        assert!(err.0.contains("invalid token response"), "{err:?}");
        assert_eq!(*attempts.lock().unwrap(), 1);
    }

    #[test]
    fn nonce_audience_and_issuer_mismatches_are_rejected() {
        let provider = provider();
        assert!(validate_id_token(
            &provider,
            &jwks(),
            &token("nonce-1", "console-client"),
            "nonce-2"
        )
        .is_err());
        let missing_nonce =
            token_with("nonce-1", json!("console-client"), |claims| {
                claims.as_object_mut().unwrap().remove("nonce");
            });
        assert!(validate_id_token(
            &provider,
            &jwks(),
            &missing_nonce,
            "nonce-1"
        )
        .is_err());
        assert!(validate_id_token(
            &provider,
            &jwks(),
            &token("nonce-1", "other-client"),
            "nonce-1"
        )
        .is_err());
        let wrong_issuer =
            token_with("nonce-1", json!("console-client"), |claims| {
                claims["iss"] = json!("https://issuer.test/");
            });
        assert!(validate_id_token(
            &provider,
            &jwks(),
            &wrong_issuer,
            "nonce-1"
        )
        .is_err());
    }

    #[test]
    fn iat_is_required_not_in_the_future_and_nbf_is_checked() {
        let provider = provider();
        let missing =
            token_with("nonce-1", json!("console-client"), |claims| {
                claims.as_object_mut().unwrap().remove("iat");
            });
        assert!(
            validate_id_token(&provider, &jwks(), &missing, "nonce-1").is_err()
        );
        let future = token_with("nonce-1", json!("console-client"), |claims| {
            claims["iat"] = json!(chrono::Utc::now().timestamp() + 3600);
        });
        assert!(
            validate_id_token(&provider, &jwks(), &future, "nonce-1").is_err()
        );
        let future_nbf =
            token_with("nonce-1", json!("console-client"), |claims| {
                claims["nbf"] = json!(chrono::Utc::now().timestamp() + 3600);
            });
        assert!(
            validate_id_token(&provider, &jwks(), &future_nbf, "nonce-1")
                .is_err()
        );
    }

    #[test]
    fn exp_uses_bounded_clock_skew() {
        let provider = provider();
        let within_leeway =
            token_with("nonce-1", json!("console-client"), |claims| {
                claims["exp"] = json!(chrono::Utc::now().timestamp() - 30);
            });
        assert!(validate_id_token(
            &provider,
            &jwks(),
            &within_leeway,
            "nonce-1"
        )
        .is_ok());
        let expired =
            token_with("nonce-1", json!("console-client"), |claims| {
                claims["exp"] = json!(chrono::Utc::now().timestamp() - 3600);
            });
        assert!(
            validate_id_token(&provider, &jwks(), &expired, "nonce-1").is_err()
        );
    }

    #[test]
    fn azp_is_checked_when_present_and_required_for_multiple_audiences() {
        let provider = provider();
        let wrong_azp =
            token_with("nonce-1", json!("console-client"), |claims| {
                claims["azp"] = json!("other-client");
            });
        assert!(validate_id_token(&provider, &jwks(), &wrong_azp, "nonce-1")
            .is_err());
        let correct_azp =
            token_with("nonce-1", json!("console-client"), |claims| {
                claims["azp"] = json!("console-client");
            });
        assert!(
            validate_id_token(&provider, &jwks(), &correct_azp, "nonce-1")
                .is_ok()
        );
        let multiple_without_azp = token_with(
            "nonce-1",
            json!(["console-client", "other-client"]),
            |_| {},
        );
        assert!(validate_id_token(
            &provider,
            &jwks(),
            &multiple_without_azp,
            "nonce-1"
        )
        .is_err());
        let multiple_with_azp = token_with(
            "nonce-1",
            json!(["console-client", "other-client"]),
            |claims| {
                claims["azp"] = json!("console-client");
            },
        );
        assert!(validate_id_token(
            &provider,
            &jwks(),
            &multiple_with_azp,
            "nonce-1"
        )
        .is_ok());
    }

    #[test]
    fn jwks_kid_must_match_when_present() {
        let provider = provider();
        let mut header = Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some("missing-key".into());
        let token =
            token_with_header(header, "nonce-1", json!("console-client"));
        let err = validate_id_token(&provider, &jwks(), &token, "nonce-1")
            .unwrap_err();
        assert!(err.0.contains("kid"));
    }

    #[test]
    fn jwks_without_kid_requires_a_single_usable_key() {
        let provider = provider();
        let mut header = Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = None;
        let token =
            token_with_header(header, "nonce-1", json!("console-client"));
        assert!(
            validate_id_token(&provider, &jwks(), &token, "nonce-1").is_ok()
        );
        let mut multiple = jwks_value();
        let second = multiple["keys"][0].clone();
        let mut second = second;
        second["kid"] = json!("second-key");
        multiple["keys"].as_array_mut().unwrap().push(second);
        let err = validate_id_token(
            &provider,
            &jwks_from_value(multiple),
            &token,
            "nonce-1",
        )
        .unwrap_err();
        assert!(err.0.contains("ambiguous") || err.0.contains("JWKS"));
    }

    #[test]
    fn jwks_rejects_incompatible_use_key_ops_and_alg() {
        let provider = provider();
        let token = token("nonce-1", "console-client");
        let mut encryption = jwks_value();
        encryption["keys"][0]["use"] = json!("enc");
        assert!(validate_id_token(
            &provider,
            &jwks_from_value(encryption),
            &token,
            "nonce-1"
        )
        .is_err());

        let mut sign_only = jwks_value();
        sign_only["keys"][0]["key_ops"] = json!(["sign"]);
        assert!(validate_id_token(
            &provider,
            &jwks_from_value(sign_only),
            &token,
            "nonce-1"
        )
        .is_err());

        let mut wrong_alg = jwks_value();
        wrong_alg["keys"][0]["alg"] = json!("RS512");
        assert!(validate_id_token(
            &provider,
            &jwks_from_value(wrong_alg),
            &token,
            "nonce-1"
        )
        .is_err());

        let empty = jwks_from_value(json!({"keys": []}));
        assert!(
            validate_id_token(&provider, &empty, &token, "nonce-1").is_err()
        );
    }

    #[test]
    fn jwks_key_rotation_and_duplicate_kid_are_handled() {
        let provider = provider();
        let old_token = token("nonce-1", "console-client");
        let mut rotated_header = Header::new(jsonwebtoken::Algorithm::RS256);
        rotated_header.kid = Some("rotated-key".into());
        let new_token = token_with_header(
            rotated_header,
            "nonce-1",
            json!("console-client"),
        );

        let mut both = jwks_value();
        let old_key = both["keys"][0].clone();
        let mut new_key = old_key.clone();
        new_key["kid"] = json!("rotated-key");
        both["keys"].as_array_mut().unwrap().push(new_key.clone());
        let both = jwks_from_value(both);
        assert!(
            validate_id_token(&provider, &both, &old_token, "nonce-1").is_ok()
        );
        assert!(
            validate_id_token(&provider, &both, &new_token, "nonce-1").is_ok()
        );

        let only_new = jwks_from_value(json!({"keys": [new_key]}));
        assert!(
            validate_id_token(&provider, &only_new, &old_token, "nonce-1")
                .is_err()
        );
        assert!(
            validate_id_token(&provider, &only_new, &new_token, "nonce-1")
                .is_ok()
        );

        let mut duplicate = jwks_value();
        duplicate["keys"].as_array_mut().unwrap().push(old_key);
        let err = validate_id_token(
            &provider,
            &jwks_from_value(duplicate),
            &old_token,
            "nonce-1",
        )
        .unwrap_err();
        assert!(err.0.contains("ambiguous"), "{err:?}");
    }

    #[test]
    fn id_token_with_disallowed_algorithm_or_tampered_signature_is_rejected() {
        let provider = provider();
        let mut header = Header::new(jsonwebtoken::Algorithm::PS512);
        header.kid = Some("test-key".into());
        let disallowed =
            token_with_header(header, "nonce-1", json!("console-client"));
        let err = validate_id_token(&provider, &jwks(), &disallowed, "nonce-1")
            .unwrap_err();
        assert!(
            err.0.contains("algorithm") || err.0.contains("signature"),
            "unexpected error: {err:?}"
        );

        let valid = token("nonce-1", "console-client");
        let mut tampered = valid.into_bytes();
        let position = tampered.len() - 10;
        tampered[position] = if tampered[position] == b'A' {
            b'B'
        } else {
            b'A'
        };
        let tampered = String::from_utf8(tampered).unwrap();
        assert!(validate_id_token(&provider, &jwks(), &tampered, "nonce-1")
            .is_err());
    }

    #[tokio::test]
    async fn discovery_rejects_malformed_mismatched_incomplete_and_unsafe_metadata(
    ) {
        let malformed = spawn_discovery(|_| "{not-json".to_string()).await;
        let err = discover_config(&loopback_discovery_config(&malformed))
            .await
            .unwrap_err();
        assert!(err.0.contains("discovery failed"), "{err:?}");

        let mismatch = spawn_discovery(|base| {
            let mut metadata = discovery_metadata("https://other.test");
            metadata["jwks_uri"] = json!(format!("{base}/jwks"));
            metadata.to_string()
        })
        .await;
        let err = discover_config(&loopback_discovery_config(&mismatch))
            .await
            .unwrap_err();
        assert!(err.0.contains("discovery failed"), "{err:?}");

        let slash_mismatch = spawn_discovery(|base| {
            let mut metadata = discovery_metadata(&format!("{base}/"));
            metadata["jwks_uri"] = json!(format!("{base}/jwks"));
            metadata.to_string()
        })
        .await;
        let err = discover_config(&loopback_discovery_config(&slash_mismatch))
            .await
            .unwrap_err();
        assert!(err.0.contains("discovery failed"), "{err:?}");
        assert!(
            err.0.contains("OIDC issuer values must match exactly"),
            "{err:?}"
        );
        assert!(err.0.contains("trailing slash"), "{err:?}");

        let missing_token = spawn_discovery(|base| {
            let mut metadata = discovery_metadata(base);
            metadata.as_object_mut().unwrap().remove("token_endpoint");
            metadata.to_string()
        })
        .await;
        let err = discover_config(&loopback_discovery_config(&missing_token))
            .await
            .unwrap_err();
        assert!(err.0.contains("token_endpoint"), "{err:?}");

        let missing_jwks = spawn_discovery(|base| {
            let mut metadata = discovery_metadata(base);
            metadata.as_object_mut().unwrap().remove("jwks_uri");
            metadata.to_string()
        })
        .await;
        let err = discover_config(&loopback_discovery_config(&missing_jwks))
            .await
            .unwrap_err();
        assert!(err.0.contains("discovery failed"), "{err:?}");

        let invalid_endpoint = spawn_discovery(|base| {
            let mut metadata = discovery_metadata(base);
            metadata["authorization_endpoint"] = json!("not a url");
            metadata.to_string()
        })
        .await;
        let err =
            discover_config(&loopback_discovery_config(&invalid_endpoint))
                .await
                .unwrap_err();
        assert!(err.0.contains("discovery failed"), "{err:?}");

        let credential_endpoint = spawn_discovery(|base| {
            let mut metadata = discovery_metadata(base);
            metadata["authorization_endpoint"] =
                json!("https://user:pass@idp.example.com/authorize");
            metadata.to_string()
        })
        .await;
        let err =
            discover_config(&loopback_discovery_config(&credential_endpoint))
                .await
                .unwrap_err();
        assert!(err.0.contains("credentials"), "{err:?}");

        let special_endpoint = spawn_discovery(|base| {
            let mut metadata = discovery_metadata(base);
            metadata["token_endpoint"] = json!("https://192.0.2.1/token");
            metadata.to_string()
        })
        .await;
        let err =
            discover_config(&loopback_discovery_config(&special_endpoint))
                .await
                .unwrap_err();
        assert!(
            err.0.contains("special") || err.0.contains("link-local"),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn discovery_accepts_exact_trailing_slash_issuer() {
        let base = spawn_discovery(|base| {
            let mut metadata = discovery_metadata(&format!("{base}/"));
            metadata["jwks_uri"] = json!(format!("{base}/jwks"));
            metadata.to_string()
        })
        .await;
        let config = loopback_discovery_config(&format!("{base}/"));
        let discovery = discover_config(&config).await.unwrap();
        assert_eq!(discovery.issuer, format!("{base}/"));
    }

    #[tokio::test]
    async fn discovery_rejects_oversized_response_and_enforces_timeout() {
        let oversized = spawn_discovery(|_| {
            format!(
                "{{\"padding\":\"{}\"}}",
                "x".repeat(crate::auth::oidc_http::MAX_RESPONSE_BYTES + 1)
            )
        })
        .await;
        let err = discover_config(&loopback_discovery_config(&oversized))
            .await
            .unwrap_err();
        assert!(err.0.contains("too large"), "{err:?}");

        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let route_base = base.clone();
        let app = Router::new().route(
            "/.well-known/openid-configuration",
            get(move || {
                let base = route_base.clone();
                async move {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    Json(discovery_metadata(&base))
                }
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let config = loopback_discovery_config(&base);
        let http = OidcHttpClient::with_timeout_for_test(
            OidcHttpPolicy {
                allow_insecure_http: true,
                allow_private_network: true,
                loopback_only_http: false,
            },
            std::time::Duration::from_millis(150),
        )
        .unwrap();
        let started = std::time::Instant::now();
        let err = discover_config_with_http(&config, &http).await.unwrap_err();
        assert!(err.0.contains("discovery failed"), "{err:?}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "discovery timeout took too long: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn authorization_url_encodes_parameters_and_rejects_invalid_input() {
        let mut config = OidcClientConfig {
            issuer: "https://issuer.test".into(),
            client_id: "client id&x=1".into(),
            client_secret: "secret".into(),
            allow_insecure_http: false,
            loopback_only_http: false,
            allow_private_network: false,
        };
        let discovery = Discovery {
            issuer: "https://issuer.test".into(),
            authorization_endpoint: "https://issuer.test/authorize".into(),
            token_endpoint: "https://issuer.test/token".into(),
            jwks_uri: "https://issuer.test/jwks".into(),
            end_session_endpoint: None,
        };
        let state = "state&x=1 中文";
        let nonce = "nonce=/ 中文";
        let redirect_uri = "https://app.example.com/callback?x=1&y=2";
        let request = authorization_url(
            &config,
            &discovery,
            &["openid".into(), "email".into(), "profile".into()],
            redirect_uri,
            state,
            nonce,
        )
        .await
        .unwrap();
        let url = Url::parse(&request.url).unwrap();
        let pairs: HashMap<String, String> =
            url.query_pairs().into_owned().collect();
        assert_eq!(
            pairs.get("client_id").map(String::as_str),
            Some("client id&x=1")
        );
        assert_eq!(
            pairs.get("redirect_uri").map(String::as_str),
            Some(redirect_uri)
        );
        assert_eq!(pairs.get("state").map(String::as_str), Some(state));
        assert_eq!(pairs.get("nonce").map(String::as_str), Some(nonce));
        assert_eq!(
            pairs.get("response_type").map(String::as_str),
            Some("code")
        );
        assert_eq!(
            pairs.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );

        let err = authorization_url(
            &config,
            &discovery,
            &["openid".into()],
            "/relative/callback",
            "state-1",
            "nonce-1",
        )
        .await
        .unwrap_err();
        assert!(err.0.contains("redirect URI"), "{err:?}");

        for (state, nonce) in [("", "nonce-1"), ("state-1", "")] {
            let err = authorization_url(
                &config,
                &discovery,
                &["openid".into()],
                redirect_uri,
                state,
                nonce,
            )
            .await
            .unwrap_err();
            assert!(err.0.contains("state and nonce"), "{err:?}");
        }
        config.client_id = "   ".into();
        let err = authorization_url(
            &config,
            &discovery,
            &["openid".into()],
            redirect_uri,
            "state-1",
            "nonce-1",
        )
        .await
        .unwrap_err();
        assert!(err.0.contains("client_id"), "{err:?}");
    }

    #[tokio::test]
    async fn exchange_rejects_missing_or_malformed_token_response_fields() {
        let invalid_responses = vec![
            json!({"token_type": "Bearer", "id_token": "token"}),
            json!({"access_token": "access", "id_token": "token"}),
            json!({
                "access_token": "access",
                "token_type": "unsupported",
                "id_token": "token"
            }),
            json!({
                "access_token": "access",
                "token_type": "Bearer",
                "expires_in": "not-a-number",
                "id_token": "token"
            }),
        ];
        for response in invalid_responses {
            let attempts = Arc::new(Mutex::new(0usize));
            let attempts_handler = attempts.clone();
            let body = response.to_string();
            let app = Router::new().route(
                "/token",
                post(move || {
                    let attempts = attempts_handler.clone();
                    let body = body.clone();
                    async move {
                        *attempts.lock().unwrap() += 1;
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/json")],
                            body,
                        )
                    }
                }),
            );
            let base = spawn_mock(app).await;
            let config = exchange_config(&base, "client", "secret");
            let err = exchange_code_config(
                &config,
                &discovery_for(&base),
                "code-1",
                "https://app.example.com/callback",
                "verifier-1",
            )
            .await
            .unwrap_err();
            assert!(!err.0.is_empty());
            assert_eq!(
                *attempts.lock().unwrap(),
                1,
                "invalid token response must not trigger fallback"
            );
        }
    }

    #[tokio::test]
    async fn exchange_public_client_sends_client_id_without_secret_or_basic_auth(
    ) {
        let id_token = token("nonce-1", "public-client");
        let id_token_handler = id_token.clone();
        let requests: RecordedRequests = Arc::new(Mutex::new(Vec::new()));
        let requests_handler = requests.clone();
        let app = Router::new().route(
            "/token",
            post(
                move |headers: axum::http::HeaderMap,
                      Form(form): Form<HashMap<String, String>>| {
                    let requests = requests_handler.clone();
                    let id_token = id_token_handler.clone();
                    async move {
                        let auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_string);
                        requests.lock().unwrap().push((auth, form));
                        (
                            StatusCode::OK,
                            Json(json!({
                                "access_token": "access",
                                "token_type": "Bearer",
                                "id_token": id_token
                            })),
                        )
                    }
                },
            ),
        );
        let base = spawn_mock(app).await;
        let config = exchange_config(&base, "public-client", "");
        let tokens = exchange_code_config(
            &config,
            &discovery_for(&base),
            "code-1",
            "https://app.example.com/callback",
            "verifier-1",
        )
        .await
        .unwrap();
        assert_eq!(tokens["id_token"], json!(id_token));
        let recorded = requests.lock().unwrap().clone();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0, None);
        assert_eq!(
            recorded[0].1.get("client_id").map(String::as_str),
            Some("public-client")
        );
        assert!(!recorded[0].1.contains_key("client_secret"));
    }

    #[tokio::test]
    async fn exchange_rejects_wrong_or_missing_pkce_verifier() {
        let id_token = token("nonce-1", "client");
        let id_token_handler = id_token.clone();
        let verifiers: Arc<Mutex<Vec<Option<String>>>> =
            Arc::new(Mutex::new(Vec::new()));
        let verifiers_handler = verifiers.clone();
        let app = Router::new().route(
            "/token",
            post(move |Form(form): Form<HashMap<String, String>>| {
                let verifiers = verifiers_handler.clone();
                let id_token = id_token_handler.clone();
                async move {
                    let verifier = form.get("code_verifier").cloned();
                    verifiers.lock().unwrap().push(verifier.clone());
                    if verifier.as_deref() != Some("expected-verifier") {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"error": "invalid_grant"})),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "access_token": "access",
                            "token_type": "Bearer",
                            "id_token": id_token
                        })),
                    )
                }
            }),
        );
        let base = spawn_mock(app).await;
        let config = exchange_config(&base, "client", "secret");
        let discovery = discovery_for(&base);
        let ok = exchange_code_config(
            &config,
            &discovery,
            "code-1",
            "https://app.example.com/callback",
            "expected-verifier",
        )
        .await;
        assert!(ok.is_ok());
        for verifier in ["wrong-verifier", ""] {
            let err = exchange_code_config(
                &config,
                &discovery,
                "code-1",
                "https://app.example.com/callback",
                verifier,
            )
            .await
            .unwrap_err();
            assert!(err.0.contains("invalid_grant"), "{err:?}");
        }
        let recorded = verifiers.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![
                Some("expected-verifier".to_string()),
                Some("wrong-verifier".to_string()),
                Some(String::new())
            ]
        );
    }

    #[tokio::test]
    async fn exchange_timeout_does_not_fallback() {
        let attempts = Arc::new(Mutex::new(0usize));
        let attempts_handler = attempts.clone();
        let app = Router::new().route(
            "/token",
            post(move || {
                let attempts = attempts_handler.clone();
                async move {
                    *attempts.lock().unwrap() += 1;
                    tokio::time::sleep(std::time::Duration::from_secs(2))
                        .await;
                    Json(json!({"access_token": "access", "token_type": "Bearer"}))
                }
            }),
        );
        let base = spawn_mock(app).await;
        let config = exchange_config(&base, "client", "secret");
        let started = std::time::Instant::now();
        let err = exchange_code_config_with_factory(
            &config,
            &discovery_for(&base),
            "code-1",
            "https://app.example.com/callback",
            "verifier-1",
            || {
                OidcHttpOperation::with_timeout_for_test(
                    http_policy(&config),
                    std::time::Duration::from_millis(200),
                )
                .map_err(OidcError)
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.0.to_lowercase().contains("timed out")
                || err.0.contains("OIDC request failed"),
            "{err:?}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "token timeout took too long: {:?}",
            started.elapsed()
        );
        assert_eq!(*attempts.lock().unwrap(), 1);
    }

    #[test]
    fn jwks_rejects_malformed_documents_and_key_ops_shapes() {
        let err = OidcJsonWebKeySet::from_json_str("not-json").unwrap_err();
        assert!(err.0.contains("invalid JWKS"), "{err:?}");
        let err = OidcJsonWebKeySet::from_json_str("{}").unwrap_err();
        assert!(err.0.contains("invalid JWKS"), "{err:?}");
        let err = OidcJsonWebKeySet::from_json_value(json!({
            "keys": [{"kty": "RSA", "key_ops": "verify"}]
        }))
        .unwrap_err();
        assert!(err.0.contains("key_ops"), "{err:?}");
    }

    #[tokio::test]
    async fn jwks_fetch_is_not_cached_and_tracks_rotation() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_handler = calls.clone();
        let app = Router::new().route(
            "/jwks",
            get(move || {
                let calls = calls_handler.clone();
                async move {
                    let call = calls.fetch_add(1, Ordering::SeqCst);
                    let mut jwks = jwks_value();
                    if call > 0 {
                        jwks["keys"][0]["kid"] = json!("rotated-key");
                    }
                    (
                        [(header::CONTENT_TYPE, "application/json")],
                        jwks.to_string(),
                    )
                }
            }),
        );
        let base = spawn_mock(app).await;
        let discovery = discovery_for(&base);
        let old_token = token("nonce-1", "console-client");
        let first =
            fetch_jwks(&jwks_config(&discovery, true, true, false), &discovery)
                .await
                .unwrap();
        assert!(
            validate_id_token(&provider(), &first, &old_token, "nonce-1")
                .is_ok()
        );
        let second =
            fetch_jwks(&jwks_config(&discovery, true, true, false), &discovery)
                .await
                .unwrap();
        assert!(
            validate_id_token(&provider(), &second, &old_token, "nonce-1")
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn id_token_missing_required_claims_or_malformed_is_rejected() {
        let provider = provider();
        for claim in ["iss", "aud", "sub", "exp", "iat"] {
            let token =
                token_with("nonce-1", json!("console-client"), |claims| {
                    claims.as_object_mut().unwrap().remove(claim);
                });
            assert!(
                validate_id_token(&provider, &jwks(), &token, "nonce-1")
                    .is_err(),
                "missing {claim} must be rejected"
            );
        }
        for malformed in ["not-a-jwt", "a.b.c"] {
            assert!(validate_id_token(
                &provider,
                &jwks(),
                malformed,
                "nonce-1"
            )
            .is_err());
        }
    }

    #[tokio::test]
    async fn protocol_entries_reject_discovery_from_a_different_provider() {
        let config = OidcClientConfig {
            issuer: "https://issuer-a.test".into(),
            client_id: "client".into(),
            client_secret: "secret".into(),
            allow_insecure_http: false,
            loopback_only_http: false,
            allow_private_network: false,
        };
        let discovery = Discovery {
            issuer: "https://issuer-b.test".into(),
            authorization_endpoint: "https://issuer-b.test/authorize".into(),
            token_endpoint: "https://issuer-b.test/token".into(),
            jwks_uri: "https://issuer-b.test/jwks".into(),
            end_session_endpoint: None,
        };
        let auth_err = authorization_url(
            &config,
            &discovery,
            &["openid".into()],
            "https://app.example.com/callback",
            "state-1",
            "nonce-1",
        )
        .await
        .unwrap_err();
        assert!(
            auth_err.0.contains("does not match the configured issuer"),
            "{auth_err:?}"
        );
        let exchange_err = exchange_code_config(
            &config,
            &discovery,
            "code-1",
            "https://app.example.com/callback",
            "verifier-1",
        )
        .await
        .unwrap_err();
        assert!(
            exchange_err
                .0
                .contains("does not match the configured issuer"),
            "{exchange_err:?}"
        );
        let jwks_err = fetch_jwks(&config, &discovery).await.unwrap_err();
        assert!(
            jwks_err.0.contains("does not match the configured issuer"),
            "{jwks_err:?}"
        );
    }

    #[tokio::test]
    async fn authorization_url_rejects_invalid_scope_tokens() {
        let config = OidcClientConfig {
            issuer: "https://issuer.test".into(),
            client_id: "client".into(),
            client_secret: "secret".into(),
            allow_insecure_http: false,
            loopback_only_http: false,
            allow_private_network: false,
        };
        let discovery = Discovery {
            issuer: "https://issuer.test".into(),
            authorization_endpoint: "https://issuer.test/authorize".into(),
            token_endpoint: "https://issuer.test/token".into(),
            jwks_uri: "https://issuer.test/jwks".into(),
            end_session_endpoint: None,
        };
        for invalid in [
            "",
            "email profile",
            "email\tprofile",
            "email\nprofile",
            "email\rprofile",
            "email\"quoted",
            "email\\slash",
            "email\u{7f}",
            "邮箱",
            "email\u{1f}scope",
        ] {
            let err = authorization_url(
                &config,
                &discovery,
                &["openid".into(), invalid.into()],
                "https://app.example.com/callback",
                "state-1",
                "nonce-1",
            )
            .await
            .unwrap_err();
            assert!(err.0.contains("scope"), "scope {invalid:?}: {err:?}");
        }

        let request = authorization_url(
            &config,
            &discovery,
            &[
                "openid".into(),
                "email".into(),
                "custom:scope/with-dot_under".into(),
                "api://foo.bar/baz".into(),
                "boundary!#[]~".into(),
            ],
            "https://app.example.com/callback",
            "state-1",
            "nonce-1",
        )
        .await
        .unwrap();
        let url = Url::parse(&request.url).unwrap();
        let pairs: HashMap<String, String> =
            url.query_pairs().into_owned().collect();
        let scopes: Vec<&str> = pairs
            .get("scope")
            .map(|scope| scope.split(' ').collect())
            .unwrap_or_default();
        assert_eq!(
            scopes.iter().filter(|scope| **scope == "openid").count(),
            1
        );
        assert!(scopes.contains(&"custom:scope/with-dot_under"));
        assert!(scopes.contains(&"api://foo.bar/baz"));
        assert!(scopes.contains(&"boundary!#[]~"));
    }

    #[tokio::test]
    async fn redirect_uri_rejects_fragment_userinfo_and_invalid_schemes() {
        let config = OidcClientConfig {
            issuer: "https://issuer.test".into(),
            client_id: "client".into(),
            client_secret: "secret".into(),
            allow_insecure_http: false,
            loopback_only_http: false,
            allow_private_network: false,
        };
        let discovery = Discovery {
            issuer: "https://issuer.test".into(),
            authorization_endpoint: "https://issuer.test/authorize".into(),
            token_endpoint: "https://issuer.test/token".into(),
            jwks_uri: "https://issuer.test/jwks".into(),
            end_session_endpoint: None,
        };
        for (invalid, expected) in [
            ("https://app.example.com/callback#fragment", "fragment"),
            ("https://app.example.com/callback#", "fragment"),
            ("https://user:pass@app.example.com/callback", "credentials"),
            ("https://user@app.example.com/callback", "credentials"),
            ("ftp://app.example.com/callback", "http or https"),
            ("javascript:alert(1)", "http or https"),
            ("/relative/callback", "redirect URI"),
            ("https://", "redirect URI"),
            ("https:///callback", "redirect URI"),
            ("https:/callback", "redirect URI"),
            ("http://?x=1", "redirect URI"),
            (
                "https://app.example.com/callback with space",
                "redirect URI",
            ),
            ("https://app.example.com/callback\n", "redirect URI"),
            (
                "https://user%3Apass@app.example.com/callback",
                "credentials",
            ),
            ("https://app.example.com/callback#%66ragment", "fragment"),
            ("http://app.example.com/callback", "HTTPS"),
        ] {
            let err = authorization_url(
                &config,
                &discovery,
                &["openid".into()],
                invalid,
                "state-1",
                "nonce-1",
            )
            .await
            .unwrap_err();
            assert!(err.0.contains(expected), "redirect {invalid:?}: {err:?}");
        }
        for valid in [
            "https://app.example.com/callback?x=1",
            "http://127.0.0.1:18082/callback",
            "http://localhost:8080/cb",
            "http://[::1]:8080/cb",
        ] {
            let request = authorization_url(
                &config,
                &discovery,
                &["openid".into()],
                valid,
                "state-1",
                "nonce-1",
            )
            .await
            .unwrap();
            let url = Url::parse(&request.url).unwrap();
            let pairs: HashMap<String, String> =
                url.query_pairs().into_owned().collect();
            assert_eq!(
                pairs.get("redirect_uri").map(String::as_str),
                Some(valid)
            );
        }
    }

    #[test]
    fn id_token_subject_must_be_non_blank_and_is_preserved() {
        let provider = provider();
        let mutations: [fn(&mut Value); 6] = [
            |claims: &mut Value| {
                claims["sub"] = json!("");
            },
            |claims: &mut Value| {
                claims["sub"] = json!("   ");
            },
            |claims: &mut Value| {
                claims["sub"] = json!("\t\n\r ");
            },
            |claims: &mut Value| {
                claims["sub"] = json!(123);
            },
            |claims: &mut Value| {
                claims["sub"] = json!(null);
            },
            |claims: &mut Value| {
                claims.as_object_mut().unwrap().remove("sub");
            },
        ];
        for mutation in mutations {
            let token =
                token_with("nonce-1", json!("console-client"), mutation);
            let err = validate_id_token(&provider, &jwks(), &token, "nonce-1")
                .unwrap_err();
            assert!(!err.0.is_empty(), "invalid subject must be rejected");
        }
        for blank in ["", "   ", "\t\n\r "] {
            let token =
                token_with("nonce-1", json!("console-client"), |claims| {
                    claims["sub"] = json!(blank);
                });
            let err = validate_id_token(&provider, &jwks(), &token, "nonce-1")
                .unwrap_err();
            assert!(err.0.contains("subject"), "{blank:?}: {err:?}");
        }
        let valid_subject = "user with internal spaces";
        let token = token_with("nonce-1", json!("console-client"), |claims| {
            claims["sub"] = json!(valid_subject);
        });
        let claims =
            validate_id_token(&provider, &jwks(), &token, "nonce-1").unwrap();
        assert_eq!(
            claims.get("sub").and_then(Value::as_str),
            Some(valid_subject)
        );
    }

    #[test]
    fn client_config_debug_redacts_client_secret() {
        let mut provider = provider();
        provider.client_secret = "very-secret-value".to_string();
        let config = OidcClientConfig::from(&provider);
        let rendered = format!("{config:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("very-secret-value"));
    }

    #[test]
    fn client_config_preserves_provider_private_network_opt_in() {
        let mut provider = provider();
        provider.allow_private_network = false;
        assert!(!OidcClientConfig::from(&provider).allow_private_network);
        provider.allow_private_network = true;
        assert!(OidcClientConfig::from(&provider).allow_private_network);
    }
}
