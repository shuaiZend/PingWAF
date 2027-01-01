//! Controlled HTTP client adapter for the `openidconnect`/`oauth2` crates.
//!
//! The adapter is the only way OIDC protocol requests reach the network: it
//! wraps the shared `net_policy::build_http_client` client so DNS validation,
//! IP pinning, proxy/redirect suppression, timeouts and response size limits
//! stay under PingWAF control.

use std::error::Error as StdError;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use openidconnect::{AsyncHttpClient, HttpRequest, HttpResponse};
use url::Url;

use crate::net_policy;

pub const MAX_RESPONSE_BYTES: usize = 1_048_576;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Structured adapter error. Transport errors keep the real `reqwest::Error`
/// as their source (with URL stripped via `without_url` so query parameters,
/// credentials or other request details never leak into logs), while protocol
/// policy/response failures use explicit variants with safe static messages.
#[derive(Debug)]
pub enum OidcHttpError {
    Request(reqwest::Error),
    ResponseRead(reqwest::Error),
    InvalidRequest(String),
    InvalidResponse(String),
    ResponseTooLarge,
}

impl std::fmt::Display for OidcHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Request(_) => f.write_str("OIDC request failed"),
            Self::ResponseRead(_) => f.write_str("OIDC response read failed"),
            Self::InvalidRequest(message) | Self::InvalidResponse(message) => {
                f.write_str(message)
            },
            Self::ResponseTooLarge => f.write_str("OIDC response is too large"),
        }
    }
}

impl StdError for OidcHttpError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Request(source) | Self::ResponseRead(source) => Some(source),
            Self::InvalidRequest(_)
            | Self::InvalidResponse(_)
            | Self::ResponseTooLarge => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct OidcHttpPolicy {
    pub allow_insecure_http: bool,
    pub allow_private_network: bool,
    pub loopback_only_http: bool,
}

/// Returns the raw authority component after `scheme://`, stopping before
/// path, query and fragment. Returns `None` when the explicit authority prefix
/// is missing or the authority is empty.
pub(crate) fn raw_authority<'a>(raw: &'a str, scheme: &str) -> Option<&'a str> {
    let prefix = format!("{scheme}://");
    if !raw
        .get(..prefix.len())
        .is_some_and(|value| value.eq_ignore_ascii_case(&prefix))
    {
        return None;
    }
    let authority = raw
        .get(prefix.len()..)?
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() {
        None
    } else {
        Some(authority)
    }
}

/// True when the raw authority contains the Userinfo delimiter `@`, including
/// empty-username forms (`https://@host`) where URL parsers expose no username
/// or password.
fn authority_has_userinfo(authority: &str) -> bool {
    authority.contains('@')
}

/// True when the raw URL or parsed URL carries a Userinfo component,
/// including the empty-username `https://@host` form that username/password
/// getters alone do not report.
pub(crate) fn url_has_userinfo(raw: &str, url: &Url) -> bool {
    raw_authority(raw, url.scheme()).is_some_and(authority_has_userinfo)
        || !url.username().is_empty()
        || url.password().is_some()
}

/// True when the raw URL contains whitespace or control characters that URL
/// parsers might silently strip or normalize.
pub(crate) fn raw_url_has_whitespace_or_control(raw: &str) -> bool {
    raw.chars().any(|ch| ch.is_whitespace() || ch.is_control())
}

/// Validates an OIDC endpoint URL before it is sent through the controlled
/// client. `openidconnect` may issue requests for URLs taken directly from a
/// discovery document (for example the automatic JWKS fetch), so validating
/// inside the adapter closes that gap in addition to caller-side checks.
pub fn validate_endpoint_url(
    raw: &str,
    policy: OidcHttpPolicy,
    label: &str,
) -> Result<Url, String> {
    if raw_url_has_whitespace_or_control(raw) {
        return Err(format!("OIDC {label} is not a valid URL"));
    }
    let url = Url::parse(raw)
        .map_err(|_| format!("OIDC {label} is not a valid URL"))?;
    if url.scheme() == "http" {
        if !policy.allow_insecure_http {
            return Err(format!(
                "OIDC {label} must use HTTPS (HTTP requires allow_insecure_http)"
            ));
        }
        if policy.loopback_only_http
            && !url
                .host_str()
                .is_some_and(crate::net_policy::is_loopback_host)
        {
            return Err(format!(
                "OIDC {label} must use loopback HTTP when loopback-only HTTP is enforced"
            ));
        }
    } else if url.scheme() != "https" {
        return Err(format!(
            "OIDC {label} must use HTTPS (HTTP requires allow_insecure_http)"
        ));
    }
    if raw_authority(raw, url.scheme()).is_none() {
        return Err(format!("OIDC {label} is not a valid URL"));
    }
    if url_has_userinfo(raw, &url) {
        return Err(format!("OIDC {label} must not include credentials"));
    }
    if url.fragment().is_some() {
        return Err(format!("OIDC {label} must not include a fragment"));
    }
    let host = url
        .host_str()
        .ok_or_else(|| format!("OIDC {label} has no host"))?;
    net_policy::validate_host_literal(
        host,
        policy.allow_private_network,
        label,
    )
    .map_err(|message| format!("OIDC {message}"))?;
    Ok(url)
}

/// Stateless controlled HTTP client for `openidconnect`/`oauth2`.
///
/// The client only holds the `net_policy`-backed `reqwest::Client` and URL
/// policy; it keeps no cross-request status/body state, so concurrent calls
/// cannot interfere with each other. Callers that need response metadata for
/// a single sequential protocol operation (Token Exchange status, JWKS body)
/// use an operation-scoped [`OidcHttpOperation`] created per request/attempt.
pub struct OidcHttpClient {
    client: reqwest::Client,
    policy: OidcHttpPolicy,
}

impl OidcHttpClient {
    pub fn new(policy: OidcHttpPolicy) -> Result<Self, String> {
        Self::with_timeout(policy, REQUEST_TIMEOUT)
    }

    #[cfg(test)]
    pub(crate) fn with_timeout_for_test(
        policy: OidcHttpPolicy,
        timeout: Duration,
    ) -> Result<Self, String> {
        Self::with_timeout(policy, timeout)
    }

    #[cfg(test)]
    pub(crate) fn with_lookup_for_test(
        policy: OidcHttpPolicy,
        timeout: Duration,
        lookup: crate::net_policy::TestLookupFn,
    ) -> Result<Self, String> {
        let client = net_policy::build_http_client_with_lookup(
            policy.allow_private_network,
            timeout,
            lookup,
        )?;
        Ok(Self { client, policy })
    }

    fn with_timeout(
        policy: OidcHttpPolicy,
        timeout: Duration,
    ) -> Result<Self, String> {
        let client = net_policy::build_http_client(
            policy.allow_private_network,
            timeout,
        )?;
        Ok(Self { client, policy })
    }

    async fn execute(
        &self,
        request: HttpRequest,
    ) -> Result<HttpResponse, OidcHttpError> {
        let method =
            reqwest::Method::from_bytes(request.method().as_str().as_bytes())
                .map_err(|_| {
                OidcHttpError::InvalidRequest(
                    "OIDC request method invalid".into(),
                )
            })?;
        let raw_url = request.uri().to_string();
        let validated =
            validate_endpoint_url(&raw_url, self.policy, "request URL")
                .map_err(OidcHttpError::InvalidRequest)?;
        let url = reqwest::Url::parse(validated.as_str()).map_err(|_| {
            OidcHttpError::InvalidRequest("OIDC request URL invalid".into())
        })?;
        let mut builder = self.client.request(method, url);
        for (name, value) in request.headers() {
            let header_name = reqwest::header::HeaderName::from_bytes(
                name.as_str().as_bytes(),
            )
            .map_err(|_| {
                OidcHttpError::InvalidRequest(
                    "OIDC request header invalid".into(),
                )
            })?;
            let header_value =
                reqwest::header::HeaderValue::from_bytes(value.as_bytes())
                    .map_err(|_| {
                        OidcHttpError::InvalidRequest(
                            "OIDC request header invalid".into(),
                        )
                    })?;
            builder = builder.header(header_name, header_value);
        }
        let response = builder
            .body(request.into_body())
            .send()
            .await
            .map_err(|error| OidcHttpError::Request(error.without_url()))?;
        let status = response.status();
        let mut headers = openidconnect::http::HeaderMap::new();
        for (name, value) in response.headers() {
            let header_name = openidconnect::http::HeaderName::from_bytes(
                name.as_str().as_bytes(),
            )
            .map_err(|_| {
                OidcHttpError::InvalidResponse(
                    "OIDC response header invalid".into(),
                )
            })?;
            let header_value =
                openidconnect::http::HeaderValue::from_bytes(value.as_bytes())
                    .map_err(|_| {
                        OidcHttpError::InvalidResponse(
                            "OIDC response header invalid".into(),
                        )
                    })?;
            headers.append(header_name, header_value);
        }
        let body = limited_body(response).await?;
        let mut output = HttpResponse::new(body);
        *output.status_mut() =
            openidconnect::http::StatusCode::from_u16(status.as_u16())
                .map_err(|_| {
                    OidcHttpError::InvalidResponse(
                        "OIDC response status invalid".into(),
                    )
                })?;
        *output.headers_mut() = headers;
        Ok(output)
    }
}

async fn limited_body(
    mut response: reqwest::Response,
) -> Result<Vec<u8>, OidcHttpError> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| OidcHttpError::ResponseRead(error.without_url()))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(OidcHttpError::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

impl<'c> AsyncHttpClient<'c> for OidcHttpClient {
    type Error = OidcHttpError;
    type Future = Pin<
        Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + 'c>,
    >;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move { self.execute(request).await })
    }
}

/// Operation-scoped adapter wrapper for callers that need the last response
/// status (single Token Exchange attempt) or body (single JWKS fetch).
///
/// Create a fresh instance for every request/attempt; state is local to this
/// instance and is never shared with another operation. Keep the instance
/// private to one sequential protocol call chain (not concurrently shared).
/// Token Exchange uses it for per-attempt status tracking and JWKS uses it for
/// single-operation response body capture.
pub(crate) struct OidcHttpOperation {
    client: OidcHttpClient,
    last_status: Mutex<Option<u16>>,
    last_body: Mutex<Option<Vec<u8>>>,
    capture_body: bool,
}

impl OidcHttpOperation {
    pub(crate) fn new(policy: OidcHttpPolicy) -> Result<Self, String> {
        Self::with_timeout(policy, REQUEST_TIMEOUT, false)
    }

    pub(crate) fn new_capturing(
        policy: OidcHttpPolicy,
    ) -> Result<Self, String> {
        Self::with_timeout(policy, REQUEST_TIMEOUT, true)
    }

    #[cfg(test)]
    pub(crate) fn with_timeout_for_test(
        policy: OidcHttpPolicy,
        timeout: Duration,
    ) -> Result<Self, String> {
        Self::with_timeout(policy, timeout, false)
    }

    fn with_timeout(
        policy: OidcHttpPolicy,
        timeout: Duration,
        capture_body: bool,
    ) -> Result<Self, String> {
        let client = OidcHttpClient::with_timeout(policy, timeout)?;
        Ok(Self {
            client,
            last_status: Mutex::new(None),
            last_body: Mutex::new(None),
            capture_body,
        })
    }

    pub(crate) fn last_status(&self) -> Option<u16> {
        *self
            .last_status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) fn take_last_body(&self) -> Option<Vec<u8>> {
        self.last_body
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    fn reset(&self) {
        *self
            .last_status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        *self
            .last_body
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    async fn execute(
        &self,
        request: HttpRequest,
    ) -> Result<HttpResponse, OidcHttpError> {
        self.reset();
        let response = self.client.execute(request).await?;
        let status = response.status().as_u16();
        *self
            .last_status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(status);
        if self.capture_body {
            *self
                .last_body
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                Some(response.body().clone());
        }
        Ok(response)
    }
}

impl<'c> AsyncHttpClient<'c> for OidcHttpOperation {
    type Error = OidcHttpError;
    type Future = Pin<
        Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + 'c>,
    >;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move { self.execute(request).await })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    use axum::body::Bytes;
    use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
    use axum::routing::{get, post};
    use axum::Router;

    use super::*;

    fn loopback_policy(allow_private_network: bool) -> OidcHttpPolicy {
        OidcHttpPolicy {
            allow_insecure_http: true,
            allow_private_network,
            loopback_only_http: false,
        }
    }

    fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
        let mut parts = vec![error.to_string()];
        let mut source = error.source();
        while let Some(cause) = source {
            parts.push(cause.to_string());
            source = cause.source();
        }
        parts.join(": ")
    }

    fn get_request(url: String) -> HttpRequest {
        let mut request = HttpRequest::new(Vec::new());
        *request.method_mut() = Method::GET;
        *request.uri_mut() = url.parse().unwrap();
        request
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

    #[tokio::test]
    async fn normal_request_preserves_method_headers_status_and_body() {
        let app = Router::new().route(
            "/echo",
            post(|headers: HeaderMap, body: Bytes| async move {
                let request_header = headers
                    .get("x-odc-request")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default();
                let mut response_headers = HeaderMap::new();
                response_headers.insert(
                    header::HeaderName::from_static("x-odc-response"),
                    HeaderValue::from_static("response-value"),
                );
                let body = format!(
                    "POST|{request_header}|{}",
                    String::from_utf8_lossy(&body)
                );
                (StatusCode::CREATED, response_headers, body)
            }),
        );
        let base = spawn_mock(app).await;
        let client =
            OidcHttpOperation::new_capturing(loopback_policy(true)).unwrap();
        let mut request = HttpRequest::new(b"payload".to_vec());
        *request.method_mut() = Method::POST;
        *request.uri_mut() = format!("{base}/echo").parse().unwrap();
        request
            .headers_mut()
            .insert("x-odc-request", HeaderValue::from_static("request-value"));
        let response = client.call(request).await.unwrap();
        assert_eq!(response.status().as_u16(), 201);
        assert_eq!(
            response
                .headers()
                .get("x-odc-response")
                .and_then(|value| value.to_str().ok()),
            Some("response-value")
        );
        let expected_body = b"POST|request-value|payload".to_vec();
        assert_eq!(response.body(), &expected_body);
        assert_eq!(client.last_status(), Some(201));
        assert_eq!(client.take_last_body(), Some(expected_body));
        assert_eq!(client.take_last_body(), None);
    }

    #[tokio::test]
    async fn error_status_headers_and_body_are_returned_without_mapping_to_error(
    ) {
        let app = Router::new().route(
            "/error",
            get(|| async {
                let mut headers = HeaderMap::new();
                headers
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("7"));
                (StatusCode::BAD_GATEWAY, headers, "upstream error")
            }),
        );
        let base = spawn_mock(app).await;
        let client = OidcHttpOperation::new(loopback_policy(true)).unwrap();
        let response = client
            .call(get_request(format!("{base}/error")))
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 502);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("7")
        );
        assert_eq!(response.body().as_slice(), b"upstream error");
        assert_eq!(client.last_status(), Some(502));
        assert_eq!(client.take_last_body(), None);
    }

    #[tokio::test]
    async fn connection_failure_is_reported_as_adapter_error() {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let client = OidcHttpClient::new(loopback_policy(true)).unwrap();
        let err = client
            .call(get_request(format!("http://{addr}/unreachable")))
            .await
            .unwrap_err();
        assert!(matches!(&err, OidcHttpError::Request(_)), "{err:?}");
        assert!(err.to_string().contains("OIDC request failed"), "{err:?}");
        let source = err.source().expect("reqwest source must be retained");
        assert!(
            source.downcast_ref::<reqwest::Error>().is_some(),
            "source must be the original reqwest error"
        );
        assert!(!error_chain(&err).contains("unreachable"));
    }

    #[tokio::test]
    async fn request_timeout_is_enforced() {
        let app = Router::new().route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(2)).await;
                "late"
            }),
        );
        let base = spawn_mock(app).await;
        let client = OidcHttpClient::with_timeout_for_test(
            loopback_policy(true),
            Duration::from_millis(100),
        )
        .unwrap();
        let started = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            client.call(get_request(format!("{base}/slow"))),
        )
        .await
        .expect("adapter timeout should fire before the test guard");
        let err = result.unwrap_err();
        assert!(matches!(&err, OidcHttpError::Request(_)), "{err:?}");
        assert!(err.to_string().contains("OIDC request failed"), "{err:?}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "request timeout took too long: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn oversized_response_is_rejected() {
        let app = Router::new().route(
            "/big",
            get(|| async { "x".repeat(MAX_RESPONSE_BYTES + 1) }),
        );
        let base = spawn_mock(app).await;
        let client = OidcHttpClient::new(loopback_policy(true)).unwrap();
        let err = client
            .call(get_request(format!("{base}/big")))
            .await
            .unwrap_err();
        assert!(matches!(&err, OidcHttpError::ResponseTooLarge), "{err:?}");
        assert!(err.to_string().contains("too large"), "{err:?}");
    }

    #[tokio::test]
    async fn redirect_response_is_returned_and_not_followed() {
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_handler = target_hits.clone();
        let target_app = Router::new().route(
            "/landing",
            get(move || {
                let hits = target_hits_handler.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "landed"
                }
            }),
        );
        let target_base = spawn_mock(target_app).await;
        let location = format!("{target_base}/landing");
        let redirect_location = location.clone();
        let redirect_app = Router::new().route(
            "/start",
            get(move || {
                let location = redirect_location.clone();
                async move {
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        header::LOCATION,
                        HeaderValue::from_str(&location).unwrap(),
                    );
                    (StatusCode::FOUND, headers)
                }
            }),
        );
        let redirect_base = spawn_mock(redirect_app).await;
        let client = OidcHttpClient::new(loopback_policy(true)).unwrap();
        let response = client
            .call(get_request(format!("{redirect_base}/start")))
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 302);
        assert_eq!(
            response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok()),
            Some(location.as_str())
        );
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "redirect target must not be requested"
        );
    }

    #[tokio::test]
    async fn endpoint_policy_rejects_loopback_private_metadata_and_insecure_http(
    ) {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_handler = hits.clone();
        let app = Router::new().route(
            "/probe",
            get(move || {
                let hits = hits_handler.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "ok"
                }
            }),
        );
        let base = spawn_mock(app).await;

        let private_blocked =
            OidcHttpClient::new(loopback_policy(false)).unwrap();
        let err = private_blocked
            .call(get_request(format!("{base}/probe")))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("private network"), "{err:?}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        let https_required = OidcHttpClient::new(OidcHttpPolicy {
            allow_insecure_http: false,
            allow_private_network: true,
            loopback_only_http: false,
        })
        .unwrap();
        let err = https_required
            .call(get_request(format!("{base}/probe")))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("must use HTTPS"), "{err:?}");

        let metadata_blocked = OidcHttpClient::new(OidcHttpPolicy {
            allow_insecure_http: true,
            allow_private_network: true,
            loopback_only_http: false,
        })
        .unwrap();
        let err = metadata_blocked
            .call(get_request(
                "http://169.254.169.254/latest/meta-data".to_string(),
            ))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("link-local"), "{err:?}");

        let loopback_only = OidcHttpClient::new(OidcHttpPolicy {
            allow_insecure_http: true,
            allow_private_network: true,
            loopback_only_http: true,
        })
        .unwrap();
        let err = loopback_only
            .call(get_request("http://example.com/token".to_string()))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("loopback HTTP"), "{err:?}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn dns_policy_rejects_private_mixed_special_and_failed_resolution_before_network(
    ) {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_handler = hits.clone();
        let app = Router::new().route(
            "/probe",
            get(move || {
                let hits = hits_handler.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "ok"
                }
            }),
        );
        let base = spawn_mock(app).await;
        let port = Url::parse(&base).unwrap().port().unwrap();
        let loopback = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let public = std::net::SocketAddr::from(([93, 184, 216, 34], 443));
        let policy = OidcHttpPolicy {
            allow_insecure_http: true,
            allow_private_network: false,
            loopback_only_http: false,
        };

        let private_lookup: crate::net_policy::TestLookupFn =
            Arc::new(move |_| Ok(vec![loopback]));
        let private_client = OidcHttpClient::with_lookup_for_test(
            policy,
            Duration::from_secs(2),
            private_lookup,
        )
        .unwrap();
        let err = private_client
            .call(get_request(format!("http://private.test:{port}/probe")))
            .await
            .unwrap_err();
        assert!(matches!(&err, OidcHttpError::Request(_)), "{err:?}");
        assert!(error_chain(&err).contains("private network"), "{err:?}");

        let mixed_lookup: crate::net_policy::TestLookupFn =
            Arc::new(move |_| Ok(vec![public, loopback]));
        let mixed_client = OidcHttpClient::with_lookup_for_test(
            policy,
            Duration::from_secs(2),
            mixed_lookup,
        )
        .unwrap();
        let err = mixed_client
            .call(get_request(format!("http://mixed.test:{port}/probe")))
            .await
            .unwrap_err();
        assert!(matches!(&err, OidcHttpError::Request(_)), "{err:?}");
        assert!(error_chain(&err).contains("private network"), "{err:?}");

        let special_calls = Arc::new(AtomicUsize::new(0));
        let special_calls_handler = special_calls.clone();
        let special_lookup: crate::net_policy::TestLookupFn =
            Arc::new(move |_| {
                special_calls_handler.fetch_add(1, Ordering::SeqCst);
                Ok(vec![std::net::SocketAddr::from((
                    [169, 254, 169, 254],
                    443,
                ))])
            });
        let special_client = OidcHttpClient::with_lookup_for_test(
            policy,
            Duration::from_secs(2),
            special_lookup,
        )
        .unwrap();
        let err = special_client
            .call(get_request(format!("http://special.test:{port}/probe")))
            .await
            .unwrap_err();
        assert!(matches!(&err, OidcHttpError::Request(_)), "{err:?}");
        let chain = error_chain(&err);
        assert!(
            chain.contains("link-local") || chain.contains("special"),
            "{err:?}"
        );
        assert_eq!(
            special_calls.load(Ordering::SeqCst),
            1,
            "special-use DNS answers must be rejected without retrying"
        );

        let failure_lookup: crate::net_policy::TestLookupFn =
            Arc::new(|_| Err("simulated DNS failure".into()));
        let failure_client = OidcHttpClient::with_lookup_for_test(
            policy,
            Duration::from_secs(2),
            failure_lookup,
        )
        .unwrap();
        let err = failure_client
            .call(get_request(format!("http://fail.test:{port}/probe")))
            .await
            .unwrap_err();
        assert!(matches!(&err, OidcHttpError::Request(_)), "{err:?}");
        assert!(
            error_chain(&err).contains("simulated DNS failure"),
            "{err:?}"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "rejected DNS answers must never reach the target"
        );
    }

    #[tokio::test]
    async fn dns_rebinding_revalidates_the_next_resolution_before_network() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_handler = hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                hits_handler.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_handler = calls.clone();
        let port = addr.port();
        let lookup: crate::net_policy::TestLookupFn = Arc::new(move |_| {
            let call = calls_handler.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                Ok(vec![std::net::SocketAddr::from(([127, 0, 0, 1], port))])
            } else {
                Ok(vec![std::net::SocketAddr::from((
                    [169, 254, 169, 254],
                    443,
                ))])
            }
        });
        let client = OidcHttpClient::with_lookup_for_test(
            OidcHttpPolicy {
                allow_insecure_http: true,
                allow_private_network: true,
                loopback_only_http: false,
            },
            Duration::from_secs(2),
            lookup,
        )
        .unwrap();
        let url = format!("http://rebind.test:{port}/probe");
        let first = client.call(get_request(url.clone())).await.unwrap();
        assert_eq!(first.body().as_slice(), b"ok");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let err = client.call(get_request(url)).await.unwrap_err();
        assert!(matches!(&err, OidcHttpError::Request(_)), "{err:?}");
        let chain = error_chain(&err);
        assert!(
            chain.contains("link-local") || chain.contains("special"),
            "rebound special address must be rejected: {chain}"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "rebound resolution must be rejected before another network request"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn environment_proxy_does_not_affect_request_path() {
        let _env_guard = crate::net_policy::ENV_PROXY_TEST_LOCK.lock().await;
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_handler = target_hits.clone();
        let target_app = Router::new().route(
            "/probe",
            get(move || {
                let hits = target_hits_handler.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "direct"
                }
            }),
        );
        let target_base = spawn_mock(target_app).await;

        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let proxy_hits_handler = proxy_hits.clone();
        let proxy_app = Router::new().route(
            "/probe",
            get(move || {
                let hits = proxy_hits_handler.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "proxied"
                }
            }),
        );
        let proxy_base = spawn_mock(proxy_app).await;

        let env_keys = [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
        ];
        let saved: Vec<(&str, Option<std::ffi::OsString>)> = env_keys
            .iter()
            .map(|key| (*key, std::env::var_os(key)))
            .collect();
        for key in env_keys {
            std::env::remove_var(key);
        }
        for key in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            std::env::set_var(key, &proxy_base);
        }
        let client = OidcHttpClient::new(loopback_policy(true)).unwrap();
        for (key, value) in saved {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }

        let response = client
            .call(get_request(format!("{target_base}/probe")))
            .await
            .unwrap();
        assert_eq!(response.body().as_slice(), b"direct");
        assert_eq!(target_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "adapter must not route through environment proxy"
        );
    }
    #[test]
    fn endpoint_url_rejects_userinfo_whitespace_and_fragments() {
        let policy = OidcHttpPolicy {
            allow_insecure_http: true,
            allow_private_network: true,
            loopback_only_http: false,
        };
        for invalid in [
            "https://@example.com/token",
            "http://@localhost/token",
            "https://user:pass@example.com/token",
            "https://user@example.com/token",
            "https://%40@app.example.com/token",
        ] {
            let err = validate_endpoint_url(invalid, policy, "token_endpoint")
                .unwrap_err();
            assert!(err.contains("credentials"), "{invalid:?}: {err}");
        }
        for invalid in [
            "https://example.com/token with space",
            "https://example.com/token\n",
            "https://example.com/token\t",
        ] {
            let err = validate_endpoint_url(invalid, policy, "token_endpoint")
                .unwrap_err();
            assert!(err.contains("not a valid URL"), "{invalid:?}: {err}");
        }
        let err = validate_endpoint_url(
            "https://example.com/token#fragment",
            policy,
            "token_endpoint",
        )
        .unwrap_err();
        assert!(err.contains("fragment"), "{err}");
        for valid in [
            "https://example.com/token",
            "https://idp.example.com/token?email=user@example.com",
            "http://127.0.0.1:8080/token",
            "http://localhost:8080/token",
            "http://[::1]:8080/token",
        ] {
            assert!(
                validate_endpoint_url(valid, policy, "token_endpoint").is_ok(),
                "{valid:?} should be accepted"
            );
        }
    }

    #[tokio::test]
    async fn transport_error_retains_source_without_exposing_url_or_secrets() {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let client = OidcHttpClient::new(loopback_policy(true)).unwrap();
        let url = format!(
            "http://{addr}/token?access_token=top-secret&code=secret-code"
        );
        let err = client.call(get_request(url)).await.unwrap_err();
        let OidcHttpError::Request(source) = &err else {
            panic!("expected request error, got {err:?}");
        };
        assert!(source.url().is_none(), "request URL must be stripped");
        let chain = error_chain(&err);
        assert!(
            !chain.contains("top-secret"),
            "query secret leaked: {chain}"
        );
        assert!(
            !chain.contains("secret-code"),
            "query secret leaked: {chain}"
        );
        assert!(
            !chain.contains("/token?"),
            "request target leaked into error: {chain}"
        );
        assert!(
            chain.contains("error sending request"),
            "underlying reqwest source chain missing: {chain}"
        );
    }

    #[tokio::test]
    async fn operation_state_is_local_to_each_instance() {
        let first_app =
            Router::new().route("/one", get(|| async { "one-body" }));
        let second_app = Router::new().route(
            "/two",
            get(|| async { (StatusCode::BAD_GATEWAY, "two-body") }),
        );
        let first_base = spawn_mock(first_app).await;
        let second_base = spawn_mock(second_app).await;
        let first =
            OidcHttpOperation::new_capturing(loopback_policy(true)).unwrap();
        let second =
            OidcHttpOperation::new_capturing(loopback_policy(true)).unwrap();
        let (first_response, second_response) = tokio::join!(
            first.call(get_request(format!("{first_base}/one"))),
            second.call(get_request(format!("{second_base}/two"))),
        );
        assert_eq!(first_response.unwrap().status().as_u16(), 200);
        assert_eq!(second_response.unwrap().status().as_u16(), 502);
        assert_eq!(first.last_status(), Some(200));
        assert_eq!(second.last_status(), Some(502));
        assert_eq!(
            first.take_last_body().as_deref(),
            Some(b"one-body".as_slice())
        );
        assert_eq!(
            second.take_last_body().as_deref(),
            Some(b"two-body".as_slice())
        );
    }
}
