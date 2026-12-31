//! Built-in OIDC provider plugin.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use super::{
    AuthProviderPlugin, ExternalIdentity, LoginCallbackContext, LoginStart,
    PluginFieldInfo, StartLoginContext,
};
use crate::auth::oidc::{self, OidcClientConfig};

pub const KIND: &str = "oidc";
const MAX_ISSUER_LEN: usize = 512;
const MAX_CLIENT_ID_LEN: usize = 255;
const MAX_CLIENT_SECRET_LEN: usize = 1024;
const MAX_SCOPES: usize = 32;
const MAX_SCOPE_LEN: usize = 128;
const DEFAULT_SCOPES: [&str; 3] = ["openid", "email", "profile"];
const SECRET_FIELDS: [&str; 1] = ["client_secret"];

pub struct OidcPlugin;

impl OidcPlugin {
    fn parse_provider_config(config: &Value) -> Result<Value, String> {
        let obj = config
            .as_object()
            .ok_or_else(|| "config must be a JSON object".to_string())?;
        reject_unknown_keys(
            obj,
            &["issuer", "allow_private_network", "allow_insecure_http"],
        )?;
        let allow_private = optional_bool(obj, "allow_private_network", false)?;
        let allow_insecure = optional_bool(obj, "allow_insecure_http", false)?;
        if allow_insecure && !allow_private {
            return Err("allow_insecure_http requires allow_private_network"
                .to_string());
        }
        let issuer = obj
            .get("issuer")
            .and_then(Value::as_str)
            .ok_or_else(|| "issuer is required".to_string())?;
        let issuer = validate_issuer(issuer, allow_private, allow_insecure)?;
        Ok(json!({
            "issuer": issuer,
            "allow_private_network": allow_private,
            "allow_insecure_http": allow_insecure,
        }))
    }

    fn parse_binding_config(config: &Value) -> Result<Value, String> {
        let obj = config
            .as_object()
            .ok_or_else(|| "config must be a JSON object".to_string())?;
        reject_unknown_keys(obj, &["client_id", "scopes", "extra_claims"])?;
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
        let extra_claims = normalize_extra_claims(obj.get("extra_claims"))?;
        Ok(json!({
            "client_id": client_id,
            "scopes": scopes,
            "extra_claims": extra_claims,
        }))
    }

    fn validate_secrets(
        secrets: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        for key in secrets.keys() {
            if !SECRET_FIELDS.contains(&key.as_str()) {
                return Err(format!("unknown secret field '{key}' for oidc"));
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
impl AuthProviderPlugin for OidcPlugin {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn display_name(&self) -> &'static str {
        "OpenID Connect"
    }

    fn fields(&self) -> Vec<PluginFieldInfo> {
        vec![
            PluginFieldInfo {
                key: "issuer",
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
        let issuer = provider["issuer"]
            .as_str()
            .ok_or_else(|| "issuer is required".to_string())?;
        let allow_private =
            provider["allow_private_network"].as_bool().unwrap_or(false);
        let allow_insecure =
            provider["allow_insecure_http"].as_bool().unwrap_or(false);
        let mut client_id = String::new();
        let mut client_secret = String::new();
        if let Some(config) = binding_config {
            let binding = Self::parse_binding_config(config)?;
            client_id = binding["client_id"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            if let Some(secrets) = secrets {
                Self::validate_secrets(secrets)?;
                client_secret =
                    secrets.get("client_secret").cloned().unwrap_or_default();
            }
        }
        let client = OidcClientConfig {
            issuer: issuer.to_string(),
            client_id,
            client_secret,
            allow_insecure_http: allow_insecure,
            loopback_only_http: false,
            allow_private_network: allow_private,
        };
        let discovery = oidc::discover_config(&client)
            .await
            .map_err(|err| format!("OIDC discovery failed: {err}"))?;
        Ok(json!({
            "issuer": discovery.issuer,
            "authorization_endpoint": discovery.authorization_endpoint,
            "token_endpoint": discovery.token_endpoint,
            "jwks_uri": discovery.jwks_uri,
            "end_session_endpoint": discovery.end_session_endpoint,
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
        let client = client_config(&provider, &binding, secrets);
        let discovery = oidc::discover_config(&client)
            .await
            .map_err(|err| format!("OIDC discovery failed: {err}"))?;
        let scopes: Vec<String> = binding["scopes"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let authorization = oidc::authorization_url(
            &client,
            &discovery,
            &scopes,
            ctx.redirect_uri,
            ctx.state,
            ctx.nonce,
        )
        .await
        .map_err(|err| format!("OIDC authorization URL failed: {err}"))?;
        Ok(LoginStart {
            redirect_url: authorization.url,
            pkce_verifier: Some(authorization.pkce_verifier),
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
        let client = client_config(&provider, &binding, secrets);
        let discovery = oidc::discover_config(&client)
            .await
            .map_err(|err| format!("OIDC discovery failed: {err}"))?;
        let tokens = oidc::exchange_code_config(
            &client,
            &discovery,
            ctx.code,
            ctx.redirect_uri,
            ctx.pkce_verifier,
        )
        .await
        .map_err(|err| format!("OIDC token exchange failed: {err}"))?;
        let id_token = tokens
            .get("id_token")
            .and_then(Value::as_str)
            .ok_or_else(|| "OIDC provider returned no id_token".to_string())?;
        let jwks = oidc::fetch_jwks(&client, &discovery)
            .await
            .map_err(|err| format!("OIDC JWKS fetch failed: {err}"))?;
        let claims =
            oidc::validate_id_token_config(&client, &jwks, id_token, ctx.nonce)
                .map_err(|err| format!("OIDC ID token rejected: {err}"))?;
        let claims_obj = claims
            .as_object()
            .ok_or_else(|| "OIDC claims are not an object".to_string())?
            .clone();
        let subject = claims_obj
            .get("sub")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let email = claims_obj
            .get("email")
            .and_then(Value::as_str)
            .map(str::to_string);
        let name = claims_obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_string);
        Ok(ExternalIdentity {
            subject,
            issuer: Some(discovery.issuer),
            email,
            name,
            claims: claims_obj,
        })
    }
}

fn client_config(
    provider: &Value,
    binding: &Value,
    secrets: &BTreeMap<String, String>,
) -> OidcClientConfig {
    OidcClientConfig {
        issuer: provider["issuer"].as_str().unwrap_or_default().to_string(),
        client_id: binding["client_id"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        client_secret: secrets
            .get("client_secret")
            .cloned()
            .unwrap_or_default(),
        allow_insecure_http: provider["allow_insecure_http"]
            .as_bool()
            .unwrap_or(false),
        allow_private_network: provider["allow_private_network"]
            .as_bool()
            .unwrap_or(false),
        loopback_only_http: false,
    }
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

fn normalize_scopes(value: &Value) -> Result<Vec<String>, String> {
    let Some(items) = value.as_array() else {
        return Err("scopes must be an array of strings".to_string());
    };
    if items.len() > MAX_SCOPES {
        return Err(format!("at most {MAX_SCOPES} scopes are supported"));
    }
    let mut scopes = vec!["openid".to_string()];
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

fn validate_issuer(
    raw: &str,
    allow_private: bool,
    allow_insecure: bool,
) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() || value.len() > MAX_ISSUER_LEN {
        return Err(format!("issuer must be 1-{MAX_ISSUER_LEN} characters"));
    }
    let url = url::Url::parse(value)
        .map_err(|_| "issuer must be an absolute http(s) URL".to_string())?;
    let scheme = url.scheme();
    if scheme != "https" && !(allow_insecure && scheme == "http") {
        return Err("issuer must use https; http requires allow_insecure_http"
            .to_string());
    }
    if crate::auth::oidc_http::raw_url_has_whitespace_or_control(value) {
        return Err("issuer must be a valid URL".to_string());
    }
    if crate::auth::oidc_http::url_has_userinfo(value, &url) {
        return Err("issuer must not contain credentials".to_string());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("issuer must not contain a query or fragment".to_string());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "issuer has no host".to_string())?;
    validate_host(host, allow_private)?;
    Ok(value.to_string())
}

fn validate_host(host: &str, allow_private: bool) -> Result<(), String> {
    crate::net_policy::validate_host_literal(host, allow_private, "issuer")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plugin() -> OidcPlugin {
        OidcPlugin
    }

    fn binding_config() -> Value {
        json!({"client_id": "pingwaf", "scopes": ["email", "profile", "email"]})
    }

    #[test]
    fn provider_config_requires_issuer_and_normalizes_flags() {
        let config = plugin()
            .validate_provider_config(&json!({
                "issuer": "https://idp.example.com/realms/main/"
            }))
            .unwrap();
        assert_eq!(config["issuer"], "https://idp.example.com/realms/main/");
        assert_eq!(config["allow_private_network"], false);
        assert_eq!(config["allow_insecure_http"], false);

        assert!(plugin()
            .validate_provider_config(&json!({}))
            .unwrap_err()
            .contains("issuer is required"));
        assert!(plugin()
            .validate_provider_config(&json!({
                "issuer": "https://idp.example.com",
                "extra": true
            }))
            .unwrap_err()
            .contains("unknown config field"));
        assert!(plugin()
            .validate_provider_config(&json!({
                "issuer": "https://idp.example.com",
                "allow_insecure_http": true
            }))
            .unwrap_err()
            .contains("allow_private_network"));
    }

    #[test]
    fn issuer_transport_credentials_and_private_network_are_guarded() {
        let p = plugin();
        assert!(p
            .validate_provider_config(
                &json!({"issuer": "http://idp.example.com"})
            )
            .is_err());
        assert!(p
            .validate_provider_config(&json!({
                "issuer": "http://idp.example.com",
                "allow_private_network": true,
                "allow_insecure_http": true
            }))
            .is_ok());
        assert!(p
            .validate_provider_config(
                &json!({"issuer": "http://127.0.0.1:18080"})
            )
            .unwrap_err()
            .contains("allow_insecure_http"));
        assert!(p
            .validate_provider_config(&json!({"issuer": "https://10.0.0.5"}))
            .unwrap_err()
            .contains("private network"));
        assert!(p
            .validate_provider_config(&json!({
                "issuer": "https://10.0.0.5",
                "allow_private_network": true
            }))
            .is_ok());
        assert!(p
            .validate_provider_config(&json!({
                "issuer": "https://169.254.169.254",
                "allow_private_network": true
            }))
            .unwrap_err()
            .contains("link-local"));
        assert!(p
            .validate_provider_config(
                &json!({"issuer": "https://u:p@idp.example.com"})
            )
            .is_err());
        assert!(p
            .validate_provider_config(
                &json!({"issuer": "https://@idp.example.com"})
            )
            .unwrap_err()
            .contains("credentials"));
        assert!(p
            .validate_provider_config(
                &json!({"issuer": "https://idp.example.com\n/x"})
            )
            .is_err());
    }

    #[test]
    fn remote_http_provider_config_keeps_insecure_http_behavior() {
        let p = plugin();
        let provider = p
            .validate_provider_config(&json!({
                "issuer": "http://internal-idp.example",
                "allow_private_network": true,
                "allow_insecure_http": true
            }))
            .unwrap();
        let binding = p
            .validate_binding_config(&binding_config(), &BTreeMap::new())
            .unwrap();
        let secrets = BTreeMap::from([(
            "client_secret".to_string(),
            "secret".to_string(),
        )]);
        let config = client_config(&provider, &binding, &secrets);
        assert!(!config.loopback_only_http);
        assert!(config.allow_insecure_http);
        assert!(config.allow_private_network);
        let discovery = oidc::Discovery {
            issuer: "http://internal-idp.example".into(),
            authorization_endpoint: "http://internal-idp.example/authorize"
                .into(),
            token_endpoint: "http://internal-idp.example/token".into(),
            jwks_uri: "http://internal-idp.example/jwks".into(),
            end_session_endpoint: None,
        };
        oidc::validate_discovery(&config, &discovery).unwrap();
    }

    #[test]
    fn binding_config_requires_client_id_and_normalizes_scopes() {
        let p = plugin();
        let config = p
            .validate_binding_config(&binding_config(), &BTreeMap::new())
            .unwrap();
        assert_eq!(config["client_id"], "pingwaf");
        assert_eq!(config["scopes"], json!(["openid", "email", "profile"]));
        assert_eq!(config["extra_claims"], json!([]));

        assert!(p
            .validate_binding_config(
                &json!({"scopes": ["openid"]}),
                &BTreeMap::new()
            )
            .unwrap_err()
            .contains("client_id is required"));
        assert!(p
            .validate_binding_config(
                &json!({"client_id": "x", "scopes": ["bad scope"]}),
                &BTreeMap::new()
            )
            .unwrap_err()
            .contains("whitespace"));
        assert!(p
            .validate_binding_config(
                &json!({"client_id": "x", "unknown": 1}),
                &BTreeMap::new()
            )
            .unwrap_err()
            .contains("unknown config field"));
    }

    #[test]
    fn binding_secrets_are_bounded_and_unknown_fields_rejected() {
        let p = plugin();
        let config = binding_config();
        let mut secrets = BTreeMap::new();
        secrets.insert("client_secret".to_string(), "x".repeat(1025));
        assert!(p
            .validate_binding_config(&config, &secrets)
            .unwrap_err()
            .contains("at most 1024"));
        secrets.insert("client_secret".to_string(), "s3cret".to_string());
        assert!(p.validate_binding_config(&config, &secrets).is_ok());
        let mut unknown = BTreeMap::new();
        unknown.insert("password".to_string(), "x".to_string());
        assert!(p
            .validate_binding_config(&config, &unknown)
            .unwrap_err()
            .contains("unknown secret field"));
    }

    #[tokio::test]
    async fn connection_test_rejects_invalid_provider_config_before_network() {
        let err = plugin()
            .test_connection(&json!({"issuer": "not a url"}), None, None)
            .await
            .unwrap_err();
        assert!(err.contains("absolute http(s) URL"));
    }
    #[test]
    fn binding_scope_and_claim_names_use_shared_validation() {
        let p = plugin();
        let config = p
            .validate_binding_config(
                &json!({
                    "client_id": "pingwaf",
                    "scopes": ["boundary!#[]~", "api://foo.bar/baz"],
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

        for scope in ["bad scope", "email\"quoted", "email\\slash", "邮箱"] {
            let err = p
                .validate_binding_config(
                    &json!({"client_id": "x", "scopes": [scope]}),
                    &BTreeMap::new(),
                )
                .unwrap_err();
            assert!(err.contains("scope"), "{scope}: {err}");
        }
        assert!(p
            .validate_binding_config(
                &json!({"client_id": "x", "extra_claims": ["bad claim"]}),
                &BTreeMap::new(),
            )
            .is_err());
        assert!(p
            .validate_binding_config(
                &json!({"client_id": "x", "extra_claims": ["bad\nclaim"]}),
                &BTreeMap::new(),
            )
            .is_err());
    }
}
