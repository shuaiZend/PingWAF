//! Built-in LDAP provider plugin.
//!
//! Credentials are submitted through the center's credential form and verified
//! against the LDAP server using ldap3 (LDAPS or explicit ldap://). Passwords
//! are never stored or logged; failures all collapse to a generic error so the
//! response does not reveal whether an account exists.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use ldap3::asn1::{StructureTag, PL};
use ldap3::{
    LdapConnAsync, LdapConnSettings, ResultEntry, Scope, SearchEntry,
    SearchOptions, StdStream,
};
use serde_json::{json, Map, Value};

use super::{
    AuthProviderPlugin, CredentialAuthError, ExternalIdentity,
    LoginCallbackContext, LoginMode, LoginStart, PluginFieldInfo,
    StartLoginContext,
};
use crate::net_policy;

const KIND: &str = "ldap";
const MAX_URL_LEN: usize = 1024;
const MAX_DN_LEN: usize = 512;
const MAX_FILTER_LEN: usize = 512;
const MAX_ATTR_LEN: usize = 256;
const MAX_SECRET_LEN: usize = 1024;
const MAX_USERNAME_BYTES: usize = 256;
const MAX_PASSWORD_BYTES: usize = 1024;
const MAX_FILTER_BYTES: usize = 1024;
const MAX_ATTR_VALUE_BYTES: usize = 1024;
const MAX_GROUP_VALUES: usize = 64;
const MAX_CLAIMS_BYTES: usize = 16 * 1024;
// ldap3 0.12.1 has no public per-PDU / read-buffer limit on its BER codec:
// `stream.next()` yields a fully decoded ResultEntry before these checks run.
// They bound accepted entry count and post-decode processing/retention, not
// the peak memory ldap3 may allocate for one oversized LDAP message PDU.
const MAX_SEARCH_ENTRY_BYTES: usize = 128 * 1024;
const MAX_SEARCH_TOTAL_BYTES: usize = 256 * 1024;
const MAX_LDAP_TAG_DEPTH: usize = 32;
const LDAP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const LDAP_OP_TIMEOUT: Duration = Duration::from_secs(10);
const LDAP_AUTH_FLOW_TIMEOUT: Duration = Duration::from_secs(30);
const SECRET_FIELDS: [&str; 1] = ["bind_password"];

pub struct LdapPlugin;

impl LdapPlugin {
    fn parse_provider_config(config: &Value) -> Result<Value, String> {
        let obj = config
            .as_object()
            .ok_or_else(|| "config must be a JSON object".to_string())?;
        reject_unknown_keys(
            obj,
            &[
                "url",
                "base_dn",
                "user_filter",
                "subject_attribute",
                "email_attribute",
                "name_attribute",
                "group_attribute",
                "start_tls",
                "allow_private_network",
                "allow_insecure_ldap",
            ],
        )?;
        let allow_private = optional_bool(obj, "allow_private_network", false)?;
        let allow_insecure = optional_bool(obj, "allow_insecure_ldap", false)?;
        if allow_insecure && !allow_private {
            return Err("allow_insecure_ldap requires allow_private_network"
                .to_string());
        }
        let start_tls = optional_bool(obj, "start_tls", false)?;
        let raw_url = obj
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "url is required".to_string())?;
        let url = validate_ldap_url(
            raw_url,
            allow_private,
            allow_insecure,
            start_tls,
        )?;
        let base_dn = required_text(obj, "base_dn", MAX_DN_LEN)?;
        let user_filter = required_text(obj, "user_filter", MAX_FILTER_LEN)?;
        if !user_filter.contains("{username}") {
            return Err("user_filter must contain the {username} placeholder"
                .to_string());
        }
        let subject_attribute =
            optional_attribute(obj, "subject_attribute", "uid")?;
        let email_attribute =
            optional_attribute(obj, "email_attribute", "mail")?;
        let name_attribute = optional_attribute(obj, "name_attribute", "cn")?;
        let group_attribute =
            optional_attribute(obj, "group_attribute", "memberOf")?;
        Ok(json!({
            "url": url,
            "base_dn": base_dn,
            "user_filter": user_filter,
            "subject_attribute": subject_attribute,
            "email_attribute": email_attribute,
            "name_attribute": name_attribute,
            "group_attribute": group_attribute,
            "start_tls": start_tls,
            "allow_private_network": allow_private,
            "allow_insecure_ldap": allow_insecure,
        }))
    }

    fn parse_binding_config(config: &Value) -> Result<Value, String> {
        let obj = config
            .as_object()
            .ok_or_else(|| "config must be a JSON object".to_string())?;
        reject_unknown_keys(obj, &["bind_dn", "scopes", "extra_claims"])?;
        let bind_dn = match obj.get("bind_dn") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(raw)) => raw.trim().to_string(),
            Some(_) => return Err("bind_dn must be a string".to_string()),
        };
        if bind_dn.len() > MAX_DN_LEN {
            return Err(format!(
                "bind_dn must be at most {MAX_DN_LEN} characters"
            ));
        }
        let scopes = match obj.get("scopes") {
            None | Some(Value::Null) => vec![
                "openid".to_string(),
                "email".to_string(),
                "profile".to_string(),
            ],
            Some(value) => normalize_scopes(value)?,
        };
        let extra_claims = normalize_extra_claims(obj.get("extra_claims"))?;
        Ok(json!({
            "bind_dn": bind_dn,
            "scopes": scopes,
            "extra_claims": extra_claims,
        }))
    }

    fn validate_secrets(
        config: &Value,
        secrets: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        for key in secrets.keys() {
            if !SECRET_FIELDS.contains(&key.as_str()) {
                return Err(format!("unknown secret field '{key}' for ldap"));
            }
        }
        if let Some(secret) = secrets.get("bind_password") {
            if secret.len() > MAX_SECRET_LEN {
                return Err(format!(
                    "bind_password must be at most {MAX_SECRET_LEN} characters"
                ));
            }
        }
        let bind_dn = config["bind_dn"].as_str().unwrap_or_default();
        let bind_password = secrets
            .get("bind_password")
            .map(String::as_str)
            .unwrap_or_default();
        if !bind_dn.is_empty() && bind_password.is_empty() {
            return Err(
                "bind_password is required when bind_dn is set".to_string()
            );
        }
        Ok(())
    }

    fn ldap_settings(provider: &Value) -> LdapConnSettings {
        let mut settings =
            LdapConnSettings::new().set_conn_timeout(LDAP_CONNECT_TIMEOUT);
        if provider["start_tls"].as_bool().unwrap_or(false) {
            settings = settings.set_starttls(true);
        }
        settings
    }

    async fn connect(provider: &Value) -> Result<ldap3::Ldap, String> {
        Self::connect_inner(provider, None).await
    }

    async fn connect_inner(
        provider: &Value,
        tls_config: Option<std::sync::Arc<rustls::ClientConfig>>,
    ) -> Result<ldap3::Ldap, String> {
        let deadline = tokio::time::Instant::now() + LDAP_CONNECT_TIMEOUT;
        let url_raw = provider["url"]
            .as_str()
            .ok_or_else(|| "LDAP url is missing".to_string())?;
        let parsed = url::Url::parse(url_raw)
            .map_err(|_| "LDAP url is invalid".to_string())?;
        let host = parsed
            .host_str()
            .ok_or_else(|| "LDAP url has no host".to_string())?;
        let default_port = if parsed.scheme() == "ldaps" { 636 } else { 389 };
        let port = parsed.port().unwrap_or(default_port);
        let allow_private =
            provider["allow_private_network"].as_bool().unwrap_or(false);
        let addrs = tokio::time::timeout_at(
            deadline,
            net_policy::resolve_host(host, port, allow_private),
        )
        .await
        .map_err(|_| "LDAP connection timed out".to_string())??;
        let mut tcp = None;
        for addr in addrs {
            let remaining =
                deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let attempt = tokio::time::timeout(
                remaining,
                tokio::net::TcpStream::connect(addr),
            )
            .await;
            if let Ok(Ok(stream)) = attempt {
                tcp = Some(stream);
                break;
            }
        }
        let Some(stream) = tcp else {
            if tokio::time::Instant::now() >= deadline {
                return Err("LDAP connection timed out".to_string());
            }
            return Err("LDAP connection failed".to_string());
        };
        let std_stream = stream
            .into_std()
            .map_err(|_| "LDAP connection failed".to_string())?;
        let mut settings = Self::ldap_settings(provider)
            .set_std_stream(StdStream::Tcp(std_stream));
        if let Some(config) = tls_config {
            settings = settings.set_config(config);
        }
        let remaining =
            deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err("LDAP connection timed out".to_string());
        }
        let (conn, ldap) = tokio::time::timeout(
            remaining,
            LdapConnAsync::with_settings(settings, url_raw),
        )
        .await
        .map_err(|_| "LDAP connection timed out".to_string())?
        .map_err(|_| "LDAP connection failed".to_string())?;
        ldap3::drive!(conn);
        Ok(ldap)
    }

    async fn bind_service(
        ldap: &mut ldap3::Ldap,
        binding: &Value,
        secrets: &BTreeMap<String, String>,
    ) -> Result<(), CredentialAuthError> {
        // Empty bind_dn performs an anonymous bind; the user is then located
        // via user_filter search before binding as the returned entry DN.
        // This is not a direct-bind DN-template flow (the directory must allow
        // anonymous search when no service account is configured).
        let bind_dn = binding["bind_dn"].as_str().unwrap_or_default();
        let bind_password = secrets
            .get("bind_password")
            .map(String::as_str)
            .unwrap_or_default();
        let bind = tokio::time::timeout(
            LDAP_OP_TIMEOUT,
            ldap.simple_bind(bind_dn, bind_password),
        )
        .await
        .map_err(|_| {
            CredentialAuthError::Unavailable(
                "LDAP service bind timed out".to_string(),
            )
        })?
        .map_err(|_| {
            CredentialAuthError::Unavailable(
                "LDAP service bind failed".to_string(),
            )
        })?;
        bind.success().map_err(|_| {
            CredentialAuthError::Unavailable(
                "LDAP service bind rejected".to_string(),
            )
        })?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl AuthProviderPlugin for LdapPlugin {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn display_name(&self) -> &'static str {
        "LDAP"
    }

    fn fields(&self) -> Vec<PluginFieldInfo> {
        vec![
            PluginFieldInfo {
                key: "url",
                scope: "provider",
                input: "text",
                required: true,
                secret: false,
                default: None,
            },
            PluginFieldInfo {
                key: "base_dn",
                scope: "provider",
                input: "text",
                required: true,
                secret: false,
                default: None,
            },
            PluginFieldInfo {
                key: "user_filter",
                scope: "provider",
                input: "text",
                required: true,
                secret: false,
                default: Some(json!("(uid={username})")),
            },
            PluginFieldInfo {
                key: "subject_attribute",
                scope: "provider",
                input: "text",
                required: false,
                secret: false,
                default: Some(json!("uid")),
            },
            PluginFieldInfo {
                key: "email_attribute",
                scope: "provider",
                input: "text",
                required: false,
                secret: false,
                default: Some(json!("mail")),
            },
            PluginFieldInfo {
                key: "name_attribute",
                scope: "provider",
                input: "text",
                required: false,
                secret: false,
                default: Some(json!("cn")),
            },
            PluginFieldInfo {
                key: "group_attribute",
                scope: "provider",
                input: "text",
                required: false,
                secret: false,
                default: Some(json!("memberOf")),
            },
            PluginFieldInfo {
                key: "start_tls",
                scope: "provider",
                input: "boolean",
                required: false,
                secret: false,
                default: Some(json!(false)),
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
                key: "allow_insecure_ldap",
                scope: "provider",
                input: "boolean",
                required: false,
                secret: false,
                default: Some(json!(false)),
            },
            PluginFieldInfo {
                key: "bind_dn",
                scope: "binding",
                input: "text",
                required: false,
                secret: false,
                default: None,
            },
            PluginFieldInfo {
                key: "bind_password",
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
                default: Some(json!(["openid", "email", "profile"])),
            },
            PluginFieldInfo {
                key: "extra_claims",
                scope: "binding",
                input: "text_list",
                required: false,
                secret: false,
                default: Some(json!(["groups"])),
            },
        ]
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        &SECRET_FIELDS
    }

    fn login_mode(&self) -> LoginMode {
        LoginMode::CredentialsForm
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
        let normalized = Self::parse_binding_config(config)?;
        Self::validate_secrets(&normalized, secrets)?;
        Ok(normalized)
    }

    async fn test_connection(
        &self,
        provider_config: &Value,
        binding_config: Option<&Value>,
        secrets: Option<&BTreeMap<String, String>>,
    ) -> Result<Value, String> {
        let provider = Self::parse_provider_config(provider_config)?;
        let mut ldap = Self::connect(&provider).await?;
        let bound = match binding_config {
            Some(config) => {
                let binding = Self::parse_binding_config(config)?;
                let empty = BTreeMap::new();
                let secrets = secrets.unwrap_or(&empty);
                Self::validate_secrets(&binding, secrets)?;
                Self::bind_service(&mut ldap, &binding, secrets)
                    .await
                    .map_err(|err| err.to_string())?;
                true
            },
            None => false,
        };
        let _ =
            tokio::time::timeout(Duration::from_secs(2), ldap.unbind()).await;
        Ok(json!({
            "url": provider["url"],
            "reachable": true,
            "bound": bound,
            "subject_attribute": provider["subject_attribute"],
            "warnings": [
                "Entries missing subject_attribute fall back to their entry DN; moving or renaming an entry changes the subject."
            ],
        }))
    }

    async fn start_login(
        &self,
        _provider_config: &Value,
        _binding_config: &Value,
        _secrets: &BTreeMap<String, String>,
        _ctx: &StartLoginContext<'_>,
    ) -> Result<LoginStart, String> {
        Err("LDAP uses the center credential form".to_string())
    }

    async fn complete_login(
        &self,
        _provider_config: &Value,
        _binding_config: &Value,
        _secrets: &BTreeMap<String, String>,
        _ctx: &LoginCallbackContext<'_>,
    ) -> Result<ExternalIdentity, String> {
        Err("LDAP does not use an upstream redirect callback".to_string())
    }

    async fn authenticate_credentials(
        &self,
        provider_config: &Value,
        binding_config: &Value,
        secrets: &BTreeMap<String, String>,
        username: &str,
        password: &str,
    ) -> Result<ExternalIdentity, CredentialAuthError> {
        let provider = Self::parse_provider_config(provider_config)?;
        let binding = Self::parse_binding_config(binding_config)?;
        Self::validate_secrets(&binding, secrets)?;
        let username = username.trim();
        if username.is_empty()
            || password.is_empty()
            || username.len() > MAX_USERNAME_BYTES
            || password.len() > MAX_PASSWORD_BYTES
        {
            return Err(CredentialAuthError::InvalidCredentials);
        }
        let user_filter = provider["user_filter"]
            .as_str()
            .unwrap_or_default()
            .replace("{username}", &escape_ldap_filter(username));
        if user_filter.len() > MAX_FILTER_BYTES {
            return Err(CredentialAuthError::InvalidCredentials);
        }
        tokio::time::timeout(LDAP_AUTH_FLOW_TIMEOUT, async {
            let mut ldap = Self::connect(&provider)
                .await
                .map_err(CredentialAuthError::Unavailable)?;
            let result = async {
                Self::bind_service(&mut ldap, &binding, secrets).await?;
                let base_dn = provider["base_dn"].as_str().unwrap_or_default();
                let subject_attr =
                    provider["subject_attribute"].as_str().unwrap_or("uid");
                let email_attr =
                    provider["email_attribute"].as_str().unwrap_or("mail");
                let name_attr =
                    provider["name_attribute"].as_str().unwrap_or("cn");
                let group_attr =
                    provider["group_attribute"].as_str().unwrap_or("memberOf");
                let attrs = vec![
                    subject_attr.to_string(),
                    email_attr.to_string(),
                    name_attr.to_string(),
                    group_attr.to_string(),
                ];
                let entry = search_single_user_entry(
                    &mut ldap,
                    base_dn,
                    &user_filter,
                    attrs,
                )
                .await?;
                let Some(entry) = entry else {
                    return Err(CredentialAuthError::InvalidCredentials);
                };
                let entry = SearchEntry::construct(entry);
                let bind = tokio::time::timeout(
                    LDAP_OP_TIMEOUT,
                    ldap.simple_bind(&entry.dn, password),
                )
                .await
                .map_err(|_| {
                    CredentialAuthError::Unavailable(
                        "LDAP user bind timed out".to_string(),
                    )
                })?
                .map_err(|_| {
                    CredentialAuthError::Unavailable(
                        "LDAP user bind failed".to_string(),
                    )
                })?;
                bind.success()
                    .map_err(|_| CredentialAuthError::InvalidCredentials)?;
                let subject = attr_values(&entry.attrs, subject_attr)
                    .into_iter()
                    .next()
                    .filter(|value| !value.is_empty())
                    .unwrap_or_else(|| entry.dn.clone());
                if subject.len() > MAX_ATTR_VALUE_BYTES {
                    return Err(CredentialAuthError::Unavailable(
                        "LDAP subject attribute exceeds limit".to_string(),
                    ));
                }
                let email = attr_values(&entry.attrs, email_attr)
                    .into_iter()
                    .next()
                    .filter(|value| !value.is_empty());
                if email
                    .as_ref()
                    .is_some_and(|value| value.len() > MAX_ATTR_VALUE_BYTES)
                {
                    return Err(CredentialAuthError::Unavailable(
                        "LDAP email attribute exceeds limit".to_string(),
                    ));
                }
                let name = attr_values(&entry.attrs, name_attr)
                    .into_iter()
                    .next()
                    .filter(|value| !value.is_empty());
                if name
                    .as_ref()
                    .is_some_and(|value| value.len() > MAX_ATTR_VALUE_BYTES)
                {
                    return Err(CredentialAuthError::Unavailable(
                        "LDAP name attribute exceeds limit".to_string(),
                    ));
                }
                let groups = attr_values(&entry.attrs, group_attr);
                if groups.len() > MAX_GROUP_VALUES
                    || groups
                        .iter()
                        .any(|value| value.len() > MAX_ATTR_VALUE_BYTES)
                {
                    return Err(CredentialAuthError::Unavailable(
                        "LDAP group attributes exceed limit".to_string(),
                    ));
                }
                let mut claims = Map::new();
                claims
                    .insert("sub".to_string(), Value::String(subject.clone()));
                if let Some(email) = email.as_ref() {
                    claims.insert(
                        "email".to_string(),
                        Value::String(email.clone()),
                    );
                }
                if let Some(name) = name.as_ref() {
                    claims.insert(
                        "name".to_string(),
                        Value::String(name.clone()),
                    );
                }
                if !groups.is_empty() {
                    claims.insert(
                        "groups".to_string(),
                        Value::Array(
                            groups.into_iter().map(Value::String).collect(),
                        ),
                    );
                }
                let serialized_len = serde_json::to_string(&claims)
                    .map(|encoded| encoded.len())
                    .unwrap_or(usize::MAX);
                if serialized_len > MAX_CLAIMS_BYTES {
                    return Err(CredentialAuthError::Unavailable(
                        "LDAP attribute response exceeds limit".to_string(),
                    ));
                }
                Ok(ExternalIdentity {
                    subject,
                    issuer: Some(format!(
                        "ldap:{}",
                        provider["url"].as_str().unwrap_or_default()
                    )),
                    email,
                    name,
                    claims,
                })
            }
            .await;
            let _ = tokio::time::timeout(Duration::from_secs(2), ldap.unbind())
                .await;
            result
        })
        .await
        .unwrap_or_else(|_| {
            Err(CredentialAuthError::Unavailable(
                "LDAP authentication timed out".to_string(),
            ))
        })
    }
}

async fn search_single_user_entry(
    ldap: &mut ldap3::Ldap,
    base_dn: &str,
    user_filter: &str,
    attrs: Vec<String>,
) -> Result<Option<ResultEntry>, CredentialAuthError> {
    ldap.with_search_options(SearchOptions::new().sizelimit(2).timelimit(5));
    tokio::time::timeout(LDAP_OP_TIMEOUT, async {
        let mut stream = ldap
            .streaming_search(base_dn, Scope::Subtree, user_filter, attrs)
            .await
            .map_err(|_| {
                CredentialAuthError::Unavailable(
                    "LDAP search failed".to_string(),
                )
            })?;
        let mut found: Option<ResultEntry> = None;
        let mut seen = 0usize;
        let mut total_bytes = 0usize;
        loop {
            match stream.next().await {
                Ok(Some(entry)) => {
                    seen = seen.saturating_add(1);
                    if seen > 1 {
                        let _ = stream.finish().await;
                        return Err(CredentialAuthError::InvalidCredentials);
                    }
                    let entry_bytes = ldap_entry_size(&entry);
                    total_bytes = total_bytes.saturating_add(entry_bytes);
                    if entry_bytes > MAX_SEARCH_ENTRY_BYTES
                        || total_bytes > MAX_SEARCH_TOTAL_BYTES
                    {
                        let _ = stream.finish().await;
                        return Err(CredentialAuthError::Unavailable(
                            "LDAP search response exceeds limit".to_string(),
                        ));
                    }
                    found = Some(entry);
                },
                Ok(None) => {
                    let search_result = stream.finish().await;
                    search_result.success().map_err(|_| {
                        CredentialAuthError::Unavailable(
                            "LDAP search rejected".to_string(),
                        )
                    })?;
                    return Ok(found);
                },
                Err(_) => {
                    let _ = stream.finish().await;
                    return Err(CredentialAuthError::Unavailable(
                        "LDAP search failed".to_string(),
                    ));
                },
            }
        }
    })
    .await
    .map_err(|_| {
        CredentialAuthError::Unavailable("LDAP search timed out".to_string())
    })?
}

fn ldap_entry_size(entry: &ResultEntry) -> usize {
    // Post-decode check only: the BER message has already been allocated as a
    // ResultEntry by ldap3 before this function is called.
    ldap_structure_size(&entry.0, 0)
}

fn ldap_structure_size(tag: &StructureTag, depth: usize) -> usize {
    if depth > MAX_LDAP_TAG_DEPTH {
        return usize::MAX;
    }
    let overhead = 8usize;
    match &tag.payload {
        PL::P(bytes) => overhead.saturating_add(bytes.len()),
        PL::C(children) => {
            let mut size = overhead;
            for child in children {
                size =
                    size.saturating_add(ldap_structure_size(child, depth + 1));
                if size > MAX_SEARCH_ENTRY_BYTES {
                    return size;
                }
            }
            size
        },
    }
}

fn attr_values(
    attrs: &HashMap<String, Vec<String>>,
    name: &str,
) -> Vec<String> {
    attrs
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, values)| values.clone())
        .unwrap_or_default()
}

/// RFC 4515 filter value escaping for the `{username}` placeholder.
fn escape_ldap_filter(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\5c"),
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\0' => out.push_str("\\00"),
            other => out.push(other),
        }
    }
    out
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

fn required_text(
    obj: &Map<String, Value>,
    key: &str,
    max_len: usize,
) -> Result<String, String> {
    let value = obj
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("{key} is required"))?;
    if value.len() > max_len {
        return Err(format!("{key} must be at most {max_len} characters"));
    }
    Ok(value.to_string())
}

fn optional_attribute(
    obj: &Map<String, Value>,
    key: &str,
    default: &str,
) -> Result<String, String> {
    let value = match obj.get(key) {
        None | Some(Value::Null) => default.to_string(),
        Some(Value::String(raw)) => raw.trim().to_string(),
        Some(_) => return Err(format!("{key} must be a string")),
    };
    if value.is_empty() || value.len() > MAX_ATTR_LEN {
        return Err(format!("{key} must be 1-{MAX_ATTR_LEN} characters"));
    }
    if value.bytes().any(|byte| !(0x21..=0x7e).contains(&byte)) {
        return Err(format!(
            "{key} must not contain whitespace or control characters"
        ));
    }
    Ok(value)
}

fn validate_ldap_url(
    raw: &str,
    allow_private: bool,
    allow_insecure: bool,
    start_tls: bool,
) -> Result<String, String> {
    if raw.is_empty() || raw.len() > MAX_URL_LEN {
        return Err(format!("url must be 1-{MAX_URL_LEN} characters"));
    }
    if crate::auth::oidc_http::raw_url_has_whitespace_or_control(raw) {
        return Err("url must be an absolute ldap(s) URL".to_string());
    }
    let url = url::Url::parse(raw)
        .map_err(|_| "url must be an absolute ldap(s) URL".to_string())?;
    let scheme = url.scheme();
    if scheme != "ldaps" && scheme != "ldap" {
        return Err("url must use ldaps:// or ldap://".to_string());
    }
    if scheme == "ldap" && !start_tls && !allow_insecure {
        return Err(
            "ldap:// URLs require StartTLS or allow_insecure_ldap; prefer ldaps://"
                .to_string(),
        );
    }
    if scheme == "ldaps" && start_tls {
        return Err("start_tls is only valid for ldap:// URLs".to_string());
    }
    if crate::auth::oidc_http::url_has_userinfo(raw, &url) {
        return Err("url must not contain credentials".to_string());
    }
    if !matches!(url.path(), "" | "/") {
        return Err("url must not include a path".to_string());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("url must not include a query or fragment".to_string());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "url has no host".to_string())?;
    net_policy::validate_host_literal(host, allow_private, "url")?;
    Ok(raw.trim_end_matches('/').to_string())
}

fn normalize_scopes(value: &Value) -> Result<Vec<String>, String> {
    let Some(items) = value.as_array() else {
        return Err("scopes must be an array of strings".to_string());
    };
    if items.len() > 32 {
        return Err("at most 32 scopes are supported".to_string());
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
        if scope.len() > 128 {
            return Err("scope must be at most 128 characters".to_string());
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
        return Ok(vec!["groups".to_string()]);
    };
    if value.is_null() {
        return Ok(vec!["groups".to_string()]);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn plugin() -> LdapPlugin {
        LdapPlugin
    }

    fn provider() -> Value {
        json!({
            "url": "ldaps://ldap.example.com:636",
            "base_dn": "ou=people,dc=example,dc=com",
            "user_filter": "(uid={username})",
        })
    }

    #[test]
    fn provider_config_requires_filter_placeholder_and_defaults() {
        let config = plugin().validate_provider_config(&provider()).unwrap();
        assert_eq!(config["subject_attribute"], "uid");
        assert_eq!(config["email_attribute"], "mail");
        assert_eq!(config["name_attribute"], "cn");
        assert_eq!(config["group_attribute"], "memberOf");
        assert_eq!(config["start_tls"], false);

        let mut missing = provider();
        missing["user_filter"] = json!("(uid=alice)");
        assert!(plugin()
            .validate_provider_config(&missing)
            .unwrap_err()
            .contains("{username}"));
    }

    #[test]
    fn provider_config_guards_transport_and_private_networks() {
        let p = plugin();
        let mut plain = provider();
        plain["url"] = json!("ldap://ldap.example.com:389");
        assert!(p
            .validate_provider_config(&plain)
            .unwrap_err()
            .contains("allow_insecure_ldap"));
        plain["allow_private_network"] = json!(true);
        plain["allow_insecure_ldap"] = json!(true);
        assert!(p.validate_provider_config(&plain).is_ok());

        let mut private = provider();
        private["url"] = json!("ldaps://10.0.0.5:636");
        assert!(p
            .validate_provider_config(&private)
            .unwrap_err()
            .contains("private network"));
        private["allow_private_network"] = json!(true);
        assert!(p.validate_provider_config(&private).is_ok());

        let mut empty_userinfo = provider();
        empty_userinfo["url"] = json!("ldaps://@ldap.example.com:636");
        assert!(p
            .validate_provider_config(&empty_userinfo)
            .unwrap_err()
            .contains("credentials"));
        let mut control = provider();
        control["url"] = json!("ldaps://ldap.example.com:636\n/x");
        assert!(p
            .validate_provider_config(&control)
            .unwrap_err()
            .contains("ldap(s) URL"));

        let mut start_tls = provider();
        start_tls["start_tls"] = json!(true);
        assert!(p
            .validate_provider_config(&start_tls)
            .unwrap_err()
            .contains("ldap://"));

        let mut start_tls_plain = provider();
        start_tls_plain["url"] = json!("ldap://ldap.example.com:389");
        start_tls_plain["start_tls"] = json!(true);
        assert!(p.validate_provider_config(&start_tls_plain).is_ok());
    }

    #[test]
    fn binding_secrets_require_password_when_bind_dn_is_set() {
        let p = plugin();
        assert!(p
            .validate_binding_config(
                &json!({"bind_dn": "cn=svc"}),
                &BTreeMap::new()
            )
            .unwrap_err()
            .contains("bind_password"));
        let mut secrets = BTreeMap::new();
        secrets.insert("bind_password".to_string(), "pw".to_string());
        let config = p
            .validate_binding_config(&json!({"bind_dn": "cn=svc"}), &secrets)
            .unwrap();
        assert_eq!(config["bind_dn"], "cn=svc");
        assert_eq!(config["extra_claims"], json!(["groups"]));
        assert_eq!(config["scopes"], json!(["openid", "email", "profile"]));
        let custom = p
            .validate_binding_config(
                &json!({"scopes": ["email"]}),
                &BTreeMap::new(),
            )
            .unwrap();
        assert_eq!(custom["scopes"], json!(["openid", "email"]));
        assert!(p
            .validate_binding_config(&json!({"unknown": 1}), &BTreeMap::new())
            .unwrap_err()
            .contains("unknown config field"));
    }

    #[test]
    fn ldap_filter_escaping_handles_injection_characters() {
        assert_eq!(escape_ldap_filter("alice"), "alice");
        assert_eq!(
            escape_ldap_filter("a*b(c)d\\e\0"),
            "a\\2ab\\28c\\29d\\5ce\\00"
        );
    }

    #[test]
    fn ldap_search_structure_size_rejects_oversized_and_deep_entries() {
        use ldap3::asn1::TagClass;

        let leaf = StructureTag {
            class: TagClass::Universal,
            id: 4,
            payload: PL::P(vec![0; MAX_SEARCH_ENTRY_BYTES]),
        };
        assert!(ldap_structure_size(&leaf, 0) > MAX_SEARCH_ENTRY_BYTES);

        let mut nested = StructureTag {
            class: TagClass::Universal,
            id: 4,
            payload: PL::P(vec![1]),
        };
        for _ in 0..MAX_LDAP_TAG_DEPTH + 2 {
            nested = StructureTag {
                class: TagClass::Universal,
                id: 16,
                payload: PL::C(vec![nested]),
            };
        }
        assert!(ldap_structure_size(&nested, 0) > MAX_SEARCH_ENTRY_BYTES);
    }

    #[tokio::test]
    async fn starttls_upgrades_to_verified_tls_and_binds() {
        use std::sync::Arc;

        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::TlsAcceptor;

        async fn read_frame<S: AsyncRead + Unpin>(
            stream: &mut S,
        ) -> Option<Vec<u8>> {
            let mut head = [0u8; 2];
            stream.read_exact(&mut head).await.ok()?;
            if head[0] != 0x30 {
                return None;
            }
            let len = if head[1] & 0x80 == 0 {
                head[1] as usize
            } else {
                let count = (head[1] & 0x7f) as usize;
                let mut bytes = vec![0u8; count];
                stream.read_exact(&mut bytes).await.ok()?;
                bytes
                    .iter()
                    .fold(0usize, |acc, byte| (acc << 8) | (*byte as usize))
            };
            let mut body = vec![0u8; len];
            stream.read_exact(&mut body).await.ok()?;
            Some(body)
        }

        fn parse_message(body: &[u8]) -> Option<(i64, u8)> {
            let mut idx = 0usize;
            let (id_tag, id_bytes) = read_tlv(body, &mut idx)?;
            if id_tag != 0x02 {
                return None;
            }
            let msg_id = parse_int(id_bytes);
            let (op_tag, _) = read_tlv(body, &mut idx)?;
            Some((msg_id, op_tag))
        }

        fn result_message(msg_id: i64, op_tag: u8) -> Vec<u8> {
            let mut content = ber_enum(0);
            content.extend(ber_octet(""));
            content.extend(ber_octet(""));
            let mut body = ber_int(msg_id);
            body.extend(ber_tlv(op_tag, &content));
            ber_tlv(0x30, &body)
        }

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

        fn read_tlv<'a>(
            buf: &'a [u8],
            idx: &mut usize,
        ) -> Option<(u8, &'a [u8])> {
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

        let certified =
            rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()])
                .unwrap();
        let cert_der = certified.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        #[allow(deprecated)]
        let ring_provider = rustls::crypto::ring::default_provider();
        let _ = ring_provider.clone().install_default();
        let crypto = Arc::new(ring_provider);
        let server_config =
            rustls::ServerConfig::builder_with_provider(crypto.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let first = read_frame(&mut stream).await.unwrap();
            let (msg_id, op_tag) = parse_message(&first).unwrap();
            assert_eq!(op_tag, 0x77, "expected LDAP StartTLS extended request");
            stream
                .write_all(&result_message(msg_id, 0x78))
                .await
                .unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            let bind = read_frame(&mut tls).await.unwrap();
            let (bind_id, bind_tag) = parse_message(&bind).unwrap();
            assert_eq!(bind_tag, 0x60, "expected LDAP bind after StartTLS");
            tls.write_all(&result_message(bind_id, 0x61)).await.unwrap();
            true
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_config = rustls::ClientConfig::builder_with_provider(crypto)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let provider_config = json!({
            "url": format!("ldap://127.0.0.1:{port}"),
            "base_dn": "ou=people,dc=example,dc=com",
            "user_filter": "(uid={username})",
            "start_tls": true,
            "allow_private_network": true,
        });
        let mut ldap = LdapPlugin::connect_inner(
            &provider_config,
            Some(Arc::new(client_config)),
        )
        .await
        .expect("StartTLS connection with trusted certificate");
        LdapPlugin::bind_service(&mut ldap, &json!({}), &BTreeMap::new())
            .await
            .expect("bind over StartTLS");
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            ldap.unbind(),
        )
        .await;
        assert!(server.await.unwrap());
    }

    #[tokio::test]
    async fn ldaps_rejects_untrusted_server_certificate() {
        use std::sync::Arc;

        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio_rustls::TlsAcceptor;

        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
                .unwrap();
        let cert_der = certified.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let _ = provider.clone().install_default();
        let provider = Arc::new(provider);
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            acceptor.accept(stream).await.is_err()
        });
        let provider_config = json!({
            "url": format!("ldaps://127.0.0.1:{port}"),
            "base_dn": "ou=people,dc=example,dc=com",
            "user_filter": "(uid={username})",
            "allow_private_network": true,
        });
        let result = LdapPlugin::connect(&provider_config).await;
        let err = result.expect_err("untrusted LDAPS certificate accepted");
        assert!(
            err.contains("LDAP connection failed"),
            "unexpected error: {err}"
        );
        assert!(
            server.await.unwrap(),
            "server must observe rejected TLS handshake"
        );
    }

    #[test]
    fn ldap_plugin_uses_credential_form_mode() {
        assert_eq!(plugin().login_mode(), LoginMode::CredentialsForm);
        assert_eq!(plugin().secret_fields(), &["bind_password"]);
    }
    #[test]
    fn binding_scope_and_claim_names_use_shared_validation() {
        let p = plugin();
        let config = p
            .validate_binding_config(
                &json!({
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
                    &json!({"scopes": [scope]}),
                    &BTreeMap::new(),
                )
                .unwrap_err();
            assert!(err.contains("scope"), "{scope}: {err}");
        }
        assert!(p
            .validate_binding_config(
                &json!({"extra_claims": ["bad claim"]}),
                &BTreeMap::new(),
            )
            .is_err());
        assert!(p
            .validate_binding_config(
                &json!({"extra_claims": ["bad\nclaim"]}),
                &BTreeMap::new(),
            )
            .is_err());
    }
}
