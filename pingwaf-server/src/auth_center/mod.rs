//! Unified authentication platform.
//!
//! Providers are external identity sources with a built-in plugin per `kind`.
//! The module provides the plugin contract, consumer bindings, runtime login
//! flows and the OIDC Provider facade over a shared storage model.

pub mod consumer;
pub mod ldap;
pub mod oauth2;
pub mod oidc;
pub mod runtime;
pub mod secrets;
pub mod settings;

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

/// Replaces stored secret values in API responses.
pub const SECRET_MASK: &str = "***";

const MAX_CLAIM_NAME_LEN: usize = 256;

/// Validates and trims a claim name shared by the built-in provider plugins.
/// Claim names must be printable ASCII without whitespace or control bytes so
/// persisted configuration cannot diverge from runtime claim handling.
pub(crate) fn validate_claim_name(
    raw: &str,
    label: &str,
) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() || value.len() > MAX_CLAIM_NAME_LEN {
        return Err(format!(
            "{label} must be 1-{MAX_CLAIM_NAME_LEN} characters"
        ));
    }
    if value.bytes().any(|byte| !(0x21..=0x7e).contains(&byte)) {
        return Err(format!(
            "{label} must not contain whitespace or control characters"
        ));
    }
    Ok(value.to_string())
}

/// A configuration field advertised by a provider plugin.
#[derive(Clone, Debug, Serialize)]
pub struct PluginFieldInfo {
    pub key: &'static str,
    /// Where the field lives: `provider` or `binding`.
    pub scope: &'static str,
    /// UI input hint: `text`, `boolean` or `scopes`.
    pub input: &'static str,
    pub required: bool,
    pub secret: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<Value>,
}

/// Static metadata exposed to the management UI for one plugin kind.
#[derive(Clone, Debug, Serialize)]
pub struct PluginInfo {
    pub kind: String,
    pub display_name: String,
    pub supports_connection_test: bool,
    pub fields: Vec<PluginFieldInfo>,
    pub secret_fields: Vec<&'static str>,
}

/// Start of a browser login flow returned by a redirect-style plugin.
#[derive(Clone, Debug)]
pub struct LoginStart {
    pub redirect_url: String,
    /// PKCE verifier the plugin generated for the upstream exchange, if any.
    pub pkce_verifier: Option<String>,
}

/// Error returned by credential-form authentication, distinguishing a wrong
/// username/password from an unavailable upstream directory or network error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialAuthError {
    /// Username or password was rejected by the identity source.
    InvalidCredentials,
    /// The identity source could not be reached or answered incorrectly.
    Unavailable(String),
}

impl std::fmt::Display for CredentialAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCredentials => f.write_str("invalid credentials"),
            Self::Unavailable(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for CredentialAuthError {}

impl From<String> for CredentialAuthError {
    fn from(message: String) -> Self {
        Self::Unavailable(message)
    }
}

/// How a provider plugin authenticates a browser user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginMode {
    /// Redirect the browser to an upstream authorization endpoint.
    Redirect,
    /// Render the center's credential form and call the plugin directly.
    CredentialsForm,
}

/// Context passed to `start_login`.
#[derive(Clone, Debug)]
pub struct StartLoginContext<'a> {
    pub redirect_uri: &'a str,
    pub state: &'a str,
    pub nonce: &'a str,
}

/// Context passed to `complete_login` after the upstream callback.
#[derive(Clone, Debug)]
pub struct LoginCallbackContext<'a> {
    pub code: &'a str,
    pub redirect_uri: &'a str,
    pub nonce: &'a str,
    pub pkce_verifier: &'a str,
}

/// Normalised identity returned by a plugin after a successful login.
#[derive(Clone, Debug)]
pub struct ExternalIdentity {
    pub subject: String,
    pub issuer: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
    pub claims: serde_json::Map<String, Value>,
}

/// Built-in provider plugin contract.
///
/// Plugins perform config validation, connection testing and browser login
/// protocol handling; the center runtime owns state/cookies, codes and the
/// downstream OIDC Provider facade.
#[async_trait::async_trait]
pub trait AuthProviderPlugin: Send + Sync {
    fn kind(&self) -> &'static str;
    fn display_name(&self) -> &'static str;
    fn supports_connection_test(&self) -> bool {
        true
    }
    fn fields(&self) -> Vec<PluginFieldInfo>;
    fn secret_fields(&self) -> &'static [&'static str];

    /// How the browser flow starts for this plugin; defaults to redirect.
    fn login_mode(&self) -> LoginMode {
        LoginMode::Redirect
    }

    /// Validates and normalises the provider-level non-secret configuration.
    fn validate_provider_config(&self, config: &Value)
        -> Result<Value, String>;

    /// Validates and normalises the binding-level non-secret configuration and
    /// checks the declared secret values (already merged with stored values by
    /// the API layer).
    fn validate_binding_config(
        &self,
        config: &Value,
        secrets: &BTreeMap<String, String>,
    ) -> Result<Value, String>;

    /// Verifies connectivity to the upstream provider. Implementations must
    /// never include secret values in the returned details or error text.
    async fn test_connection(
        &self,
        provider_config: &Value,
        binding_config: Option<&Value>,
        secrets: Option<&BTreeMap<String, String>>,
    ) -> Result<Value, String>;

    /// Starts a browser login flow and returns the upstream redirect URL.
    async fn start_login(
        &self,
        _provider_config: &Value,
        _binding_config: &Value,
        _secrets: &BTreeMap<String, String>,
        _ctx: &StartLoginContext<'_>,
    ) -> Result<LoginStart, String> {
        Err(format!(
            "provider kind '{}' does not support browser login yet",
            self.kind()
        ))
    }

    /// Completes a browser login flow after the upstream redirect.
    async fn complete_login(
        &self,
        _provider_config: &Value,
        _binding_config: &Value,
        _secrets: &BTreeMap<String, String>,
        _ctx: &LoginCallbackContext<'_>,
    ) -> Result<ExternalIdentity, String> {
        Err(format!(
            "provider kind '{}' does not support browser login yet",
            self.kind()
        ))
    }

    /// Verifies credentials submitted through the center's credential form.
    async fn authenticate_credentials(
        &self,
        _provider_config: &Value,
        _binding_config: &Value,
        _secrets: &BTreeMap<String, String>,
        _username: &str,
        _password: &str,
    ) -> Result<ExternalIdentity, CredentialAuthError> {
        Err(CredentialAuthError::Unavailable(format!(
            "provider kind '{}' does not support credential login",
            self.kind()
        )))
    }
}

static OIDC_PLUGIN: oidc::OidcPlugin = oidc::OidcPlugin;
static OAUTH2_PLUGIN: oauth2::OAuth2Plugin = oauth2::OAuth2Plugin;
static LDAP_PLUGIN: ldap::LdapPlugin = ldap::LdapPlugin;

/// Looks up a built-in plugin by its persisted `kind` value.
pub fn plugin_for(kind: &str) -> Option<&'static dyn AuthProviderPlugin> {
    match kind.trim() {
        "oidc" => Some(&OIDC_PLUGIN),
        "oauth2" => Some(&OAUTH2_PLUGIN),
        "ldap" => Some(&LDAP_PLUGIN),
        _ => None,
    }
}

/// All built-in plugins in a stable order.
pub fn plugins() -> Vec<&'static dyn AuthProviderPlugin> {
    vec![&OIDC_PLUGIN, &OAUTH2_PLUGIN, &LDAP_PLUGIN]
}

/// Builds the serialisable metadata for one plugin.
pub fn plugin_info(plugin: &dyn AuthProviderPlugin) -> PluginInfo {
    PluginInfo {
        kind: plugin.kind().to_string(),
        display_name: plugin.display_name().to_string(),
        supports_connection_test: plugin.supports_connection_test(),
        fields: plugin.fields(),
        secret_fields: plugin.secret_fields().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_exposes_only_builtin_kinds() {
        let kinds: Vec<String> = plugins()
            .into_iter()
            .map(|p| p.kind().to_string())
            .collect();
        assert_eq!(
            kinds,
            vec!["oidc".to_string(), "oauth2".to_string(), "ldap".to_string()]
        );
        assert!(plugin_for("oidc").is_some());
        assert!(plugin_for("oidc ").is_some());
        assert!(plugin_for("oauth2").is_some());
        assert!(plugin_for("ldap").is_some());
        assert!(plugin_for("").is_none());
    }

    #[test]
    fn metadata_lists_provider_binding_and_secret_fields() {
        let plugin = plugin_for("oidc").unwrap();
        let info = plugin_info(plugin);
        assert_eq!(info.kind, "oidc");
        assert!(info.supports_connection_test);
        assert_eq!(info.secret_fields, vec!["client_secret"]);
        assert!(info.fields.iter().any(|field| {
            field.key == "issuer"
                && field.scope == "provider"
                && field.required
                && !field.secret
        }));
        assert!(info.fields.iter().any(|field| {
            field.key == "client_secret"
                && field.scope == "binding"
                && field.secret
        }));
    }
}
