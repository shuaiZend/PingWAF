//! Pure helpers for the unified authentication platform singleton settings.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

/// Existing material loaded from the settings row before filling gaps.
#[derive(Clone, Default)]
pub struct MaterialInput {
    pub master_secret: String,
    pub private_key_der_b64: String,
    pub jwk_x: String,
    pub jwk_y: String,
    pub kid: String,
}

impl std::fmt::Debug for MaterialInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MaterialInput")
            .field("master_secret", &"<redacted>")
            .field("private_key_der_b64", &"<redacted>")
            .field("jwk_x", &self.jwk_x)
            .field("jwk_y", &self.jwk_y)
            .field("kid", &self.kid)
            .finish()
    }
}

/// Complete material persisted on the singleton settings row.
#[derive(Clone, PartialEq, Eq)]
pub struct CenterMaterial {
    pub master_secret: String,
    pub private_key_der_b64: String,
    pub jwk_x: String,
    pub jwk_y: String,
    pub kid: String,
}

fn random_token(bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; bytes];
    let rng = SystemRandom::new();
    ring::rand::SecureRandom::fill(&rng, &mut buf)
        .map_err(|err| format!("secure random generation failed: {err}"))?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

impl std::fmt::Debug for CenterMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CenterMaterial")
            .field("master_secret", &"<redacted>")
            .field("private_key_der_b64", &"<redacted>")
            .field("jwk_x", &self.jwk_x)
            .field("jwk_y", &self.jwk_y)
            .field("kid", &self.kid)
            .finish()
    }
}

/// Fills missing master secret / ES256 key material without rotating complete
/// material. Partial key material is regenerated as one set so public JWK and
/// private key can never drift apart.
pub fn ensure_material(input: MaterialInput) -> Result<CenterMaterial, String> {
    let master_secret = if input.master_secret.is_empty() {
        random_token(32)?
    } else {
        input.master_secret
    };
    let key_complete = !input.private_key_der_b64.is_empty()
        && !input.jwk_x.is_empty()
        && !input.jwk_y.is_empty()
        && !input.kid.is_empty();
    if key_complete {
        return Ok(CenterMaterial {
            master_secret,
            private_key_der_b64: input.private_key_der_b64,
            jwk_x: input.jwk_x,
            jwk_y: input.jwk_y,
            kid: input.kid,
        });
    }
    let rng = SystemRandom::new();
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|err| format!("EC key generation failed: {err}"))?;
    let key_pair = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        pkcs8.as_ref(),
        &rng,
    )
    .map_err(|err| format!("EC key loading failed: {err}"))?;
    let public = key_pair.public_key().as_ref();
    if public.len() != 65 || public[0] != 4 {
        return Err("unexpected EC public key format".to_string());
    }
    Ok(CenterMaterial {
        master_secret,
        private_key_der_b64: URL_SAFE_NO_PAD.encode(pkcs8.as_ref()),
        jwk_x: URL_SAFE_NO_PAD.encode(&public[1..33]),
        jwk_y: URL_SAFE_NO_PAD.encode(&public[33..65]),
        kid: random_token(12)?,
    })
}

/// Normalises the public origin of the center. Empty is allowed for an
/// unconfigured/disabled center; callers requiring it enforce non-empty.
pub fn normalize_public_url(raw: &str) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    if value.len() > 512 {
        return Err("public_url must be at most 512 characters".to_string());
    }
    let candidate =
        if value.starts_with("http://") || value.starts_with("https://") {
            value.to_string()
        } else {
            format!("https://{value}")
        };
    let mut url = url::Url::parse(&candidate).map_err(|_| {
        "public_url must be a domain or absolute http(s) URL".to_string()
    })?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err("public_url must use http or https".to_string());
    }
    if crate::auth::oidc_http::url_has_userinfo(&candidate, &url) {
        return Err("public_url must not include credentials".to_string());
    }
    let Some(host) = url.host_str() else {
        return Err("public_url must include a host".to_string());
    };
    if url.scheme() == "http" && !crate::net_policy::is_loopback_host(host) {
        return Err(
            "public_url must use HTTPS (HTTP is only allowed for localhost)"
                .to_string(),
        );
    }
    if url.path() != "/" && !url.path().is_empty() {
        return Err("public_url must not include a path".to_string());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("public_url must not include query or fragment".to_string());
    }
    url.set_path("");
    Ok(url.to_string().trim_end_matches('/').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_url_normalization_accepts_domain_or_origin() {
        assert_eq!(
            normalize_public_url("auth.pingwaf.local").unwrap(),
            "https://auth.pingwaf.local"
        );
        assert_eq!(
            normalize_public_url(" https://auth.pingwaf.local/ ").unwrap(),
            "https://auth.pingwaf.local"
        );
        assert_eq!(
            normalize_public_url("http://127.0.0.1:9082").unwrap(),
            "http://127.0.0.1:9082"
        );
        assert_eq!(
            normalize_public_url("http://localhost:9082").unwrap(),
            "http://localhost:9082"
        );
        assert_eq!(
            normalize_public_url("https://auth.pingwaf.local").unwrap(),
            "https://auth.pingwaf.local"
        );
        assert_eq!(normalize_public_url("  ").unwrap(), "");
        assert!(normalize_public_url("auth.pingwaf.local/path").is_err());
        assert!(normalize_public_url("ftp://auth.pingwaf.local").is_err());
        assert!(normalize_public_url("http://auth.pingwaf.local").is_err());
        assert!(normalize_public_url("https://@auth.pingwaf.local").is_err());
        assert!(normalize_public_url("http://@localhost:9082").is_err());
        assert!(
            normalize_public_url("https://user@auth.pingwaf.local").is_err()
        );
        assert!(normalize_public_url("https://u:p@auth.pingwaf.local").is_err());
        assert!(normalize_public_url("@auth.pingwaf.local").is_err());
    }

    #[test]
    fn material_generation_is_complete_and_stable_when_present() {
        let first = ensure_material(MaterialInput::default()).unwrap();
        assert!(!first.master_secret.is_empty());
        assert_eq!(first.jwk_x.len(), 43);
        assert_eq!(first.jwk_y.len(), 43);
        assert!(!first.kid.is_empty());

        let second = ensure_material(MaterialInput {
            master_secret: first.master_secret.clone(),
            private_key_der_b64: first.private_key_der_b64.clone(),
            jwk_x: first.jwk_x.clone(),
            jwk_y: first.jwk_y.clone(),
            kid: first.kid.clone(),
        })
        .unwrap();
        assert_eq!(second, first);
    }

    #[test]
    fn material_debug_redacts_secret_fields() {
        let material = ensure_material(MaterialInput::default()).unwrap();
        let input = MaterialInput {
            master_secret: material.master_secret.clone(),
            private_key_der_b64: material.private_key_der_b64.clone(),
            jwk_x: material.jwk_x.clone(),
            jwk_y: material.jwk_y.clone(),
            kid: material.kid.clone(),
        };
        let rendered = format!("{material:?} {input:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains(&material.master_secret));
        assert!(!rendered.contains(&material.private_key_der_b64));
    }

    #[test]
    fn partial_key_material_is_regenerated_as_one_set() {
        let first = ensure_material(MaterialInput::default()).unwrap();
        let repaired = ensure_material(MaterialInput {
            master_secret: "existing-master".to_string(),
            private_key_der_b64: first.private_key_der_b64.clone(),
            jwk_x: String::new(),
            jwk_y: first.jwk_y.clone(),
            kid: first.kid.clone(),
        })
        .unwrap();
        assert_eq!(repaired.master_secret, "existing-master");
        assert_ne!(repaired.jwk_x, "");
        assert_ne!(repaired.private_key_der_b64, first.private_key_der_b64);
    }
}
