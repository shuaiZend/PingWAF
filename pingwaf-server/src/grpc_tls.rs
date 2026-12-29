//! The certificate the agent-facing gRPC listener serves.
//!
//! Explicit `grpc_tls_cert` / `grpc_tls_key` files win when configured.
//! Otherwise the listener uses its own persisted, self-signed certificate
//! (`control_plane_certificates.purpose = 'grpc'`). Keeping that certificate
//! separate from the dashboard HTTPS certificate means rotating the console
//! pair never changes what agents pin or verify.

use anyhow::Context;
use sea_orm::DatabaseConnection;

use crate::api::system_tls;
use crate::config::ServerConfig;
use crate::models::{control_plane_certificate, tls_source};
use crate::pki::mtls::MtlsError;
use crate::pki::tls;

/// Public description of one certificate served by the gRPC listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedCertificate {
    /// `self_signed` or `uploaded`.
    pub source: String,
    /// PEM chain the listener serves (leaf first).
    pub cert_pem: String,
    pub common_name: Option<String>,
    pub sans: Vec<String>,
}

impl ServedCertificate {
    /// Reads metadata and the served PEM from an arbitrary certificate file.
    pub fn from_pem(cert_pem: &str) -> Result<Self, MtlsError> {
        let (meta, sans) = tls::describe(cert_pem)?;
        // Explicit files are operator-managed. Only a certificate whose
        // subject/issuer match AND whose signature verifies under its own key
        // is pinned as a self-signed trust anchor; anything else is treated
        // conservatively as an uploaded/public chain.
        let source = if tls::is_self_signed(cert_pem)? {
            tls_source::SELF_SIGNED
        } else {
            tls_source::UPLOADED
        };
        Ok(Self {
            source: source.to_string(),
            cert_pem: cert_pem.to_string(),
            common_name: meta.common_name,
            sans,
        })
    }

    pub fn from_model(row: control_plane_certificate::Model) -> Self {
        let sans =
            serde_json::from_value::<Vec<String>>(row.sans).unwrap_or_default();
        Self {
            source: row.source,
            cert_pem: row.cert_pem,
            common_name: row.common_name,
            sans,
        }
    }
}

/// The certificate pair the gRPC server builder needs.
#[derive(Debug, Clone)]
pub struct GrpcServerCertificate {
    pub info: ServedCertificate,
    pub key_pem: String,
}

/// Reads the explicitly configured certificate/key pair, if any.
///
/// Both paths must be present and readable; a half-configured pair is an error
/// rather than a silent fallback to plaintext or a generated certificate.
pub fn read_configured_pair(
    config: &ServerConfig,
) -> anyhow::Result<Option<(String, String)>> {
    match (&config.grpc_tls_cert, &config.grpc_tls_key) {
        (Some(cert_path), Some(key_path)) => {
            let cert = std::fs::read_to_string(cert_path).map_err(|err| {
                anyhow::anyhow!(
                    "failed to read gRPC TLS certificate {cert_path}: {err}"
                )
            })?;
            let key = std::fs::read_to_string(key_path).map_err(|err| {
                anyhow::anyhow!("failed to read gRPC TLS key {key_path}: {err}")
            })?;
            Ok(Some((cert, key)))
        },
        (None, None) => Ok(None),
        _ => Err(anyhow::anyhow!(
            "grpc_tls_cert and grpc_tls_key must be configured together"
        )),
    }
}

/// Resolves an explicitly configured certificate without touching the database.
///
/// Returns `None` when no explicit pair is configured; a half-configured or
/// invalid pair returns an error.
pub fn configured_certificate_info(
    config: &ServerConfig,
) -> anyhow::Result<Option<ServedCertificate>> {
    let Some((cert_pem, _)) = read_configured_pair(config)? else {
        return Ok(None);
    };
    let info = ServedCertificate::from_pem(&cert_pem).map_err(|err| {
        anyhow::anyhow!("invalid configured gRPC TLS certificate: {err}")
    })?;
    Ok(Some(info))
}

/// Resolves the certificate pair to serve when gRPC TLS is enabled.
///
/// Returns `None` only when `grpc_tls_mode = "off"`.
pub async fn serving_certificate(
    config: &ServerConfig,
    db: &DatabaseConnection,
) -> anyhow::Result<Option<GrpcServerCertificate>> {
    if !config.grpc_tls_enabled() {
        return Ok(None);
    }
    if let Some((cert_pem, key_pem)) = read_configured_pair(config)? {
        let info = ServedCertificate::from_pem(&cert_pem).map_err(|err| {
            anyhow::anyhow!("invalid configured gRPC TLS certificate: {err}")
        })?;
        return Ok(Some(GrpcServerCertificate { info, key_pem }));
    }

    let row = system_tls::ensure_grpc_certificate_in_db(
        db,
        &config.effective_tls_sans(),
    )
    .await
    .context("resolve the stored gRPC certificate")?;
    let key_pem = row.key_pem.clone();
    let info = ServedCertificate::from_model(row);
    Ok(Some(GrpcServerCertificate { info, key_pem }))
}

/// Same as [`serving_certificate`] without the private key, for enrollment
/// commands and all-in-one trust wiring.
pub async fn serving_certificate_info(
    config: &ServerConfig,
    db: &DatabaseConnection,
) -> anyhow::Result<Option<ServedCertificate>> {
    if !config.grpc_tls_enabled() {
        return Ok(None);
    }
    if let Some(info) = configured_certificate_info(config)? {
        return Ok(Some(info));
    }

    let row = system_tls::ensure_grpc_certificate_in_db(
        db,
        &config.effective_tls_sans(),
    )
    .await
    .context("resolve the stored gRPC certificate")?;
    Ok(Some(ServedCertificate::from_model(row)))
}

/// Whether one of the certificate's SANs names `host`.
///
/// IP literals are compared after parsing, so `[::1]` in the URL matches
/// `::1` in the certificate.
pub fn san_covers_host(sans: &[String], host: &str) -> bool {
    let host = host.trim().to_ascii_lowercase();
    let host_ip = host.parse::<std::net::IpAddr>().ok();
    sans.iter().any(|san| {
        let san = san.trim().to_ascii_lowercase();
        if san == host {
            return true;
        }
        match (host_ip, san.parse::<std::net::IpAddr>().ok()) {
            (Some(left), Some(right)) => left == right,
            _ => false,
        }
    })
}

/// Picks the name to verify the certificate against when the dialled host is
/// not one of its SANs.
///
/// Prefers the certificate's common name (when it is also a SAN, which is what
/// every generated pair carries), then the first non-`localhost` DNS SAN.
/// Returns `None` when the certificate names no DNS host at all — an IP-only
/// certificate cannot be verified under a hostname.
pub fn pick_tls_name(
    sans: &[String],
    common_name: Option<&str>,
) -> Option<String> {
    let is_dns_name = |name: &str| name.parse::<std::net::IpAddr>().is_err();
    let dns_sans: Vec<&str> = sans
        .iter()
        .map(|san| san.trim())
        .filter(|san| !san.is_empty() && is_dns_name(san))
        .collect();
    let common_name = common_name
        .map(str::trim)
        .filter(|cn| !cn.is_empty() && is_dns_name(cn));
    if let Some(common_name) = common_name {
        if dns_sans
            .iter()
            .any(|san| san.eq_ignore_ascii_case(common_name))
        {
            return Some(common_name.to_ascii_lowercase());
        }
    }
    dns_sans
        .iter()
        .find(|san| !san.eq_ignore_ascii_case("localhost"))
        .or_else(|| dns_sans.first())
        .map(|san| san.to_ascii_lowercase())
}

/// Verification name for a dialled host: `None` when a SAN already covers it.
pub fn verification_name_for_host(
    host: &str,
    cert: &ServedCertificate,
) -> Option<String> {
    if san_covers_host(&cert.sans, host) {
        return None;
    }
    pick_tls_name(&cert.sans, cert.common_name.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(
        source: &str,
        sans: &[&str],
        common_name: Option<&str>,
    ) -> ServedCertificate {
        ServedCertificate {
            source: source.to_string(),
            cert_pem:
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
                    .to_string(),
            common_name: common_name.map(str::to_string),
            sans: sans.iter().map(|san| (*san).to_string()).collect(),
        }
    }

    #[test]
    fn a_generated_self_signed_certificate_is_recognised_as_self_signed() {
        let material = tls::generate_self_signed(
            "PingWAF Control Plane",
            &["localhost".to_string(), "127.0.0.1".to_string()],
            30,
        )
        .unwrap();
        let info = ServedCertificate::from_pem(&material.cert_pem).unwrap();
        assert_eq!(info.source, tls_source::SELF_SIGNED);
        assert_eq!(info.sans, vec!["localhost", "127.0.0.1"]);
        assert_eq!(info.common_name.as_deref(), Some("PingWAF Control Plane"));
    }

    fn tamper_signature(cert_pem: &str) -> String {
        use base64::Engine as _;
        let encoded: String = cert_pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        let mut der = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap();
        let last = der.last_mut().unwrap();
        *last ^= 0xff;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }

    #[test]
    fn a_self_issued_certificate_with_a_bad_signature_is_not_pinned() {
        let material = tls::generate_self_signed(
            "PingWAF Control Plane",
            &["localhost".to_string()],
            30,
        )
        .unwrap();
        let tampered = tamper_signature(&material.cert_pem);
        assert!(!tls::is_self_signed(&tampered).unwrap());
        let info = ServedCertificate::from_pem(&tampered).unwrap();
        assert_eq!(info.source, tls_source::UPLOADED);
    }

    #[test]
    fn a_configured_pair_is_resolved_without_a_database() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("grpc.pem");
        let key_path = dir.path().join("grpc-key.pem");
        let material = tls::generate_self_signed(
            "PingWAF Control Plane",
            &["localhost".to_string()],
            30,
        )
        .unwrap();
        std::fs::write(&cert_path, &material.cert_pem).unwrap();
        std::fs::write(&key_path, material.key_pem.unwrap()).unwrap();
        let config = ServerConfig {
            grpc_tls_cert: Some(cert_path.to_string_lossy().into_owned()),
            grpc_tls_key: Some(key_path.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let info = configured_certificate_info(&config)
            .unwrap()
            .expect("configured pair");
        assert_eq!(info.source, tls_source::SELF_SIGNED);
        assert_eq!(info.common_name.as_deref(), Some("PingWAF Control Plane"));
    }

    #[test]
    fn a_chained_certificate_is_recognised_as_uploaded() {
        let ca = crate::pki::mtls::generate_ca("Test CA", None, 30).unwrap();
        let leaf = crate::pki::mtls::issue_client_cert(
            &ca.cert_pem,
            ca.key_pem.as_deref().unwrap(),
            "leaf",
            None,
            10,
        )
        .unwrap();
        let info = ServedCertificate::from_pem(&leaf.cert_pem).unwrap();
        assert_eq!(info.source, tls_source::UPLOADED);
    }

    #[test]
    fn a_half_configured_pair_is_rejected() {
        let config = ServerConfig {
            grpc_tls_cert: Some("/tmp/grpc.pem".to_string()),
            ..Default::default()
        };
        assert!(read_configured_pair(&config).is_err());
    }

    #[test]
    fn a_host_covered_by_a_san_needs_no_verification_name() {
        let cert = cert(
            tls_source::SELF_SIGNED,
            &["localhost", "127.0.0.1", "pingwaf"],
            Some("pingwaf"),
        );
        assert_eq!(verification_name_for_host("pingwaf", &cert), None);
        assert_eq!(
            verification_name_for_host("waf.example.com", &cert).as_deref(),
            Some("pingwaf")
        );
        assert_eq!(verification_name_for_host("127.0.0.1", &cert), None);
    }

    #[test]
    fn an_ip_only_certificate_has_no_hostname_verification_name() {
        let cert = cert(tls_source::SELF_SIGNED, &["127.0.0.1", "::1"], None);
        assert_eq!(verification_name_for_host("waf.example.com", &cert), None);
    }

    #[test]
    fn the_verification_name_prefers_the_common_name_then_a_dns_san() {
        let sans = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "pingwaf".to_string(),
        ];
        assert_eq!(
            pick_tls_name(&sans, Some("pingwaf")).as_deref(),
            Some("pingwaf")
        );
        assert_eq!(
            pick_tls_name(&sans, Some("elsewhere.example.com")).as_deref(),
            Some("pingwaf")
        );
        assert_eq!(
            pick_tls_name(&sans[..1], Some("localhost")).as_deref(),
            Some("localhost")
        );
        assert_eq!(
            pick_tls_name(&["127.0.0.1".to_string(), "::1".to_string()], None),
            None
        );
    }

    #[test]
    fn a_san_matches_a_hostname_or_the_same_ip() {
        let sans = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
            "pingwaf".to_string(),
            "waf.example.com".to_string(),
        ];
        assert!(san_covers_host(&sans, "waf.example.com"));
        assert!(san_covers_host(&sans, "WAF.Example.COM"));
        assert!(san_covers_host(&sans, "pingwaf"));
        assert!(san_covers_host(&sans, "::1"));
        assert!(san_covers_host(&sans, "127.0.0.1"));
        assert!(!san_covers_host(&sans, "edge.example.com"));
        assert!(!san_covers_host(&sans, "10.0.0.1"));
    }
}
