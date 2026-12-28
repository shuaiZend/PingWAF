//! Resolve the client address of a gRPC connection that came through a
//! trusted L7 proxy.
//!
//! `request.remote_addr()` is the TCP peer — the proxy's address when a
//! gateway (Kong, nginx, …) fronts the gRPC listener. Forwarded headers may
//! only be believed when the peer is an operator-configured trusted proxy;
//! otherwise any agent could claim another address (and an address in
//! `agent.peer_ip` is also consulted for the local ACME-issuer check).

use std::net::IpAddr;

use tonic::metadata::MetadataMap;

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
        },
        v4 => v4,
    }
}

fn is_trusted(ip: IpAddr, trusted: &[String]) -> bool {
    let ip = canonical(ip);
    trusted.iter().any(|raw| {
        let raw = raw.trim();
        raw.parse::<ipnet::IpNet>()
            .is_ok_and(|net| net.contains(&ip))
            || raw
                .parse::<IpAddr>()
                .is_ok_and(|entry| canonical(entry) == ip)
    })
}

fn header_value(metadata: &MetadataMap, name: &str) -> Option<String> {
    let values: Vec<&str> = metadata
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    if values.is_empty() {
        None
    } else {
        Some(values.join(","))
    }
}

/// Returns the address to record as `agent.peer_ip`.
///
/// With no trusted proxies (the default) this is exactly the old behaviour:
/// the TCP peer. If the peer is trusted, `X-Forwarded-For` is walked from the
/// right, skipping trusted hops; a malformed entry fails closed to the peer
/// rather than guessing. `X-Real-IP` is a fallback for proxies that set only
/// that header. Invalid configuration entries are ignored here (they are
/// rejected at startup by [`validate_trusted_proxies`]).
pub(crate) fn resolve_client_ip(
    peer: Option<IpAddr>,
    metadata: &MetadataMap,
    trusted: &[String],
) -> Option<IpAddr> {
    let peer = peer?;
    if trusted.is_empty() || !is_trusted(peer, trusted) {
        return Some(canonical(peer));
    }

    if let Some(raw) = header_value(metadata, "x-forwarded-for") {
        let mut saw_entry = false;
        for part in raw.rsplit(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            saw_entry = true;
            let Ok(ip) = part.parse::<IpAddr>() else {
                // A malformed hop makes the whole header untrustworthy.
                return Some(canonical(peer));
            };
            let ip = canonical(ip);
            if is_trusted(ip, trusted) {
                continue;
            }
            return Some(ip);
        }
        if saw_entry {
            // Every listed hop was another trusted proxy.
            return Some(canonical(peer));
        }
    }

    if let Some(raw) = header_value(metadata, "x-real-ip") {
        if let Ok(ip) = raw.trim().parse::<IpAddr>() {
            return Some(canonical(ip));
        }
    }
    Some(canonical(peer))
}

/// Startup validation for `ServerConfig::grpc_trusted_proxies`.
pub(crate) fn validate_trusted_proxies(
    values: &[String],
) -> Result<(), String> {
    for raw in values {
        let value = raw.trim();
        if value.is_empty() {
            continue;
        }
        if value.parse::<ipnet::IpNet>().is_err()
            && value.parse::<IpAddr>().is_err()
        {
            return Err(format!(
                "invalid grpc_trusted_proxies entry '{raw}': expected an IP address or CIDR"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use tonic::metadata::MetadataValue;

    fn metadata(xff: Option<&str>, real: Option<&str>) -> MetadataMap {
        let mut map = MetadataMap::new();
        if let Some(xff) = xff {
            map.insert(
                "x-forwarded-for",
                MetadataValue::from_str(xff).unwrap(),
            );
        }
        if let Some(real) = real {
            map.insert("x-real-ip", MetadataValue::from_str(real).unwrap());
        }
        map
    }

    fn ip(raw: &str) -> IpAddr {
        raw.parse().unwrap()
    }

    #[test]
    fn forwarded_headers_are_ignored_without_a_trusted_peer() {
        let trusted = vec!["10.0.0.0/8".to_string()];
        let headers = metadata(Some("203.0.113.7"), None);
        assert_eq!(
            resolve_client_ip(Some(ip("198.51.100.20")), &headers, &trusted),
            Some(ip("198.51.100.20"))
        );
        assert_eq!(
            resolve_client_ip(Some(ip("198.51.100.20")), &headers, &[]),
            Some(ip("198.51.100.20"))
        );
    }

    #[test]
    fn forwarded_for_walks_from_the_right_skipping_trusted_hops() {
        let trusted = vec!["10.0.0.0/8".to_string()];
        let headers = metadata(Some("198.51.100.9, 10.0.0.2"), None);
        assert_eq!(
            resolve_client_ip(Some(ip("10.0.0.1")), &headers, &trusted),
            Some(ip("198.51.100.9"))
        );
        let headers = metadata(Some("203.0.113.7"), None);
        assert_eq!(
            resolve_client_ip(Some(ip("10.0.0.1")), &headers, &trusted),
            Some(ip("203.0.113.7"))
        );
    }

    #[test]
    fn malformed_forwarded_for_falls_back_to_the_peer() {
        let trusted = vec!["10.0.0.0/8".to_string()];
        let headers = metadata(Some("198.51.100.9, not-an-address"), None);
        assert_eq!(
            resolve_client_ip(Some(ip("10.0.0.1")), &headers, &trusted),
            Some(ip("10.0.0.1"))
        );
    }

    #[test]
    fn x_real_ip_fallback_and_mapped_address_canonicalisation() {
        let trusted = vec!["127.0.0.1/32".to_string()];
        let headers = metadata(None, Some("203.0.113.8"));
        assert_eq!(
            resolve_client_ip(Some(ip("::ffff:127.0.0.1")), &headers, &trusted),
            Some(ip("203.0.113.8"))
        );
        assert_eq!(
            resolve_client_ip(
                Some(ip("::ffff:127.0.0.1")),
                &metadata(None, None),
                &trusted
            ),
            Some(ip("127.0.0.1"))
        );
    }

    #[test]
    fn validates_trusted_proxy_entries() {
        assert!(validate_trusted_proxies(&[
            "10.0.0.0/8".to_string(),
            "127.0.0.1".to_string(),
        ])
        .is_ok());
        assert!(validate_trusted_proxies(&["not-an-ip".to_string()]).is_err());
    }
}
