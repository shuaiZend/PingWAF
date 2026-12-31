//! Connection-time DNS validation shared by outbound identity-provider calls.
//!
//! Config validation rejects obvious private hostnames and address literals,
//! but a public hostname can resolve to a private or metadata address (and can
//! change between lookups). The resolver here validates every resolved
//! address when the HTTP client connection is established and pins the
//! connection to those validated addresses, so a later DNS answer cannot
//! redirect an already approved request.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

#[cfg(test)]
pub(crate) static ENV_PROXY_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

#[cfg(test)]
pub(crate) type TestLookupFn =
    Arc<dyn Fn(&str) -> Result<Vec<SocketAddr>, String> + Send + Sync>;

fn ipv4_special_use(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0 // 0.0.0.0/8 "this network"
        || (a == 169 && b == 254) // 169.254.0.0/16 link-local
        || (224..=239).contains(&a) // 224.0.0.0/4 multicast
        || a >= 240 // 240.0.0.0/4 reserved, includes broadcast
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 IETF protocol assignments
        || (a == 192 && b == 0 && c == 2) // 192.0.2.0/24 TEST-NET-1
        || (a == 192 && b == 88 && c == 99) // 192.88.99.0/24 deprecated 6to4 relay
        || (a == 198 && (b == 18 || b == 19)) // 198.18.0.0/15 benchmarking
        || (a == 198 && b == 51 && c == 100) // 198.51.100.0/24 TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // 203.0.113.0/24 TEST-NET-3
}

fn ipv6_special_use(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return ipv4_special_use(v4);
    }
    if ip.is_unspecified() || ip.is_unicast_link_local() || ip.is_multicast() {
        return true;
    }
    let segments = ip.segments();
    // ::/96 IPv4-compatible addresses are deprecated special-use addresses;
    // :: (unspecified) and ::1 (loopback) are handled above/below.
    let ipv4_compatible = segments[..6].iter().all(|segment| *segment == 0)
        && (segments[6] != 0 || segments[7] > 1);
    if ipv4_compatible {
        return true;
    }
    // Known IANA IPv6 special-purpose ranges (not an exhaustive registry
    // mirror; new assignments may need updating):
    // - 100::/64 discard-only and 100:0:0:1::/64 dummy prefix
    // - 2001::/23 IETF Protocol Assignments (Teredo, benchmarking, ORCHID,
    //   anycast service prefixes, etc.)
    // - 2001:db8::/32 and 3fff::/20 documentation
    // - 2002::/16 6to4, 2620:4f:8000::/48 direct-delegation AS112
    // - 5f00::/16 SRv6 SIDs, fec0::/10 deprecated site-local
    // 6to4/Teredo/transition tunnel endpoints cannot be safely reduced to a
    // plain destination here, so they are rejected.
    (segments[0] == 0x0100
        && segments[1] == 0
        && segments[2] == 0
        && (segments[3] == 0 || segments[3] == 1))
        || (segments[0] == 0x2001 && segments[1] <= 0x01ff)
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        || segments[0] == 0x2002
        || (segments[0] == 0x2620
            && segments[1] == 0x004f
            && segments[2] == 0x8000)
        || (segments[0] == 0x3fff && (segments[1] & 0xf000) == 0)
        || segments[0] == 0x5f00
        || (segments[0] & 0xffc0) == 0xfec0
}

/// Extracts an IPv4 address embedded in a NAT64 prefix using RFC 6052
/// placement. `Err(())` means the prefix matched but the encoding is invalid
/// (for example the /48 local-use form has a non-zero `u` octet), so callers
/// must fail closed rather than treating it as an ordinary IPv6 destination.
fn nat64_embedded_ipv4(ip: Ipv6Addr) -> Option<Result<Ipv4Addr, ()>> {
    let segments = ip.segments();
    if segments[0] != 0x0064 || segments[1] != 0xff9b {
        return None;
    }
    // 64:ff9b::/96: IPv4 is the final 32 bits.
    if segments[2..6].iter().all(|segment| *segment == 0) {
        let octets = [
            (segments[6] >> 8) as u8,
            segments[6] as u8,
            (segments[7] >> 8) as u8,
            segments[7] as u8,
        ];
        return Some(Ok(Ipv4Addr::from(octets)));
    }
    // 64:ff9b:1::/48: prefix 48 bits, IPv4 high 16 bits, zero `u` octet,
    // IPv4 low 16 bits, then suffix.
    if segments[2] == 0x0001 {
        let u_octet = (segments[4] >> 8) as u8;
        if u_octet != 0 {
            return Some(Err(()));
        }
        let octets = [
            (segments[3] >> 8) as u8,
            segments[3] as u8,
            (segments[4] & 0x00ff) as u8,
            (segments[5] >> 8) as u8,
        ];
        return Some(Ok(Ipv4Addr::from(octets)));
    }
    None
}

/// Known reserved/special-purpose addresses outside private-network opt-in.
/// Kept in sync with the IPv4 special ranges and known IANA IPv6
/// special-purpose entries; loopback and ULA remain explicitly opt-in.
fn is_special_use_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => ipv4_special_use(v4),
        IpAddr::V6(v6) => ipv6_special_use(v6),
    }
}

/// Private/loopback/CGNAT/ULA addresses that are reachable only when the
/// operator explicitly enables private-network access. Kept independent from
/// login-anomaly classification so the egress policy has one clear owner.
fn is_private_network_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || a == 127
                || (a == 100 && (64..=127).contains(&b))
        },
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_network_ip(IpAddr::V4(v4));
            }
            v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00
        },
    }
}

/// Cloud metadata endpoints that must stay unreachable even when the operator
/// opts into private-network access. Link-local metadata (169.254.169.254 /
/// fe80::/10) is covered by [`is_special_use_ip`]; the entries here are the
/// non-link-local endpoints (Alibaba, Oracle, AWS IPv6 IMDS and ECS task
/// metadata) that otherwise sit inside allowed private/CGNAT/ULA ranges.
fn is_cloud_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => matches!(
            v4.octets(),
            [100, 100, 100, 200]
                | [169, 254, 169, 254]
                | [169, 254, 170, 2]
                | [192, 0, 0, 192]
        ),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_cloud_metadata_ip(IpAddr::V4(v4));
            }
            v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                || v6 == Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254)
        },
    }
}

/// Validates one resolved address against the identity provider egress policy.
pub fn validate_ip(ip: IpAddr, allow_private: bool) -> Result<(), String> {
    if let IpAddr::V6(v6) = ip {
        if let Some(embedded) = nat64_embedded_ipv4(v6) {
            return match embedded {
                Ok(v4) => validate_ip(IpAddr::V4(v4), allow_private),
                Err(()) => {
                    Err("resolved NAT64 address has an invalid IPv4 embedding"
                        .to_string())
                },
            };
        }
    }
    if is_special_use_ip(ip) || is_cloud_metadata_ip(ip) {
        return Err(
            "resolved address is link-local, cloud metadata or otherwise special"
                .to_string(),
        );
    }
    if !allow_private && is_private_network_ip(ip) {
        return Err(
            "resolved address points at a private network (including loopback); enable allow_private_network explicitly"
                .to_string(),
        );
    }
    Ok(())
}

pub fn validate_host_literal(
    host: &str,
    allow_private: bool,
    label: &str,
) -> Result<(), String> {
    let host = host.trim_matches(['[', ']']);
    if let Ok(ip) = host.parse::<IpAddr>() {
        validate_ip(ip, allow_private)
            .map_err(|message| format!("{label}: {message}"))?;
        return Ok(());
    }
    if !allow_private && is_internal_hostname(host) {
        return Err(format!(
            "{label} points at a private network; enable allow_private_network explicitly"
        ));
    }
    Ok(())
}

/// Whether `host` names localhost or a loopback IP literal. Shared by OIDC
/// Client URL policy and Auth Center/public URL validation so both keep the
/// same boundary semantics without OIDC depending on auth_center settings.
pub fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

fn is_internal_hostname(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".home.arpa")
        || host.ends_with(".lan")
        || host.ends_with(".intranet")
    {
        return true;
    }
    !host.contains('.') && !host.contains(':')
}

/// Resolves `host` and validates every returned address. A single disallowed
/// answer rejects the whole resolution (no cherry-picking a safe address).
pub async fn resolve_host(
    host: &str,
    port: u16,
    allow_private: bool,
) -> Result<Vec<SocketAddr>, String> {
    let host = host.trim().trim_matches(['[', ']']);
    if host.is_empty() {
        return Err("outbound host is empty".to_string());
    }
    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((host.to_string(), port))
            .await
            .map_err(|_| "DNS resolution failed".to_string())?
            .collect()
    };
    validate_resolved_addrs(host, &addrs, allow_private)?;
    Ok(addrs)
}

fn validate_resolved_addrs(
    host: &str,
    addrs: &[SocketAddr],
    allow_private: bool,
) -> Result<(), String> {
    if addrs.is_empty() {
        return Err("DNS resolution returned no addresses".to_string());
    }
    for addr in addrs {
        validate_ip(addr.ip(), allow_private)
            .map_err(|message| format!("{host}: {message}"))?;
    }
    Ok(())
}

struct ResolverError(String);

impl std::fmt::Debug for ResolverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Display for ResolverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ResolverError {}

struct GuardedResolver {
    allow_private: bool,
    #[cfg(test)]
    lookup: Option<TestLookupFn>,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let allow_private = self.allow_private;
        #[cfg(test)]
        let lookup = self.lookup.clone();
        Box::pin(async move {
            #[cfg(test)]
            if let Some(lookup) = lookup {
                let addrs = lookup(&host).map_err(|message| {
                    Box::new(ResolverError(message))
                        as Box<dyn std::error::Error + Send + Sync>
                })?;
                validate_resolved_addrs(&host, &addrs, allow_private).map_err(
                    |message| {
                        Box::new(ResolverError(message))
                            as Box<dyn std::error::Error + Send + Sync>
                    },
                )?;
                return Ok(Box::new(addrs.into_iter()) as Addrs);
            }
            let addrs = resolve_host(&host, 0, allow_private).await.map_err(
                |message| {
                    Box::new(ResolverError(message))
                        as Box<dyn std::error::Error + Send + Sync>
                },
            )?;
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// Builds a no-redirect HTTP client whose DNS lookups are validated and pinned
/// at connection time. Environment proxies are disabled: a proxy resolves the
/// destination itself, which would bypass the connection-time IP policy.
fn build_http_client_with_resolver(
    timeout: Duration,
    resolver: GuardedResolver,
) -> Result<reqwest::Client, String> {
    let resolver = Arc::new(resolver);
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(resolver)
        .build()
        .map_err(|_| "could not build HTTP client".to_string())
}

pub fn build_http_client(
    allow_private: bool,
    timeout: Duration,
) -> Result<reqwest::Client, String> {
    build_http_client_with_resolver(
        timeout,
        GuardedResolver {
            allow_private,
            #[cfg(test)]
            lookup: None,
        },
    )
}

#[cfg(test)]
pub(crate) fn build_http_client_with_lookup(
    allow_private: bool,
    timeout: Duration,
    lookup: TestLookupFn,
) -> Result<reqwest::Client, String> {
    build_http_client_with_resolver(
        timeout,
        GuardedResolver {
            allow_private,
            lookup: Some(lookup),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_and_special_addresses_are_guarded() {
        assert!(validate_ip("127.0.0.1".parse().unwrap(), false).is_err());
        assert!(validate_ip("10.0.0.5".parse().unwrap(), false).is_err());
        assert!(validate_ip("10.0.0.5".parse().unwrap(), true).is_ok());
        assert!(validate_ip("169.254.169.254".parse().unwrap(), true).is_err());
        assert!(validate_ip("fe80::1".parse().unwrap(), true).is_err());
        assert!(validate_ip("::ffff:169.254.169.254".parse().unwrap(), true)
            .is_err());
        // Cloud metadata endpoints stay blocked when private networks are
        // explicitly allowed (Alibaba CGNAT metadata, Oracle metadata and AWS
        // IPv6 IMDS).
        assert!(validate_ip("100.100.100.200".parse().unwrap(), true).is_err());
        assert!(validate_ip("192.0.0.192".parse().unwrap(), true).is_err());
        assert!(validate_ip("fd00:ec2::254".parse().unwrap(), true).is_err());
        assert!(validate_ip("fd20:ce::254".parse().unwrap(), true).is_err());
        assert!(validate_ip("fd20:ce::254".parse().unwrap(), false).is_err());
        assert!(validate_ip("::ffff:100.100.100.200".parse().unwrap(), true)
            .is_err());
        assert!(validate_ip("fd00::1".parse().unwrap(), true).is_ok());
        assert!(validate_ip("fd20:ce::1".parse().unwrap(), true).is_ok());
        assert!(
            validate_ip("2001:4860:4860::8888".parse().unwrap(), false).is_ok()
        );
        assert!(validate_ip("::ffff:10.0.0.5".parse().unwrap(), true).is_ok());
        assert!(validate_ip("::ffff:10.0.0.5".parse().unwrap(), false).is_err());
        assert!(validate_ip("93.184.216.34".parse().unwrap(), false).is_ok());
    }

    #[test]
    fn special_use_ranges_are_always_rejected() {
        let always_blocked = [
            "0.0.0.1",
            "169.254.1.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "100::1",
            "2001:2::1",
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001:1::1",
            "2001:3::1",
            "2001:4:112::1",
            "2001:30::1",
            "100:0:0:1::1",
            "2001:db8::1",
            "2001:10::1",
            "2001:20::1",
            "2002:a9fe:a9fe::1",
            "2620:4f:8000::1",
            "3fff::1",
            "5f00::1",
            "fec0::1",
            "feff::1",
            "::10.0.0.1",
            "::ffff:192.0.2.1",
            "::ffff:198.18.0.1",
            "::ffff:240.0.0.1",
            "fe80::1",
            "ff02::1",
        ];
        for raw in always_blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                validate_ip(ip, true).is_err(),
                "{raw} must stay blocked even with allow_private"
            );
            assert!(validate_ip(ip, false).is_err());
        }
    }

    #[test]
    fn private_ranges_remain_opt_in_only() {
        let private = [
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "::1",
            "fd00::1",
            "::ffff:10.0.0.5",
        ];
        for raw in private {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(validate_ip(ip, false).is_err(), "{raw} needs opt-in");
            assert!(validate_ip(ip, true).is_ok(), "{raw} should be opt-in");
        }
        // Neighbouring global/boundary addresses are not caught by the
        // special-use ranges.
        for raw in [
            "8.8.8.8",
            "192.0.1.1",
            "198.17.255.255",
            "198.20.0.0",
            "203.0.114.1",
            "2001:4860:4860::8888",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(validate_ip(ip, false).is_ok(), "{raw} should be public");
        }
    }

    #[test]
    fn transition_prefixes_reject_tunnel_addresses() {
        for raw in [
            "2002:0a00:0005::1",
            "2002:a9fe:a9fe::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "fec0::1",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                validate_ip(ip, false).is_err(),
                "{raw} must be rejected by default"
            );
            assert!(validate_ip(ip, true).is_err());
        }
    }

    #[test]
    fn nat64_addresses_apply_embedded_ipv4_policy() {
        // Metadata stays blocked whether or not private networking is opted in.
        for raw in ["64:ff9b::a9fe:a9fe", "64:ff9b:1:a9fe:a9:fe00::"] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(validate_ip(ip, false).is_err(), "{raw} metadata");
            assert!(validate_ip(ip, true).is_err(), "{raw} metadata");
        }
        // Private embedded IPv4 follows the opt-in policy.
        for raw in ["64:ff9b::a00:5", "64:ff9b:1:a00:0:500::"] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(validate_ip(ip, false).is_err(), "{raw} needs opt-in");
            assert!(validate_ip(ip, true).is_ok(), "{raw} should be opt-in");
        }
        // Public IPv4 embedded in NAT64 remains reachable.
        assert!(validate_ip("64:ff9b::808:808".parse().unwrap(), false).is_ok());
        assert!(validate_ip("64:ff9b:1:808:8:800::".parse().unwrap(), false)
            .is_ok());
        // A non-zero RFC 6052 `u` octet is malformed and must fail closed.
        assert!(
            validate_ip("64:ff9b:1:0:100:0::".parse().unwrap(), true).is_err()
        );
    }

    #[test]
    fn public_hostname_resolving_to_private_is_rejected() {
        let addrs = [
            "10.0.0.5:443".parse::<SocketAddr>().unwrap(),
            "192.168.1.1:443".parse::<SocketAddr>().unwrap(),
        ];
        assert!(validate_resolved_addrs("idp.example.com", &addrs, false)
            .unwrap_err()
            .contains("private network"));
        assert!(
            validate_resolved_addrs("idp.example.com", &addrs, true).is_ok()
        );
        // One private answer rejects the whole resolution, even beside a
        // public address.
        let public_only = ["93.184.216.34:443".parse::<SocketAddr>().unwrap()];
        assert!(validate_resolved_addrs(
            "idp.example.com",
            &public_only,
            false
        )
        .is_ok());
        let mixed = [
            "93.184.216.34:443".parse::<SocketAddr>().unwrap(),
            "10.0.0.5:443".parse::<SocketAddr>().unwrap(),
        ];
        assert!(
            validate_resolved_addrs("idp.example.com", &mixed, false).is_err()
        );
        assert!(
            validate_resolved_addrs("idp.example.com", &mixed, true).is_ok()
        );
    }

    #[test]
    fn loopback_host_detection_keeps_existing_semantics() {
        for host in [
            "localhost",
            "LOCALHOST",
            "127.0.0.1",
            "127.0.0.2",
            "::1",
            "[::1]",
            "[127.0.0.1]",
        ] {
            assert!(is_loopback_host(host), "{host} should be loopback");
        }
        for host in [
            "",
            "localhost.example.com",
            "localhost.",
            "10.0.0.1",
            "192.168.1.1",
            "example.com",
            "127.0.0.1:80",
        ] {
            assert!(!is_loopback_host(host), "{host} should not be loopback");
        }
    }

    #[tokio::test]
    async fn http_client_rejects_hostname_resolving_to_private() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hit_counter = hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                hit_counter.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });

        // Deterministic injected DNS answer: the hostname resolves to loopback
        // without depending on system resolver or /etc/hosts configuration.
        let loopback = SocketAddr::from(([127, 0, 0, 1], addr.port()));
        let lookup: TestLookupFn = Arc::new(move |_| Ok(vec![loopback]));
        let url = format!("http://idp.test:{}/probe", addr.port());
        let blocked = build_http_client_with_lookup(
            false,
            Duration::from_secs(5),
            lookup.clone(),
        )
        .unwrap()
        .get(&url)
        .send()
        .await;
        assert!(blocked.is_err(), "private DNS answer must be rejected");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "rejected hostname must not reach the target"
        );

        let allowed =
            build_http_client_with_lookup(true, Duration::from_secs(5), lookup)
                .unwrap()
                .get(&url)
                .send()
                .await
                .unwrap();
        assert_eq!(allowed.text().await.unwrap(), "ok");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn resolve_host_rejects_loopback_literals_unless_explicitly_allowed()
    {
        for literal in ["127.0.0.1", "[::1]"] {
            assert!(
                resolve_host(literal, 80, false).await.is_err(),
                "{literal} must require opt-in"
            );
            let addrs = resolve_host(literal, 80, true).await.unwrap();
            assert!(!addrs.is_empty());
            assert!(addrs.iter().all(|addr| addr.ip().is_loopback()));
        }
    }

    #[test]
    fn http_client_ignores_system_proxy_environment() {
        // Environment variables are process-global; run the actual assertions
        // in a child test process so parallel tests in this binary never see
        // the temporary proxy environment.
        let exe = std::env::current_exe().expect("current test executable");
        let status = std::process::Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "net_policy::tests::http_client_ignores_system_proxy_environment_isolated",
                "--nocapture",
            ])
            .status()
            .expect("run isolated proxy test process");
        assert!(status.success(), "isolated proxy environment test failed");
    }

    #[tokio::test]
    #[ignore = "invoked in an isolated subprocess by http_client_ignores_system_proxy_environment"]
    async fn http_client_ignores_system_proxy_environment_isolated() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let _env_guard = ENV_PROXY_TEST_LOCK.lock().await;

        async fn spawn_http_server(
            body: &'static str,
            hits: Arc<AtomicUsize>,
        ) -> std::net::SocketAddr {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    hits.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                }
            });
            addr
        }

        let target_hits = Arc::new(AtomicUsize::new(0));
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let target_addr =
            spawn_http_server("direct", target_hits.clone()).await;
        let proxy_addr = spawn_http_server("proxied", proxy_hits.clone()).await;
        let proxy_url = format!("http://{proxy_addr}");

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
            std::env::set_var(key, &proxy_url);
        }
        let control = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let guarded = build_http_client(true, Duration::from_secs(5)).unwrap();
        for (key, value) in saved {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }

        let url = format!("http://{target_addr}/probe");
        let response = control.get(&url).send().await.unwrap();
        assert_eq!(response.text().await.unwrap(), "proxied");
        assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);

        let response = guarded.get(&url).send().await.unwrap();
        assert_eq!(response.text().await.unwrap(), "direct");
        assert_eq!(target_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            1,
            "guarded client must not use system proxy"
        );
    }
}
