// Copyright (c) 2024 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

pub mod sandboxes;
pub mod snapshots;
pub mod templates;
#[cfg(test)]
pub(crate) mod test_support;
pub mod volumes;

use crate::{
    config::ServerConfig,
    cubemaster::{CubeBlockIoQosConfig, CubeMasterClient, CubeNetworkQosConfig, CubeQosConfig},
    error::{AppError, AppResult},
    models::{BlockIoQosConfig, NetworkQosConfig, QosConfig},
};

impl From<CubeQosConfig> for QosConfig {
    fn from(qos: CubeQosConfig) -> Self {
        Self {
            network: qos.network.map(|network| NetworkQosConfig {
                bandwidth_mbps: network.bandwidth_mbps.filter(|value| *value > 0),
                packets_per_second: network.packets_per_second.filter(|value| *value > 0),
            }),
            block_io: qos.block_io.map(|block_io| BlockIoQosConfig {
                throughput_mibps: block_io.throughput_mibps.filter(|value| *value > 0),
                iops: block_io.iops.filter(|value| *value > 0),
            }),
        }
    }
}

impl From<&QosConfig> for CubeQosConfig {
    fn from(qos: &QosConfig) -> Self {
        Self {
            network: qos.network.as_ref().map(|network| CubeNetworkQosConfig {
                bandwidth_mbps: network.bandwidth_mbps,
                packets_per_second: network.packets_per_second,
            }),
            block_io: qos.block_io.as_ref().map(|block_io| CubeBlockIoQosConfig {
                throughput_mibps: block_io.throughput_mibps,
                iops: block_io.iops,
            }),
        }
    }
}

const DENY_ALL_IPV4_CIDR: &str = "0.0.0.0/0";
const MAX_L7_STEER_PORTS_PER_SANDBOX: usize = 8;
const ALLOW_OUT_DOMAIN_REQUIRES_DENY_ALL: &str =
    "When specifying allowed domains in allow_out, you must disable public outbound traffic or include '0.0.0.0/0' in deny_out to block all other traffic.";
const RULES_REQUIRE_DENY_ALL: &str =
    "When specifying network.rules, you must disable public outbound traffic or include '0.0.0.0/0' in deny_out to block all other traffic.";

/// Validates allow_out / deny_out targets before they reach CubeMaster:
/// port-scoped allow_out entries must be well formed (`<ip>:<port>:tcp|udp`,
/// `<ip>:icmp`, or `<domain>:<port>:http|https|tls`), deny_out takes no
/// port-scoped entries, allow_out domains require deny-all, and domain
/// steering ports must have a single scheme per port and <= 8 ports.
pub(crate) fn validate_network_targets(
    allow_out: &[String],
    deny_out: &[String],
    default_deny_all: bool,
) -> AppResult<()> {
    let mut port_schemes = std::collections::BTreeMap::<u16, &'static str>::new();
    for raw in allow_out {
        let target = raw.trim();
        if is_port_scoped_target(target) {
            let parsed = parse_port_scoped_target(target).map_err(AppError::BadRequest)?;
            if let PortScopedKind::DomainL7 { port, scheme } = parsed.kind {
                insert_steer_port(&mut port_schemes, port, scheme, &format!("allow_out '{target}'"))?;
            }
        } else if is_plain_domain_target(target) {
            insert_steer_port(&mut port_schemes, 80, "http", &format!("allow_out '{target}'"))?;
            insert_steer_port(&mut port_schemes, 443, "https", &format!("allow_out '{target}'"))?;
        }
    }
    if port_schemes.len() > MAX_L7_STEER_PORTS_PER_SANDBOX {
        return Err(AppError::BadRequest(format!(
            "sandbox L7 steered ports exceed maximum {MAX_L7_STEER_PORTS_PER_SANDBOX}: got {}",
            port_schemes.len()
        )));
    }
    if let Some(target) = deny_out
        .iter()
        .map(|t| t.trim())
        .find(|t| is_port_scoped_target(t))
    {
        return Err(AppError::BadRequest(format!(
            "invalid deny_out target '{target}': deny_out does not support port-scoped targets"
        )));
    }
    validate_allow_out_domains_require_deny_all(allow_out, deny_out, default_deny_all)
}

pub(crate) fn insert_steer_port(
    port_schemes: &mut std::collections::BTreeMap<u16, &'static str>,
    port: u16,
    scheme: &'static str,
    source: &str,
) -> AppResult<()> {
    if let Some(&existing) = port_schemes.get(&port) {
        if existing != scheme {
            return Err(AppError::BadRequest(format!(
                "{source}: conflicting L7 schemes on port {port} ('{existing}' vs '{scheme}')"
            )));
        }
    } else {
        port_schemes.insert(port, scheme);
    }
    Ok(())
}

pub(crate) fn validate_rules_require_deny_all(
    deny_out: &[String],
    default_deny_all: bool,
    has_rules: bool,
) -> AppResult<()> {
    if !has_rules {
        return Ok(());
    }
    if default_deny_all
        || deny_out
            .iter()
            .any(|target| target.trim() == DENY_ALL_IPV4_CIDR)
    {
        return Ok(());
    }
    Err(AppError::BadRequest(RULES_REQUIRE_DENY_ALL.to_string()))
}

fn validate_allow_out_domains_require_deny_all(
    allow_out: &[String],
    deny_out: &[String],
    default_deny_all: bool,
) -> AppResult<()> {
    if !allow_out
        .iter()
        .any(|target| is_domain_allow_out_target(target))
    {
        return Ok(());
    }
    if default_deny_all
        || deny_out
            .iter()
            .any(|target| target.trim() == DENY_ALL_IPV4_CIDR)
    {
        return Ok(());
    }
    Err(AppError::BadRequest(
        ALLOW_OUT_DOMAIN_REQUIRES_DENY_ALL.to_string(),
    ))
}

/// Whether an allow_out entry uses colon port syntax. IPv6 literals and CIDRs
/// also contain ':' but are not port-scoped.
fn is_port_scoped_target(target: &str) -> bool {
    let addr = target.split('/').next().unwrap_or(target);
    target.contains(':') && addr.parse::<std::net::Ipv6Addr>().is_err()
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum PortScopedKind {
    IpTcp(u16),
    IpUdp(u16),
    IpIcmp,
    DomainL7 { port: u16, scheme: &'static str },
}

/// One parsed port-scoped allow_out entry.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PortScopedTarget<'a> {
    pub host: &'a str,
    pub kind: PortScopedKind,
}

/// Parses a port-scoped allow_out entry:
///   - IP targets: `<ip>[/32]:<port>:tcp|udp` or `<ip>[/32]:icmp`
///   - Domain targets: `<domain>:<port>:http|https|tls`
pub(crate) fn parse_port_scoped_target(target: &str) -> Result<PortScopedTarget<'_>, String> {
    let parts: Vec<&str> = target.split(':').collect();
    if parts.len() != 2 && parts.len() != 3 {
        return Err(format!(
            "invalid allow_out target '{target}': want <ip>:<port>:tcp|udp, <ip>:icmp, or <domain>:<port>:http|https|tls"
        ));
    }

    let mut host = parts[0];
    if let Some((addr, prefix)) = host.split_once('/') {
        if prefix != "32" || addr.parse::<std::net::Ipv4Addr>().is_err() {
            return Err(format!(
                "invalid allow_out target '{target}': a port-scoped target must be a single IPv4 address (optionally /32) or a domain, not a CIDR"
            ));
        }
        host = addr;
    }
    if host.is_empty() {
        return Err(format!("invalid allow_out target '{target}': empty host"));
    }

    let is_ip = match host.parse::<std::net::IpAddr>() {
        Ok(ip) if ip.is_ipv4() => true,
        Ok(_) => return Err(format!("unsupported allow_out IP target: {target}")),
        Err(_) => {
            if is_dotted_decimal_like_target(host) {
                return Err(format!("unsupported allow_out IP target: {target}"));
            }
            if !is_plain_domain_target(host) {
                return Err(format!("invalid allow_out domain target: {target}"));
            }
            false
        }
    };

    if is_ip {
        let kind = match parts.as_slice() {
            [_, proto] if proto.eq_ignore_ascii_case("icmp") => PortScopedKind::IpIcmp,
            [_, port, proto] => {
                if proto.eq_ignore_ascii_case("icmp") {
                    return Err(format!(
                        "invalid allow_out target '{target}': icmp takes no port, use <ip>:icmp"
                    ));
                }
                if !proto.eq_ignore_ascii_case("tcp") && !proto.eq_ignore_ascii_case("udp") {
                    return Err(format!(
                        "invalid allow_out target '{target}': IP port-scoped protocol must be tcp or udp"
                    ));
                }
                if !is_canonical_port(port) {
                    return Err(format!(
                        "invalid allow_out target '{target}': port must be a decimal number in 1-65535"
                    ));
                }
                let p = port.parse::<u16>().unwrap_or_default();
                if proto.eq_ignore_ascii_case("tcp") {
                    PortScopedKind::IpTcp(p)
                } else {
                    PortScopedKind::IpUdp(p)
                }
            }
            _ => {
                return Err(format!(
                    "invalid allow_out target '{target}': want <ip>:<port>:tcp, <ip>:<port>:udp or <ip>:icmp"
                ));
            }
        };
        return Ok(PortScopedTarget { host, kind });
    }

    // Domain target: must be `<domain>:<port>:http|https|tls`.
    let [_, port, proto] = parts.as_slice() else {
        return Err(format!(
            "invalid allow_out target '{target}': domain port-scoped targets must be <domain>:<port>:http|https|tls"
        ));
    };
    if !is_canonical_port(port) {
        return Err(format!(
            "invalid allow_out target '{target}': port must be a decimal number in 1-65535"
        ));
    }
    let scheme: &'static str = if proto.eq_ignore_ascii_case("http") {
        "http"
    } else if proto.eq_ignore_ascii_case("https") {
        "https"
    } else if proto.eq_ignore_ascii_case("tls") {
        "tls"
    } else {
        return Err(format!(
            "invalid allow_out target '{target}': domain port-scoped protocol must be http, https or tls"
        ));
    };
    let p = port.parse::<u16>().unwrap_or_default();
    Ok(PortScopedTarget {
        host,
        kind: PortScopedKind::DomainL7 { port: p, scheme },
    })
}

/// Reports whether two normalized domain patterns (exact, `*.base`, or `*`)
/// can match a common hostname.
pub(crate) fn domains_intersect(raw_a: &str, raw_b: &str) -> bool {
    let a = raw_a.trim().trim_end_matches('.').to_ascii_lowercase();
    let b = raw_b.trim().trim_end_matches('.').to_ascii_lowercase();
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a == "*" || b == "*" {
        return true;
    }
    match (a.strip_prefix("*."), b.strip_prefix("*.")) {
        (None, None) => a == b,
        (Some(base_a), None) => {
            b.len() > base_a.len() + 1 && b.ends_with(base_a) && b.as_bytes()[b.len() - base_a.len() - 1] == b'.'
        }
        (None, Some(base_b)) => {
            a.len() > base_b.len() + 1 && a.ends_with(base_b) && a.as_bytes()[a.len() - base_b.len() - 1] == b'.'
        }
        (Some(base_a), Some(base_b)) => {
            base_a == base_b
                || (base_a.len() > base_b.len() + 1
                    && base_a.ends_with(base_b)
                    && base_a.as_bytes()[base_a.len() - base_b.len() - 1] == b'.')
                || (base_b.len() > base_a.len() + 1
                    && base_b.ends_with(base_a)
                    && base_b.as_bytes()[base_b.len() - base_a.len() - 1] == b'.')
        }
    }
}

/// One (host, port, scheme) an L7 rule intercepts, with the index of the rule
/// that asked for it. `host` is either `"*"` (catch-all / hostless), a
/// canonical IPv4 address, or a lowercased domain/wildcard without trailing dot.
pub(crate) struct L7RulePort {
    pub host: String,
    pub port: u16,
    pub scheme: &'static str,
    pub rule_index: usize,
}

/// Validates:
///  1. IP `<ip>:<port>:tcp` allow_out conflicts with an IP L7 rule on the same `(ip, port)`.
///  2. Option A (400 mutex): `allow_out` domain (bare `{80, 443}` or port-scoped)
///     overlaps with `network.rules[i]` on the same port with intersecting domains.
///  3. Per-sandbox single-scheme-per-port uniqueness and <= 8 steered ports across
///     `allow_out` domains + `network.rules`.
pub(crate) fn validate_port_scoped_l7_conflicts(
    allow_out: &[String],
    l7_ports: &[L7RulePort],
) -> AppResult<()> {
    let mut port_schemes = std::collections::BTreeMap::<u16, &'static str>::new();
    let mut allow_domains: Vec<(&str, String, Vec<(u16, &'static str)>)> = Vec::new();

    for raw in allow_out {
        let target = raw.trim();
        if is_port_scoped_target(target) {
            let Ok(t) = parse_port_scoped_target(target) else {
                continue;
            };
            match t.kind {
                PortScopedKind::IpTcp(port) => {
                    let host = normalize_port_scoped_host(t.host);
                    if let Some(l7) = l7_ports
                        .iter()
                        .find(|l7| l7.port == port && l7.host == host)
                    {
                        return Err(AppError::BadRequest(format!(
                            "allow_out entry '{target}' conflicts with network.rules[{}] on {}:{}: \
                             a tcp passthrough on an L7 rule's host and port would bypass the egress proxy",
                            l7.rule_index, l7.host, l7.port
                        )));
                    }
                }
                PortScopedKind::DomainL7 { port, scheme } => {
                    insert_steer_port(&mut port_schemes, port, scheme, &format!("allow_out '{target}'"))?;
                    allow_domains.push((
                        target,
                        normalize_port_scoped_host(t.host),
                        vec![(port, scheme)],
                    ));
                }
                PortScopedKind::IpUdp(_) | PortScopedKind::IpIcmp => {}
            }
        } else if is_plain_domain_target(target) {
            insert_steer_port(&mut port_schemes, 80, "http", &format!("allow_out '{target}'"))?;
            insert_steer_port(&mut port_schemes, 443, "https", &format!("allow_out '{target}'"))?;
            allow_domains.push((
                target,
                normalize_port_scoped_host(target),
                vec![(80, "http"), (443, "https")],
            ));
        }
    }

    for l7 in l7_ports {
        insert_steer_port(
            &mut port_schemes,
            l7.port,
            l7.scheme,
            &format!("network.rules[{}]", l7.rule_index),
        )?;
        // Check Option A overlap against every allow_out domain entry on the same port.
        if l7.host.parse::<std::net::Ipv4Addr>().is_err() {
            for (raw_allow, allow_dom, ports) in &allow_domains {
                if ports.iter().any(|(p, _)| *p == l7.port) && domains_intersect(allow_dom, &l7.host) {
                    return Err(AppError::BadRequest(format!(
                        "allow_out domain '{raw_allow}' overlaps with network.rules[{}] ('{}') on port {}: \
                         configure all rules for this domain and port in network.rules",
                        l7.rule_index, l7.host, l7.port
                    )));
                }
            }
        }
    }

    if port_schemes.len() > MAX_L7_STEER_PORTS_PER_SANDBOX {
        return Err(AppError::BadRequest(format!(
            "sandbox L7 steered ports exceed maximum {MAX_L7_STEER_PORTS_PER_SANDBOX}: got {}",
            port_schemes.len()
        )));
    }
    Ok(())
}

fn normalize_port_scoped_host(host: &str) -> String {
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => host.trim_end_matches('.').to_ascii_lowercase(),
    }
}

/// Normalizes an L7 rule's `sni` or `host` the way Cubelet projects it into a
/// CubeVS target; None when it projects to nothing a port-scoped entry could
/// collide with (invalid names, IPv6, CIDRs wider than /32).
pub(crate) fn normalize_l7_rule_target(raw: &str, is_sni: bool) -> Option<String> {
    let mut target = raw.trim();
    if !is_sni {
        // A Host match may carry a port ("api.example.com:8443"). Cubelet
        // strips it with net.SplitHostPort, whatever the port string is.
        if let Some(host) = split_host_port_host(target) {
            target = host;
        }
        if let Ok(ip) = target.parse::<std::net::IpAddr>() {
            return ip.is_ipv4().then(|| ip.to_string());
        }
        if let Some((addr, prefix)) = target.split_once('/') {
            // Cubelet keeps an IPv4 CIDR and CubeVS accepts only /32 as an L7
            // host: the same single address a port-scoped entry names.
            return match addr.parse::<std::net::Ipv4Addr>() {
                Ok(ip) if prefix == "32" => Some(ip.to_string()),
                _ => None,
            };
        }
    }
    let domain = target.trim_end_matches('.').to_ascii_lowercase();
    if is_dotted_decimal_like_target(&domain) || !is_plain_domain_target(&domain) {
        return None;
    }
    Some(domain)
}

/// The host part of `s` as Go's net.SplitHostPort returns it, or None where
/// SplitHostPort fails (no port, too many colons, misplaced brackets).
fn split_host_port_host(s: &str) -> Option<&str> {
    let last_colon = s.rfind(':')?;
    let host = if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')? + 1;
        if end + 1 != last_colon || s[1..].contains('[') || s[end + 1..].contains(']') {
            return None;
        }
        &s[1..end]
    } else {
        let host = &s[..last_colon];
        if host.contains(':') || s.contains('[') || s.contains(']') {
            return None;
        }
        host
    };
    Some(host)
}

fn is_canonical_port(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && !port.starts_with('0')
        && port.chars().all(|ch| ch.is_ascii_digit())
        && port.parse::<u32>().is_ok_and(|n| n <= 65535)
}

fn is_domain_allow_out_target(target: &str) -> bool {
    let target = target.trim();
    if is_port_scoped_target(target) {
        return parse_port_scoped_target(target)
            .is_ok_and(|t| t.host.parse::<std::net::IpAddr>().is_err());
    }
    is_plain_domain_target(target)
}

fn is_plain_domain_target(target: &str) -> bool {
    if target.is_empty() || target.contains('/') || target.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    if is_dotted_decimal_like_target(target) {
        return false;
    }

    let mut domain = target.trim_end_matches('.').to_ascii_lowercase();
    if let Some(stripped) = domain.strip_prefix("*.") {
        domain = stripped.to_string();
    } else if domain.contains('*') {
        return false;
    }
    is_valid_dns_domain_name(&domain)
}

fn is_dotted_decimal_like_target(target: &str) -> bool {
    let parts: Vec<&str> = target.trim_end_matches('.').split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.chars().all(|ch| ch.is_ascii_digit()))
}

fn is_valid_dns_domain_name(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() < 255
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
        })
}

#[derive(Clone)]
pub struct AppServices {
    pub sandboxes: sandboxes::SandboxService,
    pub snapshots: snapshots::SnapshotService,
    pub templates: templates::TemplateService,
    pub volumes: volumes::VolumeService,
}

impl AppServices {
    pub fn new(config: &ServerConfig, cubemaster: CubeMasterClient) -> Self {
        Self {
            sandboxes: sandboxes::SandboxService::new(
                cubemaster.clone(),
                config.instance_type.clone(),
                config.sandbox_domain.clone(),
            )
            .with_allow_get_host_port(config.allow_get_host_port),
            snapshots: snapshots::SnapshotService::new(
                cubemaster.clone(),
                config.instance_type.clone(),
            ),
            templates: templates::TemplateService::new(
                cubemaster.clone(),
                config.instance_type.clone(),
            ),
            volumes: volumes::VolumeService::new(cubemaster),
        }
    }

    /// Decide whether `DELETE /templates/{id}` targets a snapshot. `snap-*` is a
    /// snapshot, `tpl-*` is never looked up by snapshot name, and a name that
    /// matches both a template and a snapshot (or several snapshots) is a 409.
    pub async fn resolve_snapshot_delete_target(&self, id: &str) -> AppResult<Option<String>> {
        let id = id.trim();
        if id.is_empty() || id.starts_with("tpl-") {
            return Ok(None);
        }
        if snapshots::is_snapshot_identity(id) {
            return Ok(Some(id.to_string()));
        }
        let mut ids = self.snapshots.ids_by_name(id).await?;
        if ids.is_empty() {
            return Ok(None);
        }
        match self.templates.get_template(id).await {
            Ok(_) => {
                return Err(AppError::Conflict(format!(
                "{id:?} matches both a template alias and a snapshot name; use a tpl- or snap- id"
            )))
            }
            Err(AppError::NotFound(_)) => {}
            Err(e) => return Err(e),
        }
        if ids.len() > 1 {
            return Err(snapshots::ambiguous_name_conflict(id));
        }
        Ok(ids.pop())
    }
}

#[cfg(test)]
mod port_scoped_target_tests {
    use super::*;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_valid_port_scoped_targets() {
        for (target, host) in [
            ("203.0.113.10:993:tcp", "203.0.113.10"),
            ("8.8.8.8:53:UDP", "8.8.8.8"),
            ("8.8.8.8:icmp", "8.8.8.8"),
            ("api.example.com:8080:http", "api.example.com"),
            ("API.Example.com.:8443:HTTPS", "API.Example.com."),
            ("*.example.com:9443:tls", "*.example.com"),
            ("10.0.0.56/32:3000:tcp", "10.0.0.56"),
            ("10.0.0.56/32:icmp", "10.0.0.56"),
        ] {
            assert!(is_port_scoped_target(target), "{target}");
            assert_eq!(
                parse_port_scoped_target(target).map(|t| t.host),
                Ok(host),
                "{target}"
            );
        }
    }

    #[test]
    fn rejects_invalid_port_scoped_targets() {
        for target in [
            "1.2.3.4:993",
            "1.2.3.4:tcp",
            "1.2.3.4:0:tcp",
            "1.2.3.4:65536:tcp",
            "1.2.3.4:099:tcp",
            "1.2.3.4:+99:tcp",
            "1.2.3.4: 99:tcp",
            "1.2.3.4:0:icmp",
            "1.2.3.4:993:icmp",
            "1.2.3.4:icmp:8",
            "1.2.3.4:993:sctp",
            "1.2.3.4:443:https",
            "1.2.3.4:993:tcp:x",
            "10.0.0.0/24:993:tcp",
            "1.2.3.4/31:993:tcp",
            "/32:993:tcp",
            "10.0.0.56/32/24:3000:tcp",
            "10.0.0.56/32/:3000:tcp",
            "foo.com/32:53:udp",
            "1.2.3.4/032:icmp",
            ":993:tcp",
            "999.1.1.1:53:udp",
            "a b.com:8443:https",
            "api.*.example.com:8443:https",
            "imap.qq.com:993:tcp",
            "dns.example.com:53:udp",
            "example.com:icmp",
        ] {
            assert!(
                parse_port_scoped_target(target).is_err(),
                "{target} accepted"
            );
            let err = validate_network_targets(&strings(&[target]), &[], true).unwrap_err();
            assert!(matches!(err, AppError::BadRequest(_)), "{target}: {err}");
        }
        assert!(!is_port_scoped_target("2001:db8::1"));
        assert!(!is_port_scoped_target("2001:db8::/32"));
    }

    #[test]
    fn port_scoped_domains_require_deny_all() {
        assert!(is_domain_allow_out_target("api.example.com:8443:https"));
        assert!(is_domain_allow_out_target("grpc.example.com:9443:tls"));
        assert!(!is_domain_allow_out_target("203.0.113.10:993:tcp"));

        let domain = strings(&["api.example.com:8443:https"]);
        let err = validate_network_targets(&domain, &[], false).unwrap_err();
        assert!(err
            .to_string()
            .contains("must disable public outbound traffic"));
        validate_network_targets(&domain, &[], true).expect("deny-all by default");
        validate_network_targets(&domain, &strings(&["0.0.0.0/0"]), false)
            .expect("deny-all in deny_out");

        validate_network_targets(
            &strings(&["203.0.113.10:993:tcp", "8.8.8.8:icmp"]),
            &[],
            false,
        )
        .expect("IP port rules need no deny-all");
    }

    #[test]
    fn domains_intersect_matrix() {
        assert!(domains_intersect("api.example.com", "API.example.com."));
        assert!(domains_intersect("*.example.com", "api.example.com"));
        assert!(domains_intersect("api.example.com", "*.example.com"));
        assert!(domains_intersect("*.example.com", "*.sub.example.com"));
        assert!(domains_intersect("*", "api.example.com"));
        assert!(!domains_intersect("*.example.com", "example.com"));
        assert!(!domains_intersect("a.example.com", "b.example.com"));
        assert!(!domains_intersect("*.a.example.com", "*.b.example.com"));
    }

    #[test]
    fn deny_out_rejects_port_scoped_targets() {
        let err = validate_network_targets(&[], &strings(&["1.2.3.4:22:tcp"]), false).unwrap_err();
        assert!(err
            .to_string()
            .contains("deny_out does not support port-scoped targets"));
        validate_network_targets(&[], &strings(&["2001:db8::/32"]), false)
            .expect("IPv6 deny_out keeps its existing handling");
    }

    #[test]
    fn l7_host_targets_match_cubelet_projection() {
        for (host, want) in [
            ("api.example.com", Some("api.example.com")),
            ("API.Example.com.:8443", Some("api.example.com")),
            ("api.example.com:https", Some("api.example.com")),
            ("api.example.com:", Some("api.example.com")),
            ("198.51.100.1", Some("198.51.100.1")),
            ("198.51.100.1:https", Some("198.51.100.1")),
            ("198.51.100.1/32", Some("198.51.100.1")),
            ("198.51.100.1/32:443", Some("198.51.100.1")),
            ("[198.51.100.1]:443", Some("198.51.100.1")),
            ("198.51.100.0/24", None),
            ("api.example.com/32", None),
            ("[::1]:443", None),
            ("2001:db8::1", None),
            ("a:b:c", None),
            ("[198.51.100.1]", None),
        ] {
            assert_eq!(
                normalize_l7_rule_target(host, false).as_deref(),
                want,
                "{host}"
            );
        }
        // An SNI never carries a port or an address.
        assert_eq!(normalize_l7_rule_target("api.example.com:443", true), None);
        assert_eq!(normalize_l7_rule_target("198.51.100.1", true), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::QosConfig;
    use axum::{extract::State, routing::get, Json, Router};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    #[derive(Clone, Default)]
    struct Counters {
        snapshot_lists: Arc<AtomicUsize>,
        template_gets: Arc<AtomicUsize>,
    }

    /// Fake CubeMaster: `snapshots` is returned for any snapshot list, and
    /// `template` is `Some(json)` for a template GET response (None => 404 ret).
    async fn spawn_master(
        snapshots: Vec<&'static str>,
        template: Option<serde_json::Value>,
    ) -> (AppServices, Counters) {
        let counters = Counters::default();
        let state = (counters.clone(), snapshots, template);

        async fn list_snapshots(
            State((c, ids, _)): State<(Counters, Vec<&'static str>, Option<serde_json::Value>)>,
        ) -> Json<serde_json::Value> {
            c.snapshot_lists.fetch_add(1, Ordering::SeqCst);
            let items: Vec<_> = ids
                .iter()
                .map(|id| {
                    serde_json::json!({
                        "snapshot_id": id,
                        "display_name": "prod",
                        "status": "READY",
                    })
                })
                .collect();
            Json(serde_json::json!({
                "RequestID": "req-1",
                "ret": { "ret_code": 0, "ret_msg": "success" },
                "data": items,
                "next_token": ""
            }))
        }

        async fn get_template(
            State((c, _, tpl)): State<(Counters, Vec<&'static str>, Option<serde_json::Value>)>,
        ) -> Json<serde_json::Value> {
            c.template_gets.fetch_add(1, Ordering::SeqCst);
            Json(tpl.unwrap_or_else(|| {
                serde_json::json!({
                    "RequestID": "req-1",
                    "ret": { "ret_code": 130404, "ret_msg": "template not found" },
                })
            }))
        }

        let app = Router::new()
            .route("/cube/snapshot", get(list_snapshots))
            .route("/cube/template", get(get_template))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("listener addr");
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("server should run");
        });

        let client = CubeMasterClient::new(format!("http://{addr}"), reqwest::Client::new());
        (AppServices::new(&ServerConfig::default(), client), counters)
    }

    fn existing_template() -> Option<serde_json::Value> {
        Some(serde_json::json!({
            "RequestID": "req-1",
            "ret": { "ret_code": 0, "ret_msg": "success" },
            "template_id": "tpl-abc",
            "display_name": "prod",
            "status": "ready",
            "replicas": []
        }))
    }

    fn calls(counters: &Counters) -> (usize, usize) {
        (
            counters.snapshot_lists.load(Ordering::SeqCst),
            counters.template_gets.load(Ordering::SeqCst),
        )
    }

    #[tokio::test]
    async fn delete_target_empty_is_none() {
        let (svc, counters) = spawn_master(vec!["snap-a"], None).await;
        assert_eq!(
            svc.resolve_snapshot_delete_target("  ").await.unwrap(),
            None
        );
        assert_eq!(calls(&counters), (0, 0));
    }

    #[tokio::test]
    async fn delete_target_tpl_id_never_queries_snapshot_names() {
        let (svc, counters) = spawn_master(vec!["snap-a"], existing_template()).await;
        assert_eq!(
            svc.resolve_snapshot_delete_target("tpl-abc").await.unwrap(),
            None
        );
        assert_eq!(calls(&counters), (0, 0));
    }

    #[tokio::test]
    async fn delete_target_snap_id_resolves_to_itself_without_requests() {
        let (svc, counters) = spawn_master(vec![], existing_template()).await;
        assert_eq!(
            svc.resolve_snapshot_delete_target("  snap-abc ")
                .await
                .unwrap(),
            Some("snap-abc".to_string())
        );
        assert_eq!(calls(&counters), (0, 0));
    }

    #[tokio::test]
    async fn delete_target_name_without_snapshot_skips_template_probe() {
        let (svc, counters) = spawn_master(vec![], existing_template()).await;
        assert_eq!(
            svc.resolve_snapshot_delete_target("prod").await.unwrap(),
            None
        );
        assert_eq!(calls(&counters), (1, 0));
    }

    #[tokio::test]
    async fn delete_target_snapshot_only_name_returns_snapshot_id() {
        let (svc, counters) = spawn_master(vec!["snap-x"], None).await;
        assert_eq!(
            svc.resolve_snapshot_delete_target("prod").await.unwrap(),
            Some("snap-x".to_string())
        );
        assert_eq!(calls(&counters), (1, 1));
    }

    #[tokio::test]
    async fn delete_target_name_shared_with_template_is_conflict() {
        let (svc, _) = spawn_master(vec!["snap-x"], existing_template()).await;
        match svc.resolve_snapshot_delete_target("prod").await {
            Err(AppError::Conflict(msg)) => {
                assert!(msg.contains("template alias and a snapshot name"), "{msg}");
            }
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn delete_target_duplicate_snapshots_without_template_is_conflict() {
        let (svc, _) = spawn_master(vec!["snap-a", "snap-b"], None).await;
        match svc.resolve_snapshot_delete_target("prod").await {
            Err(AppError::Conflict(msg)) => assert!(msg.contains("ambiguous"), "{msg}"),
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn delete_target_template_probe_error_is_propagated() {
        let broken = Some(serde_json::json!({
            "RequestID": "req-1",
            "ret": { "ret_code": 500, "ret_msg": "boom" },
        }));
        let (svc, _) = spawn_master(vec!["snap-x"], broken).await;
        match svc.resolve_snapshot_delete_target("prod").await {
            Err(AppError::Internal(_)) => {}
            other => panic!("expected Internal, got {other:?}"),
        }
    }

    #[test]
    fn qos_response_conversion_omits_zero_values() {
        let response: QosConfig = CubeQosConfig {
            network: Some(crate::cubemaster::CubeNetworkQosConfig {
                bandwidth_mbps: Some(0),
                packets_per_second: Some(0),
            }),
            block_io: Some(crate::cubemaster::CubeBlockIoQosConfig {
                throughput_mibps: Some(0),
                iops: Some(0),
            }),
        }
        .into();

        let network = response.network.expect("network section");
        assert!(network.bandwidth_mbps.is_none());
        assert!(network.packets_per_second.is_none());
        let block_io = response.block_io.expect("block io section");
        assert!(block_io.throughput_mibps.is_none());
        assert!(block_io.iops.is_none());
    }

    #[test]
    fn allow_out_domain_requires_deny_all_or_default_deny_all() {
        let err = validate_allow_out_domains_require_deny_all(
            &["api.example.com".to_string()],
            &[],
            false,
        )
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("must disable public outbound traffic or include '0.0.0.0/0' in deny_out"));
    }

    #[test]
    fn allow_out_domain_accepts_explicit_deny_all() {
        validate_allow_out_domains_require_deny_all(
            &["*.example.com".to_string()],
            &["0.0.0.0/0".to_string()],
            false,
        )
        .expect("deny-all should satisfy domain allow_out requirement");
    }

    #[test]
    fn allow_out_domain_accepts_default_deny_all() {
        validate_allow_out_domains_require_deny_all(&["*.example.com".to_string()], &[], true)
            .expect("default deny-all should satisfy domain allow_out requirement");
    }

    #[test]
    fn allow_out_cidr_does_not_require_deny_all() {
        validate_allow_out_domains_require_deny_all(
            &["203.0.113.0/24".to_string(), "8.8.8.8".to_string()],
            &[],
            false,
        )
        .expect("IP/CIDR allow_out targets should not require deny-all");
    }
}
