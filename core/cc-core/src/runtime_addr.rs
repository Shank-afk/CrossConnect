//! Address parsing, local interface hints, and transport-kind heuristics.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use cc_protocol::DEFAULT_QUIC_PORT;

use crate::api_types::TransportKindDto;

/// Parses a manual peer address string while preserving numeric IPv6 `%scope_id`.
///
/// Supported forms:
/// - `192.168.1.42:48900`
/// - `192.168.1.42` (uses `DEFAULT_QUIC_PORT`)
/// - `[fe80::1%5]:48900` or `fe80::1%5` (numeric scope ID preserved)
/// - `[fe80::1%en0]:48900` (resolved via OS `if_nametoindex` on Unix when available)
pub fn parse_manual_socket_addr(raw: &str) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("address must not be empty".to_owned());
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return validate_target_addr(sock);
    }
    // Bracketed IPv6 with optional `%scope_id` and `:port`.
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| "unclosed '[' in IPv6 address".to_owned())?;
        let port = if after.is_empty() {
            DEFAULT_QUIC_PORT
        } else if let Some(port_str) = after.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err("invalid suffix after ']' in IPv6 address".to_owned());
        };
        let sock = parse_ipv6_with_scope(host, port)?;
        return validate_target_addr(sock);
    }
    // Bare IPv6 (contains multiple colons) with optional `%scope_id`.
    if trimmed.bytes().filter(|&b| b == b':').count() >= 2 {
        let sock = parse_ipv6_with_scope(trimmed, DEFAULT_QUIC_PORT)?;
        return validate_target_addr(sock);
    }
    // Bare IPv4 or IPv4:port.
    if let Some((ip_str, port_str)) = trimmed.rsplit_once(':') {
        let ip: Ipv4Addr = ip_str
            .parse()
            .map_err(|_| format!("invalid IPv4 address '{ip_str}'"))?;
        let port = parse_port(port_str)?;
        return validate_target_addr(SocketAddr::new(IpAddr::V4(ip), port));
    }
    let ip: Ipv4Addr = trimmed
        .parse()
        .map_err(|_| format!("invalid IP address '{trimmed}'"))?;
    validate_target_addr(SocketAddr::new(IpAddr::V4(ip), DEFAULT_QUIC_PORT))
}

/// Validates and preserves a `SocketAddr`'s scope ID if present.
fn validate_target_addr(sock: SocketAddr) -> Result<SocketAddr, String> {
    if sock.port() == 0 {
        return Err("port must be in 1..=65535".to_owned());
    }
    if sock.ip().is_unspecified()
        || sock.ip().is_multicast()
        || matches!(sock.ip(), IpAddr::V4(v4) if v4.is_broadcast())
    {
        return Err("address must be a unicast peer IP".to_owned());
    }
    Ok(sock)
}

fn parse_port(raw: &str) -> Result<u16, String> {
    let port: u16 = raw
        .parse()
        .map_err(|_| format!("invalid port '{raw}' (expected 1..=65535)"))?;
    if port == 0 {
        return Err("port must be in 1..=65535".to_owned());
    }
    Ok(port)
}

fn parse_ipv6_with_scope(host: &str, port: u16) -> Result<SocketAddr, String> {
    let (ip_str, scope_opt) = match host.split_once('%') {
        Some((ip, scope)) => (ip, Some(scope)),
        None => (host, None),
    };
    let ip: Ipv6Addr = ip_str
        .parse()
        .map_err(|_| format!("invalid IPv6 address '{ip_str}'"))?;
    let scope_id = match scope_opt {
        None => 0,
        Some("") => {
            return Err("empty IPv6 zone/scope ID".to_owned());
        }
        Some(raw_scope) => resolve_scope_id(raw_scope)?,
    };
    Ok(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope_id)))
}

fn resolve_scope_id(scope: &str) -> Result<u32, String> {
    if let Ok(num) = scope.parse::<u32>() {
        return Ok(num);
    }
    #[cfg(unix)]
    {
        if let Ok(c_name) = std::ffi::CString::new(scope) {
            unsafe extern "C" {
                fn if_nametoindex(ifname: *const std::ffi::c_char) -> u32;
            }
            // SAFETY: `c_name` is a valid NUL-terminated C string living across the call.
            let idx = unsafe { if_nametoindex(c_name.as_ptr()) };
            if idx != 0 {
                return Ok(idx);
            }
        }
    }
    Err(format!(
        "unknown IPv6 scope ID '{scope}' (use a numeric interface index or valid interface name)"
    ))
}

/// Classifies the probable physical transport kind for UI diagnostics (`ADR-009`).
#[must_use]
pub const fn classify_transport(addr: SocketAddr) -> TransportKindDto {
    match addr.ip() {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if v4.is_loopback() {
                TransportKindDto::Loopback
            } else if octets[0] == 192 && octets[1] == 168 && octets[2] == 42 {
                // Common Android USB RNDIS/NCM tethering subnet.
                TransportKindDto::UsbTether
            } else if octets[0] == 192 && octets[1] == 168 && octets[2] == 43 {
                // Common Android Wi-Fi Hotspot subnet.
                TransportKindDto::Hotspot
            } else {
                TransportKindDto::Lan
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                TransportKindDto::Loopback
            } else {
                TransportKindDto::Lan
            }
        }
    }
}

/// Discovers local non-loopback IPv4 and IPv6 ULA/global literals best-effort using
/// connected UDP route probes (zero packets sent on the wire).
///
/// Covers typical LAN, Wi-Fi Hotspot, USB tethering, Windows ICS, and IPv6 ULA/global routes.
#[must_use]
pub fn local_advertise_addrs() -> Vec<IpAddr> {
    let mut addrs = Vec::new();
    for probe in [
        "192.0.2.1:9",
        "10.255.255.1:9",
        "172.16.0.1:9",
        "192.168.0.1:9",
        "192.168.42.129:9",
        "192.168.43.1:9",
        "192.168.137.1:9",
        "169.254.1.1:9",
    ] {
        probe_local_addr("0.0.0.0:0", probe, &mut addrs);
    }
    for probe in ["[2001:db8::1]:9", "[fd00::1]:9"] {
        probe_local_addr("[::]:0", probe, &mut addrs);
    }
    if addrs.is_empty() {
        addrs.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    addrs
}

fn probe_local_addr(bind_addr: &str, target: &str, out: &mut Vec<IpAddr>) {
    if let Ok(sock) = std::net::UdpSocket::bind(bind_addr)
        && sock.connect(target).is_ok()
        && let Ok(local) = sock.local_addr()
    {
        let ip = local.ip();
        let unusable = ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
            || matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local());
        if !unusable && !out.contains(&ip) {
            out.push(ip);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_and_preserves_ipv6_scope_id() {
        assert_eq!(
            parse_manual_socket_addr("192.168.1.42").ok(),
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
                DEFAULT_QUIC_PORT
            ))
        );
        let v6 = parse_manual_socket_addr("[fe80::1%5]:48910").ok();
        let Some(SocketAddr::V6(parsed)) = v6 else {
            panic!("expected IPv6 socket addr");
        };
        assert_eq!(parsed.scope_id(), 5);
        assert_eq!(parsed.port(), 48910);
        assert!(parse_manual_socket_addr("0.0.0.0:48900").is_err());
        assert!(parse_manual_socket_addr("255.255.255.255:48900").is_err());
        assert!(parse_manual_socket_addr("[fe80::1%]:48900").is_err());
    }

    #[test]
    fn classifies_transport_kinds() {
        assert_eq!(
            classify_transport("127.0.0.1:48900".parse().unwrap_or_else(|_| unreachable!())),
            TransportKindDto::Loopback
        );
        assert_eq!(
            classify_transport(
                "192.168.42.129:48900"
                    .parse()
                    .unwrap_or_else(|_| unreachable!())
            ),
            TransportKindDto::UsbTether
        );
        assert_eq!(
            classify_transport(
                "192.168.43.1:48900"
                    .parse()
                    .unwrap_or_else(|_| unreachable!())
            ),
            TransportKindDto::Hotspot
        );
        assert_eq!(
            classify_transport(
                "192.168.1.10:48900"
                    .parse()
                    .unwrap_or_else(|_| unreachable!())
            ),
            TransportKindDto::Lan
        );
    }
}
