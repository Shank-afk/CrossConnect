//! Local LAN discovery via `mdns-sd` (`_crossconnect._udp.local.`, `ADR-014`).
//!
//! Security invariant: mDNS TXT metadata, hostnames, and IP addresses are
//! strictly unauthenticated **connection hints**. Peer identity is enforced
//! solely by pinned Ed25519 mTLS on `crossconnect/1` (or QR/SPAKE2 pairing).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use cc_protocol::PROTOCOL_VERSION;
use cc_protocol::identity::PeerId;
use cc_protocol::paths::MAX_MDNS_DISPLAY_NAME_BYTES;
use cc_protocol::wire::proto::OsKind;
use mdns_sd::{Receiver, ResolvedService, ServiceDaemon, ServiceEvent, ServiceInfo};
use tracing::{info, warn};

use crate::error::NetError;

/// RFC 6763-accurate mDNS service type for CrossConnect QUIC/UDP (`ADR-014`).
pub const MDNS_SERVICE_TYPE: &str = "_crossconnect._udp.local.";

/// Maximum UTF-8 byte length for advertised and parsed display names.
pub const MAX_DISPLAY_NAME_BYTES: usize = MAX_MDNS_DISPLAY_NAME_BYTES;

/// Maximum ASCII byte length for informational capability hints (`cap` TXT key).
pub const MAX_CAPABILITIES_HINT_BYTES: usize = 32;

/// Local service metadata published over mDNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsAdvertisement {
    /// Local device `PeerId` (only the 8-char uppercase hex prefix is published in `pid`).
    pub peer_id: PeerId,
    /// User-visible device name (sanitized & truncated to <= 48 UTF-8 bytes).
    pub display_name: String,
    /// Operating system kind.
    pub os_kind: OsKind,
    /// Listening QUIC UDP port (must be non-zero when advertising).
    pub quic_port: u16,
    /// Whether the device currently has an active pairing window open.
    pub pairing_open: bool,
    /// Dedicated pairing endpoint UDP port (`pport` TXT key), advertised **only** when `pairing_open` is true.
    pub pair_port: Option<u16>,
    /// Informational capability summary string (e.g. `"kmceg"`).
    pub capabilities_hint: String,
}

/// Unauthenticated peer hint discovered via mDNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredPeer {
    /// Raw mDNS instance fullname (used only for log correlation or deduplication).
    pub instance_fullname: String,
    /// Wire protocol version (`v`).
    pub protocol_version: u32,
    /// Short 8-char uppercase hex `PeerId` hint (`pid`); never trusted as identity.
    pub peer_id_hint: String,
    /// Sanitized display name (`name`).
    pub display_name: String,
    /// Operating system hint (`os`).
    pub os_kind: OsKind,
    /// Advertised QUIC UDP port (`qp`).
    pub quic_port: u16,
    /// Pairing availability hint (`pair == "1"`).
    pub pairing_open: bool,
    /// Advertised pairing endpoint UDP port (`pport`), only populated when `pairing_open` is true.
    pub pair_port: Option<u16>,
    /// Sanitized informational capability hint (`cap`).
    pub capabilities_hint: String,
    /// Candidate socket addresses derived from resolved IPs and `quic_port`.
    pub addrs: Vec<SocketAddr>,
}

/// Returns `true` for virtual/tunnel interfaces that should not be advertised in LAN QR offers.
#[must_use]
fn is_virtual_interface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const SKIP_PREFIXES: &[&str] = &[
        "awdl",
        "llw",
        "utun",
        "tun",
        "tap",
        "ppp",
        "wg",
        "tailscale",
        "zt",
        "vmnet",
        "veth",
        "docker",
        "bridge",
    ];
    SKIP_PREFIXES.iter().any(|p| lower.starts_with(p))
}

/// Sort key preferring RFC 1918 private LAN IPv4 addresses (`192.168.*`, `10.*`, `172.16-31.*`).
const fn advertise_ip_rank(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            if a == 192 && b == 168 {
                0
            } else if a == 10 {
                1
            } else if a == 172 && b >= 16 && b <= 31 {
                2
            } else {
                3
            }
        }
        IpAddr::V6(_) => 4,
    }
}

/// Enumerates active non-loopback, non-link-local IPv4 and IPv6 interface addresses
/// using OS `if-addrs`, skipping virtual/VPN tunnels and ranking private LAN IPv4 first.
#[must_use]
pub fn local_interface_ips() -> Vec<IpAddr> {
    let mut out = Vec::new();
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return out;
    };
    for iface in ifaces {
        if !iface.is_oper_up() || iface.is_loopback() || is_virtual_interface_name(&iface.name) {
            continue;
        }
        let ip = iface.addr.ip();
        let unusable = ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
            || matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local());
        if !unusable && !out.contains(&ip) {
            out.push(ip);
        }
    }
    out.sort_by_key(|&ip| advertise_ip_rank(ip));
    out
}

/// Wrapper around `mdns-sd::ServiceDaemon` for `_crossconnect._udp.local.`.
pub struct MdnsDiscovery {
    daemon: ServiceDaemon,
}

impl MdnsDiscovery {
    /// Starts the background pure-Rust mDNS daemon.
    pub fn new() -> Result<Self, NetError> {
        let daemon = ServiceDaemon::new()
            .map_err(|err| NetError::Discovery(format!("failed to start mDNS daemon: {err}")))?;
        Ok(Self { daemon })
    }

    /// Advertises this device on the LAN and returns its mDNS instance fullname.
    ///
    /// If `addrs` is empty, `mdns-sd` auto-detects active host interfaces.
    pub fn advertise(&self, adv: &MdnsAdvertisement, addrs: &[IpAddr]) -> Result<String, NetError> {
        if adv.quic_port == 0 {
            return Err(NetError::Discovery(
                "cannot advertise QUIC port 0 over mDNS".to_owned(),
            ));
        }
        let short_id = adv.peer_id.short_hex();
        let host_name = format!("cc-{short_id}.local.");
        let props = build_txt_properties(adv);
        let mut info = ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &short_id,
            &host_name,
            addrs,
            adv.quic_port,
            props.as_slice(),
        )
        .map_err(|err| NetError::Discovery(format!("invalid mDNS ServiceInfo: {err}")))?;
        if addrs.is_empty() {
            info = info.enable_addr_auto();
        }
        let fullname = info.get_fullname().to_owned();
        self.daemon.register(info).map_err(|err| {
            NetError::Discovery(format!("failed to register mDNS service: {err}"))
        })?;
        info!(
            subsystem = "mdns",
            event = "registered",
            peer_id = %short_id,
            quic_port = adv.quic_port,
            pairing_open = adv.pairing_open,
            "mDNS advertisement registered"
        );
        Ok(fullname)
    }

    /// Removes a previously registered mDNS service advertisement.
    pub fn unregister(&self, fullname: &str) -> Result<(), NetError> {
        let receiver = self
            .daemon
            .unregister(fullname)
            .map_err(|err| NetError::Discovery(format!("failed to unregister mDNS: {err}")))?;
        let _ = receiver.recv_timeout(std::time::Duration::from_secs(2));
        info!(
            subsystem = "mdns",
            event = "unregistered",
            "mDNS advertisement removed"
        );
        Ok(())
    }

    /// Begins browsing for `_crossconnect._udp.local.` services on the LAN.
    pub fn browse(&self) -> Result<Receiver<ServiceEvent>, NetError> {
        self.daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|err| NetError::Discovery(format!("failed to browse mDNS: {err}")))
    }

    /// Stops browsing for `_crossconnect._udp.local.`.
    pub fn stop_browse(&self) -> Result<(), NetError> {
        self.daemon
            .stop_browse(MDNS_SERVICE_TYPE)
            .map_err(|err| NetError::Discovery(format!("failed to stop mDNS browse: {err}")))
    }

    /// Gracefully shuts down the background mDNS daemon.
    pub fn shutdown(self) -> Result<(), NetError> {
        let receiver = self
            .daemon
            .shutdown()
            .map_err(|err| NetError::Discovery(format!("failed to shut down mDNS: {err}")))?;
        let _ = receiver.recv_timeout(std::time::Duration::from_secs(2));
        Ok(())
    }
}

/// Builds sanitized RFC 6763 TXT key/value records matching `docs/ARCHITECTURE.md` §3.1.
#[must_use]
pub fn build_txt_properties(adv: &MdnsAdvertisement) -> Vec<(&'static str, String)> {
    let mut props = vec![
        ("v", PROTOCOL_VERSION.to_string()),
        ("pid", adv.peer_id.short_hex()),
        ("name", sanitize_display_name(&adv.display_name)),
        ("os", os_kind_to_txt(adv.os_kind).to_owned()),
        ("qp", adv.quic_port.to_string()),
        ("pair", if adv.pairing_open { "1" } else { "0" }.to_owned()),
        ("cap", sanitize_capabilities_hint(&adv.capabilities_hint)),
    ];
    if adv.pairing_open
        && let Some(port) = adv.pair_port
        && port != 0
    {
        props.push(("pport", port.to_string()));
    }
    props
}

/// Parses a resolved `mdns-sd` service into a sanitized [`DiscoveredPeer`] hint.
#[must_use]
pub fn parse_resolved_service(service: &ResolvedService) -> Option<DiscoveredPeer> {
    let mut txt = HashMap::new();
    for prop in service.get_properties().iter() {
        let val = prop.val_str().to_owned();
        txt.insert(prop.key().to_ascii_lowercase(), val);
    }
    let addrs: Vec<IpAddr> = service
        .get_addresses()
        .iter()
        .map(mdns_sd::ScopedIp::to_ip_addr)
        .collect();
    parse_discovered_peer(service.get_fullname(), &txt, &addrs)
}

/// Pure parser for TXT metadata + candidate IPs (used directly by hostile-input tests).
#[must_use]
pub fn parse_discovered_peer(
    fullname: &str,
    txt: &HashMap<String, String>,
    ips: &[IpAddr],
) -> Option<DiscoveredPeer> {
    let raw_version = txt.get("v")?;
    let version = parse_strict_ascii_u32(raw_version)?;
    if version != PROTOCOL_VERSION {
        warn!(
            subsystem = "mdns",
            event = "ignored_version",
            version,
            "ignoring mDNS peer with unsupported protocol version"
        );
        return None;
    }

    let raw_pid = txt.get("pid")?;
    if raw_pid.len() != 8 || !raw_pid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let peer_id_hint = raw_pid.to_ascii_uppercase();

    let quic_port = u16::try_from(parse_strict_ascii_u32(txt.get("qp")?)?).ok()?;
    if quic_port == 0 {
        return None;
    }

    let os_kind = parse_os_kind(txt.get("os").map(String::as_str).unwrap_or_default());
    let display_name = sanitize_display_name(txt.get("name").map(String::as_str).unwrap_or(""));
    let pairing_open = txt.get("pair").is_some_and(|v| v == "1");
    let pair_port = if pairing_open {
        txt.get("pport")
            .and_then(|v| parse_strict_ascii_u32(v))
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p != 0)
    } else {
        None
    };
    let capabilities_hint =
        sanitize_capabilities_hint(txt.get("cap").map(String::as_str).unwrap_or(""));

    let addrs: Vec<SocketAddr> = ips
        .iter()
        .copied()
        .filter(|ip| {
            !ip.is_unspecified()
                && !ip.is_multicast()
                && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
        })
        .map(|ip| SocketAddr::new(ip, quic_port))
        .collect();
    if addrs.is_empty() {
        return None;
    }

    Some(DiscoveredPeer {
        instance_fullname: sanitize_display_name(fullname),
        protocol_version: version,
        peer_id_hint,
        display_name,
        os_kind,
        quic_port,
        pairing_open,
        pair_port,
        capabilities_hint,
        addrs,
    })
}

/// Strips control chars and Unicode bidi overrides/isolates, trims, and truncates to <= 48 UTF-8 bytes.
///
/// Delegates to the single canonical implementation in [`cc_protocol::paths::sanitize_display_name`].
#[must_use]
pub fn sanitize_display_name(raw: &str) -> String {
    cc_protocol::paths::sanitize_display_name(raw, MAX_MDNS_DISPLAY_NAME_BYTES)
}

/// Keeps only ASCII lowercase letters/digits up to [`MAX_CAPABILITIES_HINT_BYTES`].
#[must_use]
pub fn sanitize_capabilities_hint(raw: &str) -> String {
    raw.chars()
        .filter(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit())
        .take(MAX_CAPABILITIES_HINT_BYTES)
        .collect()
}

const fn os_kind_to_txt(os_kind: OsKind) -> &'static str {
    match os_kind {
        OsKind::Macos => "macos",
        OsKind::Android => "android",
        OsKind::Windows => "windows",
        OsKind::Linux => "linux",
        OsKind::Unspecified => "unknown",
    }
}

fn parse_strict_ascii_u32(raw: &str) -> Option<u32> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

fn parse_os_kind(raw: &str) -> OsKind {
    match raw.to_ascii_lowercase().as_str() {
        "macos" => OsKind::Macos,
        "android" => OsKind::Android,
        "windows" => OsKind::Windows,
        "linux" => OsKind::Linux,
        _ => OsKind::Unspecified,
    }
}

#[cfg(test)]
#[path = "discovery_tests.rs"]
mod tests;
