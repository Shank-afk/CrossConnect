use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{advertise_ip_rank, is_virtual_interface_name};

#[test]
fn skips_virtual_and_tunnel_interfaces() {
    for iface in [
        "utun8",
        "tun0",
        "tap0",
        "ppp0",
        "wg0",
        "tailscale0",
        "zt1234",
        "awdl0",
        "llw0",
        "vmnet1",
        "vethabc",
        "docker0",
        "bridge100",
    ] {
        assert!(
            is_virtual_interface_name(iface),
            "expected {iface} to be skipped"
        );
    }
    for physical in ["en0", "en1", "wlan0", "eth0", "rndis0", "ap0"] {
        assert!(
            !is_virtual_interface_name(physical),
            "expected {physical} to be kept"
        );
    }
}

#[test]
fn ranks_private_lan_ipv4_before_other_addresses() {
    let mut addrs = [
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
        IpAddr::V4(Ipv4Addr::new(172, 31, 232, 166)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
    ];
    addrs.sort_by_key(|&ip| advertise_ip_rank(ip));
    assert_eq!(
        addrs,
        [
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            IpAddr::V4(Ipv4Addr::new(172, 31, 232, 166)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
        ]
    );
}
