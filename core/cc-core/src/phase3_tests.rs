//! Phase 3 integration & unit tests for multi-device audio routing and authz.

use std::collections::HashSet;

use cc_protocol::identity::PeerId;
use cc_protocol::permissions::{PeerPermissions, PeerRole, check_datagram, check_stream};
use cc_protocol::wire::{DatagramKind, StreamKind};

use crate::audio_ctrl::expand_u32_ms_to_us;
use crate::audio_router::{
    AudioRouter, DEFAULT_SYNC_DELAY_MS, LOCAL_MAC_OUT_LATENCY_MS, MAX_SYNC_DELAY_MS,
};

#[test]
fn dynamic_outputs_prune_and_stop_tap_only_when_empty() {
    let router = AudioRouter::new();
    let a = PeerId::from_bytes([1u8; 32]);
    let b = PeerId::from_bytes([2u8; 32]);
    let (stream, local, delay) = router.set_outputs(true, HashSet::from([a, b]));
    assert!(stream && local && delay == DEFAULT_SYNC_DELAY_MS - LOCAL_MAC_OUT_LATENCY_MS);
    assert!(!router.on_peer_disconnected(a));
    assert!(router.on_peer_disconnected(b));
    let (stream2, _, delay2) = router.set_outputs(true, HashSet::new());
    assert!(!stream2 && delay2 == 0);
}

#[test]
fn pin_and_sync_config_clamping_and_wrap_expand() {
    let router = AudioRouter::new();
    let p1 = PeerId::from_bytes([9u8; 32]);
    let (_, _, eff) = router.set_sync_delay_ms(999);
    assert_eq!(eff, 0);
    assert_eq!(router.snapshot().sync_delay_ms, MAX_SYNC_DELAY_MS);
    router.set_peer_trim_ms(p1, -999);
    assert_eq!(router.snapshot().peer_trims.get(&p1), Some(&-100));
    let now_us = ((1u64 << 32) + 500) * 1_000;
    assert_eq!(
        expand_u32_ms_to_us(u32::MAX - 9, now_us),
        ((1u64 << 32) - 10) * 1_000
    );
}

#[test]
fn audio_gamepad_authz_blocks_guest_without_permission() {
    let guest_perms = PeerPermissions::default_for_local_role(PeerRole::Guest);
    assert!(check_stream(PeerRole::Guest, &guest_perms, StreamKind::PeripheralCtrl).is_err());
    assert!(check_datagram(&guest_perms, DatagramKind::OpusAudio).is_err());
    assert!(check_datagram(&guest_perms, DatagramKind::GamepadState).is_err());

    let own_perms = PeerPermissions::default_for_local_role(PeerRole::Own);
    assert!(check_stream(PeerRole::Own, &own_perms, StreamKind::PeripheralCtrl).is_ok());
    assert!(check_datagram(&own_perms, DatagramKind::OpusAudio).is_ok());
    assert!(check_datagram(&own_perms, DatagramKind::GamepadState).is_ok());
}

#[test]
fn health_check_reports_expected_metadata() {
    let status = crate::api::health_check();
    assert_eq!(status.core_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(status.protocol_version, cc_protocol::PROTOCOL_VERSION);
    assert_eq!(status.crypto_provider, "ring");
    assert!(!status.platform_os.is_empty());
    assert!(!status.sqlite_version.is_empty());
    assert_eq!(status.status, "ok");
}

#[test]
fn route_events_respect_local_pin_and_active_source_authority() {
    use cc_protocol::wire::proto::{AudioRouteEvent, audio_route_event};
    let router = AudioRouter::new();
    let local = PeerId::from_bytes([1u8; 32]);
    let src = PeerId::from_bytes([10u8; 32]);
    let other = PeerId::from_bytes([11u8; 32]);
    router.set_source_pin(Some(src), true);

    // Non-source peer cannot unpin, steal focus, or overwrite SyncConfig.
    router.on_route_event(
        other,
        local,
        &AudioRouteEvent {
            action: audio_route_event::Action::UnpinSource as i32,
            ..Default::default()
        },
    );
    router.on_route_event(
        other,
        local,
        &AudioRouteEvent {
            action: audio_route_event::Action::PinSource as i32,
            pinned: true,
            ..Default::default()
        },
    );
    router.on_route_event(
        other,
        local,
        &AudioRouteEvent {
            action: audio_route_event::Action::SyncConfig as i32,
            sync_delay_ms: 240,
            peer_trim_ms: 99,
            active_target_peer_ids: vec![local.as_bytes().to_vec()],
            ..Default::default()
        },
    );
    assert!(router.snapshot().pinned);
    assert_eq!(router.snapshot().active_source, Some(src));
    assert_eq!(
        router.inner.lock().map(|g| g.rx_sync_delay_ms).ok(),
        Some(DEFAULT_SYNC_DELAY_MS)
    );

    // Active source omitting `local` stops RX playback immediately.
    if let Ok(mut g) = router.inner.lock() {
        g.playing_rx = true;
    }
    router.on_route_event(
        src,
        local,
        &AudioRouteEvent {
            action: audio_route_event::Action::SyncConfig as i32,
            active_target_peer_ids: Vec::new(),
            ..Default::default()
        },
    );
    assert_eq!(router.inner.lock().map(|g| g.playing_rx).ok(), Some(false));
}

#[test]
fn audio_rx_idle_watchdog_stops_stale_playback() {
    let router = AudioRouter::new();
    if let Ok(mut g) = router.inner.lock() {
        g.playing_rx = true;
        g.last_rx_packet_us = 1_000_000;
    }
    assert!(!router.stop_if_rx_idle(2_000_000, 2_500_000));
    assert!(router.stop_if_rx_idle(4_000_000, 2_500_000));
    assert_eq!(router.inner.lock().map(|g| g.playing_rx).ok(), Some(false));
}

#[test]
fn audio_captured_pcm_fans_out_without_targets_no_ops() {
    let router = AudioRouter::new();
    let p = PeerId::from_bytes([8u8; 32]);
    let _ = router.set_outputs(true, HashSet::from([p]));
    let silence = vec![0u8; 1920 * 2];
    let mut lookups = 0usize;
    router.on_captured_pcm(&silence, |_| {
        lookups += 1;
        None
    });
    assert!(lookups >= 1);
    assert!(router.on_peer_disconnected(p));
}

#[test]
fn cached_authorized_peers_updates_without_sqlite() {
    let gp = crate::gamepad_router::GamepadRouter::new();
    let p1 = PeerId::from_bytes([5u8; 32]);
    gp.set_peer_authorized(p1, true);
    assert_eq!(gp.authorized_peers(), vec![p1]);
    gp.set_peer_authorized(p1, false);
    assert!(gp.authorized_peers().is_empty());
}
