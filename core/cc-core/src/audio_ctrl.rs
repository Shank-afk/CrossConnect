//! Control-plane audio helpers (`CONTROL` NTP clock sync, loopback lifecycle, sync config fan-out).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cc_net::PeerConnection;
use cc_net::framing::{read_proto_frame, write_proto_frame};
use cc_platform::HostShimRegistry;
use cc_protocol::identity::PeerId;
use cc_protocol::wire::StreamKind;
use cc_protocol::wire::proto::{
    self, AudioRouteEvent, ControlMessage, audio_route_event, control_message,
};
use tracing::{info, warn};

use crate::audio_clock::now_unix_us;
use crate::runtime::CoreRuntime;

/// Immutable snapshot of audio routing state for control-plane DTO projection.
#[derive(Debug, Clone)]
pub struct AudioRouterSnapshot {
    pub streaming: bool,
    pub local_output_enabled: bool,
    pub selected_targets: Vec<PeerId>,
    pub active_source: Option<PeerId>,
    pub pinned: bool,
    pub sync_delay_ms: u32,
    pub ducking_percent: u8,
    pub peer_trims: HashMap<PeerId, i32>,
    pub peer_rtts_ms: HashMap<PeerId, u32>,
    pub peer_offsets_ms: HashMap<PeerId, i32>,
}

static CLOCK_PING_SEQ: AtomicU64 = AtomicU64::new(1);

/// Applies multi-device output selection, starting/stopping `AudioLoopback` and notifying targets.
pub(crate) fn apply_audio_outputs(
    rt: &Arc<CoreRuntime>,
    local_output_enabled: bool,
    targets: HashSet<PeerId>,
) -> Result<(), String> {
    let prev_targets = rt.audio_router.snapshot().selected_targets;
    let (should_stream, local_enabled, local_delay_ms) = rt
        .audio_router
        .set_outputs(local_output_enabled, targets.clone());
    update_loopback_state(rt, should_stream, local_enabled, local_delay_ms)?;
    let snap = rt.audio_router.snapshot();
    // Notify removed targets immediately so Android stops AudioTrack and drops FGS 0x12.
    for old_pid in prev_targets {
        if !targets.contains(&old_pid)
            && let Some(conn) = rt.get_live_conn_public(old_pid)
        {
            let msg = build_sync_config_msg(&snap, old_pid);
            let handle = rt.tokio_handle.clone();
            handle.spawn(async move {
                let _ = send_control_msg(&conn, &msg).await;
            });
        }
    }
    if should_stream {
        for pid in targets {
            if let Some(conn) = rt.get_live_conn_public(pid) {
                spawn_clock_sync_if_needed(rt.clone(), conn.clone());
                let rt_cfg = rt.clone();
                let handle = rt.tokio_handle.clone();
                handle.spawn(async move {
                    push_sync_config_to_conn(&rt_cfg, &conn, pid).await;
                });
            }
        }
    }
    rt.notify_changed();
    Ok(())
}

/// Applies a shared capture-to-playout sync delay (`60..=250 ms`) and pushes updates to targets.
pub(crate) fn apply_sync_delay(rt: &Arc<CoreRuntime>, delay_ms: u32) -> Result<(), String> {
    let (should_stream, local_enabled, local_delay_ms) =
        rt.audio_router.set_sync_delay_ms(delay_ms);
    if should_stream {
        if let Some(lb) = HostShimRegistry::global().audio_loopback() {
            lb.set_local_passthrough(local_enabled, local_delay_ms)
                .map_err(|e| e.to_string())?;
        }
        push_sync_config_to_all_targets(rt);
    }
    rt.notify_changed();
    Ok(())
}

/// Applies per-device fine-tune trim (`-100..=+150 ms`) and pushes update to that peer.
pub(crate) fn apply_peer_trim(rt: &Arc<CoreRuntime>, peer_id: PeerId, trim_ms: i32) {
    rt.audio_router.set_peer_trim_ms(peer_id, trim_ms);
    if let Some(conn) = rt.get_live_conn_public(peer_id) {
        let rt_cfg = rt.clone();
        let handle = rt.tokio_handle.clone();
        handle.spawn(async move {
            push_sync_config_to_conn(&rt_cfg, &conn, peer_id).await;
        });
    }
    rt.notify_changed();
}

/// Updates active-source pin state and notifies the pinned/unpinned peer.
pub(crate) fn apply_source_pin(rt: &Arc<CoreRuntime>, peer_id: Option<PeerId>, pinned: bool) {
    rt.audio_router.set_source_pin(peer_id, pinned);
    if let Some(pid) = peer_id
        && let Some(conn) = rt.get_live_conn_public(pid)
    {
        let action = if pinned {
            audio_route_event::Action::PinSource
        } else {
            audio_route_event::Action::UnpinSource
        };
        let msg = ControlMessage {
            body: Some(control_message::Body::AudioRoute(AudioRouteEvent {
                action: action as i32,
                active_source_peer_id: pid.as_bytes().to_vec(),
                pinned,
                ..Default::default()
            })),
        };
        let handle = rt.tokio_handle.clone();
        handle.spawn(async move {
            let _ = send_control_msg(&conn, &msg).await;
        });
    }
    rt.notify_changed();
}

static LOOPBACK_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Starts or stops the host `AudioLoopback` shim (zero overhead when `This Mac` only).
pub(crate) fn update_loopback_state(
    rt: &Arc<CoreRuntime>,
    should_stream: bool,
    local_enabled: bool,
    local_delay_ms: u32,
) -> Result<(), String> {
    let Some(lb) = HostShimRegistry::global().audio_loopback() else {
        if should_stream {
            return Err("audio loopback shim is not available on this host".to_owned());
        }
        return Ok(());
    };
    if !should_stream {
        let _ = lb.stop();
        LOOPBACK_RUNNING.store(false, Ordering::Release);
        info!(
            subsystem = "audio",
            event = "loopback_stopped",
            "stopped audio loopback tap"
        );
        return Ok(());
    }
    lb.set_local_passthrough(local_enabled, local_delay_ms)
        .map_err(|e| e.to_string())?;
    if LOOPBACK_RUNNING.load(Ordering::Acquire) {
        return Ok(());
    }
    let mute_original = true;
    let rt_cb = rt.clone();
    lb.start(
        mute_original,
        Box::new(move |pcm_le_bytes| {
            rt_cb
                .audio_router
                .on_captured_pcm(pcm_le_bytes, |pid| rt_cb.get_live_conn_public(pid));
        }),
    )
    .map_err(|e| e.to_string())?;
    LOOPBACK_RUNNING.store(true, Ordering::Release);
    info!(
        subsystem = "audio",
        event = "loopback_started",
        local_enabled,
        local_delay_ms,
        "started audio loopback tap"
    );
    Ok(())
}

/// Stops host audio loopback if running (called on disconnect of last target or shutdown).
pub(crate) fn stop_loopback_if_present() {
    LOOPBACK_RUNNING.store(false, Ordering::Release);
    if let Some(lb) = HostShimRegistry::global().audio_loopback() {
        let _ = lb.stop();
    }
}

/// Builds a `ControlMessage::AudioRoute(SyncConfig)` for `peer_id`.
#[must_use]
pub fn build_sync_config_msg(snap: &AudioRouterSnapshot, peer_id: PeerId) -> ControlMessage {
    let trim_ms = snap.peer_trims.get(&peer_id).copied().unwrap_or(0);
    ControlMessage {
        body: Some(control_message::Body::AudioRoute(AudioRouteEvent {
            action: audio_route_event::Action::SyncConfig as i32,
            active_source_peer_id: Vec::new(),
            pinned: snap.pinned,
            sync_delay_ms: snap.sync_delay_ms,
            active_target_peer_ids: snap
                .selected_targets
                .iter()
                .map(|p| p.as_bytes().to_vec())
                .collect(),
            local_output_enabled: snap.local_output_enabled,
            peer_trim_ms: trim_ms,
        })),
    }
}

/// Sends a single `ControlMessage` over a fresh `CONTROL` stream.
pub(crate) async fn send_control_msg(
    conn: &PeerConnection,
    msg: &ControlMessage,
) -> Result<(), String> {
    let (mut send, _recv) = conn
        .open_stream(StreamKind::Control)
        .await
        .map_err(|e| e.to_string())?;
    write_proto_frame(&mut send, StreamKind::Control, msg)
        .await
        .map_err(|e| e.to_string())?;
    let _ = send.finish();
    Ok(())
}

/// Executes one NTP-style 3-timestamp `Ping`/`Pong` exchange (`t3 == t2`) over `CONTROL`.
pub(crate) async fn sync_clock_once(
    rt: &Arc<CoreRuntime>,
    conn: &PeerConnection,
) -> Result<(), String> {
    let seq = CLOCK_PING_SEQ.fetch_add(1, Ordering::Relaxed);
    let t1 = now_unix_us();
    rt.audio_router.record_ping_sent(seq, conn.peer_id(), t1);
    let (mut send, mut recv) = conn
        .open_stream(StreamKind::Control)
        .await
        .map_err(|e| e.to_string())?;
    let ping = ControlMessage {
        body: Some(control_message::Body::Ping(proto::Ping {
            seq,
            sent_at_us: t1,
        })),
    };
    write_proto_frame(&mut send, StreamKind::Control, &ping)
        .await
        .map_err(|e| e.to_string())?;
    let _ = send.finish();
    let reply: ControlMessage = tokio::time::timeout(
        Duration::from_secs(3),
        read_proto_frame(&mut recv, StreamKind::Control),
    )
    .await
    .map_err(|_| "clock sync ping timeout".to_owned())?
    .map_err(|e| e.to_string())?;
    let t4 = now_unix_us();
    if let Some(control_message::Body::Pong(pong)) = reply.body
        && pong.seq == seq
    {
        rt.audio_router.record_pong(seq, pong.responder_time_us, t4);
        return Ok(());
    }
    Err("unexpected reply to clock sync ping".to_owned())
}

/// Spawns a bounded NTP clock-sync loop for `conn` if one is not already active for this peer.
pub(crate) fn spawn_clock_sync_if_needed(rt: Arc<CoreRuntime>, conn: PeerConnection) {
    let peer_id = conn.peer_id();
    if !rt.audio_router.mark_clock_sync_active(peer_id) {
        return;
    }
    let handle = rt.tokio_handle.clone();
    handle.spawn(async move {
        // Initial burst of 4 samples to lock min-RTT within ~200 ms.
        for _ in 0..4 {
            if conn.connection().close_reason().is_some() {
                rt.audio_router.clear_clock_sync_active(peer_id);
                return;
            }
            let _ = sync_clock_once(&rt, &conn).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        loop {
            if conn.connection().close_reason().is_some()
                || !rt.audio_router.is_peer_audio_active(peer_id)
            {
                break;
            }
            if let Err(err) = sync_clock_once(&rt, &conn).await {
                let pid_short = peer_id.short_hex();
                warn!(
                    subsystem = "audio",
                    event = "clock_sync_failed",
                    peer_id = pid_short.as_str(),
                    "{err}"
                );
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        rt.audio_router.clear_clock_sync_active(peer_id);
    });
}

/// Stops RX audio playback if no packet arrives for `2.5 s` (handles dropped stop messages).
pub(crate) fn spawn_rx_idle_watchdog() {
    let Some(rt) = crate::runtime::global_runtime() else {
        return;
    };
    let should_spawn = rt.audio_router.inner.lock().is_ok_and(|mut g| {
        if g.rx_idle_watchdog_active {
            false
        } else {
            g.rx_idle_watchdog_active = true;
            true
        }
    });
    if !should_spawn {
        return;
    }
    let handle = rt.tokio_handle.clone();
    handle.spawn(async move {
        const RX_IDLE_STOP_US: u64 = 2_500_000;
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let stopped = rt
                .audio_router
                .stop_if_rx_idle(now_unix_us(), RX_IDLE_STOP_US);
            if stopped {
                rt.notify_changed();
                break;
            }
            let still_playing = rt.audio_router.inner.lock().is_ok_and(|g| g.playing_rx);
            if !still_playing {
                break;
            }
        }
        if let Ok(mut g) = rt.audio_router.inner.lock() {
            g.rx_idle_watchdog_active = false;
        }
    });
}

fn push_sync_config_to_all_targets(rt: &Arc<CoreRuntime>) {
    let snap = rt.audio_router.snapshot();
    for pid in snap.selected_targets.clone() {
        if let Some(conn) = rt.get_live_conn_public(pid) {
            let msg = build_sync_config_msg(&snap, pid);
            let handle = rt.tokio_handle.clone();
            handle.spawn(async move {
                let _ = send_control_msg(&conn, &msg).await;
            });
        }
    }
}

async fn push_sync_config_to_conn(rt: &Arc<CoreRuntime>, conn: &PeerConnection, peer_id: PeerId) {
    let msg = build_sync_config_msg(&rt.audio_router.snapshot(), peer_id);
    let _ = send_control_msg(conn, &msg).await;
}

/// Expands a wrapping `u32` millisecond timestamp to Unix microseconds nearest `now_us`.
#[must_use]
pub fn expand_u32_ms_to_us(pts_ms: u32, now_us: u64) -> u64 {
    let now_ms = now_us / 1_000;
    let hi = now_ms & !u64::from(u32::MAX);
    let candidate = hi | u64::from(pts_ms);
    let half = 1u64 << 31;
    let unwrapped_ms = if candidate > now_ms.saturating_add(half) {
        candidate.saturating_sub(1u64 << 32)
    } else if now_ms > candidate.saturating_add(half) {
        candidate.saturating_add(1u64 << 32)
    } else {
        candidate
    };
    unwrapped_ms.saturating_mul(1_000)
}
