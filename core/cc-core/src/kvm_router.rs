//! Direct Native <-> Rust KVM router (`KVM_RELIABLE`, `MOUSE_DELTA`, `MOUSE_ABS`).
//!
//! Safety guarantees:
//! - Local panic hotkey (`Ctrl+Alt+Shift+Esc`) is intercepted BEFORE forwarding.
//! - Dedicated FIFO `mpsc` writer prevents dropped key events on rapid typing.
//! - Stuck-key watchdog emits `WatchdogTick` every `250 ms` and releases all injected
//!   keys/buttons after `1000 ms` silence or on any disconnect/revoke.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use cc_net::framing::write_proto_frame;
use cc_platform::HostShimRegistry;
use cc_protocol::identity::PeerId;
use cc_protocol::wire::StreamKind;
use cc_protocol::wire::proto::{self, kvm_event::Body as KvmBody};
use quinn::SendStream;
use tokio::sync::mpsc;
use tracing::{info, warn};

pub use crate::kvm_types::{KvmEdge, KvmFocusStatus, KvmLayoutConfig, SETTING_KVM_LAYOUT};
use crate::store::now_unix_ms;

pub(crate) const WATCHDOG_INTERVAL: Duration = Duration::from_millis(250);
const WATCHDOG_TIMEOUT: Duration = Duration::from_millis(1000);
const KVM_QUEUE_CAP: usize = 128;

struct KvmInner {
    controlling: Option<PeerId>,
    controlling_conn_id: Option<usize>,
    stream_gen: u64,
    controlled_by: Option<(PeerId, Instant)>,
    last_notice: Option<String>,
    outbound_tx: Option<mpsc::Sender<proto::KvmEvent>>,
    watchdog_task: Option<tokio::task::JoinHandle<()>>,
}

/// Orchestrates KVM focus state, FIFO outbound reliable stream, panic release, and watchdog.
pub struct KvmRouter {
    inner: Mutex<KvmInner>,
    seq: AtomicU64,
    mouse_seq: AtomicU64,
    controlling_remap_cmd_ctrl: AtomicBool,
}

impl Default for KvmRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl KvmRouter {
    /// Creates a new [`KvmRouter`] initialized in local control.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(KvmInner {
                controlling: None,
                controlling_conn_id: None,
                stream_gen: 0,
                controlled_by: None,
                last_notice: None,
                outbound_tx: None,
                watchdog_task: None,
            }),
            seq: AtomicU64::new(1),
            mouse_seq: AtomicU64::new(1),
            controlling_remap_cmd_ctrl: AtomicBool::new(false),
        }
    }

    /// Returns lightweight status for Flutter control plane.
    #[must_use]
    pub fn status(&self) -> KvmFocusStatus {
        let Ok(guard) = self.inner.lock() else {
            return KvmFocusStatus {
                controlling_peer_hex: None,
                controlled_by_peer_hex: None,
                last_notice: None,
            };
        };
        KvmFocusStatus {
            controlling_peer_hex: guard.controlling.map(|p| p.to_hex()),
            controlled_by_peer_hex: guard.controlled_by.map(|(p, _)| p.to_hex()),
            last_notice: guard.last_notice.clone(),
        }
    }

    /// Releases focus/injected keys when `peer_id` drops or is revoked.
    pub fn on_peer_disconnected(&self, peer_id: PeerId) {
        self.clear_controlling_and_release(
            Some(peer_id),
            None,
            None,
            "Control returned locally (peer disconnected).",
            true,
        );
    }

    /// Releases outbound KVM only when `conn_id` is the connection carrying `KVM_RELIABLE`.
    pub fn on_conn_closed(&self, peer_id: PeerId, conn_id: usize) {
        self.clear_controlling_and_release(
            Some(peer_id),
            Some(conn_id),
            None,
            "Control returned locally (connection replaced).",
            false,
        );
    }

    /// Releases outbound KVM only when `stream_gen` still matches the active writer stream.
    pub fn on_stream_failed(&self, peer_id: PeerId, stream_gen: u64) {
        self.clear_controlling_and_release(
            Some(peer_id),
            None,
            Some(stream_gen),
            "Control returned locally (KVM stream closed).",
            false,
        );
    }

    fn clear_controlling_and_release(
        &self,
        match_peer: Option<PeerId>,
        match_conn: Option<usize>,
        match_gen: Option<u64>,
        notice: &str,
        clear_controlled_by: bool,
    ) {
        let (release_needed, stop_capture) = {
            let Ok(mut guard) = self.inner.lock() else {
                return;
            };
            let mut released = false;
            let mut stopped = false;
            let peer_matches = match_peer.is_none_or(|p| guard.controlling == Some(p));
            let conn_matches = match_conn.is_none_or(|c| guard.controlling_conn_id == Some(c));
            let gen_matches = match_gen.is_none_or(|g| guard.stream_gen == g);
            if guard.controlling.is_some() && peer_matches && conn_matches && gen_matches {
                guard.controlling = None;
                guard.controlling_conn_id = None;
                guard.outbound_tx = None;
                if let Some(t) = guard.watchdog_task.take() {
                    t.abort();
                }
                self.controlling_remap_cmd_ctrl
                    .store(false, Ordering::Release);
                guard.last_notice = Some(notice.to_owned());
                released = true;
                stopped = true;
            }
            if clear_controlled_by
                && let Some(p) = match_peer
                && guard.controlled_by.is_some_and(|(cur, _)| cur == p)
            {
                guard.controlled_by = None;
                guard.last_notice = Some("Released injected keys (peer disconnected).".to_owned());
                released = true;
            }
            (released, stopped)
        };
        if stop_capture {
            crate::ffi_bridge_phase2::set_native_capture_active(false);
        }
        if release_needed {
            release_local_injector();
        }
    }

    /// Triggers local panic release immediately (never forwarded except best-effort `ReleaseAllKeys`).
    pub fn trigger_local_panic(&self, reason: &str) {
        let maybe_tx = {
            let Ok(mut guard) = self.inner.lock() else {
                return;
            };
            guard.controlling = None;
            guard.controlling_conn_id = None;
            guard.controlled_by = None;
            guard.last_notice = Some(reason.to_owned());
            if let Some(t) = guard.watchdog_task.take() {
                t.abort();
            }
            self.controlling_remap_cmd_ctrl
                .store(false, Ordering::Release);
            guard.outbound_tx.take()
        };
        crate::ffi_bridge_phase2::set_native_capture_active(false);
        release_local_injector();
        info!(
            subsystem = "kvm",
            event = "local_panic_reclaim",
            "local panic hotkey reclaimed KVM control"
        );
        if let Some(tx) = maybe_tx {
            let _ = tx.try_send(proto::KvmEvent {
                seq: self.next_event_seq(),
                timestamp_us: now_us(),
                source_peripheral_id: String::new(),
                body: Some(KvmBody::ReleaseAll(proto::ReleaseAllKeys {
                    reason: "local_panic".to_owned(),
                })),
            });
        }
    }

    /// Forwards an incoming `MOUSE_DELTA` datagram directly to `InputInject`.
    pub fn on_remote_mouse_delta(
        &self,
        peer_id: PeerId,
        dx: i16,
        dy: i16,
        sx: i16,
        sy: i16,
        buttons: u8,
    ) {
        self.touch_controlled_by(peer_id);
        if let Some(inj) = HostShimRegistry::global().input_inject() {
            let _ = inj.inject_mouse_delta(dx, dy, sx, sy, buttons);
        }
    }

    /// Forwards an incoming `MOUSE_ABS` datagram directly to `InputInject`.
    pub fn on_remote_mouse_abs(
        &self,
        peer_id: PeerId,
        x_norm: u16,
        y_norm: u16,
        display_idx: u8,
        buttons: u8,
    ) {
        self.touch_controlled_by(peer_id);
        if let Some(inj) = HostShimRegistry::global().input_inject() {
            let _ = inj.inject_mouse_abs(x_norm, y_norm, display_idx, buttons);
        }
    }

    /// Releases all injected keys if no tick arrived within `1000 ms`.
    pub fn check_watchdog(&self) -> bool {
        let expired = {
            let Ok(mut guard) = self.inner.lock() else {
                return false;
            };
            if let Some((_, last)) = guard.controlled_by
                && last.elapsed() >= WATCHDOG_TIMEOUT
            {
                guard.controlled_by = None;
                guard.last_notice = Some("Released stuck keys (watchdog timeout).".to_owned());
                true
            } else {
                false
            }
        };
        if expired {
            warn!(
                subsystem = "kvm",
                event = "watchdog_release_all",
                "stuck-key watchdog released all injected keys"
            );
            release_local_injector();
        }
        expired
    }

    /// Enqueues a reliable KVM event on the active FIFO outbound writer.
    pub fn enqueue_reliable(&self, body: KvmBody) {
        let tx = self.inner.lock().ok().and_then(|g| g.outbound_tx.clone());
        if let Some(tx) = tx {
            let _ = tx.try_send(proto::KvmEvent {
                seq: self.next_event_seq(),
                timestamp_us: now_us(),
                source_peripheral_id: String::new(),
                body: Some(body),
            });
        }
    }

    /// Reads the next sequence ID for `MOUSE_DELTA` / `MOUSE_ABS` datagrams.
    pub fn next_mouse_seq(&self) -> u16 {
        (self.mouse_seq.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as u16
    }

    /// Reads the next sequence ID for `KVM_RELIABLE` events.
    pub fn next_event_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Returns the currently controlled peer, if any.
    #[must_use]
    pub fn controlling_peer(&self) -> Option<PeerId> {
        self.inner.lock().ok().and_then(|g| g.controlling)
    }

    /// Atomically updates `Cmd ↔ Ctrl` remapping iff `peer_id` is currently controlled.
    pub fn set_remap_if_controlling(&self, peer_id: PeerId, remap: bool) -> bool {
        let Ok(guard) = self.inner.lock() else {
            return false;
        };
        if guard.controlling == Some(peer_id) {
            self.controlling_remap_cmd_ctrl
                .store(remap, Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Returns cached `Cmd ↔ Ctrl` remapping flag (zero SQLite I/O on input tap hot path).
    #[must_use]
    pub fn controlling_remap_cmd_ctrl(&self) -> bool {
        self.controlling_remap_cmd_ctrl.load(Ordering::Acquire)
    }

    /// Attaches a fresh FIFO `KVM_RELIABLE` writer task for `(peer_id, conn_id)` atomically
    /// alongside its `remap_cmd_ctrl` flag. Calls `on_write_err(peer_id, stream_gen)` on failure.
    pub(crate) fn attach_outbound_stream(
        &self,
        handle: &tokio::runtime::Handle,
        peer_id: PeerId,
        conn_id: usize,
        remap_cmd_ctrl: bool,
        mut send: SendStream,
        on_write_err: impl FnOnce(PeerId, u64) + Send + 'static,
    ) -> u64 {
        let (tx, mut rx) = mpsc::channel::<proto::KvmEvent>(KVM_QUEUE_CAP);
        let stream_gen = {
            let Ok(mut guard) = self.inner.lock() else {
                return 0;
            };
            if let Some(t) = guard.watchdog_task.take() {
                t.abort();
            }
            guard.stream_gen = guard.stream_gen.wrapping_add(1);
            guard.controlling = Some(peer_id);
            guard.controlling_conn_id = Some(conn_id);
            guard.outbound_tx = Some(tx);
            self.controlling_remap_cmd_ctrl
                .store(remap_cmd_ctrl, Ordering::Release);
            guard.stream_gen
        };
        handle.spawn(async move {
            let mut failed = false;
            while let Some(msg) = rx.recv().await {
                if write_proto_frame(&mut send, StreamKind::KvmReliable, &msg)
                    .await
                    .is_err()
                {
                    failed = true;
                    break;
                }
            }
            let _ = send.finish();
            if failed {
                on_write_err(peer_id, stream_gen);
            }
        });
        stream_gen
    }

    pub(crate) fn set_watchdog_task(&self, task: tokio::task::JoinHandle<()>) {
        if let Ok(mut guard) = self.inner.lock()
            && let Some(prev) = guard.watchdog_task.replace(task)
        {
            prev.abort();
        }
    }

    pub(crate) fn touch_controlled_by(&self, peer_id: PeerId) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.controlled_by = Some((peer_id, Instant::now()));
        }
    }

    pub(crate) fn current_seq(&self) -> u64 {
        self.seq.load(Ordering::Relaxed)
    }
}

pub(crate) fn release_local_injector() {
    if let Some(inj) = HostShimRegistry::global().input_inject() {
        let _ = inj.release_all();
    }
}

pub(crate) fn now_us() -> u64 {
    u64::try_from(now_unix_ms())
        .unwrap_or(0)
        .saturating_mul(1000)
}
