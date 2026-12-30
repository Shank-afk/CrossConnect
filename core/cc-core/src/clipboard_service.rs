//! Seamless Clipboard Sync service (`StreamKind::CLIPBOARD`, `0x20`).
//!
//! Security & privacy invariants:
//! - Enforces `authz::authorize_clipboard` on every incoming stream.
//! - Concealed/password-manager items (`concealed == true`) are dropped unconditionally.
//! - Zero clipboard payloads are ever logged, persisted in SQLite, or passed through Dart.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use std::time::{Duration, Instant};

use cc_net::framing::{read_proto_frame, with_timeout, write_proto_frame};
use cc_platform::{ClipboardItem, HostShimRegistry};
use cc_protocol::identity::PeerId;
use cc_protocol::wire::proto;
use cc_protocol::wire::{
    ClipboardAction, ClipboardChunkValidator, StreamKind, validate_clipboard_header,
};
use quinn::{RecvStream, SendStream, VarInt};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::authz::authorize_clipboard;
use crate::runtime::CoreRuntime;
use crate::runtime_identity::new_session_id;

const MAX_DEDUP_HASHES: usize = 32;
const DEDUP_TTL: Duration = Duration::from_secs(10);
const CLIP_READ_TIMEOUT: Duration = Duration::from_secs(15);
// Must stay well below MAX_CLIPBOARD_FRAME_BYTES (256 KiB) to leave room for protobuf framing.
pub(crate) const CLIP_CHUNK_DATA_BYTES: usize = 128 * 1024;

/// Metadata-only clipboard activity summary safe for Flutter control-plane DTOs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClipboardStatus {
    /// Whether outbound/inbound sync is locally paused.
    pub paused: bool,
    /// Whether this host OS supports automatic background text reads.
    pub bg_text_supported: bool,
    /// Direction of most recent item (`"sent"` / `"received"`).
    pub last_direction: Option<String>,
    /// MIME type of most recent item (never payload bytes).
    pub last_mime: Option<String>,
    /// Byte length of most recent item.
    pub last_size_bytes: u64,
    /// Whether the most recent item was detected as a screenshot.
    pub last_is_screenshot: bool,
    /// Count of concealed/password-manager items safely skipped.
    pub skipped_concealed_count: u64,
}

/// Manages clipboard deduplication, concealed-item suppression, and peer fan-out.
pub struct ClipboardService {
    paused: AtomicBool,
    bypass_dedup_once: AtomicBool,
    seq: AtomicU64,
    sent_count: AtomicU64,
    skipped_concealed: AtomicU64,
    recent_hashes: Mutex<VecDeque<([u8; 32], Instant)>>,
    last_meta: Mutex<Option<(String, String, u64, bool)>>,
}

impl Default for ClipboardService {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipboardService {
    /// Creates a new [`ClipboardService`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            paused: AtomicBool::new(false),
            bypass_dedup_once: AtomicBool::new(false),
            seq: AtomicU64::new(1),
            sent_count: AtomicU64::new(0),
            skipped_concealed: AtomicU64::new(0),
            recent_hashes: Mutex::new(VecDeque::with_capacity(MAX_DEDUP_HASHES)),
            last_meta: Mutex::new(None),
        }
    }

    /// Allows the next explicit manual "Send Clipboard Now" push to bypass the 10 s dedup TTL.
    pub fn set_manual_bypass_once(&self, bypass: bool) {
        self.bypass_dedup_once.store(bypass, Ordering::Release);
    }

    /// Monotonic count of non-concealed clipboard items dispatched to online peers.
    #[must_use]
    pub fn sent_count(&self) -> u64 {
        self.sent_count.load(Ordering::Acquire)
    }

    /// Toggles pause state for local clipboard sync.
    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Release);
    }

    /// Returns metadata-only status for Flutter UI.
    #[must_use]
    pub fn status(&self) -> ClipboardStatus {
        let bg_text_supported = HostShimRegistry::global()
            .clipboard_bridge()
            .is_some_and(|b| b.supports_background_text_read());
        let last = self.last_meta.lock().ok().and_then(|g| g.clone());
        let (last_direction, last_mime, last_size_bytes, last_is_screenshot) = match last {
            Some((dir, mime, size, is_shot)) => (Some(dir), Some(mime), size, is_shot),
            None => (None, None, 0, false),
        };
        ClipboardStatus {
            paused: self.paused.load(Ordering::Acquire),
            bg_text_supported,
            last_direction,
            last_mime,
            last_size_bytes,
            last_is_screenshot,
            skipped_concealed_count: self.skipped_concealed.load(Ordering::Acquire),
        }
    }

    /// Records a concealed-item skip locally (no network packet emitted).
    pub fn note_concealed_skipped(&self) {
        self.skipped_concealed.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns `true` if `digest` was sent/received within the echo-suppression TTL (`10 s`).
    fn check_and_record_hash(&self, digest: [u8; 32]) -> bool {
        let Ok(mut ring) = self.recent_hashes.lock() else {
            return false;
        };
        let now = Instant::now();
        ring.retain(|(_, ts)| now.duration_since(*ts) < DEDUP_TTL);
        if ring.iter().any(|(h, _)| h == &digest) {
            return true;
        }
        if ring.len() >= MAX_DEDUP_HASHES {
            ring.pop_front();
        }
        ring.push_back((digest, now));
        false
    }

    fn record_meta(&self, direction: &str, mime: &str, size_bytes: u64, is_screenshot: bool) {
        if let Ok(mut guard) = self.last_meta.lock() {
            *guard = Some((
                direction.to_owned(),
                mime.to_owned(),
                size_bytes,
                is_screenshot,
            ));
        }
    }
}

/// Sends a locally captured clipboard item to all online peers with `allow_clipboard == true`.
pub(crate) fn broadcast_local_clipboard(rt: Arc<CoreRuntime>, item: ClipboardItem) {
    if rt.clipboard_svc.paused.load(Ordering::Acquire) {
        return;
    }
    if item.concealed {
        rt.clipboard_svc.note_concealed_skipped();
        rt.notify_changed();
        return;
    }
    let total = u64::try_from(item.bytes.len()).unwrap_or(u64::MAX);
    if total == 0 || total > cc_protocol::wire::MAX_CLIPBOARD_TOTAL_BYTES {
        return;
    }
    let digest: [u8; 32] = Sha256::digest(&item.bytes).into();
    let manual_bypass = rt
        .clipboard_svc
        .bypass_dedup_once
        .swap(false, Ordering::AcqRel);
    let seen_recently = rt.clipboard_svc.check_and_record_hash(digest);
    if seen_recently && !manual_bypass {
        return;
    }
    let Ok(peers) = rt.store.list_peers() else {
        return;
    };
    let seq = rt.clipboard_svc.seq.fetch_add(1, Ordering::Relaxed);
    let item_id = new_session_id();
    let origin = rt.peer_id().as_bytes().to_vec();
    let shared_bytes = Arc::new(item.bytes);
    let mime = item.mime_type;
    let is_shot = item.is_screenshot;
    let mut sent_any = false;

    for peer in peers {
        if !peer.permissions.allow_clipboard {
            continue;
        }
        let Some(conn) = rt.get_live_conn_public(peer.peer_id) else {
            continue;
        };
        sent_any = true;
        let payload = shared_bytes.clone();
        let hdr = proto::ClipboardHeader {
            item_id: item_id.clone(),
            origin_peer_id: origin.clone(),
            clipboard_seq: seq,
            mime_type: mime.clone(),
            total_bytes: total,
            sha256: digest.to_vec(),
            concealed: false,
            is_screenshot: is_shot,
        };
        rt.tokio_handle.spawn(async move {
            let Ok((mut send, _recv)) = conn.open_stream(StreamKind::Clipboard).await else {
                warn!(
                    subsystem = "clipboard",
                    event = "clipboard_open_failed",
                    "failed to open CLIPBOARD stream"
                );
                return;
            };
            if let Err(err) = write_proto_frame(&mut send, StreamKind::Clipboard, &hdr).await {
                warn!(
                    subsystem = "clipboard",
                    event = "clipboard_header_write_failed",
                    "clipboard header write failed: {err}"
                );
                return;
            }
            let mut offset = 0usize;
            while offset < payload.len() {
                let end = (offset + CLIP_CHUNK_DATA_BYTES).min(payload.len());
                let chunk = proto::ClipboardChunk {
                    offset: offset as u64,
                    data: payload[offset..end].to_vec(),
                    eof: end == payload.len(),
                };
                if let Err(err) = write_proto_frame(&mut send, StreamKind::Clipboard, &chunk).await
                {
                    warn!(
                        subsystem = "clipboard",
                        event = "clipboard_chunk_write_failed",
                        "clipboard chunk write failed: {err}"
                    );
                    return;
                }
                offset = end;
            }
            let _ = send.finish();
        });
    }
    if sent_any {
        rt.clipboard_svc.sent_count.fetch_add(1, Ordering::Release);
        rt.clipboard_svc.record_meta("sent", &mime, total, is_shot);
        info!(
            subsystem = "clipboard",
            event = "clipboard_sent",
            "broadcast clipboard metadata (is_screenshot={is_shot})"
        );
        rt.notify_changed();
    }
}

/// Handles an incoming `StreamKind::Clipboard` stream, enforcing `authz` + chunk bounds.
pub(crate) async fn handle_incoming_clipboard_stream(
    rt: Arc<CoreRuntime>,
    peer_id: PeerId,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    if rt.clipboard_svc.paused.load(Ordering::Acquire) {
        let _ = recv.stop(VarInt::from_u32(0));
        let _ = send.finish();
        return;
    }
    let header = match with_timeout(
        CLIP_READ_TIMEOUT,
        read_proto_frame::<proto::ClipboardHeader>(&mut recv, StreamKind::Clipboard),
    )
    .await
    {
        Ok(h) => h,
        Err(_) => {
            let _ = recv.stop(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
            return;
        }
    };
    if authorize_clipboard(&rt.store, peer_id, header.concealed, header.total_bytes).is_err() {
        if header.concealed {
            rt.clipboard_svc.note_concealed_skipped();
            rt.notify_changed();
        }
        let _ = recv.stop(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
        return;
    }
    match validate_clipboard_header(&header) {
        Ok(ClipboardAction::Accept) => {}
        Ok(ClipboardAction::SkipConcealed) => {
            rt.clipboard_svc.note_concealed_skipped();
            rt.notify_changed();
            return;
        }
        Ok(ClipboardAction::EmptyNoOp) => return,
        Err(_) => {
            let _ = recv.stop(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
            return;
        }
    }
    let Ok(mut validator) = ClipboardChunkValidator::new(header.total_bytes) else {
        let _ = recv.stop(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
        return;
    };
    let cap = usize::try_from(header.total_bytes).unwrap_or(0);
    let mut assembled = Vec::with_capacity(cap);
    while !validator.is_complete() {
        let Ok(chunk) = with_timeout(
            CLIP_READ_TIMEOUT,
            read_proto_frame::<proto::ClipboardChunk>(&mut recv, StreamKind::Clipboard),
        )
        .await
        else {
            warn!(
                subsystem = "clipboard",
                event = "chunk_read_failed",
                peer_id = %peer_id.short_hex(),
                "incomplete clipboard stream dropped"
            );
            return;
        };
        if validator.push(&chunk).is_err() {
            let _ = recv.stop(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
            return;
        }
        assembled.extend_from_slice(&chunk.data);
    }
    let digest: [u8; 32] = Sha256::digest(&assembled).into();
    if header.sha256.len() == 32 && header.sha256.as_slice() != digest.as_slice() {
        warn!(
            subsystem = "clipboard",
            event = "sha256_mismatch",
            peer_id = %peer_id.short_hex(),
            "dropped corrupted clipboard item"
        );
        return;
    }
    if rt.clipboard_svc.check_and_record_hash(digest) {
        return;
    }
    let item_len = assembled.len() as u64;
    let item = ClipboardItem {
        mime_type: header.mime_type.clone(),
        bytes: assembled,
        concealed: false,
        is_screenshot: header.is_screenshot,
    };
    if let Some(bridge) = HostShimRegistry::global().clipboard_bridge() {
        let write_res = tokio::task::spawn_blocking(move || bridge.write(item)).await;
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                warn!(
                    subsystem = "clipboard",
                    event = "native_write_failed",
                    "clipboard shim write failed: {err}"
                );
                return;
            }
            Err(_) => return,
        }
    }
    rt.clipboard_svc.record_meta(
        "received",
        &header.mime_type,
        item_len,
        header.is_screenshot,
    );
    info!(
        subsystem = "clipboard",
        event = "clipboard_received",
        peer_id = %peer_id.short_hex(),
        "applied incoming clipboard item"
    );
    rt.notify_changed();
    let _ = send.finish();
}
