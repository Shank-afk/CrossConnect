//! `PERIPHERAL_CTRL` (`0x12`, priority `+5`) bidi stream handler for
//! gamepad presence/rumble, TWS `MediaSession` controls, and call ducking.

use std::sync::Arc;

use cc_net::PeerConnection;
use cc_net::framing::{read_proto_frame, write_proto_frame};
use cc_platform::{HostShimRegistry, MediaKey};
use cc_protocol::identity::PeerId;
use cc_protocol::wire::StreamKind;
use cc_protocol::wire::proto::{
    self, MediaSessionCommand, PeripheralControlMessage, peripheral_control_message,
};
use quinn::{RecvStream, SendStream, VarInt};
use tracing::warn;

use crate::authz::authorize_stream;
use crate::runtime::CoreRuntime;

/// Handles incoming `PERIPHERAL_CTRL` frames from an authorized peer.
pub(crate) async fn handle_incoming_peripheral_stream(
    rt: Arc<CoreRuntime>,
    peer_id: PeerId,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    while let Ok(msg) =
        read_proto_frame::<PeripheralControlMessage>(&mut recv, StreamKind::PeripheralCtrl).await
    {
        // Re-check `allow_audio_gamepad` on EVERY frame so mid-session revocation stops immediately.
        if authorize_stream(&rt.store, peer_id, StreamKind::PeripheralCtrl).is_err() {
            let _ = recv.stop(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
            let _ = send.reset(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
            break;
        }
        match msg.body {
            Some(peripheral_control_message::Body::GamepadPresence(p)) => {
                rt.gamepad_router.set_pad_presence(
                    peer_id,
                    u8::try_from(p.pad_id).unwrap_or(0),
                    p.connected,
                    p.name,
                    p.has_rumble,
                    p.using_kbm_fallback,
                );
                rt.notify_changed();
            }
            Some(peripheral_control_message::Body::GamepadRumble(r)) => {
                let pad_id = u8::try_from(r.pad_id).unwrap_or(0);
                let is_stop = r.low_freq_0_65535 == 0 && r.high_freq_0_65535 == 0;
                let allowed_dur = if is_stop {
                    Some(0)
                } else {
                    rt.gamepad_router
                        .allow_rumble(peer_id, pad_id, r.duration_ms)
                };
                if let Some(dur) = allowed_dur
                    && let Some(gp) = HostShimRegistry::global().gamepad_input()
                {
                    let _ = gp.set_rumble(
                        pad_id,
                        u16::try_from(r.low_freq_0_65535).unwrap_or(u16::MAX),
                        u16::try_from(r.high_freq_0_65535).unwrap_or(u16::MAX),
                        u16::try_from(dur).unwrap_or(2000),
                    );
                }
            }
            Some(peripheral_control_message::Body::MediaCmd(cmd)) => {
                if let Some(key) = map_media_key(cmd.key())
                    && let Some(sink) = HostShimRegistry::global().media_key_sink()
                {
                    let _ = sink.inject_media_key(key);
                }
            }
            Some(peripheral_control_message::Body::CallDucking(duck)) => {
                let pct = if duck.active {
                    u8::try_from(duck.duck_percent.min(100)).unwrap_or(20)
                } else {
                    100
                };
                rt.audio_router.set_ducking(pct);
                rt.notify_changed();
            }
            Some(peripheral_control_message::Body::MicCallMode(_)) | None => {}
        }
    }
}

/// Sends a single `PeripheralControlMessage` to `conn`.
pub(crate) async fn send_peripheral_msg(
    conn: &PeerConnection,
    msg: PeripheralControlMessage,
) -> Result<(), String> {
    let (mut send, _recv) = conn
        .open_stream(StreamKind::PeripheralCtrl)
        .await
        .map_err(|e| e.to_string())?;
    write_proto_frame(&mut send, StreamKind::PeripheralCtrl, &msg)
        .await
        .map_err(|e| e.to_string())?;
    let _ = send.finish();
    Ok(())
}

/// Sends a `MediaSessionCommand` to the active/pinned audio source peer.
pub(crate) async fn send_media_command(
    rt: &Arc<CoreRuntime>,
    key: proto::media_session_command::Key,
) -> Result<(), String> {
    let source = rt
        .audio_router
        .snapshot()
        .active_source
        .ok_or_else(|| "no active audio source peer".to_owned())?;
    let conn = rt
        .get_live_conn_public(source)
        .ok_or_else(|| "audio source peer is offline".to_owned())?;
    send_peripheral_msg(
        &conn,
        PeripheralControlMessage {
            body: Some(peripheral_control_message::Body::MediaCmd(
                MediaSessionCommand {
                    key: key as i32,
                    target_source_peer_id: source.as_bytes().to_vec(),
                },
            )),
        },
    )
    .await
    .map_err(|err| {
        let pid_short = source.short_hex();
        warn!(
            subsystem = "audio",
            event = "media_cmd_failed",
            peer_id = pid_short.as_str(),
            "{err}"
        );
        err
    })
}

/// Forwards Android `CallDuckingState` to the active audio source so Mac UI reflects ducking.
#[cfg(target_os = "android")]
pub(crate) async fn send_call_ducking(
    rt: &Arc<CoreRuntime>,
    active: bool,
    percent: u8,
) -> Result<(), String> {
    let Some(source) = rt.audio_router.snapshot().active_source else {
        return Ok(());
    };
    let Some(conn) = rt.get_live_conn_public(source) else {
        return Ok(());
    };
    send_peripheral_msg(
        &conn,
        PeripheralControlMessage {
            body: Some(peripheral_control_message::Body::CallDucking(
                proto::CallDuckingState {
                    active,
                    duck_percent: u32::from(percent.min(100)),
                },
            )),
        },
    )
    .await
}

const fn map_media_key(key: proto::media_session_command::Key) -> Option<MediaKey> {
    match key {
        proto::media_session_command::Key::PlayPause => Some(MediaKey::PlayPause),
        proto::media_session_command::Key::Next => Some(MediaKey::Next),
        proto::media_session_command::Key::Prev => Some(MediaKey::Prev),
        proto::media_session_command::Key::Stop => Some(MediaKey::Stop),
        proto::media_session_command::Key::VolUp => Some(MediaKey::VolUp),
        proto::media_session_command::Key::VolDown => Some(MediaKey::VolDown),
        proto::media_session_command::Key::Unspecified => None,
    }
}
