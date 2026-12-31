//! Authenticated `crossconnect/1` peer connection handle (streams, datagrams, ping-pong RTT).

use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use cc_protocol::identity::PeerId;
use cc_protocol::wire::proto::{self, ControlMessage, control_message};
use cc_protocol::wire::{Datagram, MAX_DATAGRAM_BYTES, StreamKind};
use cc_protocol::{ERR_PEER_REVOKED, ERR_PROTOCOL_VIOLATION};
use quinn::{RecvStream, SendStream, VarInt};

use crate::error::NetError;
use crate::framing::{
    read_proto_frame, read_stream_kind, with_timeout, write_proto_frame, write_stream_header,
};
use crate::identity::CertHash;

/// Returns current Unix wall-clock time in microseconds.
#[must_use]
pub fn now_unix_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
}

/// Default timeout for a control-stream ping-pong round trip.
pub const PING_TIMEOUT: Duration = Duration::from_secs(5);

/// Clamps `conn.max_datagram_size()` dynamically to `min(path_mtu, 1200)`.
#[must_use]
pub fn clamp_datagram_size(conn: &quinn::Connection) -> Option<usize> {
    conn.max_datagram_size()
        .map(|mtu| mtu.min(MAX_DATAGRAM_BYTES))
}

/// Authenticated `crossconnect/1` peer connection wrapper.
#[derive(Clone)]
pub struct PeerConnection {
    peer_id: PeerId,
    cert_hash: CertHash,
    conn: quinn::Connection,
}

impl PeerConnection {
    pub(crate) const fn new(peer_id: PeerId, cert_hash: CertHash, conn: quinn::Connection) -> Self {
        Self {
            peer_id,
            cert_hash,
            conn,
        }
    }

    /// Authenticated peer `PeerId` (`SHA-256(SPKI DER)`).
    #[must_use]
    pub const fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Authenticated peer certificate pin hash (`SHA-256(cert_der)`).
    #[must_use]
    pub const fn cert_hash(&self) -> CertHash {
        self.cert_hash
    }

    /// Accesses the underlying `quinn::Connection`.
    #[must_use]
    pub const fn connection(&self) -> &quinn::Connection {
        &self.conn
    }

    /// Returns the remote UDP socket address.
    #[must_use]
    pub fn remote_addr(&self) -> SocketAddr {
        self.conn.remote_address()
    }

    /// Returns the clamped maximum datagram payload size (`min(conn.max_datagram_size(), 1200)`).
    #[must_use]
    pub fn max_datagram_size(&self) -> Option<usize> {
        clamp_datagram_size(&self.conn)
    }

    /// Opens a typed bidirectional stream on `crossconnect/1` and writes its `StreamKind` prefix.
    pub async fn open_stream(
        &self,
        kind: StreamKind,
    ) -> Result<(SendStream, RecvStream), NetError> {
        if kind.is_pairing_only() {
            return Err(cc_protocol::ProtocolError::Permission(
                cc_protocol::permissions::PermissionError::PairingStreamNotAllowed,
            )
            .into());
        }
        let (mut send, recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|err| NetError::Transport(format!("open_bi failed: {err}")))?;
        let _ = send.set_priority(kind.priority());
        write_stream_header(&mut send, kind).await?;
        Ok((send, recv))
    }

    /// Opens a background-priority (`-10`) unidirectional `FILE_BULK` stream.
    pub async fn open_uni_file_bulk(&self) -> Result<SendStream, NetError> {
        let mut send = self
            .conn
            .open_uni()
            .await
            .map_err(|err| NetError::Transport(format!("open_uni failed: {err}")))?;
        let _ = send.set_priority(StreamKind::FileBulk.priority());
        write_stream_header(&mut send, StreamKind::FileBulk).await?;
        Ok(send)
    }

    /// Accepts a bidirectional stream and validates its `StreamKind` prefix.
    ///
    /// Rejects unknown bytes or `StreamKind::Pairing` with `ERR_PROTOCOL_VIOLATION`.
    pub async fn accept_stream(&self) -> Result<(StreamKind, SendStream, RecvStream), NetError> {
        let (mut send, mut recv) = self
            .conn
            .accept_bi()
            .await
            .map_err(|err| NetError::Transport(format!("accept_bi failed: {err}")))?;
        let kind = match read_stream_kind(&mut recv).await {
            Ok(kind) => kind,
            Err(err) => {
                if matches!(err, NetError::Protocol(_)) {
                    let _ = send.reset(VarInt::from_u32(ERR_PROTOCOL_VIOLATION));
                }
                return Err(err);
            }
        };
        if kind.is_pairing_only() {
            let _ = recv.stop(VarInt::from_u32(ERR_PROTOCOL_VIOLATION));
            let _ = send.reset(VarInt::from_u32(ERR_PROTOCOL_VIOLATION));
            return Err(cc_protocol::ProtocolError::Permission(
                cc_protocol::permissions::PermissionError::PairingStreamNotAllowed,
            )
            .into());
        }
        Ok((kind, send, recv))
    }

    /// Accepts a unidirectional stream and validates its `StreamKind` prefix.
    ///
    /// Only `StreamKind::FileBulk` is permitted on unidirectional streams.
    pub async fn accept_uni_stream(&self) -> Result<(StreamKind, RecvStream), NetError> {
        let mut recv = self
            .conn
            .accept_uni()
            .await
            .map_err(|err| NetError::Transport(format!("accept_uni failed: {err}")))?;
        let kind = match read_stream_kind(&mut recv).await {
            Ok(kind) => kind,
            Err(err) => {
                if matches!(err, NetError::Protocol(_)) {
                    let _ = recv.stop(VarInt::from_u32(ERR_PROTOCOL_VIOLATION));
                }
                return Err(err);
            }
        };
        if kind != StreamKind::FileBulk {
            let _ = recv.stop(VarInt::from_u32(ERR_PROTOCOL_VIOLATION));
            return Err(NetError::Transport(format!(
                "unexpected unidirectional stream kind: {kind:?}"
            )));
        }
        Ok((kind, recv))
    }

    /// Encodes and sends a compact binary datagram clamped to `min(conn.max_datagram_size(), 1200)`.
    pub fn send_datagram(&self, datagram: &Datagram) -> Result<(), NetError> {
        let Some(max_bytes) = self.max_datagram_size() else {
            return Err(NetError::Transport(
                "datagrams are disabled or unsupported on this connection".to_owned(),
            ));
        };
        let mut buf = BytesMut::new();
        datagram
            .encode(max_bytes, &mut buf)
            .map_err(cc_protocol::ProtocolError::from)?;
        self.conn
            .send_datagram(buf.freeze())
            .map_err(|err| NetError::Transport(format!("send_datagram failed: {err}")))
    }

    /// Receives and decodes the next compact binary datagram within `MAX_DATAGRAM_BYTES`.
    pub async fn recv_datagram(&self) -> Result<Datagram, NetError> {
        let bytes = self
            .conn
            .read_datagram()
            .await
            .map_err(|err| NetError::Transport(format!("read_datagram failed: {err}")))?;
        Datagram::decode_bytes(bytes, MAX_DATAGRAM_BYTES)
            .map_err(|err| NetError::Protocol(err.into()))
    }

    /// Sends a `Ping` on an open `CONTROL` stream and measures monotonic RTT to the matching `Pong`.
    pub async fn ping(
        &self,
        send: &mut SendStream,
        recv: &mut RecvStream,
        seq: u64,
    ) -> Result<Duration, NetError> {
        let started = Instant::now();
        let ping_msg = ControlMessage {
            body: Some(control_message::Body::Ping(proto::Ping {
                seq,
                sent_at_us: 0,
            })),
        };
        write_proto_frame(send, StreamKind::Control, &ping_msg).await?;
        let reply: ControlMessage =
            with_timeout(PING_TIMEOUT, read_proto_frame(recv, StreamKind::Control)).await?;
        match reply.body {
            Some(control_message::Body::Pong(pong)) if pong.seq == seq => Ok(started.elapsed()),
            Some(control_message::Body::Revoke(_)) => Err(NetError::Revoked),
            _ => Err(NetError::Transport(
                "unexpected control message while awaiting Pong".to_owned(),
            )),
        }
    }

    /// Reads one `ControlMessage`, replying automatically to `Ping` with `Pong`.
    pub async fn handle_control_once(
        &self,
        send: &mut SendStream,
        recv: &mut RecvStream,
    ) -> Result<ControlMessage, NetError> {
        let msg: ControlMessage = match read_proto_frame(recv, StreamKind::Control).await {
            Ok(msg) => msg,
            Err(err) => {
                if matches!(err, NetError::Protocol(_)) {
                    let _ = send.reset(VarInt::from_u32(ERR_PROTOCOL_VIOLATION));
                }
                return Err(err);
            }
        };
        if let Some(control_message::Body::Ping(ping)) = &msg.body {
            let pong = ControlMessage {
                body: Some(control_message::Body::Pong(proto::Pong {
                    seq: ping.seq,
                    echoed_sent_at_us: ping.sent_at_us,
                    responder_time_us: now_unix_us(),
                })),
            };
            write_proto_frame(send, StreamKind::Control, &pong).await?;
        }
        Ok(msg)
    }

    /// Immediately closes this connection with `ERR_PEER_REVOKED (0x1004)`.
    pub fn close_revoked(&self) {
        self.conn
            .close(VarInt::from_u32(ERR_PEER_REVOKED), b"peer revoked");
    }

    /// Gracefully closes this connection.
    pub fn close_graceful(&self) {
        self.conn.close(VarInt::from_u32(0), b"closing");
    }
}
