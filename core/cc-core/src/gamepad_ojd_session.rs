//! Unix-socket session setup, blocking reader loop, and `1 s` keepalive for `OjdGamepadOutput`.

#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use cc_platform::{GamepadOutputStatus, RumbleCallback};
#[cfg(unix)]
use tracing::{info, warn};

#[cfg(unix)]
use crate::gamepad_ojd_proto::{
    OjdAuthConfig, encode_feed_request_line, encode_keepalive_line, is_feed_session_line,
    parse_rumble_command, parse_status_code, perform_hello_handshake, status_from_ojd_code,
};
use crate::gamepad_router::VirtualPadProfile;

#[cfg(unix)]
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(1);

#[cfg(unix)]
pub(super) struct OjdSession {
    pub(super) stream: Arc<Mutex<std::os::unix::net::UnixStream>>,
    pub(super) alive: Arc<AtomicBool>,
    pub(super) profile: VirtualPadProfile,
    pub(super) pad_id: u8,
}

#[cfg(unix)]
impl OjdSession {
    pub(super) fn close(&self) {
        self.alive.store(false, Ordering::Release);
        if let Ok(s) = self.stream.lock() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
}

#[cfg(unix)]
pub(super) fn open_ojd_session(
    sock: &Path,
    pad_id: u8,
    profile: VirtualPadProfile,
    auth: &OjdAuthConfig,
    active_session_id: &Arc<AtomicU64>,
    state_ref: &Arc<Mutex<GamepadOutputStatus>>,
    rumble_ref: &Arc<Mutex<Option<RumbleCallback>>>,
) -> Option<OjdSession> {
    use std::io::{BufRead as _, BufReader, Write as _};
    let set_st = |st: GamepadOutputStatus| {
        if let Ok(mut g) = state_ref.lock() {
            *g = st;
        }
    };
    let Ok(raw) = std::os::unix::net::UnixStream::connect(sock) else {
        set_st(GamepadOutputStatus::CompanionMissing);
        return None;
    };
    let (hello_status, err_code) = perform_hello_handshake(&raw, auth, Duration::from_millis(400));
    if hello_status != GamepadOutputStatus::NativeReady {
        warn!(
            subsystem = "gamepad",
            event = "ojd_hello_rejected",
            code = err_code.as_deref().unwrap_or("unknown"),
            "OpenJoystickDriver handshake did not grant Control scope"
        );
        set_st(hello_status);
        return None;
    }
    let (Ok(mut feed_tx), Ok(feed_rx)) = (raw.try_clone(), raw.try_clone()) else {
        set_st(GamepadOutputStatus::CompanionPermissionRequired);
        return None;
    };
    let _ = feed_tx.set_write_timeout(Some(Duration::from_millis(300)));
    if feed_tx
        .write_all(encode_feed_request_line(pad_id, profile).as_bytes())
        .is_err()
    {
        set_st(GamepadOutputStatus::CompanionPermissionRequired);
        return None;
    }
    let mut reader = BufReader::new(feed_rx);
    let mut feed_reply = String::new();
    match reader.read_line(&mut feed_reply) {
        Ok(n) if n > 0 && is_feed_session_line(&feed_reply) => {}
        _ => {
            let code = parse_status_code(&feed_reply);
            warn!(
                subsystem = "gamepad",
                event = "ojd_feed_rejected",
                code = code.as_deref().unwrap_or("unknown"),
                "OpenJoystickDriver rejected FeedRequest"
            );
            set_st(status_from_ojd_code(code.as_deref()));
            return None;
        }
    }
    // Keep socket blocking: `try_clone()` shares `O_NONBLOCK` on the OS file description.
    let _ = raw.set_read_timeout(None);
    let _ = raw.set_write_timeout(Some(Duration::from_millis(50)));
    let session_id = active_session_id.fetch_add(1, Ordering::AcqRel) + 1;
    let (stream, alive) = (Arc::new(Mutex::new(raw)), Arc::new(AtomicBool::new(true)));

    let (rx_alive, rx_active, rx_state, rx_rumble) = (
        alive.clone(),
        active_session_id.clone(),
        state_ref.clone(),
        rumble_ref.clone(),
    );
    std::thread::spawn(move || {
        let mut exit_status = GamepadOutputStatus::CompanionMissing;
        for line in reader.lines() {
            let Ok(line) = line else {
                break;
            };
            if !rx_alive.load(Ordering::Acquire) {
                break;
            }
            if let Some((lo, hi, dur)) = parse_rumble_command(&line)
                && let Ok(cb_g) = rx_rumble.lock()
                && let Some(cb) = cb_g.as_ref()
            {
                cb(pad_id, lo, hi, dur);
            } else if let Some(code) = parse_status_code(&line) {
                exit_status = status_from_ojd_code(Some(&code));
                warn!(
                    subsystem = "gamepad",
                    event = "ojd_session_closed",
                    code = code.as_str(),
                    "OJD closed virtual gamepad feed"
                );
                break;
            }
        }
        rx_alive.store(false, Ordering::Release);
        // Generation guard: never let an exiting stale reader overwrite a newer session's status.
        if rx_active.load(Ordering::Acquire) == session_id
            && let Ok(mut st) = rx_state.lock()
        {
            *st = exit_status;
        }
    });

    let (ka_alive, ka_stream) = (alive.clone(), stream.clone());
    std::thread::spawn(move || {
        use std::io::Write as _;
        let line = encode_keepalive_line();
        while ka_alive.load(Ordering::Acquire) {
            std::thread::sleep(KEEPALIVE_INTERVAL);
            if !ka_alive.load(Ordering::Acquire) {
                break;
            }
            if let Ok(mut s) = ka_stream.lock()
                && s.write_all(line.as_bytes()).is_err()
            {
                ka_alive.store(false, Ordering::Release);
                break;
            }
        }
    });

    info!(
        subsystem = "gamepad",
        event = "ojd_feed_ready",
        "OpenJoystickDriver virtual gamepad session ready"
    );
    set_st(GamepadOutputStatus::NativeReady);
    Some(OjdSession {
        stream,
        alive,
        profile,
        pad_id,
    })
}
