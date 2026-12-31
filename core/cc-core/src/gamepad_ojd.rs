//! Optional OpenJoystickDriver (`openjoystickdriver/v1alpha7`) local `AF_UNIX` client (`ADR-020`).
//!
//! Connects strictly to a user-installed, separately signed OpenJoystickDriver endpoint
//! (no OJD source or binaries bundled). Implements the real `Challenge` -> `Hello` (token
//! HMAC-SHA256 or signed-app `requestAccess`) -> `Welcome` -> `FeedRequest` -> `FeedSession`
//! handshake, background `KeepAlive` heartbeat (1 s), inbound `RumbleCommand` forwarding,
//! and clean fallback to `fallback` when OJD is disabled or ungranted.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cc_platform::{
    GamepadOutput, GamepadOutputStatus, GamepadStateFrame, PlatformError, PlatformResult,
    RumbleCallback,
};
use tracing::{info, warn};

pub use crate::gamepad_ojd_proto::candidate_ojd_socket_paths;
#[cfg(unix)]
use crate::gamepad_ojd_proto::perform_hello_handshake;
use crate::gamepad_ojd_proto::{
    OjdAuthConfig, encode_feed_request_line, encode_frame_line, encode_keepalive_line,
    is_feed_session_line, parse_rumble_command, parse_status_code,
};
use crate::gamepad_router::VirtualPadProfile;

const RETRY_COOLDOWN: Duration = Duration::from_secs(2);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(1);

/// Performs a bounded `Challenge` -> `Hello` -> `Welcome` probe (`250 ms`).
#[must_use]
pub fn detect_ojd_status(paths: &[PathBuf]) -> GamepadOutputStatus {
    let Some(sock_path) = paths.iter().find(|p| p.exists()) else {
        return GamepadOutputStatus::CompanionMissing;
    };
    #[cfg(unix)]
    {
        let auth = OjdAuthConfig::from_env();
        let Ok(stream) = std::os::unix::net::UnixStream::connect(sock_path) else {
            return GamepadOutputStatus::CompanionMissing;
        };
        let (st, _) = perform_hello_handshake(&stream, &auth, Duration::from_millis(250));
        st
    }
    #[cfg(not(unix))]
    {
        let _ = sock_path;
        GamepadOutputStatus::KbmFallback
    }
}

#[cfg(unix)]
struct OjdSession {
    stream: Arc<Mutex<std::os::unix::net::UnixStream>>,
    alive: Arc<AtomicBool>,
    profile: VirtualPadProfile,
    pad_id: u8,
}

#[cfg(unix)]
impl OjdSession {
    fn close(&self) {
        self.alive.store(false, Ordering::Release);
        if let Ok(s) = self.stream.lock() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// `GamepadOutput` wrapper that sends state frames to verified OJD `v1alpha7` sessions
/// and falls back cleanly to `fallback` when OJD is unavailable or ungranted.
pub struct OjdGamepadOutput {
    profile: Mutex<VirtualPadProfile>,
    fallback: Arc<dyn GamepadOutput>,
    state: Arc<Mutex<GamepadOutputStatus>>,
    auth: Mutex<OjdAuthConfig>,
    last_attempt: Mutex<Option<Instant>>,
    #[cfg(unix)]
    session: Mutex<Option<OjdSession>>,
    rumble_cb: Arc<Mutex<Option<RumbleCallback>>>,
}

impl OjdGamepadOutput {
    /// Creates an OJD-backed output with automatic fallback to `fallback`.
    #[must_use]
    pub fn new(fallback: Arc<dyn GamepadOutput>) -> Self {
        Self {
            profile: Mutex::new(VirtualPadProfile::Xbox),
            fallback,
            state: Arc::new(Mutex::new(GamepadOutputStatus::CompanionMissing)),
            auth: Mutex::new(OjdAuthConfig::from_env()),
            last_attempt: Mutex::new(None),
            #[cfg(unix)]
            session: Mutex::new(None),
            rumble_cb: Arc::new(Mutex::new(None)),
        }
    }

    /// Updates the emulated virtual controller persona (`xbox`, `ds4`, `dualsense`).
    /// Reconnects an active feed cleanly so the new persona takes effect immediately.
    pub fn set_profile(&self, profile: VirtualPadProfile) {
        if let Ok(mut g) = self.profile.lock() {
            *g = profile;
        }
        #[cfg(unix)]
        if let Ok(mut sg) = self.session.lock()
            && let Some(prev) = sg.take()
            && prev.profile != profile
        {
            prev.close();
        }
        if let Ok(mut la) = self.last_attempt.lock() {
            *la = None;
        }
    }

    /// Updates optional OJD token credentials in memory (never logged or persisted raw).
    pub fn set_token_auth(&self, token_name: Option<String>, token: Option<String>) {
        if let Ok(mut a) = self.auth.lock() {
            *a = OjdAuthConfig { token_name, token };
        }
        #[cfg(unix)]
        if let Ok(mut sg) = self.session.lock()
            && let Some(prev) = sg.take()
        {
            prev.close();
        }
        if let Ok(mut la) = self.last_attempt.lock() {
            *la = None;
        }
    }

    /// Probes OJD immediately with the active in-memory auth config and updates cached status.
    #[must_use]
    pub fn probe_with_current_auth(&self) -> GamepadOutputStatus {
        let paths = candidate_ojd_socket_paths();
        let Some(sock) = paths.iter().find(|p| p.exists()) else {
            self.set_state(GamepadOutputStatus::CompanionMissing);
            return GamepadOutputStatus::CompanionMissing;
        };
        #[cfg(unix)]
        {
            let auth = self
                .auth
                .lock()
                .map_or_else(|_| OjdAuthConfig::default(), |g| g.clone());
            let Ok(raw) = std::os::unix::net::UnixStream::connect(sock) else {
                self.set_state(GamepadOutputStatus::CompanionMissing);
                return GamepadOutputStatus::CompanionMissing;
            };
            let (st, _) = perform_hello_handshake(&raw, &auth, Duration::from_millis(300));
            self.set_state(st);
            st
        }
        #[cfg(not(unix))]
        {
            let _ = sock;
            GamepadOutputStatus::KbmFallback
        }
    }

    fn set_state(&self, next: GamepadOutputStatus) {
        if let Ok(mut g) = self.state.lock() {
            *g = next;
        }
    }

    #[cfg(unix)]
    fn open_session(
        &self,
        pad_id: u8,
        profile: VirtualPadProfile,
        auth: &OjdAuthConfig,
    ) -> Option<OjdSession> {
        use std::io::{BufRead as _, BufReader, Write as _};
        let paths = candidate_ojd_socket_paths();
        let Some(sock) = paths.into_iter().find(|p| p.exists()) else {
            self.set_state(GamepadOutputStatus::CompanionMissing);
            return None;
        };
        let Ok(raw) = std::os::unix::net::UnixStream::connect(&sock) else {
            self.set_state(GamepadOutputStatus::CompanionMissing);
            return None;
        };
        let (hello_status, err_code) =
            perform_hello_handshake(&raw, auth, Duration::from_millis(400));
        if hello_status != GamepadOutputStatus::NativeReady {
            warn!(
                subsystem = "gamepad",
                event = "ojd_hello_rejected",
                code = err_code.as_deref().unwrap_or("unknown"),
                "OpenJoystickDriver handshake did not grant Control scope"
            );
            self.set_state(hello_status);
            return None;
        }
        let Ok(mut feed_tx) = raw.try_clone() else {
            self.set_state(GamepadOutputStatus::CompanionPermissionRequired);
            return None;
        };
        let Ok(feed_rx) = raw.try_clone() else {
            self.set_state(GamepadOutputStatus::CompanionPermissionRequired);
            return None;
        };
        let _ = feed_tx.set_write_timeout(Some(Duration::from_millis(300)));
        if feed_tx
            .write_all(encode_feed_request_line(pad_id, profile).as_bytes())
            .is_err()
        {
            self.set_state(GamepadOutputStatus::CompanionPermissionRequired);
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
                self.set_state(GamepadOutputStatus::CompanionPermissionRequired);
                return None;
            }
        }
        let _ = raw.set_read_timeout(None);
        let _ = raw.set_write_timeout(Some(Duration::from_millis(50)));
        let (stream, alive) = (Arc::new(Mutex::new(raw)), Arc::new(AtomicBool::new(true)));

        let rx_alive = alive.clone();
        let state_ref = self.state.clone();
        let rumble_ref = self.rumble_cb.clone();
        std::thread::spawn(move || {
            for line in reader.lines() {
                let Ok(line) = line else {
                    if rx_alive.load(Ordering::Acquire) {
                        warn!(
                            subsystem = "gamepad",
                            event = "ojd_reader_error",
                            "OJD socket read ended"
                        );
                    }
                    break;
                };
                if !rx_alive.load(Ordering::Acquire) {
                    break;
                }
                if let Some((lo, hi, dur)) = parse_rumble_command(&line)
                    && let Ok(cb_g) = rumble_ref.lock()
                    && let Some(cb) = cb_g.as_ref()
                {
                    cb(pad_id, lo, hi, dur);
                } else if let Some(code) = parse_status_code(&line) {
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
            if let Ok(mut st) = state_ref.lock() {
                *st = GamepadOutputStatus::CompanionMissing;
            }
        });

        let ka_alive = alive.clone();
        let ka_stream = stream.clone();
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
        self.set_state(GamepadOutputStatus::NativeReady);
        Some(OjdSession {
            stream,
            alive,
            profile,
            pad_id,
        })
    }

    #[cfg(unix)]
    fn ensure_connected_and_write(&self, frame: GamepadStateFrame) -> bool {
        use std::io::Write as _;
        let profile = self.profile.lock().map_or(VirtualPadProfile::Xbox, |g| *g);
        let auth = self
            .auth
            .lock()
            .map_or_else(|_| OjdAuthConfig::default(), |g| g.clone());
        let Ok(mut guard) = self.session.lock() else {
            return false;
        };
        if let Some(sess) = guard.as_ref()
            && (!sess.alive.load(Ordering::Acquire)
                || sess.profile != profile
                || sess.pad_id != frame.pad_id)
            && let Some(old) = guard.take()
        {
            old.close();
        }
        if guard.is_none() {
            let now = Instant::now();
            if let Ok(mut la) = self.last_attempt.lock() {
                if la.is_some_and(|prev| now.duration_since(prev) < RETRY_COOLDOWN) {
                    return false;
                }
                *la = Some(now);
            }
            *guard = self.open_session(frame.pad_id, profile, &auth);
        }
        let Some(sess) = guard.as_ref() else {
            return false;
        };
        let line = encode_frame_line(frame);
        if sess
            .stream
            .lock()
            .is_ok_and(|mut s| s.write_all(line.as_bytes()).is_ok())
        {
            return true;
        }
        warn!(
            subsystem = "gamepad",
            event = "ojd_write_failed",
            "OJD write failed"
        );
        if let Some(old) = guard.take() {
            old.close();
        }
        self.set_state(GamepadOutputStatus::CompanionMissing);
        false
    }
}

impl GamepadOutput for OjdGamepadOutput {
    fn supports_native_virtual_pad(&self) -> bool {
        matches!(self.status(), GamepadOutputStatus::NativeReady)
    }

    fn status(&self) -> GamepadOutputStatus {
        let cached = self
            .state
            .lock()
            .map_or(GamepadOutputStatus::CompanionMissing, |g| *g);
        if cached == GamepadOutputStatus::NativeReady {
            return cached;
        }
        if !candidate_ojd_socket_paths().iter().any(|p| p.exists()) {
            self.set_state(GamepadOutputStatus::CompanionMissing);
            return GamepadOutputStatus::CompanionMissing;
        }
        cached
    }

    fn update_state(&self, state: GamepadStateFrame) -> PlatformResult<()> {
        #[cfg(unix)]
        if self.ensure_connected_and_write(state) {
            return Ok(());
        }
        self.fallback
            .update_state(state)
            .map_err(|err| PlatformError::Io(format!("gamepad fallback failed: {err}")))
    }

    fn set_rumble_callback(&self, cb: RumbleCallback) -> PlatformResult<()> {
        if let Ok(mut g) = self.rumble_cb.lock() {
            *g = Some(cb);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "gamepad_ojd_tests.rs"]
mod tests;
