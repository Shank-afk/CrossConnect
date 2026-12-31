//! Optional OpenJoystickDriver (`openjoystickdriver/v1alpha7`) local `AF_UNIX` client (`ADR-020`).
//!
//! Connects strictly to a user-installed, separately signed OpenJoystickDriver endpoint
//! (no OJD source or binaries bundled). Reconnects asynchronously off the Tokio worker
//! thread, guards session status updates with a monotonic generation ID, and falls back
//! cleanly to `fallback` when OJD is unavailable or ungranted.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cc_platform::{
    GamepadOutput, GamepadOutputStatus, GamepadStateFrame, PlatformError, PlatformResult,
    RumbleCallback,
};
use tracing::warn;

#[cfg(unix)]
#[path = "gamepad_ojd_session.rs"]
mod session;

pub use crate::gamepad_ojd_proto::candidate_ojd_socket_paths;
#[cfg(unix)]
use crate::gamepad_ojd_proto::perform_hello_handshake;
use crate::gamepad_ojd_proto::{OjdAuthConfig, encode_frame_line};
use crate::gamepad_router::VirtualPadProfile;
#[cfg(unix)]
use session::{OjdSession, open_ojd_session};

const RETRY_COOLDOWN: Duration = Duration::from_secs(2);

/// `GamepadOutput` wrapper that sends state frames to verified OJD `v1alpha7` sessions
/// and falls back cleanly to `fallback` when OJD is unavailable or ungranted.
pub struct OjdGamepadOutput {
    profile: Mutex<VirtualPadProfile>,
    fallback: Arc<dyn GamepadOutput>,
    state: Arc<Mutex<GamepadOutputStatus>>,
    auth: Mutex<OjdAuthConfig>,
    last_attempt: Mutex<Option<Instant>>,
    active_session_id: Arc<AtomicU64>,
    connecting: Arc<AtomicBool>,
    socket_override: Option<PathBuf>,
    #[cfg(unix)]
    session: Arc<Mutex<Option<OjdSession>>>,
    rumble_cb: Arc<Mutex<Option<RumbleCallback>>>,
}

impl OjdGamepadOutput {
    /// Creates an OJD-backed output with automatic fallback to `fallback`.
    #[must_use]
    pub fn new(fallback: Arc<dyn GamepadOutput>) -> Self {
        Self::new_inner(fallback, None)
    }

    #[cfg(test)]
    pub(crate) fn with_socket_path(fallback: Arc<dyn GamepadOutput>, path: PathBuf) -> Self {
        Self::new_inner(fallback, Some(path))
    }

    fn new_inner(fallback: Arc<dyn GamepadOutput>, socket_override: Option<PathBuf>) -> Self {
        let socket_exists = socket_override.as_ref().is_some_and(|p| p.exists())
            || (socket_override.is_none()
                && candidate_ojd_socket_paths().iter().any(|p| p.exists()));
        let initial_state = if socket_exists {
            GamepadOutputStatus::CompanionPermissionRequired
        } else {
            GamepadOutputStatus::CompanionMissing
        };
        Self {
            profile: Mutex::new(VirtualPadProfile::Xbox),
            fallback,
            state: Arc::new(Mutex::new(initial_state)),
            auth: Mutex::new(OjdAuthConfig::from_env()),
            last_attempt: Mutex::new(None),
            active_session_id: Arc::new(AtomicU64::new(0)),
            connecting: Arc::new(AtomicBool::new(false)),
            socket_override,
            #[cfg(unix)]
            session: Arc::new(Mutex::new(None)),
            rumble_cb: Arc::new(Mutex::new(None)),
        }
    }

    fn find_socket(&self) -> Option<PathBuf> {
        if let Some(custom) = &self.socket_override {
            return custom.exists().then(|| custom.clone());
        }
        candidate_ojd_socket_paths()
            .into_iter()
            .find(|p| p.exists())
    }

    /// Updates emulated virtual controller persona (`xbox`, `ds4`, `dualsense`).
    pub fn set_profile(&self, profile: VirtualPadProfile) {
        if let Ok(mut g) = self.profile.lock() {
            *g = profile;
        }
        #[cfg(unix)]
        if let Ok(mut sg) = self.session.lock()
            && let Some(prev) = sg.take()
            && prev.profile != profile
        {
            self.active_session_id.fetch_add(1, Ordering::AcqRel);
            prev.close();
        }
        if let Ok(mut la) = self.last_attempt.lock() {
            *la = None;
        }
    }

    /// Updates optional OJD token credentials in memory (never logged; zeroized on drop).
    pub fn set_token_auth(&self, token_name: Option<String>, token: Option<String>) {
        if let Ok(mut a) = self.auth.lock() {
            *a = OjdAuthConfig::new(token_name, token);
        }
        #[cfg(unix)]
        if let Ok(mut sg) = self.session.lock()
            && let Some(prev) = sg.take()
        {
            self.active_session_id.fetch_add(1, Ordering::AcqRel);
            prev.close();
        }
        if let Ok(mut la) = self.last_attempt.lock() {
            *la = None;
        }
    }

    /// Probes OJD immediately with the active in-memory auth config and updates cached status.
    #[must_use]
    pub fn probe_with_current_auth(&self) -> GamepadOutputStatus {
        let Some(sock) = self.find_socket() else {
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
    fn spawn_connect(&self, pad_id: u8, profile: VirtualPadProfile, auth: OjdAuthConfig) {
        if self
            .connecting
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let Some(sock) = self.find_socket() else {
            self.set_state(GamepadOutputStatus::CompanionMissing);
            self.connecting.store(false, Ordering::Release);
            return;
        };
        let active_id = self.active_session_id.clone();
        let sess_slot = self.session.clone();
        let state_ref = self.state.clone();
        let rumble_ref = self.rumble_cb.clone();
        let connecting = self.connecting.clone();
        let _ = std::thread::Builder::new()
            .name("ojd-connect".to_owned())
            .spawn(move || {
                let opened = open_ojd_session(
                    &sock,
                    pad_id,
                    profile,
                    &auth,
                    &active_id,
                    &state_ref,
                    &rumble_ref,
                );
                if let Some(sess) = opened
                    && let Ok(mut guard) = sess_slot.lock()
                    && let Some(old) = guard.replace(sess)
                {
                    old.close();
                }
                connecting.store(false, Ordering::Release);
            });
    }

    #[cfg(unix)]
    fn try_write_active(&self, frame: GamepadStateFrame) -> bool {
        use std::io::Write as _;
        let profile = self.profile.lock().map_or(VirtualPadProfile::Xbox, |g| *g);
        let auth = self
            .auth
            .lock()
            .map_or_else(|_| OjdAuthConfig::default(), |g| g.clone());
        let mut need_connect = false;
        let wrote = if let Ok(mut guard) = self.session.lock() {
            if let Some(sess) = guard.as_ref()
                && (!sess.alive.load(Ordering::Acquire)
                    || sess.profile != profile
                    || sess.pad_id != frame.pad_id)
                && let Some(old) = guard.take()
            {
                self.active_session_id.fetch_add(1, Ordering::AcqRel);
                old.close();
            }
            if let Some(sess) = guard.as_ref() {
                let line = encode_frame_line(frame);
                if sess
                    .stream
                    .lock()
                    .is_ok_and(|mut s| s.write_all(line.as_bytes()).is_ok())
                {
                    true
                } else {
                    warn!(
                        subsystem = "gamepad",
                        event = "ojd_write_failed",
                        "OJD write failed"
                    );
                    if let Some(old) = guard.take() {
                        self.active_session_id.fetch_add(1, Ordering::AcqRel);
                        old.close();
                    }
                    self.set_state(GamepadOutputStatus::CompanionMissing);
                    need_connect = true;
                    false
                }
            } else {
                need_connect = true;
                false
            }
        } else {
            false
        };
        if need_connect {
            let now = Instant::now();
            let allowed = self.last_attempt.lock().is_ok_and(|mut la| {
                if la.is_some_and(|prev| now.duration_since(prev) < RETRY_COOLDOWN) {
                    false
                } else {
                    *la = Some(now);
                    true
                }
            });
            if allowed {
                self.spawn_connect(frame.pad_id, profile, auth);
            }
        }
        wrote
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
        if self.find_socket().is_none() {
            self.set_state(GamepadOutputStatus::CompanionMissing);
            return GamepadOutputStatus::CompanionMissing;
        }
        cached
    }

    fn update_state(&self, state: GamepadStateFrame) -> PlatformResult<()> {
        #[cfg(unix)]
        if self.try_write_active(state) {
            return Ok(());
        }
        self.fallback
            .update_state(state)
            .map_err(|err| PlatformError::Io(format!("gamepad fallback failed: {err}")))
    }

    fn release_all(&self, pad_id: u8) -> PlatformResult<()> {
        let neutral = GamepadStateFrame {
            pad_id,
            seq: 0,
            buttons: 0,
            axes: [0; 4],
            triggers: [0; 2],
        };
        #[cfg(unix)]
        {
            use std::io::Write as _;
            if let Ok(guard) = self.session.lock()
                && let Some(sess) = guard.as_ref()
                && sess.pad_id == pad_id
                && let Ok(mut s) = sess.stream.lock()
            {
                let _ = s.write_all(encode_frame_line(neutral).as_bytes());
            }
        }
        self.fallback.release_all(pad_id)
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
