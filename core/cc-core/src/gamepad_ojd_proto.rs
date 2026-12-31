//! Wire-format helpers for OpenJoystickDriver `openjoystickdriver/v1alpha7`
//! local Unix-socket endpoint (`ojd-sdk-commons/PROTOCOL.md`).
//!
//! No OpenJoystickDriver source or binaries are bundled; this module only encodes
//! and decodes documented newline-delimited JSON messages.

use std::path::PathBuf;
use std::sync::OnceLock;
#[cfg(unix)]
use std::time::Duration;

use cc_platform::{GamepadOutputStatus, GamepadStateFrame};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::gamepad_router::VirtualPadProfile;

/// Documented OpenJoystickDriver local endpoint schema version.
pub const OJD_API_VERSION: &str = "openjoystickdriver/v1alpha7";
/// Default OJD local socket filename inside `_CS_DARWIN_USER_TEMP_DIR`.
pub const OJD_SOCKET_FILENAME: &str = "com.openjoystickdriver.endpoint.sock";
/// Optional environment override for custom OJD socket paths.
pub const ENV_OJD_SOCKET: &str = "CC_OJD_SOCKET";
/// Optional environment variables for OJD token authentication.
pub const ENV_OJD_TOKEN_NAME: &str = "CC_OJD_TOKEN_NAME";
pub const ENV_OJD_TOKEN: &str = "CC_OJD_TOKEN";

const PROOF_DOMAIN: &str = "OpenJoystickDriver endpoint hello 1";

/// Credentials used to answer OJD's `Challenge` line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OjdAuthConfig {
    pub token_name: Option<String>,
    pub token: Option<String>,
}

impl OjdAuthConfig {
    /// Reads optional token credentials from environment variables.
    #[must_use]
    pub fn from_env() -> Self {
        let token_name = std::env::var(ENV_OJD_TOKEN_NAME)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let token = std::env::var(ENV_OJD_TOKEN)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        Self { token_name, token }
    }

    #[must_use]
    pub fn has_token(&self) -> bool {
        self.token_name.is_some() && self.token.is_some()
    }
}

/// Maps CrossConnect's profile enum to OJD's `FeedRequest` `as` persona string.
#[must_use]
pub const fn profile_to_ojd_persona(profile: VirtualPadProfile) -> &'static str {
    match profile {
        VirtualPadProfile::Xbox => "SDLCompatible",
        VirtualPadProfile::DualShock4 => "InControlCompatible",
        VirtualPadProfile::DualSense => "DualSenseCompatible",
    }
}

/// Computes lowercase hex `HMAC-SHA256(SHA256(token), "{PROOF_DOMAIN}\n{nonce}\n\n\n")`.
#[must_use]
pub fn compute_token_proof(token: &str, nonce: &str) -> String {
    let key_hash = Sha256::digest(token.as_bytes());
    let message = format!("{PROOF_DOMAIN}\n{nonce}\n\n\n");
    let digest = hmac_sha256(&key_hash, message.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push(hex_digit(byte >> 4));
        hex.push(hex_digit(byte & 0x0f));
    }
    hex
}

fn hex_digit(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'a' + (nibble - 10)) as char,
        _ => '0',
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_pad = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        k_pad[..32].copy_from_slice(&hashed);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

/// Parses an inbound `Challenge` line and returns its `nonce`.
#[must_use]
pub fn parse_challenge_nonce(line: &str) -> Option<String> {
    let val: Value = serde_json::from_str(line.trim()).ok()?;
    if val.get("kind").and_then(Value::as_str) != Some("Challenge") {
        return None;
    }
    val.get("nonce")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Encodes the `Hello` line answering OJD's `Challenge`.
#[must_use]
pub fn encode_hello_line(nonce: &str, auth: &OjdAuthConfig) -> String {
    let mut obj = serde_json::Map::new();
    obj.insert("apiVersion".to_owned(), json!(OJD_API_VERSION));
    obj.insert("kind".to_owned(), json!("Hello"));
    obj.insert("scopes".to_owned(), json!(["Control"]));
    obj.insert(
        "client".to_owned(),
        json!({ "name": "CrossConnect", "version": env!("CARGO_PKG_VERSION") }),
    );
    if let (Some(name), Some(token)) = (&auth.token_name, &auth.token) {
        obj.insert("tokenName".to_owned(), json!(name));
        obj.insert("proof".to_owned(), json!(compute_token_proof(token, nonce)));
    } else {
        obj.insert("requestAccess".to_owned(), json!(true));
    }
    serde_json::to_string(&Value::Object(obj)).unwrap_or_default() + "\n"
}

/// Encodes the `FeedRequest` line opening a virtual gamepad slot.
#[must_use]
pub fn encode_feed_request_line(pad_id: u8, profile: VirtualPadProfile) -> String {
    let msg = json!({
        "apiVersion": OJD_API_VERSION,
        "kind": "FeedRequest",
        "as": profile_to_ojd_persona(profile),
        "id": format!("cc-pad-{pad_id}"),
        "name": format!("CrossConnect Pad {}", u16::from(pad_id) + 1),
    });
    serde_json::to_string(&msg).unwrap_or_default() + "\n"
}

/// Encodes a `KeepAlive` line resetting OJD's 2-second idle timer.
#[must_use]
pub fn encode_keepalive_line() -> String {
    let msg = json!({
        "apiVersion": OJD_API_VERSION,
        "kind": "KeepAlive",
    });
    serde_json::to_string(&msg).unwrap_or_default() + "\n"
}

/// Encodes a [`GamepadStateFrame`] as an OJD `Frame` JSON line.
///
/// Android `MotionEvent.AXIS_Y` / `AXIS_RZ` already use positive-Y-down, matching OJD.
#[must_use]
pub fn encode_frame_line(frame: GamepadStateFrame) -> String {
    const BUTTON_BITS: &[(u32, &str)] = &[
        (1 << 0, "South"),
        (1 << 1, "East"),
        (1 << 2, "West"),
        (1 << 3, "North"),
        (1 << 4, "LeftShoulder"),
        (1 << 5, "RightShoulder"),
        (1 << 6, "Back"),
        (1 << 7, "Start"),
        (1 << 8, "Guide"),
        (1 << 9, "LeftStickClick"),
        (1 << 10, "RightStickClick"),
    ];
    const DPAD_BITS: &[(u32, &str)] = &[
        (1 << 11, "DpadUp"),
        (1 << 12, "DpadDown"),
        (1 << 13, "DpadLeft"),
        (1 << 14, "DpadRight"),
    ];
    let buttons: Vec<&str> = BUTTON_BITS
        .iter()
        .filter_map(|(bit, name)| (frame.buttons & *bit != 0).then_some(*name))
        .collect();
    let dpad: Vec<&str> = DPAD_BITS
        .iter()
        .filter_map(|(bit, name)| (frame.buttons & *bit != 0).then_some(*name))
        .collect();
    let norm_axis = |v: i16| (f64::from(v) / 32_767.0).clamp(-1.0, 1.0);
    let norm_trig = |v: u8| (f64::from(v) / 255.0).clamp(0.0, 1.0);
    let mut obj = serde_json::Map::new();
    obj.insert("apiVersion".to_owned(), json!(OJD_API_VERSION));
    obj.insert("kind".to_owned(), json!("Frame"));
    if !buttons.is_empty() {
        obj.insert("buttons".to_owned(), json!(buttons));
    }
    if !dpad.is_empty() {
        obj.insert("dpad".to_owned(), json!(dpad));
    }
    let lx = norm_axis(frame.axes[0]);
    let ly = norm_axis(frame.axes[1]);
    let rx = norm_axis(frame.axes[2]);
    let ry = norm_axis(frame.axes[3]);
    let lt = norm_trig(frame.triggers[0]);
    let rt = norm_trig(frame.triggers[1]);
    if lx != 0.0 || ly != 0.0 || rx != 0.0 || ry != 0.0 || lt != 0.0 || rt != 0.0 {
        obj.insert(
            "axes".to_owned(),
            json!({
                "LeftStickX": lx,
                "LeftStickY": ly,
                "RightStickX": rx,
                "RightStickY": ry,
                "LeftTrigger": lt,
                "RightTrigger": rt,
            }),
        );
    }
    serde_json::to_string(&Value::Object(obj)).unwrap_or_default() + "\n"
}

/// Classifies an inbound `Welcome` or `Status` reply line to `Hello`.
#[must_use]
pub fn classify_hello_reply(line: &str) -> (GamepadOutputStatus, Option<String>) {
    let Ok(val) = serde_json::from_str::<Value>(line.trim()) else {
        return (GamepadOutputStatus::CompanionPermissionRequired, None);
    };
    match val.get("kind").and_then(Value::as_str) {
        Some("Welcome") => (GamepadOutputStatus::NativeReady, None),
        Some("Status") => {
            let code = val.get("code").and_then(Value::as_str).map(str::to_owned);
            let status = match code.as_deref() {
                Some("E1001" | "E1014") => GamepadOutputStatus::CompanionMissing,
                _ => GamepadOutputStatus::CompanionPermissionRequired,
            };
            (status, code)
        }
        _ => (GamepadOutputStatus::CompanionPermissionRequired, None),
    }
}

/// Parses an inbound `Status` error code (`E1001..E1014`).
#[must_use]
pub fn parse_status_code(line: &str) -> Option<String> {
    let val: Value = serde_json::from_str(line.trim()).ok()?;
    if val.get("kind").and_then(Value::as_str) != Some("Status") {
        return None;
    }
    val.get("code").and_then(Value::as_str).map(str::to_owned)
}

/// Checks whether a line is a `FeedSession` acknowledgment.
#[must_use]
pub fn is_feed_session_line(line: &str) -> bool {
    serde_json::from_str::<Value>(line.trim())
        .ok()
        .is_some_and(|v| v.get("kind").and_then(Value::as_str) == Some("FeedSession"))
}

/// Parses an inbound `RumbleCommand` JSON line into `(low_u16, high_u16, duration_ms)`.
#[must_use]
pub fn parse_rumble_command(line: &str) -> Option<(u16, u16, u16)> {
    let val: Value = serde_json::from_str(line.trim()).ok()?;
    if val.get("kind").and_then(Value::as_str) != Some("RumbleCommand") {
        return None;
    }
    match val.get("type").and_then(Value::as_str) {
        Some("StopRumble") => Some((0, 0, 0)),
        Some("SetRumble") => {
            let ints = val.get("intensities")?;
            let low = u16::try_from(ints.get("lowFrequency")?.as_u64()?).unwrap_or(u16::MAX);
            let high = u16::try_from(ints.get("highFrequency")?.as_u64()?).unwrap_or(u16::MAX);
            let dur = u16::try_from(
                val.get("durationMilliseconds")
                    .and_then(Value::as_u64)
                    .unwrap_or(500)
                    .min(2_000),
            )
            .unwrap_or(500);
            Some((low, high, dur))
        }
        _ => None,
    }
}

fn darwin_user_temp_dir() -> Option<String> {
    static CACHED: OnceLock<Option<String>> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            #[cfg(target_os = "macos")]
            {
                let out = std::process::Command::new("/usr/bin/getconf")
                    .arg("DARWIN_USER_TEMP_DIR")
                    .output()
                    .ok()?;
                if !out.status.success() {
                    return None;
                }
                let dir = String::from_utf8(out.stdout).ok()?.trim().to_owned();
                (!dir.is_empty()).then_some(dir)
            }
            #[cfg(not(target_os = "macos"))]
            {
                None
            }
        })
        .clone()
}

/// Resolves candidate OJD socket paths (`CC_OJD_SOCKET`, `_CS_DARWIN_USER_TEMP_DIR`, `$TMPDIR`, `/tmp`).
#[must_use]
pub fn candidate_ojd_socket_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(custom) = std::env::var(ENV_OJD_SOCKET)
        && !custom.trim().is_empty()
    {
        out.push(PathBuf::from(custom.trim()));
    }
    if let Some(darwin_tmp) = darwin_user_temp_dir() {
        out.push(PathBuf::from(darwin_tmp).join(OJD_SOCKET_FILENAME));
    }
    if let Ok(tmpdir) = std::env::var("TMPDIR")
        && !tmpdir.trim().is_empty()
    {
        let p = PathBuf::from(tmpdir.trim()).join(OJD_SOCKET_FILENAME);
        if !out.contains(&p) {
            out.push(p);
        }
    }
    let tmp_fallback = PathBuf::from("/tmp").join(OJD_SOCKET_FILENAME);
    if !out.contains(&tmp_fallback) {
        out.push(tmp_fallback);
    }
    out
}

/// Runs the `Challenge -> Hello -> Welcome` handshake over an already-connected socket.
#[cfg(unix)]
pub(crate) fn perform_hello_handshake(
    stream: &std::os::unix::net::UnixStream,
    auth: &OjdAuthConfig,
    timeout: Duration,
) -> (GamepadOutputStatus, Option<String>) {
    use std::io::{BufRead as _, BufReader, Write as _};
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let (Ok(mut writer), Ok(rx)) = (stream.try_clone(), stream.try_clone()) else {
        return (GamepadOutputStatus::CompanionPermissionRequired, None);
    };
    let mut reader = BufReader::new(rx);
    let mut challenge_line = String::new();
    let Ok(n) = reader.read_line(&mut challenge_line) else {
        return (GamepadOutputStatus::CompanionPermissionRequired, None);
    };
    if n == 0 {
        return (GamepadOutputStatus::CompanionPermissionRequired, None);
    }
    let Some(nonce) = parse_challenge_nonce(&challenge_line) else {
        let code = parse_status_code(&challenge_line);
        let st = match code.as_deref() {
            Some("E1001" | "E1014") => GamepadOutputStatus::CompanionMissing,
            _ => GamepadOutputStatus::CompanionPermissionRequired,
        };
        return (st, code);
    };
    if writer
        .write_all(encode_hello_line(&nonce, auth).as_bytes())
        .is_err()
    {
        return (GamepadOutputStatus::CompanionPermissionRequired, None);
    }
    let mut reply_line = String::new();
    match reader.read_line(&mut reply_line) {
        Ok(m) if m > 0 => classify_hello_reply(&reply_line),
        _ => (GamepadOutputStatus::CompanionPermissionRequired, None),
    }
}
