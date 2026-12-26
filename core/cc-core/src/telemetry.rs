//! Structured `tracing` subscriber gated by `CROSSCONNECT_LOG` with a strict field allowlist.
//!
//! Forbidden data (private keys/seeds, pairing PINs/nonces, SPAKE2 secrets,
//! raw clipboard payloads, file contents, full absolute paths) is dropped at the
//! subscriber boundary even if accidentally passed as a structured field.

use std::fmt::{self, Write as _};
use std::io::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

/// Environment variable controlling the active log level (`off|error|warn|info|debug|trace`).
pub const ENV_LOG_FILTER: &str = "CROSSCONNECT_LOG";

/// Strict allowlist of structured event field names permitted in CrossConnect logs.
const ALLOWED_FIELDS: &[&str] = &[
    "peer_id",
    "session_id",
    "subsystem",
    "event",
    "latency_ms",
    "port",
    "quic_port",
    "preferred_port",
    "pairing_open",
    "had_pin",
    "code",
    "version",
    "attempts_remaining",
    "lockout_seconds",
    "status",
    "pruned_events",
    "pruned_sessions",
    "pruned_tombstones",
    "active_peers",
    "message",
];

/// Parses `CROSSCONNECT_LOG` into `Option<Level>` (`None` disables logging for `off` / `cc_core=off`).
#[must_use]
pub fn parse_log_level(raw: Option<&str>) -> Option<Level> {
    let Some(value) = raw else {
        return Some(Level::INFO);
    };
    let lower = value.trim().to_ascii_lowercase();
    if lower.is_empty() || lower == "info" {
        return Some(Level::INFO);
    }
    if lower == "off" {
        return None;
    }
    if lower == "error" {
        return Some(Level::ERROR);
    }
    if lower == "warn" || lower == "warning" {
        return Some(Level::WARN);
    }
    if lower == "debug" {
        return Some(Level::DEBUG);
    }
    if lower == "trace" {
        return Some(Level::TRACE);
    }
    // Support directive syntax like `cc_core=debug,cc_net=debug` or `cc_core=off`.
    let mut saw_off = false;
    let mut highest: Option<Level> = None;
    for part in lower.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let level_part = part.split_once('=').map_or(part, |(_, lvl)| lvl.trim());
        let parsed = match level_part {
            "off" => {
                saw_off = true;
                None
            }
            "error" => Some(Level::ERROR),
            "warn" | "warning" => Some(Level::WARN),
            "info" => Some(Level::INFO),
            "debug" => Some(Level::DEBUG),
            "trace" => Some(Level::TRACE),
            _ => Some(Level::INFO),
        };
        if let Some(lvl) = parsed {
            highest = Some(match highest {
                Some(prev) if prev >= lvl => prev,
                _ => lvl,
            });
        }
    }
    if highest.is_some() {
        highest
    } else if saw_off {
        None
    } else {
        Some(Level::INFO)
    }
}

/// Optional sink capturing formatted log lines (used by secret-redaction tests).
pub type LogSink = Arc<Mutex<Vec<String>>>;

/// Redacting `tracing::Subscriber` enforcing the strict field allowlist and level gating.
pub struct AllowlistSubscriber {
    max_level: Option<Level>,
    next_id: AtomicU64,
    sink: Option<LogSink>,
}

impl AllowlistSubscriber {
    /// Creates a subscriber writing redacted lines to stderr.
    #[must_use]
    pub const fn new(max_level: Option<Level>) -> Self {
        Self {
            max_level,
            next_id: AtomicU64::new(1),
            sink: None,
        }
    }

    /// Creates a subscriber capturing redacted lines into `sink` (no stderr output).
    #[must_use]
    pub const fn with_sink(max_level: Option<Level>, sink: LogSink) -> Self {
        Self {
            max_level,
            next_id: AtomicU64::new(1),
            sink: Some(sink),
        }
    }
}

impl Subscriber for AllowlistSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.max_level.is_some_and(|max| *metadata.level() <= max)
    }

    fn new_span(&self, _attrs: &Attributes<'_>) -> Id {
        Id::from_u64(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if !self.enabled(event.metadata()) {
            return;
        }
        let mut visitor = AllowlistVisitor::default();
        event.record(&mut visitor);

        let mut line = format!("level={}", event.metadata().level().as_str());
        for (key, value) in visitor.fields {
            let _ = write!(line, " {key}={value}");
        }
        if let Some(sink) = &self.sink {
            if let Ok(mut guard) = sink.lock() {
                guard.push(line);
            }
            return;
        }
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "{line}");
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

#[derive(Default)]
struct AllowlistVisitor {
    fields: Vec<(&'static str, String)>,
}

impl AllowlistVisitor {
    fn push_allowed(&mut self, field: &Field, raw: String) {
        let name = field.name();
        let Some(&canonical) = ALLOWED_FIELDS.iter().find(|&&allowed| allowed == name) else {
            return;
        };
        let sanitized = if canonical == "message" {
            sanitize_message(&raw)
        } else {
            sanitize_value(&raw)
        };
        self.fields.push((canonical, sanitized));
    }
}

impl Visit for AllowlistVisitor {
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.push_allowed(field, value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.push_allowed(field, value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.push_allowed(field, value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.push_allowed(field, value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.push_allowed(field, format!("{value:?}"));
    }
}

fn sanitize_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        if out.len() >= 64 {
            break;
        }
        out.push(ch);
    }
    out
}

fn sanitize_message(raw: &str) -> String {
    let cleaned = raw
        .chars()
        .filter(|ch| !ch.is_control())
        .take(160)
        .collect::<String>();
    let raw_tokens: Vec<&str> = cleaned.split_whitespace().collect();
    let mut tokens: Vec<&str> = Vec::with_capacity(raw_tokens.len());
    let mut i = 0;
    while i < raw_tokens.len() {
        // Scrub space-grouped 6-digit PINs such as "482 917".
        if i + 1 < raw_tokens.len()
            && is_three_digit_token(raw_tokens[i])
            && is_three_digit_token(raw_tokens[i + 1])
        {
            tokens.push("[redacted]");
            i += 2;
            continue;
        }
        let token = raw_tokens[i];
        if looks_like_path_token(token) || looks_like_secret_token(token) {
            tokens.push("[redacted]");
        } else {
            tokens.push(token);
        }
        i += 1;
    }
    tokens.join(" ")
}

fn is_three_digit_token(token: &str) -> bool {
    let val = token.split_once('=').map_or(token, |(_, v)| v);
    let trimmed = val.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    trimmed.len() == 3 && trimmed.bytes().all(|b| b.is_ascii_digit())
}

fn looks_like_path_token(token: &str) -> bool {
    if token.contains('\\') || token.contains("://") {
        return true;
    }
    let candidate = token.split_once('=').map_or(token, |(_, val)| val);
    if candidate.starts_with('/') || candidate.starts_with("~/") {
        return true;
    }
    candidate.bytes().filter(|&b| b == b'/').count() >= 2
}

fn looks_like_secret_token(token: &str) -> bool {
    let candidate = token.split_once('=').map_or(token, |(_, val)| val);
    let trimmed_b64 = candidate.trim_matches(|c: char| {
        !(c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' || c == '_' || c == '-')
    });
    let trimmed_alnum = candidate.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    // Raw 6-digit PINs (including `pin=482917`).
    if trimmed_alnum.len() == 6 && trimmed_alnum.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // Long hex/uuid-like tokens (>= 32 chars).
    if trimmed_alnum.len() >= 32
        && trimmed_alnum
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'-' || b == b'_')
    {
        return true;
    }
    // Base64 / base64url secret-like runs (>= 24 chars with digit or base64 punctuation).
    if trimmed_b64.len() >= 24
        && trimmed_b64.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || b == b'+'
                || b == b'/'
                || b == b'='
                || b == b'_'
                || b == b'-'
        })
        && trimmed_b64
            .bytes()
            .any(|b| b.is_ascii_digit() || b == b'+' || b == b'=' || b == b'/')
    {
        return true;
    }
    false
}

static TELEMETRY_INIT: OnceLock<Option<Level>> = OnceLock::new();

/// Initializes the global redacting subscriber once using `CROSSCONNECT_LOG` (default `info`).
pub fn init_telemetry() -> Option<Level> {
    *TELEMETRY_INIT.get_or_init(|| {
        let env_val = std::env::var(ENV_LOG_FILTER).ok();
        let level = parse_log_level(env_val.as_deref());
        let subscriber = AllowlistSubscriber::new(level);
        let _ = tracing::subscriber::set_global_default(subscriber);
        level
    })
}

/// Runs `f` with a scoped capturing [`AllowlistSubscriber`] at `level` (for verification tests).
#[must_use]
pub fn capture_logs_with_level<F, R>(level: Level, f: F) -> (R, Vec<String>)
where
    F: FnOnce() -> R,
{
    let sink: LogSink = Arc::new(Mutex::new(Vec::new()));
    let subscriber = AllowlistSubscriber::with_sink(Some(level), sink.clone());
    let out = tracing::subscriber::with_default(subscriber, f);
    let lines = sink.lock().map_or_else(|_| Vec::new(), |g| g.clone());
    (out, lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_crossconnect_log_levels_and_off() {
        assert_eq!(parse_log_level(None), Some(Level::INFO));
        assert_eq!(parse_log_level(Some("off")), None);
        assert_eq!(parse_log_level(Some("cc_core=off")), None);
        assert_eq!(parse_log_level(Some("debug")), Some(Level::DEBUG));
        assert_eq!(parse_log_level(Some("warn")), Some(Level::WARN));
        assert_eq!(parse_log_level(Some("cc_core=trace")), Some(Level::TRACE));
        assert_eq!(parse_log_level(Some("unknown")), Some(Level::INFO));
    }

    #[test]
    fn drops_forbidden_fields_and_redacts_pin_key_val_grouped_and_base64() {
        let ((), lines) = capture_logs_with_level(Level::DEBUG, || {
            tracing::debug!(
                subsystem = "pair",
                event = "test_event",
                peer_id = "A7F3C91E",
                pin = "482917",
                private_key = "deadbeefdeadbeefdeadbeefdeadbeef",
                clipboard = "super-secret-password",
                abs_path = "/Users/shanks/.ssh/id_rsa",
                "pin=482917 grouped=482 917 key=deadbeefdeadbeefdeadbeefdeadbeef b64=AbCdEfGhIjKlMnOpQrStUvWx0123+/== path=/Users/shanks/.ssh/id_rsa crossconnect/1"
            );
        });
        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        assert!(line.contains("subsystem=pair"));
        assert!(line.contains("peer_id=A7F3C91E"));
        assert!(line.contains("crossconnect/1"));
        assert!(!line.contains("482917"));
        assert!(!line.contains("482 917"));
        assert!(!line.contains("deadbeef"));
        assert!(!line.contains("AbCdEfGh"));
        assert!(!line.contains("super-secret-password"));
        assert!(!line.contains(".ssh"));
    }

    #[test]
    fn respects_level_gating_and_off_subscriber() {
        let ((), lines) = capture_logs_with_level(Level::INFO, || {
            tracing::debug!(subsystem = "quic", event = "hidden_debug");
            tracing::info!(subsystem = "quic", event = "visible_info");
        });
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("visible_info"));

        let sink: LogSink = Arc::new(Mutex::new(Vec::new()));
        let off_sub = AllowlistSubscriber::with_sink(None, sink.clone());
        tracing::subscriber::with_default(off_sub, || {
            tracing::error!(subsystem = "quic", event = "silenced_error");
        });
        assert!(sink.lock().is_ok_and(|g| g.is_empty()));
    }
}
