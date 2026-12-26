//! Canonical SQLite schema DDL and migrations (single source of truth for `docs/ARCHITECTURE.md` §11).

/// Current schema version applied on open.
pub const CURRENT_SCHEMA_VERSION: i64 = 1;

/// Initial schema migration (`v1`): trust store, per-peer permissions, shared roots,
/// 21-day Mesh Session history, tombstones, guest-history triggers, and indexes.
///
/// Privacy invariant: NEVER store private keys, pairing PINs, raw clipboard payloads,
/// or transferred file contents in SQLite.
pub const MIGRATION_V1_SQL: &str = r"
CREATE TABLE IF NOT EXISTS schema_migrations (
  version       INTEGER PRIMARY KEY,
  applied_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS app_settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS peers (
  peer_id      BLOB PRIMARY KEY CHECK (length(peer_id) = 32),
  display_name TEXT NOT NULL,
  os_kind      TEXT NOT NULL CHECK (os_kind IN ('macos','android','windows','linux','unknown')),
  role         TEXT NOT NULL CHECK (role IN ('guest','own')),
  cert_der     BLOB NOT NULL,
  cert_sha256  BLOB NOT NULL UNIQUE CHECK (length(cert_sha256) = 32),
  paired_at_ms INTEGER NOT NULL,
  last_seen_ms INTEGER
  -- Hard-deleted on Unpair/Revoke so cert_sha256 UNIQUE permits clean re-pairing.
);

CREATE TABLE IF NOT EXISTS peer_permissions (
  peer_id             BLOB PRIMARY KEY REFERENCES peers(peer_id) ON DELETE CASCADE,
  allow_kvm           INTEGER NOT NULL DEFAULT 0 CHECK (allow_kvm IN (0,1)),
  allow_mirror_extend INTEGER NOT NULL DEFAULT 0 CHECK (allow_mirror_extend IN (0,1)),
  storage_mode        TEXT NOT NULL DEFAULT 'off' CHECK (storage_mode IN ('off','read_only','read_write')),
  allow_clipboard     INTEGER NOT NULL DEFAULT 0 CHECK (allow_clipboard IN (0,1)),
  allow_audio_gamepad INTEGER NOT NULL DEFAULT 0 CHECK (allow_audio_gamepad IN (0,1)),
  allow_sync_history  INTEGER NOT NULL DEFAULT 0 CHECK (allow_sync_history IN (0,1)),
  remap_cmd_ctrl      INTEGER NOT NULL DEFAULT 0 CHECK (remap_cmd_ctrl IN (0,1)),
  updated_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS peer_shared_roots (
  root_id       TEXT NOT NULL,
  peer_id       BLOB NOT NULL REFERENCES peers(peer_id) ON DELETE CASCADE,
  label         TEXT NOT NULL,
  abs_path      TEXT NOT NULL,
  mode_override TEXT CHECK (mode_override IS NULL OR mode_override IN ('read_only','read_write')),
  PRIMARY KEY (peer_id, root_id)
);

CREATE TABLE IF NOT EXISTS mesh_sessions (
  session_id           TEXT PRIMARY KEY,
  started_at_ms        INTEGER NOT NULL,
  ended_at_ms          INTEGER,
  last_peer_left_at_ms INTEGER,
  origin_peer_id       BLOB NOT NULL CHECK (length(origin_peer_id) = 32),
  participants_json    TEXT NOT NULL,
  updated_at_ms        INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS transfer_events (
  event_id             TEXT PRIMARY KEY,
  session_id           TEXT NOT NULL REFERENCES mesh_sessions(session_id) ON DELETE CASCADE,
  file_name            TEXT NOT NULL,
  mime_type            TEXT NOT NULL,
  size_bytes           INTEGER NOT NULL CHECK (size_bytes >= 0),
  source_peer_id       BLOB NOT NULL CHECK (length(source_peer_id) = 32),
  dest_peer_id         BLOB NOT NULL CHECK (length(dest_peer_id) = 32),
  initiated_by_peer_id BLOB NOT NULL CHECK (length(initiated_by_peer_id) = 32),
  direction            TEXT NOT NULL CHECK (direction IN ('upload','download','device_to_device')),
  status               TEXT NOT NULL CHECK (status IN ('queued','in_progress','paused','completed','failed','cancelled')),
  started_at_ms        INTEGER NOT NULL,
  ended_at_ms          INTEGER,
  bytes_transferred    INTEGER NOT NULL DEFAULT 0 CHECK (bytes_transferred >= 0 AND bytes_transferred <= size_bytes),
  temp_part_path       TEXT,
  updated_at_ms        INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS history_tombstones (
  tombstone_id    TEXT PRIMARY KEY,
  target_event_id TEXT,
  clear_before_ms INTEGER,
  scope           TEXT NOT NULL CHECK (scope IN ('this_device','all_own_devices')),
  created_at_ms   INTEGER NOT NULL,
  CHECK (target_event_id IS NOT NULL OR clear_before_ms IS NOT NULL)
);

-- DB-level defense-in-depth: Guest peers can NEVER have allow_sync_history = 1.
CREATE TRIGGER IF NOT EXISTS trg_perm_no_guest_history_ins
BEFORE INSERT ON peer_permissions
WHEN NEW.allow_sync_history = 1
  AND EXISTS (SELECT 1 FROM peers WHERE peer_id = NEW.peer_id AND role = 'guest')
BEGIN
  SELECT RAISE(ABORT, 'guest peers cannot enable allow_sync_history');
END;

CREATE TRIGGER IF NOT EXISTS trg_perm_no_guest_history_upd
BEFORE UPDATE OF allow_sync_history ON peer_permissions
WHEN NEW.allow_sync_history = 1
  AND EXISTS (SELECT 1 FROM peers WHERE peer_id = NEW.peer_id AND role = 'guest')
BEGIN
  SELECT RAISE(ABORT, 'guest peers cannot enable allow_sync_history');
END;

CREATE TRIGGER IF NOT EXISTS trg_peer_guest_clears_history
BEFORE UPDATE OF role ON peers
WHEN NEW.role = 'guest'
BEGIN
  UPDATE peer_permissions SET allow_sync_history = 0 WHERE peer_id = NEW.peer_id;
END;

CREATE INDEX IF NOT EXISTS idx_events_session   ON transfer_events(session_id, started_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_updated   ON transfer_events(updated_at_ms, event_id);
CREATE INDEX IF NOT EXISTS idx_events_status    ON transfer_events(status);
CREATE INDEX IF NOT EXISTS idx_events_file_name ON transfer_events(file_name COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_sessions_started ON mesh_sessions(started_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_updated ON mesh_sessions(updated_at_ms, session_id);
CREATE INDEX IF NOT EXISTS idx_tombstones_time  ON history_tombstones(created_at_ms, tombstone_id);
";
