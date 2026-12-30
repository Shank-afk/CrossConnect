//! Parameterized SQLite trust store and 21-day Mesh Session transfer history.

mod history;
mod history_ops;
mod history_rows;
mod history_sync;
pub mod migrations;
mod peers;
#[cfg(test)]
mod tests;
pub mod types;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, OptionalExtension as _, params};

pub use types::{
    BatchApplyReport, ClearResult, HistoryFilter, PruneReport, StoreError, StoreResult,
    StoredMeshSession, StoredPeer, StoredSharedRoot, StoredTransferEvent, decode_participants_json,
    encode_participants_json, now_unix_ms,
};

/// Environment variable overriding the default CrossConnect data directory.
pub const ENV_DATA_DIR: &str = "CROSSCONNECT_DATA_DIR";

/// Canonical SQLite database file name inside the data directory.
pub const DB_FILE_NAME: &str = "crossconnect.sqlite";

/// Thread-safe handle to the parameterized CrossConnect SQLite database.
pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    /// Opens (or creates) `crossconnect.sqlite` at `db_path` with WAL, foreign keys,
    /// busy timeout, and v1 schema migrations applied atomically.
    pub fn open(db_path: &Path) -> StoreResult<Self> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|err| StoreError::DataDir(format!("create data dir failed: {err}")))?;
            set_dir_owner_only(parent);
        }
        let conn = Connection::open(db_path)?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.configure_and_migrate(true)?;
        Ok(store)
    }

    /// Opens an isolated in-memory SQLite store with identical schema and foreign keys.
    pub fn open_in_memory() -> StoreResult<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.configure_and_migrate(false)?;
        Ok(store)
    }

    /// Reads the configured `journal_mode` pragma (used by tests and diagnostics).
    pub fn journal_mode(&self) -> StoreResult<String> {
        let guard = self.lock()?;
        let mode: String = guard.query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
        Ok(mode)
    }

    /// Returns whether `PRAGMA foreign_keys` is enabled (`1`).
    pub fn foreign_keys_enabled(&self) -> StoreResult<bool> {
        let guard = self.lock()?;
        let enabled: i64 = guard.query_row("PRAGMA foreign_keys;", [], |r| r.get(0))?;
        Ok(enabled == 1)
    }

    /// Reads an `app_settings` string value by key.
    pub fn get_setting(&self, key: &str) -> StoreResult<Option<String>> {
        let guard = self.lock()?;
        let value = guard
            .query_row(
                "SELECT value FROM app_settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value)
    }

    /// Upserts an `app_settings` string value.
    pub fn set_setting(&self, key: &str, value: &str) -> StoreResult<()> {
        if key.is_empty() || key.contains('\0') || value.contains('\0') {
            return Err(StoreError::InvalidInput(
                "setting key/value must be non-empty and free of NUL bytes".to_owned(),
            ));
        }
        let guard = self.lock()?;
        guard.execute(
            "INSERT INTO app_settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Deletes an `app_settings` key.
    pub fn delete_setting(&self, key: &str) -> StoreResult<()> {
        let guard = self.lock()?;
        guard.execute("DELETE FROM app_settings WHERE key = ?1", params![key])?;
        Ok(())
    }

    /// Runs an arbitrary read-only query callback for tests verifying DB triggers/constraints.
    #[cfg(test)]
    pub(crate) fn with_conn_for_test<T>(
        &self,
        f: impl FnOnce(&Connection) -> StoreResult<T>,
    ) -> StoreResult<T> {
        let guard = self.lock()?;
        f(&guard)
    }

    fn lock(&self) -> StoreResult<MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| StoreError::LockPoisoned)
    }

    fn configure_and_migrate(&self, expect_wal: bool) -> StoreResult<()> {
        let mut conn = self.lock()?;
        let mode: String = conn.query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))?;
        if expect_wal && !mode.eq_ignore_ascii_case("wal") {
            return Err(StoreError::CorruptData(format!(
                "expected WAL journal mode, got '{mode}'"
            )));
        }
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;",
        )?;
        let tx = conn.transaction()?;
        tx.execute_batch(migrations::MIGRATION_V1_SQL)?;
        let already_applied: bool = tx
            .query_row(
                "SELECT 1 FROM schema_migrations WHERE version = ?1",
                params![migrations::CURRENT_SCHEMA_VERSION],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if !already_applied {
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?1, ?2)",
                params![migrations::CURRENT_SCHEMA_VERSION, now_unix_ms()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}

/// Resolves the active data directory, honoring a non-empty `CROSSCONNECT_DATA_DIR` override.
pub fn resolve_data_dir(default_dir: &str) -> StoreResult<PathBuf> {
    let candidate = match std::env::var(ENV_DATA_DIR) {
        Ok(env_val) if !env_val.trim().is_empty() => env_val.trim().to_owned(),
        _ => default_dir.trim().to_owned(),
    };
    if candidate.is_empty() || candidate.contains('\0') {
        return Err(StoreError::DataDir(
            "data directory must be non-empty and contain no NUL bytes".to_owned(),
        ));
    }
    Ok(PathBuf::from(candidate))
}

#[cfg(unix)]
fn set_dir_owner_only(dir: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn set_dir_owner_only(_dir: &Path) {}
