//! Global `cc-core` runtime orchestrator (owned by Kotlin FGS on Android or Swift app on macOS).

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, RwLock, mpsc};
use std::time::Instant;

use cc_net::discovery::MdnsAdvertisement;
use cc_net::tls::TlsPinCache;
use cc_net::transport::{AppTransport, configured_quic_port};
use cc_protocol::identity::PeerId;
use cc_protocol::state::{MeshSessionState, MeshSessionTracker};
use tokio::runtime::Runtime as TokioRuntime;
use tokio::sync::{Mutex as AsyncMutex, broadcast, watch};
use tracing::{info, warn};

use crate::api_types::{NearbyPeerDto, PeerSummaryDto, RuntimeSnapshotDto};
use crate::clipboard_service::ClipboardService;
use crate::kvm_router::KvmRouter;
use crate::runtime_dto::seed_default_own_roots_once;
use crate::runtime_identity::{load_or_create_identity, sanitize_name};
use crate::runtime_pairing::PairingState;
use crate::runtime_pairing_init::{default_bind_ip, pairing_status_dto};
use crate::runtime_sessions::LivePeerState;
use crate::store::{DB_FILE_NAME, Store, now_unix_ms, resolve_data_dir};
use crate::telemetry::init_telemetry;
use crate::transfer_mgr::TransferManager;

pub(crate) use crate::runtime_dto::permission_snapshot_dto;

pub(crate) const SETTING_DISPLAY_NAME: &str = "display_name";
pub(crate) const SETTING_ONBOARDING_DONE: &str = "onboarding_completed";

/// Configuration for creating a [`CoreRuntime`].
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    /// Default data directory when `CROSSCONNECT_DATA_DIR` is unset.
    pub data_dir: String,
    /// Fallback friendly device name before user edits it.
    pub default_display_name: String,
    /// Bind IP (defaults to `0.0.0.0`; loopback in unit tests).
    pub bind_ip: IpAddr,
    /// Preferred UDP port (`None` reads `CC_QUIC_PORT` / default `48900`).
    pub preferred_port: Option<u16>,
    /// Whether to start LAN mDNS advertising/browsing (disabled in loopback tests).
    pub enable_mdns: bool,
}

/// Orchestrates SQLite trust store, `AppTransport`, `PairingEndpoint`, mDNS,
/// Mesh Session tracking, 21-day retention pruning, and control-plane UI events.
pub struct CoreRuntime {
    pub(crate) tokio_handle: tokio::runtime::Handle,
    tokio_rt: StdMutex<Option<TokioRuntime>>,
    pub(crate) data_dir: PathBuf,
    pub(crate) store: Arc<Store>,
    pub(crate) transport: Arc<AppTransport>,
    pub(crate) bind_ip: IpAddr,
    pub(crate) quic_port: u16,
    pub(crate) using_ephemeral_identity: bool,
    pub(crate) identity_restart_required: AtomicBool,
    pub(crate) display_name: RwLock<String>,
    pub(crate) trust_lock: StdMutex<()>,
    pub(crate) active_peers: StdMutex<HashMap<PeerId, LivePeerState>>,
    pub(crate) session_tracker: StdMutex<MeshSessionTracker>,
    pub(crate) nearby_peers: StdMutex<HashMap<String, NearbyPeerDto>>,
    pub(crate) last_reconnect_attempt: StdMutex<HashMap<PeerId, Instant>>,
    pub(crate) mdns_adv_tx: StdMutex<Option<mpsc::Sender<MdnsAdvertisement>>>,
    pub(crate) mdns_thread: StdMutex<Option<std::thread::JoinHandle<()>>>,
    pub(crate) discovery_warning: RwLock<Option<String>>,
    pub(crate) pairing_open: AtomicBool,
    pub(crate) active_pair_port: AtomicU16,
    pub(crate) pairing: Arc<AsyncMutex<PairingState>>,
    pub(crate) storage: Arc<cc_platform::FsStorageProvider>,
    pub(crate) transfer_mgr: Arc<TransferManager>,
    pub(crate) clipboard_svc: Arc<ClipboardService>,
    pub(crate) kvm_router: Arc<KvmRouter>,
    events_tx: broadcast::Sender<()>,
    shutdown_tx: watch::Sender<bool>,
}

static GLOBAL_RUNTIME: StdMutex<Option<Arc<CoreRuntime>>> = StdMutex::new(None);
static GLOBAL_INIT_LOCK: StdMutex<()> = StdMutex::new(());
static GLOBAL_BOOTSTRAP: OnceLock<StdMutex<Option<(String, String)>>> = OnceLock::new();

/// Stores host-supplied bootstrap defaults (called from Swift/Kotlin before Dart attaches).
pub fn set_host_bootstrap(data_dir: String, default_display_name: String) {
    let lock = GLOBAL_BOOTSTRAP.get_or_init(|| StdMutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = Some((data_dir, default_display_name));
    }
}

/// Returns the active global [`CoreRuntime`], if initialized.
#[must_use]
pub fn global_runtime() -> Option<Arc<CoreRuntime>> {
    GLOBAL_RUNTIME.lock().ok().and_then(|g| g.clone())
}

/// Initializes (or reuses) the process-wide [`CoreRuntime`] atomically.
pub fn init_global_runtime(data_dir: &str, default_name: &str) -> Result<Arc<CoreRuntime>, String> {
    if let Some(existing) = global_runtime() {
        return Ok(existing);
    }
    let _init_guard = GLOBAL_INIT_LOCK
        .lock()
        .map_err(|_| "runtime init lock poisoned".to_owned())?;
    if let Some(existing) = global_runtime() {
        return Ok(existing);
    }
    let (resolved_dir, resolved_name) = if data_dir.trim().is_empty() {
        GLOBAL_BOOTSTRAP
            .get()
            .and_then(|m| m.lock().ok().and_then(|g| g.clone()))
            .unwrap_or_else(|| (data_dir.to_owned(), default_name.to_owned()))
    } else {
        (data_dir.to_owned(), default_name.to_owned())
    };
    let rt = CoreRuntime::start(RuntimeConfig {
        data_dir: resolved_dir,
        default_display_name: resolved_name,
        bind_ip: default_bind_ip(),
        preferred_port: None,
        enable_mdns: true,
    })?;
    if let Ok(mut guard) = GLOBAL_RUNTIME.lock() {
        *guard = Some(rt.clone());
    }
    Ok(rt)
}

/// Stops and clears the global [`CoreRuntime`], serialized with initialization.
pub fn shutdown_global_runtime() {
    let _init_guard = GLOBAL_INIT_LOCK.lock();
    let existing = GLOBAL_RUNTIME.lock().ok().and_then(|mut g| g.take());
    if let Some(rt) = existing {
        rt.shutdown();
    }
}

impl CoreRuntime {
    /// Starts a new [`CoreRuntime`] with SQLite persistence, pinned TLS, accept loops, and pruning.
    pub fn start(cfg: RuntimeConfig) -> Result<Arc<Self>, String> {
        let _level = init_telemetry();
        let data_dir = resolve_data_dir(&cfg.data_dir).map_err(|e| e.to_string())?;
        let db_path = data_dir.join(DB_FILE_NAME);
        let store = Arc::new(Store::open(&db_path).map_err(|e| e.to_string())?);

        let startup_now = now_unix_ms();
        let initial_tracker = match store.reconcile_open_mesh_sessions(startup_now) {
            Ok(Some(resumed)) => {
                let started_ms = u64::try_from(resumed.started_at_ms).unwrap_or(0);
                let left_ms = u64::try_from(
                    resumed
                        .last_peer_left_at_ms
                        .unwrap_or(resumed.updated_at_ms),
                )
                .unwrap_or(0);
                MeshSessionTracker::restore_open_grace(resumed.session_id, started_ms, left_ms)
            }
            Ok(None) => MeshSessionTracker::new(),
            Err(err) => {
                warn!(
                    subsystem = "history",
                    event = "reconcile_sessions_failed",
                    "failed to reconcile open mesh sessions at startup"
                );
                let _ = err;
                MeshSessionTracker::new()
            }
        };

        // Run 21-day retention pruning at startup after closing stale open sessions.
        if let Ok(report) = store.prune_expired(startup_now) {
            info!(
                subsystem = "history",
                event = "startup_prune",
                pruned_events = report.pruned_events as u64,
                pruned_sessions = report.pruned_sessions as u64,
                pruned_tombstones = report.pruned_tombstones as u64,
                "pruned expired history records"
            );
        }

        let (identity, using_ephemeral) = load_or_create_identity(&store)?;
        let pins = TlsPinCache::new();
        for (peer_id, cert_hash) in store.load_pin_entries().map_err(|e| e.to_string())? {
            pins.upsert(peer_id, cert_hash).map_err(|e| e.to_string())?;
        }

        let tokio_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("cc-core")
            .build()
            .map_err(|e| format!("failed to build tokio runtime: {e}"))?;

        let preferred_port = cfg.preferred_port.unwrap_or_else(configured_quic_port);
        let _enter = tokio_rt.enter();
        let transport = Arc::new(
            AppTransport::bind(cfg.bind_ip, preferred_port, identity, pins)
                .map_err(|e| e.to_string())?,
        );
        let quic_port = transport.local_addr().map_err(|e| e.to_string())?.port();
        let initial_name = store
            .get_setting(SETTING_DISPLAY_NAME)
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| sanitize_name(&cfg.default_display_name));

        let (events_tx, _) = broadcast::channel(64);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let canonical_data_dir = std::fs::canonicalize(&data_dir).unwrap_or(data_dir);
        let storage = Arc::new(cc_platform::FsStorageProvider::new(
            canonical_data_dir.clone(),
        ));
        seed_default_own_roots_once(&store, &storage);

        let tokio_handle = tokio_rt.handle().clone();
        let rt = Arc::new(Self {
            tokio_handle,
            tokio_rt: StdMutex::new(Some(tokio_rt)),
            data_dir: canonical_data_dir,
            store,
            transport,
            bind_ip: cfg.bind_ip,
            quic_port,
            using_ephemeral_identity: using_ephemeral,
            identity_restart_required: AtomicBool::new(false),
            display_name: RwLock::new(initial_name),
            trust_lock: StdMutex::new(()),
            active_peers: StdMutex::new(HashMap::new()),
            session_tracker: StdMutex::new(initial_tracker),
            nearby_peers: StdMutex::new(HashMap::new()),
            last_reconnect_attempt: StdMutex::new(HashMap::new()),
            mdns_adv_tx: StdMutex::new(None),
            mdns_thread: StdMutex::new(None),
            discovery_warning: RwLock::new(None),
            pairing_open: AtomicBool::new(false),
            active_pair_port: AtomicU16::new(0),
            pairing: Arc::new(AsyncMutex::new(PairingState::new())),
            storage,
            transfer_mgr: Arc::new(TransferManager::new()),
            clipboard_svc: Arc::new(ClipboardService::new()),
            kvm_router: Arc::new(KvmRouter::new()),
            events_tx,
            shutdown_tx,
        });

        rt.spawn_app_accept_loop(shutdown_rx.clone());
        rt.spawn_housekeeping_loop(shutdown_rx.clone());
        rt.spawn_auto_reconnect_loop(shutdown_rx.clone());
        if cfg.enable_mdns {
            rt.start_mdns(shutdown_rx);
        }
        Ok(rt)
    }

    /// Returns the local QUIC UDP port bound by `AppTransport`.
    #[must_use]
    pub const fn quic_port(&self) -> u16 {
        self.quic_port
    }

    /// Returns the local device `PeerId`.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.transport.identity().peer_id()
    }

    /// Subscribes to change notifications for control-plane snapshots.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<()> {
        self.events_tx.subscribe()
    }

    /// Subscribes to the runtime shutdown signal.
    #[must_use]
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    /// Returns a complete control-plane [`RuntimeSnapshotDto`].
    pub async fn snapshot(&self) -> Result<RuntimeSnapshotDto, String> {
        let peers = self.store.list_peers().map_err(|e| e.to_string())?;
        let paired: Vec<PeerSummaryDto> = peers.into_iter().map(|p| self.peer_to_dto(p)).collect();
        let nearby: Vec<NearbyPeerDto> = self
            .nearby_peers
            .lock()
            .map_or_else(|_| Vec::new(), |m| m.values().cloned().collect());
        let active_session_id = self
            .session_tracker
            .lock()
            .ok()
            .and_then(|t| match t.state() {
                MeshSessionState::Open { session_id, .. } => Some(session_id.clone()),
                MeshSessionState::Closed => None,
            });
        let (pairing, pending_pair) = {
            let guard = self.pairing.lock().await;
            (
                pairing_status_dto(&guard).await,
                guard.current_pending_dto(),
            )
        };
        let permissions = permission_snapshot_dto();
        let discovery_warning = self.discovery_warning.read().ok().and_then(|g| g.clone());
        Ok(RuntimeSnapshotDto {
            local: self.local_device_dto(),
            nearby,
            paired,
            active_session_id,
            pairing,
            pending_pair,
            permissions,
            discovery_warning,
        })
    }

    /// Returns whether any peers are paired or currently online.
    #[must_use]
    pub fn has_paired_or_active_peers(&self) -> bool {
        let has_paired = self.store.list_peers().is_ok_and(|p| !p.is_empty());
        let has_active = self.active_peers.lock().is_ok_and(|m| !m.is_empty());
        has_paired || has_active
    }

    /// Exposes the underlying [`Store`] for integration tests.
    #[cfg(test)]
    #[must_use]
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Exposes the active Tokio runtime handle for sync FRB/test callers.
    #[must_use]
    pub const fn tokio_handle(&self) -> &tokio::runtime::Handle {
        &self.tokio_handle
    }

    /// Triggers graceful shutdown of pairing, accept loops, QUIC endpoints, and mDNS thread.
    pub fn shutdown(&self) {
        self.kvm_router
            .trigger_local_panic("Runtime shutting down.");
        let _ = self.shutdown_tx.send(true);
        self.set_pairing_window_state(false, 0);
        let rt_opt = self.tokio_rt.lock().ok().and_then(|mut g| g.take());
        let mdns_opt = self.mdns_thread.lock().ok().and_then(|mut g| g.take());
        let in_async = tokio::runtime::Handle::try_current().is_ok();
        if let Some(tokio_rt) = rt_opt {
            if in_async {
                if let Ok(mut guard) = self.pairing.try_lock() {
                    guard.clear_pending();
                    guard.abort_initiators();
                    guard.stop_endpoint();
                }
                self.transport.close();
                tokio_rt.shutdown_background();
            } else {
                let pairing = self.pairing.clone();
                tokio_rt.block_on(async {
                    let mut guard = pairing.lock().await;
                    guard.clear_pending();
                    guard.abort_initiators();
                    guard.stop_endpoint();
                    guard.coordinator.cancel().await;
                });
                self.transport.close();
                drop(tokio_rt);
            }
        } else {
            self.transport.close();
        }
        if !in_async && let Some(join) = mdns_opt {
            let _ = join.join();
        }
    }

    pub(crate) fn current_display_name(&self) -> String {
        self.display_name
            .read()
            .map_or_else(|_| "CrossConnect".to_owned(), |g| g.clone())
    }

    pub(crate) fn notify_changed(&self) {
        let _ = self.events_tx.send(());
    }
}

impl Drop for CoreRuntime {
    fn drop(&mut self) {
        if let Some(rt) = self.tokio_rt.get_mut().ok().and_then(Option::take)
            && tokio::runtime::Handle::try_current().is_ok()
        {
            rt.shutdown_background();
        }
    }
}
