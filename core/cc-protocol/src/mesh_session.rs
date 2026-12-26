//! Pure Mesh Session lifecycle tracker with 600 s empty-peer close grace timer.

/// Grace period keeping a Mesh Session open after the last peer disconnects (600 seconds).
pub const MESH_SESSION_CLOSE_GRACE_MS: u64 = 600_000;

/// Lifecycle state of the logical Mesh Session.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum MeshSessionState {
    /// No active session.
    #[default]
    Closed,
    /// Session open (either with connected peers or waiting on the 600 s grace timer).
    Open {
        session_id: String,
        started_at_ms: u64,
        active_peers: u32,
        last_peer_left_at_ms: Option<u64>,
    },
}

/// Closed-session metadata emitted when the 600 s empty-peer grace timer expires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshSessionClosed {
    pub session_id: String,
    pub ended_at_ms: u64,
}

/// Event emitted by [`MeshSessionTracker`] transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshSessionEvent {
    NoOp,
    Opened {
        session_id: String,
        started_at_ms: u64,
    },
    Rejoined {
        session_id: String,
    },
    PeerAdded {
        session_id: String,
        active_peers: u32,
    },
    PeerRemoved {
        session_id: String,
        active_peers: u32,
    },
    GraceStarted {
        session_id: String,
        close_at_ms: u64,
    },
    Rotated {
        closed: MeshSessionClosed,
        opened_session_id: String,
        started_at_ms: u64,
    },
}

/// Pure Mesh Session lifecycle tracker with 600 s empty-peer close grace timer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MeshSessionTracker {
    state: MeshSessionState,
}

impl MeshSessionTracker {
    /// Creates a tracker starting in [`MeshSessionState::Closed`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: MeshSessionState::Closed,
        }
    }

    /// Restores an open session that is still inside its empty-peer grace window.
    #[must_use]
    pub const fn restore_open_grace(
        session_id: String,
        started_at_ms: u64,
        last_peer_left_at_ms: u64,
    ) -> Self {
        Self {
            state: MeshSessionState::Open {
                session_id,
                started_at_ms,
                active_peers: 0,
                last_peer_left_at_ms: Some(last_peer_left_at_ms),
            },
        }
    }

    /// Returns the current session state.
    #[must_use]
    pub const fn state(&self) -> &MeshSessionState {
        &self.state
    }

    /// Handles a peer connection at `now_ms`.
    pub fn on_peer_connected(
        &mut self,
        now_ms: u64,
        new_session_id: impl FnOnce() -> String,
    ) -> MeshSessionEvent {
        match &mut self.state {
            MeshSessionState::Closed => {
                let session_id = new_session_id();
                self.state = MeshSessionState::Open {
                    session_id: session_id.clone(),
                    started_at_ms: now_ms,
                    active_peers: 1,
                    last_peer_left_at_ms: None,
                };
                MeshSessionEvent::Opened {
                    session_id,
                    started_at_ms: now_ms,
                }
            }
            MeshSessionState::Open {
                session_id,
                active_peers,
                last_peer_left_at_ms,
                ..
            } => {
                if let Some(left_ms) = *last_peer_left_at_ms {
                    if now_ms.saturating_sub(left_ms) >= MESH_SESSION_CLOSE_GRACE_MS {
                        let closed = MeshSessionClosed {
                            session_id: session_id.clone(),
                            ended_at_ms: left_ms.saturating_add(MESH_SESSION_CLOSE_GRACE_MS),
                        };
                        let opened_session_id = new_session_id();
                        self.state = MeshSessionState::Open {
                            session_id: opened_session_id.clone(),
                            started_at_ms: now_ms,
                            active_peers: 1,
                            last_peer_left_at_ms: None,
                        };
                        return MeshSessionEvent::Rotated {
                            closed,
                            opened_session_id,
                            started_at_ms: now_ms,
                        };
                    }
                    *last_peer_left_at_ms = None;
                    *active_peers = active_peers.saturating_add(1);
                    return MeshSessionEvent::Rejoined {
                        session_id: session_id.clone(),
                    };
                }
                *active_peers = active_peers.saturating_add(1);
                MeshSessionEvent::PeerAdded {
                    session_id: session_id.clone(),
                    active_peers: *active_peers,
                }
            }
        }
    }

    /// Handles a peer disconnection at `now_ms`.
    pub fn on_peer_disconnected(&mut self, now_ms: u64) -> MeshSessionEvent {
        match &mut self.state {
            MeshSessionState::Closed => MeshSessionEvent::NoOp,
            MeshSessionState::Open {
                session_id,
                active_peers,
                last_peer_left_at_ms,
                ..
            } => {
                if *active_peers == 0 {
                    return MeshSessionEvent::NoOp;
                }
                *active_peers -= 1;
                if *active_peers == 0 {
                    *last_peer_left_at_ms = Some(now_ms);
                    MeshSessionEvent::GraceStarted {
                        session_id: session_id.clone(),
                        close_at_ms: now_ms.saturating_add(MESH_SESSION_CLOSE_GRACE_MS),
                    }
                } else {
                    MeshSessionEvent::PeerRemoved {
                        session_id: session_id.clone(),
                        active_peers: *active_peers,
                    }
                }
            }
        }
    }

    /// Closes the session if the 600 s empty-peer grace period has elapsed.
    pub fn tick(&mut self, now_ms: u64) -> Option<MeshSessionClosed> {
        let should_close = match &self.state {
            MeshSessionState::Open {
                session_id,
                active_peers: 0,
                last_peer_left_at_ms: Some(left_ms),
                ..
            } if now_ms.saturating_sub(*left_ms) >= MESH_SESSION_CLOSE_GRACE_MS => {
                Some(MeshSessionClosed {
                    session_id: session_id.clone(),
                    ended_at_ms: left_ms.saturating_add(MESH_SESSION_CLOSE_GRACE_MS),
                })
            }
            _ => None,
        };
        if should_close.is_some() {
            self.state = MeshSessionState::Closed;
        }
        should_close
    }
}
