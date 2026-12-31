//! CrossConnect core engine composition root and FRB v2 facade.

pub mod api;
pub mod api_impl;
pub mod api_phase2_clip_kvm;
pub mod api_phase2_files;
pub mod api_phase2_history;
pub mod api_phase3;
pub mod api_types;
pub mod api_types_phase2;
pub mod api_types_phase3;
pub mod audio_clock;
pub mod audio_codec;
pub mod audio_ctrl;
pub mod audio_io;
pub mod audio_jitter;
pub mod audio_router;
pub mod authz;
pub mod clipboard_service;
pub mod ffi_bridge;
pub mod ffi_bridge_edge;
pub mod ffi_bridge_phase2;
pub mod ffi_bridge_phase3;
// `frb_generated.rs` is overwritten by `flutter_rust_bridge_codegen` and emits
// `.unwrap()` in generated SSE encode/decode helpers. `app/flutter_rust_bridge.yaml`
// sets `add_mod_to_lib: false`, so this module-level allow survives regeneration.
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod frb_generated; /* AUTO INJECTED BY flutter_rust_bridge. This line may not be accurate, and you can change it according to your needs. */
pub mod gamepad_ojd;
pub mod gamepad_ojd_proto;
pub mod gamepad_router;
pub mod history_sync_service;
pub mod kvm_io;
pub mod kvm_router;
pub mod kvm_types;
pub mod peripheral_io;
#[cfg(test)]
mod phase2_audit_tests;
#[cfg(test)]
mod phase2_review_tests;
#[cfg(test)]
mod phase2_tests;
#[cfg(test)]
mod phase3_tests;
pub mod runtime;
pub mod runtime_addr;
mod runtime_dispatch;
mod runtime_dto;
mod runtime_identity;
mod runtime_mdns;
mod runtime_ops;
pub mod runtime_pairing;
mod runtime_pairing_init;
mod runtime_reconnect;
mod runtime_sessions;
#[cfg(test)]
mod runtime_tests;
pub mod storage_client;
mod storage_client_dl;
pub mod storage_service;
mod storage_service_xfer;
pub mod store;
pub mod telemetry;
pub mod transfer_bulk;
pub mod transfer_mgr;
