//! CrossConnect core engine composition root and FRB v2 facade.

pub mod api;
pub mod api_impl;
pub mod api_types;
pub mod authz;
pub mod ffi_bridge;
// `frb_generated.rs` is overwritten by `flutter_rust_bridge_codegen` and emits
// `.unwrap()` in generated SSE encode/decode helpers. `app/flutter_rust_bridge.yaml`
// sets `add_mod_to_lib: false`, so this module-level allow survives regeneration.
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod frb_generated; /* AUTO INJECTED BY flutter_rust_bridge. This line may not be accurate, and you can change it according to your needs. */
pub mod runtime;
pub mod runtime_addr;
mod runtime_dto;
mod runtime_identity;
mod runtime_mdns;
mod runtime_ops;
pub mod runtime_pairing;
mod runtime_pairing_init;
mod runtime_sessions;
#[cfg(test)]
mod runtime_tests;
pub mod store;
pub mod telemetry;
