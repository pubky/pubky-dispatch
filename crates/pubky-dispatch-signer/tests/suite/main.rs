//! Integration tests for `pubky-dispatch-signer`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../common/mod.rs"]
mod common;
#[path = "../common/erasure_setup.rs"]
mod erasure_setup;
#[path = "../common/file_store.rs"]
mod file_store;
#[cfg(feature = "approval-inbox")]
#[path = "../common/relay.rs"]
mod relay;
#[path = "../common/run_due_setup.rs"]
mod run_due_setup;
#[path = "../common/vector_protocol.rs"]
mod vector_protocol;

mod approval;
mod apps;
mod erasure;
mod erasure_wait;
mod expired_recovery;
mod flows;
mod grant_paths;
mod handover;
mod host_guide;
mod key_provider_loss;
mod key_recovery;
mod later_version;
#[cfg(feature = "approval-inbox")]
mod link_approval;
mod one_app;
mod overwrite;
mod records;
mod recovery;
mod renewal;
mod restore;
// Each kind is named only by the test that walks it: a kind no test walks fails the build.
#[deny(dead_code)]
mod restore_matrix;
mod revocation;
mod role;
mod run_due;
mod run_due_steps;
mod settings;
mod store_ownership;
mod vectors;
