//! Integration tests for `pubky-dispatch-client`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod host_guide;
mod protocol_api;
#[cfg(all(feature = "http", feature = "test-support"))]
mod response_headers;
#[cfg(feature = "test-support")]
mod scripted_account_binding;
mod scripted_apps;
mod scripted_dispatch;
mod scripted_marks;
mod vectors;
