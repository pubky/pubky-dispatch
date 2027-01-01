//! What the browser tests run around the page: a small HTTP server on loopback, a relay and
//! the browser.

pub mod browser;
#[path = "../../../../tests/support/loopback_http.rs"]
mod loopback_http;
pub mod relay;

pub use loopback_http::{Answer, Request, listen, respond, serve, start_chunked};
