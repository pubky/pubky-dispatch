//! Tests of the Pubky Dispatch client in a browser. **For tests only**: nothing depends on
//! this crate, and the library itself is empty.
//!
//! - `examples/approval_page.rs`: the page, an app that is approved over a Pubky Auth inbox
//!   (Dispatch wire 3.10.1).
//! - `tests/approval.rs`: serves the page and a relay on loopback, and approves the app with
//!   the real signer.
//!
//! Build the page for `wasm32-unknown-unknown` and run `wasm-bindgen --target web` on it. Then
//! set `PUBKY_DISPATCH_BROWSER_TEST_DIR` to the output folder and `PUBKY_DISPATCH_TEST_CHROME`
//! to a Chrome binary. Without the folder, the test is skipped.
