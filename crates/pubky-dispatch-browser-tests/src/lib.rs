//! Tests of the Pubky Dispatch client in a browser. **For tests only**: nothing depends on
//! this crate, and the library itself is empty.
//!
//! - `examples/approval_page.rs`: the page, an app that is approved over a Pubky Auth inbox
//!   (Dispatch wire 3.10.1).
//! - `tests/approval.rs`: serves the page and a relay on loopback, and approves the app with
//!   the real signer.
//!
//! The repository's README says how to build the page and run the test.
