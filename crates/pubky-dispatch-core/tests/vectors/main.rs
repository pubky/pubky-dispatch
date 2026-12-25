//! The Dispatch's test vectors (`spec/vectors/`): one test per vector file.
//!
//! Each test reads its file from the spec, never a copy, and rebuilds every deterministic
//! value byte for byte from the fixed keys, and refuses every rejection case for its rule.
//! The scopes, message kinds and collections in the files are a protocol's sample data,
//! which these tests read from the files and treat as opaque strings.

// The helpers outside `#[test]` functions read fixed vector files, where a failure is a test
// failure: the workspace's no-panic lints don't apply to them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
mod generation;

mod admission;
mod chain;
mod claims;
mod documents;
mod encoding;
mod envelopes;
mod export;
mod history;
mod http;
mod identifiers;
mod keys;
mod operations;
mod record_current;
mod sealed;
mod signatures;

#[test]
fn test_spec_vectors_dir_holds_the_vectors() {
    let dir = pubky_dispatch_core::spec_vectors_dir();
    assert!(dir.join("keys.json").is_file(), "{}", dir.display());
    assert!(dir.join("README.md").is_file());
}
