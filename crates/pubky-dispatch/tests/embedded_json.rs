//! JSON text embedded in a JSON document (Dispatch wire 1.1), read with the features the
//! service's dependencies turn on in `serde_json`: its depth is bounded like the document's.

// Test helpers fail the test on any error.
#![allow(clippy::expect_used)]

use pubky_dispatch_core::{
    http::{ErrorCode, IdentityDelivery, body_cap},
    json::{Doc, OpaqueMember, parse_json_as},
    ops::OpsRequest,
    records::Enrollment,
};
use serde_json::{Value, json};

/// The stack of a Tokio worker thread by default, which the service runs on.
const WORKER_STACK: usize = 2 * 1024 * 1024;

/// A value whose arrays hold a reserved member with such a value as its text, `levels` times.
fn embedded(levels: usize) -> String {
    const ARRAYS: usize = 120;
    let (open, close) = ("[".repeat(ARRAYS), "]".repeat(ARRAYS));
    (0..levels).fold("0".to_owned(), |text, _| {
        let object = json!({ "$serde_json::private::RawValue": text });
        format!("{open}{object}{close}")
    })
}

fn on_a_worker_stack(run: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(WORKER_STACK)
        .spawn(run)
        .expect("a thread")
        .join()
        .expect("no failed check");
}

#[test]
fn test_embedded_json_in_a_request_body_is_a_bad_request() {
    let body = |member: &str, levels| format!("{{\"{member}\":{}}}", embedded(levels)).into_bytes();
    let fits = |body: &[u8], method, path| body.len() <= body_cap(method, path).expect("a call");
    let ops = body("ops", 16);
    assert!(fits(&ops, "POST", "/v1/x/ops"));
    let identity = body("identity", 12);
    assert!(fits(&identity, "PUT", "/v1/x/identity"));
    let enrollment = body("enrollment", 12);
    assert!(fits(&enrollment, "POST", "/v1/enroll"));
    on_a_worker_stack(move || {
        let refusal = OpsRequest::parse(&ops).unwrap_err();
        assert_eq!(refusal.code, ErrorCode::BadRequest);
        assert!(IdentityDelivery::parse(&identity).is_err());
        assert!(Enrollment::from_request(&enrollment, &[1; 32], "https://a.example").is_err());
    });
}

/// An opaque member may hold a reserved name, so there the library's own bound applies.
#[test]
fn test_embedded_json_in_an_opaque_member_is_bounded() {
    const RULES: &[OpaqueMember<'static>] = &[OpaqueMember {
        kind: None,
        member: "metadata",
    }];
    let read = |levels| {
        let text = format!("{{\"body\":{{\"metadata\":{}}}}}", embedded(levels));
        parse_json_as::<Value>(text.as_bytes(), Doc::Message(RULES))
    };
    assert!(read(1).is_ok());
    on_a_worker_stack(move || assert!(read(16).is_err()));
}
