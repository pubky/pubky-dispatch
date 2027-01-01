//! The rules the Dispatch applies to its own state: proof states rebuilt byte for byte from
//! `chain.json`'s operations (Dispatch wire 6.5), the per-kind limits and quota (9.3), the
//! `invite_code.delete` rule (6.2), and the key bundle parts an app keeps (6.2, 7.4.12).

// The helpers outside `#[test]` functions read fixed vector files, where a failure is a test
// failure: the workspace's no-panic lints don't apply to them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use pubky_dispatch_core::{
    chain::ProofState,
    http::ErrorCode,
    ops::{
        Limits, List, MAX_DENY, MAX_INVITE_USES, OpKind, Quota, RecordVersion, Refusal, SignedOp,
        StateAfter, StoredPart, check_quota, covers, invite_code_delete, keys_through,
        parts_to_drop, proof_state,
    },
    sig::SignedDoc,
};
use serde_json::Value;

fn vectors(name: &str) -> Value {
    let path = pubky_dispatch_core::spec_vectors_dir().join(name);
    serde_json::from_slice(&std::fs::read(path).expect("vector file")).expect("json")
}

#[test]
fn test_dispatch_rules_state_after_must_fit_the_operation() {
    let chain = vectors("chain.json");
    let item = &chain["items"].as_array().expect("items")[2];
    let signed: SignedDoc = serde_json::from_value(item["item"].clone()).expect("signed op");
    let op = SignedOp::peek(&signed).expect("op");
    assert!(matches!(op.body().kind, OpKind::AppPut { .. }));
    // An app.put given a record's version is a mistake, not a state.
    let wrong = StateAfter::Record(RecordVersion::new(1, 3));
    assert!(proof_state(&op, &wrong).is_err());
}

#[test]
fn test_dispatch_rules_invite_code_delete() {
    assert_eq!(invite_code_delete(true), Ok(ProofState::InviteCodeDelete));
    assert_eq!(
        invite_code_delete(false).expect_err("unknown").code,
        ErrorCode::NotFound
    );
}

fn limit_of(result: Result<(), Refusal>) -> Value {
    let refusal = result.expect_err("refused");
    assert_eq!(refusal.code, ErrorCode::QuotaExceeded);
    refusal.current.expect("current")["limit"].clone()
}

#[test]
fn test_dispatch_rules_record_quota() {
    let limits = Limits {
        max_record_keys: 2,
        record_quota_bytes: 100,
        ..Limits::default()
    };
    let record = |live_keys, stored_bytes, key_live, current_bytes, new_bytes| Quota::Record {
        live_keys,
        stored_bytes,
        key_live,
        current_bytes,
        new_bytes,
    };
    // A new key when the keys are full: record_keys, before the storage quota.
    assert_eq!(
        limit_of(check_quota(&record(2, 100, false, 0, 50), &limits)),
        "record_keys"
    );
    // A write to a live key passes the key limit; one that grows past the quota doesn't.
    assert!(check_quota(&record(2, 90, true, 10, 20), &limits).is_ok());
    assert_eq!(
        limit_of(check_quota(&record(2, 90, true, 10, 21), &limits)),
        "storage"
    );
    // A rewrite that doesn't grow, and a delete, always pass.
    assert!(check_quota(&record(2, 200, true, 50, 50), &limits).is_ok());
    assert!(check_quota(&record(2, 200, true, 50, 0), &limits).is_ok());
    // A deleted key written again counts as a new key.
    assert_eq!(
        limit_of(check_quota(&record(2, 0, false, 0, 1), &limits)),
        "record_keys"
    );
}

#[test]
fn test_dispatch_rules_list_and_invite_quota() {
    let limits = Limits {
        max_kept_peers: 1,
        max_reply_peers: 2,
        max_invite_codes: 1,
        ..Limits::default()
    };
    for (list, name, cap) in [
        (List::KeptPeers, "kept_peers", 1),
        (List::ReplyPeers, "reply_peers", 2),
        (List::Deny, "deny", MAX_DENY),
    ] {
        let quota = |entries, present| Quota::List {
            list,
            entries,
            present,
        };
        assert_eq!(limit_of(check_quota(&quota(cap, false), &limits)), name);
        assert!(
            check_quota(&quota(cap, true), &limits).is_ok(),
            "already there"
        );
        assert!(check_quota(&quota(cap - 1, false), &limits).is_ok());
    }
    assert_eq!(
        limit_of(check_quota(
            &Quota::InviteCode {
                live: 1,
                held: false
            },
            &limits
        )),
        "invite_codes"
    );
    assert!(
        check_quota(
            &Quota::InviteCode {
                live: 1,
                held: true
            },
            &limits
        )
        .is_ok()
    );
    // The defaults are the wire format's, the claim limits the core's own.
    assert_eq!(
        Limits::default().claims,
        pubky_dispatch_core::claims::ClaimLimits::default()
    );
    assert_eq!(Limits::default().max_invite_codes, 1_000);
    assert_eq!(Limits::default().max_invite_uses, MAX_INVITE_USES);
}

fn part(first_epoch: u64, last_epoch: u64, seq: u64) -> StoredPart {
    StoredPart {
        first_epoch,
        last_epoch,
        seq,
    }
}

#[test]
fn test_dispatch_rules_keys_through() {
    // Listed at epoch 1, two parts passed, a gap-free run to 3.
    let parts = [part(2, 2, 10), part(3, 3, 11)];
    assert_eq!(keys_through(Some(1), &parts, 11), Some(3));
    // The second part not passed yet.
    assert_eq!(keys_through(Some(1), &parts, 10), Some(2));
    // A part after a gap doesn't raise it until the gap is filled.
    assert_eq!(keys_through(Some(1), &[part(3, 4, 10)], 10), Some(1));
    assert_eq!(
        keys_through(Some(1), &[part(3, 4, 10), part(2, 2, 12)], 12),
        Some(4),
        "the gap filled later raises it through the earlier part"
    );
    // Unknown: only a part from epoch 1 makes it known.
    assert_eq!(keys_through(None, &[part(2, 3, 10)], 10), None);
    assert_eq!(keys_through(None, &[part(1, 3, 10)], 10), Some(3));
}

#[test]
fn test_dispatch_rules_parts_to_drop_and_cover() {
    let parts = [part(1, 2, 10), part(3, 3, 11), part(4, 5, 20)];
    // Passed by the cursor and covered by keys_through: the first two go.
    assert_eq!(parts_to_drop(&parts, 15, Some(3), false), vec![0, 1]);
    // Not covered yet, or not passed: they stay.
    assert_eq!(parts_to_drop(&parts, 15, Some(2), false), vec![0]);
    assert_eq!(
        parts_to_drop(&parts, 9, Some(5), false),
        Vec::<usize>::new()
    );
    // A pending full-bundle request, or unknown keys_through, keeps every part.
    assert!(parts_to_drop(&parts, 30, Some(5), true).is_empty());
    assert!(parts_to_drop(&parts, 30, None, false).is_empty());
    assert!(covers(&parts, 5));
    assert!(!covers(&parts, 6));
    assert!(!covers(&[part(2, 5, 1)], 5), "epoch 1 missing");
}
