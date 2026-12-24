//! `POST /v1/{id}/inbox` (Dispatch wire 7.4.3) on `chain.json`'s account: an append from bob's
//! shop, admitted, listed in the Dispatch's copy of bob's `identity.json`, its entry in the
//! wallet's feed; the checks in their order, the rates and flags, the quotas, an invite
//! code's use, and an own app's append.
//!
//! Set `PUBKY_DISPATCH_TEST_DATABASE_URL` to run them; see `store::testing`.

// Test helpers fail the test on any error.
#![allow(clippy::expect_used, clippy::panic)]

mod support;

use pubky_dispatch::{
    http::{DispatchRequest, DispatchResponse, Handler},
    limits::Limits,
};
use pubky_dispatch_core::{
    admission::PeerReason,
    chain::ServiceTransition,
    enc::{b64, pubky_id, unb64, zbase32_encode},
    envelope::{Recipient, seal},
    http::{self as wire_http, RequestHeaders, RequestTarget, header},
    ident::invite_code_hash,
    keys::{AppKeys, IdentityKey},
    ops::{InviteCodePut, OpKind, OpsRequest, Position, sign_batch},
    records::{AppCert, AppCertBody, IdentityBody, IdentityDoc, ListedApp},
    sig::SignedDoc,
    time::rfc3339_seconds,
};
use serde_json::{Value, json};
use sqlx::Connection;
use support::*;

fn alice_id() -> String {
    alice(&vectors("keys.json"))["pubky_id"]
        .as_str()
        .expect("id")
        .to_string()
}

fn at() -> String {
    item_time(chain_item(&vectors("chain.json"), 9))
}

fn body(answer: &DispatchResponse) -> Value {
    serde_json::from_slice(&answer.body)
        .unwrap_or_else(|_| panic!("json: {}", String::from_utf8_lossy(&answer.body)))
}

fn code_of(answer: &DispatchResponse) -> (u16, Value) {
    (answer.status, body(answer)["code"].clone())
}

fn doc(name: &str) -> SignedDoc {
    serde_json::from_value(named(&vectors("documents.json")["documents"], name)["signed"].clone())
        .expect("document")
}

/// An envelope for alice's wallet's receive key, of `byte` repeated.
fn to_wallet(byte: u8, notify: bool) -> Vec<u8> {
    let keys = vectors("keys.json");
    let public: [u8; 32] = unb64(
        app(&keys, "wallet")["receive_key"]["public"]
            .as_str()
            .expect("public"),
    )
    .expect("b64")
    .try_into()
    .expect("32");
    seal(
        &hex32(&alice(&keys)["public_hex"]),
        &[Recipient::new(public)],
        &[byte; 100],
        notify,
    )
    .expect("seal")
}

async fn sql_value(replay: &Replay, query: &str) -> i64 {
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    sqlx::query_scalar(query)
        .bind(alice_id())
        .fetch_one(&mut conn)
        .await
        .expect("value")
}

async fn apps_version(replay: &Replay) -> i64 {
    sql_value(replay, "SELECT apps_version FROM accounts WHERE id = $1").await
}

/// An append from bob's shop, with the invite code `code` if given.
async fn from_shop(
    replay: &Replay,
    envelope: Vec<u8>,
    apps_version: Option<i64>,
    code: Option<&str>,
) -> DispatchResponse {
    let query = apps_version.map_or(String::new(), |v| format!("?apps_version={v}"));
    let path = format!("/v1/{}/inbox{query}", alice_id());
    let request = other_request("shop", ORIGIN, "POST", &path, envelope, code, ms(&at()));
    replay.service.handle(request).await
}

/// A batch of `op` from alice's wallet.
async fn wallet_op(replay: &Replay, op: OpKind, batch: u8, cursor: Option<Position>) {
    let keys = vectors("keys.json");
    let wallet = app(&keys, "wallet");
    let ops = match op {
        OpKind::ReceiveKeyPut { .. } => unreachable!(),
        op => sign_batch(
            &AppKeys::from_secrets(
                hex32(&wallet["signing_secret_hex"]),
                hex32(&wallet["bundle_secret_hex"]),
            ),
            &hex32(&alice(&keys)["public_hex"]),
            Some(
                pubky_dispatch_core::enc::app_id_decode(wallet["app_id"].as_str().expect("id"))
                    .expect("app id"),
            ),
            1,
            [batch; 16],
            vec![(Vec::new(), op)],
        )
        .expect("batch"),
    };
    let path = format!("/v1/{}/ops", alice_id());
    let answer = replay
        .service
        .handle(app_request(
            wallet,
            "POST",
            &path,
            OpsRequest::new(&ops, cursor).to_json(),
            ms(&at()),
        ))
        .await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
}

async fn move_wallet_cursor(replay: &Replay, seq: u64) {
    let keys = vectors("keys.json");
    let path = format!("/v1/{}/ops", alice_id());
    let cursor = OpsRequest::new(&[], Some(Position { generation: 1, seq })).to_json();
    let answer = replay
        .service
        .handle(app_request(
            app(&keys, "wallet"),
            "POST",
            &path,
            cursor,
            ms(&at()),
        ))
        .await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
}

/// alice's account after `chain.json`, with bob a kept peer and his `identity.json` version 1
/// held, delivered by his shop.
async fn with_bob(replay: &Replay) {
    replay_chain_through_revoke(replay).await;
    keep_bob(replay).await;
}

async fn keep_bob(replay: &Replay) {
    wallet_op(
        replay,
        OpKind::AllowPut {
            pubky: hex32(&bob()["public_hex"]),
            reason: PeerReason::Kept,
        },
        61,
        None,
    )
    .await;
    deliver_bob(replay).await;
}

async fn deliver_bob(replay: &Replay) {
    let path = format!("/v1/{}/peers", alice_id());
    let body = serde_json::to_vec(&doc("bob identity.json")).expect("body");
    let request = other_request("shop", ORIGIN, "PUT", &path, body, None, ms(&at()));
    let answer = replay.service.handle(request).await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
}

fn bob() -> Value {
    vectors("keys.json")["identities"]
        .as_array()
        .expect("identities")
        .iter()
        .find(|identity| identity["name"] == "bob")
        .cloned()
        .expect("bob")
}

async fn feed(replay: &Replay, after: &str) -> Value {
    let keys = vectors("keys.json");
    let path = format!("/v1/{}/feed?after={after}", alice_id());
    let request = app_request(app(&keys, "wallet"), "GET", &path, Vec::new(), ms(&at()));
    let sent = Sent::of(&request);
    let answer = replay.service.handle(request).await;
    assert_eq!(answer.status, 200);
    assert!(signed_with(&answer, &service_public(replay), &sent));
    body(&answer)
}

#[tokio::test]
async fn test_inbox_append_reaches_its_target_and_goes_once_read() {
    let Some(replay) = replay().await else { return };
    with_bob(&replay).await;
    let version = apps_version(&replay).await;
    let envelope = to_wallet(1, false);
    let answer = from_shop(&replay, envelope.clone(), Some(version), None).await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    // No head to another identity's app; its identity's held version as known_version.
    assert!(header_text(&answer, "dispatch-head").is_none());
    let appended = body(&answer);
    assert_eq!(appended["known_version"], 1);
    let text = String::from_utf8(answer.body.clone()).expect("utf-8");
    assert!(
        text.starts_with("{\"entry_id\":"),
        "the table's order: {text}"
    );
    // A retry by content gets the same answer.
    let again = from_shop(&replay, envelope.clone(), Some(version), None).await;
    assert_eq!(again.body, answer.body);
    // The wallet reads it: the entry with the sender, its certificate and the envelope.
    let page = feed(&replay, "1:9").await;
    let entry = page["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|item| item["type"] == "entry")
        .cloned()
        .expect("the entry");
    assert_eq!(entry["entry_id"], appended["entry_id"]);
    assert_eq!(entry["sender"], bob()["pubky_id"]);
    assert_eq!(
        entry["cert"],
        serde_json::to_value(doc("shop certificate")).expect("cert")
    );
    assert_eq!(entry["accepted_at"], appended["accepted_at"]);
    assert_eq!(
        unb64(entry["envelope"].as_str().expect("envelope")).expect("b64"),
        envelope
    );
    assert_eq!(entry.get("invite_code_hash"), Some(&Value::Null));
    let seq = entry["seq"].as_u64().expect("seq");
    let unread = || async {
        sql_value(
            &replay,
            "SELECT count(*) FROM inbox_entries WHERE account_id = $1",
        )
        .await
    };
    assert_eq!(unread().await, 1);
    // Its cursor past the entry, the only target's: the entry goes.
    move_wallet_cursor(&replay, seq).await;
    assert_eq!(unread().await, 0);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_inbox_checks_in_order() {
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    let version = apps_version(&replay).await;
    // Not admitted: bob isn't a kept peer.
    let answer = from_shop(&replay, to_wallet(2, false), Some(version), None).await;
    assert_eq!(code_of(&answer), (403, json!("not_admitted")));
    assert_eq!(body(&answer)["message"], "7: sender not admitted");
    // Admitted, with no copy of bob's identity.json: 409 identity_needed, version null.
    wallet_op(
        &replay,
        OpKind::AllowPut {
            pubky: hex32(&bob()["public_hex"]),
            reason: PeerReason::Kept,
        },
        62,
        None,
    )
    .await;
    let answer = from_shop(&replay, to_wallet(2, false), Some(version), None).await;
    assert_eq!(code_of(&answer), (409, json!("identity_needed")));
    assert_eq!(body(&answer)["current"], json!({ "version": null }));
    assert_eq!(body(&answer)["known_version"], Value::Null);
    deliver_bob(&replay).await;
    // No apps_version: 400.
    assert_eq!(
        from_shop(&replay, to_wallet(2, false), None, None)
            .await
            .status,
        400
    );
    // A body that isn't an envelope: 400; over 64 KiB: 413, at the body cap.
    assert_eq!(
        from_shop(&replay, vec![0; 100], Some(version), None)
            .await
            .status,
        400
    );
    // A kid the account never registered: 409 stale_key, with unknown_kids.
    let stranger_key = seal(
        &hex32(&alice(&vectors("keys.json"))["public_hex"]),
        &[Recipient::new([9; 32])],
        &[0; 10],
        false,
    )
    .expect("seal");
    let answer = from_shop(&replay, stranger_key, Some(version), None).await;
    assert_eq!(code_of(&answer), (409, json!("stale_key")));
    assert_eq!(
        body(&answer)["current"]["unknown_kids"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    assert_eq!(body(&answer)["current"]["apps_version"], version);
    // An apps_version older than the wallet's reachability: the wallet is added since and
    // must be a target; here it is, so the append goes through.
    let answer = from_shop(&replay, to_wallet(3, false), Some(version), None).await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    // The signer doesn't append.
    let path = format!("/v1/{}/inbox?apps_version={version}", alice_id());
    let answer = replay
        .service
        .handle(signer_request(
            "POST",
            &path,
            to_wallet(4, false),
            ms(&at()),
        ))
        .await;
    assert_eq!(code_of(&answer), (403, json!("permission_missing")));
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_inbox_stale_key_names_apps_added_since() {
    let Some(replay) = replay().await else { return };
    with_bob(&replay).await;
    let version = apps_version(&replay).await;
    assert!(version >= 1);
    // Sealed for an older apps_version without a target: the wallet, added since, is named
    // with its app record and receive key record.
    let stranger_key = seal(
        &hex32(&alice(&vectors("keys.json"))["public_hex"]),
        &[Recipient::new([9; 32])],
        &[0; 10],
        false,
    )
    .expect("seal");
    let answer = from_shop(&replay, stranger_key, Some(version - 1), None).await;
    assert_eq!(code_of(&answer), (409, json!("stale_key")));
    let added = &body(&answer)["current"]["added_apps"];
    let keys = vectors("keys.json");
    assert_eq!(added[0]["app_id"], app(&keys, "wallet")["app_id"]);
    assert!(added[0]["app_record"].is_object() && added[0]["record"].is_object());
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_inbox_stale_key_names_each_app_once() {
    let Some(replay) = replay().await else { return };
    with_bob(&replay).await;
    let version = apps_version(&replay).await;
    // A retired receive key of the wallet's, and one of no app's.
    let keys = vectors("keys.json");
    let wallet = pubky_dispatch_core::enc::app_id_decode(
        app(&keys, "wallet")["app_id"].as_str().expect("app id"),
    )
    .expect("app id");
    let retired = [9u8; 32];
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    sqlx::query(
        "INSERT INTO receive_keys (account_id, kid, app_id, n, record) \
         VALUES ($1, $2, $3, 100, '\\x00')",
    )
    .bind(alice_id())
    .bind(pubky_dispatch_core::enc::kid(&retired).as_slice())
    .bind(wallet.as_slice())
    .execute(&mut conn)
    .await
    .expect("retired key");
    // Wrapped to the retired key, sealed for an apps_version before the wallet's: the
    // wallet is stale and added since, and is named once, in receive_keys.
    let seal_to = |publics: &[[u8; 32]]| {
        seal(
            &hex32(&alice(&keys)["public_hex"]),
            &publics
                .iter()
                .map(|public| Recipient::new(*public))
                .collect::<Vec<_>>(),
            &[0; 10],
            false,
        )
        .expect("seal")
    };
    let answer = from_shop(&replay, seal_to(&[retired]), Some(version - 1), None).await;
    assert_eq!(code_of(&answer), (409, json!("stale_key")));
    let current = &body(&answer)["current"];
    assert_eq!(current["receive_keys"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        current["receive_keys"][0]["app_id"],
        app(&keys, "wallet")["app_id"]
    );
    assert_eq!(current["added_apps"], json!([]));
    // Wrapped to the wallet twice, with its current key and the retired one: one app
    // wrapped to twice is 400 (Dispatch wire 4.4), found as the kids resolve.
    let current_key: [u8; 32] = unb64(
        app(&keys, "wallet")["receive_key"]["public"]
            .as_str()
            .expect("public"),
    )
    .expect("b64")
    .try_into()
    .expect("32");
    let answer = from_shop(
        &replay,
        seal_to(&[current_key, retired]),
        Some(version),
        None,
    )
    .await;
    assert_eq!(code_of(&answer), (400, json!("bad_request")));
    assert_eq!(body(&answer)["message"], "4.4: one app wrapped to twice");
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_inbox_rates_and_flags() {
    let limits = Limits {
        sender_per_min: 1,
        flag_after: 3,
        ..Limits::default()
    };
    let Some(replay) = replay_with(limits).await else {
        return;
    };
    with_bob(&replay).await;
    let version = apps_version(&replay).await;
    assert_eq!(
        from_shop(&replay, to_wallet(5, false), Some(version), None)
            .await
            .status,
        200
    );
    let answer = from_shop(&replay, to_wallet(6, false), Some(version), None).await;
    assert_eq!(code_of(&answer), (429, json!("rate_limited")));
    // The refusal counts a hit for bob, though the append was rolled back.
    assert_eq!(
        sql_value(
            &replay,
            "SELECT hits FROM sender_flags WHERE account_id = $1"
        )
        .await,
        1
    );
    replay.db.drop_database().await.expect("drop");
}

/// The `flagged` list alice's wallet reads (Dispatch wire 7.4.6).
async fn flagged(replay: &Replay) -> Value {
    let keys = vectors("keys.json");
    let path = format!("/v1/{}/allow", alice_id());
    let request = app_request(app(&keys, "wallet"), "GET", &path, Vec::new(), ms(&at()));
    let answer = replay.service.handle(request).await;
    assert_eq!(answer.status, 200);
    body(&answer)["flagged"].clone()
}

#[tokio::test]
async fn test_inbox_burst_of_notifying_appends_flags_nobody_by_default() {
    // 23 notifying appends from one sender within a minute, with every rate at its default:
    // 20 are taken and three refused. By default none counts, so the sender isn't flagged;
    // where the operator set `flag_after` 3, the third refusal flags it. The next append
    // without `notify` is taken either way: the service never blocks on its own (Dispatch
    // spec 7; Dispatch wire 9.4).
    for (flag_after, hits) in [(0, 0), (3, 3)] {
        let limits = Limits {
            flag_after,
            ..Limits::default()
        };
        let Some(replay) = replay_with(limits).await else {
            return;
        };
        with_bob(&replay).await;
        let version = apps_version(&replay).await;
        for n in 1..=23 {
            let answer = from_shop(&replay, to_wallet(n, true), Some(version), None).await;
            assert_eq!(answer.status, if n <= 20 { 200 } else { 429 }, "append {n}");
        }
        assert_eq!(
            sql_value(
                &replay,
                "SELECT coalesce(sum(hits), 0)::BIGINT FROM sender_flags WHERE account_id = $1"
            )
            .await,
            hits
        );
        let expected = if flag_after == 0 {
            json!([])
        } else {
            json!([{ "pubky": bob()["pubky_id"], "hits": 3 }])
        };
        assert_eq!(flagged(&replay).await, expected);
        let answer = from_shop(&replay, to_wallet(24, false), Some(version), None).await;
        assert_eq!(answer.status, 200);
        replay.db.drop_database().await.expect("drop");
    }
}

#[tokio::test]
async fn test_inbox_notify_and_app_rates() {
    for (limits, notify) in [
        (
            Limits {
                notify_per_min: 1,
                ..Limits::default()
            },
            true,
        ),
        (
            Limits {
                sender_app_per_min: 1,
                ..Limits::default()
            },
            false,
        ),
    ] {
        let Some(replay) = replay_with(limits).await else {
            return;
        };
        with_bob(&replay).await;
        let version = apps_version(&replay).await;
        assert_eq!(
            from_shop(&replay, to_wallet(7, notify), Some(version), None)
                .await
                .status,
            200
        );
        let answer = from_shop(&replay, to_wallet(8, notify), Some(version), None).await;
        assert_eq!(code_of(&answer), (429, json!("rate_limited")));
        replay.db.drop_database().await.expect("drop");
    }
}

#[tokio::test]
async fn test_inbox_quota_then_the_senders_share() {
    let envelope = to_wallet(9, false);
    let entry = i64::try_from(envelope.len()).expect("len") + 256;
    let entry = u64::try_from(entry).expect("size");
    // Room for one entry: the second is refused for the inbox.
    let limits = Limits {
        quota_bytes: entry,
        sender_share_percent: 100,
        ..Limits::default()
    };
    let Some(replay) = replay_with(limits).await else {
        return;
    };
    with_bob(&replay).await;
    let version = apps_version(&replay).await;
    assert_eq!(
        from_shop(&replay, envelope, Some(version), None)
            .await
            .status,
        200
    );
    let answer = from_shop(&replay, to_wallet(10, false), Some(version), None).await;
    assert_eq!(code_of(&answer), (429, json!("quota_exceeded")));
    assert_eq!(body(&answer)["current"]["limit"], "inbox");
    replay.db.drop_database().await.expect("drop");
    // Room for two, with a share of half: bob's second is refused for his share.
    let limits = Limits {
        quota_bytes: entry * 2,
        sender_share_percent: 50,
        ..Limits::default()
    };
    let Some(replay) = replay_with(limits).await else {
        return;
    };
    with_bob(&replay).await;
    let version = apps_version(&replay).await;
    assert_eq!(
        from_shop(&replay, to_wallet(9, false), Some(version), None)
            .await
            .status,
        200
    );
    let answer = from_shop(&replay, to_wallet(10, false), Some(version), None).await;
    assert_eq!(body(&answer)["current"]["limit"], "sender_share");
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_inbox_append_at_a_large_sender_share() {
    let envelope = to_wallet(9, false);
    let quota = pubky_dispatch_core::json::MAX_INT;
    // Count one ordinary envelope as the full, rounded-down sender share (Dispatch wire 9.3).
    let limits = Limits {
        quota_bytes: quota,
        sender_share_percent: 25,
        entry_overhead_bytes: quota / 4 - u64::try_from(envelope.len()).expect("envelope length"),
        ..Limits::default()
    };
    let Some(replay) = replay_with(limits).await else {
        return;
    };
    with_bob(&replay).await;
    let version = apps_version(&replay).await;
    let accepted = from_shop(&replay, envelope, Some(version), None).await;
    assert_eq!(accepted.status, 200);
    let refused = from_shop(&replay, to_wallet(10, false), Some(version), None).await;
    assert_eq!(code_of(&refused), (429, json!("quota_exceeded")));
    assert_eq!(body(&refused)["current"]["limit"], "sender_share");
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_inbox_invite_code_admits_once_and_grants_reply_access() {
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    deliver_bob_with_code(&replay).await;
    let version = apps_version(&replay).await;
    let code = "IRrC78oNIjZ4hcet2fYnJQ";
    let envelope = to_wallet(11, false);
    let position = chain_position(&replay).await;
    refuse_service_items(&replay, true).await;
    let refused = from_shop(&replay, envelope.clone(), Some(version), Some(code)).await;
    assert_eq!(code_of(&refused), (503, json!("unavailable")));
    assert_eq!(chain_position(&replay).await, position);
    assert_eq!(
        sql_value(
            &replay,
            "SELECT uses FROM invite_codes WHERE account_id = $1"
        )
        .await,
        0
    );
    assert_eq!(
        sql_value(
            &replay,
            "SELECT count(*) FROM peer_admissions WHERE account_id = $1 AND reply_at_ms IS NOT NULL"
        )
        .await,
        0
    );
    refuse_service_items(&replay, false).await;
    let answer = from_shop(&replay, envelope, Some(version), Some(code)).await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    // The code is used, and the service wrote bob's reply grant naming it: a second
    // append needs no code.
    assert_service_item(
        &replay,
        position.0,
        position.1 + 1,
        ms(&at()),
        &ServiceTransition::ReplyAdd {
            pubky: hex32(&bob()["public_hex"]),
            code_hash: pubky_dispatch_core::ident::invite_code_hash(code).expect("hash"),
            at: ms(&at()),
        },
    )
    .await;
    assert_eq!(
        sql_value(
            &replay,
            "SELECT uses FROM invite_codes WHERE account_id = $1"
        )
        .await,
        1
    );
    assert_eq!(
        sql_value(
            &replay,
            "SELECT count(*) FROM peer_admissions WHERE account_id = $1 AND reply_at_ms IS NOT NULL \
             AND reply_writer IS NULL AND reply_code_hash IS NOT NULL"
        )
        .await,
        1
    );
    let answer = from_shop(&replay, to_wallet(12, false), Some(version), None).await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    let page = feed(&replay, "1:9").await;
    let items = page["items"].as_array().expect("items");
    let hashes: Vec<_> = items
        .iter()
        .filter(|item| item["type"] == "entry")
        .map(|item| item.get("invite_code_hash").expect("entry reference"))
        .collect();
    assert_eq!(
        hashes,
        [
            &json!(b64(&invite_code_hash(code).expect("hash"))),
            &Value::Null
        ]
    );
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_inbox_invite_code_grant_answers_the_senders_connect_request() {
    // The reply grant the service writes at a code's first admitted append answers
    // the sender's pending connect request (Dispatch wire 7.4.7).
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    deliver_bob_with_code(&replay).await;
    let bob_hex = bob()["public_hex"].as_str().expect("hex").to_string();
    let pending = format!(
        "SELECT count(*) FROM connect_requests WHERE account_id = $1 \
         AND pubky = decode('{bob_hex}', 'hex')"
    );
    {
        use sqlx::Connection;
        let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
            .await
            .expect("conn");
        sqlx::query(&format!(
            "INSERT INTO connect_requests (account_id, pubky, at_ms) \
             VALUES ($1, decode('{bob_hex}', 'hex'), 0)"
        ))
        .bind(alice_id())
        .execute(&mut conn)
        .await
        .expect("a pending request");
    }
    assert_eq!(sql_value(&replay, &pending).await, 1);
    let version = apps_version(&replay).await;
    let code = "IRrC78oNIjZ4hcet2fYnJQ";
    let answer = from_shop(&replay, to_wallet(14, false), Some(version), Some(code)).await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    assert_eq!(sql_value(&replay, &pending).await, 0);
    replay.db.drop_database().await.expect("drop");
}

/// bob's shop delivers his identity.json with an invite code alice's wallet registered.
async fn deliver_bob_with_code(replay: &Replay) {
    let code = "IRrC78oNIjZ4hcet2fYnJQ";
    wallet_op(
        replay,
        OpKind::InviteCodePut(InviteCodePut {
            code_hash: pubky_dispatch_core::ident::invite_code_hash(code).expect("hash"),
            expires_at: ms(&at()) + 3_600_000,
            max_uses: 1,
        }),
        71,
        None,
    )
    .await;
    let path = format!("/v1/{}/peers", alice_id());
    let body = serde_json::to_vec(&doc("bob identity.json")).expect("body");
    let request = other_request("shop", ORIGIN, "PUT", &path, body, Some(code), ms(&at()));
    let answer = replay.service.handle(request).await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
}

#[tokio::test]
async fn test_inbox_own_app_appends_without_admission() {
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    let version = apps_version(&replay).await;
    let keys = vectors("keys.json");
    let path = format!("/v1/{}/inbox?apps_version={version}", alice_id());
    let answer = replay
        .service
        .handle(app_request(
            app(&keys, "wallet"),
            "POST",
            &path,
            to_wallet(13, false),
            ms(&at()),
        ))
        .await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    // With the head, and no known_version.
    assert!(header_text(&answer, "dispatch-head").is_some());
    assert!(body(&answer).get("known_version").is_none());
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_inbox_invitation_follows_each_distinct_delivery() {
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    deliver_bob_with_code(&replay).await;
    let first_code = "IRrC78oNIjZ4hcet2fYnJQ";
    let second_code = b64(&[72; 16]);
    let first_hash = invite_code_hash(first_code).expect("first code");
    let second_hash = invite_code_hash(&second_code).expect("second code");
    wallet_op(
        &replay,
        OpKind::InviteCodePut(InviteCodePut {
            code_hash: second_hash,
            expires_at: ms(&at()) + 3_600_000,
            max_uses: 1,
        }),
        72,
        None,
    )
    .await;

    let version = Some(apps_version(&replay).await);
    let first_envelope = to_wallet(21, false);
    let first = from_shop(&replay, first_envelope.clone(), version, Some(first_code)).await;
    assert_eq!(first.status, 200);
    let repeat = from_shop(&replay, first_envelope.clone(), version, Some(&second_code)).await;
    assert_eq!(repeat.status, 200);
    assert_eq!(repeat.body, first.body);

    let second_envelope = to_wallet(22, false);
    let refusal = from_shop(&replay, second_envelope.clone(), version, Some(first_code)).await;
    assert_eq!(code_of(&refusal), (403, json!("not_admitted")));
    let second = from_shop(
        &replay,
        second_envelope.clone(),
        version,
        Some(&second_code),
    )
    .await;
    assert_eq!(second.status, 200);
    let ordinary_envelope = to_wallet(23, false);
    let spent = from_shop(
        &replay,
        ordinary_envelope.clone(),
        version,
        Some(&second_code),
    )
    .await;
    assert_eq!(code_of(&spent), (403, json!("not_admitted")));
    let ordinary = from_shop(&replay, ordinary_envelope.clone(), version, None).await;
    assert_eq!(ordinary.status, 200);
    let page = feed(&replay, "1:9").await;
    let entries: Vec<_> = page["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter(|item| item["type"] == "entry")
        .collect();
    assert_eq!(entries.len(), 3);
    for (entry, (answer, envelope, hash)) in entries.iter().zip([
        (first, first_envelope, Some(first_hash)),
        (second, second_envelope, Some(second_hash)),
        (ordinary, ordinary_envelope, None),
    ]) {
        assert_eq!(entry["entry_id"], body(&answer)["entry_id"]);
        assert_eq!(entry["envelope"], b64(&envelope));
        assert_eq!(
            entry.get("invite_code_hash"),
            Some(&json!(hash.map(|h| b64(&h))))
        );
    }

    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    let origins: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT reply_code_hash FROM peer_admissions WHERE account_id = $1 AND reply_at_ms IS NOT NULL AND reply_writer IS NULL"
    ).bind(alice_id()).fetch_all(&mut conn).await.expect("grant");
    assert_eq!(origins, [first_hash.to_vec()]);
    conn.close().await.expect("close");
    replay.db.drop_database().await.expect("drop");
}

const DAY: u64 = 86_400_000;

/// A distinct stranger identity with one app and a certificate valid at `at()`.
struct Stranger {
    identity: IdentityKey,
    secret: [u8; 32],
    cert: AppCert,
}

impl Stranger {
    fn new(seed: u8) -> Self {
        let identity = IdentityKey::from_secret([seed; 32]);
        let secret = [seed.wrapping_add(100); 32];
        let keys = AppKeys::from_secrets(secret, [seed.wrapping_add(150); 32]);
        let now = ms(&at());
        let cert = AppCert::issue(
            &identity,
            AppCertBody::new(
                identity.public(),
                keys.signing_public(),
                keys.bundle_public(),
                vec!["tasks_assign".into()],
                &[],
                now - DAY,
                now + 30 * DAY,
            ),
        )
        .expect("cert");
        Self {
            identity,
            secret,
            cert,
        }
    }

    fn pubky(&self) -> [u8; 32] {
        self.identity.public()
    }

    fn identity_doc(&self) -> SignedDoc {
        let bob = doc("bob identity.json");
        let mut body: IdentityBody =
            serde_json::from_slice(&bob.body_bytes().expect("body")).expect("body");
        body.identity = self.pubky();
        body.version = 1;
        body.apps = vec![ListedApp {
            app_id: self.cert.app_id(),
            cert: self.cert.hash(),
        }];
        body.removed.clear();
        body.renewed.clear();
        IdentityDoc::sign(&self.identity, body)
            .expect("sign")
            .signed()
            .clone()
    }

    fn signed_request(
        &self,
        method: &str,
        path: &str,
        body: Vec<u8>,
        invite_code: Option<&str>,
    ) -> DispatchRequest {
        let at_ms = ms(&at());
        let identity = pubky_id(&self.pubky());
        let app_id = zbase32_encode(&self.cert.app_id());
        let timestamp = rfc3339_seconds(at_ms);
        let compact = self.cert.signed().compact();
        let signed_headers = RequestHeaders {
            timestamp: timestamp.clone(),
            identity: identity.clone(),
            created: None,
            app: Some(app_id.clone()),
            cert: Some(compact.clone()),
            invite_code: invite_code.map(str::to_string),
        };
        let secret = ed25519_dalek::SigningKey::from_bytes(&self.secret);
        let signature = b64(&wire_http::sign_request(
            &secret,
            &RequestTarget {
                method,
                path_and_query: path,
                body: &body,
                origin: ORIGIN,
            },
            &signed_headers,
        ));
        let mut headers = vec![
            (header::IDENTITY, identity.as_str()),
            (header::APP, app_id.as_str()),
            (header::CERT, compact.as_str()),
            (header::TIMESTAMP, timestamp.as_str()),
            (header::SIGNATURE, signature.as_str()),
        ];
        if let Some(code) = invite_code {
            headers.push((header::INVITE_CODE, code));
        }
        request(method, path, &headers, body)
    }

    async fn deliver_with_code(&self, replay: &Replay, code: &str) {
        let path = format!("/v1/{}/peers", alice_id());
        let body = serde_json::to_vec(&self.identity_doc()).expect("body");
        let answer = replay
            .service
            .handle(self.signed_request("PUT", &path, body, Some(code)))
            .await;
        assert_eq!(
            answer.status,
            200,
            "{}",
            String::from_utf8_lossy(&answer.body)
        );
    }

    async fn directory_with_code(&self, replay: &Replay, code: &str) {
        let path = format!("/v1/{}/directory", alice_id());
        let answer = replay
            .service
            .handle(self.signed_request("GET", &path, Vec::new(), Some(code)))
            .await;
        assert_eq!(
            answer.status,
            200,
            "{}",
            String::from_utf8_lossy(&answer.body)
        );
    }

    fn inbox_request(
        &self,
        envelope: Vec<u8>,
        apps_version: i64,
        code: Option<&str>,
    ) -> DispatchRequest {
        let path = format!("/v1/{}/inbox?apps_version={apps_version}", alice_id());
        self.signed_request("POST", &path, envelope, code)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_inbox_single_use_invite_code_concurrent_race() {
    // Two distinct strangers racing on the same single-use invite code serialize under the
    // account lock: exactly one wins 200 and gets the reply grant, while the other is
    // refused with 403 not_admitted and cannot send afterwards.
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    let replay = std::sync::Arc::new(replay);
    let version = apps_version(&replay).await;

    const ROUNDS: u8 = 8;
    for round in 0..ROUNDS {
        let code = b64(&[100 + round; 16]);
        let code_hash = invite_code_hash(&code).expect("code hash");
        wallet_op(
            &replay,
            OpKind::InviteCodePut(InviteCodePut {
                code_hash,
                expires_at: ms(&at()) + 3_600_000,
                max_uses: 1,
            }),
            100 + round,
            None,
        )
        .await;

        let stranger_a = Stranger::new(1 + 2 * round);
        let stranger_b = Stranger::new(2 + 2 * round);
        assert_ne!(stranger_a.pubky(), stranger_b.pubky());
        for stranger in [&stranger_a, &stranger_b] {
            stranger.deliver_with_code(&replay, &code).await;
            stranger.directory_with_code(&replay, &code).await;
        }

        let env_a = to_wallet(1 + 2 * round, false);
        let env_b = to_wallet(2 + 2 * round, false);
        let req_a = stranger_a.inbox_request(env_a.clone(), version, Some(&code));
        let req_b = stranger_b.inbox_request(env_b.clone(), version, Some(&code));

        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let task_a = {
            let replay = std::sync::Arc::clone(&replay);
            let barrier = std::sync::Arc::clone(&barrier);
            tokio::spawn(async move {
                barrier.wait().await;
                replay.service.handle(req_a).await
            })
        };
        let task_b = {
            let replay = std::sync::Arc::clone(&replay);
            let barrier = std::sync::Arc::clone(&barrier);
            tokio::spawn(async move {
                barrier.wait().await;
                replay.service.handle(req_b).await
            })
        };
        let (ans_a, ans_b) = tokio::join!(task_a, task_b);
        let (ans_a, ans_b) = (ans_a.expect("task a"), ans_b.expect("task b"));

        let (winner, winner_env, winner_ans, loser, loser_ans) = match (ans_a.status, ans_b.status)
        {
            (200, 403) => (&stranger_a, env_a, ans_a, &stranger_b, ans_b),
            (403, 200) => (&stranger_b, env_b, ans_b, &stranger_a, ans_a),
            other => panic!(
                "round {round}: expected one 200 and one 403, got {other:?} (a={}, b={})",
                String::from_utf8_lossy(&ans_a.body),
                String::from_utf8_lossy(&ans_b.body),
            ),
        };
        assert_eq!(code_of(&loser_ans), (403, json!("not_admitted")));

        let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
            .await
            .expect("conn");
        let uses: i64 = sqlx::query_scalar(
            "SELECT uses FROM invite_codes WHERE account_id = $1 AND code_hash = $2",
        )
        .bind(alice_id())
        .bind(code_hash.as_slice())
        .fetch_one(&mut conn)
        .await
        .expect("uses");
        assert_eq!(uses, 1);

        let entries: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT entry_id, sender, envelope FROM inbox_entries \
             WHERE account_id = $1 AND invite_code_hash = $2",
        )
        .bind(alice_id())
        .bind(code_hash.as_slice())
        .fetch_all(&mut conn)
        .await
        .expect("entries");
        assert_eq!(entries.len(), 1);
        assert_eq!(b64(&entries[0].0), body(&winner_ans)["entry_id"]);
        assert_eq!(entries[0].1, winner.pubky());
        assert_eq!(entries[0].2, winner_env);

        let total_entries: i64 =
            sqlx::query_scalar("SELECT count(*) FROM inbox_entries WHERE account_id = $1")
                .bind(alice_id())
                .fetch_one(&mut conn)
                .await
                .expect("total entries");
        assert_eq!(total_entries, i64::from(round) * 2 + 1);

        let granted: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT pubky FROM peer_admissions \
             WHERE account_id = $1 AND reply_code_hash = $2 \
             AND reply_at_ms IS NOT NULL AND reply_writer IS NULL",
        )
        .bind(alice_id())
        .bind(code_hash.as_slice())
        .fetch_all(&mut conn)
        .await
        .expect("granted");
        assert_eq!(granted, vec![winner.pubky().to_vec()]);

        let total_replies: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM peer_admissions \
             WHERE account_id = $1 AND reply_at_ms IS NOT NULL",
        )
        .bind(alice_id())
        .fetch_one(&mut conn)
        .await
        .expect("total replies");
        assert_eq!(total_replies, i64::from(round) + 1);
        conn.close().await.expect("close");

        // Follow-up without the invite code: only the winner has reply admission.
        let winner_followup = replay
            .service
            .handle(winner.inbox_request(to_wallet(50 + 2 * round, false), version, None))
            .await;
        assert_eq!(
            winner_followup.status,
            200,
            "{}",
            String::from_utf8_lossy(&winner_followup.body)
        );
        let loser_followup = replay
            .service
            .handle(loser.inbox_request(to_wallet(51 + 2 * round, false), version, None))
            .await;
        assert_eq!(code_of(&loser_followup), (403, json!("not_admitted")));

        // The spent code cannot be reused.
        let loser_retry = replay
            .service
            .handle(loser.inbox_request(to_wallet(100 + 2 * round, false), version, Some(&code)))
            .await;
        assert_eq!(code_of(&loser_retry), (403, json!("not_admitted")));

        assert_eq!(
            sql_value(
                &replay,
                "SELECT count(*) FROM inbox_entries WHERE account_id = $1"
            )
            .await,
            i64::from(round + 1) * 2
        );
    }

    let replay = std::sync::Arc::try_unwrap(replay).ok().expect("one owner");
    replay.db.drop_database().await.expect("drop");
}

/// bob's version 2, by `change` over version 1, signed by his key, delivered by alice's
/// wallet.
async fn deliver_bob_version(
    replay: &Replay,
    change: impl FnOnce(&mut pubky_dispatch_core::records::IdentityBody),
) {
    let v1 = doc("bob identity.json");
    let mut body: pubky_dispatch_core::records::IdentityBody =
        serde_json::from_slice(&v1.body_bytes().expect("body")).expect("body");
    body.version = 2;
    change(&mut body);
    let key = pubky_dispatch_core::keys::IdentityKey::from_secret(hex32(&bob()["secret_hex"]));
    let v2 = pubky_dispatch_core::records::IdentityDoc::sign(&key, body)
        .expect("sign")
        .signed()
        .clone();
    // Delivered by alice's wallet: an own app delivers counterparties' documents without
    // admission, and a version listing the shop as removed can't come from the shop.
    let path = format!("/v1/{}/peers", alice_id());
    let keys = vectors("keys.json");
    let request = app_request(
        app(&keys, "wallet"),
        "PUT",
        &path,
        serde_json::to_vec(&v2).expect("body"),
        ms(&at()),
    );
    let answer = replay.service.handle(request).await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
}

fn shop_app_id() -> [u8; 16] {
    pubky_dispatch_core::enc::app_id_decode(
        app(&vectors("keys.json"), "shop")["app_id"]
            .as_str()
            .expect("id"),
    )
    .expect("app id")
}

#[tokio::test]
async fn test_inbox_removed_app_and_closed_renewal() {
    let Some(replay) = replay().await else { return };
    with_bob(&replay).await;
    let version = apps_version(&replay).await;
    // bob renews the shop to another certificate and closes the old one's renewal: the
    // shop, still on the old one, is no longer current.
    let shop = shop_app_id();
    let old = doc("shop certificate").doc_hash().expect("hash");
    deliver_bob_version(&replay, |body| {
        let listed = body
            .apps
            .iter_mut()
            .find(|listed| listed.app_id == shop)
            .expect("listed");
        listed.cert = [7; 32];
        body.renewed
            .push(pubky_dispatch_core::records::RenewedCert {
                app_id: shop,
                cert: old,
                until: Some(0),
            });
    })
    .await;
    let answer = from_shop(&replay, to_wallet(30, false), Some(version), None).await;
    assert_eq!(code_of(&answer), (403, json!("not_current")));
    replay.db.drop_database().await.expect("drop");

    // A copy listing the shop as removed: bob's kept reason doesn't count for it, so it's
    // refused like a stranger.
    let Some(replay) = support::replay().await else {
        return;
    };
    with_bob(&replay).await;
    let version = apps_version(&replay).await;
    deliver_bob_version(&replay, |body| {
        body.apps.retain(|listed| listed.app_id != shop);
        body.removed.push(pubky_dispatch_core::records::RemovedApp {
            app_id: shop,
            distrust_from: 0,
        });
    })
    .await;
    let answer = from_shop(&replay, to_wallet(31, false), Some(version), None).await;
    assert_eq!(code_of(&answer), (403, json!("not_admitted")));
    // Admitted by an invite code, it's answered like a stranger with no copy held: 409
    // identity_needed with version null, though a copy of version 2 is held.
    let code = "IRrC78oNIjZ4hcet2fYnJQ";
    wallet_op(
        &replay,
        OpKind::InviteCodePut(InviteCodePut {
            code_hash: pubky_dispatch_core::ident::invite_code_hash(code).expect("hash"),
            expires_at: ms(&at()) + 3_600_000,
            max_uses: 1,
        }),
        72,
        None,
    )
    .await;
    let answer = from_shop(&replay, to_wallet(32, false), Some(version), Some(code)).await;
    assert_eq!(code_of(&answer), (409, json!("identity_needed")));
    assert_eq!(body(&answer)["current"], json!({ "version": null }));
    replay.db.drop_database().await.expect("drop");
}

/// alice's mark.
async fn alice_mark(replay: &Replay) -> pubky_dispatch::marks::AccountMark {
    match replay.marks.read(&alice_id()).await.expect("read") {
        pubky_dispatch::marks::MarkRead::Mark(mark) => mark,
        other => panic!("no mark: {other:?}"),
    }
}

#[tokio::test]
async fn test_inbox_append_lost_to_a_restore_is_behind_the_mark() {
    let Some(replay) = replay().await else { return };
    with_bob(&replay).await;
    let version = apps_version(&replay).await;
    let last_seq = sql_value(&replay, "SELECT last_seq FROM accounts WHERE id = $1").await;
    let count = sql_value(&replay, "SELECT state_version FROM accounts WHERE id = $1").await;
    let before = alice_mark(&replay).await;
    // bob's shop appends: an inbox entry at the next `seq`, with no chain item.
    let answer = from_shop(&replay, to_wallet(1, false), Some(version), None).await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    let appended = sql_value(&replay, "SELECT last_seq FROM accounts WHERE id = $1").await;
    assert_eq!(appended, last_seq + 1);
    // The mark covers the append's count before the answer goes out, its head unchanged
    // (Dispatch wire 7.3, "Moving it").
    let counted = sql_value(&replay, "SELECT state_version FROM accounts WHERE id = $1").await;
    assert_eq!(counted, count + 1);
    let mark = alice_mark(&replay).await;
    assert_eq!(mark.head(), before.head());
    assert_eq!(i64::try_from(mark.state_version).expect("count"), counted);
    // A restore of a backup taken before the append: the entry, its `seq` and the count go
    // back; the mark, apart from the state, stays.
    let restored = sql_on(
        &replay,
        &alice_id(),
        &format!(
            "WITH gone AS (DELETE FROM inbox_entries WHERE account_id = $1 AND seq = {appended}) \
             UPDATE accounts SET last_seq = {last_seq}, state_version = {count} WHERE id = $1"
        ),
    )
    .await;
    assert_eq!(restored, 1);
    // The next append gets the notice, `behind`: the lost `seq` is never given out again
    // (Dispatch wire 7.3, Table 1).
    let again = from_shop(&replay, to_wallet(3, false), Some(version), None).await;
    assert_eq!(code_of(&again), (503, json!("recovery_required")));
    assert_eq!(
        body(&again)["current"],
        json!({ "generation": before.generation, "reason": "behind", "permanent": false })
    );
    assert_eq!(
        sql_value(&replay, "SELECT last_seq FROM accounts WHERE id = $1").await,
        last_seq,
        "no seq given out"
    );
    assert_eq!(alice_mark(&replay).await, mark);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_inbox_retry_gets_the_original_answer() {
    let Some(replay) = replay().await else { return };
    with_bob(&replay).await;
    let version = apps_version(&replay).await;
    let envelope = to_wallet(33, false);
    let first = from_shop(&replay, envelope.clone(), Some(version), None).await;
    assert_eq!(
        first.status,
        200,
        "{}",
        String::from_utf8_lossy(&first.body)
    );
    assert_eq!(body(&first)["known_version"], 1);
    // bob's version 2 lists the shop as removed. The shop's retry still gets the original
    // answer, byte for byte, and so learns nothing of the version held now.
    let shop = shop_app_id();
    deliver_bob_version(&replay, |body| {
        body.apps.retain(|listed| listed.app_id != shop);
        body.removed.push(pubky_dispatch_core::records::RemovedApp {
            app_id: shop,
            distrust_from: 0,
        });
    })
    .await;
    let retry = from_shop(&replay, envelope, Some(version), None).await;
    assert_eq!(retry.status, 200);
    assert_eq!(retry.body, first.body);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_inbox_unknown_admission_uses_the_peer_list() {
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    let prev = alice_version_3();
    let mut next: Value = prev.peek().expect("identity");
    next["version"] = json!(4);
    next["policy"]["admission"] = json!("everyone");
    let key = IdentityKey::from_secret(hex32(&alice(&vectors("keys.json"))["secret_hex"]));
    let delivery = wire_http::IdentityDelivery {
        identity: key.sign_doc(
            pubky_dispatch_core::labels::sig::IDENTITY,
            &[],
            serde_json::to_vec(&next).expect("body"),
        ),
        prev: Some(prev.doc_hash().expect("hash")),
    };
    let path = format!("/v1/{}/identity", alice_id());
    let answer = replay
        .service
        .handle(signer_request("PUT", &path, delivery.to_json(), ms(&at())))
        .await;
    assert_eq!(answer.status, 200);
    let page = feed(&replay, "1:9").await;
    assert_eq!(page["items"][0]["item"], json!(delivery.identity));

    let version = apps_version(&replay).await;
    let answer = from_shop(&replay, to_wallet(1, false), Some(version), None).await;
    assert_eq!(code_of(&answer), (403, json!("not_admitted")));
    keep_bob(&replay).await;
    let answer = from_shop(&replay, to_wallet(2, false), Some(version), None).await;
    assert_eq!(answer.status, 200);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_inbox_deny_list_and_connect_policy_admit_no_append() {
    let Some(replay) = replay().await else { return };
    with_bob(&replay).await;
    let version = apps_version(&replay).await;
    // Denied, though a kept peer.
    wallet_op(
        &replay,
        OpKind::DenyPut {
            pubky: hex32(&bob()["public_hex"]),
        },
        63,
        None,
    )
    .await;
    let answer = from_shop(&replay, to_wallet(32, false), Some(version), None).await;
    assert_eq!(code_of(&answer), (403, json!("not_admitted")));
    replay.db.drop_database().await.expect("drop");

    // alice's policy takes connect requests: a stranger may deliver its document, but not
    // append (Dispatch spec 7: a stranger can't write at all).
    let Some(replay) = support::replay().await else {
        return;
    };
    replay_chain_through_revoke(&replay).await;
    let v3 = doc("alice identity.json");
    let mut body: pubky_dispatch_core::records::IdentityBody =
        serde_json::from_slice(&v3.body_bytes().expect("body")).expect("body");
    body.version = 4;
    body.policy.connect_requests.enabled = true;
    let key = pubky_dispatch_core::keys::IdentityKey::from_secret(hex32(
        &alice(&vectors("keys.json"))["secret_hex"],
    ));
    let v4 = pubky_dispatch_core::records::IdentityDoc::sign(&key, body)
        .expect("sign")
        .signed()
        .clone();
    let delivery = pubky_dispatch_core::http::IdentityDelivery {
        identity: v4,
        prev: Some(v3.doc_hash().expect("hash")),
    }
    .to_json();
    let path = format!("/v1/{}/identity", alice_id());
    let answer = replay
        .service
        .handle(signer_request("PUT", &path, delivery, ms(&at())))
        .await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    deliver_bob(&replay).await;
    let version = apps_version(&replay).await;
    let answer = from_shop(&replay, to_wallet(33, false), Some(version), None).await;
    assert_eq!(code_of(&answer), (403, json!("not_admitted")));
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_inbox_refused_append_uses_no_invite_code() {
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    deliver_bob_with_code(&replay).await;
    let version = apps_version(&replay).await;
    let code = "IRrC78oNIjZ4hcet2fYnJQ";
    // Admitted by the code, then refused at its targets: the code stays unused and no
    // reply grant is written, all in the append's one transaction.
    let stranger_key = seal(
        &hex32(&alice(&vectors("keys.json"))["public_hex"]),
        &[Recipient::new([9; 32])],
        &[0; 10],
        false,
    )
    .expect("seal");
    let answer = from_shop(&replay, stranger_key, Some(version), Some(code)).await;
    assert_eq!(code_of(&answer), (409, json!("stale_key")));
    assert_eq!(
        sql_value(
            &replay,
            "SELECT uses FROM invite_codes WHERE account_id = $1"
        )
        .await,
        0
    );
    assert_eq!(
        sql_value(
            &replay,
            "SELECT count(*) FROM peer_admissions WHERE account_id = $1 AND reply_at_ms IS NOT NULL"
        )
        .await,
        0
    );
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_inbox_reply_limit_refuses_a_code_admitted_append() {
    let limits = Limits {
        max_reply_peers: 0,
        ..Limits::default()
    };
    let Some(replay) = replay_with(limits).await else {
        return;
    };
    replay_chain_through_revoke(&replay).await;
    deliver_bob_with_code(&replay).await;
    let version = apps_version(&replay).await;
    let answer = from_shop(
        &replay,
        to_wallet(34, false),
        Some(version),
        Some("IRrC78oNIjZ4hcet2fYnJQ"),
    )
    .await;
    assert_eq!(code_of(&answer), (429, json!("quota_exceeded")));
    assert_eq!(body(&answer)["current"]["limit"], "reply_peers");
    let code = "IRrC78oNIjZ4hcet2fYnJQ";
    let peer = hex32(&bob()["public_hex"]);
    let candidate = to_wallet(34, false);
    wallet_op(
        &replay,
        OpKind::AllowPut {
            pubky: peer,
            reason: PeerReason::Kept,
        },
        73,
        None,
    )
    .await;
    wallet_op(&replay, OpKind::DenyPut { pubky: peer }, 74, None).await;
    let blocked = from_shop(&replay, candidate.clone(), Some(version), Some(code)).await;
    assert_eq!(code_of(&blocked), (403, json!("not_admitted")));
    assert_eq!(
        sql_value(
            &replay,
            "SELECT uses FROM invite_codes WHERE account_id = $1"
        )
        .await,
        0
    );
    wallet_op(&replay, OpKind::DenyDelete { pubky: peer }, 75, None).await;
    let accepted = from_shop(&replay, candidate, Some(version), Some(code)).await;
    assert_eq!(accepted.status, 200);
    assert_eq!(
        sql_value(
            &replay,
            "SELECT uses FROM invite_codes WHERE account_id = $1"
        )
        .await,
        1
    );
    assert_eq!(
        sql_value(
            &replay,
            "SELECT count(*) FROM peer_admissions WHERE account_id = $1 AND reply_at_ms IS NOT NULL"
        )
        .await,
        0
    );
    let page = feed(&replay, "1:9").await;
    let entry = page["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|item| item["entry_id"] == body(&accepted)["entry_id"])
        .expect("accepted entry");
    assert_eq!(
        entry["invite_code_hash"],
        b64(&invite_code_hash(code).expect("hash"))
    );
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_inbox_flags_only_rate_refusals_of_authenticated_senders() {
    let limits = Limits {
        sender_per_min: 0,
        flag_after: 3,
        ..Limits::default()
    };
    let Some(replay) = replay_with(limits).await else {
        return;
    };
    with_bob(&replay).await;
    let version = apps_version(&replay).await;
    let flags = || async {
        sql_value(
            &replay,
            "SELECT coalesce(sum(hits), 0)::BIGINT FROM sender_flags WHERE account_id = $1",
        )
        .await
    };
    // A certificate that doesn't verify: 401, before any rate, and no hit.
    let path = format!("/v1/{}/inbox?apps_version={version}", alice_id());
    let request = other_request_as(
        "shop",
        "shop certificate",
        "cap",
        ORIGIN,
        "POST",
        &path,
        to_wallet(35, false),
        None,
        ms(&at()),
    );
    assert_eq!(replay.service.handle(request).await.status, 401);
    // A refusal other than a rate's: 400, and no hit.
    assert_eq!(
        from_shop(&replay, vec![0; 10], Some(version), None)
            .await
            .status,
        400
    );
    assert_eq!(flags().await, 0);
    // The rate: a hit.
    let answer = from_shop(&replay, to_wallet(36, false), Some(version), None).await;
    assert_eq!(code_of(&answer), (429, json!("rate_limited")));
    assert_eq!(flags().await, 1);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_inbox_entry_hidden_from_other_apps_and_counted_for_its_target() {
    let Some(replay) = replay().await else { return };
    with_bob(&replay).await;
    let version = apps_version(&replay).await;
    // The executor registers, so a second own app reads the feed.
    let record: SignedDoc = serde_json::from_value(
        named(
            &vectors("documents.json")["documents"],
            "executor app record",
        )["signed"]
            .clone(),
    )
    .expect("record");
    let keys = vectors("keys.json");
    let executor = app(&keys, "executor");
    let ops = sign_batch(
        &ed25519_dalek::SigningKey::from_bytes(&hex32(&executor["signing_secret_hex"])),
        &hex32(&alice(&keys)["public_hex"]),
        Some(
            pubky_dispatch_core::enc::app_id_decode(executor["app_id"].as_str().expect("id"))
                .expect("app id"),
        ),
        1,
        [92; 16],
        vec![(Vec::new(), OpKind::AppPut { record })],
    )
    .expect("batch");
    let ops_path = format!("/v1/{}/ops", alice_id());
    let answer = replay
        .service
        .handle(app_request(
            executor,
            "POST",
            &ops_path,
            OpsRequest::new(&ops, None).to_json(),
            ms(&at()),
        ))
        .await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    let appended = from_shop(&replay, to_wallet(37, false), Some(version), None).await;
    assert_eq!(appended.status, 200);
    let head: u64 =
        u64::try_from(sql_value(&replay, "SELECT last_seq FROM accounts WHERE id = $1").await)
            .expect("seq");
    // The executor isn't a target: no item for the entry, and its page passes the entry's
    // position like any other, so the gap in seqs is all it shows.
    let path = format!("/v1/{}/feed?after=1:9", alice_id());
    let page = body(
        &replay
            .service
            .handle(app_request(executor, "GET", &path, Vec::new(), ms(&at())))
            .await,
    );
    assert!(
        page["items"]
            .as_array()
            .expect("items")
            .iter()
            .all(|item| item["type"] != "entry")
    );
    assert_eq!(page["scanned_through"], head);
    assert_eq!(page["next"], format!("1:{head}"));
    // GET /apps counts it for the wallet, its only current target.
    let apps_path = format!("/v1/{}/apps", alice_id());
    let apps = body(
        &replay
            .service
            .handle(signer_request("GET", &apps_path, Vec::new(), ms(&at())))
            .await,
    );
    let wallet = apps["apps"]
        .as_array()
        .expect("apps")
        .iter()
        .find(|status| status["app_id"] == app(&keys, "wallet")["app_id"])
        .cloned()
        .expect("wallet");
    assert_eq!(
        (
            wallet["unread_entries"].clone(),
            wallet["sole_target_unread"].clone()
        ),
        (json!(1), json!(1))
    );
    replay.db.drop_database().await.expect("drop");
}

/// The reason of the notice `answer` is, or `null` for another answer.
fn notice_reason(answer: &DispatchResponse) -> Value {
    if code_of(answer) == (503, json!("recovery_required")) {
        body(answer)["current"]["reason"].clone()
    } else {
        Value::Null
    }
}

#[tokio::test]
async fn test_inbox_enrollment_at_a_restored_account_behind_its_mark_stays_failing() {
    // A restore to the count before an acknowledged append is behind the mark. An
    // enrollment there commits a write of its own and brings the count back to the mark's,
    // with a fresh tag: the same count, another history, so the account still fails stop,
    // now as a fork, and the append's `seq` is never given out again (Dispatch wire 7.3,
    // Table 1).
    let Some(replay) = replay().await else { return };
    with_bob(&replay).await;
    let id = alice_id();
    let version = apps_version(&replay).await;
    let last_seq = sql_value(&replay, "SELECT last_seq FROM accounts WHERE id = $1").await;
    save_image(&replay, &id, "before_append").await;
    let answer = from_shop(&replay, to_wallet(1, false), Some(version), None).await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    let marked = alice_mark(&replay).await;
    restore_image(&replay, &id, "before_append").await;
    let again = from_shop(&replay, to_wallet(2, false), Some(version), None).await;
    assert_eq!(notice_reason(&again), json!("behind"));
    // The signer enrolls again at the restored account: the enrollment commits its
    // receipt, which counts.
    let at = ms(&at());
    let enrollment = alice_enrollment_body(&replay, 9, None, None, at).await;
    let enrolled = replay
        .service
        .handle(signer_request("POST", "/v1/enroll", enrollment, at))
        .await;
    assert_eq!(
        enrolled.status,
        200,
        "{}",
        String::from_utf8_lossy(&enrolled.body)
    );
    assert_eq!(state_version_of(&replay, &id).await, marked.state_version);
    assert_ne!(state_tag_of(&replay, &id).await, marked.state_tag);
    assert_eq!(
        alice_mark(&replay).await,
        marked,
        "no mark moves while failing"
    );
    let again = from_shop(&replay, to_wallet(3, false), Some(version), None).await;
    assert_eq!(notice_reason(&again), json!("fork"));
    assert_eq!(
        sql_value(&replay, "SELECT last_seq FROM accounts WHERE id = $1").await,
        last_seq,
        "the lost seq not given out again"
    );
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_inbox_restored_image_at_the_marks_count_with_another_history_is_a_fork() {
    // An append commits and the process stops before its mark moves: no answer went out.
    // Keep that image. A restore of the marked image serves on, healthy, and acknowledges
    // another append at the same count and `seq`. A restore of the kept image is then at
    // the mark's head and count, but without the acknowledged append: its tag tells it, a
    // fork (Dispatch wire 7.3, Table 1).
    use std::os::unix::fs::PermissionsExt;
    let Some(replay) = replay().await else { return };
    with_bob(&replay).await;
    let id = alice_id();
    let version = apps_version(&replay).await;
    save_image(&replay, &id, "marked").await;
    let marks_dir = replay.key_dir().join("accounts").join("marks");
    std::fs::set_permissions(&marks_dir, std::fs::Permissions::from_mode(0o500))
        .expect("read-only");
    let unanswered = from_shop(&replay, to_wallet(1, false), Some(version), None).await;
    std::fs::set_permissions(&marks_dir, std::fs::Permissions::from_mode(0o700)).expect("writable");
    assert_eq!(code_of(&unanswered), (503, json!("unavailable")));
    save_image(&replay, &id, "unanswered").await;
    restore_image(&replay, &id, "marked").await;
    let answer = from_shop(&replay, to_wallet(2, false), Some(version), None).await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    let mark = alice_mark(&replay).await;
    restore_image(&replay, &id, "unanswered").await;
    assert_eq!(state_version_of(&replay, &id).await, mark.state_version);
    let next = from_shop(&replay, to_wallet(3, false), Some(version), None).await;
    assert_eq!(notice_reason(&next), json!("fork"));
    assert_eq!(alice_mark(&replay).await, mark);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_inbox_a_dropped_retired_key_is_answered_as_retired() {
    // A retired record dropped past `max_retired_keys` keeps its kid registered, so an
    // envelope wrapped to it gets `409 stale_key` with the app's current record, as any
    // retired key does, and its kid isn't among `unknown_kids` (Dispatch wire 9.2, 7.6).
    let Some(replay) = replay().await else { return };
    with_bob(&replay).await;
    let version = apps_version(&replay).await;
    let keys = vectors("keys.json");
    let wallet = pubky_dispatch_core::enc::app_id_decode(
        app(&keys, "wallet")["app_id"].as_str().expect("app id"),
    )
    .expect("app id");
    let dropped = [9u8; 32];
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    sqlx::query(
        "INSERT INTO receive_keys (account_id, kid, app_id, n, record) \
         VALUES ($1, $2, $3, 100, NULL)",
    )
    .bind(alice_id())
    .bind(pubky_dispatch_core::enc::kid(&dropped).as_slice())
    .bind(wallet.as_slice())
    .execute(&mut conn)
    .await
    .expect("dropped key");
    let envelope = seal(
        &hex32(&alice(&keys)["public_hex"]),
        &[Recipient::new(dropped)],
        &[0; 10],
        false,
    )
    .expect("seal");
    let answer = from_shop(&replay, envelope, Some(version), None).await;
    assert_eq!(code_of(&answer), (409, json!("stale_key")));
    let current = &body(&answer)["current"];
    assert_eq!(current["unknown_kids"], json!([]));
    assert_eq!(
        current["receive_keys"][0]["app_id"],
        app(&keys, "wallet")["app_id"]
    );
    assert!(current["receive_keys"][0]["record"].is_object());
    replay.db.drop_database().await.expect("drop");
}

/// Start the next generation in place, as after a provider loss at this service, which clears
/// the account's registrations (Dispatch wire 7.4.2, spec 12.6).
async fn recover_in_place(replay: &Replay) {
    let key = pubky_dispatch_core::keys::IdentityKey::from_secret(hex32(
        &alice(&vectors("keys.json"))["secret_hex"],
    ));
    let v3 = doc("alice identity.json");
    let held =
        pubky_dispatch_core::records::IdentityDoc::verify(&v3, &key.public()).expect("version 3");
    let mut next = held.body().clone();
    next.version += 1;
    next.generation += 1;
    next.inbox.service_key = service_public(replay);
    next.recovery_from = Some(held.generation());
    let next = pubky_dispatch_core::records::IdentityDoc::sign(&key, next).expect("sign");
    let delivery = pubky_dispatch_core::http::IdentityDelivery {
        identity: next.signed().clone(),
        prev: Some(held.hash()),
    }
    .to_json();
    let path = format!("/v1/{}/identity", alice_id());
    let answer = replay
        .service
        .handle(signer_request("PUT", &path, delivery, ms(&at())))
        .await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
}

#[tokio::test]
async fn test_inbox_a_kid_a_recovery_in_place_cleared_is_unknown() {
    // A recovery in place clears the account's registrations (Dispatch wire 7.4.2): a kid
    // registered before is one the service holds no registration for, so an envelope
    // wrapped to it lists it in `unknown_kids` (7.6).
    let Some(replay) = replay().await else { return };
    with_bob(&replay).await;
    recover_in_place(&replay).await;
    // The wallet registers again at the new generation, under a new key.
    let keys = vectors("keys.json");
    let wallet = app(&keys, "wallet");
    let identity = hex32(&alice(&keys)["public_hex"]);
    let app_keys = AppKeys::from_secrets(
        hex32(&wallet["signing_secret_hex"]),
        hex32(&wallet["bundle_secret_hex"]),
    );
    let cert = pubky_dispatch_core::records::AppCert::verify(&doc("wallet certificate"), &identity)
        .expect("certificate");
    let key = pubky_dispatch_core::keys::ReceiveKey::from_secret(1, [77; 32]);
    let record = pubky_dispatch_core::records::ReceiveKeyRecord::sign(
        &app_keys,
        &cert,
        pubky_dispatch_core::records::ReceiveKeyBody::new(&cert, &key),
    )
    .expect("record");
    let ops = sign_batch(
        &app_keys,
        &identity,
        Some(cert.app_id()),
        2,
        [62; 16],
        vec![
            (
                Vec::new(),
                OpKind::AppPut {
                    record: doc("wallet app record"),
                },
            ),
            (
                Vec::new(),
                OpKind::ReceiveKeyPut {
                    record: record.signed().clone(),
                },
            ),
        ],
    )
    .expect("batch");
    let path = format!("/v1/{}/ops", alice_id());
    let answer = replay
        .service
        .handle(app_request(
            wallet,
            "POST",
            &path,
            OpsRequest::new(&ops, None).to_json(),
            ms(&at()),
        ))
        .await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    // An envelope wrapped to the wallet's key from before the recovery.
    let version = apps_version(&replay).await;
    let path = format!("/v1/{}/inbox?apps_version={version}", alice_id());
    let answer = replay
        .service
        .handle(app_request(
            wallet,
            "POST",
            &path,
            to_wallet(13, false),
            ms(&at()),
        ))
        .await;
    assert_eq!(code_of(&answer), (409, json!("stale_key")));
    let old_kid = pubky_dispatch_core::enc::kid(
        &unb64(wallet["receive_key"]["public"].as_str().expect("public"))
            .expect("b64")
            .try_into()
            .expect("32"),
    );
    assert_eq!(
        body(&answer)["current"]["unknown_kids"],
        json!([b64(&old_kid)])
    );
    replay.db.drop_database().await.expect("drop");
}
