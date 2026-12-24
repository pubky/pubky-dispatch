//! `POST /v1/{id}/ops` on the service (Dispatch wire 6.4), against PostgreSQL: the callers and
//! their authentication, retries, the generation, no-ops and unchanged batches with a cursor,
//! the operation and control rates, the per-kind limits, and a refused batch
//! leaving nothing behind.
//!
//! Each test starts from alice's account as `chain.json` builds it: `identity.json` version 3
//! and the wallet registered. Set `PUBKY_DISPATCH_TEST_DATABASE_URL` to run them; see
//! `store::testing`.

// Test helpers fail the test on any error.
#![allow(clippy::expect_used, clippy::panic)]

mod support;

use pubky_dispatch::{http::Handler, limits::Limits, store::StoredApp};
use pubky_dispatch_core::{
    admission::PeerReason,
    claims::{ClaimFields, ClaimType},
    enc::pubky_key,
    http::header,
    keys::{AppKeys, IdentityKey, ReceiveKey},
    labels,
    ops::{Condition, OpKind, OpsRequest, Position, SignedOp, sign_batch},
    records::{
        AppCert, AppCertBody, AppRecord, AppRecordBody, MAX_CERT_BODY_BYTES,
        MAX_RECEIVE_KEY_BODY_BYTES, ReceiveKeyBody, ReceiveKeyRecord,
    },
    scopes::Permission,
    sig::SignedDoc,
    signing::Signs as _,
};
use serde_json::Value;
use sqlx::Connection;
use support::*;

/// The time of the tests' batches, after the registration.
const AT: &str = "2026-01-01T00:01:00.000Z";

fn alice_id() -> String {
    alice(&vectors("keys.json"))["pubky_id"]
        .as_str()
        .expect("id")
        .to_string()
}

fn alice_key() -> [u8; 32] {
    pubky_key(&alice_id()).expect("key")
}

/// Another identity's Pubky ID, for list entries.
fn bob() -> [u8; 32] {
    let keys = vectors("keys.json");
    let bob = keys["identities"]
        .as_array()
        .expect("identities")
        .iter()
        .find(|identity| identity["name"] != "alice")
        .expect("another identity");
    pubky_key(bob["pubky_id"].as_str().expect("id")).expect("key")
}

fn ops_path() -> String {
    format!("/v1/{}/ops", alice_id())
}

/// alice's account with the wallet registered, as `chain.json`'s seqs 1 to 4 leave it.
async fn registered(limits: Limits, time_required: bool) -> Option<Replay> {
    let mut replay = replay_with(limits.clone()).await?;
    serve_alice(&replay).await;
    let chain = vectors("chain.json");
    let item = &chain["items"].as_array().expect("items")[2];
    let at = item_time(item);
    set_time(&replay.clock, &at);
    let ops: Vec<SignedOp> = [2, 3]
        .iter()
        .map(|i| {
            let signed: SignedDoc =
                serde_json::from_value(chain["items"][*i]["item"].clone()).expect("op");
            SignedOp::peek(&signed).expect("op")
        })
        .collect();
    let (status, body) = post_app(&replay, "wallet", &ops, None, &at).await;
    assert_eq!(status, 200, "registered: {body}");
    set_time(&replay.clock, AT);
    if time_required {
        replay.time = std::sync::Arc::new(pubky_dispatch::time::TrustedTime::new(
            pubky_dispatch::time::TrustedTimeConfig::default(),
            replay.clock.clone(),
        ));
        replay.service = replay.restarted_with(limits);
    }
    Some(replay)
}

/// A batch of the wallet's, with batch ID `[id; 16]`, at generation `generation`.
fn wallet_batch(id: u8, generation: u64, kinds: Vec<(Vec<Condition>, OpKind)>) -> Vec<SignedOp> {
    let keys = vectors("keys.json");
    let wallet = app(&keys, "wallet");
    let key = ed25519_dalek::SigningKey::from_bytes(&hex32(&wallet["signing_secret_hex"]));
    let app_id: [u8; 16] = hex::decode(wallet["app_id_bytes_hex"].as_str().expect("hex"))
        .expect("hex")
        .try_into()
        .expect("16 bytes");
    sign_batch(
        &key,
        &alice_key(),
        Some(app_id),
        generation,
        [id; 16],
        kinds,
    )
    .expect("batch")
}

fn keep_peer(pubky: [u8; 32]) -> (Vec<Condition>, OpKind) {
    (
        Vec::new(),
        OpKind::AllowPut {
            pubky,
            reason: PeerReason::Kept,
        },
    )
}

/// Post `ops` from the app `keys.json` names `app_name` at `at`: the status and the body.
async fn post_app(
    replay: &Replay,
    app_name: &str,
    ops: &[SignedOp],
    cursor: Option<Position>,
    at: &str,
) -> (u16, Value) {
    let (status, body, _) = post_app_with_head(replay, app_name, ops, cursor, at).await;
    (status, body)
}

/// [`post_app`], with the answer's `Dispatch-Head`.
async fn post_app_with_head(
    replay: &Replay,
    app_name: &str,
    ops: &[SignedOp],
    cursor: Option<Position>,
    at: &str,
) -> (u16, Value, Option<String>) {
    let keys = vectors("keys.json");
    let body = OpsRequest::new(ops, cursor).to_json();
    let request = app_request(app(&keys, app_name), "POST", &ops_path(), body, ms(at));
    answer_of(replay.service.handle(request).await)
}

fn answer_of(answer: pubky_dispatch::http::DispatchResponse) -> (u16, Value, Option<String>) {
    let head = header_text(&answer, header::HEAD).map(str::to_string);
    let body = serde_json::from_slice(&answer.body).unwrap_or(Value::Null);
    (answer.status, body, head)
}

/// The head `seq` an answer names.
fn head_seq(body: &Value) -> u64 {
    body["head"]["seq"].as_u64().expect("head seq")
}

async fn wallet_app(replay: &Replay) -> StoredApp {
    let mut txn = replay
        .db
        .store()
        .begin(&alice_id())
        .await
        .expect("begin")
        .expect("account");
    let keys = vectors("keys.json");
    let id = app(&keys, "wallet")["app_id_bytes_hex"]
        .as_str()
        .expect("hex")
        .to_string();
    txn.apps()
        .await
        .expect("apps")
        .into_iter()
        .find(|stored| hex::encode(stored.app_id) == id)
        .expect("the wallet")
}

#[tokio::test]
async fn test_ops_retry_returns_the_original_proofs() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let ops = wallet_batch(1, 1, vec![keep_peer(bob())]);
    let (status, first) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{first}");
    assert_eq!(first["proofs"].as_array().expect("proofs").len(), 1);
    assert_eq!(head_seq(&first), 5);
    // The same batch again: the same proofs, no new chain item.
    let (status, again) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{again}");
    assert_eq!(again["proofs"], first["proofs"]);
    assert_eq!(head_seq(&again), 5);
    // Its ID with other operations is a conflict.
    let reused = wallet_batch(1, 1, vec![keep_peer(alice_key())]);
    let (status, body) = post_app(&replay, "wallet", &reused, None, AT).await;
    assert_eq!((status, body["code"].as_str()), (409, Some("conflict")));
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_stale_generation() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let ops = wallet_batch(2, 2, vec![keep_peer(bob())]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "stale_generation");
    assert_eq!(body["current"]["generation"], 1);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_unchanged_batches_and_the_cursor() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let held = wallet_app(&replay).await.record.expect("record");
    let app_put = || {
        wallet_batch(
            3,
            1,
            vec![(
                Vec::new(),
                OpKind::AppPut {
                    record: held.clone(),
                },
            )],
        )
    };
    // The held record again: a no-op, no proof and no chain item.
    let (status, body) = post_app(&replay, "wallet", &app_put(), None, AT).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["proofs"], Value::Array(Vec::new()));
    assert_eq!(head_seq(&body), 4);
    // With cursor.set: checked, the cursor moves, still no proof.
    let position = Position {
        generation: 1,
        seq: 4,
    };
    let (status, body) = post_app(&replay, "wallet", &app_put(), Some(position), AT).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["proofs"], Value::Array(Vec::new()));
    assert_eq!(wallet_app(&replay).await.cursor, Some(position));
    // A cursor past the newest seq, or at another generation, is 400.
    for bad in [
        Position {
            generation: 1,
            seq: 5,
        },
        Position {
            generation: 2,
            seq: 1,
        },
    ] {
        let (status, body) = post_app(&replay, "wallet", &app_put(), Some(bad), AT).await;
        assert_eq!(status, 400, "{body}");
    }
    assert_eq!(wallet_app(&replay).await.cursor, Some(position));
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_callers_and_authentication() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    // The phone has no record: a first call without its app.put is 403 not_current.
    let keys = vectors("keys.json");
    let phone = app(&keys, "phone");
    let key = ed25519_dalek::SigningKey::from_bytes(&hex32(&phone["signing_secret_hex"]));
    let phone_id: [u8; 16] = hex::decode(phone["app_id_bytes_hex"].as_str().expect("hex"))
        .expect("hex")
        .try_into()
        .expect("16 bytes");
    let ops = sign_batch(
        &key,
        &alice_key(),
        Some(phone_id),
        1,
        [4; 16],
        vec![keep_peer(bob())],
    )
    .expect("batch");
    let (status, body, head) = post_app_with_head(&replay, "phone", &ops, None, AT).await;
    assert_eq!((status, body["code"].as_str()), (403, Some("not_current")));
    assert!(head.is_none(), "nothing verified the request");

    // The wallet's batch, with the request signed by another key: 401 bad_signature.
    let ops = wallet_batch(5, 1, vec![keep_peer(bob())]);
    let body = OpsRequest::new(&ops, None).to_json();
    let mut request = app_request(phone, "POST", &ops_path(), body, ms(AT));
    request.headers.insert(
        header::APP,
        app(&keys, "wallet")["app_id"]
            .as_str()
            .expect("id")
            .parse()
            .expect("header"),
    );
    let answer = replay.service.handle(request).await;
    let body: Value = serde_json::from_slice(&answer.body).expect("json");
    assert_eq!(
        (answer.status, body["code"].as_str()),
        (401, Some("bad_signature"))
    );
    assert!(header_text(&answer, header::HEAD).is_none());

    // An app of another identity: authenticated by its certificate first (Dispatch wire
    // 7.2), so 400 without one, then 403 not_admitted.
    let shop = app(&keys, "shop");
    let ops = OpsRequest::new(&wallet_batch(6, 1, vec![keep_peer(bob())]), None).to_json();
    let mut request = app_request(shop, "POST", &ops_path(), ops.clone(), ms(AT));
    request.headers.insert(
        header::IDENTITY,
        shop["identity"]
            .as_str()
            .expect("identity")
            .parse()
            .expect("header"),
    );
    assert_eq!(replay.service.handle(request).await.status, 400);
    let request = other_request("shop", ORIGIN, "POST", &ops_path(), ops, None, ms(AT));
    let answer = replay.service.handle(request).await;
    let body: Value = serde_json::from_slice(&answer.body).expect("json");
    assert_eq!(
        (answer.status, body["code"].as_str()),
        (403, Some("not_admitted"))
    );

    // The signer has no cursor.
    let request = signer_request(
        "POST",
        &ops_path(),
        OpsRequest::new(
            &[],
            Some(Position {
                generation: 1,
                seq: 1,
            }),
        )
        .to_json(),
        ms(AT),
    );
    let answer = replay.service.handle(request).await;
    assert_eq!(answer.status, 400);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_refuses_an_operation_with_more_than_64_conditions() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let step = Condition::ClaimStep {
        claim_key: [9; 32],
        step: 0,
    };
    let (_, keep) = keep_peer(bob());
    let most = wallet_batch(7, 1, vec![(vec![step; 64], keep)]);
    // One more, signed by hand: a writer of ours signs no such operation.
    let keys = vectors("keys.json");
    let wallet = app(&keys, "wallet");
    let key = ed25519_dalek::SigningKey::from_bytes(&hex32(&wallet["signing_secret_hex"]));
    let mut body: Value =
        serde_json::from_slice(&most[0].signed().body_bytes().expect("body")).expect("json");
    let conditions = body["conditions"].as_array_mut().expect("conditions");
    conditions.push(conditions[0].clone());
    let bytes = serde_json::to_vec(&body).expect("json");
    let sig = key.sign_fields("pubky-dispatch/v1/op", &[&alice_key(), &bytes]);
    let over = serde_json::to_vec(&serde_json::json!({
        "ops": [SignedDoc::from_parts(&bytes, &sig)]
    }))
    .expect("json");
    let request = app_request(wallet, "POST", &ops_path(), over, ms(AT));
    let (status, refused, _) = answer_of(replay.service.handle(request).await);
    assert_eq!(
        (status, refused["code"].as_str()),
        (400, Some("bad_request"))
    );
    // Nothing of it was applied, and 64 are taken.
    let (status, body) = post_app(&replay, "wallet", &most, None, AT).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(head_seq(&body), 5);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_control_rate() {
    let limits = Limits {
        control_per_min: 1,
        ..Limits::default()
    };
    let Some(replay) = registered(limits, false).await else {
        return;
    };
    // Removing what isn't there is a repeatable control mutation.
    let delete = |id| {
        wallet_batch(
            id,
            1,
            vec![(
                Vec::new(),
                OpKind::AllowDelete {
                    pubky: bob(),
                    reason: PeerReason::Kept,
                },
            )],
        )
    };
    let (status, body) = post_app(&replay, "wallet", &delete(7), None, AT).await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = post_app(&replay, "wallet", &delete(8), None, AT).await;
    assert_eq!((status, body["code"].as_str()), (429, Some("rate_limited")));
    assert!(body["retry_after"].as_u64().is_some());
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_peer_reason_quotas_are_independent() {
    let limits = Limits {
        max_kept_peers: 1,
        max_reply_peers: 1,
        ..Limits::default()
    };
    let Some(replay) = registered(limits, false).await else {
        return;
    };
    let put = |pubky, reason| OpKind::AllowPut { pubky, reason };
    let remove = |pubky, reason| OpKind::AllowDelete { pubky, reason };
    let kept = PeerReason::Kept;
    let reply = PeerReason::Reply;
    let bob = bob();
    let other = alice_key();
    // Fill each reason with a different peer, then repeat both at capacity.
    let cases = [
        (vec![put(bob, reply), put(other, kept)], None),
        (vec![put(bob, reply), put(other, kept)], None),
        (vec![put(bob, kept)], Some("kept_peers")),
        (vec![put(other, reply)], Some("reply_peers")),
        (vec![remove(other, kept), put(bob, kept)], None),
        (vec![put(other, reply)], Some("reply_peers")),
        (vec![put(other, kept)], Some("kept_peers")),
        (vec![remove(bob, reply), put(other, reply)], None),
    ];
    for (index, (operations, full)) in cases.into_iter().enumerate() {
        let kinds = operations
            .into_iter()
            .map(|kind| (Vec::new(), kind))
            .collect();
        let batch = wallet_batch(40 + u8::try_from(index).expect("case"), 1, kinds);
        let (status, body) = post_app(&replay, "wallet", &batch, None, AT).await;
        if let Some(limit) = full {
            assert_eq!(status, 429, "{body}");
            assert_eq!(body["code"], "quota_exceeded");
            assert_eq!(body["current"]["limit"], limit);
        } else {
            assert_eq!(status, 200, "{body}");
        }
    }
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_refused_batch_leaves_nothing() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    // The kept peer is added, then an unknown invite code's delete refuses the whole batch.
    let ops = wallet_batch(
        12,
        1,
        vec![
            keep_peer(bob()),
            (Vec::new(), OpKind::InviteCodeDelete { code_hash: [9; 32] }),
        ],
    );
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!((status, body["code"].as_str()), (404, Some("not_found")));
    let mut txn = replay
        .db
        .store()
        .begin(&alice_id())
        .await
        .expect("begin")
        .expect("account");
    assert!(
        txn.peer_admissions(&[bob()])
            .await
            .expect("entries")
            .is_empty()
    );
    assert_eq!(txn.head().last_seq, 4);
    assert!(txn.batch_record(&[12; 16]).await.expect("batch").is_none());
    drop(txn);
    replay.db.drop_database().await.expect("drop");
}

/// The wallet's keys and the certificate its record carries.
async fn wallet_keys(replay: &Replay) -> (AppKeys, AppCert) {
    let keys = vectors("keys.json");
    let wallet = app(&keys, "wallet");
    let app_keys = AppKeys::from_secrets(
        hex32(&wallet["signing_secret_hex"]),
        hex32(&wallet["bundle_secret_hex"]),
    );
    let record = wallet_app(replay).await.record.expect("record");
    let cert = AppRecord::verify(&record, &alice_key())
        .expect("record")
        .cert()
        .clone();
    (app_keys, cert)
}

fn receive_key_put(keys: &AppKeys, cert: &AppCert, n: u64, seed: u8) -> (Vec<Condition>, OpKind) {
    let key = ReceiveKey::from_secret(n, [seed; 32]);
    let record =
        ReceiveKeyRecord::sign(keys, cert, ReceiveKeyBody::new(cert, &key)).expect("record");
    (
        Vec::new(),
        OpKind::ReceiveKeyPut {
            record: record.signed().clone(),
        },
    )
}

/// A request claiming to be the wallet's, with a signature nobody made.
fn forged(at: &str) -> pubky_dispatch::http::DispatchRequest {
    let keys = vectors("keys.json");
    let body = OpsRequest::new(
        &[],
        Some(Position {
            generation: 1,
            seq: 0,
        }),
    )
    .to_json();
    let mut request = app_request(app(&keys, "wallet"), "POST", &ops_path(), body, ms(at));
    request.headers.insert(
        header::SIGNATURE,
        pubky_dispatch_core::enc::b64(&[7; 64])
            .parse()
            .expect("header"),
    );
    request
}

async fn stamped_time(replay: &Replay) -> i64 {
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    let at: i64 = sqlx::query_scalar("SELECT stamped_time_ms FROM accounts WHERE id = $1")
        .bind(alice_id())
        .fetch_one(&mut conn)
        .await
        .expect("account");
    conn.close().await.expect("close");
    at
}

#[tokio::test]
async fn test_ops_unverified_app_takes_no_lock_and_changes_nothing() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let before = stamped_time(&replay).await;
    // The account's lock is held: an unverified request is answered without it.
    let held = replay
        .db
        .store()
        .begin(&alice_id())
        .await
        .expect("begin")
        .expect("account");
    let answer = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        replay.service.handle(forged(AT)),
    )
    .await
    .expect("answered without waiting for the lock");
    drop(held);
    let (status, body, head) = answer_of(answer);
    assert_eq!(
        (status, body["code"].as_str()),
        (401, Some("bad_signature"))
    );
    assert!(head.is_none());
    assert_eq!(stamped_time(&replay).await, before, "nothing was stamped");
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_unverified_app_at_a_staged_account_gets_no_head() {
    let Some(replay) = replay().await else { return };
    // Enrolled, with no identity.json yet: staged.
    set_time(&replay.clock, AT);
    let enrollment = fresh_alice_enrollment(&replay, ms(AT)).await;
    assert_eq!(replay.service.handle(enrollment).await.status, 200);
    let (status, body, head) = answer_of(replay.service.handle(forged(AT)).await);
    assert_ne!(status, 503, "{body}");
    assert!(head.is_none(), "no head before the caller verifies");
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_every_kid_a_batch_registers_is_kept() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let (keys, cert) = wallet_keys(&replay).await;
    let two = wallet_batch(
        15,
        1,
        vec![
            receive_key_put(&keys, &cert, 1, 41),
            receive_key_put(&keys, &cert, 2, 42),
        ],
    );
    let (status, body) = post_app(&replay, "wallet", &two, None, AT).await;
    assert_eq!(status, 200, "{body}");
    // The first key's kid again, under the next n: registered already.
    let again = wallet_batch(16, 1, vec![receive_key_put(&keys, &cert, 3, 41)]);
    let (status, body) = post_app(&replay, "wallet", &again, None, AT).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (400, Some("bad_request")),
        "{body}"
    );
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_revoked_expired_and_unpermitted_apps() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    // A signer-only operation from an app: 403 permission_missing, with the head.
    let (_, cert) = wallet_keys(&replay).await;
    let cert_put = wallet_batch(
        17,
        1,
        vec![(
            Vec::new(),
            OpKind::CertPut {
                target_app_id: cert.app_id(),
                cert: cert.signed().clone(),
            },
        )],
    );
    let (status, body, head) = post_app_with_head(&replay, "wallet", &cert_put, None, AT).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("permission_missing"))
    );
    assert!(head.is_some(), "the caller verified");
    // Revoked: 403 not_current.
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    sqlx::query(
        "INSERT INTO kept_app_ids (account_id, app_id, reason, at_ms) VALUES ($1, $2, 'revoked', 0)",
    )
    .bind(alice_id())
    .bind(cert.app_id().as_slice())
    .execute(&mut conn)
    .await
    .expect("revoke");
    conn.close().await.expect("close");
    let ops = wallet_batch(19, 1, vec![keep_peer(bob())]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!((status, body["code"].as_str()), (403, Some("not_current")));
    // Expired too: 403 cert_expired, which comes before the standing. Last, as the stamped
    // time never goes back.
    let expired = "2026-12-01T00:00:00.000Z";
    set_time(&replay.clock, expired);
    let ops = wallet_batch(18, 1, vec![keep_peer(bob())]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, expired).await;
    assert_eq!((status, body["code"].as_str()), (403, Some("cert_expired")));
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_signer_renews_an_app_whose_certificate_expired() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let (app_keys, old) = wallet_keys(&replay).await;
    // The wallet's certificate has expired: it is refused.
    let expired = "2026-12-01T00:00:00.000Z";
    set_time(&replay.clock, expired);
    let ops = wallet_batch(30, 1, vec![keep_peer(bob())]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, expired).await;
    assert_eq!((status, body["code"].as_str()), (403, Some("cert_expired")));
    // The signer's renewal, a cert.put and the first part of a full bundle made for it, in
    // one batch: taken although identity.json still lists the expired certificate (Dispatch
    // wire 3.8 step 1, 6.2).
    let alice = IdentityKey::from_secret(hex32(&alice(&vectors("keys.json"))["secret_hex"]));
    let issued = ms(expired) - 1_000;
    let renewed = AppCert::issue(
        &alice,
        AppCertBody::new(
            alice_key(),
            app_keys.signing_public(),
            app_keys.bundle_public(),
            old.scopes().to_vec(),
            old.permissions(),
            issued,
            issued + 180 * 86_400_000,
        ),
    )
    .expect("cert");
    let part = pubky_dispatch_core::records::seal_bundle_parts(&alice, &renewed, 1, 1, &|_| true)
        .expect("bundle")
        .remove(0);
    let renewal = sign_batch(
        &alice,
        &alice_key(),
        None,
        1,
        [31; 16],
        vec![
            (
                Vec::new(),
                OpKind::CertPut {
                    target_app_id: renewed.app_id(),
                    cert: renewed.signed().clone(),
                },
            ),
            (
                Vec::new(),
                OpKind::KeyBundlePut(pubky_dispatch_core::ops::KeyBundlePut {
                    target_app_id: renewed.app_id(),
                    bundle: part.bundle,
                    first_epoch: part.first_epoch,
                    last_epoch: part.last_epoch,
                }),
            ),
        ],
    )
    .expect("batch");
    let request = signer_request(
        "POST",
        &ops_path(),
        OpsRequest::new(&renewal, None).to_json(),
        ms(expired),
    );
    let (status, body, _) = answer_of(replay.service.handle(request).await);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["proofs"].as_array().map(Vec::len), Some(2));
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_first_call_with_an_unlisted_certificate() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    // A certificate alice issued for an app her identity.json doesn't list.
    let keys = AppKeys::from_secrets([21; 32], [22; 32]);
    let alice = IdentityKey::from_secret(hex32(&alice(&vectors("keys.json"))["secret_hex"]));
    let cert = AppCert::issue(
        &alice,
        AppCertBody::new(
            alice_key(),
            keys.signing_public(),
            keys.bundle_public(),
            vec!["neutral".into()],
            &[],
            ms("2025-12-01T00:00:00.000Z"),
            ms("2026-06-01T00:00:00.000Z"),
        ),
    )
    .expect("cert");
    let record =
        AppRecord::sign(&keys, AppRecordBody::new(&cert, Vec::new(), ms(AT))).expect("record");
    let ops = sign_batch(
        &keys,
        &alice_key(),
        Some(cert.app_id()),
        1,
        [20; 16],
        vec![(
            Vec::new(),
            OpKind::AppPut {
                record: record.signed().clone(),
            },
        )],
    )
    .expect("batch");
    let caller = serde_json::json!({
        "app_id": pubky_dispatch_core::enc::zbase32_encode(&cert.app_id()),
        "signing_secret_hex": hex::encode([21u8; 32]),
    });
    let body = OpsRequest::new(&ops, None).to_json();
    let request = app_request(&caller, "POST", &ops_path(), body, ms(AT));
    let (status, body, _) = answer_of(replay.service.handle(request).await);
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("not_current")),
        "{body}"
    );
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_operation_signature_failures_count_against_the_source() {
    let limits = Limits {
        auth_failures_per_source_per_min: 2,
        ..Limits::default()
    };
    let Some(replay) = registered(limits, false).await else {
        return;
    };
    // A request the wallet signed, carrying an operation whose signature doesn't verify.
    let keys = vectors("keys.json");
    let ops = wallet_batch(21, 1, vec![keep_peer(bob())]);
    let mut entry = serde_json::to_value(ops[0].signed()).expect("op");
    entry["sig"] = Value::String(pubky_dispatch_core::enc::b64(&[9; 64]));
    let body = serde_json::to_vec(&serde_json::json!({ "ops": [entry] })).expect("body");
    let send = || {
        let mut request = app_request(
            app(&keys, "wallet"),
            "POST",
            &ops_path(),
            body.clone(),
            ms(AT),
        );
        request.source = Some(pubky_dispatch::http::source::NetworkSource::of(
            "203.0.113.7".parse().expect("ip"),
        ));
        request
    };
    let (status, body, _) = answer_of(replay.service.handle(send()).await);
    assert_eq!(
        (status, body["code"].as_str()),
        (401, Some("bad_signature"))
    );
    // One bad request counts once.
    let claimed = (
        alice_id(),
        alice_id(),
        Some(
            app(&keys, "wallet")["app_id"]
                .as_str()
                .expect("id")
                .to_string(),
        ),
    );
    assert_eq!(
        replay
            .service
            .failed_authentications()
            .claimed(&claimed, ms(AT)),
        1
    );
    let (status, _, _) = answer_of(replay.service.handle(send()).await);
    assert_eq!(status, 401, "the second of two");
    let (status, body, _) = answer_of(replay.service.handle(send()).await);
    assert_eq!(
        (status, body["code"].as_str()),
        (429, Some("rate_limited")),
        "{body}"
    );
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_refusal_after_writing_leaves_nothing_but_the_stamp() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    // The batch is chained, then keeping its claim entry fails.
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    for statement in [
        "CREATE FUNCTION refuse() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$ \
         LANGUAGE plpgsql",
        "CREATE TRIGGER refuse BEFORE INSERT ON claim_entries FOR EACH ROW EXECUTE FUNCTION refuse()",
    ] {
        sqlx::query(statement)
            .execute(&mut conn)
            .await
            .expect("trigger");
    }
    let attempt = OpKind::Claim(ClaimFields {
        claim_key: vec![7; 32],
        kind: ClaimType::Attempt,
        expected_step: 0,
        attempt_id: vec![8; 16],
        orphan_after: Some(60),
        deadline: None,
        basis: None,
        evidence_ref: None,
    });
    let ops = wallet_batch(22, 1, vec![keep_peer(bob()), (Vec::new(), attempt)]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (503, Some("unavailable")),
        "{body}"
    );
    let (last_seq, items, entries, claims, last_seen): (i64, i64, i64, i64, Option<i64>) =
        sqlx::query_as(
            "SELECT a.last_seq, \
             (SELECT count(*) FROM chain_items c WHERE c.account_id = a.id), \
             (SELECT count(*) FROM peer_admissions l WHERE l.account_id = a.id), \
             (SELECT count(*) FROM claims k WHERE k.account_id = a.id), \
             (SELECT max(last_seen_ms) FROM apps p WHERE p.account_id = a.id) \
             FROM accounts a WHERE a.id = $1",
        )
        .bind(alice_id())
        .fetch_one(&mut conn)
        .await
        .expect("account");
    assert_eq!(
        (last_seq, items, entries, claims),
        (4, 4, 0, 0),
        "nothing kept"
    );
    assert_eq!(
        last_seen,
        Some(i64::try_from(ms(AT)).expect("time")),
        "the app was seen"
    );
    conn.close().await.expect("close");
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_cursor_never_moves_back() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let at = |seq| Position { generation: 1, seq };
    let (status, body) = post_app(&replay, "wallet", &[], Some(at(4)), AT).await;
    assert_eq!(status, 200, "{body}");
    // Behind the cursor: no error, and the cursor stays.
    let (status, body) = post_app(&replay, "wallet", &[], Some(at(2)), AT).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(wallet_app(&replay).await.cursor, Some(at(4)));
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_self_made_key_takes_no_lock() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    // A key of the caller's own, named by a record whose certificate alice never signed.
    let keys = AppKeys::from_secrets([31; 32], [32; 32]);
    let stranger = IdentityKey::from_secret([33; 32]);
    let cert = AppCert::issue(
        &stranger,
        AppCertBody::new(
            pubky_dispatch_core::signing::Signs::public_key(&stranger),
            keys.signing_public(),
            keys.bundle_public(),
            vec!["neutral".into()],
            &[],
            ms("2025-12-01T00:00:00.000Z"),
            ms("2026-06-01T00:00:00.000Z"),
        ),
    )
    .expect("cert");
    let record =
        AppRecord::sign(&keys, AppRecordBody::new(&cert, Vec::new(), ms(AT))).expect("record");
    let ops = sign_batch(
        &keys,
        &alice_key(),
        Some(cert.app_id()),
        1,
        [23; 16],
        vec![(
            Vec::new(),
            OpKind::AppPut {
                record: record.signed().clone(),
            },
        )],
    )
    .expect("batch");
    let caller = serde_json::json!({
        "app_id": pubky_dispatch_core::enc::zbase32_encode(&cert.app_id()),
        "signing_secret_hex": hex::encode([31u8; 32]),
    });
    let body = OpsRequest::new(&ops, None).to_json();
    let request = app_request(&caller, "POST", &ops_path(), body, ms(AT));
    let before = stamped_time(&replay).await;
    let held = replay
        .db
        .store()
        .begin(&alice_id())
        .await
        .expect("begin")
        .expect("account");
    let answer = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        replay.service.handle(request),
    )
    .await
    .expect("answered without waiting for the lock");
    drop(held);
    let (status, body, head) = answer_of(answer);
    assert_eq!(
        (status, body["code"].as_str()),
        (401, Some("bad_signature")),
        "{body}"
    );
    assert!(head.is_none());
    assert_eq!(stamped_time(&replay).await, before, "nothing was stamped");
    replay.db.drop_database().await.expect("drop");
}

fn claim(kind: ClaimType, expected_step: u64, deadline: Option<u64>) -> (Vec<Condition>, OpKind) {
    claim_at(7, kind, expected_step, deadline)
}

/// A claim entry of the claim key `[key; 32]`.
fn claim_at(
    key: u8,
    kind: ClaimType,
    expected_step: u64,
    deadline: Option<u64>,
) -> (Vec<Condition>, OpKind) {
    (
        Vec::new(),
        OpKind::Claim(ClaimFields {
            claim_key: vec![key; 32],
            kind,
            expected_step,
            attempt_id: vec![8; 16],
            orphan_after: (kind == ClaimType::Attempt).then_some(60),
            deadline,
            basis: (kind == ClaimType::Done).then_some(pubky_dispatch_core::claims::Basis::Owner),
            evidence_ref: None,
        }),
    )
}

/// `GET /claims` of the tests' claim key, as the wallet at `at`.
fn claim_read_request(at: &str) -> pubky_dispatch::http::DispatchRequest {
    let keys = vectors("keys.json");
    let path = format!(
        "/v1/{}/claims/{}",
        alice_id(),
        pubky_dispatch_core::enc::b64(&[7; 32])
    );
    app_request(app(&keys, "wallet"), "GET", &path, Vec::new(), ms(at))
}

async fn read_claim(replay: &Replay, at: &str) -> (u16, Value) {
    let (status, body, _) = answer_of(replay.service.handle(claim_read_request(at)).await);
    (status, body)
}

#[tokio::test]
async fn test_claims_deletion_waits_for_trusted_time() {
    let Some(replay) = registered(Limits::default(), true).await else {
        return;
    };
    let sample = |replay: &Replay| {
        use pubky_dispatch::time::Clock;
        replay.time.note(
            pubky_dispatch::time::TimeSample {
                utc_ms: replay.clock.now_ms(),
                uncertainty_ms: 0,
            },
            replay.clock.monotonic_ms(),
        );
    };
    sample(&replay);
    // An attempt pinned to a deadline a minute away, then done: a tombstone, deletable 30
    // days after the deadline.
    let deadline = ms(AT) + 60_000;
    let ops = wallet_batch(30, 1, vec![claim(ClaimType::Attempt, 0, Some(deadline))]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    let ops = wallet_batch(31, 1, vec![claim(ClaimType::Done, 1, None)]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(read_claim(&replay, AT).await.1["claim"]["tombstone"], true);
    // 31 days on, the sample is too old: no trusted time, so nothing is deleted.
    replay.clock.advance_ms(31 * 86_400_000);
    let later = pubky_dispatch_core::time::rfc3339(ms(AT) + 31 * 86_400_000);
    let (status, body) = read_claim(&replay, &later).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (503, Some("unavailable")),
        "{body}"
    );
    assert_eq!(claims_held(&replay).await, 1, "kept without trusted time");
    // With a fresh sample, it goes.
    sample(&replay);
    let (status, body) = read_claim(&replay, &later).await;
    assert_eq!((status, body["code"].as_str()), (404, Some("not_found")));
    assert_eq!(claims_held(&replay).await, 0);
    replay.db.drop_database().await.expect("drop");
}

/// How many claims alice's account holds.
async fn claims_held(replay: &Replay) -> i64 {
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    let held = sqlx::query_scalar("SELECT count(*) FROM claims WHERE account_id = $1")
        .bind(alice_id())
        .fetch_one(&mut conn)
        .await
        .expect("claims");
    conn.close().await.expect("close");
    held
}

#[tokio::test]
async fn test_claims_read_refusals() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    // The signer holds no claims.read.
    let path = format!(
        "/v1/{}/claims/{}",
        alice_id(),
        pubky_dispatch_core::enc::b64(&[7; 32])
    );
    let answer = replay
        .service
        .handle(signer_request("GET", &path, Vec::new(), ms(AT)))
        .await;
    let (status, body, _) = answer_of(answer);
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("permission_missing"))
    );
    // A claim key that isn't 32 bytes, and an unknown one.
    let keys = vectors("keys.json");
    let bad = format!("/v1/{}/claims/AAAA", alice_id());
    let request = app_request(app(&keys, "wallet"), "GET", &bad, Vec::new(), ms(AT));
    assert_eq!(answer_of(replay.service.handle(request).await).0, 400);
    let (status, body) = read_claim(&replay, AT).await;
    assert_eq!((status, body["code"].as_str()), (404, Some("not_found")));
    // An app of another identity: only own apps read claims, answered before the lock,
    // with no head (Dispatch wire 7.6).
    let request = other_request("shop", ORIGIN, "GET", &path, Vec::new(), None, ms(AT));
    let (status, body, head) = answer_of(replay.service.handle(request).await);
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("permission_missing"))
    );
    assert!(head.is_none(), "no head");
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_revoke_rules() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let keys = vectors("keys.json");
    let wallet = app(&keys, "wallet")["app_id"]
        .as_str()
        .expect("id")
        .to_string();
    let revoke = |app: &str, body: Vec<u8>| {
        signer_request(
            "POST",
            &format!("/v1/{}/apps/{app}/revoke", alice_id()),
            body,
            ms(AT),
        )
    };
    // The wallet registers an invite code, which its revocation withdraws.
    let invite = OpKind::InviteCodePut(pubky_dispatch_core::ops::InviteCodePut {
        code_hash: [5; 32],
        expires_at: ms(AT) + 86_400_000,
        max_uses: 1,
    });
    let ops = wallet_batch(32, 1, vec![(Vec::new(), invite)]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    // An unknown app is 404; a body is 400; an app may not revoke.
    let unknown = pubky_dispatch_core::enc::zbase32_encode(&[3; 16]);
    assert_eq!(
        answer_of(replay.service.handle(revoke(&unknown, Vec::new())).await).0,
        404
    );
    assert_eq!(
        answer_of(replay.service.handle(revoke(&wallet, b"{}".to_vec())).await).0,
        400
    );
    let by_app = app_request(
        app(&keys, "wallet"),
        "POST",
        &format!("/v1/{}/apps/{wallet}/revoke", alice_id()),
        Vec::new(),
        ms(AT),
    );
    let (status, body, _) = answer_of(replay.service.handle(by_app).await);
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("permission_missing"))
    );
    // The revocation: one proof, the code withdrawn, the app no longer current.
    let (status, body, head) = answer_of(replay.service.handle(revoke(&wallet, Vec::new())).await);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["proofs"].as_array().map(Vec::len), Some(1));
    assert!(head.is_some());
    let mut txn = replay
        .db
        .store()
        .begin(&alice_id())
        .await
        .expect("begin")
        .expect("account");
    assert!(txn.invites(&[[5; 32]]).await.expect("invites").is_empty());
    drop(txn);
    let ops = wallet_batch(33, 1, vec![keep_peer(bob())]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!((status, body["code"].as_str()), (403, Some("not_current")));
    replay.db.drop_database().await.expect("drop");
}

const DAY_MS: u64 = 86_400_000;

async fn claim_count(replay: &Replay) -> i64 {
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE account_id = $1")
        .bind(alice_id())
        .fetch_one(&mut conn)
        .await
        .expect("count");
    conn.close().await.expect("close");
    count
}

/// The public read of alice's `identity.json` at `at`: it authenticates nothing.
async fn public_read(replay: &Replay, at: &str) {
    set_time(&replay.clock, at);
    let read = pubky_dispatch::http::DispatchRequest {
        ..request(
            "GET",
            &format!("/v1/{}/identity", alice_id()),
            &[],
            Vec::new(),
        )
    };
    assert_eq!(replay.service.handle(read).await.status, 200);
}

#[tokio::test]
async fn test_claims_deletion_goes_by_the_time_base() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let deadline = ms(AT) + 60_000;
    let ops = wallet_batch(
        40,
        1,
        vec![
            claim(ClaimType::Attempt, 0, Some(deadline)),
            claim(ClaimType::Done, 1, None),
        ],
    );
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    // The wall clock runs past the deadline plus 30 days; the public read stamps that time.
    let ahead = pubky_dispatch_core::time::rfc3339(deadline + 31 * DAY_MS);
    public_read(&replay, &ahead).await;
    // It steps back: the stamped time stays ahead, the time base doesn't.
    let back = pubky_dispatch_core::time::rfc3339(ms(AT) + 120_000);
    set_time(&replay.clock, &back);
    let (status, body) = read_claim(&replay, &back).await;
    assert_eq!(status, 200, "not due by the time base: {body}");
    set_time(&replay.clock, &ahead);
    let (status, _) = read_claim(&replay, &ahead).await;
    assert_eq!(status, 404, "due by the time base");
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_claims_open_attempts_and_no_deadline_pins() {
    // A short claim age, so the wallet's certificate is still current when it passes.
    let limits = Limits {
        max_claim_age_ms: 10 * DAY_MS,
        ..Limits::default()
    };
    let Some(replay) = registered(limits.clone(), false).await else {
        return;
    };
    // Claim 7: an attempt pinned to a deadline, left open. Claim 9: pinned to no deadline,
    // then failed by its owner.
    let deadline = ms(AT) + 60_000;
    let ops = wallet_batch(
        41,
        1,
        vec![
            claim(ClaimType::Attempt, 0, Some(deadline)),
            claim_at(9, ClaimType::Attempt, 0, None),
            claim_at(9, ClaimType::Failed, 1, None),
        ],
    );
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    let read = |key: u8, at: String| {
        let keys = vectors("keys.json");
        let path = format!(
            "/v1/{}/claims/{}",
            alice_id(),
            pubky_dispatch_core::enc::b64(&[key; 32])
        );
        app_request(app(&keys, "wallet"), "GET", &path, Vec::new(), ms(&at))
    };
    // 31 days on, past the deadline plus the reconciliation window: the open attempt stays.
    let at = pubky_dispatch_core::time::rfc3339(ms(AT) + 31 * DAY_MS);
    set_time(&replay.clock, &at);
    // An operator raised max_claim_age_ms to 40 days: the failed claim stays too.
    let raised = replay.restarted_with(Limits {
        max_claim_age_ms: 40 * DAY_MS,
        ..limits
    });
    assert_eq!(raised.handle(read(7, at.clone())).await.status, 200, "open");
    assert_eq!(
        raised.handle(read(9, at.clone())).await.status,
        200,
        "under the raised age"
    );
    // At 10 days, it goes.
    assert_eq!(replay.service.handle(read(9, at.clone())).await.status, 404);
    assert_eq!(replay.service.handle(read(7, at)).await.status, 200);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_claims_deletion_is_bounded_and_kept() {
    let limits = Limits {
        max_claims: 1_000,
        claim_share_percent: 100,
        open_attempts_per_app: 1_000,
        ..Limits::default()
    };
    let Some(replay) = registered(limits, false).await else {
        return;
    };
    // 68 tombstones pinned to one deadline, four a batch.
    let deadline = ms(AT) + 60_000;
    for batch in 0..17u8 {
        let mut entries = Vec::new();
        for claim in 0..4u8 {
            let key = 100 + batch * 4 + claim;
            entries.push(claim_at(key, ClaimType::Attempt, 0, Some(deadline)));
            entries.push(claim_at(key, ClaimType::Done, 1, None));
        }
        let (status, body) = post_app(
            &replay,
            "wallet",
            &wallet_batch(50 + batch, 1, entries),
            None,
            AT,
        )
        .await;
        assert_eq!(status, 200, "{body}");
    }
    assert_eq!(claim_count(&replay).await, 68);
    // All are due. The public read deletes none.
    let due = pubky_dispatch_core::time::rfc3339(deadline + 31 * DAY_MS);
    public_read(&replay, &due).await;
    assert_eq!(claim_count(&replay).await, 68);
    // A refused request of a verified caller deletes a bounded batch, which its refusal
    // doesn't undo.
    let stale = wallet_batch(90, 2, vec![keep_peer(bob())]);
    let (status, _) = post_app(&replay, "wallet", &stale, None, &due).await;
    assert_eq!(status, 409);
    assert_eq!(claim_count(&replay).await, 4);
    let (status, _) = post_app(&replay, "wallet", &stale, None, &due).await;
    assert_eq!(status, 409);
    assert_eq!(claim_count(&replay).await, 0);
    replay.db.drop_database().await.expect("drop");
}

/// `GET /claims` with `query`, as the wallet at `at`.
async fn list_claims(replay: &Replay, query: &str, at: &str) -> (u16, Value) {
    let keys = vectors("keys.json");
    let path = format!("/v1/{}/claims{query}", alice_id());
    let request = app_request(app(&keys, "wallet"), "GET", &path, Vec::new(), ms(at));
    let (status, body, head) = answer_of(replay.service.handle(request).await);
    assert!(head.is_some(), "{query}: {body}");
    (status, body)
}

/// The first byte of each key of a page of claims.
fn listed_keys(page: &Value) -> Vec<u8> {
    let claims = page["claims"].as_array().expect("claims");
    claims
        .iter()
        .map(|claim| {
            let key = claim["claim_key"].as_str().expect("key");
            pubky_dispatch_core::enc::unb64_array::<32>(key).expect("key")[0]
        })
        .collect()
}

/// Claims whose keys order by their bytes as here, and not so by their text: open, done,
/// failed, open, done, failed.
const LISTED: [u8; 6] = [1, 7, 100, 200, 250, 255];

async fn write_listed(replay: &Replay) {
    let deadline = Some(ms(AT) + 60_000);
    for (n, key) in (0u8..).zip(LISTED) {
        let mut entries = vec![claim_at(key, ClaimType::Attempt, 0, deadline)];
        match n % 3 {
            0 => {}
            1 => entries.push(claim_at(key, ClaimType::Done, 1, None)),
            _ => entries.push(claim_at(key, ClaimType::Failed, 1, None)),
        }
        let ops = wallet_batch(40 + n, 1, entries);
        let (status, body) = post_app(replay, "wallet", &ops, None, AT).await;
        assert_eq!(status, 200, "{body}");
    }
}

#[tokio::test]
async fn test_claims_list_shows_what_single_reads_show_in_key_order() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let empty = list_claims(&replay, "", AT).await;
    assert_eq!((empty.0, listed_keys(&empty.1)), (200, Vec::new()));
    assert_eq!(empty.1["next"], Value::Null);
    write_listed(&replay).await;
    // Another account's claims at the same service.
    let bob = serve_bob(&replay).await;
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    let copied = sqlx::query(
        "INSERT INTO claims (account_id, claim_key, state, creator, tombstone, open_owners) \
         SELECT $2, decode(repeat('03', 32), 'hex'), state, creator, tombstone, open_owners \
         FROM claims WHERE account_id = $1 AND tombstone LIMIT 1",
    )
    .bind(alice_id())
    .bind(bob)
    .execute(&mut conn)
    .await
    .expect("bob's claim");
    assert_eq!(copied.rows_affected(), 1);
    conn.close().await.expect("close");

    let (status, page) = list_claims(&replay, "", AT).await;
    assert_eq!((status, listed_keys(&page)), (200, LISTED.to_vec()));
    assert_eq!(page["next"], Value::Null);
    assert_eq!(page["seq"].as_u64(), Some(last_seq(&replay).await));
    let keys = vectors("keys.json");
    let mut tombstones = 0;
    for claim in page["claims"].as_array().expect("claims") {
        let key = claim["claim_key"].as_str().expect("key");
        let path = format!("/v1/{}/claims/{key}", alice_id());
        let request = app_request(app(&keys, "wallet"), "GET", &path, Vec::new(), ms(AT));
        let (status, single, _) = answer_of(replay.service.handle(request).await);
        assert_eq!((status, &single["claim"]), (200, claim));
        tombstones += usize::from(claim["tombstone"] == true);
    }
    assert_eq!(tombstones, 2);
    replay.db.drop_database().await.expect("drop");
}

/// The newest `seq` of alice's chain.
async fn last_seq(replay: &Replay) -> u64 {
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    let seq: i64 = sqlx::query_scalar("SELECT last_seq FROM accounts WHERE id = $1")
        .bind(alice_id())
        .fetch_one(&mut conn)
        .await
        .expect("seq");
    conn.close().await.expect("close");
    u64::try_from(seq).expect("seq")
}

#[tokio::test]
async fn test_claims_list_pages_end_at_the_limit_or_the_byte_budget() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    write_listed(&replay).await;
    let after = |key: u8| format!("after={}", pubky_dispatch_core::enc::b64(&[key; 32]));
    // `after` is exclusive, and needn't be a claim's key; a page with nothing after it has no
    // `next`.
    for (query, keys, more) in [
        ("?limit=2".to_owned(), &LISTED[..2], true),
        (format!("?limit=2&{}", after(7)), &LISTED[2..4], true),
        (format!("?{}&limit=2", after(200)), &LISTED[4..], false),
        (format!("?{}", after(8)), &LISTED[2..], false),
        (format!("?limit=1000&{}", after(255)), &LISTED[6..], false),
    ] {
        let (status, page) = list_claims(&replay, &query, AT).await;
        assert_eq!(
            (status, listed_keys(&page)),
            (200, keys.to_vec()),
            "{query}"
        );
        let last = more.then(|| pubky_dispatch_core::enc::b64(&[keys[keys.len() - 1]; 32]));
        assert_eq!(page["next"].as_str(), last.as_deref(), "{query}");
    }
    for query in [
        "?limit=0",
        "?limit=1001",
        "?limit=+5",
        "?limit=2&limit=2",
        "?limit=%zz",
        "?after=AAAA",
    ] {
        let (status, body) = list_claims(&replay, query, AT).await;
        let refused = (status, body["code"].as_str());
        assert_eq!(refused, (400, Some("bad_request")), "{query}");
    }
    replay.db.drop_database().await.expect("drop");

    // A budget smaller than any view: each page holds its first view, whatever its size.
    let limits = Limits {
        max_page_bytes: 1,
        ..Limits::default()
    };
    let Some(replay) = registered(limits, false).await else {
        return;
    };
    write_listed(&replay).await;
    let mut query = String::new();
    for (n, key) in LISTED.into_iter().enumerate() {
        let (_, page) = list_claims(&replay, &query, AT).await;
        assert_eq!(listed_keys(&page), [key]);
        assert_eq!(page["next"].is_null(), n + 1 == LISTED.len());
        query = format!("?{}", after(key));
    }
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_claims_list_refusals() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let path = format!("/v1/{}/claims", alice_id());
    let refused = (403, Some("permission_missing"));
    // The signer holds no claims.read, and only own apps read claims.
    let request = signer_request("GET", &path, Vec::new(), ms(AT));
    let (status, body, _) = answer_of(replay.service.handle(request).await);
    assert_eq!((status, body["code"].as_str()), refused);
    let request = other_request("shop", ORIGIN, "GET", &path, Vec::new(), None, ms(AT));
    let (status, body, head) = answer_of(replay.service.handle(request).await);
    assert_eq!((status, body["code"].as_str()), refused);
    assert!(head.is_none(), "no head");
    // An own app without claims.read.
    let permissions = vec!["claims.write".to_owned()];
    renew_wallet_with(&replay, ms("2027-06-01T00:00:00.000Z"), permissions).await;
    let (status, body) = list_claims(&replay, "", AT).await;
    assert_eq!((status, body["code"].as_str()), refused);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_claims_list_leaves_out_claims_past_their_deletion_time() {
    let limits = Limits {
        max_claims: 1_000,
        claim_share_percent: 100,
        open_attempts_per_app: 1_000,
        ..Limits::default()
    };
    let Some(replay) = registered(limits, false).await else {
        return;
    };
    // 68 tombstones pinned to one deadline, and an open attempt.
    let deadline = Some(ms(AT) + 60_000);
    for batch in 0..17u8 {
        let entries = (0..4u8)
            .flat_map(|n| {
                let key = 100 + batch * 4 + n;
                [
                    claim_at(key, ClaimType::Attempt, 0, deadline),
                    claim_at(key, ClaimType::Done, 1, None),
                ]
            })
            .collect();
        let ops = wallet_batch(50 + batch, 1, entries);
        let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
        assert_eq!(status, 200, "{body}");
    }
    let ops = wallet_batch(80, 1, vec![claim_at(200, ClaimType::Attempt, 0, deadline)]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    let (_, page) = list_claims(&replay, "", AT).await;
    let all: Vec<u8> = (100..168).chain([200]).collect();
    assert_eq!(listed_keys(&page), all);
    // All tombstones are due. The request deletes a bounded batch of them, and shows none of
    // those it leaves for a later request.
    let due = pubky_dispatch_core::time::rfc3339(ms(AT) + 60_000 + 31 * DAY_MS);
    set_time(&replay.clock, &due);
    let (_, page) = list_claims(&replay, "", &due).await;
    assert_eq!(listed_keys(&page), [200]);
    assert_eq!(claim_count(&replay).await, 5);
    replay.db.drop_database().await.expect("drop");
}

async fn revoke_wallet(replay: &Replay) {
    let keys = vectors("keys.json");
    let wallet = app(&keys, "wallet")["app_id"]
        .as_str()
        .expect("id")
        .to_string();
    let path = format!("/v1/{}/apps/{wallet}/revoke", alice_id());
    let answer = replay
        .service
        .handle(signer_request("POST", &path, Vec::new(), ms(AT)))
        .await;
    assert_eq!(answer.status, 200);
}

#[tokio::test]
async fn test_revoked_app_is_refused_under_the_lock_with_the_head() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    revoke_wallet(&replay).await;
    let before = stamped_time(&replay).await;
    let held = replay
        .db
        .store()
        .begin(&alice_id())
        .await
        .expect("begin")
        .expect("account");
    let keys = vectors("keys.json");
    let body = OpsRequest::new(&wallet_batch(60, 1, vec![keep_peer(bob())]), None).to_json();
    let later = pubky_dispatch_core::time::rfc3339(ms(AT) + 60_000);
    set_time(&replay.clock, &later);
    let request = app_request(app(&keys, "wallet"), "POST", &ops_path(), body, ms(&later));
    // The request verified, so its refusal waits for the lock (Dispatch wire 7.1: it carries
    // the head): it is answered only once the lock is released. The lock is released only
    // once the server shows the request waiting for it.
    let (answer, ()) = tokio::join!(replay.service.handle(request), async {
        replay.db.until_waiting(1).await;
        drop(held);
    });
    let (status, body, head) = answer_of(answer);
    assert_eq!((status, body["code"].as_str()), (403, Some("not_current")));
    assert!(head.is_some(), "the refusal carries the head");
    // Signed at the service time the refusal commits.
    let later_ms = i64::try_from(ms(&later)).expect("time");
    assert_eq!(stamped_time(&replay).await, later_ms);
    assert_ne!(before, later_ms);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_app_at_a_signer_call_keeps_the_check_order() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let keys = vectors("keys.json");
    let identity = format!("/v1/{}/identity", alice_id());
    let put = |at: &str| {
        app_request(
            app(&keys, "wallet"),
            "PUT",
            &identity,
            b"{}".to_vec(),
            ms(at),
        )
    };
    // A current app: refused as a caller the call isn't for.
    let (status, body, _) = answer_of(replay.service.handle(put(AT)).await);
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("permission_missing"))
    );
    // Revoked: not_current, with the head.
    revoke_wallet(&replay).await;
    let (status, body, head) = answer_of(replay.service.handle(put(AT)).await);
    assert_eq!((status, body["code"].as_str()), (403, Some("not_current")));
    assert!(head.is_some());
    // Its certificate expired too: cert_expired comes first (Dispatch wire 3.8, check 3
    // before the standing). Last, as the service time never goes back.
    let expired = "2026-12-01T00:00:00.000Z";
    set_time(&replay.clock, expired);
    let (status, body, head) = answer_of(replay.service.handle(put(expired)).await);
    assert_eq!((status, body["code"].as_str()), (403, Some("cert_expired")));
    assert!(head.is_some());
    replay.db.drop_database().await.expect("drop");
}

/// A batch of the phone's, with batch ID `[id; 16]`.
fn phone_batch(id: u8, kinds: Vec<(Vec<Condition>, OpKind)>) -> Vec<SignedOp> {
    let keys = vectors("keys.json");
    let phone = app(&keys, "phone");
    let key = ed25519_dalek::SigningKey::from_bytes(&hex32(&phone["signing_secret_hex"]));
    let app_id = pubky_dispatch_core::enc::app_id_decode(phone["app_id"].as_str().expect("id"))
        .expect("app id");
    sign_batch(&key, &alice_key(), Some(app_id), 1, [id; 16], kinds).expect("batch")
}

fn document(name: &str) -> SignedDoc {
    serde_json::from_value(named(&vectors("documents.json")["documents"], name)["signed"].clone())
        .expect("document")
}

#[tokio::test]
async fn test_claims_expired_owner_is_not_current_for_the_claim_rules() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    // The phone registers; its certificate runs to 2027-01-01, the wallet's to 2026-12-01.
    let register = phone_batch(
        40,
        vec![
            (
                Vec::new(),
                OpKind::AppPut {
                    record: document("phone app record"),
                },
            ),
            (
                Vec::new(),
                OpKind::ReceiveKeyPut {
                    record: document("phone receive key record"),
                },
            ),
        ],
    );
    let (status, body) = post_app(&replay, "phone", &register, None, AT).await;
    assert_eq!(status, 200, "{body}");
    // The wallet opens an attempt that its age won't orphan.
    let attempt = (
        Vec::new(),
        OpKind::Claim(ClaimFields {
            claim_key: vec![9; 32],
            kind: ClaimType::Attempt,
            expected_step: 0,
            attempt_id: vec![8; 16],
            orphan_after: Some(1_000_000_000),
            deadline: None,
            basis: None,
            evidence_ref: None,
        }),
    );
    let (status, body) = post_app(
        &replay,
        "wallet",
        &wallet_batch(41, 1, vec![attempt]),
        None,
        AT,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let failed = |id: u8| {
        phone_batch(
            id,
            vec![(
                Vec::new(),
                OpKind::Claim(ClaimFields {
                    claim_key: vec![9; 32],
                    kind: ClaimType::Failed,
                    expected_step: 1,
                    attempt_id: vec![8; 16],
                    orphan_after: None,
                    deadline: None,
                    basis: None,
                    evidence_ref: None,
                }),
            )],
        )
    };
    let view = |at: &'static str| {
        let keys = vectors("keys.json");
        let path = format!(
            "/v1/{}/claims/{}",
            alice_id(),
            pubky_dispatch_core::enc::b64(&[9; 32])
        );
        app_request(app(&keys, "phone"), "GET", &path, Vec::new(), ms(at))
    };
    // While the owner is served, the attempt isn't orphaned, and another app can't fail it.
    let (_, read, _) = answer_of(replay.service.handle(view(AT)).await);
    assert_eq!(read["claim"]["attempts"][0]["orphaned"], false, "{read}");
    let (status, body) = post_app(&replay, "phone", &failed(42), None, AT).await;
    assert_eq!(status, 409, "{body}");
    // Once the owner's certificate has expired it counts as not current for the claim rules
    // (Dispatch spec 3.2, 10.2), though it is still current for retention: orphaned, and
    // another app may fail it.
    let later = "2026-12-01T00:00:10.000Z";
    set_time(&replay.clock, later);
    let (_, read, _) = answer_of(replay.service.handle(view(later)).await);
    assert_eq!(read["claim"]["attempts"][0]["orphaned"], true, "{read}");
    // So does the claim view a batch's unmet step condition answers with.
    let unmet = phone_batch(
        44,
        vec![(
            vec![Condition::ClaimStep {
                claim_key: [9; 32],
                step: 7,
            }],
            OpKind::AllowPut {
                pubky: bob(),
                reason: PeerReason::Kept,
            },
        )],
    );
    let (status, body) = post_app(&replay, "phone", &unmet, None, later).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(
        body["current"]["claim"]["attempts"][0]["orphaned"], true,
        "{body}"
    );
    let (status, body) = post_app(&replay, "phone", &failed(43), None, later).await;
    assert_eq!(status, 200, "{body}");
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_own_app_refusals_carry_the_head_at_every_call() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let keys = vectors("keys.json");
    let wallet = app(&keys, "wallet")["app_id"]
        .as_str()
        .expect("id")
        .to_string();
    let calls = [
        ("GET", format!("/v1/{}/feed", alice_id()), Vec::new()),
        (
            "GET",
            format!(
                "/v1/{}/claims/{}",
                alice_id(),
                pubky_dispatch_core::enc::b64(&[7; 32])
            ),
            Vec::new(),
        ),
        ("GET", format!("/v1/{}/claims", alice_id()), Vec::new()),
        (
            "POST",
            ops_path(),
            OpsRequest::new(&wallet_batch(70, 1, vec![keep_peer(bob())]), None).to_json(),
        ),
        (
            "GET",
            format!("/v1/{}/apps/{wallet}/keys", alice_id()),
            Vec::new(),
        ),
        (
            "POST",
            format!("/v1/{}/apps/{wallet}/leave", alice_id()),
            Vec::new(),
        ),
    ];
    let check = |code: &'static str, at: String| {
        let calls = &calls;
        let keys = &keys;
        let replay = &replay;
        async move {
            for (method, path, body) in calls {
                let request = app_request(app(keys, "wallet"), method, path, body.clone(), ms(&at));
                let (status, answer, head) = answer_of(replay.service.handle(request).await);
                assert_eq!(
                    (status, answer["code"].as_str()),
                    (403, Some(code)),
                    "{method} {path}: {answer}"
                );
                // The request verified: the refusal carries the head (Dispatch wire 7.1).
                assert!(head.is_some(), "{method} {path}");
            }
        }
    };
    // Revoked: not_current at every call.
    revoke_wallet(&replay).await;
    check("not_current", AT.to_string()).await;
    // Expired as well: cert_expired, the earlier check (Dispatch wire 3.8).
    let expired = "2026-12-01T00:00:00.000Z";
    set_time(&replay.clock, expired);
    check("cert_expired", expired.to_string()).await;
    replay.db.drop_database().await.expect("drop");
}

/// The phone registers, with the records of `documents.json`.
async fn register_phone(replay: &Replay) {
    let register = phone_batch(
        80,
        vec![
            (
                Vec::new(),
                OpKind::AppPut {
                    record: document("phone app record"),
                },
            ),
            (
                Vec::new(),
                OpKind::ReceiveKeyPut {
                    record: document("phone receive key record"),
                },
            ),
        ],
    );
    let (status, body) = post_app(replay, "phone", &register, None, AT).await;
    assert_eq!(status, 200, "{body}");
}

/// [`renew_wallet_with`] the wallet's permissions, `claims.read` only when `claims_read` is
/// true.
async fn renew_wallet_open(replay: &Replay, expires_ms: u64, claims_read: bool) {
    let (_, old) = wallet_keys(replay).await;
    let mut permissions = old.body().permissions.clone();
    permissions.retain(|name| claims_read || name != Permission::ClaimsRead.as_str());
    renew_wallet_with(replay, expires_ms, permissions).await;
}

/// The wallet's renewal naming `permissions` and expiring at `expires_ms`, stored by the signer
/// with a key bundle part, then listed by the next version of alice's current `identity.json`
/// with the earlier certificate renewed and still open (its closing pending).
async fn renew_wallet_with(replay: &Replay, expires_ms: u64, permissions: Vec<String>) {
    let (app_keys, old) = wallet_keys(replay).await;
    let previous = {
        let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
            .await
            .expect("conn");
        let bytes: Vec<u8> = sqlx::query_scalar("SELECT identity_doc FROM accounts WHERE id = $1")
            .bind(alice_id())
            .fetch_one(&mut conn)
            .await
            .expect("identity document");
        conn.close().await.expect("close");
        let signed: SignedDoc = serde_json::from_slice(&bytes).expect("signed document");
        pubky_dispatch_core::records::IdentityDoc::verify(&signed, &alice_key())
            .expect("current identity document")
    };
    let alice = IdentityKey::from_secret(hex32(&alice(&vectors("keys.json"))["secret_hex"]));
    let issued = ms(AT) - 1_000;
    let mut body = AppCertBody::new(
        alice_key(),
        app_keys.signing_public(),
        app_keys.bundle_public(),
        old.scopes().to_vec(),
        &[],
        issued,
        expires_ms,
    );
    body.permissions = permissions;
    // Signed as a later version of the signer may: with names this one doesn't know.
    let signed = alice.sign_doc(labels::sig::APP_CERT, &[], body.to_json().expect("json"));
    let renewed = AppCert::verify(&signed, &alice_key()).expect("cert");
    let part = pubky_dispatch_core::records::seal_bundle_parts(&alice, &renewed, 1, 1, &|_| true)
        .expect("bundle")
        .remove(0);
    let ops = sign_batch(
        &alice,
        &alice_key(),
        None,
        previous.generation(),
        [81; 16],
        vec![
            (
                Vec::new(),
                OpKind::CertPut {
                    target_app_id: renewed.app_id(),
                    cert: renewed.signed().clone(),
                },
            ),
            (
                Vec::new(),
                OpKind::KeyBundlePut(pubky_dispatch_core::ops::KeyBundlePut {
                    target_app_id: renewed.app_id(),
                    bundle: part.bundle,
                    first_epoch: part.first_epoch,
                    last_epoch: part.last_epoch,
                }),
            ),
        ],
    )
    .expect("batch");
    let request = signer_request(
        "POST",
        &ops_path(),
        OpsRequest::new(&ops, None).to_json(),
        ms(AT),
    );
    let (status, body, _) = answer_of(replay.service.handle(request).await);
    assert_eq!(status, 200, "{body}");
    let mut doc = previous.body().clone();
    doc.version += 1;
    let wallet = renewed.app_id();
    if let Some(entry) = doc.apps.iter_mut().find(|entry| entry.app_id == wallet) {
        entry.cert = renewed.hash();
    }
    doc.renewed.push(pubky_dispatch_core::records::RenewedCert {
        app_id: wallet,
        cert: old.hash(),
        until: None,
    });
    let next = pubky_dispatch_core::records::IdentityDoc::sign(&alice, doc)
        .expect("sign")
        .signed()
        .clone();
    let delivery = pubky_dispatch_core::http::IdentityDelivery {
        identity: next,
        prev: Some(previous.hash()),
    }
    .to_json();
    let request = signer_request(
        "PUT",
        &format!("/v1/{}/identity", alice_id()),
        delivery,
        ms(AT),
    );
    let (status, body, _) = answer_of(replay.service.handle(request).await);
    assert_eq!(status, 200, "{body}");
}

/// The wallet opens an attempt its age won't orphan, on claim key `[10; 32]`.
async fn wallet_attempt(replay: &Replay) {
    let attempt = (
        Vec::new(),
        OpKind::Claim(ClaimFields {
            claim_key: vec![10; 32],
            kind: ClaimType::Attempt,
            expected_step: 0,
            attempt_id: vec![8; 16],
            orphan_after: Some(1_000_000_000),
            deadline: None,
            basis: None,
            evidence_ref: None,
        }),
    );
    let (status, body) = post_app(
        replay,
        "wallet",
        &wallet_batch(82, 1, vec![attempt]),
        None,
        AT,
    )
    .await;
    assert_eq!(status, 200, "{body}");
}

/// The attempt's `orphaned` as the phone reads it in `GET /claims` and in a conflict's
/// claim view at `at`, and the status of the phone's `failed` on it (batch `id`).
async fn served_as_the_phone_sees_it(replay: &Replay, at: &str, id: u8) -> (Value, Value, u16) {
    let keys = vectors("keys.json");
    let path = format!(
        "/v1/{}/claims/{}",
        alice_id(),
        pubky_dispatch_core::enc::b64(&[10; 32])
    );
    let (_, read, _) = answer_of(
        replay
            .service
            .handle(app_request(
                app(&keys, "phone"),
                "GET",
                &path,
                Vec::new(),
                ms(at),
            ))
            .await,
    );
    let unmet = phone_batch(
        id,
        vec![(
            vec![Condition::ClaimStep {
                claim_key: [10; 32],
                step: 7,
            }],
            OpKind::AllowPut {
                pubky: bob(),
                reason: PeerReason::Kept,
            },
        )],
    );
    let (_, conflict) = post_app(replay, "phone", &unmet, None, at).await;
    let failed = phone_batch(
        id.wrapping_add(1),
        vec![(
            Vec::new(),
            OpKind::Claim(ClaimFields {
                claim_key: vec![10; 32],
                kind: ClaimType::Failed,
                expected_step: 1,
                attempt_id: vec![8; 16],
                orphan_after: None,
                deadline: None,
                basis: None,
                evidence_ref: None,
            }),
        )],
    );
    let (status, _) = post_app(replay, "phone", &failed, None, at).await;
    (
        read["claim"]["attempts"][0]["orphaned"].clone(),
        conflict["current"]["claim"]["attempts"][0]["orphaned"].clone(),
        status,
    )
}

#[tokio::test]
async fn test_ops_unknown_permission_grants_nothing() {
    // The signer of a later version gives a permission this service doesn't know: it takes the
    // certificate and grants exactly the ones it knows (Dispatch wire 3.1).
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let permissions = ["claims.admin", "claims.write"].map(str::to_owned).to_vec();
    renew_wallet_with(&replay, ms("2027-06-01T00:00:00.000Z"), permissions).await;
    // claims.write, which it names, works.
    wallet_attempt(&replay).await;
    // claims.read, which it doesn't, is refused.
    let (status, body) = read_claim(&replay, AT).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("permission_missing")),
        "{body}"
    );
    // The signer's operation is no app's, whatever its certificate names.
    let (_, cert) = wallet_keys(&replay).await;
    let cert_put = OpKind::CertPut {
        target_app_id: cert.app_id(),
        cert: cert.signed().clone(),
    };
    let batch = wallet_batch(84, 1, vec![(Vec::new(), cert_put)]);
    let (status, body) = post_app(&replay, "wallet", &batch, None, AT).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("permission_missing")),
        "{body}"
    );
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_claims_served_judges_the_certificate_authentication_uses() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    register_phone(&replay).await;
    wallet_attempt(&replay).await;
    // A shorter renewal, listed, its closing pending: the earlier certificate is still
    // open and unexpired when the renewal expires.
    renew_wallet_open(&replay, ms(AT) + 30 * 86_400_000, true).await;
    let lapsed = pubky_dispatch_core::time::rfc3339(ms(AT) + 40 * 86_400_000);
    set_time(&replay.clock, &lapsed);
    // The owner is refused: it is checked against the listed renewal, which has expired.
    let keys = vectors("keys.json");
    let path = format!("/v1/{}/feed", alice_id());
    let (status, body, _) = answer_of(
        replay
            .service
            .handle(app_request(
                app(&keys, "wallet"),
                "GET",
                &path,
                Vec::new(),
                ms(&lapsed),
            ))
            .await,
    );
    assert_eq!((status, body["code"].as_str()), (403, Some("cert_expired")));
    // So the claim rules count it as not served: orphaned in both views, and another
    // app's failed is taken.
    assert_eq!(
        served_as_the_phone_sees_it(&replay, &lapsed, 83).await,
        (Value::Bool(true), Value::Bool(true), 200)
    );
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_claims_served_through_a_longer_renewal_past_the_earlier_expiry() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    register_phone(&replay).await;
    wallet_attempt(&replay).await;
    // A renewal that outlives the earlier certificate (2026-12-01), listed, the earlier
    // one still open.
    renew_wallet_open(&replay, ms("2027-06-01T00:00:00.000Z"), true).await;
    let after = "2026-12-15T00:00:00.000Z";
    set_time(&replay.clock, after);
    // The owner is served through the renewal: the attempt isn't orphaned, and another
    // app's failed is refused while the owner is current.
    assert_eq!(
        served_as_the_phone_sees_it(&replay, after, 85).await,
        (Value::Bool(false), Value::Bool(false), 409)
    );
    replay.db.drop_database().await.expect("drop");
}

/// Batch `[id; 16]`'s proofs at alice's account: `None` with no batch record, `Some(false)`
/// once its proofs are dropped.
async fn proofs_kept(replay: &Replay, id: u8) -> Option<bool> {
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    let kept: Option<bool> = sqlx::query_scalar(
        "SELECT proofs IS NOT NULL FROM batches WHERE account_id = $1 AND batch_id = $2",
    )
    .bind(alice_id())
    .bind([id; 16].as_slice())
    .fetch_optional(&mut conn)
    .await
    .expect("batch");
    conn.close().await.expect("close");
    kept
}

/// A read from the wallet at `at`, which changes nothing but what step 4 sweeps.
async fn wallet_request_at(replay: &Replay, at: &str) {
    set_time(&replay.clock, at);
    let (status, body) = read_claim(replay, at).await;
    assert_eq!(status, 404, "{body}");
}

fn after(ms_after_at: u64) -> String {
    pubky_dispatch_core::time::rfc3339(ms(AT) + ms_after_at)
}

#[tokio::test]
async fn test_sweeps_batch_proofs_go_after_30_days_and_the_retry_is_a_conflict() {
    // A batch's proofs go at the minute's sweep once `batch_proofs_ms` has passed since it
    // was accepted, by the service's time; its record stays, so its ID and operation hash
    // are still held, and a retry is `409 conflict` (wire 6.4 step 5, 9.1).
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let ops = wallet_batch(50, 1, vec![keep_peer(bob())]);
    let (status, first) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{first}");
    // A day short of 30: kept, and a retry still gets the original proofs.
    let early = after(29 * DAY_MS);
    wallet_request_at(&replay, &early).await;
    assert_eq!(proofs_kept(&replay, 50).await, Some(true));
    let (status, again) = post_app(&replay, "wallet", &ops, None, &early).await;
    assert_eq!(status, 200, "{again}");
    assert_eq!(again["proofs"], first["proofs"]);
    // 30 days on: dropped, the record kept, and the retry is a conflict.
    let late = after(30 * DAY_MS);
    wallet_request_at(&replay, &late).await;
    assert_eq!(proofs_kept(&replay, 50).await, Some(false));
    let (status, body) = post_app(&replay, "wallet", &ops, None, &late).await;
    assert_eq!((status, body["code"].as_str()), (409, Some("conflict")));
    assert_eq!(proofs_kept(&replay, 50).await, Some(false));
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_sweeps_run_at_most_once_a_minute_of_service_time() {
    // The minute's sweep runs at the first request a minute of service time after the
    // last: a batch whose proofs fall due between two sweeps keeps them until the next.
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let ops = wallet_batch(51, 1, vec![keep_peer(bob())]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    let later = after(30_000);
    set_time(&replay.clock, &later);
    let ops = wallet_batch(52, 1, vec![keep_peer(alice_key())]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, &later).await;
    assert_eq!(status, 200, "{body}");
    // The first batch's proofs go; the second's aren't due yet.
    wallet_request_at(&replay, &after(30 * DAY_MS)).await;
    assert_eq!(proofs_kept(&replay, 51).await, Some(false));
    assert_eq!(proofs_kept(&replay, 52).await, Some(true));
    // Due 30 s later, but the sweep ran less than a minute ago.
    wallet_request_at(&replay, &after(30 * DAY_MS + 40_000)).await;
    assert_eq!(proofs_kept(&replay, 52).await, Some(true));
    wallet_request_at(&replay, &after(30 * DAY_MS + 60_000)).await;
    assert_eq!(proofs_kept(&replay, 52).await, Some(false));
    replay.db.drop_database().await.expect("drop");
}

fn invite(code: u8, expires_at: u64, max_uses: u64) -> (Vec<Condition>, OpKind) {
    (
        Vec::new(),
        OpKind::InviteCodePut(pubky_dispatch_core::ops::InviteCodePut {
            code_hash: [code; 32],
            expires_at,
            max_uses,
        }),
    )
}

async fn invites_held(replay: &Replay, codes: &[u8]) -> Vec<[u8; 32]> {
    let mut txn = replay
        .db
        .store()
        .begin(&alice_id())
        .await
        .expect("begin")
        .expect("account");
    let hashes: Vec<[u8; 32]> = codes.iter().map(|code| [*code; 32]).collect();
    let mut held: Vec<[u8; 32]> = txn
        .invites(&hashes)
        .await
        .expect("invites")
        .into_iter()
        .map(|invite| invite.code_hash)
        .collect();
    held.sort_unstable();
    held
}

#[tokio::test]
async fn test_sweeps_drop_expired_and_used_up_invite_codes() {
    // At the minute's sweep, a code past its expiry or with every use spent goes; a live
    // one stays (wire 9.1).
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let ops = wallet_batch(
        53,
        1,
        vec![
            invite(1, ms(AT) + DAY_MS, 1),
            invite(2, ms(AT) + 10 * DAY_MS, 2),
            invite(3, ms(AT) + 10 * DAY_MS, 2),
        ],
    );
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    // Code 2 has had both its uses.
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    sqlx::query("UPDATE invite_codes SET uses = 2 WHERE account_id = $1 AND code_hash = $2")
        .bind(alice_id())
        .bind([2u8; 32].as_slice())
        .execute(&mut conn)
        .await
        .expect("uses");
    conn.close().await.expect("close");
    wallet_request_at(&replay, &after(DAY_MS)).await;
    assert_eq!(invites_held(&replay, &[1, 2, 3]).await, vec![[3; 32]]);
    replay.db.drop_database().await.expect("drop");
}

async fn swept_at(replay: &Replay) -> Option<i64> {
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    let at: Option<i64> = sqlx::query_scalar("SELECT swept_at_ms FROM accounts WHERE id = $1")
        .bind(alice_id())
        .fetch_one(&mut conn)
        .await
        .expect("swept_at");
    conn.close().await.expect("close");
    at
}

#[tokio::test]
async fn test_sweeps_cut_short_leave_the_state_as_it_was() {
    // A sweep that fails part way, after the invite codes went and before the proofs: the
    // request is `503 unavailable` and its transaction rolls back whole, so the codes, the
    // proofs and the minute's mark are as before; the next request sweeps it all (wire 7.3
    // step 4, 9.1).
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let ops = wallet_batch(55, 1, vec![keep_peer(bob()), invite(1, ms(AT) + DAY_MS, 1)]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    for statement in [
        "CREATE FUNCTION refuse_proofs() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'refused'; END $$",
        "CREATE TRIGGER refuse_proofs BEFORE UPDATE OF proofs ON batches \
         FOR EACH ROW EXECUTE FUNCTION refuse_proofs()",
    ] {
        sqlx::query(statement)
            .execute(&mut conn)
            .await
            .expect("trigger");
    }
    let before = swept_at(&replay).await;
    let late = after(31 * DAY_MS);
    set_time(&replay.clock, &late);
    let (status, body) = read_claim(&replay, &late).await;
    assert_eq!((status, body["code"].as_str()), (503, Some("unavailable")));
    assert_eq!(invites_held(&replay, &[1]).await, vec![[1; 32]]);
    assert_eq!(proofs_kept(&replay, 55).await, Some(true));
    assert_eq!(swept_at(&replay).await, before);
    sqlx::query("DROP TRIGGER refuse_proofs ON batches")
        .execute(&mut conn)
        .await
        .expect("drop trigger");
    conn.close().await.expect("close");
    wallet_request_at(&replay, &late).await;
    assert!(invites_held(&replay, &[1]).await.is_empty());
    assert_eq!(proofs_kept(&replay, 55).await, Some(false));
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_sweeps_mark_ahead_of_the_time_base_doesnt_pause_them() {
    // A minute's mark ahead of the time base, as one left before the time base stepped
    // back: the next request's sweep is due, so the sweeps don't wait for the clock to
    // catch up (Dispatch wire 9.1).
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let ops = wallet_batch(70, 1, vec![keep_peer(bob())]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    let late = after(30 * DAY_MS);
    let ahead = i64::try_from(ms(&late) + DAY_MS).expect("ms");
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    sqlx::query("UPDATE accounts SET swept_at_ms = $2 WHERE id = $1")
        .bind(alice_id())
        .bind(ahead)
        .execute(&mut conn)
        .await
        .expect("ahead");
    conn.close().await.expect("close");
    wallet_request_at(&replay, &late).await;
    assert_eq!(proofs_kept(&replay, 70).await, Some(false));
    assert_eq!(
        swept_at(&replay).await,
        Some(i64::try_from(ms(&late)).expect("ms"))
    );
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_sweeps_need_a_caller_that_has_verified() {
    // The public read authenticates nothing, so it runs no sweep, whatever the time base:
    // the batch's proofs stay until a request with a verified caller comes (Dispatch wire 7.3
    // step 4).
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let ops = wallet_batch(71, 1, vec![keep_peer(bob())]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    let late = after(30 * DAY_MS);
    public_read(&replay, &late).await;
    assert_eq!(proofs_kept(&replay, 71).await, Some(true));
    wallet_request_at(&replay, &late).await;
    assert_eq!(proofs_kept(&replay, 71).await, Some(false));
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_claims_compacted_or_deleted_entries_lose_their_documents() {
    // A live claim's entry keeps its document. The `done` that settles it compacts it to a
    // tombstone, whose entries show as stubs: their documents and proofs go in that same
    // transaction (Dispatch wire 6.8, 7.5). A failed claim's entries keep theirs until the
    // claim is deleted, at a request past its deadline and the reconciliation window.
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let ops = wallet_batch(60, 1, vec![claim(ClaimType::Attempt, 0, None)]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    let attempt = head_seq(&body);
    assert_eq!(
        chain_document_kept(&replay, &alice_id(), attempt).await,
        (true, true)
    );
    let ops = wallet_batch(61, 1, vec![claim(ClaimType::Done, 1, None)]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    let done = head_seq(&body);
    assert_eq!(claim_entry_rows(&replay).await, 0, "a tombstone keeps none");
    for seq in [attempt, done] {
        assert_eq!(
            chain_document_kept(&replay, &alice_id(), seq).await,
            (false, false),
            "seq {seq}"
        );
    }
    let deadline = ms(AT) + 60_000;
    let ops = wallet_batch(
        62,
        1,
        vec![
            claim_at(9, ClaimType::Attempt, 0, Some(deadline)),
            claim_at(9, ClaimType::Failed, 1, None),
        ],
    );
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    let failed = head_seq(&body);
    assert_eq!(
        chain_document_kept(&replay, &alice_id(), failed).await,
        (true, true)
    );
    // A request past the deadline and the reconciliation window: step 4 deletes the claim.
    let late = pubky_dispatch_core::time::rfc3339(deadline + 31 * DAY_MS);
    set_time(&replay.clock, &late);
    read_claim(&replay, &late).await;
    for seq in [failed - 1, failed] {
        assert_eq!(
            chain_document_kept(&replay, &alice_id(), seq).await,
            (false, false),
            "seq {seq}"
        );
    }
    replay.db.drop_database().await.expect("drop");
}

/// The `seq`s of the chain items whose kept document concerns app `app`.
async fn app_documents(replay: &Replay, app: &[u8; 16]) -> Vec<i64> {
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    let seqs = sqlx::query_scalar(
        "SELECT seq FROM chain_items WHERE account_id = $1 AND doc_app = $2 \
         AND item_bytes IS NOT NULL ORDER BY seq",
    )
    .bind(alice_id())
    .bind(app.as_slice())
    .fetch_all(&mut conn)
    .await
    .expect("seqs");
    conn.close().await.expect("close");
    seqs
}

#[tokio::test]
async fn test_ops_replaced_app_record_loses_its_document() {
    // The wallet's app record replaced by a newer one: the earlier `app.put` shows as its
    // stub from then on, and its document and proof go in the same transaction; the new
    // one keeps both (Dispatch wire 7.5).
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let (keys, cert) = wallet_keys(&replay).await;
    let earlier = app_documents(&replay, &cert.app_id()).await;
    assert_eq!(earlier.len(), 1, "the registration's app.put");
    let earlier = u64::try_from(earlier[0]).expect("seq");
    assert_eq!(
        chain_document_kept(&replay, &alice_id(), earlier).await,
        (true, true)
    );
    let record = AppRecord::sign(&keys, AppRecordBody::new(&cert, Vec::new(), ms(AT) + 1_000))
        .expect("record");
    let ops = wallet_batch(
        63,
        1,
        vec![(
            Vec::new(),
            OpKind::AppPut {
                record: record.signed().clone(),
            },
        )],
    );
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    let newer = head_seq(&body);
    assert_eq!(
        chain_document_kept(&replay, &alice_id(), earlier).await,
        (false, false)
    );
    assert_eq!(
        chain_document_kept(&replay, &alice_id(), newer).await,
        (true, true)
    );
    assert_eq!(
        app_documents(&replay, &cert.app_id()).await,
        vec![i64::try_from(newer).expect("seq")]
    );
    replay.db.drop_database().await.expect("drop");
}

/// The wallet's feed from the start, in one page: its items.
async fn wallet_feed(replay: &Replay, at: &str) -> Vec<Value> {
    let keys = vectors("keys.json");
    let path = format!("/v1/{}/feed?limit=500", alice_id());
    let request = app_request(app(&keys, "wallet"), "GET", &path, Vec::new(), ms(at));
    let (status, body, _) = answer_of(replay.service.handle(request).await);
    assert_eq!(status, 200, "{body}");
    body["items"].as_array().expect("items").clone()
}

fn shown_as(items: &[Value], seq: u64) -> Value {
    items
        .iter()
        .find(|item| item["seq"] == seq)
        .unwrap_or_else(|| panic!("no item {seq}"))["type"]
        .clone()
}

/// How many `claim_entries` rows the account keeps.
async fn claim_entry_rows(replay: &Replay) -> i64 {
    use sqlx::Connection;
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    let rows = sqlx::query_scalar("SELECT count(*) FROM claim_entries WHERE account_id = $1")
        .bind(alice_id())
        .fetch_one(&mut conn)
        .await
        .expect("count");
    conn.close().await.expect("close");
    rows
}

#[tokio::test]
async fn test_claims_tombstone_read_after_its_entries_lost_their_documents() {
    // A claim compacted to a tombstone: its entries lost their documents and their rows
    // (Dispatch wire 7.4.8 "A tombstone has no entries"), while the live claim kept its row;
    // its read still answers the tombstone's view, with no entries, and the feed shows them
    // as stubs.
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let ops = wallet_batch(60, 1, vec![claim(ClaimType::Attempt, 0, None)]);
    let (status, body, attempt_head) = post_app_with_head(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    let attempt = head_seq(&body);
    assert_eq!(
        claim_entry_rows(&replay).await,
        1,
        "a live claim keeps its entry"
    );
    // The read has committed its head. Compact the claim before it reads its entries.
    let pause = replay.service.pause_next_release();
    let request = claim_read_request(AT);
    let sent = Sent::of(&request);
    let mut reading = Box::pin(replay.service.handle(request));
    tokio::select! {
        answer = &mut reading => panic!("read finished before compaction: {}", answer.status),
        () = pause.reached() => {}
    }
    let ops = wallet_batch(61, 1, vec![claim(ClaimType::Done, 1, None)]);
    let (status, body, done_head) = post_app_with_head(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    let done = head_seq(&body);
    let attempt_head = attempt_head.expect("the attempt head");
    assert_ne!(attempt_head, done_head.expect("the compaction head"));
    pause.release();
    let answer = reading.await;
    assert!(signed_with(&answer, &service_public(&replay), &sent));
    let (status, refusal, head) = answer_of(answer);
    assert_eq!(
        (status, refusal["code"].as_str()),
        (503, Some("unavailable"))
    );
    assert_eq!(head.expect("the committed read head"), attempt_head);
    assert_eq!(claim_entry_rows(&replay).await, 0, "a tombstone keeps none");
    for seq in [attempt, done] {
        assert_eq!(
            chain_document_kept(&replay, &alice_id(), seq).await,
            (false, false)
        );
    }
    let (status, body) = read_claim(&replay, AT).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["claim"]["tombstone"], Value::Bool(true), "{body}");
    assert_eq!(body["claim"]["step"], 2, "{body}");
    assert_eq!(body["entries"], serde_json::json!([]), "{body}");
    let items = wallet_feed(&replay, AT).await;
    assert_eq!(shown_as(&items, attempt), "stub");
    assert_eq!(shown_as(&items, done), "stub");
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_claims_read_after_same_seq_replacement_is_temporary_failure() {
    // Recover in place to generation 2 while the generation 1 read is paused. The new
    // generation's sequence restarts, then produces a replacement at the same key, entry count
    // and last entry seq; it must not complete the old read with the original view and head.
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let id = alice_id();
    let original = wallet_batch(94, 1, vec![claim(ClaimType::Attempt, 0, None)]);
    let (status, body, original_head) =
        post_app_with_head(&replay, "wallet", &original, None, AT).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["head"]["generation"], 1);
    let original_seq = head_seq(&body);
    let original_head = original_head.expect("the original claim head");
    assert_eq!(claim_entry_rows(&replay).await, 1);

    let pause = replay.service.pause_next_release();
    let request = claim_read_request(AT);
    let sent = Sent::of(&request);
    let mut reading = Box::pin(replay.service.handle(request));
    tokio::select! {
        answer = &mut reading => panic!("read finished before recovery: {}", answer.status),
        () = pause.reached() => {}
    }
    let identity = IdentityKey::from_secret(hex32(&alice(&vectors("keys.json"))["secret_hex"]));
    let previous = document("alice identity.json");
    let previous = pubky_dispatch_core::records::IdentityDoc::verify(&previous, &identity.public())
        .expect("the generation 1 identity document");
    let mut recovered = previous.body().clone();
    recovered.version += 1;
    recovered.generation += 1;
    recovered.inbox.service_key = service_public(&replay);
    recovered.recovery_from = Some(previous.generation());
    let recovered = pubky_dispatch_core::records::IdentityDoc::sign(&identity, recovered)
        .expect("sign the recovery");
    let delivery = pubky_dispatch_core::http::IdentityDelivery {
        identity: recovered.signed().clone(),
        prev: Some(previous.hash()),
    }
    .to_json();
    let answer = replay
        .service
        .handle(signer_request(
            "PUT",
            &format!("/v1/{id}/identity"),
            delivery,
            ms(AT),
        ))
        .await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    let (recovered_tip, recovered_last_seq) = chain_position(&replay).await;
    assert_eq!(previous.generation(), 1);
    assert_eq!(
        (
            recovered_tip.generation,
            recovered_tip.seq,
            recovered_last_seq
        ),
        (2, 2, 2),
        "recovery starts generation 2 with a fresh sequence"
    );

    // Generation 2's recovery and identity delivery took seqs 1 and 2. Re-registering the
    // wallet takes seqs 3 and 4, so its replacement claim takes the original claim's seq 5.
    let registration = wallet_batch(
        95,
        2,
        ops_at(&vectors("chain.json"), &[3, 4])
            .into_iter()
            .map(|op| (Vec::new(), op.body().kind.clone()))
            .collect(),
    );
    let (status, body) = post_app(&replay, "wallet", &registration, None, AT).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(head_seq(&body), 4);

    let replacement = wallet_batch(
        96,
        2,
        vec![(
            Vec::new(),
            OpKind::Claim(ClaimFields {
                claim_key: vec![7; 32],
                kind: ClaimType::Attempt,
                expected_step: 0,
                attempt_id: vec![9; 16],
                orphan_after: Some(60),
                deadline: None,
                basis: None,
                evidence_ref: None,
            }),
        )],
    );
    let (status, body, replacement_head) =
        post_app_with_head(&replay, "wallet", &replacement, None, AT).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["head"]["generation"], 2);
    assert_eq!(head_seq(&body), original_seq, "the same last entry seq");
    assert_ne!(replacement_head.expect("replacement head"), original_head);
    assert_eq!(claim_entry_rows(&replay).await, 1, "the same entry count");
    let (status, replacement_view) = read_claim(&replay, AT).await;
    assert_eq!(status, 200, "{replacement_view}");
    assert_eq!(
        replacement_view["claim"]["attempts"][0]["attempt_id"],
        pubky_dispatch_core::enc::b64(&[9; 16]),
        "{replacement_view}"
    );
    assert_eq!(
        replacement_view["entries"][0]["seq"], original_seq,
        "{replacement_view}"
    );

    // The reader has since renewed without claims.read. That later change must not turn the
    // already-committed read into a mixed claim answer.
    renew_wallet_open(&replay, ms("2027-06-01T00:00:00.000Z"), false).await;
    pause.release();
    let answer = reading.await;
    assert!(signed_with(&answer, &service_public(&replay), &sent));
    let (status, refusal, head) = answer_of(answer);
    assert_eq!(
        (status, refusal["code"].as_str()),
        (503, Some("unavailable")),
        "the original view and head must not carry replacement entries: {refusal}"
    );
    assert_eq!(head.expect("the committed read head"), original_head);
    let (status, body) = read_claim(&replay, AT).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("permission_missing")),
        "the renewed reader has no claims.read: {body}"
    );
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_claims_read_after_reenrollment_same_seq_is_temporary_failure() {
    // Erase and re-enroll while the generation 1 read is paused. The new account lifetime also
    // uses generation 1, and its replacement has the same key, entry count and last entry seq;
    // only the account creation time distinguishes it from the committed read.
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let id = alice_id();
    let original_created = creation_time(&replay, &id).await.expect("original account");
    let original = wallet_batch(97, 1, vec![claim(ClaimType::Attempt, 0, None)]);
    let (status, body, original_head) =
        post_app_with_head(&replay, "wallet", &original, None, AT).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["head"]["generation"], 1);
    let original_seq = head_seq(&body);
    assert_eq!(original_seq, 5);
    let original_head = original_head.expect("the original claim head");
    let (status, original_view) = read_claim(&replay, AT).await;
    assert_eq!(status, 200, "{original_view}");
    assert_eq!(
        original_view["claim"]["attempts"][0]["attempt_id"],
        pubky_dispatch_core::enc::b64(&[8; 16]),
        "a valid read in the original lifetime: {original_view}"
    );

    let pause = replay.service.pause_next_release();
    let request = claim_read_request(AT);
    let sent = Sent::of(&request);
    let mut reading = Box::pin(replay.service.handle(request));
    tokio::select! {
        answer = &mut reading => panic!("read finished before erasure: {}", answer.status),
        () = pause.reached() => {}
    }

    let erased_at = ms(AT) + 1_000;
    replay.clock.set_wall_ms(erased_at);
    let identity_hash = document("alice identity.json").doc_hash().expect("hash");
    let answer = replay
        .service
        .handle(erasure_of(&replay, &id, Some(&identity_hash), erased_at).await)
        .await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    let enrolled_at = erased_at + 1_000;
    replay.clock.set_wall_ms(enrolled_at);
    let enrollment = alice_enrollment_body(
        &replay,
        98,
        None,
        Some(document("alice identity.json")),
        enrolled_at,
    )
    .await;
    let answer = replay
        .service
        .handle(signer_request(
            "POST",
            "/v1/enroll",
            enrollment,
            enrolled_at,
        ))
        .await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    let recreated = creation_time(&replay, &id).await.expect("new account");
    assert!(recreated > original_created, "a new account lifetime");
    let later = pubky_dispatch_core::time::rfc3339(enrolled_at);

    // Enrollment carried the identity document, leaving the chain empty. Wallet registration
    // takes seqs 1 and 2; two unrelated writes put the replacement claim at the original seq 5.
    let registration = wallet_batch(
        99,
        1,
        ops_at(&vectors("chain.json"), &[3, 4])
            .into_iter()
            .map(|op| (Vec::new(), op.body().kind.clone()))
            .collect(),
    );
    let (status, body) = post_app(&replay, "wallet", &registration, None, &later).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(head_seq(&body), 2);
    let replacement = wallet_batch(
        100,
        1,
        vec![
            keep_peer(bob()),
            keep_peer(alice_key()),
            (
                Vec::new(),
                OpKind::Claim(ClaimFields {
                    claim_key: vec![7; 32],
                    kind: ClaimType::Attempt,
                    expected_step: 0,
                    attempt_id: vec![9; 16],
                    orphan_after: Some(60),
                    deadline: None,
                    basis: None,
                    evidence_ref: None,
                }),
            ),
        ],
    );
    let (status, body, replacement_head) =
        post_app_with_head(&replay, "wallet", &replacement, None, &later).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["head"]["generation"], 1, "generation is reused");
    assert_eq!(head_seq(&body), original_seq, "the same last entry seq");
    assert_ne!(replacement_head.expect("replacement head"), original_head);
    assert_eq!(claim_entry_rows(&replay).await, 1, "the same entry count");
    let (status, replacement_view) = read_claim(&replay, &later).await;
    assert_eq!(status, 200, "{replacement_view}");
    assert_eq!(
        replacement_view["claim"]["attempts"][0]["attempt_id"],
        pubky_dispatch_core::enc::b64(&[9; 16]),
        "a valid read in the replacement lifetime: {replacement_view}"
    );
    assert_eq!(
        replacement_view["entries"][0]["seq"], original_seq,
        "{replacement_view}"
    );

    pause.release();
    let answer = reading.await;
    assert!(signed_with(&answer, &service_public(&replay), &sent));
    let (status, refusal, head) = answer_of(answer);
    assert_eq!(
        (status, refusal["code"].as_str()),
        (503, Some("unavailable")),
        "the original view and head must not carry re-enrolled entries: {refusal}"
    );
    assert_eq!(head.expect("the committed read head"), original_head);
    replay.db.drop_database().await.expect("drop");
}

/// A failed claim at `[key; 32]`, pinned to `deadline`, that step 4's bounded batch won't
/// reach: its stored deletion time cleared, as for a claim past the bound when more fall
/// due at once. The `seq`s of its two entries.
async fn failed_claim_step_4_misses(replay: &Replay, id: u8, key: u8, deadline: u64) -> [u64; 2] {
    let ops = wallet_batch(
        id,
        1,
        vec![
            claim_at(key, ClaimType::Attempt, 0, Some(deadline)),
            claim_at(key, ClaimType::Failed, 1, None),
        ],
    );
    let (status, body) = post_app(replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    let failed = head_seq(&body);
    for seq in [failed - 1, failed] {
        assert_eq!(
            chain_document_kept(replay, &alice_id(), seq).await,
            (true, true),
            "a failed claim's entries stay while it does"
        );
    }
    assert_eq!(
        sql_on(
            replay,
            &alice_id(),
            "UPDATE claims SET delete_after_ms = NULL, delete_after_entry_ms = NULL \
             WHERE account_id = $1",
        )
        .await,
        1
    );
    [failed - 1, failed]
}

#[tokio::test]
async fn test_claims_due_claim_its_read_finds_keeps_its_documents() {
    // `GET /claims` of a claim that is due but that step 4 didn't reach: the read answers
    // 404, and the deletion it made is undone with that refusal, as every refused
    // endpoint's writes are (Dispatch wire 7.3 step 10). The claim stays, and so do its
    // entries' documents: what the read noted finds them current again.
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let deadline = ms(AT) + 60_000;
    let entries = failed_claim_step_4_misses(&replay, 70, 7, deadline).await;
    let late = pubky_dispatch_core::time::rfc3339(deadline + 31 * DAY_MS);
    set_time(&replay.clock, &late);
    let (status, _) = read_claim(&replay, &late).await;
    assert_eq!(status, 404, "due");
    assert_eq!(
        claim_count(&replay).await,
        1,
        "the refusal undid the deletion"
    );
    for seq in entries {
        assert_eq!(
            chain_document_kept(&replay, &alice_id(), seq).await,
            (true, true),
            "seq {seq}"
        );
    }
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_claims_due_claim_a_batch_deletes_loses_its_documents() {
    // A batch naming a claim that is due but that step 4 didn't reach: the batch deletes
    // it, and its entries' documents go; the new attempt it writes at the key keeps its own.
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let deadline = ms(AT) + 60_000;
    let entries = failed_claim_step_4_misses(&replay, 71, 9, deadline).await;
    let late = deadline + 31 * DAY_MS;
    let late_text = pubky_dispatch_core::time::rfc3339(late);
    set_time(&replay.clock, &late_text);
    let ops = wallet_batch(
        72,
        1,
        vec![claim_at(9, ClaimType::Attempt, 0, Some(late + 60_000))],
    );
    let (status, body) = post_app(&replay, "wallet", &ops, None, &late_text).await;
    assert_eq!(status, 200, "{body}");
    let attempt = head_seq(&body);
    for seq in entries {
        assert_eq!(
            chain_document_kept(&replay, &alice_id(), seq).await,
            (false, false),
            "seq {seq}"
        );
    }
    assert_eq!(
        chain_document_kept(&replay, &alice_id(), attempt).await,
        (true, true)
    );
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_replaced_renewed_certificate_loses_its_document() {
    // The signer's renewed certificate for the wallet, replaced by a later one: the first
    // `cert.put` loses its document and proof, the second keeps both, and the wallet's
    // documents are its `app.put` and the second `cert.put` (Dispatch wire 7.5).
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let (app_keys, old) = wallet_keys(&replay).await;
    let registration = app_documents(&replay, &old.app_id()).await;
    assert_eq!(registration.len(), 1);
    let alice = IdentityKey::from_secret(hex32(&alice(&vectors("keys.json"))["secret_hex"]));
    let renew = |issued: u64, id: u8| {
        let renewed = AppCert::issue(
            &alice,
            AppCertBody::new(
                alice_key(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                old.scopes().to_vec(),
                old.permissions(),
                issued,
                issued + 180 * DAY_MS,
            ),
        )
        .expect("cert");
        sign_batch(
            &alice,
            &alice_key(),
            None,
            1,
            [id; 16],
            vec![(
                Vec::new(),
                OpKind::CertPut {
                    target_app_id: renewed.app_id(),
                    cert: renewed.signed().clone(),
                },
            )],
        )
        .expect("batch")
    };
    let mut seqs = Vec::new();
    for (issued, id) in [(ms(AT) - 2_000, 34), (ms(AT) - 1_000, 35)] {
        let request = signer_request(
            "POST",
            &ops_path(),
            OpsRequest::new(&renew(issued, id), None).to_json(),
            ms(AT),
        );
        let (status, body, _) = answer_of(replay.service.handle(request).await);
        assert_eq!(status, 200, "{body}");
        seqs.push(head_seq(&body));
    }
    assert_eq!(
        chain_document_kept(&replay, &alice_id(), seqs[0]).await,
        (false, false),
        "replaced"
    );
    assert_eq!(
        chain_document_kept(&replay, &alice_id(), seqs[1]).await,
        (true, true)
    );
    let mut expected = registration;
    expected.push(i64::try_from(seqs[1]).expect("seq"));
    assert_eq!(app_documents(&replay, &old.app_id()).await, expected);
    let items = wallet_feed(&replay, AT).await;
    assert_eq!(shown_as(&items, seqs[0]), "stub");
    assert_eq!(shown_as(&items, seqs[1]), "chain");
    replay.db.drop_database().await.expect("drop");
}

/// alice's account's count, and the count her mark covers.
async fn count_and_mark(replay: &Replay) -> (u64, u64) {
    let mark = match replay.marks.read(&alice_id()).await.expect("read") {
        pubky_dispatch::marks::MarkRead::Mark(mark) => mark.state_version,
        other => panic!("no mark: {other:?}"),
    };
    (state_version_of(replay, &alice_id()).await, mark)
}

#[tokio::test]
async fn test_claims_swept_tombstone_restored_is_behind_the_mark() {
    // Step 4 deletes a due tombstone, and the read answers `404`: the deletion counts, and
    // the mark covers it before the answer goes out. A restore to before it brings the
    // tombstone back, which a read would answer `200`: the account is
    // behind its mark, and answers the notice instead (Dispatch wire 7.3, "The state").
    let Some(replay) = registered(Limits::default(), true).await else {
        return;
    };
    let sample = |replay: &Replay| {
        use pubky_dispatch::time::Clock;
        replay.time.note(
            pubky_dispatch::time::TimeSample {
                utc_ms: replay.clock.now_ms(),
                uncertainty_ms: 0,
            },
            replay.clock.monotonic_ms(),
        );
    };
    sample(&replay);
    let deadline = ms(AT) + 60_000;
    let ops = wallet_batch(30, 1, vec![claim(ClaimType::Attempt, 0, Some(deadline))]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    let ops = wallet_batch(31, 1, vec![claim(ClaimType::Done, 1, None)]);
    let (status, body) = post_app(&replay, "wallet", &ops, None, AT).await;
    assert_eq!(status, 200, "{body}");
    replay.clock.advance_ms(31 * DAY_MS);
    sample(&replay);
    save_image(&replay, &alice_id(), "before_sweep").await;
    let (count, _) = count_and_mark(&replay).await;
    let later = pubky_dispatch_core::time::rfc3339(ms(AT) + 31 * DAY_MS);
    let (status, body) = read_claim(&replay, &later).await;
    assert_eq!((status, body["code"].as_str()), (404, Some("not_found")));
    assert_eq!(count_and_mark(&replay).await, (count + 1, count + 1));
    restore_image(&replay, &alice_id(), "before_sweep").await;
    // A day on, the sample is too old: no trusted time.
    replay.clock.advance_ms(DAY_MS);
    let after = pubky_dispatch_core::time::rfc3339(ms(AT) + 32 * DAY_MS);
    let (status, body) = read_claim(&replay, &after).await;
    assert_eq!(
        (
            status,
            body["code"].as_str(),
            body["current"]["reason"].as_str()
        ),
        (503, Some("recovery_required"), Some("behind")),
        "{body}"
    );
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_sweeps_mark_the_minute_before_answering() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    wallet_request_at(&replay, &after(60_000)).await;
    let counts = count_and_mark(&replay).await;
    assert_eq!(counts.0, counts.1);
    save_image(&replay, &alice_id(), "before_read").await;
    wallet_request_at(&replay, &after(3 * 60_000)).await;
    assert_eq!(count_and_mark(&replay).await, (counts.0 + 1, counts.1 + 1));
    save_image(&replay, &alice_id(), "after_sweep").await;
    restore_image(&replay, &alice_id(), "before_read").await;
    let at = after(3 * 60_000);
    let (status, body) = read_claim(&replay, &at).await;
    assert_eq!(
        (status, body["current"]["reason"].as_str()),
        (503, Some("behind"))
    );
    restore_image(&replay, &alice_id(), "after_sweep").await;
    wallet_request_at(&replay, &at).await;
    assert_eq!(count_and_mark(&replay).await, (counts.0 + 1, counts.1 + 1));
    replay.db.drop_database().await.expect("drop");
}

/// The wallet's receive key rows by `n`, each with whether it still holds its record.
async fn wallet_key_rows(replay: &Replay, wallet: &[u8; 16]) -> Vec<(i64, bool)> {
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    sqlx::query_as(
        "SELECT n, record IS NOT NULL FROM receive_keys \
         WHERE account_id = $1 AND app_id = $2 ORDER BY n",
    )
    .bind(alice_id())
    .bind(wallet.as_slice())
    .fetch_all(&mut conn)
    .await
    .expect("rows")
}

#[tokio::test]
async fn test_ops_a_rotation_past_the_limit_drops_the_oldest_retired_record() {
    let limits = Limits {
        max_retired_keys: 2,
        ..Limits::default()
    };
    let Some(replay) = registered(limits, false).await else {
        return;
    };
    let (keys, cert) = wallet_keys(&replay).await;
    let rotate = |id: u8, ns: std::ops::RangeInclusive<u8>| {
        wallet_batch(
            id,
            1,
            ns.map(|n| receive_key_put(&keys, &cert, u64::from(n), 40 + n))
                .collect(),
        )
    };
    // Up to the limit: the current record and two retired ones, all kept.
    let (status, body) = post_app(&replay, "wallet", &rotate(15, 1..=2), None, AT).await;
    assert_eq!(status, 200, "{body}");
    let rows = wallet_key_rows(&replay, &cert.app_id()).await;
    assert!(rows.iter().all(|(_, kept)| *kept), "{rows:?}");
    // Two more: the current record and the two newest retired ones keep their records; the
    // older ones keep only their kids (Dispatch wire 9.2).
    let (status, body) = post_app(&replay, "wallet", &rotate(16, 3..=4), None, AT).await;
    assert_eq!(status, 200, "{body}");
    let rows = wallet_key_rows(&replay, &cert.app_id()).await;
    let held = rows.len();
    let kept: Vec<bool> = rows.iter().map(|(_, kept)| *kept).collect();
    assert_eq!(kept[held - 3..], [true; 3], "{rows:?}");
    assert!(kept[..held - 3].iter().all(|kept| !kept), "{rows:?}");
    assert_eq!(rows.last().map(|(n, _)| *n), Some(4));
    // A dropped key's kid stays registered: naming it again, under the next n, is 400
    // (Dispatch spec 3.6).
    let reuse = wallet_batch(17, 1, vec![receive_key_put(&keys, &cert, 5, 41)]);
    let (status, body) = post_app(&replay, "wallet", &reuse, None, AT).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (400, Some("bad_request")),
        "{body}"
    );
    replay.db.drop_database().await.expect("drop");
}

/// The scan nodes of a JSON query plan over `receive_keys`, each with its type and the rows it
/// read: those it returned and those its filter removed, over all loops.
fn scans(plan: &Value, out: &mut Vec<(String, f64)>) {
    if let Some(kind) = plan["Node Type"].as_str()
        && kind.contains("Scan")
        && plan["Relation Name"] == "receive_keys"
    {
        let loops = plan["Actual Loops"].as_f64().unwrap_or(1.0);
        let read = plan["Actual Rows"].as_f64().unwrap_or(0.0)
            + plan["Rows Removed by Filter"].as_f64().unwrap_or(0.0);
        out.push((kind.to_owned(), read * loops));
    }
    for child in plan["Plans"].as_array().into_iter().flatten() {
        scans(child, out);
    }
}

/// The rows the drop's plan reads from `receive_keys` for the wallet: `None` if any scan of it
/// is sequential.
async fn drop_reads(conn: &mut sqlx::PgConnection, wallet: &[u8; 16]) -> Option<f64> {
    sqlx::query("ANALYZE receive_keys")
        .execute(&mut *conn)
        .await
        .expect("analyze");
    let mut txn = conn.begin().await.expect("begin");
    let explain = format!(
        "EXPLAIN (ANALYZE, FORMAT JSON) {}",
        pubky_dispatch::store::DROP_RETIRED_KEYS
    );
    let plan: Value = sqlx::query_scalar(&explain)
        .bind(alice_id())
        .bind(wallet.as_slice())
        .bind(9_i64)
        .fetch_one(&mut *txn)
        .await
        .expect("plan");
    txn.rollback().await.expect("rollback");
    let mut read = Vec::new();
    scans(&plan[0]["Plan"], &mut read);
    if read.iter().any(|(kind, _)| kind.starts_with("Seq")) {
        return None;
    }
    Some(read.iter().map(|(_, rows)| rows).sum())
}

#[tokio::test]
async fn test_ops_dropping_a_retired_record_reads_no_kid_history() {
    // Each drop leaves a kid row behind for good (Dispatch wire 9.1). However many there are,
    // the drop reads only the rows that hold a record: the same rows with 1,000 kid rows as
    // with 20,000, and no sequential scan, so a later rotation costs no more than the first.
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let (_, cert) = wallet_keys(&replay).await;
    let wallet = cert.app_id();
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    // Five retired records beside the current one: six live rows.
    let history = |from: i64, to: i64, record: Option<&'static [u8]>| {
        sqlx::query(
            "INSERT INTO receive_keys (account_id, kid, app_id, n, record) \
             SELECT $1, int8send(i), $2, i, $5 FROM generate_series($3, $4) AS i",
        )
        .bind(alice_id())
        .bind(wallet.as_slice())
        .bind(from)
        .bind(to)
        .bind(record)
    };
    history(100_001, 100_005, Some(&[0][..]))
        .execute(&mut conn)
        .await
        .expect("live rows");
    history(1, 1_000, None)
        .execute(&mut conn)
        .await
        .expect("kid rows");
    let small = drop_reads(&mut conn, &wallet)
        .await
        .expect("no sequential scan");
    history(1_001, 20_000, None)
        .execute(&mut conn)
        .await
        .expect("kid rows");
    let large = drop_reads(&mut conn, &wallet)
        .await
        .expect("no sequential scan");
    assert_eq!(small, large, "the drop's reads grew with the kid rows");
    assert!(large <= 18.0, "{large} rows read for six live ones");
    replay.db.drop_database().await.expect("drop");
}

/// The rows a purge statement's plan reads from `receive_keys` for the App IDs `apps`: `None`
/// if any scan of it is sequential.
async fn purge_reads(
    conn: &mut sqlx::PgConnection,
    statement: &str,
    apps: &[Vec<u8>],
) -> Option<f64> {
    sqlx::query("ANALYZE receive_keys")
        .execute(&mut *conn)
        .await
        .expect("analyze");
    let mut txn = conn.begin().await.expect("begin");
    let plan: Value = sqlx::query_scalar(&format!("EXPLAIN (ANALYZE, FORMAT JSON) {statement}"))
        .bind(alice_id())
        .bind(apps)
        .fetch_one(&mut *txn)
        .await
        .expect("plan");
    txn.rollback().await.expect("rollback");
    let mut read = Vec::new();
    scans(&plan[0]["Plan"], &mut read);
    if read.iter().any(|(kind, _)| kind.starts_with("Seq")) {
        return None;
    }
    Some(read.iter().map(|(_, rows)| rows).sum())
}

#[tokio::test]
async fn test_ops_a_purge_reads_no_kid_history() {
    // A purged app keeps its kid rows for good (Dispatch wire 9.1). Asking whether it still
    // holds something, and clearing its records, read only rows that still hold a record:
    // the same rows with 1,000 kid rows as with 20,000, and no sequential scan.
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let gone = vec![5u8; 16];
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    sqlx::query(
        "INSERT INTO kept_app_ids (account_id, app_id, reason, at_ms) \
         VALUES ($1, $2, 'revoked', 1)",
    )
    .bind(alice_id())
    .bind(&gone)
    .execute(&mut conn)
    .await
    .expect("kept app id");
    let kids = |from: i64, to: i64| {
        sqlx::query(
            "INSERT INTO receive_keys (account_id, kid, app_id, n, record) \
             SELECT $1, int8send(i), $2, i, NULL FROM generate_series($3, $4) AS i",
        )
        .bind(alice_id())
        .bind(gone.clone())
        .bind(from)
        .bind(to)
    };
    kids(500_001, 501_000)
        .execute(&mut conn)
        .await
        .expect("kid rows");
    let apps = [gone.clone()];
    let mut small = Vec::new();
    for statement in [
        pubky_dispatch::store::PURGE_HOLDING_APPS,
        pubky_dispatch::store::PURGE_RECEIVE_KEYS,
    ] {
        small.push(
            purge_reads(&mut conn, statement, &apps)
                .await
                .expect("no sequential scan"),
        );
    }
    kids(501_001, 520_000)
        .execute(&mut conn)
        .await
        .expect("kid rows");
    let mut large = Vec::new();
    for statement in [
        pubky_dispatch::store::PURGE_HOLDING_APPS,
        pubky_dispatch::store::PURGE_RECEIVE_KEYS,
    ] {
        large.push(
            purge_reads(&mut conn, statement, &apps)
                .await
                .expect("no sequential scan"),
        );
    }
    assert_eq!(small, large, "a purge's reads grew with the kid rows");
    assert!(large.iter().all(|rows| *rows <= 3.0), "{large:?}");
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_ops_a_rotation_at_the_largest_limit_keeps_every_record() {
    // Every `max_retired_keys` the configuration accepts, up to the largest, lets a
    // registration through: a limit past what the database holds keeps every record and
    // never fails the batch (Dispatch wire 9.1; the limit, 9.2). The same holds for every
    // limit a statement binds.
    for max_retired_keys in [u64::try_from(i64::MAX).expect("fits"), u64::MAX] {
        // With it, the other limits a statement binds at their largest too: the enrollment
        // answers kept, the flagged senders kept, and the chain retention's page and bound.
        let limits = Limits {
            max_retired_keys,
            max_enrollments: max_retired_keys,
            max_flags: max_retired_keys,
            checkpoint_behind: max_retired_keys,
            retention_per_request: max_retired_keys,
            ..Limits::default()
        };
        assert!(limits.validate().is_ok(), "{max_retired_keys} is accepted");
        let Some(replay) = registered(limits, false).await else {
            return;
        };
        let (keys, cert) = wallet_keys(&replay).await;
        let rotations = wallet_batch(
            15,
            1,
            vec![
                receive_key_put(&keys, &cert, 1, 41),
                receive_key_put(&keys, &cert, 2, 42),
            ],
        );
        let (status, body) = post_app(&replay, "wallet", &rotations, None, AT).await;
        assert_eq!(status, 200, "{max_retired_keys}: {body}");
        let rows = wallet_key_rows(&replay, &cert.app_id()).await;
        assert!(
            rows.len() >= 3 && rows.iter().all(|(_, kept)| *kept),
            "{rows:?}"
        );
        replay.db.drop_database().await.expect("drop");
    }
}

/// `signed`'s body padded with whitespace before its closing brace to `len` bytes and signed
/// again with `key` under `label`: a document that differs from `signed` only in its size.
fn padded(signed: &SignedDoc, len: usize, key: &[u8; 32], label: &str) -> SignedDoc {
    let mut body = signed.body_bytes().expect("body");
    let close = body.pop().expect("closing brace");
    body.resize(len - 1, b' ');
    body.push(close);
    SignedDoc::sign_bytes(
        &ed25519_dalek::SigningKey::from_bytes(key),
        label,
        &[],
        body,
    )
}

/// `signed`'s body with a member no reader knows, signed again with `key` under `label`: a
/// malformed document within its size cap (Dispatch wire 1.1).
fn with_unknown_member(signed: &SignedDoc, key: &[u8; 32], label: &str) -> SignedDoc {
    let mut value: Value =
        serde_json::from_slice(&signed.body_bytes().expect("body")).expect("json");
    value["future"] = Value::from(1);
    SignedDoc::sign_bytes(
        &ed25519_dalek::SigningKey::from_bytes(key),
        label,
        &[],
        serde_json::to_vec(&value).expect("json"),
    )
}

/// A receive key record whose body is over its size cap doesn't verify, and `receive_key.put`
/// answers it as it answers a malformed record within the cap; one at the cap is taken
/// (Dispatch wire 3.4 Size, 6.2). The malformed record, one with an unknown member, gets
/// `400 bad_request` on main as well, before the cap existed.
#[tokio::test]
async fn test_ops_receive_key_put_over_its_size_cap_is_malformed() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let (keys, cert) = wallet_keys(&replay).await;
    let secret = hex32(&app(&vectors("keys.json"), "wallet")["signing_secret_hex"]);
    let key = ReceiveKey::from_secret(1, [41; 32]);
    let record =
        ReceiveKeyRecord::sign(&keys, &cert, ReceiveKeyBody::new(&cert, &key)).expect("record");
    let put = |doc: SignedDoc| (Vec::new(), OpKind::ReceiveKeyPut { record: doc });
    let malformed = with_unknown_member(record.signed(), &secret, labels::sig::RECEIVE_KEY);
    let malformed = wallet_batch(49, 1, vec![put(malformed)]);
    let (status, body) = post_app(&replay, "wallet", &malformed, None, AT).await;
    let malformed = (status, body["code"].clone());
    assert_eq!(malformed, (400, Value::from("bad_request")), "{body}");
    let over = padded(
        record.signed(),
        MAX_RECEIVE_KEY_BODY_BYTES + 1,
        &secret,
        labels::sig::RECEIVE_KEY,
    );
    let over = wallet_batch(50, 1, vec![put(over)]);
    let (status, body) = post_app(&replay, "wallet", &over, None, AT).await;
    assert_eq!((status, body["code"].clone()), malformed, "{body}");
    let at_cap = padded(
        record.signed(),
        MAX_RECEIVE_KEY_BODY_BYTES,
        &secret,
        labels::sig::RECEIVE_KEY,
    );
    let at_cap = wallet_batch(51, 1, vec![put(at_cap)]);
    let (status, body) = post_app(&replay, "wallet", &at_cap, None, AT).await;
    assert_eq!(status, 200, "{body}");
    replay.db.drop_database().await.expect("drop");
}

/// A renewed certificate whose body is over its size cap doesn't verify, and `cert.put`
/// answers it as it answers a malformed certificate within the cap; one at the cap is stored
/// (Dispatch wire 3.1 Size, 6.2). The malformed certificate, one with an unknown member, gets
/// `400 bad_request` on main as well, before the cap existed.
#[tokio::test]
async fn test_ops_cert_put_over_its_size_cap_is_malformed() {
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let (app_keys, old) = wallet_keys(&replay).await;
    let secret = hex32(&alice(&vectors("keys.json"))["secret_hex"]);
    let alice = IdentityKey::from_secret(secret);
    let issued = ms(AT) - 1_000;
    let renewed = AppCert::issue(
        &alice,
        AppCertBody::new(
            alice_key(),
            app_keys.signing_public(),
            app_keys.bundle_public(),
            old.scopes().to_vec(),
            old.permissions(),
            issued,
            issued + 180 * 86_400_000,
        ),
    )
    .expect("cert");
    // The bundle part is sealed for the certificate the batch stores; for one over the cap,
    // which `cert.put` refuses first, for the compact renewal.
    let renewal = |id: u8, cert: SignedDoc| {
        let sealed_for = AppCert::verify(&cert, &alice_key()).unwrap_or_else(|_| renewed.clone());
        let part =
            pubky_dispatch_core::records::seal_bundle_parts(&alice, &sealed_for, 1, 1, &|_| true)
                .expect("bundle")
                .remove(0);
        let ops = sign_batch(
            &alice,
            &alice_key(),
            None,
            1,
            [id; 16],
            vec![
                (
                    Vec::new(),
                    OpKind::CertPut {
                        target_app_id: renewed.app_id(),
                        cert,
                    },
                ),
                (
                    Vec::new(),
                    OpKind::KeyBundlePut(pubky_dispatch_core::ops::KeyBundlePut {
                        target_app_id: renewed.app_id(),
                        bundle: part.bundle,
                        first_epoch: part.first_epoch,
                        last_epoch: part.last_epoch,
                    }),
                ),
            ],
        )
        .expect("batch");
        signer_request(
            "POST",
            &ops_path(),
            OpsRequest::new(&ops, None).to_json(),
            ms(AT),
        )
    };
    let malformed = with_unknown_member(renewed.signed(), &secret, labels::sig::APP_CERT);
    let (status, body, _) = answer_of(replay.service.handle(renewal(54, malformed)).await);
    let malformed = (status, body["code"].clone());
    assert_eq!(malformed, (400, Value::from("bad_request")), "{body}");
    let over = padded(
        renewed.signed(),
        MAX_CERT_BODY_BYTES + 1,
        &secret,
        labels::sig::APP_CERT,
    );
    let (status, body, _) = answer_of(replay.service.handle(renewal(52, over)).await);
    assert_eq!((status, body["code"].clone()), malformed, "{body}");
    let at_cap = padded(
        renewed.signed(),
        MAX_CERT_BODY_BYTES,
        &secret,
        labels::sig::APP_CERT,
    );
    let (status, body, _) = answer_of(replay.service.handle(renewal(53, at_cap)).await);
    assert_eq!(status, 200, "{body}");
    replay.db.drop_database().await.expect("drop");
}

/// The blocks a JSON query plan's scans of `relations` touch, over all loops: `None` if any of
/// them is a sequential scan.
fn blocks_read(plan: &Value, relations: &[&str]) -> Option<f64> {
    fn walk(plan: &Value, relations: &[&str], out: &mut Vec<(bool, f64)>) {
        let named = plan["Relation Name"]
            .as_str()
            .is_some_and(|name| relations.contains(&name));
        if let Some(kind) = plan["Node Type"].as_str()
            && kind.contains("Scan")
            && named
        {
            let blocks = plan["Shared Hit Blocks"].as_f64().unwrap_or(0.0)
                + plan["Shared Read Blocks"].as_f64().unwrap_or(0.0);
            out.push((kind.starts_with("Seq"), blocks));
        }
        for child in plan["Plans"].as_array().into_iter().flatten() {
            walk(child, relations, out);
        }
    }
    let mut scans = Vec::new();
    walk(&plan[0]["Plan"], relations, &mut scans);
    assert!(!scans.is_empty(), "no scan of {relations:?}: {plan}");
    if scans.iter().any(|(seq, _)| *seq) {
        return None;
    }
    Some(scans.iter().map(|(_, blocks)| blocks).sum())
}

/// A 32-byte value made of `i`, as SQL over a `generate_series` column.
const BYTES32: &str = "decode(lpad(to_hex(i), 64, '0'), 'hex')";

/// Fill the account's chain, inbox and records with `count` of each, of `generation`, from
/// `from` on: chain items at even seqs, inbox entries for `reader` at odd ones, a record
/// written at each chain item and a deleted one beside it, and at each chain item a batch
/// whose proofs are kept and a live claim's entry.
async fn fill_sequence(
    conn: &mut sqlx::PgConnection,
    generation: i64,
    from: i64,
    count: i64,
    reader: &[u8; 16],
) {
    let to = from + count - 1;
    let statements = [
        format!(
            "INSERT INTO chain_items (account_id, generation, seq, item_type, envelope, \
             chain_hash, server_time_ms) \
             SELECT $1, $2, 2 * i, 'op', '\\x7b7d', {BYTES32}, 0 \
             FROM generate_series($3::BIGINT, $4::BIGINT) AS i"
        ),
        format!(
            "INSERT INTO inbox_entries (account_id, generation, seq, entry_id, sender, \
             sender_app, cert, accepted_at_ms, envelope, envelope_hash, targets, answer, \
             quota_bytes) \
             SELECT $1, $2, 2 * i + 1, substring({BYTES32} from 17), {BYTES32}, $5, '\\x00', 0, \
             '\\x00', {BYTES32}, ARRAY[$5], '\\x00', 257 \
             FROM generate_series($3::BIGINT, $4::BIGINT) AS i"
        ),
        // A record written at each chain item, and a deleted one beside it.
        format!(
            "INSERT INTO shared_records (account_id, key, collection, read_scope, write_scopes, \
             permanent, generation, version, application_generation, application_seq, \
             application_item_hash, deleted, value_bytes, writer, cert, op, proof) \
             SELECT $1, overlay({BYTES32} placing d from 1 for 1), {BYTES32}, 'tasks', \
             '{{tasks}}', false, $2, 2 * i, $2, 2 * i, {BYTES32}, d = '\\x01', 0, $5, '\\x', \
             '\\x', '\\x' \
             FROM generate_series($3::BIGINT, $4::BIGINT) AS i, \
             unnest(ARRAY['\\x00'::BYTEA, '\\x01'::BYTEA]) AS d"
        ),
        // A batch at each chain item whose proofs are kept for retries.
        format!(
            "INSERT INTO batches (account_id, batch_id, ops_hash, proofs, at_ms, generation, \
             first_seq, last_seq) \
             SELECT $1, substring({BYTES32} from 17), {BYTES32}, '\\x5b5d', 0, $2, 2 * i, 2 * i \
             FROM generate_series($3::BIGINT, $4::BIGINT) AS i"
        ),
        // A live claim with an entry at each chain item.
        format!(
            "INSERT INTO claims (account_id, claim_key, state, tombstone, open_owners) \
             SELECT $1, {BYTES32}, '\\x00', false, '{{}}' \
             FROM generate_series($3::BIGINT, $4::BIGINT) AS i"
        ),
        format!(
            "INSERT INTO claim_entries (account_id, claim_key, step, generation, seq, op, proof) \
             SELECT $1, {BYTES32}, 0, $2, 2 * i, '\\x', '\\x' \
             FROM generate_series($3::BIGINT, $4::BIGINT) AS i"
        ),
    ];
    for statement in &statements {
        sqlx::query(statement)
            .bind(alice_id())
            .bind(generation)
            .bind(from)
            .bind(to)
            .bind(reader.as_slice())
            .execute(&mut *conn)
            .await
            .expect("fill");
    }
    for table in [
        "chain_items",
        "inbox_entries",
        "shared_records",
        "batches",
        "claims",
        "claim_entries",
    ] {
        sqlx::query(&format!("ANALYZE {table}"))
            .execute(&mut *conn)
            .await
            .expect("analyze");
    }
}

/// Keep `count` records a recovery upload brought back from an ended sequence (Dispatch wire
/// 7.4.14): of generation 0, each at version 1, as unproved creations may all be.
async fn fill_uploads(conn: &mut sqlx::PgConnection, count: i64, writer: &[u8; 16]) {
    sqlx::query(&format!(
        "INSERT INTO shared_records (account_id, key, collection, read_scope, write_scopes, \
         permanent, generation, version, application_generation, application_seq, \
         application_item_hash, deleted, value_bytes, writer, cert, op, from_upload, upload_seq) \
         SELECT $1, overlay({BYTES32} placing '\\x02' from 1 for 1), {BYTES32}, 'tasks', \
         '{{tasks}}', false, 0, 1, 1, i, {BYTES32}, false, 0, $3, '\\x', '\\x', true, i \
         FROM generate_series(1::BIGINT, $2::BIGINT) AS i"
    ))
    .bind(alice_id())
    .bind(count)
    .bind(writer.as_slice())
    .execute(&mut *conn)
    .await
    .expect("uploads");
    sqlx::query("ANALYZE shared_records")
        .execute(&mut *conn)
        .await
        .expect("analyze");
}

/// The blocks a sequence query reads, each run in a transaction rolled back: the feed page
/// over (`low`, `high`] with the documents current in it, the documents current in the first
/// page of the sequence, the kept stubs after `after`, the deleted keys forgotten through
/// `through`, and the generations the kept record proofs and the kept entry and batch proofs
/// name. `None` for any with a sequential scan.
async fn sequence_reads(
    conn: &mut sqlx::PgConnection,
    reader: &[u8; 16],
    (low, high): (i64, i64),
    after: i64,
    through: i64,
) -> [Option<f64>; 7] {
    use pubky_dispatch::store::{
        CURRENT_DOCS_IN, FEED_PAGE_ITEMS, FORGET_DELETED_KEYS, KEPT_ENTRY_GENERATIONS,
        KEPT_RECORD_GENERATIONS, KEPT_STUBS,
    };
    let explain = |statement: &str| format!("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {statement}");
    let mut txn = conn.begin().await.expect("begin");
    let page: Value = sqlx::query_scalar(&explain(FEED_PAGE_ITEMS))
        .bind(alice_id())
        .bind(low)
        .bind(high)
        .bind(reader.as_slice())
        .fetch_one(&mut *txn)
        .await
        .expect("page plan");
    let mut docs = Vec::with_capacity(2);
    for (low, high) in [(low, high), (0, 40)] {
        let plan: Value = sqlx::query_scalar(&explain(CURRENT_DOCS_IN))
            .bind(alice_id())
            .bind(1_i64)
            .bind(low)
            .bind(high)
            .fetch_one(&mut *txn)
            .await
            .expect("docs plan");
        docs.push(plan);
    }
    let stubs: Value = sqlx::query_scalar(&explain(KEPT_STUBS))
        .bind(alice_id())
        .bind(after)
        .bind(16_i64)
        .fetch_one(&mut *txn)
        .await
        .expect("stubs plan");
    let forget: Value = sqlx::query_scalar(&explain(FORGET_DELETED_KEYS))
        .bind(alice_id())
        .bind(through)
        .bind(8_i64)
        .fetch_one(&mut *txn)
        .await
        .expect("forget plan");
    let mut kept = Vec::with_capacity(2);
    for query in [KEPT_RECORD_GENERATIONS, KEPT_ENTRY_GENERATIONS] {
        let plan: Value = sqlx::query_scalar(&explain(query))
            .bind(alice_id())
            .fetch_one(&mut *txn)
            .await
            .expect("kept proofs plan");
        kept.push(plan);
    }
    txn.rollback().await.expect("rollback");
    [
        blocks_read(&page, &["chain_items", "inbox_entries"]),
        blocks_read(&docs[0], &["shared_records"]),
        blocks_read(&docs[1], &["shared_records"]),
        blocks_read(&stubs, &["chain_items"]),
        blocks_read(&forget, &["shared_records"]),
        blocks_read(&kept[0], &["shared_records"]),
        blocks_read(&kept[1], &["claim_entries", "claims", "batches"]),
    ]
}

#[tokio::test]
async fn test_ops_sequence_queries_read_a_page_not_the_sequence() {
    // A key change in place continues the account's sequence, so its chain, inbox, records,
    // batches and claim entries hold rows of more than one generation (Dispatch spec 12.5).
    // A feed page near the end, the documents current in it and in the sequence's first
    // page, the chain sweep's kept stubs, the deleted keys forgotten and the generations the
    // kept proofs name (Dispatch wire 3.3 "Service keys") each read about a page of rows, not
    // the sequence: before and after the key change, with 20,000 of each and 5,000 records a
    // recovery upload brought back at version 1, by index scans with no sequential scan.
    let Some(replay) = registered(Limits::default(), false).await else {
        return;
    };
    let (_, cert) = wallet_keys(&replay).await;
    let wallet = cert.app_id();
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    fill_uploads(&mut conn, 5_000, &wallet).await;
    fill_sequence(&mut conn, 1, 1_000, 20_000, &wallet).await;
    // The last seq of generation 1 is 2 * 20,999 + 1.
    let before = sequence_reads(&mut conn, &wallet, (41_960, 41_999), 2_000, 2_020).await;
    sqlx::query("UPDATE accounts SET generation = 2 WHERE id = $1")
        .bind(alice_id())
        .execute(&mut conn)
        .await
        .expect("key change");
    fill_sequence(&mut conn, 2, 21_000, 20_000, &wallet).await;
    // A page across the change, stubs from the end of generation 1, and deletes of both.
    let across = sequence_reads(&mut conn, &wallet, (41_980, 42_020), 41_990, 2_020).await;
    let after = sequence_reads(&mut conn, &wallet, (81_960, 81_999), 41_990, 2_020).await;
    let mut costly = Vec::new();
    for (when, reads) in [("before", before), ("across", across), ("after", after)] {
        let queries = [
            "page",
            "docs",
            "first docs",
            "stubs",
            "forget",
            "record proofs",
            "entry proofs",
        ];
        for (query, read) in queries.iter().zip(reads) {
            match read {
                None => costly.push(format!("{when} {query}: a sequential scan")),
                Some(read) if read > 64.0 => {
                    costly.push(format!("{when} {query}: {read} blocks for a page of rows"))
                }
                Some(_) => {}
            }
        }
    }
    assert!(costly.is_empty(), "{costly:#?}");
    replay.db.drop_database().await.expect("drop");
}
