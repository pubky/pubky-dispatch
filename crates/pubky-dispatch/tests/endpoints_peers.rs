//! `PUT /v1/{id}/peers` (Dispatch wire 7.4.5): the `http.json` deliveries to bob's Dispatch,
//! admission of another identity's app, own apps' deliveries, the held-version rules and
//! the peer limit with its floors.
//!
//! The vectors fix the service keys and the times; set `PUBKY_DISPATCH_TEST_DATABASE_URL` to
//! run them; see `store::testing`.

// Test helpers fail the test on any error.
#![allow(clippy::expect_used, clippy::panic)]

mod support;

use pubky_dispatch::{
    http::{DispatchResponse, Handler},
    limits::Limits,
};
use pubky_dispatch_core::{
    admission::PeerReason,
    ident::invite_code_hash,
    keys::IdentityKey,
    labels,
    ops::{InviteCodePut, OpKind},
    records::{IdentityBody, IdentityDoc, IdentityPolicy, Inbox, MAX_CERT_BODY_BYTES, RemovedApp},
    sig::SignedDoc,
};
use serde_json::{Value, json};
use sqlx::Connection;
use support::{code_of as status_and_code, held_mark as mark_now, *};

fn identity(name: &str) -> Value {
    vectors("keys.json")["identities"]
        .as_array()
        .expect("identities")
        .iter()
        .find(|identity| identity["name"] == name)
        .cloned()
        .expect("identity")
}

/// `doc` as a `PUT /peers` body.
fn delivery(doc: &SignedDoc) -> Vec<u8> {
    serde_json::to_vec(doc).expect("body")
}

/// `name`'s document `base` with `change` applied, signed by `name`'s identity key.
fn changed(name: &str, base: &SignedDoc, change: impl FnOnce(&mut IdentityBody)) -> SignedDoc {
    let mut body: IdentityBody =
        serde_json::from_slice(&base.body_bytes().expect("body")).expect("identity body");
    change(&mut body);
    let key = IdentityKey::from_secret(hex32(&identity(name)["secret_hex"]));
    IdentityDoc::sign(&key, body)
        .expect("sign")
        .signed()
        .clone()
}

/// Bob's version 2, removing his shop at the given time.
fn shop_removed(bob_v1: &SignedDoc, at: &str) -> SignedDoc {
    changed("bob", bob_v1, |body| {
        let app = body.apps.remove(0);
        body.removed.push(RemovedApp {
            app_id: app.app_id,
            distrust_from: ms(at),
        });
        body.version = 2;
    })
}

async fn keep_peer(replay: &Replay, pubky: [u8; 32], add: bool, batch: u8, at: &str) {
    let op = if add {
        OpKind::AllowPut {
            pubky,
            reason: PeerReason::Kept,
        }
    } else {
        OpKind::AllowDelete {
            pubky,
            reason: PeerReason::Kept,
        }
    };
    wallet_op_at(replay, op, batch, at).await;
}

fn alice_path() -> String {
    format!(
        "/v1/{}/peers",
        identity("alice")["pubky_id"].as_str().expect("id")
    )
}

async fn from_wallet(replay: &Replay, doc: &SignedDoc, at: &str) -> DispatchResponse {
    let keys = vectors("keys.json");
    let request = app_request(
        app(&keys, "wallet"),
        "PUT",
        &alice_path(),
        delivery(doc),
        ms(at),
    );
    replay.service.handle(request).await
}

async fn from_shop(
    replay: &Replay,
    doc: &SignedDoc,
    code: Option<&str>,
    at: &str,
) -> DispatchResponse {
    let request = other_request(
        "shop",
        ORIGIN,
        "PUT",
        &alice_path(),
        delivery(doc),
        code,
        ms(at),
    );
    replay.service.handle(request).await
}

/// A first document of a new identity from `seed`, signed by it.
fn stranger_doc(seed: u8) -> ([u8; 32], SignedDoc) {
    let key = IdentityKey::from_secret([seed; 32]);
    let body = IdentityBody::first(
        key.public(),
        [seed; 16],
        Inbox {
            url: "https://inbox.other.example".into(),
            service_key: [seed; 32],
        },
        IdentityPolicy::default(),
    );
    (
        key.public(),
        IdentityDoc::sign(&key, body)
            .expect("sign")
            .signed()
            .clone(),
    )
}

async fn table(replay: &Replay, sql: &str) -> Vec<(Vec<u8>, i64)> {
    let mut conn = replay.fresh_connection().await;
    sqlx::query_as(sql)
        .fetch_all(&mut conn)
        .await
        .expect("rows")
}

#[tokio::test]
async fn test_peers_vectors_at_bobs_dispatch() {
    let Some(replay) = replay_at(BOB_ORIGIN, "service/bob", Limits::default(), false).await else {
        return;
    };
    let bob = serve_bob(&replay).await;
    let http = vectors("http.json");
    // bob's policy has connect requests on, so alice's wallet delivers her version 3 as a
    // stranger: the copy the vectors' Dispatch holds.
    let at = "2026-01-01T00:09:00.000Z";
    set_time(&replay.clock, at);
    let path = format!("/v1/{bob}/peers");
    let first = other_request(
        "wallet",
        BOB_ORIGIN,
        "PUT",
        &path,
        delivery(&doc("alice identity.json")),
        None,
        ms(at),
    );
    let answer = replay.service.handle(first).await;
    assert_ok(&answer);
    assert_eq!(body(&answer), json!({ "known_version": 3, "version": 3 }));
    // The same body again: a no-op, byte for byte.
    let expected = named(
        &http["responses"],
        "app of another identity: the version held again with the same body, a no-op",
    );
    set_time(
        &replay.clock,
        expected["headers"]["dispatch-server-time"]
            .as_str()
            .expect("time"),
    );
    let request = vector_request(named(
        &http["requests"],
        "app of another identity: identity.json at the version the dispatch holds, the same body",
    ));
    assert_matches(&replay.service.handle(request).await, expected);
    // Another body at the version held: equivocation, with the held copy and no
    // known_version. The vector's key order (code, current, message) isn't the order of
    // this service's error bodies, so the body is compared as JSON.
    let expected = named(
        &http["responses"],
        "app of another identity: 409 stale_identity, another body at the version held, \
         current the held copy",
    );
    set_time(
        &replay.clock,
        expected["headers"]["dispatch-server-time"]
            .as_str()
            .expect("time"),
    );
    let request = vector_request(named(
        &http["requests"],
        "app of another identity: identity.json at the version the dispatch holds, another body",
    ));
    let answer = replay.service.handle(request).await;
    assert_eq!(answer.status, 409);
    let expected_body: Value =
        serde_json::from_str(expected["body"].as_str().expect("body")).expect("json");
    assert_eq!(body(&answer), expected_body);
    assert_eq!(
        header_text(&answer, "dispatch-server-time"),
        expected["headers"]["dispatch-server-time"].as_str()
    );
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_peers_admission_and_own_apps() {
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let bob_v1 = doc("bob identity.json");
    // alice admits nobody yet and takes no connect requests: bob's shop is refused, and so
    // is a delivery of another identity's document.
    assert_eq!(
        status_and_code(&from_shop(&replay, &bob_v1, None, &at).await),
        (403, json!("not_admitted"))
    );
    keep_peer(
        &replay,
        hex32(&identity("bob")["public_hex"]),
        true,
        51,
        &at,
    )
    .await;
    let answer = from_shop(&replay, &bob_v1, None, &at).await;
    assert_eq!(body(&answer), json!({ "known_version": 1, "version": 1 }));
    // An answer to another identity's app carries no head.
    assert!(header_text(&answer, "dispatch-head").is_none());
    assert_eq!(
        status_and_code(&from_shop(&replay, &doc("alice identity.json"), None, &at).await),
        (403, json!("not_admitted"))
    );
    // Not even another admitted identity's: only its own identity's document.
    let (carol, carol_v1) = stranger_doc(79);
    keep_peer(&replay, carol, true, 52, &at).await;
    assert_eq!(
        status_and_code(&from_shop(&replay, &carol_v1, None, &at).await),
        (403, json!("not_admitted"))
    );
    // A newer version is kept; the older one is then stale, another body at the version
    // held is equivocation.
    let bob_v2 = changed("bob", &bob_v1, |body| body.version = 2);
    assert_eq!(
        body(&from_shop(&replay, &bob_v2, None, &at).await),
        json!({ "known_version": 2, "version": 2 })
    );
    let stale = from_shop(&replay, &bob_v1, None, &at).await;
    assert_eq!(stale.status, 409);
    assert_eq!(
        (
            body(&stale)["code"].clone(),
            body(&stale)["current"].clone()
        ),
        (json!("stale_identity"), json!({ "version": 2 }))
    );
    let other = changed("bob", &bob_v1, |body| {
        body.version = 2;
        body.data_epoch = 2;
    });
    let equivocation = body(&from_shop(&replay, &other, None, &at).await);
    assert_eq!(
        equivocation["current"],
        json!({ "version": 2, "identity": bob_v2 })
    );
    // An own app delivers counterparties' documents, never its own identity's; its answer
    // has no known_version and carries the head.
    let answer = from_wallet(&replay, &bob_v2, &at).await;
    assert_eq!(body(&answer), json!({ "version": 2 }));
    assert!(header_text(&answer, "dispatch-head").is_some());
    assert_eq!(
        from_wallet(&replay, &doc("alice identity.json"), &at)
            .await
            .status,
        400
    );
    // The signer delivers none.
    let signer = signer_request("PUT", &alice_path(), delivery(&bob_v2), ms(&at));
    assert_eq!(
        status_and_code(&replay.service.handle(signer).await),
        (403, json!("permission_missing"))
    );
    replay.db.drop_database().await.expect("drop");
}

/// alice's account's count of changed commits and her mark's.
async fn counts(replay: &Replay) -> (u64, u64) {
    let id = identity("alice")["pubky_id"]
        .as_str()
        .expect("id")
        .to_string();
    let mark = match replay.marks.read(&id).await.expect("read") {
        pubky_dispatch::marks::MarkRead::Mark(mark) => mark.state_version,
        other => panic!("no mark: {other:?}"),
    };
    (state_version_of(replay, &id).await, mark)
}

#[tokio::test]
async fn test_peers_removal_lost_to_a_restore_is_behind_the_mark() {
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let bob_v1 = doc("bob identity.json");
    keep_peer(
        &replay,
        hex32(&identity("bob")["public_hex"]),
        true,
        51,
        &at,
    )
    .await;
    // bob's shop is admitted, and delivers bob's version 1.
    assert_eq!(
        body(&from_shop(&replay, &bob_v1, None, &at).await),
        json!({ "known_version": 1, "version": 1 })
    );
    let mut conn = replay.fresh_connection().await;
    let held: String = sqlx::query_scalar("SELECT to_jsonb(p)::text FROM peer_copies p")
        .fetch_one(&mut conn)
        .await
        .expect("copy");
    let (count, marked) = counts(&replay).await;
    assert_eq!(marked, count, "the mark covers the shop's delivery");
    // alice's wallet delivers bob's version 2, which removes the shop: acknowledged with
    // the head, and covered by the mark before the answer goes out (Dispatch wire 7.3).
    let removed = shop_removed(&bob_v1, &at);
    assert_eq!(
        body(&from_wallet(&replay, &removed, &at).await),
        json!({ "version": 2 })
    );
    assert_eq!(counts(&replay).await, (count + 1, count + 1));
    assert_eq!(
        status_and_code(&from_shop(&replay, &bob_v1, None, &at).await),
        (403, json!("not_admitted"))
    );
    // A restore that loses only that write: bob's copy back at version 1, the count back,
    // the mark as it was left.
    sqlx::query(
        "UPDATE peer_copies p SET doc = r.doc, version = r.version, generation = r.generation, \
         body_hash = r.body_hash, removed = r.removed, delivered = r.delivered \
         FROM jsonb_populate_record(NULL::peer_copies, $1::jsonb) r \
         WHERE p.account_id = r.account_id AND p.identity = r.identity",
    )
    .bind(&held)
    .execute(&mut conn)
    .await
    .expect("restore the copy");
    sqlx::query("UPDATE accounts SET state_version = $1")
        .bind(i64::try_from(count).expect("count"))
        .execute(&mut conn)
        .await
        .expect("restore the count");
    conn.close().await.expect("close");
    // The removed shop isn't admitted on the older list: the account answers the notice,
    // `behind` (Dispatch wire 7.3, Table 1).
    let answer = from_shop(&replay, &bob_v1, None, &at).await;
    assert_eq!(
        (
            answer.status,
            body(&answer)["code"].clone(),
            body(&answer)["current"]["reason"].clone()
        ),
        (503, json!("recovery_required"), json!("behind"))
    );
    assert_eq!(counts(&replay).await, (count, count + 1), "nothing counted");
    replay.db.drop_database().await.expect("drop");
}

async fn held_copies(replay: &Replay) -> Vec<Vec<u8>> {
    let mut conn = replay.fresh_connection().await;
    sqlx::query_scalar("SELECT identity FROM peer_copies ORDER BY identity")
        .fetch_all(&mut conn)
        .await
        .expect("copies")
}

#[tokio::test]
async fn test_peers_limit_drops_strangers_first_and_leaves_floors() {
    let limits = Limits {
        max_peers: 1,
        ..Limits::default()
    };
    let Some(replay) = replay_with(limits).await else {
        return;
    };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let bob = hex32(&identity("bob")["public_hex"]);
    keep_peer(&replay, bob, true, 61, &at).await;
    let bob_v1 = doc("bob identity.json");
    assert_eq!(from_wallet(&replay, &bob_v1, &at).await.status, 200);
    // A stranger's new copy never pushes out an admitted identity's: it drops itself.
    let (carol, carol_v1) = stranger_doc(77);
    assert_eq!(from_wallet(&replay, &carol_v1, &at).await.status, 200);
    assert_eq!(held_copies(&replay).await, vec![bob.to_vec()]);
    // Admitted, carol's copy pushes out bob's, the least recently delivered, which leaves
    // a floor: another body at its version is refused, its own document held again.
    keep_peer(&replay, carol, true, 62, &at).await;
    assert_eq!(from_wallet(&replay, &carol_v1, &at).await.status, 200);
    assert_eq!(held_copies(&replay).await, vec![carol.to_vec()]);
    let other = changed("bob", &bob_v1, |body| body.data_epoch = 2);
    let stale = from_wallet(&replay, &other, &at).await;
    assert_eq!(
        (stale.status, body(&stale)["current"].clone()),
        (409, json!({ "version": 1 }))
    );
    assert_eq!(from_wallet(&replay, &bob_v1, &at).await.status, 200);
    assert_eq!(held_copies(&replay).await, vec![bob.to_vec()]);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_peers_certificates_invite_codes_and_removed_apps() {
    use pubky_dispatch_core::{ident::invite_code_hash, ops::InviteCodePut};
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let bob_v1 = doc("bob identity.json");
    // No Dispatch-Cert: 400. A certificate of another app than Dispatch-App: 401.
    let mut request = other_request(
        "shop",
        ORIGIN,
        "PUT",
        &alice_path(),
        delivery(&bob_v1),
        None,
        ms(&at),
    );
    request.headers.remove("dispatch-cert");
    assert_eq!(
        status_and_code(&replay.service.handle(request).await),
        (400, json!("bad_request"))
    );
    let mut request = other_request(
        "shop",
        ORIGIN,
        "PUT",
        &alice_path(),
        delivery(&bob_v1),
        None,
        ms(&at),
    );
    let wallet_cert = doc("wallet certificate").compact();
    request
        .headers
        .insert("dispatch-cert", wallet_cert.parse().expect("header value"));
    assert_eq!(
        status_and_code(&replay.service.handle(request).await),
        (401, json!("bad_signature"))
    );
    // An invite code admits the shop, without using it.
    let code = "IRrC78oNIjZ4hcet2fYnJQ";
    wallet_op_at(
        &replay,
        OpKind::InviteCodePut(InviteCodePut {
            code_hash: invite_code_hash(code).expect("hash"),
            expires_at: ms(&at) + 3_600_000,
            max_uses: 1,
        }),
        71,
        &at,
    )
    .await;
    let with_code = |doc: &SignedDoc| {
        other_request(
            "shop",
            ORIGIN,
            "PUT",
            &alice_path(),
            delivery(doc),
            Some(code),
            ms(&at),
        )
    };
    assert_eq!(
        body(&replay.service.handle(with_code(&bob_v1)).await),
        json!({ "known_version": 1, "version": 1 })
    );
    // bob's version 2 lists the shop as removed: answered like a stranger, the version it
    // delivered whatever is held, and kept only while newer.
    let removed = shop_removed(&bob_v1, &at);
    assert_eq!(
        body(&replay.service.handle(with_code(&removed)).await),
        json!({ "known_version": 2, "version": 2 })
    );
    assert_eq!(
        body(&replay.service.handle(with_code(&bob_v1)).await),
        json!({ "known_version": 1, "version": 1 })
    );
    // Without the code a removed app counts nothing else.
    assert_eq!(
        status_and_code(&from_shop(&replay, &removed, None, &at).await),
        (403, json!("not_admitted"))
    );
    // The newer document stayed held: an own app's delivery of version 1 is stale.
    assert_eq!(
        body(&from_wallet(&replay, &bob_v1, &at).await)["current"],
        json!({ "version": 2 })
    );
    replay.db.drop_database().await.expect("drop");
}

async fn insert_invite(replay: &Replay, account: &str, code: &str, expires_at_ms: u64) {
    let mut conn = replay.fresh_connection().await;
    sqlx::query(
        "INSERT INTO invite_codes (account_id, code_hash, max_uses, uses, writer, \
         expires_at_ms) VALUES ($1, $2, 1, 0, $3, $4)",
    )
    .bind(account)
    .bind(
        pubky_dispatch_core::ident::invite_code_hash(code)
            .expect("hash")
            .as_slice(),
    )
    .bind([1u8; 16].as_slice())
    .bind(i64::try_from(expires_at_ms).expect("time"))
    .execute(&mut conn)
    .await
    .expect("invite");
}

const CODE: &str = "IRrC78oNIjZ4hcet2fYnJQ";

#[tokio::test]
async fn test_peers_expired_invite_code() {
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let alice = identity("alice")["pubky_id"]
        .as_str()
        .expect("id")
        .to_string();
    // An expired code admits nobody.
    insert_invite(&replay, &alice, CODE, ms(&at)).await;
    let request = other_request(
        "shop",
        ORIGIN,
        "PUT",
        &alice_path(),
        delivery(&doc("bob identity.json")),
        Some(CODE),
        ms(&at),
    );
    let answer = replay.service.handle(request).await;
    assert_eq!(status_and_code(&answer), (403, json!("not_admitted")));
    assert!(header_text(&answer, "dispatch-head").is_none());
    replay.db.drop_database().await.expect("drop");

    // At bob's Dispatch, which takes connect requests, the expired code drops out, and the
    // account's connect-request policy lets a stranger deliver its document.
    let Some(bob_dispatch) = replay_at(BOB_ORIGIN, "service/bob", Limits::default(), false).await
    else {
        return;
    };
    let bob = serve_bob(&bob_dispatch).await;
    let at = "2026-01-01T00:09:00.000Z";
    let expiry = ms(at) + 3_600_000;
    insert_invite(&bob_dispatch, &bob, CODE, expiry).await;
    bob_dispatch.clock.set_wall_ms(expiry);
    let deliver = other_request(
        "wallet",
        BOB_ORIGIN,
        "PUT",
        &format!("/v1/{bob}/peers"),
        delivery(&doc("alice identity.json")),
        Some(CODE),
        expiry,
    );
    assert_eq!(bob_dispatch.service.handle(deliver).await.status, 200);
    bob_dispatch.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_peers_invite_and_stranger_rates() {
    // The invite code's rate.
    let limits = Limits {
        invite_reads_per_min: 1,
        ..Limits::default()
    };
    let Some(replay) = replay_with(limits).await else {
        return;
    };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let alice = identity("alice")["pubky_id"]
        .as_str()
        .expect("id")
        .to_string();
    insert_invite(&replay, &alice, CODE, ms(&at) + 3_600_000).await;
    let deliver = || {
        other_request(
            "shop",
            ORIGIN,
            "PUT",
            &alice_path(),
            delivery(&doc("bob identity.json")),
            Some(CODE),
            ms(&at),
        )
    };
    assert_eq!(replay.service.handle(deliver()).await.status, 200);
    assert_eq!(
        status_and_code(&replay.service.handle(deliver()).await),
        (429, json!("rate_limited"))
    );
    replay.db.drop_database().await.expect("drop");

    // The account's stranger rate, at bob's Dispatch, which takes connect requests.
    let limits = Limits {
        stranger_per_min: 1,
        ..Limits::default()
    };
    let Some(bob_dispatch) = replay_at(BOB_ORIGIN, "service/bob", limits, false).await else {
        return;
    };
    let bob = serve_bob(&bob_dispatch).await;
    let at = "2026-01-01T00:09:00.000Z";
    set_time(&bob_dispatch.clock, at);
    let deliver = || {
        other_request(
            "wallet",
            BOB_ORIGIN,
            "PUT",
            &format!("/v1/{bob}/peers"),
            delivery(&doc("alice identity.json")),
            None,
            ms(at),
        )
    };
    assert_eq!(bob_dispatch.service.handle(deliver()).await.status, 200);
    assert_eq!(
        status_and_code(&bob_dispatch.service.handle(deliver()).await),
        (429, json!("rate_limited"))
    );
    bob_dispatch.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_peers_limit_drops_a_strangers_copy_before_an_admitted_one() {
    let limits = Limits {
        max_peers: 2,
        ..Limits::default()
    };
    let Some(replay) = replay_with(limits).await else {
        return;
    };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let bob = hex32(&identity("bob")["public_hex"]);
    keep_peer(&replay, bob, true, 81, &at).await;
    // bob's copy (admitted) first, then carol's (a stranger): both held.
    assert_eq!(
        from_wallet(&replay, &doc("bob identity.json"), &at)
            .await
            .status,
        200
    );
    let (carol, carol_v1) = stranger_doc(77);
    assert_eq!(from_wallet(&replay, &carol_v1, &at).await.status, 200);
    // dave, admitted, is one too many: carol's goes, the stranger's, though bob's is older.
    let (dave, dave_v1) = stranger_doc(78);
    keep_peer(&replay, dave, true, 82, &at).await;
    assert_eq!(from_wallet(&replay, &dave_v1, &at).await.status, 200);
    let mut held = vec![bob.to_vec(), dave.to_vec()];
    held.sort();
    assert_eq!(held_copies(&replay).await, held);
    let _ = carol;
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_peers_certificate_checks_in_order() {
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let bob_v1 = delivery(&doc("bob identity.json"));
    let send = |cert: &str, signer: &str, at_ms: u64| {
        other_request_as(
            "shop",
            cert,
            signer,
            ORIGIN,
            "PUT",
            &alice_path(),
            bob_v1.clone(),
            None,
            at_ms,
        )
    };
    // A certificate of bob's for another of his apps, the request signed with that app's
    // key: it verifies, but doesn't name Dispatch-App.
    assert_eq!(
        status_and_code(
            &replay
                .service
                .handle(send(
                    "cap certificate, extension scope tasks_ext:tasks-cap",
                    "cap",
                    ms(&at)
                ))
                .await
        ),
        (401, json!("bad_signature"))
    );
    // The shop's certificate, but the request signed with another key.
    assert_eq!(
        status_and_code(
            &replay
                .service
                .handle(send("shop certificate", "cap", ms(&at)))
                .await
        ),
        (401, json!("bad_signature"))
    );
    // At the certificate's expiry, by the identity's service time: 403 cert_expired.
    let expired = "2026-12-01T00:00:00.000Z";
    set_time(&replay.clock, expired);
    assert_eq!(
        status_and_code(
            &replay
                .service
                .handle(send("shop certificate", "shop", ms(expired)))
                .await
        ),
        (403, json!("cert_expired"))
    );
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_peers_document_that_doesnt_verify_is_400_for_every_caller() {
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let mut tampered = doc("bob identity.json");
    tampered.sig = doc("alice identity.json").sig;
    // The shop isn't admitted, and still gets the same 400 an own app gets: the check comes
    // before admission and reads nothing held.
    assert_eq!(from_shop(&replay, &tampered, None, &at).await.status, 400);
    assert_eq!(from_wallet(&replay, &tampered, &at).await.status, 400);
    // A document that verifies, in a body that isn't strict JSON (Dispatch wire 1.1).
    let sent = delivery(&doc("bob identity.json"));
    let twice = [br#"{"sig":"","#.as_slice(), &sent[1..]].concat();
    let keys = vectors("keys.json");
    let request = app_request(app(&keys, "wallet"), "PUT", &alice_path(), twice, ms(&at));
    assert_eq!(
        status_and_code(&replay.service.handle(request).await),
        (400, json!("bad_request"))
    );
    replay.db.drop_database().await.expect("drop");
}

/// alice's own `identity.json`, version 1 naming this service with connect requests on.
fn alice_doc_here(replay: &Replay) -> IdentityDoc {
    let key = IdentityKey::from_secret(hex32(&identity("alice")["secret_hex"]));
    let mut policy = IdentityPolicy::default();
    policy.connect_requests.enabled = true;
    let body = IdentityBody::first(
        key.public(),
        [4; 16],
        Inbox::new(ORIGIN, service_public(replay)),
        policy,
    );
    IdentityDoc::sign(&key, body).expect("sign")
}

/// alice enrolled with an `identity.json` that names this service: serving before her
/// first chain item. Her ID, her document and the time.
async fn serving_without_a_chain(replay: &Replay) -> (String, IdentityDoc, String) {
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    set_time(&replay.clock, &at);
    let id = identity("alice")["pubky_id"]
        .as_str()
        .expect("id")
        .to_string();
    let doc = alice_doc_here(replay);
    let body = alice_enrollment_body(replay, 5, None, Some(doc.signed().clone()), ms(&at)).await;
    let answer = replay
        .service
        .handle(signer_request("POST", "/v1/enroll", body, ms(&at)))
        .await;
    assert_ok(&answer);
    let mark = mark_now(replay, &id).await;
    assert_eq!((mark.generation, mark.seq, mark.state_version), (0, 0, 0));
    (id, doc, at)
}

/// alice's last given-out `seq`.
async fn last_seq(replay: &Replay, id: &str) -> i64 {
    let mut conn = replay.fresh_connection().await;
    let seq = sqlx::query_scalar("SELECT last_seq FROM accounts WHERE id = $1")
        .bind(id)
        .fetch_one(&mut conn)
        .await
        .expect("seq");
    conn.close().await.expect("close");
    seq
}

fn notice_reason(answer: &DispatchResponse) -> (u16, Value, Value) {
    (
        answer.status,
        body(answer)["code"].clone(),
        body(answer)["current"]["reason"].clone(),
    )
}

#[tokio::test]
async fn test_peers_copy_at_a_serving_account_without_a_chain_lost_to_a_restore_is_behind() {
    // Serving before its first chain item, the account acknowledges a stranger's copy: a
    // counted write, which moves the mark to the account's generation, `seq` 0 and its count
    // (Dispatch wire 7.3, "The mark"). A restore that loses it is behind, so no `seq` the
    // account gives out from then on can repeat one given out after the backup.
    let Some(replay) = replay().await else { return };
    let (id, own, at) = serving_without_a_chain(&replay).await;
    save_image(&replay, &id, "before_copy").await;
    let answer = from_shop(&replay, &doc("bob identity.json"), None, &at).await;
    assert_ok(&answer);
    let mark = mark_now(&replay, &id).await;
    let count = state_version_of(&replay, &id).await;
    assert!(count > 0);
    assert_eq!(
        (mark.generation, mark.seq, mark.chain_hash),
        (1, 0, pubky_dispatch_core::chain::ZERO_HASH),
        "a mark before the first head"
    );
    assert_eq!(
        (mark.state_version, mark.state_tag),
        (count, state_tag_of(&replay, &id).await)
    );
    assert_eq!(last_seq(&replay, &id).await, 0);
    restore_image(&replay, &id, "before_copy").await;
    assert_eq!(
        notice_reason(&from_shop(&replay, &doc("bob identity.json"), None, &at).await),
        (503, json!("recovery_required"), json!("behind"))
    );
    // The signer's next version would take `seq` 1: it gets the notice, and no `seq` goes.
    let mut next = own.body().clone();
    next.version += 1;
    let next = IdentityDoc::sign(
        &IdentityKey::from_secret(hex32(&identity("alice")["secret_hex"])),
        next,
    )
    .expect("sign");
    let delivery = pubky_dispatch_core::http::IdentityDelivery {
        identity: next.signed().clone(),
        prev: Some(own.hash()),
    };
    let put = signer_request_at_creation(
        "PUT",
        &format!("/v1/{id}/identity"),
        delivery.to_json(),
        ms(&at),
        Some(mark.created_at_ms),
    );
    assert_eq!(
        notice_reason(&replay.service.handle(put).await),
        (503, json!("recovery_required"), json!("behind"))
    );
    assert_eq!(last_seq(&replay, &id).await, 0, "seq 1 not given out again");
    assert_eq!(mark_now(&replay, &id).await, mark, "the mark stays");
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_peers_account_without_a_chain_lost_entirely_is_lost() {
    // The account took a counted write before its first chain item, then is lost entirely:
    // its mark records a count, so the identity is lost, not unknown here (Dispatch wire 7.3,
    // Table 1, row "None").
    let Some(replay) = replay().await else { return };
    let (id, _, at) = serving_without_a_chain(&replay).await;
    let answer = from_shop(&replay, &doc("bob identity.json"), None, &at).await;
    assert_eq!(answer.status, 200);
    assert!(mark_now(&replay, &id).await.state_version > 0);
    assert_eq!(
        sql_on(&replay, &id, "DELETE FROM accounts WHERE id = $1").await,
        1
    );
    assert_eq!(
        notice_reason(&from_shop(&replay, &doc("bob identity.json"), None, &at).await),
        (503, json!("recovery_required"), json!("behind"))
    );
    replay.db.drop_database().await.expect("drop");
}

/// A certificate an app of another identity presents in `Dispatch-Cert` whose body is over its
/// size cap doesn't verify, and the service answers it as it answers a malformed presented
/// certificate within the cap; one at the cap verifies (Dispatch wire 3.1 Size, 7.2). The
/// malformed certificate, one with an unknown member, gets `401 bad_signature` on main as
/// well, before the cap existed.
#[tokio::test]
async fn test_peers_a_presented_certificate_over_its_size_cap_is_refused() {
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let bob_v1 = doc("bob identity.json");
    let bob_secret = hex32(&identity("bob")["secret_hex"]);
    let shop = doc("shop certificate");
    // The shop's certificate, its body padded with whitespace before its closing brace to
    // `len` bytes and signed again by bob's identity key.
    let padded = |len: usize| {
        let mut body = shop.body_bytes().expect("body");
        let close = body.pop().expect("closing brace");
        body.resize(len - 1, b' ');
        body.push(close);
        SignedDoc::sign_bytes(
            &ed25519_dalek::SigningKey::from_bytes(&bob_secret),
            labels::sig::APP_CERT,
            &[],
            body,
        )
    };
    let send = |cert: &SignedDoc| {
        other_request_with(
            "shop",
            cert,
            "shop",
            ORIGIN,
            "PUT",
            &alice_path(),
            delivery(&bob_v1),
            None,
            ms(&at),
        )
    };
    let mut value: Value = serde_json::from_slice(&shop.body_bytes().expect("body")).expect("json");
    value["future"] = json!(1);
    let unknown = SignedDoc::sign_bytes(
        &ed25519_dalek::SigningKey::from_bytes(&bob_secret),
        labels::sig::APP_CERT,
        &[],
        serde_json::to_vec(&value).expect("json"),
    );
    let malformed = status_and_code(&replay.service.handle(send(&unknown)).await);
    assert_eq!(malformed, (401, json!("bad_signature")));
    let over = replay
        .service
        .handle(send(&padded(MAX_CERT_BODY_BYTES + 1)))
        .await;
    assert_eq!(status_and_code(&over), malformed);
    let at_cap = replay
        .service
        .handle(send(&padded(MAX_CERT_BODY_BYTES)))
        .await;
    assert_ne!(
        status_and_code(&at_cap),
        (401, json!("bad_signature")),
        "a certificate at its cap verifies"
    );
    replay.db.drop_database().await.expect("drop");
}

/// A floor stays when a delivered copy drops itself, raised to it, so a lower version is
/// refused once the identity is admitted again.
#[tokio::test]
async fn test_peers_floor_stays_when_a_copy_drops_itself() {
    let Some(replay) = replay_with(Limits {
        max_peers: 1,
        ..Limits::default()
    })
    .await
    else {
        return;
    };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let bob = hex32(&identity("bob")["public_hex"]);
    let bob_v1 = doc("bob identity.json");
    let bob_v2 = changed("bob", &bob_v1, |b| b.version = 2);
    let bob_v3 = changed("bob", &bob_v1, |b| b.version = 3);
    keep_peer(&replay, bob, true, 61, &at).await;
    assert_eq!(from_wallet(&replay, &bob_v2, &at).await.status, 200);
    let (carol, carol_v1) = stranger_doc(77);
    keep_peer(&replay, carol, true, 62, &at).await;
    assert_eq!(from_wallet(&replay, &carol_v1, &at).await.status, 200);
    let floors = table(&replay, "SELECT identity, version FROM peer_floors").await;
    assert_eq!(
        floors,
        vec![(bob.to_vec(), 2)],
        "bob's dropped copy left a floor at 2"
    );
    // bob leaves the kept peers; a delivery of his version 3 is answered as taken and drops
    // itself (no stranger's copy to drop instead).
    keep_peer(&replay, bob, false, 63, &at).await;
    let answer = from_wallet(&replay, &bob_v3, &at).await;
    assert_eq!(
        (answer.status, body(&answer)),
        (200, json!({ "version": 3 }))
    );
    let copies = table(&replay, "SELECT identity, version FROM peer_copies").await;
    assert_eq!(copies, vec![(carol.to_vec(), 1)], "bob's v3 dropped itself");
    // Not kept: its floor stays, raised to the version it delivered.
    let floors = table(&replay, "SELECT identity, version FROM peer_floors").await;
    assert_eq!(
        floors,
        vec![(bob.to_vec(), 3)],
        "the floor stays, raised to 3"
    );
    // bob is a kept peer again; his version 1 is below both the floor (2) and the version the
    // service answered as taken (3).
    keep_peer(&replay, bob, true, 64, &at).await;
    let answer = from_wallet(&replay, &bob_v1, &at).await;
    assert_eq!(
        answer.status, 409,
        "a lower version than a floor must stay refused"
    );
    replay.db.drop_database().await.expect("drop");
}

/// The same, driven by a removed app itself: the shop, removed by bob's version 2, can't
/// erase bob's floor with an invite code while bob isn't a kept peer, so bob's version 1
/// (listing it as current) isn't held once bob is a kept peer again.
#[tokio::test]
async fn test_peers_removed_app_gets_no_older_document_held() {
    let Some(replay) = replay_with(Limits {
        max_peers: 1,
        ..Limits::default()
    })
    .await
    else {
        return;
    };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let bob = hex32(&identity("bob")["public_hex"]);
    let bob_v1 = doc("bob identity.json");
    let removed = shop_removed(&bob_v1, &at);
    keep_peer(&replay, bob, true, 71, &at).await;
    assert_eq!(from_wallet(&replay, &removed, &at).await.status, 200);
    let (carol, carol_v1) = stranger_doc(78);
    keep_peer(&replay, carol, true, 72, &at).await;
    assert_eq!(from_wallet(&replay, &carol_v1, &at).await.status, 200);
    keep_peer(&replay, bob, false, 73, &at).await;
    let code = "IRrC78oNIjZ4hcet2fYnJQ";
    wallet_op_at(
        &replay,
        OpKind::InviteCodePut(InviteCodePut {
            code_hash: invite_code_hash(code).expect("hash"),
            expires_at: ms(&at) + 3_600_000,
            max_uses: 1,
        }),
        74,
        &at,
    )
    .await;
    let answer = from_shop(&replay, &removed, Some(code), &at).await;
    assert_eq!(body(&answer), json!({ "known_version": 2, "version": 2 }));
    keep_peer(&replay, bob, true, 75, &at).await;
    let answer = from_shop(&replay, &bob_v1, None, &at).await;
    assert_eq!(
        status_and_code(&answer),
        (409, json!("stale_identity")),
        "bob's floor at 2 must refuse version 1"
    );
    replay.db.drop_database().await.expect("drop");
}

/// A removed app of a kept peer identity, with connect requests off and no code, must be
/// refused like a stranger (a kept peer doesn't count for it).
#[tokio::test]
async fn test_peers_removed_app_cannot_use_a_kept_reason() {
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let bob = hex32(&identity("bob")["public_hex"]);
    let bob_v1 = doc("bob identity.json");
    let removed = shop_removed(&bob_v1, &at);
    keep_peer(&replay, bob, true, 81, &at).await;
    // Listed only in the delivered document.
    let answer = from_shop(&replay, &removed, None, &at).await;
    assert_eq!(
        (answer.status, body(&answer)["code"].clone()),
        (403, json!("not_admitted"))
    );
    // Listed in the held copy.
    assert_eq!(from_wallet(&replay, &removed, &at).await.status, 200);
    let answer = from_shop(&replay, &bob_v1, None, &at).await;
    assert_eq!(
        (answer.status, body(&answer)["code"].clone()),
        (403, json!("not_admitted"))
    );
    replay.db.drop_database().await.expect("drop");
}

/// A 401 at PUT /peers counts against the network source.
#[tokio::test]
async fn test_peers_401_counts_against_the_source() {
    let Some(replay) = replay_with(Limits {
        auth_failures_per_source_per_min: 1,
        ..Limits::default()
    })
    .await
    else {
        return;
    };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let send = || {
        let mut request = other_request_as(
            "shop",
            "shop certificate",
            "cap",
            ORIGIN,
            "PUT",
            &alice_path(),
            delivery(&doc("bob identity.json")),
            None,
            ms(&at),
        );
        request.source = Some(pubky_dispatch::http::source::NetworkSource::of(
            "203.0.113.9".parse().expect("ip"),
        ));
        request
    };
    assert_eq!(
        status_and_code(&replay.service.handle(send()).await),
        (401, json!("bad_signature"))
    );
    assert_eq!(
        status_and_code(&replay.service.handle(send()).await),
        (429, json!("rate_limited"))
    );
    replay.db.drop_database().await.expect("drop");
}

/// A denied peer's copy is kept exactly like a stranger's (7.4.5): it drops first.
#[tokio::test]
async fn test_peers_denied_kept_peers_copy_drops_first() {
    let Some(replay) = replay_with(Limits {
        max_peers: 2,
        ..Limits::default()
    })
    .await
    else {
        return;
    };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let bob = hex32(&identity("bob")["public_hex"]);
    keep_peer(&replay, bob, true, 91, &at).await;
    assert_eq!(
        from_wallet(&replay, &doc("bob identity.json"), &at)
            .await
            .status,
        200
    );
    wallet_op_at(&replay, OpKind::DenyPut { pubky: bob }, 92, &at).await;
    let (carol, carol_v1) = stranger_doc(79);
    assert_eq!(from_wallet(&replay, &carol_v1, &at).await.status, 200);
    let (dave, dave_v1) = stranger_doc(80);
    keep_peer(&replay, dave, true, 93, &at).await;
    assert_eq!(from_wallet(&replay, &dave_v1, &at).await.status, 200);
    let copies = table(&replay, "SELECT identity, version FROM peer_copies").await;
    assert!(
        copies.iter().any(|(id, _)| *id == carol.to_vec()),
        "the denied bob's older copy should drop before carol's"
    );
    replay.db.drop_database().await.expect("drop");
}

/// A removed app's delivery, with no copy held, is kept as from a stranger (7.4.5): it never
/// pushes out an admitted identity's copy, though its identity is a kept peer.
#[tokio::test]
async fn test_peers_removed_apps_copy_never_pushes_out_an_admitted_one() {
    let Some(replay) = replay_with(Limits {
        max_peers: 1,
        ..Limits::default()
    })
    .await
    else {
        return;
    };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let bob = hex32(&identity("bob")["public_hex"]);
    let bob_v1 = doc("bob identity.json");
    let removed = shop_removed(&bob_v1, &at);
    let (carol, carol_v1) = stranger_doc(70);
    keep_peer(&replay, carol, true, 41, &at).await;
    assert_eq!(from_wallet(&replay, &carol_v1, &at).await.status, 200);
    keep_peer(&replay, bob, true, 42, &at).await;
    let code = "IRrC78oNIjZ4hcet2fYnJQ";
    wallet_op_at(
        &replay,
        OpKind::InviteCodePut(InviteCodePut {
            code_hash: invite_code_hash(code).expect("hash"),
            expires_at: ms(&at) + 3_600_000,
            max_uses: 1,
        }),
        43,
        &at,
    )
    .await;
    let answer = from_shop(&replay, &removed, Some(code), &at).await;
    assert_eq!(body(&answer), json!({ "known_version": 2, "version": 2 }));
    let copies = table(&replay, "SELECT identity, version FROM peer_copies").await;
    assert_eq!(
        copies,
        vec![(carol.to_vec(), 1)],
        "a removed app's copy, kept as from a stranger, drops itself"
    );
    replay.db.drop_database().await.expect("drop");
}

/// A removed app is charged the invite code's rate like any delivery a code admits.
#[tokio::test]
async fn test_peers_removed_app_is_charged_the_invite_codes_rate() {
    let Some(replay) = replay_with(Limits {
        invite_reads_per_min: 1,
        ..Limits::default()
    })
    .await
    else {
        return;
    };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let bob_v1 = doc("bob identity.json");
    let removed = shop_removed(&bob_v1, &at);
    let code = "IRrC78oNIjZ4hcet2fYnJQ";
    wallet_op_at(
        &replay,
        OpKind::InviteCodePut(InviteCodePut {
            code_hash: invite_code_hash(code).expect("hash"),
            expires_at: ms(&at) + 3_600_000,
            max_uses: 1,
        }),
        44,
        &at,
    )
    .await;
    assert_eq!(
        from_shop(&replay, &removed, Some(code), &at).await.status,
        200
    );
    let answer = from_shop(&replay, &removed, Some(code), &at).await;
    assert_eq!(
        (answer.status, body(&answer)["code"].clone()),
        (429, json!("rate_limited"))
    );
    replay.db.drop_database().await.expect("drop");
}

/// The deny list is read: a denied peer is refused where connect requests are off.
#[tokio::test]
async fn test_peers_denied_kept_peer_is_refused() {
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    let bob = hex32(&identity("bob")["public_hex"]);
    keep_peer(&replay, bob, true, 45, &at).await;
    wallet_op_at(&replay, OpKind::DenyPut { pubky: bob }, 46, &at).await;
    let answer = from_shop(&replay, &doc("bob identity.json"), None, &at).await;
    assert_eq!(
        (answer.status, body(&answer)["code"].clone()),
        (403, json!("not_admitted"))
    );
    assert_eq!(body(&answer)["message"], "7: sender not admitted");
    replay.db.drop_database().await.expect("drop");
}

/// Another identity's expired certificate is 403 cert_expired at the feed and POST /ops,
/// before any permission (Dispatch wire 3.8).
#[tokio::test]
async fn test_peers_expired_certificate_comes_before_permissions_elsewhere() {
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    let alice = identity("alice")["pubky_id"]
        .as_str()
        .expect("id")
        .to_string();
    let phone = vectors("keys.json")["apps"]
        .as_array()
        .expect("apps")
        .iter()
        .find(|app| app["name"] == "phone")
        .and_then(|app| app["app_id"].as_str())
        .expect("phone")
        .to_string();
    let calls = [
        ("GET", format!("/v1/{alice}/feed"), "permission_missing"),
        ("POST", format!("/v1/{alice}/ops"), "not_admitted"),
        ("PUT", format!("/v1/{alice}/identity"), "permission_missing"),
        (
            "POST",
            format!("/v1/{alice}/apps/{phone}/revoke"),
            "permission_missing",
        ),
        ("GET", format!("/v1/{alice}/apps"), "permission_missing"),
    ];
    let call = |method: &str, path: &str, at: &str| {
        other_request("shop", ORIGIN, method, path, b"{}".to_vec(), None, ms(at))
    };
    let at = item_time(chain_item(&vectors("chain.json"), 9));
    for (method, path, code) in &calls {
        let answer = replay.service.handle(call(method, path, &at)).await;
        assert_eq!(
            (answer.status, body(&answer)["code"].clone()),
            (403, json!(code)),
            "{method} {path}"
        );
    }
    let expired = "2026-12-01T00:00:00.000Z";
    set_time(&replay.clock, expired);
    for (method, path, _) in &calls {
        let answer = replay.service.handle(call(method, path, expired)).await;
        assert_eq!(
            (answer.status, body(&answer)["code"].clone()),
            (403, json!("cert_expired")),
            "{method} {path}"
        );
        assert_eq!(
            header_text(&answer, "dispatch-server-time"),
            Some(expired),
            "{method} {path}"
        );
        assert!(header_text(&answer, "dispatch-head").is_none());
    }
    replay.db.drop_database().await.expect("drop");
}
