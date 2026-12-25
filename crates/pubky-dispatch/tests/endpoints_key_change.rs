//! A service key change, against PostgreSQL (Dispatch spec 12.5; Dispatch wire 3.3, 7.3,
//! 7.4.2, 7.4.4, 7.4.12): the operator changes the key with the service stopped, accounts that
//! haven't followed keep working under the key they name, and an account whose signer
//! enrolls again and delivers the next generation naming the new key continues in place:
//! its sequence, chain, inbox, kept proofs and mark carry on under the new key.
//!
//! Set `PUBKY_DISPATCH_TEST_DATABASE_URL` to run them; see `store::testing`.

// Test helpers fail the test on any error.
#![allow(clippy::expect_used)]

mod support;

use pubky_dispatch::http::{DispatchResponse, Handler};
use pubky_dispatch::limits::Limits;
use pubky_dispatch::marks::{AccountMark, MarkRead};
use pubky_dispatch::time::Clock;
use pubky_dispatch_core::{
    chain::{ChainTip, SignedHead, Stub, Verifier},
    http::IdentityDelivery,
    keys::IdentityKey,
    records::{IdentityBody, IdentityDoc, ServiceKeyEntry},
    sig::SignedDoc,
    time::rfc3339,
};
use serde_json::{Value, json};
use sqlx::Connection;
use support::*;

fn alice_id() -> String {
    alice(&vectors("keys.json"))["pubky_id"]
        .as_str()
        .expect("id")
        .into()
}

fn alice_key() -> IdentityKey {
    IdentityKey::from_secret(hex32(&alice(&vectors("keys.json"))["secret_hex"]))
}

fn json_of(response: &DispatchResponse) -> Value {
    serde_json::from_slice(&response.body).expect("json body")
}

fn ok(response: &DispatchResponse) {
    assert_eq!(
        response.status,
        200,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
}

/// The newest `identity.json` the account holds.
async fn held(replay: &Replay) -> IdentityDoc {
    IdentityDoc::verify(&alice_held(replay).await, &alice_key().public()).expect("verify")
}

async fn query<T>(replay: &Replay, sql: &str) -> T
where
    T: for<'r> sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres> + Send + Unpin,
{
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    let value: T = sqlx::query_scalar(sql)
        .bind(alice_id())
        .fetch_one(&mut conn)
        .await
        .expect("query");
    conn.close().await.expect("close");
    value
}

/// alice's mark.
#[allow(clippy::panic)]
async fn mark_of(replay: &Replay) -> AccountMark {
    match replay
        .marks
        .read(&alice_id())
        .await
        .expect("the mark store")
    {
        MarkRead::Mark(mark) => mark,
        other => panic!("no mark: {other:?}"),
    }
}

/// The account's chain items, as (generation, seq, item type).
async fn chain(replay: &Replay) -> Vec<(i64, i64, String)> {
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    let rows = sqlx::query_as(
        "SELECT generation, seq, item_type FROM chain_items WHERE account_id = $1 \
         ORDER BY seq",
    )
    .bind(alice_id())
    .fetch_all(&mut conn)
    .await
    .expect("chain");
    conn.close().await.expect("close");
    rows
}

/// The next generation after `on`, naming `key`, and `outgoing` for `on`'s generation.
fn key_change(on: &IdentityDoc, key: [u8; 32], outgoing: Option<[u8; 32]>) -> SignedDoc {
    next_version(on, |body| change_to_key(body, key, outgoing))
}

/// A version after `on` at its generation, as `change` makes it.
fn next_version(on: &IdentityDoc, change: impl FnOnce(&mut IdentityBody)) -> SignedDoc {
    let mut body: IdentityBody = on.body().clone();
    body.version += 1;
    change(&mut body);
    IdentityDoc::sign(&alice_key(), body)
        .expect("sign")
        .signed()
        .clone()
}

async fn deliver(
    replay: &Replay,
    doc: SignedDoc,
    prev: [u8; 32],
    at_ms: u64,
) -> (DispatchResponse, Sent) {
    deliver_on(replay, doc, Some(prev), at_ms).await
}

/// [`deliver`], naming `prev`, `None` for an account's first document.
async fn deliver_on(
    replay: &Replay,
    doc: SignedDoc,
    prev: Option<[u8; 32]>,
    at_ms: u64,
) -> (DispatchResponse, Sent) {
    let created: i64 = query(replay, "SELECT created_at_ms FROM accounts WHERE id = $1").await;
    let request = signer_request_at_creation(
        "PUT",
        &format!("/v1/{}/identity", alice_id()),
        IdentityDelivery {
            identity: doc,
            prev,
        }
        .to_json(),
        at_ms,
        Some(u64::try_from(created).expect("time")),
    );
    let sent = Sent::of(&request);
    (replay.service.handle(request).await, sent)
}

/// The signer's `GET /apps`, which must be answered `200` and signed with `key`.
async fn apps_signed_by(replay: &Replay, key: &[u8; 32], at: u64) -> Value {
    let request = signer_request("GET", &format!("/v1/{}/apps", alice_id()), Vec::new(), at);
    let sent = Sent::of(&request);
    let answer = replay.service.handle(request).await;
    ok(&answer);
    assert!(
        signed_with(&answer, key, &sent),
        "signed with the account's key"
    );
    json_of(&answer)
}

/// The wallet's feed page after `after`, which must be answered `200` and signed with `key`.
async fn feed(replay: &Replay, after: &str, key: &[u8; 32], at: u64) -> Value {
    let keys = vectors("keys.json");
    let request = app_request(
        app(&keys, "wallet"),
        "GET",
        &format!("/v1/{}/feed?after={after}", alice_id()),
        Vec::new(),
        at,
    );
    let sent = Sent::of(&request);
    let answer = replay.service.handle(request).await;
    ok(&answer);
    assert!(
        signed_with(&answer, key, &sent),
        "signed with the account's key"
    );
    json_of(&answer)
}

/// Refuse, or allow again, the insertion of a chain item for an `identity.json` delivery.
async fn refuse_identity_items(replay: &Replay, refuse: bool) {
    let statement = if refuse {
        "ALTER TABLE chain_items ADD CONSTRAINT refuse_identity_items \
         CHECK (item_type <> 'identity') NOT VALID"
    } else {
        "ALTER TABLE chain_items DROP CONSTRAINT refuse_identity_items"
    };
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    sqlx::query(statement)
        .execute(&mut conn)
        .await
        .expect("constraint");
    conn.close().await.expect("close");
}

/// The wallet's feed read after `after`, waiting up to `wait` seconds, at `at`.
async fn poll(replay: &Replay, after: &str, wait: u64, at: u64) -> (DispatchResponse, Sent) {
    let keys = vectors("keys.json");
    let request = app_request(
        app(&keys, "wallet"),
        "GET",
        &format!("/v1/{}/feed?after={after}&wait={wait}", alice_id()),
        Vec::new(),
        at,
    );
    let sent = Sent::of(&request);
    (replay.service.handle(request).await, sent)
}

fn seqs(page: &Value) -> Vec<u64> {
    page["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["seq"].as_u64().expect("seq"))
        .collect()
}

/// alice serving at generation 1 with the vectors' chain through the phone's revocation:
/// records, a claim, retained batch proofs and the `seq` an inbox entry takes (no entry:
/// [`unread_entry_at`] keeps one there), all of generation 1. The service key and the time
/// after.
async fn serving(replay: &Replay) -> ([u8; 32], u64) {
    replay_chain_through_revoke(replay).await;
    let at = replay.clock.now_ms() + 60_000;
    set_time(&replay.clock, &rfc3339(at));
    (service_public(replay), at)
}

/// An unread inbox entry for the wallet at `seq`, a `seq` given out for it (the fixture's
/// seq 5): kept as an append keeps one (Dispatch wire 7.4.3).
async fn unread_entry_at(replay: &Replay, seq: u64) {
    let keys = vectors("keys.json");
    let wallet: [u8; 16] = hex::decode(
        app(&keys, "wallet")["app_id_bytes_hex"]
            .as_str()
            .expect("hex"),
    )
    .expect("hex")
    .try_into()
    .expect("16 bytes");
    let cert = held(replay).await.signed().clone();
    let envelope = vec![7u8; 64];
    let mut txn = replay
        .db
        .store()
        .begin(&alice_id())
        .await
        .expect("begin")
        .expect("account");
    txn.add_entry(&pubky_dispatch::store::NewEntry {
        seq,
        entry_id: [5; 16],
        sender: [6; 32],
        sender_app: [7; 16],
        cert: &cert,
        accepted_at_ms: replay.clock.now_ms(),
        envelope: &envelope,
        envelope_hash: *blake3::hash(&envelope).as_bytes(),
        targets: &[wallet],
        invite_code_hash: None,
        answer: b"{}",
        quota_bytes: 64,
    })
    .await
    .expect("entry");
    txn.commit().await.expect("commit");
}

/// The `seq`s of a feed page's inbox entries.
fn entry_seqs(page: &Value) -> Vec<u64> {
    page["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter(|item| item["type"] == "entry")
        .map(|item| item["seq"].as_u64().expect("seq"))
        .collect()
}

#[tokio::test]
async fn test_key_change_without_trusted_time_answers_under_the_new_key() {
    // Without trusted time the service refuses before it reads the account, so it signs with
    // its newest key also for an account that hasn't followed the change; with trusted time
    // that account is served under the earlier key as before (Dispatch spec 10.1, 12.5).
    let Some(mut replay) = replay().await else {
        return;
    };
    let (outgoing, at) = serving(&replay).await;
    let incoming = replay.change_service_key(Limits::default());
    assert_ne!(incoming, outgoing);
    let keys = vectors("keys.json");
    let request = app_request(
        app(&keys, "wallet"),
        "GET",
        &format!("/v1/{}/feed?after=1:0", alice_id()),
        Vec::new(),
        at,
    );
    let sent = Sent::of(&request);
    let answer = replay.without_trusted_time().handle(request).await;
    assert_eq!(answer.status, 503);
    assert!(signed_with(&answer, &incoming, &sent));
    assert!(!signed_with(&answer, &outgoing, &sent));
    feed(&replay, "1:0", &outgoing, at).await;
}

#[tokio::test]
async fn test_key_change_continues_the_sequence_under_the_new_key() {
    let Some(mut replay) = replay().await else {
        return;
    };
    let (outgoing, at) = serving(&replay).await;
    unread_entry_at(&replay, 5).await;
    let before = held(&replay).await;
    let chain_before = chain(&replay).await;
    let page_before = feed(&replay, "1:0", &outgoing, at).await;
    // Every item the wallet reads, of generation 1: the chain's and the unread entry at 5.
    assert_eq!(seqs(&page_before), [1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert_eq!(entry_seqs(&page_before), [5]);
    let last_seq: i64 = query(&replay, "SELECT last_seq FROM accounts WHERE id = $1").await;

    let incoming = replay.change_service_key(Limits::default());
    assert_ne!(incoming, outgoing);
    // Not followed yet: the account keeps working under the key it names.
    apps_signed_by(&replay, &outgoing, at).await;
    assert_eq!(
        seqs(&feed(&replay, "1:0", &outgoing, at).await),
        seqs(&page_before)
    );
    assert_eq!(mark_of(&replay).await.key, outgoing);

    // The signer enrolls again, and the answer names the new key.
    assert_eq!(enroll_alice_again(&replay, 5, at).await, incoming);
    let mark_before = mark_of(&replay).await;
    assert_eq!(mark_before.seq, u64::try_from(last_seq).expect("seq"));
    let change = key_change(&before, incoming, Some(outgoing));
    // A failure before the commit, at the delivery's own chain item, changes nothing: the
    // document, the chain, the generation and the mark stay, and the refusal is the pinned
    // key's (Dispatch wire 7.4.2).
    refuse_identity_items(&replay, true).await;
    let (failed, sent) = deliver(&replay, change.clone(), before.hash(), at).await;
    refuse_identity_items(&replay, false).await;
    assert_eq!(failed.status, 503);
    assert!(signed_with(&failed, &outgoing, &sent));
    assert_eq!(held(&replay).await.hash(), before.hash());
    assert_eq!(chain(&replay).await, chain_before);
    let generation: i64 = query(&replay, "SELECT generation FROM accounts WHERE id = $1").await;
    assert_eq!(generation, 1);
    assert_eq!(mark_of(&replay).await, mark_before);
    let (answer, sent) = deliver(&replay, change.clone(), before.hash(), at).await;
    ok(&answer);
    assert!(
        signed_with(&answer, &incoming, &sent),
        "the new key's answer"
    );
    let head = SignedHead::from_value(&json_of(&answer)["head"]).expect("head");
    assert_eq!(head.generation, 2);
    assert_eq!(i64::try_from(head.seq).expect("seq"), last_seq + 1);
    // The sequence and chain continue; nothing of generation 1 goes.
    let mut chain_after = chain_before.clone();
    chain_after.push((2, last_seq + 1, "identity".into()));
    assert_eq!(chain(&replay).await, chain_after);
    let row: (i64, i64, Option<i64>) = {
        let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
            .await
            .expect("conn");
        let row = sqlx::query_as(
            "SELECT generation, sequence_from, recovery_from FROM accounts WHERE id = $1",
        )
        .bind(alice_id())
        .fetch_one(&mut conn)
        .await
        .expect("account");
        conn.close().await.expect("close");
        row
    };
    assert_eq!(row, (2, 1, None));
    let mark = mark_of(&replay).await;
    assert_eq!((mark.generation, mark.key), (2, incoming));

    // A lost 200, after a crash between the commit and the mark's move: the same delivery
    // again gets the same chain and the new key, and the mark moves then.
    replay.marks.delete(&alice_id()).await.expect("delete");
    let head = ChainTip {
        generation: 1,
        seq: u64::try_from(last_seq).expect("seq"),
        chain_hash: mark_before.chain_hash,
    };
    replay
        .marks
        .write_anew(
            &alice_id(),
            at_head(head),
            outgoing,
            mark_before.created_at_ms,
        )
        .await
        .expect("the mark before the move");
    let (again, sent) = deliver(&replay, change, before.hash(), at).await;
    ok(&again);
    assert!(signed_with(&again, &incoming, &sent));
    assert_eq!(chain(&replay).await, chain_after);
    let mark = mark_of(&replay).await;
    assert_eq!((mark.generation, mark.key), (2, incoming));

    // Every unread entry and chain item of generation 1 reads on in one sequence, from a
    // position of either generation.
    let page = feed(&replay, "1:0", &incoming, at).await;
    let mut expected = seqs(&page_before);
    expected.push(u64::try_from(last_seq + 1).expect("seq"));
    assert_eq!(seqs(&page), expected);
    assert_eq!(entry_seqs(&page), [5]);
    assert_eq!(entry_seqs(&feed(&replay, "2:4", &incoming, at).await), [5]);
    assert_eq!(
        query::<i64>(
            &replay,
            "SELECT count(*) FROM inbox_entries WHERE account_id = $1 AND generation = 1"
        )
        .await,
        1
    );
    assert_eq!(
        seqs(&feed(&replay, "1:4", &incoming, at).await),
        seqs(&feed(&replay, "2:4", &incoming, at).await)
    );
    assert!(
        seqs(&feed(&replay, "1:4", &incoming, at).await)
            .iter()
            .all(|seq| *seq > 4)
    );

    // The proofs kept from generation 1 name it (Dispatch wire 7.4.12), and a later version
    // must keep its key.
    let apps = apps_signed_by(&replay, &incoming, at).await;
    assert_eq!(apps["proof_generations"], json!([1]));
    let changed = held(&replay).await;
    let left_out = next_version(&changed, |body| body.service_keys.clear());
    let (refused, _) = deliver(&replay, left_out, changed.hash(), at).await;
    assert_eq!(refused.status, 409);
    assert_eq!(
        json_of(&refused)["current"]["proof_generations"],
        json!([1])
    );
    // One generation names one key, and only a provider loss sets `recovery_from`: a later
    // version of generation 2 can't name the outgoing key, nor declare generation 1 lost to
    // drop its key (Dispatch wire 3.3).
    for wrong in [
        next_version(&changed, |body| body.inbox.service_key = outgoing),
        next_version(&changed, |body| {
            body.recovery_from = Some(1);
            body.service_keys.clear();
        }),
    ] {
        let (refused, _) = deliver(&replay, wrong, changed.hash(), at).await;
        assert_eq!(
            (refused.status, json_of(&refused)["code"].clone()),
            (400, json!("bad_request"))
        );
    }
    let kept = next_version(&changed, |_| {});
    let (answer, _) = deliver(&replay, kept, changed.hash(), at).await;
    ok(&answer);

    // A restart serves it under the new key.
    replay.service = replay.restarted_with(Limits::default());
    apps_signed_by(&replay, &incoming, at).await;
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_key_change_second_change_while_still_on_the_first_key() {
    let Some(mut replay) = replay().await else {
        return;
    };
    let (first, at) = serving(&replay).await;
    let before = held(&replay).await;
    let second = replay.change_service_key(Limits::default());
    let third = replay.change_service_key(Limits::default());
    assert_ne!(second, third);
    // Still answered with the key its newest document names.
    apps_signed_by(&replay, &first, at).await;
    assert_eq!(enroll_alice_again(&replay, 5, at).await, third);
    let mark_before = mark_of(&replay).await;

    // The next generation names the current key, and no other the service holds.
    let (refused, _) = deliver(
        &replay,
        key_change(&before, second, Some(first)),
        before.hash(),
        at,
    )
    .await;
    assert_ne!(refused.status, 200);
    // Exactly the next generation.
    let skipped = next_version(&before, |body| {
        body.generation += 2;
        body.inbox.service_key = third;
        body.service_keys.push(ServiceKeyEntry {
            generation: 1,
            key: first,
        });
    });
    let (refused, _) = deliver(&replay, skipped, before.hash(), at).await;
    assert_ne!(refused.status, 200);
    assert_eq!(held(&replay).await.hash(), before.hash());
    assert_eq!(mark_of(&replay).await, mark_before);
    let generation: i64 = query(&replay, "SELECT generation FROM accounts WHERE id = $1").await;
    assert_eq!(generation, 1);

    let (answer, sent) = deliver(
        &replay,
        key_change(&before, third, Some(first)),
        before.hash(),
        at,
    )
    .await;
    ok(&answer);
    assert!(signed_with(&answer, &third, &sent));
    apps_signed_by(&replay, &third, at).await;
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_key_change_refuses_a_change_that_names_an_unknown_key() {
    let Some(mut replay) = replay().await else {
        return;
    };
    let (outgoing, at) = serving(&replay).await;
    let before = held(&replay).await;
    let incoming = replay.change_service_key(Limits::default());
    // A key the service doesn't hold, and a change that leaves out the outgoing key.
    for change in [
        key_change(&before, [9; 32], Some(outgoing)),
        key_change(&before, incoming, None),
    ] {
        let (refused, sent) = deliver(&replay, change, before.hash(), at).await;
        assert_ne!(refused.status, 200);
        // Refusals are signed with the key the account is pinned to.
        assert!(signed_with(&refused, &outgoing, &sent));
    }
    assert_eq!(held(&replay).await.hash(), before.hash());
    let generation: i64 = query(&replay, "SELECT generation FROM accounts WHERE id = $1").await;
    assert_eq!(generation, 1);
    replay.db.drop_database().await.expect("drop");
}

/// alice serving under `limits`, then following a service key change after a restart under
/// `after`: the outgoing and the incoming key, and the time after.
async fn followed(limits: Limits, after: Limits) -> Option<(Replay, [u8; 32], [u8; 32], u64)> {
    let mut replay = replay_with(limits).await?;
    let (outgoing, at) = serving(&replay).await;
    let before = held(&replay).await;
    let incoming = replay.change_service_key(after);
    assert_eq!(enroll_alice_again(&replay, 5, at).await, incoming);
    let (answer, _) = deliver(
        &replay,
        key_change(&before, incoming, Some(outgoing)),
        before.hash(),
        at,
    )
    .await;
    ok(&answer);
    Some((replay, outgoing, incoming, at))
}

#[tokio::test]
async fn test_key_change_keeps_the_retained_batch_proofs_of_the_earlier_generation() {
    // A retained batch proof names its generation's key as a record's or a claim entry's
    // does (Dispatch wire 3.3 "Service keys", 6.4 step 5), whatever else still names it.
    let Some((replay, _, _, at)) = followed(Limits::default(), Limits::default()).await else {
        return;
    };
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    for table in ["shared_records", "claim_entries"] {
        sqlx::query(&format!("DELETE FROM {table} WHERE account_id = $1"))
            .bind(alice_id())
            .execute(&mut conn)
            .await
            .expect("delete");
    }
    conn.close().await.expect("close");
    let incoming = service_public(&replay);
    let apps = apps_signed_by(&replay, &incoming, at).await;
    assert_eq!(apps["proof_generations"], json!([1]));
    // So a later version must keep generation 1's key for the batch proofs alone.
    let changed = held(&replay).await;
    let left_out = next_version(&changed, |body| body.service_keys.clear());
    let (refused, _) = deliver(&replay, left_out.clone(), changed.hash(), at).await;
    assert_eq!(refused.status, 409);
    assert_eq!(
        json_of(&refused)["current"]["proof_generations"],
        json!([1])
    );
    // Once the batch proofs are dropped, nothing names generation 1.
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    sqlx::query("UPDATE batches SET proofs = NULL WHERE account_id = $1")
        .bind(alice_id())
        .execute(&mut conn)
        .await
        .expect("drop proofs");
    conn.close().await.expect("close");
    let apps = apps_signed_by(&replay, &incoming, at).await;
    assert!(apps.get("proof_generations").is_none());
    // And the version that leaves its key out is taken.
    let (answer, _) = deliver(&replay, left_out, changed.hash(), at).await;
    ok(&answer);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_key_change_signs_the_kept_checkpoint_again_under_the_new_key() {
    // A page carries the kept checkpoint, which the reader checks with the key it pins
    // (Dispatch wire 7.4.4): after the change, the new key, at the generation of its own
    // stub (wire 10.5). One is kept from generation 1, and none is due after the restart.
    let limits = Limits {
        checkpoint_at_head: true,
        checkpoint_behind: 2,
        ..Limits::default()
    };
    let Some((replay, outgoing, incoming, at)) = followed(limits, Limits::default()).await else {
        return;
    };
    let page = feed(&replay, "1:0", &incoming, at).await;
    let checkpoint = SignedHead::from_value(&page["checkpoint"]).expect("a checkpoint");
    assert_eq!(checkpoint.generation, 1);
    let seq: i64 = query(
        &replay,
        "SELECT checkpoint_seq FROM chain_retention WHERE account_id = $1",
    )
    .await;
    assert_eq!(i64::try_from(checkpoint.seq).expect("seq"), seq);
    assert!(seq < 10, "the checkpoint of generation 1");
    let identity = hex32(&alice(&vectors("keys.json"))["public_hex"]);
    checkpoint
        .verify(&incoming, &identity)
        .expect("signed with the new key");
    assert!(checkpoint.verify(&outgoing, &identity).is_err());
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_key_change_recovery_start_names_the_current_key() {
    // The start a bounded or failing account takes names the key the service's enrollments
    // answer, not an outgoing key the store keeps for the accounts that haven't followed
    // (Dispatch wire 3.3, 7.3 Table 2).
    let Some(mut replay) = replay().await else {
        return;
    };
    let (outgoing, at) = serving(&replay).await;
    let before = held(&replay).await;
    let last_seq: i64 = query(&replay, "SELECT last_seq FROM accounts WHERE id = $1").await;
    let incoming = replay.change_service_key(Limits::default());
    // The mark ahead of the state: the account is behind it.
    let created = mark_of(&replay).await.created_at_ms;
    replay.marks.delete(&alice_id()).await.expect("delete");
    let ahead = ChainTip {
        generation: 1,
        seq: u64::try_from(last_seq + 5).expect("seq"),
        chain_hash: [3; 32],
    };
    replay
        .marks
        .write_anew(&alice_id(), at_head(ahead), outgoing, created)
        .await
        .expect("the mark ahead");
    let start = |key| {
        next_version(&before, |body| {
            body.generation = 2;
            body.recovery_from = Some(1);
            body.inbox.service_key = key;
        })
    };
    let (refused, _) = deliver(&replay, start(outgoing), before.hash(), at).await;
    assert_eq!(
        (refused.status, json_of(&refused)["code"].clone()),
        (400, json!("bad_request"))
    );
    assert_eq!(held(&replay).await.hash(), before.hash());
    let (answer, sent) = deliver(&replay, start(incoming), before.hash(), at).await;
    ok(&answer);
    assert!(signed_with(&answer, &incoming, &sent));
    assert_eq!(mark_of(&replay).await.key, incoming);
    replay.db.drop_database().await.expect("drop");
}

/// A fresh enrollment of alice's without a document, answered under the service's key: the
/// enrollment's body, the time, and the key.
async fn enrolled_staged(replay: &Replay) -> (Vec<u8>, u64, [u8; 32]) {
    let http = vectors("http.json");
    let enrolled = named(
        &http["responses"],
        "signer: enrollment answer, signed with the service key",
    );
    let time = enrolled["headers"]["dispatch-server-time"]
        .as_str()
        .expect("time");
    set_time(&replay.clock, time);
    let at = ms(time);
    let enrollment = fresh_alice_enrollment(replay, at).await;
    let body = enrollment.body.to_vec();
    let key = service_public(replay);
    ok(&replay.service.handle(enrollment).await);
    assert_eq!(mark_of(replay).await.key, key);
    (body, at, key)
}

/// alice's first document, version 1, naming this service and `key`.
fn first_document(key: [u8; 32]) -> SignedDoc {
    let documents = vectors("documents.json");
    let version_1: SignedDoc = serde_json::from_value(
        named(
            &documents["documents"],
            "alice identity.json, first delivery (version 1)",
        )["signed"]
            .clone(),
    )
    .expect("version 1");
    let mut body = IdentityDoc::verify(&version_1, &alice_key().public())
        .expect("verify")
        .body()
        .clone();
    body.inbox.service_key = key;
    IdentityDoc::sign(&alice_key(), body)
        .expect("sign")
        .signed()
        .clone()
}

#[tokio::test]
async fn test_key_change_staged_enrollment_retried_after_the_change_takes_the_new_key() {
    // An account enrolled without a document, its answer lost; the operator changes the key;
    // the same enrollment again is answered with the new key, which the signer pins, so the
    // mark takes it too and the first document naming it is answered with it (Dispatch wire
    // 3.7, 7.3 Table 3).
    let Some(mut replay) = replay().await else {
        return;
    };
    let (body, at, _) = enrolled_staged(&replay).await;
    let incoming = replay.change_service_key(Limits::default());
    let again = replay
        .service
        .handle(signer_request("POST", "/v1/enroll", body, at))
        .await;
    ok(&again);
    assert_eq!(
        json_of(&again)["service_key"],
        json!(pubky_dispatch_core::enc::b64(&incoming))
    );
    assert_eq!(mark_of(&replay).await.key, incoming);
    let (answer, sent) = deliver_on(&replay, first_document(incoming), None, at).await;
    ok(&answer);
    assert!(signed_with(&answer, &incoming, &sent));
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_key_change_first_document_names_the_staged_accounts_key() {
    // A staged account is answered with the key in its mark, which its signer pinned: a first
    // document naming this service and the other key is `400 bad_request`, signed with the
    // mark's key, and changes nothing, whether the signer hasn't enrolled again since the
    // change or has (Dispatch wire 3.3, 7.4.1).
    let Some(mut replay) = replay().await else {
        return;
    };
    let (body, at, outgoing) = enrolled_staged(&replay).await;
    let incoming = replay.change_service_key(Limits::default());
    let (answer, sent) = deliver_on(&replay, first_document(incoming), None, at).await;
    assert_eq!(
        answer.status,
        400,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    assert!(signed_with(&answer, &outgoing, &sent));
    assert_eq!(mark_of(&replay).await.key, outgoing);
    ok(&replay
        .service
        .handle(signer_request("POST", "/v1/enroll", body, at))
        .await);
    assert_eq!(mark_of(&replay).await.key, incoming);
    let (answer, sent) = deliver_on(&replay, first_document(outgoing), None, at).await;
    assert_eq!(
        answer.status,
        400,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    assert!(signed_with(&answer, &incoming, &sent));
    let held: Option<Vec<u8>> =
        query(&replay, "SELECT identity_doc FROM accounts WHERE id = $1").await;
    assert!(held.is_none(), "no document taken");
    let (answer, sent) = deliver_on(&replay, first_document(incoming), None, at).await;
    ok(&answer);
    assert!(signed_with(&answer, &incoming, &sent));
    replay.db.drop_database().await.expect("drop");
}

/// Until a feed read is held, waiting on the account's changes: what a delivery made after
/// this wakes (Dispatch wire 7.4.4). Fails after 10 seconds.
async fn held_read_waits(replay: &Replay) {
    let started = std::time::Instant::now();
    while replay.service.changes().waiting() == 0 {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "no read held"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn test_key_change_long_poll_across_the_change_answers_under_the_new_key() {
    // A read held while the signer's key change is taken answers as the account stands
    // after it: the new page, under the new key, not `503 staged` (Dispatch wire 7.4.4).
    let Some(mut replay) = replay().await else {
        return;
    };
    let (outgoing, at) = serving(&replay).await;
    let before = held(&replay).await;
    let last_seq: i64 = query(&replay, "SELECT last_seq FROM accounts WHERE id = $1").await;
    let incoming = replay.change_service_key(Limits::default());
    assert_eq!(enroll_alice_again(&replay, 5, at).await, incoming);
    let (stop, task) = listen(&replay).await;
    let after = format!("1:{last_seq}");
    let started = std::time::Instant::now();
    let ((answer, sent), ()) = tokio::join!(poll(&replay, &after, 10, at), async {
        held_read_waits(&replay).await;
        let (changed, _) = deliver(
            &replay,
            key_change(&before, incoming, Some(outgoing)),
            before.hash(),
            at,
        )
        .await;
        ok(&changed);
    });
    ok(&answer);
    assert!(signed_with(&answer, &incoming, &sent));
    assert_eq!(
        seqs(&json_of(&answer)),
        [u64::try_from(last_seq + 1).expect("seq")]
    );
    // Woken by the change, not by the end of its wait.
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    assert_eq!(replay.service.changes().waiting(), 0);
    let _ = stop.send(());
    task.await.expect("listener");
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_key_change_long_poll_refused_after_a_recovery_answers_under_the_new_key() {
    // A provider loss in place during the wait, naming the new key, starts the account
    // afresh without the app: the refusal, without a head, is signed with the key the
    // account is answered with after it (Dispatch wire 7.3 Table 2, 7.4.4).
    let Some(mut replay) = replay().await else {
        return;
    };
    let (outgoing, at) = serving(&replay).await;
    let before = held(&replay).await;
    let last_seq: i64 = query(&replay, "SELECT last_seq FROM accounts WHERE id = $1").await;
    let incoming = replay.change_service_key(Limits::default());
    assert_eq!(enroll_alice_again(&replay, 5, at).await, incoming);
    let (stop, task) = listen(&replay).await;
    let after = format!("1:{last_seq}");
    let started = std::time::Instant::now();
    let ((answer, sent), ()) = tokio::join!(poll(&replay, &after, 10, at), async {
        held_read_waits(&replay).await;
        let loss = next_version(&before, |body| {
            body.generation = 2;
            body.recovery_from = Some(1);
            body.inbox.service_key = incoming;
        });
        let (recovered, _) = deliver(&replay, loss, before.hash(), at).await;
        ok(&recovered);
    });
    assert_ne!(answer.status, 200);
    assert!(header_text(&answer, pubky_dispatch_core::http::header::HEAD).is_none());
    assert!(signed_with(&answer, &incoming, &sent));
    assert!(!signed_with(&answer, &outgoing, &sent));
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    assert_eq!(replay.service.changes().waiting(), 0);
    let _ = stop.send(());
    task.await.expect("listener");
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_key_change_failed_mark_move_is_signed_with_the_pinned_key() {
    // The change committed, its mark's move failed: `503`, signed with the key the signer
    // has pinned, which checks every status but the change's `200` (Dispatch wire 7.4.2).
    // The same delivery again moves the mark and answers under the new key.
    use std::os::unix::fs::PermissionsExt as _;
    let Some(mut replay) = replay().await else {
        return;
    };
    let (outgoing, at) = serving(&replay).await;
    let before = held(&replay).await;
    let incoming = replay.change_service_key(Limits::default());
    assert_eq!(enroll_alice_again(&replay, 5, at).await, incoming);
    let change = key_change(&before, incoming, Some(outgoing));
    let marks_dir = replay.key_dir().join("accounts/marks");
    std::fs::set_permissions(&marks_dir, std::fs::Permissions::from_mode(0o500))
        .expect("read-only");
    let (failed, sent) = deliver(&replay, change.clone(), before.hash(), at).await;
    std::fs::set_permissions(&marks_dir, std::fs::Permissions::from_mode(0o700)).expect("writable");
    assert_eq!(failed.status, 503);
    assert!(signed_with(&failed, &outgoing, &sent));
    let generation: i64 = query(&replay, "SELECT generation FROM accounts WHERE id = $1").await;
    assert_eq!(generation, 2, "the commit held");
    assert_eq!(mark_of(&replay).await.generation, 1);
    let (answer, sent) = deliver(&replay, change, before.hash(), at).await;
    ok(&answer);
    assert!(signed_with(&answer, &incoming, &sent));
    let mark = mark_of(&replay).await;
    assert_eq!((mark.generation, mark.key), (2, incoming));
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_key_change_replaced_write_of_the_earlier_generation_loses_its_document() {
    // A write of generation 1 that a write of generation 2 replaces shows as its stub, its
    // document and proof gone, as within one generation (Dispatch wire 7.5, 9.1).
    let Some((replay, _, _, at)) = followed(Limits::default(), Limits::default()).await else {
        return;
    };
    assert_eq!(
        chain_document_kept(&replay, &alice_id(), 8).await,
        (true, true)
    );
    let chain = vectors("chain.json");
    let delete: SignedDoc =
        serde_json::from_value(chain["record_delete"]["item"]["item"].clone()).expect("delete");
    let kind = pubky_dispatch_core::ops::SignedOp::peek(&delete)
        .expect("op")
        .body()
        .kind
        .clone();
    let answer = app_batch_in(&replay, "wallet", 50, 2, vec![kind], at).await;
    ok(&answer);
    assert_eq!(
        chain_document_kept(&replay, &alice_id(), 8).await,
        (false, false)
    );
    replay.db.drop_database().await.expect("drop");
}

/// The count `sql` reads with alice's ID and `app` bound.
async fn count_for(replay: &Replay, sql: &str, app: &[u8; 16]) -> i64 {
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    let count: i64 = sqlx::query_scalar(sql)
        .bind(alice_id())
        .bind(app.as_slice())
        .fetch_one(&mut conn)
        .await
        .expect("count");
    conn.close().await.expect("close");
    count
}

/// An invite code the app `writer` wrote, live.
async fn invite_by(replay: &Replay, writer: &[u8; 16]) {
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    sqlx::query(
        "INSERT INTO invite_codes (account_id, code_hash, max_uses, writer, expires_at_ms) \
         VALUES ($1, $2, 3, $3, 9007199254740991)",
    )
    .bind(alice_id())
    .bind([6u8; 32].as_slice())
    .bind(writer.as_slice())
    .execute(&mut conn)
    .await
    .expect("invite");
    conn.close().await.expect("close");
}

const KEPT_REASON: &str = "SELECT count(*) FROM kept_app_ids WHERE account_id = $1 AND app_id = $2 AND reason = 'enrolled'";
const INVITES: &str = "SELECT count(*) FROM invite_codes WHERE account_id = $1 AND writer = $2";
const LISTINGS: &str = "SELECT count(*) FROM app_listings WHERE account_id = $1 AND app_id = $2";

/// A served account whose signer enrolls again under the new key naming `name` revoked,
/// which nothing else revoked, and then delivers the change `change` makes of the document
/// held, dropping the app. The account's `apps_version` before the change.
async fn change_revoking(
    replay: &mut Replay,
    name: &str,
    change: impl FnOnce(&mut IdentityBody, [u8; 32], [u8; 32]),
) -> i64 {
    let (outgoing, at) = serving(replay).await;
    let before = held(replay).await;
    let revoked = app_id_of(name);
    assert!(before.listed_cert(&revoked).is_some(), "{name} is current");
    assert_eq!(
        count_for(
            replay,
            "SELECT count(*) FROM kept_app_ids WHERE account_id = $1 AND app_id = $2",
            &revoked
        )
        .await,
        0,
        "nothing else revoked {name}"
    );
    assert_eq!(
        count_for(replay, LISTINGS, &revoked).await,
        1,
        "its listing"
    );
    invite_by(replay, &revoked).await;
    let incoming = replay.change_service_key(Limits::default());
    assert_eq!(
        enroll_alice_again_revoking(replay, 5, Some(vec![revoked]), at).await,
        incoming
    );
    let apps_version: i64 = query(replay, "SELECT apps_version FROM accounts WHERE id = $1").await;
    let doc = next_version(&before, |body| {
        change(body, incoming, outgoing);
        body.apps.retain(|app| app.app_id != revoked);
    });
    let (answer, _) = deliver(replay, doc, before.hash(), at).await;
    ok(&answer);
    apps_version
}

fn to_key(body: &mut IdentityBody, incoming: [u8; 32], outgoing: [u8; 32]) {
    change_to_key(body, incoming, Some(outgoing));
}

#[tokio::test]
async fn test_key_change_dropping_an_app_the_enrollment_revoked_moves_apps_version() {
    // The enrollment names the wallet revoked, and the change drops it: it is kept for good
    // from the delivery, with the enrollment as its reason; the reachable apps change, so
    // `apps_version` moves; and its invite codes go (Dispatch wire 3.7, 7.4.3, 7.4.10).
    let Some(mut replay) = replay().await else {
        return;
    };
    let wallet = app_id_of("wallet");
    let apps_version = change_revoking(&mut replay, "wallet", to_key).await;
    let after: i64 = query(&replay, "SELECT apps_version FROM accounts WHERE id = $1").await;
    assert_eq!(after, apps_version + 1);
    assert_eq!(count_for(&replay, KEPT_REASON, &wallet).await, 1);
    assert_eq!(count_for(&replay, INVITES, &wallet).await, 0);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_key_change_dropping_an_app_the_enrollment_revoked_purges_it() {
    // The executor, which owns no attempt, is dropped by the change after the enrollment
    // named it revoked: listed in neither list and kept for good, it is purged at the
    // delivery (Dispatch wire 3.7, 9.1).
    let Some(mut replay) = replay().await else {
        return;
    };
    let executor = app_id_of("executor");
    change_revoking(&mut replay, "executor", to_key).await;
    assert_eq!(count_for(&replay, KEPT_REASON, &executor).await, 1);
    assert_eq!(count_for(&replay, INVITES, &executor).await, 0);
    assert_eq!(count_for(&replay, LISTINGS, &executor).await, 0, "purged");
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_key_change_an_app_the_enrollment_revoked_keeps_its_reason_when_listed_removed() {
    // The change lists the executor the enrollment revoked in `removed`: it keeps the
    // enrollment as the reason it is kept, and its invite codes go (Dispatch wire 3.7).
    let Some(mut replay) = replay().await else {
        return;
    };
    let executor = app_id_of("executor");
    change_revoking(&mut replay, "executor", |body, incoming, outgoing| {
        change_to_key(body, incoming, Some(outgoing));
        body.removed.push(pubky_dispatch_core::records::RemovedApp {
            app_id: app_id_of("executor"),
            distrust_from: 0,
        });
    })
    .await;
    assert_eq!(count_for(&replay, KEPT_REASON, &executor).await, 1);
    assert_eq!(count_for(&replay, INVITES, &executor).await, 0);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_key_change_keeps_a_listed_app_the_enrollment_revoked_out() {
    // The enrollment names the wallet, and the change still lists it: the change is taken, and
    // from it the wallet, current until then, counts for nothing (Dispatch wire 3.3, 3.7).
    let Some(mut replay) = replay().await else {
        return;
    };
    let (outgoing, at) = serving(&replay).await;
    let before = held(&replay).await;
    let wallet = app_id_of("wallet");
    assert!(before.listed_cert(&wallet).is_some());
    let incoming = replay.change_service_key(Limits::default());
    assert_eq!(
        enroll_alice_again_revoking(&replay, 5, Some(vec![wallet]), at).await,
        incoming
    );
    let (answer, _) = deliver(
        &replay,
        key_change(&before, incoming, Some(outgoing)),
        before.hash(),
        at,
    )
    .await;
    ok(&answer);
    assert_eq!(count_for(&replay, KEPT_REASON, &wallet).await, 1);
    wallet_is_kept_out(&replay, 2, at).await;
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_key_change_lists_no_app_the_enrollment_revoked_anew() {
    // The enrollment names an app the version held doesn't list. A key change that lists it is
    // refused and changes nothing: only the start of a provider loss may (Dispatch wire 3.3).
    // Without it the change is taken, and the App ID is kept for good.
    let Some(mut replay) = replay().await else {
        return;
    };
    let (outgoing, at) = serving(&replay).await;
    let before = held(&replay).await;
    let revoked = [0x5a; 16];
    assert!(before.listed_cert(&revoked).is_none());
    let incoming = replay.change_service_key(Limits::default());
    assert_eq!(
        enroll_alice_again_revoking(&replay, 5, Some(vec![revoked]), at).await,
        incoming
    );
    let listing = next_version(&before, |body| {
        change_to_key(body, incoming, Some(outgoing));
        body.apps.push(pubky_dispatch_core::records::ListedApp {
            app_id: revoked,
            cert: [9; 32],
        });
    });
    let (refused, _) = deliver(&replay, listing, before.hash(), at).await;
    assert_eq!(refused.status, 400);
    assert_eq!(held(&replay).await.hash(), before.hash());
    assert_eq!(count_for(&replay, KEPT_REASON, &revoked).await, 0);
    let change = key_change(&before, incoming, Some(outgoing));
    let (answer, _) = deliver(&replay, change, before.hash(), at).await;
    ok(&answer);
    assert_eq!(count_for(&replay, KEPT_REASON, &revoked).await, 1);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_key_change_removed_key_still_in_use_fails_safely() {
    // An earlier key removed while an account still names it: the store opens, the account
    // signs nothing and changes nothing, its signer's enrollment included, and once the
    // key's file is back it serves on (Dispatch spec 12.5; wire 7.3, Table 1).
    let Some(mut replay) = replay().await else {
        return;
    };
    let (outgoing, at) = serving(&replay).await;
    let before = held(&replay).await;
    let chain_before = chain(&replay).await;
    let mark_before = mark_of(&replay).await;
    let incoming = replay.change_service_key(Limits::default());
    // Made while the account can still be read: the enrollment carries its time.
    let revoked = app_id_of("executor");
    let enrollment = alice_enrollment_again(&replay, 6, Some(vec![revoked]), at).await;
    let file = replay.key_dir().join("earlier").join(hex::encode(outgoing));
    let seed = std::fs::read(&file).expect("the earlier key");
    std::fs::remove_file(&file).expect("remove");
    let reopen = |replay: &mut Replay| {
        replay.keys = std::sync::Arc::new(
            pubky_dispatch::keys::FileKeyStore::open(replay.key_dir()).expect("the key store"),
        );
        replay.service = replay.restarted_with(Limits::default());
    };
    reopen(&mut replay);
    let request = signer_request("GET", &format!("/v1/{}/apps", alice_id()), Vec::new(), at);
    let sent = Sent::of(&request);
    let answer = replay.service.handle(request).await;
    assert_eq!(
        (answer.status, json_of(&answer)["code"].clone()),
        (503, json!("unavailable"))
    );
    assert!(!signed_with(&answer, &outgoing, &sent));
    assert!(header_text(&answer, pubky_dispatch_core::http::header::HEAD).is_none());
    let (refused, _) = deliver(
        &replay,
        key_change(&before, incoming, Some(outgoing)),
        before.hash(),
        at,
    )
    .await;
    assert_eq!(refused.status, 503);
    assert_eq!(held(&replay).await.hash(), before.hash());
    assert_eq!(chain(&replay).await, chain_before);
    assert_eq!(mark_of(&replay).await, mark_before);
    let refused = replay
        .service
        .handle(signer_request("POST", "/v1/enroll", enrollment.clone(), at))
        .await;
    assert_eq!(
        (refused.status, json_of(&refused)["code"].clone()),
        (503, json!("unavailable"))
    );
    let receipts: i64 = query(
        &replay,
        "SELECT count(*) FROM enrollment_answers WHERE account_id = $1",
    )
    .await;
    let held_apps = "SELECT count(*) FROM held_revoked_apps WHERE account_id = $1 AND app_id = $2";
    assert_eq!(count_for(&replay, held_apps, &revoked).await, 0);
    assert_eq!(mark_of(&replay).await, mark_before);
    std::fs::write(&file, seed).expect("restore");
    reopen(&mut replay);
    apps_signed_by(&replay, &outgoing, at).await;
    ok(&replay
        .service
        .handle(signer_request("POST", "/v1/enroll", enrollment, at))
        .await);
    let after: i64 = query(
        &replay,
        "SELECT count(*) FROM enrollment_answers WHERE account_id = $1",
    )
    .await;
    assert_eq!(
        after,
        receipts + 1,
        "the enrollment applied once the key is back"
    );
    assert_eq!(count_for(&replay, held_apps, &revoked).await, 1);
    assert_eq!(mark_of(&replay).await.key, outgoing);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_key_change_erasure_at_a_lost_identity_whose_marks_key_was_removed_keeps_its_mark() {
    // A lost identity whose mark holds an earlier key removed since: its erasure, which the
    // service answers with the key in the mark, is `503 unavailable` and writes nothing, no
    // record and no mark deleted. Once the key's file is back, the same erasure goes through,
    // signed with that key (Dispatch spec 12.5; wire 7.3 Tables 2 and 3, 7.4.16).
    let Some(mut replay) = replay().await else {
        return;
    };
    let (outgoing, at) = serving(&replay).await;
    replay.change_service_key(Limits::default());
    // The account's row gone, as a restore from before its enrollment leaves it: lost.
    let deleted: i64 = query(
        &replay,
        "WITH gone AS (DELETE FROM accounts WHERE id = $1 RETURNING 1) \
         SELECT count(*) FROM gone",
    )
    .await;
    assert_eq!(deleted, 1);
    let mark_before = mark_of(&replay).await;
    assert_eq!(mark_before.key, outgoing);
    let file = replay.key_dir().join("earlier").join(hex::encode(outgoing));
    let seed = std::fs::read(&file).expect("the earlier key");
    std::fs::remove_file(&file).expect("remove");
    let reopen = |replay: &mut Replay| {
        replay.keys = std::sync::Arc::new(
            pubky_dispatch::keys::FileKeyStore::open(replay.key_dir()).expect("the key store"),
        );
        replay.service = replay.restarted_with(Limits::default());
    };
    reopen(&mut replay);
    let created = mark_before.created_at_ms;
    let erasure = || {
        signer_request_at_creation(
            "POST",
            &format!("/v1/{}/erase", alice_id()),
            pubky_dispatch_core::http::erase_body(Some(created), None),
            at,
            Some(created),
        )
    };
    let refused = replay.service.handle(erasure()).await;
    assert_eq!(
        (refused.status, json_of(&refused)["code"].clone()),
        (503, json!("unavailable"))
    );
    assert_eq!(replay.marks.erasure(&alice_id()).await.expect("read"), None);
    assert_eq!(mark_of(&replay).await, mark_before);
    std::fs::write(&file, seed).expect("restore");
    reopen(&mut replay);
    let request = erasure();
    let sent = Sent::of(&request);
    let answer = replay.service.handle(request).await;
    ok(&answer);
    assert!(signed_with(&answer, &outgoing, &sent));
    assert!(
        replay
            .marks
            .erasure(&alice_id())
            .await
            .expect("read")
            .is_some()
    );
    assert_eq!(
        replay.marks.read(&alice_id()).await.expect("read"),
        MarkRead::Missing
    );
    replay.db.drop_database().await.expect("drop");
}

/// Move every app's cursor here to `seq` of generation 1, as `cursor.set`s would.
async fn cursors_at(replay: &Replay, seq: i64) {
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    sqlx::query("UPDATE apps SET cursor_generation = 1, cursor_seq = $2 WHERE account_id = $1")
        .bind(alice_id())
        .bind(seq)
        .execute(&mut conn)
        .await
        .expect("cursors");
    conn.close().await.expect("close");
}

/// Verify `page`, read from behind its checkpoint, as an app does that continues from the
/// checkpoint (Dispatch wire 7.4.4): the checkpoint and the head under `key`, then the core
/// verifier from the checkpoint over every stub after it, and the end of the feed. The
/// generations of the stubs verified.
#[allow(clippy::panic)]
fn continue_from_checkpoint(page: &Value, key: &[u8; 32]) -> Vec<u64> {
    let identity = alice_key().public();
    let checkpoint = SignedHead::from_value(&page["checkpoint"]).expect("a checkpoint");
    checkpoint
        .verify(key, &identity)
        .expect("the checkpoint under the pinned key");
    let head = SignedHead::from_value(&page["head"]).expect("a head");
    head.verify(key, &identity)
        .expect("the head under the pinned key");
    let mut verifier = Verifier::from_checkpoint(&checkpoint);
    let mut generations = Vec::new();
    for item in page["items"].as_array().expect("items") {
        let Some(stub) = item.get("stub") else {
            continue;
        };
        let stub = Stub::from_value(stub).expect("a stub");
        if stub.open().expect("an envelope").seq <= checkpoint.seq {
            continue;
        }
        let envelope = verifier
            .push(&stub)
            .unwrap_or_else(|error| panic!("the stubs after the checkpoint: {error:?}"));
        generations.push(envelope.generation);
    }
    verifier.head(head).expect("the head on the chain");
    if page["more"] == json!(false) {
        verifier.end_of_feed().expect("the end of the feed");
    }
    generations
}

#[tokio::test]
#[allow(clippy::panic)]
async fn test_key_change_an_app_behind_the_checkpoint_continues_across_the_change() {
    // An app behind the checkpoint continues from it, verifying the kept stubs after it under
    // their own generations: those of generation 1 the change continued, then generation 2's
    // (Dispatch spec 12.5; wire 7.4.4, 10.5). Both for the checkpoint kept from before the
    // change, signed again with the new key, and for one signed after it.
    let limits = Limits {
        checkpoint_behind: 2,
        retention_per_request: 8,
        ..Limits::default()
    };
    let Some(mut replay) = replay_with(limits.clone()).await else {
        return;
    };
    let (outgoing, at) = serving(&replay).await;
    cursors_at(&replay, 4).await;
    feed(&replay, "1:9", &outgoing, at).await;
    let kept: i64 = query(
        &replay,
        "SELECT checkpoint_seq FROM chain_retention WHERE account_id = $1",
    )
    .await;
    assert!(
        (1..=4).contains(&kept),
        "a checkpoint of generation 1: {kept}"
    );
    let before = held(&replay).await;
    let incoming = replay.change_service_key(limits);
    assert_eq!(enroll_alice_again(&replay, 5, at).await, incoming);
    let (answer, _) = deliver(
        &replay,
        key_change(&before, incoming, Some(outgoing)),
        before.hash(),
        at,
    )
    .await;
    ok(&answer);
    let page = feed(&replay, "1:0", &incoming, at).await;
    assert_eq!(
        SignedHead::from_value(&page["checkpoint"])
            .expect("checkpoint")
            .seq,
        u64::try_from(kept).expect("seq"),
        "the kept checkpoint"
    );
    let generations = continue_from_checkpoint(&page, &incoming);
    assert!(
        generations.contains(&1) && generations.last() == Some(&2),
        "{generations:?}"
    );
    // A checkpoint signed after the change, at a stub of generation 1.
    cursors_at(&replay, 8).await;
    feed(&replay, "2:10", &incoming, at).await;
    let page = feed(&replay, "1:0", &incoming, at).await;
    let checkpoint = SignedHead::from_value(&page["checkpoint"]).expect("checkpoint");
    assert!(
        i64::try_from(checkpoint.seq).expect("seq") > kept,
        "a checkpoint signed after the change"
    );
    assert_eq!(checkpoint.generation, 1);
    let generations = continue_from_checkpoint(&page, &incoming);
    assert!(
        generations.contains(&1) && generations.last() == Some(&2),
        "{generations:?}"
    );
    replay.db.drop_database().await.expect("drop");
}

/// Refuse every enrollment answer the service keeps, at its insertion when `immediate`,
/// else at the commit; `None` allows them again.
async fn refuse_enrollment_answers(replay: &Replay, refuse: Option<bool>) {
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    let sql = match refuse {
        Some(immediate) => format!(
            "CREATE FUNCTION refuse_answer() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE EXCEPTION 'answer refused'; END $$; \
             CREATE CONSTRAINT TRIGGER refuse_answer AFTER INSERT ON enrollment_answers \
             {} FOR EACH ROW EXECUTE FUNCTION refuse_answer()",
            if immediate {
                "NOT DEFERRABLE"
            } else {
                "DEFERRABLE INITIALLY DEFERRED"
            }
        ),
        None => "DROP TRIGGER refuse_answer ON enrollment_answers; \
                 DROP FUNCTION refuse_answer()"
            .to_owned(),
    };
    sqlx::raw_sql(&sql)
        .execute(&mut conn)
        .await
        .expect("trigger");
    conn.close().await.expect("close");
}

#[tokio::test]
async fn test_key_change_staged_mark_takes_the_new_key_before_the_enrollment_commits() {
    // A staged account's mark takes the key an enrollment answer names under the account's
    // lock, as the last step before the commit: one whose commit then fails is answered
    // `503 unavailable` and leaves the mark on the new key, which no answer named yet; the
    // enrollment sent again is answered with it, and the first document naming it is taken
    // (Dispatch wire 3.7, 7.3 Table 3).
    let Some(mut replay) = replay().await else {
        return;
    };
    let (_, at, _) = enrolled_staged(&replay).await;
    let incoming = replay.change_service_key(Limits::default());
    refuse_enrollment_answers(&replay, Some(false)).await;
    let body = alice_enrollment_again(&replay, 9, None, at).await;
    let failed = replay
        .service
        .handle(signer_request("POST", "/v1/enroll", body.clone(), at))
        .await;
    assert_eq!(
        failed.status,
        503,
        "{}",
        String::from_utf8_lossy(&failed.body)
    );
    assert_eq!(mark_of(&replay).await.key, incoming);
    refuse_enrollment_answers(&replay, None).await;
    let again = replay
        .service
        .handle(signer_request("POST", "/v1/enroll", body, at))
        .await;
    ok(&again);
    assert_eq!(
        json_of(&again)["service_key"],
        json!(pubky_dispatch_core::enc::b64(&incoming))
    );
    let (answer, sent) = deliver_on(&replay, first_document(incoming), None, at).await;
    ok(&answer);
    assert!(signed_with(&answer, &incoming, &sent));
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_key_change_enrollment_refused_under_the_lock_leaves_the_marks_key() {
    // An enrollment refused under the account's lock, before its commit, leaves the mark's
    // key as it was: the key moves only after every check that can refuse it (Dispatch wire
    // 3.7, 7.3 Table 3).
    let Some(mut replay) = replay().await else {
        return;
    };
    let (_, at, outgoing) = enrolled_staged(&replay).await;
    replay.change_service_key(Limits::default());
    refuse_enrollment_answers(&replay, Some(true)).await;
    let body = alice_enrollment_again(&replay, 9, None, at).await;
    let refused = replay
        .service
        .handle(signer_request("POST", "/v1/enroll", body, at))
        .await;
    assert_eq!(
        refused.status,
        503,
        "{}",
        String::from_utf8_lossy(&refused.body)
    );
    assert_eq!(mark_of(&replay).await.key, outgoing);
    let (answer, sent) = deliver_on(&replay, first_document(outgoing), None, at).await;
    ok(&answer);
    assert!(signed_with(&answer, &outgoing, &sent));
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_key_change_first_document_meets_the_key_an_enrollment_gave_the_mark() {
    // The signer's first document, delivered while its enrollment after a key change writes
    // the mark's key, meets the key as the enrollment leaves it: a document naming the
    // outgoing key is refused once the mark holds the new one, and the mark never holds
    // another key than the document the account takes names (Dispatch wire 3.3, 7.3
    // Table 3).
    let Some(mut replay) = replay().await else {
        return;
    };
    let (_, at, outgoing) = enrolled_staged(&replay).await;
    let incoming = replay.change_service_key(Limits::default());
    let body = alice_enrollment_again(&replay, 9, None, at).await;
    let pause = replay.service.pause_next_mark_move();
    let enrollment = replay
        .service
        .handle(signer_request("POST", "/v1/enroll", body, at));
    let delivery = async {
        pause.reached().await;
        let delivery = deliver_on(&replay, first_document(outgoing), None, at);
        tokio::pin!(delivery);
        // While the enrollment holds the lock the delivery waits for it; let it go once
        // the delivery is answered or has waited a while.
        tokio::select! {
            answered = &mut delivery => {
                pause.release();
                answered
            }
            () = tokio::time::sleep(std::time::Duration::from_millis(200)) => {
                pause.release();
                delivery.await
            }
        }
    };
    let (enrolled, (delivered, _)) = tokio::join!(enrollment, delivery);
    ok(&enrolled);
    let mark = mark_of(&replay).await;
    let doc: Option<Vec<u8>> =
        query(&replay, "SELECT identity_doc FROM accounts WHERE id = $1").await;
    match doc {
        None => {
            assert_eq!(delivered.status, 400);
            assert_eq!(mark.key, incoming);
        }
        Some(_) => assert_eq!(
            mark.key,
            held(&replay).await.inbox().service_key,
            "the mark holds another key than the document taken"
        ),
    }
    replay.db.drop_database().await.expect("drop");
}

/// The wallet's `cursor.set` alone, to `position`, at `at`.
async fn wallet_cursor(
    replay: &Replay,
    position: pubky_dispatch_core::ops::Position,
    at: u64,
) -> DispatchResponse {
    let keys = vectors("keys.json");
    let body = pubky_dispatch_core::ops::OpsRequest::new(&[], Some(position)).to_json();
    replay
        .service
        .handle(app_request(
            app(&keys, "wallet"),
            "POST",
            &format!("/v1/{}/ops", alice_id()),
            body,
            at,
        ))
        .await
}

#[tokio::test]
async fn test_key_change_cursor_names_any_generation_of_the_sequence_after_two_changes() {
    // Two key changes in place, to generation 3, continue one sequence from generation 1: a
    // cursor may name a position of any of its generations, and passing an entry kept from
    // generation 1 drops it, its only target having read it (Dispatch wire 6.2, 9.3). A
    // generation past the current one, or a seq past the newest, is refused.
    use pubky_dispatch_core::ops::Position;
    let Some(mut replay) = replay().await else {
        return;
    };
    let (first, at) = serving(&replay).await;
    unread_entry_at(&replay, 5).await;
    let before = held(&replay).await;
    let second = replay.change_service_key(Limits::default());
    assert_eq!(enroll_alice_again(&replay, 5, at).await, second);
    ok(&deliver(
        &replay,
        key_change(&before, second, Some(first)),
        before.hash(),
        at,
    )
    .await
    .0);
    let changed = held(&replay).await;
    let third = replay.change_service_key(Limits::default());
    assert_eq!(enroll_alice_again(&replay, 6, at).await, third);
    ok(&deliver(
        &replay,
        key_change(&changed, third, Some(second)),
        changed.hash(),
        at,
    )
    .await
    .0);
    let newest: i64 = query(&replay, "SELECT last_seq FROM accounts WHERE id = $1").await;
    let newest = u64::try_from(newest).expect("seq");
    let entries = "SELECT count(*) FROM inbox_entries WHERE account_id = $1";
    assert_eq!(query::<i64>(&replay, entries).await, 1);

    for (generation, seq) in [(3, newest + 1), (4, 1)] {
        let refused = wallet_cursor(&replay, Position { generation, seq }, at).await;
        assert_eq!(
            (refused.status, json_of(&refused)["code"].clone()),
            (400, json!("bad_request")),
            "{generation}:{seq}"
        );
    }
    ok(&wallet_cursor(
        &replay,
        Position {
            generation: 1,
            seq: 4,
        },
        at,
    )
    .await);
    assert_eq!(query::<i64>(&replay, entries).await, 1);
    ok(&wallet_cursor(
        &replay,
        Position {
            generation: 1,
            seq: 5,
        },
        at,
    )
    .await);
    assert_eq!(query::<i64>(&replay, entries).await, 0);
    ok(&wallet_cursor(
        &replay,
        Position {
            generation: 2,
            seq: newest - 1,
        },
        at,
    )
    .await);
    ok(&wallet_cursor(
        &replay,
        Position {
            generation: 3,
            seq: newest,
        },
        at,
    )
    .await);
    let held_cursor: (i64, i64) = {
        let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
            .await
            .expect("conn");
        let row = sqlx::query_as(
            "SELECT cursor_generation, cursor_seq FROM apps WHERE account_id = $1 AND app_id = $2",
        )
        .bind(alice_id())
        .bind(app_id_of("wallet").as_slice())
        .fetch_one(&mut conn)
        .await
        .expect("cursor");
        conn.close().await.expect("close");
        row
    };
    assert_eq!(held_cursor.1, i64::try_from(newest).expect("seq"));
    apps_signed_by(&replay, &third, at).await;
    replay.db.drop_database().await.expect("drop");
}

/// Whether the chain's `seq`s only increase, with no repeat (inbox entries take the seqs
/// between), and its generations never go back.
fn chain_whole(chain: &[(i64, i64, String)]) -> bool {
    chain
        .windows(2)
        .all(|pair| pair[0].1 < pair[1].1 && pair[0].0 <= pair[1].0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_key_change_claim_batch_of_either_generation_meets_the_change() {
    // A claim batch signed for generation 1 or for generation 2 meets the delivery of
    // generation 2: sent together, where either may reach the account's lock first, once the
    // delivery has committed, or before the delivery is sent. A batch of the generation
    // current when it runs lands under it, before the delivery's item for generation 1 and
    // after it for generation 2; the other is `409 stale_generation` and changes nothing.
    // Either way the chain stays whole, each claim entry names its own item's generation, and
    // a batch for generation 2 follows on (Dispatch wire 6.4 step 6, 6.8, 7.2).
    use pubky_dispatch_core::claims::ClaimType;
    let mut seen = std::collections::BTreeSet::new();
    for round in 0..8u8 {
        let signed_for = u64::from(round % 2) + 1;
        let Some(mut replay) = replay().await else {
            return;
        };
        let (outgoing, at) = serving(&replay).await;
        let before = held(&replay).await;
        let incoming = replay.change_service_key(Limits::default());
        assert_eq!(enroll_alice_again(&replay, 5, at).await, incoming);
        let change = key_change(&before, incoming, Some(outgoing));
        let batch = app_batch_in(
            &replay,
            "wallet",
            60 + round,
            signed_for,
            vec![on_wallet_attempt(ClaimType::Failed, 1, None)],
            at,
        );
        let delivery = deliver(&replay, change, before.hash(), at);
        let (batch, (delivery, _)) = match round / 2 {
            0 => {
                let delivery = delivery.await;
                (batch.await, delivery)
            }
            1 => (batch.await, delivery.await),
            _ => tokio::join!(batch, delivery),
        };
        seen.insert((signed_for, batch.status));
        ok(&delivery);
        let items = chain(&replay).await;
        assert!(chain_whole(&items), "{items:?}");
        let identity_at = items
            .iter()
            .find(|(generation, _, kind)| *generation == 2 && kind == "identity")
            .expect("the delivery's item")
            .1;
        let entry: Option<(i64, i64)> = {
            let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
                .await
                .expect("conn");
            let row = sqlx::query_as(
                "SELECT generation, seq FROM claim_entries WHERE account_id = $1 AND step = 1",
            )
            .bind(alice_id())
            .fetch_optional(&mut conn)
            .await
            .expect("entry");
            conn.close().await.expect("close");
            row
        };
        match batch.status {
            200 => {
                let (generation, seq) = entry.expect("the entry landed");
                assert_eq!(generation, i64::try_from(signed_for).expect("generation"));
                if signed_for == 1 {
                    assert!(seq < identity_at, "{seq} {identity_at}");
                } else {
                    assert!(seq > identity_at, "{seq} {identity_at}");
                }
            }
            409 => {
                assert_eq!(
                    json_of(&batch)["code"],
                    json!("stale_generation"),
                    "{}",
                    String::from_utf8_lossy(&batch.body)
                );
                assert_eq!(entry, None);
                let again = app_batch_in(
                    &replay,
                    "wallet",
                    70 + round,
                    2,
                    vec![on_wallet_attempt(ClaimType::Failed, 1, None)],
                    at,
                )
                .await;
                ok(&again);
            }
            status => panic!("{status}: {}", String::from_utf8_lossy(&batch.body)),
        }
        let chain_vectors = vectors("chain.json");
        let delete: SignedDoc =
            serde_json::from_value(chain_vectors["record_delete"]["item"]["item"].clone())
                .expect("delete");
        let delete = pubky_dispatch_core::ops::SignedOp::peek(&delete)
            .expect("op")
            .body()
            .kind
            .clone();
        let after = app_batch_in(&replay, "wallet", 80 + round, 2, vec![delete], at).await;
        ok(&after);
        let items = chain(&replay).await;
        assert!(chain_whole(&items), "{items:?}");
        // Each claim entry names the generation of its own chain item.
        let mismatched: i64 = query(
            &replay,
            "SELECT count(*) FROM claim_entries e JOIN chain_items c \
             ON c.account_id = e.account_id AND c.seq = e.seq \
             WHERE e.account_id = $1 AND c.generation <> e.generation",
        )
        .await;
        assert_eq!(mismatched, 0);
        replay.db.drop_database().await.expect("drop");
    }
    // Both orders were made for both generations, whichever way the ones sent together went.
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        [(1, 200), (1, 409), (2, 200), (2, 409)]
    );
}

#[tokio::test]
async fn test_key_change_bounded_account_keeps_its_marks_key_at_an_enrollment() {
    // An account a restore took back to before its first document, behind a mark that
    // records a head under the outgoing key: an enrollment after a key change leaves the
    // mark's key, which still signs the notice its clients check, and holds the App IDs it
    // names for the start that comes next; the start names the new key, which the mark then
    // takes, and keeps them (Dispatch wire 3.7, 7.3 Tables 2 and 3).
    let Some(mut replay) = replay().await else {
        return;
    };
    let (_, at, outgoing) = enrolled_staged(&replay).await;
    let created = mark_of(&replay).await.created_at_ms;
    replay.marks.delete(&alice_id()).await.expect("delete");
    let ahead = ChainTip {
        generation: 1,
        seq: 3,
        chain_hash: [3; 32],
    };
    replay
        .marks
        .write_anew(&alice_id(), at_head(ahead), outgoing, created)
        .await
        .expect("the mark ahead");
    let incoming = replay.change_service_key(Limits::default());
    let revoked = app_id_of("executor");
    assert_eq!(
        enroll_alice_again_revoking(&replay, 7, Some(vec![revoked]), at).await,
        incoming
    );
    assert_eq!(mark_of(&replay).await.key, outgoing);
    assert_eq!(
        count_for(
            &replay,
            "SELECT count(*) FROM held_revoked_apps WHERE account_id = $1 AND app_id = $2",
            &revoked
        )
        .await,
        1,
        "held for the start"
    );
    let request = signer_request("GET", &format!("/v1/{}/apps", alice_id()), Vec::new(), at);
    let sent = Sent::of(&request);
    let notice = replay.service.handle(request).await;
    assert_eq!(
        (notice.status, json_of(&notice)["code"].clone()),
        (503, json!("recovery_required"))
    );
    assert!(signed_with(&notice, &outgoing, &sent));
    let mut first = IdentityDoc::verify(&first_document(incoming), &alice_key().public())
        .expect("verify")
        .body()
        .clone();
    first.apps.retain(|app| app.app_id != revoked);
    let start = IdentityDoc::sign(
        &alice_key(),
        IdentityBody {
            generation: 2,
            recovery_from: Some(1),
            ..first
        },
    )
    .expect("sign")
    .signed()
    .clone();
    let (answer, sent) = deliver_on(&replay, start, None, at).await;
    ok(&answer);
    assert!(signed_with(&answer, &incoming, &sent));
    assert_eq!(mark_of(&replay).await.key, incoming);
    assert_eq!(count_for(&replay, KEPT_REASON, &revoked).await, 1);
    replay.db.drop_database().await.expect("drop");
}
