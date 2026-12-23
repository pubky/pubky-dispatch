//! The limit on new accounts per network source (Dispatch wire 9.4) on the service, against
//! PostgreSQL: what counts, what never does, and what a refused enrollment gets.
//!
//! Set `PUBKY_DISPATCH_TEST_DATABASE_URL` to run them; see `store::testing`.

// Test helpers fail the test on any error.
#![allow(clippy::expect_used, clippy::panic)]

mod support;

use std::time::Duration;

use pubky_dispatch::{
    http::{DispatchRequest, DispatchResponse, Handler, source::NetworkSource},
    limits::Limits,
    marks::MarkRead,
};
use pubky_dispatch_core::{
    chain::ChainTip,
    enc::b64,
    http::{RequestHeaders, RequestTarget, header, sign_request},
    keys::IdentityKey,
    records::{Enrollment, EnrollmentBody, EnrollmentIntent, IdentityPolicy},
    time::{rfc3339, rfc3339_seconds},
};
use serde_json::Value;
use support::*;

const T: &str = "2026-01-01T00:00:00.000Z";
/// Still in the minute of `T`, and in the next one.
const SAME_MINUTE: &str = "2026-01-01T00:00:18.000Z";
const NEXT_MINUTE: &str = "2026-01-01T00:01:00.000Z";
/// One address many clients share.
const SHARED: &str = "203.0.113.9";

/// The identity numbered `n`.
fn identity(n: u8) -> IdentityKey {
    IdentityKey::from_secret([n; 32])
}

/// The enrollment `key` signs for what the service shows of its account now.
async fn enrollment(replay: &Replay, key: &IdentityKey, nonce: u8, at_ms: u64) -> Enrollment {
    let observation = account_observation(replay, key, at_ms).await;
    let intent = observation
        .verify(&key.public(), ORIGIN)
        .expect("observation")
        .enrollment_intent()
        .expect("intent");
    Enrollment::sign(
        key,
        EnrollmentBody {
            identity: key.public(),
            origin: ORIGIN.into(),
            nonce: [nonce; 16],
            intent,
            policy: IdentityPolicy::default(),
            identity_doc: None,
            revoked_apps: None,
        },
    )
    .expect("sign")
}

/// `POST /v1/enroll` with `enrollment` from the address `from`, sent at `at_ms`.
fn sent_from(
    from: &str,
    key: &IdentityKey,
    enrollment: &Enrollment,
    at_ms: u64,
) -> DispatchRequest {
    let body = enrollment.to_request_json().expect("body");
    let fields = RequestHeaders {
        timestamp: rfc3339_seconds(at_ms),
        identity: key.id(),
        created: enrollment.body().intent.created().map(rfc3339),
        ..RequestHeaders::default()
    };
    let signature = b64(&sign_request(
        key,
        &RequestTarget {
            method: "POST",
            path_and_query: "/v1/enroll",
            body: &body,
            origin: ORIGIN,
        },
        &fields,
    ));
    let mut headers = vec![
        (header::IDENTITY, fields.identity.as_str()),
        (header::TIMESTAMP, fields.timestamp.as_str()),
        (header::SIGNATURE, signature.as_str()),
    ];
    if let Some(created) = fields.created.as_deref() {
        headers.push((header::CREATED, created));
    }
    let mut sent = request("POST", "/v1/enroll", &headers, body);
    sent.source = Some(NetworkSource::of(from.parse().expect("address")));
    sent
}

/// Assert the refusal of a new account, signed by the service, with `seconds` to wait.
fn assert_limited(answer: &DispatchResponse, sent: &Sent, replay: &Replay, seconds: u64) {
    let body: Value = serde_json::from_slice(&answer.body).expect("json");
    assert_eq!(
        (answer.status, body["code"].as_str()),
        (429, Some("rate_limited")),
        "{body}"
    );
    assert_eq!(body["retry_after"], seconds);
    assert_eq!(
        header_text(answer, header::RETRY_AFTER),
        Some(seconds.to_string().as_str())
    );
    assert!(signed_with(answer, &service_public(replay), sent));
}

/// Assert that the service holds nothing of `key`'s identity.
async fn assert_nothing_held(replay: &Replay, key: &IdentityKey) {
    let mark = replay.marks.read(&key.id()).await.expect("read");
    assert!(matches!(mark, MarkRead::Missing), "{mark:?}");
    let found = replay.db.store().lookup(&key.id()).await.expect("lookup");
    assert!(found.is_none());
}

#[tokio::test]
async fn test_new_accounts_past_a_sources_limit_wait_for_the_next_minute() {
    let limits = Limits {
        new_accounts_per_source_per_min: 1,
        ..Limits::default()
    };
    let Some(replay) = replay_with(limits).await else {
        return;
    };
    set_time(&replay.clock, T);
    let (first, second, elsewhere) = (identity(1), identity(2), identity(3));
    let created = enrollment(&replay, &first, 1, ms(T)).await;
    let answer = replay
        .service
        .handle(sent_from(SHARED, &first, &created, ms(T)))
        .await;
    assert_eq!(answer.status, 200);

    // An account that exists is never refused here: neither the same enrollment again, nor
    // another one.
    let again = replay
        .service
        .handle(sent_from(SHARED, &first, &created, ms(T)))
        .await;
    assert_eq!((again.status, &again.body), (200, &answer.body));
    let other = enrollment(&replay, &first, 2, ms(T)).await;
    assert!(matches!(
        other.body().intent,
        EnrollmentIntent::Existing { .. }
    ));
    let other = replay
        .service
        .handle(sent_from(SHARED, &first, &other, ms(T)))
        .await;
    assert_eq!(other.status, 200);

    // Another identity's first enrollment from the same address is, before it waits for the
    // identity's lock, and nothing is written for it.
    set_time(&replay.clock, SAME_MINUTE);
    let refused = enrollment(&replay, &second, 1, ms(SAME_MINUTE)).await;
    let held = replay
        .db
        .store()
        .lock_identity(&second.id())
        .await
        .expect("lock");
    let request = sent_from(SHARED, &second, &refused, ms(SAME_MINUTE));
    let sent = Sent::of(&request);
    let answer = tokio::time::timeout(Duration::from_secs(5), replay.service.handle(request))
        .await
        .expect("answered without the identity's lock");
    drop(held);
    assert_limited(&answer, &sent, &replay, 42);
    assert_nothing_held(&replay, &second).await;

    // Another address has its own count.
    let new = enrollment(&replay, &elsewhere, 1, ms(SAME_MINUTE)).await;
    let answer = replay
        .service
        .handle(sent_from("198.51.100.4", &elsewhere, &new, ms(SAME_MINUTE)))
        .await;
    assert_eq!(answer.status, 200);

    // The same signed enrollment is taken in the next minute.
    set_time(&replay.clock, NEXT_MINUTE);
    let answer = replay
        .service
        .handle(sent_from(SHARED, &second, &refused, ms(NEXT_MINUTE)))
        .await;
    assert_eq!(answer.status, 200);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_new_accounts_asked_for_at_once_stay_within_the_limit() {
    let limits = Limits {
        new_accounts_per_source_per_min: 2,
        ..Limits::default()
    };
    let Some(replay) = replay_with(limits).await else {
        return;
    };
    set_time(&replay.clock, T);
    let mut requests = Vec::new();
    for n in 1..=6 {
        let key = identity(n);
        let new = enrollment(&replay, &key, 1, ms(T)).await;
        requests.push(sent_from(SHARED, &key, &new, ms(T)));
    }
    let answers =
        futures_util::future::join_all(requests.into_iter().map(|r| replay.service.handle(r)))
            .await;
    let mut statuses: Vec<u16> = answers.iter().map(|answer| answer.status).collect();
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 200, 429, 429, 429, 429]);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_new_accounts_count_in_the_minute_the_lock_was_taken() {
    let limits = Limits {
        new_accounts_per_source_per_min: 1,
        ..Limits::default()
    };
    let Some(replay) = replay_with(limits).await else {
        return;
    };
    let (before, after) = ("2026-01-01T00:00:59.900Z", "2026-01-01T00:01:00.100Z");
    set_time(&replay.clock, before);
    let (first, waiting, last) = (identity(1), identity(2), identity(3));
    let new = enrollment(&replay, &waiting, 1, ms(before)).await;
    let held = replay
        .db
        .store()
        .lock_identity(&waiting.id())
        .await
        .expect("lock");
    // It comes with the limit unused, and waits for its lock while another account uses the
    // limit up and the minute ends.
    let (answer, ()) = tokio::join!(
        replay
            .service
            .handle(sent_from(SHARED, &waiting, &new, ms(before))),
        async {
            replay.db.until_waiting(1).await;
            let new = enrollment(&replay, &first, 1, ms(before)).await;
            let answer = replay
                .service
                .handle(sent_from(SHARED, &first, &new, ms(before)))
                .await;
            assert_eq!(answer.status, 200);
            set_time(&replay.clock, after);
            drop(held);
        }
    );
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );

    // So the new minute's one account is taken.
    let new = enrollment(&replay, &last, 1, ms(after)).await;
    let request = sent_from(SHARED, &last, &new, ms(after));
    let sent = Sent::of(&request);
    assert_limited(&replay.service.handle(request).await, &sent, &replay, 60);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_new_accounts_same_enrollment_twice_at_once_gets_one_account() {
    // The one account its address may create in the minute, asked for twice: both wait for the
    // identity's lock, one creates the account, and the other answers it.
    let limits = Limits {
        new_accounts_per_source_per_min: 1,
        ..Limits::default()
    };
    let Some(replay) = replay_with(limits).await else {
        return;
    };
    set_time(&replay.clock, T);
    let key = identity(1);
    let new = enrollment(&replay, &key, 1, ms(T)).await;
    let held = replay
        .db
        .store()
        .lock_identity(&key.id())
        .await
        .expect("lock");
    let (first, second, ()) = tokio::join!(
        replay.service.handle(sent_from(SHARED, &key, &new, ms(T))),
        replay.service.handle(sent_from(SHARED, &key, &new, ms(T))),
        async {
            replay.db.until_waiting(2).await;
            drop(held);
        }
    );
    for answer in [&first, &second] {
        let body = String::from_utf8_lossy(&answer.body);
        assert_eq!(answer.status, 200, "{body}");
    }
    assert_eq!(first.body, second.body);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_new_accounts_limit_lets_a_lost_accounts_owner_in() {
    // The service lost the second identity's account and kept its mark. Its owner enrolls
    // from an address whose new accounts are used up: the enrollment takes the mark over,
    // which the limit never refuses, and the next try gets the same answer.
    let limits = Limits {
        new_accounts_per_source_per_min: 1,
        ..Limits::default()
    };
    let Some(replay) = replay_with(limits).await else {
        return;
    };
    set_time(&replay.clock, T);
    let (stranger, owner, late) = (identity(1), identity(2), identity(3));
    let (id, key) = (owner.id(), service_public(&replay));
    let lost_at = ms(T) - 86_400_000;
    replay
        .marks
        .create_zero(&id, key, lost_at)
        .await
        .expect("a mark");
    let head = ChainTip {
        generation: 1,
        seq: 5,
        chain_hash: [9; 32],
    };
    let target = keeping_count(&replay.marks, &id, head).await;
    replay
        .marks
        .advance(&id, target, key, lost_at)
        .await
        .expect("a head");
    let new = enrollment(&replay, &stranger, 1, ms(T)).await;
    let answer = replay
        .service
        .handle(sent_from(SHARED, &stranger, &new, ms(T)))
        .await;
    assert_eq!(answer.status, 200);

    let recovering = enrollment(&replay, &owner, 1, ms(T)).await;
    assert!(matches!(
        recovering.body().intent,
        EnrollmentIntent::Takeover { .. }
    ));
    let answer = replay
        .service
        .handle(sent_from(SHARED, &owner, &recovering, ms(T)))
        .await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    let again = replay
        .service
        .handle(sent_from(SHARED, &owner, &recovering, ms(T)))
        .await;
    assert_eq!((again.status, &again.body), (200, &answer.body));

    // The address is still used up for a new account.
    let new = enrollment(&replay, &late, 1, ms(T)).await;
    let request = sent_from(SHARED, &late, &new, ms(T));
    let sent = Sent::of(&request);
    assert_limited(&replay.service.handle(request).await, &sent, &replay, 60);
    replay.db.drop_database().await.expect("drop");
}
