//! A service without trusted time (Dispatch spec 10.1, Dispatch wire 7.3 "Trusted time"): it
//! refuses every request, stamps and reserves nothing from its wall clock, and serves again
//! with the first sample.
//!
//! Set `PUBKY_DISPATCH_TEST_DATABASE_URL` to run them; see `store::testing`.

// Test helpers fail the test on any error.
#![allow(clippy::expect_used, clippy::panic)]

mod support;

use std::{sync::Arc, time::Duration};

use pubky_dispatch::{
    http::{DispatchResponse, Handler, route::route},
    limits::Limits,
    marks::MarkRead,
    service::Service,
    time::{Clock, SampleFuture, TimeSample, TimeSource, TrustedTime, TrustedTimeConfig},
};
use pubky_dispatch_core::http::header;
use serde_json::Value;
use sqlx::Connection;
use support::*;

const HOUR_MS: u64 = 60 * 60 * 1000;
/// How far a selected time may reserve an account's time ahead of the time base (Dispatch
/// wire 7.3, "The mark").
const RESERVED_MS: u64 = 60 * 1000;

fn alice_id() -> String {
    alice(&vectors("keys.json"))["pubky_id"]
        .as_str()
        .expect("id")
        .to_string()
}

/// The time the requests are signed at: after the vectors' chain.
fn at() -> u64 {
    ms(&item_time(chain_item(&vectors("chain.json"), 9)))
}

fn code_of(answer: &DispatchResponse) -> (u16, String) {
    let body: Value = serde_json::from_slice(&answer.body).unwrap_or(Value::Null);
    let code = body["code"].as_str().unwrap_or_default().to_string();
    (answer.status, code)
}

fn unavailable() -> (u16, String) {
    (503, "unavailable".to_string())
}

/// A service on `replay`'s store and keys that needs trusted time, with its clock's source.
fn needing_time(replay: &Replay) -> (Service, Arc<TrustedTime>) {
    let time = Arc::new(TrustedTime::new(
        TrustedTimeConfig::default(),
        replay.clock.clone(),
    ));
    let service = Service::new(
        ORIGIN.into(),
        replay.db.service_store(),
        replay.keys.clone(),
        replay.marks.clone(),
        time.clone(),
        Limits::default(),
    );
    (service, time)
}

/// The wallet's read of the feed at `at_ms`.
fn feed(at_ms: u64) -> pubky_dispatch::http::DispatchRequest {
    let path = format!("/v1/{}/feed", alice_id());
    let keys = vectors("keys.json");
    app_request(app(&keys, "wallet"), "GET", &path, Vec::new(), at_ms)
}

/// Alice's account row and her mark, whole.
async fn held(replay: &Replay) -> (String, MarkRead) {
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .expect("conn");
    let row = sqlx::query_scalar("SELECT to_jsonb(a)::text FROM accounts a WHERE id = $1")
        .bind(alice_id())
        .fetch_one(&mut conn)
        .await
        .expect("account");
    conn.close().await.expect("close");
    let mark = replay.marks.read(&alice_id()).await.expect("mark");
    (row, mark)
}

/// Every call of the API, by method and path (Dispatch wire 7.4).
fn every_call() -> Vec<(&'static str, String)> {
    let id = alice_id();
    let key = pubky_dispatch_core::enc::b64(&[7; 32]);
    let app_id = pubky_dispatch_core::enc::zbase32_encode(&app_id_of("wallet"));
    let mut calls = vec![("POST", "/v1/enroll".to_string())];
    let of_account = [
        ("GET", "account".to_string()),
        ("PUT", "identity".to_string()),
        ("GET", "identity".to_string()),
        ("POST", "inbox".to_string()),
        ("GET", "feed".to_string()),
        ("PUT", "peers".to_string()),
        ("GET", "allow".to_string()),
        ("POST", "connect".to_string()),
        ("GET", "connect".to_string()),
        ("DELETE", format!("connect/{id}")),
        ("POST", "ops".to_string()),
        ("GET", format!("claims/{key}")),
        ("GET", format!("records/{key}")),
        ("GET", "records".to_string()),
        ("GET", "directory".to_string()),
        ("GET", format!("apps/{app_id}/keys")),
        ("POST", format!("apps/{app_id}/keys")),
        ("PUT", "push".to_string()),
        ("POST", format!("apps/{app_id}/leave")),
        ("GET", "apps".to_string()),
        ("POST", format!("apps/{app_id}/revoke")),
        ("POST", "freeze".to_string()),
        ("POST", "unfreeze".to_string()),
        ("GET", "export".to_string()),
        ("GET", format!("export/chunks/{key}")),
        ("POST", "import".to_string()),
        ("PUT", format!("import/chunks/{key}")),
        ("POST", "import/activate".to_string()),
        ("POST", "recovery/admission".to_string()),
        ("POST", "recovery/upload".to_string()),
        ("POST", "erase".to_string()),
        ("PUT", "handover".to_string()),
        ("GET", "handover".to_string()),
    ];
    calls.extend(
        of_account
            .into_iter()
            .map(|(method, rest)| (method, format!("/v1/{id}/{rest}"))),
    );
    calls
}

#[tokio::test]
async fn test_trusted_time_missing_refuses_every_call() {
    // Whatever the call and whoever asks, the answer is `503 unavailable`, signed, and it
    // leaves the account and its mark as they were.
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    let at = at();
    let before = held(&replay).await;
    let (service, _) = needing_time(&replay);
    let keys = vectors("keys.json");
    let calls = every_call();
    let mut asked = 0;
    for (method, path) in &calls {
        assert!(route(method, path).is_some(), "{method} {path}");
        let requests = [
            app_request(app(&keys, "wallet"), method, path, b"{}".to_vec(), at),
            signer_request(method, path, b"{}".to_vec(), at),
            other_request("shop", ORIGIN, method, path, b"{}".to_vec(), None, at),
            request(method, path, &[], Vec::new()),
        ];
        for request in requests {
            let sent = Sent::of(&request);
            let answer = service.handle(request).await;
            assert_eq!(code_of(&answer), unavailable(), "{method} {path}");
            assert!(
                signed_with(&answer, &service_public(&replay), &sent),
                "{method} {path}"
            );
            asked += 1;
        }
    }
    assert_eq!(service.time_refusals(), asked);
    assert_eq!(held(&replay).await, before, "nothing stamped or reserved");
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_trusted_time_missing_says_nothing_about_an_account() {
    // An identity the service doesn't host gets the same answer as a hosted one, so no app
    // takes the outage for a lost account.
    let Some(replay) = replay().await else { return };
    let (service, time) = needing_time(&replay);
    let at = at();
    replay.clock.set_wall_ms(at);
    assert_eq!(code_of(&service.handle(feed(at)).await), unavailable());
    let sample = TimeSample {
        utc_ms: at,
        uncertainty_ms: 0,
    };
    time.note(sample, replay.clock.monotonic_ms());
    assert_eq!(service.handle(feed(at)).await.status, 404);
    replay.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_trusted_time_wrong_clock_before_the_first_sample_leaves_no_trace() {
    // The machine starts with its clock two hours ahead. Requests before the first sample
    // are refused; with the sample, the account's time goes on from true time, within the
    // minute an answer reserves, not from two hours ahead.
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    let at = at() + HOUR_MS;
    let before = held(&replay).await;
    replay.clock.set_wall_ms(at + 2 * HOUR_MS);
    let (service, time) = needing_time(&replay);
    for _ in 0..3 {
        let answer = service.handle(feed(at + 2 * HOUR_MS)).await;
        assert_eq!(code_of(&answer), unavailable());
    }
    assert_eq!(held(&replay).await, before);
    let sample = TimeSample {
        utc_ms: at,
        uncertainty_ms: 0,
    };
    time.note(sample, replay.clock.monotonic_ms());
    let answer = service.handle(feed(at)).await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    let stamped = ms(header_text(&answer, header::SERVER_TIME).expect("time"));
    assert!((at..=at + RESERVED_MS).contains(&stamped), "{stamped}");
    let MarkRead::Mark(mark) = replay.marks.read(&alice_id()).await.expect("mark") else {
        panic!("no mark");
    };
    assert!(mark.time_floor_ms <= at + 2 * RESERVED_MS, "{mark:?}");
    replay.db.drop_database().await.expect("drop");
}

/// Time servers that answer once the test lets them.
struct Gated {
    open: tokio::sync::Semaphore,
    utc_ms: u64,
}

impl TimeSource for Gated {
    fn name(&self) -> &str {
        "gated"
    }

    fn sample(&self) -> SampleFuture<'_> {
        Box::pin(async move {
            let permit = self.open.acquire().await.expect("open");
            permit.forget();
            Ok(TimeSample {
                utc_ms: self.utc_ms,
                uncertainty_ms: 0,
            })
        })
    }
}

#[tokio::test]
async fn test_trusted_time_start_serves_with_the_first_sample() {
    // At a start with a correct clock and working time servers, requests are refused only
    // while the first sample is being taken: the servers answer once, and every request
    // after that is served, with no wait for a retry or for the next sample.
    let Some(replay) = replay().await else { return };
    replay_chain_through_revoke(&replay).await;
    let at = at();
    replay.clock.set_wall_ms(at);
    let (service, time) = needing_time(&replay);
    let source = Arc::new(Gated {
        open: tokio::sync::Semaphore::new(0),
        utc_ms: at,
    });
    let sampler = tokio::spawn(
        time.clone()
            .run_sampler(source.clone(), std::future::pending()),
    );
    assert_eq!(code_of(&service.handle(feed(at)).await), unavailable());
    source.open.add_permits(1);
    let sampled = async {
        while !time.peek().trusted {
            tokio::task::yield_now().await;
        }
    };
    // Below the 10 seconds a failed sample waits, so a retry can't pass for the first one.
    tokio::time::timeout(Duration::from_secs(5), sampled)
        .await
        .expect("trusted time with the first sample");
    for _ in 0..3 {
        assert_eq!(service.handle(feed(at)).await.status, 200);
    }
    assert_eq!(service.time_refusals(), 1);
    sampler.abort();
    replay.db.drop_database().await.expect("drop");
}
