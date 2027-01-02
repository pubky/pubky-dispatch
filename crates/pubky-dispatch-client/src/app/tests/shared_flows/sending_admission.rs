//! Sending, the outbox, resends and admission (Dispatch spec 6, 7).

use pubky_dispatch_core::envelope::parse_header;
use pubky_dispatch_core::ident::invite_code_hash;
use pubky_dispatch_core::message::MessagePlaintext;

use super::*;
use crate::app::{
    DOC_CACHE_MS, UNDELIVERABLE_QUICK_MS, UNDELIVERABLE_RETRY_MS, UndeliverableReason,
};

// -------------------------------------------------------------------------------------
// Sending

#[tokio::test]
async fn test_send_first_message_adds_the_reply_grant_before_sending() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let bob = s.w.bob.public();
    let joined = s.log().len();
    let (msg_id, delivery) = app.send(s.note("hello")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    assert_eq!(s.peer.received(), vec![msg_id.clone()]);
    assert_eq!(s.reply_grants(&bob), 1);
    // The entry, then the own identity.json at bob's Dispatch, then the append.
    let log = s.log().split_off(joined);
    let entry = position(&log, &format!("POST {ORIGIN}"));
    let peers = position(&log, &format!("PUT {PEER_ORIGIN}"));
    let append = position(&log, &format!("POST {PEER_ORIGIN}"));
    assert!(entry < peers && peers < append, "{log:?}");
    // A later message adds no second entry.
    let (second, delivery) = app.send(s.note("again")).await.unwrap();
    assert!(accepted(&delivery));
    assert_eq!(s.reply_grants(&bob), 1);
    assert_eq!(s.peer.received(), vec![msg_id, second]);
}

#[tokio::test]
async fn test_send_resend_kind_adds_no_reply_grant() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let mut message = s.note("asking");
    message.kind = "sample.resend".into();
    let (_, delivery) = app.send(message).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    assert_eq!(s.reply_grants(&s.w.bob.public()), 0);
}

#[tokio::test]
async fn test_send_without_reply_add_writes_no_entry() {
    let s = Setup::new();
    let mut app = s.join_with("wallet", &[]).await;
    let (_, delivery) = app.send(s.note("hello")).await.unwrap();
    assert!(accepted(&delivery));
    assert_eq!(s.reply_grants(&s.w.bob.public()), 0);
}

#[tokio::test]
async fn test_send_stale_key_checks_the_record_and_seals_again() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let (first, _) = app.send(s.note("one")).await.unwrap();
    // Bob rotates; the cached directory still names the old key.
    s.peer.rotate(0).unwrap();
    let (second, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    assert_eq!(s.peer.received(), vec![first, second]);
    let inner = s.peer.lock();
    let last = &inner.inbox.last().unwrap().envelope;
    let new_kid = inner.apps[0].receive_keys[1].0.kid;
    assert_eq!(
        parse_header(last).unwrap().kids().collect::<Vec<_>>(),
        vec![new_kid]
    );
    let appends = inner
        .requests
        .iter()
        .filter(|(m, r)| m == "POST" && r == "inbox")
        .count();
    // One for the first message, two for the second: refused, then sealed again.
    assert_eq!(appends, 3);
}

#[tokio::test]
async fn test_send_stale_key_with_an_older_record_is_not_sealed_to() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.rotate(0).unwrap();
    app.send(s.note("one")).await.unwrap();
    // A stale_key answer offering the key of n 0, after n 1 was seen: ignored.
    let (old, app_id) = {
        let inner = s.peer.lock();
        (
            inner.apps[0].receive_keys[0].1.clone(),
            inner.apps[0].cert.app_id(),
        )
    };
    s.peer.fail_next(
        "inbox",
        ErrorCode::StaleKey,
        json!({ "receive_keys": [ { "app_id": pubky_dispatch_core::enc::zbase32_encode(&app_id),
                                    "record": old } ],
                "not_current": [], "unknown_kids": [], "added_apps": [], "apps_version": 1 }),
    );
    let (_, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    let inner = s.peer.lock();
    let current = inner.apps[0].receive_keys[1].0.kid;
    let last = &inner.inbox.last().unwrap().envelope;
    assert_eq!(
        parse_header(last).unwrap().kids().collect::<Vec<_>>(),
        vec![current]
    );
}

#[tokio::test]
async fn test_send_stale_key_naming_an_app_twice_reads_the_directory_again() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("one")).await.unwrap();
    let (record, app_id) = {
        let inner = s.peer.lock();
        (
            inner.apps[0].receive_keys[0].1.clone(),
            pubky_dispatch_core::enc::zbase32_encode(&inner.apps[0].cert.app_id()),
        )
    };
    s.peer.fail_next(
        "inbox",
        ErrorCode::StaleKey,
        json!({ "receive_keys": [ { "app_id": app_id, "record": record },
                                  { "app_id": app_id, "record": record } ],
                "not_current": [], "unknown_kids": [], "added_apps": [], "apps_version": 1 }),
    );
    s.peer.lock().requests.clear();
    let (_, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    // Nothing is taken from it: the directory is read again (Dispatch wire 7.6).
    let routes = s.peer.routes();
    assert_eq!(
        routes,
        vec!["POST inbox", "GET directory", "POST inbox"],
        "{routes:?}"
    );
}

/// The peer's app registers a new receive key and the service forgets the old one, as after a
/// recovery in place: it answers with `unknown_kids` alone.
fn forget_the_first_key(s: &Setup) {
    s.peer.rotate(0).unwrap();
    s.peer.lock().apps[0].receive_keys.remove(0);
}

#[tokio::test]
async fn test_send_stale_key_naming_only_unknown_kids_reads_the_directory_again() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("one")).await.unwrap();
    forget_the_first_key(&s);
    s.peer.lock().requests.clear();
    let (_, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    // The answer names no app: the directory gives the key to seal to (Dispatch wire 7.6).
    let routes = s.peer.routes();
    assert_eq!(
        routes,
        vec!["POST inbox", "GET directory", "POST inbox"],
        "{routes:?}"
    );
    let inner = s.peer.lock();
    let last = &inner.inbox.last().unwrap().envelope;
    assert_eq!(
        parse_header(last).unwrap().kids().collect::<Vec<_>>(),
        vec![inner.apps[0].receive_keys[0].0.kid]
    );
}

#[tokio::test]
async fn test_send_stale_key_with_the_current_record_reads_no_directory() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("one")).await.unwrap();
    s.peer.rotate(0).unwrap();
    s.peer.lock().requests.clear();
    let (_, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    let routes = s.peer.routes();
    assert_eq!(routes, vec!["POST inbox", "POST inbox"], "{routes:?}");
}

#[tokio::test]
async fn test_directory_naming_an_app_twice_is_refused() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer
        .add_app("till", &AppSpec::new(&["sample-a"]), &["sample.note"], true)
        .unwrap();
    {
        let mut inner = s.peer.lock();
        let copy = crate::testing::PeerApp {
            keys: inner.apps[1].keys.clone(),
            cert: inner.apps[1].cert.clone(),
            record: inner.apps[1].record.clone(),
            receive_keys: inner.apps[1].receive_keys.clone(),
            since: inner.apps[1].since,
        };
        inner.apps.push(copy);
    }
    // None of it is used, not even the app listed once: the message waits for a directory
    // read again later (Dispatch wire 7.4.10).
    let (msg_id, delivery) = app.send(s.note("hello")).await.unwrap();
    assert!(matches!(delivery, Delivery::Queued { .. }), "{delivery:?}");
    assert!(s.peer.received().is_empty());
    s.peer.lock().apps.pop();
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, vec![msg_id.clone()]);
    assert_eq!(s.peer.received(), vec![msg_id]);
}

#[tokio::test]
async fn test_send_added_app_joins_the_recipients_after_stale_key() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("one")).await.unwrap();
    let till = s
        .peer
        .add_app("till", &AppSpec::new(&["sample-a"]), &["sample.note"], true)
        .unwrap();
    let (_, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    let inner = s.peer.lock();
    let last = &inner.inbox.last().unwrap().envelope;
    assert_eq!(parse_header(last).unwrap().kids().count(), 2);
    assert!(inner.apps.iter().any(|a| a.cert.app_id() == till));
}

#[tokio::test]
async fn test_send_identity_needed_delivers_then_retries() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("one")).await.unwrap();
    // Bob's Dispatch dropped its copy of alice's identity.json.
    s.peer.lock().peers.clear();
    s.peer.lock().requests.clear();
    let (_, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    let routes = s.peer.routes();
    assert_eq!(
        routes,
        vec!["POST inbox", "PUT peers", "POST inbox"],
        "{routes:?}"
    );
}

#[tokio::test]
async fn test_send_identity_needed_twice_stays_queued_then_goes() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    for _ in 0..2 {
        s.peer.fail_next(
            "inbox",
            ErrorCode::IdentityNeeded,
            json!({ "version": null }),
        );
    }
    let (msg_id, delivery) = app.send(s.note("one")).await.unwrap();
    assert!(matches!(delivery, Delivery::Queued { .. }), "{delivery:?}");
    assert!(s.peer.received().is_empty());
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, vec![msg_id.clone()]);
    assert_eq!(s.peer.received(), vec![msg_id]);
}

#[tokio::test]
async fn test_send_refused_for_good_is_failed_not_retried() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.fail_next("inbox", ErrorCode::TooLarge, json!(null));
    let (msg_id, delivery) = app.send(s.note("one")).await.unwrap();
    assert!(
        matches!(delivery, Delivery::Failed { failed_at_ms, .. } if failed_at_ms == s.w.clock.now_ms()),
        "{delivery:?}"
    );
    s.w.clock.advance_ms(1000);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.failed, vec![msg_id.clone()]);
    // The time it was refused, not the time it was last read.
    assert!(matches!(
        app.delivery(&msg_id).await.unwrap(),
        Some(Delivery::Failed { failed_at_ms, .. }) if failed_at_ms == s.w.clock.now_ms() - 1000
    ));
    assert!(s.peer.received().is_empty());
    // Forgotten, plaintext and all, after the retention of sent messages.
    s.w.clock.advance_ms(29 * DAY_MS);
    assert_eq!(
        app.flush_outbox().await.unwrap().failed,
        vec![msg_id.clone()]
    );
    s.w.clock.advance_ms(2 * DAY_MS);
    let report = app.flush_outbox().await.unwrap();
    assert!(report.failed.is_empty(), "{report:?}");
    assert_eq!(app.delivery(&msg_id).await.unwrap(), None);
}

#[tokio::test]
async fn test_send_refused_for_good_is_failed_at_the_refusal_not_the_queueing() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let msg_id = app.queue(s.note("one")).await.unwrap();
    s.w.clock.advance_ms(1000);
    s.peer.fail_next("inbox", ErrorCode::TooLarge, json!(null));
    app.flush_outbox().await.unwrap();
    s.w.clock.advance_ms(1000);
    assert!(matches!(
        app.delivery(&msg_id).await.unwrap(),
        Some(Delivery::Failed { failed_at_ms, .. }) if failed_at_ms == s.w.clock.now_ms() - 1000
    ));
}

/// `403 not_current` and `403 cert_expired` are about the sender's own certificate, not the
/// recipient: the message stays queued, says so, apart from `403 not_admitted`, and goes
/// once a renewal makes the certificate current again (Dispatch spec 11).
#[tokio::test]
async fn test_send_sender_not_current_is_queued_with_its_reason() {
    for code in [ErrorCode::NotCurrent, ErrorCode::CertExpired] {
        let s = Setup::new();
        let mut app = s.join("wallet").await;
        let first = s.w.clock.now_ms();
        s.peer.fail_next("inbox", code, json!(null));
        let (msg_id, delivery) = app.send(s.note("one")).await.unwrap();
        assert!(
            matches!(
                delivery,
                Delivery::Queued {
                    undeliverable_since_ms: Some(at),
                    undeliverable_reason: Some(UndeliverableReason::NotCurrent),
                    ..
                } if at == first
            ),
            "{delivery:?}"
        );
        // Accepted once the certificate is current again: the reason goes with the wait.
        let report = app.flush_outbox().await.unwrap();
        assert_eq!(report.done, vec![msg_id.clone()]);
        assert!(matches!(
            app.delivery(&msg_id).await.unwrap(),
            Some(Delivery::Accepted { .. })
        ));
    }
}

/// A recipient its Dispatch doesn't host may come back: the message stays queued as after `403
/// not_admitted`, goes once it is hosted again, and otherwise the protocol is told in the end.
#[tokio::test]
async fn test_send_to_an_identity_not_hosted_is_queued_then_told_after_30_days() {
    for comes_back in [true, false] {
        let s = Setup::new();
        let mut app = s.join("wallet").await;
        let first = s.w.clock.now_ms();
        let gone = |s: &Setup| {
            let current = pubky_dispatch_core::http::not_hosted_current();
            s.peer.fail_next("peers", ErrorCode::NotFound, current);
        };
        gone(&s);
        let (msg_id, delivery) = app.send(s.note("one")).await.unwrap();
        assert!(
            matches!(
                delivery,
                Delivery::Queued {
                    undeliverable_since_ms: Some(at),
                    undeliverable_reason: Some(UndeliverableReason::NotHosted),
                    ..
                } if at == first
            ),
            "{delivery:?}"
        );
        app.take_events();
        for _ in 2..crate::app::UNDELIVERABLE_TRIES {
            s.w.clock
                .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
            gone(&s);
            let report = app.flush_outbox().await.unwrap();
            assert_eq!(report.queued, vec![msg_id.clone()]);
        }
        s.w.clock
            .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
        if comes_back {
            let report = app.flush_outbox().await.unwrap();
            assert_eq!(report.done, vec![msg_id.clone()], "{report:?}");
            assert_eq!(s.peer.received(), vec![msg_id]);
            continue;
        }
        gone(&s);
        let report = app.flush_outbox().await.unwrap();
        assert_eq!(report.undelivered, vec![msg_id.clone()], "{report:?}");
        assert_eq!(app.delivery(&msg_id).await.unwrap(), None);
        let events = app.take_events();
        assert!(
            events.iter().any(|e| matches!(
                e,
                AppEvent::MessageUndelivered { msg_id: m, resend: false, .. } if *m == msg_id
            )),
            "{events:?}"
        );
    }
}

/// The own Dispatch saying it doesn't host the identity ends no message to the own apps: nobody
/// reads the own `identity.json` for that message to confirm it, and the app follows its own
/// service by itself.
#[tokio::test]
async fn test_send_to_the_own_apps_not_hosted_stays_queued() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let _shop = s.join("shop").await;
    app.refresh_own_apps().await.unwrap();
    let notice = OutgoingMessage::new(s.w.alice.public(), "sample.notice", Map::new());
    let msg_id = app.queue(notice).await.unwrap();
    for _ in 0..=crate::app::UNDELIVERABLE_TRIES {
        s.w.dispatch.fail_next(Fault::Error {
            path: "directory".into(),
            code: ErrorCode::NotFound,
            current: pubky_dispatch_core::http::not_hosted_current(),
        });
        let _ = app.flush_message(&msg_id).await.unwrap();
        let delivery = app.delivery(&msg_id).await.unwrap();
        assert!(
            matches!(
                delivery,
                Some(Delivery::Queued {
                    undeliverable_since_ms: None,
                    undeliverable_reason: None,
                    ..
                })
            ),
            "{delivery:?}"
        );
        s.w.clock
            .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
    }
}

#[tokio::test]
async fn test_send_not_admitted_stays_queued_and_goes_once_admitted() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.lock().admitted = Some(Default::default());
    let first = s.w.clock.now_ms();
    let (msg_id, delivery) = app.send(s.note("one")).await.unwrap();
    assert!(
        matches!(
            delivery,
            Delivery::Queued {
                undeliverable_since_ms: Some(at),
                undeliverable_reason: Some(UndeliverableReason::NotAdmitted),
                ..
            } if at == first
        ),
        "{delivery:?}"
    );
    // A later try answered the same keeps the time of the first.
    s.w.clock.advance_ms(HOUR);
    assert_eq!(
        app.flush_outbox().await.unwrap().queued,
        vec![msg_id.clone()]
    );
    assert!(matches!(
        app.delivery(&msg_id).await.unwrap(),
        Some(Delivery::Queued { undeliverable_since_ms: Some(at), .. }) if at == first
    ));
    assert!(s.peer.received().is_empty());
    // Bob adds alice as a kept peer: the same message goes.
    s.peer.lock().admitted = None;
    s.w.clock.advance_ms(HOUR);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, vec![msg_id.clone()]);
    assert_eq!(s.peer.received(), vec![msg_id]);
}

/// How many requests bob's Dispatch had.
fn asked_of_bob(s: &Setup) -> usize {
    let log = s.log();
    log.iter().filter(|line| line.contains(PEER_ORIGIN)).count()
}

/// Whether a flush asks bob's Dispatch for anything.
async fn flush_asks_bob(s: &Setup, app: &mut App) -> bool {
    let before = asked_of_bob(s);
    app.flush_outbox().await.unwrap();
    asked_of_bob(s) > before
}

/// A message bob's Dispatch refused for the first time a while ago, and again just now.
async fn refused_for_a_while(s: &Setup, app: &mut App) -> String {
    s.peer.lock().admitted = Some(Default::default());
    let (msg_id, _) = app.send(s.note("one")).await.unwrap();
    s.w.clock.advance_ms(UNDELIVERABLE_QUICK_MS - 1);
    assert!(flush_asks_bob(s, app).await);
    s.w.clock.advance_ms(1);
    assert!(!flush_asks_bob(s, app).await);
    msg_id
}

#[tokio::test]
async fn test_flush_outbox_tries_a_refused_message_often_at_first_then_hourly() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.lock().admitted = Some(Default::default());
    let (msg_id, _) = app.send(s.note("one")).await.unwrap();
    // Every flush of the first minutes tries it.
    for _ in 1..5 {
        s.w.clock.advance_ms(60_000);
        assert!(flush_asks_bob(&s, &mut app).await);
    }
    // Then those an hour after its last try.
    for _ in 0..3 {
        s.w.clock.advance_ms(UNDELIVERABLE_RETRY_MS - 1);
        assert!(!flush_asks_bob(&s, &mut app).await);
        s.w.clock.advance_ms(1);
        assert!(flush_asks_bob(&s, &mut app).await);
    }
    // It stays queued meanwhile, and goes once bob admits alice.
    s.peer.lock().admitted = None;
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.queued, vec![msg_id.clone()], "{report:?}");
    s.w.clock.advance_ms(UNDELIVERABLE_RETRY_MS);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, vec![msg_id], "{report:?}");
}

/// The first flush past a message's replay deadline ends it, also within the hour after its
/// last try, and asks its recipient nothing. A message has one once it may have been delivered.
#[tokio::test]
async fn test_flush_outbox_ends_a_refused_message_at_its_replay_deadline() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer
        .fail_next("inbox", ErrorCode::Unavailable, json!(null));
    let (msg_id, _) = app.send(s.note("one")).await.unwrap();
    s.peer.lock().admitted = Some(Default::default());
    assert!(flush_asks_bob(&s, &mut app).await);
    s.w.clock.advance_ms(UNDELIVERABLE_QUICK_MS);
    assert!(!flush_asks_bob(&s, &mut app).await);
    let record = app.outbox_record(&msg_id).await.unwrap();
    let deadline = record.replay_until_ms().unwrap();
    s.w.clock.set_ms(deadline);
    assert!(flush_asks_bob(&s, &mut app).await);
    assert!(!flush_asks_bob(&s, &mut app).await);
    s.w.clock.set_ms(deadline + 1);
    let before = asked_of_bob(&s);
    let report = app.flush_outbox().await.unwrap();
    assert!(report.queued.is_empty(), "{report:?}");
    assert_eq!(asked_of_bob(&s), before);
    assert_eq!(app.delivery(&msg_id).await.unwrap(), None);
}

#[tokio::test]
async fn test_flush_outbox_tries_a_refused_message_once_after_each_load() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    refused_for_a_while(&s, &mut app).await;
    let app_id = app.app_id();
    drop(app);
    for _ in 0..2 {
        let mut app = s.load(app_id).await.unwrap();
        assert!(flush_asks_bob(&s, &mut app).await);
        assert!(!flush_asks_bob(&s, &mut app).await);
    }
}

#[tokio::test]
async fn test_flush_outbox_tries_a_refused_message_once_its_recipient_writes() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive(None).await.unwrap();
    refused_for_a_while(&s, &mut app).await;
    let shop = s.peer.apps()[0].cert.app_id();
    let body = json!({ "text": "hello" });
    s.peer
        .send_to(&s.w.dispatch, shop, "sample.note", body, &[app.app_id()])
        .unwrap();
    assert!(!flush_asks_bob(&s, &mut app).await);
    app.receive(None).await.unwrap();
    assert!(flush_asks_bob(&s, &mut app).await);
    assert!(!flush_asks_bob(&s, &mut app).await);
    // So does one whose effect the app sends again, its first answer lost.
    let body = json!({ "text": "hello again" });
    s.peer
        .send_to(&s.w.dispatch, shop, "sample.note", body, &[app.app_id()])
        .unwrap();
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive(None).await.is_err());
    assert!(!flush_asks_bob(&s, &mut app).await);
    app.receive(None).await.unwrap();
    assert!(flush_asks_bob(&s, &mut app).await);
    assert!(!flush_asks_bob(&s, &mut app).await);
}

#[tokio::test]
async fn test_flush_outbox_tries_a_refused_message_once_the_own_certificate_is_renewed() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    refused_for_a_while(&s, &mut app).await;
    let earlier = app.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    app.receive(None).await.unwrap();
    assert_eq!(app.cert().hash(), renewed.hash());
    assert!(flush_asks_bob(&s, &mut app).await);
    assert!(!flush_asks_bob(&s, &mut app).await);
}

/// A call that sends to the recipient makes its try whatever the time, and no older message
/// goes along. Once one is taken, the others are due, right after it and without the call.
#[tokio::test]
async fn test_flush_message_tries_a_refused_message_at_once() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let first = refused_for_a_while(&s, &mut app).await;
    let before = asked_of_bob(&s);
    app.flush_message(&first).await.unwrap();
    assert!(asked_of_bob(&s) > before);
    assert!(!flush_asks_bob(&s, &mut app).await);
    let (second, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(matches!(delivery, Delivery::Queued { .. }), "{delivery:?}");
    s.w.clock.advance_ms(UNDELIVERABLE_QUICK_MS);
    assert!(!flush_asks_bob(&s, &mut app).await);
    s.peer.lock().admitted = None;
    let (third, delivery) = app.send(s.note("three")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    assert_eq!(s.peer.received(), vec![third.clone()]);
    let refused = [first.clone(), second.clone()];
    assert_eq!(app.messages_to_send(), refused.into());
    assert!(flush_asks_bob(&s, &mut app).await);
    assert_eq!(s.peer.received(), vec![third, first, second]);
    assert!(!flush_asks_bob(&s, &mut app).await);
}

/// Refused messages that a flush leaves out cost it no request and no commit, and open no lane
/// to their recipient.
#[tokio::test]
async fn test_flush_outbox_leaves_twenty_refused_messages_out_without_a_request() {
    let s = Setup::new();
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let env = s.env_on(store.clone());
    let mut app = App::join(env, s.protocol.clone(), World::config(), request)
        .await
        .unwrap();
    s.peer.lock().admitted = Some(Default::default());
    let mut refused = Vec::new();
    for n in 0..20 {
        s.w.clock.advance_ms(1);
        refused.push(app.send(s.note(&format!("n{n}"))).await.unwrap().0);
    }
    // Whose Dispatches lack the own `identity.json` is noted then.
    app.flush_outbox().await.unwrap();
    // The last one's first minutes are over too.
    s.w.clock.advance_ms(UNDELIVERABLE_QUICK_MS);
    // A copy older than 10 minutes would have bob's `identity.json` read.
    s.w.clock.advance_ms(DOC_CACHE_MS);
    let before = s.log();
    let reads = s.w.homeserver.identity_reads(&s.w.bob.public());
    let commits = store.commits();
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.queued, refused);
    app.flush_outbox_apart().await.unwrap();
    assert!(app.work_due().is_empty());
    assert_eq!(s.log(), before);
    assert_eq!(s.w.homeserver.identity_reads(&s.w.bob.public()), reads);
    assert_eq!(store.commits(), commits);
    // One queued behind them goes with the next flush, alone while it is refused as well.
    let next = app.queue(s.note("next")).await.unwrap();
    app.flush_outbox_apart().await.unwrap();
    assert_eq!(app.messages_to_send(), [next.clone()].into());
    app.flush_outbox().await.unwrap();
    assert_eq!(app.queued_messages("sample").await.unwrap().len(), 21);
    s.peer.lock().admitted = None;
    app.flush_outbox().await.unwrap();
    let mut received = vec![next];
    received.extend(refused);
    assert_eq!(s.peer.received(), received);
}

#[tokio::test]
async fn test_flush_outbox_tries_a_refused_resend_hourly_after_the_first_minutes() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let (msg_id, delivery) = app.send(s.note("one")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    s.peer.lock().admitted = Some(Default::default());
    let delivery = app.resend(&msg_id).await.unwrap();
    assert!(matches!(delivery, Delivery::Queued { .. }), "{delivery:?}");
    s.w.clock.advance_ms(UNDELIVERABLE_QUICK_MS - 1);
    assert!(flush_asks_bob(&s, &mut app).await);
    s.w.clock.advance_ms(1);
    assert!(!flush_asks_bob(&s, &mut app).await);
    s.peer.lock().admitted = None;
    s.w.clock.advance_ms(UNDELIVERABLE_RETRY_MS);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, vec![msg_id], "{report:?}");
}

#[tokio::test]
async fn test_send_not_admitted_is_deleted_after_30_days() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.lock().admitted = Some(Default::default());
    let (msg_id, _) = app.send(s.note("one")).await.unwrap();
    app.take_events();
    // Queued for 30 days from the first such answer, over tries spread across them
    // (Dispatch spec 11).
    for _ in 2..crate::app::UNDELIVERABLE_TRIES {
        s.w.clock
            .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
        assert_eq!(
            app.flush_outbox().await.unwrap().queued,
            vec![msg_id.clone()]
        );
    }
    s.w.clock
        .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.undelivered, vec![msg_id.clone()]);
    assert!(report.queued.is_empty(), "{report:?}");
    // Deleted, plaintext and all, and the protocol told.
    assert_eq!(app.delivery(&msg_id).await.unwrap(), None);
    assert!(
        app.take_events().iter().any(|e| matches!(
            e,
            AppEvent::MessageUndelivered { msg_id: m, resend: false, .. } if *m == msg_id
        )),
        "the protocol is told"
    );
    // Durably: a load tells it again until it is acknowledged.
    let mut loaded = s.load(app.app_id()).await.unwrap();
    let told = loaded.take_events();
    assert!(
        told.iter().any(|e| matches!(
            e,
            AppEvent::MessageUndelivered { msg_id: m, .. } if *m == msg_id
        )),
        "{told:?}"
    );
    // Admitted later, it isn't sent.
    s.peer.lock().admitted = None;
    let report = app.flush_outbox().await.unwrap();
    assert!(report.done.is_empty(), "{report:?}");
    assert!(s.peer.received().is_empty());
}

/// A refusal with a code no version of the app knows is neither taken for final nor tried
/// for ever: the message stays queued as after `403 not_admitted`, then the protocol is told
/// that whether it arrived isn't known, since an envelope went out (Dispatch wire 7.6,
/// Dispatch spec 11).
#[tokio::test]
async fn test_send_unknown_code_is_queued_then_told_after_30_days() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let first = s.w.clock.now_ms();
    s.peer.fail_next_unknown("inbox", 403, "teapot");
    let (msg_id, delivery) = app.send(s.note("one")).await.unwrap();
    let Delivery::Queued {
        undeliverable_since_ms: Some(at),
        undeliverable_reason: Some(UndeliverableReason::UnknownCode),
        last_error: Some(text),
        ..
    } = delivery
    else {
        panic!("{delivery:?}");
    };
    assert_eq!(at, first);
    assert!(text.contains("teapot"), "{text}");
    app.take_events();
    for _ in 2..crate::app::UNDELIVERABLE_TRIES {
        s.w.clock
            .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
        s.peer.fail_next_unknown("inbox", 403, "teapot");
        assert_eq!(
            app.flush_outbox().await.unwrap().queued,
            vec![msg_id.clone()]
        );
    }
    s.w.clock
        .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
    s.peer.fail_next_unknown("inbox", 403, "teapot");
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.unknown, vec![msg_id.clone()], "{report:?}");
    assert_eq!(app.delivery(&msg_id).await.unwrap(), None);
    let events = app.take_events();
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::DeliveryUnknown { msg_id: m, .. } if *m == msg_id
        )),
        "{events:?}"
    );
}

/// A code no rule names doesn't say that the recipient won't have the message, so every flush
/// goes on trying it.
#[tokio::test]
async fn test_flush_outbox_goes_on_trying_after_an_unknown_code() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.fail_next_unknown("inbox", 403, "teapot");
    app.send(s.note("one")).await.unwrap();
    s.w.clock.advance_ms(UNDELIVERABLE_QUICK_MS);
    for _ in 0..2 {
        s.peer.fail_next_unknown("inbox", 403, "teapot");
        assert!(flush_asks_bob(&s, &mut app).await);
    }
}

/// An unknown code whose status asks to try again later queues the message with no time
/// limit, and it goes once the service takes it.
#[tokio::test]
async fn test_send_unknown_code_to_try_again_later_goes_at_the_next_flush() {
    for status in [408, 425, 429, 503] {
        let s = Setup::new();
        let mut app = s.join("wallet").await;
        s.peer.fail_next_unknown("inbox", status, "teapot");
        let (msg_id, delivery) = app.send(s.note("one")).await.unwrap();
        assert!(
            matches!(
                delivery,
                Delivery::Queued {
                    undeliverable_since_ms: None,
                    ..
                }
            ),
            "{status}: {delivery:?}"
        );
        assert_eq!(app.flush_outbox().await.unwrap().done, vec![msg_id.clone()]);
        assert_eq!(s.peer.received(), vec![msg_id]);
    }
}

#[tokio::test]
async fn test_send_not_admitted_is_tried_once_more_before_it_is_deleted() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.lock().admitted = Some(Default::default());
    let (msg_id, _) = app.send(s.note("one")).await.unwrap();
    for _ in 2..crate::app::UNDELIVERABLE_TRIES {
        s.w.clock
            .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
        app.flush_outbox().await.unwrap();
    }
    // Admitted on day 29; the next flush comes past day 30, and the message goes.
    s.peer.lock().admitted = None;
    s.w.clock.advance_ms(9 * DAY_MS);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, vec![msg_id.clone()], "{report:?}");
    assert_eq!(s.peer.received(), vec![msg_id]);
}

#[tokio::test]
async fn test_send_not_admitted_is_deleted_at_45_days_with_sparse_flushes() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.lock().admitted = Some(Default::default());
    let (msg_id, _) = app.send(s.note("one")).await.unwrap();
    app.take_events();
    // Two flushes in 45 days: far fewer answers than confirm the 30 days.
    s.w.clock.advance_ms(20 * DAY_MS);
    app.flush_outbox().await.unwrap();
    s.w.clock
        .advance_ms(crate::app::UNDELIVERABLE_MAX_MS - 20 * DAY_MS - 1);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.queued, vec![msg_id.clone()], "{report:?}");
    // At 45 days from the first answer it goes, plaintext and all, untried.
    s.w.clock.advance_ms(1);
    s.peer.lock().admitted = None;
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.undelivered, vec![msg_id.clone()], "{report:?}");
    assert_eq!(app.delivery(&msg_id).await.unwrap(), None);
    assert!(s.peer.received().is_empty());
    assert!(app.take_events().iter().any(|e| matches!(
        e,
        AppEvent::MessageUndelivered { id: _, msg_id: m, resend: false } if *m == msg_id
    )));
}

#[tokio::test]
async fn test_send_not_admitted_isnt_deleted_by_a_31_day_clock_jump() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.lock().admitted = Some(Default::default());
    let (msg_id, _) = app.send(s.note("one")).await.unwrap();
    s.w.clock.advance_ms(31 * DAY_MS);
    for _ in 0..5 {
        let report = app.flush_outbox().await.unwrap();
        assert_eq!(report.queued, vec![msg_id.clone()], "{report:?}");
        s.w.clock.advance_ms(60_000);
    }
    assert!(app.delivery(&msg_id).await.unwrap().is_some());
}

#[tokio::test]
async fn test_send_not_admitted_isnt_deleted_by_a_clock_jump() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.lock().admitted = Some(Default::default());
    let (msg_id, _) = app.send(s.note("one")).await.unwrap();
    // The clock jumps 40 days ahead: one try counts, and the tries right after add none.
    s.w.clock.advance_ms(40 * DAY_MS);
    for _ in 0..5 {
        let report = app.flush_outbox().await.unwrap();
        assert_eq!(report.queued, vec![msg_id.clone()], "{report:?}");
        s.w.clock.advance_ms(60_000);
    }
    assert!(app.delivery(&msg_id).await.unwrap().is_some());
}

#[tokio::test]
async fn test_send_with_an_invite_code_is_admitted() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let code = pubky_dispatch_core::enc::b64(&[4; 16]);
    s.peer.lock().admitted = Some(Default::default());
    s.peer.lock().codes.insert(code.clone(), 1);
    let mut message = s.note("hello");
    message.invite_code = Some(code);
    let (msg_id, delivery) = app.send(message).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    assert_eq!(s.peer.received(), vec![msg_id]);
    // An invite code that isn't one is refused before anything is kept.
    let mut bad = s.note("x");
    bad.invite_code = Some("short".into());
    assert!(app.send(bad).await.is_err());
}

#[tokio::test]
async fn test_send_resend_seals_the_same_plaintext_again() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let (msg_id, _) = app.send(s.note("hello")).await.unwrap();
    s.peer.rotate(0).unwrap();
    let delivery = app.resend(&msg_id).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    assert_eq!(s.peer.received(), vec![msg_id.clone(), msg_id.clone()]);
    {
        let inner = s.peer.lock();
        let bob = inner.identity.public();
        let open = |envelope: &[u8]| {
            inner.apps[0]
                .receive_keys
                .iter()
                .find_map(|(key, _)| MessagePlaintext::open(envelope, &bob, &key.secret()).ok())
                .unwrap()
        };
        let first = open(&inner.inbox[0].envelope);
        let again = open(&inner.inbox[1].envelope);
        assert_eq!(first, again);
        assert_ne!(inner.inbox[0].envelope, inner.inbox[1].envelope);
    }
    let sent = app.sent_to(&s.w.bob.public(), 0, u64::MAX).await.unwrap();
    assert_eq!(sent.len(), 1);
}

/// Queued again, a sent message is tried by the next flush alone, once however often it was
/// queued.
#[tokio::test]
async fn test_queue_again_leaves_the_resend_to_a_flush() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let (msg_id, _) = app.send(s.note("hello")).await.unwrap();
    for _ in 0..2 {
        app.queue_again(&msg_id).await.unwrap();
    }
    assert_eq!(s.peer.received(), vec![msg_id.clone()]);
    app.flush_outbox().await.unwrap();
    app.flush_outbox().await.unwrap();
    assert_eq!(s.peer.received(), vec![msg_id.clone(), msg_id]);
}

#[tokio::test]
async fn test_queue_again_recovers_after_applied_unknown_on_reload_and_reopen() {
    let s = Setup::new();
    let (mut app, fault) = join_with_faults(&s).await;
    let app_id = app.app_id();

    // Case 1 (same App handle): applied-but-Unknown arms real reload; the next `queue_again`
    // reloads via `ready_local()`, sees the queued resend idempotently with zero commits,
    // and flushing delivers exactly one resend.
    let (first, _) = app.send(s.note("first")).await.unwrap();
    let out_first = crate::app::send::out_key(&first);
    fault.apply_put_once_as_unknown(out_first.as_bytes());
    let err = app.queue_again(&first).await.unwrap_err();
    assert_eq!(err, AppError::Store(crate::error::StoreError::Unknown));
    assert!(app.needs_reload());
    assert_eq!(s.peer.received(), vec![first.clone()]);

    let commits_before = fault.commits();
    app.queue_again(&first).await.unwrap();
    assert!(!app.needs_reload());
    assert_eq!(fault.commits(), commits_before);
    app.flush_outbox().await.unwrap();
    app.flush_outbox().await.unwrap();
    assert_eq!(s.peer.received(), vec![first.clone(), first.clone()]);

    // Case 2 (fresh App::load restart): second sent message hits applied-but-Unknown on
    // `queue_again`; a freshly loaded App over the same backing store flushes once and
    // delivers exactly one resend without duplication.
    let (second, _) = app.send(s.note("second")).await.unwrap();
    assert_eq!(
        s.peer.received(),
        vec![first.clone(), first.clone(), second.clone()]
    );
    let out_second = crate::app::send::out_key(&second);
    fault.apply_put_once_as_unknown(out_second.as_bytes());
    let err = app.queue_again(&second).await.unwrap_err();
    assert_eq!(err, AppError::Store(crate::error::StoreError::Unknown));
    assert!(app.needs_reload());
    drop(app);

    let mut reopened = App::load(
        s.env_on(fault.inner()),
        s.protocol.clone(),
        World::config(),
        app_id,
    )
    .await
    .unwrap();
    reopened.flush_outbox().await.unwrap();
    reopened.flush_outbox().await.unwrap();
    assert_eq!(
        s.peer.received(),
        vec![first.clone(), first, second.clone(), second]
    );
}

#[tokio::test]
async fn test_queue_again_of_an_unknown_message_is_refused() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let error = app.queue_again("no-such-message").await.unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Usage(_))),
        "{error:?}"
    );
}

#[tokio::test]
async fn test_send_sent_message_shows_every_acceptance_time() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let (msg_id, delivery) = app.send(s.note("hello")).await.unwrap();
    let Delivery::Accepted {
        accepted_at_ms: first,
    } = delivery
    else {
        panic!("{delivery:?}");
    };
    s.w.clock.advance_ms(1000);
    s.peer.rotate(0).unwrap();
    app.resend(&msg_id).await.unwrap();
    s.w.clock.advance_ms(1000);
    app.resend(&msg_id).await.unwrap();
    let times = |sent: &[crate::app::SentMessage]| {
        sent.iter()
            .map(crate::app::SentMessage::accepted_times_ms)
            .collect::<Vec<_>>()
    };
    let all = app.sent_to(&s.w.bob.public(), 0, u64::MAX).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].accepted_at_ms, first);
    assert_eq!(all[0].resent_at_ms.len(), 2);
    let every = all[0].accepted_times_ms();
    assert_eq!(every.len(), 3);
    assert_eq!(every[0], first);
    assert!(every.windows(2).all(|w| w[0] < w[1]), "{every:?}");
    // A window around a re-send's acceptance alone selects it too, with all its times
    // (Dispatch spec 11).
    let resent = every[2];
    let selected = app
        .sent_to(&s.w.bob.public(), resent, resent)
        .await
        .unwrap();
    assert_eq!(times(&selected), vec![every.clone()]);
    // A time no acceptance has selects nothing.
    let none = app
        .sent_to(&s.w.bob.public(), first + 1, every[1] - 1)
        .await
        .unwrap();
    assert!(none.is_empty());
}

#[tokio::test]
async fn test_send_resend_of_an_unknown_message_is_refused() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let error = app.resend("no-such-message").await.unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Usage(_))),
        "{error:?}"
    );
}

#[tokio::test]
async fn test_send_sent_messages_go_after_30_days() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let (msg_id, _) = app.send(s.note("hello")).await.unwrap();
    s.w.clock.advance_ms(29 * DAY_MS);
    app.flush_outbox().await.unwrap();
    assert!(app.delivery(&msg_id).await.unwrap().is_some());
    s.w.clock.advance_ms(2 * DAY_MS);
    app.flush_outbox().await.unwrap();
    assert!(app.delivery(&msg_id).await.unwrap().is_none());
    assert!(app.resend(&msg_id).await.is_err());
}

/// One run of the sending scenario: join, then one message to bob. Returns the report of its
/// last flush, or at the first error, as a process that died.
async fn send_scenario(
    s: &Setup,
    store: Arc<dyn StateStore>,
    approval: &mut Option<JoinRequest>,
    queued: &mut Option<String>,
) -> Result<crate::app::OutboxReport, AppError> {
    let keys = app_keys("wallet");
    let env = s.env_on(Arc::clone(&store));
    let mut app = match App::load(
        env.clone(),
        s.protocol.clone(),
        World::config(),
        keys.app_id_bytes(),
    )
    .await
    {
        Ok(app) => app,
        Err(AppError::Refused(Refusal::NotJoined)) => {
            let request = approval
                .get_or_insert_with(|| s.approve(&keys, &ALL_PERMISSIONS))
                .clone();
            App::join(env, s.protocol.clone(), World::config(), request).await?
        }
        Err(error) => return Err(error),
    };
    app.receive_known(None).await?;
    // A message queued before a crash whose answer the host didn't get is in the outbox.
    let mut report = app.flush_outbox().await?;
    if queued.is_none() {
        *queued = report.done.first().or(report.queued.first()).cloned();
    }
    if queued.is_none() {
        let msg_id = app.queue(s.note("hello")).await?;
        *queued = Some(msg_id);
        report = app.flush_outbox().await?;
    }
    Ok(report)
}

#[tokio::test]
async fn test_send_crash_at_each_commit_point_never_sends_twice() {
    let commits = {
        let s = Setup::new();
        let counting = Arc::new(FaultStore::new(
            Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
            StoreFault::None,
        ));
        send_scenario(
            &s,
            Arc::clone(&counting) as Arc<dyn StateStore>,
            &mut None,
            &mut None,
        )
        .await
        .unwrap();
        counting.commits()
    };
    assert!(commits > 6, "the scenario commits {commits} times");
    for stop_after in [false, true] {
        for n in 1..=commits {
            let s = Setup::new();
            let inner = Arc::new(MemoryStore::new());
            let fault = Arc::new(FaultStore::new(
                Arc::clone(&inner) as Arc<dyn StateStore>,
                if stop_after {
                    StoreFault::StopAfter(n)
                } else {
                    StoreFault::StopBefore(n)
                },
            ));
            let mut approval = None;
            let mut queued = None;
            let first = send_scenario(
                &s,
                Arc::clone(&fault) as Arc<dyn StateStore>,
                &mut approval,
                &mut queued,
            )
            .await;
            assert!(fault.stopped(), "commit {n} of {commits} is reached");
            assert!(first.is_err());
            let report = send_scenario(
                &s,
                Arc::clone(&inner) as Arc<dyn StateStore>,
                &mut approval,
                &mut queued,
            )
            .await
            .unwrap_or_else(|e| panic!("restart after commit {n} ({stop_after}): {e}"));
            assert!(report.queued.is_empty(), "commit {n} ({stop_after})");
            let received = s.peer.received();
            assert_eq!(received.len(), 1, "commit {n} ({stop_after}): {received:?}");
            assert_eq!(Some(&received[0]), queued.as_ref());
            assert_eq!(
                s.reply_grants(&s.w.bob.public()),
                1,
                "commit {n} ({stop_after})"
            );
            let app = App::load(
                s.env_on(Arc::clone(&inner) as Arc<dyn StateStore>),
                s.protocol.clone(),
                World::config(),
                app_keys("wallet").app_id_bytes(),
            )
            .await
            .unwrap();
            assert!(accepted(
                &app.delivery(&received[0]).await.unwrap().unwrap()
            ));
            assert!(app.outbox_record(&received[0]).await.is_none());
        }
    }
}

#[tokio::test]
async fn test_send_own_identity_goes_to_recent_peers_after_a_removal() {
    let s = Setup::new();
    let phone = s.join("phone").await.app_id();
    let mut app = s.join("wallet").await;
    app.send(s.note("hello")).await.unwrap();
    assert_eq!(
        s.peer.lock().peers[&s.w.alice.public()].signed(),
        app.own_identity().signed()
    );
    let doc = remove_app(&s, phone);
    assert!(matches!(
        app.refresh_identity().await.unwrap(),
        crate::app::IdentityRefresh::Newer { .. }
    ));
    app.flush_outbox().await.unwrap();
    assert_eq!(
        s.peer.lock().peers[&s.w.alice.public()].signed(),
        doc.signed()
    );
    // A version that removes nothing more goes to nobody.
    s.peer.lock().requests.clear();
    s.w.next_doc(|_| {});
    app.refresh_identity().await.unwrap();
    app.flush_outbox().await.unwrap();
    assert!(s.peer.routes().is_empty(), "{:?}", s.peer.routes());
}

#[tokio::test]
async fn test_pause_before_the_own_identity_goes_to_recent_peers() {
    // The delivery owed is all the loaded app has to send: it meets the pause as any write
    // does, and the delivery stays owed.
    let s = Setup::new();
    let phone = s.join("phone").await.app_id();
    let mut app = s.join("wallet").await;
    app.send(s.note("hello")).await.unwrap();
    app.receive(None).await.unwrap();
    let me = app.app_id();
    remove_app(&s, phone);
    other_copy_registers(&s.w.dispatch, &app.cert().clone(), 1);
    drop(app);
    let mut app = s.load(me).await.unwrap();
    app.refresh_identity().await.unwrap();
    s.peer.lock().requests.clear();
    assert_eq!(
        *app.flush_outbox().await.unwrap_err().unkept(),
        AppError::Refused(Refusal::Paused)
    );
    assert_eq!(app.pause().map(|pause| pause.n), Some(1));
    assert!(s.peer.routes().is_empty(), "{:?}", s.peer.routes());
    assert!(app.owes_identity(&s.w.bob.public()).await.unwrap());
}

#[tokio::test]
async fn test_send_held_messages_stay_queued_while_a_removal_reaches_the_held_peer() {
    // A hold covers message tries only: the identity after a removal still reaches the held
    // peer, and the held message waits until the user releases or withdraws it (Dispatch spec
    // 11 "Held or withdrawn by the app", 12.2 step 5).
    for release in [true, false] {
        let s = Setup::new();
        let phone = s.join("phone").await.app_id();
        let mut app = s.join("wallet").await;
        let (sent, _) = app.send(s.note("hello")).await.unwrap();
        let pending = app.queue(s.note("later")).await.unwrap();
        let peer = s.w.bob.public();
        app.hold_queued(&peer).await.unwrap();
        let doc = remove_app(&s, phone);
        assert!(matches!(
            app.refresh_identity().await.unwrap(),
            crate::app::IdentityRefresh::Newer { .. }
        ));
        app.flush_outbox().await.unwrap();
        assert_eq!(
            s.peer.lock().peers[&s.w.alice.public()].signed(),
            doc.signed()
        );
        assert_eq!(s.peer.received(), std::slice::from_ref(&sent));
        let queued = app.queued_messages("sample").await.unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].msg_id, pending);
        assert!(queued[0].counterparty_held);
        app.take_events();
        if release {
            app.release_queued(&peer).await.unwrap();
            app.flush_outbox().await.unwrap();
            app.flush_outbox().await.unwrap();
            assert_eq!(s.peer.received(), [sent, pending], "delivered once");
        } else {
            assert_eq!(
                app.withdraw_queued(&peer).await.unwrap(),
                std::slice::from_ref(&pending)
            );
            assert!(app.take_events().iter().any(|event| matches!(
                event,
                AppEvent::MessageUndelivered { msg_id, .. } if *msg_id == pending
            )));
            app.release_queued(&peer).await.unwrap();
            app.flush_outbox().await.unwrap();
            assert_eq!(s.peer.received(), [sent], "never delivered");
        }
        assert!(app.queued_messages("sample").await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn test_send_no_delivery_to_a_peer_written_to_long_ago() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("hello")).await.unwrap();
    let before = s.peer.lock().peers[&s.w.alice.public()].version();
    s.w.clock.advance_ms(31 * DAY_MS);
    s.w.next_doc(|body| {
        body.removed.push(RemovedApp {
            app_id: [9; 16],
            distrust_from: START,
        })
    });
    app.refresh_identity().await.unwrap();
    app.flush_outbox().await.unwrap();
    assert_eq!(s.peer.lock().peers[&s.w.alice.public()].version(), before);
}

// -------------------------------------------------------------------------------------
// Admission

#[tokio::test]
async fn test_admission_invite_code_registers_shows_and_withdraws() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let expires = START + HOUR;
    let code = app.register_invite_code(expires, 1).await.unwrap();
    assert_eq!(invite_code_hash(&code.code).unwrap(), code.code_hash);
    assert_eq!(
        code.uri(&s.w.alice.public()),
        format!(
            "pubky://{}?dispatch=invite&code={}",
            pubky_dispatch_core::enc::pubky_id(&s.w.alice.public()),
            code.code
        )
    );
    assert!(s.w.dispatch.applied().iter().any(
        |op| matches!(&op.body().kind, OpKind::InviteCodePut(put) if put.code_hash == code.code_hash)
    ));
    assert_eq!(app.invite_codes().await.unwrap(), vec![code.clone()]);
    let list = app.allow_list().await.unwrap();
    assert_eq!(list.invite_codes.len(), 1);
    app.withdraw_invite_code(&code.code_hash).await.unwrap();
    assert!(app.invite_codes().await.unwrap().is_empty());
    // Withdrawn already: the Dispatch has none.
    let error = app.withdraw_invite_code(&code.code_hash).await.unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::NotFound));
}

#[tokio::test]
async fn test_admission_invite_code_refusals() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let error = app.register_invite_code(START + HOUR, 0).await.unwrap_err();
    assert!(matches!(error, AppError::Refused(Refusal::Usage(_))));
    let mut plain = s.join_with("phone", &[]).await;
    let error = plain
        .register_invite_code(START + HOUR, 1)
        .await
        .unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Usage(_))),
        "{error:?}"
    );
}

#[tokio::test]
async fn test_admission_connect_request_allowed_becomes_an_invite() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let carol = [21; 32];
    let dave = [22; 32];
    s.w.dispatch.push_connect(carol);
    s.w.dispatch.push_connect(dave);
    let list = app.connect_requests().await.unwrap();
    assert_eq!(list.requests.len(), 2);
    app.allow_connect(&carol).await.unwrap();
    assert_eq!(s.w.dispatch.connects(), vec![dave]);
    assert_eq!(s.reply_grants(&carol), 1);
    assert!(app.admits(&carol).await.unwrap());
    app.decline_connect(&dave).await.unwrap();
    assert!(s.w.dispatch.connects().is_empty());
    assert!(!app.admits(&dave).await.unwrap());
    let error = app.decline_connect(&dave).await.unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::NotFound));
}

#[tokio::test]
async fn test_admission_ask_to_connect_delivers_the_identity_first() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    assert!(app.ask_to_connect(&s.w.bob.public()).await.unwrap());
    assert_eq!(s.peer.lock().connects, vec![s.w.alice.public()]);
    assert_eq!(
        s.peer.routes(),
        vec!["POST connect", "PUT peers", "POST connect"]
    );
    // Where connect requests are off: refused.
    s.peer
        .fail_next("connect", ErrorCode::NotAdmitted, json!({}));
    let error = app.ask_to_connect(&s.w.bob.public()).await.unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::NotAdmitted));
}

#[tokio::test]
async fn test_admission_kept_peers_and_deny_list() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let carol = [21; 32];
    let dave = [22; 32];
    app.keep_peer(&carol).await.unwrap();
    app.deny(&dave).await.unwrap();
    let list = app.allow_list().await.unwrap();
    assert_eq!(list.kept_peers().collect::<Vec<_>>(), vec![carol]);
    assert_eq!(list.deny, vec![dave]);
    assert!(app.admits(&carol).await.unwrap());
    app.remove_kept_peer(&carol).await.unwrap();
    app.undeny(&dave).await.unwrap();
    let list = app.allow_list().await.unwrap();
    assert!(list.kept_peers().next().is_none() && list.deny.is_empty());
    assert!(!app.admits(&carol).await.unwrap());
    // Without lists.manage: refused before anything is sent.
    let mut plain = s.join_with("phone", &[Permission::ReplyAdd]).await;
    let error = plain.keep_peer(&carol).await.unwrap_err();
    assert!(matches!(error, AppError::Refused(Refusal::Usage(_))));
    let error = plain.allow_list().await.unwrap_err();
    assert!(matches!(error, AppError::Refused(Refusal::Usage(_))));
}

#[tokio::test]
async fn test_admission_either_reason_keeps_the_peer_across_a_signed_read() {
    use pubky_dispatch_core::admission::ReplyOrigin;

    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let peer = [21; 32];
    for remove_kept_first in [true, false] {
        app.invite(&peer).await.unwrap();
        app.keep_peer(&peer).await.unwrap();
        let listed = app.allow_list().await.unwrap();
        let [both] = listed.peers.as_slice() else {
            panic!("{listed:?}")
        };
        assert_eq!(both.pubky, peer);
        assert!(both.kept);
        assert_eq!(both.reply.unwrap().origin, ReplyOrigin::App(app.app_id()));
        if remove_kept_first {
            app.remove_kept_peer(&peer).await.unwrap();
        } else {
            app.remove_reply(&peer).await.unwrap();
        }
        let listed = app.allow_list().await.unwrap();
        let [remaining] = listed.peers.as_slice() else {
            panic!("{listed:?}")
        };
        assert_eq!(remaining.pubky, peer);
        assert_eq!(remaining.kept, !remove_kept_first);
        assert_eq!(
            remaining.reply,
            if remove_kept_first { both.reply } else { None }
        );
        assert!(app.admits(&peer).await.unwrap());
        if remove_kept_first {
            app.remove_reply(&peer).await.unwrap();
        } else {
            app.remove_kept_peer(&peer).await.unwrap();
        }
        assert!(app.allow_list().await.unwrap().peers.is_empty());
        assert!(!app.admits(&peer).await.unwrap());
    }
}

#[tokio::test]
async fn test_admission_list_changes_in_the_feed_are_followed() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let carol = [21; 32];
    wallet.invite(&carol).await.unwrap();
    phone.receive(None).await.unwrap();
    assert!(phone.admits(&carol).await.unwrap());
    wallet.remove_reply(&carol).await.unwrap();
    phone.receive(None).await.unwrap();
    assert!(!phone.admits(&carol).await.unwrap());
}

/// The reply grant a message added stays when the user removes its sender from the kept peers:
/// the sender is still admitted, and no kept peer any more. A deny overrides both.
#[tokio::test]
async fn test_admission_is_kept_peer_counts_no_reply_grant() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let bob = s.w.bob.public();
    let shop = s.peer.apps()[0].cert.app_id();
    app.keep_peer(&bob).await.unwrap();
    s.send_shop_note(shop, app.app_id(), "hello");
    app.receive_known(None).await.unwrap();
    assert_eq!(s.reply_grants(&bob), 1);
    assert!(app.is_kept_peer(&bob).await.unwrap());
    let both = [PeerReason::Kept, PeerReason::Reply];
    assert_eq!(app.allow_reasons(&bob).await.unwrap(), both);
    app.remove_kept_peer(&bob).await.unwrap();
    let asked = s.log().len();
    assert!(app.admits(&bob).await.unwrap());
    assert!(!app.is_kept_peer(&bob).await.unwrap());
    assert_eq!(app.allow_reasons(&bob).await.unwrap(), both[1..]);
    assert_eq!(s.log().len(), asked, "it is a question to the own copy");
    app.keep_peer(&bob).await.unwrap();
    app.deny(&bob).await.unwrap();
    assert!(!app.is_kept_peer(&bob).await.unwrap());
    let there = app.allow_list().await.unwrap().peers;
    let there: Vec<_> = there
        .iter()
        .map(|peer| (peer.kept, peer.reply.is_some()))
        .collect();
    let known = app.allow_reasons(&bob).await.unwrap();
    let known = both.map(|reason| known.contains(&reason));
    assert_eq!(there, [(known[0], known[1])], "a deny hides no entry");
    app.undeny(&bob).await.unwrap();
    assert!(app.is_kept_peer(&bob).await.unwrap());
}

/// The user may have removed a kept peer after the backup: it counts only once a list read
/// after the restore shows it (Dispatch spec 12.4 "Kept peers and reply grants").
#[tokio::test]
async fn test_admission_is_kept_peer_after_a_restore_waits_for_the_lists() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let (carol, dave) = ([21; 32], [22; 32]);
    app.keep_peer(&carol).await.unwrap();
    app.keep_peer(&dave).await.unwrap();
    let backup = app.backup().await.unwrap();
    app.remove_kept_peer(&dave).await.unwrap();
    drop(app);
    let mut restored = s.restore_fresh(&backup).await.unwrap();
    for peer in [&carol, &dave] {
        assert!(!restored.is_kept_peer(peer).await.unwrap());
        assert!(restored.allow_reasons(peer).await.unwrap().is_empty());
    }
    restored.receive_known(None).await.unwrap();
    assert!(restored.is_kept_peer(&carol).await.unwrap());
    assert!(!restored.is_kept_peer(&dave).await.unwrap());
    assert_eq!(
        restored.allow_reasons(&carol).await.unwrap(),
        [PeerReason::Kept]
    );
    assert!(restored.allow_reasons(&dave).await.unwrap().is_empty());
}

/// While a write has no answer, a read of the lists shows what they hold before it goes again.
#[tokio::test]
async fn test_admission_keeps_batches_tells_that_the_lists_can_still_change() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let carol = [21; 32];
    assert!(!app.keeps_batches().await.unwrap());
    s.w.dispatch.fail_next(Fault::Unanswered {
        path: "/ops".into(),
        after: 0,
    });
    app.keep_peer(&carol).await.unwrap_err();
    assert!(app.keeps_batches().await.unwrap());
    assert!(app.allow_list().await.unwrap().peers.is_empty());
    app.send_kept_batches().await.unwrap();
    assert!(!app.keeps_batches().await.unwrap());
    assert_eq!(app.allow_reasons(&carol).await.unwrap(), [PeerReason::Kept]);
}

#[tokio::test]
async fn test_send_acceptance_committed_before_the_follow_ups() {
    // The first commit after the append is answered: stopped right after it, the restart
    // sends nothing again.
    let appends = |s: &Setup| {
        s.peer
            .lock()
            .requests
            .iter()
            .filter(|(m, r)| m == "POST" && r == "inbox")
            .count()
    };
    let mut n = 1;
    let (s, inner, approval, queued) = loop {
        let s = Setup::new();
        let inner = Arc::new(MemoryStore::new());
        let fault = Arc::new(FaultStore::new(
            Arc::clone(&inner) as Arc<dyn StateStore>,
            StoreFault::StopAfter(n),
        ));
        let mut approval = None;
        let mut queued = None;
        let first = send_scenario(
            &s,
            Arc::clone(&fault) as Arc<dyn StateStore>,
            &mut approval,
            &mut queued,
        )
        .await;
        assert!(first.is_err(), "the scenario commits more than {n} times");
        if appends(&s) > 0 {
            break (s, inner, approval, queued);
        }
        n += 1;
    };
    let mut approval = approval;
    let mut queued = queued;
    let report = send_scenario(
        &s,
        Arc::clone(&inner) as Arc<dyn StateStore>,
        &mut approval,
        &mut queued,
    )
    .await
    .unwrap();
    assert!(report.queued.is_empty(), "{report:?}");
    assert_eq!(appends(&s), 1, "the commit after the append is {n}");
    let app = App::load(
        s.env_on(inner as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        app_keys("wallet").app_id_bytes(),
    )
    .await
    .unwrap();
    let msg_id = queued.unwrap();
    assert!(accepted(&app.delivery(&msg_id).await.unwrap().unwrap()));
    assert!(app.outbox_record(&msg_id).await.is_none());
}

/// A counterparty whose Pubky ID sorts before bob's, so it is met first.
fn before_bob(s: &Setup) -> [u8; 32] {
    let bob = pubky_dispatch_core::enc::pubky_id(&s.w.bob.public());
    (0..100)
        .map(|n| IdentityKey::from_secret(seed(&format!("peer/{n}/identity"))).public())
        .find(|pubky| pubky_dispatch_core::enc::pubky_id(pubky) < bob)
        .unwrap()
}

#[tokio::test]
async fn test_send_unreachable_peer_doesnt_hold_up_the_others() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("hello")).await.unwrap();
    // A counterparty written to recently, whose Dispatch can't be reached now.
    let other = before_bob(&s);
    let ns = crate::store::client_namespace(&app.app_id());
    let mut tx = crate::app::state::Tx::new(&ns);
    crate::app::directory::put_peer(
        &mut tx,
        &other,
        &crate::app::directory::PeerDispatch {
            known_version: Some(1),
            last_sent_ms: Some(s.w.clock.now_ms()),
        },
    )
    .unwrap();
    tx.commit(&StoreHandle::inline(
        Arc::clone(&s.w.store) as Arc<dyn StateStore>
    ))
    .await
    .unwrap();
    let doc = s.w.next_doc(|body| {
        body.removed.push(RemovedApp {
            app_id: [9; 16],
            distrust_from: START,
        })
    });
    assert!(matches!(
        app.refresh_identity().await.unwrap(),
        crate::app::IdentityRefresh::Newer { .. }
    ));
    app.flush_outbox().await.unwrap();
    assert_eq!(
        s.peer.lock().peers[&s.w.alice.public()].version(),
        doc.version()
    );
    // Only the Dispatch still owed is tried again.
    s.peer.lock().requests.clear();
    app.flush_outbox().await.unwrap();
    assert!(s.peer.routes().is_empty(), "{:?}", s.peer.routes());
}

/// A Dispatch that takes `ms` of the app's clock for each request and then fails to connect,
/// as a slow Dispatch that is down.
struct SlowDown {
    clock: Arc<crate::clock::TestClock>,
    ms: u64,
}

impl Transport for SlowDown {
    fn sleep(&self, ms: u64) -> crate::transport::BoxFuture<'static, ()> {
        Box::pin(Arc::clone(&self.clock).sleep(ms))
    }

    fn send(
        &self,
        _: crate::transport::Request,
    ) -> crate::transport::BoxFuture<
        '_,
        Result<crate::transport::Response, crate::error::TransportError>,
    > {
        Box::pin(async move {
            self.clock.advance_ms(self.ms);
            Err(crate::error::TransportError::Connect("down".into()))
        })
    }
}

/// A slow Dispatch that keeps failing, met first among those owed an app's removal, uses each
/// flush's budget: the healthy Dispatch behind it still gets the removal within two flushes.
#[tokio::test]
async fn test_send_slow_failing_peer_doesnt_starve_the_others() {
    const SLOW: &str = "https://slow.example";
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("hello")).await.unwrap();
    let bob = pubky_dispatch_core::enc::pubky_id(&s.w.bob.public());
    let slow_key = (0..100)
        .map(|n| identity(&format!("peer{n}")))
        .find(|key| pubky_dispatch_core::enc::pubky_id(&key.public()) < bob)
        .unwrap();
    let slow = slow_key.public();
    // Its identity.json is published, naming the slow Dispatch.
    let published = PeerDispatch::new(
        slow_key,
        SLOW,
        Arc::clone(&s.w.clock),
        Arc::clone(&s.w.homeserver),
    );
    published
        .add_app(
            "shop",
            &AppSpec::new(&["sample-a"]),
            &["sample.note"],
            false,
        )
        .unwrap();
    s.router.add(
        SLOW,
        Arc::new(SlowDown {
            clock: Arc::clone(&s.w.clock),
            ms: 25_000,
        }) as Arc<dyn Transport>,
    );
    let ns = crate::store::client_namespace(&app.app_id());
    let mut tx = crate::app::state::Tx::new(&ns);
    crate::app::directory::put_peer(
        &mut tx,
        &slow,
        &crate::app::directory::PeerDispatch {
            known_version: Some(1),
            last_sent_ms: Some(s.w.clock.now_ms()),
        },
    )
    .unwrap();
    tx.commit(&StoreHandle::inline(
        Arc::clone(&s.w.store) as Arc<dyn StateStore>
    ))
    .await
    .unwrap();
    let doc = s.w.next_doc(|body| {
        body.removed.push(RemovedApp {
            app_id: [9; 16],
            distrust_from: START,
        })
    });
    app.refresh_identity().await.unwrap();
    let bob_has_it = || {
        s.peer
            .lock()
            .peers
            .get(&s.w.alice.public())
            .is_some_and(|held| held.version() == doc.version())
    };
    for _ in 0..2 {
        app.flush_outbox().await.unwrap();
        if bob_has_it() {
            break;
        }
    }
    assert!(bob_has_it(), "the healthy Dispatch has the removal");
}

#[test]
fn test_push_setting_debug_hides_the_handles() {
    let setting = crate::client::answers::PushSetting {
        relay_url: "https://relay.example".into(),
        handles: vec!["secret-handle".into()],
        push_key: Some([1; 32]),
        replaces: None,
    };
    let text = format!("{setting:?}");
    assert!(!text.contains("secret"), "{text}");
    assert!(text.contains("handles: 1"), "{text}");
}

/// Two slow Dispatches that keep failing, met first among those owed an app's removal: the
/// healthy Dispatch behind them gets it within one loop "flush while more" of the host.
#[tokio::test]
async fn test_send_two_slow_failing_peers_dont_starve_the_others() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("hello")).await.unwrap();
    let bob = pubky_dispatch_core::enc::pubky_id(&s.w.bob.public());
    let slow: Vec<_> = (0..300)
        .map(|n| identity(&format!("peer{n}")))
        .filter(|key| pubky_dispatch_core::enc::pubky_id(&key.public()) < bob)
        .take(2)
        .collect();
    assert_eq!(slow.len(), 2);
    let ns = crate::store::client_namespace(&app.app_id());
    for (n, key) in slow.into_iter().enumerate() {
        let origin = format!("https://slow{n}.example");
        let pubky = key.public();
        let published = PeerDispatch::new(
            key,
            &origin,
            Arc::clone(&s.w.clock),
            Arc::clone(&s.w.homeserver),
        );
        published
            .add_app(
                "shop",
                &AppSpec::new(&["sample-a"]),
                &["sample.note"],
                false,
            )
            .unwrap();
        s.router.add(
            &origin,
            Arc::new(SlowDown {
                clock: Arc::clone(&s.w.clock),
                ms: 25_000,
            }) as Arc<dyn Transport>,
        );
        let mut tx = crate::app::state::Tx::new(&ns);
        crate::app::directory::put_peer(
            &mut tx,
            &pubky,
            &crate::app::directory::PeerDispatch {
                known_version: Some(1),
                last_sent_ms: Some(s.w.clock.now_ms()),
            },
        )
        .unwrap();
        tx.commit(&StoreHandle::inline(
            Arc::clone(&s.w.store) as Arc<dyn StateStore>
        ))
        .await
        .unwrap();
    }
    let doc = s.w.next_doc(|body| {
        body.removed.push(RemovedApp {
            app_id: [9; 16],
            distrust_from: START,
        })
    });
    app.refresh_identity().await.unwrap();
    app.flush_outbox().await.unwrap();
    let held = s.peer.lock().peers.get(&s.w.alice.public()).cloned();
    assert!(
        held.is_some_and(|held| held.version() == doc.version()),
        "the healthy Dispatch has the removal"
    );
}
