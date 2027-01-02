//! Kept batches and receiving: refusals, retries, crashes and directory reads.

use pubky_dispatch_core::claims::{Basis, ClaimStatus};
use pubky_dispatch_core::envelope::parse_header;

use super::*;

#[tokio::test]
async fn test_receive_feed_outage_allows_read_only_calls() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive(None).await.unwrap();
    let read = app.begin_display_read().await.unwrap();
    let response = s.env().transport.send(read.request()).await.unwrap();
    let receipt = read.receipt(Some(response), s.w.clock.now_ms());
    assert!(app.finish_display_read(&receipt).await.unwrap());
    s.router.limit_feeds(0);

    for _ in 0..2 {
        assert!(matches!(
            app.receive(None).await,
            Err(AppError::Transport(TransportError::Connect(_)))
        ));
        assert!(app.needs_reload());
        let requests = s.log();
        app.sign_message(s.note("draft")).unwrap();
        assert!(matches!(
            app.display_preview(&receipt).await,
            Err(AppError::Refused(Refusal::NotNow(reason))) if reason == "the display read is no longer pending"
        ));
        assert_eq!(s.log(), requests);
        assert!(matches!(
            app.peek().await,
            Err(AppError::Transport(TransportError::Connect(_)))
        ));
    }
}

async fn receive_across_change(superseded: bool) {
    use super::feed_wait::received;
    use crate::app::state::{Cursor, key};
    use pubky_dispatch_core::http::{NoticeReason, RecoveryNotice};

    let s = Setup::new();
    let phone = s.join("phone").await;
    let mut app = s.join("tablet").await;
    app.receive(None).await.unwrap();
    let saved = app.cursor();
    let (seq, message) = super::flows::notice(&s.w, &phone, app.app_id(), "first");
    let key = format!("notes/{}", message.msg_id);
    let reader = app.reader();
    let read = read_to_keys(&s, &mut app);
    assert_eq!(s.protocol.sample.received.lock().unwrap()[0].0, seq);
    let cursor: Cursor = reader.get(key::CURSOR).await.unwrap().unwrap();
    assert_eq!(cursor.seq, saved.seq);
    let report = if superseded {
        // A later head sends the app to the published document (wire 7.1).
        change_the_key_in_place(&s);
        s.w.dispatch.lock().tip.generation = 2;
        let report = read.await.unwrap();
        assert_eq!(report.cursor.generation, 2);
        report
    } else {
        let notice = RecoveryNotice {
            generation: 1,
            reason: NoticeReason::Behind,
            permanent: false,
        };
        s.w.dispatch.fail_next(Fault::Error {
            path: "/keys".into(),
            code: ErrorCode::RecoveryRequired,
            current: notice.to_current(),
        });
        let stopped = read.await.unwrap();
        assert!(stopped.stopped);
        assert_eq!(stopped.cursor, saved);
        assert!(app.recovery_required().is_some());
        assert!(received(&stopped.events).is_empty());
        assert_eq!(
            app.protocol_get("sample", key.as_bytes()).await.unwrap(),
            None
        );
        app.receive(None).await.unwrap()
    };
    assert_eq!(received(&report.events), [seq]);
    assert_eq!(
        app.protocol_get("sample", key.as_bytes()).await.unwrap(),
        Some(b"first".to_vec())
    );
    assert!(received(&app.receive(None).await.unwrap().events).is_empty());
}

#[tokio::test]
async fn test_receive_recovery_notice_keeps_the_unsaved_entry() {
    receive_across_change(false).await;
}

#[tokio::test]
async fn test_receive_superseded_generation_keeps_the_unsaved_entry() {
    receive_across_change(true).await;
}

#[tokio::test]
async fn test_receive_transport_failure_allows_pending_display_preview() {
    use super::providers::{freeze_for, next_key};

    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive(None).await.unwrap();
    // The move's upload uses the next provider. The display read reserves the current one.
    s.w.dispatch
        .freeze(&freeze_for(&s.w, &next_key(), 2))
        .unwrap();
    assert!(matches!(
        app.check_for_move().await,
        Err(AppError::Transport(TransportError::Connect(_)))
    ));
    let read = app.begin_display_read().await.unwrap();
    let response = s.env().transport.send(read.request()).await.unwrap();
    let receipt = read.receipt(Some(response), s.w.clock.now_ms());
    s.router.remove(ORIGIN);

    for _ in 0..2 {
        assert!(matches!(
            app.receive(None).await,
            Err(AppError::Transport(TransportError::Connect(_)))
        ));
        let requests = s.log();
        assert!(app.display_preview(&receipt).await.unwrap().chain_verified);
        assert_eq!(s.log(), requests);
    }
}

// -------------------------------------------------------------------------------------
// Batches

#[tokio::test]
async fn test_batch_carries_the_deferred_cursor_move() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let me = app.app_id();
    // A note whose body fails check 10: dropped, the cursor move deferred.
    let (seq, _) =
        s.w.dispatch
            .send(
                &s.w.bob,
                &s.w.bob_keys,
                &s.w.bob_cert,
                "sample.note",
                json!({ "nothing": 1 }),
                &[me],
            )
            .unwrap();
    app.receive_and_look_up(None).await.unwrap();
    assert!(app.cursor().seq >= seq);
    assert!(s.w.dispatch.app(&me).cursor < seq);
    app.submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
        .await
        .unwrap();
    assert!(s.w.dispatch.app(&me).cursor >= seq);
}

#[tokio::test]
async fn test_batch_sent_again_never_takes_the_service_cursor_back() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let me = app.app_id();
    let dropped = |s: &Setup| {
        s.w.dispatch
            .send(
                &s.w.bob,
                &s.w.bob_keys,
                &s.w.bob_cert,
                "sample.note",
                json!({ "nothing": 1 }),
                &[me],
            )
            .unwrap()
    };
    // A dropped note defers the cursor move; the next batch carries it, but the service
    // is unavailable, so the batch is kept with that cursor move.
    let (first, _) = dropped(&s);
    app.receive_and_look_up(None).await.unwrap();
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Unavailable,
        current: json!(null),
    });
    assert!(
        app.submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
            .await
            .is_err()
    );
    // The cursor moves on past a later note, on its own.
    let (second, _) = dropped(&s);
    app.receive_and_look_up(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.app(&me).cursor >= second && second > first);
    // The kept batch goes again with its signed operations, but not its stale cursor move.
    app.submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [8; 32] }))
        .await
        .unwrap();
    assert!(s.w.dispatch.app(&me).cursor >= second);
}

#[tokio::test]
async fn test_batch_of_eight_has_no_room_for_the_cursor_and_nine_is_refused() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let me = app.app_id();
    let (seq, _) =
        s.w.dispatch
            .send(
                &s.w.bob,
                &s.w.bob_keys,
                &s.w.bob_cert,
                "sample.note",
                json!({ "nothing": 1 }),
                &[me],
            )
            .unwrap();
    app.receive(None).await.unwrap();
    let mut eight = OpBatch::new();
    for n in 0..8u8 {
        eight = eight.op(OpKind::DenyPut { pubky: [n; 32] });
    }
    app.submit_batch(eight.clone()).await.unwrap();
    assert!(s.w.dispatch.app(&me).cursor < seq);
    let nine = eight.op(OpKind::DenyPut { pubky: [9; 32] });
    let error = app.submit_batch(nine).await.unwrap_err();
    assert!(matches!(error, AppError::Refused(Refusal::Usage(_))));
}

/// Join, write a record, attempt a claim and settle it; what is done is read from the
/// app's state, so a restart goes on from there.
async fn shared_scenario(
    s: &Setup,
    store: Arc<dyn StateStore>,
    approval: &mut Option<JoinRequest>,
) -> Result<(), AppError> {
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
    app.flush_outbox().await?;
    let target = s.target("n1");
    let key = app.record_key(&target)?;
    if app.shared_record(&key).await?.is_none() {
        app.put_record(&target, &value(&["a"]), vec![]).await?;
    }
    let view = app.claim_evidence(&CLAIM).await?.map(|e| e.view);
    if view.is_none() {
        app.write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await?;
    }
    let view = app.claim_evidence(&CLAIM).await?.map(|e| e.view);
    if view.is_some_and(|v| v.status != ClaimStatus::Settled) {
        app.write_claim(
            ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None)?,
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn test_records_and_claims_crash_at_each_commit_point_apply_once() {
    let commits = {
        let s = Setup::new();
        let counting = Arc::new(FaultStore::new(
            Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
            StoreFault::None,
        ));
        shared_scenario(&s, Arc::clone(&counting) as Arc<dyn StateStore>, &mut None)
            .await
            .unwrap();
        counting.commits()
    };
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
            let first =
                shared_scenario(&s, Arc::clone(&fault) as Arc<dyn StateStore>, &mut approval).await;
            assert!(fault.stopped() && first.is_err(), "commit {n} of {commits}");
            shared_scenario(&s, Arc::clone(&inner) as Arc<dyn StateStore>, &mut approval)
                .await
                .unwrap_or_else(|e| panic!("restart after commit {n} ({stop_after}): {e}"));
            let applied = s.w.dispatch.applied();
            let puts = applied
                .iter()
                .filter(|op| matches!(op.body().kind, OpKind::RecordPut(_)))
                .count();
            let entries = applied
                .iter()
                .filter(|op| matches!(op.body().kind, OpKind::Claim(_)))
                .count();
            assert_eq!(puts, 1, "commit {n} ({stop_after})");
            assert_eq!(entries, 2, "commit {n} ({stop_after})");
            assert!(
                s.w.dispatch.claim(&CLAIM).is_some_and(|c| c.settled),
                "commit {n} ({stop_after})"
            );
        }
    }
}

// -------------------------------------------------------------------------------------
// Kept batches, acceptance, peers, directories and listings

fn denied(s: &Setup, pubky: [u8; 32]) -> usize {
    s.w.dispatch
        .applied()
        .iter()
        .filter(|op| matches!(op.body().kind, OpKind::DenyPut { pubky: p } if p == pubky))
        .count()
}

/// Whether `events` holds [`AppEvent::KeptBatchesWaiting`] for `kept` batches and `code`.
fn kept_waiting(events: &[AppEvent], kept: u64, code: Option<ErrorCode>) -> bool {
    let code = code.map(|code| code.as_str().to_owned());
    events.iter().any(|event| {
        matches!(event, AppEvent::KeptBatchesWaiting { kept: k, code: c } if *k == kept && *c == code)
    })
}

/// Keep a batch whose answer was lost: the Dispatch applied it.
async fn keep_lost_batch(s: &Setup, app: &mut App, pubky: [u8; 32]) {
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    let error = app
        .submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky }))
        .await
        .unwrap_err();
    assert!(error.kept_batch().is_some(), "{error:?}");
}

/// A kept batch waits out the `retry_after` of a `429`, also of one given before the batch was
/// read, and each read meanwhile names the code (Dispatch wire 7.1, 7.6).
#[tokio::test]
async fn test_receive_waits_out_the_retry_after_of_a_kept_batch() {
    for unread in [false, true] {
        waits_out_the_retry_after(unread).await;
    }
}

async fn waits_out_the_retry_after(unread: bool) {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    keep_lost_batch(&s, &mut app, [9; 32]).await;
    let (path, code) = ("ops".to_owned(), ErrorCode::RateLimited);
    s.w.dispatch.fail_next(if unread {
        Fault::BeforeTheBody { path, code }
    } else {
        Fault::Error {
            path,
            code,
            current: json!(null),
        }
    });
    let report = app.receive(None).await.unwrap();
    let limited = Some(ErrorCode::RateLimited);
    assert!(
        kept_waiting(&report.events, 1, limited),
        "{:?}",
        report.events
    );
    // Inside the `retry_after`: the read sends nothing again, and says why.
    let retry_ms = crate::testing::SCRIPTED_RETRY_AFTER_S * 1000;
    s.w.clock.advance_ms(retry_ms - 1_000);
    let report = app.receive(None).await.unwrap();
    assert!(
        kept_waiting(&report.events, 1, limited),
        "{:?}",
        report.events
    );
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    // Nor does the call that sends the kept batches alone.
    let sent = s.router.log().len();
    let left = app.send_kept_batches().await.unwrap();
    assert_eq!(left, crate::app::KeptBatchesLeft::Unsent);
    assert_eq!(s.router.log().len(), sent, "unread {unread}");
    // Once it passed, the next read sends it, and its original proof settles it.
    s.w.clock.advance_ms(1_000);
    let report = app.receive(None).await.unwrap();
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert!(
        !report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::KeptBatchesWaiting { .. })),
        "{:?}",
        report.events
    );
    assert_eq!(denied(&s, [9; 32]), 1);
}

fn unknown_code(path: &str, status: u16, retry_after: Option<u64>) -> Fault {
    Fault::UnknownCode {
        path: path.into(),
        status,
        code: "teapot".into(),
        retry_after,
    }
}

fn waiting_on_teapot(events: &[AppEvent]) -> bool {
    events.iter().any(|event| {
        matches!(event, AppEvent::KeptBatchesWaiting { kept: 1, code: Some(code) } if code == "teapot")
    })
}

/// A batch refused with an unknown code stays kept on its first send and on every repeat,
/// whatever the status: the same bytes go again and are applied once (Dispatch wire 7.6).
#[tokio::test]
async fn test_batch_unknown_code_stays_kept_and_goes_again() {
    for status in [400, 403, 409, 408, 425, 429, 500, 503] {
        let s = Setup::new();
        let mut app = s.join("wallet").await;
        s.w.dispatch.fail_next(unknown_code("ops", status, None));
        let error = app
            .submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
            .await
            .unwrap_err();
        assert!(error.kept_batch().is_some(), "{status}: {error:?}");
        assert_eq!(error.code_text(), Some("teapot"), "{status}: {error:?}");
        assert_eq!(denied(&s, [9; 32]), 0, "{status}");
        s.w.dispatch.fail_next(unknown_code("ops", status, None));
        let report = app.receive(None).await.unwrap();
        assert!(
            waiting_on_teapot(&report.events),
            "{status}: {:?}",
            report.events
        );
        assert_eq!(app.kept_batches().await.unwrap().len(), 1, "{status}");
        app.receive(None).await.unwrap();
        assert!(app.kept_batches().await.unwrap().is_empty(), "{status}");
        assert_eq!(denied(&s, [9; 32]), 1, "{status}");
    }
}

/// An unknown code that asks to try again later, with a `retry_after`, is waited out as
/// `rate_limited` is, and each read meanwhile gives its code. A refusal is not: its
/// `retry_after` holds nothing back (Dispatch wire 7.6).
#[tokio::test]
async fn test_receive_waits_out_the_retry_after_of_an_unknown_code() {
    for (status, waits) in [
        (403, false),
        (408, true),
        (425, true),
        (429, true),
        (503, true),
    ] {
        let s = Setup::new();
        let mut app = s.join("wallet").await;
        keep_lost_batch(&s, &mut app, [9; 32]).await;
        s.w.dispatch
            .fail_next(unknown_code("ops", status, Some(60)));
        let report = app.receive(None).await.unwrap();
        assert!(waiting_on_teapot(&report.events), "{:?}", report.events);
        s.w.clock.advance_ms(59_000);
        let report = app.receive(None).await.unwrap();
        assert_eq!(waiting_on_teapot(&report.events), waits, "{status}");
        let kept = app.kept_batches().await.unwrap().len();
        assert_eq!(kept, usize::from(waits), "{status}");
        s.w.clock.advance_ms(1_000);
        app.receive(None).await.unwrap();
        assert!(app.kept_batches().await.unwrap().is_empty(), "{status}");
    }
}

/// A refusal about the caller, such as `403 cert_expired`, comes when a request is
/// authenticated, so every request of the read is refused, the kept batch's resend and the
/// feed alike: the read fails, and the batch stays kept until the app's requests are
/// accepted again.
#[tokio::test]
async fn test_receive_refused_about_the_caller_fails_and_keeps_the_batch() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    keep_lost_batch(&s, &mut app, [9; 32]).await;
    for _ in 0..8 {
        s.w.dispatch.fail_next(Fault::Error {
            path: "/v1/".into(),
            code: ErrorCode::CertExpired,
            current: json!({}),
        });
    }
    let error = app.receive(None).await.unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::CertExpired), "{error:?}");
    s.w.dispatch.lock().faults.clear();
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    let report = app.receive(None).await.unwrap();
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert!(
        !report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::KeptBatchesWaiting { .. })),
        "{:?}",
        report.events
    );
}

/// A write that failed on the device keeps that error, also when its kept batch can't be read
/// either.
#[tokio::test]
async fn test_batch_local_failure_stays_the_error_of_a_kept_batch_that_doesnt_read() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let mut tx = app.tx().unwrap();
    let id = pubky_dispatch_core::enc::b64(&[7; 16]);
    tx.put(&format!("opq/{id}"), &json!("not a batch")).unwrap();
    app.commit(tx).await.unwrap();
    let failed = AppError::Kept {
        batch_id: [7; 16],
        error: Box::new(AppError::Store(crate::error::StoreError::Full)),
    };
    let error = crate::app::batch::forget_unapplied(failed, &mut app.commit_writer())
        .await
        .unwrap();
    assert_eq!(error.kept_batch(), Some([7; 16]));
    assert!(
        matches!(
            error.unkept(),
            AppError::Store(crate::error::StoreError::Full)
        ),
        "{error:?}"
    );
}

/// A kept batch whose record doesn't read fails every read, as it fails every write:
/// corruption doesn't pass silently.
#[tokio::test]
async fn test_receive_with_a_kept_batch_that_doesnt_read_fails() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let mut tx = app.tx().unwrap();
    let id = pubky_dispatch_core::enc::b64(&[7; 16]);
    tx.put(&format!("opq/{id}"), &json!("not a batch")).unwrap();
    app.commit(tx).await.unwrap();
    for _ in 0..2 {
        let error = app.receive(None).await.unwrap_err();
        assert!(
            matches!(error, AppError::Store(crate::error::StoreError::Corrupt)),
            "{error:?}"
        );
    }
    let error = app
        .submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
        .await
        .unwrap_err();
    assert!(
        matches!(error, AppError::Store(crate::error::StoreError::Corrupt)),
        "{error:?}"
    );
}

/// A read whose kept batch can't be sent goes on to its feed; when the feed fails too, the
/// read fails, and the wait it met is in no later read's report.
#[tokio::test]
async fn test_receive_that_fails_reports_its_kept_batch_waiting_in_no_later_read() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    keep_lost_batch(&s, &mut app, [9; 32]).await;
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    // The kept batch's send first takes a fresh service time, a feed read of one item,
    // which passes; the read's page then fails.
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "feed".into(),
        after: 1,
    });
    assert!(app.receive(None).await.is_err());
    s.w.dispatch.lock().faults.clear();
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    // The next read settles the batch: nothing waits.
    let report = app.receive(None).await.unwrap();
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert!(
        !report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::KeptBatchesWaiting { .. })),
        "{:?}",
        report.events
    );
}

/// Every way a write's own batch fails once it is kept, at the service time read before its
/// first send or at its send: the error says [`AppError::Kept`] exactly when the batch is
/// still kept, and the batch is kept or dropped as each answer tells (Dispatch wire 6.4).
#[tokio::test]
async fn test_batch_error_says_kept_exactly_when_the_batch_stays() {
    let error_at = |path: &str, code: ErrorCode| Fault::Error {
        path: path.into(),
        code,
        current: json!(null),
    };
    let unreachable = |path: &str| Fault::Unreachable {
        path: path.into(),
        after: 0,
    };
    let cases = [
        // The service time read before the first send: never sent, so kept.
        (
            "time read 403 cert_expired",
            error_at("feed", ErrorCode::CertExpired),
            true,
        ),
        (
            "time read 401 bad_signature",
            error_at("feed", ErrorCode::BadSignature),
            true,
        ),
        (
            "time read 403 not_current",
            error_at("feed", ErrorCode::NotCurrent),
            true,
        ),
        (
            "time read 429",
            error_at("feed", ErrorCode::RateLimited),
            true,
        ),
        (
            "time read 503",
            error_at("feed", ErrorCode::Unavailable),
            true,
        ),
        ("time read network", unreachable("feed"), true),
        // The send, refused at authentication: never applied, dropped.
        (
            "401 bad_signature",
            error_at("ops", ErrorCode::BadSignature),
            false,
        ),
        (
            "403 cert_expired",
            error_at("ops", ErrorCode::CertExpired),
            false,
        ),
        (
            "403 not_current",
            error_at("ops", ErrorCode::NotCurrent),
            false,
        ),
        // Refused for good at or after the lookup: dropped.
        ("409 conflict", error_at("ops", ErrorCode::Conflict), false),
        ("400", error_at("ops", ErrorCode::BadRequest), false),
        // Anything that may pass with the same bytes later: kept.
        (
            "401 stale_timestamp",
            error_at("ops", ErrorCode::StaleTimestamp),
            true,
        ),
        (
            "409 identity_needed",
            error_at("ops", ErrorCode::IdentityNeeded),
            true,
        ),
        ("410 moved", error_at("ops", ErrorCode::Moved), true),
        ("429", error_at("ops", ErrorCode::RateLimited), true),
        ("503", error_at("ops", ErrorCode::Unavailable), true),
        ("503 staged", error_at("ops", ErrorCode::Staged), true),
        ("network", unreachable("ops"), true),
        (
            "answer lost",
            Fault::LoseAnswer { path: "ops".into() },
            true,
        ),
        (
            "answer that doesn't read",
            Fault::LeaveOut {
                path: "ops".into(),
                member: "proofs".into(),
            },
            true,
        ),
    ];
    for (name, fault, stays) in cases {
        // Sent alone, and as one of those that go at the same time.
        for at_once in [false, true] {
            let s = Setup::new();
            let mut app = s.join("wallet").await;
            // A first send reads the service time only when the one held is over a day old.
            if name.starts_with("time read") {
                s.w.clock
                    .advance_ms(crate::app::provider::RECENT_SERVICE_TIME_MS + 1);
            }
            s.w.dispatch.fail_next(fault.clone());
            let batch = OpBatch::new().op(OpKind::AllowPut {
                pubky: [9; 32],
                reason: PeerReason::Kept,
            });
            let answer = if at_once {
                let answers = app.submit_at_once(vec![batch]).await.unwrap();
                answers.into_iter().next().unwrap()
            } else {
                app.submit_batch(batch).await
            };
            let error = answer.unwrap_err();
            let kept = app.kept_batches().await.unwrap();
            let case = format!("{name}, at once {at_once}: {error:?}");
            assert_eq!(kept.len(), usize::from(stays), "{case}");
            assert_eq!(
                error.kept_batch(),
                kept.first().map(|(id, _)| *id),
                "{case}"
            );
        }
    }
}

/// An alarm raised once the write's own batch is kept, here by a service time that goes
/// back (Dispatch spec 10.1): the app stops, the batch stays kept, and the error says so
/// with the alarm inside.
#[tokio::test]
async fn test_batch_kept_when_an_alarm_stops_the_write_says_so() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive(None).await.unwrap();
    s.w.clock.set_ms(s.w.clock.now_ms() - 60_000);
    let error = app
        .submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
        .await
        .unwrap_err();
    assert!(matches!(error.unkept(), AppError::Alarm(_)), "{error:?}");
    let kept = app.kept_batches().await.unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(error.kept_batch(), Some(kept[0].0), "{error:?}");
}

/// The reply grant a send owes goes in a kept batch of its own; an alarm that stops
/// it is the app's own failure, kept batch or not, and fails the send rather than queueing
/// the message for another try.
#[tokio::test]
async fn test_send_stopped_by_an_alarm_in_its_kept_reply_grant_fails() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive(None).await.unwrap();
    s.w.clock.set_ms(s.w.clock.now_ms() - 60_000);
    let error = app.send(s.note("one")).await.unwrap_err();
    assert!(matches!(error.unkept(), AppError::Alarm(_)), "{error:?}");
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
}

#[tokio::test]
async fn test_batch_kept_on_a_retryable_refusal_and_sent_again() {
    for code in [
        ErrorCode::Unavailable,
        ErrorCode::RateLimited,
        ErrorCode::StaleTimestamp,
    ] {
        let s = Setup::new();
        let mut app = s.join("wallet").await;
        s.w.dispatch.fail_next(Fault::Error {
            path: "ops".into(),
            code,
            current: json!(null),
        });
        let error = app
            .submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), Some(code));
        assert_eq!(denied(&s, [9; 32]), 0);
        // The next write sends the kept batch first, the same bytes, then its own.
        app.submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [8; 32] }))
            .await
            .unwrap();
        assert_eq!(denied(&s, [9; 32]), 1, "{code}");
        assert_eq!(denied(&s, [8; 32]), 1, "{code}");
        let events = app.take_events();
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, AppEvent::BatchRefused { .. })),
            "{code}: {events:?}"
        );
    }
}

#[tokio::test]
async fn test_batch_kept_and_refused_for_good_later_is_reported() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Unavailable,
        current: json!(null),
    });
    assert!(
        app.submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
            .await
            .is_err()
    );
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::PermissionMissing,
        current: json!(null),
    });
    app.submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [8; 32] }))
        .await
        .unwrap();
    let events = app.take_events();
    assert!(
        events.iter().any(
            |e| matches!(e, AppEvent::BatchRefused { code, .. } if code == "permission_missing")
        ),
        "{events:?}"
    );
    assert_eq!(denied(&s, [9; 32]), 0);
    assert_eq!(denied(&s, [8; 32]), 1);
    // Dropped: not sent again.
    app.flush_outbox().await.unwrap();
    assert_eq!(denied(&s, [9; 32]), 0);
    // A duty event: a load delivers it again until it is acknowledged.
    let mut loaded = s.load(app.app_id()).await.unwrap();
    let again = loaded.take_events();
    assert!(
        again.iter().any(|e| e.is_duty()
            && matches!(e, AppEvent::BatchRefused { code, .. } if code == "permission_missing")),
        "{again:?}"
    );
}

#[tokio::test]
async fn test_batch_refused_for_good_is_the_callers_error_and_not_kept() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::PermissionMissing,
        current: json!(null),
    });
    let error = app
        .submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::PermissionMissing));
    app.flush_outbox().await.unwrap();
    assert_eq!(denied(&s, [9; 32]), 0);
}

#[tokio::test]
async fn test_directory_floor_only_rises_within_one_answer() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("one")).await.unwrap();
    s.peer.rotate(0).unwrap();
    let (app_id, older, newer) = {
        let inner = s.peer.lock();
        (
            inner.apps[0].cert.app_id(),
            inner.apps[0].receive_keys[0].1.clone(),
            inner.apps[0].receive_keys[1].1.clone(),
        )
    };
    let id = pubky_dispatch_core::enc::zbase32_encode(&app_id);
    s.peer.fail_next(
        "inbox",
        ErrorCode::StaleKey,
        json!({ "receive_keys": [ { "app_id": id, "record": newer },
                                  { "app_id": id, "record": older } ],
                "not_current": [], "unknown_kids": [], "added_apps": [], "apps_version": 1 }),
    );
    s.peer.lock().requests.clear();
    let (_, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    let inner = s.peer.lock();
    let current = inner.apps[0].receive_keys[1].0.kid;
    let last = &inner.inbox.last().unwrap().envelope;
    assert_eq!(
        parse_header(last).unwrap().kids().collect::<Vec<_>>(),
        vec![current]
    );
    // Refused once by the script, then sealed to the newer key and taken.
    let appends = inner
        .requests
        .iter()
        .filter(|(m, r)| m == "POST" && r == "inbox")
        .count();
    assert_eq!(appends, 2);
}

#[tokio::test]
async fn test_directory_bad_app_is_skipped_and_the_others_used() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let till = s
        .peer
        .add_app("till", &AppSpec::new(&["sample-a"]), &["sample.note"], true)
        .unwrap();
    {
        let mut inner = s.peer.lock();
        // Till's entry carries the shop's record: it doesn't verify for its App ID.
        inner.apps[1].record = inner.apps[0].record.clone();
    }
    let (msg_id, delivery) = app.send(s.note("hello")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    assert_eq!(s.peer.received(), vec![msg_id]);
    let events = app.take_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::UnreachableApp { app_id, .. } if *app_id == till)),
        "{events:?}"
    );
    let inner = s.peer.lock();
    let last = &inner.inbox.last().unwrap().envelope;
    assert_eq!(parse_header(last).unwrap().kids().count(), 1);
}

/// Dispatch spec 6.4: a write that can't tell from the store whether an earlier one may go
/// goes nowhere itself. Whichever read of a provider loss's record fails, the last of a block
/// and an unblock stands once the call is made again.
#[tokio::test]
async fn test_write_whose_kept_batch_meets_a_store_failure_never_overtakes_it() {
    let peer = [22; 32];
    for blocks_last in [false, true] {
        for after in 0.. {
            let s = Setup::new();
            let (mut app, store) = join_with_faults(&s).await;
            if blocks_last {
                app.deny(&peer).await.unwrap();
            }
            let change = async |app: &mut App, blocks: bool| {
                if blocks {
                    app.deny(&peer).await
                } else {
                    app.undeny(&peer).await
                }
            };
            // The first change isn't answered, and was never applied: it is kept.
            s.w.dispatch.fail_next(Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            });
            let first = change(&mut app, !blocks_last).await.unwrap_err();
            assert!(first.kept_batch().is_some(), "{first:?}");

            store.fail_get(crate::app::recovery::keys::LOSS.as_bytes(), after);
            let answer = change(&mut app, blocks_last).await;
            let was_never_met = store.withdraw_failing_get();
            if let Err(error) = answer {
                let unavailable = AppError::Store(StoreError::Unavailable);
                assert_eq!(error.unkept(), &unavailable, "read {after}");
                change(&mut app, blocks_last).await.unwrap();
            }
            read_on(&mut app).await;
            assert!(app.kept_batches().await.unwrap().is_empty());
            let is_denied = app.allow_list().await.unwrap().deny.contains(&peer);
            assert_eq!(is_denied, blocks_last, "read {after}");
            if was_never_met {
                assert!(after > 1, "the checks before both batches were failed");
                break;
            }
        }
    }
}

/// Fail the save of a protocol's position in a read, then the read of it in the next call.
async fn fail_a_save_and_its_reload(app: &mut App, store: &FaultStore) {
    use crate::app::order::TOLD_PREFIX;
    let unavailable = AppError::Store(StoreError::Unavailable);
    store.fail_put_once(TOLD_PREFIX.as_bytes());
    assert_eq!(app.receive(None).await.unwrap_err(), unavailable);
    store.fail_scan(TOLD_PREFIX.as_bytes(), 0);
    assert_eq!(app.receive(None).await.unwrap_err(), unavailable);
}

/// Dispatch spec 8.3: after a failed save, a protocol's position is the one the store holds,
/// also when the first try to load it fails.
#[tokio::test]
async fn test_receive_position_after_a_failed_save_and_reload_is_the_stored_one() {
    let s = Setup::new();
    let (mut app, store) = join_with_faults(&s).await;
    let stored = app.told("sample");
    let seq =
        s.w.dispatch
            .push_unreadable(s.w.bob.public(), s.w.clock.now_ms());
    assert!(seq > stored.1);
    fail_a_save_and_its_reload(&mut app, &store).await;
    // A call that reads no feed loads it.
    app.pending_duty_events().await.unwrap();
    assert_eq!(app.told("sample"), stored);
    app.receive(None).await.unwrap();
    assert_eq!(app.told("sample").1, seq);
}

/// A backup holds no protocol's position, so a position that doesn't read stops the reads and
/// not the backup, also where that first reads the app's state again.
#[tokio::test]
async fn test_backup_of_an_app_whose_position_does_not_read() {
    let s = Setup::new();
    let (mut app, store) = join_with_faults(&s).await;
    let id = app.app_id();
    let mut tx = app.tx().unwrap();
    let position = format!("{}sample", crate::app::order::TOLD_PREFIX);
    tx.put(&position, &json!("not a position")).unwrap();
    app.commit(tx).await.unwrap();
    drop((app, store));
    for interrupted in [false, true] {
        let mut app = s.load(id).await.unwrap();
        if interrupted {
            drop(app.guard_step());
        }
        app.backup().await.unwrap();
        assert!(!app.needs_reload());
        assert_eq!(
            app.receive(None).await.unwrap_err(),
            AppError::Store(StoreError::Corrupt)
        );
    }
}

/// Dispatch spec 8.2, 8.3: a failed save followed by a failed reload hands a message to the
/// protocol once, and makes the listing a `missed` item owes before the message behind it.
#[tokio::test]
async fn test_receive_failed_save_and_reload_lose_no_message_and_no_listing() {
    for missed in [None, Some(true), Some(false)] {
        let s = Setup::new();
        let (mut app, store) = join_with_faults(&s).await;
        let shop = s.peer.apps()[0].cert.app_id();
        let note = || {
            let body = json!({ "text": "hello" });
            s.peer
                .send_to(&s.w.dispatch, shop, "sample.note", body, &[app.app_id()])
                .unwrap()
        };
        let before = note().1;
        match missed {
            Some(true) => _ = s.w.dispatch.push_missed(3, START, START + 1),
            Some(false) => _ = s.w.dispatch.push_missed_unparsable(3),
            None => {}
        }
        let (seq, behind) = note();
        let from = s.log().len();
        fail_a_save_and_its_reload(&mut app, &store).await;
        while app.receive_known(None).await.unwrap().more {}
        assert!(app.cursor().seq >= seq);
        for note in [&before, &behind] {
            assert_eq!(handed(&s, &note.msg_id), 1, "{missed:?}");
        }
        let log = &s.log()[from..];
        let listed = log.iter().any(|l| l.contains("records?collection"));
        assert_eq!(listed, missed.is_some(), "{missed:?}");
        assert!(!app.listing_owed().await.unwrap());
    }
}

/// Dispatch spec 8.3: a delete held for its replacement keeps the cursor before it, and reads
/// go on from the position the protocol was told through. After a failed save and a failed
/// reload that is the stored one, so an entry behind the delete is taken by the next read, not
/// only once the hold ends.
#[tokio::test]
async fn test_receive_behind_a_held_delete_goes_on_after_a_failed_save_and_reload() {
    let (s, writer, reader, _) = Box::pin(scoped_deletion_backup(true)).await;
    let id = reader.app_id();
    drop(reader);
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    let mut app = App::load(
        s.env_on(store.clone()),
        s.protocol.clone(),
        World::config(),
        id,
    )
    .await
    .unwrap();
    app.receive_known(None).await.unwrap();
    assert_eq!(app.state.holds.put_back_len(), 1);
    // From another own app: nothing of the entry is saved before its page is.
    let (seq, _) =
        s.w.dispatch
            .send(
                &s.w.alice,
                &app_keys("creator"),
                writer.cert(),
                "sample.notice",
                json!({ "text": "hi" }),
                &[id],
            )
            .unwrap();
    fail_a_save_and_its_reload(&mut app, &store).await;
    assert!(!app.state.feed.seen().contains(&seq));
    app.receive_known(None).await.unwrap();
    assert_eq!(app.state.holds.put_back_len(), 1);
    assert!(app.state.feed.seen().contains(&seq));
}
