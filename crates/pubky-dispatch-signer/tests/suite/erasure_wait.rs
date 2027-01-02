//! The erasure's wait for a `404` the pinned key didn't sign to hold, after a request in doubt
//! (Dispatch wire 7.4.16, spec 12.7 step 5): what counts, what ends it, and what the signer sends meanwhile.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::common::*;
use crate::erasure_setup::*;
use pubky_dispatch_client::clock::Clock;
use pubky_dispatch_client::store::MemoryStore;
use pubky_dispatch_client::testing::Fault as DispatchFault;
use pubky_dispatch_client::transport::{MockTransport, Response};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_signer::{Alert, Refusal, Signer, SignerError, SignerStatus};

const H: u64 = 3_600_000;

fn erase_requests(transport: &MockTransport) -> usize {
    transport
        .requests()
        .iter()
        .filter(|r| r.method == "POST" && r.path_and_query.ends_with("/erase"))
        .count()
}

/// A signer whose first erasure request never reached the Dispatch (in doubt), behind an
/// intermediary that answers GET /apps with an unsigned 404 while the returned status is set. The
/// first such 404 has been met: erased but unconfirmed since the returned time.
async fn waiting_behind_an_intermediary(
    world: &World,
) -> (
    Signer,
    [u8; 16],
    Arc<std::sync::Mutex<Option<u16>>>,
    u64,
    Arc<MockTransport>,
) {
    let (signer, id, store) = with_an_app(world).await;
    drop(signer);
    let (env, transport, intermediary) = apps_answers(world, store);
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/erase".into(),
        after: 0,
    });
    signer.close_account(confirmed()).await.unwrap_err();
    assert!(!world.dispatch.erased());
    *intermediary.lock().unwrap() = Some(404);
    let t0 = world.clock.now_ms();
    assert_eq!(
        signer.resume().await.unwrap_err(),
        SignerError::Refused(Refusal::ErasureUnconfirmed { since_ms: t0 })
    );
    (signer, id, intermediary, t0, transport)
}

fn posts(transport: &MockTransport) -> Vec<String> {
    transport
        .requests()
        .iter()
        .filter(|r| r.method != "GET")
        .map(|r| format!("{} {}", r.method, r.path_and_query))
        .collect()
}

#[tokio::test]
async fn test_erasure_wait_signed_answers_end_the_wait_and_restart_on_next_404() {
    // Any Dispatch-signed answer during the 404 wait (a 200 check with Homeserver down, a
    // signed 503 or unknown code on GET /apps, a signed rollback on GET /apps, a clone's
    // newer version on GET /apps, a signed check followed by an unreachable retry, or a
    // signed 503 on POST /erase) clears the wait so the next 404 starts a fresh 24-hour
    // clock (Dispatch spec 12.7 step 5, Dispatch wire 7.4.16).
    #[derive(Clone, Copy, Debug)]
    enum SignedAnswer {
        CheckHomeserverDown,
        CheckUnavailable,
        CheckUnknownCode,
        CheckRollback,
        CheckRecordsBehind,
        CheckThenRetryUnreachable,
        RetryUnavailable,
    }

    for case in [
        SignedAnswer::CheckHomeserverDown,
        SignedAnswer::CheckUnavailable,
        SignedAnswer::CheckUnknownCode,
        SignedAnswer::CheckRollback,
        SignedAnswer::CheckRecordsBehind,
        SignedAnswer::CheckThenRetryUnreachable,
        SignedAnswer::RetryUnavailable,
    ] {
        let world = World::new();
        let (mut signer, _, intermediary, t0, transport) =
            waiting_behind_an_intermediary(&world).await;
        world.clock.advance_ms(2 * H);
        *intermediary.lock().unwrap() = None;
        match case {
            SignedAnswer::CheckHomeserverDown => {
                *world.homeserver.down.lock().unwrap() = true;
                signer.resume().await.unwrap_err();
                assert!(
                    transport
                        .requests()
                        .iter()
                        .rev()
                        .any(|r| r.method == "GET" && r.path_and_query.ends_with("/apps"))
                );
                *world.homeserver.down.lock().unwrap() = false;
            }
            SignedAnswer::CheckUnavailable => {
                world.dispatch.fail_next(DispatchFault::Error {
                    path: "/apps".into(),
                    code: ErrorCode::Unavailable,
                    current: serde_json::Value::Null,
                });
                *world.homeserver.down.lock().unwrap() = true;
                signer.resume().await.unwrap_err();
                *world.homeserver.down.lock().unwrap() = false;
            }
            SignedAnswer::CheckUnknownCode => {
                world.dispatch.fail_next(DispatchFault::UnknownCode {
                    path: "/apps".into(),
                    status: 403,
                    code: "teapot".into(),
                    retry_after: None,
                });
                *world.homeserver.down.lock().unwrap() = true;
                signer.resume().await.unwrap_err();
                *world.homeserver.down.lock().unwrap() = false;
            }
            SignedAnswer::CheckRollback => {
                world.dispatch.lose_identity();
                signer.resume().await.unwrap_err();
            }
            SignedAnswer::CheckRecordsBehind => {
                a_clone_delivers_and_backs_up(&world, &signer);
                for _ in 0..3 {
                    world.clock.advance_ms(H);
                    signer.resume().await.unwrap_err();
                }
            }
            SignedAnswer::CheckThenRetryUnreachable => {
                world.dispatch.fail_next(DispatchFault::Unreachable {
                    path: "/erase".into(),
                    after: 0,
                });
                signer.resume().await.unwrap_err();
            }
            SignedAnswer::RetryUnavailable => {
                world.dispatch.fail_next(DispatchFault::Error {
                    path: "/erase".into(),
                    code: ErrorCode::Unavailable,
                    current: serde_json::Value::Null,
                });
                signer.resume().await.unwrap_err();
            }
        }
        assert_eq!(
            signer.status(),
            SignerStatus::Erasing,
            "{case:?}: a signed answer ends the wait (since {t0})"
        );
        *intermediary.lock().unwrap() = Some(404);
        match case {
            SignedAnswer::CheckThenRetryUnreachable => {
                world.clock.advance_ms(H);
                let t1 = world.clock.now_ms();
                assert_eq!(
                    signer.resume().await.unwrap_err(),
                    SignerError::Refused(Refusal::ErasureUnconfirmed { since_ms: t1 })
                );
                world.clock.advance_ms(21 * H);
                assert_eq!(
                    signer.resume().await.unwrap_err(),
                    SignerError::Refused(Refusal::ErasureUnconfirmed { since_ms: t1 })
                );
                world.clock.advance_ms(3 * H);
                signer.resume().await.unwrap();
                assert_eq!(signer.status(), SignerStatus::Erased);
                assert!(!world.dispatch.erased(), "the stated residual");
            }
            _ => {
                world.clock.set_ms(t0 + 24 * H);
                let since_ms = world.clock.now_ms();
                assert_eq!(
                    signer.resume().await.unwrap_err(),
                    SignerError::Refused(Refusal::ErasureUnconfirmed { since_ms }),
                    "{case:?}"
                );
                assert_eq!(
                    signer.status(),
                    SignerStatus::ErasedUnconfirmed { since_ms },
                    "{case:?}"
                );
            }
        }
    }
}

#[tokio::test]
async fn test_erasure_wait_revoke_during_erasure_sends_nothing() {
    // Revocations are refused during any erasure -- while erasing after a signed 503, during
    // continuing unsigned 404s (leaving the signer ErasedUnconfirmed), and during an
    // unconfirmed-404 wait once signed responses return -- leaving no pending revocation
    // alert and sending no mutating requests (12.7 step 5).
    for mode in ["erasing", "wait_unsigned_404", "wait_signed_again"] {
        let world = World::new();
        let (mut signer, id, transport, _guard) = match mode {
            "wait_unsigned_404" => {
                let (signer, id, intermediary, _t0, transport) =
                    waiting_behind_an_intermediary(&world).await;
                assert!(matches!(
                    signer.status(),
                    SignerStatus::ErasedUnconfirmed { .. }
                ));
                (signer, id, transport, Some(intermediary))
            }
            "wait_signed_again" => {
                let (signer, id, intermediary, _t0, transport) =
                    waiting_behind_an_intermediary(&world).await;
                *intermediary.lock().unwrap() = None;
                (signer, id, transport, Some(intermediary))
            }
            _ => {
                let (mut signer, id, _) = with_an_app(&world).await;
                world.dispatch.fail_next(DispatchFault::Error {
                    path: "/erase".into(),
                    code: ErrorCode::Unavailable,
                    current: serde_json::Value::Null,
                });
                signer.close_account(confirmed()).await.unwrap_err();
                assert_eq!(signer.status(), SignerStatus::Erasing);
                (signer, id, Arc::clone(&world.transport), None)
            }
        };
        let before = posts(&transport);
        let error = signer.revoke(id, None, confirmed()).await.unwrap_err();
        let after = posts(&transport);
        assert_eq!(
            error,
            SignerError::Refused(Refusal::FlowInProgress),
            "mode={mode}"
        );
        if mode == "wait_unsigned_404" {
            assert!(
                matches!(signer.status(), SignerStatus::ErasedUnconfirmed { .. }),
                "signer must stay ErasedUnconfirmed during continuing unsigned 404s"
            );
        }
        assert!(
            !signer
                .alerts()
                .iter()
                .any(|a| matches!(a, Alert::RevocationPending { .. })),
            "nothing kept (mode={mode})"
        );
        assert_eq!(
            after.len(),
            before.len(),
            "nothing sent but reads (mode={mode})"
        );
    }
}

#[tokio::test]
async fn test_erasure_wait_revocation_pending_from_before_isnt_sent_while_erasing() {
    // A revocation the Dispatch refused before the erasure stays pending: a run during the
    // erasure doesn't send it, and it still shows (12.7 step 5).
    let world = World::new();
    let (mut signer, id, _) = with_an_app(&world).await;
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/revoke".into(),
        code: ErrorCode::Unavailable,
        current: serde_json::Value::Null,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    let pending = |signer: &Signer| {
        signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::RevocationPending { .. }))
    };
    assert!(pending(&signer));
    let refused = || DispatchFault::Error {
        path: "/erase".into(),
        code: ErrorCode::Unavailable,
        current: serde_json::Value::Null,
    };
    world.dispatch.fail_next(refused());
    signer.close_account(confirmed()).await.unwrap_err();
    assert_eq!(signer.status(), SignerStatus::Erasing);
    world.dispatch.fail_next(refused());
    let before = posts(&world.transport);
    signer.run_due().await.unwrap_err();
    let after = posts(&world.transport);
    assert!(
        !after[before.len()..].iter().any(|p| p.ends_with("/revoke")),
        "{:?}",
        &after[before.len()..]
    );
    assert_eq!(signer.status(), SignerStatus::Erasing);
    assert!(pending(&signer));
}

#[tokio::test]
async fn test_erasure_wait_without_enrollment_sends_nothing() {
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(
        world.env(store),
        world.keyring(),
        pubky_dispatch_client::testing::DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    assert_eq!(
        signer.close_account(confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::FlowInProgress)
    );
    assert_eq!(signer.status(), SignerStatus::Enrolling);
    assert!(world.transport.requests().is_empty());
    assert!(world.homeserver.deletes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_erasure_wait_with_no_mark_runs_on_the_retrys_404_alone() {
    // The first delivery was refused (`400`): no mark, so no check reads the Dispatch. The
    // retry's unsigned `404` starts the wait, the next one keeps it, no `GET /apps` goes out,
    // and a signed answer to the retry ends it.
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let post404 = Arc::new(AtomicBool::new(false));
    let answering = Arc::clone(&post404);
    let dispatch = Arc::clone(&world.dispatch);
    let transport = Arc::new(MockTransport::with_handler(move |request| {
        if answering.load(Ordering::SeqCst)
            && request.method == "POST"
            && request.path_and_query.ends_with("/erase")
        {
            return Ok(Response {
                status: 404,
                headers: Vec::new(),
                body: b"{}".to_vec(),
            });
        }
        dispatch.handle(request)
    }));
    let mut env = world.env(store);
    env.transport = transport.clone();
    let mut signer = Signer::create(
        env,
        world.keyring(),
        pubky_dispatch_client::testing::DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer.resume().await.unwrap_err();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/erase".into(),
        after: 0,
    });
    let error = signer.close_account(confirmed()).await.unwrap_err();
    assert_eq!(signer.status(), SignerStatus::Erasing, "{error:?}");
    let apps_reads = |transport: &MockTransport| {
        transport
            .requests()
            .iter()
            .filter(|r| r.method == "GET" && r.path_and_query.ends_with("/apps"))
            .count()
    };
    let reads = apps_reads(&transport);
    post404.store(true, Ordering::SeqCst);
    let t0 = world.clock.now_ms();
    assert_eq!(
        signer.resume().await.unwrap_err(),
        SignerError::Refused(Refusal::ErasureUnconfirmed { since_ms: t0 })
    );
    world.clock.advance_ms(H);
    assert_eq!(
        signer.resume().await.unwrap_err(),
        SignerError::Refused(Refusal::ErasureUnconfirmed { since_ms: t0 })
    );
    assert_eq!(apps_reads(&transport), reads, "no read of the Dispatch");
    post404.store(false, Ordering::SeqCst);
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/erase".into(),
        code: ErrorCode::Unavailable,
        current: serde_json::Value::Null,
    });
    signer.resume().await.unwrap_err();
    assert_eq!(
        signer.status(),
        SignerStatus::Erasing,
        "a signed answer to the retry ends the wait"
    );
}

#[tokio::test]
async fn test_erasure_wait_non_404_unsigned_or_unreachable_answers_neither_start_nor_end_wait() {
    // Transport unreachability or an intermediary's unsigned 503 during a wait keeps the
    // existing wait intact and sends no extra erase; before any 404 (on either GET /apps or
    // POST /erase) an unsigned 503 never starts the wait (Dispatch wire 7.4.16).
    for unsigned_503 in [false, true] {
        let world = World::new();
        let (mut signer, _, intermediary, t0, transport) =
            waiting_behind_an_intermediary(&world).await;
        world.clock.advance_ms(5 * H);
        if unsigned_503 {
            *intermediary.lock().unwrap() = Some(503);
        } else {
            *intermediary.lock().unwrap() = None;
            world.dispatch.fail_next(DispatchFault::Unreachable {
                path: "/apps".into(),
                after: 0,
            });
        }
        signer.resume().await.unwrap_err();
        assert_eq!(
            signer.status(),
            SignerStatus::ErasedUnconfirmed { since_ms: t0 }
        );
        assert_eq!(erase_requests(&transport), 1);
        *intermediary.lock().unwrap() = Some(404);
        world.clock.advance_ms(19 * H);
        signer.resume().await.unwrap();
        assert_eq!(signer.status(), SignerStatus::Erased);
        assert_eq!(erase_requests(&transport), 1);
    }

    for on_retry in [false, true] {
        let world = World::new();
        let (signer, _, store) = with_an_app(&world).await;
        drop(signer);
        let (mut signer, transport) = if on_retry {
            let dispatch = Arc::clone(&world.dispatch);
            let transport = Arc::new(MockTransport::with_handler(move |request| {
                if request.method == "POST" && request.path_and_query.ends_with("/erase") {
                    return Ok(Response {
                        status: 503,
                        headers: Vec::new(),
                        body: b"{}".to_vec(),
                    });
                }
                dispatch.handle(request)
            }));
            let mut env = world.env(store);
            env.transport = transport.clone();
            let mut signer = Signer::open(env, world.keyring()).await.unwrap();
            signer.close_account(confirmed()).await.unwrap_err();
            (signer, transport)
        } else {
            let (env, transport, on) = apps_answers(&world, store);
            let mut signer = Signer::open(env, world.keyring()).await.unwrap();
            world.dispatch.fail_next(DispatchFault::Unreachable {
                path: "/erase".into(),
                after: 0,
            });
            signer.close_account(confirmed()).await.unwrap_err();
            *on.lock().unwrap() = Some(503);
            (signer, transport)
        };
        for _ in 0..2 {
            assert_eq!(
                signer.resume().await.unwrap_err(),
                SignerError::Dispatch(pubky_dispatch_client::ClientError::BadServiceSignature {
                    status: 503
                })
            );
            assert_eq!(signer.status(), SignerStatus::Erasing);
            world.clock.advance_ms(24 * H);
        }
        if on_retry {
            assert_eq!(
                signer.abort_erasure().await.unwrap_err(),
                SignerError::Refused(Refusal::ErasureUnanswered)
            );
        } else {
            assert_eq!(erase_requests(&transport), 1);
        }
    }
}

#[tokio::test]
async fn test_erasure_wait_backup_of_another_install_on_the_concluding_run_ends_without_erasing() {
    // T0: 404. Another device restores and takes over (straight to the Dispatch). T0+24h: the
    // intermediary's 404 again, but the backup names the other install: the erasure ends
    // without erasing (managed_by), not Erased.
    let world = World::new();
    let (mut signer, _, _intermediary, _t0, _) = waiting_behind_an_intermediary(&world).await;
    let other = Signer::restore_new(
        world.env(Arc::new(MemoryStore::new())),
        world.keyring(),
        confirmed(),
    )
    .await
    .unwrap();
    world.clock.advance_ms(24 * H);
    let error = signer.resume().await.unwrap_err();
    assert_eq!(
        error,
        SignerError::NotNamed {
            install: other.install_id()
        }
    );
    assert!(matches!(signer.status(), SignerStatus::ManagedBy { .. }));
}

#[tokio::test]
async fn test_erasure_wait_clock_set_back_restarts_and_clamps_at_max() {
    // Clock set back below `since`: wait restarts from the new time and concludes exactly 24h
    // later (not at 24h - 1 ms); jumping to `u64::MAX` concludes without overflow
    // (Dispatch wire 7.4.16).
    for jump_to_max in [false, true] {
        let world = World::new();
        let (mut signer, _, _i, t0, _) = waiting_behind_an_intermediary(&world).await;
        world.clock.set_ms(t0 - H);
        let again = world.clock.now_ms();
        assert_eq!(
            signer.resume().await.unwrap_err(),
            SignerError::Refused(Refusal::ErasureUnconfirmed { since_ms: again })
        );
        if jump_to_max {
            world.clock.set_ms(u64::MAX);
        } else {
            world.clock.set_ms(again + 24 * H - 1);
            assert_eq!(
                signer.resume().await.unwrap_err(),
                SignerError::Refused(Refusal::ErasureUnconfirmed { since_ms: again })
            );
            world.clock.set_ms(again + 24 * H);
        }
        signer.resume().await.unwrap();
        assert_eq!(signer.status(), SignerStatus::Erased);
    }
}

#[tokio::test]
async fn test_erasure_wait_crash_before_the_wait_commit_starts_again() {
    // The store fails the commit that records the first 404: nothing is lost, the next run
    // records it then, and the erasure isn't concluded early.
    use pubky_dispatch_client::store::StateStore;
    let world = World::new();
    let (signer, _, store) = with_an_app(&world).await;
    drop(signer);
    let flaky = FlakyStore::new(store.clone());
    let (env, _) = world.env_with_unsigned_404s(flaky.clone());
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/erase".into(),
    });
    signer.close_account(confirmed()).await.unwrap_err();
    let ns = pubky_dispatch_signer::state::signer_namespace(&world.key.public());
    let pending = store.get(&ns, b"flow").unwrap().unwrap();
    flaky.fail(true);
    signer.resume().await.unwrap_err();
    assert_eq!(store.get(&ns, b"flow").unwrap().unwrap(), pending);
    flaky.fail(false);
    drop(signer);
    world.clock.advance_ms(24 * H);
    let (env, _) = world.env_with_unsigned_404s(store.clone());
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Erasing);
    let now = world.clock.now_ms();
    assert_eq!(
        signer.resume().await.unwrap_err(),
        SignerError::Refused(Refusal::ErasureUnconfirmed { since_ms: now })
    );
    let mut expected: serde_json::Value = serde_json::from_slice(&pending).unwrap();
    assert_eq!(expected["Erase"]["unanswered"], true);
    assert!(expected["Erase"]["first_404_ms"].is_null());
    expected["Erase"]["first_404_ms"] = serde_json::json!(now);
    let waiting = store.get(&ns, b"flow").unwrap().unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&waiting).unwrap(),
        expected
    );
}

#[tokio::test]
async fn test_erasure_wait_alarm_during_the_wait_keeps_since_and_concludes() {
    // The wait runs; an equivocation on the Homeserver raises the alarm on the in-doubt
    // path (the erasure and `since` kept); the user clears it; a run 24 h after T0 ends it.
    let world = World::new();
    let (signer, _, store) = with_an_app(&world).await;
    drop(signer);
    let (env, _) = world.env_with_unsigned_404s(store);
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/erase".into(),
    });
    signer.close_account(confirmed()).await.unwrap_err();
    let t0 = world.clock.now_ms();
    signer.resume().await.unwrap_err();
    assert_eq!(
        signer.status(),
        SignerStatus::ErasedUnconfirmed { since_ms: t0 }
    );
    let mark = signer.identity_doc().unwrap().unwrap();
    let mut body = mark.body().clone();
    body.record_max_age = Some(12_345);
    let other = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world.homeserver.set(
        pubky_dispatch_core::records::IDENTITY_PATH,
        serde_json::to_vec(other.signed()).unwrap(),
    );
    world.clock.advance_ms(H);
    let error = signer.resume().await.unwrap_err();
    assert!(matches!(error, SignerError::Alarm(_)));
    assert_eq!(
        signer.status(),
        SignerStatus::ErasedUnconfirmed { since_ms: t0 }
    );
    world.clock.advance_ms(23 * H);
    // Alarm held, uncleared: the in-doubt path raises it again (the Homeserver's other body).
    signer.resume().await.unwrap_err();
    let alert = signer
        .alerts()
        .iter()
        .find(|a| matches!(a, pubky_dispatch_signer::Alert::Equivocation { .. }))
        .cloned()
        .unwrap();
    signer
        .clear_alert(&occurrence(&signer, &alert))
        .await
        .unwrap();
    signer.resume().await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Erased);
}

#[tokio::test]
async fn test_erasure_wait_retry_404_after_a_signed_check_starts_a_fresh_wait() {
    // T0: the intermediary's 404 to the check. T0+23h: the check is signed (the wait ends),
    // and the retry meets an unsigned 404: a fresh wait from now, not from T0.
    let world = World::new();
    let (signer, _, store) = with_an_app(&world).await;
    drop(signer);
    let get404 = Arc::new(AtomicBool::new(false));
    let post404 = Arc::new(AtomicBool::new(false));
    let (g, p) = (Arc::clone(&get404), Arc::clone(&post404));
    let dispatch = Arc::clone(&world.dispatch);
    let transport = Arc::new(MockTransport::with_handler(move |request| {
        let get = request.method == "GET" && request.path_and_query.ends_with("/apps");
        let post = request.method == "POST" && request.path_and_query.ends_with("/erase");
        if (get && g.load(Ordering::SeqCst)) || (post && p.load(Ordering::SeqCst)) {
            return Ok(Response {
                status: 404,
                headers: Vec::new(),
                body: b"{}".to_vec(),
            });
        }
        dispatch.handle(request)
    }));
    let mut env = world.env(store);
    env.transport = transport;
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/erase".into(),
        after: 0,
    });
    signer.close_account(confirmed()).await.unwrap_err();
    get404.store(true, Ordering::SeqCst);
    let t0 = world.clock.now_ms();
    assert_eq!(
        signer.resume().await.unwrap_err(),
        SignerError::Refused(Refusal::ErasureUnconfirmed { since_ms: t0 })
    );
    world.clock.advance_ms(23 * H);
    get404.store(false, Ordering::SeqCst);
    post404.store(true, Ordering::SeqCst);
    let t1 = world.clock.now_ms();
    assert_eq!(
        signer.resume().await.unwrap_err(),
        SignerError::Refused(Refusal::ErasureUnconfirmed { since_ms: t1 })
    );
    assert_eq!(
        signer.status(),
        SignerStatus::ErasedUnconfirmed { since_ms: t1 }
    );
    get404.store(true, Ordering::SeqCst);
    world.clock.advance_ms(2 * H);
    assert_eq!(
        signer.resume().await.unwrap_err(),
        SignerError::Refused(Refusal::ErasureUnconfirmed { since_ms: t1 })
    );
    world.clock.advance_ms(22 * H);
    signer.resume().await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Erased);
}
