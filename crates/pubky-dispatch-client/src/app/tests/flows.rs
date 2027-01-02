//! App flows against the scripted Dispatch.

use std::sync::{Arc, Mutex};

use pubky_dispatch_core::envelope::Recipient;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::ReceiveKey;
use pubky_dispatch_core::message::Sender;
use pubky_dispatch_core::ops::{KeyBundlePut, OpKind};
use pubky_dispatch_core::records::{
    CLOCK_TOLERANCE_MS, ListedApp, RemovedApp, RenewedCert, seal_bundle_parts,
};
use serde_json::{Map, json};

use super::*;
use crate::app::{
    Alarm, AppBackup, AppError, AppEvent, EventId, HeldCursor, IdentityRefresh,
    LOCAL_WRITE_OVERHEAD_BYTES, LeaveMode, LeaveReport, MAX_STEP_LOCAL_BYTES, ParkReason,
    REVALIDATION_MS, Refusal, RefusedCall, UserConfirmed,
};
use crate::error::ClientError;
use crate::store::{Fault as StoreFault, FaultStore};
use crate::testing::Fault;

const HOUR: u64 = 3_600_000;
const MINUTE: u64 = 60_000;

#[tokio::test]
async fn test_service_recovery_notice_survives_reload_and_a_later_signed_read_clears_it() {
    use crate::app::{ProviderHealth, ProviderStatus};
    use pubky_dispatch_core::http::{NoticeReason, RecoveryNotice};

    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    app.receive(None).await.unwrap();
    let backup = app.backup().await.unwrap();
    let notice = RecoveryNotice {
        generation: 1,
        reason: NoticeReason::Behind,
        permanent: false,
    };
    w.dispatch.fail_next(Fault::Error {
        path: "/feed".into(),
        code: ErrorCode::RecoveryRequired,
        current: notice.to_current(),
    });
    let report = app.receive(None).await.unwrap();
    assert!(report.stopped);
    let observed = app.recovery_required().unwrap();
    assert_eq!(observed.generation, 1);
    assert_eq!(observed.reason, Some(NoticeReason::Behind));
    assert!(!observed.permanent);
    assert_eq!(
        app.provider_health(),
        ProviderHealth::RecoveryRequired(observed)
    );
    let event = report
        .events
        .iter()
        .find_map(|event| match event {
            AppEvent::RecoveryRequired { id, notice } if notice == &observed => Some(*id),
            _ => None,
        })
        .unwrap();
    drop(app);
    let mut app = w.load(me).await;
    assert_eq!(app.recovery_required(), Some(observed));
    for automatic in [true, false] {
        assert_eq!(
            app.may_attempt(automatic),
            Err(Refusal::RecoveryRequired { generation: 1 })
        );
    }
    let before = (w.dispatch.mark(), w.dispatch.lock().feed_reads);
    assert!(matches!(
        app.submit_batch(reply_grant([47; 32])).await,
        Err(AppError::Refused(Refusal::RecoveryRequired {
            generation: 1
        }))
    ));
    assert_eq!(before, (w.dispatch.mark(), w.dispatch.lock().feed_reads));
    assert!(
        app.pending_duty_events()
            .await
            .unwrap()
            .iter()
            .any(|p| p.event.id() == Some(event))
    );
    // Reinstalling this device's own backup in its live store keeps its later notice.
    drop(app);
    let mut app = App::restore(w.env(), w.protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    assert_eq!(app.recovery_required(), Some(observed));
    assert_eq!(
        app.follow_provider().await.unwrap(),
        ProviderStatus::Current
    );
    assert_eq!(app.provider_health(), ProviderHealth::Ok);
    let cleared = app.pending_duty_events().await.unwrap();
    assert!(cleared.iter().any(|d| matches!(
        d.event,
        AppEvent::RecoveryNoticeCleared { generation: 1, .. }
    )));
    drop(app);
    assert!(w.load(me).await.recovery_required().is_none());
}

#[tokio::test]
async fn test_service_recovery_notice_keeps_unavailability_separate_across_reopen() {
    use crate::app::ProviderHealth;
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.receive(None).await.unwrap();
    let me = app.app_id();
    let since_ms = w.clock.now_ms();
    app.set_unreachable_after_ms(20 * MINUTE);
    for attempt in 0..3 {
        w.dispatch.fail_next(Fault::Error {
            path: "/feed".into(),
            code: ErrorCode::Unavailable,
            current: json!({}),
        });
        assert_eq!(
            app.check_for_move().await.unwrap_err().code(),
            Some(ErrorCode::Unavailable)
        );
        assert!(app.recovery_required().is_none());
        if attempt < 2 {
            assert_eq!(app.provider_health(), ProviderHealth::Ok);
            w.clock.advance_ms(8 * MINUTE);
        }
    }
    assert_eq!(app.provider_health(), ProviderHealth::Ok);
    drop(app);
    let mut app = w.load(me).await;
    assert_eq!(
        app.provider_health(),
        ProviderHealth::Unreachable { since_ms }
    );
    app.check_for_move().await.unwrap();
    assert_eq!(app.provider_health(), ProviderHealth::Ok);
}

#[tokio::test]
async fn test_service_recovery_notice_holds_the_original_batch_until_service_resumes() {
    use pubky_dispatch_core::http::{NoticeReason, RecoveryNotice};
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    app.receive(None).await.unwrap();
    w.dispatch.fail_next(Fault::Error {
        path: "/ops".into(),
        code: ErrorCode::RecoveryRequired,
        current: RecoveryNotice {
            generation: 1,
            reason: NoticeReason::Behind,
            permanent: false,
        }
        .to_current(),
    });
    let failed = app.submit_batch(reply_grant([48; 32])).await.unwrap_err();
    assert_eq!(failed.unkept().code(), Some(ErrorCode::RecoveryRequired));
    let held = app.kept_batches().await.unwrap();
    assert_eq!(held.len(), 1);
    let (id, body) = (held[0].0, held[0].1.body.clone());
    // The same service still reports the old account below its retained mark.
    let original_marks = w.dispatch.lock().marks.clone();
    w.dispatch.lose_mark();
    drop(app);
    let mut app = w.load(me).await;
    assert!(app.receive(None).await.unwrap().stopped);
    assert_eq!(app.kept_batches().await.unwrap()[0].1.body, body);
    assert!(!w.dispatch.lock().batches.contains_key(&id));
    w.dispatch.lock().marks = original_marks;
    app.receive(None).await.unwrap();
    assert!(app.recovery_required().is_none());
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert!(w.dispatch.lock().batches.contains_key(&id));
}

#[tokio::test]
async fn test_service_recovery_notice_holds_an_uncertain_write_until_its_generation_serves() {
    // The app can't tell an applied batch whose answer was lost from one the service took and
    // never applied; it acts the same for both (Dispatch spec 6.4 "Held for the next generation").
    for (fault, applied) in [
        (
            Fault::LoseAnswer {
                path: "/ops".into(),
            },
            true,
        ),
        (
            Fault::Unanswered {
                path: "/ops".into(),
                after: 0,
            },
            false,
        ),
    ] {
        uncertain_write_held_until_its_generation_serves(fault, applied).await;
    }
}

async fn uncertain_write_held_until_its_generation_serves(fault: Fault, applied: bool) {
    use crate::app::{KeptBatchStatus, ProviderStatus};

    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    app.receive_known(None).await.unwrap();
    let peer = w.bob.public();
    w.dispatch.fail_next(fault);
    let failure = app.submit_batch(reply_grant(peer)).await.unwrap_err();
    assert!(matches!(failure.unkept(), AppError::Transport(_)));
    let id = failure.kept_batch().unwrap();
    let kept = app.kept_batches().await.unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].0, id);
    assert!(kept[0].1.kept_ms.is_some());
    let original = kept[0].1.body.clone();
    assert_eq!(reply_grants_for(&w, peer), usize::from(applied));

    // A signed, headless recovery refusal still holds when its notice fields are missing.
    let service_key = w.dispatch.lock().service.to_bytes();
    w.dispatch.fail_next(Fault::ErrorSignedWith {
        path: "/feed".into(),
        code: ErrorCode::RecoveryRequired,
        secret: service_key,
    });
    let held = ProviderStatus::RecoveryRequired {
        generation: 1,
        permanent: false,
    };
    assert_eq!(app.check_for_move().await.unwrap(), held);
    let notice = app.recovery_required().unwrap();
    assert!(notice.reason.is_none());
    drop(app);

    let mut app = w.load(me).await;
    assert_eq!(app.recovery_required(), Some(notice));
    let marks = w.dispatch.lock().marks.clone();
    w.dispatch.set_account_missing(true).unwrap();
    w.dispatch.lose_mark();
    assert!(matches!(app.peek().await.unwrap_err(), AppError::Dispatch(e) if e.is_not_hosted()));
    // Observe the first write the caller actually sends after reopening.
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    assert!(app.receive_known(None).await.unwrap().stopped);
    assert_eq!(app.recovery_required(), Some(notice));
    assert_eq!(app.kept_batches().await.unwrap()[0].1.body, original);
    assert!(w.dispatch.unreached_bodies().is_empty());
    assert!(matches!(
        app.kept_batch(id).await.unwrap(),
        Some(KeptBatchStatus::Kept {
            sent_at_ms: Some(_),
            ..
        })
    ));

    w.dispatch.set_account_missing(false).unwrap();
    w.dispatch.lock().marks = marks;
    assert_eq!(
        app.follow_provider().await.unwrap(),
        ProviderStatus::Current
    );
    assert!(app.recovery_required().is_none());
    app.receive_known(None).await.unwrap();
    assert_eq!(w.dispatch.unreached_bodies(), [original]);
    app.receive_known(None).await.unwrap();
    // The same bytes went again and the answer settled them as applied, not dropped.
    assert!(matches!(
        app.kept_batch(id).await.unwrap(),
        Some(KeptBatchStatus::Applied { .. })
    ));
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert!(w.dispatch.lock().batches.contains_key(&id));
    assert_eq!(reply_grants_for(&w, peer), 1);
    assert!(
        !app.unacknowledged_events()
            .await
            .unwrap()
            .iter()
            .any(|event| matches!(
                event,
                AppEvent::KeptBatchDropped { .. } | AppEvent::BatchRefused { .. }
            ))
    );
}

#[tokio::test]
async fn test_service_recovery_notice_from_a_detached_read_precedes_a_write_and_survives_reload() {
    use crate::app::Woken;
    for display in [false, true] {
        let w = World::new();
        let mut app = w.join("wallet").await;
        app.receive(None).await.unwrap();
        let me = app.app_id();
        w.dispatch.lose_mark();
        let before = w.dispatch.lock().batches.len();
        if display {
            assert_eq!(
                app.peek().await.unwrap_err().code(),
                Some(ErrorCode::RecoveryRequired)
            );
        } else {
            assert_eq!(app.feed_wait(1).wait().await, Woken::ReadNow);
        }
        assert_eq!(
            app.may_attempt(false),
            Err(Refusal::RecoveryRequired { generation: 1 })
        );
        let notice = app.recovery_required().unwrap();
        assert!(matches!(
            app.submit_batch(reply_grant([73; 32])).await,
            Err(AppError::Refused(Refusal::RecoveryRequired {
                generation: 1
            }))
        ));
        assert_eq!(w.dispatch.lock().batches.len(), before);
        drop(app);
        let mut app = w.load(me).await;
        assert_eq!(app.recovery_required(), Some(notice));
        assert_eq!(
            app.pending_duty_events()
                .await
                .unwrap()
                .iter()
                .filter(|e| matches!(e.event, AppEvent::RecoveryRequired { .. }))
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn test_service_recovery_notice_portable_display_retains_the_original_reply_across_reopen() {
    use crate::app::{DisplayRead, DisplayReceipt, Peeked};
    use crate::store::{WriteBatch, client_namespace};
    use crate::transport::Response;
    use std::io::Write;
    use std::process::{Command, Stdio};

    #[derive(serde::Deserialize, serde::Serialize)]
    struct Delivery {
        app_id: [u8; 16],
        records: Vec<(Vec<u8>, Vec<u8>)>,
        response: Response,
        when: u64,
        preview_seq: Option<u64>,
    }

    // The notification process gets the retained app snapshot and the transport's
    // actual reply. Its durable receipt is the only value returned to the owner.
    const RESULT_FILE: &str = "DISPATCH_TEST_DISPLAY_RESULT";
    if let Some(path) = std::env::var_os(RESULT_FILE) {
        let data: Delivery = serde_json::from_reader(std::io::stdin().lock()).unwrap();
        let w = World::new();
        let ns = client_namespace(&data.app_id);
        for (key, value) in data.records {
            let mut batch = WriteBatch::new();
            batch.put(&ns, key, value).unwrap();
            w.store.commit(batch).unwrap();
        }
        let app = w.load(data.app_id).await;
        let read = app.pending_display_read().unwrap();
        let receipt = read.receipt(Some(data.response), data.when);
        if let Some(seq) = data.preview_seq {
            let preview = app.display_preview(&receipt).await.unwrap();
            assert!(preview.chain_verified);
            assert!(
                preview
                    .items
                    .iter()
                    .any(|item| matches!(item, Peeked::Show { seq: s, .. } if *s == seq))
            );
            assert!(app.cursor().seq < seq);
        }
        let mut file = std::fs::File::create_new(path).unwrap();
        serde_json::to_writer(&mut file, &receipt).unwrap();
        file.sync_all().unwrap();
        return;
    }

    let after_exit = |w: &World, me: [u8; 16], read: &DisplayRead, response, preview_seq| {
        let path =
            std::env::temp_dir().join(format!("dispatch-display-{}", hex::encode(read.id())));
        let data = Delivery {
            app_id: me,
            records: w
                .store
                .scan(&client_namespace(&me), b"", None, u32::MAX)
                .unwrap(),
            response,
            when: w.clock.now_ms(),
            preview_seq,
        };
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["app::tests::flows::test_service_recovery_notice_portable_display_retains_the_original_reply_across_reopen", "--exact"])
            .env(RESULT_FILE, &path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&data).unwrap())
            .unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        bytes
    };
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.receive(None).await.unwrap();
    let me = app.app_id();
    w.note(me, "first");
    app.receive(None).await.unwrap();
    let (seq, _) = w.note(me, "an ordinary preview");
    let read = app.begin_display_read().await.unwrap();
    let signed: DisplayRead = serde_json::from_slice(&serde_json::to_vec(&read).unwrap()).unwrap();
    let response = w.env().transport.send(signed.request()).await.unwrap();
    let receipt: DisplayReceipt =
        serde_json::from_slice(&after_exit(&w, me, &signed, response, Some(seq))).unwrap();
    let preview = app.display_preview(&receipt).await.unwrap();
    assert!(preview.chain_verified);
    assert!(
        preview
            .items
            .iter()
            .any(|item| matches!(item, Peeked::Show { seq: shown, .. } if *shown == seq))
    );
    assert!(app.cursor().seq < seq);
    assert!(app.finish_display_read(&receipt).await.unwrap());
    app.receive(None).await.unwrap();

    let read = app.begin_display_read().await.unwrap();
    let issued = read.id();
    let original_marks = w.dispatch.lock().marks.clone();
    w.dispatch.lose_mark();
    let response = w.env().transport.send(read.request()).await.unwrap();
    let observed_at = w.clock.now_ms();
    let original = after_exit(&w, me, &read, response, None);
    drop(app);
    w.clock.advance_ms(MINUTE);
    w.dispatch.lock().marks = original_marks;
    let mut app = w.load(me).await;
    assert_eq!(
        app.pending_display_read().map(DisplayRead::id),
        Some(issued)
    );
    assert!(app.recovery_required().is_none());
    assert!(matches!(app.may_attempt(false), Err(Refusal::NotNow(_))));
    assert!(app.submit_batch(reply_grant([74; 32])).await.is_err());
    let receipt: DisplayReceipt = serde_json::from_slice(&original).unwrap();
    assert!(app.finish_display_read(&receipt).await.unwrap());
    let notice = app.recovery_required().unwrap();
    assert_eq!(notice.first_seen_ms, observed_at);
    assert!(app.pending_display_read().is_none());
    drop(app);
    let mut app = w.load(me).await;
    assert!(!app.finish_display_read(&receipt).await.unwrap());
    assert_eq!(app.recovery_required(), Some(notice));
    assert_eq!(
        app.pending_duty_events()
            .await
            .unwrap()
            .iter()
            .filter(|e| matches!(e.event, AppEvent::RecoveryRequired { .. }))
            .count(),
        1
    );
    app.follow_provider().await.unwrap();
    assert!(app.recovery_required().is_none());
    let read = app.begin_display_read().await.unwrap();
    let terminal = read.receipt(None, w.clock.now_ms());
    assert!(app.finish_display_read(&terminal).await.unwrap());
    assert!(app.recovery_required().is_none());
    assert!(app.may_attempt(false).is_ok());
}

#[tokio::test]
async fn test_service_recovery_notice_finishes_one_display_reply_across_a_store_interruption() {
    for fault in [StoreFault::FailBefore(1), StoreFault::FailAfter(1)] {
        let w = World::new();
        let mut app = w.join("wallet").await;
        app.receive(None).await.unwrap();
        let read = app.begin_display_read().await.unwrap();
        let original_marks = w.dispatch.lock().marks.clone();
        w.dispatch.lose_mark();
        let reply = w.env().transport.send(read.request()).await.unwrap();
        let receipt = read.receipt(Some(reply), w.clock.now_ms());
        let (mut app, _) = load_behind(&w, app, fault).await;
        assert!(app.finish_display_read(&receipt).await.is_err());
        assert!(app.may_attempt(false).is_err());
        app.finish_display_read(&receipt).await.unwrap();
        assert!(app.pending_display_read().is_none());
        assert!(app.recovery_required().is_some());
        assert!(!app.finish_display_read(&receipt).await.unwrap());
        assert_eq!(
            pending_events(&mut app)
                .await
                .unwrap()
                .iter()
                .filter(|e| matches!(e, AppEvent::RecoveryRequired { .. }))
                .count(),
            1
        );
        w.dispatch.lock().marks = original_marks;
        app.follow_provider().await.unwrap();
        assert!(app.may_attempt(false).is_ok());
        assert!(app.begin_display_read().await.is_ok());
    }
}

#[tokio::test]
async fn test_service_recovery_notice_keeps_permanent_loss_across_further_reads() {
    use crate::app::{ProviderHealth, ProviderStatus};
    use pubky_dispatch_core::http::NoticeReason;
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.receive(None).await.unwrap();
    w.dispatch.lose_mark();
    w.dispatch.retire(1);
    let stopped = app.receive(None).await.unwrap();
    assert!(stopped.stopped);
    let notice = app.recovery_required().unwrap();
    assert_eq!(notice.reason, Some(NoticeReason::MarkLost));
    assert!(notice.permanent);
    let original_events = app.pending_duty_events().await.unwrap().len();
    assert_eq!(
        app.check_for_move().await.unwrap(),
        ProviderStatus::RecoveryRequired {
            generation: 1,
            permanent: true
        }
    );
    assert_eq!(
        app.pending_duty_events().await.unwrap().len(),
        original_events
    );
    w.clock.advance_ms(24 * HOUR);
    assert_eq!(
        app.provider_health(),
        ProviderHealth::RecoveryRequired(notice)
    );
}

#[tokio::test]
async fn test_app_join_registers_and_receives_a_note() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    assert!(w.dispatch.app(&me).receive_key.is_some());
    assert_eq!(app.receive_key_numbers(), vec![0]);
    let (seq, message) = w.note(me, "hello");
    let report = app.receive(None).await.unwrap();
    assert!(received(&report.events, seq), "{:?}", report.events);
    assert_eq!(w.effects(), 1);
    assert!(app.cursor().seq >= seq);
    let note = app
        .protocol_get("sample", format!("notes/{}", message.msg_id).as_bytes())
        .await
        .unwrap();
    assert_eq!(note, Some(b"hello".to_vec()));
    // The effect's batch carried the cursor.
    assert!(w.dispatch.app(&me).cursor >= seq);
    // The app reloads from the store alone, where it left off.
    let loaded = w.load(me).await;
    assert_eq!(loaded.cursor(), app.cursor());
    assert_eq!(loaded.receive_key_numbers(), vec![0]);
}

/// The service answers its next request to `path` with `503 unavailable`, as it answers every
/// request while it has no trusted time (Dispatch wire 7.3).
fn unavailable_at(w: &World, path: &str) {
    w.dispatch.fail_next(Fault::Error {
        path: path.into(),
        code: ErrorCode::Unavailable,
        current: serde_json::Value::Null,
    });
}

/// `app`'s next `reads` reads of the feed are refused with `503 unavailable`: each is that
/// error, and none makes the app stop, raise an alarm, or take its service for lost.
async fn reads_refused_for_now(w: &World, app: &mut App, path: &str, reads: usize) {
    use crate::app::ProviderHealth;
    for _ in 0..reads {
        unavailable_at(w, path);
        let error = app.receive_known(None).await.unwrap_err();
        assert_eq!(error.code(), Some(ErrorCode::Unavailable), "{error:?}");
        w.clock.advance_ms(60_000);
    }
    assert!(app.alarm().is_none());
    assert!(app.recovery_info().await.unwrap().is_none());
    assert_eq!(app.provider_health(), ProviderHealth::Ok);
    let kept = app.unacknowledged_events().await.unwrap();
    assert!(
        !has(&kept, |e| matches!(
            e,
            AppEvent::AccountGone { .. } | AppEvent::ProviderLost { .. }
        )),
        "{kept:?}"
    );
}

#[tokio::test]
async fn test_app_join_waits_for_a_service_unavailable() {
    // At a first set-up the service answers `503 unavailable`: the registration is kept as it
    // was signed and goes once the service answers (Dispatch spec 12.1, wire 7.3).
    let w = World::new();
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    unavailable_at(&w, "/ops");
    let error = App::join(w.env(), w.protocol.clone(), World::config(), request)
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Unavailable), "{error:?}");
    let mut app = w.load(app_keys("wallet").app_id_bytes()).await;
    reads_refused_for_now(&w, &mut app, "/ops", 3).await;
    let me = app.app_id();
    assert!(w.dispatch.app(&me).receive_key.is_none());
    app.receive_known(None).await.unwrap();
    assert!(w.dispatch.app(&me).receive_key.is_some());
    let (seq, _) = w.note(me, "hello");
    let report = app.receive_known(None).await.unwrap();
    assert!(received(&report.events, seq), "{:?}", report.events);
}

#[tokio::test]
async fn test_app_restore_waits_for_a_service_unavailable() {
    // A restore whose first calls the service answers with `503 unavailable` asks again, and
    // finishes its checks once the service answers (Dispatch spec 12.4, wire 7.3).
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = backup_then_rotate(&w, &mut app).await;
    drop(app);
    let (mut restored, _) = restored(&w, &backup).await;
    reads_refused_for_now(&w, &mut restored, "/", 3).await;
    assert!(!restored.restore_checked());
    assert!(!restored.receive(None).await.unwrap().more);
    // The registration since the backup is the app's own, and its new key goes above it.
    assert_eq!(taken(&restored), vec![1]);
    assert_eq!(restored.receive_key_numbers().last(), Some(&2));
    assert!(restored.restore_checked());
    assert!(!w.dispatch.app(&restored.app_id()).departed);
}

#[tokio::test]
async fn test_app_join_refuses_an_approval_for_other_keys() {
    let w = World::new();
    let mut request = w.approve(&app_keys("wallet"), &["sample-a"]);
    request.keys = app_keys("phone");
    let error = App::join(w.env(), w.protocol.clone(), World::config(), request)
        .await
        .unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Approval(_))),
        "{error:?}"
    );
    // Nothing was kept.
    assert!(w.store.is_empty(&crate::store::client_namespace(
        &app_keys("phone").app_id_bytes()
    )));
}

#[tokio::test]
async fn test_app_load_refuses_an_unknown_app() {
    let w = World::new();
    let error = App::load(w.env(), w.protocol.clone(), World::config(), [9; 16])
        .await
        .unwrap_err();
    assert_eq!(error, AppError::Refused(Refusal::NotJoined));
}

/// One run of the scenario: join, two notes, a read, a rotation after a day and the reads
/// that delete the retired key. Returns at the first error, as a process that died.
async fn scenario(
    w: &World,
    store: Arc<dyn StateStore>,
    sent: &mut Vec<u64>,
    approval: &mut Option<JoinRequest>,
) -> Result<(), AppError> {
    let keys = app_keys("wallet");
    let env = w.env_on(Arc::clone(&store));
    let mut app = match App::load(
        env.clone(),
        w.protocol.clone(),
        World::config(),
        keys.app_id_bytes(),
    )
    .await
    {
        Ok(app) => app,
        Err(AppError::Refused(Refusal::NotJoined)) => {
            let request = approval
                .get_or_insert_with(|| w.approve(&keys, &["sample-a"]))
                .clone();
            App::join(env, w.protocol.clone(), World::config(), request).await?
        }
        Err(error) => return Err(error),
    };
    // The registration may still be owed: the first read finishes it.
    app.receive_known(None).await?;
    while sent.len() < 2 {
        let text = format!("note {}", sent.len());
        sent.push(w.note(app.app_id(), &text).0);
    }
    app.receive_known(None).await?;
    if app.receive_key_numbers().last() == Some(&0) {
        w.clock.advance_ms(25 * HOUR);
        app.receive_known(None).await?;
    }
    app.receive_known(None).await?;
    app.receive_known(None).await?;
    Ok(())
}

/// The commits of one uninterrupted run of the scenario.
async fn scenario_commits() -> u64 {
    let w = World::new();
    let counting = Arc::new(FaultStore::new(
        Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    scenario(
        &w,
        Arc::clone(&counting) as Arc<dyn StateStore>,
        &mut Vec::new(),
        &mut None,
    )
    .await
    .unwrap();
    counting.commits()
}

#[tokio::test]
async fn test_app_crash_at_each_commit_point_resumes_without_loss_or_repeat() {
    let commits = scenario_commits().await;
    assert!(commits > 5, "the scenario commits {commits} times");
    for stop_after in [false, true] {
        for n in 1..=commits {
            let w = World::new();
            let inner = Arc::new(MemoryStore::new());
            let fault = Arc::new(FaultStore::new(
                Arc::clone(&inner) as Arc<dyn StateStore>,
                if stop_after {
                    StoreFault::StopAfter(n)
                } else {
                    StoreFault::StopBefore(n)
                },
            ));
            let mut sent = Vec::new();
            let mut approval = None;
            let first = scenario(
                &w,
                Arc::clone(&fault) as Arc<dyn StateStore>,
                &mut sent,
                &mut approval,
            )
            .await;
            assert!(fault.stopped(), "commit {n} of {commits} is reached");
            assert!(first.is_err());
            // Restart on what the store holds.
            scenario(
                &w,
                Arc::clone(&inner) as Arc<dyn StateStore>,
                &mut sent,
                &mut approval,
            )
            .await
            .unwrap_or_else(|e| panic!("restart after commit {n} ({stop_after}): {e}"));
            let app = App::load(
                w.env_on(Arc::clone(&inner) as Arc<dyn StateStore>),
                w.protocol.clone(),
                World::config(),
                app_keys("wallet").app_id_bytes(),
            )
            .await
            .unwrap();
            // Nothing lost: both notes processed, the cursor past them.
            assert_eq!(sent.len(), 2);
            assert!(app.cursor().seq >= sent[1], "commit {n}");
            // Nothing done twice: each note's effect applied once.
            assert_eq!(w.effects(), 2, "commit {n} ({stop_after})");
            // The rotation happened and the retired key went once its successor was passed.
            assert_eq!(
                app.receive_key_numbers(),
                vec![1],
                "commit {n} ({stop_after})"
            );
            assert_eq!(w.dispatch.app(&app.app_id()).receive_n, Some(1));
        }
    }
}

#[tokio::test]
async fn test_app_rotation_registers_then_deletes_after_the_cursor_passes() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    // Nothing opened yet: no rotation, however long the wait.
    w.clock.advance_ms(30 * HOUR);
    app.receive_known(None).await.unwrap();
    assert_eq!(app.receive_key_numbers(), vec![0]);
    // An opened envelope, then a day: the read rotates.
    w.note(me, "one");
    let report = app.receive_known(None).await.unwrap();
    assert!(
        has(&report.events, |e| matches!(e, AppEvent::Rotated { n: 1 })),
        "{:?}",
        report.events
    );
    // Registered; the old key stays until the cursor passes the registration.
    assert_eq!(app.receive_key_numbers(), vec![0, 1]);
    let registration = w.dispatch.tip_seq();
    assert!(app.cursor().seq < registration);
    // A message sealed to the old key before the registration still opens: the order is
    // read, register, read past the registration, delete.
    let report = app.receive_known(None).await.unwrap();
    assert!(app.cursor().seq >= registration);
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::KeysDeleted { count: 1 }
    )));
    assert_eq!(app.receive_key_numbers(), vec![1]);
    // A note sealed to the new key opens.
    let (seq, _) = w.note(me, "two");
    let report = app.receive_known(None).await.unwrap();
    assert!(received(&report.events, seq));
}

#[tokio::test]
async fn test_app_rotation_waits_for_its_interval() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.note(app.app_id(), "one");
    w.clock.advance_ms(HOUR);
    app.receive(None).await.unwrap();
    assert_eq!(app.receive_key_numbers(), vec![0]);
}

#[tokio::test]
async fn test_app_two_devices_rotating_at_once_one_discards_its_key() {
    let w = World::new();
    let mut a = w.join("wallet").await;
    let me = a.app_id();
    a.set_multi_device(true).await.unwrap();
    // A second device of the app, from the same state, in a store of its own.
    let backup = a.backup().await.unwrap();
    let store_b = Arc::new(MemoryStore::new());
    let mut b = App::restore(
        w.env_on(Arc::clone(&store_b) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    b.receive_known(None).await.unwrap();
    b.end_reconcile_all().await.unwrap();
    a.take_device_keys(b.device_keys()).await.unwrap();
    // Device A rotates; B doesn't know A's key yet: it waits for device sync.
    assert!(a.rotate().await.unwrap());
    let error_free = b.rotate().await.unwrap();
    assert!(!error_free, "the second registration loses");
    assert_eq!(b.alarm(), None);
    // Device sync brings A's key and kids: B reads on.
    b.take_device_keys(a.device_keys()).await.unwrap();
    assert!(b.receive_key_numbers().contains(&2));
    let (seq, _) = w.note(me, "to both");
    let report = b.receive_known(None).await.unwrap();
    assert!(received(&report.events, seq), "{:?}", report.events);
}

#[tokio::test]
async fn test_app_device_sync_with_a_bad_key_changes_nothing() {
    let w = World::new();
    let mut a = w.join("wallet").await;
    let backup = a.backup().await.unwrap();
    a.set_multi_device(true).await.unwrap();
    assert!(a.rotate().await.unwrap());
    w.clock.advance_ms(1000);
    assert!(a.rotate().await.unwrap());
    // A second device of the app, from before the rotations.
    let store_b = Arc::new(MemoryStore::new());
    let mut b = App::restore(
        w.env_on(Arc::clone(&store_b) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    let before = b.backup().await.unwrap().to_bytes().unwrap();
    let shared_before = b.device_keys();
    // The set's last key carries a record another app signed.
    let mut keys = a.device_keys();
    assert_eq!(keys.receive_keys.len(), 3);
    let lone = w.join("phone").await;
    let foreign = lone.device_keys();
    if let (Some(last), Some(bad)) = (keys.receive_keys.last_mut(), foreign.receive_keys.first()) {
        last.record = bad.record.clone();
    }
    let error = b.take_device_keys(keys).await.unwrap_err();
    assert!(matches!(error, AppError::InvalidData(_)), "{error:?}");
    // Nothing of the set was taken, in memory or in a backup.
    assert_eq!(b.receive_key_numbers(), vec![0]);
    assert_eq!(b.device_keys(), shared_before);
    assert_eq!(b.backup().await.unwrap().to_bytes().unwrap(), before);
    assert!(!b.state.device.multi_device);
}

#[tokio::test]
async fn test_app_device_sync_without_the_key_pauses() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.set_multi_device(true).await.unwrap();
    let at_ms = w.clock.now_ms();
    other_copy_registers(&w.dispatch, &app.cert().clone(), 1);
    // A newer key than every one held: the read stops and waits for device sync.
    let report = app.receive(None).await.unwrap();
    assert!(report.stopped);
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::AwaitingDeviceSync { n: 1 }
    )));
    assert_eq!(app.pause(), None);
    // The sync shows no device made it.
    let other = World::new();
    let mut lone = other.join("wallet").await;
    lone.set_multi_device(true).await.unwrap();
    let error = app.take_device_keys(lone.device_keys()).await.unwrap_err();
    assert_eq!(error, AppError::Refused(Refusal::Paused));
    assert_eq!(app.pause().map(|pause| pause.n), Some(1));
    assert_eq!(elsewhere(&app.take_events()), vec![(1, Some(at_ms))]);
}

#[tokio::test]
async fn test_app_equivocation_stops_the_app() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let doc = w.next_doc(|_| {});
    app.receive(None).await.unwrap();
    assert_eq!(app.own_identity().version(), doc.version());
    // Another body at the same version.
    let mut body = doc.body().clone();
    body.data_epoch += 1;
    let other = IdentityDoc::sign(&w.alice, body).unwrap();
    w.dispatch.deliver_identity(&other).unwrap();
    let error = app.receive(None).await.unwrap_err();
    assert_eq!(
        error,
        AppError::Alarm(Alarm::Equivocation {
            version: doc.version()
        })
    );
    assert_eq!(
        app.receive(None).await.unwrap_err(),
        AppError::Refused(Refusal::Stopped)
    );
    assert!(app.may_attempt(false).is_err());
}

#[tokio::test]
async fn test_app_newer_identity_is_taken_and_older_ignored() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let v_before = app.own_identity().version();
    w.next_doc(|_| {});
    let report = app.receive(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::IdentityUpdated { .. }
    )));
    assert_eq!(app.own_identity().version(), v_before + 1);
    assert!(app.may_attempt(true).is_ok());
}

#[tokio::test]
async fn test_app_rollback_is_detected() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    w.note(me, "one");
    let before = w.dispatch.tip_seq();
    w.next_doc(|_| {});
    app.receive(None).await.unwrap();
    // The service loses its last item and serves on.
    w.dispatch.roll_back_to(before);
    let error = app.receive(None).await.unwrap_err();
    assert!(
        matches!(error, AppError::Alarm(Alarm::Rollback { .. })),
        "{error:?}"
    );
    assert!(app.may_attempt(false).is_err());
}

#[tokio::test]
async fn test_app_fork_is_detected() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let before = w.dispatch.tip_seq();
    w.next_doc(|_| {});
    app.receive(None).await.unwrap();
    // The service replaces its last item with another one at the same place.
    w.dispatch.roll_back_to(before);
    let mut body = w.signer.body();
    body.version += 1;
    let other = IdentityDoc::sign(&w.alice, body).unwrap();
    w.dispatch.deliver_identity(&other).unwrap();
    let error = app.receive(None).await.unwrap_err();
    assert!(matches!(error, AppError::Alarm(_)), "{error:?}");
}

#[tokio::test]
async fn test_app_duplicate_message_is_applied_once() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let (_, message) = w.note(me, "once");
    app.receive(None).await.unwrap();
    // The same signed plaintext again, as a re-send.
    let plaintext = message.sign(&w.bob_keys).unwrap();
    let again = w
        .dispatch
        .send_plaintext(w.bob.public(), &w.bob_cert, &plaintext, &[me])
        .unwrap();
    let report = app.receive(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::Duplicate { seq, conflicting: false } if *seq == again
    )));
    assert_eq!(w.effects(), 1);
    // Another message under the same `msg_id`: a conflict.
    let mut other = message.clone();
    other.body.insert("text".into(), json!("changed"));
    let plaintext = other.sign(&w.bob_keys).unwrap();
    let third = w
        .dispatch
        .send_plaintext(w.bob.public(), &w.bob_cert, &plaintext, &[me])
        .unwrap();
    let report = app.receive(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::Duplicate { seq, conflicting: true } if *seq == third
    )));
    assert_eq!(w.effects(), 1);
    assert!(app.cursor().seq >= third);
}

#[tokio::test]
async fn test_app_body_that_fails_check_10_is_dropped_and_passed() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let (seq, _) = w
        .dispatch
        .send(
            &w.bob,
            &w.bob_keys,
            &w.bob_cert,
            "sample.note",
            json!({ "other": 1 }),
            &[me],
        )
        .unwrap();
    let report = app.receive(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::MessageDropped { check: 10, seq: s, .. } if *s == seq
    )));
    assert!(app.cursor().seq >= seq);
    assert_eq!(w.effects(), 0);
}

#[tokio::test]
async fn test_app_message_failing_a_scope_check_is_dropped() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let (seq, _) = w
        .dispatch
        .send(
            &w.bob,
            &w.bob_keys,
            &w.bob_cert,
            "sample.unknown",
            json!({ "text": "x" }),
            &[app.app_id()],
        )
        .unwrap();
    let report = app.receive(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::MessageDropped { check: 8, seq: s, .. } if *s == seq
    )));
}

#[tokio::test]
async fn test_app_unopenable_entry_asks_a_resend_from_the_cursor_time_on() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    w.note(me, "first");
    app.receive(None).await.unwrap();
    // Sealed to a key the app doesn't hold.
    let stranger = ReceiveKey::from_secret(9, [45; 32]);
    let sealed = |w: &World| {
        let message = pubky_dispatch_core::message::Message::new(
            "sample.note",
            Sender::of_app(w.bob.public(), &w.bob_keys),
            w.alice.public(),
            w.clock.now_ms(),
            vec![],
            Map::new(),
        )
        .unwrap();
        message
            .sign(&w.bob_keys)
            .unwrap()
            .seal(&w.alice.public(), &[Recipient::new(stranger.public)], false)
            .unwrap()
    };
    let seq = w
        .dispatch
        .send_envelope(w.bob.public(), &w.bob_cert, sealed(&w), &[me]);
    let report = app.receive(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::Unopenable { seq: s, resend_asked: true } if *s == seq
    )));
    assert_eq!(w.protocol.resends.lock().unwrap().len(), 1);
    assert!(app.cursor().seq >= seq);
    // One accepted before the cursor's time, less the tolerance: passed, nothing asked.
    let now = w.clock.now_ms();
    w.clock.set_ms(now - 2 * CLOCK_TOLERANCE_MS);
    let old = w
        .dispatch
        .send_envelope(w.bob.public(), &w.bob_cert, sealed(&w), &[me]);
    w.clock.set_ms(now);
    let report = app.receive(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::Unopenable { seq: s, resend_asked: false } if *s == old
    )));
    assert_eq!(w.protocol.resends.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn test_app_unreadable_entry_asks_only_after_a_verified_departure() {
    let w = World::new();
    let mut wallet = w.join("wallet").await;
    let mut phone = w.join("phone").await;
    wallet.receive(None).await.unwrap();
    // No departure: the service's word alone isn't enough.
    let seq = w.dispatch.push_unreadable(w.bob.public(), w.clock.now_ms());
    let report = wallet.receive(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::Unreadable { seq: s, resend_asked: false } if *s == seq
    )));
    // The phone leaves; an entry accepted before its departure is asked again.
    let accepted = w.clock.now_ms();
    w.clock.advance_ms(1000);
    phone
        .leave(LeaveMode::Immediate(UserConfirmed::new()))
        .await
        .unwrap();
    let seq = w.dispatch.push_unreadable(w.bob.public(), accepted);
    let report = wallet.receive(None).await.unwrap();
    assert!(
        has(&report.events, |e| matches!(
            e,
            AppEvent::Unreadable { seq: s, resend_asked: true } if *s == seq
        )),
        "{:?}",
        report.events
    );
    assert_eq!(w.protocol.resends.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn test_mixed_page_claim_changed_and_unreadable_preserves_order_and_retry_semantics() {
    use crate::app::{ClaimOp, ObligationDeadline};
    use crate::error::StoreError;
    use crate::store::{StateStore, StoreHandle};

    let w = World::new();
    let backing: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
    let wallet_req = w
        .signer
        .approve(
            &app_keys("wallet"),
            &AppSpec::new(&["sample-a"]).with_permissions(&Permission::ALL),
        )
        .unwrap();
    let mut wallet = App::join(
        w.env_on(Arc::clone(&backing)),
        w.protocol.clone(),
        World::config(),
        wallet_req,
    )
    .await
    .unwrap();
    wallet.know(&w.bob.public()).await;
    let mut phone = join_holding(&w, "phone", &Permission::ALL).await;
    let mut writer = join_holding(&w, "writer", &Permission::ALL).await;
    wallet.receive(None).await.unwrap();

    // (a) `ClaimChanged` followed by `Unreadable { resend_asked: false }` on one page:
    // both informational events emit immediately in exact FIFO order `[ClaimChanged, Unreadable]`
    // on both the failed commit and its retry (at-least-once immediate notification, not
    // exactly-once suppression), and retry commits the page cleanly.
    let claim_a = [0x41; 32];
    phone
        .write_claim(
            ClaimOp::attempt(claim_a, 0, [0x51; 16], 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    let seq_no_resend = w.dispatch.push_unreadable(w.bob.public(), w.clock.now_ms());

    let fault_a = Arc::new(FaultStore::new(Arc::clone(&backing), StoreFault::None));
    fault_a.fail_put_once(crate::app::state::key::CURSOR.as_bytes());
    wallet.set_store(StoreHandle::inline(
        Arc::clone(&fault_a) as Arc<dyn StateStore>
    ));
    assert!(matches!(
        wallet.receive(None).await,
        Err(AppError::Store(StoreError::Unavailable))
    ));
    let failed_a = wallet.take_events();
    let failed_claim_pos = failed_a
        .iter()
        .position(|e| matches!(e, AppEvent::ClaimChanged { claim_key } if *claim_key == claim_a))
        .expect("expected ClaimChanged on failed page commit");
    let failed_unreadable_pos = failed_a
        .iter()
        .position(|e| {
            matches!(
                e,
                AppEvent::Unreadable {
                    seq,
                    resend_asked: false
                } if *seq == seq_no_resend
            )
        })
        .expect("expected Unreadable { resend_asked: false } on failed page commit");
    assert!(failed_claim_pos < failed_unreadable_pos, "{failed_a:?}");

    wallet.set_store(StoreHandle::inline(Arc::clone(&backing)));
    let report_a = wallet.receive(None).await.unwrap();
    let claim_pos = report_a
        .events
        .iter()
        .position(|e| matches!(e, AppEvent::ClaimChanged { claim_key } if *claim_key == claim_a))
        .expect("expected ClaimChanged");
    let unreadable_pos = report_a
        .events
        .iter()
        .position(|e| {
            matches!(
                e,
                AppEvent::Unreadable {
                    seq,
                    resend_asked: false
                } if *seq == seq_no_resend
            )
        })
        .expect("expected Unreadable { resend_asked: false }");
    assert!(claim_pos < unreadable_pos, "{:?}", report_a.events);

    // (b) `ClaimChanged` followed by `Unreadable { resend_asked: true }` and a later item whose
    // commit fails: `ask_resend_if` already flushed `ClaimChanged` and committed the resend call,
    // so both `ClaimChanged` and `Unreadable { resend_asked: true }` survive the later failure in
    // exact FIFO order and the resend callback runs only once.
    let accepted = w.clock.now_ms();
    w.clock.advance_ms(1_000);
    phone
        .leave(LeaveMode::Immediate(UserConfirmed::new()))
        .await
        .unwrap();
    wallet.receive(None).await.unwrap();

    let claim_b = [0x42; 32];
    writer
        .write_claim(
            ClaimOp::attempt(claim_b, 0, [0x52; 16], 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    let seq_resend = w.dispatch.push_unreadable(w.bob.public(), accepted);
    let (later_seq, _) = w.note(wallet.app_id(), "after-unreadable-resend");

    let fault_b = Arc::new(FaultStore::new(Arc::clone(&backing), StoreFault::None));
    fault_b.fail_put_once(crate::app::state::key::PENDING_EFFECT.as_bytes());
    wallet.set_store(StoreHandle::inline(
        Arc::clone(&fault_b) as Arc<dyn StateStore>
    ));
    assert!(matches!(
        wallet.receive(None).await,
        Err(AppError::Store(StoreError::Unavailable))
    ));
    let failed_b = wallet.take_events();
    let claim_b_pos = failed_b
        .iter()
        .position(|e| matches!(e, AppEvent::ClaimChanged { claim_key } if *claim_key == claim_b))
        .expect("expected ClaimChanged preserved on later failure");
    let unreadable_b_pos = failed_b
        .iter()
        .position(|e| {
            matches!(
                e,
                AppEvent::Unreadable {
                    seq,
                    resend_asked: true
                } if *seq == seq_resend
            )
        })
        .expect("expected Unreadable { resend_asked: true } preserved on later failure");
    assert!(claim_b_pos < unreadable_b_pos, "{failed_b:?}");
    assert!(
        !failed_b
            .iter()
            .any(|e| matches!(e, AppEvent::MessageReceived { seq, .. } if *seq == later_seq)),
        "{failed_b:?}"
    );
    assert_eq!(w.protocol.resends.lock().unwrap().len(), 1);

    wallet.set_store(StoreHandle::inline(Arc::clone(&backing)));
    let recovered = wallet.receive(None).await.unwrap();
    assert!(
        recovered
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::MessageReceived { seq, .. } if *seq == later_seq)),
        "{:?}",
        recovered.events
    );
    assert!(
        !recovered.events.iter().any(|e| matches!(
            e,
            AppEvent::ClaimChanged { claim_key } if *claim_key == claim_b
        )),
        "{:?}",
        recovered.events
    );
    assert!(
        !recovered.events.iter().any(|e| matches!(
            e,
            AppEvent::Unreadable {
                seq,
                resend_asked: true
            } if *seq == seq_resend
        )),
        "{:?}",
        recovered.events
    );
    assert_eq!(w.protocol.resends.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn test_mixed_page_reports_preserve_exact_fifo_order_and_single_commit() {
    use crate::app::{ClaimOp, ObligationDeadline};
    use crate::store::{StateStore, StoreHandle};

    let w = World::new();
    let backing: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
    let wallet_req = w
        .signer
        .approve(
            &app_keys("wallet"),
            &AppSpec::new(&["sample-a"]).with_permissions(&Permission::ALL),
        )
        .unwrap();
    let mut wallet = App::join(
        w.env_on(Arc::clone(&backing)),
        w.protocol.clone(),
        World::config(),
        wallet_req,
    )
    .await
    .unwrap();
    let me = wallet.app_id();
    wallet.know(&w.bob.public()).await;
    let mut phone = join_holding(&w, "phone", &Permission::ALL).await;

    // Receive one initial message and warm-up claim so the processed pair exists for the
    // duplicate check, `phone`'s writer cert is already cached, and `cursor.time_ms` is
    // anchored at `now` for the no-resend `Unopenable` entry.
    let (_, orig_msg) = w.note(me, "orig");
    phone
        .write_claim(
            ClaimOp::attempt([0x40; 32], 0, [0x50; 16], 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    wallet.receive(None).await.unwrap();
    let orig_plaintext = orig_msg.sign(&w.bob_keys).unwrap();
    let mut conflict_msg = orig_msg.clone();
    conflict_msg.body.insert("text".into(), json!("conflict"));
    let conflict_plaintext = conflict_msg.sign(&w.bob_keys).unwrap();
    let now = w.clock.now_ms();

    // Build a single feed page combining all informational events plus a trailing `Held`
    // from an unknown sender in exact seq order:
    // [ClaimChanged, Unreadable(false), Unopenable(false), MessageDropped(check 8),
    //  Duplicate(false), Duplicate(true), Held].
    let claim_key = [0x43; 32];
    phone
        .write_claim(
            ClaimOp::attempt(claim_key, 0, [0x53; 16], 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    let seq_unreadable = w.dispatch.push_unreadable(w.bob.public(), now);
    let stranger = ReceiveKey::from_secret(9, [47; 32]);
    let unopenable_msg = pubky_dispatch_core::message::Message::new(
        "sample.note",
        Sender::of_app(w.bob.public(), &w.bob_keys),
        w.alice.public(),
        now,
        vec![],
        Map::new(),
    )
    .unwrap();
    let sealed_unopenable = unopenable_msg
        .sign(&w.bob_keys)
        .unwrap()
        .seal(&w.alice.public(), &[Recipient::new(stranger.public)], false)
        .unwrap();
    w.clock.set_ms(now - 2 * CLOCK_TOLERANCE_MS);
    let seq_unopenable =
        w.dispatch
            .send_envelope(w.bob.public(), &w.bob_cert, sealed_unopenable, &[me]);
    w.clock.set_ms(now);
    let (seq_dropped, _) = w
        .dispatch
        .send(
            &w.bob,
            &w.bob_keys,
            &w.bob_cert,
            "sample.unknown",
            json!({ "text": "x" }),
            &[me],
        )
        .unwrap();
    let seq_dup = w
        .dispatch
        .send_plaintext(w.bob.public(), &w.bob_cert, &orig_plaintext, &[me])
        .unwrap();
    let seq_conflict = w
        .dispatch
        .send_plaintext(w.bob.public(), &w.bob_cert, &conflict_plaintext, &[me])
        .unwrap();
    let carol = IdentityKey::from_secret([71; 32]);
    let carol_keys = AppKeys::from_secrets([72; 32], [73; 32]);
    let carol_cert = issue_cert(&carol, &carol_keys, &AppSpec::new(&["sample-a"]), now).unwrap();
    let (seq_held, _) = w
        .dispatch
        .send(
            &carol,
            &carol_keys,
            &carol_cert,
            "sample.note",
            json!({ "text": "held" }),
            &[me],
        )
        .unwrap();

    // The entire page commits in exactly one store commit and emits every event in exact FIFO
    // feed order, with `Held` strictly after every earlier warning (zero overtaking).
    let counting = Arc::new(FaultStore::new(Arc::clone(&backing), StoreFault::None));
    wallet.set_store(StoreHandle::inline(
        Arc::clone(&counting) as Arc<dyn StateStore>
    ));
    let report = wallet.receive(None).await.unwrap();
    assert_eq!(counting.commits(), 1);
    let pos_claim = report
        .events
        .iter()
        .position(|e| matches!(e, AppEvent::ClaimChanged { claim_key: k } if *k == claim_key))
        .expect("ClaimChanged");
    let pos_unreadable = report
        .events
        .iter()
        .position(|e| {
            matches!(
                e,
                AppEvent::Unreadable {
                    seq,
                    resend_asked: false
                } if *seq == seq_unreadable
            )
        })
        .expect("Unreadable");
    let pos_unopenable = report
        .events
        .iter()
        .position(|e| {
            matches!(
                e,
                AppEvent::Unopenable {
                    seq,
                    resend_asked: false
                } if *seq == seq_unopenable
            )
        })
        .expect("Unopenable");
    let pos_dropped = report
        .events
        .iter()
        .position(|e| {
            matches!(
                e,
                AppEvent::MessageDropped {
                    seq,
                    check: 8,
                    ..
                } if *seq == seq_dropped
            )
        })
        .expect("MessageDropped");
    let pos_dup = report
        .events
        .iter()
        .position(|e| {
            matches!(
                e,
                AppEvent::Duplicate {
                    seq,
                    conflicting: false
                } if *seq == seq_dup
            )
        })
        .expect("Duplicate(false)");
    let pos_conflict = report
        .events
        .iter()
        .position(|e| {
            matches!(
                e,
                AppEvent::Duplicate {
                    seq,
                    conflicting: true
                } if *seq == seq_conflict
            )
        })
        .expect("Duplicate(true)");
    let pos_held = report
        .events
        .iter()
        .position(|e| matches!(e, AppEvent::Held { seq } if *seq == seq_held))
        .expect("Held");
    assert!(
        pos_claim < pos_unreadable
            && pos_unreadable < pos_unopenable
            && pos_unopenable < pos_dropped
            && pos_dropped < pos_dup
            && pos_dup < pos_conflict
            && pos_conflict < pos_held,
        "{:?}",
        report.events
    );
}

#[tokio::test]
async fn test_mixed_page_dropped_before_unreadable_preserves_order_and_single_commit() {
    use crate::store::{StateStore, StoreHandle};

    let w = World::new();
    let backing: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
    let wallet_req = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut wallet = App::join(
        w.env_on(Arc::clone(&backing)),
        w.protocol.clone(),
        World::config(),
        wallet_req,
    )
    .await
    .unwrap();
    let me = wallet.app_id();
    wallet.know(&w.bob.public()).await;
    wallet.receive(None).await.unwrap();
    let now = w.clock.now_ms();

    // Reverse direction: check-8 MessageDropped before no-resend Unreadable and trailing Held.
    let (seq_dropped, _) = w
        .dispatch
        .send(
            &w.bob,
            &w.bob_keys,
            &w.bob_cert,
            "sample.unknown",
            json!({ "text": "x" }),
            &[me],
        )
        .unwrap();
    let seq_unreadable = w.dispatch.push_unreadable(w.bob.public(), now);
    let carol = IdentityKey::from_secret([74; 32]);
    let carol_keys = AppKeys::from_secrets([75; 32], [76; 32]);
    let carol_cert = issue_cert(&carol, &carol_keys, &AppSpec::new(&["sample-a"]), now).unwrap();
    let (seq_held, _) = w
        .dispatch
        .send(
            &carol,
            &carol_keys,
            &carol_cert,
            "sample.note",
            json!({ "text": "held" }),
            &[me],
        )
        .unwrap();

    let counting = Arc::new(FaultStore::new(Arc::clone(&backing), StoreFault::None));
    wallet.set_store(StoreHandle::inline(
        Arc::clone(&counting) as Arc<dyn StateStore>
    ));
    let report = wallet.receive(None).await.unwrap();
    assert_eq!(counting.commits(), 1);
    let pos_dropped = report
        .events
        .iter()
        .position(|e| {
            matches!(
                e,
                AppEvent::MessageDropped {
                    seq,
                    check: 8,
                    ..
                } if *seq == seq_dropped
            )
        })
        .expect("MessageDropped");
    let pos_unreadable = report
        .events
        .iter()
        .position(|e| {
            matches!(
                e,
                AppEvent::Unreadable {
                    seq,
                    resend_asked: false
                } if *seq == seq_unreadable
            )
        })
        .expect("Unreadable");
    let pos_held = report
        .events
        .iter()
        .position(|e| matches!(e, AppEvent::Held { seq } if *seq == seq_held))
        .expect("Held");
    assert!(
        pos_dropped < pos_unreadable && pos_unreadable < pos_held,
        "{:?}",
        report.events
    );
}

#[tokio::test]
async fn test_conflicting_duplicate_survives_unknown_cursor_commit() {
    use crate::error::StoreError;
    use crate::store::{StateStore, StoreHandle};

    let w = World::new();
    let backing: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
    let wallet_req = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut wallet = App::join(
        w.env_on(Arc::clone(&backing)),
        w.protocol.clone(),
        World::config(),
        wallet_req,
    )
    .await
    .unwrap();
    let me = wallet.app_id();
    wallet.know(&w.bob.public()).await;
    let (_, orig_msg) = w.note(me, "orig");
    wallet.receive(None).await.unwrap();

    let mut conflict_msg = orig_msg.clone();
    conflict_msg.body.insert("text".into(), json!("changed"));
    let conflict_pt = conflict_msg.sign(&w.bob_keys).unwrap();
    let conflict_seq = w
        .dispatch
        .send_plaintext(w.bob.public(), &w.bob_cert, &conflict_pt, &[me])
        .unwrap();

    let fault = Arc::new(FaultStore::new(Arc::clone(&backing), StoreFault::None));
    fault.apply_put_once_as_unknown(crate::app::state::key::CURSOR.as_bytes());
    wallet.set_store(StoreHandle::inline(
        Arc::clone(&fault) as Arc<dyn StateStore>
    ));
    assert_eq!(
        wallet.receive(None).await.unwrap_err(),
        AppError::Store(StoreError::Unknown)
    );
    let emitted = wallet.take_events();
    assert!(
        emitted.iter().any(|e| matches!(
            e,
            AppEvent::Duplicate {
                seq,
                conflicting: true
            } if *seq == conflict_seq
        )),
        "{emitted:?}"
    );

    // On reload with the healthy backing store, the cursor is already past `conflict_seq`
    // and the conflicting duplicate is neither re-emitted nor blocking.
    wallet.set_store(StoreHandle::inline(Arc::clone(&backing)));
    let after = wallet.receive(None).await.unwrap();
    assert!(wallet.cursor().seq >= conflict_seq);
    assert!(
        !after.events.iter().any(|e| matches!(
            e,
            AppEvent::Duplicate { seq, .. } if *seq == conflict_seq
        )),
        "{:?}",
        after.events
    );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn test_conflicting_duplicate_survives_post_apply_cancellation() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::error::StoreError;
    use crate::store::{
        AcquireOutcome, CommitOutcome, KeyValue, StateStore, StoreHandle, StoreOwner, Write,
        WriteBatch,
    };

    struct PostApplyGateStore {
        inner: Arc<dyn StateStore>,
        target: Vec<u8>,
        armed: AtomicBool,
        applied: Arc<tokio::sync::Notify>,
        release: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    }

    impl PostApplyGateStore {
        fn hits_target(&self, batch: &WriteBatch) -> bool {
            batch.writes().iter().any(
                |w| matches!(w, Write::Put { key, .. } if key.as_slice() == self.target.as_slice()),
            )
        }

        fn wait_after_apply(&self) {
            if self.armed.swap(false, Ordering::AcqRel) {
                self.applied.notify_one();
                let (lock, cvar) = &*self.release;
                let mut open = lock.lock().unwrap();
                while !*open {
                    open = cvar.wait(open).unwrap();
                }
            }
        }
    }

    impl StateStore for PostApplyGateStore {
        fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
            self.inner.get(ns, key)
        }
        fn scan(
            &self,
            ns: &str,
            prefix: &[u8],
            after: Option<&[u8]>,
            limit: u32,
        ) -> Result<Vec<KeyValue>, StoreError> {
            self.inner.scan(ns, prefix, after, limit)
        }
        fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
            let hit = self.hits_target(&batch);
            self.inner.commit(batch)?;
            if hit {
                self.wait_after_apply();
            }
            Ok(())
        }
        fn acquire(&self, ns: &str, owner: StoreOwner) -> Result<AcquireOutcome, StoreError> {
            self.inner.acquire(ns, owner)
        }
        fn commit_if(
            &self,
            ns: &str,
            owner: StoreOwner,
            batch: WriteBatch,
        ) -> Result<CommitOutcome, StoreError> {
            let hit = self.hits_target(&batch);
            let outcome = self.inner.commit_if(ns, owner, batch)?;
            if hit && matches!(outcome, CommitOutcome::Applied) {
                self.wait_after_apply();
            }
            Ok(outcome)
        }
    }

    let w = World::new();
    let backing: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
    let wallet_req = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut wallet = App::join(
        w.env_on(Arc::clone(&backing)),
        w.protocol.clone(),
        World::config(),
        wallet_req,
    )
    .await
    .unwrap();
    let me = wallet.app_id();
    wallet.know(&w.bob.public()).await;
    let (_, orig_msg) = w.note(me, "orig");
    wallet.receive(None).await.unwrap();

    let mut conflict_msg = orig_msg.clone();
    conflict_msg.body.insert("text".into(), json!("changed"));
    let conflict_pt = conflict_msg.sign(&w.bob_keys).unwrap();
    let conflict_seq = w
        .dispatch
        .send_plaintext(w.bob.public(), &w.bob_cert, &conflict_pt, &[me])
        .unwrap();

    let applied = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let gated = Arc::new(PostApplyGateStore {
        inner: Arc::clone(&backing),
        target: crate::app::state::key::CURSOR.as_bytes().to_vec(),
        armed: AtomicBool::new(true),
        applied: Arc::clone(&applied),
        release: Arc::clone(&release),
    });
    wallet.set_store(StoreHandle::blocking(gated as Arc<dyn StateStore>));

    {
        let fut = wallet.receive(None);
        tokio::pin!(fut);
        tokio::select! {
            biased;
            () = applied.notified() => {}
            res = &mut fut => panic!("expected cancellation after CURSOR apply, got {res:?}"),
        }
    }
    {
        let (lock, cvar) = &*release;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }

    let emitted = wallet.take_events();
    assert!(
        emitted.iter().any(|e| matches!(
            e,
            AppEvent::Duplicate {
                seq,
                conflicting: true
            } if *seq == conflict_seq
        )),
        "{emitted:?}"
    );

    wallet.set_store(StoreHandle::inline(Arc::clone(&backing)));
    let after = wallet.receive(None).await.unwrap();
    assert!(wallet.cursor().seq >= conflict_seq);
    assert!(
        !after.events.iter().any(|e| matches!(
            e,
            AppEvent::Duplicate { seq, .. } if *seq == conflict_seq
        )),
        "{:?}",
        after.events
    );
}

#[tokio::test]
async fn test_app_missed_entries_go_to_the_protocol_from_the_cursor_time() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.note(app.app_id(), "first");
    app.receive(None).await.unwrap();
    let now = w.clock.now_ms();
    let seq = w.dispatch.push_missed(3, now - 10 * HOUR, now);
    let report = app.receive(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::Missed { entries: 3, .. }
    )));
    let missed = w.protocol.missed.lock().unwrap().clone();
    assert_eq!(missed.len(), 1);
    assert_eq!(missed[0].seq, seq);
    // Never before the cursor's time, less the tolerance.
    assert_eq!(missed[0].accepted_from_ms, now - CLOCK_TOLERANCE_MS);
}

#[tokio::test]
async fn test_app_missed_call_the_protocol_fails_is_made_again() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    w.note(me, "first");
    app.receive(None).await.unwrap();
    let now = w.clock.now_ms();
    let seq = w.dispatch.push_missed(3, now - 10 * HOUR, now);
    // The protocol can't read its state: the item is passed, its call kept.
    *w.protocol.failing.lock().unwrap() = 1;
    app.receive(None).await.unwrap();
    assert!(app.cursor().seq >= seq);
    assert!(w.protocol.missed.lock().unwrap().is_empty());
    let mark = format!("missed/{seq}");
    assert_eq!(
        app.protocol_get("sample", mark.as_bytes()).await.unwrap(),
        None
    );
    // Made again by the next read, after a load too, with what the item gave.
    let mut app = w.load(me).await;
    app.receive(None).await.unwrap();
    let missed = w.protocol.missed.lock().unwrap().clone();
    assert_eq!(missed.len(), 1);
    assert_eq!(missed[0].seq, seq);
    assert_eq!(missed[0].entries, 3);
    assert_eq!(missed[0].accepted_from_ms, now - CLOCK_TOLERANCE_MS);
    assert_eq!(missed[0].accepted_until_ms, now);
    assert_eq!(
        app.protocol_get("sample", mark.as_bytes()).await.unwrap(),
        Some(b"1".to_vec())
    );
    // Once.
    app.receive(None).await.unwrap();
    assert_eq!(w.protocol.missed.lock().unwrap().len(), 1);
}

/// Dispatch wire 7.5: the protocol is given the item's last acceptance time as well as the
/// first, raised to the time it asks from when it is earlier.
#[tokio::test]
async fn test_missed_entries_carry_the_items_last_acceptance_time() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.note(app.app_id(), "first");
    app.receive(None).await.unwrap();
    let now = w.clock.now_ms();
    let after = w.dispatch.push_missed(3, now + 10 * MINUTE, now + HOUR);
    let before = w.dispatch.push_missed(2, now - 10 * HOUR, now - 9 * HOUR);
    app.receive(None).await.unwrap();
    let missed = w.protocol.missed.lock().unwrap().clone();
    let of = |seq: u64| missed.iter().find(|m| m.seq == seq).unwrap().clone();
    let after = of(after);
    assert_eq!(
        (after.accepted_from_ms, after.accepted_until_ms),
        (now + 10 * MINUTE, now + HOUR)
    );
    // Missed before the cursor's time: from that time less the tolerance, to that time.
    let before = of(before);
    assert_eq!(before.accepted_from_ms, now - CLOCK_TOLERANCE_MS);
    assert_eq!(before.accepted_until_ms, before.accepted_from_ms);
}

/// An item whose last acceptance time doesn't parse asks for no re-send, as one whose first
/// doesn't, and still owes the listing (Dispatch wire 7.4.4).
#[tokio::test]
async fn test_missed_entries_last_time_unparsable_asks_for_nothing() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.note(app.app_id(), "first");
    app.receive(None).await.unwrap();
    let now = w.clock.now_ms();
    let seq = w.dispatch.push_missed_until_unparsable(3, now - HOUR);
    let (behind, _) = w.note(app.app_id(), "behind it");
    app.receive(None).await.unwrap();
    assert!(w.protocol.missed.lock().unwrap().is_empty());
    assert_eq!(app.owed_protocol_calls().await.unwrap(), 0);
    assert!(app.cursor().seq >= behind && behind > seq);
    // The listing it owes was made: none is owed any more, and the item behind was read.
    assert!(!app.listing_owed().await.unwrap());
}

#[tokio::test]
async fn test_app_owed_call_failing_for_good_holds_the_later_ones() {
    // Dispatch spec 8.3: every notice the protocol can't take yet is kept in feed order, and
    // the read hands nothing after it. The host is told after a few reads.
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.note(app.app_id(), "first");
    app.receive(None).await.unwrap();
    let now = w.clock.now_ms();
    let stuck = w.dispatch.push_missed(1, now - HOUR, now);
    w.protocol.failing_missed.lock().unwrap().push(stuck);
    let later = w.dispatch.push_missed(2, now - HOUR, now);
    // The first call fails: owed, and the page stops after it.
    assert!(app.receive(None).await.unwrap().stopped);
    assert_eq!(app.owed_protocol_calls().await.unwrap(), 1);
    let mut events = Vec::new();
    for _ in 0..3 {
        let report = app.receive(None).await.unwrap();
        assert!(report.stopped);
        events.extend(report.events);
    }
    assert!(w.protocol.missed.lock().unwrap().is_empty());
    assert!(
        has(&events, |e| matches!(e, AppEvent::OwedCallHeld { .. })),
        "{events:?}"
    );
    // Once the protocol takes it, the later one goes too, in order.
    w.protocol.failing_missed.lock().unwrap().clear();
    app.receive(None).await.unwrap();
    app.receive(None).await.unwrap();
    let seqs: Vec<u64> = w
        .protocol
        .missed
        .lock()
        .unwrap()
        .iter()
        .map(|m| m.seq)
        .collect();
    assert_eq!(seqs, vec![stuck, later]);
    assert_eq!(app.owed_protocol_calls().await.unwrap(), 0);
}

#[tokio::test]
async fn test_app_unreadable_entry_whose_call_fails_isnt_reported_asked() {
    let w = World::new();
    let mut wallet = w.join("wallet").await;
    let mut phone = w.join("phone").await;
    wallet.receive(None).await.unwrap();
    let accepted = w.clock.now_ms();
    w.clock.advance_ms(1000);
    phone
        .leave(LeaveMode::Immediate(UserConfirmed::new()))
        .await
        .unwrap();
    let seq = w.dispatch.push_unreadable(w.bob.public(), accepted);
    *w.protocol.failing.lock().unwrap() = 1;
    let report = wallet.receive(None).await.unwrap();
    assert!(
        has(&report.events, |e| matches!(
            e,
            AppEvent::Unreadable { seq: s, resend_asked: false } if *s == seq
        )),
        "{:?}",
        report.events
    );
    assert_eq!(wallet.owed_protocol_calls().await.unwrap(), 1);
    wallet.receive(None).await.unwrap();
    assert_eq!(w.protocol.resends.lock().unwrap().len(), 1);
    assert_eq!(wallet.owed_protocol_calls().await.unwrap(), 0);
}

#[tokio::test]
async fn test_app_restore_in_place_over_a_store_that_cant_be_read_fails() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let backup = app.backup().await.unwrap();
    assert!(!refuse_next(&w, &mut app).await.is_empty());
    drop(app);
    // The store can't be read right now: the restore fails, to be tried again.
    let store = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    store.fail_scan(b"duty/", 0);
    let failed = App::restore(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await;
    assert!(
        matches!(failed, Err(AppError::Store(crate::StoreError::Unavailable))),
        "{:?}",
        failed.map(|_| ())
    );
    // Tried again, it restores, the duty events kept.
    let mut restored = App::restore(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    assert_eq!(restored.app_id(), me);
    assert_eq!(restored.unacknowledged_events().await.unwrap().len(), 2);
}

#[tokio::test]
async fn test_app_restore_in_place_leaves_behind_what_doesnt_read_and_says_so() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = app.backup().await.unwrap();
    let duties = refuse_next(&w, &mut app).await;
    assert_eq!(duties.len(), 2);
    let now = w.clock.now_ms();
    w.dispatch.push_missed(1, now - HOUR, now);
    *w.protocol.failing.lock().unwrap() = 1;
    app.receive(None).await.unwrap();
    // One duty event's value and the owed call's don't read.
    let first = duties[0].id().unwrap().counter();
    let owed = app.reader().scan_raw("owed/").await.unwrap();
    assert_eq!(owed.len(), 1);
    let mut batch = crate::store::WriteBatch::new();
    batch
        .put(
            app.session.ns(),
            crate::app::state::key::duty(first).into_bytes(),
            b"not a value".to_vec(),
        )
        .unwrap();
    batch
        .put(
            app.session.ns(),
            format!("owed/{}", owed[0].0).into_bytes(),
            b"not a value".to_vec(),
        )
        .unwrap();
    app.session.store_for_test().commit(batch).await.unwrap();
    drop(app);
    let mut restored = App::restore(w.env(), w.protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    let events = restored.take_events();
    // The one that reads is carried with its ID; the protocol is told what was left.
    assert!(events.contains(&duties[1]), "{events:?}");
    assert!(!events.contains(&duties[0]), "{events:?}");
    assert!(
        has(&events, |e| e.is_duty()
            && matches!(
                e,
                AppEvent::RestoreLeftBehind {
                    duty_events: 1,
                    owed_calls: 1,
                    ..
                }
            )),
        "{events:?}"
    );
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
}

#[tokio::test]
async fn test_app_restore_in_place_leaves_behind_an_owed_call_that_isnt_whole() {
    // Owed calls that decode but fail the queue's own checks, a key naming no feed
    // position and a change not checked yet whose operation doesn't parse, would fail
    // every read: a restore in place doesn't carry them, says so, and the store reads.
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = app.backup().await.unwrap();
    app.receive(None).await.unwrap();
    let missed = crate::app::feed::OwedCall::from(crate::app::MissedEntries {
        read_at_ms: 6,
        seq: 1,
        entries: 1,
        accepted_from_ms: 5,
        accepted_until_ms: 6,
    });
    let unchecked = crate::app::feed::OwedCall::DenyUnverified {
        generation: 1,
        seq: 1,
        pubky: [7; 32],
        added: true,
        at_ms: 5,
        op: pubky_dispatch_core::sig::SignedDoc {
            body: "not an operation".into(),
            sig: String::new(),
        },
    };
    let mut tx = app.tx().unwrap();
    tx.put(
        &format!("{}not-a-position", crate::app::state::key::OWED_PREFIX),
        &(crate::app::feed::Owed {
            to: vec!["sample".into()],
            call: missed,
        }),
    )
    .unwrap();
    tx.put(
        &crate::app::state::key::owed(1, 1),
        &(crate::app::feed::Owed {
            to: vec!["sample".into()],
            call: unchecked,
        }),
    )
    .unwrap();
    app.commit(tx).await.unwrap();
    assert_eq!(app.owed_protocol_calls().await.unwrap(), 2);
    drop(app);
    let mut restored = App::restore(w.env(), w.protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    let events = restored.take_events();
    assert!(
        has(&events, |e| e.is_duty()
            && matches!(
                e,
                AppEvent::RestoreLeftBehind { owed_calls: 2, .. }
            )),
        "{events:?}"
    );
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
    restored.receive(None).await.unwrap();
    assert!(w.protocol.missed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_app_restore_in_place_over_a_damaged_epoch_starts_a_new_one() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = app.backup().await.unwrap();
    let duties = refuse_next(&w, &mut app).await;
    let old = last_id(&duties);
    // The store's event epoch doesn't read.
    let mut tx = app.tx().unwrap();
    tx.put(crate::app::state::key::DUTY_EPOCH, &"not an epoch")
        .unwrap();
    app.commit(tx).await.unwrap();
    drop(app);
    let mut restored = App::restore(w.env(), w.protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    // A new epoch: the kept duty events come again, under IDs of the new store.
    let events = restored.take_events();
    let ids: Vec<EventId> = events.iter().filter_map(AppEvent::id).collect();
    assert_eq!(ids.len(), duties.len(), "{events:?}");
    assert!(ids.iter().all(|id| !id.same_store(&old)), "{ids:?}");
}

#[tokio::test]
async fn test_app_resend_call_the_protocol_fails_is_made_again() {
    let w = World::new();
    let mut wallet = w.join("wallet").await;
    let mut phone = w.join("phone").await;
    wallet.receive(None).await.unwrap();
    let accepted = w.clock.now_ms();
    w.clock.advance_ms(1000);
    phone
        .leave(LeaveMode::Immediate(UserConfirmed::new()))
        .await
        .unwrap();
    let seq = w.dispatch.push_unreadable(w.bob.public(), accepted);
    // Twice in a row the protocol can't answer: the item is passed, its call kept.
    *w.protocol.failing.lock().unwrap() = 2;
    wallet.receive(None).await.unwrap();
    assert!(wallet.cursor().seq >= seq);
    wallet.receive(None).await.unwrap();
    assert!(w.protocol.resends.lock().unwrap().is_empty());
    let mark = format!("resend/{accepted}");
    assert_eq!(
        wallet
            .protocol_get("sample", mark.as_bytes())
            .await
            .unwrap(),
        None
    );
    // Then it answers: the same request, once.
    wallet.receive(None).await.unwrap();
    wallet.receive(None).await.unwrap();
    let resends = w.protocol.resends.lock().unwrap().clone();
    assert_eq!(resends.len(), 1);
    assert_eq!(resends[0].sender, w.bob.public());
    assert_eq!(resends[0].accepted_from_ms, accepted);
    assert_eq!(resends[0].accepted_until_ms, accepted);
    assert_eq!(resends[0].reason, crate::app::ResendReason::Unreadable);
    assert_eq!(
        wallet
            .protocol_get("sample", mark.as_bytes())
            .await
            .unwrap(),
        Some(b"1".to_vec())
    );
}

#[tokio::test]
async fn test_app_holds_then_parks_an_unverifiable_sender() {
    let w = World::new();
    let mut wallet = w.join_knowing_nobody("wallet").await;
    let phone = w.join("phone").await;
    let me = wallet.app_id();
    w.homeserver.set_down(true);
    let (held, _) = w.note(me, "held");
    // A message from an own app after it goes on.
    let (later, _) = notice(&w, &phone, me, "hi");
    let report = wallet.receive_known(None).await.unwrap();
    assert!(has(
        &report.events,
        |e| matches!(e, AppEvent::Held { seq } if *seq == held)
    ));
    assert!(received(&report.events, later));
    // The cursor stays before the held entry, so the inbox keeps it.
    assert!(wallet.cursor().seq < held);
    // Read again: the held one is still held, the later one isn't processed twice.
    let report = wallet.receive_known(None).await.unwrap();
    assert!(!received(&report.events, later));
    // After the bounded wait it is stored locally and passed.
    w.clock.advance_ms(25 * HOUR);
    let report = wallet.receive_known(None).await.unwrap();
    let stored_id = report
        .events
        .iter()
        .find_map(|e| match e {
            AppEvent::Parked {
                id: None,
                seq,
                stored_id,
                reason: ParkReason::Unverifiable,
            } if *seq == held => Some(*stored_id),
            _ => None,
        })
        .unwrap();
    // The event names the entry by its local ID, the key it is stored under.
    assert_eq!(wallet.stored_id_at(held), Some(stored_id));
    assert!(wallet.cursor().seq >= later);
    assert_eq!(w.effects(), 0, "{:?}", report.events);
    // Once the sender can be checked, it is applied.
    w.homeserver.set_down(false);
    let report = wallet.receive_known(None).await.unwrap();
    assert!(has(
        &report.events,
        |e| matches!(e, AppEvent::Unparked { seq, stored_id: s } if *seq == held && *s == stored_id)
    ));
    assert_eq!(w.effects(), 1);
}

#[tokio::test]
async fn test_app_quota_parks_the_entry_and_writes_later() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let (seq, _) = w.note(app.app_id(), "big");
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::QuotaExceeded,
        current: json!({}),
    });
    let report = app.receive(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::Parked { id: None, seq: s, reason: ParkReason::Quota, .. } if *s == seq
    )));
    assert!(app.cursor().seq >= seq, "the feed never stalls");
    assert_eq!(w.effects(), 0);
    app.receive(None).await.unwrap();
    assert_eq!(w.effects(), 1);
}

#[tokio::test]
async fn test_app_conflict_rebuilds_the_effect_once() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.protocol.contend_reply_grant(&mut app).await;
    let (seq, _) = w.note(app.app_id(), "contended");
    let report = app.receive(None).await.unwrap();
    assert!(received(&report.events, seq));
    let calls = w.protocol.received.lock().unwrap().clone();
    assert_eq!(calls.len(), 2);
    assert!(
        !calls[0].2 && calls[1].2,
        "the second call carries the conflict"
    );
    assert_eq!(w.effects(), 1);
}

#[tokio::test]
async fn test_app_lost_answer_resends_the_same_batch() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let (seq, _) = w.note(app.app_id(), "once");
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive(None).await.is_err());
    let report = app.receive(None).await.unwrap();
    assert!(received(&report.events, seq), "{:?}", report.events);
    assert_eq!(w.effects(), 1);
}

#[tokio::test]
async fn test_feed_page_without_items_is_refused_and_moves_nothing() {
    // Read as an empty page scanned through `next`, a page without `items` would pass over
    // an entry unseen, since entries aren't chained, and would stop the app on a rollback
    // alarm when it skips a chain item. So the page is refused, and nothing moves.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.receive(None).await.unwrap();
    let leave_out_items = || {
        w.dispatch.fail_next(Fault::LeaveOut {
            path: "feed".into(),
            member: "items".into(),
        });
    };
    let refused = |error: AppError| {
        assert!(
            matches!(error, AppError::Dispatch(ClientError::InvalidResponse(_))),
            "{error:?}"
        );
    };
    // An entry.
    let before = app.cursor();
    let (seq, _) = w.note(app.app_id(), "kept");
    leave_out_items();
    refused(app.receive(None).await.unwrap_err());
    assert_eq!(app.cursor(), before);
    let report = app.receive(None).await.unwrap();
    assert!(received(&report.events, seq), "{:?}", report.events);
    // A chain item.
    let before = app.cursor();
    w.next_doc(|_| {});
    leave_out_items();
    refused(app.receive(None).await.unwrap_err());
    assert_eq!(app.cursor(), before);
    app.receive(None).await.unwrap();
    assert_eq!(app.cursor().seq, w.dispatch.tip_seq());
}

#[tokio::test]
async fn test_scripted_dispatch_refuses_a_cursor_outside_the_sequence() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let newest = w.dispatch.seq();
    let before = w.dispatch.app(&me).cursor;
    let cursor = |generation, seq| {
        crate::client::Batch::cursor_only(pubky_dispatch_core::ops::Position { generation, seq })
    };
    for (generation, seq) in [(77, 10_000), (1, newest + 1), (2, 0)] {
        let error = app.submit(&cursor(generation, seq)).await.unwrap_err();
        assert_eq!(
            error.code(),
            Some(ErrorCode::BadRequest),
            "{generation}:{seq}"
        );
        assert_eq!(w.dispatch.app(&me).cursor, before);
    }
    app.submit(&cursor(1, newest)).await.unwrap();
    assert_eq!(w.dispatch.app(&me).cursor, newest);
}

#[tokio::test]
async fn test_scripted_dispatch_pages_the_feed_by_bytes_never_inside_a_batch() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let notes: Vec<u64> = (0..3).map(|i| w.note(me, &format!("note {i}")).0).collect();
    // A budget below one item: each page holds its first item or batch alone (Dispatch wire
    // 7.4.4).
    w.dispatch.lock().max_page_bytes = 1;
    let query = |seq| crate::client::answers::FeedQuery {
        after: Some(pubky_dispatch_core::ops::Position { generation: 1, seq }),
        limit: Some(100),
        wait: None,
    };
    // A batch comes whole, as the join's record and first receive key do.
    let batch_of = |item: &crate::client::answers::FeedItem| match item {
        crate::client::answers::FeedItem::Chain(chain) => chain
            .stub
            .open()
            .ok()
            .and_then(|env| env.batch)
            .map(|b| b.id),
        _ => None,
    };
    let mut after = 0;
    let mut whole_batch = false;
    loop {
        let page = app.client.feed(query(after)).await.unwrap();
        if page.items.len() > 1 {
            let first = batch_of(&page.items[0]);
            assert!(first.is_some(), "{:?}", page.items);
            assert!(page.items.iter().all(|item| batch_of(item) == first));
            whole_batch = true;
        }
        if !page.more {
            break;
        }
        assert!(!page.items.is_empty(), "a page holds at least one item");
        after = page.next.seq;
    }
    assert!(whole_batch);
    // The app reads them all, a page at a time.
    let report = app.receive(None).await.unwrap();
    for seq in notes {
        assert!(received(&report.events, seq), "{:?}", report.events);
    }
}

#[tokio::test]
async fn test_app_defers_a_cursor_only_move() {
    let w = World::new();
    let mut wallet = w.join("wallet").await;
    let phone = w.join("phone").await;
    let me = wallet.app_id();
    let (seq, _) = notice(&w, &phone, me, "no effect");
    wallet.receive(None).await.unwrap();
    assert!(wallet.cursor().seq >= seq);
    assert!(w.dispatch.app(&me).cursor < seq, "deferred");
    w.clock.advance_ms(3_000);
    wallet.receive(None).await.unwrap();
    assert!(w.dispatch.app(&me).cursor >= seq);
    // A move before going to the background is sent at once.
    let (seq, _) = notice(&w, &phone, me, "again");
    wallet.receive(None).await.unwrap();
    wallet.flush_cursor().await.unwrap();
    assert!(w.dispatch.app(&me).cursor >= seq);
}

#[tokio::test]
async fn test_app_renewal_is_picked_up_once_listed() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let old = app.cert().clone();
    let renewed = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms() + 1000,
        &["sample-a"],
    );
    w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: me,
            cert: renewed.signed().clone(),
        })
        .unwrap();
    let report = app.receive(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(e, AppEvent::RenewalSeen)));
    assert_eq!(app.cert().hash(), old.hash(), "not listed yet");
    w.clock.advance_ms(1);
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
        body.apps.push(ListedApp {
            app_id: me,
            cert: renewed.hash(),
        });
        body.renewed.push(RenewedCert {
            app_id: me,
            cert: old.hash(),
            until: None,
        });
    });
    let report = app.receive(None).await.unwrap();
    assert!(
        has(&report.events, |e| matches!(
            e,
            AppEvent::CertificateTaken { .. }
        )),
        "{:?}",
        report.events
    );
    assert_eq!(app.cert().hash(), renewed.hash());
    // The record carrying it was delivered.
    assert_eq!(
        w.dispatch.app(&me).cert.map(|c| c.hash()),
        Some(renewed.hash())
    );
    // The app goes on with it: a note still arrives.
    let (seq, _) = w.note(me, "after");
    let report = app.receive(None).await.unwrap();
    assert!(received(&report.events, seq));
}

/// A restore from a backup older than a renewal the other device of the app took and
/// delivered: the renewal's `cert.put` is a stub by then, carried by the app's record, and
/// the backup's `identity.json` lists the earlier certificate. The restored app learns the
/// listed one from the current `identity.json` and its own record in the directory, and
/// takes it at its first read (Dispatch spec 3.2 step 3, 12.4 step 1).
#[tokio::test]
async fn test_app_restore_takes_a_renewal_another_device_took() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let backup = app.backup().await.unwrap();
    let earlier = app.cert().clone();
    w.clock.advance_ms(HOUR);
    renew_listed(&w, &app);
    app.receive(None).await.unwrap();
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let renewed = app.cert().clone();
    assert_ne!(renewed.hash(), earlier.hash());
    assert_eq!(
        w.dispatch.app(&me).cert.map(|c| c.hash()),
        Some(renewed.hash())
    );
    drop(app);
    let (mut restored, _) = restored(&w, &backup).await;
    assert_eq!(restored.cert().hash(), earlier.hash());
    let report = restored.receive(None).await.unwrap();
    assert!(
        has(&report.events, |e| matches!(
            e,
            AppEvent::CertificateTaken { .. }
        )),
        "{:?}",
        report.events
    );
    assert_eq!(restored.cert().hash(), renewed.hash());
    assert_eq!(
        restored.own_identity().listed_cert(&me),
        Some(renewed.hash())
    );
}

/// The failure path: the current `identity.json` lists a newer renewal while the one the
/// other device took is still open, so the own record in the directory carries a
/// certificate that isn't the listed one, and the cert.put of the listed one never came.
/// The restored app takes neither: not the record's, which isn't listed, nor the listed
/// one, which nothing shows it.
#[tokio::test]
async fn test_app_restore_takes_no_listed_certificate_it_cant_verify() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let backup = app.backup().await.unwrap();
    let earlier = app.cert().clone();
    w.clock.advance_ms(HOUR);
    renew_listed(&w, &app);
    app.receive(None).await.unwrap();
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let renewed = app.cert().clone();
    assert_ne!(renewed.hash(), earlier.hash());
    let unshown = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms() + 1000,
        &["sample-a"],
    );
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
        body.apps.push(ListedApp {
            app_id: me,
            cert: unshown.hash(),
        });
        body.renewed.push(RenewedCert {
            app_id: me,
            cert: renewed.hash(),
            until: None,
        });
    });
    drop(app);
    let (mut restored, _) = restored(&w, &backup).await;
    let report = restored.receive(None).await.unwrap();
    assert!(
        !has(&report.events, |e| matches!(
            e,
            AppEvent::CertificateTaken { .. }
        )),
        "{:?}",
        report.events
    );
    assert_eq!(restored.cert().hash(), earlier.hash());
    assert_eq!(
        restored.own_identity().listed_cert(&me),
        Some(unshown.hash()),
        "the newest document was read"
    );
}

/// The directory's newer document removes the app: the restored read stops there, and
/// neither checks its receive key nor registers one at this Dispatch.
#[tokio::test]
async fn test_app_restore_removed_by_a_newer_document_registers_nothing() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let backup = backup_then_rotate(&w, &mut app).await;
    drop(app);
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
        body.removed.push(RemovedApp {
            app_id: me,
            distrust_from: START,
        });
    });
    let applied = w.dispatch.applied().len();
    let (mut restored, _) = restored(&w, &backup).await;
    let report = restored.receive(None).await.unwrap();
    assert!(report.stopped);
    assert!(
        has(&report.events, |e| matches!(e, AppEvent::Removed)),
        "{:?}",
        report.events
    );
    assert_eq!(w.dispatch.applied().len(), applied, "nothing registered");
}

/// The restore's directory read brings a newer document naming the next generation:
/// `take_listed_cert` takes it and reports the app not current here, before the restore's
/// key check, which would register a key at the generation the app leaves. A read follows
/// the change at its start (`follow_provider_change`) before it gets here; this is the
/// guard for a document that arrives between the two.
#[tokio::test]
async fn test_app_restore_listed_cert_stops_at_a_newer_generation() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = backup_then_rotate(&w, &mut app).await;
    drop(app);
    let mut body = w.dispatch.identity_doc().unwrap().body().clone();
    body.version += 1;
    body.generation += 1;
    let doc = IdentityDoc::sign(&w.alice, body).unwrap();
    w.dispatch.deliver_identity(&doc).unwrap();
    let (mut restored, _) = restored(&w, &backup).await;
    let applied = w.dispatch.applied().len();
    // The feed also answers at the new generation, but supplies no identity document.
    assert!(matches!(
        restored.check_for_move().await,
        Err(AppError::Refused(Refusal::NotNow(_)))
    ));
    assert_eq!(restored.own_identity().generation(), 1);
    assert!(matches!(
        restored.take_listed_cert().await.unwrap(),
        crate::app::renewal::Listed::NotCurrentHere
    ));
    assert_eq!(restored.own_identity().generation(), 2);
    assert!(restored.not_current_here().is_some());
    assert_eq!(w.dispatch.applied().len(), applied, "nothing registered");
}

/// A listed certificate that isn't a renewal of the one held, an earlier one, isn't taken.
#[tokio::test]
async fn test_app_restore_takes_no_listed_certificate_older_than_its_own() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let first = app.cert().clone();
    let before = w.dispatch.app(&me);
    w.clock.advance_ms(HOUR);
    renew_listed(&w, &app);
    app.receive(None).await.unwrap();
    app.receive(None).await.unwrap();
    let renewed = app.cert().clone();
    assert_ne!(renewed.hash(), first.hash());
    let backup = app.backup().await.unwrap();
    drop(app);
    // The Dispatch holds the first certificate's record again, and a newer document lists it.
    {
        let mut inner = w.dispatch.lock();
        let held = inner.apps.get_mut(&me).unwrap();
        held.record = before.record.clone();
        held.cert = before.cert.clone();
        held.renewed = None;
    }
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
        body.apps.push(ListedApp {
            app_id: me,
            cert: first.hash(),
        });
        body.renewed.clear();
    });
    let (mut restored, _) = restored(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(restored.own_identity().listed_cert(&me), Some(first.hash()));
    assert_eq!(restored.cert().hash(), renewed.hash());
}

#[tokio::test]
async fn test_app_expired_certificate_is_renewed_by_the_signer_alone() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let old = app.cert().clone();
    // The certificate expires: the Dispatch refuses the app everything, its feed read too.
    w.clock.set_ms(old.expires_at() + 1);
    let Err(AppError::Dispatch(crate::ClientError::Dispatch { code, .. })) =
        app.receive(None).await
    else {
        panic!("an expired app is refused");
    };
    assert_eq!(code, ErrorCode::CertExpired);
    // Step 1: the signer stores the renewed certificate with a full bundle made for it, in
    // one batch, while the document still lists the expired certificate.
    let renewed = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    let has_keys = |s: &str| SampleProtocol::default().has_keys(s);
    let epoch = w.dispatch.identity_doc().unwrap().data_epoch();
    let mut batch = vec![OpKind::CertPut {
        target_app_id: me,
        cert: renewed.signed().clone(),
    }];
    for part in seal_bundle_parts(&w.alice, &renewed, 1, epoch, &has_keys).unwrap() {
        batch.push(OpKind::KeyBundlePut(KeyBundlePut {
            target_app_id: me,
            bundle: part.bundle,
            first_epoch: part.first_epoch,
            last_epoch: part.last_epoch,
        }));
    }
    w.dispatch.signer_batch(batch).unwrap();
    // Still expired until the document lists the renewal.
    assert!(app.receive(None).await.is_err());
    // Step 2: the delivery listing the new certificate. From it the Dispatch checks the app
    // against the renewed certificate, so the app reads its feed again, takes the
    // certificate and delivers its record carrying it.
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
        body.apps.push(ListedApp {
            app_id: me,
            cert: renewed.hash(),
        });
        body.renewed.push(RenewedCert {
            app_id: me,
            cert: old.hash(),
            until: None,
        });
    });
    let report = app.receive(None).await.unwrap();
    assert!(
        has(&report.events, |e| matches!(
            e,
            AppEvent::CertificateTaken { .. }
        )),
        "{:?}",
        report.events
    );
    assert_eq!(app.cert().hash(), renewed.hash());
    assert_eq!(
        w.dispatch.app(&me).cert.map(|c| c.hash()),
        Some(renewed.hash())
    );
    // The app goes on with it, and holds the keys the renewal's bundle gave.
    app.receive(None).await.unwrap();
    assert_eq!(
        app.scope_key(epoch, "sample-a"),
        Some(w.alice.scope_key(epoch, "sample-a"))
    );
}

/// An app of `w` whose device clock is its own, starting `offset_ms` from the service's.
async fn app_with_its_own_clock(w: &World, offset_ms: i64) -> (App, Arc<TestClock>) {
    let start = w.clock.now_ms().saturating_add_signed(offset_ms);
    let clock = Arc::new(TestClock::new(start));
    let mut env = w.env();
    env.clock = Arc::clone(&clock) as Arc<dyn Clock>;
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let app = App::join(env, w.protocol.clone(), World::config(), request)
        .await
        .unwrap();
    (app, clock)
}

#[tokio::test]
async fn test_kept_effect_window_holds_with_the_device_clock_ahead_at_the_keep() {
    let w = World::new();
    // The device clock reads two hours ahead; its requests still pass, a `401
    // stale_timestamp` being retried at the service's time.
    let (mut app, clock) = app_with_its_own_clock(&w, 2 * HOUR as i64).await;
    let me = app.app_id();
    let (seq, _) = w.note(me, "before");
    // Its effect is kept, the send not reaching the service, whichever of the read's
    // requests that send is.
    for after in 0..4 {
        w.dispatch.fail_next(Fault::Unreachable {
            path: "ops".into(),
            after,
        });
        let _ = app.receive_known(None).await;
        w.dispatch.lock().faults.clear();
        if app.state.feed.pending_effect().is_some() {
            break;
        }
    }
    assert!(app.state.feed.pending_effect().is_some());
    // Kept in service time, whatever the device read.
    let kept = app.state.feed.pending_effect().unwrap().kept_ms;
    assert!(kept <= w.clock.now_ms(), "{kept}");
    // The clock is set right. 30 days and half an hour after the service applied it, its
    // proofs are gone and a retry would be answered `409 conflict`.
    w.clock.advance_ms(30 * 24 * HOUR + HOUR / 2);
    clock.set_ms(w.clock.now_ms());
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Conflict,
        current: json!(null),
    });
    let built = w.protocol.received.lock().unwrap().len();
    let report = app.receive_known(None).await.unwrap();
    // Past the window: not sent again, stored as uncertain, never built again.
    assert!(
        has(&report.events, |e| matches!(
            e,
            AppEvent::EffectUncertain { seq: s, .. } if *s == seq
        )),
        "{:?}",
        report.events
    );
    assert_eq!(w.protocol.received.lock().unwrap().len(), built);
    assert_eq!(w.effects(), 0, "not sent");
}

/// A batch writing a reply grant for `pubky`.
fn reply_grant(pubky: [u8; 32]) -> crate::app::OpBatch {
    crate::app::OpBatch::new().op(OpKind::AllowPut {
        pubky,
        reason: pubky_dispatch_core::admission::PeerReason::Reply,
    })
}

#[tokio::test]
async fn test_kept_batch_window_holds_with_the_device_clock_ahead_after_a_restore() {
    let w = World::new();
    let mut a = w.join("wallet").await;
    let backup = a.backup().await.unwrap();
    drop(a);
    // Restored on a device whose clock reads two hours ahead: it holds no service time.
    let clock = Arc::new(TestClock::new(w.clock.now_ms() + 2 * HOUR));
    let store_b = Arc::new(MemoryStore::new());
    let mut env = w.env_on(Arc::clone(&store_b) as Arc<dyn StateStore>);
    env.clock = Arc::clone(&clock) as Arc<dyn Clock>;
    let mut b = App::restore(env, w.protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    // Its first call keeps a batch, which is applied and its answer lost. (A first try
    // may be answered `401 stale_timestamp`, the device clock ahead, before the lost one.)
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(b.submit_batch(reply_grant(w.bob.public())).await.is_err());
    w.dispatch.lock().faults.clear();
    let kept = b.kept_batches().await.unwrap();
    assert_eq!(kept.len(), 1);
    // Kept in service time, not at the device's.
    assert!(kept[0].1.kept_ms.unwrap() <= w.clock.now_ms());
    // 30 days and half an hour on, the clock set right: the proofs are gone, and a resend
    // would be answered `409 conflict`.
    w.clock.advance_ms(30 * 24 * HOUR + HOUR / 2);
    clock.set_ms(w.clock.now_ms());
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Conflict,
        current: json!(null),
    });
    let _ = b.submit_batch(reply_grant([7; 32])).await;
    let events = b.unacknowledged_events().await.unwrap();
    // Past the window: dropped unsent, never read as refused.
    assert!(
        has(&events, |e| matches!(e, AppEvent::KeptBatchDropped { .. })),
        "{events:?}"
    );
    assert!(
        !has(&events, |e| matches!(e, AppEvent::BatchRefused { .. })),
        "{events:?}"
    );
}

/// How many reply grants for `pubky` the Dispatch applied.
fn reply_grants_for(w: &World, pubky: [u8; 32]) -> usize {
    w.dispatch
        .applied()
        .iter()
        .filter(|op| matches!(op.body().kind, OpKind::AllowPut { pubky: p, .. } if p == pubky))
        .count()
}

/// A write while the service can't be reached: kept, never sent.
async fn write_offline(w: &World, app: &mut App) {
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    let error = app
        .submit_batch(reply_grant(w.bob.public()))
        .await
        .unwrap_err();
    assert!(
        matches!(error.unkept(), AppError::Transport(_)),
        "{error:?}"
    );
    w.dispatch.lock().faults.clear();
    let kept = app.kept_batches().await.unwrap();
    assert_eq!(kept.len(), 1, "a network failure keeps the batch");
    assert_eq!(
        error.kept_batch(),
        Some(kept[0].0),
        "the error names it kept"
    );
    assert_eq!(kept[0].1.kept_ms, None, "never sent, so not stamped");
    assert_eq!(reply_grants_for(w, w.bob.public()), 0);
}

#[tokio::test]
async fn test_submit_batch_lost_answer_says_the_batch_is_kept() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    let error = app
        .submit_batch(reply_grant(w.bob.public()))
        .await
        .unwrap_err();
    let kept = app.kept_batches().await.unwrap();
    assert_eq!(kept.len(), 1);
    let AppError::Kept {
        batch_id,
        error: inner,
    } = &error
    else {
        panic!("the call's own batch is kept: {error:?}");
    };
    assert_eq!(*batch_id, kept[0].0);
    assert!(matches!(**inner, AppError::Transport(_)), "{inner:?}");
    // A `503` answer keeps it the same way, and its code shows through.
    let mut app = w.join("phone").await;
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Unavailable,
        current: json!(null),
    });
    let error = app.submit_batch(reply_grant([7; 32])).await.unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Unavailable));
    assert_eq!(
        error.kept_batch(),
        Some(app.kept_batches().await.unwrap()[0].0)
    );
}

#[tokio::test]
async fn test_submit_batch_behind_an_unsent_kept_batch_keeps_nothing_of_its_own() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    let first = app
        .submit_batch(reply_grant(w.bob.public()))
        .await
        .unwrap_err();
    let kept = app.kept_batches().await.unwrap();
    assert_eq!(first.kept_batch(), Some(kept[0].0));
    // The kept batch still can't be sent: the next call fails before its own batch is
    // signed, naming the kept batch ahead, with the bare error inside, and keeps nothing of
    // its own.
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    let second = app.submit_batch(reply_grant([7; 32])).await.unwrap_err();
    assert!(
        matches!(&second, AppError::Ahead { ahead, .. } if ahead.batch_id == kept[0].0),
        "{second:?}"
    );
    assert!(
        matches!(second.unkept(), AppError::Transport(_)),
        "{second:?}"
    );
    assert_eq!(second.kept_batch(), None);
    let ids = |kept: &[([u8; 16], crate::app::batch::PendingBatch)]| {
        kept.iter().map(|(id, _)| *id).collect::<Vec<_>>()
    };
    assert_eq!(ids(&app.kept_batches().await.unwrap()), ids(&kept));
    // A refusal for good keeps nothing either, and says so.
    let mut phone = w.join("phone").await;
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Conflict,
        current: json!(null),
    });
    let refused = phone.submit_batch(reply_grant([8; 32])).await.unwrap_err();
    assert_eq!(refused.code(), Some(ErrorCode::Conflict));
    assert_eq!(refused.kept_batch(), None);
    assert!(phone.kept_batches().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_receive_sends_a_kept_batch_before_the_feed() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.submit_batch(reply_grant(w.bob.public())).await.is_err());
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    // The feed can't be read past the service time the resend is judged at, but the kept
    // batch went first: its original proof came back and settled it, applied once.
    w.dispatch.fail_next(Fault::Unreachable {
        path: "feed".into(),
        after: 1,
    });
    assert!(app.receive(None).await.is_err());
    w.dispatch.lock().faults.clear();
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert_eq!(reply_grants_for(&w, w.bob.public()), 1);
    let report = app.receive(None).await.unwrap();
    assert!(
        !has(&report.events, |e| matches!(
            e,
            AppEvent::KeptBatchesWaiting { .. }
        )),
        "{:?}",
        report.events
    );
    assert_eq!(reply_grants_for(&w, w.bob.public()), 1);
}

#[tokio::test]
async fn test_receive_goes_on_when_a_kept_batch_still_cant_be_sent() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.submit_batch(reply_grant([6; 32])).await.is_err());
    let (seq, _) = w.note(app.app_id(), "after");
    // The resend doesn't reach the Dispatch: the read goes on to the feed, reports the
    // batch waiting, and keeps it.
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    let report = app.receive(None).await.unwrap();
    w.dispatch.lock().faults.clear();
    assert!(
        has(&report.events, |e| matches!(
            e,
            AppEvent::KeptBatchesWaiting {
                kept: 1,
                code: None
            }
        )),
        "{:?}",
        report.events
    );
    assert!(report.cursor.seq >= seq, "the feed was read");
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    // The feed showed the operation applied; the kept copy is cleared by the next read's
    // resend, which the Dispatch answers with the original proof.
    let report = app.receive(None).await.unwrap();
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert!(
        !has(&report.events, |e| matches!(
            e,
            AppEvent::KeptBatchesWaiting { .. }
        )),
        "{:?}",
        report.events
    );
    assert_eq!(reply_grants_for(&w, [6; 32]), 1);
    // A `503` on the resend is reported with its code.
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.submit_batch(reply_grant([7; 32])).await.is_err());
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Unavailable,
        current: json!(null),
    });
    let report = app.receive(None).await.unwrap();
    assert!(
        has(&report.events, |e| matches!(
            e,
            AppEvent::KeptBatchesWaiting { kept: 1, code: Some(code) } if code == "unavailable"
        )),
        "{:?}",
        report.events
    );
}

#[tokio::test]
async fn test_receive_sends_no_batch_refused_for_good() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Conflict,
        current: json!(null),
    });
    assert!(app.submit_batch(reply_grant(w.bob.public())).await.is_err());
    // Refused for good on its first send: not kept, so no read sends it.
    assert!(app.kept_batches().await.unwrap().is_empty());
    let report = app.receive(None).await.unwrap();
    assert!(!has(&report.events, |e| matches!(
        e,
        AppEvent::KeptBatchesWaiting { .. } | AppEvent::BatchRefused { .. }
    )));
    assert_eq!(reply_grants_for(&w, w.bob.public()), 0);
}

/// The signer renews the app's certificate and lists the renewal (Dispatch spec 3.2 steps 1
/// and 2).
pub(super) fn renew_listed(w: &World, app: &App) -> pubky_dispatch_core::records::AppCert {
    let me = app.app_id();
    let old = app.cert().clone();
    let renewed = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    let has_keys = |s: &str| SampleProtocol::default().has_keys(s);
    let epoch = w.dispatch.identity_doc().unwrap().data_epoch();
    let mut batch = vec![OpKind::CertPut {
        target_app_id: me,
        cert: renewed.signed().clone(),
    }];
    for part in seal_bundle_parts(&w.alice, &renewed, 1, epoch, &has_keys).unwrap() {
        batch.push(OpKind::KeyBundlePut(KeyBundlePut {
            target_app_id: me,
            bundle: part.bundle,
            first_epoch: part.first_epoch,
            last_epoch: part.last_epoch,
        }));
    }
    w.dispatch.signer_batch(batch).unwrap();
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
        body.apps.push(ListedApp {
            app_id: me,
            cert: renewed.hash(),
        });
        body.renewed.push(RenewedCert {
            app_id: me,
            cert: old.hash(),
            until: None,
        });
    });
    renewed
}

/// A write while the certificate is expired: the batch is signed and kept, then the
/// service time read before its first send is refused (`403 cert_expired`), so it was
/// never sent. It stays kept, and the error says so; after the renewal a read sends it.
#[tokio::test]
async fn test_kept_batch_refused_before_its_first_send_says_it_is_kept() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.clock.set_ms(app.cert().expires_at() + 1);
    let error = app
        .submit_batch(reply_grant(w.bob.public()))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::CertExpired), "{error:?}");
    let kept = app.kept_batches().await.unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].1.kept_ms, None, "never sent");
    assert_eq!(error.kept_batch(), Some(kept[0].0), "{error:?}");
    renew_listed(&w, &app);
    for _ in 0..2 {
        let _ = app.receive(None).await;
    }
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert_eq!(reply_grants_for(&w, w.bob.public()), 1);
}

#[tokio::test]
async fn test_kept_batch_written_offline_goes_once_the_service_is_back() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.clock.advance_ms(20 * 60 * 1000);
    write_offline(&w, &mut app).await;
    // The next write sends it first, as its first send: applied once.
    app.submit_batch(reply_grant([7; 32])).await.unwrap();
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert_eq!(reply_grants_for(&w, w.bob.public()), 1);
    assert_eq!(reply_grants_for(&w, [7; 32]), 1);
}

#[tokio::test]
async fn test_kept_batch_written_offline_survives_a_restart_unsent() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    w.clock.advance_ms(20 * 60 * 1000);
    write_offline(&w, &mut app).await;
    drop(app);
    // Loaded again a month on: still unsent, with no window, so not judged for age.
    w.clock.advance_ms(31 * 24 * HOUR);
    let mut app = w.load(me).await;
    assert_eq!(app.kept_batches().await.unwrap()[0].1.kept_ms, None);
    app.submit_batch(reply_grant([7; 32])).await.unwrap();
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert_eq!(reply_grants_for(&w, w.bob.public()), 1);
    assert!(!has(
        &app.unacknowledged_events().await.unwrap(),
        |e| matches!(e, AppEvent::KeptBatchDropped { .. })
    ));
}

#[tokio::test]
async fn test_parked_retry_effect_is_kept_at_a_fresh_service_time() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let (seq, _) = w.note(app.app_id(), "note");
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::QuotaExceeded,
        current: json!(null),
    });
    app.receive_known(None).await.unwrap();
    assert_eq!(
        app.stored_at(seq).map(|p| p.reason),
        Some(ParkReason::Quota)
    );
    // A month on, the stored entry is tried again before any feed read, and its effect
    // kept: at a service time read in this call, not the month-old one.
    w.clock.advance_ms(30 * 24 * HOUR);
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    let _ = app.receive_known(None).await;
    let pending = app.state.feed.pending_effect().unwrap();
    assert_eq!(pending.seq, seq);
    let age = w.clock.now_ms() - pending.kept_ms;
    assert!(age < HOUR, "kept {age} ms before now");
}

#[tokio::test]
async fn test_kept_batch_window_holds_with_the_device_clock_behind_at_the_resend() {
    let w = World::new();
    let (mut app, clock) = app_with_its_own_clock(&w, 0).await;
    let me = app.app_id();
    // Applied, its answer lost: kept.
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.submit_batch(reply_grant(w.bob.public())).await.is_err());
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    // A fresh load, the service time it holds from before; 30 days and half an hour on,
    // the device clock reads two hours behind.
    let mut env = w.env();
    env.clock = Arc::clone(&clock) as Arc<dyn Clock>;
    drop(app);
    let mut app = App::load(env, w.protocol.clone(), World::config(), me)
        .await
        .unwrap();
    w.clock.advance_ms(30 * 24 * HOUR + HOUR / 2);
    clock.set_ms(w.clock.now_ms() - 2 * HOUR);
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Conflict,
        current: json!(null),
    });
    // The next write sends the kept batch again first: a service time read before it shows
    // it past the window, so it is dropped unsent, never read as refused.
    let _ = app.submit_batch(reply_grant([7; 32])).await;
    let events = app.unacknowledged_events().await.unwrap();
    assert!(
        has(&events, |e| matches!(e, AppEvent::KeptBatchDropped { .. })),
        "{events:?}"
    );
    assert!(
        !has(&events, |e| matches!(e, AppEvent::BatchRefused { .. })),
        "{events:?}"
    );
}

#[tokio::test]
async fn test_kept_batch_kept_after_an_idle_month_is_resent_after_a_lost_answer() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    // Idle for 30 days, the device clock and the service's agreeing: the service time the
    // app holds is a month old.
    w.clock.advance_ms(30 * 24 * HOUR);
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.submit_batch(reply_grant(w.bob.public())).await.is_err());
    let kept = app.kept_batches().await.unwrap();
    assert_eq!(kept.len(), 1);
    // Kept at the service time of this call, not the month-old one.
    assert!(w.clock.now_ms() - kept[0].1.kept_ms.unwrap() < HOUR);
    // A minute later the app writes again: the kept batch goes again, and its proofs show
    // it applied; it isn't dropped.
    w.clock.advance_ms(60_000);
    app.submit_batch(reply_grant([7; 32])).await.unwrap();
    assert!(app.kept_batches().await.unwrap().is_empty());
    let events = app.unacknowledged_events().await.unwrap();
    assert!(
        !has(&events, |e| matches!(e, AppEvent::KeptBatchDropped { .. })),
        "{events:?}"
    );
}

#[tokio::test]
async fn test_kept_batch_past_the_window_by_the_device_clock_goes_without_a_read() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let (seq, _) = w.note(app.app_id(), "before");
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive(None).await.is_err());
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.submit_batch(reply_grant(w.bob.public())).await.is_err());
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    // Past the window by the device clock alone, with no feed read to be had: the kept
    // effect and batch are judged without one.
    w.clock.advance_ms(31 * 24 * HOUR);
    for _ in 0..4 {
        w.dispatch.fail_next(Fault::Unreachable {
            path: "feed".into(),
            after: 0,
        });
    }
    let _ = app.receive(None).await;
    assert_eq!(
        app.stored_at(seq).map(|p| p.reason),
        Some(ParkReason::Uncertain)
    );
    let _ = app.submit_batch(reply_grant([7; 32])).await;
    w.dispatch.lock().faults.clear();
    assert!(has(&app.kept_duties().await.unwrap(), |e| matches!(
        e,
        AppEvent::KeptBatchDropped { .. }
    )));
}

#[tokio::test]
async fn test_fresh_service_time_is_read_again_once_it_has_aged() {
    let w = World::new();
    let (mut app, clock) = app_with_its_own_clock(&w, 0).await;
    app.receive(None).await.unwrap();
    let read_at = app.time_fresh_at.as_ref().unwrap().local.at_ms;
    // Within the bound, the time read in the call counts.
    clock.advance_ms(crate::app::provider::FRESH_SERVICE_TIME_MS);
    app.fresh_service_time().await.unwrap();
    assert_eq!(app.time_fresh_at.as_ref().unwrap().local.at_ms, read_at);
    // Past it, by the device clock, it is read again.
    clock.advance_ms(1);
    app.fresh_service_time().await.unwrap();
    assert_eq!(
        app.time_fresh_at.as_ref().unwrap().local.at_ms,
        clock.now_ms()
    );
    // A device clock gone back since counts as not fresh either.
    let again = clock.now_ms();
    clock.set_ms(again - 60_000);
    app.fresh_service_time().await.unwrap();
    assert_eq!(
        app.time_fresh_at.as_ref().unwrap().local.at_ms,
        again - 60_000
    );
}

#[tokio::test]
async fn test_kept_effect_window_holds_with_the_device_clock_behind_at_the_resend() {
    let w = World::new();
    let (mut app, clock) = app_with_its_own_clock(&w, 0).await;
    let me = app.app_id();
    let (seq, _) = w.note(me, "before");
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    // A fresh load, the service time it holds from before; 30 days and half an hour on,
    // the device clock reads two hours behind.
    let mut env = w.env();
    env.clock = Arc::clone(&clock) as Arc<dyn Clock>;
    drop(app);
    let mut app = App::load(env, w.protocol.clone(), World::config(), me)
        .await
        .unwrap();
    w.clock.advance_ms(30 * 24 * HOUR + HOUR / 2);
    clock.set_ms(w.clock.now_ms() - 2 * HOUR);
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Conflict,
        current: json!(null),
    });
    let built = w.protocol.received.lock().unwrap().len();
    let report = app.receive_known(None).await.unwrap();
    // A service time read first shows it past the window: not sent again.
    assert!(
        has(&report.events, |e| matches!(
            e,
            AppEvent::EffectUncertain { seq: s, .. } if *s == seq
        )),
        "{:?}",
        report.events
    );
    assert_eq!(w.protocol.received.lock().unwrap().len(), built);
    assert_eq!(w.effects(), 1);
}

/// A kept effect refused with `403 cert_expired` stays kept, and goes again once the renewal
/// is listed. A service following Dispatch wire 7.2 checks an own app against the stored
/// renewed certificate as soon as the newest `identity.json` lists it, so the resend can
/// pass before the app adopts the certificate: this test passes whether or not the app
/// takes the renewal before it sends the kept effect again.
#[tokio::test]
async fn test_app_kept_effect_refused_for_an_expired_certificate_waits_for_the_renewal() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let old = app.cert().clone();
    // A day before the certificate expires, a note's effect is applied, its answer lost:
    // the effect is kept.
    w.clock.set_ms(old.expires_at() - 24 * HOUR);
    let (seq, _) = w.note(me, "before");
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    assert_eq!(w.effects(), 1);
    // The certificate expires: the resend is refused about the caller, so the effect stays.
    w.clock.set_ms(old.expires_at() + 1);
    let Err(AppError::Dispatch(crate::ClientError::Dispatch { code, .. })) =
        app.receive_known(None).await
    else {
        panic!("an expired app is refused");
    };
    assert_eq!(code, ErrorCode::CertExpired);
    assert!(app.state.feed.pending_effect().is_some());
    // The signer renews it and lists the renewal.
    let renewed = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    let has_keys = |s: &str| SampleProtocol::default().has_keys(s);
    let epoch = w.dispatch.identity_doc().unwrap().data_epoch();
    let mut batch = vec![OpKind::CertPut {
        target_app_id: me,
        cert: renewed.signed().clone(),
    }];
    for part in seal_bundle_parts(&w.alice, &renewed, 1, epoch, &has_keys).unwrap() {
        batch.push(OpKind::KeyBundlePut(KeyBundlePut {
            target_app_id: me,
            bundle: part.bundle,
            first_epoch: part.first_epoch,
            last_epoch: part.last_epoch,
        }));
    }
    w.dispatch.signer_batch(batch).unwrap();
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
        body.apps.push(ListedApp {
            app_id: me,
            cert: renewed.hash(),
        });
        body.renewed.push(RenewedCert {
            app_id: me,
            cert: old.hash(),
            until: None,
        });
    });
    // The renewal is taken, the same bytes go again and show the effect applied: once.
    let mut events = Vec::new();
    for _ in 0..2 {
        if let Ok(report) = app.receive_known(None).await {
            events.extend(report.events);
        }
    }
    assert!(
        has(&events, |e| matches!(e, AppEvent::CertificateTaken { .. })),
        "{events:?}"
    );
    assert!(received(&events, seq), "{events:?}");
    assert_eq!(w.effects(), 1);
    assert!(app.state.feed.pending_effect().is_none());
    assert_eq!(app.cert().hash(), renewed.hash());
}

/// The app layer's own lifecycle operations, and the signer's, for `app`.
fn lifecycle_ops(w: &World, app: &App) -> Vec<OpKind> {
    let has_keys = |s: &str| SampleProtocol::default().has_keys(s);
    let epoch = w.dispatch.identity_doc().unwrap().data_epoch();
    let part = seal_bundle_parts(&w.alice, app.cert(), 1, epoch, &has_keys)
        .unwrap()
        .remove(0);
    vec![
        OpKind::AppPut {
            record: app.record().clone(),
        },
        OpKind::ReceiveKeyPut {
            record: app
                .state
                .receive
                .keys
                .values()
                .next()
                .unwrap()
                .record
                .clone(),
        },
        OpKind::KeyBundlePut(KeyBundlePut {
            target_app_id: app.app_id(),
            bundle: part.bundle,
            first_epoch: part.first_epoch,
            last_epoch: part.last_epoch,
        }),
        OpKind::CertPut {
            target_app_id: app.app_id(),
            cert: app.cert().signed().clone(),
        },
    ]
}

#[tokio::test]
async fn test_app_refuses_lifecycle_operations_in_a_host_batch() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let applied = w.dispatch.applied().len();
    for kind in lifecycle_ops(&w, &app) {
        let error = app
            .submit_batch(crate::app::OpBatch::new().op(kind.clone()))
            .await
            .unwrap_err();
        assert!(
            matches!(error, AppError::Refused(Refusal::Usage(_))),
            "{kind:?}: {error:?}"
        );
        // Refused before anything is kept or sent.
        assert!(app.kept_batches().await.unwrap().is_empty());
        assert_eq!(w.dispatch.applied().len(), applied);
    }
    // A batch of the host's own writes still goes.
    app.submit_batch(crate::app::OpBatch::new().op(OpKind::AllowPut {
        pubky: w.bob.public(),
        reason: pubky_dispatch_core::admission::PeerReason::Reply,
    }))
    .await
    .unwrap();
    assert_eq!(w.dispatch.applied().len(), applied + 1);
}

/// The sample protocol, whose effect for a note also carries `extra`, through the context
/// or in the effect itself, recording what the context answered.
struct LifecycleProtocol {
    sample: SampleProtocol,
    extra: OpKind,
    in_context: bool,
    answers: std::sync::Mutex<Vec<bool>>,
    /// Whether the effects carry `extra` yet.
    active: std::sync::atomic::AtomicBool,
}

impl Protocol for LifecycleProtocol {
    fn name(&self) -> String {
        "sample".into()
    }

    fn has_keys(&self, scope: &str) -> bool {
        self.sample.has_keys(scope)
    }

    fn sent_between_own_apps(&self, kind: &str) -> bool {
        self.sample.sent_between_own_apps(kind)
    }

    fn check_scopes(
        &self,
        message: &pubky_dispatch_core::message::Message,
        sender: &pubky_dispatch_core::records::AppCert,
        own: &pubky_dispatch_core::records::AppCert,
    ) -> Result<(), String> {
        self.sample.check_scopes(message, sender, own)
    }

    fn accepts(&self, cert: &pubky_dispatch_core::records::AppCert) -> Vec<String> {
        self.sample.accepts(cert)
    }

    fn check_body(&self, message: &crate::app::ReceivedMessage) -> Result<(), String> {
        self.sample.check_body(message)
    }

    fn receive(
        &self,
        message: &crate::app::ReceivedMessage,
        cx: &mut crate::app::ReceiveContext<'_>,
    ) -> crate::app::Outcome {
        if !self.active.load(std::sync::atomic::Ordering::SeqCst) {
            return self.sample.receive(message, cx);
        }
        if self.in_context {
            let answer = cx.op(Vec::new(), self.extra.clone());
            self.answers.lock().unwrap().push(answer.is_ok());
            return self.sample.receive(message, cx);
        }
        match self.sample.receive(message, cx) {
            crate::app::Outcome::Apply(mut effect) => {
                effect.ops.push((Vec::new(), self.extra.clone()));
                crate::app::Outcome::Apply(effect)
            }
            other => other,
        }
    }

    fn resend_needed(
        &self,
        needed: &crate::app::ResendNeeded,
    ) -> Result<Vec<crate::app::LocalWrite>, crate::app::StoreFailure> {
        self.sample.resend_needed(needed)
    }

    fn missed(
        &self,
        missed: &crate::app::MissedEntries,
    ) -> Result<Vec<crate::app::LocalWrite>, crate::app::StoreFailure> {
        self.sample.missed(missed)
    }
}

/// The entry at `seq` stored for good for a lifecycle operation in its effect, and the
/// protocol told in `report`, durably.
async fn lifecycle_effect_refused(app: &mut App, report: &crate::app::ReceiveReport, seq: u64) {
    assert_eq!(
        app.stored_at(seq).map(|p| p.reason),
        Some(ParkReason::LifecycleOperation)
    );
    assert!(app.state.feed.pending_effect().is_none());
    let refused =
        |e: &AppEvent| matches!(e, AppEvent::EffectRefused { seq: s, code: None, .. } if *s == seq);
    assert!(has(&report.events, refused), "{:?}", report.events);
    assert!(has(&app.unacknowledged_events().await.unwrap(), refused));
}

#[tokio::test]
async fn test_app_lifecycle_operation_in_an_effect_doesnt_stall_the_feed() {
    let w = World::new();
    let base = w.join("phone").await;
    let protocol = Arc::new(LifecycleProtocol {
        sample: SampleProtocol::default(),
        extra: lifecycle_ops(&w, &base)[0].clone(),
        in_context: false,
        answers: std::sync::Mutex::new(Vec::new()),
        active: std::sync::atomic::AtomicBool::new(true),
    });
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(w.env(), protocol.clone(), World::config(), request)
        .await
        .unwrap();
    let (first, _) = w.note(app.app_id(), "note");
    let report = app.receive_known(None).await.unwrap();
    lifecycle_effect_refused(&mut app, &report, first).await;
    // Later entries go on, and the stored one isn't tried again.
    let (second, _) = w.note(app.app_id(), "later note");
    let report = app.receive_known(None).await.unwrap();
    assert!(app.cursor().seq >= second);
    assert!(
        !has(&report.events, |e| matches!(e, AppEvent::Unparked { .. })),
        "{:?}",
        report.events
    );
}

#[tokio::test]
async fn test_app_lifecycle_operation_in_a_stored_entrys_effect_stores_it_for_good() {
    let w = World::new();
    let base = w.join("phone").await;
    let protocol = Arc::new(LifecycleProtocol {
        sample: SampleProtocol::default(),
        extra: lifecycle_ops(&w, &base)[1].clone(),
        in_context: false,
        answers: std::sync::Mutex::new(Vec::new()),
        active: std::sync::atomic::AtomicBool::new(false),
    });
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(w.env(), protocol.clone(), World::config(), request)
        .await
        .unwrap();
    // Stored for a quota, to be tried again.
    let (seq, _) = w.note(app.app_id(), "note");
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::QuotaExceeded,
        current: json!(null),
    });
    app.receive_known(None).await.unwrap();
    assert_eq!(
        app.stored_at(seq).map(|p| p.reason),
        Some(ParkReason::Quota)
    );
    // Tried again, its effect now carries a lifecycle operation: stored for good, and the
    // protocol told; the read goes on.
    protocol
        .active
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let applied = w.dispatch.applied().len();
    let report = app.receive_known(None).await.unwrap();
    lifecycle_effect_refused(&mut app, &report, seq).await;
    assert_eq!(w.dispatch.applied().len(), applied);
}

#[tokio::test]
async fn test_app_entry_stored_for_good_drops_its_retry_count() {
    let w = World::new();
    let base = w.join("phone").await;
    let protocol = Arc::new(LifecycleProtocol {
        sample: SampleProtocol::default(),
        extra: lifecycle_ops(&w, &base)[0].clone(),
        in_context: false,
        answers: std::sync::Mutex::new(Vec::new()),
        active: std::sync::atomic::AtomicBool::new(true),
    });
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(w.env(), protocol.clone(), World::config(), request)
        .await
        .unwrap();
    let (seq, _) = w.note(app.app_id(), "note");
    // Its receive step had been retried for the store before.
    let retry = crate::app::state::RetryEntry {
        reads: 1,
        since_ms: w.clock.now_ms(),
    };
    let mut tx = app.tx().unwrap();
    tx.put(&crate::app::state::key::retry(seq), &retry).unwrap();
    app.commit(tx).await.unwrap();
    app.state.feed.set_retry(seq, retry);
    // Stored for good, its effect carrying a lifecycle operation: the count goes with it.
    let report = app.receive_known(None).await.unwrap();
    lifecycle_effect_refused(&mut app, &report, seq).await;
    assert!(app.no_retries(), "{:?}", app.state.feed.retries());
    let loaded = w.load(app.app_id()).await;
    assert!(loaded.no_retries(), "and in the store");
}

#[tokio::test]
async fn test_app_refuses_lifecycle_operations_in_a_protocol_effect() {
    let probe = World::new();
    let probe_app = probe.join("wallet").await;
    let kinds = lifecycle_ops(&probe, &probe_app);
    for (index, _) in kinds.iter().enumerate() {
        for in_context in [true, false] {
            let w = World::new();
            let base = w.join("phone").await;
            let extra = lifecycle_ops(&w, &base)[index].clone();
            let protocol = Arc::new(LifecycleProtocol {
                sample: SampleProtocol::default(),
                extra,
                in_context,
                answers: std::sync::Mutex::new(Vec::new()),
                active: std::sync::atomic::AtomicBool::new(true),
            });
            let request = w.approve(&app_keys("wallet"), &["sample-a"]);
            let mut app = App::join(w.env(), protocol.clone(), World::config(), request)
                .await
                .unwrap();
            let (seq, _) = w.note(app.app_id(), "note");
            let applied = w.dispatch.applied().len();
            let report = app.receive_known(None).await.unwrap();
            if in_context {
                // The context refuses it; the effect goes without it.
                assert_eq!(*protocol.answers.lock().unwrap(), vec![false]);
                assert!(received(&report.events, seq), "{:?}", report.events);
            } else {
                // In the effect itself: never sent, the entry stored and passed, and the
                // protocol told, so the feed goes on (Dispatch spec 8.2).
                lifecycle_effect_refused(&mut app, &report, seq).await;
                assert_eq!(w.dispatch.applied().len(), applied, "{index}");
                assert!(app.cursor().seq >= seq);
            }
        }
    }
}

#[tokio::test]
async fn test_app_ignores_a_cert_put_of_other_keys() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let other = cert_for(
        &w.alice,
        &app_keys("phone"),
        w.clock.now_ms() + 1000,
        &["sample-a"],
    );
    // A compliant Dispatch refuses this cert.put; a faulty one chains it.
    w.dispatch
        .chain_unchecked(
            &w.alice,
            None,
            OpKind::CertPut {
                target_app_id: app.app_id(),
                cert: other.signed().clone(),
            },
        )
        .unwrap();
    let report = app.receive(None).await.unwrap();
    assert!(!has(&report.events, |e| matches!(e, AppEvent::RenewalSeen)));
}

#[tokio::test]
async fn test_app_key_bundle_with_a_missing_epoch_asks_for_a_full_bundle() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    assert_eq!(app.keys_through(), 1);
    let cert = app.cert().clone();
    let has_keys = |s: &str| SampleProtocol::default().has_keys(s);
    // The epoch rises to 3, but only epoch 3's part is stored.
    w.next_doc(|body| body.data_epoch = 3);
    for part in seal_bundle_parts(&w.alice, &cert, 3, 3, &has_keys).unwrap() {
        w.dispatch
            .signer_op(OpKind::KeyBundlePut(KeyBundlePut {
                target_app_id: me,
                bundle: part.bundle,
                first_epoch: part.first_epoch,
                last_epoch: part.last_epoch,
            }))
            .unwrap();
    }
    let report = app.receive(None).await.unwrap();
    assert!(
        has(&report.events, |e| matches!(
            e,
            AppEvent::FullBundleRequested
        )),
        "{:?}",
        report.events
    );
    assert!(app.scope_key(3, "sample-a").is_some());
    assert!(app.scope_key(2, "sample-a").is_none());
    assert_eq!(app.keys_through(), 1);
    assert!(w.dispatch.app(&me).full_requested.is_some());
    // The signer stores a full bundle: every epoch held, the request done.
    for part in seal_bundle_parts(&w.alice, &cert, 1, 3, &has_keys).unwrap() {
        w.dispatch
            .signer_op(OpKind::KeyBundlePut(KeyBundlePut {
                target_app_id: me,
                bundle: part.bundle,
                first_epoch: part.first_epoch,
                last_epoch: part.last_epoch,
            }))
            .unwrap();
    }
    app.receive(None).await.unwrap();
    assert_eq!(app.keys_through(), 3);
    assert_eq!(
        app.scope_key(2, "sample-a"),
        Some(w.alice.scope_key(2, "sample-a"))
    );
}

/// The signer stores `me`'s key bundle part over `first`..=`last` at the scripted Dispatch,
/// through its batch path: the `seq` it takes.
pub(super) fn store_part(w: &World, me: [u8; 16], cert: &AppCert, first: u64, last: u64) -> u64 {
    let has_keys = |s: &str| SampleProtocol::default().has_keys(s);
    let mut seq = 0;
    for part in seal_bundle_parts(&w.alice, cert, first, last, &has_keys).unwrap() {
        seq = w
            .dispatch
            .signer_op(OpKind::KeyBundlePut(KeyBundlePut {
                target_app_id: me,
                bundle: part.bundle,
                first_epoch: part.first_epoch,
                last_epoch: part.last_epoch,
            }))
            .unwrap();
    }
    seq
}

#[tokio::test]
async fn test_app_restore_asks_again_for_a_full_bundle_a_later_part_left_short() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let cert = app.cert().clone();
    // A new epoch whose part isn't stored: the app asks for a full bundle, and is backed up
    // while it waits. Then its device is lost.
    w.next_doc(|body| body.data_epoch = 3);
    let report = app.receive(None).await.unwrap();
    let asked = |events: &[AppEvent]| has(events, |e| matches!(e, AppEvent::FullBundleRequested));
    assert!(asked(&report.events), "{:?}", report.events);
    let backup = app.backup().await.unwrap();
    drop(app);
    // The signer answers in two parts, the second completing the request; then the Dispatch
    // drops the first.
    store_part(&w, me, &cert, 1, 2);
    let completing = store_part(&w, me, &cert, 3, 3);
    assert_eq!(w.dispatch.app(&me).full_completed, Some(completing));
    w.dispatch
        .lock()
        .bundles
        .entry(me)
        .or_default()
        .retain(|(part, _)| part.first_epoch != 1);
    assert_eq!(w.dispatch.bundles_of(&me), vec![(3, 3)]);
    // The restored app holds the backup's request, and reads the part stored after it: the
    // request is answered, and the keys still lacking are asked for again.
    let (mut restored, _) = restored(&w, &backup).await;
    let report = restored.receive(None).await.unwrap();
    assert!(asked(&report.events), "{:?}", report.events);
    assert!(w.dispatch.app(&me).full_requested.is_some());
    assert!(restored.scope_key(3, "sample-a").is_some());
    assert_eq!(restored.keys_through(), 1);
    // Once per part stored: a read without one asks nothing more.
    let report = restored.receive(None).await.unwrap();
    assert!(!asked(&report.events), "{:?}", report.events);
    // The signer answers again, and the keys arrive.
    store_part(&w, me, &cert, 1, 2);
    restored.receive(None).await.unwrap();
    assert_eq!(restored.keys_through(), 3);
    assert_eq!(
        restored.scope_key(2, "sample-a"),
        Some(w.alice.scope_key(2, "sample-a"))
    );
}

/// The answer to a full-bundle request the backup holds was read by the device the backup
/// came from, which moved its cursor past it, so the Dispatch dropped the parts and the
/// restored app's feed shows only their stubs. The restore drops the request: the first read
/// asks once, and no later read asks again while no part arrives.
#[tokio::test]
async fn test_app_restore_asks_again_for_a_full_bundle_read_and_dropped() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let cert = app.cert().clone();
    w.next_doc(|body| body.data_epoch = 3);
    let report = app.receive(None).await.unwrap();
    let asked = |events: &[AppEvent]| {
        events
            .iter()
            .filter(|e| matches!(e, AppEvent::FullBundleRequested))
            .count()
    };
    assert_eq!(asked(&report.events), 1, "{:?}", report.events);
    let backup = app.backup().await.unwrap();
    store_part(&w, me, &cert, 1, 3);
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    assert_eq!(app.keys_through(), 3);
    store_part(&w, me, &cert, 3, 3);
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    assert!(!w.dispatch.bundles_of(&me).contains(&(1, 3)), "dropped");
    drop(app);
    let (mut restored, _) = restored(&w, &backup).await;
    let mut events = restored.receive(None).await.unwrap().events;
    assert_eq!(asked(&events), 1, "{events:?}");
    assert!(w.dispatch.app(&me).full_requested.is_some());
    for _ in 0..2 {
        events = restored.receive(None).await.unwrap().events;
        assert_eq!(asked(&events), 0, "{events:?}");
    }
    store_part(&w, me, &cert, 1, 3);
    restored.receive(None).await.unwrap();
    assert_eq!(restored.keys_through(), 3);
}

// The scripted Dispatch drops key bundle parts by the core's rule, as the service does (Dispatch
// wire 6.2): these mirror the service's tests of the same names in
// `crates/pubky-dispatch/tests/endpoints_keys.rs`.

#[tokio::test]
async fn test_scripted_keys_a_request_stays_in_force_until_the_completing_part_is_passed() {
    let w = World::new();
    let app = w.join("wallet").await;
    let me = app.app_id();
    let cert = app.cert().clone();
    w.next_doc(|body| body.data_epoch = 3);
    // Asked for, then epoch 1's part passed: kept. Epoch 2's part completes the request.
    w.dispatch.request_full_bundle(me);
    let first = store_part(&w, me, &cert, 1, 1);
    w.dispatch.move_cursor(me, first).unwrap();
    let second = store_part(&w, me, &cert, 2, 2);
    // Not covered through epoch 3 yet: the request is still pending. Epoch 3's part
    // completes it.
    let third = store_part(&w, me, &cert, 3, 3);
    assert!(w.dispatch.app(&me).full_requested.is_none(), "covered");
    assert_eq!(w.dispatch.bundles_of(&me), vec![(1, 1), (2, 2), (3, 3)]);
    // The next put comes before the cursor passes the part that completed it: the request
    // is still in force, and nothing goes.
    store_part(&w, me, &cert, 4, 4);
    let all = vec![(1, 1), (2, 2), (3, 3), (4, 4)];
    assert_eq!(w.dispatch.bundles_of(&me), all);
    // A move short of the completing part keeps them too; the move that passes it ends the
    // request's force and drops the parts it passed and holds.
    w.dispatch.move_cursor(me, second).unwrap();
    assert_eq!(w.dispatch.bundles_of(&me), all);
    w.dispatch.move_cursor(me, third).unwrap();
    assert_eq!(w.dispatch.bundles_of(&me), vec![(4, 4)]);
    assert_eq!(w.dispatch.keys_through_of(&me), Some(3));
}

#[tokio::test]
async fn test_scripted_keys_a_part_replacing_the_completing_one_carries_the_force() {
    let w = World::new();
    let app = w.join("wallet").await;
    let me = app.app_id();
    let cert = app.cert().clone();
    w.next_doc(|body| body.data_epoch = 2);
    w.dispatch.request_full_bundle(me);
    let first = store_part(&w, me, &cert, 1, 1);
    w.dispatch.move_cursor(me, first).unwrap();
    // Epoch 2's part completes the request; a part over epochs 2 and 3 replaces it while
    // the request is in force.
    let completing = store_part(&w, me, &cert, 2, 2);
    let replacing = store_part(&w, me, &cert, 2, 3);
    assert_eq!(w.dispatch.bundles_of(&me), vec![(1, 1), (2, 3)]);
    // Passing the completing item, now a stub, drops nothing: the force runs on to the part
    // that replaced it.
    w.dispatch.move_cursor(me, completing).unwrap();
    assert_eq!(w.dispatch.bundles_of(&me), vec![(1, 1), (2, 3)]);
    store_part(&w, me, &cert, 4, 4);
    assert_eq!(w.dispatch.bundles_of(&me), vec![(1, 1), (2, 3), (4, 4)]);
    // Passing the replacing part ends the force.
    w.dispatch.move_cursor(me, replacing).unwrap();
    assert_eq!(w.dispatch.bundles_of(&me), vec![(4, 4)]);
    assert_eq!(w.dispatch.keys_through_of(&me), Some(3));
}

#[tokio::test]
async fn test_scripted_keys_replacing_another_part_while_in_force_keeps_the_force_where_it_is() {
    let w = World::new();
    let app = w.join("wallet").await;
    let me = app.app_id();
    let cert = app.cert().clone();
    w.next_doc(|body| body.data_epoch = 2);
    w.dispatch.request_full_bundle(me);
    let first = store_part(&w, me, &cert, 1, 1);
    w.dispatch.move_cursor(me, first).unwrap();
    // Epoch 2's part completes the request; a put replaces epoch 1's part, not the
    // completing one, so the force stays where it was.
    let completing = store_part(&w, me, &cert, 2, 2);
    store_part(&w, me, &cert, 1, 1);
    // The move that passes the completing part ends the force: it goes, and epoch 1's new
    // part, unpassed, stays.
    w.dispatch.move_cursor(me, completing).unwrap();
    assert_eq!(w.dispatch.bundles_of(&me), vec![(1, 1)]);
    assert_eq!(w.dispatch.keys_through_of(&me), Some(2));
}

#[tokio::test]
async fn test_scripted_keys_a_replacement_after_the_force_ended_doesnt_restart_it() {
    let w = World::new();
    let app = w.join("wallet").await;
    let me = app.app_id();
    let cert = app.cert().clone();
    w.next_doc(|body| body.data_epoch = 3);
    w.dispatch.request_full_bundle(me);
    store_part(&w, me, &cert, 1, 1);
    store_part(&w, me, &cert, 2, 2);
    let completing = store_part(&w, me, &cert, 3, 3);
    // Epoch 2's part is replaced while in force. The move that passes the completing part
    // ends the force; that part stays, passed above epoch 2's unpassed one.
    let second = store_part(&w, me, &cert, 2, 2);
    w.dispatch.move_cursor(me, completing).unwrap();
    assert_eq!(w.dispatch.bundles_of(&me), vec![(2, 2), (3, 3)]);
    // Replacing the completing part now doesn't put the request back in force: the move
    // that passes epoch 2's part drops it.
    store_part(&w, me, &cert, 3, 3);
    w.dispatch.move_cursor(me, second).unwrap();
    assert_eq!(w.dispatch.bundles_of(&me), vec![(3, 3)]);
}

#[tokio::test]
async fn test_scripted_keys_a_request_stays_in_force_for_the_rest_of_the_completing_batch() {
    let w = World::new();
    let app = w.join("wallet").await;
    let me = app.app_id();
    let cert = app.cert().clone();
    w.next_doc(|body| body.data_epoch = 2);
    w.dispatch.request_full_bundle(me);
    let first = store_part(&w, me, &cert, 1, 1);
    w.dispatch.move_cursor(me, first).unwrap();
    // The completing part and the next one in one batch.
    let has_keys = |s: &str| SampleProtocol::default().has_keys(s);
    let mut kinds = Vec::new();
    for (first_epoch, last_epoch) in [(2, 2), (3, 3)] {
        for part in seal_bundle_parts(&w.alice, &cert, first_epoch, last_epoch, &has_keys).unwrap()
        {
            kinds.push(OpKind::KeyBundlePut(KeyBundlePut {
                target_app_id: me,
                bundle: part.bundle,
                first_epoch: part.first_epoch,
                last_epoch: part.last_epoch,
            }));
        }
    }
    w.dispatch.signer_batch(kinds).unwrap();
    assert_eq!(w.dispatch.bundles_of(&me), vec![(1, 1), (2, 2), (3, 3)]);
}

#[tokio::test]
async fn test_scripted_keys_a_part_passed_before_its_gap_goes_once_the_gap_is_filled() {
    let w = World::new();
    let app = w.join("wallet").await;
    let me = app.app_id();
    let cert = app.cert().clone();
    assert_eq!(w.dispatch.keys_through_of(&me), Some(1));
    w.next_doc(|body| body.data_epoch = 3);
    // Epoch 3's part, passed: not covered while epoch 2's keys are missing, so it stays.
    let third = store_part(&w, me, &cert, 3, 3);
    w.dispatch.move_cursor(me, third).unwrap();
    assert_eq!(w.dispatch.bundles_of(&me), vec![(3, 3)]);
    assert_eq!(w.dispatch.keys_through_of(&me), Some(1));
    // Epoch 2's part fills the gap; once the cursor passes it too, both go, and
    // keys_through stays at 3 without them.
    let second = store_part(&w, me, &cert, 2, 2);
    assert_eq!(w.dispatch.bundles_of(&me), vec![(2, 2), (3, 3)]);
    w.dispatch.move_cursor(me, second).unwrap();
    assert_eq!(w.dispatch.bundles_of(&me), Vec::<(u64, u64)>::new());
    assert_eq!(w.dispatch.keys_through_of(&me), Some(3));
}

#[tokio::test]
async fn test_scripted_keys_keys_through_keeps_its_height_at_the_next_generation() {
    let w = World::new();
    let app = w.join("wallet").await;
    let me = app.app_id();
    let cert = app.cert().clone();
    w.next_doc(|body| body.data_epoch = 2);
    // Both parts passed and dropped: where keys_through starts carries its height.
    let first = store_part(&w, me, &cert, 1, 1);
    let second = store_part(&w, me, &cert, 2, 2);
    w.dispatch.move_cursor(me, second.max(first)).unwrap();
    assert_eq!(w.dispatch.bundles_of(&me), Vec::<(u64, u64)>::new());
    assert_eq!(w.dispatch.keys_through_of(&me), Some(2));
    // A key change in place and an import keep it.
    assert_eq!(
        w.dispatch.change_key_into([7; 32]).keys_through_of(&me),
        Some(2)
    );
    assert_eq!(
        w.dispatch.import_into([8; 32]).keys_through_of(&me),
        Some(2)
    );
}

#[tokio::test]
async fn test_scripted_keys_a_cursor_move_keeps_parts_while_a_full_bundle_is_requested() {
    let w = World::new();
    let app = w.join("wallet").await;
    let me = app.app_id();
    let cert = app.cert().clone();
    // At data epoch 2, epoch 1's part doesn't complete the request.
    w.next_doc(|body| body.data_epoch = 2);
    w.dispatch.request_full_bundle(me);
    let first = store_part(&w, me, &cert, 1, 1);
    w.dispatch.move_cursor(me, first).unwrap();
    assert!(w.dispatch.app(&me).full_requested.is_some());
    assert_eq!(w.dispatch.bundles_of(&me), vec![(1, 1)]);
}

#[tokio::test]
async fn test_app_keys_calls_without_a_record_are_not_current() {
    // An app listed but holding no record at the Dispatch isn't current: its `GET` and `POST
    // /apps/{app_id}/keys` are refused `403 not_current`, as the service refuses them, and no
    // request for a full bundle is kept for it (Dispatch wire 7.2, 7.4.11).
    let w = World::new();
    let keys = app_keys("phone");
    let cert = cert_for(&w.alice, &keys, START, &["sample-a"]);
    w.next_doc(|body| {
        body.apps.push(ListedApp {
            app_id: cert.app_id(),
            cert: cert.hash(),
        })
    });
    let env = w.env();
    let client = crate::client::DispatchClient::new(
        w.signer.origin(),
        w.alice.public(),
        crate::client::Credentials::App {
            identity: w.alice.public(),
            keys: keys.clone(),
            cert,
        },
        Some(w.dispatch.service_key()),
        Arc::clone(&env.transport),
        Arc::clone(&env.clock),
    )
    .unwrap();
    let not_current = |error: ClientError| error.code() == Some(ErrorCode::NotCurrent);
    assert!(not_current(client.request_full_bundle().await.unwrap_err()));
    assert!(not_current(client.keys().await.unwrap_err()));
    assert!(
        w.dispatch
            .app(&keys.app_id_bytes())
            .full_requested
            .is_none()
    );
}

#[tokio::test]
async fn test_app_skips_a_bundle_part_with_another_naming_key() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    // Another identity's parts, sealed to the app's bundle key: they don't verify for
    // alice, so a compliant Dispatch refuses them; a faulty one chains them, and the app skips
    // them and takes nothing.
    let mallory = IdentityKey::from_secret([46; 32]);
    let fake_cert = cert_for(
        &mallory,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    let has_keys = |s: &str| SampleProtocol::default().has_keys(s);
    let part = seal_bundle_parts(&mallory, &fake_cert, 1, 1, &has_keys)
        .unwrap()
        .remove(0);
    w.dispatch
        .chain_unchecked(
            &w.alice,
            None,
            OpKind::KeyBundlePut(KeyBundlePut {
                target_app_id: me,
                bundle: part.bundle,
                first_epoch: 1,
                last_epoch: 1,
            }),
        )
        .unwrap();
    let report = app.receive(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::BundlePartSkipped { .. }
    )));
    assert_eq!(
        app.scope_key(1, "sample-a"),
        Some(w.alice.scope_key(1, "sample-a"))
    );
}

/// Rotate the app once (an opened envelope, then a day), returning its backup taken before.
async fn backup_then_rotate(w: &World, app: &mut App) -> AppBackup {
    let backup = app.backup().await.unwrap();
    w.note(app.app_id(), "before the rotation");
    app.receive_known(None).await.unwrap();
    w.clock.advance_ms(25 * HOUR);
    app.receive_known(None).await.unwrap();
    assert_eq!(app.receive_key_numbers().last(), Some(&1));
    backup
}

/// A refusal authenticates nothing and must leave every destination row intact.
async fn assert_naming_refusal(w: &World, backup: &AppBackup, store: Arc<MemoryStore>) {
    let ns = crate::store::client_namespace(&backup.meta.app_id);
    let snapshot = || store.scan(&ns, b"", None, u32::MAX).unwrap();
    let before = snapshot();
    let error = App::restore(
        w.env_on(store.clone()),
        w.protocol.clone(),
        World::config(),
        backup,
    )
    .await
    .unwrap_err();
    assert_eq!(error, AppError::Refused(Refusal::BackupNamingKey));
    assert_eq!(snapshot(), before);
}

#[tokio::test]
async fn test_restore_naming_carried_part_opens_offline() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    for backup in [
        app.backup().await.unwrap(),
        app.backup_layered().await.unwrap(),
    ] {
        let backup = AppBackup::from_bytes(&backup.to_bytes().unwrap()).unwrap();
        assert!(backup.naming_part.is_some());
        let mut env = w.env_on(Arc::new(MemoryStore::new()));
        env.transport = Arc::new(crate::testing::Router::new());
        let restored = App::restore(env, w.protocol.clone(), World::config(), &backup)
            .await
            .unwrap();
        assert_eq!(restored.naming_key(), app.naming_key());
    }
}

#[tokio::test]
async fn test_restore_naming_wrong_key_leaves_fresh_and_installed_stores_untouched() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let mut backup = app.backup().await.unwrap();
    backup.naming = w.bob.naming_key();
    assert_naming_refusal(&w, &backup, Arc::new(MemoryStore::new())).await;
    // The carried part agrees with the altered key; only the installed key can refuse it.
    let mut contents = backup
        .naming_part
        .as_ref()
        .unwrap()
        .open(&app.identity(), &app.app_id(), &backup.keys.bundle_secret())
        .unwrap();
    contents.naming_key = backup.naming.clone();
    backup.naming_part = Some(
        pubky_dispatch_core::records::KeyBundle::seal(&w.alice, app.cert(), &contents).unwrap(),
    );
    assert_naming_refusal(&w, &backup, w.store.clone()).await;
}

#[tokio::test]
async fn test_restore_naming_carried_part_requires_a_valid_signature() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let mut backup = app.backup().await.unwrap();
    let part = backup.naming_part.as_ref().unwrap();
    backup.naming_part = Some(pubky_dispatch_core::records::KeyBundle::from_parts(
        part.envelope().to_vec(),
        [0; 64],
    ));
    assert_naming_refusal(&w, &backup, Arc::new(MemoryStore::new())).await;
}

#[tokio::test]
async fn test_restore_naming_fetch_requires_an_opened_part() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let mut backup = app.backup().await.unwrap();
    backup.naming_part = None;
    store_part(&w, app.app_id(), app.cert(), 1, 1);
    let (mut restored, _) = restored(&w, &backup).await;
    assert!(restored.backup().await.unwrap().naming_part.is_some());
    // The service returns a part, but the clear range differs from its sealed range.
    w.dispatch.lock().bundles.get_mut(&app.app_id()).unwrap()[0]
        .0
        .last_epoch = 2;
    assert_naming_refusal(&w, &backup, Arc::new(MemoryStore::new())).await;
}

pub(super) async fn restore_fresh(
    w: &World,
    protocol: Arc<dyn Protocol>,
    backup: &AppBackup,
) -> Result<App, AppError> {
    restore_on(w, protocol, Arc::new(MemoryStore::new()), backup).await
}

pub(super) async fn restore_on(
    w: &World,
    protocol: Arc<dyn Protocol>,
    store: Arc<dyn StateStore>,
    backup: &AppBackup,
) -> Result<App, AppError> {
    App::restore(w.env_on(store), protocol, World::config(), backup).await
}

async fn restored(w: &World, backup: &AppBackup) -> (App, Arc<MemoryStore>) {
    let store = Arc::new(MemoryStore::new());
    let app = App::restore(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        backup,
    )
    .await
    .unwrap();
    (app, store)
}

#[tokio::test]
async fn test_app_restore_takes_registrations_since_the_backup_as_its_own() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = backup_then_rotate(&w, &mut app).await;
    let backup = AppBackup::from_bytes(&backup.to_bytes().unwrap()).unwrap();
    let (mut restored, _) = restored(&w, &backup).await;
    assert!(restored.reconcile_mode());
    let report = restored.receive_known(None).await.unwrap();
    // The host is told once, with the time the registration was accepted at.
    let told = elsewhere(&report.events);
    assert!(matches!(told[..], [(1, Some(_))]), "{told:?}");
    assert_eq!(taken(&restored), vec![1]);
    // It registered a fresh key above the current one before reading on.
    assert_eq!(restored.receive_key_numbers().last(), Some(&2));
    // Nothing waits on the user: the protocol ends reconcile mode, and the app goes on.
    assert!(restored.end_reconcile_for("sample").await.unwrap());
    assert!(!restored.reconcile_mode());
    assert!(restored.may_attempt(false).is_ok());
    // A note sealed to the new key arrives.
    let (seq, _) = w.note(restored.app_id(), "after the restore");
    let report = restored.receive_known(None).await.unwrap();
    assert!(received(&report.events, seq));
    assert!(elsewhere(&report.events).is_empty());
    assert_eq!(restored.pause(), None);
}

#[tokio::test]
async fn test_app_restore_ends_for_a_protocol_only_after_a_feed_page() {
    // The restore's key check ran, but no feed page was read since, so a continuity gap
    // would not show yet: the protocol's call is refused for now, and goes through after a
    // later read (Dispatch spec 8.3, 12.4 step 2.4).
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = app.backup().await.unwrap();
    drop(app);
    let (mut restored, _) = restored(&w, &backup).await;
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/feed".into(),
        after: 0,
    });
    assert!(restored.receive(None).await.is_err());
    assert!(restored.state.restore.as_ref().unwrap().key_checked);
    let error = restored.end_reconcile_for("sample").await.unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::NotNow(_))),
        "{error:?}"
    );
    assert!(restored.reconcile_mode());
    assert!(restored.may_attempt(false).is_err());
    restored.receive(None).await.unwrap();
    assert!(restored.end_reconcile_for("sample").await.unwrap());
    assert!(!restored.reconcile_mode());
    assert!(restored.state.restore.is_none());
}

/// A backup at key 0, six notes queued after it and three rotations since, restored to read
/// one item a page: the first read takes key 3 from the directory and registers key 4, and
/// the registrations of keys 1 and 2 come pages later.
async fn restored_three_rotations_on(w: &World) -> App {
    let mut app = w.join("wallet").await;
    let backup = app.backup().await.unwrap();
    for _ in 0..6 {
        w.note(app.app_id(), "queued");
    }
    for _ in 0..3 {
        w.note(app.app_id(), "before the rotation");
        app.receive_known(None).await.unwrap();
        w.clock.advance_ms(25 * HOUR);
        app.receive_known(None).await.unwrap();
    }
    assert_eq!(app.receive_key_numbers().last(), Some(&3));
    drop(app);
    let (mut restored, _) = restored(w, &backup).await;
    restored.config.page_size = 1;
    let report = restored.receive_known(None).await.unwrap();
    assert!(report.more);
    assert_eq!(taken(&restored), vec![3]);
    assert!(elsewhere(&report.events).is_empty());
    restored
}

/// Read to the end of the feed: the registrations told as another copy's.
async fn read_to_the_end(app: &mut App) -> Vec<(u64, Option<u64>)> {
    let mut told = Vec::new();
    loop {
        let report = app.receive_known(None).await.unwrap();
        told.extend(elsewhere(&report.events));
        if !report.more {
            return told;
        }
    }
}

#[tokio::test]
async fn test_app_restore_ends_for_a_protocol_only_once_the_feed_reached_its_end() {
    // The registrations of keys 1 and 2 since the backup are still on later pages: the
    // protocol's call is refused for now, and the later reads take them, with one notice of
    // the first (Dispatch spec 3.6, 12.4 step 2.4).
    let w = World::new();
    let mut restored = restored_three_rotations_on(&w).await;
    let error = restored.end_reconcile_for("sample").await.unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::NotNow(_))),
        "{error:?}"
    );
    assert!(restored.reconcile_mode());
    let told = read_to_the_end(&mut restored).await;
    assert!(matches!(told[..], [(1, Some(_))]), "{told:?}");
    assert_eq!(taken(&restored), vec![1, 2, 3]);
    assert!(restored.end_reconcile_for("sample").await.unwrap());
    assert!(!restored.reconcile_mode());
    assert!(restored.state.restore.is_none());
    assert_eq!(restored.pause(), None);
}

#[tokio::test]
async fn test_app_restore_notice_is_told_again_after_a_load_until_acknowledged() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let backup = backup_then_rotate(&w, &mut app).await;
    drop(app);
    let mut restored = App::restore(w.env(), w.protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    restored.receive(None).await.unwrap();
    // The host stopped before it told the user.
    drop(restored);
    let mut loaded = w.load(me).await;
    let events = loaded.unacknowledged_events().await.unwrap();
    assert!(
        matches!(elsewhere(&events)[..], [(1, Some(_))]),
        "{events:?}"
    );
    let id = events
        .iter()
        .find_map(|e| match e {
            AppEvent::RegisteredElsewhere { id, .. } => Some(*id),
            _ => None,
        })
        .unwrap();
    loaded.ack_events(id).await.unwrap();
    drop(loaded);
    let mut loaded = w.load(me).await;
    assert!(elsewhere(&loaded.unacknowledged_events().await.unwrap()).is_empty());
}

#[tokio::test]
async fn test_app_restore_registration_lost_on_the_network_is_sent_again() {
    // The registration of the restore's own key failed on the network: the next read sends
    // it again before the feed, so the key is registered before the restore's checks finish
    // (Dispatch spec 3.6, 12.4).
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = backup_then_rotate(&w, &mut app).await;
    drop(app);
    let (mut restored, _) = restored(&w, &backup).await;
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    assert!(restored.receive(None).await.is_err());
    assert!(restored.restore_key_open());
    assert!(!restored.state.receive.keys[&2].pending.is_empty());
    // It fails again: the read stops before the feed, and the restore's checks wait.
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    assert!(restored.receive(None).await.is_err());
    assert!(!restored.restore_checked());
    assert!(matches!(
        restored.end_reconcile_for("sample").await,
        Err(AppError::Refused(Refusal::NotNow(_)))
    ));
    assert!(!restored.receive(None).await.unwrap().more);
    let held = &restored.state.receive.keys[&2];
    assert!(held.pending.is_empty() && held.reg_seq.is_some());
    assert!(restored.end_reconcile_for("sample").await.unwrap());
    assert_eq!(restored.pause(), None);
}

#[tokio::test]
async fn test_app_restore_number_taken_meanwhile_is_registered_above() {
    // The restore saw key 1 current and made key 2; that registration failed, and the copy
    // the backup came from took number 2 since. The restore's own key isn't registered yet,
    // so the next read takes that one too and registers above it (Dispatch spec 3.6, 12.4).
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = backup_then_rotate(&w, &mut app).await;
    drop(app);
    let (mut restored, _) = restored(&w, &backup).await;
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    assert!(restored.receive(None).await.is_err());
    other_copy_registers(&w.dispatch, &restored.cert().clone(), 2);
    let mut told = elsewhere(&restored.receive(None).await.unwrap().events);
    told.extend(read_to_the_end(&mut restored).await);
    assert!(matches!(told[..], [(1, Some(_))]), "{told:?}");
    assert_eq!(restored.pause(), None);
    assert_eq!(taken(&restored), vec![1, 2]);
    assert_eq!(w.dispatch.app(&restored.app_id()).receive_n, Some(3));
    assert!(restored.end_reconcile_for("sample").await.unwrap());
}

/// A restore whose check registered a fresh key takes what came before it, and an unknown
/// key above it pauses the app.
#[tokio::test]
async fn test_app_restore_registration_after_its_own_key_pauses() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = backup_then_rotate(&w, &mut app).await;
    let (mut restored, _) = restored(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(taken(&restored), vec![1]);
    assert_eq!(restored.receive_key_numbers().last(), Some(&2));
    other_copy_registers(&w.dispatch, &restored.cert().clone(), 3);
    assert!(restored.receive(None).await.unwrap().stopped);
    assert_eq!(restored.pause().map(|pause| pause.n), Some(3));
}

/// The backup's key was still the current one: the restore registers a key of its own all
/// the same, and a later registration no device made, read in the feed, pauses it.
#[tokio::test]
async fn test_app_restore_with_its_key_current_pauses_on_a_later_unknown_key() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = app.backup().await.unwrap();
    let (mut restored, _) = restored(&w, &backup).await;
    restored.receive(None).await.unwrap();
    w.clock.advance_ms(30 * 24 * HOUR);
    other_copy_registers(&w.dispatch, &restored.cert().clone(), 2);
    assert!(restored.receive(None).await.unwrap().stopped);
    assert_eq!(restored.pause().map(|pause| pause.n), Some(2));
    assert!(taken(&restored).is_empty());
}

/// The same through a registration conflict: the restored app rotates onto the number
/// another copy took.
#[tokio::test]
async fn test_app_restore_with_its_key_current_pauses_on_a_later_conflict() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = app.backup().await.unwrap();
    let (mut restored, _) = restored(&w, &backup).await;
    restored.receive(None).await.unwrap();
    w.clock.advance_ms(30 * 24 * HOUR);
    other_copy_registers(&w.dispatch, &restored.cert().clone(), 2);
    let error = restored.rotate().await.unwrap_err();
    assert_eq!(error, AppError::Refused(Refusal::Paused));
    assert_eq!(restored.pause().map(|pause| pause.n), Some(2));
}

/// Once reconciliation ends with its checks done, the restore is over: its record goes.
#[tokio::test]
async fn test_app_restore_record_goes_when_reconciliation_ends() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = app.backup().await.unwrap();
    let (mut restored, store) = restored(&w, &backup).await;
    restored.receive(None).await.unwrap();
    restored.end_reconcile_all().await.unwrap();
    assert!(!restored.reconcile_mode());
    let ns = crate::store::client_namespace(&restored.app_id());
    assert!(store.get(&ns, b"restore").unwrap().is_none());
}

#[tokio::test]
async fn test_app_restore_with_its_key_current_registers_its_own_before_the_feed() {
    // The copy the backup came from still runs, on a quiet feed: the restore's registration
    // is what it learns from, and it is there before the restored app reads anything. The
    // restored app's cursor move follows once its check of the held cursor is settled, which
    // a read before the identity document was confirmed leaves open.
    for confirmed in [true, false] {
        let w = World::new();
        let mut app = w.join("wallet").await;
        app.receive(None).await.unwrap();
        let backup = app.backup().await.unwrap();
        let (mut restored, _) = restored(&w, &backup).await;
        if confirmed {
            restored.refresh_identity().await.unwrap();
        }
        w.dispatch.fail_next(Fault::Unreachable {
            path: "/feed".into(),
            after: 0,
        });
        assert!(restored.receive(None).await.is_err());
        assert_eq!(w.dispatch.app(&app.app_id()).receive_n, Some(1));
        let report = restored.receive(None).await.unwrap();
        assert!(elsewhere(&report.events).is_empty());
        assert_eq!(restored.receive_key_numbers(), vec![1]);
        if !confirmed {
            assert_eq!(w.dispatch.app(&app.app_id()).cursor, 0);
            restored.refresh_identity().await.unwrap();
            restored.receive(None).await.unwrap();
        }
        assert_eq!(restored.restore_held_cursor(), Some(HeldCursor::Clean));
        let held = w.dispatch.app(&app.app_id()).cursor;
        assert_eq!(held, restored.cursor().seq, "{confirmed}");
        // The copy left behind pauses at its next read, and the restored one goes on.
        assert!(app.receive(None).await.unwrap().stopped);
        assert_eq!(app.pause().map(|pause| pause.n), Some(1));
        restored.receive(None).await.unwrap();
        assert_eq!(restored.pause(), None);
    }
}

#[tokio::test]
async fn test_app_leaves_in_two_steps() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    assert_eq!(
        app.leave(LeaveMode::TwoStep).await.unwrap(),
        LeaveReport::AwaitingRemoval
    );
    assert!(w.dispatch.app(&me).departed);
    // Calls that read or write are refused from now on.
    assert_eq!(
        app.receive(None).await.unwrap_err(),
        AppError::Refused(Refusal::Left)
    );
    // The signer publishes the app as removed.
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
        body.removed.push(RemovedApp {
            app_id: me,
            distrust_from: START,
        });
    });
    let report = app.finish_leave().await.unwrap();
    assert!(matches!(report, LeaveReport::Removed { .. }));
    w.clock.advance_ms(11 * 60_000);
    assert_eq!(app.finish_leave().await.unwrap(), LeaveReport::Done);
    // The keys are gone from the store.
    let error = App::load(w.env(), w.protocol.clone(), World::config(), me)
        .await
        .unwrap_err();
    assert_eq!(error, AppError::Refused(Refusal::Left));
}

#[tokio::test]
async fn test_app_leaving_deletes_the_duty_events_and_owed_calls() {
    let w = World::new();
    let sibling = w.join("phone").await;
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let ns = crate::store::client_namespace(&me);
    let sibling_ns = crate::store::client_namespace(&sibling.app_id());
    app.hold_queued(&w.bob.public()).await.unwrap();
    app.protocol_commit(
        "sample",
        &[LocalWrite::Put {
            key: b"draft".to_vec(),
            value: b"content".to_vec(),
        }],
    )
    .await
    .unwrap();
    assert!(!refuse_next(&w, &mut app).await.is_empty());
    let now = w.clock.now_ms();
    w.dispatch.push_missed(1, now - HOUR, now);
    *w.protocol.failing.lock().unwrap() = 1;
    app.receive(None).await.unwrap();
    assert_eq!(app.owed_protocol_calls().await.unwrap(), 1);
    assert!(!app.reader().scan_raw("duty/").await.unwrap().is_empty());
    assert_eq!(app.reader().scan_raw("outhold/").await.unwrap().len(), 1);
    assert!(app.reader().exists("p/sample/draft").await.unwrap());
    app.leave(LeaveMode::TwoStep).await.unwrap();
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
        body.removed.push(RemovedApp {
            app_id: me,
            distrust_from: START,
        });
    });
    app.finish_leave().await.unwrap();
    w.clock.advance_ms(11 * 60_000);
    drop(app);

    let snapshot = |ns: &str| w.store.scan(ns, b"", None, u32::MAX).unwrap();
    let before = snapshot(&ns);
    let sibling_before = snapshot(&sibling_ns);
    let faulty = Arc::new(FaultStore::new(w.store.clone(), StoreFault::None));
    let mut app = App::load(
        w.env_on(faulty.clone()),
        w.protocol.clone(),
        World::config(),
        me,
    )
    .await
    .unwrap();
    faulty.fail_put_once(b"leave");
    assert_eq!(
        app.finish_leave().await.unwrap_err(),
        AppError::Store(crate::error::StoreError::Unavailable)
    );
    assert_eq!(app.state.leave.unwrap().keys_deleted_ms, None);
    assert_eq!(snapshot(&ns), before);
    drop(app);
    let mut app = w.load(me).await;
    assert_eq!(app.finish_leave().await.unwrap(), LeaveReport::Done);
    // With the keys, what the app owed its protocol is gone from the store.
    assert!(app.reader().scan_raw("duty/").await.unwrap().is_empty());
    assert!(app.reader().scan_raw("owed/").await.unwrap().is_empty());
    assert!(app.reader().scan_raw("outhold/").await.unwrap().is_empty());
    assert!(!app.reader().exists("keys").await.unwrap());
    assert!(!app.reader().exists("p/sample/draft").await.unwrap());
    assert!(!app.reader().scan_raw("kid/").await.unwrap().is_empty());
    assert!(app.reader().exists("dutye").await.unwrap());
    assert_eq!(snapshot(&sibling_ns), sibling_before);
}

#[tokio::test]
async fn test_app_leave_retried_after_a_lost_answer() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.dispatch.fail_next(Fault::LoseAnswer {
        path: "leave".into(),
    });
    assert!(
        app.leave(LeaveMode::Immediate(UserConfirmed::new()))
            .await
            .is_err()
    );
    // The service counts the app as departed: `403 not_current` is the leave done.
    assert_eq!(
        app.leave(LeaveMode::Immediate(UserConfirmed::new()))
            .await
            .unwrap(),
        LeaveReport::Done
    );
}

#[tokio::test]
async fn test_app_removed_by_the_signer_stops_reading() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
        body.removed.push(RemovedApp {
            app_id: me,
            distrust_from: START,
        });
        body.data_epoch += 1;
    });
    let report = app.receive(None).await.unwrap();
    assert!(report.stopped);
    assert!(has(&report.events, |e| matches!(e, AppEvent::Removed)));
}

/// The feed page itself carries the document that removes the app and raises the data epoch.
/// The read tells it once, and asks for no key of the new epoch.
#[tokio::test]
async fn test_app_removed_on_a_feed_page_asks_for_no_key() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    app.receive(None).await.unwrap();
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
        body.removed.push(RemovedApp {
            app_id: me,
            distrust_from: START,
        });
        body.data_epoch += 1;
    });
    w.dispatch.lock().feed_to_removed = true;
    // Any request for keys meets this fault and uses it up.
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/keys".into(),
        after: 0,
    });
    let reads = w.dispatch.lock().feed_reads;
    let read = app.receive(None).await;
    assert_eq!(
        w.dispatch.lock().feed_reads,
        reads + 1,
        "the page is served"
    );
    assert_eq!(w.dispatch.lock().faults.len(), 1, "no key request");
    let report = read.unwrap();
    assert!(report.stopped, "{:?}", report.events);
    let removed = |e: &&AppEvent| matches!(e, AppEvent::Removed);
    let told = report.events.iter().filter(removed).count();
    assert_eq!(told, 1, "{:?}", report.events);
}

#[tokio::test]
async fn test_app_service_time_going_back_is_an_alarm() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.clock.advance_ms(HOUR);
    app.receive(None).await.unwrap();
    // The service signs an earlier time than one the app verified.
    w.clock.set_ms(START + HOUR / 2);
    let error = app.receive(None).await.unwrap_err();
    assert!(
        matches!(error, AppError::Alarm(Alarm::ServiceTimeBackwards { .. })),
        "{error:?}"
    );
}

#[tokio::test]
async fn test_app_service_time_leaves_out_only_the_time_base_answers() {
    // Each answer verified with the pinned key counts in the comparison of service times,
    // a refusal without the head included, but those that count in none: the notice, every
    // `503 unavailable`, the not-hosted `404` and an answer given before the body was read.
    // A service that shows an earlier time on any other is misbehaviour (Dispatch spec 10.1,
    // wire 7.1 Timestamp).
    let earlier = START + HOUR / 2;
    let after_a_read = || async {
        let w = World::new();
        let mut app = w.join("wallet").await;
        w.clock.advance_ms(HOUR);
        app.receive(None).await.unwrap();
        // The time base goes back.
        w.clock.set_ms(earlier);
        (w, app)
    };
    let not_an_alarm = |what: &str, result: Result<crate::app::ReceiveReport, AppError>| {
        assert!(
            !matches!(result, Err(AppError::Alarm(_))),
            "{what}: {result:?}"
        );
    };
    // The notice.
    let (w, mut app) = after_a_read().await;
    w.dispatch.lose_mark();
    not_an_alarm("the notice", app.receive(None).await);
    // The `404` of an identity the Dispatch doesn't host.
    let (w, mut app) = after_a_read().await;
    w.dispatch.lose_account();
    w.dispatch.lose_mark();
    not_an_alarm("not hosted", app.receive(None).await);
    // An answer given before the body was read.
    let (w, mut app) = after_a_read().await;
    w.dispatch.fail_next(Fault::BeforeTheBody {
        path: "/feed".into(),
        code: ErrorCode::TooLarge,
    });
    not_an_alarm("before the body", app.receive(None).await);
    // The `503` of a mark store that can't be read.
    let (w, mut app) = after_a_read().await;
    w.dispatch.set_mark_store_unreadable(true);
    not_an_alarm("the store can't be read", app.receive(None).await);
    // Any `503 unavailable`, at a time earlier than the app verified: a temporary failure
    // tells nothing of the account's state, such as one when the account can't be looked
    // up, at the time base.
    let (w, mut app) = after_a_read().await;
    w.dispatch.lock().stamped_ms = earlier;
    w.dispatch.fail_next(Fault::Error {
        path: "/feed".into(),
        code: ErrorCode::Unavailable,
        current: json!(null),
    });
    not_an_alarm("unavailable", app.receive(None).await);
    // A code the app doesn't know: it can't tell whether the answer is of a class that
    // carries the time base (Dispatch wire 7.6).
    for status in [403, 503] {
        let (w, mut app) = after_a_read().await;
        w.dispatch.lock().stamped_ms = earlier;
        w.dispatch.fail_next(Fault::UnknownCode {
            path: "/feed".into(),
            status,
            code: "teapot".into(),
            retry_after: None,
        });
        let result = app.receive(None).await;
        let text = result.as_ref().err().and_then(AppError::code_text);
        assert_eq!(text, Some("teapot"), "{status}: {result:?}");
        not_an_alarm("an unknown code", result);
    }
    // A `401`, answered before the request verified and without the head, a `429`, a `503
    // staged` and a plain `404`, each at a time earlier than the app verified: the service
    // went back.
    for (code, current) in [
        (ErrorCode::BadSignature, json!(null)),
        (ErrorCode::RateLimited, json!(null)),
        (ErrorCode::Staged, json!(null)),
        (ErrorCode::NotFound, json!(null)),
    ] {
        let (w, mut app) = after_a_read().await;
        w.dispatch.lock().stamped_ms = earlier;
        w.dispatch.fail_next(Fault::Error {
            path: "/feed".into(),
            code,
            current,
        });
        let error = app.receive(None).await.unwrap_err();
        assert!(
            matches!(error, AppError::Alarm(Alarm::ServiceTimeBackwards { .. })),
            "{code:?}: {error:?}"
        );
    }
}

#[tokio::test]
async fn test_app_refresh_identity_takes_a_newer_homeserver_copy() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let before = app.own_identity().version();
    // Published on the Homeserver, not yet read in the feed.
    let mut body = w.signer.body();
    body.version += 1;
    let newer = IdentityDoc::sign(&w.alice, body.clone()).unwrap();
    w.homeserver.publish(&newer).unwrap();
    assert_eq!(
        app.refresh_identity().await.unwrap(),
        IdentityRefresh::Newer {
            version: before + 1,
            confirmed_at: START,
        }
    );
    assert_eq!(app.own_identity().version(), before + 1);
    assert_eq!(app.identity_confirmed_at(), Some(START));
    // The same copy again confirms it.
    w.clock.set_ms(START + 5_000);
    assert_eq!(
        app.refresh_identity().await.unwrap(),
        IdentityRefresh::Current {
            confirmed_at: START + 5_000
        }
    );
    assert_eq!(app.identity_confirmed_at(), Some(START + 5_000));
    // The host and app share these clock observations. Catching up preserves
    // the signed version, but a fresh Homeserver read must confirm it again.
    let host_clock = app.clock();
    w.clock.set_ms(START + 4_999);
    assert_eq!(host_clock.now_ms(), START + 4_999);
    w.clock.set_ms(START + 5_000);
    assert_eq!(app.identity_confirmed_at(), None);
    assert_eq!(
        app.refresh_identity().await.unwrap().confirmed_at(),
        Some(START + 5_000)
    );
    assert_eq!(app.identity_confirmed_at(), Some(START + 5_000));
    // Another body at that version, from the Dispatch: equivocation across sources.
    body.data_epoch += 1;
    let other = IdentityDoc::sign(&w.alice, body).unwrap();
    w.dispatch.deliver_identity(&other).unwrap();
    let error = app.receive(None).await.unwrap_err();
    assert!(
        matches!(error, AppError::Alarm(Alarm::Equivocation { .. })),
        "{error:?}"
    );
}

/// A store whose commits take `delay_ms` of the test clock.
pub(super) struct SlowStore {
    pub(super) inner: MemoryStore,
    pub(super) clock: Arc<crate::clock::TestClock>,
    pub(super) delay_ms: std::sync::atomic::AtomicU64,
}

impl StateStore for SlowStore {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, crate::error::StoreError> {
        self.inner.get(ns, key)
    }

    fn scan(
        &self,
        ns: &str,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: u32,
    ) -> Result<Vec<crate::store::KeyValue>, crate::error::StoreError> {
        self.inner.scan(ns, prefix, after, limit)
    }

    fn commit(&self, batch: crate::store::WriteBatch) -> Result<(), crate::error::StoreError> {
        self.clock
            .advance_ms(self.delay_ms.load(std::sync::atomic::Ordering::SeqCst));
        self.inner.commit(batch)
    }

    fn acquire(
        &self,
        ns: &str,
        owner: crate::store::StoreOwner,
    ) -> Result<crate::store::AcquireOutcome, crate::store::StoreError> {
        self.inner.acquire(ns, owner)
    }

    fn commit_if(
        &self,
        ns: &str,
        owner: crate::store::StoreOwner,
        batch: crate::store::WriteBatch,
    ) -> Result<crate::store::CommitOutcome, crate::store::StoreError> {
        self.clock
            .advance_ms(self.delay_ms.load(std::sync::atomic::Ordering::SeqCst));
        self.inner.commit_if(ns, owner, batch)
    }
}

#[tokio::test]
async fn test_app_refresh_identity_confirms_at_the_time_of_the_read() {
    let w = World::new();
    let store = Arc::new(SlowStore {
        inner: MemoryStore::new(),
        clock: Arc::clone(&w.clock),
        delay_ms: std::sync::atomic::AtomicU64::new(0),
    });
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        request,
    )
    .await
    .unwrap();
    let mut body = w.signer.body();
    body.version += 1;
    w.homeserver
        .publish(&IdentityDoc::sign(&w.alice, body).unwrap())
        .unwrap();
    // Taking the newer copy is slow: the read it confirms is past the window by the end.
    store
        .delay_ms
        .store(REVALIDATION_MS + 1, std::sync::atomic::Ordering::SeqCst);
    let read_at = w.clock.now_ms();
    let refreshed = app.refresh_identity().await.unwrap();
    assert!(
        matches!(refreshed, IdentityRefresh::Newer { .. }),
        "{refreshed:?}"
    );
    assert_eq!(refreshed.confirmed_at(), Some(read_at));
    assert_eq!(app.identity_confirmed_at(), Some(read_at));
    assert!(w.clock.now_ms() - read_at > REVALIDATION_MS);
}

#[tokio::test]
async fn test_app_refresh_identity_of_an_older_copy_confirms_nothing() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let first = app.own_identity().clone();
    assert!(
        app.refresh_identity()
            .await
            .unwrap()
            .confirmed_at()
            .is_some()
    );
    w.next_doc(|_| {});
    app.receive(None).await.unwrap();
    // The copy taken from the feed isn't the one the Homeserver confirmed.
    assert_eq!(app.identity_confirmed_at(), None);
    // A stale Homeserver serves the earlier version.
    w.homeserver.publish(&first).unwrap();
    assert_eq!(
        app.refresh_identity().await.unwrap(),
        IdentityRefresh::Older {
            served: first.version()
        }
    );
    assert_eq!(app.own_identity().version(), first.version() + 1);
    assert_eq!(app.identity_confirmed_at(), None);
}

#[tokio::test]
async fn test_app_refresh_identity_missing_or_unavailable_confirms_nothing() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    assert_eq!(app.identity_confirmed_at(), None);
    let confirmed = app.refresh_identity().await.unwrap();
    assert_eq!(
        confirmed,
        IdentityRefresh::Current {
            confirmed_at: START
        }
    );
    // The Homeserver stops serving the document: the last confirmation stays where it was,
    // so it ages past the window.
    w.homeserver.remove(
        w.alice.public(),
        pubky_dispatch_core::records::IDENTITY_PATH,
    );
    w.clock.set_ms(START + REVALIDATION_MS);
    let missing = app.refresh_identity().await.unwrap();
    assert_eq!(missing, IdentityRefresh::Missing);
    assert_eq!(missing.confirmed_at(), None);
    assert_eq!(app.identity_confirmed_at(), Some(START));
    let fresh = |app: &App, now: u64| {
        app.identity_confirmed_at()
            .is_some_and(|at| now.saturating_sub(at) < REVALIDATION_MS)
    };
    assert!(!fresh(&app, START + REVALIDATION_MS));
    // A Homeserver that can't be read confirms nothing either.
    w.homeserver.set_down(true);
    let unavailable = app.refresh_identity().await.unwrap();
    assert_eq!(unavailable, IdentityRefresh::Unavailable);
    assert_eq!(unavailable.confirmed_at(), None);
    assert_eq!(app.identity_confirmed_at(), Some(START));
    // Served again, it confirms the copy held anew.
    w.homeserver.set_down(false);
    w.homeserver.publish(app.own_identity()).unwrap();
    let again = app.refresh_identity().await.unwrap();
    assert_eq!(again.confirmed_at(), Some(START + REVALIDATION_MS));
    assert!(fresh(&app, START + REVALIDATION_MS));
}

#[test]
fn test_app_config_keeps_the_spec_bounds() {
    let config = AppConfig {
        rotation_interval_ms: 1,
        cursor_defer_ms: 60_000,
        page_size: 0,
        ..AppConfig::default()
    };
    assert_eq!(config.rotation_ms(), crate::app::MIN_ROTATION_MS);
    assert_eq!(config.defer_ms(), crate::app::MAX_CURSOR_DEFER_MS);
    assert_eq!(config.page(), 1);
    let default = AppConfig::default();
    assert_eq!(default.rotation_ms(), crate::app::DEFAULT_ROTATION_MS);
    assert_eq!(default.page(), 100);
}

#[tokio::test]
async fn test_app_store_of_another_schema_version_fails_to_load_and_stays() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    w.note(me, "one");
    app.receive(None).await.unwrap();
    let ns = app.session.ns().to_owned();
    // Every value of the app's own, under another version.
    let other = 1;
    let mut batch = crate::store::WriteBatch::new();
    for (key, bytes) in app.reader().scan_raw("").await.unwrap() {
        if key.starts_with("p/") {
            continue;
        }
        let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        if value.get("v") == Some(&json!(crate::app::SCHEMA_VERSION)) {
            value["v"] = json!(other);
            batch
                .put(
                    &ns,
                    key.as_bytes().to_vec(),
                    serde_json::to_vec(&value).unwrap(),
                )
                .unwrap();
        }
    }
    app.session.store_for_test().commit(batch).await.unwrap();
    let before = app.reader().scan_raw("").await.unwrap();
    let reader = app.reader();
    drop(app);
    let loaded = App::load(w.env(), w.protocol.clone(), World::config(), me).await;
    assert!(
        matches!(loaded, Err(AppError::Store(crate::StoreError::Corrupt))),
        "{:?}",
        loaded.map(|_| ())
    );
    // Refused, it writes nothing.
    assert_eq!(reader.scan_raw("").await.unwrap(), before);
}

#[tokio::test]
async fn test_app_backup_refuses_another_schema_or_bytes() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let bytes = app.backup().await.unwrap().to_bytes().unwrap();
    assert!(AppBackup::from_bytes(&bytes).is_ok());
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let current = value["v"].clone();
    // Another version doesn't read, with or without a layer.
    value["v"] = json!(1);
    assert!(serde_json::from_value::<AppBackup>(value.clone()).is_err());
    let other = serde_json::to_vec(&value).unwrap();
    assert!(matches!(
        AppBackup::from_bytes(&other),
        Err(AppError::InvalidData(_))
    ));
    let layered = app.backup_layered().await.unwrap().to_bytes().unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&layered).unwrap();
    assert!(value["beyond_cursor"].is_object());
    value["v"] = json!(1);
    let other_layered = serde_json::to_vec(&value).unwrap();
    assert!(matches!(
        AppBackup::from_bytes(&other_layered),
        Err(AppError::InvalidData(_))
    ));
    // The same layered bytes at the current version read: only the version refuses them.
    value["v"] = current;
    assert!(AppBackup::from_bytes(&serde_json::to_vec(&value).unwrap()).is_ok());
    assert!(AppBackup::from_bytes(b"{}").is_err());
    // Its Debug names the app only.
    let text = format!("{:?}", app.backup().await.unwrap());
    assert!(text.starts_with("AppBackup("));
}

// -------------------------------------------------------------------------------------
// Reading past held entries, duplicates on one page, effects refused for good

/// A notice from alice's phone to `to`.
pub(super) fn notice(
    w: &World,
    phone: &App,
    to: [u8; 16],
    text: &str,
) -> (u64, pubky_dispatch_core::message::Message) {
    w.dispatch
        .send(
            &w.alice,
            &app_keys("phone"),
            phone.cert(),
            "sample.notice",
            json!({ "text": text }),
            &[to],
        )
        .unwrap()
}

#[tokio::test]
async fn test_app_held_entry_doesnt_hold_up_later_pages() {
    let w = World::new();
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let config = AppConfig {
        page_size: 2,
        ..World::config()
    };
    let mut wallet = App::join(w.env(), w.protocol.clone(), config, request)
        .await
        .unwrap();
    let phone = w.join("phone").await;
    let me = wallet.app_id();
    wallet.receive(None).await.unwrap();
    w.homeserver.set_down(true);
    let (held, _) = w.note(me, "held");
    let later: Vec<u64> = (0..5)
        .map(|n| notice(&w, &phone, me, &format!("later {n}")).0)
        .collect();
    // A read that went back to the cursor for every page would never end: the Dispatch
    // answers `503` after a bound.
    {
        let mut inner = w.dispatch.lock();
        inner.feed_limit = Some(inner.feed_reads + 20);
    }
    let report = wallet.receive(None).await.unwrap();
    assert!(has(
        &report.events,
        |e| matches!(e, AppEvent::Held { seq } if *seq == held)
    ));
    for seq in &later {
        assert!(received(&report.events, *seq), "{seq}: {:?}", report.events);
    }
    // The cursor stays before the held entry, here and at the Dispatch.
    assert!(wallet.cursor().seq < held);
    assert!(w.dispatch.app(&me).cursor < held);
    // The next read meets the held entry again and processes nothing twice.
    let report = wallet.receive(None).await.unwrap();
    for seq in &later {
        assert!(!received(&report.events, *seq), "{seq}");
    }
    assert_eq!(w.protocol.received.lock().unwrap().len(), 5);
}

#[tokio::test]
async fn test_peek_after_a_partial_page_shows_the_uncommitted_notice() {
    let w = World::new();
    let phone = join_holding(&w, "phone", &[Permission::ClaimsWrite]).await;
    let store = Arc::new(FaultStore::new(w.store.clone(), StoreFault::None));
    let mut wallet = join_on(
        &w,
        "wallet",
        &[Permission::ClaimsRead],
        store.clone(),
        w.protocol.clone(),
    )
    .await;
    wallet.receive(None).await.unwrap();
    let (seq, message) = notice(&w, &phone, wallet.app_id(), "hello");
    let attempt = crate::app::ClaimOp::attempt([1; 32], 0, [2; 16], 3600, None);
    w.dispatch
        .app_op(&app_keys("phone"), attempt.kind())
        .unwrap();

    // The notice has no outgoing operations. Its page fails on the claim writer's certificate.
    let certs = format!(
        "ocert/{}/",
        pubky_dispatch_core::enc::zbase32_encode(&phone.app_id())
    );
    store.fail_scan(certs.as_bytes(), 0);
    assert_eq!(
        wallet.receive(None).await.unwrap_err(),
        AppError::Store(crate::error::StoreError::Unavailable)
    );
    assert!(
        !wallet
            .reader()
            .exists(&crate::app::state::key::processed(
                &w.alice.public(),
                &message.msg_id
            ))
            .await
            .unwrap()
    );
    let report = wallet.peek().await.unwrap();
    assert!(report.chain_verified);
    assert!(
        matches!(report.items.as_slice(), [crate::app::Peeked::Show { seq: shown, .. }] if *shown == seq),
        "{report:?}"
    );
}

#[tokio::test]
async fn test_peek_and_sign_message_after_a_feed_connection_failure() {
    let w = World::new();
    let mut app = w.join_knowing_nobody("wallet").await;
    app.receive(None).await.unwrap();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/feed".into(),
        after: 0,
    });
    assert!(matches!(
        app.receive(None).await,
        Err(AppError::Transport(crate::error::TransportError::Connect(
            _
        )))
    ));
    let seq = w.note(app.app_id(), "hello").0;
    let report = app.peek().await.unwrap();
    assert!(report.chain_verified);
    assert_eq!(report.items, vec![crate::app::Peeked::Generic { seq }]);
    let body = json!({ "text": "reply" }).as_object().unwrap().clone();
    app.sign_message(crate::app::OutgoingMessage::new(
        w.bob.public(),
        "sample.note",
        body,
    ))
    .unwrap();
}

#[tokio::test]
async fn test_app_same_pair_twice_on_one_page_is_applied_once() {
    let w = World::new();
    let mut wallet = w.join("wallet").await;
    let phone = w.join("phone").await;
    let me = wallet.app_id();
    wallet.receive(None).await.unwrap();
    // A notice has no operations: its processed pair is only in the read's writes when the
    // second copy comes.
    let (first, message) = notice(&w, &phone, me, "once");
    let plaintext = message.sign(&app_keys("phone")).unwrap();
    let again = w
        .dispatch
        .send_plaintext(w.alice.public(), phone.cert(), &plaintext, &[me])
        .unwrap();
    let mut other = message.clone();
    other.body.insert("text".into(), json!("changed"));
    let plaintext = other.sign(&app_keys("phone")).unwrap();
    let third = w
        .dispatch
        .send_plaintext(w.alice.public(), phone.cert(), &plaintext, &[me])
        .unwrap();
    let report = wallet.receive(None).await.unwrap();
    assert!(received(&report.events, first));
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::Duplicate { seq, conflicting: false } if *seq == again
    )));
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::Duplicate { seq, conflicting: true } if *seq == third
    )));
    assert_eq!(w.protocol.received.lock().unwrap().len(), 1);
    assert!(wallet.cursor().seq >= third);
}

#[tokio::test]
async fn test_app_effect_refused_for_good_is_parked_and_the_feed_goes_on() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let (refused, _) = w.note(me, "refused");
    let (after, _) = w.note(me, "after");
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::PermissionMissing,
        current: json!(null),
    });
    let report = app.receive(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::Parked { id: Some(_), seq, reason: ParkReason::Refused, .. } if *seq == refused
    )));
    // The protocol is told, with the code, so it may build the effect another way (Dispatch
    // spec 8.2).
    assert!(
        has(&report.events, |e| matches!(
            e,
            AppEvent::EffectRefused { seq, code: Some(code), kind, .. }
                if *seq == refused && code == "permission_missing" && kind == "sample.note"
        )),
        "{:?}",
        report.events
    );
    assert!(received(&report.events, after), "{:?}", report.events);
    assert!(app.cursor().seq >= after);
    assert_eq!(w.effects(), 1);
    // It isn't tried again.
    let report = app.receive(None).await.unwrap();
    assert!(!has(&report.events, |e| matches!(
        e,
        AppEvent::Unparked { .. }
    )));
    assert_eq!(w.effects(), 1);
}

// -------------------------------------------------------------------------------------
// Protocol-local state

#[tokio::test]
async fn test_protocol_scan_reads_the_whole_commit_after_its_answer_is_lost() {
    let w = World::new();
    let app = w.join("wallet").await;
    let (mut app, store) = load_behind(&w, app, StoreFault::FailAfter(1)).await;
    let rows: Vec<_> = (0..=crate::app::PROTOCOL_SCAN_PAGE)
        .map(|n| {
            (
                format!("entry/{n:03}").into_bytes(),
                n.to_le_bytes().to_vec(),
            )
        })
        .collect();
    let writes: Vec<_> = rows
        .iter()
        .rev()
        .map(|(key, value)| LocalWrite::Put {
            key: key.clone(),
            value: value.clone(),
        })
        .collect();
    assert_eq!(
        app.protocol_commit("sample", &writes).await.unwrap_err(),
        AppError::Store(crate::error::StoreError::Unknown)
    );
    assert!(matches!(
        app.backup().await,
        Err(AppError::Refused(Refusal::NotNow(_)))
    ));

    store.fail_scan(b"p/sample/entry/", 1);
    assert_eq!(
        app.protocol_scan("sample", b"entry/").await.unwrap_err(),
        AppError::Store(crate::error::StoreError::Unavailable)
    );
    assert_eq!(app.protocol_scan("sample", b"entry/").await.unwrap(), rows);
    app.pending_duty_events().await.unwrap();
    app.backup().await.unwrap();
}

// -------------------------------------------------------------------------------------
// Duty events (`events` module, "Duty events")

fn refused_events(events: &[AppEvent], seq: u64) -> Vec<AppEvent> {
    events
        .iter()
        .filter(|e| matches!(e, AppEvent::EffectRefused { seq: s, .. } if *s == seq))
        .cloned()
        .collect()
}

/// A joined app with a note at the first `seq` whose effect the Dispatch refuses for good,
/// and a note after it.
async fn refusing(w: &World) -> (App, u64, u64) {
    let app = w.join("wallet").await;
    let me = app.app_id();
    let (refused, _) = w.note(me, "refused");
    let (after, _) = w.note(me, "after");
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::PermissionMissing,
        current: json!(null),
    });
    (app, refused, after)
}

/// `app`, loaded again on `w`'s store behind `fault`.
async fn load_behind(w: &World, app: App, fault: StoreFault) -> (App, Arc<FaultStore>) {
    let me = app.app_id();
    drop(app);
    let store = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        fault,
    ));
    let app = App::load(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        me,
    )
    .await
    .unwrap();
    (app, store)
}

#[tokio::test]
async fn test_duty_event_kept_through_a_crash_before_it_is_taken() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let (refused, _) = w.note(me, "refused");
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::PermissionMissing,
        current: json!(null),
    });
    let report = app.receive(None).await.unwrap();
    let first = refused_events(&report.events, refused);
    assert_eq!(first.len(), 1, "{:?}", report.events);
    assert!(first.iter().all(AppEvent::is_duty));
    // The host stops before it acts on the report: the next load delivers it again, with
    // the same ID.
    drop(app);
    let mut app = w.load(me).await;
    let events = app.take_events();
    assert_eq!(refused_events(&events, refused), first, "{events:?}");
    assert!(has(&events, |e| matches!(
        e,
        AppEvent::Parked { id: Some(_), seq, reason: ParkReason::Refused, .. } if *seq == refused
    )));
    assert_eq!(app.unacknowledged_events().await.unwrap(), events);
}

#[tokio::test]
async fn test_duty_event_delivered_again_until_acknowledged() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    w.note(me, "refused");
    let (after, _) = w.note(me, "after");
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::PermissionMissing,
        current: json!(null),
    });
    let report = app.receive(None).await.unwrap();
    assert!(received(&report.events, after));
    let duties: Vec<AppEvent> = report
        .events
        .iter()
        .filter(|e| e.is_duty())
        .cloned()
        .collect();
    assert_eq!(duties.len(), 2, "{:?}", report.events);
    // Not acknowledged: every load delivers them again; informational events aren't kept.
    for _ in 0..2 {
        let mut app = w.load(me).await;
        let events = app.take_events();
        assert_eq!(events, duties);
        assert!(!received(&events, after), "{events:?}");
    }
    // Acknowledged up to the last: gone, across a reload too.
    let last = last_id(&duties);
    app.ack_events(last).await.unwrap();
    assert!(app.unacknowledged_events().await.unwrap().is_empty());
    let mut app = w.load(me).await;
    assert!(app.take_events().is_empty());
    // The next duty event takes a new ID.
    let (again, _) = w.note(me, "again");
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::PermissionMissing,
        current: json!(null),
    });
    let report = app.receive(None).await.unwrap();
    let next = refused_events(&report.events, again);
    assert!(
        next.iter()
            .filter_map(AppEvent::id)
            .all(|id| id.cmp_same_store(&last) == Some(std::cmp::Ordering::Greater)),
        "{next:?}"
    );
}

#[tokio::test]
async fn test_duty_event_acknowledged_in_part_keeps_the_later_ones() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let (refused, _) = w.note(me, "refused");
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::PermissionMissing,
        current: json!(null),
    });
    let report = app.receive(None).await.unwrap();
    let ids: Vec<EventId> = report.events.iter().filter_map(AppEvent::id).collect();
    assert_eq!(ids.len(), 2, "{:?}", report.events);
    assert_eq!(
        ids[0].cmp_same_store(&ids[1]),
        Some(std::cmp::Ordering::Less)
    );
    app.ack_events(ids[0]).await.unwrap();
    let mut app = w.load(me).await;
    let events = app.take_events();
    assert_eq!(
        events.iter().filter_map(AppEvent::id).collect::<Vec<_>>(),
        vec![ids[1]]
    );
    assert_eq!(refused_events(&events, refused).len(), 1, "{events:?}");
}

/// Refuse the effect of the next note to `app` for good, and read it: the duty events.
async fn refuse_next(w: &World, app: &mut App) -> Vec<AppEvent> {
    w.note(app.app_id(), "refused");
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::PermissionMissing,
        current: json!(null),
    });
    let report = app.receive_known(None).await.unwrap();
    report
        .events
        .into_iter()
        .filter(AppEvent::is_duty)
        .collect()
}

/// The duty event of the highest counter among `events`, all of one store.
fn last_id(events: &[AppEvent]) -> EventId {
    let ids: Vec<EventId> = events.iter().filter_map(AppEvent::id).collect();
    assert!(ids.iter().all(|id| ids[0].same_store(id)), "{ids:?}");
    ids.into_iter().max_by_key(EventId::counter).unwrap()
}

#[test]
fn test_duty_event_id_round_trips_its_stable_forms() {
    let id = EventId::new([7; 16], 42);
    assert_eq!(EventId::from_bytes(&id.to_bytes()), Ok(id));
    assert_eq!(id.to_string().parse::<EventId>(), Ok(id));
    assert_eq!(id.to_string(), format!("{}-42", "07".repeat(16)));
    for bad in [
        "",
        "07-1",
        &format!("{}-", "07".repeat(16)),
        &format!("{}-x", "07".repeat(16)),
    ] {
        assert!(bad.parse::<EventId>().is_err(), "{bad}");
    }
    assert!(EventId::from_bytes(&[0; 23]).is_err());
    // Ordered within one store only.
    let other = EventId::new([8; 16], 1);
    assert_eq!(id.cmp_same_store(&other), None);
    assert_eq!(
        id.cmp_same_store(&EventId::new([7; 16], 1)),
        Some(std::cmp::Ordering::Greater)
    );
}

#[tokio::test]
async fn test_duty_event_ids_after_a_restore_on_a_fresh_store_are_new() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = app.backup().await.unwrap();
    let start = w.clock.now_ms();
    let before = refuse_next(&w, &mut app).await;
    let acked = last_id(&before);
    app.ack_events(acked).await.unwrap();
    // The device is lost; the backup, older than the IDs the host acknowledged, is
    // restored on a new one whose clock reads earlier.
    w.clock.set_ms(start);
    let store = Arc::new(MemoryStore::new());
    let mut restored = App::restore(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    assert!(restored.take_events().is_empty());
    restored.receive_known(None).await.unwrap();
    let after = refuse_next(&w, &mut restored).await;
    assert_eq!(after.len(), before.len(), "{after:?}");
    // The same counters, under a new epoch: no ID equals one from before.
    let counters = |events: &[AppEvent]| {
        events
            .iter()
            .filter_map(AppEvent::id)
            .map(|id| id.counter())
            .collect::<Vec<_>>()
    };
    assert_eq!(counters(&after), counters(&before));
    for id in after.iter().filter_map(AppEvent::id) {
        assert!(!id.same_store(&acked), "{id}");
        assert!(before.iter().filter_map(AppEvent::id).all(|old| old != id));
    }
    // An acknowledgement of the old store's ID removes nothing here, and says so.
    let error = restored.ack_events(acked).await.unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Usage(_))),
        "{error:?}"
    );
    assert_eq!(restored.unacknowledged_events().await.unwrap(), after);
}

#[tokio::test]
async fn test_duty_events_and_owed_calls_carried_across_a_restore_in_place() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = app.backup().await.unwrap();
    let duties = refuse_next(&w, &mut app).await;
    assert_eq!(duties.len(), 2, "{duties:?}");
    let now = w.clock.now_ms();
    let seq = w.dispatch.push_missed(3, now - HOUR, now);
    *w.protocol.failing.lock().unwrap() = 1;
    app.receive_known(None).await.unwrap();
    assert!(w.protocol.missed.lock().unwrap().is_empty());
    // Restored in place from the older backup: what the app still owes its protocol stays,
    // with its IDs, and is delivered again.
    drop(app);
    let mut restored = App::restore(w.env(), w.protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    assert_eq!(restored.take_events(), duties);
    assert_eq!(restored.unacknowledged_events().await.unwrap(), duties);
    restored.receive_known(None).await.unwrap();
    // Its next duty events continue the store's epoch and counter.
    let last = last_id(&duties);
    let next = refuse_next(&w, &mut restored).await;
    assert!(!next.is_empty());
    for id in next.iter().filter_map(AppEvent::id) {
        assert_eq!(
            id.cmp_same_store(&last),
            Some(std::cmp::Ordering::Greater),
            "{id} after {last}"
        );
    }
    restored.receive_known(None).await.unwrap();
    assert!(
        w.protocol
            .missed
            .lock()
            .unwrap()
            .iter()
            .any(|missed| missed.seq == seq && missed.entries == 3),
        "the owed call is made"
    );
    // Restored on another device, nothing of this store is carried.
    let store = Arc::new(MemoryStore::new());
    let mut other = App::restore(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    assert!(other.unacknowledged_events().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_duty_event_reported_only_with_its_commit() {
    let w = World::new();
    let (app, _, _) = refusing(&w).await;
    let (mut app, counting) = load_behind(&w, app, StoreFault::None).await;
    app.receive(None).await.unwrap();
    let commits = counting.commits();
    assert!(commits > 1, "the read commits {commits} times");
    // Each commit of the read fails once in turn, applying nothing or applied with an
    // answer that can't tell: a refusal is reported at most once in all, only as kept, and
    // every kept duty event is reported.
    for n in 1..=commits {
        for fault in [StoreFault::FailBefore(n), StoreFault::FailAfter(n)] {
            let w = World::new();
            let (app, refused, after) = refusing(&w).await;
            let me = app.app_id();
            let (mut app, _) = load_behind(&w, app, fault).await;
            let mut events = match app.receive(None).await {
                Ok(report) => report.events,
                Err(_) => app.take_events(),
            };
            events.extend(app.receive(None).await.unwrap().events);
            let reported = refused_events(&events, refused);
            assert!(reported.len() <= 1, "{fault:?}: {events:?}");
            let kept = app.unacknowledged_events().await.unwrap();
            for event in &reported {
                assert!(kept.contains(event), "{fault:?}: {event:?} isn't kept");
            }
            for event in &kept {
                assert!(
                    events.contains(event),
                    "{fault:?}: {event:?} kept, never reported"
                );
            }
            assert!(app.cursor().seq >= after, "{fault:?}");
            // A later duty event, acknowledged: nothing kept is removed unreported.
            let later = refuse_next(&w, &mut app).await;
            events.extend(later.iter().cloned());
            app.ack_events(last_id(&later)).await.unwrap();
            for event in app.unacknowledged_events().await.unwrap() {
                assert!(
                    !events.contains(&event),
                    "{fault:?}: {event:?} acknowledged, kept"
                );
            }
            assert_eq!(w.load(me).await.take_events(), Vec::new(), "{fault:?}");
        }
    }
}

#[tokio::test]
async fn test_duty_event_replay_whose_read_fails_is_made_again() {
    let mut found = false;
    for n in 1..=8 {
        let w = World::new();
        let (app, seq, _) = refusing(&w).await;
        let (mut app, store) = load_behind(&w, app, StoreFault::FailAfter(n)).await;
        if app.receive(None).await.is_ok() {
            continue;
        }
        if !refused_events(&app.take_events(), seq).is_empty()
            || refused_events(&app.kept_duties().await.unwrap(), seq).is_empty()
        {
            continue;
        }
        found = true;
        // The refusal's commit was applied unreported. The reload's replay of the kept duty
        // events fails once: the next call makes it again.
        store.fail_scan(b"duty/", 1);
        assert!(app.receive(None).await.is_err(), "commit {n}");
        let mut events = app.take_events();
        let later = refuse_next(&w, &mut app).await;
        events.extend(later.iter().cloned());
        assert_eq!(
            refused_events(&events, seq).len(),
            1,
            "commit {n}: {events:?}"
        );
        // Acknowledged: nothing kept was removed unseen.
        app.ack_events(last_id(&later)).await.unwrap();
        for event in app.unacknowledged_events().await.unwrap() {
            assert!(!events.contains(&event), "commit {n}: {event:?}");
        }
        break;
    }
    assert!(
        found,
        "a commit keeping the refusal answers that it can't tell"
    );
}

#[tokio::test]
async fn test_duty_event_listed_after_a_failed_commit_comes_once() {
    let mut found = false;
    for n in 1..=8 {
        let w = World::new();
        let (app, seq, _) = refusing(&w).await;
        let (mut app, _) = load_behind(&w, app, StoreFault::FailAfter(n)).await;
        if app.receive(None).await.is_ok() {
            continue;
        }
        if !refused_events(&app.take_events(), seq).is_empty()
            || refused_events(&app.kept_duties().await.unwrap(), seq).is_empty()
        {
            continue;
        }
        found = true;
        // The refusal's commit was applied unreported. Listing it reloads first and hands
        // it over; the next report doesn't hand it over again.
        let listed = app.unacknowledged_events().await.unwrap();
        assert_eq!(refused_events(&listed, seq).len(), 1, "commit {n}");
        let report = app.receive(None).await.unwrap();
        let mut again = report.events;
        again.extend(app.take_events());
        assert!(
            refused_events(&again, seq).is_empty(),
            "commit {n}: {again:?}"
        );
        break;
    }
    assert!(
        found,
        "a commit keeping the refusal answers that it can't tell"
    );
}

#[tokio::test]
async fn test_duty_event_kept_but_not_taken_survives_an_acknowledgement() {
    // The commit that keeps the refusal is applied, but answers that it can't tell: the
    // read fails, and nothing reports the refusal yet.
    let mut found = false;
    for n in 1..=8 {
        let w = World::new();
        let (app, seq, _) = refusing(&w).await;
        let (mut app, _) = load_behind(&w, app, StoreFault::FailAfter(n)).await;
        if app.receive(None).await.is_ok() {
            continue;
        }
        if !refused_events(&app.take_events(), seq).is_empty()
            || refused_events(&app.kept_duties().await.unwrap(), seq).is_empty()
        {
            continue;
        }
        found = true;
        // An acknowledgement of its ID before the host was handed it leaves it kept.
        let kept = app.kept_duties().await.unwrap();
        app.ack_events(last_id(&kept)).await.unwrap();
        assert_eq!(
            refused_events(&app.kept_duties().await.unwrap(), seq).len(),
            1,
            "commit {n}"
        );
        // The reload queued it: taken, then acknowledged, it goes.
        let taken = app.take_events();
        assert_eq!(
            refused_events(&taken, seq).len(),
            1,
            "commit {n}: {taken:?}"
        );
        app.ack_events(last_id(&taken)).await.unwrap();
        assert!(app.kept_duties().await.unwrap().is_empty());
        break;
    }
    assert!(
        found,
        "a commit keeping the refusal answers that it can't tell"
    );
}

#[tokio::test]
async fn test_pending_duty_events_preserve_reports_and_acknowledgement_order() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let duties = refuse_next(&w, &mut app).await;
    let mut app = w.load(app.app_id()).await;
    let queued = app.events.pending().to_vec();
    for _ in 0..2 {
        assert_eq!(
            crate::app::tests::pending_events(&mut app).await.unwrap(),
            duties
        );
        assert_eq!(app.events.pending(), queued);
        assert_eq!(app.events.handed(), 0);
    }
    let ids: Vec<_> = duties.iter().filter_map(AppEvent::id).collect();
    assert_eq!(ids.len(), 2);
    assert_eq!(
        ids[0].cmp_same_store(&ids[1]),
        Some(std::cmp::Ordering::Less)
    );
    app.ack_events(ids[1]).await.unwrap();
    assert_eq!(
        crate::app::tests::pending_events(&mut app).await.unwrap(),
        duties
    );
    let (seq, message) = w.note(app.app_id(), "after inspection");
    let report = app.receive(None).await.unwrap();
    assert!(received(&report.events, seq));
    assert_eq!(
        report
            .events
            .into_iter()
            .filter(AppEvent::is_duty)
            .collect::<Vec<_>>(),
        duties
    );
    assert!(
        app.protocol_get("sample", format!("notes/{}", message.msg_id).as_bytes())
            .await
            .unwrap()
            .is_some()
    );
    app.ack_events(ids[0]).await.unwrap();
    assert_eq!(
        crate::app::tests::pending_events(&mut app).await.unwrap(),
        vec![duties[1].clone()]
    );
    app.ack_events(ids[1]).await.unwrap();
    assert!(
        crate::app::tests::pending_events(&mut app)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(app.take_events().is_empty());
}

#[tokio::test]
async fn test_ack_events_after_a_lost_answer_preserves_the_later_duty() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let duties = refuse_next(&w, &mut app).await;
    let [first, later] = duties.as_slice() else {
        panic!("{duties:?}");
    };
    let id = first.id().unwrap();
    let (mut app, _) = load_behind(&w, app, StoreFault::FailAfter(1)).await;
    assert_eq!(app.unacknowledged_events().await.unwrap(), duties);
    assert!(matches!(
        app.ack_events(id).await,
        Err(AppError::Store(crate::error::StoreError::Unknown))
    ));
    assert_eq!(
        crate::app::tests::pending_events(&mut app).await.unwrap(),
        std::slice::from_ref(later)
    );
    app.ack_events(id).await.unwrap();
    assert_eq!(
        app.unacknowledged_events().await.unwrap(),
        std::slice::from_ref(later)
    );
}

#[tokio::test]
async fn test_pending_duty_events_do_not_extend_prior_delivery() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let first = refuse_next(&w, &mut app).await;
    let mut tx = app.tx().unwrap();
    app.keep_duty(
        &mut tx,
        crate::app::events::Duty::KeptBatchDropped { batch_id: [7; 16] },
    )
    .unwrap();
    app.commit(tx).await.unwrap();
    let pending = crate::app::tests::pending_events(&mut app).await.unwrap();
    assert_eq!(pending.len(), first.len() + 1);
    app.ack_events(last_id(&pending)).await.unwrap();
    assert_eq!(
        crate::app::tests::pending_events(&mut app).await.unwrap(),
        vec![pending.last().unwrap().clone()]
    );
    assert_eq!(app.take_events(), vec![pending.last().unwrap().clone()]);
    app.ack_events(last_id(&pending)).await.unwrap();
    assert!(
        crate::app::tests::pending_events(&mut app)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn test_pending_duty_events_reload_after_each_failed_commit() {
    let mut failures = 0;
    let mut unreported = false;
    for n in 1..=8 {
        for fault in [StoreFault::FailBefore(n), StoreFault::FailAfter(n)] {
            let w = World::new();
            let (app, seq, after) = refusing(&w).await;
            let (mut app, _) = load_behind(&w, app, fault).await;
            if app.receive(None).await.is_ok() {
                continue;
            }
            failures += 1;
            let handed = app.events.handed();
            let durable = w.load(app.app_id()).await;
            let kept = durable.kept_duties().await.unwrap();
            unreported |= !refused_events(&kept, seq).is_empty()
                && refused_events(app.events.pending(), seq).is_empty();
            for _ in 0..2 {
                assert_eq!(
                    crate::app::tests::pending_events(&mut app).await.unwrap(),
                    kept,
                    "{fault:?}"
                );
                assert!(!app.needs_reload(), "{fault:?}: automatic reload completed");
                assert_eq!(app.cursor(), durable.cursor(), "{fault:?}");
                assert_eq!(app.events.handed(), handed, "{fault:?}");
            }
            let queued = app.events.pending().to_vec();
            let report = app.receive(None).await.unwrap();
            for event in queued {
                assert!(report.events.contains(&event), "{fault:?}: {event:?}");
            }
            for event in kept {
                assert_eq!(
                    report.events.iter().filter(|e| **e == event).count(),
                    1,
                    "{fault:?}"
                );
            }
            assert!(app.cursor().seq >= after, "{fault:?}");
        }
    }
    assert!(failures > 1);
    assert!(
        unreported,
        "an applied commit left a durable duty unreported"
    );
}

#[tokio::test]
async fn test_pending_duty_events_read_errors_leave_delivery_intact() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let duties = refuse_next(&w, &mut app).await;
    let (mut app, store) = load_behind(&w, app, StoreFault::None).await;
    let queued = app.events.pending().to_vec();
    store.fail_scan(b"duty/", 0);
    assert!(crate::app::tests::pending_events(&mut app).await.is_err());
    assert_eq!(app.events.pending(), queued);
    assert_eq!(app.events.handed(), 0);
    assert_eq!(
        crate::app::tests::pending_events(&mut app).await.unwrap(),
        duties
    );
    assert_eq!(app.events.handed(), 0);
    assert_eq!(app.take_events(), duties);
}

#[tokio::test]
async fn test_pending_duty_events_leave_explicit_delivery_available() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let duties = refuse_next(&w, &mut app).await;
    let mut app = w.load(app.app_id()).await;
    // Informational events have no durable ID and remain in the host's next report.
    app.events.push(AppEvent::PushRemoved);
    assert_eq!(
        crate::app::tests::pending_events(&mut app).await.unwrap(),
        duties
    );
    assert_eq!(app.events.pending().last(), Some(&AppEvent::PushRemoved));
    assert_eq!(app.events.handed(), 0);
    assert_eq!(app.unacknowledged_events().await.unwrap(), duties);
    assert_eq!(app.take_events(), vec![AppEvent::PushRemoved]);
    assert_eq!(
        crate::app::tests::pending_events(&mut app).await.unwrap(),
        duties
    );
    app.ack_events(last_id(&duties)).await.unwrap();
    assert!(
        crate::app::tests::pending_events(&mut app)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn test_duty_event_listed_after_a_load_can_be_acknowledged() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    assert_eq!(refuse_next(&w, &mut app).await.len(), 2);
    drop(app);
    // A new session: the host reads what it still has to act on, acts, and acknowledges,
    // without taking the call's events.
    let mut app = w.load(me).await;
    let listed = app.unacknowledged_events().await.unwrap();
    assert_eq!(listed.len(), 2);
    app.ack_events(last_id(&listed)).await.unwrap();
    assert!(app.unacknowledged_events().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_app_effect_kept_on_a_retryable_refusal_and_sent_again() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let (seq, _) = w.note(app.app_id(), "busy");
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Unavailable,
        current: json!(null),
    });
    assert!(app.receive(None).await.is_err());
    let report = app.receive(None).await.unwrap();
    assert!(received(&report.events, seq), "{:?}", report.events);
    assert_eq!(w.effects(), 1);
    // The protocol built the effect once: the kept batch went again, the same bytes.
    assert_eq!(w.protocol.received.lock().unwrap().len(), 1);
}

/// The sample protocol, whose note writes eight operations: more than one batch takes with
/// the cursor move.
struct WideProtocol(SampleProtocol);

impl Protocol for WideProtocol {
    fn name(&self) -> String {
        "sample".into()
    }

    fn has_keys(&self, scope: &str) -> bool {
        self.0.has_keys(scope)
    }

    fn sent_between_own_apps(&self, kind: &str) -> bool {
        self.0.sent_between_own_apps(kind)
    }

    fn check_scopes(
        &self,
        message: &pubky_dispatch_core::message::Message,
        sender: &AppCert,
        own: &AppCert,
    ) -> Result<(), String> {
        self.0.check_scopes(message, sender, own)
    }

    fn accepts(&self, cert: &AppCert) -> Vec<String> {
        self.0.accepts(cert)
    }

    fn check_body(&self, message: &ReceivedMessage) -> Result<(), String> {
        self.0.check_body(message)
    }

    fn receive(
        &self,
        message: &ReceivedMessage,
        _: &mut crate::app::ReceiveContext<'_>,
    ) -> Outcome {
        let ops = (0..8u8)
            .map(|n| (Vec::new(), OpKind::DenyPut { pubky: [n; 32] }))
            .collect();
        self.0
            .received
            .lock()
            .unwrap()
            .push((message.seq, message.message.msg_id.clone(), false));
        Outcome::Apply(Effect {
            ops,
            local: Vec::new(),
        })
    }

    fn resend_needed(
        &self,
        needed: &ResendNeeded,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.0.resend_needed(needed)
    }

    fn missed(&self, missed: &MissedEntries) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.0.missed(missed)
    }
}

#[tokio::test]
async fn test_app_effect_over_one_batch_is_parked_and_the_feed_goes_on() {
    let w = World::new();
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let protocol = Arc::new(WideProtocol(SampleProtocol::default()));
    let mut app = App::join(w.env(), protocol.clone(), World::config(), request)
        .await
        .unwrap();
    let (first, _) = w.note(app.app_id(), "wide");
    let (second, _) = w.note(app.app_id(), "wide again");
    let report = app.receive_known(None).await.unwrap();
    for seq in [first, second] {
        assert!(has(&report.events, |e| matches!(
            e,
            AppEvent::Parked { id: Some(_), seq: s, reason: ParkReason::TooManyOperations, .. } if *s == seq
        )));
        assert!(has(&report.events, |e| matches!(
            e,
            AppEvent::EffectRefused { seq: s, code: None, .. } if *s == seq
        )));
    }
    assert!(app.cursor().seq >= second);
    assert!(
        w.dispatch
            .applied()
            .iter()
            .all(|op| !matches!(op.body().kind, OpKind::DenyPut { .. }))
    );
    app.receive_known(None).await.unwrap();
    assert_eq!(protocol.0.received.lock().unwrap().len(), 2);
}

/// The sample protocol, whose note `big` writes local values of `sizes` bytes of `0xff`,
/// with a reply grant when `ops`; other notes as the sample protocol. With
/// `via_context`, the step adds the writes through its context instead, and keeps what
/// each add answered.
#[derive(Default)]
struct BigProtocol {
    sample: SampleProtocol,
    ops: bool,
    sizes: Vec<usize>,
    via_context: bool,
    added: Mutex<Vec<Result<(), String>>>,
}

impl BigProtocol {
    fn writes(&self) -> Vec<LocalWrite> {
        self.sizes
            .iter()
            .enumerate()
            .map(|(n, size)| LocalWrite::Put {
                key: format!("big/{n}").into_bytes(),
                value: vec![0xff; *size],
            })
            .collect()
    }
}

impl Protocol for BigProtocol {
    fn name(&self) -> String {
        "sample".into()
    }

    fn has_keys(&self, scope: &str) -> bool {
        self.sample.has_keys(scope)
    }

    fn sent_between_own_apps(&self, kind: &str) -> bool {
        self.sample.sent_between_own_apps(kind)
    }

    fn check_scopes(
        &self,
        message: &pubky_dispatch_core::message::Message,
        sender: &AppCert,
        own: &AppCert,
    ) -> Result<(), String> {
        self.sample.check_scopes(message, sender, own)
    }

    fn accepts(&self, cert: &AppCert) -> Vec<String> {
        self.sample.accepts(cert)
    }

    fn check_body(&self, message: &ReceivedMessage) -> Result<(), String> {
        self.sample.check_body(message)
    }

    fn receive(
        &self,
        message: &ReceivedMessage,
        cx: &mut crate::app::ReceiveContext<'_>,
    ) -> Outcome {
        if message.message.body.get("text").and_then(Value::as_str) != Some("big") {
            return self.sample.receive(message, cx);
        }
        if self.via_context {
            for write in self.writes() {
                let added = cx.local(write).map_err(|error| error.to_string());
                self.added.lock().unwrap().push(added);
            }
            return Outcome::Apply(Effect::default());
        }
        let ops = if self.ops {
            vec![(
                Vec::new(),
                OpKind::AllowPut {
                    pubky: message.sender,
                    reason: PeerReason::Reply,
                },
            )]
        } else {
            Vec::new()
        };
        Outcome::Apply(Effect {
            ops,
            local: self.writes(),
        })
    }

    fn resend_needed(
        &self,
        needed: &ResendNeeded,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.sample.resend_needed(needed)
    }

    fn missed(&self, missed: &MissedEntries) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.sample.missed(missed)
    }
}

/// A note `big` to an app with [`BigProtocol`], then a plain one: the big one is stored
/// and passed as too large, the protocol told, and the plain one applied.
async fn big_effect_is_parked(ops: bool, sizes: Vec<usize>) {
    let protocol = Arc::new(BigProtocol {
        ops,
        sizes,
        ..BigProtocol::default()
    });
    big_effect_is_parked_with(protocol).await;
}

async fn big_effect_is_parked_with(protocol: Arc<BigProtocol>) {
    let w = World::new();
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(w.env(), protocol.clone(), World::config(), request)
        .await
        .unwrap();
    let (big, _) = w.note(app.app_id(), "big");
    let (plain, _) = w.note(app.app_id(), "plain");
    let report = app.receive_known(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::Parked { id: Some(_), seq: s, reason: ParkReason::EffectTooLarge, .. } if *s == big
    )));
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::EffectRefused { seq: s, code: None, .. } if *s == big
    )));
    assert!(received(&report.events, plain), "{:?}", report.events);
    assert!(app.cursor().seq >= plain);
    // Only the plain note's reply grant went.
    assert_eq!(w.effects(), 1);
    assert!(
        app.protocol_get("sample", b"big/0")
            .await
            .unwrap()
            .is_none()
    );
    app.receive_known(None).await.unwrap();
}

/// The key `big/0` [`BigProtocol`] writes first.
const BIG_KEY_BYTES: usize = 5;

/// The value size that takes one write of [`BigProtocol`] exactly to the bound.
const AT_THE_BOUND: usize = MAX_STEP_LOCAL_BYTES - BIG_KEY_BYTES - LOCAL_WRITE_OVERHEAD_BYTES;

#[tokio::test]
async fn test_effect_at_the_bound_with_operations_is_kept_and_applied() {
    // Local writes at the bound, of the bytes that took the most room in the earlier kept
    // form (`255,` each, over 16 MiB): in base64 the kept effect fits one value.
    let w = World::new();
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let protocol = Arc::new(BigProtocol {
        ops: true,
        sizes: vec![AT_THE_BOUND],
        ..BigProtocol::default()
    });
    let mut app = App::join(w.env(), protocol.clone(), World::config(), request)
        .await
        .unwrap();
    let (seq, _) = w.note(app.app_id(), "big");
    let report = app.receive_known(None).await.unwrap();
    assert!(received(&report.events, seq), "{:?}", report.events);
    assert_eq!(w.effects(), 1);
    assert_eq!(
        app.protocol_get("sample", b"big/0")
            .await
            .unwrap()
            .map(|v| v.len()),
        Some(AT_THE_BOUND)
    );
}

#[tokio::test]
async fn test_step_local_writes_at_the_bound_are_applied() {
    let w = World::new();
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let protocol = Arc::new(BigProtocol {
        sizes: vec![AT_THE_BOUND],
        ..BigProtocol::default()
    });
    let mut app = App::join(w.env(), protocol.clone(), World::config(), request)
        .await
        .unwrap();
    let (seq, _) = w.note(app.app_id(), "big");
    let report = app.receive_known(None).await.unwrap();
    assert!(received(&report.events, seq), "{:?}", report.events);
    assert_eq!(
        app.protocol_get("sample", b"big/0")
            .await
            .unwrap()
            .map(|v| v.len()),
        Some(AT_THE_BOUND)
    );
}

#[tokio::test]
async fn test_step_local_writes_one_byte_over_the_bound_are_parked() {
    big_effect_is_parked(false, vec![AT_THE_BOUND + 1]).await;
}

#[tokio::test]
async fn test_step_local_through_the_context_past_the_bound_is_refused() {
    let protocol = Arc::new(BigProtocol {
        sizes: vec![AT_THE_BOUND, 1],
        via_context: true,
        ..BigProtocol::default()
    });
    big_effect_is_parked_with(protocol.clone()).await;
    let added = protocol.added.lock().unwrap().clone();
    assert_eq!(added.len(), 2);
    assert!(added[0].is_ok());
    assert!(
        added[1]
            .as_ref()
            .is_err_and(|why| why.contains(&MAX_STEP_LOCAL_BYTES.to_string())),
        "{added:?}"
    );
}

#[tokio::test]
async fn test_effect_local_writes_over_one_commit_are_stored_and_passed() {
    big_effect_is_parked(false, vec![12 << 20, 12 << 20, 12 << 20]).await;
}

#[tokio::test]
async fn test_effect_local_write_over_the_value_size_is_stored_and_passed() {
    big_effect_is_parked(false, vec![(16 << 20) + 1]).await;
}

/// The wallet joined, then loaded again on a device clock `offset_ms` ahead of the Dispatch's.
async fn wallet_on_a_clock_ahead(w: &World, offset_ms: u64) -> App {
    let me = w.join("wallet").await.app_id();
    let clock = Arc::new(crate::clock::TestClock::new(w.clock.now_ms() + offset_ms));
    let env = AppEnv {
        clock: clock as Arc<dyn crate::clock::Clock>,
        ..w.env()
    };
    App::load(env, w.protocol.clone(), World::config(), me)
        .await
        .unwrap()
}

#[tokio::test]
async fn test_app_stale_timestamp_is_retried_once_at_the_service_time() {
    let w = World::new();
    let mut app = wallet_on_a_clock_ahead(&w, 60 * 60_000).await;
    // The Dispatch refuses the timestamp, and the client signs the call again at the time
    // the refusal names.
    let (seq, _) = w.note(app.app_id(), "hello");
    let report = app.receive_known(None).await.unwrap();
    assert!(received(&report.events, seq), "{:?}", report.events);
    // Only once: a retry whose timestamp the Dispatch refuses again is the answer.
    w.dispatch.fail_next(Fault::Error {
        path: "feed".into(),
        code: ErrorCode::StaleTimestamp,
        current: json!({ "server_time": pubky_dispatch_core::time::rfc3339(w.clock.now_ms() + 3_600_000) }),
    });
    let Err(AppError::Dispatch(crate::ClientError::Dispatch { code, .. })) =
        app.receive_known(None).await
    else {
        panic!("a second stale timestamp is the answer");
    };
    assert_eq!(code, ErrorCode::StaleTimestamp);
}

#[tokio::test]
async fn test_app_refusal_before_the_lock_measures_no_service_time() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.receive(None).await.unwrap();
    app.take_events();
    let highest = app.highest_service_time();
    let skew = app.clock_skew_ms();
    assert!(highest.is_some());
    // The account idles for days; its last stamped time stays where it was.
    w.clock.advance_ms(3 * pubky_dispatch_core::records::DAY_MS);
    // A refusal answered before the request verified carries that old time.
    w.dispatch.fail_next(Fault::Error {
        path: "feed".into(),
        code: ErrorCode::BadSignature,
        current: json!(null),
    });
    assert!(app.receive(None).await.is_err());
    // So does a stale timestamp, whose retry at the time it names is refused again: that
    // time, far ahead, counts for nothing either.
    w.dispatch.fail_next(Fault::Error {
        path: "feed".into(),
        code: ErrorCode::StaleTimestamp,
        current: json!({ "server_time": pubky_dispatch_core::time::rfc3339(w.clock.now_ms() + 30 * pubky_dispatch_core::records::DAY_MS) }),
    });
    assert!(app.receive(None).await.is_err());
    let events = app.take_events();
    assert!(
        !has(&events, |e| matches!(e, AppEvent::ClockSkew { .. })),
        "{events:?}"
    );
    assert_eq!(app.highest_service_time(), highest);
    assert_eq!(app.clock_skew_ms(), skew);
    // The next answer stamped at the Dispatch measures the clock again.
    app.receive(None).await.unwrap();
    assert_eq!(app.highest_service_time(), Some(w.clock.now_ms()));
    assert_eq!(app.clock_skew_ms(), Some(0));
}

#[tokio::test]
async fn test_dispatch_cursor_set_behind_the_cursor_changes_nothing() {
    use pubky_dispatch_core::ops::{OpsRequest, Position};
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    w.note(me, "one");
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let cursor = w.dispatch.app(&me).cursor;
    assert!(cursor > 1);
    let post = |seq: u64| {
        let generation = w.dispatch.identity_doc().unwrap().generation();
        let body = OpsRequest::new(&[], Some(Position { generation, seq })).to_json();
        w.dispatch
            .handle(&crate::transport::Request {
                method: "POST".into(),
                origin: crate::testing::DISPATCH_ORIGIN.into(),
                path_and_query: format!("/v1/{}/ops", w.alice.id()),
                headers: vec![
                    crate::transport::Header::new(
                        pubky_dispatch_core::http::header::IDENTITY,
                        &w.alice.id(),
                    ),
                    crate::transport::Header::new(
                        pubky_dispatch_core::http::header::APP,
                        &pubky_dispatch_core::enc::zbase32_encode(&me),
                    ),
                ],
                body,
                timeout: crate::transport::TimeoutClass::Bulk,
            })
            .unwrap()
            .status
    };
    // Behind it, or at it: answered, and the cursor stays.
    assert_eq!(post(cursor - 1), 200);
    assert_eq!(w.dispatch.app(&me).cursor, cursor);
    assert_eq!(post(cursor), 200);
    assert_eq!(w.dispatch.app(&me).cursor, cursor);
}

/// A kept batch stored without its stamp (`kept_ms: None`) was never sent: the stamp is
/// committed before the request leaves, so a crash before that commit leaves the batch
/// unsent, and its first send later goes under the same batch ID with nothing to settle.
#[tokio::test]
async fn test_kept_batch_unstamped_after_a_crash_was_never_sent() {
    let w = World::new();
    let app = w.join("wallet").await;
    let me = app.app_id();
    drop(app);
    w.clock.advance_ms(20 * 60 * 1000);
    // Reopened over a store that stops before its second commit from here: the first keeps
    // the batch, the second is its stamp.
    let fault = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        StoreFault::StopBefore(2),
    ));
    let mut app = App::load(
        w.env_on(fault.clone() as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        me,
    )
    .await
    .unwrap();
    assert!(app.submit_batch(reply_grant(w.bob.public())).await.is_err());
    drop(app);
    let mut app = w.load(me).await;
    let kept = app.kept_batches().await.unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].1.kept_ms, None);
    assert_eq!(
        reply_grants_for(&w, w.bob.public()),
        0,
        "stored unstamped, yet sent"
    );
    // Its first send applies it once.
    app.submit_batch(reply_grant([7; 32])).await.unwrap();
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert_eq!(reply_grants_for(&w, w.bob.public()), 1);
}

// -------------------------------------------------------------------------------------
// The page's commit: effects and calls at the bound, and entries stored after them

/// The sample protocol, whose note `fill` writes local values at the bound, `huge...` writes
/// more than the bound (stored and passed), and whose missed-entries call answers with
/// `missed` bytes of local writes, after failing `missed_fails` times.
#[derive(Default)]
struct FillProtocol {
    sample: SampleProtocol,
    missed: usize,
    missed_fails: Mutex<u32>,
}

impl Protocol for FillProtocol {
    fn name(&self) -> String {
        "sample".into()
    }

    fn has_keys(&self, scope: &str) -> bool {
        self.sample.has_keys(scope)
    }

    fn sent_between_own_apps(&self, kind: &str) -> bool {
        self.sample.sent_between_own_apps(kind)
    }

    fn check_scopes(
        &self,
        message: &pubky_dispatch_core::message::Message,
        sender: &AppCert,
        own: &AppCert,
    ) -> Result<(), String> {
        self.sample.check_scopes(message, sender, own)
    }

    fn accepts(&self, cert: &AppCert) -> Vec<String> {
        self.sample.accepts(cert)
    }

    fn check_body(&self, message: &ReceivedMessage) -> Result<(), String> {
        self.sample.check_body(message)
    }

    fn receive(
        &self,
        message: &ReceivedMessage,
        cx: &mut crate::app::ReceiveContext<'_>,
    ) -> Outcome {
        let text = message
            .message
            .body
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("");
        let local = if text == "fill" {
            vec![LocalWrite::Put {
                key: format!("fill/{}", message.seq).into_bytes(),
                value: vec![0xff; MAX_STEP_LOCAL_BYTES - 64 - LOCAL_WRITE_OVERHEAD_BYTES],
            }]
        } else if text.starts_with("huge") {
            (0..3)
                .map(|n| LocalWrite::Put {
                    key: format!("huge/{n}").into_bytes(),
                    value: vec![0; 12 << 20],
                })
                .collect()
        } else {
            return self.sample.receive(message, cx);
        };
        Outcome::Apply(Effect {
            ops: Vec::new(),
            local,
        })
    }

    fn resend_needed(
        &self,
        needed: &ResendNeeded,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.sample.resend_needed(needed)
    }

    fn missed(&self, missed: &MissedEntries) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        {
            let mut fails = self.missed_fails.lock().unwrap();
            if *fails > 0 {
                *fails -= 1;
                return Err(crate::error::StoreError::Unavailable.into());
            }
        }
        if self.missed == 0 {
            return self.sample.missed(missed);
        }
        let key = format!("missed/{}", missed.seq).into_bytes();
        // `usize::MAX` stands for exactly the bound.
        let size = if self.missed == usize::MAX {
            MAX_STEP_LOCAL_BYTES - LOCAL_WRITE_OVERHEAD_BYTES - key.len()
        } else {
            self.missed
        };
        Ok(vec![LocalWrite::Put {
            key,
            value: vec![0xff; size],
        }])
    }
}

async fn fill_app(w: &World, protocol: &Arc<FillProtocol>) -> App {
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    App::join(w.env(), protocol.clone(), World::config(), request)
        .await
        .unwrap()
}

/// Bytes of a missed-entries answer that take it to within its key of the bound.
const MISSED_NEAR_THE_BOUND: usize = MAX_STEP_LOCAL_BYTES - 64 - LOCAL_WRITE_OVERHEAD_BYTES;

#[tokio::test]
async fn test_page_full_of_effects_near_the_bound_and_entries_stored_goes_on() {
    let w = World::new();
    let protocol = Arc::new(FillProtocol::default());
    let mut app = fill_app(&w, &protocol).await;
    // Nine effects at the bound, 36 MiB of local writes in all, then entries stored for
    // effects over it, each with a large plaintext: one page, and more than one commit.
    let mut filled = Vec::new();
    for _ in 0..9 {
        filled.push(w.note(app.app_id(), "fill").0);
    }
    let pad = "x".repeat(40_000);
    let mut huge = Vec::new();
    for _ in 0..6 {
        huge.push(w.note(app.app_id(), &format!("huge{pad}")).0);
    }
    let (plain, _) = w.note(app.app_id(), "plain");
    let report = app.receive_known(None).await.unwrap();
    assert!(app.cursor().seq >= plain, "the feed goes on");
    for seq in &filled {
        let key = format!("fill/{seq}");
        assert!(
            app.protocol_get("sample", key.as_bytes())
                .await
                .unwrap()
                .is_some()
        );
    }
    for seq in &huge {
        assert!(has(&report.events, |e| matches!(
            e,
            AppEvent::Parked { seq: s, reason: ParkReason::EffectTooLarge, .. } if s == seq
        )));
    }
    assert!(received(&report.events, plain));
}

#[tokio::test]
async fn test_missed_local_writes_near_the_bound_on_one_page_go_on() {
    let w = World::new();
    let protocol = Arc::new(FillProtocol {
        missed: MISSED_NEAR_THE_BOUND,
        ..FillProtocol::default()
    });
    let mut app = fill_app(&w, &protocol).await;
    w.note(app.app_id(), "first");
    app.receive_known(None).await.unwrap();
    let now = w.clock.now_ms();
    let missed: Vec<u64> = (0..9)
        .map(|_| w.dispatch.push_missed(1, now - HOUR, now))
        .collect();
    let (plain, _) = w.note(app.app_id(), "plain");
    let report = app.receive_known(None).await.unwrap();
    assert!(app.cursor().seq >= plain, "the feed goes on");
    for seq in missed {
        let key = format!("missed/{seq}");
        assert!(
            app.protocol_get("sample", key.as_bytes())
                .await
                .unwrap()
                .is_some()
        );
    }
    assert!(received(&report.events, plain));
}

#[tokio::test]
async fn test_page_of_effects_at_the_bound_between_entries_stored_goes_on() {
    let w = World::new();
    let protocol = Arc::new(FillProtocol::default());
    let mut app = fill_app(&w, &protocol).await;
    // Nine effects near the bound, each followed by three entries stored as too large.
    let pad = "x".repeat(40_000);
    for _ in 0..9 {
        w.note(app.app_id(), "fill");
        for _ in 0..3 {
            w.note(app.app_id(), &format!("huge{pad}"));
        }
    }
    let (plain, _) = w.note(app.app_id(), "plain");
    for _ in 0..3 {
        app.receive_known(None).await.unwrap();
    }
    assert!(app.cursor().seq >= plain, "the feed goes on");
}

#[tokio::test]
async fn test_missed_local_writes_at_the_bound_on_one_page_go_on() {
    let w = World::new();
    let protocol = Arc::new(FillProtocol {
        missed: usize::MAX,
        ..FillProtocol::default()
    });
    let mut app = fill_app(&w, &protocol).await;
    w.note(app.app_id(), "first");
    app.receive_known(None).await.unwrap();
    let now = w.clock.now_ms();
    for _ in 0..9 {
        w.dispatch.push_missed(1, now - HOUR, now);
    }
    let (plain, _) = w.note(app.app_id(), "plain");
    app.receive_known(None).await.unwrap();
    assert!(app.cursor().seq >= plain, "the feed goes on");
    assert!(
        !app.kept_duties()
            .await
            .unwrap()
            .iter()
            .any(|e| matches!(e, AppEvent::LocalWritesRefused { .. })),
        "at the bound, the writes are taken"
    );
}

#[tokio::test]
async fn test_missed_local_writes_over_the_bound_are_refused_and_the_feed_goes_on() {
    let w = World::new();
    let protocol = Arc::new(FillProtocol {
        missed: MAX_STEP_LOCAL_BYTES,
        ..FillProtocol::default()
    });
    let mut app = fill_app(&w, &protocol).await;
    w.note(app.app_id(), "first");
    app.receive_known(None).await.unwrap();
    let now = w.clock.now_ms();
    let seq = w.dispatch.push_missed(1, now - HOUR, now);
    let (plain, _) = w.note(app.app_id(), "plain");
    let report = app.receive_known(None).await.unwrap();
    assert!(app.cursor().seq >= plain, "the feed goes on");
    let key = format!("missed/{seq}");
    assert!(
        app.protocol_get("sample", key.as_bytes())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        has(&report.events, |e| matches!(
            e,
            AppEvent::LocalWritesRefused {
                call: RefusedCall::Missed(missed),
                ..
            } if missed.seq == seq && missed.accepted_until_ms == now
        )),
        "{:?}",
        report.events
    );
    // Not made again.
    app.receive_known(None).await.unwrap();
    assert!(
        app.kept_duties()
            .await
            .unwrap()
            .iter()
            .any(|e| matches!(e, AppEvent::LocalWritesRefused { .. }))
    );
}

#[tokio::test]
async fn test_owed_call_local_writes_over_the_bound_are_refused_once() {
    let w = World::new();
    let protocol = Arc::new(FillProtocol {
        missed: MAX_STEP_LOCAL_BYTES,
        missed_fails: Mutex::new(1),
        ..FillProtocol::default()
    });
    let mut app = fill_app(&w, &protocol).await;
    w.note(app.app_id(), "first");
    app.receive_known(None).await.unwrap();
    let now = w.clock.now_ms();
    let seq = w.dispatch.push_missed(1, now - HOUR, now);
    // The call fails: owed, made again by the next read, whose answer is over the bound.
    app.receive_known(None).await.unwrap();
    assert_eq!(app.owed_protocol_calls().await.unwrap(), 1);
    w.clock.advance_ms(1000);
    let (plain, _) = w.note(app.app_id(), "plain");
    let report = app.receive_known(None).await.unwrap();
    assert!(received(&report.events, plain), "{:?}", report.events);
    assert_eq!(app.owed_protocol_calls().await.unwrap(), 0);
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::LocalWritesRefused {
            call: RefusedCall::Missed(missed),
            ..
        } if missed.seq == seq && missed.read_at_ms == now
    )));
    let key = format!("missed/{seq}");
    assert!(
        app.protocol_get("sample", key.as_bytes())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn test_submit_batch_local_writes_over_the_bound_are_refused_unkept() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    // The protocol's own batch, so only the bound refuses it.
    let batch = crate::app::OpBatch::for_protocol("sample")
        .op(OpKind::AllowPut {
            pubky: w.bob.public(),
            reason: pubky_dispatch_core::admission::PeerReason::Reply,
        })
        .local(LocalWrite::Put {
            key: b"big".to_vec(),
            value: vec![0; MAX_STEP_LOCAL_BYTES],
        });
    let error = app.submit_batch(batch).await.unwrap_err();
    assert!(
        matches!(&error, AppError::Refused(Refusal::Usage(why)) if why.contains("local writes are at most")),
        "{error:?}"
    );
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert_eq!(reply_grants_for(&w, w.bob.public()), 0);
}

/// An own app of alice's, `name`, holding `permissions`, joined on its own store.
pub(super) async fn join_holding(w: &World, name: &str, permissions: &[Permission]) -> App {
    let request = w
        .signer
        .approve(
            &app_keys(name),
            &AppSpec::new(&["sample-a"]).with_permissions(permissions),
        )
        .unwrap();
    App::join(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        request,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn test_scripted_feed_shows_an_allow_put_in_full_only_to_lists_read() {
    // Dispatch wire 7.5: `allow.*` is read in full by apps with `lists.read`. An app with
    // `lists.manage` alone writes a kept peer and is shown its own `allow.put` as a stub.
    let w = World::new();
    let mut manager = join_holding(&w, "manager", &[Permission::ListsManage]).await;
    let reader = join_holding(&w, "reader", &[Permission::ListsRead]).await;
    let before = w.dispatch.shown(manager.app_id()).len();
    manager.keep_peer(&w.bob.public()).await.unwrap();
    let shown = w.dispatch.shown(manager.app_id());
    let put = shown[before..]
        .iter()
        .find(|item| item.get("stub").is_some())
        .expect("the allow.put's item");
    assert_eq!(put["type"], "stub", "{put}");
    let seq = put["seq"].clone();
    let full = w
        .dispatch
        .shown(reader.app_id())
        .into_iter()
        .find(|item| item["seq"] == seq)
        .unwrap();
    assert_eq!(full["type"], "chain", "{full}");
    assert_eq!(full["item_type"], "op");
}

#[tokio::test]
async fn test_scripted_feed_shows_a_compacted_claims_entries_as_stubs() {
    // Dispatch wire 6.8 "Tombstones", 7.5: a claim SETTLED with every attempt done or failed
    // is compacted at once, and its entries show as stubs, also to apps with `claims.read`.
    let w = World::new();
    let claim = [7; 32];
    let attempt = [8; 16];
    let mut writer = join_holding(&w, "writer", &Permission::ALL).await;
    let reader = join_holding(&w, "reader", &[Permission::ClaimsRead]).await;
    let before = w.dispatch.shown(reader.app_id()).len();
    writer
        .write_claim(
            crate::app::ClaimOp::attempt(claim, 0, attempt, 3600, None),
            vec![],
            crate::app::ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    // While the attempt is open, its entry is read in full by `claims.read`.
    let open = w.dispatch.shown(reader.app_id());
    assert_eq!(open[before]["type"], "chain", "{}", open[before]);
    let condition = writer.claim_condition(&claim).await.unwrap();
    writer
        .write_claim(
            crate::app::ClaimOp::done(
                claim,
                1,
                attempt,
                pubky_dispatch_core::claims::Basis::Owner,
                None,
            )
            .unwrap(),
            vec![condition],
            crate::app::ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    let shown = w.dispatch.shown(reader.app_id());
    let entries = &shown[before..];
    assert_eq!(entries.len(), 2, "{entries:?}");
    assert!(
        entries.iter().all(|item| item["type"] == "stub"),
        "{entries:?}"
    );
}

#[tokio::test]
async fn test_scripted_feed_visibility_follows_a_listed_renewal() {
    // Dispatch wire 3.8, 7.5: an item's visibility is judged with the certificate the app is
    // checked against, a stored renewed one once the newest `identity.json` lists it. The
    // renewal adds `lists.read`, so the app reads an `allow.put` in full from then on.
    let w = World::new();
    let app = w.join("wallet").await;
    let me = app.app_id();
    let old = app.cert().clone();
    let renewed = crate::testing::issue_cert(
        &w.alice,
        &app_keys("wallet"),
        &AppSpec::new(&["sample-a"])
            .with_permissions(&[Permission::ListsRead, Permission::ReplyAdd]),
        w.clock.now_ms() + 1000,
    )
    .unwrap();
    w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: me,
            cert: renewed.signed().clone(),
        })
        .unwrap();
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
        body.apps.push(ListedApp {
            app_id: me,
            cert: renewed.hash(),
        });
        body.renewed.push(RenewedCert {
            app_id: me,
            cert: old.hash(),
            until: None,
        });
    });
    let mut manager = join_holding(&w, "manager", &[Permission::ListsManage]).await;
    let before = w.dispatch.seq();
    manager.keep_peer(&w.bob.public()).await.unwrap();
    let seq = w
        .dispatch
        .shown(manager.app_id())
        .into_iter()
        .find(|item| item["seq"].as_u64().unwrap() > before && item["type"] == "stub")
        .expect("the allow.put's item")["seq"]
        .clone();
    let item = w
        .dispatch
        .shown(me)
        .into_iter()
        .find(|item| item["seq"] == seq)
        .unwrap();
    assert_eq!(item["type"], "chain", "{item}");
}

/// The deny list changes `protocol` was handed, as (pubky, added) pairs.
pub(super) fn denies(protocol: &SampleProtocol) -> Vec<([u8; 32], bool)> {
    protocol
        .denies
        .lock()
        .unwrap()
        .iter()
        .map(|change| (change.pubky, change.added))
        .collect()
}

/// A manager that changes the deny list, and a reader with `lists.read`.
async fn deny_list_apps(w: &World) -> (App, App) {
    // The manager has a protocol of its own, so what reaches `w.protocol` is the reader's.
    let manager = join_with(
        w,
        "manager",
        &[Permission::ListsManage],
        Arc::new(MemoryStore::new()),
        Arc::new(SampleProtocol::default()) as Arc<dyn Protocol>,
    )
    .await;
    let reader = join_holding(w, "reader", &[Permission::ListsRead]).await;
    (manager, reader)
}

#[tokio::test]
async fn test_deny_list_changes_reach_the_protocol_in_feed_order() {
    // Dispatch spec 8.3: the feed shows the deny list's changes to `lists.read`; each goes to
    // the protocol with its item's place and service time, its writes with the cursor.
    let w = World::new();
    let (mut manager, mut reader) = deny_list_apps(&w).await;
    let (a, b) = ([1; 32], [2; 32]);
    manager.deny(&a).await.unwrap();
    w.clock.advance_ms(1000);
    manager.deny(&b).await.unwrap();
    manager.undeny(&a).await.unwrap();
    reader.receive(None).await.unwrap();
    assert_eq!(denies(&w.protocol), vec![(a, true), (b, true), (a, false)]);
    let changes = w.protocol.denies.lock().unwrap().clone();
    assert!(changes.windows(2).all(|pair| pair[0].seq < pair[1].seq));
    assert!(changes[1].at_ms >= changes[0].at_ms + 1000);
    assert!(changes.iter().all(|change| change.generation == 1));
    let local = reader
        .protocol_get("sample", format!("deny/{}", changes[2].seq).as_bytes())
        .await
        .unwrap();
    assert_eq!(local, Some(vec![0]));
    // Read again: nothing is handed over twice.
    reader.receive(None).await.unwrap();
    assert_eq!(w.protocol.denies.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn test_deny_list_changes_without_lists_read_reach_no_protocol() {
    // Dispatch wire 7.5: without `lists.read` the feed shows a deny list change as a stub.
    let w = World::new();
    let (mut manager, _) = deny_list_apps(&w).await;
    let mut wallet = w.join("wallet").await;
    manager.deny(&[1; 32]).await.unwrap();
    let before = w.protocol.denies.lock().unwrap().len();
    wallet.receive(None).await.unwrap();
    assert_eq!(w.protocol.denies.lock().unwrap().len(), before);
}

#[tokio::test]
async fn test_deny_list_change_owed_holds_the_later_ones_back() {
    // A change that fails is owed, and the read stops after it: nothing later is handed,
    // also while it fails again at the next read, which stops at its start. Once the
    // protocol takes it, the rest go in feed order. After RETRY_EVENT_READS reads held,
    // the host is told.
    let w = World::new();
    let (mut manager, mut reader) = deny_list_apps(&w).await;
    let (a, b) = ([1; 32], [2; 32]);
    manager.deny(&a).await.unwrap();
    manager.deny(&b).await.unwrap();
    manager.undeny(&a).await.unwrap();
    *w.protocol.failing_deny.lock().unwrap() = 3;
    let first = reader.receive(None).await.unwrap();
    assert!(first.stopped);
    assert!(denies(&w.protocol).is_empty());
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
    let mut held = Vec::new();
    for _ in 0..2 {
        held.extend(reader.receive(None).await.unwrap().events);
    }
    assert!(denies(&w.protocol).is_empty());
    assert!(
        held.iter()
            .any(|e| matches!(e, AppEvent::OwedCallHeld { reads } if *reads >= 2)),
        "{held:?}"
    );
    reader.receive(None).await.unwrap();
    reader.receive(None).await.unwrap();
    assert_eq!(denies(&w.protocol), vec![(a, true), (b, true), (a, false)]);
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 0);
}

#[tokio::test]
async fn test_deny_list_changes_since_a_backup_reach_the_restored_protocol() {
    // A protocol restored from a backup gets each change made since the backup's cursor,
    // so it can rebuild who was denied.
    let w = World::new();
    let (mut manager, mut reader) = deny_list_apps(&w).await;
    let (a, b) = ([1; 32], [2; 32]);
    manager.deny(&a).await.unwrap();
    reader.receive(None).await.unwrap();
    let backup = reader.backup().await.unwrap();
    manager.deny(&b).await.unwrap();
    manager.undeny(&a).await.unwrap();
    let restored_protocol = Arc::new(SampleProtocol::default());
    let mut restored = restore_fresh(&w, restored_protocol.clone(), &backup)
        .await
        .unwrap();
    restored.receive(None).await.unwrap();
    assert_eq!(denies(&restored_protocol), vec![(b, true), (a, false)]);
}

/// The sample protocol, logging the `seq` of each message and deny list change it takes,
/// in the order it takes them.
#[derive(Default)]
struct OrderedProtocol {
    sample: SampleProtocol,
    log: std::sync::Mutex<Vec<(&'static str, u64)>>,
}

impl Protocol for OrderedProtocol {
    fn name(&self) -> String {
        "sample".into()
    }

    fn has_keys(&self, scope: &str) -> bool {
        self.sample.has_keys(scope)
    }

    fn sent_between_own_apps(&self, kind: &str) -> bool {
        self.sample.sent_between_own_apps(kind)
    }

    fn check_scopes(
        &self,
        message: &pubky_dispatch_core::message::Message,
        sender: &pubky_dispatch_core::records::AppCert,
        own: &pubky_dispatch_core::records::AppCert,
    ) -> Result<(), String> {
        self.sample.check_scopes(message, sender, own)
    }

    fn accepts(&self, cert: &pubky_dispatch_core::records::AppCert) -> Vec<String> {
        self.sample.accepts(cert)
    }

    fn check_body(&self, message: &crate::app::ReceivedMessage) -> Result<(), String> {
        self.sample.check_body(message)
    }

    fn receive(
        &self,
        message: &crate::app::ReceivedMessage,
        cx: &mut crate::app::ReceiveContext<'_>,
    ) -> crate::app::Outcome {
        self.log.lock().unwrap().push(("message", message.seq));
        self.sample.receive(message, cx)
    }

    fn resend_needed(
        &self,
        needed: &crate::app::ResendNeeded,
    ) -> Result<Vec<crate::app::LocalWrite>, crate::app::StoreFailure> {
        self.sample.resend_needed(needed)
    }

    fn missed(
        &self,
        missed: &crate::app::MissedEntries,
    ) -> Result<Vec<crate::app::LocalWrite>, crate::app::StoreFailure> {
        self.sample.missed(missed)
    }

    fn deny_list_changed(
        &self,
        change: &crate::app::DenyListChange,
    ) -> Result<Vec<crate::app::LocalWrite>, crate::app::StoreFailure> {
        let writes = self.sample.deny_list_changed(change)?;
        self.log.lock().unwrap().push(("deny", change.seq));
        Ok(writes)
    }
}

async fn join_reader(w: &World, store: Arc<dyn StateStore>, protocol: Arc<dyn Protocol>) -> App {
    join_on(w, "reader", &[Permission::ListsRead], store, protocol).await
}

/// An app `name` holding `permissions`, with `protocol`, in `store`.
async fn join_with(
    w: &World,
    name: &str,
    permissions: &[Permission],
    store: Arc<MemoryStore>,
    protocol: Arc<dyn Protocol>,
) -> App {
    join_on(w, name, permissions, store as Arc<dyn StateStore>, protocol).await
}

/// [`join_with`], in any store, such as one that injects faults.
async fn join_on(
    w: &World,
    name: &str,
    permissions: &[Permission],
    store: Arc<dyn StateStore>,
    protocol: Arc<dyn Protocol>,
) -> App {
    let request = w
        .signer
        .approve(
            &app_keys(name),
            &AppSpec::new(&["sample-a"]).with_permissions(permissions),
        )
        .unwrap();
    App::join(w.env_on(store), protocol, World::config(), request)
        .await
        .unwrap()
}

#[tokio::test]
async fn test_deny_list_change_owed_comes_before_a_later_message() {
    // Feed order across the calls: a message accepted after a deny list change reaches the
    // protocol after it, also when the change was owed.
    let w = World::new();
    let mut manager = join_holding(&w, "manager", &[Permission::ListsManage]).await;
    let ordered = Arc::new(OrderedProtocol::default());
    let mut reader = join_with(
        &w,
        "reader",
        &[Permission::ListsRead, Permission::ReplyAdd],
        Arc::new(MemoryStore::new()),
        Arc::clone(&ordered) as Arc<dyn Protocol>,
    )
    .await;
    let bob = w.bob.public();
    manager.deny(&bob).await.unwrap();
    reader.receive_known(None).await.unwrap();
    manager.undeny(&bob).await.unwrap();
    w.note(reader.app_id(), "after the undeny");
    *ordered.sample.failing_deny.lock().unwrap() = 1;
    reader.receive_known(None).await.unwrap();
    reader.receive_known(None).await.unwrap();
    let log = ordered.log.lock().unwrap().clone();
    assert_eq!(log.len(), 3, "{log:?}");
    assert!(log.windows(2).all(|pair| pair[0].1 < pair[1].1), "{log:?}");
}

#[tokio::test]
async fn test_deny_list_change_of_the_apps_own_is_handed_once() {
    // An app that changes the deny list and reads it: its own change comes back by the
    // feed, and goes to its protocol once.
    let w = World::new();
    let protocol = Arc::new(SampleProtocol::default());
    let mut both = join_with(
        &w,
        "both",
        &[Permission::ListsRead, Permission::ListsManage],
        Arc::new(MemoryStore::new()),
        Arc::clone(&protocol) as Arc<dyn Protocol>,
    )
    .await;
    both.deny(&[5; 32]).await.unwrap();
    both.receive(None).await.unwrap();
    both.undeny(&[5; 32]).await.unwrap();
    both.receive(None).await.unwrap();
    both.receive(None).await.unwrap();
    assert_eq!(denies(&protocol), vec![([5; 32], true), ([5; 32], false)]);
}

#[tokio::test]
async fn test_deny_list_change_owed_at_a_restore_in_place_is_handed_once_in_order() {
    // A restore in place keeps the calls the protocol still owes, and reads the feed again
    // from the backup's cursor: each change still goes once, in feed order.
    let w = World::new();
    let mut manager = join_holding(&w, "manager", &[Permission::ListsManage]).await;
    let store = Arc::new(MemoryStore::new());
    let protocol = Arc::new(SampleProtocol::default());
    let mut reader = join_reader(&w, store.clone(), protocol.clone()).await;
    reader.receive(None).await.unwrap();
    let backup = reader.backup().await.unwrap();
    let (x, a) = ([1; 32], [2; 32]);
    manager.deny(&x).await.unwrap();
    reader.receive(None).await.unwrap();
    manager.deny(&a).await.unwrap();
    *protocol.failing_deny.lock().unwrap() = 1;
    reader.receive(None).await.unwrap();
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
    drop(reader);
    protocol.denies.lock().unwrap().clear();
    let mut restored = restore_on(&w, protocol.clone(), store.clone(), &backup)
        .await
        .unwrap();
    restored.receive(None).await.unwrap();
    restored.receive(None).await.unwrap();
    assert_eq!(denies(&protocol), vec![(x, true), (a, true)]);
}

#[tokio::test]
async fn test_deny_list_changes_dropped_behind_a_checkpoint_tell_the_restored_protocol() {
    // A backup older than the retained history: the changes behind the checkpoint can't
    // come from the feed, so the restored protocol is told the gap, with the list now
    // (Dispatch spec 12.4 "Older than the retained history").
    let w = World::new();
    w.dispatch.set_retention(Some(crate::testing::Retention {
        checkpoint_behind: 3,
        ..crate::testing::Retention::default()
    }));
    let mut wallet = join_with(
        &w,
        "wallet",
        &[Permission::ListsRead, Permission::ListsManage],
        Arc::new(MemoryStore::new()),
        w.protocol.clone(),
    )
    .await;
    wallet.receive(None).await.unwrap();
    let backup = wallet.backup().await.unwrap();
    for i in 1..=5u8 {
        wallet.deny(&[i; 32]).await.unwrap();
    }
    w.note(wallet.app_id(), "past");
    wallet.receive(None).await.unwrap();
    wallet.deny(&[0xee; 32]).await.unwrap();
    wallet.deny(&[0xef; 32]).await.unwrap();
    assert!(w.dispatch.retained().1 > 0, "nothing dropped");
    drop(wallet);
    let restored_protocol = Arc::new(SampleProtocol::default());
    let mut restored = restore_fresh(&w, restored_protocol.clone(), &backup)
        .await
        .unwrap();
    let mut events = Vec::new();
    for _ in 0..3 {
        events.extend(restored.receive(None).await.unwrap().events);
    }
    assert!(restored.reconcile_mode());
    // The protocol is told the gap, with the deny list as it stands now, before any
    // change after it: the restore's, then the checkpoint's at the same position, each
    // told with the full list.
    let gaps = restored_protocol.deny_gaps.lock().unwrap().clone();
    assert_eq!(gaps.len(), 2, "gaps {gaps:?}, events {events:?}");
    for gap in &gaps {
        assert!(gap.denied.contains(&[1; 32]), "{gaps:?}");
        assert!(gap.denied.contains(&[0xef; 32]), "{gaps:?}");
        assert_eq!(gap.generation, backup.cursor.generation);
    }
}

// -------------------------------------------------------------------------------------
// Deny list changes: further cases.

/// The sample protocol, logging each message, missed-entries call and deny list change it
/// takes, by `seq`, in order; the first `retries` messages are answered
/// [`crate::app::Outcome::Retry`], so their entries are held.
#[derive(Default)]
struct KindsProtocol {
    sample: SampleProtocol,
    log: std::sync::Mutex<Vec<(&'static str, u64)>>,
    retries: std::sync::Mutex<u32>,
}

impl Protocol for KindsProtocol {
    fn name(&self) -> String {
        "sample".into()
    }

    fn has_keys(&self, scope: &str) -> bool {
        self.sample.has_keys(scope)
    }

    fn sent_between_own_apps(&self, kind: &str) -> bool {
        self.sample.sent_between_own_apps(kind)
    }

    fn check_scopes(
        &self,
        message: &pubky_dispatch_core::message::Message,
        sender: &pubky_dispatch_core::records::AppCert,
        own: &pubky_dispatch_core::records::AppCert,
    ) -> Result<(), String> {
        self.sample.check_scopes(message, sender, own)
    }

    fn accepts(&self, cert: &pubky_dispatch_core::records::AppCert) -> Vec<String> {
        self.sample.accepts(cert)
    }

    fn collections(&self) -> Vec<crate::app::Collection> {
        self.sample.collections()
    }

    fn check_body(&self, message: &crate::app::ReceivedMessage) -> Result<(), String> {
        self.sample.check_body(message)
    }

    fn receive(
        &self,
        message: &crate::app::ReceivedMessage,
        cx: &mut crate::app::ReceiveContext<'_>,
    ) -> crate::app::Outcome {
        {
            let mut retries = self.retries.lock().unwrap();
            if *retries > 0 {
                *retries -= 1;
                return crate::app::Outcome::Retry(crate::app::StoreFailure::unavailable(
                    crate::error::StoreError::Unavailable,
                ));
            }
        }
        self.log.lock().unwrap().push(("message", message.seq));
        self.sample.receive(message, cx)
    }

    fn resend_needed(
        &self,
        needed: &crate::app::ResendNeeded,
    ) -> Result<Vec<crate::app::LocalWrite>, crate::app::StoreFailure> {
        self.sample.resend_needed(needed)
    }

    fn missed(
        &self,
        missed: &crate::app::MissedEntries,
    ) -> Result<Vec<crate::app::LocalWrite>, crate::app::StoreFailure> {
        let writes = self.sample.missed(missed)?;
        self.log.lock().unwrap().push(("missed", missed.seq));
        Ok(writes)
    }

    fn deny_list_changed(
        &self,
        change: &crate::app::DenyListChange,
    ) -> Result<Vec<crate::app::LocalWrite>, crate::app::StoreFailure> {
        let writes = self.sample.deny_list_changed(change)?;
        self.log.lock().unwrap().push(("deny", change.seq));
        Ok(writes)
    }

    fn deny_list_gap(
        &self,
        gap: &crate::app::DenyListGap,
    ) -> Result<Vec<crate::app::LocalWrite>, crate::app::StoreFailure> {
        let writes = self.sample.deny_list_gap(gap)?;
        self.log.lock().unwrap().push(("gap", gap.seq));
        Ok(writes)
    }
}

/// A manager with `lists.manage` and a protocol of its own.
pub(super) async fn manager_of(w: &World) -> App {
    join_with(
        w,
        "manager",
        &[Permission::ListsManage],
        Arc::new(MemoryStore::new()),
        Arc::new(SampleProtocol::default()) as Arc<dyn Protocol>,
    )
    .await
}

#[tokio::test]
async fn test_deny_list_change_owed_inside_a_batch_goes_on_after_it() {
    // A batch of three changes, the first owed: the read stops after it, inside the
    // batch; the next reads hand all three, in order, and nothing is taken for a rollback.
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let mut reader = join_holding(&w, "reader", &[Permission::ListsRead]).await;
    let (a, b, c) = ([1; 32], [2; 32], [3; 32]);
    manager
        .submit_batch(
            crate::app::OpBatch::new()
                .op(OpKind::DenyPut { pubky: a })
                .op(OpKind::DenyPut { pubky: b })
                .op(OpKind::DenyPut { pubky: c }),
        )
        .await
        .unwrap();
    *w.protocol.failing_deny.lock().unwrap() = 1;
    for _ in 0..3 {
        let _ = reader.receive(None).await;
    }
    assert!(reader.alarm().is_none(), "{:?}", reader.alarm());
    assert_eq!(denies(&w.protocol), vec![(a, true), (b, true), (c, true)]);
}

#[tokio::test]
async fn test_deny_list_change_past_a_held_entry_is_handed_once() {
    // A note held for two reads, then a deny list change after it: the reads that meet the
    // change again past the held note don't hand it again.
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let kinds = Arc::new(KindsProtocol::default());
    let mut reader = join_with(
        &w,
        "reader",
        &[Permission::ListsRead, Permission::ReplyAdd],
        Arc::new(MemoryStore::new()),
        Arc::clone(&kinds) as Arc<dyn Protocol>,
    )
    .await;
    *kinds.retries.lock().unwrap() = 2;
    w.note(reader.app_id(), "held");
    manager.deny(&[7; 32]).await.unwrap();
    for _ in 0..4 {
        reader.receive(None).await.unwrap();
    }
    let log = kinds.log.lock().unwrap().clone();
    let deny_calls = log.iter().filter(|(kind, _)| *kind == "deny").count();
    assert_eq!(deny_calls, 1, "{log:?}");
}

#[tokio::test]
async fn test_deny_list_change_after_an_owed_missed_call_waits_for_it() {
    // Feed order across everything handed over: a missed-entries call the protocol
    // couldn't take comes before a deny list change after it.
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let kinds = Arc::new(KindsProtocol::default());
    let mut reader = join_reader(&w, Arc::new(MemoryStore::new()), kinds.clone()).await;
    reader.receive(None).await.unwrap();
    let now = w.clock.now_ms();
    w.dispatch.push_missed(2, now, now);
    manager.deny(&[7; 32]).await.unwrap();
    *kinds.sample.failing.lock().unwrap() = 1;
    for _ in 0..3 {
        let _ = reader.receive(None).await;
    }
    let log = kinds.log.lock().unwrap().clone();
    assert!(log.iter().any(|(kind, _)| *kind == "missed"), "{log:?}");
    assert!(log.windows(2).all(|pair| pair[0].1 <= pair[1].1), "{log:?}");
}

#[tokio::test]
async fn test_deny_list_owed_calls_at_a_restore_in_place_keep_feed_order() {
    // A restore in place carries a missed-entries call owed past the backup's cursor; the
    // feed hands a deny list change before it again: the order holds across both.
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let mut reader = join_reader(&w, store.clone(), kinds.clone()).await;
    reader.receive(None).await.unwrap();
    let backup = reader.backup().await.unwrap();
    manager.deny(&[7; 32]).await.unwrap();
    let now = w.clock.now_ms();
    w.dispatch.push_missed(2, now, now);
    *kinds.sample.failing.lock().unwrap() = 1;
    reader.receive(None).await.unwrap();
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
    drop(reader);
    kinds.log.lock().unwrap().clear();
    let mut restored = restore_on(&w, kinds.clone(), store.clone(), &backup)
        .await
        .unwrap();
    for _ in 0..2 {
        let _ = restored.receive(None).await;
    }
    let log = kinds.log.lock().unwrap().clone();
    assert!(log.windows(2).all(|pair| pair[0].1 <= pair[1].1), "{log:?}");
}

/// A reader, on `store`, whose last two deny list changes for `x` come after its backup,
/// the second owed: `x` denied, then undenied, or, with `denied_at_end`, undenied (denied
/// before the backup), then denied. It is restored in place from that backup, its
/// reconcile ended, not read yet. With the second change's seq.
async fn restored_over_owed_deny_change(
    w: &World,
    store: &Arc<MemoryStore>,
    kinds: &Arc<KindsProtocol>,
    x: [u8; 32],
    denied_at_end: bool,
) -> (App, u64) {
    let mut manager = manager_of(w).await;
    let mut reader = join_reader(w, store.clone(), kinds.clone()).await;
    reader.receive_known(None).await.unwrap();
    if denied_at_end {
        manager.deny(&x).await.unwrap();
        reader.receive_known(None).await.unwrap();
    }
    let backup = reader.backup().await.unwrap();
    if denied_at_end {
        manager.undeny(&x).await.unwrap();
    } else {
        manager.deny(&x).await.unwrap();
    }
    reader.receive_known(None).await.unwrap();
    if denied_at_end {
        manager.deny(&x).await.unwrap();
    } else {
        manager.undeny(&x).await.unwrap();
    }
    *kinds.sample.failing_deny.lock().unwrap() = 1;
    reader.receive_known(None).await.unwrap();
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
    assert_eq!(
        reader.lists_copy().await.unwrap().deny.contains(&x),
        !denied_at_end
    );
    let seq = reader.cursor().seq;
    drop(reader);
    let restored = restore_on(w, kinds.clone(), store.clone(), &backup)
        .await
        .unwrap();
    (restored, seq)
}

/// After the restored reader's reads: nothing owed, the copy of the lists and the
/// protocol's state agree on `x`, and the protocol was handed the deny list changes in
/// feed order, the replayed one at `seq` last.
async fn assert_replayed_deny_change_taken(
    restored: &App,
    kinds: &KindsProtocol,
    x: [u8; 32],
    seq: u64,
    denied_at_end: bool,
) {
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
    let log = kinds.log.lock().unwrap().clone();
    assert_eq!(
        restored.lists_copy().await.unwrap().deny.contains(&x),
        denied_at_end,
        "the copy of the lists; log {log:?}"
    );
    let handed = restored
        .protocol_get("sample", format!("deny/{seq}").as_bytes())
        .await
        .unwrap();
    assert_eq!(handed, Some(vec![u8::from(denied_at_end)]), "{log:?}");
    let denies: Vec<u64> = log
        .iter()
        .filter(|(kind, _)| *kind == "deny")
        .map(|(_, seq)| *seq)
        .collect();
    assert!(denies.windows(2).all(|pair| pair[0] <= pair[1]), "{log:?}");
    assert_eq!(denies.last(), Some(&seq), "{log:?}");
}

#[tokio::test]
async fn test_deny_list_dropped_owed_change_keeps_the_copy_of_the_lists_right() {
    // Deny, then an undeny the protocol couldn't take, replaced by a restore in place from
    // a backup before both: the feed hands the deny again and the queue the undeny, and the
    // copy of the lists, which admission works from, ends with the undeny too.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let x = [7; 32];
    let (mut restored, seq) = restored_over_owed_deny_change(&w, &store, &kinds, x, false).await;
    for _ in 0..4 {
        restored.receive(None).await.unwrap();
    }
    assert_replayed_deny_change_taken(&restored, &kinds, x, seq, false).await;
}

#[tokio::test]
async fn test_deny_list_dropped_owed_change_keeps_the_copy_of_the_lists_right_for_a_deny() {
    // The mirror case: an undeny, then a deny the protocol couldn't take. The copy ends
    // with the pubky denied, as the service and the protocol have it.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let x = [7; 32];
    let (mut restored, seq) = restored_over_owed_deny_change(&w, &store, &kinds, x, true).await;
    for _ in 0..4 {
        restored.receive(None).await.unwrap();
    }
    assert_replayed_deny_change_taken(&restored, &kinds, x, seq, true).await;
}

/// A restore in place drops the replaced store's retained deny list change: the feed hands
/// both post-backup changes across single-item pages in order with nothing owed, and a
/// reload delivers nothing again.
#[tokio::test]
async fn test_deny_list_dropped_owed_change_on_a_later_page_replays_once_across_reload() {
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let x = [7; 32];
    let (mut restored, seq) = restored_over_owed_deny_change(&w, &store, &kinds, x, false).await;
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
    kinds.log.lock().unwrap().clear();
    kinds.sample.denies.lock().unwrap().clear();
    restored.config.page_size = 1;
    let before = w.dispatch.lock().feed_reads;
    let report = restored.receive(None).await.unwrap();
    assert!(w.dispatch.lock().feed_reads >= before + 2);
    assert!(!report.stopped, "{report:?}");
    assert!(report.cursor.seq >= seq, "{report:?} seq={seq}");
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
    assert_eq!(denies(&kinds.sample), [(x, true), (x, false)]);

    let id = restored.app_id();
    drop(restored);
    let mut loaded = App::load(w.env_on(store), kinds.clone(), World::config(), id)
        .await
        .unwrap();
    replayed_deny_change_reads(&mut loaded).await.unwrap();
    assert_replayed_deny_change_taken(&loaded, &kinds, x, seq, false).await;
    assert_eq!(denies(&kinds.sample), [(x, true), (x, false)]);
}

#[tokio::test]
async fn test_deny_list_owed_change_mid_retry_renewal_respects_updated_lists_read() {
    // An app holding `lists.read` has a renewal removing `lists.read` staged in `renewal`,
    // plus an unverified owed deny change from an uncached manager. When `check_deny_op` calls
    // `refresh_own_apps` and adopts the renewed certificate mid-retry, `retry_owed` must
    // re-read `lists.read` from the new certificate and not deliver the change (Dispatch
    // spec 8.3).
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let protocol = Arc::new(SampleProtocol::default());
    let store = Arc::new(MemoryStore::new());
    let mut reader = join_reader(&w, store.clone(), protocol.clone()).await;
    reader.receive(None).await.unwrap();

    w.clock.advance_ms(1);
    let me = reader.app_id();
    let old = reader.cert().clone();
    let renewed = issue_cert(
        &w.alice,
        &reader.state.keys,
        &AppSpec::new(&["sample-a"]).with_permissions(&[]),
        w.clock.now_ms() + 1000,
    )
    .unwrap();
    w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: me,
            cert: renewed.signed().clone(),
        })
        .unwrap();
    reader.receive(None).await.unwrap();
    assert_eq!(reader.cert().hash(), old.hash());
    assert!(reader.cert().has_permission(Permission::ListsRead));

    // Manager denies X while `reader` holds no cached cert for `manager` and `/directory`
    // fails with 503, leaving an `OwedCall::DenyUnverified` in `owed/`. Keep `reader` live
    // (avoiding `App::load` resetting `base_read` while `renewal` is staged): `writer_certs`
    // reads `ocert/` directly from `store`.
    let x = [0x42; 32];
    manager.deny(&x).await.unwrap();
    let ns = crate::store::client_namespace(&me);
    let mut batch = crate::store::WriteBatch::new();
    batch.delete_prefix(&ns, b"ocert/".to_vec()).unwrap();
    store.commit(batch).unwrap();
    w.dispatch.fail_next(Fault::Error {
        path: "/directory".into(),
        code: ErrorCode::Unavailable,
        current: serde_json::Value::Null,
    });
    reader.receive(None).await.unwrap();
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
    assert_eq!(reader.cert().hash(), old.hash());

    w.clock.advance_ms(1);
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
        body.apps.push(ListedApp {
            app_id: me,
            cert: renewed.hash(),
        });
        body.renewed.push(RenewedCert {
            app_id: me,
            cert: old.hash(),
            until: None,
        });
    });
    protocol.denies.lock().unwrap().clear();
    reader.receive(None).await.unwrap();
    assert_eq!(reader.cert().hash(), renewed.hash());
    assert!(!reader.cert().has_permission(Permission::ListsRead));
    assert!(
        denies(&protocol).is_empty(),
        "mid-retry renewal removed lists.read but deny change was still delivered"
    );
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 0);
    assert!(reader.lists_copy().await.unwrap().deny.contains(&x));
}

#[tokio::test]
async fn test_deny_list_checkpoint_dropped_undeny_does_not_overwrite_newer_deny() {
    // Deny X at c1, undeny X at k1 = c1 + 1, deny X again at k_mid = c1 + 2, deny Y at k2.
    // After an in-place restore from b1_a leaves k1 owed (both when k2 is ordinary and when
    // k2 is also owed in the replaced store), a checkpoint drops the feed through k_mid while
    // retaining k2, and an in-place restore from a distinct backup b1_b at c1 installs the
    // checkpointed position: the replaced store's owed undeny at k1 = c1 + 1 must never be
    // replayed to unblock X, even if /allow or /feed fails once after restore (Dispatch
    // spec 8.3).
    for (fail_path, k2_owed) in [
        (None, false),
        (None, true),
        (Some("/allow"), false),
        (Some("/feed"), false),
    ] {
        let w = World::new();
        let mut manager = manager_of(&w).await;
        let store = Arc::new(MemoryStore::new());
        let protocol = Arc::new(LayeredDenyProtocol::default());
        let mut reader = join_reader(&w, store.clone(), protocol.clone()).await;
        reader.receive(None).await.unwrap();
        reader.flush_cursor().await.unwrap();

        let (x, y) = ([1; 32], [2; 32]);
        manager.deny(&x).await.unwrap();
        reader.receive(None).await.unwrap();
        let c1 = reader.cursor().seq;
        assert!(
            layer_denies(&reader, &x).await,
            "fail_path={fail_path:?} k2_owed={k2_owed}"
        );
        let b1_a = reader.backup_layered().await.unwrap();
        // Distinct layered backup bytes at the same cursor c1 so the second restore preserves
        // the protocol's denied state on /allow failure without hitting identical-backup
        // idempotency.
        w.clock.advance_ms(1_000);
        let b1_b = reader.backup_layered().await.unwrap();
        assert_ne!(
            b1_a.to_bytes().unwrap(),
            b1_b.to_bytes().unwrap(),
            "fail_path={fail_path:?} k2_owed={k2_owed}"
        );

        manager.undeny(&x).await.unwrap();
        manager.deny(&x).await.unwrap();
        reader.receive(None).await.unwrap();
        let k_mid = reader.cursor().seq;
        let k1 = c1 + 1;
        assert_eq!(k_mid, k1 + 1);
        assert!(layer_denies(&reader, &x).await);
        reader.flush_cursor().await.unwrap();

        manager.deny(&y).await.unwrap();
        let k2 = k_mid + 1;
        if k2_owed {
            *protocol.sample.failing_deny.lock().unwrap() = 1;
            reader.receive(None).await.unwrap();
            assert_eq!(reader.cursor().seq, k2);
            assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
        }
        let id = reader.app_id();
        assert_eq!(w.dispatch.app(&id).cursor, k_mid);
        drop(reader);

        let mut restored1 = restore_on(&w, protocol.clone(), store.clone(), &b1_a)
            .await
            .unwrap();
        *protocol.sample.failing_deny.lock().unwrap() = 1;
        restored1.receive(None).await.unwrap();
        assert_eq!(restored1.cursor().seq, k1);
        assert_eq!(
            restored1.owed_protocol_calls().await.unwrap(),
            1,
            "restore from b1_a drops prior owed deny at k2"
        );
        manager.receive(None).await.unwrap();
        manager.flush_cursor().await.unwrap();
        drop(restored1);

        w.dispatch.set_retention(Some(crate::testing::Retention {
            checkpoint_behind: 1,
            ..crate::testing::Retention::default()
        }));

        let mut restored2 = restore_on(&w, protocol.clone(), store.clone(), &b1_b)
            .await
            .unwrap();
        assert_eq!(
            restored2.cursor().seq,
            c1,
            "fail_path={fail_path:?} k2_owed={k2_owed}"
        );
        protocol.sample.denies.lock().unwrap().clear();

        if let Some(path) = fail_path {
            w.dispatch.fail_next(Fault::Error {
                path: path.into(),
                code: ErrorCode::Unavailable,
                current: serde_json::Value::Null,
            });
            let result = restored2.receive(None).await;
            if path == "/feed" {
                assert!(result.is_err(), "expected /feed unavailable error");
            } else {
                assert!(
                    result.as_ref().is_ok_and(|report| report.stopped),
                    "expected /allow unavailable to hold the read: {result:?}"
                );
            }
            assert!(
                restored2.lists_copy().await.unwrap().deny.contains(&x),
                "fail_path={fail_path:?} k2_owed={k2_owed}"
            );
            assert!(
                layer_denies(&restored2, &x).await,
                "stale undeny at c1 + 1 unblocked X on {path} failure"
            );
            assert!(
                !denies(&protocol.sample).contains(&(x, false)),
                "stale undeny at c1 + 1 delivered on {path} failure"
            );
        }

        // Read 1 tells the restore gap (X and Y denied) and accepts the honest checkpoint at
        // k_mid, dropping k1 and k_mid while retaining k2.
        restored2.receive(None).await.unwrap();
        assert_eq!(
            w.dispatch.retained().1,
            k_mid,
            "fail_path={fail_path:?} k2_owed={k2_owed}"
        );
        assert!(
            layer_denies(&restored2, &x).await,
            "fail_path={fail_path:?} k2_owed={k2_owed}"
        );
        assert!(
            !denies(&protocol.sample).contains(&(x, false)),
            "stale undeny at c1 + 1 was delivered (fail_path={fail_path:?} k2_owed={k2_owed})"
        );

        drop(restored2);
        let mut reloaded = App::load(w.env_on(store), protocol.clone(), World::config(), id)
            .await
            .unwrap();
        replayed_deny_change_reads(&mut reloaded).await.unwrap();

        assert_eq!(
            reloaded.owed_protocol_calls().await.unwrap(),
            0,
            "fail_path={fail_path:?} k2_owed={k2_owed}"
        );
        assert!(
            reloaded.cursor().seq >= k2,
            "fail_path={fail_path:?} k2_owed={k2_owed}"
        );
        let copy = reloaded.lists_copy().await.unwrap();
        assert!(
            copy.deny.contains(&x) && copy.deny.contains(&y),
            "fail_path={fail_path:?} k2_owed={k2_owed}"
        );
        assert!(
            layer_denies(&reloaded, &x).await,
            "stale undeny at k1 overwrote checkpoint-dropped deny at k_mid (fail_path={fail_path:?} k2_owed={k2_owed})"
        );
        assert!(
            layer_denies(&reloaded, &y).await,
            "fail_path={fail_path:?} k2_owed={k2_owed}"
        );
        assert!(
            !denies(&protocol.sample).contains(&(x, false)),
            "stale undeny at k1 was delivered after restore (fail_path={fail_path:?} k2_owed={k2_owed})"
        );
    }
}

/// An owed deny-list change held ahead of the cursor behind a held inbox entry (both with a
/// consecutive and a nonconsecutive later deny change) stops before the later item, survives
/// reload, and delivers both deny changes in feed order exactly once without a gap; the same
/// holds when an owed deny at the cursor survives a retention checkpoint and reload (Dispatch
/// spec 8.3).
#[tokio::test]
async fn test_deny_list_owed_deny_replays_once_across_restart_and_checkpoint() {
    // 1. Owed deny at k1 ahead of cursor behind a held inbox entry, across reload.
    for nonconsecutive in [false, true] {
        let w = World::new();
        let mut manager = manager_of(&w).await;
        let store = Arc::new(MemoryStore::new());
        let protocol = Arc::new(SampleProtocol::default());
        let mut reader = join_reader(&w, store.clone(), protocol.clone()).await;
        reader.receive(None).await.unwrap();
        let c0 = reader.cursor().seq;
        let id = reader.app_id();

        let (x, y) = ([1; 32], [2; 32]);
        w.homeserver.set_down(true);
        let (held_seq, _) = w.note(id, "held");
        assert_eq!(held_seq, c0 + 1);
        manager.deny(&x).await.unwrap();
        let k1 = held_seq + 1;
        if nonconsecutive {
            manager.keep_peer(&[0xbb; 32]).await.unwrap();
        }
        manager.deny(&y).await.unwrap();
        let k2 = if nonconsecutive { k1 + 2 } else { k1 + 1 };

        protocol.denies.lock().unwrap().clear();
        protocol.deny_gaps.lock().unwrap().clear();
        *protocol.failing_deny.lock().unwrap() = 1;
        reader.receive(None).await.unwrap();
        assert_eq!(reader.cursor().seq, c0, "nonconsecutive={nonconsecutive}");
        assert_eq!(
            reader.owed_protocol_calls().await.unwrap(),
            1,
            "nonconsecutive={nonconsecutive}"
        );
        assert!(
            denies(&protocol).is_empty(),
            "later deny at k2 must not run before owed deny at k1 (nonconsecutive={nonconsecutive})"
        );

        drop(reader);
        let mut reloaded = App::load(w.env_on(store), protocol.clone(), World::config(), id)
            .await
            .unwrap();
        assert_eq!(reloaded.cursor().seq, c0, "nonconsecutive={nonconsecutive}");
        assert_eq!(
            reloaded.owed_protocol_calls().await.unwrap(),
            1,
            "nonconsecutive={nonconsecutive}"
        );

        w.homeserver.set_down(false);
        for _ in 0..3 {
            reloaded.receive_known(None).await.unwrap();
        }
        assert_eq!(
            denies(&protocol),
            vec![(x, true), (y, true)],
            "nonconsecutive={nonconsecutive}"
        );
        assert!(
            protocol.deny_gaps.lock().unwrap().is_empty(),
            "nonconsecutive={nonconsecutive}"
        );
        assert_eq!(
            reloaded.owed_protocol_calls().await.unwrap(),
            0,
            "nonconsecutive={nonconsecutive}"
        );
        assert!(
            reloaded.cursor().seq >= k2,
            "nonconsecutive={nonconsecutive}"
        );
        let copy = reloaded.lists_copy().await.unwrap();
        assert!(
            copy.deny.contains(&x) && copy.deny.contains(&y),
            "nonconsecutive={nonconsecutive}"
        );

        // An extra read delivers nothing again.
        reloaded.receive_known(None).await.unwrap();
        assert_eq!(
            denies(&protocol),
            vec![(x, true), (y, true)],
            "nonconsecutive={nonconsecutive}"
        );
    }

    // 2. Owed deny at cursor across retention checkpoint and reload.
    {
        let w = World::new();
        let mut manager = manager_of(&w).await;
        let store = Arc::new(MemoryStore::new());
        let protocol = Arc::new(SampleProtocol::default());
        let mut reader = join_reader(&w, store.clone(), protocol.clone()).await;
        reader.receive_known(None).await.unwrap();
        let id = reader.app_id();

        let (x, y) = ([3; 32], [4; 32]);
        manager.deny(&x).await.unwrap();
        *protocol.failing_deny.lock().unwrap() = 1;
        reader.receive_known(None).await.unwrap();
        let k1 = reader.cursor().seq;
        reader.flush_cursor().await.unwrap();
        assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);

        manager.keep_peer(&[0xcc; 32]).await.unwrap();
        manager.deny(&y).await.unwrap();
        let k2 = k1 + 2;
        manager.receive_known(None).await.unwrap();
        manager.flush_cursor().await.unwrap();
        w.dispatch.set_retention(Some(crate::testing::Retention {
            checkpoint_behind: 1,
            ..crate::testing::Retention::default()
        }));

        drop(reader);
        let mut reloaded = App::load(w.env_on(store), protocol.clone(), World::config(), id)
            .await
            .unwrap();
        assert_eq!(reloaded.cursor().seq, k1);
        assert_eq!(reloaded.owed_protocol_calls().await.unwrap(), 1);
        protocol.denies.lock().unwrap().clear();
        protocol.deny_gaps.lock().unwrap().clear();

        for _ in 0..3 {
            reloaded.receive_known(None).await.unwrap();
        }
        assert_eq!(denies(&protocol), vec![(x, true), (y, true)]);
        assert!(protocol.deny_gaps.lock().unwrap().is_empty());
        assert_eq!(reloaded.owed_protocol_calls().await.unwrap(), 0);
        assert!(reloaded.cursor().seq >= k2);
        let copy = reloaded.lists_copy().await.unwrap();
        assert!(copy.deny.contains(&x) && copy.deny.contains(&y));
        reloaded.receive_known(None).await.unwrap();
        assert_eq!(denies(&protocol), vec![(x, true), (y, true)]);
    }
}

/// The restored reader's reads after a restore in place.
async fn replayed_deny_change_reads(app: &mut App) -> Result<(), AppError> {
    for _ in 0..4 {
        app.receive_known(None).await?;
    }
    Ok(())
}

/// A reader, on `store`, restored in place from an older backup, where the deny list
/// change at seq b for `x` fails and is owed, then from a newer backup, taken after b and a
/// later change c for `x`: the newer backup's cursor is past both, and the owed call is
/// carried behind it. With `denied_at_end`, b undenies and c denies again; without, b
/// denies and c undenies. The restored app, its reconcile ended, not read yet; the
/// protocol's log is cleared.
async fn restored_from_a_newer_backup(
    w: &World,
    store: &Arc<MemoryStore>,
    kinds: &Arc<KindsProtocol>,
    x: [u8; 32],
    denied_at_end: bool,
) -> App {
    let mut manager = manager_of(w).await;
    let mut reader = join_reader(w, store.clone(), kinds.clone()).await;
    reader.receive_known(None).await.unwrap();
    manager.deny(&x).await.unwrap();
    if !denied_at_end {
        manager.undeny(&x).await.unwrap();
    }
    reader.receive_known(None).await.unwrap();
    let older = reader.backup().await.unwrap();
    if denied_at_end {
        manager.undeny(&x).await.unwrap();
        manager.deny(&x).await.unwrap();
    } else {
        manager.deny(&x).await.unwrap();
        manager.undeny(&x).await.unwrap();
    }
    reader.receive_known(None).await.unwrap();
    assert_eq!(
        reader.lists_copy().await.unwrap().deny.contains(&x),
        denied_at_end
    );
    let newer = reader.backup().await.unwrap();
    drop(reader);
    let restore = async |backup: &crate::app::AppBackup| {
        App::restore(
            w.env_on(Arc::clone(store) as Arc<dyn StateStore>),
            Arc::clone(kinds) as Arc<dyn Protocol>,
            World::config(),
            backup,
        )
        .await
        .unwrap()
    };
    let mut restored = restore(&older).await;
    *kinds.sample.failing_deny.lock().unwrap() = 1;
    for _ in 0..4 {
        let _ = restored.receive_known(None).await;
        if restored.owed_protocol_calls().await.unwrap() == 1 {
            break;
        }
    }
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 1);
    drop(restored);
    kinds.log.lock().unwrap().clear();
    restore(&newer).await
}

/// After the reads of a reader restored from the newer backup: nothing owed, no deny list
/// change handed, the copy of the lists as the service has `x`, and the protocol's latest
/// deny list gap with the same.
async fn assert_behind_the_cursor_taken_as_a_gap(
    restored: &App,
    kinds: &KindsProtocol,
    x: [u8; 32],
    denied_at_end: bool,
) {
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
    let log = kinds.log.lock().unwrap().clone();
    assert!(
        !log.iter().any(|(kind, _)| *kind == "deny"),
        "the older change is handed after the newer one: {log:?}"
    );
    assert_eq!(
        restored.lists_copy().await.unwrap().deny.contains(&x),
        denied_at_end,
        "the copy of the lists; log {log:?}"
    );
    let gaps = kinds.sample.deny_gaps.lock().unwrap().clone();
    assert_eq!(
        gaps.last().map(|gap| gap.denied.contains(&x)),
        Some(denied_at_end),
        "{log:?}"
    );
}

#[tokio::test]
async fn test_deny_list_owed_undeny_behind_a_newer_backup_keeps_the_copy_denied() {
    // The owed undeny is older than the deny the newer backup's cursor is past: the copy,
    // which admission works from, still denies, and the protocol learns the list by a
    // gap, never the older change after the newer one.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let x = [7; 32];
    let mut restored = restored_from_a_newer_backup(&w, &store, &kinds, x, true).await;
    for _ in 0..4 {
        restored.receive(None).await.unwrap();
    }
    assert_behind_the_cursor_taken_as_a_gap(&restored, &kinds, x, true).await;
}

#[tokio::test]
async fn test_deny_list_owed_deny_behind_a_newer_backup_keeps_the_copy_undenied() {
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let x = [7; 32];
    let mut restored = restored_from_a_newer_backup(&w, &store, &kinds, x, false).await;
    for _ in 0..4 {
        restored.receive(None).await.unwrap();
    }
    assert_behind_the_cursor_taken_as_a_gap(&restored, &kinds, x, false).await;
}

#[tokio::test]
async fn test_deny_list_owed_change_behind_the_cursor_crash_at_each_commit_point_ends_right() {
    // A crash at each commit of the reads after the newer restore, before or after it,
    // then a restart on what the store holds: the change behind the cursor becomes the gap
    // once, and the copy and the protocol end as the service has it.
    let x = [7; 32];
    for denied_at_end in [false, true] {
        let commits = {
            let w = World::new();
            let store = Arc::new(MemoryStore::new());
            let kinds = Arc::new(KindsProtocol::default());
            let restored = restored_from_a_newer_backup(&w, &store, &kinds, x, denied_at_end).await;
            let id = restored.app_id();
            drop(restored);
            let counting = Arc::new(FaultStore::new(
                Arc::clone(&store) as Arc<dyn StateStore>,
                StoreFault::None,
            ));
            let mut app = App::load(
                w.env_on(Arc::clone(&counting) as Arc<dyn StateStore>),
                Arc::clone(&kinds) as Arc<dyn Protocol>,
                World::config(),
                id,
            )
            .await
            .unwrap();
            replayed_deny_change_reads(&mut app).await.unwrap();
            counting.commits()
        };
        assert!(commits > 2, "the reads commit {commits} times");
        for stop_after in [false, true] {
            for n in 1..=commits {
                let w = World::new();
                let store = Arc::new(MemoryStore::new());
                let kinds = Arc::new(KindsProtocol::default());
                let restored =
                    restored_from_a_newer_backup(&w, &store, &kinds, x, denied_at_end).await;
                let id = restored.app_id();
                drop(restored);
                let fault = Arc::new(FaultStore::new(
                    Arc::clone(&store) as Arc<dyn StateStore>,
                    if stop_after {
                        StoreFault::StopAfter(n)
                    } else {
                        StoreFault::StopBefore(n)
                    },
                ));
                if let Ok(mut app) = App::load(
                    w.env_on(Arc::clone(&fault) as Arc<dyn StateStore>),
                    Arc::clone(&kinds) as Arc<dyn Protocol>,
                    World::config(),
                    id,
                )
                .await
                {
                    let _ = replayed_deny_change_reads(&mut app).await;
                }
                assert!(fault.stopped(), "commit {n} of {commits} is reached");
                let mut app = App::load(
                    w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
                    Arc::clone(&kinds) as Arc<dyn Protocol>,
                    World::config(),
                    id,
                )
                .await
                .unwrap();
                replayed_deny_change_reads(&mut app)
                    .await
                    .unwrap_or_else(|e| panic!("restart after commit {n} ({stop_after}): {e}"));
                assert_behind_the_cursor_taken_as_a_gap(&app, &kinds, x, denied_at_end).await;
            }
        }
    }
}

#[tokio::test]
async fn test_deny_list_dropped_owed_change_crash_at_each_commit_point_keeps_the_copy_right() {
    // A crash at each commit of the restored reader's reads, before or after it, then a
    // restart on what the store holds: the copy of the lists and the protocol's state end
    // the same, and nothing stays owed.
    let x = [7; 32];
    for denied_at_end in [false, true] {
        let commits = {
            let w = World::new();
            let store = Arc::new(MemoryStore::new());
            let kinds = Arc::new(KindsProtocol::default());
            let (restored, _) =
                restored_over_owed_deny_change(&w, &store, &kinds, x, denied_at_end).await;
            let id = restored.app_id();
            drop(restored);
            let counting = Arc::new(FaultStore::new(
                Arc::clone(&store) as Arc<dyn StateStore>,
                StoreFault::None,
            ));
            let mut app = App::load(
                w.env_on(Arc::clone(&counting) as Arc<dyn StateStore>),
                Arc::clone(&kinds) as Arc<dyn Protocol>,
                World::config(),
                id,
            )
            .await
            .unwrap();
            replayed_deny_change_reads(&mut app).await.unwrap();
            counting.commits()
        };
        assert!(commits > 2, "the reads commit {commits} times");
        for stop_after in [false, true] {
            for n in 1..=commits {
                let w = World::new();
                let store = Arc::new(MemoryStore::new());
                let kinds = Arc::new(KindsProtocol::default());
                let (restored, seq) =
                    restored_over_owed_deny_change(&w, &store, &kinds, x, denied_at_end).await;
                let id = restored.app_id();
                drop(restored);
                let fault = Arc::new(FaultStore::new(
                    Arc::clone(&store) as Arc<dyn StateStore>,
                    if stop_after {
                        StoreFault::StopAfter(n)
                    } else {
                        StoreFault::StopBefore(n)
                    },
                ));
                if let Ok(mut app) = App::load(
                    w.env_on(Arc::clone(&fault) as Arc<dyn StateStore>),
                    Arc::clone(&kinds) as Arc<dyn Protocol>,
                    World::config(),
                    id,
                )
                .await
                {
                    let _ = replayed_deny_change_reads(&mut app).await;
                }
                assert!(fault.stopped(), "commit {n} of {commits} is reached");
                let mut app = App::load(
                    w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
                    Arc::clone(&kinds) as Arc<dyn Protocol>,
                    World::config(),
                    id,
                )
                .await
                .unwrap();
                replayed_deny_change_reads(&mut app)
                    .await
                    .unwrap_or_else(|e| panic!("restart after commit {n} ({stop_after}): {e}"));
                assert_replayed_deny_change_taken(&app, &kinds, x, seq, denied_at_end).await;
            }
        }
    }
}

/// A reader that owes a missed-entries call past its backup's cursor, after a deny list
/// change it was handed, restored in place from that backup and then following `changes`
/// key changes in place, read after each; the first `failing_deny` deny list changes its
/// protocol is handed after the restore fail. The protocol's log since the restore.
async fn owed_across_a_restore_and_key_changes(
    changes: u64,
    failing_deny: u32,
) -> Vec<(&'static str, u64)> {
    let w = World::new();
    let router = super::providers::Router::of(&w);
    let mut manager = manager_of(&w).await;
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let request = w
        .signer
        .approve(
            &app_keys("reader"),
            &AppSpec::new(&["sample-a"]).with_permissions(&[Permission::ListsRead]),
        )
        .unwrap();
    let mut reader = App::join(
        router.env(&w, Arc::clone(&store) as Arc<dyn StateStore>),
        Arc::clone(&kinds) as Arc<dyn Protocol>,
        World::config(),
        request,
    )
    .await
    .unwrap();
    reader.receive_known(None).await.unwrap();
    let backup = reader.backup().await.unwrap();
    manager.deny(&[7; 32]).await.unwrap();
    let now = w.clock.now_ms();
    w.dispatch.push_missed(2, now, now);
    *kinds.sample.failing.lock().unwrap() = 1;
    reader.receive_known(None).await.unwrap();
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
    drop(reader);
    kinds.log.lock().unwrap().clear();
    let mut restored = App::restore(
        router.env(&w, Arc::clone(&store) as Arc<dyn StateStore>),
        Arc::clone(&kinds) as Arc<dyn Protocol>,
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    *kinds.sample.failing_deny.lock().unwrap() = failing_deny;
    let mut dispatch = Arc::clone(&w.dispatch);
    for n in 0..changes {
        let generation = n + 2;
        let key = ed25519_dalek::SigningKey::from_bytes(&seed(&format!("service/change/{n}")));
        let changed = dispatch.change_key_into(key.to_bytes());
        router.add(crate::testing::DISPATCH_ORIGIN, &changed);
        super::providers::publish_at(
            &w,
            &changed,
            Inbox::new(
                crate::testing::DISPATCH_ORIGIN,
                key.verifying_key().to_bytes(),
            ),
            generation,
            None,
        );
        dispatch = changed;
        for _ in 0..3 {
            let _ = restored.receive_known(None).await;
        }
        assert_eq!(restored.cursor().generation, generation);
    }
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
    kinds.log.lock().unwrap().clone()
}

#[tokio::test]
async fn test_deny_list_owed_calls_keep_feed_order_across_a_restore_and_a_key_change() {
    // A key change in place continues the sequence: the call carried past the backup's
    // cursor still waits for the feed to reach its item at the next generation. The
    // restore's deny list gap, at the backup's cursor, goes before both.
    let log = owed_across_a_restore_and_key_changes(1, 0).await;
    assert_eq!(
        log.iter().map(|e| e.0).collect::<Vec<_>>(),
        ["gap", "deny", "missed"]
    );
    assert!(log.windows(2).all(|pair| pair[0].1 < pair[1].1), "{log:?}");
}

#[tokio::test]
async fn test_deny_list_owed_calls_keep_feed_order_across_a_restore_and_two_key_changes() {
    let log = owed_across_a_restore_and_key_changes(2, 0).await;
    assert_eq!(
        log.iter().map(|e| e.0).collect::<Vec<_>>(),
        ["gap", "deny", "missed"]
    );
    assert!(log.windows(2).all(|pair| pair[0].1 < pair[1].1), "{log:?}");
}

#[tokio::test]
async fn test_deny_list_owed_calls_of_two_generations_are_made_in_feed_order() {
    // The deny list change fails at the next generation and is owed there, before the call
    // carried from the earlier one: the queue makes them in feed order, not by generation.
    let log = owed_across_a_restore_and_key_changes(1, 1).await;
    assert_eq!(
        log.iter().map(|e| e.0).collect::<Vec<_>>(),
        ["gap", "deny", "missed"]
    );
    assert!(log.windows(2).all(|pair| pair[0].1 < pair[1].1), "{log:?}");
}

#[tokio::test]
async fn test_deny_list_owed_call_of_a_generation_not_followed_yet_waits() {
    // A call keyed at a generation past the newest identity.json the app holds, as a
    // restore in place may carry from a store that went further: its sequence isn't known
    // yet, so it isn't taken as behind the cursor and made early; it waits, and the feed
    // is read on meanwhile.
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let mut reader = join_reader(&w, store.clone(), kinds.clone()).await;
    reader.receive(None).await.unwrap();
    assert!(reader.cursor().seq > 1);
    // The join's gap is told by that first read.
    kinds.log.lock().unwrap().clear();
    let call = crate::app::feed::OwedCall::from(crate::app::MissedEntries {
        read_at_ms: 6,
        seq: 1,
        entries: 1,
        accepted_from_ms: 5,
        accepted_until_ms: 6,
    });
    let mut tx = reader.tx().unwrap();
    tx.put(
        &crate::app::state::key::owed(5, 1),
        &(crate::app::feed::Owed {
            to: vec!["sample".into()],
            call,
        }),
    )
    .unwrap();
    reader.commit(tx).await.unwrap();
    manager.deny(&[3; 32]).await.unwrap();
    let read = reader.receive(None).await.unwrap();
    assert!(!read.stopped);
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
    let log = kinds.log.lock().unwrap().clone();
    assert_eq!(log.len(), 1, "{log:?}");
    assert_eq!(log[0].0, "deny");
    assert!(reader.lists_copy().await.unwrap().deny.contains(&[3; 32]));
}

/// A reader restored from `backup` into a store of its own, with `protocol`, read twice.
async fn restored_reader(
    w: &World,
    backup: &crate::app::AppBackup,
    protocol: Arc<SampleProtocol>,
) -> App {
    let mut restored = restore_fresh(w, protocol, backup).await.unwrap();
    for _ in 0..2 {
        let _ = restored.receive_known(None).await;
    }
    restored
}

/// Whether `protocol` learned that `pubky` is denied: by the change, or by a gap's list.
fn learned_denied(protocol: &SampleProtocol, pubky: [u8; 32]) -> bool {
    denies(protocol).contains(&(pubky, true))
        || protocol
            .deny_gaps
            .lock()
            .unwrap()
            .iter()
            .any(|gap| gap.denied.contains(&pubky))
}

#[tokio::test]
async fn test_deny_list_change_by_a_writer_revoked_since_is_not_lost() {
    // A genuine change by a manager revoked since: a restored reader holds no certificate
    // of it and the directory no longer lists it, so the change can't be verified. The
    // protocol still learns the pubky is denied, by the change or by a gap.
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let mut reader = join_holding(&w, "reader", &[Permission::ListsRead]).await;
    reader.receive(None).await.unwrap();
    let backup = reader.backup().await.unwrap();
    let x = [7; 32];
    manager.deny(&x).await.unwrap();
    w.dispatch.revoke(manager.app_id()).unwrap();
    let protocol = Arc::new(SampleProtocol::default());
    let restored = restored_reader(&w, &backup, Arc::clone(&protocol)).await;
    assert!(
        restored.lists_copy().await.unwrap().deny.contains(&x),
        "the copy lacks it"
    );
    assert!(
        learned_denied(&protocol, x),
        "denies {:?}, gaps {:?}",
        denies(&protocol),
        protocol.deny_gaps.lock().unwrap()
    );
}

#[tokio::test]
async fn test_deny_list_change_by_a_writer_given_lists_manage_by_a_renewal_is_handed() {
    // The reader holds the writer's earlier certificate, without `lists.manage`. The renewed
    // app delivers its record before it changes the lists, and the feed shows that record
    // (Dispatch wire 6.2, 7.5): the reader holds the certificate when the change comes, and
    // hands the change over, with no gap.
    let w = World::new();
    let protocol = Arc::new(SampleProtocol::default());
    let mut reader = join_reader(&w, Arc::new(MemoryStore::new()), protocol.clone()).await;
    let mut manager = join_holding(&w, "manager", &[Permission::ListsRead]).await;
    reader.receive_known(None).await.unwrap();
    let held = crate::app::writer_certs::writer_certs_held_cached(
        &reader.reader(),
        &reader.state.meta,
        &reader.state.cert,
        reader.kept_renewal(),
        &reader.state.checked,
        &manager.app_id(),
        &mut crate::app::writer_certs::WriterCertCache::default(),
    )
    .await
    .unwrap();
    assert!(!held.is_empty(), "the certificate before the renewal");
    assert!(
        !held
            .iter()
            .any(|cert| cert.has_permission(Permission::ListsManage))
    );
    renew_with(
        &w,
        &mut manager,
        &[Permission::ListsRead, Permission::ListsManage],
    )
    .await;
    protocol.deny_gaps.lock().unwrap().clear();
    let x = [7; 32];
    manager.deny(&x).await.unwrap();
    reader.receive_known(None).await.unwrap();
    assert_eq!(denies(&protocol), [(x, true)]);
    manager.undeny(&x).await.unwrap();
    reader.receive_known(None).await.unwrap();
    assert_eq!(denies(&protocol), [(x, true), (x, false)]);
    assert!(protocol.deny_gaps.lock().unwrap().is_empty());
    assert!(!reader.lists_copy().await.unwrap().deny.contains(&x));
}

#[tokio::test]
async fn test_deny_list_change_whose_writer_lookup_fails_is_not_lost() {
    // The one directory read for an unknown writer fails for now: the change isn't lost.
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let store = Arc::new(MemoryStore::new());
    let protocol = Arc::new(SampleProtocol::default());
    let mut reader = join_reader(&w, store.clone(), protocol.clone()).await;
    reader.receive(None).await.unwrap();
    let x = [7; 32];
    manager.deny(&x).await.unwrap();
    // The reader holds no certificate of the manager.
    let ns = crate::store::client_namespace(&reader.app_id());
    let mut batch = crate::store::WriteBatch::new();
    batch.delete_prefix(&ns, b"ocert/".to_vec()).unwrap();
    store.commit(batch).unwrap();
    drop(reader);
    let mut reader = App::load(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        Arc::clone(&protocol) as Arc<dyn Protocol>,
        World::config(),
        app_keys("reader").app_id_bytes(),
    )
    .await
    .unwrap();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/directory".into(),
        after: 0,
    });
    let mut errors = Vec::new();
    for _ in 0..3 {
        if let Err(error) = reader.receive(None).await {
            errors.push(error.to_string());
        }
    }
    assert!(
        learned_denied(&protocol, x),
        "denies {:?}, errors {errors:?}, copy {:?}",
        denies(&protocol),
        reader.lists_copy().await.unwrap().deny
    );
}

/// A reader owing a deny list change for `x` not checked yet: it holds no certificate of
/// the manager, and the directory read for it failed. With its protocol.
pub(super) async fn reader_owing_an_unchecked_deny_change(
    w: &World,
    x: [u8; 32],
) -> (App, Arc<SampleProtocol>) {
    let mut manager = manager_of(w).await;
    let store = Arc::new(MemoryStore::new());
    let protocol = Arc::new(SampleProtocol::default());
    let mut reader = join_reader(w, store.clone(), protocol.clone()).await;
    reader.receive_known(None).await.unwrap();
    manager.deny(&x).await.unwrap();
    let ns = crate::store::client_namespace(&reader.app_id());
    let mut batch = crate::store::WriteBatch::new();
    batch.delete_prefix(&ns, b"ocert/".to_vec()).unwrap();
    store.commit(batch).unwrap();
    drop(reader);
    let mut reader = App::load(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        Arc::clone(&protocol) as Arc<dyn Protocol>,
        World::config(),
        app_keys("reader").app_id_bytes(),
    )
    .await
    .unwrap();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/directory".into(),
        after: 0,
    });
    let _ = reader.receive_known(None).await;
    let owed = reader
        .reader()
        .scan::<crate::app::feed::Owed>(crate::app::state::key::OWED_PREFIX)
        .await
        .unwrap();
    assert!(
        matches!(
            owed.as_slice(),
            [(
                _,
                crate::app::feed::Owed {
                    call: crate::app::feed::OwedCall::DenyUnverified { .. },
                    ..
                }
            )]
        ),
        "{owed:?}"
    );
    // The join's own gap was told by the first read.
    protocol.deny_gaps.lock().unwrap().clear();
    (reader, protocol)
}

/// The reader's owed deny list change not checked yet, rewritten by `edit`, then a read:
/// it fails closed, as a corrupt store, and nothing is handed, applied or dropped.
async fn assert_edited_unchecked_deny_change_fails_closed(
    edit: impl FnOnce(&mut crate::app::feed::OwedCall),
) {
    let w = World::new();
    let x = [7; 32];
    let (mut reader, protocol) = reader_owing_an_unchecked_deny_change(&w, x).await;
    let owed = reader
        .reader()
        .scan::<crate::app::feed::Owed>(crate::app::state::key::OWED_PREFIX)
        .await
        .unwrap();
    let [(rest, mut call)] = <[_; 1]>::try_from(owed).unwrap();
    edit(&mut call.call);
    let mut tx = reader.tx().unwrap();
    tx.put(
        &format!("{}{rest}", crate::app::state::key::OWED_PREFIX),
        &call,
    )
    .unwrap();
    reader.commit(tx).await.unwrap();
    let read = reader.receive_known(None).await;
    assert!(
        matches!(
            read,
            Err(AppError::Store(crate::error::StoreError::Corrupt))
        ),
        "{read:?}"
    );
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
    assert!(denies(&protocol).is_empty());
    assert!(!reader.lists_copy().await.unwrap().deny.contains(&[8; 32]));
}

#[tokio::test]
async fn test_deny_list_owed_change_whose_operation_does_not_parse_fails_closed() {
    assert_edited_unchecked_deny_change_fails_closed(|call| {
        if let crate::app::feed::OwedCall::DenyUnverified { op, .. } = call {
            op.body = "not an operation".into();
        }
    })
    .await;
}

#[tokio::test]
async fn test_deny_list_owed_change_other_than_its_operation_fails_closed() {
    // The change kept beside the operation names another pubky than the operation does.
    assert_edited_unchecked_deny_change_fails_closed(|call| {
        if let crate::app::feed::OwedCall::DenyUnverified { pubky, .. } = call {
            *pubky = [8; 32];
        }
    })
    .await;
}

#[tokio::test]
async fn test_app_owed_call_whose_key_names_no_position_fails_closed() {
    // Every owed call is keyed by its feed position; one whose key names none has no place
    // in feed order: the read fails as on a corrupt store, and the call is neither made
    // nor dropped.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.receive(None).await.unwrap();
    let call = crate::app::feed::OwedCall::from(crate::app::MissedEntries {
        read_at_ms: 6,
        seq: 1,
        entries: 1,
        accepted_from_ms: 5,
        accepted_until_ms: 6,
    });
    let mut tx = app.tx().unwrap();
    tx.put(
        &format!("{}not-a-position", crate::app::state::key::OWED_PREFIX),
        &crate::app::feed::Owed {
            to: vec!["sample".into()],
            call,
        },
    )
    .unwrap();
    app.commit(tx).await.unwrap();
    let read = app.receive(None).await;
    assert!(
        matches!(
            read,
            Err(AppError::Store(crate::error::StoreError::Corrupt))
        ),
        "{read:?}"
    );
    assert!(w.protocol.missed.lock().unwrap().is_empty());
    assert_eq!(app.owed_protocol_calls().await.unwrap(), 1);
}

#[tokio::test]
async fn test_deny_list_gap_waits_no_longer_than_the_lists_refresh() {
    // A gap is told with the lists read after it. While the copy of the lists waits out
    // its day after one too large for a commit, the read stays held, the feed unread.
    let w = World::new();
    w.dispatch.set_retention(Some(crate::testing::Retention {
        checkpoint_behind: 3,
        ..crate::testing::Retention::default()
    }));
    let mut wallet = join_with(
        &w,
        "wallet",
        &[Permission::ListsRead, Permission::ListsManage],
        Arc::new(MemoryStore::new()),
        Arc::new(SampleProtocol::default()) as Arc<dyn Protocol>,
    )
    .await;
    wallet.receive_known(None).await.unwrap();
    let backup = wallet.backup().await.unwrap();
    for i in 1..=5u8 {
        wallet.deny(&[i; 32]).await.unwrap();
    }
    w.note(wallet.app_id(), "past");
    wallet.receive_known(None).await.unwrap();
    wallet.deny(&[0xee; 32]).await.unwrap();
    assert!(w.dispatch.retained().1 > 0, "nothing dropped");
    drop(wallet);
    let store = Arc::new(MemoryStore::new());
    let protocol = Arc::new(SampleProtocol::default());
    let mut restored = App::restore(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        Arc::clone(&protocol) as Arc<dyn Protocol>,
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    // The copy of the lists was refused as too large just now.
    let ns = crate::store::client_namespace(&restored.app_id());
    let mut batch = crate::store::WriteBatch::new();
    batch
        .put(
            &ns,
            b"lc/too_large".to_vec(),
            crate::app::state::encode(&w.clock.now_ms()).unwrap(),
        )
        .unwrap();
    store.commit(batch).unwrap();
    let after_note = w.note(restored.app_id(), "after the gap").0;
    let mut stopped = 0;
    for _ in 0..5 {
        if restored.receive_known(None).await.unwrap().stopped {
            stopped += 1;
        }
    }
    let received: Vec<u64> = protocol
        .received
        .lock()
        .unwrap()
        .iter()
        .map(|(seq, _, _)| *seq)
        .collect();
    assert!(
        received.contains(&after_note),
        "{stopped} of 5 reads stopped, received {received:?}, gaps {:?}",
        protocol.deny_gaps.lock().unwrap()
    );
}

/// The Dispatch signs a checkpoint at the newest chain item whenever it can.
const CHECKPOINTS_AT_THE_HEAD: crate::testing::Retention = crate::testing::Retention {
    checkpoint_behind: 1,
    cursor_hold_ms: 30 * 24 * 60 * 60 * 1000,
    at_head: true,
    per_request: 1_000,
};

/// Two times the 30 days a cursor holds the chain, with a deny list change after each: the
/// Dispatch lets go of everything before. The two pubkys denied.
async fn deny_after_a_long_time_away(w: &World, manager: &mut App) -> [[u8; 32]; 2] {
    let denied = [[0xd0; 32], [0xd1; 32]];
    for pubky in &denied {
        w.clock.advance_ms(31 * 24 * 60 * 60 * 1000);
        manager.receive(None).await.unwrap();
        manager.deny(pubky).await.unwrap();
    }
    denied
}

/// Load the app and read three times, twice: the last read goes on, and what comes after is
/// handed over.
async fn assert_reads_go_on(
    w: &World,
    me: [u8; 16],
    store: Arc<MemoryStore>,
    protocol: &Arc<KindsProtocol>,
) -> App {
    let mut loaded = None;
    for load in 1..=2 {
        drop(loaded.take());
        let mut app = App::load(
            w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
            Arc::clone(protocol) as Arc<dyn Protocol>,
            World::config(),
            me,
        )
        .await
        .unwrap();
        let later = w.note(me, "later").0;
        app.receive_known(None).await.unwrap();
        app.receive_known(None).await.unwrap();
        let report = app.receive_known(None).await.unwrap();
        let log = protocol.log.lock().unwrap().clone();
        assert!(!report.stopped, "load {load}: {report:?}, log {log:?}");
        assert!(
            log.contains(&("message", later)),
            "load {load}: {later} in {log:?}"
        );
        loaded = Some(app);
    }
    loaded.unwrap()
}

/// A reader away until the Dispatch let go of the chain past `change`, which its protocol
/// took while an entry before it, `held`, still held the cursor. Its app isn't loaded.
struct AwayPastAHeldEntry {
    w: World,
    kinds: Arc<KindsProtocol>,
    reader: [u8; 16],
    held: u64,
    change: u64,
    denied: [[u8; 32]; 2],
}

async fn away_past_a_held_entry(store: Arc<MemoryStore>) -> AwayPastAHeldEntry {
    let w = World::new();
    w.dispatch.set_retention(Some(CHECKPOINTS_AT_THE_HEAD));
    let mut manager = manager_of(&w).await;
    let kinds = Arc::new(KindsProtocol::default());
    let mut reader = join_with(
        &w,
        "reader",
        &[Permission::ListsRead, Permission::ReplyAdd],
        store,
        Arc::clone(&kinds) as Arc<dyn Protocol>,
    )
    .await;
    reader.receive(None).await.unwrap();
    *kinds.retries.lock().unwrap() = 1;
    let held = w.note(reader.app_id(), "held").0;
    manager.deny(&[7; 32]).await.unwrap();
    let change = w.dispatch.seq();
    reader.receive_known(None).await.unwrap();
    assert_eq!(*kinds.retries.lock().unwrap(), 0, "held by the protocol");
    assert!(reader.cursor().seq < held, "the entry isn't held");
    assert!(kinds.log.lock().unwrap().contains(&("deny", change)));
    let denied = deny_after_a_long_time_away(&w, &mut manager).await;
    assert!(w.dispatch.retained().1 >= change, "nothing dropped");
    AwayPastAHeldEntry {
        reader: reader.app_id(),
        w,
        kinds,
        held,
        change,
        denied,
    }
}

#[tokio::test]
async fn test_deny_list_gap_past_a_held_entry_is_told_and_the_read_goes_on() {
    // An entry held at the cursor while the protocol took a deny list change after it. Then
    // the app is away until the Dispatch let go of the chain past that change: the listing
    // and the deny list gap it owes are both made, and the reads go on (Dispatch spec 8.3).
    let store = Arc::new(MemoryStore::new());
    let away = away_past_a_held_entry(Arc::clone(&store)).await;
    let reader = assert_reads_go_on(&away.w, away.reader, store, &away.kinds).await;
    assert!(reader.chain_gap());
    assert!(reader.cursor().seq > away.change);
    assert!(!reader.listing_owed().await.unwrap());
    let log = away.kinds.log.lock().unwrap().clone();
    let held = ("message", away.held);
    assert_eq!(log.iter().filter(|taken| **taken == held).count(), 1);
    let gaps = away.kinds.sample.deny_gaps.lock().unwrap().clone();
    let gap = gaps.last().unwrap();
    assert_eq!(gap.seq, away.change, "{gaps:?}");
    assert!(
        away.denied.iter().all(|pubky| gap.denied.contains(pubky)),
        "{gaps:?}"
    );
}

#[tokio::test]
async fn test_deny_list_gap_past_a_held_entry_resumes_after_a_crash_at_each_commit() {
    // The listing and the gap are owed in one commit, and made in others: wherever the
    // store stops, the next load goes on to the feed's end.
    async fn read(away: &AwayPastAHeldEntry, store: Arc<dyn StateStore>) -> Result<(), AppError> {
        let mut app = App::load(
            away.w.env_on(store),
            Arc::clone(&away.kinds) as Arc<dyn Protocol>,
            World::config(),
            away.reader,
        )
        .await?;
        for _ in 0..3 {
            app.receive_known(None).await?;
        }
        Ok(())
    }
    let inner = Arc::new(MemoryStore::new());
    let away = away_past_a_held_entry(Arc::clone(&inner)).await;
    let counting = Arc::new(FaultStore::new(
        inner as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    read(&away, Arc::clone(&counting) as Arc<dyn StateStore>)
        .await
        .unwrap();
    let commits = counting.commits();
    assert!(commits > 3, "the reads commit {commits} times");
    for n in 1..=commits {
        for stop_after in [false, true] {
            let store = Arc::new(MemoryStore::new());
            let away = away_past_a_held_entry(Arc::clone(&store)).await;
            let faulty = Arc::new(FaultStore::new(
                Arc::clone(&store) as Arc<dyn StateStore>,
                if stop_after {
                    StoreFault::StopAfter(n)
                } else {
                    StoreFault::StopBefore(n)
                },
            ));
            let _ = read(&away, Arc::clone(&faulty) as Arc<dyn StateStore>).await;
            assert!(faulty.stopped(), "commit {n} of {commits} is reached");
            let reader = assert_reads_go_on(&away.w, away.reader, store, &away.kinds).await;
            assert!(!reader.listing_owed().await.unwrap(), "commit {n}");
            let log = away.kinds.log.lock().unwrap().clone();
            assert!(log.contains(&("message", away.held)), "commit {n}: {log:?}");
            let gaps = away.kinds.sample.deny_gaps.lock().unwrap().clone();
            let gap = gaps.last().unwrap();
            assert!(
                away.denied.iter().all(|pubky| gap.denied.contains(pubky)),
                "commit {n}: {gaps:?}"
            );
        }
    }
}

#[tokio::test]
async fn test_deny_list_gap_past_a_call_the_protocol_failed_is_told_and_the_read_goes_on() {
    // A read stopped at a call its protocol failed, on a page whose chain is verified past
    // it. After the time away the call is taken, and the items after it are gone: the gap
    // is told after the last thing the protocol took, and the reads go on.
    let w = World::new();
    w.dispatch.set_retention(Some(CHECKPOINTS_AT_THE_HEAD));
    let mut manager = manager_of(&w).await;
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let mut reader = join_with(
        &w,
        "reader",
        &[Permission::ListsRead, Permission::ReplyAdd],
        Arc::clone(&store),
        Arc::clone(&kinds) as Arc<dyn Protocol>,
    )
    .await;
    reader.receive(None).await.unwrap();
    *kinds.sample.failing.lock().unwrap() = 1;
    let now = w.clock.now_ms();
    let missed = w.dispatch.push_missed(1, now, now);
    manager.deny(&[7; 32]).await.unwrap();
    let change = w.dispatch.seq();
    reader.receive(None).await.unwrap();
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
    let me = reader.app_id();
    drop(reader);
    let denied = deny_after_a_long_time_away(&w, &mut manager).await;
    assert!(w.dispatch.retained().1 >= change, "nothing dropped");
    assert_reads_go_on(&w, me, store, &kinds).await;
    let log = kinds.log.lock().unwrap().clone();
    assert!(!log.contains(&("deny", change)), "{log:?}");
    let call = log.iter().position(|taken| *taken == ("missed", missed));
    let told = log.iter().rposition(|(kind, _)| *kind == "gap");
    assert!(call.is_some() && call < told, "{log:?}");
    let gap = kinds.sample.deny_gaps.lock().unwrap().last().cloned();
    let gap = gap.unwrap();
    assert_eq!(gap.seq, missed, "{gap:?}");
    assert!(denied.iter().all(|pubky| gap.denied.contains(pubky)));
}

#[tokio::test]
async fn test_deny_list_changes_before_the_checkpoint_of_a_gap_arent_told_after_it() {
    // The Dispatch dropped the oldest stubs only, and still shows later ones that lie before
    // the checkpoint the app went on from. Nothing links them to what the app verified, and
    // the gap's list is newer: none is told after it, at the read that follows it either.
    let w = World::new();
    w.dispatch.set_retention(Some(crate::testing::Retention {
        per_request: 5,
        ..CHECKPOINTS_AT_THE_HEAD
    }));
    let mut manager = manager_of(&w).await;
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let mut reader = join_with(
        &w,
        "reader",
        &[Permission::ListsRead, Permission::ReplyAdd],
        Arc::clone(&store),
        Arc::clone(&kinds) as Arc<dyn Protocol>,
    )
    .await;
    reader.receive(None).await.unwrap();
    let from = reader.cursor().seq;
    let me = reader.app_id();
    drop(reader);
    for n in 0..60 {
        manager.deny(&[n; 32]).await.unwrap();
    }
    let changes = w.dispatch.seq();
    w.clock.advance_ms(31 * 24 * 60 * 60 * 1000);
    manager.receive(None).await.unwrap();
    manager.receive(None).await.unwrap();
    let (checkpoint, dropped) = w.dispatch.retained();
    let checkpoint = checkpoint.unwrap().seq;
    assert!(from < dropped, "nothing dropped");
    assert!(dropped < changes && changes <= checkpoint, "all dropped");
    w.dispatch.set_retention(None);
    kinds.log.lock().unwrap().clear();
    let reader = assert_reads_go_on(&w, me, store, &kinds).await;
    assert!(reader.chain_gap());
    let log = kinds.log.lock().unwrap().clone();
    assert!(log.iter().any(|(kind, _)| *kind == "gap"), "{log:?}");
    assert!(
        !log.iter()
            .any(|(kind, seq)| *kind == "deny" && *seq < checkpoint),
        "told after the gap: {log:?}"
    );
}

#[tokio::test]
async fn test_deny_list_gap_told_after_an_older_owed_change() {
    // A deny list change owed from before a gap, behind the cursor, as a provider loss
    // leaves it once the cursor follows the next sequence (the loss notes the gap whatever
    // is owed): the gap's list is the newer state, so the older change is never handed
    // after it. Behind the cursor, it is covered by the gap and not handed at all.
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let mut reader = join_reader(&w, store.clone(), kinds.clone()).await;
    let a = [7; 32];
    manager.deny(&a).await.unwrap();
    reader.receive(None).await.unwrap();
    let put_at = denies(&kinds.sample)[0];
    let change = kinds.sample.denies.lock().unwrap()[0].clone();
    assert_eq!(put_at, (a, true));
    manager.undeny(&a).await.unwrap();
    reader.receive(None).await.unwrap();
    let through = reader.cursor();
    drop(reader);
    kinds.log.lock().unwrap().clear();
    // The deny owed, and a gap after the undeny noted, in the store.
    let ns = crate::store::client_namespace(&app_keys("reader").app_id_bytes());
    let owed = crate::app::feed::OwedCall::Deny {
        generation: change.generation,
        seq: change.seq,
        pubky: a,
        added: true,
        at_ms: change.at_ms,
    };
    let mut batch = crate::store::WriteBatch::new();
    batch
        .put(
            &ns,
            crate::app::state::key::owed(change.generation, change.seq).into_bytes(),
            crate::app::state::encode(
                &(crate::app::feed::Owed {
                    to: vec!["sample".into()],
                    call: owed,
                }),
            )
            .unwrap(),
        )
        .unwrap();
    batch
        .put(
            &ns,
            crate::app::feed::DENY_GAP.as_bytes().to_vec(),
            crate::app::state::encode(&json!({
                "generation": through.generation,
                "seq": through.seq,
                "to": ["sample"],
            }))
            .unwrap(),
        )
        .unwrap();
    batch
        .delete(&ns, crate::app::admission::LISTS_AT.as_bytes().to_vec())
        .unwrap();
    store.commit(batch).unwrap();
    let mut reader = App::load(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        Arc::clone(&kinds) as Arc<dyn Protocol>,
        World::config(),
        app_keys("reader").app_id_bytes(),
    )
    .await
    .unwrap();
    reader.receive(None).await.unwrap();
    let log = kinds.log.lock().unwrap().clone();
    assert_eq!(log, [("gap", through.seq)]);
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 0);
    assert!(!reader.lists_copy().await.unwrap().deny.contains(&a));
}

#[tokio::test]
async fn test_deny_list_upload_past_a_held_entry_is_a_gap_once() {
    // A note held for several reads, then another app's upload that added to the lists, and
    // copies of the lists too large to keep: the reads that meet the upload again past the
    // held note don't note its gap again, so the read goes on past it (Dispatch spec 8.3,
    // Dispatch wire 7.4.14).
    let w = World::new();
    let kinds = Arc::new(KindsProtocol::default());
    let store = Arc::new(FaultStore::new(
        Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    let mut reader = join_on(
        &w,
        "reader",
        &[Permission::ListsRead, Permission::ReplyAdd],
        Arc::clone(&store) as Arc<dyn StateStore>,
        Arc::clone(&kinds) as Arc<dyn Protocol>,
    )
    .await;
    reader.receive(None).await.unwrap();
    *kinds.retries.lock().unwrap() = 5;
    w.note(reader.app_id(), "held");
    let changes = pubky_dispatch_core::recovery::UploadChanges {
        lists: true,
        ..Default::default()
    };
    w.dispatch
        .chain_upload(app_keys("phone").app_id_bytes(), changes.to_value())
        .unwrap();
    store.refuse_puts_as_too_large(Some(crate::app::admission::LIST_POSITION.as_bytes()));
    let gaps = |kinds: &KindsProtocol| {
        kinds
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|(kind, _)| *kind == "gap")
            .count()
    };
    let before = gaps(&kinds);
    for _ in 0..4 {
        reader.receive(None).await.unwrap();
    }
    assert_eq!(gaps(&kinds) - before, 1, "{:?}", kinds.log.lock().unwrap());
}

#[tokio::test]
async fn test_deny_list_owed_call_past_a_held_entry_keeps_the_entry() {
    // A note held for two reads, then a missed item whose call fails once: the call is owed
    // past the held note. The note is still handed once the protocol takes it, the cursor
    // never passing it before.
    let w = World::new();
    let kinds = Arc::new(KindsProtocol::default());
    let mut reader = join_with(
        &w,
        "reader",
        &[Permission::ListsRead, Permission::ReplyAdd],
        Arc::new(MemoryStore::new()),
        Arc::clone(&kinds) as Arc<dyn Protocol>,
    )
    .await;
    reader.receive_known(None).await.unwrap();
    *kinds.retries.lock().unwrap() = 2;
    let note = w.note(reader.app_id(), "held").0;
    let now = w.clock.now_ms();
    let missed = w.dispatch.push_missed(2, now, now);
    *kinds.sample.failing.lock().unwrap() = 1;
    for _ in 0..6 {
        let _ = reader.receive_known(None).await;
    }
    let log = kinds.log.lock().unwrap().clone();
    assert!(
        log.contains(&("message", note)),
        "note {note}, missed {missed}, cursor {:?}, log {log:?}",
        reader.cursor()
    );
}

/// An app restored behind a checkpoint, with its protocol, the deny list gap that leaves
/// noted and its list not yet read.
pub(super) async fn restored_before_a_deny_list_gap() -> (World, App, Arc<SampleProtocol>) {
    let w = World::new();
    w.dispatch.set_retention(Some(crate::testing::Retention {
        checkpoint_behind: 3,
        ..crate::testing::Retention::default()
    }));
    let mut wallet = join_with(
        &w,
        "wallet",
        &[Permission::ListsRead, Permission::ListsManage],
        Arc::new(MemoryStore::new()),
        Arc::new(SampleProtocol::default()) as Arc<dyn Protocol>,
    )
    .await;
    wallet.receive_known(None).await.unwrap();
    let backup = wallet.backup().await.unwrap();
    for i in 1..=5u8 {
        wallet.deny(&[i; 32]).await.unwrap();
    }
    w.note(wallet.app_id(), "past");
    wallet.receive_known(None).await.unwrap();
    wallet.deny(&[0xee; 32]).await.unwrap();
    assert!(w.dispatch.retained().1 > 0, "nothing dropped");
    drop(wallet);
    let protocol = Arc::new(SampleProtocol::default());
    let mut restored = App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        Arc::clone(&protocol) as Arc<dyn Protocol>,
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    // The first read meets the gap and notes it; the next reads the lists for it.
    let _ = restored.receive_known(None).await;
    (w, restored, protocol)
}

#[tokio::test]
async fn test_deny_list_gap_answered_unavailable_waits_for_the_list() {
    // The lists read for a gap answered `503 unavailable` for now: the gap waits for an
    // answer that gives the list, rather than going without it.
    let (w, mut restored, protocol) = restored_before_a_deny_list_gap().await;
    w.dispatch.fail_next(Fault::Error {
        path: "/allow".into(),
        code: ErrorCode::Unavailable,
        current: serde_json::Value::Null,
    });
    for _ in 0..3 {
        let _ = restored.receive(None).await;
    }
    // The restore's gap, then the checkpoint's, which waited for a list.
    let gaps = protocol.deny_gaps.lock().unwrap().clone();
    assert_eq!(gaps.len(), 2, "{gaps:?}");
    for gap in &gaps {
        assert!(gap.list_read, "{gaps:?}");
        assert!(gap.denied.contains(&[1; 32]), "{gaps:?}");
    }
}

#[tokio::test]
async fn test_deny_list_gap_unknown_code_waits_or_is_told_by_its_status() {
    // The lists read for a gap answered with a code the app doesn't know: one that asks to
    // try again later makes the gap wait, and any other doesn't stall the feed; the gap is
    // told without the list, then with it once it reads (Dispatch wire 7.6).
    for (status, waits) in [(403, false), (408, true), (429, true), (503, true)] {
        let (w, mut restored, protocol) = restored_before_a_deny_list_gap().await;
        w.dispatch.fail_next(Fault::UnknownCode {
            path: "/allow".into(),
            status,
            code: "teapot".into(),
            retry_after: None,
        });
        for _ in 0..3 {
            restored.receive(None).await.unwrap();
        }
        let gaps = protocol.deny_gaps.lock().unwrap().clone();
        assert_eq!(
            gaps.iter().any(|gap| !gap.list_read),
            !waits,
            "{status}: {gaps:?}"
        );
        let last = gaps.last().unwrap();
        assert!(last.list_read, "{status}: {gaps:?}");
        assert!(last.denied.contains(&[1; 32]), "{status}: {gaps:?}");
    }
}

/// A protocol whose layer keeps the deny state it was told: `x/<first byte>` set to 1 for a
/// denied pubky and 0 for an undenied one at each change, and the whole `x/` replaced by
/// the denied ones at each gap. It counts the gaps it is told.
#[derive(Default)]
struct LayeredDenyProtocol {
    sample: SampleProtocol,
    gaps: Mutex<u32>,
}

impl Protocol for LayeredDenyProtocol {
    fn name(&self) -> String {
        "sample".into()
    }

    fn has_keys(&self, scope: &str) -> bool {
        self.sample.has_keys(scope)
    }

    fn sent_between_own_apps(&self, kind: &str) -> bool {
        self.sample.sent_between_own_apps(kind)
    }

    fn check_scopes(
        &self,
        message: &pubky_dispatch_core::message::Message,
        sender: &pubky_dispatch_core::records::AppCert,
        own: &pubky_dispatch_core::records::AppCert,
    ) -> Result<(), String> {
        self.sample.check_scopes(message, sender, own)
    }

    fn accepts(&self, cert: &pubky_dispatch_core::records::AppCert) -> Vec<String> {
        self.sample.accepts(cert)
    }

    fn check_body(&self, message: &crate::app::ReceivedMessage) -> Result<(), String> {
        self.sample.check_body(message)
    }

    fn receive(
        &self,
        message: &crate::app::ReceivedMessage,
        cx: &mut crate::app::ReceiveContext<'_>,
    ) -> crate::app::Outcome {
        self.sample.receive(message, cx)
    }

    fn resend_needed(
        &self,
        needed: &crate::app::ResendNeeded,
    ) -> Result<Vec<crate::app::LocalWrite>, crate::app::StoreFailure> {
        self.sample.resend_needed(needed)
    }

    fn missed(
        &self,
        missed: &crate::app::MissedEntries,
    ) -> Result<Vec<crate::app::LocalWrite>, crate::app::StoreFailure> {
        self.sample.missed(missed)
    }

    fn deny_list_changed(
        &self,
        change: &crate::app::DenyListChange,
    ) -> Result<Vec<crate::app::LocalWrite>, crate::app::StoreFailure> {
        self.sample.deny_list_changed(change)?;
        Ok(vec![crate::app::LocalWrite::Put {
            key: format!("x/{}", change.pubky[0]).into_bytes(),
            value: vec![u8::from(change.added)],
        }])
    }

    fn deny_list_gap(
        &self,
        gap: &crate::app::DenyListGap,
    ) -> Result<Vec<crate::app::LocalWrite>, crate::app::StoreFailure> {
        self.sample.deny_list_gap(gap)?;
        *self.gaps.lock().unwrap() += 1;
        let mut writes = vec![crate::app::LocalWrite::DeletePrefix {
            prefix: b"x/".to_vec(),
        }];
        for pubky in &gap.denied {
            writes.push(crate::app::LocalWrite::Put {
                key: format!("x/{}", pubky[0]).into_bytes(),
                value: vec![1],
            });
        }
        Ok(writes)
    }
}

/// Whether the layered protocol's state has `pubky` denied.
async fn layer_denies(app: &App, pubky: &[u8; 32]) -> bool {
    app.protocol_get("sample", format!("x/{}", pubky[0]).as_bytes())
        .await
        .unwrap()
        == Some(vec![1])
}

/// A reader on `store` that was told one deny list change for `x` (a deny, or with
/// `denied_at_end` an undeny after it), then failed the next (the opposite) and owed it, and
/// took a backup (`layered` or not) while it was owed; the next read made the owed call.
/// The service ends with `x` denied when `denied_at_end`. The backup.
async fn backup_taken_while_a_deny_change_is_owed(
    w: &World,
    store: &Arc<MemoryStore>,
    protocol: &Arc<LayeredDenyProtocol>,
    x: [u8; 32],
    denied_at_end: bool,
    layered: bool,
) -> AppBackup {
    let mut manager = manager_of(w).await;
    let mut reader = join_reader(w, store.clone(), protocol.clone()).await;
    manager.deny(&x).await.unwrap();
    if denied_at_end {
        manager.undeny(&x).await.unwrap();
    }
    reader.receive_known(None).await.unwrap();
    assert_eq!(layer_denies(&reader, &x).await, !denied_at_end);
    *protocol.sample.failing_deny.lock().unwrap() = 1;
    if denied_at_end {
        manager.deny(&x).await.unwrap();
    } else {
        manager.undeny(&x).await.unwrap();
    }
    reader.receive_known(None).await.unwrap();
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
    let backup = if layered {
        reader.backup_layered().await.unwrap()
    } else {
        reader.backup().await.unwrap()
    };
    reader.receive_known(None).await.unwrap();
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 0);
    assert_eq!(layer_denies(&reader, &x).await, denied_at_end);
    backup
}

/// `backup` restored on `store`, its reconcile ended, then four reads.
async fn restored_and_read(
    w: &World,
    store: &Arc<MemoryStore>,
    protocol: &Arc<LayeredDenyProtocol>,
    backup: &AppBackup,
) -> App {
    let mut restored = restore_on(w, protocol.clone(), store.clone(), backup)
        .await
        .unwrap();
    for _ in 0..4 {
        restored.receive_known(None).await.unwrap();
    }
    restored
}

/// The restore of a backup taken while the change for `x` was owed, on a fresh store or in
/// place: the protocol is told one deny list gap and ends with `x` as the service has it,
/// as does the copy of the lists; nothing is owed.
async fn assert_restore_tells_the_owed_change_as_a_gap(
    denied_at_end: bool,
    fresh: bool,
    layered: bool,
) {
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let protocol = Arc::new(LayeredDenyProtocol::default());
    let x = [7; 32];
    let backup =
        backup_taken_while_a_deny_change_is_owed(&w, &store, &protocol, x, denied_at_end, layered)
            .await;
    let on = if fresh {
        Arc::new(MemoryStore::new())
    } else {
        Arc::clone(&store)
    };
    *protocol.gaps.lock().unwrap() = 0;
    let restored = Box::pin(restored_and_read(&w, &on, &protocol, &backup)).await;
    assert_eq!(
        layer_denies(&restored, &x).await,
        denied_at_end,
        "the restored protocol's deny state isn't the service's"
    );
    assert_eq!(*protocol.gaps.lock().unwrap(), 1);
    assert_eq!(
        restored.lists_copy().await.unwrap().deny.contains(&x),
        denied_at_end
    );
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
}

#[tokio::test]
async fn test_deny_list_restore_on_a_fresh_store_tells_an_owed_undeny_as_a_gap() {
    assert_restore_tells_the_owed_change_as_a_gap(false, true, true).await;
}

#[tokio::test]
async fn test_deny_list_restore_in_place_tells_an_owed_undeny_as_a_gap() {
    assert_restore_tells_the_owed_change_as_a_gap(false, false, true).await;
}

#[tokio::test]
async fn test_deny_list_restore_on_a_fresh_store_tells_an_owed_deny_as_a_gap() {
    assert_restore_tells_the_owed_change_as_a_gap(true, true, true).await;
}

#[tokio::test]
async fn test_deny_list_restore_in_place_tells_an_owed_deny_as_a_gap() {
    assert_restore_tells_the_owed_change_as_a_gap(true, false, true).await;
}

#[tokio::test]
async fn test_deny_list_restore_from_a_backup_without_a_layer_tells_a_gap() {
    assert_restore_tells_the_owed_change_as_a_gap(false, true, false).await;
}

#[tokio::test]
async fn test_deny_list_restore_without_lists_read_notes_no_gap() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.receive(None).await.unwrap();
    let backup = app.backup().await.unwrap();
    drop(app);
    let protocol = Arc::new(SampleProtocol::default());
    let mut restored = restore_fresh(&w, protocol.clone(), &backup).await.unwrap();
    assert!(
        !restored
            .reader()
            .exists(crate::app::feed::DENY_GAP)
            .await
            .unwrap()
    );
    restored.receive(None).await.unwrap();
    assert!(protocol.deny_gaps.lock().unwrap().is_empty());

    // In-place restore without `lists.read` writes no gap, so a retained valid deny call must
    // stay carried and apply its copy-only update to `lc/deny/*` without handing it to the
    // protocol (Dispatch spec 8.3).
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let protocol = Arc::new(SampleProtocol::default());
    let mut reader = join_reader(&w, store.clone(), protocol.clone()).await;
    reader.receive(None).await.unwrap();
    renew_with(&w, &mut reader, &[]).await;
    let backup = reader.backup().await.unwrap();
    let x = [9; 32];
    let cursor = reader.cursor();
    let call = crate::app::feed::OwedCall::Deny {
        generation: cursor.generation,
        seq: cursor.seq,
        pubky: x,
        added: true,
        at_ms: w.clock.now_ms(),
    };
    let mut tx = reader.tx().unwrap();
    tx.put(
        &crate::app::state::key::owed(cursor.generation, cursor.seq),
        &crate::app::feed::Owed {
            to: vec!["sample".into()],
            call,
        },
    )
    .unwrap();
    reader.commit(tx).await.unwrap();
    drop(reader);

    let mut restored = restore_on(&w, protocol.clone(), store, &backup)
        .await
        .unwrap();
    assert!(
        !restored
            .reader()
            .exists(crate::app::feed::DENY_GAP)
            .await
            .unwrap()
    );
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 1);
    protocol.denies.lock().unwrap().clear();
    protocol.deny_gaps.lock().unwrap().clear();
    restored.receive(None).await.unwrap();
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
    assert!(restored.lists_copy().await.unwrap().deny.contains(&x));
    assert!(denies(&protocol).is_empty());
    assert!(protocol.deny_gaps.lock().unwrap().is_empty());
}

/// Puts `(generation, seq)` under `key` in the reader's namespace of `store`.
fn put_deny_gap(store: &MemoryStore, at: (u64, u64)) {
    let ns = crate::store::client_namespace(&app_keys("reader").app_id_bytes());
    let mut batch = crate::store::WriteBatch::new();
    let gap = crate::app::feed::OwedGap {
        generation: at.0,
        seq: at.1,
        to: vec!["sample".into()],
    };
    batch
        .put(
            &ns,
            crate::app::feed::DENY_GAP.as_bytes().to_vec(),
            crate::app::state::encode(&gap).unwrap(),
        )
        .unwrap();
    store.commit(batch).unwrap();
}

#[tokio::test]
async fn test_deny_list_restore_tells_a_gap_owed_when_the_backup_was_taken() {
    // A gap owed at the backup, as an unverifiable change notes one at `seq - 1` while the
    // cursor passes `seq`: the restored feed never meets that item again, and the restore's
    // own gap tells the list.
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let store = Arc::new(MemoryStore::new());
    let protocol = Arc::new(LayeredDenyProtocol::default());
    let mut reader = join_reader(&w, store.clone(), protocol.clone()).await;
    let x = [7; 32];
    manager.deny(&x).await.unwrap();
    reader.receive(None).await.unwrap();
    let cursor = reader.cursor();
    drop(reader);
    put_deny_gap(&store, (cursor.generation, cursor.seq - 1));
    let mut reader = App::load(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        Arc::clone(&protocol) as Arc<dyn Protocol>,
        World::config(),
        app_keys("reader").app_id_bytes(),
    )
    .await
    .unwrap();
    let backup = reader.backup_layered().await.unwrap();
    drop(reader);
    *protocol.gaps.lock().unwrap() = 0;
    let fresh = Arc::new(MemoryStore::new());
    let restored = Box::pin(restored_and_read(&w, &fresh, &protocol, &backup)).await;
    assert_eq!(*protocol.gaps.lock().unwrap(), 1);
    assert!(layer_denies(&restored, &x).await);
    let gaps = protocol.sample.deny_gaps.lock().unwrap().clone();
    assert_eq!(gaps.last().map(|gap| gap.seq), Some(cursor.seq));
}

/// The steps after a restore that commit: four reads, then its reconcile ended.
async fn restore_steps(app: &mut App) -> Result<(), AppError> {
    for _ in 0..4 {
        app.receive_known(None).await?;
    }
    app.end_reconcile_all().await
}

#[tokio::test]
async fn test_deny_list_restore_crash_at_each_commit_point_tells_the_list() {
    // A crash before or after each commit of the restore and the reads after it, then a
    // restart: a host whose restore failed restores again; one whose restore returned loads
    // the app. The protocol ends with the service's deny state, the gap told, nothing owed.
    let x = [7; 32];
    for denied_at_end in [false, true] {
        let setup = async || {
            let w = World::new();
            let store = Arc::new(MemoryStore::new());
            let protocol = Arc::new(LayeredDenyProtocol::default());
            let backup = backup_taken_while_a_deny_change_is_owed(
                &w,
                &store,
                &protocol,
                x,
                denied_at_end,
                true,
            )
            .await;
            (w, protocol, backup)
        };
        let commits = {
            let (w, protocol, backup) = setup().await;
            let counting = Arc::new(FaultStore::new(
                Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
                StoreFault::None,
            ));
            let mut app = restore_on(&w, protocol.clone(), counting.clone(), &backup)
                .await
                .unwrap();
            restore_steps(&mut app).await.unwrap();
            counting.commits()
        };
        assert!(
            commits > 2,
            "the restore and its reads commit {commits} times"
        );
        for stop_after in [false, true] {
            for n in 1..=commits {
                let (w, protocol, backup) = setup().await;
                let store = Arc::new(MemoryStore::new());
                let fault = Arc::new(FaultStore::new(
                    Arc::clone(&store) as Arc<dyn StateStore>,
                    if stop_after {
                        StoreFault::StopAfter(n)
                    } else {
                        StoreFault::StopBefore(n)
                    },
                ));
                let restored = App::restore(
                    w.env_on(Arc::clone(&fault) as Arc<dyn StateStore>),
                    Arc::clone(&protocol) as Arc<dyn Protocol>,
                    World::config(),
                    &backup,
                )
                .await;
                let restored_ok = restored.is_ok();
                if let Ok(mut app) = restored {
                    let _ = restore_steps(&mut app).await;
                }
                assert!(fault.stopped(), "commit {n} of {commits} is reached");
                let env = w.env_on(Arc::clone(&store) as Arc<dyn StateStore>);
                let mut app = if restored_ok {
                    App::load(
                        env,
                        Arc::clone(&protocol) as Arc<dyn Protocol>,
                        World::config(),
                        backup.meta.app_id,
                    )
                    .await
                    .unwrap()
                } else {
                    App::restore(
                        env,
                        Arc::clone(&protocol) as Arc<dyn Protocol>,
                        World::config(),
                        &backup,
                    )
                    .await
                    .unwrap()
                };
                restore_steps(&mut app)
                    .await
                    .unwrap_or_else(|e| panic!("restart after commit {n} ({stop_after}): {e}"));
                assert_eq!(
                    layer_denies(&app, &x).await,
                    denied_at_end,
                    "commit {n} ({stop_after})"
                );
                assert_eq!(
                    app.lists_copy().await.unwrap().deny.contains(&x),
                    denied_at_end
                );
                assert_eq!(app.owed_protocol_calls().await.unwrap(), 0);
                let reader = app.reader();
                assert!(!reader.exists(crate::app::feed::DENY_GAP).await.unwrap());
                let gaps = protocol.sample.deny_gaps.lock().unwrap().clone();
                assert_eq!(
                    gaps.last().map(|gap| (gap.generation, gap.seq)),
                    Some((backup.cursor.generation, backup.cursor.seq))
                );
            }
        }
    }
}

/// A reader whose deny list change for `b` failed, owed at its cursor, with a deny list gap
/// owed at the same position (as a checkpoint past the cursor notes one), loaded again with
/// its protocol's log cleared; the next `failing` deny list calls fail.
async fn owing_a_change_and_a_gap_at_the_cursor(
    w: &World,
    failing: u32,
) -> (App, Arc<KindsProtocol>, u64) {
    let mut manager = manager_of(w).await;
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let mut reader = join_reader(w, store.clone(), kinds.clone()).await;
    reader.receive_known(None).await.unwrap();
    manager.deny(&[8; 32]).await.unwrap();
    *kinds.sample.failing_deny.lock().unwrap() = 1;
    reader.receive_known(None).await.unwrap();
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
    let cursor = reader.cursor();
    drop(reader);
    put_deny_gap(&store, (cursor.generation, cursor.seq));
    kinds.log.lock().unwrap().clear();
    *kinds.sample.failing_deny.lock().unwrap() = failing;
    let reader = App::load(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        Arc::clone(&kinds) as Arc<dyn Protocol>,
        World::config(),
        app_keys("reader").app_id_bytes(),
    )
    .await
    .unwrap();
    (reader, kinds, cursor.seq)
}

#[tokio::test]
async fn test_deny_list_gap_told_after_an_owed_change_at_the_cursor() {
    // The owed change at the cursor goes first, then the gap: feed order.
    let w = World::new();
    let (mut reader, kinds, seq) = owing_a_change_and_a_gap_at_the_cursor(&w, 0).await;
    reader.receive(None).await.unwrap();
    assert_eq!(*kinds.log.lock().unwrap(), [("deny", seq), ("gap", seq)]);
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 0);
}

#[tokio::test]
async fn test_deny_list_gap_waits_for_a_failing_owed_change_at_the_cursor() {
    // While the owed change fails, no gap is told: nothing later goes before it.
    let w = World::new();
    let (mut reader, kinds, seq) = owing_a_change_and_a_gap_at_the_cursor(&w, 1).await;
    let held = reader.receive(None).await.unwrap();
    assert!(held.stopped);
    assert!(kinds.log.lock().unwrap().is_empty());
    assert!(
        reader
            .reader()
            .exists(crate::app::feed::DENY_GAP)
            .await
            .unwrap()
    );
    reader.receive(None).await.unwrap();
    assert_eq!(*kinds.log.lock().unwrap(), [("deny", seq), ("gap", seq)]);
}

/// A reader at the first service whose deny list change for `x` failed and is owed, then
/// the service lost: a recovering one at generation 2 is published and the first is gone.
/// The reader, its protocol, the router and the recovering service.
async fn reader_owing_a_deny_change_at_a_loss(
    w: &World,
    store: &Arc<MemoryStore>,
    x: [u8; 32],
) -> (
    App,
    Arc<KindsProtocol>,
    super::providers::Router,
    Arc<crate::testing::ScriptedDispatch>,
) {
    let router = super::providers::Router::of(w);
    let mut manager = manager_of(w).await;
    let kinds = Arc::new(KindsProtocol::default());
    let request = w
        .signer
        .approve(
            &app_keys("reader"),
            &AppSpec::new(&["sample-a"]).with_permissions(&[Permission::ListsRead]),
        )
        .unwrap();
    let mut reader = App::join(
        router.env(w, Arc::clone(store) as Arc<dyn StateStore>),
        Arc::clone(&kinds) as Arc<dyn Protocol>,
        World::config(),
        request,
    )
    .await
    .unwrap();
    reader.receive_known(None).await.unwrap();
    manager.deny(&x).await.unwrap();
    *kinds.sample.failing_deny.lock().unwrap() = 1;
    reader.receive_known(None).await.unwrap();
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
    kinds.log.lock().unwrap().clear();
    let next = super::providers::third_recovering(w, &router, 2, 1);
    w.dispatch.lock().not_hosted_unpinned = true;
    (reader, kinds, router, next)
}

/// After the reads that follow a loss: nothing owed, no deny list change handed, one gap
/// told, its list the copy of the lists.
async fn assert_lost_change_told_as_one_gap(reader: &mut App, kinds: &KindsProtocol, x: [u8; 32]) {
    assert_eq!(reader.cursor().generation, 2);
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 0);
    let log = kinds.log.lock().unwrap().clone();
    assert!(!log.iter().any(|(kind, _)| *kind == "deny"), "{log:?}");
    assert_eq!(
        log.iter().filter(|(kind, _)| *kind == "gap").count(),
        1,
        "{log:?}"
    );
    if let Some(missed) = log.iter().position(|(kind, _)| *kind == "missed") {
        let gap = log.iter().position(|(kind, _)| *kind == "gap");
        assert!(gap.is_some_and(|gap| missed < gap), "{log:?}");
    }
    let gaps = kinds.sample.deny_gaps.lock().unwrap().clone();
    let copy = reader.lists_copy().await.unwrap();
    let mut told = gaps
        .last()
        .map(|gap| gap.denied.clone())
        .unwrap_or_default();
    let mut held: Vec<[u8; 32]> = copy.deny.to_vec();
    told.sort_unstable();
    held.sort_unstable();
    assert_eq!(told, held);
    // And as the service has it.
    let service = reader.allow_list().await.unwrap();
    assert_eq!(told.contains(&x), service.deny.contains(&x));
}

#[tokio::test]
async fn test_deny_list_owed_change_of_a_lost_sequence_is_one_gap() {
    // A real provider loss with a deny list change owed: once the cursor follows the next
    // sequence, the change is behind it and never handed; the loss's gap tells the list.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let x = [7; 32];
    let (mut reader, kinds, _router, _next) =
        reader_owing_a_deny_change_at_a_loss(&w, &store, x).await;
    reader.refresh_identity().await.unwrap();
    for _ in 0..4 {
        let _ = reader.receive(None).await;
    }
    assert_lost_change_told_as_one_gap(&mut reader, &kinds, x).await;
}

#[tokio::test]
async fn test_deny_list_backup_after_a_loss_with_a_lost_change_owed_tells_a_gap() {
    // A backup taken once the app follows the next sequence, while the lost sequence's deny
    // list change, or the gap it became, is still owed: the backup carries neither, and
    // the restore's own gap tells the list.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let x = [7; 32];
    let (mut reader, kinds, router, next) =
        reader_owing_a_deny_change_at_a_loss(&w, &store, x).await;
    reader.refresh_identity().await.unwrap();
    // The lists read for the gap fails, each time a read takes it, so what the loss owes
    // stays owed.
    for _ in 0..4 {
        for _ in 0..2 {
            next.fail_next(Fault::Error {
                path: "/allow".into(),
                code: ErrorCode::Unavailable,
                current: serde_json::Value::Null,
            });
        }
        let _ = reader.receive(None).await;
        if reader.cursor().generation == 2 {
            break;
        }
    }
    assert_eq!(reader.cursor().generation, 2);
    let owed = reader.owed_protocol_calls().await.unwrap() > 0
        || reader
            .reader()
            .exists(crate::app::feed::DENY_GAP)
            .await
            .unwrap();
    assert!(owed, "nothing of the loss is owed at the backup");
    let backup = reader.backup().await.unwrap();
    drop(reader);
    kinds.log.lock().unwrap().clear();
    let mut restored = App::restore(
        router.env(&w, Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        Arc::clone(&kinds) as Arc<dyn Protocol>,
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    restored.refresh_identity().await.ok();
    for _ in 0..4 {
        let _ = restored.receive(None).await;
    }
    assert_lost_change_told_as_one_gap(&mut restored, &kinds, x).await;
}

/// The reader's owed deny list change not checked yet, moved to the position before its
/// own, so it is behind the cursor, its operation edited by `edit`.
pub(super) async fn unchecked_deny_change_behind_the_cursor(
    reader: &mut App,
    edit: impl FnOnce(&mut pubky_dispatch_core::sig::SignedDoc),
) -> u64 {
    let owed = reader
        .reader()
        .scan::<crate::app::feed::Owed>(crate::app::state::key::OWED_PREFIX)
        .await
        .unwrap();
    let [(rest, mut owed)] = <[_; 1]>::try_from(owed).unwrap();
    let crate::app::feed::OwedCall::DenyUnverified { op, seq, .. } = &mut owed.call else {
        panic!("{owed:?}");
    };
    edit(op);
    let seq = *seq;
    let cursor = reader.cursor();
    assert_eq!(cursor.seq, seq);
    let mut tx = reader.tx().unwrap();
    tx.delete(&format!("{}{rest}", crate::app::state::key::OWED_PREFIX))
        .unwrap();
    tx.put(
        &crate::app::state::key::owed(cursor.generation, seq - 1),
        &owed,
    )
    .unwrap();
    reader.commit(tx).await.unwrap();
    seq
}

#[tokio::test]
async fn test_deny_list_unchecked_change_behind_the_cursor_is_checked_then_a_gap() {
    let w = World::new();
    let x = [7; 32];
    let (mut reader, protocol) = reader_owing_an_unchecked_deny_change(&w, x).await;
    unchecked_deny_change_behind_the_cursor(&mut reader, |_| {}).await;
    let mut events = Vec::new();
    for _ in 0..2 {
        events.extend(reader.receive(None).await.unwrap().events);
    }
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 0);
    assert!(denies(&protocol).is_empty());
    assert!(!has(&events, |e| matches!(
        e,
        AppEvent::DenyListChangeRefused { .. }
    )));
    let gaps = protocol.deny_gaps.lock().unwrap().clone();
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert!(gaps[0].denied.contains(&x));
}

#[tokio::test]
async fn test_deny_list_forged_change_behind_the_cursor_is_refused() {
    // A change behind the cursor whose signature isn't its writer's: refused with its
    // event, as at the cursor, and never made a gap.
    let w = World::new();
    let x = [7; 32];
    let (mut reader, protocol) = reader_owing_an_unchecked_deny_change(&w, x).await;
    let seq = unchecked_deny_change_behind_the_cursor(&mut reader, |op| {
        op.sig = pubky_dispatch_core::enc::b64(&[0; 64]);
    })
    .await;
    let mut events = Vec::new();
    for _ in 0..2 {
        events.extend(reader.receive(None).await.unwrap().events);
    }
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 0);
    assert!(
        has(&events, |e| matches!(
            e,
            AppEvent::DenyListChangeRefused { seq: s, .. } if *s == seq
        )),
        "{events:?}"
    );
    assert!(protocol.deny_gaps.lock().unwrap().is_empty());
    assert!(denies(&protocol).is_empty());
}

#[tokio::test]
async fn test_deny_list_unchecked_change_behind_the_cursor_waits_while_unchecked() {
    // The writer's certificate can't be looked up yet: the change stays owed and holds the
    // read, never dropped into a gap.
    let w = World::new();
    let x = [7; 32];
    let (mut reader, protocol) = reader_owing_an_unchecked_deny_change(&w, x).await;
    unchecked_deny_change_behind_the_cursor(&mut reader, |_| {}).await;
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/directory".into(),
        after: 0,
    });
    let held = reader.receive(None).await.unwrap();
    assert!(held.stopped);
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
    assert!(protocol.deny_gaps.lock().unwrap().is_empty());
    assert!(
        !reader
            .reader()
            .exists(crate::app::feed::DENY_GAP)
            .await
            .unwrap()
    );
}

/// A reader with `lists.read` on `store`, joined through `router`, read once, with a deny
/// list gap owed at its cursor, as a restore whose first lists read failed leaves it.
async fn reader_owing_a_gap(
    w: &World,
    router: &super::providers::Router,
    store: &Arc<MemoryStore>,
    protocol: &Arc<SampleProtocol>,
) -> App {
    let request = w
        .signer
        .approve(
            &app_keys("reader"),
            &AppSpec::new(&["sample-a"]).with_permissions(&[Permission::ListsRead]),
        )
        .unwrap();
    let mut reader = App::join(
        router.env(w, Arc::clone(store) as Arc<dyn StateStore>),
        Arc::clone(protocol) as Arc<dyn Protocol>,
        World::config(),
        request,
    )
    .await
    .unwrap();
    reader.receive_known(None).await.unwrap();
    let cursor = reader.cursor();
    let mut tx = reader.tx().unwrap();
    tx.put(
        crate::app::feed::DENY_GAP,
        &crate::app::feed::OwedGap {
            generation: cursor.generation,
            seq: cursor.seq,
            to: vec!["sample".into()],
        },
    )
    .unwrap();
    reader.commit(tx).await.unwrap();
    // The join's own gap was told by the first read.
    protocol.deny_gaps.lock().unwrap().clear();
    reader
}

/// The account's service key changed in place at `w.dispatch`'s origin, the next
/// generation's identity.json naming the new key published.
fn change_the_key_in_place(w: &World, router: &super::providers::Router) {
    let key = ed25519_dalek::SigningKey::from_bytes(&seed("service/change/gap"));
    let changed = w.dispatch.change_key_into(key.to_bytes());
    router.add(crate::testing::DISPATCH_ORIGIN, &changed);
    super::providers::publish_at(
        w,
        &changed,
        Inbox::new(
            crate::testing::DISPATCH_ORIGIN,
            key.verifying_key().to_bytes(),
        ),
        2,
        None,
    );
}

/// Reads `app` up to `reads` times, its events gathered; an error ends a read only.
async fn read_events(app: &mut App, reads: usize) -> Vec<AppEvent> {
    let mut events = Vec::new();
    for _ in 0..reads {
        if let Ok(report) = app.receive_known(None).await {
            events.extend(report.events);
        }
    }
    events
}

#[tokio::test]
async fn test_deny_list_gap_owed_when_the_app_is_revoked_reaches_removed() {
    // The lists read for the gap answers `403 not_current`: that isn't held as a gap the
    // protocol owes; the read follows the revocation, as for the feed's own read.
    let w = World::new();
    let router = super::providers::Router::of(&w);
    let store = Arc::new(MemoryStore::new());
    let protocol = Arc::new(SampleProtocol::default());
    let mut reader = reader_owing_a_gap(&w, &router, &store, &protocol).await;
    w.dispatch.revoke(reader.app_id()).unwrap();
    let events = read_events(&mut reader, 3).await;
    assert!(
        has(&events, |e| matches!(e, AppEvent::Removed)),
        "{events:?}"
    );
    assert!(!has(&events, |e| matches!(
        e,
        AppEvent::OwedCallHeld { .. }
    )));
}

#[tokio::test]
async fn test_deny_list_gap_owed_at_a_key_change_in_place_is_told_after_it() {
    // The lists read for the gap meets the account's new key: the read follows the key
    // change, then tells the gap.
    let w = World::new();
    let router = super::providers::Router::of(&w);
    let store = Arc::new(MemoryStore::new());
    let protocol = Arc::new(SampleProtocol::default());
    let mut reader = reader_owing_a_gap(&w, &router, &store, &protocol).await;
    change_the_key_in_place(&w, &router);
    let events = read_events(&mut reader, 4).await;
    assert_eq!(reader.cursor().generation, 2, "{events:?}");
    assert_eq!(protocol.deny_gaps.lock().unwrap().len(), 1, "{events:?}");
    assert!(
        !reader
            .reader()
            .exists(crate::app::feed::DENY_GAP)
            .await
            .unwrap()
    );
}

/// A reader joined through `router` owing a deny list change for `x` not checked yet,
/// moved behind its cursor ([`unchecked_deny_change_behind_the_cursor`]).
async fn router_reader_owing_an_unchecked_change_behind(
    w: &World,
    router: &super::providers::Router,
    x: [u8; 32],
) -> (App, Arc<SampleProtocol>) {
    let mut manager = manager_of(w).await;
    let store = Arc::new(MemoryStore::new());
    let protocol = Arc::new(SampleProtocol::default());
    let request = w
        .signer
        .approve(
            &app_keys("reader"),
            &AppSpec::new(&["sample-a"]).with_permissions(&[Permission::ListsRead]),
        )
        .unwrap();
    let mut reader = App::join(
        router.env(w, Arc::clone(&store) as Arc<dyn StateStore>),
        Arc::clone(&protocol) as Arc<dyn Protocol>,
        World::config(),
        request,
    )
    .await
    .unwrap();
    reader.receive_known(None).await.unwrap();
    manager.deny(&x).await.unwrap();
    let ns = crate::store::client_namespace(&reader.app_id());
    let mut batch = crate::store::WriteBatch::new();
    batch.delete_prefix(&ns, b"ocert/".to_vec()).unwrap();
    store.commit(batch).unwrap();
    drop(reader);
    let mut reader = App::load(
        router.env(w, Arc::clone(&store) as Arc<dyn StateStore>),
        Arc::clone(&protocol) as Arc<dyn Protocol>,
        World::config(),
        app_keys("reader").app_id_bytes(),
    )
    .await
    .unwrap();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/directory".into(),
        after: 0,
    });
    let _ = reader.receive_known(None).await;
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
    unchecked_deny_change_behind_the_cursor(&mut reader, |_| {}).await;
    // The join's own gap was told by the first read.
    protocol.deny_gaps.lock().unwrap().clear();
    (reader, protocol)
}

#[tokio::test]
async fn test_deny_list_unchecked_change_behind_the_cursor_when_revoked_reaches_removed() {
    // The directory read for the change's writer answers `403 not_current`: not a change
    // left unchecked for good; the read follows the revocation.
    let w = World::new();
    let router = super::providers::Router::of(&w);
    let (mut reader, _) =
        router_reader_owing_an_unchecked_change_behind(&w, &router, [7; 32]).await;
    w.dispatch.revoke(reader.app_id()).unwrap();
    let events = read_events(&mut reader, 3).await;
    assert!(
        has(&events, |e| matches!(e, AppEvent::Removed)),
        "{events:?}"
    );
}

#[tokio::test]
async fn test_deny_list_unchecked_change_behind_the_cursor_at_a_key_change_is_checked_after_it() {
    let w = World::new();
    let router = super::providers::Router::of(&w);
    let x = [7; 32];
    let (mut reader, protocol) =
        router_reader_owing_an_unchecked_change_behind(&w, &router, x).await;
    change_the_key_in_place(&w, &router);
    let events = read_events(&mut reader, 4).await;
    assert_eq!(reader.cursor().generation, 2, "{events:?}");
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 0, "{events:?}");
    let gaps = protocol.deny_gaps.lock().unwrap().clone();
    assert!(gaps.iter().any(|gap| gap.denied.contains(&x)), "{gaps:?}");
}

#[tokio::test]
async fn test_deny_list_unverifiable_change_after_a_restores_gap_is_not_lost() {
    // The restore tells its gap at the backup's cursor; a change accepted after that gap's
    // list was read, by a writer revoked since, notes a gap of its own: it is told too, so
    // the protocol and the copy end as the service has it.
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let mut reader = join_holding(&w, "reader", &[Permission::ListsRead]).await;
    reader.receive(None).await.unwrap();
    let backup = reader.backup().await.unwrap();
    drop(reader);
    let protocol = Arc::new(SampleProtocol::default());
    let mut restored = restore_fresh(&w, protocol.clone(), &backup).await.unwrap();
    restored.receive(None).await.unwrap();
    let told = protocol.deny_gaps.lock().unwrap().clone();
    assert_eq!(
        told.iter()
            .map(|gap| (gap.generation, gap.seq))
            .collect::<Vec<_>>(),
        [(backup.cursor.generation, backup.cursor.seq)]
    );
    // It read its own registration.
    assert_eq!(restored.cursor().seq, backup.cursor.seq + 1);
    let x = [7; 32];
    manager.deny(&x).await.unwrap();
    w.dispatch.revoke(manager.app_id()).unwrap();
    for _ in 0..3 {
        restored.receive(None).await.unwrap();
    }
    assert!(
        learned_denied(&protocol, x),
        "{:?}",
        protocol.deny_gaps.lock().unwrap()
    );
    assert_eq!(protocol.deny_gaps.lock().unwrap().len(), 2);
    assert!(restored.lists_copy().await.unwrap().deny.contains(&x));
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
}

/// A reader on `store` with `kinds`, owing a missed-entries call whose protocol call
/// failed: its `seq`.
async fn reader_owing_a_missed_call(
    w: &World,
    store: &Arc<MemoryStore>,
    kinds: &Arc<KindsProtocol>,
) -> (App, u64) {
    let mut reader = join_with(
        w,
        "reader",
        &[],
        Arc::clone(store),
        Arc::clone(kinds) as Arc<dyn Protocol>,
    )
    .await;
    reader.receive_known(None).await.unwrap();
    let now = w.clock.now_ms();
    w.dispatch.push_missed(2, now, now);
    *kinds.sample.failing.lock().unwrap() = 1;
    reader.receive_known(None).await.unwrap();
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
    let seq = reader.cursor().seq;
    kinds.log.lock().unwrap().clear();
    (reader, seq)
}

/// `backup` restored onto `store`, its reconcile ended, then three reads.
async fn restored_kinds(
    w: &World,
    store: &Arc<MemoryStore>,
    kinds: &Arc<KindsProtocol>,
    backup: &AppBackup,
) -> App {
    let mut restored = restore_on(w, kinds.clone(), store.clone(), backup)
        .await
        .unwrap();
    for _ in 0..3 {
        restored.receive_known(None).await.unwrap();
    }
    restored
}

#[tokio::test]
async fn test_backup_carries_an_owed_missed_call_to_a_fresh_store() {
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let (mut reader, seq) = reader_owing_a_missed_call(&w, &store, &kinds).await;
    let backup = reader.backup().await.unwrap();
    drop(reader);
    let fresh = Arc::new(MemoryStore::new());
    let restored = Box::pin(restored_kinds(&w, &fresh, &kinds, &backup)).await;
    assert_eq!(*kinds.log.lock().unwrap(), [("missed", seq)]);
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
}

#[tokio::test]
async fn test_backup_carries_an_owed_resend_call_to_a_fresh_store() {
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let mut reader = join_with(
        &w,
        "reader",
        &[],
        Arc::clone(&store),
        Arc::clone(&kinds) as Arc<dyn Protocol>,
    )
    .await;
    reader.receive(None).await.unwrap();
    let cursor = reader.cursor();
    let call = crate::app::feed::OwedCall::Resend {
        sender: w.bob.public(),
        accepted_from_ms: 5,
        accepted_until_ms: 6,
        unreadable: false,
    };
    let mut tx = reader.tx().unwrap();
    tx.put(
        &crate::app::state::key::owed(cursor.generation, cursor.seq),
        &crate::app::feed::Owed {
            to: vec!["sample".into()],
            call,
        },
    )
    .unwrap();
    reader.commit(tx).await.unwrap();
    let layered = reader.backup_layered().await.unwrap();
    // Both kinds carry the call the same way; the plain one is restored here.
    let backup = reader.backup().await.unwrap();
    assert_eq!(backup.owed.len(), 1);
    assert_eq!(layered.owed, backup.owed);
    drop(reader);
    let fresh = Arc::new(MemoryStore::new());
    let restored = Box::pin(restored_kinds(&w, &fresh, &kinds, &backup)).await;
    let resends = kinds.sample.resends.lock().unwrap().clone();
    assert_eq!(resends.len(), 1, "{resends:?}");
    assert_eq!(resends[0].sender, w.bob.public());
    assert_eq!(resends[0].accepted_from_ms, 5);
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
}

#[tokio::test]
async fn test_backup_owed_call_made_since_is_made_again_by_a_restore_in_place() {
    // The call is owed at the backup and made after it. The restore in place takes the
    // protocol's state back to the backup's, without the call's writes, and the feed never
    // shows its item again: the call is made again.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let (mut reader, seq) = reader_owing_a_missed_call(&w, &store, &kinds).await;
    let backup = reader.backup().await.unwrap();
    reader.receive(None).await.unwrap();
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 0);
    assert_eq!(*kinds.log.lock().unwrap(), [("missed", seq)]);
    drop(reader);
    let restored = Box::pin(restored_kinds(&w, &store, &kinds, &backup)).await;
    assert_eq!(
        *kinds.log.lock().unwrap(),
        [("missed", seq), ("missed", seq)]
    );
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
}

#[tokio::test]
async fn test_backup_owed_call_restored_in_place_onto_an_older_store_is_made() {
    // A newer backup owing a call the store never held, its store restored from an older
    // backup in between: the newer backup's call is made.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let mut reader = join_with(
        &w,
        "reader",
        &[],
        Arc::clone(&store),
        Arc::clone(&kinds) as Arc<dyn Protocol>,
    )
    .await;
    reader.receive(None).await.unwrap();
    let older = reader.backup().await.unwrap();
    let now = w.clock.now_ms();
    w.dispatch.push_missed(2, now, now);
    *kinds.sample.failing.lock().unwrap() = 1;
    reader.receive(None).await.unwrap();
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
    let seq = reader.cursor().seq;
    let newer = reader.backup().await.unwrap();
    reader.receive(None).await.unwrap();
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 0);
    drop(reader);
    // The store goes back to the older backup, with nothing owed, and isn't read.
    let back = restore_on(&w, kinds.clone(), store.clone(), &older)
        .await
        .unwrap();
    assert_eq!(back.owed_protocol_calls().await.unwrap(), 0);
    drop(back);
    kinds.log.lock().unwrap().clear();
    let restored = Box::pin(restored_kinds(&w, &store, &kinds, &newer)).await;
    assert_eq!(*kinds.log.lock().unwrap(), [("missed", seq)]);
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
}

#[tokio::test]
async fn test_backup_layered_carries_an_owed_call() {
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let protocol = Arc::new(LayeredDenyProtocol::default());
    let mut reader = join_with(
        &w,
        "reader",
        &[],
        Arc::clone(&store),
        Arc::clone(&protocol) as Arc<dyn Protocol>,
    )
    .await;
    reader.receive(None).await.unwrap();
    let now = w.clock.now_ms();
    w.dispatch.push_missed(2, now, now);
    *protocol.sample.failing.lock().unwrap() = 1;
    reader.receive(None).await.unwrap();
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
    let seq = reader.cursor().seq;
    let backup = reader.backup_layered().await.unwrap();
    assert_eq!(backup.owed.len(), 1);
    drop(reader);
    protocol.sample.missed.lock().unwrap().clear();
    let mut restored = restore_fresh(&w, protocol.clone(), &backup).await.unwrap();
    restored.receive(None).await.unwrap();
    let missed = protocol.sample.missed.lock().unwrap().clone();
    assert_eq!(missed.iter().map(|m| m.seq).collect::<Vec<_>>(), [seq]);
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
}

#[tokio::test]
async fn test_backup_owed_call_also_in_the_store_is_made_once_in_place() {
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let (mut reader, seq) = reader_owing_a_missed_call(&w, &store, &kinds).await;
    let backup = reader.backup().await.unwrap();
    drop(reader);
    let restored = Box::pin(restored_kinds(&w, &store, &kinds, &backup)).await;
    assert_eq!(*kinds.log.lock().unwrap(), [("missed", seq)]);
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
}

#[tokio::test]
async fn test_backup_owed_call_that_isnt_whole_is_counted_not_made() {
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let (mut reader, _) = reader_owing_a_missed_call(&w, &store, &kinds).await;
    let mut backup = reader.backup().await.unwrap();
    drop(reader);
    assert_eq!(backup.owed.len(), 1);
    let value = backup.owed[0].1.clone();
    backup.owed = vec![("not-a-position".into(), value)];
    let mut restored = App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        Arc::clone(&kinds) as Arc<dyn Protocol>,
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    let events = restored.take_events();
    assert!(
        has(&events, |e| matches!(
            e,
            AppEvent::RestoreLeftBehind { owed_calls: 1, .. }
        )),
        "{events:?}"
    );
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
    restored.receive(None).await.unwrap();
    assert!(kinds.log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_backup_owed_call_of_no_registered_protocol_is_counted_not_made() {
    // A call the backup carries keeps only the protocols the restore registers: one owed
    // to none of them is left behind and counted, as for the store's own.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let (mut reader, _) = reader_owing_a_missed_call(&w, &store, &kinds).await;
    let mut backup = reader.backup().await.unwrap();
    drop(reader);
    assert_eq!(backup.owed.len(), 1);
    backup.owed[0].1["to"] = json!(["gone"]);
    let mut restored = App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        Arc::clone(&kinds) as Arc<dyn Protocol>,
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    let events = restored.take_events();
    assert!(
        has(&events, |e| matches!(
            e,
            AppEvent::RestoreLeftBehind { owed_calls: 1, .. }
        )),
        "{events:?}"
    );
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
    restored.receive(None).await.unwrap();
    assert!(kinds.log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_backup_owed_deny_list_change_is_counted_not_made() {
    // A backup carries no deny list change (the restore's own gap covers it): one in a
    // backup's calls isn't whole, so it is left behind and counted, never handed.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let (mut reader, seq) = reader_owing_a_missed_call(&w, &store, &kinds).await;
    let mut backup = reader.backup().await.unwrap();
    drop(reader);
    let generation = backup.cursor.generation;
    backup.owed[0].1["call"] = json!({ "Deny": {
        "generation": generation,
        "seq": seq,
        "pubky": pubky_dispatch_core::enc::b64(&[7; 32]),
        "added": true,
        "at_ms": w.clock.now_ms(),
    }});
    let mut restored = App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        Arc::clone(&kinds) as Arc<dyn Protocol>,
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    let events = restored.take_events();
    assert!(
        has(&events, |e| matches!(
            e,
            AppEvent::RestoreLeftBehind { owed_calls: 1, .. }
        )),
        "{events:?}"
    );
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
}

#[tokio::test]
async fn test_backup_owed_call_keeps_only_the_registered_protocols() {
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let kinds = Arc::new(KindsProtocol::default());
    let (mut reader, seq) = reader_owing_a_missed_call(&w, &store, &kinds).await;
    let mut backup = reader.backup().await.unwrap();
    drop(reader);
    backup.owed[0].1["to"] = json!(["gone", "sample"]);
    let fresh = Arc::new(MemoryStore::new());
    let mut restored = restore_on(&w, kinds.clone(), fresh.clone(), &backup)
        .await
        .unwrap();
    let events = restored.take_events();
    assert!(
        !has(&events, |e| matches!(e, AppEvent::RestoreLeftBehind { .. })),
        "{events:?}"
    );
    let kept = restored
        .reader()
        .scan::<crate::app::feed::Owed>(crate::app::state::key::OWED_PREFIX)
        .await
        .unwrap();
    let [(_, owed)] = <[_; 1]>::try_from(kept).unwrap();
    assert_eq!(owed.to, ["sample"]);
    restored.receive(None).await.unwrap();
    assert_eq!(*kinds.log.lock().unwrap(), [("missed", seq)]);
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
}

#[tokio::test]
async fn test_backup_owed_call_crash_at_the_restore_commit_is_made_once() {
    // A crash before or after the restore's commit onto a fresh store, then the host
    // restores again: the call is made once.
    for stop_after in [false, true] {
        let w = World::new();
        let store = Arc::new(MemoryStore::new());
        let kinds = Arc::new(KindsProtocol::default());
        let (mut reader, seq) = reader_owing_a_missed_call(&w, &store, &kinds).await;
        let backup = reader.backup().await.unwrap();
        drop(reader);
        let fresh = Arc::new(MemoryStore::new());
        let fault = Arc::new(FaultStore::new(
            Arc::clone(&fresh) as Arc<dyn StateStore>,
            if stop_after {
                StoreFault::StopAfter(1)
            } else {
                StoreFault::StopBefore(1)
            },
        ));
        let failed = App::restore(
            w.env_on(Arc::clone(&fault) as Arc<dyn StateStore>),
            Arc::clone(&kinds) as Arc<dyn Protocol>,
            World::config(),
            &backup,
        )
        .await;
        assert!(failed.is_err());
        assert!(fault.stopped());
        let restored = Box::pin(restored_kinds(&w, &fresh, &kinds, &backup)).await;
        assert_eq!(
            *kinds.log.lock().unwrap(),
            [("missed", seq)],
            "stop after: {stop_after}"
        );
        assert_eq!(restored.owed_protocol_calls().await.unwrap(), 0);
    }
}

#[tokio::test]
async fn test_deny_list_gap_read_refused_for_good_is_the_reads_error() {
    // A refusal that won't pass unchanged is the read's error, as for the feed's own read,
    // never a hold the host is told to repair the protocol's store for.
    let w = World::new();
    let router = super::providers::Router::of(&w);
    let store = Arc::new(MemoryStore::new());
    let protocol = Arc::new(SampleProtocol::default());
    let mut reader = reader_owing_a_gap(&w, &router, &store, &protocol).await;
    w.dispatch.fail_next(Fault::Error {
        path: "/allow".into(),
        code: ErrorCode::PermissionMissing,
        current: serde_json::Value::Null,
    });
    let read = reader.receive(None).await;
    assert!(
        matches!(&read, Err(error) if error.code() == Some(ErrorCode::PermissionMissing)),
        "{read:?}"
    );
    // A refusal for now holds the read, the gap still owed.
    w.dispatch.fail_next(Fault::Error {
        path: "/allow".into(),
        code: ErrorCode::Unavailable,
        current: serde_json::Value::Null,
    });
    assert!(reader.receive(None).await.unwrap().stopped);
    reader.receive(None).await.unwrap();
    assert_eq!(protocol.deny_gaps.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn test_deny_list_unchecked_change_whose_writer_read_is_refused_for_good_is_the_reads_error()
{
    let w = World::new();
    let router = super::providers::Router::of(&w);
    let (mut reader, _) =
        router_reader_owing_an_unchecked_change_behind(&w, &router, [7; 32]).await;
    w.dispatch.fail_next(Fault::Error {
        path: "/directory".into(),
        code: ErrorCode::PermissionMissing,
        current: serde_json::Value::Null,
    });
    let read = reader.receive(None).await;
    assert!(
        matches!(&read, Err(error) if error.code() == Some(ErrorCode::PermissionMissing)),
        "{read:?}"
    );
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);
}

/// A reader with `lists.read`, restored on a fresh store from a backup taken after one
/// deny, its first read telling the restore's gap and then failing at the feed call, before
/// any page. Then `y` and five more pubkys are denied, `away_ms` passes, and two more.
/// With retention that checkpoints behind 3 items and holds the cursor `cursor_hold_ms`
/// (`None`: the service's own hold), the stubs of `y` and the five go behind a checkpoint
/// at the restore's position. The restored app and its protocol after four more reads.
async fn restore_gap_then_a_checkpoint(
    cursor_hold_ms: Option<u64>,
    away_ms: u64,
    y: [u8; 32],
) -> (World, App, Arc<SampleProtocol>) {
    let w = World::new();
    let mut retention = crate::testing::Retention {
        checkpoint_behind: 3,
        ..crate::testing::Retention::default()
    };
    if let Some(hold) = cursor_hold_ms {
        retention.cursor_hold_ms = hold;
    }
    w.dispatch.set_retention(Some(retention));
    let mut manager = manager_of(&w).await;
    let mut reader = join_holding(&w, "reader", &[Permission::ListsRead]).await;
    manager.deny(&[1; 32]).await.unwrap();
    reader.receive_known(None).await.unwrap();
    let backup = reader.backup().await.unwrap();
    drop(reader);
    let protocol = Arc::new(SampleProtocol::default());
    let mut restored = restore_fresh(&w, protocol.clone(), &backup).await.unwrap();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/feed".into(),
        after: 0,
    });
    assert!(restored.receive_known(None).await.is_err());
    assert_eq!(protocol.deny_gaps.lock().unwrap().len(), 1);
    manager.deny(&y).await.unwrap();
    for i in 0..5u8 {
        manager.deny(&[0xa0 + i; 32]).await.unwrap();
    }
    w.clock.advance_ms(away_ms);
    manager.deny(&[0xb0; 32]).await.unwrap();
    manager.deny(&[0xb1; 32]).await.unwrap();
    for _ in 0..4 {
        let _ = restored.receive_known(None).await;
    }
    (w, restored, protocol)
}

/// The protocol and the copy of the lists both have `y` denied, as the service does.
async fn assert_learned_as_the_service_has_it(
    app: &mut App,
    protocol: &SampleProtocol,
    y: [u8; 32],
) {
    assert!(
        learned_denied(protocol, y),
        "the protocol never learns it: gaps {:?}",
        protocol.deny_gaps.lock().unwrap()
    );
    assert!(app.lists_copy().await.unwrap().deny.contains(&y));
    assert!(app.allow_list().await.unwrap().deny.contains(&y));
}

#[tokio::test]
async fn test_deny_list_restore_gap_then_a_checkpoint_at_its_position_tells_a_later_change() {
    // The checkpoint's gap is at the very position the restore's gap was told at, but its
    // list predates `y`: it is told too.
    let y = [0xee; 32];
    let (_w, mut restored, protocol) =
        Box::pin(restore_gap_then_a_checkpoint(Some(60_000), 120_000, y)).await;
    assert_learned_as_the_service_has_it(&mut restored, &protocol, y).await;
}

#[tokio::test]
async fn test_deny_list_restore_gap_then_a_month_offline_tells_a_later_change() {
    let y = [0xee; 32];
    let (_w, mut restored, protocol) =
        Box::pin(restore_gap_then_a_checkpoint(None, 31 * 24 * 3_600_000, y)).await;
    assert_learned_as_the_service_has_it(&mut restored, &protocol, y).await;
}

#[tokio::test]
async fn test_deny_list_loss_at_a_told_gaps_position_tells_the_new_list() {
    // The restore's gap is told at the cursor; a loss then notes its gap at the same
    // position. The new service's list, rebuilt from the uploads, holds the app's own deny
    // made since, which no feed change brings: the loss's gap tells it.
    let w = World::new();
    let router = super::providers::Router::of(&w);
    let mut manager = manager_of(&w).await;
    let kinds = Arc::new(KindsProtocol::default());
    let request = w
        .signer
        .approve(
            &app_keys("reader"),
            &AppSpec::new(&["sample-a"])
                .with_permissions(&[Permission::ListsRead, Permission::ListsManage]),
        )
        .unwrap();
    let mut reader = App::join(
        router.env(&w, Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        Arc::clone(&kinds) as Arc<dyn Protocol>,
        World::config(),
        request,
    )
    .await
    .unwrap();
    manager.deny(&[1; 32]).await.unwrap();
    reader.receive(None).await.unwrap();
    let backup = reader.backup().await.unwrap();
    drop(reader);
    let mut restored = App::restore(
        router.env(&w, Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        Arc::clone(&kinds) as Arc<dyn Protocol>,
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    restored.receive(None).await.unwrap();
    let z = [0x5a; 32];
    restored.deny(&z).await.unwrap();
    let _next = super::providers::third_recovering(&w, &router, 2, 1);
    w.dispatch.lock().not_hosted_unpinned = true;
    restored.refresh_identity().await.unwrap();
    for _ in 0..5 {
        let _ = restored.receive(None).await;
    }
    assert_eq!(restored.cursor().generation, 2);
    // The loss's own gap, at the lost sequence's position, carries the new list.
    assert!(
        kinds
            .sample
            .deny_gaps
            .lock()
            .unwrap()
            .iter()
            .any(|gap| gap.generation == 1 && gap.denied.contains(&z)),
        "{:?}",
        kinds.sample.deny_gaps.lock().unwrap()
    );
    assert_learned_as_the_service_has_it(&mut restored, &kinds.sample, z).await;
}

#[tokio::test]
async fn test_deny_list_reader_joined_after_a_deny_learns_it() {
    // A joined app follows the feed from its registration: the deny made before it comes
    // as no change, so its first read tells a gap with the list its copy is taken from.
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let x = [7; 32];
    manager.deny(&x).await.unwrap();
    let protocol = Arc::new(SampleProtocol::default());
    let mut reader = join_reader(&w, Arc::new(MemoryStore::new()), protocol.clone()).await;
    for _ in 0..3 {
        reader.receive(None).await.unwrap();
    }
    assert_eq!(protocol.deny_gaps.lock().unwrap().len(), 1);
    assert_learned_as_the_service_has_it(&mut reader, &protocol, x).await;
}

#[tokio::test]
async fn test_deny_list_reader_given_lists_read_by_a_renewal_learns_the_list() {
    // A reader whose copy of the lists is complete loses `lists.read`: the feed shows the
    // deny made then as a stub, so neither the copy nor the protocol follows it. Once a
    // renewal gives `lists.read` back, the next read tells a gap with the list.
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let protocol = Arc::new(SampleProtocol::default());
    let mut reader = join_reader(&w, Arc::new(MemoryStore::new()), protocol.clone()).await;
    for _ in 0..2 {
        reader.receive(None).await.unwrap();
    }
    assert_eq!(protocol.deny_gaps.lock().unwrap().len(), 1);
    assert!(
        reader
            .reader()
            .exists(crate::app::admission::LISTS_AT)
            .await
            .unwrap()
    );
    renew_with(&w, &mut reader, &[]).await;
    let x = [7; 32];
    manager.deny(&x).await.unwrap();
    reader.receive(None).await.unwrap();
    assert!(!learned_denied(&protocol, x));
    w.clock.advance_ms(1000);
    renew_with(&w, &mut reader, &[Permission::ListsRead]).await;
    for _ in 0..3 {
        reader.receive(None).await.unwrap();
    }
    assert_learned_as_the_service_has_it(&mut reader, &protocol, x).await;
}

#[tokio::test]
async fn test_deny_list_renewal_adding_lists_read_after_lists_too_large_tells_the_list() {
    // Lists refused as too large less than a day ago, then a renewal that adds
    // `lists.read`: the next read tells the gap with the list, without waiting out the day.
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let protocol = Arc::new(SampleProtocol::default());
    let store = Arc::new(MemoryStore::new());
    let mut reader = join_with(
        &w,
        "reader",
        &[],
        Arc::clone(&store),
        Arc::clone(&protocol) as Arc<dyn Protocol>,
    )
    .await;
    reader.receive(None).await.unwrap();
    let ns = crate::store::client_namespace(&reader.app_id());
    let mut batch = crate::store::WriteBatch::new();
    batch
        .put(
            &ns,
            b"lc/too_large".to_vec(),
            crate::app::state::encode(&w.clock.now_ms()).unwrap(),
        )
        .unwrap();
    store.commit(batch).unwrap();
    let x = [7; 32];
    manager.deny(&x).await.unwrap();
    renew_with(&w, &mut reader, &[Permission::ListsRead]).await;
    for _ in 0..3 {
        reader.receive(None).await.unwrap();
    }
    assert_learned_as_the_service_has_it(&mut reader, &protocol, x).await;
}

#[tokio::test]
async fn test_deny_list_allow_list_crash_at_each_commit_point_tells_the_list() {
    // `allow_list` on a copy not known complete, a crash before or after each of its
    // commits, then a restart: the protocol is told the list the copy is taken from.
    let x = [7; 32];
    let setup = async |fault: StoreFault| {
        let w = World::new();
        let mut manager = manager_of(&w).await;
        manager.deny(&x).await.unwrap();
        let store = Arc::new(FaultStore::new(
            Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
            fault,
        ));
        let protocol = Arc::new(SampleProtocol::default());
        let reader = join_reader(&w, store.clone(), protocol.clone()).await;
        (w, store, protocol, reader)
    };
    let (joined, commits) = {
        let (_w, store, _protocol, mut reader) = setup(StoreFault::None).await;
        let joined = store.commits();
        reader.allow_list().await.unwrap();
        (joined, store.commits())
    };
    assert!(commits > joined, "allow_list commits nothing");
    for stop_after in [false, true] {
        for n in joined + 1..=commits {
            let (w, store, protocol, mut reader) = setup(if stop_after {
                StoreFault::StopAfter(n)
            } else {
                StoreFault::StopBefore(n)
            })
            .await;
            let _ = reader.allow_list().await;
            assert!(store.stopped(), "commit {n} of {commits} is reached");
            drop(reader);
            let mut app = App::load(
                w.env_on(store.inner()),
                Arc::clone(&protocol) as Arc<dyn Protocol>,
                World::config(),
                app_keys("reader").app_id_bytes(),
            )
            .await
            .unwrap();
            for _ in 0..3 {
                app.receive(None).await.unwrap();
            }
            assert!(
                !app.reader()
                    .exists(crate::app::feed::DENY_GAP)
                    .await
                    .unwrap(),
                "a gap is still owed after commit {n} (after: {stop_after})"
            );
            assert!(
                learned_denied(&protocol, x),
                "commit {n} (after: {stop_after}): gaps {:?}",
                protocol.deny_gaps.lock().unwrap()
            );
            assert!(app.lists_copy().await.unwrap().deny.contains(&x));
        }
    }
}

#[tokio::test]
async fn test_deny_list_allow_list_too_large_still_tells_the_list() {
    // Lists too large for one commit fail `allow_list`; the protocol is still told the
    // list at the next read, without waiting out the day the copy waits.
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let x = [7; 32];
    manager.deny(&x).await.unwrap();
    let store = Arc::new(FaultStore::new(
        Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    let protocol = Arc::new(SampleProtocol::default());
    let mut reader = join_reader(&w, store.clone(), protocol.clone()).await;
    store.refuse_puts_as_too_large_once(crate::app::admission::LIST_POSITION.as_bytes());
    let refused = reader.allow_list().await;
    assert!(
        matches!(
            refused,
            Err(AppError::Store(crate::error::StoreError::TooLarge { .. }))
        ),
        "{refused:?}"
    );
    for _ in 0..3 {
        reader.receive(None).await.unwrap();
    }
    let gaps = protocol.deny_gaps.lock().unwrap().clone();
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert!(gaps[0].list_read && gaps[0].denied.contains(&x), "{gaps:?}");
    assert_learned_as_the_service_has_it(&mut reader, &protocol, x).await;
}

#[tokio::test]
async fn test_deny_list_allow_list_on_a_complete_copy_tells_the_protocol_the_list() {
    // A change the feed never hands the protocol, refused as not genuine, while the
    // service's lists hold it: `allow_list` takes the copy whole from those lists, so the
    // protocol is told them as a gap, and the two agree.
    let w = World::new();
    let x = [7; 32];
    let (mut reader, protocol) = reader_owing_an_unchecked_deny_change(&w, x).await;
    unchecked_deny_change_behind_the_cursor(&mut reader, |op| {
        op.sig = pubky_dispatch_core::enc::b64(&[0; 64]);
    })
    .await;
    for _ in 0..2 {
        reader.receive(None).await.unwrap();
    }
    assert!(!learned_denied(&protocol, x));
    assert!(
        reader
            .reader()
            .exists(crate::app::admission::LISTS_AT)
            .await
            .unwrap()
    );
    assert!(reader.allow_list().await.unwrap().deny.contains(&x));
    for _ in 0..2 {
        reader.receive(None).await.unwrap();
    }
    assert!(
        learned_denied(&protocol, x),
        "gaps {:?}",
        protocol.deny_gaps.lock().unwrap()
    );
    assert!(reader.lists_copy().await.unwrap().deny.contains(&x));
}

#[tokio::test]
async fn test_deny_list_gap_told_without_the_list_is_owed_again() {
    // An answer that verifies but can't be read tells the gap without the list, and owes
    // a gap again: told without the list at each read while the answer can't be read,
    // then with the list.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let protocol = Arc::new(SampleProtocol::default());
    let mut reader = join_reader(&w, store.clone(), protocol.clone()).await;
    for _ in 0..2 {
        reader.receive(None).await.unwrap();
    }
    reader.allow_list().await.unwrap();
    assert!(
        reader
            .reader()
            .exists(crate::app::admission::LISTS_AT)
            .await
            .unwrap()
    );
    // Loaded again, the app reads the lists for the gap.
    let mut reader = App::load(
        w.env_on(store),
        Arc::clone(&protocol) as Arc<dyn Protocol>,
        World::config(),
        reader.app_id(),
    )
    .await
    .unwrap();
    for _ in 0..2 {
        w.dispatch.fail_next(Fault::LeaveOut {
            path: "/allow".into(),
            member: "deny".into(),
        });
        reader.receive(None).await.unwrap();
    }
    assert!(
        !reader
            .reader()
            .exists(crate::app::admission::LISTS_AT)
            .await
            .unwrap()
    );
    reader.receive(None).await.unwrap();
    let read: Vec<bool> = protocol
        .deny_gaps
        .lock()
        .unwrap()
        .iter()
        .map(|gap| gap.list_read)
        .collect();
    assert_eq!(read, [true, false, false, true]);
    assert!(
        reader
            .reader()
            .exists(crate::app::admission::LISTS_AT)
            .await
            .unwrap()
    );
}

/// `app`, one of alice's, renewed with `permissions` and the renewal taken.
async fn renew_with(w: &World, app: &mut App, permissions: &[Permission]) {
    w.clock.advance_ms(1);
    let me = app.app_id();
    let old = app.cert().clone();
    let renewed = issue_cert(
        &w.alice,
        &app.state.keys,
        &AppSpec::new(&["sample-a"]).with_permissions(permissions),
        w.clock.now_ms() + 1000,
    )
    .unwrap();
    w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: me,
            cert: renewed.signed().clone(),
        })
        .unwrap();
    app.receive_known(None).await.unwrap();
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
        body.apps.push(ListedApp {
            app_id: me,
            cert: renewed.hash(),
        });
        body.renewed.push(RenewedCert {
            app_id: me,
            cert: old.hash(),
            until: None,
        });
    });
    app.receive_known(None).await.unwrap();
    assert_eq!(app.cert().hash(), renewed.hash());
}

#[tokio::test]
async fn test_deny_list_owed_change_after_lists_read_is_removed_is_not_handed() {
    // A renewal removed `lists.read`: an owed deny list change at the cursor goes, as a
    // change checked then does, never handed.
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let protocol = Arc::new(SampleProtocol::default());
    let store = Arc::new(MemoryStore::new());
    let mut reader = join_reader(&w, store.clone(), protocol.clone()).await;
    let x = [7; 32];
    manager.deny(&x).await.unwrap();
    for _ in 0..2 {
        reader.receive(None).await.unwrap();
    }
    let change = protocol.denies.lock().unwrap()[0].clone();
    renew_with(&w, &mut reader, &[]).await;
    let cursor = reader.cursor();
    let call = crate::app::feed::OwedCall::Deny {
        generation: change.generation,
        seq: cursor.seq,
        pubky: x,
        added: true,
        at_ms: change.at_ms,
    };
    let mut tx = reader.tx().unwrap();
    tx.put(
        &crate::app::state::key::owed(cursor.generation, cursor.seq),
        &crate::app::feed::Owed {
            to: vec!["sample".into()],
            call,
        },
    )
    .unwrap();
    reader.commit(tx).await.unwrap();
    protocol.denies.lock().unwrap().clear();
    reader.receive(None).await.unwrap();
    assert!(denies(&protocol).is_empty());
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 0);
}

#[tokio::test]
async fn test_deny_list_gap_told_without_its_list_after_lists_too_large_is_owed_again() {
    // Lists refused as too large for one commit wait a day before the copy is taken
    // again; a gap told without its list is owed again at the next read all the same.
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let x = [7; 32];
    manager.deny(&x).await.unwrap();
    let protocol = Arc::new(SampleProtocol::default());
    let store = Arc::new(FaultStore::new(
        Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    let mut reader = join_reader(&w, store.clone(), protocol.clone()).await;
    store.refuse_puts_as_too_large_once(crate::app::admission::LIST_POSITION.as_bytes());
    reader.receive(None).await.unwrap();
    assert!(
        reader
            .reader()
            .exists(crate::app::admission::LISTS_TOO_LARGE)
            .await
            .unwrap()
    );
    // A later gap at the cursor, told with an answer that can't be read.
    let cursor = reader.cursor();
    let mut tx = reader.tx().unwrap();
    reader
        .note_deny_gap(cursor.generation, cursor.seq, &mut tx)
        .await
        .unwrap();
    reader.commit(tx).await.unwrap();
    w.dispatch.fail_next(Fault::LeaveOut {
        path: "/allow".into(),
        member: "deny".into(),
    });
    reader.receive(None).await.unwrap();
    // Within the day, the next read tells the gap again, now with the list.
    w.clock.advance_ms(60_000);
    reader.receive(None).await.unwrap();
    let read: Vec<bool> = protocol
        .deny_gaps
        .lock()
        .unwrap()
        .iter()
        .map(|gap| gap.list_read)
        .collect();
    assert_eq!(read, vec![true, false, true]);
    let last = protocol.deny_gaps.lock().unwrap().last().cloned().unwrap();
    assert!(last.denied.contains(&x), "{last:?}");
    assert!(
        reader
            .reader()
            .exists(crate::app::admission::LISTS_AT)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn test_alarm_equivocation_survives_failed_commit_without_dirty_time() {
    use crate::app::state::key;
    let w = World::new();
    let app = Box::pin(w.join("wallet")).await;
    let id = app.app_id();
    let mut body = app.own_identity().body().clone();
    body.data_epoch += 1;
    let other = IdentityDoc::sign(&w.alice, body).unwrap();
    drop(app);
    let fault = Arc::new(FaultStore::new(w.store.clone(), StoreFault::None));
    let mut app = Box::pin(App::load(
        w.env_on(fault.clone()),
        w.protocol.clone(),
        World::config(),
        id,
    ))
    .await
    .unwrap();
    w.homeserver.publish(&other).unwrap();
    fault.fail_put_once(key::ALARM.as_bytes());
    let expected = Alarm::Equivocation {
        version: other.version(),
    };
    assert_eq!(
        Box::pin(app.refresh_identity()).await.unwrap_err(),
        AppError::Alarm(expected.clone())
    );
    assert_eq!(app.alarm(), Some(&expected));
    assert!(!app.session.service_time_dirty());
    assert_eq!(app.reader().get::<Alarm>(key::ALARM).await.unwrap(), None);
    Box::pin(crate::app::tests::pending_events(&mut app))
        .await
        .unwrap();
    assert_eq!(app.alarm(), Some(&expected));
    assert_eq!(
        app.reader().get::<Alarm>(key::ALARM).await.unwrap(),
        Some(expected.clone())
    );
    assert_eq!(app.may_attempt(false), Err(Refusal::Stopped));
    assert_eq!(app.may_attempt(true), Err(Refusal::Stopped));
    drop(app);
    let loaded = Box::pin(w.load(id)).await;
    assert_eq!(loaded.alarm(), Some(&expected));
}

/// A held receive key record that doesn't verify, here one whose body is over its size cap,
/// is signed again at restore from the key the backup holds, with its `n` and kid, so the
/// restored app still registers a key it holds (Dispatch wire 3.4 Size, spec 12.4).
#[tokio::test]
async fn test_app_restore_signs_again_a_held_receive_key_record_that_doesnt_verify() {
    use pubky_dispatch_core::records::{AppCert, MAX_RECEIVE_KEY_BODY_BYTES, ReceiveKeyRecord};
    use pubky_dispatch_core::sig::SignedDoc;
    let w = World::new();
    let mut app = w.join("wallet").await;
    let bytes = app.backup().await.unwrap().to_bytes().unwrap();
    drop(app);
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let held: SignedDoc =
        serde_json::from_value(value["receive_keys"][0]["record"].clone()).unwrap();
    let mut body = held.body_bytes().unwrap();
    let close = body.pop().unwrap();
    body.resize(MAX_RECEIVE_KEY_BODY_BYTES, b' ');
    body.push(close);
    let over = SignedDoc::from_parts(&body, &[0; 64]);
    value["receive_keys"][0]["record"] = serde_json::to_value(&over).unwrap();
    let backup = AppBackup::from_bytes(&serde_json::to_vec(&value).unwrap()).unwrap();
    let restored = App::restore(w.env(), w.protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    let cert: SignedDoc = serde_json::from_value(value["cert"].clone()).unwrap();
    let cert = AppCert::verify(&cert, &restored.state.meta.identity).unwrap();
    let original = ReceiveKeyRecord::verify(&held, &cert).unwrap();
    let batch = restored.reregistration_batch().unwrap();
    let records: Vec<_> = batch
        .ops()
        .iter()
        .filter_map(|op| match &op.body().kind {
            OpKind::ReceiveKeyPut { record } => Some(record.clone()),
            _ => None,
        })
        .collect();
    let [record] = records.as_slice() else {
        panic!("one receive key record")
    };
    let record = ReceiveKeyRecord::verify(record, &cert).unwrap();
    assert_eq!((record.n(), record.kid()), (original.n(), original.kid()));
}

/// How often `events` tell the message at `seq` received.
fn times_told(events: &[AppEvent], seq: u64) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, AppEvent::MessageReceived { seq: s, .. } if *s == seq))
        .count()
}

/// The commit of an applied effect reports its message itself, so that what fails after it,
/// such as the checks of an own attempt's proof, can't take the report with it.
#[tokio::test]
async fn test_app_effect_commit_tells_the_message_received_once() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let (seq, _) = w.note(app.app_id(), "note");
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    assert_eq!(times_told(&app.take_events(), seq), 0);
    let pending = app.state.feed.pending_effect().cloned().unwrap();
    let batch = crate::client::Batch::from_body(pending.body.clone()).unwrap();
    // The commit alone, with nothing run after it.
    app.commit_effect(&pending, &batch, &[], None)
        .await
        .unwrap();
    assert_eq!(times_told(&app.take_events(), seq), 1);
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(times_told(&report.events, seq), 0);
    assert_eq!(times_told(&app.take_events(), seq), 0);
}

#[tokio::test]
async fn test_app_kept_effect_found_applied_tells_the_message_once() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let (seq, _) = w.note(app.app_id(), "note");
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    let mut events = app.take_events();
    for _ in 0..2 {
        events.extend(app.receive_known(None).await.unwrap().events);
        events.extend(app.take_events());
    }
    assert!(app.state.feed.pending_effect().is_none());
    assert_eq!(times_told(&events, seq), 1, "{events:?}");
    assert_eq!(w.effects(), 1);
}

#[tokio::test]
async fn test_missed_budget_stop_persists_feed_at_and_reloads_before_owed_deny() {
    // End-to-end budget stop -> persisted `feed_at` -> `App::load` resume -> `Missed` owed
    // listing -> owed deny after `Missed` -> retry across reload, verifying collection
    // listing, strict feed order, zero skips, and `feed_at` cleanup (Dispatch spec 8.2, 8.3).
    use crate::app::RecordTarget;

    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut manager = manager_of(&w).await;
    let protocol = Arc::new(KindsProtocol::default());
    protocol
        .sample
        .collections
        .lock()
        .unwrap()
        .push(super::shared_flows::items());
    let mut reader = join_with(
        &w,
        "reader",
        &Permission::ALL,
        Arc::clone(&store),
        Arc::clone(&protocol) as Arc<dyn Protocol>,
    )
    .await;
    reader.receive_known(None).await.unwrap();

    let desk_proto = Arc::new(SampleProtocol::default());
    desk_proto
        .collections
        .lock()
        .unwrap()
        .push(super::shared_flows::items());
    let mut desk = join_with(
        &w,
        "desk",
        &Permission::ALL,
        Arc::new(MemoryStore::new()),
        desk_proto as Arc<dyn Protocol>,
    )
    .await;
    desk.receive(None).await.unwrap();
    reader.receive_known(None).await.unwrap();
    protocol.log.lock().unwrap().clear();

    // Feed layout after initial sync:
    //   s_before: ordinary message (processed before budget stop)
    //   s_missed: Missed item (owes collection listing)
    //   s_deny:   deny change for `x` (fails once -> owed deny after Missed)
    //   s_after:  ordinary message after s_deny
    //   s_rec:    desk writes record in `items()` strictly after s_after so only
    //             s_missed's listing can fetch it while the walk is stopped at s_deny
    let (s_before, _) = w.note(reader.app_id(), "before-missed");
    let now = w.clock.now_ms();
    let s_missed = w.dispatch.push_missed(1, now, now);
    let x = [9; 32];
    manager.deny(&x).await.unwrap();
    let s_deny = w.dispatch.seq();
    let (s_after, _) = w.note(reader.app_id(), "after-deny");
    let target = RecordTarget::new(super::shared_flows::items(), b"after-missed");
    desk.put_record(&target, &super::shared_flows::value(&["listed"]), vec![])
        .await
        .unwrap();
    let s_rec = w.dispatch.seq();
    assert!(s_before < s_missed && s_missed < s_deny && s_deny < s_after && s_after < s_rec);

    // Read 1: real budget stop after s_before persists `feed_at` with `after == s_before`.
    let report1 = reader.receive_known_and_stop().await.unwrap();
    assert!(report1.more, "{report1:?}");
    let saved_feed_at: serde_json::Value = reader
        .reader()
        .get("feed_at")
        .await
        .unwrap()
        .expect("budget stop must persist feed_at");
    assert_eq!(saved_feed_at["after"], json!(s_before));
    assert_eq!(*protocol.log.lock().unwrap(), [("message", s_before)]);
    assert!(reader.records_of("sample.items").await.unwrap().is_empty());

    // Reload from store: PageProgress::resume picks up persisted `feed_at` without replaying
    // s_before, runs s_missed's collection listing (fetching `target` even before s_rec), and
    // stops at the failing owed deny s_deny before s_after.
    let id = reader.app_id();
    drop(reader);
    *protocol.sample.failing_deny.lock().unwrap() = 1;
    let mut reloaded = App::load(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        Arc::clone(&protocol) as Arc<dyn Protocol>,
        World::config(),
        id,
    )
    .await
    .unwrap();
    reloaded.receive_known(None).await.unwrap();
    assert_eq!(
        *protocol.log.lock().unwrap(),
        [("message", s_before), ("missed", s_missed)]
    );
    assert_eq!(reloaded.owed_protocol_calls().await.unwrap(), 1);
    assert_eq!(reloaded.cursor().seq, s_deny);
    assert_eq!(reloaded.records_of("sample.items").await.unwrap().len(), 1);

    // Reload again and retry: owed deny s_deny delivers strictly before s_after, no item is
    // skipped or duplicated, `feed_at` is cleared on completion, and cursor passes s_rec.
    drop(reloaded);
    let mut reloaded2 = App::load(
        w.env_on(store as Arc<dyn StateStore>),
        Arc::clone(&protocol) as Arc<dyn Protocol>,
        World::config(),
        id,
    )
    .await
    .unwrap();
    reloaded2.receive_known(None).await.unwrap();
    assert_eq!(
        *protocol.log.lock().unwrap(),
        [
            ("message", s_before),
            ("missed", s_missed),
            ("deny", s_deny),
            ("message", s_after),
        ]
    );
    assert_eq!(reloaded2.owed_protocol_calls().await.unwrap(), 0);
    assert!(!reloaded2.reader().exists("feed_at").await.unwrap());
    assert!(reloaded2.lists_copy().await.unwrap().deny.contains(&x));
    assert!(reloaded2.cursor().seq >= s_rec);
}
