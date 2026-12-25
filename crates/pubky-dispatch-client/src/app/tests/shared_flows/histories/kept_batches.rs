//! Moving and joining while the app keeps batches that have no answer yet, or may not write
//! (Dispatch spec 10.4 "Moving records").

use std::collections::BTreeSet;

use pubky_dispatch_core::http::{NoticeReason, RecoveryNotice};

use super::movable::movable;
use super::moving::{
    MOVE_AFTER, RECORDS, big, finished_of, finished_since, found_in_files, held, live_at_dispatch,
    move_all, paths, put_value, with_finished_records,
};
use super::*;
use crate::app::{KeptBatchStatus, SharedRecord};

fn unreachable_once(s: &Setup) {
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
}

async fn write(
    s: &Setup,
    app: &mut App,
    natural: &str,
    value: &[u8],
) -> Result<SharedRecord, AppError> {
    app.put_record(&s.target(natural), value, vec![]).await
}

/// An account at its storage quota: the Dispatch refuses a write that needs more, the app keeps
/// it, and its other writes wait behind it. A move goes ahead of it and makes the room, also where
/// a batch of the move itself didn't get through and waits behind it.
#[tokio::test]
async fn test_history_makes_the_room_a_kept_batch_waits_for() {
    for cut_off in [false, true] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        s.w.dispatch.fill_storage();
        let refused = write(&s, &mut phone, "more", &big("more")).await;
        let refused = refused.unwrap_err();
        assert_eq!(refused.code(), Some(ErrorCode::QuotaExceeded));
        let kept = refused.kept_batch().unwrap();
        let behind = write(&s, &mut phone, "other", &value(&["1"])).await;
        assert!(matches!(behind, Err(AppError::Ahead { .. })));
        if cut_off {
            unreachable_once(&s);
            let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
            let (_, error) = failed_at(s.w.homeserver.as_ref(), &mut phone, &mut run).await;
            assert!(error.kept_batch().is_some());
        }
        phone.receive(None).await.unwrap();
        assert!(RECORDS.iter().all(|r| live_at_dispatch(&s, &phone, r)));
        move_all(&s, &mut phone).await;
        let status = phone.kept_batch(kept).await.unwrap();
        assert!(matches!(status, Some(KeptBatchStatus::Kept { .. })));
        assert_eq!(phone.kept_batches().await.unwrap().len(), 1);
        phone.receive(None).await.unwrap();
        assert!(phone.kept_batches().await.unwrap().is_empty());
        assert!(live_at_dispatch(&s, &phone, "more"));
        let filed = BTreeSet::from_iter(RECORDS[..8].iter().copied());
        assert_eq!(found_in_files(&s, "new").await, filed, "{cut_off}");
    }
}

/// Have `app` keep a batch that names r0 in a condition and writes r1.
async fn keep_batch(s: &Setup, app: &mut App) {
    let named = app.record_key(&s.target("r0")).unwrap();
    let named = app.record_condition(&named).await.unwrap();
    let (target, later) = (s.target("r1"), big("later"));
    let written = app.record_op(&target, Some(&later), vec![named]).await;
    let batch = OpBatch::new().entry(written.unwrap());
    unreachable_once(s);
    let error = app.submit_batch(batch).await.unwrap_err();
    assert!(error.kept_batch().is_some());
}

/// A move leaves the records alone that a kept batch writes or names in a condition, so that batch
/// still goes through after it: one kept before the run, or while it wrote the file.
#[tokio::test]
async fn test_history_moves_no_record_that_a_kept_batch_names() {
    for before in [true, false] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let finished = finished_since(&s, &phone, 0).await;
        let mut open = before;
        if before {
            keep_batch(&s, &mut phone).await;
            assert_eq!(movable(&s, &phone).await, RECORDS[2..]);
        }
        let mut run = HistoryRun::moving(finished);
        while let Some(task) = phone.next_history_task(&mut run).await.unwrap() {
            let answer = task.run(s.w.homeserver.as_ref()).await;
            if !open && !paths(&s, StoredKind::Root).is_empty() {
                keep_batch(&s, &mut phone).await;
                open = true;
            }
            phone.finish_history_task(&mut run, answer).await.unwrap();
        }
        assert!(open);
        for natural in &RECORDS[..2] {
            assert!(live_at_dispatch(&s, &phone, natural), "{natural} {before}");
        }
        assert!(!live_at_dispatch(&s, &phone, "r2"), "{before}");
        phone.receive(None).await.unwrap();
        assert!(phone.kept_batches().await.unwrap().is_empty());
        let held = held(&s, &phone, "r1").await.unwrap();
        assert_eq!(held.content.value(), Some(big("later").as_slice()));
    }
}

/// So it does with a record that a received message writes, while that write has no answer.
#[tokio::test]
async fn test_history_moves_no_record_that_an_open_effect_writes() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    put_value(&s, &mut phone, "n1", &value(&["n1", "first"])).await;
    for natural in RECORDS {
        put_value(&s, &mut phone, natural, &big(natural)).await;
    }
    s.w.clock.advance_ms(MOVE_AFTER);
    phone.receive(None).await.unwrap();
    s.protocol.append_item_on_note.store(true, SeqCst);
    {
        let bob = s.peer.lock();
        let shop = &bob.apps[0];
        let (to, body) = ([phone.app_id()], json!({ "text": "another item" }));
        let (keys, cert) = (&shop.keys, &shop.cert);
        s.w.dispatch
            .send(bob.identity.key(), keys, cert, "sample.note", body, &to)
            .unwrap();
    }
    unreachable_once(&s);
    assert!(phone.receive_known(None).await.is_err());
    assert!(phone.state.pending_effect.is_some());
    let mut finished = finished_of(&s, &phone, &["n1"], 0).await;
    finished.extend(finished_since(&s, &phone, 0).await);
    finish(&s, &mut phone, &mut HistoryRun::moving(finished)).await;
    assert!(live_at_dispatch(&s, &phone, "n1"));
    assert!(!live_at_dispatch(&s, &phone, "r0"));
    phone.receive(None).await.unwrap();
    assert!(phone.state.pending_effect.is_none());
    let held = held(&s, &phone, "n1").await.unwrap();
    let expected = value(&["n1", "first", "second", "third"]);
    assert_eq!(held.content.value(), Some(expected.as_slice()));
}

/// While the service has the app recover first, there is nothing to judge, and a run asks for
/// nothing. Once the app has followed its provider, the records move.
#[tokio::test]
async fn test_history_moves_nothing_while_the_app_may_not_write() {
    let (s, mut phone) = Box::pin(with_finished_records()).await;
    let notice = RecoveryNotice {
        generation: 1,
        reason: NoticeReason::Behind,
        permanent: false,
    };
    s.w.dispatch.fail_next(Fault::Error {
        path: "/feed".into(),
        code: ErrorCode::RecoveryRequired,
        current: notice.to_current(),
    });
    assert!(phone.receive(None).await.unwrap().stopped);
    assert!(movable(&s, &phone).await.is_empty());
    assert_eq!(move_all(&s, &mut phone).await, 0);
    assert!(live_at_dispatch(&s, &phone, "r0"));
    phone.follow_provider().await.unwrap();
    assert_eq!(movable(&s, &phone).await, RECORDS);
    move_all(&s, &mut phone).await;
    assert!(!live_at_dispatch(&s, &phone, "r0"));
}

/// After a provider loss the app joins the indexes though it keeps a batch about another record.
#[tokio::test]
async fn test_history_join_goes_ahead_of_a_kept_batch() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    for file in &files {
        put_index(&s, &phone, std::slice::from_ref(file));
    }
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    unreachable_once(&s);
    let kept = write(&s, &mut phone, "c", &value(&["1"])).await;
    assert!(kept.unwrap_err().kept_batch().is_some());
    background(&s, &mut phone).await;
    assert_eq!(phone.kept_batches().await.unwrap().len(), 1);
    for (natural, file) in ["a", "b"].iter().zip(&files) {
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, natural).await, listed);
    }
}
