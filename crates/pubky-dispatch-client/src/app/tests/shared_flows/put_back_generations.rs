//! Put-back holds across key changes, provider loss and generations.

use super::*;

fn take_observation(
    app: &mut App,
    hold: crate::app::put_back::RecordHold,
    tx: &mut crate::app::state::Tx,
) {
    let duty = app.duty_cursor();
    let (view, holds) = app.record_callback_and_holds();
    crate::app::records::writer::take_put_back_observation(&view, holds, duty, hold, tx).unwrap();
}

#[track_caller]
fn assert_refused_stale_generation(status: &Option<crate::app::KeptBatchStatus>) {
    assert!(
        matches!(status, Some(crate::app::KeptBatchStatus::Dropped {
            reason: crate::app::KeptBatchDrop::Refused { code },
            ..
        }) if code == "stale_generation"),
        "{status:?}"
    );
}

#[tokio::test]
async fn test_record_put_back_provider_loss_ends_the_hold() {
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    assert!(replacement_at(&reader, &key).is_some());
    lose_to_another_service(&s);
    reader.refresh_identity().await.unwrap();
    // Ended in the loss's own commit: a follow without a read leaves no hold.
    reader.follow_provider().await.unwrap();
    assert!(reader.state.holds.put_backs_is_empty());
    reader.receive(None).await.unwrap();
    assert!(reader.state.holds.put_backs_is_empty());
    // The owner is told the wait ended, whether or not a replacement was signed.
    assert!(
        reader
            .unacknowledged_events_for("sample")
            .await
            .unwrap()
            .iter()
            .any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, reason, .. }
                if *k == key && reason == "provider_loss")
            )
    );
    assert!(
        reader
            .reader()
            .scan_raw(super::super::put_back::PREFIX)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A protocol beside [`ItemsProtocol`] that takes missed items alone.
#[derive(Default)]
struct Beside {
    /// The `seq` of each missed item it took, in order.
    missed: Mutex<Vec<u64>>,
    /// The `seq` of the missed item whose call fails.
    failing: Mutex<Option<u64>>,
}

impl Protocol for Beside {
    fn name(&self) -> String {
        "beside".into()
    }

    fn has_keys(&self, _: &str) -> bool {
        false
    }

    fn sent_between_own_apps(&self, _: &str) -> bool {
        false
    }

    fn check_scopes(&self, _: &Message, _: &AppCert, _: &AppCert) -> Result<(), String> {
        Err("beside: takes no messages".into())
    }

    fn accepts(&self, _: &AppCert) -> Vec<String> {
        Vec::new()
    }

    fn check_body(&self, _: &crate::app::ReceivedMessage) -> Result<(), String> {
        Err("beside: takes no messages".into())
    }

    fn resend_needed(
        &self,
        _: &crate::app::ResendNeeded,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        Ok(Vec::new())
    }

    fn missed(&self, missed: &MissedEntries) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        if *self.failing.lock().unwrap() == Some(missed.seq) {
            return Err(crate::error::StoreError::Unavailable.into());
        }
        self.missed.lock().unwrap().push(missed.seq);
        Ok(Vec::new())
    }
}

/// Reads until one says there is no more to read: how many it took.
async fn read_to_the_end(app: &mut App) -> usize {
    for reads in 1..50 {
        if !app.receive(None).await.unwrap().more {
            return reads;
        }
    }
    panic!("the reads don't end");
}

/// A protocol that lacks a call from before a provider loss stands in the lost sequence, at a
/// higher `seq` than any item since. That is no place in the current sequence: the other protocol
/// is told every item of it, in order, also while a hold bounds the cursor (Dispatch spec 8.3,
/// 10.3). The app may not read the lists: the gap that a loss leaves in the deny list would hold
/// every protocol until the call is taken.
#[tokio::test]
async fn test_receive_after_a_loss_tells_every_item_beside_a_call_from_before() {
    let s = Setup::new();
    let beside = Arc::new(Beside::default());
    let mut writer = s.join("wallet").await;
    let protocols = crate::app::ProtocolSet::new(vec![
        s.protocol.clone() as Arc<dyn Protocol>,
        beside.clone() as Arc<dyn Protocol>,
    ])
    .unwrap();
    let config = AppConfig {
        page_size: 1,
        ..World::config()
    };
    let mut permissions = ALL_PERMISSIONS.to_vec();
    permissions.retain(|permission| *permission != Permission::ListsRead);
    let request = s.approve(&app_keys("phone"), &permissions);
    let reader = App::join(s.env(), protocols, config, request);
    let mut reader = Box::pin(reader).await.unwrap();
    let now = s.w.clock.now_ms();
    let mut lacked = 0;
    for _ in 0..40 {
        lacked = s.w.dispatch.push_missed(1, now, now);
    }
    *beside.failing.lock().unwrap() = Some(lacked);
    read_to_the_end(&mut reader).await;
    assert_eq!(reader.told("beside"), (1, lacked - 1));

    let next = lose_to_another_service(&s);
    for app in [&mut writer, &mut reader] {
        app.refresh_identity().await.unwrap();
        app.follow_provider().await.unwrap();
        read_to_the_end(app).await;
    }
    let target = s.target("protected");
    put_items(&mut writer, &target, &["trusted"]).await;
    read_to_the_end(&mut reader).await;
    s.protocol.hold_deletes.store(true, SeqCst);
    writer.delete_record(&target, vec![]).await.unwrap();
    read_to_the_end(&mut reader).await;
    assert_ne!(
        reader
            .state
            .holds
            .min_cursor_floor(reader.state.cursor, None),
        u64::MAX
    );
    assert_eq!(reader.cursor().generation, 2);

    s.protocol.sample.missed.lock().unwrap().clear();
    beside.missed.lock().unwrap().clear();
    let later: Vec<_> = (0..10).map(|_| next.push_missed(1, now, now)).collect();
    assert!(later.iter().all(|seq| *seq < lacked - 1));
    assert!(read_to_the_end(&mut reader).await > 1);
    let told: Vec<_> = {
        let missed = s.protocol.sample.missed.lock().unwrap();
        missed.iter().map(|missed| missed.seq).collect()
    };
    assert_eq!(told, later);
    assert_eq!(reader.told("beside"), (1, lacked - 1));
    assert!(beside.missed.lock().unwrap().is_empty());
    // It is told all of them too, once it takes the call.
    *beside.failing.lock().unwrap() = None;
    read_to_the_end(&mut reader).await;
    assert_eq!(
        *beside.missed.lock().unwrap(),
        [&[lacked], &later[..]].concat()
    );
}

fn ended_by_generation(events: &[AppEvent], key: &[u8; 32]) -> bool {
    ended_by_generation_count(events, key) > 0
}

/// A reader that hadn't read the delete when the generation changed reads it as an item
/// of the earlier generation: its wait ends at its observation, told once, and once every
/// cursor passed the delete and the Dispatch forgot it, no alarm follows (Dispatch spec 10.3).
async fn delete_first_read_after_the_change(
    change: impl FnOnce(&Setup) -> Arc<crate::testing::ScriptedDispatch>,
) {
    let s = Setup::new();
    let (_writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    assert!(replacement_at(&reader, &key).is_none());
    let next = change(&s);
    let mut events = read_put_back_events(&mut reader, 6).await;
    assert_eq!(reader.cursor().generation, 2, "{events:?}");
    assert_eq!(ended_by_generation_count(&events, &key), 1, "{events:?}");
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::PutBackWaits { key: k, .. } if *k == key))
    );
    assert!(replacement_at(&reader, &key).is_none());
    reader.flush_cursor().await.unwrap();
    assert!(next.app(&reader.app_id()).cursor >= deleted);
    assert!(
        !next.lock().shared.records.contains_key(&key),
        "the delete is forgotten"
    );
    events.extend(read_put_back_events(&mut reader, 3).await);
    assert!(reader.alarm().is_none(), "{events:?}");
    assert_eq!(ended_by_generation_count(&events, &key), 1, "{events:?}");
}

#[tokio::test]
async fn test_record_put_back_key_change_before_the_delete_is_read_ends_at_its_observation() {
    Box::pin(delete_first_read_after_the_change(change_the_key_in_place)).await;
}

#[tokio::test]
async fn test_record_put_back_frozen_move_before_the_delete_is_read_ends_at_its_observation() {
    Box::pin(delete_first_read_after_the_change(move_frozen)).await;
}

#[tokio::test]
async fn test_record_put_back_hold_of_an_earlier_generation_met_by_a_try_ends() {
    // However one came to stand, a hold of an earlier generation is ended by the first try
    // that meets it, its owner told.
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let hold = replacement_at(&reader, &key).unwrap().clone();
    reader.state.meta.generation += 1;
    reader.try_put_back(hold).await.unwrap();
    assert!(replacement_at(&reader, &key).is_none());
    assert_eq!(
        ended_by_generation_count(
            &reader.unacknowledged_events_for("sample").await.unwrap(),
            &key
        ),
        1
    );
}

#[tokio::test]
async fn test_record_put_back_observing_hold_of_an_earlier_generation_ends_at_its_observation() {
    // A hold whose owner hasn't saved its first observation is left as it is by the
    // generation change, which writes nothing for it: the owner takes the deletion's
    // evidence, and its answer ends the wait.
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let id = replacement_at(&reader, &key).unwrap().observation.id();
    reader.state.holds.put_back_mut(&id).unwrap().observing = true;
    reader.state.meta.generation += 1;
    let mut tx = reader.tx().unwrap();
    reader.end_earlier_put_backs(&mut tx).await.unwrap();
    assert!(tx.is_empty());
    let hold = replacement_at(&reader, &key).unwrap().clone();
    assert!(hold.observing);
    let mut tx = reader.tx().unwrap();
    take_observation(&mut reader, hold, &mut tx);
    reader.commit(tx).await.unwrap();
    assert!(replacement_at(&reader, &key).is_none());
    let events = reader.unacknowledged_events_for("sample").await.unwrap();
    assert_eq!(ended_by_generation_count(&events, &key), 1);
}

#[tokio::test]
async fn test_record_put_back_observing_hold_with_a_sent_replacement_ends_at_its_next_try() {
    // With a replacement sent, the owner's answer keeps the hold for its next try, which
    // ends it, keeping the replacement for its answer and naming it to the owner.
    Box::pin(async {
        let (_s, mut reader, _, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }])
        .await;
        let id = replacement_at(&reader, &key).unwrap().observation.id();
        reader.state.holds.put_back_mut(&id).unwrap().observing = true;
        reader.state.meta.generation += 1;
        let mut tx = reader.tx().unwrap();
        reader.end_earlier_put_backs(&mut tx).await.unwrap();
        assert!(tx.is_empty());
        let hold = replacement_at(&reader, &key).unwrap().clone();
        let mut tx = reader.tx().unwrap();
        take_observation(&mut reader, hold, &mut tx);
        reader.commit(tx).await.unwrap();
        let hold = replacement_at(&reader, &key).unwrap().clone();
        assert!(!hold.observing);
        reader.try_put_back(hold).await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        let events = reader.unacknowledged_events_for("sample").await.unwrap();
        assert!(
            events.iter().any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, batch_id: Some(b), .. }
                if *k == key && *b == batch_id)
            ),
            "{events:?}"
        );
        assert!(matches!(
            reader.kept_batch(batch_id).await.unwrap(),
            Some(crate::app::KeptBatchStatus::Kept { .. })
        ));
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_unsent_replacement_at_an_earlier_observation_ends_with_it() {
    // A replacement signed and never sent goes with the wait an earlier-generation
    // observation ends: the owner is told it ended, not that it waits.
    Box::pin(async {
        let (_s, mut reader, _, _, key, _) = replacement_sent(vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }])
        .await;
        let id = replacement_at(&reader, &key).unwrap().observation.id();
        let held = reader.state.holds.put_back_mut(&id).unwrap();
        held.pending.as_mut().unwrap().kept_ms = None;
        held.cursor_generation = None;
        held.observing = true;
        let waits = |events: &[AppEvent]| {
            events
                .iter()
                .filter(|e| matches!(e, AppEvent::PutBackWaits { key: k, .. } if *k == key))
                .count()
        };
        let waits_before = waits(&reader.unacknowledged_events_for("sample").await.unwrap());
        reader.state.meta.generation += 1;
        let hold = replacement_at(&reader, &key).unwrap().clone();
        let mut tx = reader.tx().unwrap();
        take_observation(&mut reader, hold, &mut tx);
        reader.commit(tx).await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        let events = reader.unacknowledged_events_for("sample").await.unwrap();
        assert_eq!(ended_by_generation_count(&events, &key), 1);
        assert_eq!(waits(&events), waits_before);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_replacement_sent_past_the_window_is_dropped_in_the_change() {
    // Past the window in which an answer decides, the change itself drops the replacement:
    // it takes no kept-batch room and reads as dropped at once.
    Box::pin(async {
        let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }])
        .await;
        s.w.clock.advance_ms(31 * DAY_MS);
        reader.state.meta.generation += 1;
        let mut tx = reader.tx().unwrap();
        reader.end_earlier_put_backs(&mut tx).await.unwrap();
        reader.commit(tx).await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        let status = reader.kept_batch(batch_id).await.unwrap();
        assert_dropped_uncertain(&status);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_held_cursor_ahead_of_a_sent_move_still_tells() {
    // The move a replacement's first send carried is counted as sent, no further: a
    // service cursor past it, moved by another instance, is still told as ahead (Dispatch
    // spec 8.3).
    Box::pin(async {
        let (s, mut reader, _, _, key, _) = replacement_sent(vec![
            Fault::LoseAnswer { path: "ops".into() },
            Fault::Unreachable {
                path: "feed".into(),
                after: 0,
            },
        ])
        .await;
        assert!(
            replacement_at(&reader, &key)
                .unwrap()
                .cursor_generation
                .is_some()
        );
        let changed = change_the_key_in_place(&s);
        let events = read_put_back_events(&mut reader, 4).await;
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, AppEvent::HeldCursorAhead { .. })),
            "{events:?}"
        );
        let me = reader.app_id();
        let position = reader.cursor().seq.max(reader.state.cursor.sent);
        for n in 0..4 {
            super::providers::note_at(&s.w, &changed, me, &format!("later {n}"));
        }
        changed.move_cursor(me, position + 3).unwrap();
        let events = read_put_back_events(&mut reader, 2).await;
        assert!(
            events
                .iter()
                .any(|e| matches!(e, AppEvent::HeldCursorAhead { held, .. }
                if *held == position + 3)),
            "{events:?}"
        );
    })
    .await;
}

/// A replacement sent at generation 1, its answer lost or never given as `fault` says,
/// then a frozen move: the import answers its resend, and `expected` is what became of it.
async fn frozen_move_settles(fault: Vec<Fault>, applied: bool) {
    let (s, mut reader, _, _, key, batch_id) = replacement_sent(fault).await;
    let next = move_frozen(&s);
    let events = read_put_back_events(&mut reader, 6).await;
    assert_eq!(reader.cursor().generation, 2, "{events:?}");
    assert!(replacement_at(&reader, &key).is_none());
    reader.flush_cursor().await.unwrap();
    let status = reader.kept_batch(batch_id).await.unwrap();
    if applied {
        assert!(
            matches!(status, Some(crate::app::KeptBatchStatus::Applied { .. })),
            "{status:?}"
        );
    } else {
        assert_refused_stale_generation(&status);
    }
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::KeptBatchSignedAgain { .. })),
        "{events:?}"
    );
    assert!(!next.applied().iter().any(|op| op.body().generation == 2
        && matches!(&op.body().kind, OpKind::RecordPut(put) if put.key == key)));
}

#[tokio::test]
async fn test_record_put_back_frozen_move_import_answers_an_applied_replacement() {
    Box::pin(frozen_move_settles(
        vec![
            Fault::LoseAnswer { path: "ops".into() },
            Fault::Unreachable {
                path: "feed".into(),
                after: 0,
            },
        ],
        true,
    ))
    .await;
}

#[tokio::test]
async fn test_record_put_back_frozen_move_import_refuses_a_replacement_never_applied() {
    Box::pin(frozen_move_settles(
        vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }],
        false,
    ))
    .await;
}

#[tokio::test]
async fn test_record_put_back_staged_replacement_survives_a_second_key_change_unchanged() {
    // Kept at the first change, its resend unanswered there, the replacement goes on
    // unchanged through a second: never signed again, and its owner told once.
    Box::pin(async {
        let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }])
        .await;
        let second = change_the_key_in_place(&s);
        for _ in 0..4 {
            second.fail_next(Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            });
        }
        reader.refresh_identity().await.unwrap();
        let _ = reader.follow_provider().await;
        assert_eq!(reader.cursor().generation, 2);
        assert!(matches!(
            reader.kept_batch(batch_id).await.unwrap(),
            Some(crate::app::KeptBatchStatus::Kept { .. })
        ));
        let third = change_the_key_again(&s, &second, 3);
        let events = read_put_back_events(&mut reader, 6).await;
        assert_eq!(reader.cursor().generation, 3, "{events:?}");
        let status = reader.kept_batch(batch_id).await.unwrap();
        assert_refused_stale_generation(&status);
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, AppEvent::KeptBatchSignedAgain { .. })),
            "{events:?}"
        );
        assert!(
            !third
                .applied()
                .iter()
                .any(|op| matches!(&op.body().kind, OpKind::RecordPut(put) if put.key == key))
        );
        assert_eq!(
            ended_by_generation_count(
                &reader.unacknowledged_events_for("sample").await.unwrap(),
                &key
            ),
            1
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_loss_after_a_key_change_drops_the_staged_replacement() {
    // A loss right after a key change: the replacement kept there is dropped, of unknown
    // outcome, the owner told no second time, and the cursor's sent move goes with the
    // lost sequence (Dispatch spec 12.6).
    use super::providers::{NEXT, next_key, publish_at};
    Box::pin(async {
        let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![
            Fault::LoseAnswer { path: "ops".into() },
            Fault::Unreachable {
                path: "feed".into(),
                after: 0,
            },
        ])
        .await;
        let second = change_the_key_in_place(&s);
        for _ in 0..4 {
            second.fail_next(Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            });
        }
        reader.refresh_identity().await.unwrap();
        let _ = reader.follow_provider().await;
        assert_eq!(reader.cursor().generation, 2);
        // The move its first send carried is kept with the batch.
        assert!(
            reader
                .kept_batches()
                .await
                .unwrap()
                .iter()
                .any(|(id, pending)| *id == batch_id && pending.cursor_seq.is_some())
        );
        s.w.clock.advance_ms(60_000);
        let signing = next_key();
        let next = crate::testing::ScriptedDispatch::recovering(
            &s.w.alice,
            signing.to_bytes(),
            Arc::clone(&s.w.clock),
            3,
            2,
        )
        .unwrap();
        s.router.add_dispatch(NEXT, &next);
        publish_at(
            &s.w,
            &next,
            pubky_dispatch_core::records::Inbox::new(NEXT, signing.verifying_key().to_bytes()),
            3,
            Some(2),
        );
        second.lock().not_hosted_unpinned = true;
        reader.refresh_identity().await.unwrap();
        let _ = reader.follow_provider().await;
        assert_eq!(reader.cursor().generation, 3);
        assert_eq!(reader.state.cursor.sent, 0);
        let status = reader.kept_batch(batch_id).await.unwrap();
        assert_dropped_uncertain(&status);
        let events = reader.unacknowledged_events_for("sample").await.unwrap();
        let ended = events
            .iter()
            .filter(|e| matches!(e, AppEvent::PutBackRefused { key: k, .. } if *k == key))
            .count();
        assert_eq!(ended, 1, "{events:?}");
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_owner_writes_back_over_a_delete_not_forgotten() {
    // Another current app hasn't passed the delete, so the Dispatch still holds it: the
    // owner's write after the end builds on that delete and lands at generation 2.
    let s = Setup::new();
    let _idle = s.join("tablet").await;
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let changed = change_the_key_in_place(&s);
    let events = read_put_back_events(&mut reader, 4).await;
    assert!(ended_by_generation(&events, &key), "{events:?}");
    assert!(changed.lock().shared.records.contains_key(&key));
    let written = reader
        .put_record(&target, &value(&["trusted"]), vec![])
        .await
        .unwrap();
    assert_eq!(written.version.generation, 2);
}

#[tokio::test]
async fn test_record_put_back_restored_hold_ends_once_at_a_key_change() {
    // A backup taken while the hold stood, restored onto another store: the key change
    // ends the hold, and the delete the restored feed shows again starts no second wait.
    Box::pin(async {
        let s = Setup::new();
        let (_writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        assert!(replacement_at(&reader, &key).is_some());
        let backup = reader.backup().await.unwrap();
        drop(reader);
        let mut restored = s.restore_fresh(&backup).await.unwrap();
        let changed = change_the_key_in_place(&s);
        let mut events = read_put_back_events(&mut restored, 6).await;
        assert_eq!(restored.cursor().generation, 2, "{events:?}");
        assert!(replacement_at(&restored, &key).is_none());
        restored.flush_cursor().await.unwrap();
        assert!(changed.app(&restored.app_id()).cursor >= deleted);
        events.extend(read_put_back_events(&mut restored, 3).await);
        assert!(restored.alarm().is_none(), "{events:?}");
        assert_eq!(
            ended_by_generation_count(
                &restored.unacknowledged_events_for("sample").await.unwrap(),
                &key
            ),
            1,
            "{events:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_newer_backup_in_place_ends_an_older_store_hold() {
    // A backup of generation 2 restored in place over a store still at generation 1 with
    // a hold: the merged hold of the earlier generation ends at the first read, with no
    // alarm (Dispatch spec 10.3).
    Box::pin(async {
        let (_s, mut restored, key, _) = newer_backup_in_place(false, false, false, false).await;
        let events = read_put_back_events(&mut restored, 4).await;
        assert!(replacement_at(&restored, &key).is_none(), "{events:?}");
        assert!(
            restored
                .reader()
                .scan_raw(super::super::put_back::PREFIX)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(restored.alarm().is_none(), "{events:?}");
        // Told twice: the plain backup carries the first refusal, and the older store's hold
        // it merged in ends again. Duty events are delivered at least once, and the owner's
        // conditional write can't apply twice.
        assert_eq!(
            ended_by_generation_count(
                &restored.unacknowledged_events_for("sample").await.unwrap(),
                &key
            ),
            2
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_layered_backup_in_place_after_a_loss_keeps_the_hold_to_end_it() {
    // A layered backup holds a waiting hold and its owner's receipt; the store learned of a
    // provider loss that ends that hold's generation. The restore in place drops the
    // backup's copy for the loss, merges the store's back, and the loss ends it, told
    // (Dispatch spec 10.3).
    use super::providers::{NEXT, next_key, publish_at};
    Box::pin(async {
        let s = Setup::new();
        s.protocol.prepare_with_receipt.store(true, SeqCst);
        let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        let id = replacement_at(&reader, &key).unwrap().observation.id();
        assert!(reader.state.holds.contains_receipt(&id));
        let backup = reader.backup_layered().await.unwrap();
        s.w.clock.advance_ms(60_000);
        let signing = next_key();
        let next = crate::testing::ScriptedDispatch::recovering(
            &s.w.alice,
            signing.to_bytes(),
            Arc::clone(&s.w.clock),
            2,
            1,
        )
        .unwrap();
        s.router.add_dispatch(NEXT, &next);
        publish_at(
            &s.w,
            &next,
            pubky_dispatch_core::records::Inbox::new(NEXT, signing.verifying_key().to_bytes()),
            2,
            Some(1),
        );
        s.w.dispatch.lock().not_hosted_unpinned = true;
        reader.refresh_identity().await.unwrap();
        drop(reader);
        let mut restored = s.restore_in_place(&backup).await.unwrap();
        assert!(replacement_at(&restored, &key).is_some());
        restored.refresh_identity().await.unwrap();
        let _ = restored.follow_provider().await;
        let _ = read_put_back_events(&mut restored, 2).await;
        assert!(replacement_at(&restored, &key).is_none());
        let events = restored.unacknowledged_events_for("sample").await.unwrap();
        assert!(
            events.iter().any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, reason, .. }
                if *k == key && reason == "provider_loss")
            ),
            "{events:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_newer_layered_backup_in_place_names_a_replacement_the_store_sent() {
    // The older store sent a replacement the backup never saw: its hold is merged back, so
    // its end names that replacement, which stays tracked (Dispatch spec 10.3).
    Box::pin(async {
        let (_s, mut restored, key, sent) = newer_backup_in_place(true, false, true, false).await;
        let sent = sent.unwrap();
        let _ = read_put_back_events(&mut restored, 4).await;
        let events = restored.unacknowledged_events_for("sample").await.unwrap();
        assert!(
            events.iter().any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, batch_id: Some(b), .. }
                if *k == key && *b == sent)
            ),
            "{events:?}"
        );
        assert!(restored.kept_batch(sent).await.unwrap().is_some());
    })
    .await;
}

/// A multi-device reader whose hold of generation 1 has a replacement sent, unanswered,
/// and its owner's observation still owed when the key changes in place, with the record
/// written again in generation 1 after the delete: the change leaves the hold as it is, and
/// the next read meets that successor before any try.
async fn successor_after_a_change(publish: bool) -> (Setup, App, [u8; 32], [u8; 16]) {
    let s = Setup::new();
    let (mut writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    reader.set_multi_device(true).await.unwrap();
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    for _ in 0..8 {
        s.w.dispatch.fail_next(Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        });
    }
    let _ = reader.receive_known(None).await;
    s.w.dispatch.lock().faults.clear();
    let pending = replacement_at(&reader, &key)
        .and_then(|hold| hold.pending.clone())
        .unwrap();
    assert!(pending.kept_ms.is_some());
    let sent = crate::client::Batch::from_body(pending.body)
        .unwrap()
        .id()
        .unwrap();
    s.protocol.publish_records.store(publish, SeqCst);
    s.protocol.hold_deletes.store(true, SeqCst);
    let id = reader.app_id();
    drop(reader);
    let mut reader = s.load(id).await.unwrap();
    put_items(&mut writer, &target, &["trusted", "later"]).await;
    read_on(&mut writer).await;
    let hold_id = replacement_at(&reader, &key).unwrap().observation.id();
    let mut hold = reader.state.holds.put_back(&hold_id).unwrap().clone();
    hold.observing = true;
    let mut tx = reader.tx().unwrap();
    let store_reader = reader.reader();
    let state = &mut *reader.state;
    let records = crate::app::records::store::RecordStore::new(
        &store_reader,
        &state.meta,
        &state.own_doc,
        &state.naming,
        &state.cert,
        &state.checked,
        &reader.protocols,
    );
    state
        .holds
        .stage_validated_put_back(hold, &records, &mut tx)
        .unwrap();
    reader.commit(tx).await.unwrap();
    let changed = change_the_key_in_place(&s);
    for _ in 0..12 {
        changed.fail_next(Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        });
    }
    reader.refresh_identity().await.unwrap();
    let _ = reader.follow_provider().await;
    changed.lock().faults.clear();
    let id = reader.app_id();
    drop(reader);
    let reader = s.load(id).await.unwrap();
    assert_eq!(reader.state.meta.generation, 2);
    assert!(replacement_at(&reader, &key).is_some_and(|hold| hold.observing));
    // One read lists the collections again and stops before the feed.
    let mut reader = reader;
    changed.fail_next(Fault::Unreachable {
        path: "feed".into(),
        after: 0,
    });
    let _ = reader.receive_known(None).await;
    changed.lock().faults.clear();
    assert!(replacement_at(&reader, &key).is_some());
    (s, reader, key, sent)
}

#[tokio::test]
async fn test_record_put_back_change_left_hold_meets_a_successor_to_merge() {
    // The owner would merge the successor: nothing is signed against the earlier
    // generation, the reads go on, and the hold ends, naming its replacement (Dispatch spec
    // 10.3).
    Box::pin(async {
        let (_s, mut reader, key, sent) = successor_after_a_change(true).await;
        let _ = read_put_back_events(&mut reader, 4).await;
        reader.receive(None).await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        let events = reader.unacknowledged_events_for("sample").await.unwrap();
        assert!(
            events.iter().any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, batch_id: Some(b), .. }
                if *k == key && *b == sent)
            ),
            "{events:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_change_left_hold_meets_a_successor_to_wait_for() {
    // The owner would wait for the successor: no wait is told for a hold that can only
    // end, and its end names its replacement (Dispatch spec 10.3).
    Box::pin(async {
        let (_s, mut reader, key, sent) = successor_after_a_change(false).await;
        let told = waits_count(
            &reader.unacknowledged_events_for("sample").await.unwrap(),
            &key,
        );
        let _ = read_put_back_events(&mut reader, 4).await;
        reader.receive(None).await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        let events = reader.unacknowledged_events_for("sample").await.unwrap();
        assert_eq!(waits_count(&events, &key), told, "{events:?}");
        assert!(
            events.iter().any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, batch_id: Some(b), .. }
                if *k == key && *b == sent)
            ),
            "{events:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_earlier_generation_successor_to_merge_ends_the_hold() {
    // The feed shows a successor of the delete's own generation to a hold the restore
    // merged in, one of an earlier generation: the owner isn't asked to merge, nothing is
    // signed against that generation, and the hold ends, the reads going on (Dispatch spec
    // 10.3).
    Box::pin(async {
        let (s, mut restored, key, _) = newer_backup_in_place(false, true, true, true).await;
        s.protocol.publish_records.store(true, SeqCst);
        let _ = read_put_back_events(&mut restored, 4).await;
        restored.receive(None).await.unwrap();
        assert!(replacement_at(&restored, &key).is_none());
        let events = restored.unacknowledged_events_for("sample").await.unwrap();
        assert_eq!(waits_count(&events, &key), 0, "{events:?}");
        assert!(ended_by_generation(&events, &key), "{events:?}");
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_earlier_generation_successor_to_wait_for_tells_no_wait() {
    // The same successor, the owner answering it would wait: no wait is told for a hold
    // that can only end, and its end names the replacement the store sent (Dispatch spec
    // 10.3).
    Box::pin(async {
        let (_s, mut restored, key, sent) = newer_backup_in_place(false, true, true, true).await;
        let sent = sent.unwrap();
        let _ = read_put_back_events(&mut restored, 4).await;
        restored.receive(None).await.unwrap();
        assert!(replacement_at(&restored, &key).is_none());
        let events = restored.unacknowledged_events_for("sample").await.unwrap();
        assert_eq!(waits_count(&events, &key), 0, "{events:?}");
        assert!(
            events.iter().any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, batch_id: Some(b), .. }
                if *k == key && *b == sent)
            ),
            "{events:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_newer_backup_in_place_tells_no_wait_for_an_older_store_hold() {
    // The older store's hold, merged in by the restore, can only end: its wait isn't told
    // again (Dispatch spec 10.3).
    Box::pin(async {
        let (_s, mut restored, key, _) = newer_backup_in_place(false, true, false, false).await;
        assert!(replacement_at(&restored, &key).is_some());
        let events = restored.unacknowledged_events_for("sample").await.unwrap();
        assert_eq!(waits_count(&events, &key), 0, "{events:?}");
        let events = read_put_back_events(&mut restored, 4).await;
        assert!(replacement_at(&restored, &key).is_none(), "{events:?}");
        let events = restored.unacknowledged_events_for("sample").await.unwrap();
        assert_eq!(waits_count(&events, &key), 0, "{events:?}");
        assert_eq!(ended_by_generation_count(&events, &key), 1);
    })
    .await;
}

/// A backup of generation 2, layered or plain, restored in place over a store still at
/// generation 1 with a hold, followed without a read: the backup's cursor is still behind
/// the delete, so the restore keeps the older store's hold beside it. With `ack`, every
/// event told before each backup is acknowledged. With `fork_sends`, the older store sends a
/// replacement first, left unanswered: its batch ID is returned. With `successor`, the record
/// is written again in generation 1, after the delete, before the key changes.
async fn newer_backup_in_place(
    layered: bool,
    ack: bool,
    fork_sends: bool,
    successor: bool,
) -> (Setup, App, [u8; 32], Option<[u8; 16]>) {
    let s = Setup::new();
    let (mut writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    if ack {
        ack_all(&mut reader).await;
    }
    let older = reader.backup().await.unwrap();
    // The older store is this state of the reader's own, which registers no key.
    let me = reader.app_id();
    let other = put_back(&entries(&s.w.store, &me), &me);
    let mut copy = App::load(
        s.env_on(Arc::clone(&other) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        me,
    )
    .await
    .unwrap();
    assert!(replacement_at(&copy, &key).is_some());
    if ack {
        ack_all(&mut copy).await;
    }
    let mut sent = None;
    if fork_sends {
        s.protocol.hold_deletes.store(false, SeqCst);
        s.protocol.publish_records.store(true, SeqCst);
        for _ in 0..8 {
            s.w.dispatch.fail_next(Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            });
        }
        let _ = copy.receive_known(None).await;
        let pending = replacement_at(&copy, &key)
            .and_then(|hold| hold.pending.clone())
            .unwrap();
        assert!(pending.kept_ms.is_some());
        sent = crate::client::Batch::from_body(pending.body).unwrap().id();
        s.w.dispatch.lock().faults.clear();
        s.protocol.publish_records.store(false, SeqCst);
        s.protocol.hold_deletes.store(true, SeqCst);
    }
    drop(copy);
    if successor {
        put_items(&mut writer, &target, &["trusted", "later"]).await;
        read_on(&mut writer).await;
    }
    change_the_key_in_place(&s);
    reader.refresh_identity().await.unwrap();
    reader.follow_provider().await.unwrap();
    assert_eq!(reader.cursor().generation, 2);
    if ack {
        ack_all(&mut reader).await;
    }
    let newer = if layered {
        reader.backup_layered().await.unwrap()
    } else {
        reader.backup().await.unwrap()
    };
    assert!(newer.cursor.seq < replacement_at_seq(&older, &key));
    let restored = App::restore(
        s.env_on(Arc::clone(&other) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &newer,
    )
    .await
    .unwrap();
    (s, restored, key, sent)
}

fn replacement_at_seq(backup: &crate::app::AppBackup, key: &[u8; 32]) -> u64 {
    backup
        .put_backs
        .iter()
        .find(|hold| hold.observation.key == *key)
        .map(|hold| hold.observation.seq)
        .unwrap()
}

#[tokio::test]
async fn test_record_put_back_ended_wait_keeps_a_receipt_of_its_delete() {
    // An ended wait keeps a receipt of its delete, at a generation change and at an
    // observation alike: a feed page or a view that shows the same delete again starts no
    // second wait (Dispatch spec 10.3).
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let hold = replacement_at(&reader, &key).unwrap().clone();
    let id = hold.observation.id();
    reader.state.meta.generation += 1;
    let mut tx = reader.tx().unwrap();
    reader.end_earlier_put_backs(&mut tx).await.unwrap();
    reader.commit(tx).await.unwrap();
    assert!(reader.state.holds.contains_receipt(&id));
    // The same delete observed again, its receipt gone: ended at the observation, which
    // keeps the receipt again.
    let mut tx = reader.tx().unwrap();
    reader
        .state
        .holds
        .retire_for_scope(key, &reader.state.cert, &mut tx)
        .unwrap();
    reader.commit(tx).await.unwrap();
    assert!(!reader.state.holds.contains_receipt(&id));
    let observed = crate::app::put_back::RecordHold::from_observation(
        hold.observation,
        reader.state.cursor.at_service,
    );
    let mut tx = reader.tx().unwrap();
    take_observation(&mut reader, observed, &mut tx);
    reader.commit(tx).await.unwrap();
    assert!(reader.state.holds.contains_receipt(&id));
    assert!(replacement_at(&reader, &key).is_none());
}

#[tokio::test]
async fn test_record_put_back_key_change_settles_an_applied_replacement_by_its_proofs() {
    // Applied at generation 1, its answer lost: sent again unchanged after the key change,
    // the original proofs answer it, and the record keeps the replacement (Dispatch spec 12.5
    // "Kept batches").
    Box::pin(async {
        let (s, mut reader, target, _, key, batch_id) =
            // The read stops before the feed shows the write.
            replacement_sent(vec![
                Fault::LoseAnswer { path: "ops".into() },
                Fault::Unreachable {
                    path: "feed".into(),
                    after: 0,
                },
            ])
            .await;
        // Its first send carried the cursor move through the delete.
        assert!(
            replacement_at(&reader, &key)
                .unwrap()
                .cursor_generation
                .is_some()
        );
        let changed = change_the_key_in_place(&s);
        let applied = changed.applied().len();
        let events = read_put_back_events(&mut reader, 4).await;
        // The service's cursor is the one the app itself sent: nothing ahead, nothing
        // missed (Dispatch spec 8.3).
        assert!(
            !events.iter().any(|e| matches!(
                e,
                AppEvent::HeldCursorAhead { .. } | AppEvent::Missed { .. }
            )),
            "{events:?}"
        );
        assert!(
            events.iter().any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, batch_id: Some(id), .. }
            if *k == key && *id == batch_id)
            ),
            "{events:?}"
        );
        reader.flush_cursor().await.unwrap();
        let status = reader.kept_batch(batch_id).await.unwrap();
        assert!(
            matches!(status, Some(crate::app::KeptBatchStatus::Applied { .. })),
            "{status:?}"
        );
        assert_eq!(changed.applied().len(), applied);
        let RecordRead::Fresh(current) = reader.read_record_fresh(&target).await.unwrap() else {
            panic!("expected the replacement")
        };
        assert_eq!(current.version.generation, 1);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_full_kept_batches_drop_the_replacement_and_the_move_goes_on() {
    // A replacement the kept batches have no room for is dropped, of unknown outcome: the
    // move never waits on room.
    use super::providers::{NEXT, freeze_for, next_key, publish_at};
    Box::pin(async {
        let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }])
        .await;
        let n_key = next_key();
        s.w.dispatch.freeze(&freeze_for(&s.w, &n_key, 2)).unwrap();
        // While frozen every batch is kept: fill what kept batches may take, largest first.
        let mut n = 0u32;
        let mut size = (7 << 20) / 2;
        while size >= 16 {
            let mut pubky = [40u8; 32];
            pubky[..4].copy_from_slice(&n.to_le_bytes());
            n += 1;
            let batch = crate::app::OpBatch::for_protocol("sample")
                .op(OpKind::AllowPut {
                    pubky,
                    reason: PeerReason::Kept,
                })
                .local(crate::app::LocalWrite::Put {
                    key: format!("big/{n}").into_bytes(),
                    value: vec![1u8; size],
                });
            if let Err(AppError::Refused(crate::app::Refusal::NotNow(why))) =
                reader.submit_batch(batch).await
                && why.contains("not kept")
            {
                size /= 2;
            }
        }
        let next = s.w.dispatch.import_into(n_key.to_bytes());
        s.router.add_dispatch(NEXT, &next);
        publish_at(
            &s.w,
            &next,
            pubky_dispatch_core::records::Inbox::new(NEXT, n_key.verifying_key().to_bytes()),
            2,
            None,
        );
        let events = read_put_back_events(&mut reader, 4).await;
        assert_eq!(reader.cursor().generation, 2, "{events:?}");
        assert!(
            events.iter().any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, batch_id: Some(id), .. }
            if *k == key && *id == batch_id)
            ),
            "{events:?}"
        );
        let status = reader.kept_batch(batch_id).await.unwrap();
        assert_dropped_uncertain(&status);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_absence_ignores_a_hold_of_an_earlier_generation() {
    // Only a hold of the cursor's generation protects: once the Dispatch forgot a delete of
    // an earlier one, its absence is no rollback (Dispatch spec 10.3).
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let hold = replacement_at(&reader, &key).unwrap();
    assert!(hold.protects);
    let generation = hold.observation.generation;
    let seq = hold.observation.seq + 10;
    reader.state.cursor.generation += 1;
    let later = crate::app::FeedPosition {
        generation: generation + 1,
        seq,
    };
    async fn put_back_absence_is_current(
        app: &mut App,
        key: &[u8; 32],
        through: crate::app::FeedPosition,
    ) -> Result<bool, AppError> {
        let records = app.records();
        match app
            .state
            .holds
            .check_absence(&records, app.state.cursor.generation, key, through)?
        {
            Ok(current) => Ok(current),
            Err(reason) => Err(app
                .raise(crate::app::Alarm::Rollback {
                    reason: reason.into(),
                })
                .await),
        }
    }
    assert!(
        put_back_absence_is_current(&mut reader, &key, later)
            .await
            .is_ok()
    );
    assert!(reader.alarm().is_none());
    // In its own generation the same hold makes the absence a rollback.
    reader.state.cursor.generation -= 1;
    let same = crate::app::FeedPosition { generation, seq };
    assert!(
        put_back_absence_is_current(&mut reader, &key, same)
            .await
            .is_err()
    );
    assert!(reader.alarm().is_some());
}

#[tokio::test]
async fn test_record_put_back_key_change_drops_a_replacement_sent_past_the_window() {
    // Past the window in which the next generation's answer decides, a sent replacement
    // can't be settled by sending it again: it is dropped, of unknown outcome (Dispatch spec
    // 12.5 "Kept batches").
    Box::pin(async {
        let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }])
        .await;
        s.w.clock.advance_ms(31 * DAY_MS);
        let changed = change_the_key_in_place(&s);
        let applied = changed.applied().len();
        reader.refresh_identity().await.unwrap();
        reader.follow_provider().await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        assert!(
            reader
                .unacknowledged_events_for("sample")
                .await
                .unwrap()
                .iter()
                .any(
                    |e| matches!(e, AppEvent::PutBackRefused { key: k, batch_id: Some(id), .. }
                    if *k == key && *id == batch_id)
                )
        );
        let status = reader.kept_batch(batch_id).await.unwrap();
        assert_dropped_uncertain(&status);
        assert_eq!(changed.applied().len(), applied);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_provider_loss_drops_a_sent_replacement_as_uncertain() {
    // After a loss the new sequence holds no batch of the lost one, so no answer can tell
    // whether the replacement applied: it is dropped, of unknown outcome, never sent again
    // (Dispatch spec 12.6).
    use super::providers::{NEXT, next_key, publish_at};
    Box::pin(async {
        let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }])
        .await;
        s.w.clock.advance_ms(60_000);
        let signing = next_key();
        let next = crate::testing::ScriptedDispatch::recovering(
            &s.w.alice,
            signing.to_bytes(),
            Arc::clone(&s.w.clock),
            2,
            1,
        )
        .unwrap();
        s.router.add_dispatch(NEXT, &next);
        publish_at(
            &s.w,
            &next,
            pubky_dispatch_core::records::Inbox::new(NEXT, signing.verifying_key().to_bytes()),
            2,
            Some(1),
        );
        s.w.dispatch.lock().not_hosted_unpinned = true;
        reader.refresh_identity().await.unwrap();
        let _ = reader.receive(None).await;
        assert!(replacement_at(&reader, &key).is_none());
        assert!(
            reader
                .unacknowledged_events_for("sample")
                .await
                .unwrap()
                .iter()
                .any(|e| matches!(e, AppEvent::PutBackRefused { key: k, reason, batch_id: Some(id), .. }
                    if *k == key && reason == "provider_loss" && *id == batch_id))
        );
        // The move its first send carried was of the lost sequence: nothing of it is sent.
        assert_eq!(reader.state.cursor.sent, 0);
        let status = reader.kept_batch(batch_id).await.unwrap();
        assert_dropped_uncertain(&status);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_key_change_in_place_ends_the_hold() {
    // The delete's generation ends: no later write of it can release the wait, so the
    // hold ends, its owner is told, and the cursor goes on past the delete (Dispatch spec
    // 10.3).
    Box::pin(async {
        let s = Setup::new();
        let (_writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        assert!(replacement_at(&reader, &key).is_some());
        assert!(s.w.dispatch.app(&reader.app_id()).cursor < deleted);
        let changed = change_the_key_in_place(&s);
        let applied = changed.applied().len();
        // Ended in the switch-over's own commit: a follow without a read leaves no hold.
        reader.refresh_identity().await.unwrap();
        reader.follow_provider().await.unwrap();
        assert_eq!(reader.cursor().generation, 2);
        assert!(replacement_at(&reader, &key).is_none());
        read_put_back_events(&mut reader, 4).await;
        assert!(ended_by_generation(
            &reader.unacknowledged_events_for("sample").await.unwrap(),
            &key
        ));
        assert!(replacement_at(&reader, &key).is_none());
        assert!(
            reader
                .reader()
                .scan_raw(super::super::put_back::PREFIX)
                .await
                .unwrap()
                .is_empty()
        );
        // Told once, as a duty kept until acknowledged.
        assert_eq!(
            ended_by_generation_count(
                &reader.unacknowledged_events_for("sample").await.unwrap(),
                &key
            ),
            1
        );
        reader.flush_cursor().await.unwrap();
        assert!(changed.app(&reader.app_id()).cursor >= deleted);
        // Nothing the earlier generation's hold signed is written at the next.
        assert_eq!(changed.applied().len(), applied);
        // The owner goes on under the new generation: it writes the record back itself.
        // Every cursor passed the delete, so the Dispatch forgot it (Dispatch spec 10.3).
        let written = put_over_a_forgotten_delete(&mut reader, &target, &value(&["trusted"])).await;
        assert_eq!(written.version.generation, 2);
        assert_eq!(changed.applied().len(), applied + 1);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_limit_ignores_a_hold_of_an_earlier_generation() {
    // A hold bounds cursor moves only in its own generation: a position of another
    // generation is never capped by its `seq` (Dispatch spec 10.3).
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let hold = replacement_at(&reader, &key).unwrap();
    assert!(hold.protects);
    let seq = hold.observation.seq;
    assert_eq!(
        reader
            .state
            .holds
            .min_cursor_floor(reader.state.cursor, None),
        seq - 1
    );
    reader.state.cursor.generation += 1;
    assert_eq!(
        reader
            .state
            .holds
            .min_cursor_floor(reader.state.cursor, None),
        u64::MAX
    );
}

#[tokio::test]
async fn test_record_put_back_key_change_in_place_resends_an_unanswered_replacement_unchanged() {
    // A replacement sent at the earlier generation, its answer lost, stays kept and goes
    // again unchanged; the next generation's answer decides it, and it is never signed
    // again for that generation (Dispatch spec 10.3, 12.5 "Kept batches").
    Box::pin(async {
        let s = Setup::new();
        let (_writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        s.protocol.hold_deletes.store(false, SeqCst);
        s.protocol.publish_records.store(true, SeqCst);
        let count = s.w.dispatch.applied().len();
        s.w.dispatch.fail_next(Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        });
        read_on(&mut reader).await;
        assert_eq!(s.w.dispatch.applied().len(), count);
        let pending = replacement_at(&reader, &key)
            .and_then(|hold| hold.pending.clone())
            .unwrap();
        assert!(pending.kept_ms.is_some());
        let batch = crate::client::Batch::from_body(pending.body.clone()).unwrap();
        let batch_id = batch.id().unwrap();
        let changed = change_the_key_in_place(&s);
        let applied = changed.applied().len();
        let events = read_put_back_events(&mut reader, 4).await;
        assert_eq!(reader.cursor().generation, 2, "{events:?}");
        assert!(ended_by_generation(&events, &key), "{events:?}");
        assert!(replacement_at(&reader, &key).is_none());
        reader.flush_cursor().await.unwrap();
        // Sent again unchanged, the next generation never applied it: refused for good.
        let status = reader.kept_batch(batch_id).await.unwrap();
        assert_refused_stale_generation(&status);
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, AppEvent::KeptBatchSignedAgain { .. }))
        );
        assert_eq!(changed.applied().len(), applied);
        assert!(changed.app(&reader.app_id()).cursor >= deleted);
        // Refused, it never moved the cursor: nothing of its move is counted as sent, so a
        // service cursor moved past the app's by another instance is still told ahead.
        assert_eq!(reader.state.cursor.sent, 0);
        let me = reader.app_id();
        let position = reader.cursor().seq.max(changed.app(&me).cursor);
        for n in 0..3 {
            super::providers::note_at(&s.w, &changed, me, &format!("later {n}"));
        }
        changed.move_cursor(me, position + 2).unwrap();
        let events = read_put_back_events(&mut reader, 2).await;
        assert!(
            events
                .iter()
                .any(|e| matches!(e, AppEvent::HeldCursorAhead { held, .. }
                if *held == position + 2)),
            "{events:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn test_certificate_adoption_failed_reduction_keeps_put_back() {
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    read_on(&mut reader).await;
    let key = reader.record_key(&target).unwrap();
    let id = replacement_at(&reader, &key).unwrap().observation.id();
    let earlier = reader.cert().clone();
    let renewed = remove_put_back_scope(&s, &reader);
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    reader.set_store(StoreHandle::inline(store.clone()));
    store.fail_put_once(crate::app::state::key::PENDING_RECORD.as_bytes());

    assert!(matches!(
        reader.receive(None).await,
        Err(AppError::Store(crate::error::StoreError::Unavailable))
    ));
    assert_eq!(reader.cert(), &earlier);
    assert!(reader.state.holds.contains_put_back(&id));
    assert!(
        !reader
            .take_events()
            .iter()
            .any(|e| matches!(e, AppEvent::PutBackRefused { .. }))
    );
    assert_eq!(
        reader.state.commit.next_duty,
        App::next_duty(&reader.reader()).await.unwrap()
    );
    let report = reader.receive(None).await.unwrap();
    assert_eq!(reader.cert(), &renewed);
    assert!(!reader.state.holds.contains_put_back(&id));
    assert_eq!(
        report
            .events
            .iter()
            .filter(|e| matches!(e, AppEvent::PutBackRefused { key: k, .. } if *k == key))
            .count(),
        1
    );
}

#[tokio::test]
async fn test_certificate_adoption_queued_duty_outcomes_agree_with_reopen() {
    #[derive(Clone, Copy)]
    enum Mode {
        Success,
        FailBeforeCommit,
        LostAck,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Snapshot {
        cursor: crate::app::state::Cursor,
        next_duty: u64,
        pending_record_body: Option<Vec<u8>>,
        put_backs: usize,
        receipts: Vec<crate::app::deletion::Id>,
        kept_batches: Vec<[u8; 16]>,
        duties: Vec<(crate::app::EventId, Vec<String>)>,
    }

    async fn snapshot(app: &mut App) -> Snapshot {
        let pending = app.pending_duty_events().await.unwrap();
        let duties = pending
            .into_iter()
            .map(|item| {
                let id = item.event.id().unwrap();
                assert_eq!(app.event_owners(id), Some(item.owners.as_slice()));
                (id, item.owners)
            })
            .collect();
        let mut receipts: Vec<_> = app.state.holds.receipts().map(|r| r.id()).collect();
        receipts.sort();
        let kept_batches = app
            .kept_batches()
            .await
            .unwrap()
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        Snapshot {
            cursor: app.state.cursor,
            next_duty: app.state.commit.next_duty,
            pending_record_body: app.state.pending_record.as_ref().map(|p| p.body.clone()),
            put_backs: app.state.holds.put_back_len(),
            receipts,
            kept_batches,
            duties,
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    struct OutcomeSummary {
        cursor: crate::app::state::Cursor,
        next_duty: u64,
        kept_batches: usize,
        duties: Vec<(u64, Vec<String>)>,
    }

    let mut baseline: Option<OutcomeSummary> = None;

    for mode in [Mode::Success, Mode::FailBeforeCommit, Mode::LostAck] {
        let (s, mut reader, _, _, key, _) = replacement_sent(vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }])
        .await;
        let app_id = reader.app_id();
        let id = replacement_at(&reader, &key).unwrap().observation.id();
        let earlier = reader.cert().clone();
        let renewed = remove_put_back_scope(&s, &reader);
        reader.refresh_identity().await.unwrap();
        let mut tx = reader.tx().unwrap();
        let tip = s.w.dispatch.tip_seq();
        let state = &mut *reader.state;
        crate::app::renewal::KeptRenewal::note_from_feed(
            &mut state.renewal,
            &state.meta.identity,
            &state.cert,
            renewed.signed(),
            (1, tip),
            &mut tx,
        )
        .unwrap();
        reader.commit(tx).await.unwrap();
        reader.fresh_service_time().await.unwrap();
        let before_cursor = reader.state.cursor;
        let before_next_duty = reader.state.commit.next_duty;
        let next_event_id =
            crate::app::EventId::new(reader.state.commit.duty_epoch.epoch, before_next_duty);

        match mode {
            Mode::Success => {
                reader.take_renewal_to_register().await.unwrap();
                assert_eq!(reader.cert(), &renewed);
            }
            Mode::FailBeforeCommit => {
                let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
                reader.set_store(StoreHandle::inline(store.clone()));
                store.fail_put_once(crate::app::state::key::PENDING_RECORD.as_bytes());
                assert!(matches!(
                    reader.take_renewal_to_register().await,
                    Err(AppError::Store(crate::error::StoreError::Unavailable))
                ));
                assert!(reader.needs_reload());
                assert_eq!(reader.cert(), &earlier);
                assert_eq!(reader.state.cursor, before_cursor);
                assert_eq!(reader.state.commit.next_duty, before_next_duty);
                assert!(reader.state.holds.contains_put_back(&id));
                assert!(reader.state.pending_record.is_none());
                assert_eq!(reader.event_owners(next_event_id), None);
                assert!(
                    !reader
                        .take_events()
                        .iter()
                        .any(|e| matches!(e, AppEvent::PutBackRefused { .. }))
                );
                // Reloading after a pre-commit failure confirms nothing reached the store.
                reader.ready_local().await.unwrap();
                assert_eq!(reader.cert(), &earlier);
                assert_eq!(reader.state.cursor, before_cursor);
                assert_eq!(reader.state.commit.next_duty, before_next_duty);
                assert!(reader.state.holds.contains_put_back(&id));
                assert!(reader.state.pending_record.is_none());
                assert_eq!(reader.event_owners(next_event_id), None);
                assert!(
                    !reader
                        .take_events()
                        .iter()
                        .any(|e| matches!(e, AppEvent::PutBackRefused { .. }))
                );
                // Retry after failure commits cleanly with identical numbering and recipients.
                reader.take_renewal_to_register().await.unwrap();
                assert_eq!(reader.cert(), &renewed);
            }
            Mode::LostAck => {
                let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::FailAfter(1)));
                reader.set_store(StoreHandle::inline(store));
                assert!(matches!(
                    reader.take_renewal_to_register().await,
                    Err(AppError::Store(crate::error::StoreError::Unknown))
                ));
                assert!(reader.needs_reload());
                assert_eq!(reader.cert(), &earlier);
                assert_eq!(reader.state.cursor, before_cursor);
                assert_eq!(reader.state.commit.next_duty, before_next_duty);
                assert!(reader.state.holds.contains_put_back(&id));
                assert!(reader.state.pending_record.is_none());
                assert_eq!(reader.event_owners(next_event_id), None);
                assert!(
                    !reader
                        .take_events()
                        .iter()
                        .any(|e| matches!(e, AppEvent::PutBackRefused { .. }))
                );
                reader.set_store(StoreHandle::inline(s.w.store.clone()));
                reader.ready_local().await.unwrap();
                assert_eq!(reader.cert(), &renewed);
            }
        }

        // The live app and a fresh reopen must agree on cursor, pending work, duty IDs and owners.
        let live = snapshot(&mut reader).await;
        let mut reopened = s.load(app_id).await.unwrap();
        let loaded = snapshot(&mut reopened).await;
        assert_eq!(live, loaded);
        assert_eq!(live.put_backs, 0);
        assert!(live.pending_record_body.is_some());
        assert!(live.receipts.contains(&id));
        assert!(live.next_duty > before_next_duty);
        assert!(
            reader
                .take_events()
                .iter()
                .any(|e| matches!(e, AppEvent::PutBackRefused { key: k, .. } if *k == key))
        );

        let counters: Vec<_> = live
            .duties
            .iter()
            .map(|(event_id, owners)| (event_id.counter(), owners.clone()))
            .collect();
        assert!(
            counters.windows(2).all(|w| w[0].0 < w[1].0),
            "duty IDs must be strictly ascending and unique: {counters:?}"
        );
        let summary = OutcomeSummary {
            cursor: live.cursor,
            next_duty: live.next_duty,
            kept_batches: live.kept_batches.len(),
            duties: counters,
        };
        match &baseline {
            Some(expected) => assert_eq!(&summary, expected),
            None => baseline = Some(summary),
        }
    }
}
