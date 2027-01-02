//! Put-back moves kept with batches, their positions and commit bounds.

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

#[tokio::test]
async fn test_record_put_back_restore_keeps_positions_apart_by_generation() {
    // A hold of the restored generation and an earlier one at the same `seq` belong to two
    // sequences: only the restored generation's protects, so the restore takes both.
    Box::pin(async {
        let s = Setup::new();
        let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        let older = reader.backup().await.unwrap();
        let mut value: serde_json::Value =
            serde_json::from_slice(&older.to_bytes().unwrap()).unwrap();
        // The same delete, as a hold of generation 2 at the same position, beside it.
        let mut later = value["put_backs"][0].clone();
        later["observation"]["generation"] = json!(2);
        later["observation"]["delete"]["version"][0] = json!(2);
        value["put_backs"].as_array_mut().unwrap().push(later);
        value["meta"]["generation"] = json!(2);
        let edited =
            crate::app::AppBackup::from_bytes(&serde_json::to_vec(&value).unwrap()).unwrap();
        let restored = App::restore(
            s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
            s.protocol.clone(),
            World::config(),
            &edited,
        )
        .await;
        let restored = restored.unwrap();
        let held: Vec<_> = restored
            .state
            .holds
            .put_backs()
            .filter(|hold| hold.observation.key == key)
            .map(|hold| (hold.observation.generation, hold.protects))
            .collect();
        assert!(held.contains(&(1, false)), "{held:?}");
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_furthest_sent_counts_a_move_its_hold_or_batch_still_says() {
    // A replacement's first send carried the cursor through the delete, its answer
    // unknown: the move counts as sent while its hold stands, also across a generation of
    // the same sequence, and while its batch is kept after the hold ended (Dispatch spec 8.3).
    Box::pin(async {
        let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }])
        .await;
        let seq = replacement_at(&reader, &key).unwrap().observation.seq;
        assert!(reader.cursor().seq < seq && reader.state.cursor.sent < seq);
        assert_eq!(reader.furthest_sent().await.unwrap(), seq);
        reader.state.cursor.generation += 1;
        assert_eq!(reader.furthest_sent().await.unwrap(), seq);
        reader.state.cursor.generation -= 1;
        // Ended at a key change, its batch kept while the resend goes unanswered.
        let changed = change_the_key_in_place(&s);
        for _ in 0..6 {
            changed.fail_next(Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            });
        }
        reader.refresh_identity().await.unwrap();
        let _ = reader.follow_provider().await;
        assert!(replacement_at(&reader, &key).is_none());
        assert!(matches!(
            reader.kept_batch(batch_id).await.unwrap(),
            Some(crate::app::KeptBatchStatus::Kept { .. })
        ));
        assert!(reader.state.cursor.sent < seq);
        assert_eq!(reader.furthest_sent().await.unwrap(), seq);
        // The move is read from its index, which goes with the batch.
        assert_eq!(kept_moves(&reader).await, vec![seq]);
        let (_, pending) = reader
            .kept_batches()
            .await
            .unwrap()
            .into_iter()
            .find(|(id, _)| *id == batch_id)
            .unwrap();
        let mut tx = reader.tx().unwrap();
        let now = reader.now();
        let recovery_from = reader.state.own_doc.body().recovery_from;
        crate::app::kept::stage_end_kept_batch(
            &mut reader.state.cursor,
            recovery_from,
            now,
            &batch_id,
            &pending,
            crate::app::kept::Ended::Dropped(crate::app::KeptBatchDrop::Uncertain),
            &mut tx,
        )
        .unwrap();
        reader.commit(tx).await.unwrap();
        assert!(kept_moves(&reader).await.is_empty());
    })
    .await;
}

/// The cursor moves the kept batches carry, from their index.
async fn kept_moves(app: &App) -> Vec<u64> {
    app.reader()
        .scan::<u64>(crate::app::batch::MOVE_PREFIX)
        .await
        .unwrap()
        .into_iter()
        .map(|(_, seq)| seq)
        .collect()
}

#[tokio::test]
async fn test_record_put_back_kept_batch_rewrites_keep_its_move_index() {
    // Every write of a kept batch writes its cursor move's index with it: a rewrite keeps
    // the move, and one without a move takes the index away.
    Box::pin(async {
        let (_s, mut reader, _, batch_id, _) = kept_with_a_move().await;
        let (_, pending) = reader
            .kept_batches()
            .await
            .unwrap()
            .into_iter()
            .find(|(id, _)| *id == batch_id)
            .unwrap();
        let seq = pending.cursor_seq.unwrap();
        let old = crate::client::Batch::from_body(pending.body.clone()).unwrap();
        let signed = reader
            .sign_ops(crate::app::provider::ops_of(&old), None)
            .unwrap();
        let (mut pending, _) = pending.signed_again(&signed).unwrap();
        let mut tx = reader.tx().unwrap();
        crate::app::batch::put_kept(&mut tx, &batch_id, &pending).unwrap();
        reader.commit(tx).await.unwrap();
        assert_eq!(kept_moves(&reader).await, vec![seq]);
        pending.cursor_seq = None;
        let mut tx = reader.tx().unwrap();
        crate::app::batch::put_kept(&mut tx, &batch_id, &pending).unwrap();
        reader.commit(tx).await.unwrap();
        assert!(kept_moves(&reader).await.is_empty());
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_kept_move_goes_when_the_app_leaves() {
    // A departed app keeps no batch, nor the cursor move one carried.
    Box::pin(async {
        let (_s, mut reader, _, _, _) = kept_with_a_move().await;
        assert_eq!(kept_moves(&reader).await.len(), 1);
        reader
            .leave(crate::app::LeaveMode::Immediate(
                crate::app::UserConfirmed::new(),
            ))
            .await
            .unwrap();
        assert!(kept_moves(&reader).await.is_empty());
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_failed_observation_of_an_earlier_generation_tells_no_wait() {
    // The owner's observation of a hold of an earlier generation fails: the hold waits for
    // the observation again, and no wait is told for it, since it can only end (Dispatch spec
    // 10.3). Its next observation ends it, and its owner is told.
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let id = replacement_at(&reader, &key).unwrap().observation.id();
    let held = reader.state.holds.put_back_mut(&id).unwrap();
    held.observing = true;
    held.waited = false;
    reader.state.meta.generation += 1;
    let told = waits_count(
        &reader.unacknowledged_events_for("sample").await.unwrap(),
        &key,
    );
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    s.protocol.observation_unavailable.store(true, SeqCst);
    let hold = replacement_at(&reader, &key).unwrap().clone();
    let mut tx = reader.tx().unwrap();
    take_observation(&mut reader, hold, &mut tx);
    reader.commit(tx).await.unwrap();
    assert!(replacement_at(&reader, &key).unwrap().observing);
    let events = reader.unacknowledged_events_for("sample").await.unwrap();
    assert_eq!(waits_count(&events, &key), told, "{events:?}");
    // The owner asks again to hold it: the hold ends, and it is told so.
    s.protocol.observation_unavailable.store(false, SeqCst);
    s.protocol.hold_deletes.store(true, SeqCst);
    let hold = replacement_at(&reader, &key).unwrap().clone();
    let mut tx = reader.tx().unwrap();
    take_observation(&mut reader, hold, &mut tx);
    reader.commit(tx).await.unwrap();
    assert!(replacement_at(&reader, &key).is_none());
    let events = reader.unacknowledged_events_for("sample").await.unwrap();
    assert_eq!(waits_count(&events, &key), told, "{events:?}");
    assert_eq!(ended_by_generation_count(&events, &key), 1);
}

#[tokio::test]
async fn test_record_put_back_holds_ended_per_commit_are_bounded() {
    // A commit ends at most so many holds of earlier generations, so a generation change
    // always fits one commit; the holds left over are ended by the next tries.
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let targets = [s.target("protected"), s.target("protected-second")];
    for target in &targets {
        writer
            .put_record(target, &value(&["trusted"]), vec![])
            .await
            .unwrap();
    }
    read_on(&mut reader).await;
    s.protocol.hold_deletes.store(true, SeqCst);
    for target in &targets {
        writer.delete_record(target, vec![]).await.unwrap();
    }
    read_on(&mut writer).await;
    read_on(&mut reader).await;
    let keys: Vec<_> = targets
        .iter()
        .map(|target| reader.record_key(target).unwrap())
        .collect();
    assert!(
        keys.iter()
            .all(|key| replacement_at(&reader, key).is_some())
    );
    reader.state.meta.generation += 1;
    let mut tx = reader.tx().unwrap();
    reader
        .end_earlier_put_backs_within(1, &mut tx)
        .await
        .unwrap();
    reader.commit(tx).await.unwrap();
    let left: Vec<_> = keys
        .iter()
        .filter(|key| replacement_at(&reader, key).is_some())
        .collect();
    assert_eq!(left.len(), 1);
    let hold = replacement_at(&reader, left[0]).unwrap().clone();
    reader.try_put_back(hold).await.unwrap();
    assert!(
        keys.iter()
            .all(|key| replacement_at(&reader, key).is_none())
    );
}

#[tokio::test]
async fn test_record_put_back_goes_while_a_call_waits_at_every_read() {
    // Each read ends as early as it may, and still tries one record to put back.
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    assert!(replacement_at(&reader, &key).is_some());
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    let sent = s.w.dispatch.record_writes_sent();
    let calls = crate::app::WaitingCalls::default();
    let _waiting = calls.add();
    for _ in 0..3 {
        reader.receive_until_called(&calls).await.unwrap();
    }
    assert_eq!(s.w.dispatch.record_writes_sent(), sent + 1);
    assert!(replacement_at(&reader, &key).is_none());
}

#[tokio::test]
async fn test_record_put_back_hold_of_an_earlier_generation_waiting_for_a_cursor_is_tried() {
    // A restored hold still waiting for its first verified cursor, of a generation the app
    // has left: the retries try it, so it ends instead of staying.
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let id = replacement_at(&reader, &key).unwrap().observation.id();
    reader.state.holds.put_back_mut(&id).unwrap().needs_cursor = true;
    reader.state.meta.generation += 1;
    let budget = reader.begin_budget();
    let mut attempted = std::collections::BTreeSet::new();
    reader
        .retry_put_backs(&mut attempted, &budget)
        .await
        .unwrap();
    assert!(replacement_at(&reader, &key).is_none());
}

#[tokio::test]
async fn test_record_put_back_older_backup_in_place_tells_the_gap_a_kept_move_hides() {
    // An older backup restored in place takes the cursor back while the store's kept
    // replacement carried a move from further on: that move counts no further than one past
    // the restored cursor, so the gap the service shows is told (Dispatch spec 8.3, 12.4).
    Box::pin(async {
        let s = Setup::new();
        let mut writer = s.join("wallet").await;
        let mut reader = s.join("phone").await;
        let target = s.target("protected");
        put_items(&mut writer, &target, &["trusted"]).await;
        read_on(&mut reader).await;
        let older = reader.backup().await.unwrap();
        let me = reader.app_id();
        for n in 0..3 {
            super::providers::note_at(&s.w, &s.w.dispatch, me, &format!("after the backup {n}"));
        }
        read_on(&mut reader).await;
        s.protocol.hold_deletes.store(true, SeqCst);
        writer.delete_record(&target, vec![]).await.unwrap();
        read_on(&mut writer).await;
        read_on(&mut reader).await;
        let key = reader.record_key(&target).unwrap();
        s.protocol.hold_deletes.store(false, SeqCst);
        s.protocol.publish_records.store(true, SeqCst);
        s.w.dispatch
            .fail_next(Fault::LoseAnswer { path: "ops".into() });
        s.w.dispatch.fail_next(Fault::Unreachable {
            path: "feed".into(),
            after: 0,
        });
        let _ = reader.receive_and_look_up(None).await;
        assert!(
            replacement_at(&reader, &key)
                .unwrap()
                .cursor_generation
                .is_some()
        );
        let changed = change_the_key_in_place(&s);
        for _ in 0..12 {
            changed.fail_next(Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            });
        }
        reader.refresh_identity().await.unwrap();
        let _ = reader.follow_provider().await;
        assert!(
            reader
                .kept_batches()
                .await
                .unwrap()
                .iter()
                .any(|(_, pending)| pending.cursor_seq.is_some())
        );
        drop(reader);
        changed.lock().faults.clear();
        let mut restored = s.restore_in_place(&older).await.unwrap();
        s.protocol.sample.missed.lock().unwrap().clear();
        let events = read_put_back_events(&mut restored, 4).await;
        // The protocol is handed the gap from the restored cursor on.
        assert!(
            !s.protocol.sample.missed.lock().unwrap().is_empty(),
            "{events:?}"
        );
    })
    .await;
}

/// A reader whose replacement went at generation 1, applied and its answer lost, then kept
/// across a key change with its resend unanswered: the kept batch carries its cursor move.
async fn kept_with_a_move() -> (
    Setup,
    App,
    [u8; 32],
    [u8; 16],
    Arc<crate::testing::ScriptedDispatch>,
) {
    let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![
        Fault::LoseAnswer { path: "ops".into() },
        Fault::Unreachable {
            path: "feed".into(),
            after: 0,
        },
    ])
    .await;
    let changed = change_the_key_in_place(&s);
    for _ in 0..12 {
        changed.fail_next(Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        });
    }
    reader.refresh_identity().await.unwrap();
    let _ = reader.follow_provider().await;
    assert!(
        reader
            .kept_batches()
            .await
            .unwrap()
            .iter()
            .any(|(id, pending)| *id == batch_id && pending.cursor_seq.is_some())
    );
    changed.lock().faults.clear();
    // The follow's unanswered commit leaves the app to read its store again.
    let id = reader.app_id();
    drop(reader);
    let reader = s.load(id).await.unwrap();
    (s, reader, key, batch_id, changed)
}

#[tokio::test]
async fn test_record_put_back_restored_settlement_move_must_be_its_delete() {
    // A settlement's cursor move goes through its own delete, never past it: a backup whose
    // settlement says otherwise is refused.
    Box::pin(async {
        let (s, mut reader, _, _, _) = kept_with_a_move().await;
        let backup = reader.backup().await.unwrap();
        let mut value: serde_json::Value =
            serde_json::from_slice(&backup.to_bytes().unwrap()).unwrap();
        let seq = value["record_settlements"][0]["cursor_seq"]
            .as_u64()
            .unwrap();
        value["record_settlements"][0]["cursor_seq"] = json!(seq + 5);
        let edited =
            crate::app::AppBackup::from_bytes(&serde_json::to_vec(&value).unwrap()).unwrap();
        let fresh = || s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>);
        assert!(
            App::restore(fresh(), s.protocol.clone(), World::config(), &backup)
                .await
                .is_ok()
        );
        assert!(
            App::restore(fresh(), s.protocol.clone(), World::config(), &edited)
                .await
                .is_err()
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_restored_settlement_copies_keep_the_move() {
    // The backup's copy of a settlement forgot the move the store's copy keeps: the restore
    // in place keeps the move.
    Box::pin(async {
        let (s, mut reader, _, batch_id, _) = kept_with_a_move().await;
        let backup = reader.backup().await.unwrap();
        let mut value: serde_json::Value =
            serde_json::from_slice(&backup.to_bytes().unwrap()).unwrap();
        value["record_settlements"][0]
            .as_object_mut()
            .unwrap()
            .remove("cursor_seq");
        let edited =
            crate::app::AppBackup::from_bytes(&serde_json::to_vec(&value).unwrap()).unwrap();
        drop(reader);
        let restored = s.restore_in_place(&edited).await.unwrap();
        assert!(
            restored
                .kept_batches()
                .await
                .unwrap()
                .iter()
                .any(|(id, pending)| *id == batch_id && pending.cursor_seq.is_some())
        );
        assert_eq!(kept_moves(&restored).await.len(), 1);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_restored_settlement_of_a_lost_sequence_is_dropped() {
    // A store holds a settlement of generation 1; the backup restored in place over it comes
    // after a loss that ended that sequence. No answer can settle it there: it is dropped, of
    // unknown outcome, and counts no cursor move (Dispatch spec 12.6).
    use super::providers::{NEXT, next_key, publish_at};
    Box::pin(async {
        let (s, mut reader, _, batch_id, changed) = kept_with_a_move().await;
        let at_two = reader.backup().await.unwrap();
        let other = Arc::new(MemoryStore::new());
        let copy = App::restore(
            s.env_on(Arc::clone(&other) as Arc<dyn StateStore>),
            s.protocol.clone(),
            World::config(),
            &at_two,
        )
        .await
        .unwrap();
        drop(copy);
        // Generation 2 is lost; the reader follows to generation 3.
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
        changed.lock().not_hosted_unpinned = true;
        reader.refresh_identity().await.unwrap();
        let _ = reader.follow_provider().await;
        assert_eq!(reader.cursor().generation, 3);
        let at_three = reader.backup().await.unwrap();
        // The backup carries the same settlement as the store, as one taken after the loss
        // was learned and before it was followed: the two copies end once.
        let mut value: serde_json::Value =
            serde_json::from_slice(&at_three.to_bytes().unwrap()).unwrap();
        let earlier: serde_json::Value =
            serde_json::from_slice(&at_two.to_bytes().unwrap()).unwrap();
        value["record_settlements"] = earlier["record_settlements"].clone();
        // Taken before the loss was followed, it carries no duty of that loss yet.
        value["duties"] = json!([]);
        let at_three =
            crate::app::AppBackup::from_bytes(&serde_json::to_vec(&value).unwrap()).unwrap();
        let mut restored = App::restore(
            s.env_on(Arc::clone(&other) as Arc<dyn StateStore>),
            s.protocol.clone(),
            World::config(),
            &at_three,
        )
        .await
        .unwrap();
        let told = restored
            .unacknowledged_events()
            .await
            .unwrap()
            .into_iter()
            .filter(
                |e| matches!(e, AppEvent::KeptBatchDropped { batch_id: b, .. } if *b == batch_id),
            )
            .count();
        assert_eq!(told, 1);
        let status = restored.kept_batch(batch_id).await.unwrap();
        assert_dropped_uncertain(&status);
        assert_eq!(restored.state.cursor.sent, 0);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_holds_ended_first_are_those_with_a_replacement_sent() {
    // Within the bound, a hold with a replacement sent ends first, whatever its key: its
    // outcome is the one to settle. The rest end after a restart, at their tries.
    Box::pin(async {
        let s = Setup::new();
        let mut writer = s.join("wallet").await;
        let mut reader = s.join("phone").await;
        let sent_target = s.target("protected");
        let sent_key = reader.record_key(&sent_target).unwrap();
        let waiting_target = (0..64)
            .map(|n| s.target(&format!("first-{n}")))
            .find(|target| reader.record_key(target).unwrap() < sent_key)
            .unwrap();
        let waiting_key = reader.record_key(&waiting_target).unwrap();
        for target in [&sent_target, &waiting_target] {
            put_items(&mut writer, target, &["trusted"]).await;
        }
        read_on(&mut reader).await;
        s.protocol.hold_deletes.store(true, SeqCst);
        writer.delete_record(&sent_target, vec![]).await.unwrap();
        read_on(&mut writer).await;
        read_on(&mut reader).await;
        s.protocol.hold_deletes.store(false, SeqCst);
        s.protocol.publish_records.store(true, SeqCst);
        for _ in 0..8 {
            s.w.dispatch.fail_next(Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            });
        }
        let _ = reader.receive(None).await;
        assert!(
            replacement_at(&reader, &sent_key)
                .and_then(|hold| hold.pending.as_ref())
                .is_some_and(|pending| pending.kept_ms.is_some())
        );
        s.protocol.publish_records.store(false, SeqCst);
        s.protocol.hold_deletes.store(true, SeqCst);
        s.w.dispatch.lock().faults.clear();
        writer.delete_record(&waiting_target, vec![]).await.unwrap();
        read_on(&mut writer).await;
        for _ in 0..8 {
            s.w.dispatch.fail_next(Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            });
        }
        let _ = reader.receive(None).await;
        s.w.dispatch.lock().faults.clear();
        let id = reader.app_id();
        drop(reader);
        let mut reader = s.load(id).await.unwrap();
        assert!(replacement_at(&reader, &waiting_key).is_some());
        assert!(
            replacement_at(&reader, &sent_key)
                .and_then(|hold| hold.pending.as_ref())
                .is_some_and(|pending| pending.kept_ms.is_some())
        );
        reader.state.meta.generation += 1;
        let mut tx = reader.tx().unwrap();
        reader
            .end_earlier_put_backs_within(1, &mut tx)
            .await
            .unwrap();
        reader.commit(tx).await.unwrap();
        assert!(replacement_at(&reader, &sent_key).is_none());
        assert!(replacement_at(&reader, &waiting_key).is_some());
        // Across a restart: the hold left over is ended by the next try that meets it.
        let id = reader.app_id();
        let mut meta = reader.state.meta.clone();
        drop(reader);
        let mut reloaded = s.load(id).await.unwrap();
        assert!(replacement_at(&reloaded, &waiting_key).is_some());
        meta.generation = reloaded.state.meta.generation + 1;
        reloaded.state.meta.generation = meta.generation;
        let hold = replacement_at(&reloaded, &waiting_key).unwrap().clone();
        reloaded.try_put_back(hold).await.unwrap();
        assert!(replacement_at(&reloaded, &waiting_key).is_none());
    })
    .await;
}

/// A reader with two holds, each with a replacement sent and unanswered, loaded again
/// after the unanswered commits, with its generation moved past them.
async fn two_replacements_sent() -> (Setup, App, [[u8; 32]; 2]) {
    let (s, reader, keys) = replacements_sent(&[0, 0]).await;
    (s, reader, [keys[0], keys[1]])
}

/// A reader with a hold per entry of `padding`, each with a replacement sent and
/// unanswered, loaded again after the unanswered commits, with its generation moved past
/// them. The keys come back in their order, the order a generation change ends them in,
/// and the n-th key's record holds `padding[n]` bytes more.
async fn replacements_sent(padding: &[usize]) -> (Setup, App, Vec<[u8; 32]>) {
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let mut targets: Vec<_> = (0..padding.len())
        .map(|n| {
            s.target(
                if n == 0 {
                    "protected".to_owned()
                } else {
                    format!("protected-{n}")
                }
                .as_str(),
            )
        })
        .collect();
    targets.sort_by_key(|target| reader.record_key(target).unwrap());
    for (target, extra) in targets.iter().zip(padding) {
        let pad = "p".repeat(*extra);
        writer
            .put_record(target, &value(&["trusted", &pad]), vec![])
            .await
            .unwrap();
    }
    read_on(&mut reader).await;
    s.protocol.hold_deletes.store(true, SeqCst);
    for target in &targets {
        writer.delete_record(target, vec![]).await.unwrap();
    }
    read_on(&mut writer).await;
    read_on(&mut reader).await;
    let keys: Vec<_> = targets
        .iter()
        .map(|target| reader.record_key(target).unwrap())
        .collect();
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    for _ in 0..8 * padding.len() {
        s.w.dispatch.fail_next(Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        });
    }
    for _ in 0..padding.len() {
        let _ = reader.receive_known(None).await;
    }
    s.w.dispatch.lock().faults.clear();
    let id = reader.app_id();
    drop(reader);
    let mut reader = s.load(id).await.unwrap();
    for key in &keys {
        assert!(
            replacement_at(&reader, key)
                .and_then(|hold| hold.pending.as_ref())
                .is_some_and(|pending| pending.kept_ms.is_some())
        );
    }
    reader.state.meta.generation += 1;
    (s, reader, keys)
}

/// The kept batches `tx` stages, by ID, but `but`.
fn staged_kept(tx: &crate::app::state::Tx, but: &str) -> Vec<crate::app::batch::PendingBatch> {
    tx.pending_put_keys(crate::app::batch::PENDING_PREFIX)
        .into_iter()
        .filter(|id| id != but)
        .map(|id| {
            tx.pending_get(&format!("{}{id}", crate::app::batch::PENDING_PREFIX))
                .unwrap()
                .unwrap()
                .unwrap()
        })
        .collect()
}

#[tokio::test]
async fn test_record_put_back_replacements_kept_in_one_commit_keep_their_order() {
    // Two replacements kept in the generation change's one commit each take their own
    // creation number, in turn: no write overtakes an earlier one.
    Box::pin(async {
        let (_s, mut reader, keys) = two_replacements_sent().await;
        let mut tx = reader.tx().unwrap();
        reader.end_earlier_put_backs(&mut tx).await.unwrap();
        let mut numbers: Vec<u64> = staged_kept(&tx, "")
            .iter()
            .map(|pending| pending.queued_n)
            .collect();
        numbers.sort_unstable();
        assert_eq!(numbers.len(), 2);
        assert_eq!(numbers[1], numbers[0] + 1);
        reader.commit(tx).await.unwrap();
        assert!(
            keys.iter()
                .all(|key| replacement_at(&reader, key).is_none())
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_replacements_kept_in_one_commit_share_the_room() {
    // The kept batches have room for one of the two replacements: the commit keeps one and
    // drops the other, of unknown outcome, so the kept batches stay within their cap.
    Box::pin(async {
        let (_s, mut reader, keys) = two_replacements_sent().await;
        let sizes: Vec<usize> = keys
            .iter()
            .map(|key| {
                let pending = replacement_at(&reader, key)
                    .unwrap()
                    .pending
                    .clone()
                    .unwrap();
                crate::app::state::encode(&pending).unwrap().len()
            })
            .collect();
        let (small, large) = (*sizes.iter().min().unwrap(), *sizes.iter().max().unwrap());
        assert!(small > 1024, "{sizes:?}");
        // A kept batch staged first leaves room for the larger replacement, with what it
        // gains in the change, and not for both.
        let room = large + small / 2;
        let mut filler = replacement_at(&reader, &keys[0])
            .unwrap()
            .pending
            .clone()
            .unwrap();
        let target = crate::app::batch::MAX_KEPT_BATCHES_BYTES - room;
        let mut pad = target * 3 / 4;
        loop {
            filler.local = vec![crate::app::LocalWrite::Put {
                key: b"pad".to_vec(),
                value: vec![1; pad],
            }];
            let len = crate::app::state::encode(&filler).unwrap().len();
            if len <= target && target - len < 8 {
                break;
            }
            pad = if len > target {
                pad - (len - target).div_ceil(2)
            } else {
                pad + (target - len) * 3 / 4
            };
        }
        let mut tx = reader.tx().unwrap();
        let filler_id = "filler";
        tx.put(
            &format!("{}{filler_id}", crate::app::batch::PENDING_PREFIX),
            &filler,
        )
        .unwrap();
        reader.end_earlier_put_backs(&mut tx).await.unwrap();
        assert_eq!(staged_kept(&tx, filler_id).len(), 1);
        assert!(
            keys.iter()
                .all(|key| replacement_at(&reader, key).is_none())
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_replacement_refused_room_leaves_it_for_a_smaller_one() {
    // The kept batches have room for the first and the last of three replacements, not the
    // middle one: the refused one takes no room and no creation number, so the smaller one
    // after it is kept, numbered next, with its cursor move indexed.
    Box::pin(async {
        let (_s, mut reader, keys) = replacements_sent(&[0, 4096, 0]).await;
        let sizes: Vec<usize> = keys
            .iter()
            .map(|key| {
                let pending = replacement_at(&reader, key)
                    .unwrap()
                    .pending
                    .clone()
                    .unwrap();
                crate::app::state::encode(&pending).unwrap().len()
            })
            .collect();
        assert!(sizes[1] > sizes[2] + 2048, "{sizes:?}");
        // Room for the first and the last, with what they gain in the change, not for the
        // first and the middle.
        let room = sizes[0] + sizes[2] + 1024;
        assert!(room < sizes[0] + sizes[1]);
        let mut filler = replacement_at(&reader, &keys[0])
            .unwrap()
            .pending
            .clone()
            .unwrap();
        filler.cursor_seq = None;
        let target = crate::app::batch::MAX_KEPT_BATCHES_BYTES - room;
        let mut pad = target * 3 / 4;
        loop {
            filler.local = vec![crate::app::LocalWrite::Put {
                key: b"pad".to_vec(),
                value: vec![1; pad],
            }];
            let len = crate::app::state::encode(&filler).unwrap().len();
            if len <= target && target - len < 8 {
                break;
            }
            pad = if len > target {
                pad - (len - target).div_ceil(2)
            } else {
                pad + (target - len) * 3 / 4
            };
        }
        let next = reader
            .reader()
            .get::<u64>(crate::app::batch::KEPT_NEXT)
            .await
            .unwrap()
            .unwrap_or(0);
        let filler_id = [9u8; 16];
        let mut tx = reader.tx().unwrap();
        crate::app::batch::put_kept(&mut tx, &filler_id, &filler).unwrap();
        reader.end_earlier_put_backs(&mut tx).await.unwrap();
        reader.commit(tx).await.unwrap();
        assert!(
            keys.iter()
                .all(|key| replacement_at(&reader, key).is_none())
        );
        let kept: Vec<_> = reader
            .kept_batches()
            .await
            .unwrap()
            .into_iter()
            .filter(|(id, _)| *id != filler_id)
            .map(|(_, pending)| pending)
            .collect();
        assert_eq!(kept.len(), 2);
        let mut numbers: Vec<u64> = kept.iter().map(|pending| pending.queued_n).collect();
        numbers.sort_unstable();
        assert_eq!(numbers, vec![next, next + 1]);
        assert_eq!(
            reader
                .reader()
                .get::<u64>(crate::app::batch::KEPT_NEXT)
                .await
                .unwrap(),
            Some(next + 2)
        );
        let mut moves: Vec<u64> = kept
            .iter()
            .filter_map(|pending| pending.cursor_seq)
            .collect();
        moves.sort_unstable();
        let mut indexed = kept_moves(&reader).await;
        indexed.sort_unstable();
        assert_eq!(indexed, moves);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_try_ends_only_the_hold_it_meets() {
    // A try that meets a hold of an earlier generation ends that hold alone: its commit
    // stays small, and the others end at their own tries.
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let targets = [s.target("protected"), s.target("protected-second")];
    for target in &targets {
        writer
            .put_record(target, &value(&["trusted"]), vec![])
            .await
            .unwrap();
    }
    read_on(&mut reader).await;
    s.protocol.hold_deletes.store(true, SeqCst);
    for target in &targets {
        writer.delete_record(target, vec![]).await.unwrap();
    }
    read_on(&mut writer).await;
    read_on(&mut reader).await;
    let keys: Vec<_> = targets
        .iter()
        .map(|target| reader.record_key(target).unwrap())
        .collect();
    reader.state.meta.generation += 1;
    let hold = replacement_at(&reader, &keys[1]).unwrap().clone();
    reader.try_put_back(hold).await.unwrap();
    assert!(replacement_at(&reader, &keys[1]).is_none());
    assert!(replacement_at(&reader, &keys[0]).is_some());
}

#[test]
fn test_record_put_back_holds_ended_per_commit_fit_one_commit() {
    // The most holds one commit ends, each writing well under 4 KiB (its duty, its receipt,
    // the hold's deletion and a dropped batch's end), beside every kept batch, stay within
    // one commit, so a generation change always commits.
    let per_hold = 4096u64;
    let ended = u64::try_from(super::super::put_back::MAX_HOLDS_ENDED_PER_COMMIT).unwrap();
    let kept = u64::try_from(crate::app::MAX_KEPT_BATCHES_BYTES).unwrap();
    assert!(ended > 1);
    assert!(ended * per_hold + kept < crate::store::MAX_BATCH_BYTES);
}
