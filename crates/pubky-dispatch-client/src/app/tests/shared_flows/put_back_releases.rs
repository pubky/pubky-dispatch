//! Releases of put-back holds across restores and leaving.

use super::*;

async fn assert_released_skipped_replacement_end_is_restored_once(expired: bool) {
    let (s, writer, mut reader, _) = Box::pin(scoped_deletion_backup(true)).await;
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "feed".into(),
        after: 0,
    });
    let _ = reader.receive_known(None).await;
    ack_all(&mut reader).await;
    let older = reader.backup_layered().await.unwrap();
    let observation = older.put_backs[0].observation.clone();
    let pending = older.put_backs[0].pending.as_ref().unwrap();
    let batch_id = crate::client::Batch::from_body(pending.body.clone())
        .unwrap()
        .id()
        .unwrap();
    s.protocol.publish_records.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    reader
        .release_put_back(
            &observation.key,
            observation.delete.version,
            &observation.delete.item_hash,
        )
        .await
        .unwrap();
    remove_app(&s, writer.app_id());
    reader.refresh_identity().await.unwrap();
    if expired {
        s.w.clock.advance_ms(31 * DAY_MS);
        let reader_view = reader.reader();
        let now = reader.now();
        let mut tx = reader.tx().unwrap();
        crate::app::kept::stage_prune_kept_ends(&reader_view, now, &mut tx)
            .await
            .unwrap();
        if !tx.is_empty() {
            reader.commit(tx).await.unwrap();
        }
        assert_eq!(reader.kept_batch(batch_id).await.unwrap(), None);
    }
    drop(reader);

    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    if !expired {
        store.fail_duplicate_put_once(
            format!("kb/{}", pubky_dispatch_core::enc::b64(&batch_id)).as_bytes(),
        );
    }
    let mut restored = App::restore(s.env_on(store), s.protocol.clone(), World::config(), &older)
        .await
        .unwrap();
    let drops = restored
        .unacknowledged_events_for("sample")
        .await
        .unwrap()
        .iter()
        .filter(|event| {
            matches!(event, AppEvent::KeptBatchDropped { batch_id: id, .. } if *id == batch_id)
        })
        .count();
    assert_eq!(drops, 1);
    let status = restored.kept_batch(batch_id).await.unwrap();
    if expired {
        assert_eq!(status, None);
    } else {
        assert!(matches!(
            status,
            Some(crate::app::KeptBatchStatus::Dropped {
                reason: crate::app::KeptBatchDrop::Uncertain,
                ..
            })
        ));
    }
}

#[tokio::test]
async fn test_record_put_back_released_skipped_hold_restores_retained_end_once() {
    assert_released_skipped_replacement_end_is_restored_once(false).await;
}

#[tokio::test]
async fn test_record_put_back_released_skipped_hold_restores_expired_end_once() {
    assert_released_skipped_replacement_end_is_restored_once(true).await;
}

async fn release_put_back_after_delete(
    reader: &mut App,
    key: &[u8; 32],
    delete: crate::app::records::DeleteBase,
) -> Result<(), AppError> {
    reader
        .release_put_back(key, delete.version, &delete.item_hash)
        .await
}

#[tokio::test]
async fn test_record_put_back_release_from_prior_wait_notice_respects_its_delete() {
    let s = Setup::new();
    let (mut writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let first = reader
        .receive(None)
        .await
        .unwrap()
        .events
        .into_iter()
        .find_map(|e| match e {
            AppEvent::PutBackWaits {
                key,
                item_hash,
                generation,
                version,
                ..
            } => Some((key, item_hash, RecordVersion::new(generation, version))),
            _ => None,
        })
        .unwrap();
    put_items(&mut writer, &target, &["trusted", "next"]).await;
    read_on(&mut reader).await;
    writer.delete_record(&target, vec![]).await.unwrap();
    let second = reader
        .receive(None)
        .await
        .unwrap()
        .events
        .into_iter()
        .find_map(|e| match e {
            AppEvent::PutBackWaits {
                key,
                item_hash,
                generation,
                version,
                ..
            } => Some((key, item_hash, RecordVersion::new(generation, version))),
            _ => None,
        })
        .unwrap();
    assert_eq!(first.0, second.0);
    assert_ne!(first.1, second.1);
    assert!(
        reader
            .unacknowledged_events_for("sample")
            .await
            .unwrap()
            .iter()
            .any(|e| matches!(e,AppEvent::PutBackWaits{item_hash,..} if *item_hash==first.1))
    );
    assert!(
        reader
            .release_put_back(&first.0, first.2, &first.1)
            .await
            .is_err()
    );
    assert!(replacement_at(&reader, &second.0).is_some());
    assert!(
        reader
            .release_put_back(&second.0, first.2, &second.1)
            .await
            .is_err()
    );
    assert!(
        reader
            .release_put_back(&second.0, second.2, &second.1)
            .await
            .is_err()
    );
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    reader
        .release_put_back(&second.0, second.2, &second.1)
        .await
        .unwrap();
    assert!(replacement_at(&reader, &second.0).is_none());
}

#[tokio::test]
async fn test_record_put_back_renewal_without_write_scope_releases() {
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    read_on(&mut reader).await;
    let key = reader.record_key(&target).unwrap();
    let renewed = remove_put_back_scope(&s, &reader);
    let report = reader.receive(None).await.unwrap();
    assert_eq!(reader.cert().hash(), renewed.hash());
    assert!(report.events.iter().any(|e| matches!(e, AppEvent::PutBackRefused{key:k,reason,..} if *k==key && reason=="permission_missing")));
    assert!(replacement_at(&reader, &key).is_none());
}

#[tokio::test]
async fn test_backup_carries_record_replacement_notices_with_every_duty() {
    use crate::app::events::{CertificateRefusal, Duty};
    use crate::app::state::key;

    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    read_on(&mut reader).await;
    let record_key = reader.record_key(&target).unwrap();
    let mut tx = reader.tx().unwrap();
    reader
        .keep_duty(
            &mut tx,
            Duty::CertificateRefused {
                issued_at: 1,
                refusal: CertificateRefusal::Protocol {
                    protocol: "sample".into(),
                    reason: "PutBackWaits or PutBackRefused".into(),
                },
            },
        )
        .unwrap();
    reader.commit(tx).await.unwrap();
    for backup in [
        reader.backup().await.unwrap(),
        reader.backup_layered().await.unwrap(),
    ] {
        assert!(backup.duties.iter().any(
            |notice| matches!(notice.duty, Duty::PutBackWaits { key, .. } if key == record_key)
        ));
        assert!(
            backup
                .duties
                .iter()
                .any(|notice| matches!(notice.duty, Duty::CertificateRefused { .. }))
        );
    }

    let damaged_id = reader.state.commit.next_duty;
    let mut tx = reader.tx().unwrap();
    tx.put(
        &key::duty(damaged_id),
        &json!({"to": ["sample"], "duty": {"PutBackRefused": {}}}),
    )
    .unwrap();
    reader.commit(tx).await.unwrap();
    // One that doesn't read is counted, whatever its kind seems to be.
    for backup in [
        reader.backup().await.unwrap(),
        reader.backup_layered().await.unwrap(),
    ] {
        assert_eq!(backup.duties_left_behind, 1);
    }
}

#[tokio::test]
async fn test_record_put_back_older_backup_keeps_in_place_work_but_respects_release() {
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    let before = reader.backup().await.unwrap();
    read_on(&mut reader).await;
    ack_all(&mut reader).await;
    let held = reader.backup().await.unwrap();
    let mut restored = Box::pin(s.restore_in_place(&before)).await.unwrap();
    assert!(replacement_at(&restored, &key).is_some());
    let observation = replacement_at(&restored, &key).unwrap().observation.clone();
    let id = observation.id();
    let delete = observation.delete;
    restored.refresh_identity().await.unwrap();
    read_on(&mut restored).await;
    assert!(
        restored
            .release_put_back(&key, delete.version, &delete.item_hash)
            .await
            .is_err()
    );
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    restored
        .release_put_back(&key, delete.version, &delete.item_hash)
        .await
        .unwrap();
    restored.refresh_identity().await.unwrap();
    read_on(&mut restored).await;
    ack_all(&mut restored).await;
    let mut restored = Box::pin(s.restore_in_place(&held)).await.unwrap();
    assert!(replacement_at(&restored, &key).is_none());
    assert!(restored.state.holds.contains_receipt(&id));
    let sent = s.w.dispatch.record_writes_sent();
    restored.refresh_identity().await.unwrap();
    read_put_back_events(&mut restored, 4).await;
    let duties = restored.unacknowledged_events_for("sample").await.unwrap();
    assert_eq!(waits_count(&duties, &key), 0, "{duties:?}");
    assert_eq!(s.w.dispatch.record_writes_sent(), sent);
}

async fn assert_released_put_back_survives_a_fresh_layered_restore(explicit_release: bool) {
    use crate::app::{KeptBatchDrop, KeptBatchStatus};

    let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
        path: "ops".into(),
        after: 0,
    }])
    .await;
    let hold = replacement_at(&reader, &key).unwrap();
    let delete = hold.observation.delete;
    let id = hold.observation.id();
    ack_all(&mut reader).await;
    s.protocol.publish_records.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    if explicit_release {
        reader
            .release_put_back(&key, delete.version, &delete.item_hash)
            .await
            .unwrap();
    } else {
        let hold = replacement_at(&reader, &key).unwrap().clone();
        reader.try_put_back(hold).await.unwrap();
    }
    assert!(replacement_at(&reader, &key).is_none());
    assert!(matches!(
        reader.kept_batch(batch_id).await.unwrap(),
        Some(KeptBatchStatus::Dropped {
            reason: KeptBatchDrop::Uncertain,
            ..
        })
    ));
    let backup = reader.backup_layered().await.unwrap();
    assert!(backup.cursor.seq < delete.version.version);
    let mut restored = s.restore_fresh(&backup).await.unwrap();
    s.protocol.hold_deletes_without_value.store(true, SeqCst);
    s.protocol.observe_deletes.store(false, SeqCst);
    let sent = s.w.dispatch.record_writes_sent();
    restored.refresh_identity().await.unwrap();
    for _ in 0..4 {
        restored.receive_known(None).await.unwrap();
    }
    let events = restored.unacknowledged_events_for("sample").await.unwrap();
    assert_eq!(
        (
            replacement_at(&restored, &key).is_some(),
            waits_count(&events, &key)
        ),
        (false, 0),
        "{events:?}"
    );
    assert!(restored.state.holds.contains_receipt(&id));
    assert!(restored.cursor().seq >= delete.version.version);
    assert_eq!(s.w.dispatch.record_writes_sent(), sent);
}

#[tokio::test]
async fn test_record_put_back_explicit_release_survives_a_fresh_layered_restore() {
    assert_released_put_back_survives_a_fresh_layered_restore(true).await;
}

#[tokio::test]
async fn test_record_put_back_later_observe_survives_a_fresh_layered_restore() {
    assert_released_put_back_survives_a_fresh_layered_restore(false).await;
}

#[tokio::test]
async fn test_record_put_back_first_observe_writes_no_release_tombstone() {
    let s = Setup::new();
    let (_writer, mut reader, _, _) = delete_for_put_back(&s).await;
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    read_on(&mut reader).await;
    assert!(reader.state.holds.put_backs_is_empty());
    assert!(
        reader
            .reader()
            .scan_raw(super::super::put_back::RELEASED_PREFIX)
            .await
            .unwrap()
            .is_empty()
    );
}

#[derive(Clone, Copy)]
enum OlderRelease {
    Sent,
    Prepared,
    SignedUnsent,
}

async fn assert_released_put_back_survives_an_older_in_place_restore(
    setup: OlderRelease,
    explicit_release: bool,
) {
    use crate::app::{KeptBatchDrop, KeptBatchStatus};

    let (s, reader, target, key, batch_id) = match setup {
        OlderRelease::Prepared => {
            let s = Setup::new();
            let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
            let key = reader.record_key(&target).unwrap();
            read_on(&mut reader).await;
            (s, reader, target, key, None)
        }
        OlderRelease::Sent | OlderRelease::SignedUnsent => {
            let (s, reader, target, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            }])
            .await;
            (s, reader, target, key, Some(batch_id))
        }
    };
    let mut reader = reader;
    let mut hold = replacement_at(&reader, &key).unwrap().clone();
    if matches!(setup, OlderRelease::SignedUnsent) {
        hold.pending.as_mut().unwrap().kept_ms = None;
        hold.cursor_generation = None;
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
            .stage_validated_put_back(hold.clone(), &records, &mut tx)
            .unwrap();
        reader.commit(tx).await.unwrap();
    }
    let observation = hold.observation.clone();
    let id = observation.id();
    ack_all(&mut reader).await;
    reader
        .protocol_commit(
            "sample",
            &[LocalWrite::Put {
                key: b"unrelated".to_vec(),
                value: b"preserved".to_vec(),
            }],
        )
        .await
        .unwrap();
    let older = reader.backup_layered().await.unwrap();
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    if explicit_release {
        release_put_back_after_delete(&mut reader, &key, observation.delete)
            .await
            .unwrap();
    } else {
        match setup {
            OlderRelease::Sent => reader.try_put_back(hold).await.unwrap(),
            OlderRelease::Prepared => {
                reader.state.holds.put_back_mut(&id).unwrap().protects = false;
                reader.state.cursor.seq = observation.seq.saturating_sub(1);
                let mut tx = reader.tx().unwrap();
                reader
                    .saw_put_back_write(
                        &key,
                        Some(&id),
                        observation.revision(),
                        None,
                        Some((s.w.clock.now_ms(), observation.written_at_ms)),
                        &mut tx,
                    )
                    .await
                    .unwrap();
                reader.commit(tx).await.unwrap();
            }
            OlderRelease::SignedUnsent => {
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
                reader
                    .retry_deletions(&reader.begin_budget())
                    .await
                    .unwrap();
            }
        }
    }
    assert!(replacement_at(&reader, &key).is_none());
    assert!(reader.state.holds.contains_receipt(&id));
    if let Some(batch_id) = batch_id
        && matches!(setup, OlderRelease::Sent)
    {
        assert!(matches!(
            reader.kept_batch(batch_id).await.unwrap(),
            Some(KeptBatchStatus::Dropped {
                reason: KeptBatchDrop::Uncertain,
                ..
            })
        ));
    }

    let mut writer = s.join("desktop").await;
    writer.read_record(&target).await.unwrap();
    writer.delete_record(&target, vec![]).await.unwrap();
    reader.read_record_fresh(&target).await.unwrap();
    assert!(!reader.state.holds.contains_receipt(&id));
    assert!(reader.cursor().seq < observation.seq);
    let delete_base = reader
        .records()
        .held_for(&key, None)
        .await
        .unwrap()
        .unwrap()
        .delete_base()
        .unwrap();
    assert_ne!(delete_base, observation.delete);
    assert!(
        !reader
            .reader()
            .exists(&observation.store_key())
            .await
            .unwrap()
    );
    assert!(reader.kept_batches().await.unwrap().is_empty());

    ack_all(&mut reader).await;
    drop(reader);

    let mut restored = s.restore_in_place(&older).await.unwrap();
    let hold_recreated = replacement_at(&restored, &key).is_some();
    let release_preserved = restored.state.holds.contains_receipt(&id);
    restored.read_record_fresh(&target).await.unwrap();
    let base_preserved = restored
        .records()
        .held_for(&key, None)
        .await
        .unwrap()
        .unwrap()
        .delete_base()
        == Some(delete_base);
    let other_preserved = restored
        .protocol_get("sample", b"unrelated")
        .await
        .unwrap()
        .as_deref()
        == Some(b"preserved".as_slice());
    let outcome_preserved = match batch_id {
        Some(batch_id) if matches!(setup, OlderRelease::Sent) => matches!(
            restored.kept_batch(batch_id).await.unwrap(),
            Some(KeptBatchStatus::Dropped {
                reason: KeptBatchDrop::Uncertain,
                ..
            })
        ),
        _ => true,
    };

    put_items(&mut writer, &target, &["different"]).await;
    s.protocol.observe_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    let sent = s.w.dispatch.record_writes_sent();
    restored.refresh_identity().await.unwrap();
    let events = read_put_back_events(&mut restored, 4).await;
    let posts = s.w.dispatch.record_writes_sent() - sent;
    let duties = restored.unacknowledged_events_for("sample").await.unwrap();
    assert_eq!(
        (hold_recreated, waits_count(&duties, &key), posts),
        (false, 0, 0),
        "{events:?}"
    );
    assert!(release_preserved && base_preserved && other_preserved && outcome_preserved);
}

#[tokio::test]
async fn test_record_put_back_explicit_release_survives_an_older_in_place_restore() {
    assert_released_put_back_survives_an_older_in_place_restore(OlderRelease::Sent, true).await;
}

#[tokio::test]
async fn test_record_put_back_later_observe_survives_an_older_in_place_restore() {
    assert_released_put_back_survives_an_older_in_place_restore(OlderRelease::Sent, false).await;
}

#[tokio::test]
async fn test_record_put_back_feed_enriched_prepare_release_survives_an_older_restore() {
    assert_released_put_back_survives_an_older_in_place_restore(OlderRelease::Prepared, false)
        .await;
}

#[tokio::test]
async fn test_record_put_back_retried_signed_unsent_release_survives_an_older_restore() {
    assert_released_put_back_survives_an_older_in_place_restore(OlderRelease::SignedUnsent, false)
        .await;
}

#[tokio::test]
async fn test_record_put_back_prepare_release_survives_an_older_in_place_restore() {
    assert_released_put_back_survives_an_older_in_place_restore(OlderRelease::Prepared, true).await;
}

#[tokio::test]
async fn test_record_put_back_signed_unsent_release_survives_an_older_in_place_restore() {
    assert_released_put_back_survives_an_older_in_place_restore(OlderRelease::SignedUnsent, true)
        .await;
}

#[tokio::test]
async fn test_record_put_back_in_place_restore_keeps_exact_local_receipt_position() {
    let s = Setup::new();
    let (mut writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    ack_all(&mut reader).await;
    let older = reader.backup_layered().await.unwrap();
    let observation = replacement_at(&reader, &key).unwrap().observation.clone();
    let id = observation.id();
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    release_put_back_after_delete(&mut reader, &key, observation.delete)
        .await
        .unwrap();
    let receipt_key = observation.key_in(super::super::deletion::RECEIPTS);
    let raw = reader
        .reader()
        .get_raw(receipt_key.as_bytes())
        .await
        .unwrap()
        .unwrap();
    let mut exact: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    exact["d"]["seq"] = json!(observation.seq + 2);
    let mut tx = reader.tx().unwrap();
    tx.put_raw(&receipt_key, serde_json::to_vec(&exact).unwrap())
        .unwrap();
    reader.commit(tx).await.unwrap();
    drop(reader);

    let mut restored = s.restore_in_place(&older).await.unwrap();
    let raw = restored
        .reader()
        .get_raw(receipt_key.as_bytes())
        .await
        .unwrap()
        .unwrap();
    let restored_receipt: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let position_preserved = restored_receipt["d"]["seq"] == exact["d"]["seq"];
    put_items(&mut writer, &target, &["different"]).await;
    restored.read_record_fresh(&target).await.unwrap();
    let receipt_after_write = restored.state.holds.contains_receipt(&id);
    s.protocol.observe_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    let sent = s.w.dispatch.record_writes_sent();
    restored.refresh_identity().await.unwrap();
    let events = read_put_back_events(&mut restored, 4).await;
    let duties = restored.unacknowledged_events_for("sample").await.unwrap();
    let posts = s.w.dispatch.record_writes_sent() - sent;
    assert_eq!(
        (
            position_preserved,
            receipt_after_write,
            replacement_at(&restored, &key).is_some(),
            waits_count(&duties, &key),
            posts,
        ),
        (true, true, false, 0, 0),
        "{events:?}"
    );
}

#[tokio::test]
async fn test_record_put_back_hold_free_in_place_restore_preserves_the_tombstone() {
    let s = Setup::new();
    let (mut writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    ack_all(&mut reader).await;
    let older = reader.backup_layered().await.unwrap();
    let observation = replacement_at(&reader, &key).unwrap().observation.clone();
    let id = observation.id();
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    release_put_back_after_delete(&mut reader, &key, observation.delete)
        .await
        .unwrap();
    let newer = reader.backup_layered().await.unwrap();
    assert!(newer.put_backs.is_empty());
    drop(reader);
    let mut restored = s.restore_in_place(&newer).await.unwrap();
    let tombstone_key = observation.key_in(super::super::put_back::RELEASED_PREFIX);
    let survived_hold_free = restored.reader().exists(&tombstone_key).await.unwrap();
    writer.delete_record(&target, vec![]).await.unwrap();
    restored.read_record_fresh(&target).await.unwrap();
    assert!(!restored.state.holds.contains_receipt(&id));
    drop(restored);

    let mut restored = s.restore_in_place(&older).await.unwrap();
    let survived_older = restored.reader().exists(&tombstone_key).await.unwrap();
    let hold_recreated = replacement_at(&restored, &key).is_some();
    s.protocol.observe_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    let sent = s.w.dispatch.record_writes_sent();
    restored.refresh_identity().await.unwrap();
    let events = read_put_back_events(&mut restored, 4).await;
    let duties = restored.unacknowledged_events_for("sample").await.unwrap();
    let posts = s.w.dispatch.record_writes_sent() - sent;
    assert_eq!(
        (
            survived_hold_free,
            survived_older,
            hold_recreated,
            waits_count(&duties, &key),
            posts,
        ),
        (true, true, false, 0, 0),
        "{events:?}"
    );
    let fresh = s.restore_fresh(&older).await.unwrap();
    assert!(!fresh.reader().exists(&tombstone_key).await.unwrap());
}

#[tokio::test]
async fn test_record_put_back_local_release_does_not_count_as_left_behind() {
    let (s, writer, mut reader, mut older) = Box::pin(scoped_deletion_backup(true)).await;
    let observation = older.put_backs[0].observation.clone();
    let key = observation.key;
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    release_put_back_after_delete(&mut reader, &key, observation.delete)
        .await
        .unwrap();
    let removed = remove_app(&s, writer.app_id());
    reader.refresh_identity().await.unwrap();
    assert!(reader.state.holds.contains_receipt(&observation.id()));
    older.own_doc = removed.signed().clone();
    for layer in &mut older.layers {
        layer.deletions.clear();
    }
    ack_all(&mut reader).await;
    drop(reader);
    let mut restored = s.restore_in_place(&older).await.unwrap();
    let events = restored.take_events();
    assert!(!events.iter().any(|event| matches!(
        event,
        AppEvent::RestoreLeftBehind { owed_calls, .. } if *owed_calls > 0
    )));
}

#[tokio::test]
async fn test_record_put_back_in_place_restore_refuses_invalid_local_receipts() {
    for (field, invalid) in [("seq", json!(0)), ("read_scope", json!("not a scope"))] {
        let s = Setup::new();
        let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        ack_all(&mut reader).await;
        let older = reader.backup_layered().await.unwrap();
        let observation = replacement_at(&reader, &key).unwrap().observation.clone();
        s.protocol.hold_deletes.store(false, SeqCst);
        s.protocol.observe_deletes.store(true, SeqCst);
        release_put_back_after_delete(&mut reader, &key, observation.delete)
            .await
            .unwrap();
        let receipt_key = observation.key_in(super::super::deletion::RECEIPTS);
        let raw = reader
            .reader()
            .get_raw(receipt_key.as_bytes())
            .await
            .unwrap()
            .unwrap();
        let mut malformed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        malformed["d"][field] = invalid.clone();
        let mut tx = reader.tx().unwrap();
        tx.put_raw(&receipt_key, serde_json::to_vec(&malformed).unwrap())
            .unwrap();
        reader.commit(tx).await.unwrap();
        drop(reader);
        assert!(
            App::restore(s.env(), s.protocol.clone(), World::config(), &older)
                .await
                .is_err(),
            "accepted {field}={invalid}"
        );
    }
}

#[tokio::test]
async fn test_record_put_back_tombstone_only_release_does_not_count_as_left_behind() {
    let (s, writer, mut reader, mut older) = Box::pin(scoped_deletion_backup(true)).await;
    let observation = older.put_backs[0].observation.clone();
    let id = observation.id();
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    release_put_back_after_delete(&mut reader, &id.0, observation.delete)
        .await
        .unwrap();
    let removed = remove_app(&s, writer.app_id());
    reader.refresh_identity().await.unwrap();
    older.own_doc = removed.signed().clone();
    for layer in &mut older.layers {
        layer.deletions.clear();
    }
    let mut tx = reader.tx().unwrap();
    reader
        .state
        .holds
        .retire_for_scope(id.0, &reader.state.cert, &mut tx)
        .unwrap();
    reader.commit(tx).await.unwrap();
    assert!(!reader.state.holds.contains_receipt(&id));
    ack_all(&mut reader).await;
    drop(reader);
    let mut restored = s.restore_in_place(&older).await.unwrap();
    let events = restored.take_events();
    assert!(!events.iter().any(|event| matches!(
        event,
        AppEvent::RestoreLeftBehind { owed_calls, .. } if *owed_calls > 0
    )));
    assert!(restored.state.holds.contains_receipt(&id));
}

async fn restore_tombstone_only_hold(
    contradictory: bool,
    carried_position: bool,
) -> (Setup, App, super::super::deletion::Id, Option<(u64, u64)>) {
    let (s, writer, mut reader, mut older) = Box::pin(scoped_deletion_backup(true)).await;
    let observation = older.put_backs[0].observation.clone();
    let id = observation.id();
    if contradictory {
        older.deletions.push(observation.clone());
    }
    let position = if carried_position {
        let mut position = None;
        for layer in &mut older.layers {
            for receipt in &mut layer.deletions {
                let mut raw = serde_json::to_value(&*receipt).unwrap();
                let generation = raw["generation"].as_u64().unwrap() + 1;
                let seq = raw["seq"].as_u64().unwrap() + 2;
                raw["generation"] = json!(generation);
                raw["seq"] = json!(seq);
                position = Some((generation, seq));
                *receipt = serde_json::from_value(raw).unwrap();
            }
        }
        position
    } else {
        for layer in &mut older.layers {
            layer.deletions.clear();
        }
        None
    };
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    release_put_back_after_delete(&mut reader, &id.0, observation.delete)
        .await
        .unwrap();
    if !contradictory {
        let removed = remove_app(&s, writer.app_id());
        reader.refresh_identity().await.unwrap();
        older.own_doc = removed.signed().clone();
    }
    let mut tx = reader.tx().unwrap();
    reader
        .state
        .holds
        .retire_for_scope(id.0, &reader.state.cert, &mut tx)
        .unwrap();
    reader.commit(tx).await.unwrap();
    assert!(!reader.state.holds.contains_receipt(&id));
    drop(reader);
    let restored = s.restore_in_place(&older).await.unwrap();
    (s, restored, id, position)
}

#[tokio::test]
async fn test_record_put_back_tombstone_only_release_filters_contradictory_deletion() {
    let (_s, restored, id, _) = restore_tombstone_only_hold(true, false).await;
    assert!(!restored.state.holds.contains_deletion(&id));
    assert!(!restored.state.holds.contains_put_back(&id));
    assert!(restored.state.holds.contains_receipt(&id));
}

#[tokio::test]
async fn test_record_put_back_tombstone_only_release_preserves_carried_receipt_position() {
    let (_s, restored, id, position) = restore_tombstone_only_hold(false, true).await;
    let position = position.unwrap();
    let receipt = serde_json::to_value(restored.state.holds.receipt(&id).unwrap()).unwrap();
    assert_eq!(
        (
            receipt["generation"].as_u64().unwrap(),
            receipt["seq"].as_u64().unwrap()
        ),
        position
    );
}

#[tokio::test]
async fn test_record_put_back_leave_deletes_only_its_own_release_tombstones() {
    let s = Setup::new();
    let (writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let observation = replacement_at(&reader, &key).unwrap().observation.clone();
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    release_put_back_after_delete(&mut reader, &key, observation.delete)
        .await
        .unwrap();
    let tombstone_key = observation.key_in(super::super::put_back::RELEASED_PREFIX);
    assert!(reader.reader().exists(&tombstone_key).await.unwrap());
    let other = writer.app_id();
    assert_eq!(
        reader
            .leave(crate::app::LeaveMode::Immediate(
                crate::app::UserConfirmed::new()
            ))
            .await
            .unwrap(),
        crate::app::LeaveReport::Done
    );
    assert!(
        reader
            .reader()
            .scan_raw(super::super::put_back::RELEASED_PREFIX)
            .await
            .unwrap()
            .is_empty()
    );
    drop(writer);
    s.load(other).await.unwrap();
}

#[tokio::test]
async fn test_record_put_back_in_place_restore_requires_durable_release_evidence() {
    let (s, mut reader, target, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
        path: "ops".into(),
        after: 0,
    }])
    .await;
    let observation = replacement_at(&reader, &key).unwrap().observation.clone();
    let id = observation.id();
    ack_all(&mut reader).await;
    let older = reader.backup_layered().await.unwrap();
    s.protocol.publish_records.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    release_put_back_after_delete(&mut reader, &key, observation.delete)
        .await
        .unwrap();
    let mut writer = s.join("desktop").await;
    writer.read_record(&target).await.unwrap();
    writer.delete_record(&target, vec![]).await.unwrap();
    reader.read_record_fresh(&target).await.unwrap();
    assert!(!reader.state.holds.contains_receipt(&id));
    let mut tx = reader.tx().unwrap();
    tx.delete(&format!("kb/{}", pubky_dispatch_core::enc::b64(&batch_id)))
        .unwrap();
    tx.delete(&observation.key_in(super::super::put_back::RELEASED_PREFIX))
        .unwrap();
    reader.commit(tx).await.unwrap();
    drop(reader);

    let restored = s.restore_in_place(&older).await.unwrap();
    assert!(replacement_at(&restored, &key).is_some());
    assert!(!restored.state.holds.contains_receipt(&id));
    assert!(
        !restored
            .reader()
            .exists(&observation.key_in(super::super::put_back::RELEASED_PREFIX))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn test_record_put_back_in_place_restore_uses_exact_receipt_reads() {
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    ack_all(&mut reader).await;
    let older = reader.backup_layered().await.unwrap();
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    let delete = replacement_at(&reader, &key).unwrap().observation.delete;
    reader
        .release_put_back(&key, delete.version, &delete.item_hash)
        .await
        .unwrap();
    let empty = reader.backup_layered().await.unwrap();
    assert!(empty.put_backs.is_empty());
    drop(reader);
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    store.fail_scan(b"delack/", 0);
    for backup in [&older, &empty] {
        let mut env = s.env();
        env.store = StoreHandle::inline(store.clone());
        App::restore(env, s.protocol.clone(), World::config(), backup)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn test_record_put_back_in_place_restore_coalesces_only_identical_receipts() {
    let s = Setup::new();
    s.protocol.prepare_with_receipt.store(true, SeqCst);
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    s.w.dispatch.fail_next(Fault::Unanswered {
        path: "ops".into(),
        after: 0,
    });
    let _ = reader.receive(None).await;
    assert!(reader.state.holds.receipt_len() == 1);
    let observation = replacement_at(&reader, &key).unwrap().observation.clone();
    ack_all(&mut reader).await;
    let older = reader.backup_layered().await.unwrap();
    s.w.clock.advance_ms(1);
    let another = reader.backup_layered().await.unwrap();
    s.protocol.publish_records.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    release_put_back_after_delete(&mut reader, &key, observation.delete)
        .await
        .unwrap();
    drop(reader);
    let mut restored = s.restore_in_place(&older).await.unwrap();
    assert_eq!(restored.state.holds.receipt_len(), 1);
    let receipt_key = restored.state.holds.receipts().next().unwrap().store_key();
    let raw = restored
        .reader()
        .get_raw(receipt_key.as_bytes())
        .await
        .unwrap()
        .unwrap();
    let mut conflicting: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    conflicting["d"]["owner"] = json!("other");
    let mut tx = restored.tx().unwrap();
    tx.put_raw(&receipt_key, serde_json::to_vec(&conflicting).unwrap())
        .unwrap();
    restored.commit(tx).await.unwrap();
    drop(restored);
    assert!(
        App::restore(s.env(), s.protocol.clone(), World::config(), &another)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn test_record_put_back_leave_releases_the_protocol_with_its_notice() {
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    reader.leave(crate::app::LeaveMode::TwoStep).await.unwrap();
    assert!(replacement_at(&reader, &key).is_none());
    assert!(reader.take_events().iter().any(
        |e| matches!(e,AppEvent::PutBackRefused{key:k, reason,..} if *k==key && reason=="left")
    ));
}

#[tokio::test]
async fn test_record_put_back_release_keeps_the_move_an_unanswered_replacement_carried() {
    // A replacement applied at the Dispatch, its answer lost, then released by its owner: the
    // cursor move its first send carried stays counted, so the page that shows it tells
    // nothing ahead and nothing missed (Dispatch spec 8.3).
    Box::pin(async {
        let (s, mut reader, _, _, key, _) = replacement_sent(vec![
            Fault::LoseAnswer { path: "ops".into() },
            Fault::Unreachable {
                path: "feed".into(),
                after: 0,
            },
        ])
        .await;
        let hold = replacement_at(&reader, &key).unwrap().clone();
        assert!(hold.cursor_generation.is_some());
        let seq = hold.observation.seq;
        s.protocol.publish_records.store(false, SeqCst);
        s.protocol.observe_deletes.store(true, SeqCst);
        reader
            .release_put_back(
                &key,
                hold.observation.delete.version,
                &hold.observation.delete.item_hash,
            )
            .await
            .unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        assert_eq!(reader.state.cursor.sent, seq);
        let events = read_put_back_events(&mut reader, 3).await;
        assert!(
            !events.iter().any(|e| matches!(
                e,
                AppEvent::HeldCursorAhead { .. } | AppEvent::Missed { .. }
            )),
            "{events:?}"
        );
    })
    .await;
}
