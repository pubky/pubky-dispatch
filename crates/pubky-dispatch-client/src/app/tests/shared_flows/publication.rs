//! Publication of records: cursors, merges and replacements.

use super::*;

#[tokio::test]
async fn test_record_publication_checks_a_second_delete_while_the_first_waits() {
    let s = Setup::new();
    let (mut writer, mut reader, target, first) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    *s.protocol.pending_publication.lock().unwrap() = Some(
        replacement_at(&reader, &key)
            .unwrap()
            .observation
            .delete
            .version,
    );
    let updated = value(&["trusted", "next"]);
    writer.put_record(&target, &updated, vec![]).await.unwrap();
    read_on(&mut reader).await;
    let second = writer.delete_record(&target, vec![]).await.unwrap().version;
    read_on(&mut reader).await;
    assert_eq!(reader.state.holds.put_back_len(), 2);
    writer.put_record(&target, &updated, vec![]).await.unwrap();
    read_on(&mut reader).await;
    read_on(&mut reader).await;
    assert_eq!(reader.state.holds.put_back_len(), 1);
    assert_eq!(
        replacement_at(&reader, &key).unwrap().observation.seq,
        first
    );
    reader.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.app(&reader.app_id()).cursor < first);
    *s.protocol.pending_publication.lock().unwrap() = None;
    read_on(&mut reader).await;
    reader.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.app(&reader.app_id()).cursor >= second.version);
}

#[tokio::test]
async fn test_record_publication_keeps_the_cursor_until_a_read_covers_an_upload() {
    for retry_first in [false, true] {
        Box::pin(async {
            let s = Setup::new();
            let (mut writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
            let key = reader.record_key(&target).unwrap();
            let id = reader.app_id();
            read_on(&mut reader).await;
            *s.protocol.pending_publication.lock().unwrap() = Some(
                replacement_at(&reader, &key)
                    .unwrap()
                    .observation
                    .delete
                    .version,
            );
            let following = writer
                .put_record(&target, &value(&["trusted", "next"]), vec![])
                .await
                .unwrap();
            read_on(&mut reader).await;
            s.w.dispatch
                .make_divergent(writer.app_id(), key, [2; 32])
                .unwrap();
            let uploaded = s.w.dispatch.seq();
            assert!(following.version.version < uploaded);
            // Neither the publication retry nor the scheduled key read can reach the service yet.
            for _ in 0..8 {
                s.w.dispatch.fail_next(Fault::Unreachable {
                    path: "/records/".into(),
                    after: 0,
                });
            }
            read_on(&mut reader).await;
            assert_eq!(
                crate::app::uploaded::record_upload(&reader.reader(), &key)
                    .await
                    .unwrap()
                    .unwrap()
                    .seq,
                uploaded
            );
            assert!(s.w.dispatch.app(&id).cursor < deleted);
            drop(reader);
            let mut reader = s.load(id).await.unwrap();
            // Enter through the public app to load its saved protocol positions before a retry.
            reader.flush_cursor().await.unwrap();
            assert!(s.w.dispatch.app(&id).cursor < deleted);
            *s.protocol.pending_publication.lock().unwrap() = None;
            s.w.dispatch.lock().faults.clear();
            let divergent = s.w.dispatch.lock().shared.divergent.remove(&key).unwrap();
            let earlier = || {
                s.w.dispatch.fail_next(Fault::Head {
                    path: "/records/".into(),
                    at: Some(following.version.version),
                    forked: false,
                })
            };
            // Both paths read the same signed application as it stood just before the upload.
            earlier();
            let hold = replacement_at(&reader, &key).unwrap().clone();
            let reads = s.w.dispatch.lock().shared.record_reads.len();
            reader.try_put_back(hold).await.unwrap();
            assert_eq!(&s.w.dispatch.lock().shared.record_reads[reads..], &[key]);
            assert!(replacement_at(&reader, &key).is_some());
            earlier();
            assert!(matches!(
                reader.read_record_fresh(&target).await.unwrap(),
                RecordRead::Kept { record: Some(held), reason: KeptReason::Inconclusive }
                    if held.version == following.version && held.content == following.content
            ));
            assert!(replacement_at(&reader, &key).is_some());
            let now = std::mem::replace(&mut s.w.dispatch.lock().seq, following.version.version);
            s.w.dispatch.fail_next(Fault::Head {
                path: "records?collection".into(),
                at: Some(following.version.version),
                forked: false,
            });
            assert_eq!(
                reader
                    .list_collection(&target.collection)
                    .await
                    .unwrap()
                    .records,
                1
            );
            s.w.dispatch.lock().seq = now;
            assert!(replacement_at(&reader, &key).is_some());
            assert!(s.w.dispatch.lock().faults.is_empty());
            assert_eq!(
                crate::app::uploaded::record_upload(&reader.reader(), &key)
                    .await
                    .unwrap()
                    .unwrap()
                    .seq,
                uploaded
            );
            reader.flush_cursor().await.unwrap();
            assert!(s.w.dispatch.app(&id).cursor < deleted);

            s.w.dispatch.lock().shared.divergent.insert(key, divergent);
            if retry_first {
                let hold = replacement_at(&reader, &key).unwrap().clone();
                reader.try_put_back(hold).await.unwrap();
                assert!(replacement_at(&reader, &key).is_none());
            }
            let current = reader.read_record_fresh(&target).await.unwrap();
            let RecordRead::Fresh(record) = current else {
                panic!("covering read after retry {retry_first}: {current:?}");
            };
            assert_eq!(record.version, following.version);
            assert!(record.divergent, "covering read after retry {retry_first}");
            assert!(replacement_at(&reader, &key).is_none());
            read_on(&mut reader).await;
            assert!(
                crate::app::uploaded::record_upload(&reader.reader(), &key)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(s.w.dispatch.app(&id).cursor >= uploaded);
        })
        .await;
    }
}

#[tokio::test]
async fn test_record_publication_protection_covers_the_interval_before_a_later_read() {
    Box::pin(async {
        let s = Setup::new();
        let (mut writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        let generation = replacement_at(&reader, &key)
            .unwrap()
            .observation
            .generation;
        put_items(&mut writer, &s.target("other"), &["new"]).await;
        reader.read_record(&target).await.unwrap();
        let latest = reader
            .record_view(&key, &target.collection)
            .await
            .unwrap()
            .unwrap()
            .at;
        assert!(matches!(latest, crate::app::records::CurrentAt::Answer(v) if v.version > deleted));

        let at = |seq| crate::app::records::CurrentAt::Answer(RecordVersion::new(generation, seq));
        let answer = crate::app::records::MissingFrom::Key;
        let mut tx = reader.tx().unwrap();
        assert!(
            !reader
                .note_absent(&key, at(deleted - 1), answer, &mut tx)
                .await
                .unwrap()
        );
        assert!(replacement_at(&reader, &key).is_some());
        let outcome = reader.note_absent(&key, at(deleted), answer, &mut tx).await;
        assert!(matches!(
            outcome,
            Err(AppError::Alarm(Alarm::Rollback { .. }))
        ));
    })
    .await;
}

#[tokio::test]
async fn test_record_publication_waits_for_the_owner_before_changing_divergence() {
    Box::pin(async {
        let s = Setup::new();
        let (mut writer, mut reader, target, _, _) = unread_deletion(&s, &value(&["first"])).await;
        let key = reader.record_key(&target).unwrap();
        s.protocol.observation_unavailable.store(true, SeqCst);
        read_on(&mut reader).await;
        let mut tx = reader.tx().unwrap();
        crate::app::uploaded::note_view_divergence(
            &reader.records(),
            reader.duty_cursor(),
            &key,
            true,
            &mut tx,
        )
        .await
        .unwrap();
        reader.commit(tx).await.unwrap();
        put_items(&mut writer, &target, &["first", "next"]).await;

        let id = reader.app_id();
        drop(reader);
        let mut reader = s.load(id).await.unwrap();
        let waiting = reader.read_record_fresh(&target).await.unwrap();
        assert!(matches!(
            waiting,
            RecordRead::Kept {
                reason: KeptReason::Inconclusive,
                ..
            }
        ));
        assert!(
            crate::app::uploaded::is_divergent(&reader.reader(), &key)
                .await
                .unwrap()
        );
        s.protocol.observation_unavailable.store(false, SeqCst);
        read_on(&mut reader).await;
        assert!(matches!(
            reader.read_record_fresh(&target).await.unwrap(),
            RecordRead::Fresh(_)
        ));
        assert!(
            !crate::app::uploaded::is_divergent(&reader.reader(), &key)
                .await
                .unwrap()
        );
    })
    .await;
}

/// Collection pages list only live records. A held deletion stays available by key
/// through a completed listing and a restart, until a later publication covers it.
#[tokio::test]
async fn test_record_publication_listing_preserves_the_deletion_returned_by_key() {
    let s = Setup::new();
    let (mut writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    let id = reader.app_id();
    read_on(&mut reader).await;
    let page = reader.list_collection(&target.collection).await.unwrap();
    assert_eq!(page.records, 0);
    assert!(!page.more);
    drop(reader);

    let mut reader = s.load(id).await.unwrap();
    let read = reader.read_record_fresh(&target).await.unwrap();
    assert!(
        matches!(&read, RecordRead::Fresh(record) if record.content == RecordContent::Deleted
        && record.version.version == deleted),
        "{read:?}"
    );
    assert_eq!(
        replacement_at(&reader, &key).unwrap().observation.seq,
        deleted
    );
    reader.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.app(&id).cursor < deleted);
    put_items(&mut writer, &target, &["trusted", "next"]).await;
    read_on(&mut reader).await;
    assert!(replacement_at(&reader, &key).is_none());
    assert!(s.w.dispatch.app(&id).cursor >= deleted);
}

/// A new service cursor changes a kept request even when every signed operation is
/// unchanged. After reload only the request that already reached the service may go late.
#[tokio::test]
async fn test_record_publication_kept_batch_rechecks_its_cursor_after_reload() {
    use crate::app::KeptBatchStatus;

    for covered in [false, true] {
        let s = Setup::new();
        let mut writer = s.join("wallet").await;
        let mut app = s.join("phone").await;
        let app_id = app.app_id();
        let target = s.target("protected");
        read_on(&mut app).await;
        put_items(&mut writer, &target, &["trusted"]).await;
        app.receive(None).await.unwrap();
        let cursor = app.cursor().seq;
        assert!(app.service_cursor().seq < cursor);
        let before = s.w.clock.now_ms() + 600_000;
        let unavailable = || {
            s.w.dispatch.fail_next(Fault::Error {
                path: "ops".into(),
                code: ErrorCode::Unavailable,
                current: json!(null),
            })
        };
        unavailable();
        let id = app
            .submit_batch(super::moves::kept_peer_batch(s.w.bob.public()).first_send_before(before))
            .await
            .unwrap_err()
            .kept_batch()
            .unwrap();

        s.protocol.hold_deletes.store(true, SeqCst);
        let deleted = writer
            .delete_record(&target, vec![])
            .await
            .unwrap()
            .version
            .version;
        unavailable();
        app.receive(None).await.unwrap();
        let key = app.record_key(&target).unwrap();
        assert_eq!(replacement_at(&app, &key).unwrap().observation.seq, deleted);
        assert!(cursor < deleted);
        if covered {
            put_items(&mut writer, &target, &["trusted", "next"]).await;
            unavailable();
            app.receive(None).await.unwrap();
            assert!(replacement_at(&app, &key).is_none());
            app.flush_cursor().await.unwrap();
            assert!(app.service_cursor().seq > cursor);
        }
        drop(app);
        let mut app = s.load(app_id).await.unwrap();
        s.w.clock.set_ms(before);
        let start = s.router.log().len();
        if covered {
            assert!(app.resume_batches().await.is_err());
            assert!(matches!(
                app.kept_batch(id).await.unwrap(),
                Some(KeptBatchStatus::Kept { .. })
            ));
        } else {
            app.resume_batches().await.unwrap();
            assert!(matches!(
                app.kept_batch(id).await.unwrap(),
                Some(KeptBatchStatus::Applied { .. })
            ));
        }
        let posts = s.router.log()[start..]
            .iter()
            .filter(|request| request.starts_with("POST ") && request.ends_with("/ops"))
            .count();
        assert_eq!(posts, usize::from(!covered));
    }
}

#[tokio::test]
async fn test_record_publication_shared_store_handoff_keeps_the_real_service_cursor() {
    let s = Setup::new();
    let (mut writer, reader, target, _) = delete_for_put_back(&s).await;
    let id = reader.app_id();
    drop(reader);
    let host = StoreHandle::inline(Arc::clone(&s.w.store) as Arc<dyn StateStore>);
    let owner = host.acquire("host/phone/session").await.unwrap();
    let mut reader = s.load(id).await.unwrap();
    read_on(&mut reader).await;
    let key = reader.record_key(&target).unwrap();
    let delete = replacement_at(&reader, &key).unwrap().observation.delete;
    assert!(matches!(
        host.acquire("host/phone/session").await,
        Err(crate::error::StoreError::InUse)
    ));
    reader.flush_cursor().await.unwrap();
    drop(reader);
    drop(owner);
    let _new_owner = host.acquire("host/phone/session").await.unwrap();
    let mut next = s.load(id).await.unwrap();
    assert_eq!(
        replacement_at(&next, &key).unwrap().observation.delete,
        delete
    );
    read_on(&mut next).await;
    next.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.app(&id).cursor < delete.version.version);
    assert!(held_at_dispatch(&s, &key));
    put_items(&mut writer, &target, &["trusted", "next"]).await;
    read_on(&mut next).await;
    next.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.app(&id).cursor >= delete.version.version);
}

#[tokio::test]
async fn test_record_publication_waits_for_the_qualified_successor_after_a_lifetime_ends() {
    Box::pin(async {
        let s = Setup::new();
        s.protocol.qualify_items.store(true, SeqCst);
        s.protocol.observe_values.store(true, SeqCst);
        s.protocol.end_mark_at_delete.store(true, SeqCst);
        s.protocol.hold_deletes.store(true, SeqCst);
        let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
        let mut writer = App::join(
            s.env(),
            Arc::new(ItemsProtocol::default()),
            World::config(),
            request,
        )
        .await
        .unwrap();
        let mut reader = s.join("phone").await;
        let target = s.target("n1");
        let key = reader.record_key(&target).unwrap();
        let first = value(&["n1", "first"]);
        writer.put_record(&target, &first, vec![]).await.unwrap();
        read_on(&mut reader).await;
        let deletion = writer.delete_record(&target, vec![]).await.unwrap().version;
        read_on(&mut reader).await;
        assert_eq!(reader.record_seen(&key).await.unwrap(), None);
        assert_eq!(
            reader.protocol_get("sample", &key).await.unwrap(),
            Some(lifetime_version(deletion))
        );
        assert!(replacement_at(&reader, &key).is_some());

        // Both earlier items are present, but this value names a different record.
        put_items(&mut writer, &target, &["n2", "n1", "first"]).await;
        reader.read_record_fresh(&target).await.unwrap();
        assert!(replacement_at(&reader, &key).is_some());
        assert_eq!(
            reader
                .protocol_get("sample", b"accepted-items")
                .await
                .unwrap(),
            Some(first)
        );
        reader.flush_cursor().await.unwrap();
        assert!(s.w.dispatch.app(&reader.app_id()).cursor < deletion.version);

        let complete = value(&["n1", "first", "n2"]);
        writer.put_record(&target, &complete, vec![]).await.unwrap();
        read_on(&mut reader).await;
        reader.flush_cursor().await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        assert_eq!(
            reader.record_seen(&key).await.unwrap(),
            Some(complete.clone())
        );
        assert_eq!(
            reader
                .protocol_get("sample", b"accepted-items")
                .await
                .unwrap(),
            Some(complete)
        );
        assert!(s.w.dispatch.app(&reader.app_id()).cursor >= deletion.version);
    })
    .await;
}

#[tokio::test]
async fn test_record_publication_retries_the_signed_merge_after_reopening() {
    Box::pin(async {
        let s = Setup::new();
        let (mut writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        let later = writer
            .put_record(&target, br#"{"items":["next"],"note":"keep"}"#, vec![])
            .await
            .unwrap();
        let base = Condition::RecordCurrent {
            key,
            revision: pubky_dispatch_core::shared::ApplicationRef {
                generation: later.version.generation,
                seq: later.version.version,
                item_hash: s.w.dispatch.applied().last().unwrap().item_hash().unwrap(),
            },
            deleted: false,
        };
        s.protocol.publish_records.store(true, SeqCst);
        let count = s.w.dispatch.applied().len();
        s.w.dispatch.fail_next(Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        });
        read_on(&mut reader).await;
        assert_eq!(s.w.dispatch.applied().len(), count);
        assert!(s.w.dispatch.app(&reader.app_id()).cursor < deleted);
        let hold = replacement_at(&reader, &key).unwrap();
        let pending = hold.pending.as_ref().unwrap();
        assert!(pending.kept_ms.is_some());
        let batch = crate::client::Batch::from_body(pending.body.clone()).unwrap();
        assert_eq!(batch.ops()[0].body().conditions, vec![base]);
        let item = batch.ops()[0].item_hash().unwrap();
        let id = reader.app_id();
        drop(reader);
        let mut reader = s.load(id).await.unwrap();
        read_on(&mut reader).await;
        reader.flush_cursor().await.unwrap();
        let current = writer.read_record_fresh(&target).await.unwrap();
        let RecordRead::Fresh(current) = current else {
            panic!("expected current record")
        };
        assert!(current.version > later.version);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(current.content.value().unwrap()).unwrap(),
            json!({"items":["next","trusted"],"note":"keep"})
        );
        assert_eq!(s.w.dispatch.applied().len(), count + 1);
        assert_eq!(
            s.w.dispatch.applied().last().unwrap().item_hash().unwrap(),
            item
        );
        assert!(s.w.dispatch.app(&id).cursor >= deleted);
    })
    .await;
}

#[tokio::test]
async fn test_record_publication_lost_reply_keeps_one_signed_replacement() {
    Box::pin(async {
        let s = Setup::new();
        let (mut writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        let base = Condition::RecordCurrent {
            key,
            revision: pubky_dispatch_core::shared::ApplicationRef {
                generation: reader.cursor().generation,
                seq: deleted,
                item_hash: s.w.dispatch.applied().last().unwrap().item_hash().unwrap(),
            },
            deleted: true,
        };
        let count = s.w.dispatch.applied().len();
        s.protocol.publish_records.store(true, SeqCst);
        s.w.dispatch
            .fail_next(Fault::LoseAnswer { path: "ops".into() });
        read_on(&mut reader).await;
        let pending = replacement_at(&reader, &key)
            .unwrap()
            .pending
            .as_ref()
            .unwrap();
        let batch = crate::client::Batch::from_body(pending.body.clone()).unwrap();
        assert_eq!(batch.ops()[0].body().conditions, vec![base]);
        assert_eq!(
            s.w.dispatch.applied().last().unwrap().item_hash().unwrap(),
            batch.ops()[0].item_hash().unwrap()
        );
        assert_eq!(s.w.dispatch.app(&reader.app_id()).cursor, deleted);
        let id = reader.app_id();
        drop(reader);
        let mut reader = s.load(id).await.unwrap();
        read_on(&mut reader).await;
        reader.flush_cursor().await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        assert_eq!(s.w.dispatch.applied().len(), count + 1);
        assert_eq!(
            writer
                .read_record(&target)
                .await
                .unwrap()
                .unwrap()
                .content
                .value(),
            Some(value(&["trusted"]).as_slice())
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_publication_restores_an_original_result_after_a_complete_successor() {
    use crate::app::{KeptBatchDrop, KeptBatchStatus};
    for applied in [false, true] {
        Box::pin(async {
            let s = Setup::new();
            let (mut writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
            let key = reader.record_key(&target).unwrap();
            s.protocol.publish_records.store(true, SeqCst);
            s.w.dispatch.fail_next(if applied {
                Fault::LoseAnswer { path: "ops".into() }
            } else {
                Fault::Unanswered {
                    path: "ops".into(),
                    after: 0,
                }
            });
            read_on(&mut reader).await;
            let sent = replacement_at(&reader, &key)
                .unwrap()
                .pending
                .clone()
                .unwrap();
            let id = crate::client::Batch::from_body(sent.body.clone())
                .unwrap()
                .id()
                .unwrap();
            assert_eq!(
                s.w.dispatch.app(&reader.app_id()).cursor >= deleted,
                applied
            );
            let now = writer.read_record(&target).await.unwrap().unwrap();
            assert_eq!(now.content.value().is_some(), applied);
            put_items(&mut writer, &target, &["trusted", "other"]).await;
            let count = s.w.dispatch.applied().len();
            let current = reader.read_record_fresh(&target).await.unwrap();
            assert!(matches!(current, RecordRead::Fresh(_)));
            assert!(replacement_at(&reader, &key).is_none());
            let backup = reader.backup_layered().await.unwrap();
            drop(reader);
            let mut reader = s.restore_fresh(&backup).await.unwrap();
            let batches = reader.kept_batches().await.unwrap();
            assert_eq!(batches.len(), 1);
            assert_eq!(batches[0].0, id);
            assert_eq!(batches[0].1.body, sent.body);
            assert_eq!(batches[0].1.kept_ms, sent.kept_ms);
            read_on(&mut reader).await;
            match reader.kept_batch(id).await.unwrap().unwrap() {
                KeptBatchStatus::Applied { .. } => assert!(applied),
                KeptBatchStatus::Dropped {
                    reason: KeptBatchDrop::Refused { .. },
                    ..
                } => assert!(!applied),
                other => panic!("unexpected original outcome {other:?}"),
            }
            // Only the restore's own key was applied since.
            assert_eq!(s.w.dispatch.applied().len(), count + 1);
        })
        .await;
    }
}

#[tokio::test]
async fn test_record_publication_commits_the_acknowledged_cursor_with_the_signed_replacement() {
    Box::pin(async {
        let s = Setup::new();
        let (_writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        assert!(reader.service_cursor().seq < deleted);
        s.protocol.publish_records.store(true, SeqCst);
        let id = reader.app_id();
        let hold = replacement_at(&reader, &key).unwrap().clone();
        reader.try_put_back(hold).await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        let written = s.w.dispatch.applied().len();
        assert_eq!(s.w.dispatch.app(&id).cursor, deleted);
        // Reopen at the submission commit before a later feed page could advance it.
        drop(reader);
        let mut reopened = s.load(id).await.unwrap();
        assert!(replacement_at(&reopened, &key).is_none());
        assert_eq!(reopened.service_cursor().seq, deleted);
        assert_eq!(reopened.cursor().seq, deleted);
        read_on(&mut reopened).await;
        assert_eq!(s.w.dispatch.applied().len(), written);
    })
    .await;
}

#[tokio::test]
async fn test_record_publication_restoring_an_earlier_merge_keeps_only_its_original_result() {
    Box::pin(async {
        let s = Setup::new();
        let (mut writer, mut reader, first, _) = delete_for_put_back(&s).await;
        read_on(&mut reader).await;
        let first_key = reader.record_key(&first).unwrap();
        *s.protocol.pending_publication.lock().unwrap() = Some(
            replacement_at(&reader, &first_key)
                .unwrap()
                .observation
                .delete
                .version,
        );
        put_items(&mut writer, &first, &["trusted"]).await;
        read_on(&mut reader).await;
        let target = s.target("other watched record");
        let key = reader.record_key(&target).unwrap();
        put_items(&mut writer, &target, &["trusted"]).await;
        read_on(&mut reader).await;
        reader.read_record(&target).await.unwrap().unwrap();
        let deleted = writer
            .delete_record(&target, vec![])
            .await
            .unwrap()
            .version
            .version;
        read_on(&mut reader).await;
        assert_eq!(reader.state.holds.put_back_len(), 2);
        let successor = writer
            .put_record(&target, &value(&["next"]), vec![])
            .await
            .unwrap();
        s.protocol.publish_records.store(true, SeqCst);
        s.w.dispatch.fail_next(Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        });
        reader.receive(None).await.unwrap();
        let duty = replacement_at(&reader, &key).unwrap();
        let original_delete = duty.observation.delete;
        let original = duty.pending.clone().unwrap();
        let batch = crate::client::Batch::from_body(original.body.clone()).unwrap();
        let expected_seq = successor.version.version;
        assert!(matches!(
            batch.ops()[0].body().conditions.as_slice(),
            [Condition::RecordCurrent { deleted: false, revision, .. }]
                if revision.seq == expected_seq
        ));
        let backup = reader.backup_layered().await.unwrap();
        put_items(&mut writer, &target, &["next", "trusted"]).await;
        reader.read_record_fresh(&target).await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        assert!(reader.service_cursor().seq < deleted);
        assert_eq!(
            reader.kept_batches().await.unwrap()[0].1.body,
            original.body
        );
        drop(reader);
        let mut restored = Box::pin(s.restore_in_place(&backup)).await.unwrap();
        let queued = restored.kept_batches().await.unwrap();
        assert!(replacement_at(&restored, &key).is_none());
        assert!(replacement_at(&restored, &first_key).is_some());
        assert_eq!(queued.len(), 1);
        assert_eq!(Some(queued[0].0), batch.id());
        assert_eq!(queued[0].1.body, original.body);
        assert_eq!(queued[0].1.kept_ms, original.kept_ms);
        assert_eq!(queued[0].1.record_deletion, Some(original_delete));
        read_on(&mut restored).await;
        assert!(matches!(
            restored.kept_batch(queued[0].0).await.unwrap(),
            Some(crate::app::KeptBatchStatus::Dropped {
                reason: crate::app::KeptBatchDrop::Refused { .. },
                ..
            })
        ));
    })
    .await;
}

#[tokio::test]
async fn test_record_publication_qualifies_the_value_before_its_conditional_send() {
    Box::pin(async {
        let s = Setup::new();
        s.protocol.qualify_items.store(true, SeqCst);
        s.protocol.publish_records.store(true, SeqCst);
        let mut writer = s.join("wallet").await;
        let mut reader = s.join("phone").await;
        let target = s.target("n1");
        let key = reader.record_key(&target).unwrap();
        let original = value(&["n1", "first"]);
        writer.put_record(&target, &original, vec![]).await.unwrap();
        read_on(&mut reader).await;
        *s.protocol.replacement_value.lock().unwrap() = Some(value(&["n2", "first"]));
        let deleted = writer.delete_record(&target, vec![]).await.unwrap();
        let before = s.w.dispatch.applied().len();
        read_on(&mut reader).await;
        let duty = replacement_at(&reader, &key).unwrap();
        assert!(duty.pending.is_none());
        assert!(reader.service_cursor().seq < deleted.version.version);
        assert_eq!(s.w.dispatch.applied().len(), before);

        *s.protocol.replacement_value.lock().unwrap() = None;
        read_on(&mut reader).await;
        assert!(replacement_at(&reader, &key).is_none());
        let RecordRead::Fresh(restored) = reader.read_record_fresh(&target).await.unwrap() else {
            panic!("expected the applied restoration");
        };
        assert_eq!(restored.writer, reader.app_id());
        assert_eq!(restored.content.value(), Some(original.as_slice()));
        assert_eq!(reader.record_seen(&key).await.unwrap(), Some(original));
        assert_eq!(s.w.dispatch.applied().len(), before + 1);
    })
    .await;
}
