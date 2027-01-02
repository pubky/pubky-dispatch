//! Deletion observations, receipts, and their restore.

use super::*;

#[tokio::test]
async fn test_record_deletion_observes_the_signed_source_and_passes_its_cursor() {
    let s = Setup::new();
    let mut original = value(&["trusted"]);
    original.resize(200 * 1024, b' ');
    let (writer, mut reader, target, hash, ver) = unread_deletion(&s, &original).await;
    read_on(&mut reader).await;
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["hash"], json!(hash));
    assert_eq!(receipts[0]["writer"], json!(writer.app_id()));
    assert_eq!(receipts[0]["version"], json!([ver.generation, ver.version]));
    assert_eq!(receipts[0]["value"].as_str().unwrap().as_bytes(), original);
    assert_eq!(
        receipts[0]["seen"].as_str().unwrap().as_bytes(),
        value(&["trusted"])
    );
    assert!(receipts[0]["page"].as_u64().is_some());
    assert!(receipts[0]["policy"].as_bool().unwrap());
    assert_eq!(receipts[0]["dated"], true);
    reader.flush_cursor().await.unwrap();
    assert!(reader.service_cursor().seq >= ver.version);
    reader.read_record(&target).await.unwrap();
    read_on(&mut reader).await;
    assert_eq!(deletion_receipts(&reader).await.len(), 1);
    assert!(reader.state.holds.deletions_is_empty());
}

#[derive(Clone, Copy)]
enum DeletionInstall {
    Original,
    Fresh,
    OlderInPlace,
}

async fn resume_deletion(install: DeletionInstall) {
    let s = Setup::new();
    let original = value(&["first"]);
    let (mut writer, mut reader, target, hash, _) = unread_deletion(&s, &original).await;
    let older = reader.backup_layered().await.unwrap();
    s.protocol.observation_unavailable.store(true, SeqCst);
    read_on(&mut reader).await;
    assert_eq!(reader.state.holds.deletion_len(), 1);
    assert!(deletion_receipts(&reader).await.is_empty());
    let successor = value(&["first", "next"]);
    writer
        .put_record(&target, &successor, vec![])
        .await
        .unwrap();
    read_on(&mut reader).await;
    let key = reader.record_key(&target).unwrap();
    assert_ne!(
        reader
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value(),
        Some(successor.as_slice())
    );
    let mut restored = match install {
        DeletionInstall::Original => s.load(reader.app_id()).await.unwrap(),
        DeletionInstall::Fresh => {
            let backup = reader.backup_layered().await.unwrap();
            Box::pin(s.restore_fresh(&backup)).await.unwrap()
        }
        DeletionInstall::OlderInPlace => Box::pin(s.restore_in_place(&older)).await.unwrap(),
    };
    assert_eq!(restored.state.holds.deletion_len(), 1);
    s.protocol.observation_unavailable.store(false, SeqCst);
    restored.refresh_identity().await.unwrap();
    read_on(&mut restored).await;
    read_on(&mut restored).await;
    let receipts = deletion_receipts(&restored).await;
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["hash"], json!(hash));
    assert_eq!(receipts[0]["value"].as_str().unwrap().as_bytes(), original);
    assert!(restored.state.holds.deletions_is_empty());
    assert_eq!(
        restored
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value(),
        Some(successor.as_slice())
    );
}

#[tokio::test]
async fn test_record_deletion_layered_receipt_survives_a_fresh_read_of_the_same_delete() {
    let s = Setup::new();
    let original = value(&["issued"]);
    let (_writer, mut reader, target, _, _) = unread_deletion(&s, &original).await;
    read_on(&mut reader).await;
    let saved = deletion_receipts(&reader).await;
    assert_eq!(saved.len(), 1);
    let backup = reader.backup_layered().await.unwrap();
    let mut restored = Box::pin(s.restore_fresh(&backup)).await.unwrap();
    restored.refresh_identity().await.unwrap();
    read_on(&mut restored).await;
    let current = restored.read_record(&target).await.unwrap().unwrap();
    assert_eq!(current.content, RecordContent::Deleted);
    assert_eq!(deletion_receipts(&restored).await, saved);
}

#[tokio::test]
async fn test_record_deletion_restore_reads_the_existing_installation_without_the_feed() {
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let target = s.target("issued");
    let source = value(&["issued"]);
    let older = reader.backup_layered().await.unwrap();
    let written = writer.put_record(&target, &source, vec![]).await.unwrap();
    let held = reader.read_record(&target).await.unwrap().unwrap();
    assert_eq!(held.content.value(), Some(source.as_slice()));
    let foreign_store = Arc::new(MemoryStore::new());
    let mut tablet = Box::pin(App::join(
        s.env_on(foreign_store.clone()),
        s.protocol.clone(),
        World::config(),
        s.approve(&app_keys("tablet"), &ALL_PERMISSIONS),
    ))
    .await
    .unwrap();
    assert_eq!(
        tablet.read_record(&target).await.unwrap().unwrap().content,
        held.content
    );
    writer.delete_record(&target, vec![]).await.unwrap();
    put_items(&mut writer, &target, &["successor"]).await;
    s.protocol.read_previous.store(true, SeqCst);
    s.protocol.previous_must_be_empty.store(true, SeqCst);
    reader.backup().await.unwrap();
    reader.backup_layered().await.unwrap();
    let fresh = Box::pin(s.restore_fresh(&older)).await.unwrap();
    assert!(
        fresh
            .protocol_get("sample", &written.key)
            .await
            .unwrap()
            .is_none()
    );
    let different = Box::pin(App::restore(
        s.env_on(foreign_store),
        s.protocol.clone(),
        World::config(),
        &older,
    ))
    .await
    .unwrap();
    assert!(
        different
            .protocol_get("sample", &written.key)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        tablet
            .shared_record(&written.key)
            .await
            .unwrap()
            .unwrap()
            .content,
        held.content
    );
    assert_eq!(s.protocol.previous_read_count.load(SeqCst), 0);
    s.protocol.previous_must_be_empty.store(false, SeqCst);
    let restored = Box::pin(s.restore_in_place(&older)).await.unwrap();
    let preserved: serde_json::Value = serde_json::from_slice(
        &restored
            .protocol_get("sample", &written.key)
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        preserved,
        json!({"value":source, "writer":writer.app_id(), "version":[written.version.generation,written.version.version],
        "authenticated":held.authenticated,"divergent":held.divergent,"doubtful":held.doubtful})
    );
    assert!(
        restored
            .shared_record(&written.key)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn test_record_deletion_restore_preserves_an_unproved_version_on_an_open_signed_value() {
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let backup = reader.backup_layered().await.unwrap();
    let target = s.target("record");
    let source = value(&["issued"]);
    let written = writer.put_record(&target, &source, vec![]).await.unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    let held = reader.read_record(&target).await.unwrap().unwrap();
    assert!(!held.authenticated);
    assert_eq!(held.content.value(), Some(source.as_slice()));
    s.protocol.read_previous.store(true, SeqCst);
    let restored = Box::pin(s.restore_in_place(&backup)).await.unwrap();
    let prior: serde_json::Value = serde_json::from_slice(
        &restored
            .protocol_get("sample", &written.key)
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(prior["authenticated"], false);
    assert_eq!(prior["value"], json!(source));
}

#[tokio::test]
async fn test_record_deletion_restore_refuses_content_changed_after_the_signed_write() {
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let backup = reader.backup_layered().await.unwrap();
    let target = s.target("issued");
    let written = writer
        .put_record(&target, &value(&["issued"]), vec![])
        .await
        .unwrap();
    reader.read_record(&target).await.unwrap();
    let record_key = crate::app::records::record_key_of(&written.key);
    let mut stored: serde_json::Value = reader.reader().get(&record_key).await.unwrap().unwrap();
    stored["content"] = serde_json::to_value(RecordContent::Value(value(&["other"]))).unwrap();
    let mut edit = reader.tx().unwrap();
    edit.put(&record_key, &stored).unwrap();
    reader.commit(edit).await.unwrap();
    s.protocol.read_previous.store(true, SeqCst);
    let refused = Box::pin(App::restore(
        s.env(),
        s.protocol.clone(),
        World::config(),
        &backup,
    ))
    .await;
    assert!(matches!(refused, Err(AppError::InvalidData(_))));
    assert_eq!(
        reader
            .reader()
            .get::<serde_json::Value>(&record_key)
            .await
            .unwrap(),
        Some(stored)
    );
    assert!(
        reader
            .protocol_get("sample", &written.key)
            .await
            .unwrap()
            .is_none()
    );
}

async fn scope_of_previous_record(selected_wider: bool) {
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let broad = &["sample-a", "sample-c"][..];
    let narrow = &["sample-c"][..];
    let mut reader = join_scoped(&s, "phone", if selected_wider { broad } else { narrow }).await;
    let older = reader.backup_layered().await.unwrap();
    let target = s.target("private");
    let written = writer
        .put_record(&target, &value(&["private"]), vec![])
        .await
        .unwrap();
    if selected_wider {
        reader.read_record(&target).await.unwrap();
    }
    reader.receive_known(None).await.unwrap();
    s.w.clock.advance_ms(HOUR);
    let earlier = reader.cert().clone();
    let renewed = renewed_cert(&s, "phone", if selected_wider { narrow } else { broad });
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    if selected_wider {
        let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
        s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    }
    reader.receive_known(None).await.unwrap();
    assert_eq!(reader.cert().hash(), renewed.hash());
    if !selected_wider {
        store_parts_for(&s, &renewed);
        reader.receive_known(None).await.unwrap();
        reader.read_record(&target).await.unwrap();
    }
    assert_eq!(
        reader
            .shared_record(&written.key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value(),
        Some(value(&["private"]).as_slice())
    );
    s.protocol.read_previous.store(true, SeqCst);
    s.protocol.previous_must_be_empty.store(true, SeqCst);
    let restored = Box::pin(s.restore_in_place(&older)).await.unwrap();
    assert!(
        restored
            .protocol_get("sample", &written.key)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn test_record_deletion_restore_checks_the_selected_certificate_read_scope() {
    Box::pin(scope_of_previous_record(false)).await;
}

#[tokio::test]
async fn test_record_deletion_restore_checks_the_installed_certificate_read_scope() {
    Box::pin(scope_of_previous_record(true)).await;
}

#[tokio::test]
async fn test_record_deletion_earlier_layer_can_observe_the_current_delete_again() {
    let s = Setup::new();
    let (_writer, mut reader, target, hash, _) = unread_deletion(&s, &value(&["issued"])).await;
    let older = reader.backup_layered().await.unwrap();
    read_on(&mut reader).await;
    assert_eq!(deletion_receipts(&reader).await.len(), 1);
    let mut restored = Box::pin(s.restore_in_place(&older)).await.unwrap();
    assert!(deletion_receipts(&restored).await.is_empty());
    restored.refresh_identity().await.unwrap();
    restored.read_record(&target).await.unwrap();
    let receipts = deletion_receipts(&restored).await;
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["hash"], json!(hash));
    assert!(receipts[0]["value"].is_null());
    assert_eq!(receipts[0]["policy"], false);
}

#[tokio::test]
async fn test_record_deletion_owner_keeps_an_issued_receipt_when_installing_an_earlier_layer() {
    let s = Setup::new();
    let (mut writer, mut reader, target, _, _) = unread_deletion(&s, &value(&["issued"])).await;
    let older = reader.backup_layered().await.unwrap();
    read_on(&mut reader).await;
    let saved = deletion_receipts(&reader).await;
    assert_eq!(saved.len(), 1);
    put_items(&mut writer, &target, &["issued", "renewed"]).await;
    read_on(&mut reader).await;
    assert!(reader.state.holds.receipts_is_empty());
    s.protocol.keep_receipts.store(true, SeqCst);
    for (env, expect) in [
        (s.env_on(Arc::new(MemoryStore::new())), false),
        (s.env(), true),
    ] {
        let mut restored = Box::pin(App::restore(
            env,
            s.protocol.clone(),
            World::config(),
            &older,
        ))
        .await
        .unwrap();
        restored.refresh_identity().await.unwrap();
        assert_eq!(
            restored
                .read_record(&target)
                .await
                .unwrap()
                .unwrap()
                .content
                .value(),
            Some(value(&["issued", "renewed"]).as_slice())
        );
        assert_eq!(
            deletion_receipts(&restored).await,
            if expect { saved.clone() } else { vec![] }
        );
    }
}

#[tokio::test]
async fn test_record_deletion_next_delete_has_its_own_receipt_and_hosted_absence_retires_it() {
    let s = Setup::new();
    let (mut writer, mut reader, target, first, _) = unread_deletion(&s, &value(&["issued"])).await;
    read_on(&mut reader).await;
    assert_eq!(reader.state.holds.receipt_len(), 1);
    put_items(&mut writer, &target, &["issued", "another"]).await;
    reader.read_record(&target).await.unwrap();
    assert!(reader.state.holds.receipts_is_empty());
    let key = writer.delete_record(&target, vec![]).await.unwrap().key;
    reader.read_record(&target).await.unwrap();
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 2);
    assert_ne!(receipts[1]["hash"], json!(first));
    assert_eq!(reader.state.holds.receipt_len(), 1);
    s.w.dispatch.lock().shared.records.remove(&key);
    reader.read_record(&target).await.unwrap();
    assert!(reader.state.holds.receipts_is_empty());
    assert_eq!(deletion_receipts(&reader).await, receipts);
}

#[tokio::test]
async fn test_record_deletion_large_owner_write_keeps_the_original_observation() {
    let s = Setup::new();
    let (_, mut reader, _, hash, _) = unread_deletion(&s, &value(&["issued"])).await;
    s.protocol.large_receipt.store(true, SeqCst);
    read_on(&mut reader).await;
    assert_eq!(reader.state.holds.deletion_len(), 1);
    assert!(
        reader
            .protocol_get("sample", b"oversize")
            .await
            .unwrap()
            .is_none()
    );
    s.protocol.large_receipt.store(false, SeqCst);
    read_on(&mut reader).await;
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["hash"], json!(hash));
    assert!(reader.state.holds.deletions_is_empty());
}

#[tokio::test]
async fn test_record_deletion_zero_base_leaves_only_that_observation_behind() {
    let s = Setup::new();
    let (writer, mut reader, _, _, _) = unread_deletion(&s, &value(&["live"])).await;
    s.protocol.observation_unavailable.store(true, SeqCst);
    read_on(&mut reader).await;
    let mut backup = reader.backup_layered().await.unwrap();
    let valid = backup.deletions[0].id();
    let mut old = backup.deletions[0].clone();
    let mut body = SignedOp::peek(&old.operation).unwrap().body().clone();
    let OpKind::RecordPut(put) = &mut body.kind else {
        panic!("expected a record");
    };
    put.expected_version = RecordVersion::NONE;
    assert!(!put.policy.has_operation_scopes());
    let signed = SignedOp::sign(&writer.state.keys, body).unwrap();
    old.operation = signed.signed().clone();
    old.delete.item_hash = signed.item_hash().unwrap();
    old.proof = None;
    backup.deletions.push(old.clone());
    let mut tx = reader.tx().unwrap();
    tx.put(&old.store_key(), &old).unwrap();
    reader.commit(tx).await.unwrap();
    let id = reader.app_id();
    drop(reader);
    let loaded = s.load(id).await.unwrap();
    let restored = Box::pin(s.restore_fresh(&backup)).await.unwrap();
    for mut app in [loaded, restored] {
        assert_eq!(
            app.state
                .holds
                .deletions()
                .map(|d| d.id())
                .collect::<Vec<_>>(),
            [valid]
        );
        assert!(
            app.take_events()
                .iter()
                .any(|event| matches!(event, AppEvent::RestoreLeftBehind { owed_calls: 1, .. }))
        );
    }
}

#[tokio::test]
async fn test_pause_before_a_put_back_is_kept_after_a_load() {
    let (s, _writer, reader, _) = Box::pin(scoped_deletion_backup(true)).await;
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    let me = reader.app_id();
    let ns = crate::store::client_namespace(&me);
    let hold = reader.state.holds.put_backs().next().unwrap().store_key();
    let kept = s.w.store.get(&ns, hold.as_bytes()).unwrap();
    assert!(kept.is_some());
    other_copy_of("phone", &s.w.dispatch, &reader.cert().clone(), 1);
    drop(reader);
    let mut app = s.load(me).await.unwrap();
    let applied = s.w.dispatch.applied().len();
    assert!(app.receive(None).await.unwrap().stopped);
    assert_eq!(app.pause().map(|pause| pause.n), Some(1));
    assert_eq!(s.w.dispatch.applied().len(), applied);
    // Nothing of the try was noted as sent.
    assert_eq!(s.w.store.get(&ns, hold.as_bytes()).unwrap(), kept);
}

#[tokio::test]
async fn test_record_deletion_disqualified_hold_preserves_its_sent_replacement() {
    let (s, writer, mut reader, _) = Box::pin(scoped_deletion_backup(true)).await;
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "feed".into(),
        after: 0,
    });
    let _ = reader.receive(None).await;
    let backup = reader.backup_layered().await.unwrap();
    let hold = &backup.put_backs[0];
    assert!(hold.cursor_generation.is_some());
    let seq = hold.observation.seq;
    let pending = hold.pending.as_ref().unwrap();
    assert!(pending.kept_ms.is_some());
    let batch = crate::client::Batch::from_body(pending.body.clone())
        .unwrap()
        .id()
        .unwrap();
    let removed = remove_app(&s, writer.app_id());
    reader.refresh_identity().await.unwrap();
    let id = reader.app_id();
    drop(reader);
    let mut fresh = backup.clone();
    fresh.own_doc = removed.signed().clone();
    let restored = Box::pin(s.restore_fresh(&fresh)).await.unwrap();
    let loaded = s.load(id).await.unwrap();
    let in_place = Box::pin(s.restore_in_place(&backup)).await.unwrap();
    for mut app in [restored, loaded, in_place] {
        assert_eq!(app.take_events().iter().filter(|e| matches!(e, AppEvent::KeptBatchDropped { batch_id, .. } if *batch_id == batch)).count(), 1);
        assert_eq!(app.app_id(), id);
        assert!(app.state.holds.put_backs_is_empty());
        assert!(app.state.cursor.sent >= seq);
        assert!(matches!(
            app.kept_batch(batch).await.unwrap(),
            Some(crate::app::KeptBatchStatus::Dropped {
                reason: crate::app::KeptBatchDrop::Uncertain,
                ..
            })
        ));
    }
}

#[tokio::test]
async fn test_record_deletion_restore_leaves_distrusted_work_behind() {
    for hold in [false, true] {
        let (s, writer, mut reader, backup) = Box::pin(scoped_deletion_backup(hold)).await;
        let removed = remove_app(&s, writer.app_id());
        reader.refresh_identity().await.unwrap();
        let mut fresh = backup.clone();
        fresh.own_doc = removed.signed().clone();
        let mut undated = backup.clone();
        let observed = if hold {
            &mut undated.put_backs[0].observation
        } else {
            &mut undated.deletions[0]
        };
        observed.proof = None;
        observed.written_at_ms = None;
        for (env, copy) in [
            (s.env_on(Arc::new(MemoryStore::new())), &fresh),
            (s.env(), &undated),
        ] {
            let mut restored =
                Box::pin(App::restore(env, s.protocol.clone(), World::config(), copy))
                    .await
                    .unwrap();
            assert_eq!(restored.app_id(), reader.app_id());
            assert!(restored.state.holds.deletions_is_empty());
            assert!(restored.state.holds.put_backs_is_empty());
            if hold {
                assert_eq!(
                    restored.protocol_get("sample", b"prepared").await.unwrap(),
                    Some(backup.put_backs[0].observation.delete.item_hash.to_vec()),
                );
            }
            assert!(
                restored
                    .take_events()
                    .iter()
                    .any(|e| matches!(e, AppEvent::RestoreLeftBehind { owed_calls: 1, .. }))
            );
        }
    }
}

#[tokio::test]
async fn test_deletion_retry_rechecks_the_scoped_delete_after_removal() {
    let (s, writer, mut reader, _) = Box::pin(scoped_deletion_backup(false)).await;
    remove_app(&s, writer.app_id());
    reader.refresh_identity().await.unwrap();
    s.protocol.observation_unavailable.store(false, SeqCst);
    let calls = s.protocol.deletion_calls.load(SeqCst);
    reader
        .retry_deletions(&reader.begin_budget())
        .await
        .unwrap();
    assert_eq!(s.protocol.deletion_calls.load(SeqCst), calls);
    assert!(reader.state.holds.deletions_is_empty());
    assert!(
        reader
            .take_events()
            .iter()
            .any(|event| matches!(event, AppEvent::RestoreLeftBehind { owed_calls: 1, .. }))
    );
}

async fn removed_uniform_deletion(restore: bool) {
    let at = START + HOUR;
    for (until, distrust_from, counts) in [
        (at + 1, at, true),
        (at, at + 1, false),
        (at + 1, at - 1, false),
    ] {
        let s = Setup::new();
        s.w.clock.set_ms(at);
        let (writer, mut reader, _, _, _) = unread_deletion(&s, &value(&["issued"])).await;
        s.protocol.observation_unavailable.store(true, SeqCst);
        read_on(&mut reader).await;
        let mut backup = reader.backup_layered().await.unwrap();
        let observed = &backup.deletions[0];
        assert!(!observed.put().unwrap().policy.has_operation_scopes());
        assert!(observed.time_proved && observed.proof.is_some());
        assert_eq!(observed.written_at_ms, Some(at));
        let doc = remove_with_closure(&s, writer.cert(), until, distrust_from);
        let calls = s.protocol.deletion_calls.load(SeqCst);
        s.protocol.observation_unavailable.store(false, SeqCst);
        if restore {
            backup.own_doc = doc.signed().clone();
            reader = Box::pin(App::restore(
                s.env_on(Arc::new(MemoryStore::new())),
                s.protocol.clone(),
                World::config(),
                &backup,
            ))
            .await
            .unwrap();
            assert_eq!(reader.state.holds.deletion_len(), usize::from(counts));
            reader.refresh_identity().await.unwrap();
            read_on(&mut reader).await;
            read_on(&mut reader).await;
        } else {
            reader.refresh_identity().await.unwrap();
            reader
                .retry_deletions(&reader.begin_budget())
                .await
                .unwrap();
        }
        assert_eq!(
            s.protocol.deletion_calls.load(SeqCst) - calls,
            usize::from(counts)
        );
        let receipts = deletion_receipts(&reader).await;
        assert_eq!(receipts.len(), usize::from(counts));
        if counts {
            assert_eq!(
                receipts[0]["value"].as_str().unwrap().as_bytes(),
                value(&["issued"])
            );
        }
        assert!(reader.state.holds.deletions_is_empty());
    }
}

#[tokio::test]
async fn test_deletion_restore_checks_removed_writer_cutoffs() {
    Box::pin(removed_uniform_deletion(true)).await;
}

#[tokio::test]
async fn test_deletion_retry_checks_removed_writer_cutoffs() {
    Box::pin(removed_uniform_deletion(false)).await;
}

#[tokio::test]
async fn test_deletion_omits_a_removed_predecessor_at_its_closure() {
    use crate::app::deletion;
    let s = Setup::new();
    let mut source = s.join("wallet").await;
    let mut writer = s.join("tablet").await;
    let mut reader = s.join("phone").await;
    let target = s.target("item");
    let prior = source
        .put_record(&target, &value(&["issued"]), vec![])
        .await
        .unwrap();
    writer.read_record_fresh(&target).await.unwrap();
    let backup = Box::pin(observe_deletion(
        &s,
        &mut writer,
        &mut reader,
        &target,
        false,
    ))
    .await;
    let observed = &backup.deletions[0];
    let id = observed.id();
    let at = prior.written_at_ms.unwrap();
    assert_eq!(
        observed.predecessor.as_ref().unwrap().written_at_ms,
        Some(at)
    );
    let doc = remove_with_closure(&s, source.cert(), at, at + HOUR);
    reader.refresh_identity().await.unwrap();
    for local in [
        deletion::Observations::new(),
        reader.state.holds.clone_deletions_for_test(),
    ] {
        let naming = s.w.alice.naming_key();
        let grants =
            deletion::RestoreGrants::new(&doc, &naming, local.values(), backup.deletions.iter())
                .unwrap();
        let (restored, _) =
            deletion::restore(local, &backup.deletions, &reader.protocols, &grants).unwrap();
        assert!(restored[&id].predecessor.is_none());
    }
    s.protocol.observation_unavailable.store(false, SeqCst);
    reader
        .retry_deletions(&reader.begin_budget())
        .await
        .unwrap();
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 1);
    assert!(receipts[0]["value"].is_null());
    assert_eq!(receipts[0]["policy"], false);
}

#[tokio::test]
async fn test_rule_put_back_hold_dated_outside() {
    for removed in [false, true] {
        let (s, writer, mut reader, _) = Box::pin(scoped_deletion_backup(true)).await;
        let hold = reader.state.holds.put_backs().next().unwrap().clone();
        s.protocol.hold_deletes.store(false, SeqCst);
        s.protocol.publish_records.store(true, SeqCst);
        if removed {
            remove_app(&s, writer.app_id());
            reader.refresh_identity().await.unwrap();
        }
        let before = s.log().len();
        let id = hold.observation.id();
        Box::pin(reader.try_put_back(hold)).await.unwrap();
        let submissions = s
            .log()
            .into_iter()
            .skip(before)
            .filter(|r| r.starts_with("POST ") && r.ends_with("/ops"))
            .count();
        assert_eq!(submissions, usize::from(!removed));
        assert!(!reader.state.holds.contains_put_back(&id));
        if removed {
            assert!(
                reader
                    .take_events()
                    .iter()
                    .any(|e| matches!(e, AppEvent::RestoreLeftBehind { owed_calls: 1, .. }))
            );
        }
    }
}

#[tokio::test]
async fn test_deletion_listed_app_closed_until_applies_to_uniform_policy() {
    let at = START + HOUR;
    for restore in [true, false] {
        for (until, counts) in [(at + 1, true), (at, false)] {
            let s = Setup::new();
            s.w.clock.set_ms(at);
            let (writer, mut reader, _, _, _) = unread_deletion(&s, &value(&["issued"])).await;
            s.protocol.observation_unavailable.store(true, SeqCst);
            read_on(&mut reader).await;
            let mut backup = reader.backup_layered().await.unwrap();
            let observed = &backup.deletions[0];
            assert!(!observed.put().unwrap().policy.has_operation_scopes());
            assert!(observed.time_proved && observed.proof.is_some());
            assert_eq!(observed.written_at_ms, Some(at));
            let old_cert = writer.cert().clone();
            let renewed_cert =
                issue_cert(&s.w.alice, &writer.state.keys, &AppSpec::default(), at + 10).unwrap();
            let doc =
                s.w.next_doc(|body| list_renewal(body, &old_cert, &renewed_cert, Some(until)));
            let calls = s.protocol.deletion_calls.load(SeqCst);
            s.protocol.observation_unavailable.store(false, SeqCst);
            if restore {
                backup.own_doc = doc.signed().clone();
                reader = Box::pin(App::restore(
                    s.env_on(Arc::new(MemoryStore::new())),
                    s.protocol.clone(),
                    World::config(),
                    &backup,
                ))
                .await
                .unwrap();
                assert_eq!(reader.state.holds.deletion_len(), usize::from(counts));
                reader.refresh_identity().await.unwrap();
                read_on(&mut reader).await;
                read_on(&mut reader).await;
            } else {
                reader.refresh_identity().await.unwrap();
                reader
                    .retry_deletions(&reader.begin_budget())
                    .await
                    .unwrap();
            }
            assert_eq!(
                s.protocol.deletion_calls.load(SeqCst) - calls,
                usize::from(counts)
            );
            assert!(reader.state.holds.deletions_is_empty());
        }
    }
}

fn assert_dropped_deletion(events: &[AppEvent], dropped: bool) {
    let mut notices = events.iter().filter_map(|event| match event {
        AppEvent::RestoreLeftBehind { owed_calls, .. } => Some(*owed_calls),
        _ => None,
    });
    assert_eq!(notices.next(), dropped.then_some(1));
    assert_eq!(notices.next(), None);
}

#[tokio::test]
async fn test_put_back_rechecks_original_delete_before_notifying_successor() {
    for revoked in [false, true] {
        let (s, mut writer, mut reader, target) = Box::pin(delete_scoped_record()).await;
        let _ = Box::pin(observe_deletion(
            &s,
            &mut writer,
            &mut reader,
            &target,
            true,
        ))
        .await;
        let mut third = join_scoped(&s, "desktop", &["sample-a", "sample-c"]).await;
        let _ = third.read_record_fresh(&target).await.unwrap();
        let hold = reader.state.holds.put_backs().next().unwrap().clone();
        let id = hold.observation.id();
        let key = hold.observation.key;
        // Another current app writes a qualifying successor over the delete.
        put_items(&mut third, &target, &["original"]).await;
        if revoked {
            remove_app(&s, writer.app_id());
            reader.refresh_identity().await.unwrap();
        }
        let calls_before = s.protocol.successor_calls.load(SeqCst);
        let read = reader.read_record(&target).await.unwrap();
        assert!(read.is_some());
        assert!(!reader.state.holds.contains_put_back(&id));
        assert_eq!(
            s.protocol.successor_calls.load(SeqCst) - calls_before,
            usize::from(!revoked),
            "key={key:?}"
        );
        assert_dropped_deletion(&reader.take_events(), revoked);
    }
}

#[tokio::test]
async fn test_bare_feed_stub_dates_retained_deletion_and_rechecks_grant() {
    let at = START + HOUR;
    for (until, counts) in [(at + 1, true), (at, false)] {
        let s = Setup::new();
        s.w.clock.set_ms(at);
        let (writer, mut reader, target, _, _) = unread_deletion(&s, &value(&["issued"])).await;
        let mut third = s.join("desktop").await;
        read_on(&mut third).await;
        // Observe the delete via a record read (holding a put-back not yet protecting the feed)
        // with no proved original write time yet.
        s.protocol.hold_deletes.store(true, SeqCst);
        let key = reader.record_key(&target).unwrap();
        let _ = reader.read_record(&target).await.unwrap();
        let id = reader.state.holds.first_put_back_id().unwrap();
        {
            let mut hold = reader.state.holds.put_back(&id).unwrap().clone();
            assert!(!hold.protects);
            hold.observation.written_at_ms = None;
            hold.observation.time_proved = false;
            hold.observation.proof = None;
            let mut tx = reader.tx().unwrap();
            tx.put(&hold.store_key(), &hold).unwrap();
            reader.commit(tx).await.unwrap();
            reader.state.holds.insert_put_back_for_test(hold);
        }
        // Superseding the delete turns its feed item into a bare FeedItem::Stub whose
        // verified envelope carries the original write time `at`.
        let _ = third.read_record_fresh(&target).await.unwrap();
        s.w.clock.set_ms(at + 15);
        put_items(&mut third, &target, &["other"]).await;
        // Close the writer's earlier certificate while keeping the writer listed.
        let old_cert = writer.cert().clone();
        let renewed_cert =
            issue_cert(&s.w.alice, &writer.state.keys, &AppSpec::default(), at + 10).unwrap();
        s.w.next_doc(|body| list_renewal(body, &old_cert, &renewed_cert, Some(until)));
        reader.refresh_identity().await.unwrap();
        *s.protocol.put_back_time.lock().unwrap() = None;
        let successor_before = s.protocol.successor_calls.load(SeqCst);
        s.w.clock.set_ms(at + 20);
        let report = reader.receive(None).await.unwrap();
        if counts {
            assert_eq!(*s.protocol.put_back_time.lock().unwrap(), Some(at));
            let hold = reader.state.holds.put_back(&id).unwrap();
            assert!(hold.observation.time_proved);
            assert_eq!(hold.observation.written_at_ms, Some(at));
            assert_eq!(hold.observation.key, key);
        } else {
            assert!(!reader.state.holds.contains_put_back(&id));
            assert_eq!(*s.protocol.put_back_time.lock().unwrap(), None);
            assert_eq!(s.protocol.successor_calls.load(SeqCst), successor_before);
        }
        assert_dropped_deletion(&report.events, !counts);
    }
}

#[tokio::test]
async fn test_put_back_reread_dates_the_delete_before_its_callback() {
    let (s, _, mut reader, _) = Box::pin(scoped_deletion_backup(true)).await;
    let mut hold = reader.state.holds.put_backs().next().unwrap().clone();
    let proved = hold.observation.written_at_ms.unwrap();
    hold.observation.written_at_ms = Some(1);
    hold.observation.time_proved = false;
    s.protocol.hold_deletes.store(false, SeqCst);
    *s.protocol.put_back_time.lock().unwrap() = None;
    Box::pin(reader.try_put_back(hold)).await.unwrap();
    assert_eq!(*s.protocol.put_back_time.lock().unwrap(), Some(proved));
}

#[tokio::test]
async fn test_record_deletion_load_drops_distrusted_work_once() {
    for hold in [false, true] {
        let (s, writer, mut reader, mut backup) = Box::pin(scoped_deletion_backup(hold)).await;
        let mut tx = reader.tx().unwrap();
        if hold {
            let hold = &mut backup.put_backs[0];
            hold.observation.written_at_ms = None;
            tx.put(&hold.store_key(), hold).unwrap();
        } else {
            let observed = &mut backup.deletions[0];
            observed.written_at_ms = None;
            tx.put(&observed.store_key(), observed).unwrap();
        }
        reader.commit(tx).await.unwrap();
        remove_app(&s, writer.app_id());
        reader.refresh_identity().await.unwrap();
        let id = reader.app_id();
        drop(reader);
        for _ in 0..2 {
            let mut loaded = s.load(id).await.unwrap();
            assert!(
                loaded.state.holds.deletions_is_empty() && loaded.state.holds.put_backs_is_empty()
            );
            assert_eq!(
                loaded
                    .take_events()
                    .iter()
                    .filter(|e| matches!(e, AppEvent::RestoreLeftBehind { owed_calls: 1, .. }))
                    .count(),
                1
            );
        }
    }
}

#[derive(Clone, Copy)]
enum UndatedDutySource {
    Load,
    Local,
    Backup,
}

async fn undated_stored_duties(source: UndatedDutySource) {
    for hold in [false, true] {
        let (s, mut writer, mut reader, target) = Box::pin(delete_scoped_record()).await;
        let earlier = reader.backup_layered().await.unwrap();
        let mut backup = Box::pin(observe_deletion(
            &s,
            &mut writer,
            &mut reader,
            &target,
            hold,
        ))
        .await;
        let observed = if hold {
            &mut backup.put_backs[0].observation
        } else {
            &mut backup.deletions[0]
        };
        observed.proof = None;
        observed.written_at_ms = None;
        observed.time_proved = false;
        observed.authenticated = false;
        let id = observed.id();
        let app = match source {
            UndatedDutySource::Load | UndatedDutySource::Local => {
                let mut tx = reader.tx().unwrap();
                if hold {
                    let h = &backup.put_backs[0];
                    tx.put(&h.store_key(), h).unwrap();
                } else {
                    tx.put(&observed.store_key(), observed).unwrap();
                }
                reader.commit(tx).await.unwrap();
                let app_id = reader.app_id();
                drop(reader);
                if matches!(source, UndatedDutySource::Load) {
                    s.load(app_id).await.unwrap()
                } else {
                    Box::pin(s.restore_in_place(&earlier)).await.unwrap()
                }
            }
            UndatedDutySource::Backup => {
                let store = Arc::new(MemoryStore::new());
                let env = || s.env_on(store.clone());
                let before = Box::pin(App::restore(
                    env(),
                    s.protocol.clone(),
                    World::config(),
                    &earlier,
                ))
                .await
                .unwrap();
                assert!(
                    before.state.holds.deletions_is_empty()
                        && before.state.holds.put_backs_is_empty()
                );
                drop(before);
                Box::pin(App::restore(
                    env(),
                    s.protocol.clone(),
                    World::config(),
                    &backup,
                ))
                .await
                .unwrap()
            }
        };
        assert_eq!(app.state.holds.contains_put_back(&id), hold);
        assert_eq!(app.state.holds.contains_deletion(&id), !hold);
    }
}

#[tokio::test]
async fn test_rule_load_undated() {
    Box::pin(undated_stored_duties(UndatedDutySource::Load)).await;
}

#[tokio::test]
async fn test_rule_restore_in_place_undated() {
    for source in [UndatedDutySource::Local, UndatedDutySource::Backup] {
        Box::pin(undated_stored_duties(source)).await;
    }
}

#[tokio::test]
async fn test_rule_put_back_hold_undated() {
    let (s, mut creator, mut reader, target) = Box::pin(delete_scoped_record()).await;
    read_on(&mut reader).await;
    s.protocol.observe_deletes.store(true, SeqCst);
    s.protocol.hold_deletes.store(true, SeqCst);
    s.protocol.prepare_with_receipt.store(true, SeqCst);
    creator.delete_record(&target, vec![]).await.unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    reader.read_record_fresh(&target).await.unwrap();
    assert_eq!(reader.state.holds.put_back_len(), 1);
    assert!(
        reader
            .state
            .holds
            .put_backs()
            .next()
            .unwrap()
            .observation
            .written_at_ms
            .is_none()
    );
    read_on(&mut reader).await;
    let hold = reader.state.holds.put_backs().next().unwrap();
    assert!(hold.observation.written_at_ms.is_some());
}

#[tokio::test]
async fn test_rule_restore_fresh_undated() {
    for hold in [false, true] {
        let (s, _, _, backup) = Box::pin(scoped_deletion_backup(hold)).await;
        for (delete_proof, prior_proof) in [(true, true), (true, false), (false, true)] {
            let mut copy = backup.clone();
            let observed = if hold {
                &mut copy.put_backs[0].observation
            } else {
                &mut copy.deletions[0]
            };
            let proved_time = observed.written_at_ms.unwrap();
            assert!(observed.proof.is_some() && observed.written_at_ms.is_some());
            let prior = observed.predecessor.as_mut().unwrap();
            assert!(prior.source.proof.is_some() && prior.written_at_ms.is_some());
            if !delete_proof {
                observed.proof = prior.source.proof.clone();
                observed.written_at_ms = Some(1); // Before this writer was granted the role.
            }
            if !prior_proof {
                prior.source.proof = None;
            }
            let store = Arc::new(MemoryStore::new());
            let env = || s.env_on(store.clone());
            let restored = Box::pin(App::restore(
                env(),
                s.protocol.clone(),
                World::config(),
                &copy,
            ))
            .await
            .unwrap();
            let app_id = restored.app_id();
            drop(restored);
            let mut loaded = App::load(env(), s.protocol.clone(), World::config(), app_id)
                .await
                .unwrap();
            let tx = loaded.tx().unwrap();
            let retained = if hold {
                &loaded.state.holds.put_backs().next().unwrap().observation
            } else {
                loaded.state.holds.deletions().next().unwrap()
            };
            let expected = delete_proof.then_some(proved_time);
            let deletion = SignedOp::peek(&retained.operation).unwrap();
            let view = loaded.record_callback_view();
            crate::app::records::writer::with_deletion(
                &view,
                retained,
                &deletion,
                &tx,
                |_, input, _| {
                    assert_eq!(input.base.written_at_ms, expected);
                    Ok(())
                },
            )
            .unwrap();
            let prior = retained.predecessor.as_ref().unwrap();
            assert_eq!(prior.written_at_ms.is_some(), prior_proof);
        }
    }
}

#[tokio::test]
async fn test_record_deletion_restored_named_source_needs_its_own_version_proof() {
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let target = s.target("collection item");
    let source = value(&["issued"]);
    let key = writer
        .put_record(&target, &source, vec![])
        .await
        .unwrap()
        .key;
    read_on(&mut reader).await;
    let applied = s.w.dispatch.record(&key).unwrap().revision;
    let when = Condition::RecordCurrent {
        key,
        revision: applied,
        deleted: false,
    };
    s.protocol.observe_deletes.store(true, SeqCst);
    s.protocol.observation_unavailable.store(true, SeqCst);
    writer.delete_record(&target, vec![when]).await.unwrap();
    read_on(&mut reader).await;
    let mut backup = reader.backup_layered().await.unwrap();
    backup.deletions[0]
        .predecessor
        .as_mut()
        .unwrap()
        .source
        .proof = None;
    let mut restored = Box::pin(s.restore_fresh(&backup)).await.unwrap();
    s.protocol.observation_unavailable.store(false, SeqCst);
    restored.refresh_identity().await.unwrap();
    read_on(&mut restored).await;
    let receipt = &deletion_receipts(&restored).await[0];
    assert_eq!(receipt["value"].as_str().unwrap().as_bytes(), source);
    assert_eq!(receipt["dated"], false);
}

#[tokio::test]
async fn test_record_deletion_restore_an_older_signed_source_is_not_the_exact_predecessor() {
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let target = s.target("protected");
    put_items(&mut writer, &target, &["older"]).await;
    let older = writer.shared_evidence().await.unwrap().ops.pop().unwrap();
    put_items(&mut writer, &target, &["older", "current"]).await;
    read_on(&mut reader).await;
    s.protocol.observe_deletes.store(true, SeqCst);
    s.protocol.observation_unavailable.store(true, SeqCst);
    writer.delete_record(&target, vec![]).await.unwrap();
    read_on(&mut reader).await;
    let mut backup = reader.backup().await.unwrap();
    backup.deletions[0].predecessor.as_mut().unwrap().source = older;
    let mut restored = Box::pin(s.restore_fresh(&backup)).await.unwrap();
    restored.refresh_identity().await.unwrap();
    s.protocol.observation_unavailable.store(false, SeqCst);
    read_on(&mut restored).await;
    let receipts = deletion_receipts(&restored).await;
    assert_eq!(receipts.len(), 1);
    assert!(receipts[0]["value"].is_null());
}

#[tokio::test]
async fn test_record_deletion_an_earlier_view_preserves_the_restored_acknowledgement() {
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let target = s.target("issued item");
    let key = writer
        .put_record(&target, &value(&["issued"]), vec![])
        .await
        .unwrap()
        .key;
    read_on(&mut reader).await;
    let prior = s.w.dispatch.record(&key).unwrap();
    let before = prior.seq;
    s.protocol.observe_deletes.store(true, SeqCst);
    writer.delete_record(&target, vec![]).await.unwrap();
    read_on(&mut reader).await;
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 1);
    let backup = reader.backup_layered().await.unwrap();
    let mut restored = Box::pin(s.restore_fresh(&backup)).await.unwrap();
    restored.refresh_identity().await.unwrap();
    let current = s.w.dispatch.record(&key).unwrap();
    show_older(&s, &restored, &target, prior, true);
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(before),
        forked: false,
    });
    restored.read_record(&target).await.unwrap();
    assert_eq!(restored.state.holds.receipt_len(), 1);
    show_older(&s, &restored, &target, current, true);
    restored.read_record(&target).await.unwrap();
    assert_eq!(deletion_receipts(&restored).await, receipts);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OwnTarget {
    New,
    Existing,
    Deleted,
}

async fn own_write_while_deletion_is_owed(which: OwnTarget) {
    let s = Setup::new();
    let original = value(&["issued"]);
    let (mut writer, mut reader, deleted, hash, _) = unread_deletion(&s, &original).await;
    let target = if which == OwnTarget::Deleted {
        deleted
    } else {
        s.target("another record")
    };
    if which == OwnTarget::Existing {
        put_items(&mut reader, &target, &["older"]).await;
    }
    s.protocol.observation_unavailable.store(true, SeqCst);
    read_on(&mut reader).await;
    assert_eq!(reader.state.holds.deletion_len(), 1);

    let new = value(&["issued", "older", "updated"]);
    let result = reader.put_record(&target, &new, vec![]).await;
    let service = writer.read_record(&target).await.unwrap().unwrap();
    assert_eq!(service.content.value(), Some(new.as_slice()));
    let reported = result.unwrap();
    assert_eq!(reported.version, service.version);
    assert_eq!(reported.content, service.content);
    assert!(deletion_receipts(&reader).await.is_empty());
    assert_eq!(reader.state.holds.deletion_len(), 1);

    s.protocol.observation_unavailable.store(false, SeqCst);
    read_on(&mut reader).await;
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["hash"], json!(hash));
    assert_eq!(receipts[0]["value"].as_str().unwrap().as_bytes(), original);
    assert!(reader.state.holds.deletions_is_empty());
    let current = reader.read_record(&target).await.unwrap().unwrap();
    assert_eq!(current.content, service.content);
    if which == OwnTarget::Deleted {
        assert!(reader.state.holds.receipts_is_empty());
    }
}

#[tokio::test]
async fn test_record_deletion_own_creation_while_observation_is_owed() {
    Box::pin(own_write_while_deletion_is_owed(OwnTarget::New)).await;
}

#[tokio::test]
async fn test_record_deletion_own_update_while_observation_is_owed() {
    Box::pin(own_write_while_deletion_is_owed(OwnTarget::Existing)).await;
}

#[tokio::test]
async fn test_record_deletion_own_successor_while_observation_is_owed() {
    Box::pin(own_write_while_deletion_is_owed(OwnTarget::Deleted)).await;
}

#[tokio::test]
async fn test_record_deletion_unavailable_owner_resumes_before_the_successor() {
    Box::pin(resume_deletion(DeletionInstall::Original)).await;
}

#[tokio::test]
async fn test_record_deletion_fresh_restore_of_an_unanswered_observation() {
    Box::pin(resume_deletion(DeletionInstall::Fresh)).await;
}

#[tokio::test]
async fn test_record_deletion_older_in_place_restore_of_an_unanswered_observation() {
    Box::pin(resume_deletion(DeletionInstall::OlderInPlace)).await;
}

#[tokio::test]
async fn test_records_refused_reread_follows_the_delete_in_the_view() {
    use crate::client::answers::{FeedItem, FeedQuery};
    use pubky_dispatch_core::chain::ChainEnvelope;
    use pubky_dispatch_core::ops::Position;

    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    let target = s.target("n1");
    let key = phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap()
        .key;
    wallet.receive(None).await.unwrap();
    let first = wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    let page = phone
        .client
        .feed(FeedQuery {
            after: Some(Position {
                generation: first.version.generation,
                seq: first.version.version - 1,
            }),
            limit: Some(1),
            wait: None,
        })
        .await
        .unwrap();
    let [FeedItem::Chain(item)] = page.items.as_slice() else {
        panic!("expected the first write");
    };
    let envelope = ChainEnvelope::parse(&item.stub.envelope).unwrap();
    wallet.delete_record(&target, vec![]).await.unwrap();
    let deleted = s.w.dispatch.record(&key).unwrap();

    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    wallet.receive(None).await.unwrap();
    phone.refresh_identity().await.unwrap();
    // The read has the earlier certificate, but no proof to date its delete before
    // the reduction. The phone keeps its own value and follows the delete.
    s.w.dispatch.lock().shared.hide_proofs = true;
    let mut tx = phone.tx().unwrap();
    let op = SignedOp::peek(&item.item).unwrap();
    assert_eq!(
        phone
            .feed_record_write(
                &op,
                item.proof.as_ref(),
                &envelope,
                page.server_time_ms,
                &mut tx
            )
            .await
            .unwrap(),
        crate::app::records::WriteRead::Refused
    );
    phone.commit(tx).await.unwrap();
    let held = phone.records().held_for(&key, None).await.unwrap().unwrap();
    let base = held
        .delete_base()
        .expect("the followed write is the reread delete");
    assert_eq!(base.version, deleted.state.version);
    assert_eq!(base.item_hash, deleted.revision.item_hash);
}

#[tokio::test]
async fn test_records_delete_view_requires_the_signed_operation_hash() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("bob");
    put_items(&mut wallet, &target, &["one"]).await;
    let before = phone.read_record(&target).await.unwrap().unwrap();
    let key = wallet.delete_record(&target, vec![]).await.unwrap().key;
    let observed = phone
        .record_view(&key, &target.collection)
        .await
        .unwrap()
        .unwrap();
    assert!(observed.covers_uploads);
    let (mut view, at) = (observed.view, observed.at);
    let signed = SignedOp::peek(&view.op).unwrap().item_hash().unwrap();
    view.revision.item_hash[0] ^= 1;
    view.divergent = true;
    let mut tx = phone.tx().unwrap();
    let read = phone
        .take_view(
            &view,
            at,
            Some(crate::app::records::ExpectedRecord::at(
                &key,
                &target.collection,
            )),
            true,
            &mut tx,
        )
        .await;
    assert!(
        matches!(
            read,
            Err(AppError::Dispatch(
                crate::error::ClientError::InvalidResponse(_)
            ))
        ),
        "{read:?}"
    );
    assert!(tx.is_empty());
    assert!(
        !crate::app::uploaded::is_divergent(&phone.reader(), &key)
            .await
            .unwrap()
    );
    assert_eq!(phone.shared_record(&key).await.unwrap(), Some(before));
    assert!(phone.flagged_writes().await.unwrap().is_empty());

    view.revision.item_hash = signed;
    let mut tx = phone.tx().unwrap();
    let read = phone
        .take_view(
            &view,
            at,
            Some(crate::app::records::ExpectedRecord::at(
                &key,
                &target.collection,
            )),
            true,
            &mut tx,
        )
        .await
        .unwrap();
    assert_eq!(read, crate::app::records::WriteRead::Taken);
    phone.commit(tx).await.unwrap();
    assert_eq!(
        phone
            .records()
            .held_for(&key, None)
            .await
            .unwrap()
            .unwrap()
            .delete_base()
            .unwrap()
            .item_hash,
        signed
    );
}
