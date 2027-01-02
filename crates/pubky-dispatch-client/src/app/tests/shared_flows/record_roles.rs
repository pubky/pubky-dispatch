//! Record addresses, scopes a write or delete needs, and rule readers.

use super::*;

/// A record read with `sample-a` and written with `sample-b`.
fn read_beside_write_target(s: &Setup) -> RecordTarget {
    let collection = Collection::new("sample.items", Policy::new("sample-a", &["sample-b"]));
    *s.protocol.collections.lock().unwrap() = Some(vec![collection.clone()]);
    RecordTarget::new(collection, b"shared")
}

/// An app with a write scope and no read scope signs no record write, neither one the client
/// seals nor one put into a batch as it is (Dispatch wire 6.2).
#[tokio::test]
async fn test_record_write_needs_the_read_scope() {
    let s = Setup::new();
    let target = read_beside_write_target(&s);
    let mut blind = join_scoped(&s, "blind", &["sample-b"]).await;
    let mut editor = join_scoped(&s, "editor", &["sample-a", "sample-b"]).await;
    let (_, sealed) = editor
        .record_op(&target, Some(&value(&["a"])), vec![])
        .await
        .unwrap();
    let sent = s.w.dispatch.applied().len();
    assert!(matches!(
        blind.record_op(&target, Some(&value(&["a"])), vec![]).await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    assert!(matches!(
        blind.submit_batch(OpBatch::new().op(sealed.clone())).await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    assert_eq!(s.w.dispatch.applied().len(), sent);
    editor
        .submit_batch(OpBatch::new().op(sealed))
        .await
        .unwrap();
}

/// A faulty service chains a sealed value as a write by an app that was handed it, and that
/// holds a write scope without the read scope. The reader keeps the value it holds and names
/// the writer; the same operation by an app with both scopes is taken (Dispatch wire 6.2
/// "Accepting a write" step 5).
#[tokio::test]
async fn test_record_reader_refuses_a_writer_without_the_read_scope() {
    let s = Setup::new();
    let target = read_beside_write_target(&s);
    let mut editor = join_scoped(&s, "editor", &["sample-a", "sample-b"]).await;
    let blind = join_scoped(&s, "blind", &["sample-b"]).await;
    let mut reader = join_scoped(&s, "reader", &["sample-a"]).await;
    let held = editor
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let (_, sealed) = editor
        .record_op(&target, Some(&value(&["a", "b"])), vec![])
        .await
        .unwrap();
    reader.receive(None).await.unwrap();
    for (name, app, taken) in [("blind", &blind, false), ("editor", &editor, true)] {
        let seq =
            s.w.dispatch
                .chain_unchecked(&app_keys(name), Some(app.app_id()), sealed.clone())
                .unwrap();
        let read = read_chained_record(&s, &mut reader, seq).await.unwrap();
        assert_eq!(read == crate::app::records::WriteRead::Taken, taken);
        let shown = reader.shared_record(&held.key).await.unwrap().unwrap();
        assert_eq!(ids(shown.content.value()).len(), if taken { 2 } else { 1 });
        let flagged = reader.flagged_writes().await.unwrap();
        assert_eq!(flagged.len(), 1);
        assert_eq!(flagged[0].writer, blind.app_id());
    }
}

#[tokio::test]
async fn test_record_address_later_app_uses_the_held_blind() {
    let s = Setup::new();
    let mut first = s.join("wallet").await;
    let target = s.target("shared");
    let written = first
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let mut later = s.join("phone").await;
    assert_eq!(
        items().id(&first.identity(), first.naming_key()),
        items().id(&later.identity(), later.naming_key())
    );
    assert_eq!(written.key, later.record_key(&target).unwrap());
    later.list_collection(&items()).await.unwrap();
    assert_eq!(
        ids(later
            .shared_record(&written.key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["a"]
    );
    // The listing supplied the witness. No natural key is passed to this writer.
    let entry = later
        .held_record_op(&written.key, Some(&value(&["a", "b"])), vec![])
        .await
        .unwrap();
    later
        .submit_batch(OpBatch::new().entry(entry))
        .await
        .unwrap();
    assert_eq!(
        ids(first
            .read_record(&target)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["a", "b"]
    );
    assert!(later.held_record_op(&[0; 32], None, vec![]).await.is_err());
}

#[tokio::test]
async fn test_record_address_get_rejects_a_different_known_natural_key() {
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let target = s.target("first");
    let key = writer
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap()
        .key;
    // A valid signed view at K passes the policy and address checks. Only the local
    // natural key distinguishes these two reads (Dispatch wire 6.2 step 3).
    reader
        .fetch_record(&key, &target.collection, Some(b"second"))
        .await
        .unwrap();
    assert!(reader.shared_record(&key).await.unwrap().is_none());
    assert_eq!(reader.flagged_writes().await.unwrap().len(), 1);
    assert!(reader.read_record(&target).await.unwrap().is_some());
}

#[tokio::test]
async fn test_record_address_reopen_requires_the_signed_blind() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let key = app
        .put_record(&s.target("entry"), &value(&["a"]), vec![])
        .await
        .unwrap()
        .key;
    let row = super::super::records::record_key_of(&key);
    let stored: serde_json::Value = app.reader().get(&row).await.unwrap().unwrap();
    assert!(app.shared_record(&key).await.unwrap().is_some());
    for blind in [None, Some(json!(pubky_dispatch_core::enc::b64(&[0; 32])))] {
        let mut damaged = stored.clone();
        let fields = damaged.as_object_mut().unwrap();
        fields.remove("blinded_key");
        if let Some(blind) = blind {
            fields.insert("blinded_key".into(), blind);
        }
        let mut tx = app.tx().unwrap();
        tx.put(&row, &damaged).unwrap();
        app.commit(tx).await.unwrap();
        assert!(matches!(
            app.shared_record(&key).await,
            Err(AppError::Store(crate::StoreError::Corrupt))
        ));
    }
}

#[tokio::test]
async fn test_record_address_survives_data_epoch_and_both_restores() {
    let s = Setup::new();
    let target = s.target("stable");
    let mut app = s.join("wallet").await;
    let address = |app: &App| {
        (
            items().id(&app.identity(), app.naming_key()),
            app.record_key(&target).unwrap(),
        )
    };
    let first = address(&app);
    put_items(&mut app, &target, &["a"]).await;
    let blind = app.naming_key().record_blind(&first.0, &target.natural_key);
    let old_key = app.scope_key(1, "sample-a").unwrap();
    s.w.next_doc(|body| body.data_epoch = 2);
    store_parts_for(&s, app.cert());
    app.receive(None).await.unwrap();
    assert_ne!(app.scope_key(2, "sample-a").unwrap(), old_key);
    assert_eq!(address(&app), first);
    let backup = app.backup().await.unwrap();
    for env in [s.env_on(Arc::new(MemoryStore::new())), s.env()] {
        let mut app = App::restore(env, s.protocol.clone(), World::config(), &backup)
            .await
            .unwrap();
        assert_eq!(address(&app), first);
        let context = crate::app::RestoreContext::new(
            app.identity(),
            app.app_id(),
            app.naming_key(),
            app.cert(),
        );
        assert_eq!(context.collection_id(&items().name), first.0);
        assert_eq!(context.record_blind(&first.0, &target.natural_key), blind);
        app.list_collection(&items()).await.unwrap();
        let (_, op) = app.held_record_op(&first.1, None, vec![]).await.unwrap();
        let OpKind::RecordPut(delete) = op else {
            unreachable!()
        };
        assert_eq!((delete.key, delete.id_inputs.blinded_key), (first.1, blind));
    }
}

/// A creator and an updater operate on the same permanent named record. Both verify
/// the original application on read, including the creator after reloading its store.
#[tokio::test]
async fn test_records_split_role_create_and_update_the_same_record() {
    let s = Setup::new();
    let target = split_role_target(&s);
    let mut creator = join_scoped(&s, "creator", &["sample-a", "sample-create"]).await;
    let mut updater = join_scoped(&s, "phone", &["sample-a", "sample-update"]).await;
    assert!(matches!(
        updater.put_record(&target, &value(&["a"]), vec![]).await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    put_items(&mut creator, &target, &["a"]).await;
    let key = creator.record_key(&target).unwrap();
    assert_eq!(updater.record_key(&target).unwrap(), key);
    assert!(
        matches!(updater.read_record_fresh(&target).await.unwrap(), RecordRead::Fresh(record)
        if ids(record.content.value()) == ["a"])
    );
    assert!(matches!(
        creator
            .put_record(&target, &value(&["a", "b"]), vec![])
            .await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    put_items(&mut updater, &target, &["a", "b"]).await;

    let mut creator = s.load(creator.app_id()).await.unwrap();
    assert!(
        matches!(creator.read_record_fresh(&target).await.unwrap(), RecordRead::Fresh(record)
        if ids(record.content.value()) == ["a", "b"])
    );
    let ops = s.w.dispatch.applied();
    let writes: Vec<_> = ops
        .iter()
        .filter_map(|op| match &op.body().kind {
            OpKind::RecordPut(put) if put.key == key => Some(put),
            _ => None,
        })
        .collect();
    assert_eq!(writes.len(), 2);
    assert!(writes[0].expected_version.is_none());
    assert!(!writes[1].expected_version.is_none());
    assert_eq!(writes[0].id_inputs, writes[1].id_inputs);
}

#[tokio::test]
async fn test_rule_reader_automatic_update_undated() {
    let s = Setup::new();
    let target = split_role_target(&s);
    let mut creator = join_scoped(&s, "creator", &["sample-a", "sample-create"]).await;
    let mut editor = join_scoped(&s, "phone", &["sample-a", "sample-update"]).await;
    let original = creator
        .put_record(&target, &value(&["first"]), vec![])
        .await
        .unwrap();
    lose_service(&s, 1);
    creator.refresh_identity().await.unwrap();
    creator.receive(None).await.unwrap();
    editor.refresh_identity().await.unwrap();
    editor.follow_provider().await.unwrap();
    let upload = editor.client.record(&original.key).await.unwrap().view;
    assert_eq!(upload.revision.generation, 2);
    assert!(upload.proof.is_none());
    assert!(matches!(
        editor.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
    let id = editor.app_id();
    drop(editor);
    let mut editor = s.load(id).await.unwrap();
    let mut called = false;
    let Some(updated) = editor
        .update_record(&target, vec![], |prior| {
            called = true;
            assert_eq!(ids(prior), ["first"]);
            Some(value(&["next"]))
        })
        .await
        .unwrap()
    else {
        panic!("expected an update")
    };
    assert!(called);
    assert_eq!(ids(updated.content.value()), ["next"]);
    let signed = SignedOp::peek(&s.w.dispatch.record(&original.key).unwrap().op).unwrap();
    let OpKind::RecordPut(put) = &signed.body().kind else {
        panic!("expected an update")
    };
    assert_eq!(
        put.expected_version,
        RecordVersion::new(upload.generation, upload.version)
    );
    assert_eq!(
        signed.body().conditions,
        [Condition::RecordCurrent {
            key: original.key,
            revision: upload.revision,
            deleted: false,
        }]
    );
}

#[tokio::test]
async fn test_rule_reader_views_undated() {
    let s = Setup::new();
    let target = split_role_target(&s);
    let mut writer = join_scoped(&s, "creator", &["sample-a", "sample-create"]).await;
    let mut reader = join_scoped(&s, "phone", &["sample-a"]).await;
    put_items(&mut writer, &target, &["original"]).await;
    reader.refresh_identity().await.unwrap();
    reader.refresh_own_apps().await.unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    assert!(matches!(
        reader.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
    let key = reader.record_key(&target).unwrap();
    let accepted = reader.shared_record(&key).await.unwrap().unwrap();
    assert!(!accepted.not_taken && !accepted.flagged);
    assert_eq!(ids(accepted.content.value()), ["original"]);
    let mut reader = s.load(reader.app_id()).await.unwrap();
    assert!(matches!(
        reader.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
    s.w.dispatch.lock().shared.hide_proofs = false;
    assert!(
        matches!(reader.read_record_fresh(&target).await.unwrap(), RecordRead::Fresh(record)
        if ids(record.content.value()) == ["original"])
    );
}

#[tokio::test]
async fn test_records_restored_own_key_accepts_undated_role() {
    let s = Setup::new();
    let target = split_role_target(&s);
    let mut writer = join_scoped(&s, "creator", &["sample-a", "sample-create"]).await;
    let backup = writer.backup().await.unwrap();
    put_items(&mut writer, &target, &["original"]).await;
    let key = writer.record_key(&target).unwrap();
    let id = writer.app_id();
    let original = writer.cert().clone();
    s.w.clock.advance_ms(HOUR);
    let reduced = renewed_cert(&s, "creator", &["sample-a"]);
    s.w.next_doc(|b| list_renewal(b, &original, &reduced, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|b| list_renewal(b, &original, &reduced, Some(until)));
    drop(writer);

    let fresh = Arc::new(MemoryStore::new());
    let env = || s.env_on(fresh.clone());
    let mut own = Box::pin(App::restore(
        env(),
        s.protocol.clone(),
        World::config(),
        &backup,
    ))
    .await
    .unwrap();
    own.refresh_identity().await.unwrap();
    assert!(matches!(
        own.state.own_doc.standing(&id, &original.hash()),
        pubky_dispatch_core::records::Standing::RenewedClosed { .. }
    ));
    assert_eq!(own.app_id(), id);
    s.w.dispatch.lock().shared.hide_proofs = true;
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .cert = Some(reduced.signed().clone());
    for reload in [false, true] {
        if reload {
            drop(own);
            own = App::load(env(), s.protocol.clone(), World::config(), id)
                .await
                .unwrap();
        }
        assert!(matches!(
            own.read_record_fresh(&target).await.unwrap(),
            RecordRead::Fresh(_)
        ));
        let accepted = own.shared_record(&key).await.unwrap().unwrap();
        assert!(!accepted.not_taken && !accepted.flagged);
        assert_eq!(ids(accepted.content.value()), ["original"]);
    }
    s.w.dispatch.lock().shared.hide_proofs = false;
    let RecordRead::Fresh(record) = own.read_record_fresh(&target).await.unwrap() else {
        panic!("the dated original should qualify");
    };
    assert_eq!(record.writer, id);
    assert_eq!(ids(record.content.value()), ["original"]);
}

/// When a writer renews the same signing key, both grants can hold the create scope.
/// The later listed grant cannot stand in for the one in force at the verified write.
#[tokio::test]
async fn test_records_split_role_keeps_the_grant_issued_by_the_original_write_time() {
    let s = Setup::new();
    let target = split_role_target(&s);
    let mut writer = join_scoped(&s, "creator", &["sample-a", "sample-create"]).await;
    let first = writer.cert().clone();
    let mut reader = s.join("phone").await;
    reader.receive(None).await.unwrap();
    reader.refresh_own_apps().await.unwrap();
    put_items(&mut writer, &target, &["original"]).await;

    s.w.clock.advance_ms(HOUR);
    let renewed = renewed_cert(
        &s,
        "creator",
        &["sample-a", "sample-create", "sample-update"],
    );
    s.w.next_doc(|body| list_renewal(body, &first, &renewed, None));
    writer.receive(None).await.unwrap();
    assert_eq!(writer.cert().hash(), renewed.hash());
    reader.refresh_identity().await.unwrap();
    reader.refresh_own_apps().await.unwrap();
    reader.receive(None).await.unwrap();

    let key = reader.record_key(&target).unwrap();
    let held = reader.shared_record(&key).await.unwrap().unwrap();
    let written_at = held.written_at_ms.unwrap();
    assert!(first.issued_at() <= written_at && written_at < renewed.issued_at());
    assert_eq!(ids(held.content.value()), ["original"]);
    let evidence = reader.shared_evidence().await.unwrap();
    assert_eq!(evidence.ops.len(), 1);
    assert_eq!(evidence.ops[0].cert, *first.signed());
}

/// A scope family admits only its exact create role as well as its read and update roles.
#[test]
fn test_records_split_role_fixed_and_family_members_keep_the_create_scope() {
    let policy = Policy::new("sample-a", &["sample-update"])
        .with_create_scope("sample-a")
        .with_delete_scope("sample-a");
    let fixed = Collection::new("sample.items", policy.clone());
    assert!(fixed.admits(&policy));
    assert!(!fixed.admits(&Policy::new("sample-a", &["sample-update"])));
    let family = Collection::with_sub_scopes("sample.items", policy);
    let shop = family.sub_scope_policy("shop").unwrap();
    assert_eq!(shop.create_scope.as_deref(), Some("sample-a:shop"));
    assert_eq!(shop.delete_scope.as_deref(), Some("sample-a:shop"));
    assert!(family.admits(&shop));
    assert!(!family.admits(&shop.clone().with_delete_scope("sample-a")));
    assert!(!family.admits(&shop.clone().with_create_scope("sample-a")));
    let separate = Collection::with_sub_scopes(
        "sample.items",
        family.policy.clone().with_create_scope("sample-create"),
    );
    assert_eq!(
        separate
            .sub_scope_policy("shop")
            .unwrap()
            .create_scope
            .as_deref(),
        Some("sample-create")
    );

    let generations =
        Collection::with_permanent_generations("sample.items", "sample-a", &["sample-update"]);
    let member = generations.policy.clone().permanent(Some(2));
    assert!(generations.admits(&member));
    assert!(!generations.admits(&member.with_create_scope("sample-create")));
}

#[tokio::test]
async fn test_delete_scope_requires_the_writer_to_hold_the_delete_scope() {
    let (s, mut creator, mut phone, target) = Box::pin(delete_scoped_record()).await;
    let sent = s.w.dispatch.applied().len();
    assert!(matches!(
        phone.record_op(&target, None, vec![]).await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    assert_eq!(s.w.dispatch.applied().len(), sent);
    creator.delete_record(&target, vec![]).await.unwrap();
    assert!(matches!(
        phone.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(record) if record.content == RecordContent::Deleted
    ));
}

#[tokio::test]
async fn test_delete_scope_reader_requires_the_grant_at_the_delete() {
    let (s, mut creator, mut phone, target) = Box::pin(delete_scoped_record()).await;
    let key = phone.record_key(&target).unwrap();
    let (_, deletion) = creator.record_op(&target, None, vec![]).await.unwrap();
    let first = creator.cert().clone();
    s.w.clock.advance_ms(HOUR);
    let reduced = renewal_of(&s, "creator", &["sample-a"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    let renewal_docs = s.sign_renewal(&first, &reduced, until);
    // The service still accepts the first certificate, past the published cutoff.
    s.w.clock.advance_ms(2 * CLOCK_TOLERANCE_MS);
    s.w.dispatch.app_op(&app_keys("creator"), deletion).unwrap();
    s.deliver_renewal(creator.app_id(), &reduced, &renewal_docs);
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .cert = Some(reduced.signed().clone());
    phone.refresh_identity().await.unwrap();
    assert!(matches!(
        phone.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept { .. }
    ));
    assert_eq!(held_ids(&phone, &key).await, ["original"]);
    let mut editor = join_scoped(&s, "editor", &["sample-a"]).await;
    editor.refresh_identity().await.unwrap();
    editor.read_record_fresh(&target).await.unwrap();
    assert_refused_version(&editor, &key).await;
    assert!(
        editor
            .flagged_writes()
            .await
            .unwrap()
            .iter()
            .any(|f| f.writer == creator.app_id())
    );
    put_items(&mut editor, &target, &["repair"]).await;
}

#[tokio::test]
async fn test_reader_retires_a_previously_dated_write_after_removal() {
    let (s, mut writer, mut reader, target) = Box::pin(delete_scoped_record()).await;
    s.w.clock.advance_ms(HOUR);
    let key = writer
        .put_record(&target, &value(&["original", "update"]), vec![])
        .await
        .unwrap()
        .key;
    let read = reader.read_record_fresh(&target).await.unwrap();
    assert!(
        matches!(read, RecordRead::Fresh(r) if r.written_at_ms.is_some() && r.content.value().is_some())
    );
    remove_app(&s, writer.app_id());
    reader.refresh_identity().await.unwrap();
    reader.read_record_fresh(&target).await.unwrap();
    assert!(
        reader
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()
            .is_none()
    );
}

#[tokio::test]
async fn test_equal_write_exports_qualifying_certificate_and_clears_doubt() {
    let s = Setup::new();
    let target = split_role_target(&s);
    let mut writer = join_scoped(&s, "creator", &["sample-a", "sample-create"]).await;
    let mut reader = s.join("phone").await;
    reader.refresh_own_apps().await.unwrap();
    s.w.clock.advance_ms(HOUR);
    let replacement = renewal_of(&s, "creator", &["sample-a", "sample-create"]);
    let write = writer
        .put_record(&target, &value(&["original"]), vec![])
        .await
        .unwrap();
    let key = write.key;
    let at = write.written_at_ms.unwrap();
    assert_ne!(replacement.hash(), writer.cert().hash());
    assert!(replacement.valid_at(at));
    let mut answer = reader.client.record(&key).await.unwrap();
    let proof = answer.view.proof.take().unwrap();
    answer.view.cert = replacement.signed().clone();
    remove_with_closure(&s, &replacement, at, at);
    reader.refresh_identity().await.unwrap();
    read_record_answer(&mut reader, &target, &answer).await;
    let held = stored_record(&reader, &key).await;
    assert_eq!(held["doubtful"], true);
    assert_eq!(held["cert"], json!(replacement.signed()));
    answer.view.proof = Some(proof.clone());
    take_record_answer(&mut reader, &target, &answer).await;
    let evidence = reader.shared_evidence().await.unwrap();
    let op = evidence
        .ops
        .iter()
        .find(|r| r.op == answer.view.op)
        .unwrap();
    assert_eq!(op.proof.as_ref(), Some(&proof));
    assert_eq!(&op.cert, writer.cert().signed());
    assert!(!reader.shared_record(&key).await.unwrap().unwrap().doubtful);
}

#[tokio::test]
async fn test_reader_proved_refusal_retires_its_undated_value() {
    Box::pin(refuse_undated_value(false)).await;
}

#[tokio::test]
async fn test_own_write_settlement_retires_its_provisional_value() {
    Box::pin(refuse_undated_value(true)).await;
}

async fn refuse_undated_value(settle: bool) {
    let s = Setup::new();
    let target = split_role_target(&s);
    let mut writer = join_scoped(
        &s,
        "creator",
        &["sample-a", "sample-create", "sample-update"],
    )
    .await;
    let mut reader = s.join("phone").await;
    put_items(&mut writer, &target, &["original"]).await;
    reader.read_record_fresh(&target).await.unwrap();
    let (_, update) = writer
        .record_op(&target, Some(&value(&["original", "update"])), vec![])
        .await
        .unwrap();
    let original = writer.cert().clone();
    s.w.clock.advance_ms(HOUR);
    let reduced = renewal_of(&s, "creator", &["sample-a"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    let renewal_docs = s.sign_renewal(&original, &reduced, until);
    s.w.clock.advance_ms(2 * CLOCK_TOLERANCE_MS);
    s.w.dispatch.app_op(&app_keys("creator"), update).unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    for app in [&mut writer, &mut reader] {
        assert!(
            matches!(app.read_record_fresh(&target).await.unwrap(), RecordRead::Fresh(r)
            if ids(r.content.value()) == ["original", "update"] && r.written_at_ms.is_none())
        );
    }
    s.deliver_renewal(writer.app_id(), &reduced, &renewal_docs);
    reader.refresh_identity().await.unwrap();
    reader.refresh_own_apps().await.unwrap();
    let key = reader.record_key(&target).unwrap();
    {
        let mut dispatch = s.w.dispatch.lock();
        dispatch.shared.hide_proofs = false;
        dispatch.shared.records.get_mut(&key).unwrap().cert = Some(reduced.signed().clone());
    }
    writer.refresh_identity().await.unwrap();
    if settle {
        let held = s.w.dispatch.record(&key).unwrap();
        let op = SignedOp::peek(&held.op).unwrap();
        let proof =
            pubky_dispatch_core::chain::TransitionProof::peek(&held.proof.unwrap()).unwrap();
        let mut tx = writer.tx().unwrap();
        // Both grants are known at settlement: the closed one and the reduced one.
        crate::app::records::store::keep_cert(&reduced, &mut tx).unwrap();
        writer.cache_own_write(&op, &proof, &mut tx).await.unwrap();
        writer.commit(tx).await.unwrap();
        let refused = writer.shared_record(&key).await.unwrap().unwrap();
        assert!(refused.written_at_ms.is_some() && refused.content.value().is_none());
        return;
    }
    for app in [&mut writer, &mut reader] {
        s.w.dispatch.lock().shared.hide_proofs = false;
        let read = app.read_record_fresh(&target).await.unwrap();
        let refused = app.shared_record(&key).await.unwrap().unwrap();
        assert!(
            refused.written_at_ms.is_some() && refused.content.value().is_none(),
            "{read:?}"
        );
        assert_eq!(
            app.flagged_writes()
                .await
                .unwrap()
                .iter()
                .any(|f| f.writer == original.app_id()),
            app.app_id() != original.app_id()
        );
        s.w.dispatch.lock().shared.hide_proofs = true;
        app.read_record_fresh(&target).await.unwrap();
        let mut called = false;
        app.update_record(&target, vec![], |prior| {
            assert!(prior.is_none());
            called = true;
            None
        })
        .await
        .unwrap();
        assert!(called);
    }
}

#[tokio::test]
async fn test_records_prepared_delete_checks_the_current_grant_before_signing() {
    let (s, mut creator, _, target) = Box::pin(delete_scoped_record()).await;
    let entry = creator.record_op(&target, None, vec![]).await.unwrap();
    let first = creator.cert().clone();
    s.w.clock.advance_ms(HOUR);
    let reduced = renewed_cert(&s, "creator", &["sample-a"]);
    s.w.next_doc(|body| list_renewal(body, &first, &reduced, None));
    creator.receive(None).await.unwrap();
    assert_eq!(creator.cert(), &reduced);

    let requests = s.log();
    assert!(matches!(
        creator.submit_batch(OpBatch::new().entry(entry)).await,
        Err(AppError::Refused(Refusal::Usage(reason))) if reason.contains("lacks authority")
    ));
    assert_eq!(s.log(), requests);
}

#[tokio::test]
async fn test_rule_reader_delete_callback_undated() {
    let (s, mut creator, mut reader, target) = Box::pin(delete_scoped_record()).await;
    read_on(&mut reader).await;
    s.protocol.observe_deletes.store(true, SeqCst);
    creator.delete_record(&target, vec![]).await.unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    reader.read_record_fresh(&target).await.unwrap();
    assert_eq!(deletion_receipts(&reader).await.len(), 1);
    read_on(&mut reader).await;
    assert_eq!(deletion_receipts(&reader).await.len(), 1);
}

#[tokio::test]
async fn test_reopened_delete_without_acknowledgement_calls_owner_once() {
    let (s, mut creator, mut reader, target) = Box::pin(delete_scoped_record()).await;
    let key = creator.delete_record(&target, vec![]).await.unwrap().key;
    let mut answer = reader.client.record(&key).await.unwrap();
    let proof = answer.view.proof.take();
    read_record_answer(&mut reader, &target, &answer).await;
    assert_eq!(s.protocol.deletion_calls.load(SeqCst), 1);
    assert!(
        reader.state.holds.receipts_is_empty()
            && reader.state.holds.deletions_is_empty()
            && reader.state.holds.put_backs_is_empty()
    );

    // The content was observed, and its undated application is now followed unnamed.
    let mut row = stored_record(&reader, &key).await;
    row["follow"] = json!({
        "version": {"version": row["version"], "authenticated": false, "expected": row["expected"]},
        "applied": row["applied"], "proof": null, "written_at_ms": null, "deleted": true, "named": false
    });
    let mut tx = reader.tx().unwrap();
    tx.put(&crate::app::records::record_key_of(&key), &row)
        .unwrap();
    reader.commit(tx).await.unwrap();
    answer.view.proof = proof;
    take_record_answer(&mut reader, &target, &answer).await;
    let reopened = stored_record(&reader, &key).await;
    assert!(reopened["follow"].is_null());
    assert_eq!(reopened["authenticated"], true);
    assert_eq!(s.protocol.deletion_calls.load(SeqCst), 1);
}

#[tokio::test]
async fn test_rule_reader_delete_callback_dated_within() {
    for feed_first in [false, true] {
        let (s, mut creator, mut reader, target) = Box::pin(delete_scoped_record()).await;
        read_on(&mut reader).await;
        s.protocol.observe_deletes.store(true, SeqCst);
        creator.delete_record(&target, vec![]).await.unwrap();
        let next = RecordTarget::new(target.collection.clone(), b"another key");
        put_items(&mut creator, &next, &["new"]).await;
        // With only the closed certificate granting delete, the undated view
        // follows the version. The earlier feed entry still owes the callback.
        let original = creator.cert().clone();
        s.w.clock.advance_ms(HOUR);
        let renewed = renewed_cert(&s, "creator", &["sample-a"]);
        s.w.next_doc(|body| list_renewal(body, &original, &renewed, None));
        let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
        s.w.next_doc(|body| list_renewal(body, &original, &renewed, Some(until)));
        reader.refresh_identity().await.unwrap();
        reader.refresh_own_apps().await.unwrap();
        if feed_first {
            read_on(&mut reader).await;
        }
        s.w.dispatch.lock().shared.hide_proofs = true;
        reader.read_record_fresh(&target).await.unwrap();
        assert_eq!(
            deletion_receipts(&reader).await.len(),
            usize::from(feed_first)
        );
        if !feed_first {
            let mut called = false;
            reader
                .update_record(&target, vec![], |v| {
                    assert_eq!(ids(v), ["original"]);
                    called = true;
                    None
                })
                .await
                .unwrap();
            assert!(called);
        }
        read_on(&mut reader).await;
        assert_eq!(deletion_receipts(&reader).await.len(), 1);
    }
}

#[tokio::test]
async fn test_rule_reader_automatic_update_at_feed_date() {
    for after_cutoff in [false, true] {
        let (s, mut creator, mut reader, target) = Box::pin(delete_scoped_record()).await;
        read_on(&mut reader).await;
        let original = creator.cert().clone();
        s.w.clock.advance_ms(HOUR);
        let reduced = renewal_of(&s, "creator", &["sample-c"]);
        let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
        let renewal_docs = s.sign_renewal(&original, &reduced, until);
        if after_cutoff {
            s.w.clock.advance_ms(2 * CLOCK_TOLERANCE_MS);
        }
        let update = creator
            .put_record(&target, &value(&["original", "next"]), vec![])
            .await
            .unwrap();
        let other = RecordTarget::new(target.collection.clone(), b"newer");
        put_items(&mut creator, &other, &["live"]).await;
        s.w.dispatch.lock().shared.hide_proofs = true;
        assert!(
            matches!(reader.read_record_fresh(&target).await.unwrap(), RecordRead::Fresh(r)
            if ids(r.content.value()) == ["original", "next"] && r.written_at_ms.is_none())
        );
        s.deliver_renewal(creator.app_id(), &reduced, &renewal_docs);
        // Grant the scope again after the feed write. The original grant can count
        // before its closure, and the listed grant cannot reach back before issuance.
        s.w.clock.advance_ms(HOUR);
        let later = renewed_cert(&s, "creator", &["sample-a", "sample-c"]);
        s.w.next_doc(|b| {
            b.apps
                .iter_mut()
                .find(|a| a.app_id == creator.app_id())
                .unwrap()
                .cert = later.hash();
            b.renewed.push(RenewedCert {
                app_id: creator.app_id(),
                cert: reduced.hash(),
                until: None,
            });
        });
        assert!(later.issued_at() > update.written_at_ms.unwrap());
        reader.refresh_identity().await.unwrap();
        // The reader holds every candidate, so no missing certificate calls for a reread.
        let mut tx = reader.tx().unwrap();
        crate::app::records::store::keep_cert(&reduced, &mut tx).unwrap();
        crate::app::records::store::keep_cert(&later, &mut tx).unwrap();
        reader.commit(tx).await.unwrap();
        read_on(&mut reader).await;
        let record = reader.shared_record(&update.key).await.unwrap().unwrap();
        assert_eq!(record.written_at_ms, update.written_at_ms);
        assert_eq!(record.written_at_ms.unwrap() >= until, after_cutoff);
        let mut called = false;
        reader
            .update_record(&target, vec![], |v| {
                if after_cutoff {
                    assert!(v.is_none());
                } else {
                    assert_eq!(ids(v), ["original", "next"]);
                }
                called = true;
                None
            })
            .await
            .unwrap();
        assert!(called);
    }
}

#[tokio::test]
async fn test_rule_reader_automatic_update_dated_outside_withdrawn_base_is_retired() {
    for conflict in [false, true] {
        let (s, mut reader, mut writer, target) = Box::pin(delete_scoped_record()).await;
        let key = reader.record_key(&target).unwrap();
        let trusted = reader.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(ids(trusted.content.value()), ["original"]);
        put_items(&mut writer, &target, &["temporary"]).await;
        let provisional = writer.client.record(&key).await.unwrap().view;
        let lost = s.w.dispatch.identity_doc().unwrap().signed().clone();
        s.w.clock.advance_ms(HOUR);
        let later = renewal_of(&s, "phone", &["sample-a"]);
        lose_service(&s, 1);
        // This recovery lacks the trusted parent because the reader's upload was refused.
        s.w.dispatch.fail_next(Fault::Error {
            path: "recovery/upload".into(),
            code: ErrorCode::TooLarge,
            current: Value::Null,
        });
        reader.refresh_identity().await.unwrap();
        reader.follow_provider().await.unwrap();
        use crate::client::answers::{RecoveryUpload, UploadedOp};
        let mut upload = RecoveryUpload {
            lost_identity: Some(lost),
            records: vec![UploadedOp {
                op: provisional.op,
                cert: later.signed().clone(),
                proof: None,
            }],
            ..RecoveryUpload::default()
        };
        reader.client.recovery_upload(&upload, false).await.unwrap();
        let installed = reader.client.record(&key).await.unwrap().view.revision;
        reader.read_record_fresh(&target).await.unwrap();
        assert_eq!(
            reader.record_condition(&key).await.unwrap(),
            Condition::RecordCurrent {
                key,
                revision: installed,
                deleted: false,
            }
        );
        let write = reader
            .record_op(&target, Some(&value(&["edit"])), vec![])
            .await
            .unwrap();
        let batch = reader.sign_ops(vec![write], None).unwrap();
        upload.records.clear();
        upload.proofs.push(provisional.proof.unwrap());
        reader.client.recovery_upload(&upload, false).await.unwrap();
        if conflict {
            let key = reader.client.pinned_key().unwrap();
            let failure = reader
                .client
                .submit_proved_by(&batch, &key)
                .await
                .unwrap_err();
            let crate::error::ClientError::Dispatch {
                code: ErrorCode::Conflict,
                current,
                ..
            } = failure.error
            else {
                panic!("expected a zero-current conflict")
            };
            assert_eq!(current["record_version"]["version"], 0, "{current}");
            reader
                .note_record_conflict(&batch, &current, failure.head.as_deref())
                .await
                .unwrap();
        } else {
            assert!(matches!(
                reader.read_record_fresh(&target).await.unwrap(),
                RecordRead::Kept {
                    reason: KeptReason::NotFound,
                    ..
                }
            ));
        }
        let mut called = false;
        reader
            .update_record(&target, vec![], |v| {
                assert_eq!(v, trusted.content.value());
                called = true;
                None
            })
            .await
            .unwrap();
        assert!(called);
        put_items(&mut reader, &target, &["original", "restored"]).await;
    }
}

#[tokio::test]
async fn test_rule_reader_automatic_update_promoted_upload_replaces_the_base() {
    use crate::app::records::{SeenMark, seen_key};
    use crate::client::answers::{RecoveryUpload, UploadedOp};

    let s = Setup::new();
    let mut writer = s.join("writer").await;
    let mut reader = s.join("reader").await;
    let target = s.target("promoted");
    let key = writer.record_key(&target).unwrap();
    put_items(&mut writer, &target, &["trusted", "earlier"]).await;
    let first = writer.client.record(&key).await.unwrap().view;
    put_items(&mut writer, &target, &["middle"]).await;
    put_items(&mut writer, &target, &["trusted"]).await;
    // The reader can upload the signed write after the loss, but lacks its receipt.
    s.w.dispatch.lock().shared.hide_proofs = true;
    let trusted = reader.read_record(&target).await.unwrap().unwrap();
    s.w.dispatch.lock().shared.hide_proofs = false;
    let seen = seen_key(&key);
    let mark = reader
        .reader()
        .get::<SeenMark>(&seen)
        .await
        .unwrap()
        .unwrap()
        .mark;
    assert_eq!(ids(Some(&mark)), ["trusted"]);

    let lost = s.w.dispatch.identity_doc().unwrap().signed().clone();
    lose_service(&s, 1);
    reader.refresh_identity().await.unwrap();
    reader.follow_provider().await.unwrap();
    let mut upload = RecoveryUpload {
        lost_identity: Some(lost),
        records: vec![UploadedOp {
            op: first.op.clone(),
            cert: first.cert,
            proof: None,
        }],
        ..Default::default()
    };
    reader.client.recovery_upload(&upload, false).await.unwrap();
    let prior = reader.client.record(&key).await.unwrap().view;
    assert!(prior.divergent);
    // The reader still builds on the last write it saw at the lost service.
    assert_eq!(
        signed_record_base(&mut reader, &target).await,
        trusted.version
    );

    upload.records.clear();
    upload.proofs.push(first.proof.unwrap());
    reader.client.recovery_upload(&upload, false).await.unwrap();
    let promoted = reader.client.record(&key).await.unwrap().view;
    assert_eq!(promoted.op, first.op);
    assert!(promoted.version < prior.version);
    assert_ne!(promoted.revision, prior.revision);
    reader.read_record_fresh(&target).await.unwrap();
    assert_eq!(
        reader.shared_record(&key).await.unwrap().unwrap().content,
        trusted.content
    );
    assert_eq!(
        reader
            .reader()
            .get::<SeenMark>(&seen)
            .await
            .unwrap()
            .unwrap()
            .mark,
        mark
    );
    let next = reader
        .put_record(&target, &value(&["trusted", "next"]), vec![])
        .await
        .unwrap();
    let applied = reader.client.record(&next.key).await.unwrap().view;
    let signed = SignedOp::peek(&applied.op).unwrap();
    assert!(
        matches!(&signed.body().kind, OpKind::RecordPut(put) if put.expected_version == RecordVersion::new(promoted.generation, promoted.version))
    );
    assert!(
        signed
            .body()
            .conditions
            .contains(&Condition::RecordCurrent {
                key,
                revision: promoted.revision,
                deleted: false
            })
    );
}
