//! Write bases and recovery of records after the service lost state.

use super::*;

async fn record_after_two_losses(
    s: &Setup,
) -> (App, App, RecordTarget, crate::app::RecordApplication) {
    let mut writer = s.join("writer").await;
    let mut reader = s.join("reader").await;
    let target = s.target("shared");
    let original = writer
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let held = reader.read_record(&target).await.unwrap().unwrap();
    assert!(held.authenticated && held.version == original.version);

    for lost in [1, 2] {
        lose_service(s, lost);
        for app in [&mut writer, &mut reader] {
            app.refresh_identity().await.unwrap();
            app.receive_known(None).await.unwrap();
        }
    }
    let current = writer
        .read_record_application(&target)
        .await
        .unwrap()
        .unwrap();
    let received = reader
        .read_record_application(&target)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.application, current.application);
    assert_eq!(current.application.generation, 3);
    assert_eq!(current.installed_version, RecordVersion::new(1, 1));
    assert!(current.installed_version < original.version);
    for record in [&current, &received] {
        assert!(record.record.authenticated);
        assert_eq!(record.record.version, original.version);
    }
    (writer, reader, target, current)
}

#[tokio::test]
async fn test_recovery_write_base_normal_write_clears_upload_version() {
    let s = Setup::new();
    let (mut writer, _, target, current) = Box::pin(record_after_two_losses(&s)).await;
    let key = current.record.key;
    assert_eq!(
        stored_record(&writer, &key).await["upload_version"],
        current.installed_version.version
    );
    let written = writer
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    assert!(
        stored_record(&writer, &key)
            .await
            .get("upload_version")
            .is_none()
    );
    assert_eq!(
        signed_record_base(&mut writer, &target).await,
        written.version
    );
}

#[tokio::test]
async fn test_recovery_write_base_above_authenticated_version() {
    let s = Setup::new();
    let (mut writer, _, target, current) = Box::pin(record_after_two_losses(&s)).await;
    let mut answer = writer.client.record(&current.record.key).await.unwrap();
    answer.view.version = current.record.version.version + 1;
    take_record_answer(&mut writer, &target, &answer).await;
    assert!(
        stored_record(&writer, &current.record.key)
            .await
            .get("upload_version")
            .is_none()
    );
    assert_eq!(
        signed_record_base(&mut writer, &target).await,
        current.record.version
    );
}

#[tokio::test]
async fn test_recovery_write_base_between_bound_and_authenticated_version() {
    let s = Setup::new();
    let (mut writer, _, target, current) = Box::pin(record_after_two_losses(&s)).await;
    let mut answer = writer.client.record(&current.record.key).await.unwrap();
    answer.view.version = current.installed_version.version + 1;
    assert!(answer.view.version < current.record.version.version);
    take_record_answer(&mut writer, &target, &answer).await;
    assert_eq!(
        signed_record_base(&mut writer, &target).await,
        current.record.version
    );

    writer
        .read_record_application(&target)
        .await
        .unwrap()
        .unwrap();
    put_items(&mut writer, &target, &["a", "b"]).await;
}

#[tokio::test]
async fn test_recovery_write_base_cooperative_move() {
    let s = Setup::new();
    let mut writer = s.join("writer").await;
    let target = s.target("shared");
    let original = writer
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    assert!(original.authenticated && original.version.version > 1);
    move_frozen(&s);
    writer.refresh_identity().await.unwrap();
    writer.follow_provider().await.unwrap();
    assert_eq!(writer.state.meta.generation, 2);
    assert_eq!(writer.own_identity().body().recovery_from, None);

    let mut answer = writer.client.record(&original.key).await.unwrap();
    assert_eq!(answer.head.generation, 2);
    answer.view.version = 1;
    answer.view.revision.generation = answer.head.generation;
    answer.view.revision.seq = answer.head.seq;
    take_record_answer(&mut writer, &target, &answer).await;
    let mut stored = stored_record(&writer, &original.key).await;
    assert!(stored.get("upload_version").is_none());
    assert_eq!(
        signed_record_base(&mut writer, &target).await,
        original.version
    );

    // A saved upload version also needs evidence of a loss before signing.
    stored["upload_version"] = json!(answer.view.version);
    let mut tx = writer.tx().unwrap();
    tx.put(&crate::app::records::record_key_of(&original.key), &stored)
        .unwrap();
    writer.commit(tx).await.unwrap();
    assert_eq!(
        signed_record_base(&mut writer, &target).await,
        original.version
    );
}

#[tokio::test]
async fn test_recovery_write_base_future_application() {
    for future_head in [false, true] {
        let s = Setup::new();
        let (mut writer, _, target, current) = Box::pin(record_after_one_loss(&s)).await;
        let before = signed_record_base(&mut writer, &target).await;
        assert_eq!(
            stored_record(&writer, &current.record.key).await["upload_version"],
            before.version
        );
        let mut answer = writer.client.record(&current.record.key).await.unwrap();
        answer.view.version = 1;
        assert!(answer.view.version < before.version);
        answer.view.revision.generation = writer.own_identity().generation() + 1;
        answer.head.seq += 1;
        answer.view.revision.seq = answer.head.seq;
        if future_head {
            answer.head.generation = answer.view.revision.generation;
        }
        let read = read_record_answer(&mut writer, &target, &answer).await;
        assert_eq!(read, crate::app::records::WriteRead::Equal);
        assert!(
            stored_record(&writer, &current.record.key)
                .await
                .get("upload_version")
                .is_none()
        );
        assert_eq!(signed_record_base(&mut writer, &target).await, before);
    }
}

#[tokio::test]
async fn test_recovery_write_base_receipt_after_unproved_upload() {
    use crate::client::answers::{RecoveryUpload, UploadedOp};

    let s = Setup::new();
    let mut writer = s.join("writer").await;
    let mut reader = s.join("reader").await;
    let target = s.target("shared");
    let original = writer
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let view = writer.client.record(&original.key).await.unwrap().view;
    let lost_identity = s.w.dispatch.identity_doc().unwrap().signed().clone();
    lose_service(&s, 1);
    reader.refresh_identity().await.unwrap();
    reader.receive(None).await.unwrap();
    let mut upload = RecoveryUpload {
        lost_identity: Some(lost_identity),
        records: vec![UploadedOp {
            op: view.op,
            cert: view.cert,
            proof: None,
        }],
        ..RecoveryUpload::default()
    };
    reader.client.recovery_upload(&upload, false).await.unwrap();
    let first = reader
        .read_record_application(&target)
        .await
        .unwrap()
        .unwrap();
    assert!(!first.record.authenticated);
    assert_eq!(first.installed_version, RecordVersion::new(1, 1));
    assert!(first.installed_version < original.version);

    upload.records.clear();
    upload.proofs.push(view.proof.unwrap());
    reader.client.recovery_upload(&upload, false).await.unwrap();
    let dated = reader
        .read_record_application(&target)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dated.installed_version, original.version);
    assert!(!dated.record.authenticated);
    put_items(&mut reader, &target, &["a", "b"]).await;
}

#[tokio::test]
async fn test_recovery_scoped_receipt_withdraws_the_held_copy_and_dates_replays() {
    use crate::client::answers::{RecoveryUpload, UploadedOp};

    for current in [true, false] {
        let s = Setup::new();
        let target = split_role_target(&s);
        let mut writer = join_scoped(
            &s,
            "creator",
            &["sample-a", "sample-create", "sample-update"],
        )
        .await;
        let mut reader = s.join("phone").await;
        let key = writer
            .put_record(&target, &value(&["first"]), vec![])
            .await
            .unwrap()
            .key;
        let first = writer.client.record(&key).await.unwrap().view;
        put_items(&mut writer, &target, &["first", "second"]).await;
        let second = writer.client.record(&key).await.unwrap().view;
        let lost = s.w.dispatch.identity_doc().unwrap().signed().clone();
        s.w.clock.advance_ms(HOUR);
        let later = renewal_of(
            &s,
            "creator",
            &["sample-a", "sample-create", "sample-update"],
        );
        lose_service(&s, 1);
        reader.refresh_identity().await.unwrap();
        reader.receive(None).await.unwrap();

        let candidate = UploadedOp {
            op: first.op,
            cert: later.signed().clone(),
            proof: None,
        };
        let other = UploadedOp {
            op: second.op.clone(),
            cert: second.cert,
            proof: None,
        };
        let mut upload = RecoveryUpload {
            lost_identity: Some(lost),
            records: if current {
                vec![candidate.clone(), other]
            } else {
                vec![other, candidate.clone()]
            },
            ..RecoveryUpload::default()
        };
        reader.client.recovery_upload(&upload, false).await.unwrap();
        assert!(reader.client.record(&key).await.unwrap().view.divergent);
        upload.records.clear();
        upload.proofs.push(first.proof.unwrap());
        let changes = reader
            .client
            .recovery_upload(&upload, false)
            .await
            .unwrap()
            .result
            .unwrap();
        assert_eq!(changes.unverified, 1);
        assert_eq!(changes.records, [key]);
        let held = reader.client.record(&key).await.unwrap().view;
        assert_eq!(held.op, second.op);
        assert!(!held.divergent);

        upload.proofs.clear();
        upload.records.push(candidate);
        let changes = reader
            .client
            .recovery_upload(&upload, false)
            .await
            .unwrap()
            .result
            .unwrap();
        assert_eq!(changes.unverified, 1);
        assert!(!reader.client.record(&key).await.unwrap().view.divergent);
    }
}

#[tokio::test]
async fn test_recovery_write_base_unseen_upload() {
    for delete in [false, true] {
        let s = Setup::new();
        let (mut writer, mut reader, target, current) = Box::pin(record_after_one_loss(&s)).await;
        if delete {
            s.protocol.observe_deletes.store(true, SeqCst);
            writer.delete_record(&target, vec![]).await.unwrap();
        } else {
            put_items(&mut writer, &target, &["a", "b"]).await;
        }
        s.protocol.bases.lock().unwrap().clear();
        reader.refresh_identity().await.unwrap();
        reader.receive(None).await.unwrap();
        let base = s.protocol.bases.lock().unwrap().last().unwrap().clone();
        assert_eq!(base.expected_version, current.installed_version);
        assert_eq!(
            base.conditions,
            [Condition::RecordCurrent {
                key: current.record.key,
                revision: current.application,
                deleted: false,
            }]
        );
        assert!(base.held);
        if delete {
            let receipts = deletion_receipts(&reader).await;
            assert_eq!(receipts.len(), 1);
            assert_eq!(
                receipts[0]["value"].as_str().unwrap().as_bytes(),
                value(&["a"])
            );
            assert_eq!(receipts[0]["dated"], true);
        }
    }
}

#[tokio::test]
async fn test_recovery_write_base_unseen_upload_different_hash() {
    let s = Setup::new();
    let (mut writer, mut reader, target, current) = Box::pin(record_after_one_loss(&s)).await;
    put_items(&mut writer, &target, &["a", "b"]).await;
    let mut answer = writer.client.record(&current.record.key).await.unwrap();
    let mut body = SignedOp::peek(&answer.view.op).unwrap().body().clone();
    let [Condition::RecordCurrent { revision, .. }] = &mut body.conditions[..] else {
        panic!("expected the upload application");
    };
    revision.item_hash[0] ^= 1;
    let op = SignedOp::sign(&app_keys("writer"), body).unwrap();
    answer.view.op = op.signed().clone();
    answer.view.revision.item_hash = op.item_hash().unwrap();
    answer.view.proof = None;

    reader.refresh_identity().await.unwrap();
    reader.follow_provider().await.unwrap();
    s.protocol.bases.lock().unwrap().clear();
    assert_eq!(
        read_record_answer(&mut reader, &target, &answer).await,
        crate::app::records::WriteRead::Taken
    );
    let base = s.protocol.bases.lock().unwrap().last().unwrap().clone();
    assert_eq!(base.expected_version, current.installed_version);
    assert!(!base.held);
}

#[tokio::test]
async fn test_recovery_write_base_received_put() {
    let s = Setup::new();
    let (mut writer, mut reader, target, current) = Box::pin(record_after_two_losses(&s)).await;
    put_items(&mut writer, &target, &["a", "b"]).await;
    s.protocol.bases.lock().unwrap().clear();
    reader.receive(None).await.unwrap();
    let base = s.protocol.bases.lock().unwrap().last().unwrap().clone();
    assert_eq!(base.expected_version, current.installed_version);
    assert!(base.held);
}

#[tokio::test]
async fn test_recovery_write_base_received_delete() {
    let s = Setup::new();
    let (mut writer, mut reader, target, current) = Box::pin(record_after_two_losses(&s)).await;
    s.protocol.observe_deletes.store(true, SeqCst);
    writer.delete_record(&target, vec![]).await.unwrap();
    s.protocol.bases.lock().unwrap().clear();
    reader.receive(None).await.unwrap();
    let base = s.protocol.bases.lock().unwrap().last().unwrap().clone();
    assert_eq!(base.expected_version, current.installed_version);
    assert!(base.held);
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 1);
    assert_eq!(
        receipts[0]["value"].as_str().unwrap().as_bytes(),
        value(&["a"])
    );
    assert_eq!(receipts[0]["dated"], false);
}

#[tokio::test]
async fn test_recovery_write_base_delete_names_another_application() {
    let s = Setup::new();
    let (mut writer, mut reader, target, current) = Box::pin(record_after_two_losses(&s)).await;
    let mut answer = reader.client.record(&current.record.key).await.unwrap();
    answer.view.revision.seq += 1;
    take_record_answer(&mut reader, &target, &answer).await;
    s.protocol.observe_deletes.store(true, SeqCst);
    writer.delete_record(&target, vec![]).await.unwrap();
    s.protocol.bases.lock().unwrap().clear();
    reader.read_record(&target).await.unwrap().unwrap();
    let base = s.protocol.bases.lock().unwrap().last().unwrap().clone();
    assert_eq!(base.expected_version, current.installed_version);
    assert!(!base.held);
    reader.receive(None).await.unwrap();
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 1);
    assert!(receipts[0]["value"].is_null());
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UploadedDelete {
    Same,
    Other,
    OtherBeforeOriginalReceipt,
}

/// Read a delete, then recover the account with that operation or a different delete at its
/// version.
async fn recovery_after_delete_upload(uploaded: UploadedDelete) {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let mut reader = s.join("reader").await;
    let different = matches!(
        uploaded,
        UploadedDelete::Other | UploadedDelete::OtherBeforeOriginalReceipt
    );
    let without_receipt = uploaded == UploadedDelete::Other;
    // When the wallet and reader have only a proofless read, the original writer
    // stays offline through recovery.
    let mut offline_writer = if without_receipt {
        Some(s.join("writer").await)
    } else {
        None
    };
    let writer = offline_writer.as_mut().unwrap_or(&mut wallet);
    let target = s.target("bob");
    put_items(writer, &target, &["a"]).await;
    let key = writer.delete_record(&target, vec![]).await.unwrap().key;
    if without_receipt {
        s.w.dispatch.lock().shared.hide_proofs = true;
        wallet.read_record(&target).await.unwrap().unwrap();
    }
    let original_delete = s.w.dispatch.record(&key).unwrap();
    assert!(original_delete.state.deleted);
    s.protocol.observe_deletes.store(true, SeqCst);
    let held = reader.read_record(&target).await.unwrap().unwrap();
    assert_eq!(held.content, RecordContent::Deleted);
    assert_eq!(reader.state.deletion_receipts.len(), 1);
    assert_eq!(
        deletion_receipts(&reader).await[0]["original"],
        !without_receipt
    );
    assert_eq!(
        deletion_receipts(&reader).await[0]["hash"],
        json!(original_delete.revision.item_hash)
    );
    for app in [&wallet, &reader] {
        let evidence = app.shared_evidence().await.unwrap();
        let delete = evidence
            .ops
            .iter()
            .find(|write| write.op == original_delete.op)
            .expect("both apps hold the original signed delete");
        assert_eq!(delete.proof.is_some(), !without_receipt);
    }
    s.w.dispatch.lock().shared.hide_proofs = false;
    let original = SignedOp::peek(&original_delete.op).unwrap();
    let (op, cert) = if !different {
        (original, wallet.cert().signed().clone())
    } else {
        let mut body = original.body().clone();
        body.batch.id = [70; 16];
        body.app_id = Some(app_keys("phone").app_id_bytes());
        (
            SignedOp::sign(&app_keys("phone"), body).unwrap(),
            phone.cert().signed().clone(),
        )
    };
    let prev = s.w.dispatch.identity_doc().unwrap().hash();
    let doc =
        s.w.signer
            .sign_next(|body| {
                body.generation = 2;
                body.recovery_from = Some(1);
            })
            .unwrap();
    s.w.dispatch.recover_in_place(&doc, prev).unwrap();
    phone.receive_known(None).await.unwrap();
    let upload = json!({ "records": [{ "op": op.signed(), "cert": cert }] });
    let answer =
        s.w.dispatch
            .handle(&crate::transport::Request {
                method: "POST".into(),
                origin: ORIGIN.into(),
                path_and_query: format!("/v1/{}/recovery/upload", s.w.alice.id()),
                headers: vec![crate::transport::Header::new(
                    "dispatch-app",
                    &pubky_dispatch_core::enc::zbase32_encode(&app_keys("phone").app_id_bytes()),
                )],
                body: upload.to_string().into_bytes(),
                timeout: crate::transport::TimeoutClass::Bulk,
            })
            .unwrap();
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    let taken = s.w.dispatch.record(&key).unwrap();
    assert_eq!(taken.state.version, original_delete.state.version);
    assert_ne!(
        taken.revision.generation,
        original_delete.revision.generation
    );
    assert_eq!(
        taken.revision.item_hash == original_delete.revision.item_hash,
        !different
    );
    if uploaded == UploadedDelete::Same {
        phone.read_record(&target).await.unwrap();
        let receipts = deletion_receipts(&phone).await;
        assert_eq!(receipts.len(), 1);
        assert_eq!(
            receipts[0]["hash"],
            json!(original_delete.revision.item_hash)
        );
        assert_eq!(receipts[0]["original"], false);
    }
    reader.receive_known(None).await.unwrap();
    let recovered = s.w.dispatch.record(&key).unwrap();
    if uploaded == UploadedDelete::OtherBeforeOriginalReceipt {
        assert_eq!(recovered.op, original_delete.op);
        assert_eq!(recovered.state.version, original_delete.state.version);
    } else {
        assert_eq!(recovered.op, taken.op);
    }
    let held = reader.read_record(&target).await.unwrap().unwrap();
    assert_eq!(held.divergent, different);
    assert_eq!(
        held.different_write_at_held_version,
        uploaded == UploadedDelete::Other,
        "only a different signed delete at the held version changes the write base"
    );
    assert_eq!(
        reader.state.deletion_receipts.is_empty(),
        uploaded == UploadedDelete::Other
    );
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 1);
    assert_eq!(
        receipts[0]["hash"],
        json!(original_delete.revision.item_hash)
    );
    if uploaded == UploadedDelete::Other {
        assert_eq!(
            s.w.dispatch.record(&key).unwrap().revision,
            taken.revision,
            "the delete stays current"
        );
        // The service reports that it has forgotten the delete. The next write creates
        // the record, and no longer builds on either signed delete.
        s.w.dispatch.lock().shared.records.remove(&key);
        let held = reader.read_record(&target).await.unwrap().unwrap();
        assert!(!held.different_write_at_held_version);
        assert_eq!(
            reader.record_condition(&key).await.unwrap(),
            Condition::RecordVersion {
                key,
                version: RecordVersion::NONE
            }
        );
    }
}

#[tokio::test]
async fn test_records_recovery_uploads_another_delete_at_the_held_version() {
    Box::pin(recovery_after_delete_upload(UploadedDelete::Other)).await;
}

#[tokio::test]
async fn test_records_recovery_restores_a_proved_delete_after_a_different_upload() {
    Box::pin(recovery_after_delete_upload(
        UploadedDelete::OtherBeforeOriginalReceipt,
    ))
    .await;
}

#[tokio::test]
async fn test_records_recovery_uploads_the_same_delete() {
    Box::pin(recovery_after_delete_upload(UploadedDelete::Same)).await;
}
