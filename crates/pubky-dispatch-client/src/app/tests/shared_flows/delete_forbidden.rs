//! Collections that forbid deletes, and when a delete raises the alarm.

use super::*;

#[tokio::test]
async fn test_delete_forbidden_refuses_authorized_delete_without_alarm_and_keeps_held_copy() {
    let (s, mut creator, reader, target) = Box::pin(delete_scoped_record()).await;
    let key = reader.record_key(&target).unwrap();
    assert_eq!(
        reader.collection_id(&target.collection.name),
        target
            .collection
            .id(&reader.identity(), reader.naming_key())
    );
    // The reader's protocol forbids deleting this collection; the creator simulates an
    // out-of-band writer holding the delete scope, whose delete the service accepts per
    // Dispatch spec 10.3.
    let reader_protocol = Arc::new(ItemsProtocol::default());
    *reader_protocol.collections.lock().unwrap() = Some(vec![target.collection.clone()]);
    reader_protocol.forbids_deletes.store(true, SeqCst);
    let mut guarded = App::join(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        reader_protocol,
        World::config(),
        s.w.approve(&app_keys("guarded"), &["sample-a"]),
    )
    .await
    .unwrap();
    guarded.receive(None).await.unwrap();
    assert_eq!(held_ids(&guarded, &key).await, ["original"]);
    // Local delete is refused up front with Usage.
    assert!(matches!(
        guarded.delete_record(&target, vec![]).await.unwrap_err(),
        AppError::Refused(Refusal::Usage(_))
    ));
    // An authorized delete (writer holds the delete scope) is valid at the Dispatch, so
    // the reader refuses it under the protocol's rule without raising the rollback alarm,
    // keeps its held copy, flags the writer, and follows the refused write's version.
    let (_, raw_delete) = creator.record_op(&target, None, vec![]).await.unwrap();
    let _delete_op =
        s.w.dispatch
            .app_op(&app_keys("creator"), raw_delete)
            .unwrap();
    let read = guarded.read_record_fresh(&target).await.unwrap();
    assert!(matches!(
        read,
        RecordRead::Kept {
            reason: KeptReason::Refused,
            ..
        }
    ));
    assert_eq!(guarded.alarm(), None);
    assert_eq!(guarded.flagged_writes().await.unwrap().len(), 1);
    assert_eq!(held_ids(&guarded, &key).await, ["original"]);
    // Following the refused delete's version lets the reader write a successor over the
    // service's kept delete without looping on 409 conflict.
    put_items(&mut guarded, &target, &["original", "next"]).await;
    assert_eq!(held_ids(&guarded, &key).await, ["original", "next"]);
}

#[tokio::test]
async fn test_delete_forbidden_alarms_only_on_proved_delete_without_delete_scope() {
    Box::pin(alarms_only_on_proved_delete_without_delete_scope(false)).await;
}

#[tokio::test]
async fn test_moved_record_alarms_only_on_proved_delete_without_delete_scope() {
    Box::pin(alarms_only_on_proved_delete_without_delete_scope(true)).await;
}

/// In a collection whose deletes the protocol forbids, or one whose finished records move to
/// history files (`history`).
async fn alarms_only_on_proved_delete_without_delete_scope(history: bool) {
    let (s, _creator, reader, target) = Box::pin(delete_scoped_record()).await;
    let key = reader.record_key(&target).unwrap();
    let reader_protocol = Arc::new(ItemsProtocol::default());
    *reader_protocol.collections.lock().unwrap() = Some(vec![target.collection.clone()]);
    reader_protocol.forbids_deletes.store(!history, SeqCst);
    reader_protocol.has_history.store(history, SeqCst);
    let mut guarded = App::join(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        reader_protocol,
        World::config(),
        s.w.approve(&app_keys("guarded"), &["sample-a"]),
    )
    .await
    .unwrap();
    guarded.receive(None).await.unwrap();
    // Build a delete signed by `reader`, which holds the write scope (`sample-a`) but not
    // the collection's `delete_scope` (`sample-delete`).
    let held = guarded.shared_record(&key).await.unwrap().unwrap();
    let collection_id = guarded.collection_id(&target.collection.name);
    let blinded_key = guarded
        .naming_key()
        .record_blind(&collection_id, &target.natural_key);
    let value_sealed = pubky_dispatch_core::sealed::SealedValue::seal(
        &s.w.alice.scope_key(1, "sample-a"),
        &s.w.alice.public(),
        1,
        "sample-a",
        &key,
        b"",
    )
    .unwrap();
    let put = pubky_dispatch_core::ops::RecordPut {
        key,
        collection: collection_id,
        policy: target.collection.policy.clone(),
        expected_version: held.version,
        value_sealed,
        id_inputs: pubky_dispatch_core::ops::IdInputs { blinded_key },
    };
    let seq =
        s.w.dispatch
            .chain_unchecked(
                &app_keys("phone"),
                Some(reader.app_id()),
                OpKind::RecordPut(put.clone()),
            )
            .unwrap();
    // First serve the unauthorized delete without a proof on the record view: no rollback
    // alarm, and the held copy stays intact.
    let (chained_op, item_hash) = s
        .w
        .dispatch
        .lock()
        .items
        .iter()
        .find_map(|stored| match stored {
            crate::testing::Item::Chain {
                seq: at,
                item,
                stub,
                ..
            } if *at == seq => {
                let env = pubky_dispatch_core::chain::ChainEnvelope::parse(&stub.envelope).unwrap();
                Some((item.clone(), env.item_hash))
            }
            _ => None,
        })
        .unwrap();
    let reader_cert =
        s.w.dispatch
            .lock()
            .apps
            .get(&reader.app_id())
            .unwrap()
            .cert
            .clone();
    {
        let mut dispatch = s.w.dispatch.lock();
        let stored = dispatch.shared.records.get_mut(&key).unwrap();
        stored.op = chained_op;
        stored.cert = reader_cert.map(|c| c.signed().clone());
        stored.writer = reader.app_id();
        stored.seq = seq;
        stored.state.version = RecordVersion {
            generation: 1,
            version: seq,
        };
        stored.revision = pubky_dispatch_core::shared::ApplicationRef {
            generation: 1,
            seq,
            item_hash,
        };
        stored.proof = None;
    }
    let unproved = guarded.read_record_fresh(&target).await.unwrap();
    assert!(
        matches!(
            unproved,
            RecordRead::Kept {
                reason: KeptReason::Refused,
                ..
            }
        ),
        "{unproved:?}"
    );
    assert_eq!(guarded.alarm(), None);
    assert_eq!(held_ids(&guarded, &key).await, ["original"]);
    // Now deliver the same unauthorized delete with its verified chain stub: the service
    // proved a delete without the required scopes, raising the rollback alarm while
    // keeping the last verified copy intact.
    let alarmed = read_chained_record(&s, &mut guarded, seq).await;
    assert!(
        matches!(alarmed, Err(AppError::Alarm(Alarm::Rollback { .. }))),
        "{alarmed:?}"
    );
    assert!(matches!(guarded.alarm(), Some(Alarm::Rollback { .. })));
    assert_eq!(held_ids(&guarded, &key).await, ["original"]);
}

#[tokio::test]
async fn test_delete_forbidden_alarms_when_view_cert_is_closed_renewal_that_dropped_delete_scope() {
    Box::pin(alarms_when_view_cert_is_closed_renewal_that_dropped_delete_scope(false)).await;
}

#[tokio::test]
async fn test_moved_record_alarms_when_view_cert_is_closed_renewal_that_dropped_delete_scope() {
    Box::pin(alarms_when_view_cert_is_closed_renewal_that_dropped_delete_scope(true)).await;
}

/// In a collection whose deletes the protocol forbids, or one whose finished records move to
/// history files (`history`).
async fn alarms_when_view_cert_is_closed_renewal_that_dropped_delete_scope(history: bool) {
    let (s, creator, _reader, target) = Box::pin(delete_scoped_record()).await;
    let key = creator.record_key(&target).unwrap();
    let original_cert = creator.cert().clone();
    let reader_protocol = Arc::new(ItemsProtocol::default());
    *reader_protocol.collections.lock().unwrap() = Some(vec![target.collection.clone()]);
    reader_protocol.forbids_deletes.store(!history, SeqCst);
    reader_protocol.has_history.store(history, SeqCst);
    let mut guarded = App::join(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        reader_protocol,
        World::config(),
        s.w.approve(&app_keys("guarded"), &["sample-a"]),
    )
    .await
    .unwrap();
    guarded.receive(None).await.unwrap();

    // Renew `creator` to drop the policy's `delete_scope` (`sample-c`) and close the
    // earlier certificate `original_cert`.
    s.w.clock.advance_ms(HOUR);
    let reduced_cert = renewed_cert(&s, "creator", &["sample-a"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|b| list_renewal(b, &original_cert, &reduced_cert, Some(until)));
    // Update the directory record for `creator` to carry `reduced_cert` so the reader
    // holds all in-force certificates of `creator`.
    {
        let mut dispatch = s.w.dispatch.lock();
        if let Some(entry) = dispatch.apps.get_mut(&creator.app_id()) {
            entry.cert = Some(reduced_cert.clone());
            let record = pubky_dispatch_core::records::AppRecordBody::new(
                &reduced_cert,
                vec![],
                s.w.clock.now_ms(),
            );
            entry.record = Some(
                pubky_dispatch_core::records::AppRecord::sign(&app_keys("creator"), record)
                    .unwrap()
                    .signed()
                    .clone(),
            );
        }
    }
    guarded.refresh_identity().await.unwrap();
    guarded.refresh_own_apps().await.unwrap();
    assert!(matches!(
        guarded
            .state
            .own_doc
            .standing(&creator.app_id(), &original_cert.hash()),
        pubky_dispatch_core::records::Standing::RenewedClosed { until: u } if u == until
    ));

    // Advance past the closed renewal's cutoff, then have a misbehaving service accept and
    // prove a delete from `creator` while serving the closed `original_cert` (which still
    // held `sample-c`) on the record view.
    s.w.clock.advance_ms(CLOCK_TOLERANCE_MS + 1_000);
    let held = guarded.shared_record(&key).await.unwrap().unwrap();
    let collection_id = guarded.collection_id(&target.collection.name);
    let blinded_key = guarded
        .naming_key()
        .record_blind(&collection_id, &target.natural_key);
    let value_sealed = pubky_dispatch_core::sealed::SealedValue::seal(
        &s.w.alice.scope_key(1, "sample-a"),
        &s.w.alice.public(),
        1,
        "sample-a",
        &key,
        b"",
    )
    .unwrap();
    let put = pubky_dispatch_core::ops::RecordPut {
        key,
        collection: collection_id,
        policy: target.collection.policy.clone(),
        expected_version: held.version,
        value_sealed,
        id_inputs: pubky_dispatch_core::ops::IdInputs { blinded_key },
    };
    let seq =
        s.w.dispatch
            .chain_unchecked(
                &app_keys("creator"),
                Some(creator.app_id()),
                OpKind::RecordPut(put),
            )
            .unwrap();
    let (chained_op, stub, item_hash) = s
        .w
        .dispatch
        .lock()
        .items
        .iter()
        .find_map(|stored| match stored {
            crate::testing::Item::Chain {
                seq: at,
                item,
                stub,
                ..
            } if *at == seq => {
                let env = pubky_dispatch_core::chain::ChainEnvelope::parse(&stub.envelope).unwrap();
                Some((item.clone(), stub.clone(), env.item_hash))
            }
            _ => None,
        })
        .unwrap();
    {
        let mut dispatch = s.w.dispatch.lock();
        let version = RecordVersion {
            generation: 1,
            version: seq,
        };
        let revision = pubky_dispatch_core::shared::ApplicationRef {
            generation: 1,
            seq,
            item_hash,
        };
        let proof = pubky_dispatch_core::chain::TransitionProof::sign(
            &dispatch.service,
            &s.w.alice.public(),
            pubky_dispatch_core::chain::ProofBody::new(
                stub,
                pubky_dispatch_core::enc::b64(&key),
                &pubky_dispatch_core::chain::ProofState::Record {
                    version,
                    deleted: true,
                    revision,
                },
            ),
        )
        .unwrap();
        let stored = dispatch.shared.records.get_mut(&key).unwrap();
        stored.op = chained_op;
        stored.cert = Some(original_cert.signed().clone());
        stored.writer = creator.app_id();
        stored.seq = seq;
        stored.state.version = version;
        stored.revision = revision;
        stored.proof = Some(proof.signed().clone());
    }

    // The service proved a delete after the renewal closed while attaching the closed
    // earlier cert: this must raise the spec 10.3 rollback alarm, not blame the writer.
    let alarmed = guarded.read_record_fresh(&target).await;
    assert!(
        matches!(
            &alarmed,
            Err(AppError::Alarm(Alarm::Rollback { reason }))
                if reason.contains("proved delete without the required scopes")
        ),
        "{alarmed:?}"
    );
    assert!(matches!(guarded.alarm(), Some(Alarm::Rollback { .. })));
    assert!(guarded.flagged_writes().await.unwrap().is_empty());
    assert_eq!(held_ids(&guarded, &key).await, ["original"]);
}

#[tokio::test]
async fn test_delete_forbidden_does_not_alarm_on_removed_writers_pre_removal_delete() {
    let (s, mut creator, _reader, target) = Box::pin(delete_scoped_record()).await;
    let key = creator.record_key(&target).unwrap();
    let creator_id = creator.app_id();
    let creator_cert = creator.cert().clone();
    let reader_protocol = Arc::new(ItemsProtocol::default());
    *reader_protocol.collections.lock().unwrap() = Some(vec![target.collection.clone()]);
    reader_protocol.forbids_deletes.store(true, SeqCst);
    let mut guarded = App::join(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        reader_protocol,
        World::config(),
        s.w.approve(&app_keys("guarded"), &["sample-a"]),
    )
    .await
    .unwrap();
    guarded.receive(None).await.unwrap();

    // `creator` legitimately deletes the record while listed and holding `sample-c`.
    s.w.clock.advance_ms(HOUR);
    let delete_time = s.w.clock.now_ms();
    let (_, raw_delete) = creator.record_op(&target, None, vec![]).await.unwrap();
    s.w.dispatch
        .app_op(&app_keys("creator"), raw_delete)
        .unwrap();

    // Later `creator` is removed with a backdated `distrust_from` earlier than the delete.
    s.w.clock.advance_ms(HOUR);
    let distrust_from = delete_time - 1_000;
    s.w.next_doc(|b| {
        b.apps.retain(|a| a.app_id != creator_id);
        b.removed.push(pubky_dispatch_core::records::RemovedApp {
            app_id: creator_id,
            distrust_from,
        });
    });
    guarded.refresh_identity().await.unwrap();
    assert!(matches!(
        guarded
            .state
            .own_doc
            .standing(&creator_id, &creator_cert.hash()),
        pubky_dispatch_core::records::Standing::Removed {
            distrust_from: d,
            until: None,
        } if d == distrust_from
    ));

    // Reading the proved pre-removal delete must refuse it without raising a rollback alarm.
    let read = guarded.read_record_fresh(&target).await.unwrap();
    assert!(
        matches!(
            read,
            RecordRead::Kept {
                reason: KeptReason::Refused,
                ..
            }
        ),
        "{read:?}"
    );
    assert_eq!(guarded.alarm(), None);
    let flagged = guarded.flagged_writes().await.unwrap();
    assert_eq!(flagged.len(), 1);
    assert!(
        flagged[0].reason.contains("after distrust_from"),
        "{flagged:?}"
    );
    assert_eq!(held_ids(&guarded, &key).await, ["original"]);
}
