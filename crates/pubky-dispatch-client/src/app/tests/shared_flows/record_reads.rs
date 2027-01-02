//! What a read or the feed takes of a record: older, forked and refused writes.

use super::*;

#[tokio::test]
async fn test_records_same_write_without_its_proof_stays_authenticated() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    put_items(&mut wallet, &target, &["a", "b"]).await;
    phone.receive(None).await.unwrap();
    let key = phone.record_key(&target).unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    // The Dispatch serves the older write again, without its proof.
    {
        let mut inner = s.w.dispatch.lock();
        inner.shared.hide_proofs = true;
    }
    phone.read_record(&target).await.unwrap();
    assert_eq!(phone.shared_record(&key).await.unwrap().unwrap(), held);
}

#[tokio::test]
async fn test_records_older_write_shown_as_newer_without_a_proof_is_not_taken() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();
    let older = s.w.dispatch.record(&key).unwrap();
    put_items(&mut wallet, &target, &["a", "b"]).await;
    phone.receive(None).await.unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    // The Dispatch shows the first write again, at a version past the newest, without proof.
    {
        let mut inner = s.w.dispatch.lock();
        let mut replayed = older;
        replayed.state.version = pubky_dispatch_core::ops::RecordVersion::new(1, 999);
        inner.shared.records.insert(key, replayed);
        inner.shared.hide_proofs = true;
    }
    phone.read_record(&target).await.unwrap();
    assert_eq!(phone.shared_record(&key).await.unwrap().unwrap(), held);
}

/// An older write than the one held, both versions authenticated, shown by an answer
/// current past the held write, is the Dispatch going back on its state: the app raises the
/// alarm itself (Dispatch spec 10.1, 10.3).
#[tokio::test]
async fn test_records_older_authenticated_write_shown_current_raises_the_alarm() {
    let (s, _wallet, mut phone, target, _, older) = older_write_held().await;
    show_older(&s, &phone, &target, older, true);
    let read = phone.read_record_fresh(&target).await;
    assert!(
        matches!(read, Err(AppError::Alarm(Alarm::Rollback { .. }))),
        "{read:?}"
    );
    assert!(matches!(phone.alarm(), Some(Alarm::Rollback { .. })));
}

/// An answer whose head is before the held write was overtaken by it: the read keeps the
/// held write and hands the shown one over apart from an older one, with what the answer is
/// current at, and nothing about the record's divergence changes (Dispatch spec 10.3).
#[tokio::test]
async fn test_records_overtaken_answer_is_handed_apart_from_an_older_one() {
    let (s, _wallet, mut phone, target, held, older) = older_write_held().await;
    let at = older.seq;
    let shown = older.state.version;
    show_older(&s, &phone, &target, older, true);
    // The overtaken view says the record is divergent: that says nothing of it now.
    let key = phone.record_key(&target).unwrap();
    s.w.dispatch
        .lock()
        .shared
        .divergent
        .insert(key, vec![[1; 32].into()]);
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(at),
        forked: false,
    });
    phone.take_events();
    let read = phone.read_record_fresh(&target).await.unwrap();
    let RecordRead::Kept {
        record,
        reason: KeptReason::Overtaken { write, current_at },
    } = read
    else {
        panic!("{read:?}");
    };
    assert_eq!(record, Some(held));
    assert_eq!(write.version, shown);
    assert!(write.authenticated);
    assert_eq!(current_at.version, at);
    assert!(phone.alarm().is_none());
    let events = phone.take_events();
    assert!(!events.iter().any(|e| matches!(
        e,
        AppEvent::RecordShownOlder { .. } | AppEvent::RecordDivergent { .. }
    )));
    assert!(!phone.shared_record(&key).await.unwrap().unwrap().divergent);
}

/// A read whose head contradicts the verified chain at its `seq` is the Dispatch's fork: the
/// app raises the rollback alarm before it judges the view (Dispatch spec 10.1).
#[tokio::test]
async fn test_records_read_with_a_forked_head_raises_the_alarm() {
    let (s, _wallet, mut phone, target, _, older) = older_write_held().await;
    let at = older.seq;
    show_older(&s, &phone, &target, older, true);
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(at),
        forked: true,
    });
    let read = phone.read_record_fresh(&target).await;
    assert!(
        matches!(read, Err(AppError::Alarm(Alarm::Rollback { .. }))),
        "{read:?}"
    );
}

/// A record read without a head isn't the service's answer (Dispatch wire 7.1): it is refused,
/// never read as an older write.
#[tokio::test]
async fn test_records_read_without_a_head_is_refused() {
    let (s, _wallet, mut phone, target, held, older) = older_write_held().await;
    show_older(&s, &phone, &target, older, true);
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: None,
        forked: false,
    });
    let read = phone.read_record_fresh(&target).await.unwrap();
    assert!(
        matches!(
            &read,
            RecordRead::Kept {
                record: Some(kept),
                reason: KeptReason::Unreachable(_),
            } if *kept == held
        ),
        "{read:?}"
    );
    assert!(phone.alarm().is_none());
}

/// Two views of one key on one list page are each judged against what the other left: a
/// page that shows the newer write and then an older one, both authenticated, is the
/// Dispatch's rollback, never the older write taken over the newer (Dispatch spec 10.1, 10.3).
#[tokio::test]
async fn test_records_two_views_of_one_key_on_a_page_are_judged_together() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    put_items(&mut wallet, &target, &["a"]).await;
    let first = raw_view(&wallet, &key).await;
    put_items(&mut wallet, &target, &["a", "b"]).await;
    let second = raw_view(&wallet, &key).await;
    assert!(phone.shared_record(&key).await.unwrap().is_none());
    s.w.dispatch.fail_next(Fault::Replace {
        path: "records?collection".into(),
        member: "records".into(),
        value: json!([second, first]),
    });
    let listed = phone.list_collection(&items()).await;
    assert!(
        matches!(listed, Err(AppError::Alarm(Alarm::Rollback { .. }))),
        "{listed:?}"
    );
    let held = phone.shared_record(&key).await.unwrap();
    assert!(held.is_none_or(|held| ids(held.content.value()) == ["a", "b"]));
}

/// An older write whose version is only the Dispatch's word is kept apart from the held one:
/// the read keeps the held write and hands the older one over with its version, item hash
/// and writer, and that the version isn't authenticated (Dispatch spec 10.3).
#[tokio::test]
async fn test_records_older_unauthenticated_write_is_handed_as_older() {
    let (s, wallet, mut phone, target, held, older) = older_write_held().await;
    show_older(&s, &phone, &target, older.clone(), false);
    let key = phone.record_key(&target).unwrap();
    let RecordRead::Kept {
        record,
        reason: KeptReason::Older(write),
    } = phone.read_record_fresh(&target).await.unwrap()
    else {
        panic!("not kept as older");
    };
    assert_eq!(record, Some(held));
    assert_eq!(write.version, older.state.version);
    assert!(!write.authenticated);
    assert_eq!(
        write.item_hash,
        SignedOp::peek(&older.op).unwrap().item_hash().unwrap()
    );
    assert_eq!(write.writer, wallet.app_id());
    assert!(phone.alarm().is_none());
    let is_older = |e: &AppEvent| {
        matches!(
            e,
            AppEvent::RecordShownOlder { key: k, write: w } if *k == key && *w == write
        )
    };
    let read_events = phone.take_events();
    assert_eq!(
        read_events.iter().filter(|e| is_older(e)).count(),
        1,
        "{read_events:?}"
    );
    // A listing that shows it tells it too (exactly once, even with no record state changes).
    phone.list_collection(&items()).await.unwrap();
    let list_events = phone.take_events();
    assert_eq!(
        list_events.iter().filter(|e| is_older(e)).count(),
        1,
        "{list_events:?}"
    );
}

/// A paused collection listing whose page head is from an earlier generation in the same
/// feed sequence stages the accepted writer certificate (`ocert/`) alongside
/// [`AppEvent::RecordShownOlder`]: a failed `ocert/` commit must not leak the event before
/// commit, and retrying delivers it once after the commit succeeds.
#[tokio::test]
async fn test_records_paused_listing_defers_older_event_until_commit() {
    use crate::app::ShownWrite;
    use crate::app::tests::providers;

    let (s, wallet, mut phone, target, held, older) = older_write_held().await;
    let key = phone.record_key(&target).unwrap();
    let expected_write = ShownWrite {
        version: older.state.version,
        authenticated: false,
        item_hash: SignedOp::peek(&older.op).unwrap().item_hash().unwrap(),
        writer: wallet.app_id(),
    };
    let gen1_tip = *s.w.dispatch.lock().tips.last().unwrap();
    assert_eq!(gen1_tip.generation, 1);

    // Move normally to generation 2 (`recovery_from = None`) so generations 1 and 2 remain
    // in the same feed sequence while `page.head.generation (1) != meta.generation (2)` skips
    // `chain.write` inside `list_from`.
    let next_key = providers::next_key();
    s.w.dispatch
        .freeze(&providers::freeze_for(&s.w, &next_key, 2))
        .unwrap();
    let next = s.w.dispatch.import_into(next_key.to_bytes());
    s.router.add_dispatch(providers::NEXT, &next);
    providers::publish_at(
        &s.w,
        &next,
        pubky_dispatch_core::records::Inbox::new(
            providers::NEXT,
            next_key.verifying_key().to_bytes(),
        ),
        2,
        None,
    );
    phone.receive_known(None).await.unwrap();
    assert_eq!(phone.cursor().generation, 2);
    assert_eq!(phone.own_identity().body().recovery_from, None);

    // Prime once so `clwrite/` already holds this exact `(1, next.seq)` observation and
    // `service_time_dirty` is cleared at the current clock time.
    {
        let mut inner = next.lock();
        inner.shared.records.insert(key, older);
        inner.shared.hide_proofs = true;
        inner.tips.push(gen1_tip);
    }
    next.fail_next(Fault::Head {
        path: "records?collection".into(),
        at: Some(gen1_tip.seq),
        forked: false,
    });
    let primed = phone.list_collection(&items()).await.unwrap();
    assert_eq!(primed.records, 1);
    assert!(primed.more);
    assert!(!phone.session.service_time_dirty());
    phone.take_events();

    // Fail the `ocert/` commit staged alongside `RecordShownOlder`: the listing fails cleanly
    // before any store commit and must not leak `RecordShownOlder`.
    let fault = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    fault.fail_put_once(b"ocert/");
    phone.set_store(StoreHandle::inline(fault.clone()));
    next.fail_next(Fault::Head {
        path: "records?collection".into(),
        at: Some(gen1_tip.seq),
        forked: false,
    });
    let err = phone.list_collection(&items()).await.unwrap_err();
    assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
    assert_eq!(fault.commits(), 0);
    let leaked = phone.take_events();
    assert!(
        leaked
            .iter()
            .all(|e| !matches!(e, AppEvent::RecordShownOlder { .. })),
        "{leaked:?}"
    );

    // Retrying with a healthy store commits the `ocert/` batch once and delivers
    // `RecordShownOlder` exactly once.
    next.fail_next(Fault::Head {
        path: "records?collection".into(),
        at: Some(gen1_tip.seq),
        forked: false,
    });
    let listed = phone.list_collection(&items()).await.unwrap();
    assert_eq!(fault.commits(), 1);
    assert_eq!(listed.records, 1);
    assert!(listed.more);
    assert_eq!(phone.shared_record(&key).await.unwrap(), Some(held));
    assert!(phone.alarm().is_none());

    let events = phone.take_events();
    let matches = events
        .iter()
        .filter(|e| {
            matches!(
                e,
                AppEvent::RecordShownOlder { key: k, write }
                    if *k == key && *write == expected_write
            )
        })
        .count();
    assert_eq!(matches, 1, "{events:?}");
}

/// After a provider loss declared at the same service, under its same key, the lost
/// generation's proofs verify with the key the new generation names but date nothing (Dispatch
/// wire 3.3, 6.2 step 2): an older write the Dispatch shows with such a proof is only the
/// Dispatch's word, handed over as older, never a rollback.
#[tokio::test]
async fn test_records_lost_generation_proof_under_the_same_key_is_no_rollback() {
    let (s, _wallet, mut phone, target, _, older) = older_write_held().await;
    let key = s.w.dispatch.service_key();
    let prev = s.w.dispatch.identity_doc().unwrap().hash();
    let doc =
        s.w.signer
            .sign_next(|body| {
                body.generation = 2;
                body.inbox = pubky_dispatch_core::records::Inbox::new(ORIGIN, key);
                body.recovery_from = Some(1);
            })
            .unwrap();
    s.w.dispatch.recover_in_place(&doc, prev).unwrap();
    phone.receive(None).await.unwrap();
    assert_eq!(phone.cursor().generation, 2);
    show_older(&s, &phone, &target, older, true);
    let read = phone.read_record_fresh(&target).await;
    assert!(phone.alarm().is_none(), "{:?}", phone.alarm());
    assert!(
        matches!(
            read,
            Ok(RecordRead::Kept {
                reason: KeptReason::Older(write),
                ..
            }) if !write.authenticated
        ),
        "{read:?}"
    );
}

#[tokio::test]
async fn test_records_first_refusal_after_writer_removal_keeps_the_version() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let writer = wallet.app_id();
    s.w.next_doc(|body| {
        body.apps.retain(|app| app.app_id != writer);
        body.removed.push(RemovedApp {
            app_id: writer,
            distrust_from: START - HOUR,
        });
    });
    phone.refresh_identity().await.unwrap();
    check_refused_first_write(
        &s,
        phone,
        &target,
        Unopened::Refused,
        "Dispatch wire 6.2 step 4: a removed app's write after distrust_from",
    )
    .await;
}

#[tokio::test]
async fn test_records_first_unopenable_write_keeps_the_version() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let phone = s.join("phone").await;
    let target = s.target("n1");
    put_unopenable_record(&s, &mut wallet, &target).await;
    check_refused_first_write(
        &s,
        phone,
        &target,
        Unopened::DoesNotOpen,
        "Dispatch wire 6.2 step 7: the value doesn't open",
    )
    .await;
}

/// A proof for the same refused operation strengthens its public metadata, never its value.
#[tokio::test]
async fn test_records_first_refused_write_promotes_authenticated_metadata() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_unopenable_record(&s, &mut wallet, &target).await;
    let key = phone.record_key(&target).unwrap();
    let original = s.w.dispatch.record(&key).unwrap();
    let written_at_ms = s.w.clock.now_ms();
    let shown = RecordVersion::new(
        original.state.version.generation,
        original.state.version.version + 1,
    );
    s.w.dispatch.lock().shared.hide_proofs = true;
    s.w.dispatch.fail_next(Fault::Replace {
        path: "records/".into(),
        member: "version".into(),
        value: json!(shown.version),
    });
    let RecordRead::Kept {
        record: Some(first),
        reason: KeptReason::Refused,
    } = phone.read_record_fresh(&target).await.unwrap()
    else {
        panic!("the value does not open");
    };
    assert_eq!(first.version, shown);
    assert!(!first.authenticated);
    assert_eq!(first.written_at_ms, None);
    assert_eq!(
        first.content,
        RecordContent::Unreadable(Unopened::DoesNotOpen)
    );
    assert!(first.flagged && !first.not_taken);

    s.w.dispatch.lock().shared.hide_proofs = false;
    let RecordRead::Kept {
        record: Some(proved),
        reason: KeptReason::Refused,
    } = phone.read_record_fresh(&target).await.unwrap()
    else {
        panic!("the same value still does not open");
    };
    assert_eq!(proved.version, original.state.version);
    assert!(proved.authenticated);
    assert_eq!(proved.written_at_ms, Some(written_at_ms));
    assert_eq!(proved.content, first.content);
    assert_eq!(proved.writer, first.writer);
    assert_eq!(proved.policy, first.policy);
    assert!(proved.flagged && !proved.not_taken);
    assert!(phone.record_seen(&key).await.unwrap().is_none());
    let held =
        serde_json::to_value(phone.records().held_for(&key, None).await.unwrap().unwrap()).unwrap();
    let body = String::from_utf8(original.op.body_bytes().unwrap()).unwrap();
    assert_eq!(
        held["op"],
        json!({ "body": format!(":{body}"), "sig": original.op.sig })
    );
    assert_eq!(held["cert"], json!(original.cert));
    assert_eq!(held["proof"], json!(original.proof));

    s.w.dispatch.lock().shared.hide_proofs = true;
    let expected = RecordRead::Kept {
        record: Some(proved.clone()),
        reason: KeptReason::Refused,
    };
    assert_eq!(phone.read_record_fresh(&target).await.unwrap(), expected);
    let id = phone.app_id();
    drop(phone);
    let mut phone = s.load(id).await.unwrap();
    assert_eq!(
        phone.shared_record(&key).await.unwrap(),
        Some(proved.clone())
    );
    assert_eq!(phone.read_record_fresh(&target).await.unwrap(), expected);
    phone.reopen_unreadable().await.unwrap();
    assert_eq!(phone.shared_record(&key).await.unwrap(), Some(proved));
    assert_eq!(
        phone.record_condition(&key).await.unwrap(),
        Condition::RecordVersion {
            key,
            version: original.state.version,
        }
    );
    assert!(phone.record_seen(&key).await.unwrap().is_none());
    let repaired = phone
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap();
    let current = s.w.dispatch.record(&key).unwrap();
    let signed = SignedOp::peek(&current.op).unwrap();
    let OpKind::RecordPut(put) = &signed.body().kind else {
        panic!("a record write");
    };
    assert_eq!(put.expected_version, original.state.version);
    assert_eq!(signed.body().app_id, Some(phone.app_id()));
    assert_eq!(ids(repaired.content.value()), ["b"]);
    assert!(!repaired.flagged && !repaired.not_taken);
}

pub(super) async fn put_unopenable_record(s: &Setup, wallet: &mut App, target: &RecordTarget) {
    let (_, OpKind::RecordPut(mut put)) = wallet
        .record_op(target, Some(&value(&["a"])), vec![])
        .await
        .unwrap()
    else {
        panic!("a record write");
    };
    // A trusted writer's sealed fixture uses a different key. Its signature, service
    // version and placement remain valid, but its content cannot be used.
    put.value_sealed = pubky_dispatch_core::sealed::SealedValue::seal(
        &[3; 32],
        &s.w.alice.public(),
        1,
        "sample-a",
        &put.key,
        &value(&["a"]),
    )
    .unwrap();
    s.w.dispatch
        .app_op(&app_keys("wallet"), OpKind::RecordPut(put))
        .unwrap();
}

async fn check_refused_first_write(
    s: &Setup,
    mut phone: App,
    target: &RecordTarget,
    unopened: Unopened,
    rule: &str,
) {
    let key = phone.record_key(target).unwrap();
    let original = s.w.dispatch.record(&key).unwrap();
    let signed = SignedOp::peek(&original.op).unwrap();
    let writer = signed.body().app_id.unwrap();
    assert!(phone.shared_record(&key).await.unwrap().is_none());
    let mut first = None;
    for reload in [false, false, true] {
        if reload {
            let id = phone.app_id();
            drop(phone);
            phone = s.load(id).await.unwrap();
        }
        let read = phone.read_record_fresh(target).await.unwrap();
        let RecordRead::Kept {
            record: Some(held),
            reason: KeptReason::Refused,
        } = &read
        else {
            panic!("{read:?}");
        };
        assert_eq!(held.version, original.state.version);
        assert!(held.authenticated);
        assert_eq!(held.writer, writer);
        assert_eq!(held.content, RecordContent::Unreadable(unopened));
        assert!(held.flagged && !held.not_taken);
        assert!(phone.record_seen(&key).await.unwrap().is_none());
        let flags = phone.flagged_writes().await.unwrap();
        assert_eq!(flags.len(), 1);
        assert_eq!(flags[0].writer, writer);
        assert_eq!(flags[0].reason, rule);
        assert_eq!(
            phone.record_condition(&key).await.unwrap(),
            Condition::RecordVersion {
                key,
                version: original.state.version
            }
        );
        if let Some(first) = &first {
            assert_eq!(&read, first);
        } else {
            first = Some(read);
        }
    }
    let repaired = phone
        .put_record(target, &value(&["b"]), vec![])
        .await
        .unwrap();
    let current = s.w.dispatch.record(&key).unwrap();
    let signed = SignedOp::peek(&current.op).unwrap();
    let OpKind::RecordPut(put) = &signed.body().kind else {
        panic!("a record write");
    };
    assert_eq!(put.expected_version, original.state.version);
    assert_eq!(signed.body().app_id, Some(phone.app_id()));
    assert!(!repaired.flagged && !repaired.not_taken);
    assert_eq!(ids(repaired.content.value()), ["b"]);
    assert_eq!(
        phone.read_record_fresh(target).await.unwrap(),
        RecordRead::Fresh(repaired)
    );
}

/// A write whose body names an app but whose signature doesn't verify, served as a record's
/// current write: nothing names that app. Its body names another identity, a check made
/// before the signature on main.
#[tokio::test]
async fn test_records_unverified_write_names_no_app() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a"]).await;
    let key = phone.record_key(&target).unwrap();
    wallet.receive(None).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap();
    // The phone's write, its body naming bob's identity, with a signature that doesn't
    // verify.
    let genuine = s.w.dispatch.lock().shared.records[&key].op.clone();
    let mut body = SignedOp::peek(&genuine).unwrap().body().clone();
    body.identity = s.w.bob.public();
    let resigned = SignedOp::sign(&app_keys("phone"), body).unwrap();
    let mut sig = resigned.signed().sig_bytes().unwrap();
    sig[0] ^= 1;
    let forged = pubky_dispatch_core::sig::SignedDoc::from_parts(
        &resigned.signed().body_bytes().unwrap(),
        &sig,
    );
    s.w.dispatch.lock().shared.records.get_mut(&key).unwrap().op = forged;
    wallet.read_record(&target).await.unwrap();
    let events = wallet.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    assert!(wallet.flagged_writes().await.unwrap().is_empty());
    assert_eq!(wallet.shared_record(&key).await.unwrap(), held);
}

/// A record's view whose version isn't of the write's generation, and nothing else gives one:
/// the version is the service's word, so nothing names the writer.
#[tokio::test]
async fn test_records_implausible_version_names_no_app() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a"]).await;
    let key = phone.record_key(&target).unwrap();
    {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        held.proof = None;
        held.state.version = RecordVersion::new(99, held.state.version.version);
    }
    wallet.read_record(&target).await.unwrap();
    let events = wallet.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    assert!(wallet.flagged_writes().await.unwrap().is_empty());
    assert!(wallet.shared_record(&key).await.unwrap().is_none());
    assert_eq!(
        wallet.record_condition(&key).await.unwrap(),
        Condition::RecordVersion {
            key,
            version: RecordVersion::NONE
        }
    );
}

/// A record's view that carries the genuine write of another record: its writer wrote it
/// for that record, so the service, not the writer, is at fault, and nothing names the
/// writer.
#[tokio::test]
async fn test_records_write_of_another_record_names_no_app() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let (one, two) = (s.target("n1"), s.target("n2"));
    for target in [&one, &two] {
        put_items(&mut phone, target, &["a"]).await;
    }
    let (key_one, key_two) = (
        phone.record_key(&one).unwrap(),
        phone.record_key(&two).unwrap(),
    );
    wallet.receive(None).await.unwrap();
    {
        let mut dispatch = s.w.dispatch.lock();
        let other = dispatch.shared.records[&key_one].op.clone();
        dispatch.shared.records.get_mut(&key_two).unwrap().op = other;
    }
    wallet.read_record(&two).await.unwrap();
    let events = wallet.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    assert!(wallet.flagged_writes().await.unwrap().is_empty());
    assert!(wallet.shared_record(&key_two).await.unwrap().is_some());
}
