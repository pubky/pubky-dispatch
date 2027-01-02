//! Record write conflicts, seen marks, regressions and flagged writes.

use super::*;
use crate::app::MAX_REGRESSION_REASON_BYTES;

// -------------------------------------------------------------------------------------
// Shared records

#[tokio::test]
async fn test_record_conflict_batch_takes_the_competing_write_and_can_build_on_it() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("shared");
    let entry = wallet
        .record_op(&target, Some(&value(&["first"])), vec![])
        .await
        .unwrap();
    let won = phone
        .put_record(&target, &value(&["second"]), vec![])
        .await
        .unwrap();

    let error = wallet
        .submit_batch(OpBatch::new().entry(entry))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    let held = wallet.shared_record(&won.key).await.unwrap().unwrap();
    assert!(held.authenticated);
    assert_eq!((held.version, held.writer), (won.version, won.writer));
    assert_eq!(held.content, won.content);
    assert_eq!(wallet.read_record(&target).await.unwrap(), Some(held));
    let built = wallet
        .put_record(&target, &value(&["second", "third"]), vec![])
        .await
        .unwrap();
    assert!(built.version > won.version);
}

#[tokio::test]
async fn test_record_conflict_condition_judges_the_guarded_key() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let guard = s.target("guard");
    let output = s.target("output");
    let output_key = wallet.record_key(&output).unwrap();
    let first = phone
        .put_record(&guard, &value(&["first"]), vec![])
        .await
        .unwrap();
    let view = wallet.client.record(&first.key).await.unwrap().view;
    let condition = Condition::RecordCurrent {
        key: first.key,
        revision: view.revision,
        deleted: false,
    };
    let entry = wallet
        .record_op(&output, Some(&value(&["output"])), vec![condition])
        .await
        .unwrap();
    let next = phone
        .put_record(&guard, &value(&["first", "second"]), vec![])
        .await
        .unwrap();
    let error = wallet
        .submit_batch(OpBatch::new().entry(entry))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    assert_eq!(wallet.shared_record(&output_key).await.unwrap(), None);
    assert_eq!(wallet.shared_record(&first.key).await.unwrap(), Some(next));
}

#[tokio::test]
async fn test_record_conflict_position_and_read_scope_preserve_held_content() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let mut wallet = s.join("wallet").await;
    let mut limited = join_scoped(&s, "tablet", &["sample-b"]).await;
    let target = s.target("guard");
    let first = phone
        .put_record(&target, &value(&["first"]), vec![])
        .await
        .unwrap();
    let held = wallet.read_record(&target).await.unwrap().unwrap();
    let newer = phone
        .put_record(&target, &value(&["first", "second"]), vec![])
        .await
        .unwrap();
    let batch = OpBatch::new().op_if(
        OpKind::DenyPut { pubky: [9; 32] },
        vec![Condition::RecordVersion {
            key: first.key,
            version: first.version,
        }],
    );
    let current = |error: AppError| match error {
        AppError::Dispatch(crate::error::ClientError::Dispatch {
            code: ErrorCode::Conflict,
            current,
            ..
        }) => current,
        other => panic!("expected a write conflict, got {other:?}"),
    };
    let shown = current(wallet.submit_batch(batch.clone()).await.unwrap_err());
    assert_eq!(shown["record_version"]["version"], newer.version.version);
    assert_eq!(wallet.shared_record(&first.key).await.unwrap(), Some(held));
    assert_eq!(wallet.read_record(&target).await.unwrap(), Some(newer));
    assert_eq!(
        current(limited.submit_batch(batch).await.unwrap_err()),
        json!({})
    );
    assert_eq!(limited.shared_record(&first.key).await.unwrap(), None);
}

#[tokio::test]
async fn test_record_conflict_stored_retry_takes_the_competing_write() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let mut wallet = s.join("wallet").await;
    let target = s.target("shared");
    let entry = wallet
        .record_op(&target, Some(&value(&["first"])), vec![])
        .await
        .unwrap();
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Unavailable,
        current: json!(null),
    });
    let error = wallet
        .submit_batch(OpBatch::new().entry(entry))
        .await
        .unwrap_err();
    let id = error.kept_batch().unwrap();
    let winner = phone
        .put_record(&target, &value(&["second"]), vec![])
        .await
        .unwrap();

    let mut wallet = s.load(wallet.app_id()).await.unwrap();
    wallet.resume_batches().await.unwrap();
    assert_eq!(
        wallet.shared_record(&winner.key).await.unwrap(),
        Some(winner)
    );
    assert!(
        matches!(wallet.kept_batch(id).await.unwrap(), Some(crate::app::KeptBatchStatus::Dropped {
        reason: crate::app::KeptBatchDrop::Refused {code}, ..
    }) if code == "conflict")
    );
}

#[tokio::test]
async fn test_record_conflict_overtaken_by_a_later_read_keeps_the_later_write() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("shared");
    let entry = wallet
        .record_op(&target, Some(&value(&["first"])), vec![])
        .await
        .unwrap();
    let batch = wallet.sign_ops(vec![entry], None).unwrap();
    put_items(&mut phone, &target, &["second"]).await;
    let service_key = wallet.client.pinned_key().unwrap();
    let failure = wallet
        .client
        .submit_proved_by(&batch, &service_key)
        .await
        .unwrap_err();
    let crate::error::ClientError::Dispatch {
        code: ErrorCode::Conflict,
        current,
        ..
    } = failure.error
    else {
        panic!("expected a competing write")
    };
    let later = phone
        .put_record(&target, &value(&["second", "third"]), vec![])
        .await
        .unwrap();
    assert_eq!(
        wallet.read_record(&target).await.unwrap(),
        Some(later.clone())
    );
    wallet
        .note_record_conflict(&batch, &current, failure.head.as_deref())
        .await
        .unwrap();
    assert_eq!(wallet.shared_record(&later.key).await.unwrap(), Some(later));
}

#[tokio::test]
async fn test_record_conflict_absence_after_a_forgotten_delete_allows_a_new_create() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("shared");
    let key = created_and_deleted(&mut wallet, &target).await;
    let entry = wallet
        .record_op(&target, Some(&value(&["new"])), vec![])
        .await
        .unwrap();
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(!held_at_dispatch(&s, &key));
    let error = wallet
        .submit_batch(OpBatch::new().entry(entry))
        .await
        .unwrap_err();
    let AppError::Dispatch(crate::error::ClientError::Dispatch {
        code: ErrorCode::Conflict,
        current,
        ..
    }) = error
    else {
        panic!("expected a forgotten delete")
    };
    assert_eq!(
        current,
        json!({"record": {"key": pubky_dispatch_core::enc::b64(&key), "generation": 0, "version": 0}, "record_view": null})
    );
    assert_eq!(
        wallet.record_condition(&key).await.unwrap(),
        Condition::RecordVersion {
            key,
            version: RecordVersion::NONE
        }
    );
    let created = wallet
        .put_record(&target, &value(&["new"]), vec![])
        .await
        .unwrap();
    assert!(created.authenticated);
    assert_eq!(wallet.read_record(&target).await.unwrap(), Some(created));
}

#[tokio::test]
async fn test_records_put_conflict_reads_again_and_recomputes() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    // The phone holds nothing yet: its create conflicts, then it builds on what it reads.
    let mut calls = 0;
    let written = phone
        .update_record(&target, vec![], |current| {
            calls += 1;
            let mut all = ids(current);
            all.push("b".into());
            let all: Vec<&str> = all.iter().map(String::as_str).collect();
            Some(value(&all))
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(calls, 2);
    assert_eq!(ids(written.content.value()), vec!["a", "b"]);
    let read = wallet.read_record(&target).await.unwrap().unwrap();
    assert_eq!(ids(read.content.value()), vec!["a", "b"]);
    assert!(read.authenticated);
    // The wallet's stale write now conflicts, and it reads the newer one again.
    let key = wallet.record_key(&target).unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    let error = wallet
        .put_record(
            &target,
            &value(&["x"]),
            vec![Condition::RecordVersion {
                key,
                version: pubky_dispatch_core::ops::RecordVersion::new(1, 1),
            }],
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    assert_eq!(wallet.shared_record(&key).await.unwrap().unwrap(), held);
}

#[tokio::test]
async fn test_records_delete_then_create_again() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let target = s.target("n1");
    put_items(&mut app, &target, &["a"]).await;
    let deleted = app.delete_record(&target, vec![]).await.unwrap();
    assert_eq!(deleted.content, RecordContent::Deleted);
    let again = app
        .put_record(&target, &value(&["c"]), vec![])
        .await
        .unwrap();
    assert_eq!(ids(again.content.value()), vec!["c"]);
    assert!(again.version > deleted.version);
}

#[tokio::test]
async fn test_records_value_that_isnt_json_is_refused_before_it_is_sent() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let target = s.target("n1");
    let written = s.w.dispatch.applied().len();
    for bad in [
        &b"not json"[..],
        b"",
        b"{\"a\":1} trailing",
        b"\xEF\xBB\xBF{}",
    ] {
        let error = app.put_record(&target, bad, vec![]).await.unwrap_err();
        assert!(
            matches!(error, AppError::Refused(Refusal::Usage(_))),
            "{error:?}"
        );
        assert!(app.record_op(&target, Some(bad), vec![]).await.is_err());
    }
    // Refused before the protocol marks it: the mark queued for the next write is still
    // there.
    s.protocol.pads.lock().unwrap().push_back(0);
    assert!(
        app.record_op(&target, Some(b"not json"), vec![])
            .await
            .is_err()
    );
    assert_eq!(s.protocol.pads.lock().unwrap().len(), 1);
    s.protocol.pads.lock().unwrap().clear();
    // Nothing was signed, kept or sent.
    assert_eq!(s.w.dispatch.applied().len(), written);
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert!(
        app.shared_record(&app.record_key(&target).unwrap())
            .await
            .unwrap()
            .is_none()
    );
    // A JSON value goes as before.
    put_items(&mut app, &target, &["a"]).await;
}

#[tokio::test]
async fn test_records_stale_epoch_takes_the_new_keys_and_writes_again() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let cert = app.cert().clone();
    let has_keys = |scope: &str| SampleProtocol::default().has_keys(scope);
    s.w.next_doc(|body| body.data_epoch = 2);
    for part in seal_bundle_parts(&s.w.alice, &cert, 1, 2, &has_keys).unwrap() {
        s.w.dispatch
            .signer_op(OpKind::KeyBundlePut(KeyBundlePut {
                target_app_id: app.app_id(),
                bundle: part.bundle,
                first_epoch: part.first_epoch,
                last_epoch: part.last_epoch,
            }))
            .unwrap();
    }
    let target = s.target("n1");
    let written = app
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    assert_eq!(app.data_epoch(), 2);
    let key = app.record_key(&target).unwrap();
    let held = s.w.dispatch.record(&key).unwrap();
    let OpKind::RecordPut(put) = SignedOp::peek(&held.op).unwrap().body().kind.clone() else {
        panic!("a record.put")
    };
    assert_eq!(put.value_sealed.data_epoch, 2);
    assert_eq!(ids(written.content.value()), vec!["a"]);
}

#[tokio::test]
async fn test_records_without_the_current_key_writes_nothing() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.w.next_doc(|body| body.data_epoch = 2);
    let target = s.target("n1");
    let error = app
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::NotNow(_))),
        "{error:?}"
    );
    assert!(
        s.w.dispatch
            .record(&app.record_key(&target).unwrap())
            .is_none()
    );
}

#[tokio::test]
async fn test_records_mark_as_large_as_a_record_is_kept() {
    // A protocol's mark may hold the whole record, up to the value limit (Dispatch wire 9.2).
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let target = s.target("n1");
    *s.protocol.pad.lock().unwrap() = 255 * 1024;
    put_items(&mut app, &target, &["a"]).await;
    let key = app.record_key(&target).unwrap();
    let mark = app.record_seen(&key).await.unwrap().unwrap();
    assert!(mark.len() > 255 * 1024, "{}", mark.len());
}

#[tokio::test]
async fn test_records_unmarkable_write_from_another_app_keeps_the_mark_held() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    put_items(&mut wallet, &target, &["a", "b"]).await;
    phone.receive(None).await.unwrap();
    // The wallet's next write is one the phone's mark of can't be kept.
    put_items(&mut wallet, &target, &["a", "b", "c"]).await;
    *s.protocol.pad.lock().unwrap() = MAX_SEEN_MARK_BYTES;
    let report = phone.receive(None).await.unwrap();
    *s.protocol.pad.lock().unwrap() = 0;
    // The write is taken, the protocol is told, durably, and the mark held stays.
    let shared = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(shared.content.value()), ["a", "b", "c"]);
    assert!(uncheckable(&report.events, &key), "{:?}", report.events);
    assert!(uncheckable(&phone.kept_duties().await.unwrap(), &key));
    let held = phone.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&held)), ["a", "b"]);
    // So a later write that drops what was seen before is still flagged.
    put_items(&mut wallet, &target, &["a"]).await;
    let report = phone.receive(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::WriteFlagged { .. })),
        "{:?}",
        report.events
    );
}

#[tokio::test]
async fn test_records_own_write_whose_mark_wont_fit_is_refused() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = phone.record_key(&target).unwrap();
    *s.protocol.pad.lock().unwrap() = MAX_SEEN_MARK_BYTES;
    let error = phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Usage(_))),
        "{error:?}"
    );
    assert!(s.w.dispatch.record(&key).is_none());
    // Within the bound, it is sent.
    *s.protocol.pad.lock().unwrap() = 0;
    put_items(&mut phone, &target, &["a"]).await;
    assert!(s.w.dispatch.record(&key).is_some());
}

#[tokio::test]
async fn test_records_own_write_unmarkable_once_taken_drops_the_mark_held() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    put_items(&mut wallet, &target, &["a", "b"]).await;
    phone.receive(None).await.unwrap();
    // The phone drops b itself. Its mark fits when the write is built, not once taken.
    s.protocol
        .pads
        .lock()
        .unwrap()
        .extend([0, MAX_SEEN_MARK_BYTES]);
    put_items(&mut phone, &target, &["a"]).await;
    assert!(s.protocol.pads.lock().unwrap().is_empty());
    assert!(uncheckable(
        &phone.unacknowledged_events().await.unwrap(),
        &key
    ));
    assert_eq!(phone.record_seen(&key).await.unwrap(), None);
    // The wallet builds on the phone's write, honestly: nothing it drops was seen after it.
    wallet.receive(None).await.unwrap();
    put_items(&mut wallet, &target, &["a", "c"]).await;
    let report = phone.receive(None).await.unwrap();
    assert!(
        !report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::WriteFlagged { .. })),
        "{:?}",
        report.events
    );
    let shared = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(shared.content.value()), ["a", "c"]);
}

/// The later-write check is told what the write builds on, and whether the app holds that
/// version: it does for the first write, a create over nothing held, and for a write read
/// in the feed after the one it holds, and doesn't for the current view of a record written
/// twice since.
#[tokio::test]
async fn test_records_regression_check_sees_the_write_base() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    let version = |record: Option<crate::app::SharedRecord>| record.unwrap().version;
    put_items(&mut wallet, &target, &["a"]).await;
    phone.receive(None).await.unwrap();
    let first = version(phone.shared_record(&key).await.unwrap());
    put_items(&mut wallet, &target, &["a", "b"]).await;
    phone.receive(None).await.unwrap();
    let second = version(phone.shared_record(&key).await.unwrap());
    assert_eq!(
        *s.protocol.bases.lock().unwrap(),
        vec![
            WriteBase {
                repair: None,
                expected_version: RecordVersion::NONE,
                held: true,
                conditions: Vec::new(),
                written_at_ms: Some(s.w.clock.now_ms()),
            },
            WriteBase {
                repair: None,
                expected_version: first,
                held: true,
                conditions: Vec::new(),
                written_at_ms: Some(s.w.clock.now_ms()),
            }
        ]
    );
    // Two writes later, the phone reads only the record's current view: it builds on the
    // write after the one the phone holds.
    put_items(&mut wallet, &target, &["a", "b", "c"]).await;
    let third = version(wallet.shared_record(&key).await.unwrap());
    put_items(&mut wallet, &target, &["a", "b", "c", "d"]).await;
    let fourth = version(phone.read_record(&target).await.unwrap());
    assert!(second < third && third < fourth);
    assert_eq!(
        s.protocol.bases.lock().unwrap().last(),
        Some(&WriteBase {
            repair: None,
            expected_version: third,
            held: false,
            conditions: Vec::new(),
            written_at_ms: Some(s.w.clock.now_ms()),
        })
    );
}

/// A write over a record the app holds deleted names the delete, and builds on what it
/// holds.
#[tokio::test]
async fn test_records_regression_base_of_a_write_over_a_held_delete_is_held() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    phone.receive(None).await.unwrap();
    let deleted = wallet.delete_record(&target, vec![]).await.unwrap().version;
    phone.receive(None).await.unwrap();
    put_items(&mut wallet, &target, &["a", "b"]).await;
    phone.receive(None).await.unwrap();
    let last = s.protocol.bases.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        last,
        WriteBase {
            repair: None,
            expected_version: deleted,
            held: true,
            conditions: Vec::new(),
            written_at_ms: Some(s.w.clock.now_ms()),
        }
    );
}

/// A write built on one the app refused and only follows doesn't build on what it holds.
#[tokio::test]
async fn test_records_regression_base_of_a_write_on_a_flagged_one_isnt_held() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    put_items(&mut wallet, &target, &["a", "b"]).await;
    phone.receive(None).await.unwrap();
    // The wallet drops b, which the phone flags and follows; then writes on it.
    put_items(&mut wallet, &target, &["a"]).await;
    phone.receive(None).await.unwrap();
    assert!(phone.shared_record(&key).await.unwrap().unwrap().flagged);
    let flagged = version_of(&wallet, &key).await;
    put_items(&mut wallet, &target, &["a", "b", "c"]).await;
    phone.receive(None).await.unwrap();
    let last = s.protocol.bases.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        last,
        WriteBase {
            repair: None,
            expected_version: flagged,
            held: false,
            conditions: Vec::new(),
            written_at_ms: Some(s.w.clock.now_ms()),
        }
    );
}

/// The later-write check is told the conditions the write's operation signed, in order, so
/// a protocol's reader rule can require one, such as a `claim_step` on the claim of what the
/// write drops (Dispatch spec 8.2).
#[tokio::test]
async fn test_records_regression_check_sees_the_write_conditions() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    phone.receive(None).await.unwrap();
    let now = s.w.clock.now_ms();
    let conditions = vec![
        Condition::ClaimStep {
            claim_key: [9; 32],
            step: 0,
        },
        Condition::ServerTimeIn {
            start: None,
            end: Some(now + HOUR),
        },
    ];
    wallet
        .put_record(&target, &value(&["a", "b"]), conditions.clone())
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    let last = s.protocol.bases.lock().unwrap().last().unwrap().clone();
    assert_eq!(last.conditions, conditions);
    assert!(last.held);
}

async fn version_of(app: &App, key: &[u8; 32]) -> RecordVersion {
    app.shared_record(key).await.unwrap().unwrap().version
}

#[tokio::test]
async fn test_records_flagged_rule_is_cut_to_its_bound() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a", "b"]).await;
    phone.receive(None).await.unwrap();
    // A rule of two-byte characters, well over the bound.
    *s.protocol.pad.lock().unwrap() = 300;
    put_items(&mut wallet, &target, &["a"]).await;
    let report = phone.receive(None).await.unwrap();
    let reason = report
        .events
        .iter()
        .find_map(|e| match e {
            AppEvent::WriteFlagged { reason, .. } => Some(reason.clone()),
            _ => None,
        })
        .unwrap();
    assert!(
        reason.len() <= MAX_REGRESSION_REASON_BYTES,
        "{}",
        reason.len()
    );
    assert!(reason.starts_with("sample: an item seen was dropped"));
}

#[tokio::test]
async fn test_records_flagged_write_is_refused_on_use_and_followed() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    put_items(&mut wallet, &target, &["a", "b"]).await;
    phone.receive(None).await.unwrap();
    assert_eq!(held_ids(&phone, &key).await, vec!["a", "b"]);
    // The wallet drops an item the phone has seen.
    put_items(&mut wallet, &target, &["a"]).await;
    let report = phone.receive(None).await.unwrap();
    assert!(
        report.events.iter().any(
            |e| matches!(e, AppEvent::WriteFlagged { writer, .. } if *writer == wallet.app_id())
        ),
        "{:?}",
        report.events
    );
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(held.flagged);
    assert_eq!(ids(held.content.value()), vec!["a", "b"]);
    let flagged = phone.flagged_writes().await.unwrap();
    assert_eq!(flagged.len(), 1);
    assert_eq!(flagged[0].writer, wallet.app_id());
    // The phone's next write builds on the flagged one and puts back what it trusts.
    let written = phone
        .update_record(&target, vec![], |current| {
            let mut all = ids(current);
            all.push("c".into());
            let all: Vec<&str> = all.iter().map(String::as_str).collect();
            Some(value(&all))
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ids(written.content.value()), vec!["a", "b", "c"]);
    assert!(!written.flagged);
    // A write that drops nothing is taken.
    wallet.receive(None).await.unwrap();
    put_items(&mut wallet, &target, &["a", "b", "c", "d"]).await;
    phone.receive(None).await.unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(!held.flagged);
    assert_eq!(ids(held.content.value()), vec!["a", "b", "c", "d"]);
}

/// A delayed read between the content taken and the later refused write describes that
/// earlier snapshot. The repair builds directly on the refused write, also after restart.
#[tokio::test]
async fn test_records_followed_write_survives_an_overtaken_read_and_reload() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("shared");
    let held = wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    phone.read_record(&target).await.unwrap();
    let middle = wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    let earlier = phone.client.record(&held.key).await.unwrap();
    let refused = wallet
        .put_record(&target, &value(&["c"]), vec![])
        .await
        .unwrap();
    let displayed = phone.read_record(&target).await.unwrap().unwrap();
    assert!(displayed.flagged);
    assert_eq!(displayed.content, held.content);

    let at = crate::app::records::CurrentAt::Answer(RecordVersion::new(
        earlier.head.generation,
        earlier.head.seq,
    ));
    let mut tx = phone.tx().unwrap();
    let read = phone
        .take_view(
            &earlier.view,
            at,
            Some(crate::app::records::ExpectedRecord::at(
                &held.key,
                &target.collection,
            )),
            true,
            &mut tx,
        )
        .await
        .unwrap();
    assert!(
        matches!(read, crate::app::records::WriteRead::Overtaken(w, _) if w.version == middle.version)
    );
    phone.commit(tx).await.unwrap();
    assert_eq!(
        phone.shared_record(&held.key).await.unwrap(),
        Some(displayed.clone())
    );
    let id = phone.app_id();
    drop(phone);
    let mut phone = s.load(id).await.unwrap();
    assert_eq!(
        phone.shared_record(&held.key).await.unwrap(),
        Some(displayed)
    );
    let condition = phone.record_condition(&held.key).await.unwrap();
    assert_eq!(
        condition,
        Condition::RecordVersion {
            key: held.key,
            version: refused.version
        }
    );
    let repaired = phone
        .put_record(&target, &value(&["a", "b", "c"]), vec![condition])
        .await
        .unwrap();
    let applied = s.w.dispatch.record(&held.key).unwrap();
    let signed = SignedOp::peek(&applied.op).unwrap();
    assert!(
        matches!(&signed.body().kind, OpKind::RecordPut(p) if p.expected_version == refused.version)
    );
    assert_eq!(applied.state.version, repaired.version);
    assert!(!repaired.flagged && !repaired.not_taken);
    assert_eq!(ids(repaired.content.value()), ["a", "b", "c"]);
}

/// Two devices prepared distinct creates before a loss. Each is applied by an upload
/// to a successor service. Their lower-bound versions match, their applications differ.
#[tokio::test]
async fn test_records_followed_upload_keeps_its_application_across_an_earlier_view() {
    use crate::client::answers::{RecoveryUpload, UploadedOp};

    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("uploaded");
    let key = phone.record_key(&target).unwrap();
    let mut uploads = Vec::new();
    for (writer, text) in [(&mut wallet, "one"), (&mut phone, "two")] {
        let op = writer
            .record_op(&target, Some(&value(&[text])), vec![])
            .await
            .unwrap();
        let batch = writer.sign_ops(vec![op], None).unwrap();
        uploads.push(RecoveryUpload {
            records: vec![UploadedOp {
                op: batch.ops()[0].signed().clone(),
                cert: writer.cert().signed().clone(),
                proof: None,
            }],
            ..Default::default()
        });
    }
    let mut views = Vec::new();
    for (lost, upload) in [1, 2].into_iter().zip(uploads) {
        let prev = s.w.dispatch.identity_doc().unwrap().hash();
        let doc =
            s.w.signer
                .sign_next(|body| {
                    body.generation = lost + 1;
                    body.recovery_from = Some(lost);
                })
                .unwrap();
        s.w.dispatch.recover_in_place(&doc, prev).unwrap();
        wallet.receive(None).await.unwrap();
        let answer = wallet.client.recovery_upload(&upload, false).await.unwrap();
        assert!(answer.result.unwrap().records.contains(&key));
        let observed = s.protocol.bases.lock().unwrap().len();
        phone.receive(None).await.unwrap();
        phone.read_record(&target).await.unwrap();
        let current = phone.client.record(&key).await.unwrap();
        if lost == 1 {
            assert_eq!(current.view.key, key);
            assert_eq!(current.view.writer, wallet.app_id());
            assert_eq!(current.view.op, upload.records[0].op);
            assert!(current.view.proof.is_none());
            assert_eq!(
                s.protocol.bases.lock().unwrap()[observed..],
                [WriteBase {
                    repair: None,
                    expected_version: RecordVersion::NONE,
                    held: true,
                    conditions: Vec::new(),
                    written_at_ms: None,
                }]
            );
        }
        views.push(current);
    }
    let [first, later] = &views[..] else {
        unreachable!()
    };
    assert_eq!(
        (first.view.generation, first.view.version),
        (later.view.generation, later.view.version)
    );
    assert_ne!(first.view.revision, later.view.revision);
    let condition = Condition::RecordCurrent {
        key,
        revision: later.view.revision,
        deleted: false,
    };
    assert_eq!(phone.record_condition(&key).await.unwrap(), condition);
    let displayed = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(displayed.different_write_at_held_version);
    assert_eq!(ids(displayed.content.value()), ["one"]);
    let mut tx = phone.tx().unwrap();
    let at = crate::app::records::CurrentAt::Answer(RecordVersion::new(
        first.head.generation,
        first.head.seq,
    ));
    let read = phone
        .take_view(
            &first.view,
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
    assert!(matches!(
        read,
        crate::app::records::WriteRead::Overtaken(..)
    ));
    phone.commit(tx).await.unwrap();
    let id = phone.app_id();
    drop(phone);
    let mut phone = s.load(id).await.unwrap();
    assert_eq!(phone.shared_record(&key).await.unwrap(), Some(displayed));
    assert_eq!(phone.record_condition(&key).await.unwrap(), condition);
    if phone.reconcile_mode() {
        phone.end_reconcile_all().await.unwrap();
    }
    let taken = phone
        .put_record(&target, &value(&["one", "two"]), vec![])
        .await
        .unwrap();
    assert!(!taken.different_write_at_held_version);
    let signed = SignedOp::peek(&s.w.dispatch.record(&key).unwrap().op).unwrap();
    assert!(signed.body().conditions.contains(&condition));
}

/// A service-only read, a proved read of the same write, and a later proofless repeat
/// all concern one operation. Only the proved read authenticates its version.
#[tokio::test]
async fn test_records_followed_proof_upgrades_and_survives_a_proofless_read() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("shared");
    let held = wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    phone.read_record(&target).await.unwrap();
    *s.protocol.forbidden.lock().unwrap() = Some("b".into());
    s.w.clock.advance_ms(1_000);
    let refused = wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    assert!(refused.written_at_ms.is_some());
    assert_ne!(held.written_at_ms, refused.written_at_ms);
    let proved = s.w.dispatch.record(&held.key).unwrap().proof.unwrap();
    for (with_proof, authenticated) in [(false, false), (true, true), (false, true)] {
        s.w.dispatch.lock().shared.hide_proofs = !with_proof;
        let displayed = phone.read_record(&target).await.unwrap().unwrap();
        assert_eq!(displayed.content, held.content);
        assert_eq!(displayed.version, held.version);
        assert_eq!(displayed.authenticated, held.authenticated);
        assert_eq!(displayed.written_at_ms, held.written_at_ms);
        assert!(displayed.flagged);
        let stored = serde_json::to_value(
            phone
                .records()
                .held_for(&held.key, None)
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let f = &stored["follow"];
        assert_eq!(
            f["version"]["expected"],
            json!([held.version.generation, held.version.version])
        );
        if authenticated {
            assert_eq!(f["version"]["authenticated"], true);
            assert_eq!(f["proof"], json!(proved));
        } else {
            assert_eq!(f["version"]["authenticated"], false);
            assert!(f["proof"].is_null());
        }
    }
    let id = phone.app_id();
    drop(phone);
    let mut phone = s.load(id).await.unwrap();
    let stored = serde_json::to_value(
        phone
            .records()
            .held_for(&held.key, None)
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(stored["follow"]["proof"], json!(proved));
    assert_eq!(stored["follow"]["version"]["authenticated"], true);
    assert_eq!(
        phone.record_condition(&held.key).await.unwrap(),
        Condition::RecordVersion {
            key: held.key,
            version: refused.version
        }
    );
    // Local reopening and the previous-install reader decode the same record fields.
    let mut mismatched = stored;
    mismatched["follow"]["applied"] = mismatched["applied"].clone();
    assert!(serde_json::from_value::<crate::app::records::HeldRecord>(mismatched).is_err());
    *s.protocol.forbidden.lock().unwrap() = None;
    let promoted = phone.read_record(&target).await.unwrap().unwrap();
    assert!(promoted.authenticated && !promoted.flagged && !promoted.not_taken);
    assert_eq!(promoted.written_at_ms, refused.written_at_ms);
    assert_eq!(ids(promoted.content.value()), ["a", "b"]);
    let stored = serde_json::to_value(
        phone
            .records()
            .held_for(&held.key, None)
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(stored["follow"].is_null());
    assert_eq!(stored["proof"], json!(proved));
}

/// The protocol's check is handed the service time the newer write's stub or proof dates it
/// at, not the time the app reads it: from a read, and from the feed.
#[tokio::test]
async fn test_records_regression_base_carries_the_write_time() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let first = s.w.clock.now_ms();
    s.w.clock.advance_ms(60_000);
    phone.read_record(&target).await.unwrap();
    let last = || s.protocol.bases.lock().unwrap().last().unwrap().clone();
    assert_eq!(last().written_at_ms, Some(first));
    put_items(&mut wallet, &target, &["a", "b"]).await;
    let second = s.w.clock.now_ms();
    s.w.clock.advance_ms(60_000);
    phone.receive(None).await.unwrap();
    assert_eq!(last().written_at_ms, Some(second));
    assert_ne!(first, second);
}

/// The protocol's check runs on the first write the app reads of a record too, against
/// nothing seen: a write that fails it is flagged with the app that signed it, its value not
/// trusted, and the app's repair builds on its version and lands (Dispatch spec 8.2); a first
/// write that passes is taken.
#[tokio::test]
async fn test_records_regression_check_runs_on_a_first_read() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    *s.protocol.forbidden.lock().unwrap() = Some("x".into());
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    put_items(&mut wallet, &target, &["x"]).await;
    let refused = s.w.dispatch.record(&key).unwrap().state.version;
    phone.take_events();
    let RecordRead::Kept {
        record: Some(held),
        reason: KeptReason::Refused,
    } = phone.read_record_fresh(&target).await.unwrap()
    else {
        panic!("not kept as refused");
    };
    assert!(held.flagged);
    assert_eq!(held.content, RecordContent::Unreadable(Unopened::Refused));
    assert!(flagged_by(&phone.take_events(), &key, wallet.app_id()));
    assert_eq!(
        phone.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            record: Some(held.clone()),
            reason: KeptReason::Refused
        }
    );
    let id = phone.app_id();
    drop(phone);
    let mut phone = s.load(id).await.unwrap();
    // Check local state before a service read could restore any lost evidence.
    assert_eq!(
        phone.shared_record(&key).await.unwrap().as_ref(),
        Some(&held)
    );
    assert_eq!(
        phone.record_condition(&key).await.unwrap(),
        Condition::RecordVersion {
            key,
            version: refused
        }
    );
    assert_eq!(
        phone.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            record: Some(held),
            reason: KeptReason::Refused
        }
    );
    // The repair builds on the refused write's version, and lands.
    let repaired = phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    assert!(!repaired.flagged);
    assert_eq!(ids(repaired.content.value()), ["a"]);
    assert_eq!(
        phone.shared_record(&key).await.unwrap().as_ref(),
        Some(&repaired)
    );
    assert!(repaired.version > refused);
    let op = SignedOp::peek(&s.w.dispatch.record(&key).unwrap().op).unwrap();
    let OpKind::RecordPut(put) = &op.body().kind else {
        panic!("a record write");
    };
    assert_eq!(put.expected_version, refused);
    let other = s.target("n2");
    put_items(&mut wallet, &other, &["a"]).await;
    assert!(matches!(
        phone.read_record_fresh(&other).await.unwrap(),
        RecordRead::Fresh(_)
    ));
}

/// Another app's write that drops what the reader saw, shown first with a version the
/// service made implausible: ignored, nothing taken. Shown as it is, and from the feed with
/// a write on top of it, the mark of what the reader saw still catches both.
#[tokio::test]
async fn test_records_regression_shown_at_an_implausible_version_is_caught_later() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a"]).await;
    let key = phone.record_key(&target).unwrap();
    wallet.receive(None).await.unwrap();
    put_items(&mut phone, &target, &["b"]).await;
    let honest = s.w.dispatch.record(&key).unwrap();
    {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        held.proof = None;
        held.state.version = RecordVersion::new(99, held.state.version.version);
    }
    wallet.read_record(&target).await.unwrap();
    let events = wallet.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert!(!held.flagged);
    s.w.dispatch.lock().shared.records.insert(key, honest);
    wallet.read_record(&target).await.unwrap();
    let rules = flagged_rules(&wallet.take_events());
    assert!(
        rules.iter().any(|rule| rule.contains("dropped")),
        "{rules:?}"
    );
    put_items(&mut phone, &target, &["b", "c"]).await;
    wallet.receive(None).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    let flagged = wallet.flagged_writes().await.unwrap();
    assert!(
        flagged
            .iter()
            .filter(|f| f.writer == phone.app_id() && f.reason.contains("dropped"))
            .count()
            >= 2,
        "{flagged:?}"
    );
}
