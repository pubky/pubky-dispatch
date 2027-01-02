//! Seen marks of the app's own deletes and writes, and its second device's.

use super::*;

/// The wallet saw a record, then deleted it itself. What it saw stays seen: the phone's
/// write that brings the record back without it is flagged, and one that holds it is taken
/// (Dispatch spec 8.2).
#[tokio::test]
async fn test_records_own_delete_keeps_what_was_seen() {
    for (back, taken) in [(&["b"][..], false), (&["a", "c"][..], true)] {
        let s = Setup::new();
        let mut wallet = s.join("wallet").await;
        let mut phone = s.join("phone").await;
        let target = s.target("n1");
        put_items(&mut phone, &target, &["a"]).await;
        wallet.receive(None).await.unwrap();
        let key = wallet.record_key(&target).unwrap();
        let before = wallet.record_seen(&key).await.unwrap();
        assert!(before.is_some());
        wallet.delete_record(&target, vec![]).await.unwrap();
        assert_eq!(
            wallet.record_seen(&key).await.unwrap(),
            before,
            "the mark stays after the own delete"
        );
        phone.receive(None).await.unwrap();
        phone
            .put_record(&target, &value(back), vec![])
            .await
            .unwrap();
        let report = wallet.receive(None).await.unwrap();
        let flagged = report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::WriteFlagged { .. }));
        let held = wallet.shared_record(&key).await.unwrap().unwrap();
        if taken {
            assert!(!flagged, "{:?}", report.events);
            assert_eq!(ids(held.content.value()), back.to_vec());
        } else {
            assert!(
                flagged,
                "a write that drops what was seen: {:?}",
                report.events
            );
            assert_eq!(held.content, RecordContent::Deleted, "not taken");
        }
    }
}

/// The wallet saw `["a"]`, the phone's, and deleted the record itself.
async fn seen_then_deleted(s: &Setup) -> (App, App, RecordTarget, [u8; 32]) {
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a"]).await;
    wallet.receive_known(None).await.unwrap();
    let key = wallet.record_key(&target).unwrap();
    wallet.delete_record(&target, vec![]).await.unwrap();
    (wallet, phone, target, key)
}

/// Both the author and an app reading a verified deletion accept a new first value
/// after reloading. A live write that drops a seen item still fails its ordinary check.
#[tokio::test]
async fn test_record_lifetime_ends_for_the_deleting_app_and_its_reader() {
    let s = Setup::new();
    s.protocol.end_mark_at_delete.store(true, SeqCst);
    let (wallet, mut phone, target, key) = seen_then_deleted(&s).await;
    let wallet_id = wallet.app_id();
    assert_eq!(wallet.record_seen(&key).await.unwrap(), None);
    assert!(matches!(phone.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(r) if r.content == RecordContent::Deleted));
    assert_eq!(phone.record_seen(&key).await.unwrap(), None);
    let ended = lifetime_version(phone.shared_record(&key).await.unwrap().unwrap().version);
    assert_eq!(
        wallet.protocol_get("sample", &key).await.unwrap(),
        Some(ended.clone())
    );
    assert_eq!(
        phone.protocol_get("sample", &key).await.unwrap(),
        Some(ended.clone())
    );
    drop(wallet);
    let mut wallet = s.load(wallet_id).await.unwrap();
    put_items(&mut phone, &target, &["b"]).await;
    assert!(matches!(wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(r) if ids(r.content.value()) == ["b"]));
    put_items(&mut phone, &target, &["c"]).await;
    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            reason: KeptReason::Refused,
            ..
        }
    ));
    assert_eq!(
        ids(wallet.record_seen(&key).await.unwrap().as_deref()),
        ["b"]
    );
    assert_eq!(
        wallet.protocol_get("sample", &key).await.unwrap(),
        Some(ended)
    );
}

#[tokio::test]
async fn test_record_lifetime_keeps_its_mark_through_an_unreadable_value_and_reload() {
    let s = Setup::new();
    s.protocol.end_mark_at_delete.store(true, SeqCst);
    let (wallet, _phone, target, key) = second_device_write_unopened(&s).await;
    let id = wallet.app_id();
    drop(wallet);
    let mut wallet = s.load(id).await.unwrap();
    assert!(matches!(
        wallet.shared_record(&key).await.unwrap().unwrap().content,
        RecordContent::Unreadable(Unopened::KeyNotHeld { .. })
    ));
    assert_eq!(
        ids(wallet.record_seen(&key).await.unwrap().as_deref()),
        ["a", "x"]
    );
    wallet.receive(None).await.unwrap();
    assert!(matches!(wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(r) if ids(r.content.value()) == ["a", "x", "y"]));
    assert_eq!(
        ids(wallet.record_seen(&key).await.unwrap().as_deref()),
        ["a", "x", "y"]
    );
    assert_eq!(wallet.protocol_get("sample", &key).await.unwrap(), None);
}

#[tokio::test]
async fn test_record_lifetime_waits_for_a_delete_view_covering_the_upload() {
    Box::pin(async {
        let s = Setup::new();
        s.protocol.end_mark_at_delete.store(true, SeqCst);
        let mut wallet = s.join("wallet").await;
        let mut phone = s.join("phone").await;
        let target = s.target("shared");
        let key = wallet.record_key(&target).unwrap();
        put_items(&mut phone, &target, &["a"]).await;
        wallet.read_record_fresh(&target).await.unwrap();
        let mark = wallet.record_seen(&key).await.unwrap().unwrap();
        phone.delete_record(&target, vec![]).await.unwrap();
        let deletion = s.w.dispatch.seq();

        // The upload duty is recorded before its key GET is answered.
        let mut changes = pubky_dispatch_core::recovery::UploadChanges::default();
        changes.record(key);
        s.w.dispatch
            .chain_upload(phone.app_id(), changes.to_value())
            .unwrap();
        let upload = crate::app::FeedPosition {
            generation: wallet.own_identity().generation(),
            seq: s.w.dispatch.seq(),
        };
        let mut tx = wallet.tx().unwrap();
        crate::app::uploaded::mark_uploaded(
            &wallet.reader(),
            &wallet.state.cert,
            crate::app::order::FeedEpoch::from_doc(&wallet.state.own_doc),
            crate::app::uploaded::RecordReread {
                marked_ms: wallet.now(),
                upload,
            },
            vec![key],
            vec![],
            &mut tx,
        )
        .await
        .unwrap();
        wallet.commit(tx).await.unwrap();
        s.w.dispatch.fail_next(Fault::Head {
            path: "/records/".into(),
            at: Some(deletion),
            forked: false,
        });
        assert!(matches!(
            wallet.read_record_fresh(&target).await.unwrap(),
            RecordRead::Kept { .. }
        ));
        let id = wallet.app_id();
        drop(wallet);
        let mut wallet = s.load(id).await.unwrap();
        assert_eq!(
            wallet.record_seen(&key).await.unwrap().as_deref(),
            Some(mark.as_slice())
        );
        // Reading the same held delete from that earlier position still keeps the mark.
        s.w.dispatch.fail_next(Fault::Head {
            path: "/records/".into(),
            at: Some(deletion),
            forked: false,
        });
        assert!(matches!(
            wallet.read_record_fresh(&target).await.unwrap(),
            RecordRead::Kept { .. }
        ));
        // The listing omits deleted keys. Its empty page cannot finish this lifetime.
        s.w.dispatch.fail_next(Fault::Head {
            path: "records?collection".into(),
            at: Some(deletion),
            forked: false,
        });
        let listed = wallet.list_collection(&target.collection).await.unwrap();
        assert_eq!(listed.records, 0);
        assert_eq!(wallet.protocol_get("sample", &key).await.unwrap(), None);
        assert_eq!(wallet.record_seen(&key).await.unwrap(), Some(mark));
        assert!(matches!(wallet.read_record_fresh(&target).await.unwrap(),
            RecordRead::Fresh(r) if r.content == RecordContent::Deleted));
        let version = wallet.shared_record(&key).await.unwrap().unwrap().version;
        assert_eq!(
            wallet.protocol_get("sample", &key).await.unwrap(),
            Some(lifetime_version(version))
        );
        assert_eq!(wallet.record_seen(&key).await.unwrap(), None);
    })
    .await;
}

#[tokio::test]
async fn test_record_lifetime_commits_the_deleted_value_and_mark_together() {
    let s = Setup::new();
    s.protocol.end_mark_at_delete.store(true, SeqCst);
    let store = Arc::new(FailingRecordCommit {
        inner: MemoryStore::new(),
        armed: std::sync::Mutex::new(None),
    });
    let env = || s.env_on(Arc::clone(&store) as Arc<dyn StateStore>);
    let mut wallet = App::join(
        env(),
        s.protocol.clone(),
        World::config(),
        s.approve(&app_keys("wallet"), &ALL_PERMISSIONS),
    )
    .await
    .unwrap();
    let mut phone = s.join("phone").await;
    let target = s.target("shared");
    let key = wallet.record_key(&target).unwrap();
    put_items(&mut phone, &target, &["a"]).await;
    wallet.read_record_fresh(&target).await.unwrap();
    phone.delete_record(&target, vec![]).await.unwrap();
    *store.armed.lock().unwrap() = Some(0);
    assert!(wallet.read_record_fresh(&target).await.is_err());
    let id = wallet.app_id();
    drop(wallet);
    let mut wallet = App::load(env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    assert_eq!(held_ids(&wallet, &key).await, ["a"]);
    assert_eq!(
        ids(wallet.record_seen(&key).await.unwrap().as_deref()),
        ["a"]
    );
    assert_eq!(wallet.protocol_get("sample", &key).await.unwrap(), None);
    assert!(matches!(wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(r) if r.content == RecordContent::Deleted));
    assert_eq!(wallet.record_seen(&key).await.unwrap(), None);
    let version = wallet.shared_record(&key).await.unwrap().unwrap().version;
    assert_eq!(
        wallet.protocol_get("sample", &key).await.unwrap(),
        Some(lifetime_version(version))
    );
}

/// An installation that has not read the original value can still observe its
/// verified deletion. A callback failure or oversized local write leaves it for retry.
#[tokio::test]
async fn test_record_lifetime_owner_can_retry_a_deletion_without_a_native_mark() {
    let s = Setup::new();
    s.protocol.end_mark_at_delete.store(true, SeqCst);
    let mut phone = s.join("phone").await;
    let mut wallet = s.join("wallet").await;
    let target = s.target("shared");
    let key = wallet.record_key(&target).unwrap();
    put_items(&mut phone, &target, &["a"]).await;
    phone.delete_record(&target, vec![]).await.unwrap();
    assert_eq!(wallet.record_seen(&key).await.unwrap(), None);
    for setting in [
        &s.protocol.observation_unavailable,
        &s.protocol.large_receipt,
    ] {
        setting.store(true, SeqCst);
        assert!(wallet.read_record_fresh(&target).await.is_err());
        setting.store(false, SeqCst);
        assert_eq!(wallet.protocol_get("sample", &key).await.unwrap(), None);
    }
    let RecordRead::Fresh(deleted) = wallet.read_record_fresh(&target).await.unwrap() else {
        panic!("the read covers the deletion");
    };
    assert_eq!(deleted.content, RecordContent::Deleted);
    assert_eq!(
        wallet.protocol_get("sample", &key).await.unwrap(),
        Some(lifetime_version(deleted.version))
    );
}

/// The mark after an own delete is the one before it, not a mark of nothing.
#[tokio::test]
async fn test_records_own_delete_mark_is_the_one_before() {
    let s = Setup::new();
    let (wallet, _phone, _target, key) = seen_then_deleted(&s).await;
    let held = wallet.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&held)), ["a"]);
}

/// The app's own write back after its own delete is never checked against the mark: it is
/// taken, and its mark is the one of what it wrote.
#[tokio::test]
async fn test_records_own_delete_then_own_write_back_marks_what_it_wrote() {
    let s = Setup::new();
    let (mut wallet, mut phone, target, key) = seen_then_deleted(&s).await;
    let back = wallet
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap();
    assert_eq!(ids(back.content.value()), ["b"]);
    assert!(!back.flagged);
    let events = wallet.unacknowledged_events().await.unwrap();
    assert!(!flagged_by(&events, &key, wallet.app_id()), "{events:?}");
    let held = wallet.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&held)), ["b"]);
    // The phone took the wallet's delete and keeps what it saw: the wallet's write back,
    // which drops a, is flagged there.
    let report = phone.receive(None).await.unwrap();
    assert!(
        flagged_by(&report.events, &key, wallet.app_id()),
        "{:?}",
        report.events
    );
}

/// Two own deletes keep the mark from before the first.
#[tokio::test]
async fn test_records_own_delete_twice_keeps_the_mark() {
    let s = Setup::new();
    let (mut wallet, mut phone, target, key) = seen_then_deleted(&s).await;
    let again = wallet.delete_record(&target, vec![]).await;
    assert!(again.is_ok(), "{again:?}");
    let held = wallet.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&held)), ["a"]);
    phone.receive(None).await.unwrap();
    put_items(&mut phone, &target, &["b"]).await;
    let report = wallet.receive(None).await.unwrap();
    assert!(
        flagged_by(&report.events, &key, phone.app_id()),
        "{:?}",
        report.events
    );
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(held.content, RecordContent::Deleted);
}

/// Another app's delete the wallet took keeps the mark too, and the same write back is
/// flagged the same way.
#[tokio::test]
async fn test_records_another_apps_delete_keeps_the_mark() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a"]).await;
    wallet.receive(None).await.unwrap();
    let key = wallet.record_key(&target).unwrap();
    phone.delete_record(&target, vec![]).await.unwrap();
    wallet.receive(None).await.unwrap();
    let held = wallet.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&held)), ["a"]);
    put_items(&mut phone, &target, &["b"]).await;
    let report = wallet.receive(None).await.unwrap();
    assert!(
        flagged_by(&report.events, &key, phone.app_id()),
        "{:?}",
        report.events
    );
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(held.content, RecordContent::Deleted);
}

/// An own delete of a record the app never saw leaves no mark, and the phone's write after
/// it is taken.
#[tokio::test]
async fn test_records_own_delete_of_a_record_never_seen_keeps_no_mark() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n9");
    let key = wallet.record_key(&target).unwrap();
    let _ = wallet.delete_record(&target, vec![]).await;
    assert_eq!(wallet.record_seen(&key).await.unwrap(), None);
    phone.receive(None).await.unwrap();
    put_items(&mut phone, &target, &["b"]).await;
    let report = wallet.receive(None).await.unwrap();
    assert!(
        !report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::WriteFlagged { .. })),
        "{:?}",
        report.events
    );
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["b"]);
}

/// A backup carries the mark of a record the app deleted (Dispatch spec 12.4 "Seen marks"):
/// an app restored between its own delete and the phone's write back without what it saw
/// flags the write, as the app it was restored from does.
#[tokio::test]
async fn test_records_own_delete_mark_is_carried_by_a_backup() {
    let s = Setup::new();
    let (mut wallet, mut phone, target, key) = seen_then_deleted(&s).await;
    let backup = wallet.backup().await.unwrap();
    drop(wallet);
    let mut restored = s.restore_fresh(&backup).await.unwrap();
    assert_eq!(
        ids(restored.record_seen(&key).await.unwrap().as_deref()),
        ["a"]
    );
    phone.receive(None).await.unwrap();
    put_items(&mut phone, &target, &["b"]).await;
    let report = restored.receive(None).await.unwrap();
    assert!(
        flagged_by(&report.events, &key, phone.app_id()),
        "{:?}",
        report.events
    );
}

/// An own delete is never refused for a mark, and keeps the one held whatever the
/// protocol's marks weigh now.
#[tokio::test]
async fn test_records_own_delete_is_never_refused_for_its_mark() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a"]).await;
    wallet.receive(None).await.unwrap();
    let key = wallet.record_key(&target).unwrap();
    *s.protocol.pad.lock().unwrap() = MAX_SEEN_MARK_BYTES;
    let deleted = wallet.delete_record(&target, vec![]).await;
    *s.protocol.pad.lock().unwrap() = 0;
    assert!(deleted.is_ok(), "{deleted:?}");
    assert!(!uncheckable(
        &wallet.unacknowledged_events().await.unwrap(),
        &key
    ));
    let held = wallet.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&held)), ["a"]);
}

/// The phone's write back is checked against the mark held, as built on what the wallet
/// holds; the wallet puts its delete back over the flagged write, keeping the mark, and the
/// phone's next write that still drops what was seen is flagged again.
#[tokio::test]
async fn test_records_own_delete_put_back_over_a_flagged_write_keeps_the_mark() {
    let s = Setup::new();
    let (mut wallet, mut phone, target, key) = seen_then_deleted(&s).await;
    let deleted = wallet.shared_record(&key).await.unwrap().unwrap().version;
    phone.receive(None).await.unwrap();
    put_items(&mut phone, &target, &["b"]).await;
    s.protocol.bases.lock().unwrap().clear();
    let report = wallet.receive(None).await.unwrap();
    assert!(flagged_by(&report.events, &key, phone.app_id()));
    assert_eq!(
        *s.protocol.bases.lock().unwrap(),
        vec![WriteBase {
            repair: None,
            expected_version: deleted,
            held: true,
            conditions: Vec::new(),
            written_at_ms: Some(s.w.clock.now_ms()),
        }]
    );
    let put_back = wallet.delete_record(&target, vec![]).await.unwrap();
    assert_eq!(put_back.content, RecordContent::Deleted);
    let held = wallet.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&held)), ["a"]);
    phone.receive(None).await.unwrap();
    put_items(&mut phone, &target, &["c"]).await;
    let report = wallet.receive(None).await.unwrap();
    assert!(
        flagged_by(&report.events, &key, phone.app_id()),
        "{:?}",
        report.events
    );
}

/// The wallet's own write back after its own delete, its answer lost and its resend held
/// back by `429`, is read in the feed first, as any write there is.
#[tokio::test]
async fn test_records_own_write_back_read_in_the_feed_first_isnt_flagged() {
    let s = Setup::new();
    let (mut wallet, _phone, target, key) = seen_then_deleted(&s).await;
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    let error = wallet
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap_err();
    assert!(error.kept_batch().is_some(), "{error:?}");
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::RateLimited,
        current: json!(null),
    });
    let report = wallet.receive(None).await.unwrap();
    let me = wallet.app_id();
    let self_flagged = flagged_by(&report.events, &key, me);
    // Once the resend goes, its original proof settles the write either way.
    s.w.clock
        .advance_ms(crate::testing::SCRIPTED_RETRY_AFTER_S * 1000);
    wallet.receive(None).await.unwrap();
    assert!(wallet.kept_batches().await.unwrap().is_empty());
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["b"]);
    assert!(!self_flagged, "{:?}", report.events);
    assert!(
        wallet
            .flagged_writes()
            .await
            .unwrap()
            .iter()
            .all(|flagged| flagged.writer != me),
        "no flagged write names the app itself"
    );
}

/// The same for an own write that drops what the app wrote before, no delete between: the
/// feed shows it before its answer, and it isn't flagged either.
#[tokio::test]
async fn test_records_own_write_read_in_the_feed_first_isnt_flagged() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    let error = wallet
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap_err();
    assert!(error.kept_batch().is_some(), "{error:?}");
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::RateLimited,
        current: json!(null),
    });
    let report = wallet.receive(None).await.unwrap();
    let me = wallet.app_id();
    assert!(!flagged_by(&report.events, &key, me), "{:?}", report.events);
    assert!(
        wallet
            .flagged_writes()
            .await
            .unwrap()
            .iter()
            .all(|flagged| flagged.writer != me),
        "no flagged write names the app itself"
    );
}

/// Make the wallet's write of `ids` at `target` reach its feed before its answer: the answer
/// is lost, the resend at the next read is held back by `429`, and that read reads the feed.
/// A second read once the `retry_after` passed settles it from its original proof.
async fn own_write_read_in_the_feed_first(
    s: &Setup,
    wallet: &mut App,
    target: &RecordTarget,
    ids: &[&str],
) {
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    let error = wallet
        .put_record(target, &value(ids), vec![])
        .await
        .unwrap_err();
    assert!(error.kept_batch().is_some(), "{error:?}");
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::RateLimited,
        current: json!(null),
    });
    wallet.receive_known(None).await.unwrap();
    s.w.clock
        .advance_ms(crate::testing::SCRIPTED_RETRY_AFTER_S * 1000);
    wallet.receive_known(None).await.unwrap();
    assert!(wallet.kept_batches().await.unwrap().is_empty());
}

/// An own write the feed showed before its answer marks what it wrote, as one taken from
/// its answer does: an app added later that builds on it, keeping what it holds, isn't
/// flagged at the wallet.
#[tokio::test]
async fn test_records_own_write_read_in_the_feed_first_marks_what_it_wrote() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a", "x"]).await;
    let key = wallet.record_key(&target).unwrap();
    own_write_read_in_the_feed_first(&s, &mut wallet, &target, &["b"]).await;
    let held = wallet.record_seen(&key).await.unwrap().unwrap();
    let mark = ids(Some(&held));
    let mut till = s.join("till").await;
    till.receive(None).await.unwrap();
    put_items(&mut till, &target, &["b", "c"]).await;
    let report = wallet.receive(None).await.unwrap();
    assert!(
        !flagged_by(&report.events, &key, till.app_id()),
        "mark {mark:?}: {:?}",
        report.events
    );
    assert_eq!(mark, ["b"]);
}

/// The same after an own delete: the write back the feed showed first marks what it wrote,
/// not what the wallet saw before the delete.
#[tokio::test]
async fn test_records_own_write_back_read_in_the_feed_first_marks_what_it_wrote() {
    let s = Setup::new();
    let (mut wallet, _phone, target, key) = seen_then_deleted(&s).await;
    own_write_read_in_the_feed_first(&s, &mut wallet, &target, &["b"]).await;
    let held = wallet.record_seen(&key).await.unwrap().unwrap();
    let mark = ids(Some(&held));
    let mut till = s.join("till").await;
    till.receive(None).await.unwrap();
    put_items(&mut till, &target, &["b", "c"]).await;
    let report = wallet.receive(None).await.unwrap();
    assert!(
        !flagged_by(&report.events, &key, till.app_id()),
        "mark {mark:?}: {:?}",
        report.events
    );
    assert_eq!(mark, ["b"]);
}

/// Two devices of one app share its keys (Dispatch spec 3.1 "Several devices"). Device B's
/// write that drops what device A saw is the app's own: A takes it, flags nothing, and marks
/// what B wrote.
#[tokio::test]
async fn test_records_second_device_write_is_the_apps_own() {
    let s = Setup::new();
    let mut a = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    a.set_multi_device(true).await.unwrap();
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a", "x"]).await;
    a.receive(None).await.unwrap();
    let key = a.record_key(&target).unwrap();
    let backup = a.backup().await.unwrap();
    let store_b = Arc::new(MemoryStore::new());
    let mut b = App::restore(
        s.env_on(Arc::clone(&store_b) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    b.receive(None).await.unwrap();
    b.end_reconcile_all().await.unwrap();
    a.take_device_keys(b.device_keys()).await.unwrap();
    assert_eq!(a.app_id(), b.app_id());
    put_items(&mut b, &target, &["a"]).await;
    let report = a.receive(None).await.unwrap();
    assert!(
        !flagged_by(&report.events, &key, a.app_id()),
        "{:?}",
        report.events
    );
    let held = a.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["a"]);
    assert!(!held.flagged);
    let mark = a.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&mark)), ["a"]);
}

/// A message following a record in one feed page checks the new mark and
/// signs its effect against the application that established it.
#[tokio::test]
async fn test_records_receive_checks_the_mark_of_the_preceding_write() {
    use std::sync::atomic::Ordering::Relaxed;
    let s = Setup::new();
    s.protocol.qualify_items.store(true, Relaxed);
    s.protocol.observe_values.store(true, Relaxed);
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    wallet.receive_known(None).await.unwrap();
    phone.receive_known(None).await.unwrap();
    put_items(&mut phone, &target, &["n1", "first"]).await;
    wallet.receive_known(None).await.unwrap();
    put_items(&mut phone, &target, &["n1", "first", "second"]).await;
    s.protocol.append_item_on_note.store(true, Relaxed);
    {
        let bob = s.peer.lock();
        let shop = &bob.apps[0];
        s.w.dispatch
            .send(
                bob.identity.key(),
                &shop.keys,
                &shop.cert,
                "sample.note",
                json!({ "text": "another item" }),
                &[wallet.app_id()],
            )
            .unwrap();
    }
    let report = wallet.receive_known(None).await.unwrap();
    let expected = value(&["n1", "first", "second", "third"]);
    let RecordRead::Fresh(current) = wallet.read_record_fresh(&target).await.unwrap() else {
        panic!("the message added its item");
    };
    assert_eq!(current.writer, wallet.app_id(), "{:?}", report.events);
    assert_eq!(current.content.value(), Some(expected.as_slice()));
    assert_eq!(
        wallet
            .protocol_get("sample", b"accepted-items")
            .await
            .unwrap()
            .as_deref(),
        Some(expected.as_slice())
    );
    assert_eq!(wallet.record_seen(&key).await.unwrap(), Some(expected));
}

/// A second installation reports an incomplete list. Keep the qualified list and
/// the service's new revision until a write at that revision restores all its items.
#[tokio::test]
async fn test_records_qualified_mark_holds_an_incomplete_own_write_across_load() {
    use std::sync::atomic::Ordering::Relaxed;
    let s = Setup::new();
    s.protocol.qualify_items.store(true, Relaxed);
    s.protocol.end_mark_at_delete.store(true, Relaxed);
    let mut wallet = s.join("wallet").await;
    let id = wallet.app_id();
    wallet.set_multi_device(true).await.unwrap();
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    let original = value(&["n1", "first", "second"]);
    let short = value(&["n1", "first"]);
    wallet.put_record(&target, &original, vec![]).await.unwrap();
    let applied = s.w.dispatch.applied().len();
    assert!(matches!(
        wallet.put_record(&s.target("n2"), &original, vec![]).await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    assert!(matches!(
        wallet.put_record(&target, &short, vec![]).await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    assert_eq!(s.w.dispatch.applied().len(), applied);
    let mut other = App::restore(
        s.env_on(Arc::new(MemoryStore::new())),
        Arc::new(ItemsProtocol::default()),
        World::config(),
        &wallet.backup().await.unwrap(),
    )
    .await
    .unwrap();
    other.receive(None).await.unwrap();
    other.end_reconcile_all().await.unwrap();
    assert_eq!(other.app_id(), id);
    other.put_record(&target, &short, vec![]).await.unwrap();
    let report = wallet.receive(None).await.unwrap();
    assert!(!flagged_by(&report.events, &key, id));
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert!(held.not_taken);
    assert_eq!(held.content.value(), Some(original.as_slice()));
    drop(wallet);
    let mut wallet = s.load(id).await.unwrap();
    assert!(wallet.shared_record(&key).await.unwrap().unwrap().not_taken);
    assert_eq!(
        wallet.record_seen(&key).await.unwrap().as_deref(),
        Some(original.as_slice())
    );
    wallet.read_record_fresh(&target).await.unwrap();
    assert!(wallet.shared_record(&key).await.unwrap().unwrap().not_taken);
    let complete = value(&["n1", "first", "second", "third"]);
    wallet.put_record(&target, &complete, vec![]).await.unwrap();
    let RecordRead::Fresh(held) = wallet.read_record_fresh(&target).await.unwrap() else {
        panic!("the completed list is current");
    };
    assert!(!held.not_taken && !held.flagged);
    assert_eq!(held.content.value(), Some(complete.as_slice()));
    assert_eq!(
        wallet.record_seen(&key).await.unwrap().as_deref(),
        Some(complete.as_slice())
    );
    wallet.delete_record(&target, vec![]).await.unwrap();
    assert!(wallet.record_seen(&key).await.unwrap().is_none());
    wallet.put_record(&target, &short, vec![]).await.unwrap();
    assert_eq!(
        wallet.record_seen(&key).await.unwrap().as_deref(),
        Some(short.as_slice())
    );
}

/// Device A of the wallet has seen `["a", "x"]`, the phone's; device B, restored from A's
/// backup on a store of its own, shares the app's keys.
async fn second_device(s: &Setup) -> (App, App, RecordTarget, [u8; 32]) {
    let mut a = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    a.set_multi_device(true).await.unwrap();
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a", "x"]).await;
    a.receive_known(None).await.unwrap();
    let key = a.record_key(&target).unwrap();
    let backup = a.backup().await.unwrap();
    let store_b = Arc::new(MemoryStore::new());
    let mut b = App::restore(
        s.env_on(Arc::clone(&store_b) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    b.receive_known(None).await.unwrap();
    b.end_reconcile_all().await.unwrap();
    a.take_device_keys(b.device_keys()).await.unwrap();
    (a, b, target, key)
}

/// Device B's write that drops what A saw, read by A in the record's view before its feed:
/// taken as the app's own and marked from what B wrote.
#[tokio::test]
async fn test_records_second_device_write_read_in_a_view_is_the_apps_own() {
    let s = Setup::new();
    let (mut a, mut b, target, key) = second_device(&s).await;
    put_items(&mut b, &target, &["a"]).await;
    let read = a.read_record(&target).await.unwrap().unwrap();
    assert_eq!(ids(read.content.value()), ["a"]);
    assert!(!read.flagged);
    let mark = a.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&mark)), ["a"]);
    let report = a.receive(None).await.unwrap();
    assert!(
        !flagged_by(&report.events, &key, a.app_id()),
        "{:?}",
        report.events
    );
    assert!(a.flagged_writes().await.unwrap().is_empty());
}

/// The same read in a listing a `missed` item owes, ahead of the write's chain item.
#[tokio::test]
async fn test_records_second_device_write_read_in_a_listing_is_the_apps_own() {
    let s = Setup::new();
    let (mut a, mut b, target, key) = second_device(&s).await;
    let now = s.w.clock.now_ms();
    s.w.dispatch.push_missed(1, now, now);
    put_items(&mut b, &target, &["a"]).await;
    let report = a.receive(None).await.unwrap();
    assert!(
        !flagged_by(&report.events, &key, a.app_id()),
        "{:?}",
        report.events
    );
    assert!(a.flagged_writes().await.unwrap().is_empty());
    let held = a.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["a"]);
    let mark = a.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&mark)), ["a"]);
}

/// An own delete the feed shows before its answer keeps the mark held, as at its answer.
#[tokio::test]
async fn test_records_own_delete_read_in_the_feed_first_keeps_the_mark() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a"]).await;
    wallet.receive(None).await.unwrap();
    let key = wallet.record_key(&target).unwrap();
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(wallet.delete_record(&target, vec![]).await.is_err());
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::RateLimited,
        current: json!(null),
    });
    wallet.receive(None).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(held.content, RecordContent::Deleted);
    let mark = wallet.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&mark)), ["a"]);
}

/// Seal the next data epoch's keys for `apps`, after the signer moved the identity to it.
fn rotate_data_epoch(s: &Setup, apps: &[&App]) {
    let has_keys = |scope: &str| SampleProtocol::default().has_keys(scope);
    s.w.next_doc(|body| body.data_epoch = 2);
    for app in apps {
        for part in seal_bundle_parts(&s.w.alice, app.cert(), 1, 2, &has_keys).unwrap() {
            s.w.dispatch
                .signer_op(OpKind::KeyBundlePut(KeyBundlePut {
                    target_app_id: app.app_id(),
                    bundle: part.bundle,
                    first_epoch: part.first_epoch,
                    last_epoch: part.last_epoch,
                }))
                .unwrap();
        }
    }
}

/// Device B writes at a data epoch whose key device A doesn't hold yet, and A reads it in
/// the record's view, unopened. A keeps what it saw: the phone's later write that drops it
/// is flagged once A opens it.
#[tokio::test]
async fn test_records_second_device_write_waiting_for_its_key_keeps_the_mark() {
    let s = Setup::new();
    let mut a = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    a.set_multi_device(true).await.unwrap();
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a", "x"]).await;
    a.receive(None).await.unwrap();
    let key = a.record_key(&target).unwrap();
    let backup = a.backup().await.unwrap();
    let mut b = s.restore_fresh(&backup).await.unwrap();
    b.receive(None).await.unwrap();
    b.end_reconcile_all().await.unwrap();
    a.take_device_keys(b.device_keys()).await.unwrap();
    rotate_data_epoch(&s, &[&a, &phone]);
    // B keeps everything, at the new epoch.
    put_items(&mut b, &target, &["a", "x", "y"]).await;
    assert_eq!(b.data_epoch(), 2);
    let read = a.read_record(&target).await.unwrap().unwrap();
    assert!(
        matches!(
            read.content,
            RecordContent::Unreadable(Unopened::KeyNotHeld { .. })
        ),
        "{:?}",
        read.content
    );
    let after_b = ids(a.record_seen(&key).await.unwrap().as_deref());
    // The phone drops x and y, and A reads that unopened too before its feed.
    phone.receive(None).await.unwrap();
    put_items(&mut phone, &target, &["a"]).await;
    a.read_record(&target).await.unwrap();
    let report = a.receive(None).await.unwrap();
    let held = a.shared_record(&key).await.unwrap().unwrap();
    assert!(
        flagged_by(&report.events, &key, phone.app_id()),
        "mark after B's unopened write {after_b:?}, held {:?}: {:?}",
        held.content,
        report.events
    );
    assert_eq!(after_b, ["a", "x"]);
}

/// A record first taken from the feed and an own replacement share the observations
/// kept for this protocol, including when its selected backup restores on a new store.
#[tokio::test]
async fn test_records_protocol_observations_follow_the_record_and_its_selected_backup() {
    use std::sync::atomic::Ordering::Relaxed;
    let s = Setup::new();
    s.protocol.observe_values.store(true, Relaxed);
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    wallet.receive(None).await.unwrap();
    phone.receive(None).await.unwrap();
    put_items(&mut phone, &target, &["first"]).await;
    // A superseded record is served as a stub (Dispatch wire 7.5). Read the first
    // value before its replacement, then read two still-live writes in one page.
    wallet.receive(None).await.unwrap();
    put_items(&mut phone, &target, &["first", "second"]).await;
    put_items(&mut phone, &s.target("n2"), &["other"]).await;
    wallet.receive(None).await.unwrap();
    assert_eq!(
        ids(wallet
            .protocol_get("sample", b"accepted-items")
            .await
            .unwrap()
            .as_deref()),
        ["first", "second", "other"]
    );
    put_items(&mut wallet, &target, &["third"]).await;
    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
    assert_eq!(held_ids(&wallet, &key).await, ["third"]);
    let before: Vec<Vec<String>> = serde_json::from_slice(
        &wallet
            .protocol_get("sample", b"previous-items")
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        before,
        [
            Vec::<String>::new(),
            vec!["first".to_owned()],
            Vec::<String>::new(),
            vec!["first".to_owned(), "second".to_owned()]
        ]
    );
    let backup = wallet.backup_layered().await.unwrap();
    let restored = s.restore_fresh(&backup).await.unwrap();
    assert_eq!(
        ids(restored
            .protocol_get("sample", b"accepted-items")
            .await
            .unwrap()
            .as_deref()),
        ["first", "second", "other", "third"]
    );
}

/// A local effect that doesn't fit cannot advance the record or its feed position.
/// The same signed application is taken after the owner can store its restriction.
#[tokio::test]
async fn test_records_protocol_observation_waits_for_its_local_writes() {
    use std::sync::atomic::Ordering::Relaxed;
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    wallet.receive(None).await.unwrap();
    put_items(&mut phone, &target, &["first"]).await;
    s.protocol.observe_values.store(true, Relaxed);
    s.protocol
        .observation_bytes
        .store(crate::app::MAX_STEP_LOCAL_BYTES, Relaxed);
    let error = wallet.receive(None).await.unwrap_err();
    assert!(
        matches!(
            error,
            AppError::Store(crate::error::StoreError::TooLarge { .. })
        ),
        "{error:?}"
    );
    assert!(wallet.shared_record(&key).await.unwrap().is_none());
    assert!(
        wallet
            .protocol_get("sample", b"accepted-items")
            .await
            .unwrap()
            .is_none()
    );
    let me = wallet.app_id();
    drop(wallet);
    s.protocol.observation_bytes.store(0, Relaxed);
    let mut wallet = s.load(me).await.unwrap();
    wallet.receive(None).await.unwrap();
    assert_eq!(held_ids(&wallet, &key).await, ["first"]);
    assert_eq!(
        ids(wallet
            .protocol_get("sample", b"accepted-items")
            .await
            .unwrap()
            .as_deref()),
        ["first"]
    );
}

/// The wallet changes `["a"]` to `["b"]`, loses the answer, and its feed shows the write
/// first: its mark is `["b"]` from then on, through the answer of the resend. Another app's
/// `["b", "c"]` on top of it is taken, not flagged.
#[tokio::test]
async fn test_records_own_write_read_in_the_feed_first_marks_b_before_and_after_its_answer() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();
    let me = wallet.app_id();
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    let error = wallet
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap_err();
    assert!(error.kept_batch().is_some(), "{error:?}");
    // The resend is held back, so the feed shows the write first.
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::RateLimited,
        current: json!(null),
    });
    let report = wallet.receive(None).await.unwrap();
    assert!(!flagged_by(&report.events, &key, me), "{:?}", report.events);
    assert_eq!(
        wallet.kept_batches().await.unwrap().len(),
        1,
        "the answer is still owed"
    );
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["b"]);
    let after_feed = ids(wallet.record_seen(&key).await.unwrap().as_deref());
    assert_eq!(after_feed, ["b"], "the mark after the feed");
    // The resend's answer: the same write, which changes nothing.
    s.w.clock
        .advance_ms(crate::testing::SCRIPTED_RETRY_AFTER_S * 1000);
    wallet.receive(None).await.unwrap();
    assert!(wallet.kept_batches().await.unwrap().is_empty());
    let after_answer = ids(wallet.record_seen(&key).await.unwrap().as_deref());
    assert_eq!(after_answer, ["b"], "the mark after the answer");
    // Another app, which took ["b"], writes ["b", "c"] on top of it.
    let mut till = s.join("till").await;
    till.receive(None).await.unwrap();
    put_items(&mut till, &target, &["b", "c"]).await;
    let report = wallet.receive(None).await.unwrap();
    assert!(
        !flagged_by(&report.events, &key, till.app_id()),
        "{:?}",
        report.events
    );
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["b", "c"]);
    assert!(!held.flagged);
    assert!(wallet.flagged_writes().await.unwrap().is_empty());
}

/// Device A of the wallet holds device B's `["a", "x", "y"]` unopened, sealed at data epoch
/// 2, its mark still `["a", "x"]`; the phone holds B's write. Returns A, the phone, the
/// target and the key.
async fn second_device_write_unopened(s: &Setup) -> (App, App, RecordTarget, [u8; 32]) {
    let mut a = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    a.set_multi_device(true).await.unwrap();
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a", "x"]).await;
    a.receive_known(None).await.unwrap();
    let key = a.record_key(&target).unwrap();
    let backup = a.backup().await.unwrap();
    let mut b = s.restore_fresh(&backup).await.unwrap();
    b.receive_known(None).await.unwrap();
    b.end_reconcile_all().await.unwrap();
    a.take_device_keys(b.device_keys()).await.unwrap();
    rotate_data_epoch(s, &[&a, &phone]);
    put_items(&mut b, &target, &["a", "x", "y"]).await;
    assert_eq!(b.data_epoch(), 2);
    let read = a.read_record(&target).await.unwrap().unwrap();
    assert!(
        matches!(
            read.content,
            RecordContent::Unreadable(Unopened::KeyNotHeld { .. })
        ),
        "{:?}",
        read.content
    );
    assert_eq!(
        ids(a.record_seen(&key).await.unwrap().as_deref()),
        ["a", "x"]
    );
    phone.receive_known(None).await.unwrap();
    let at_phone = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(at_phone.content.value()), ["a", "x", "y"]);
    (a, phone, target, key)
}

/// Once A reads on and takes the epoch's key, B's write opens: A's mark is what B wrote,
/// and the phone's later write that drops y is flagged.
#[tokio::test]
async fn test_records_second_device_write_reopened_with_its_key_marks_its_value() {
    let s = Setup::new();
    s.protocol
        .observe_values
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let (mut a, mut phone, target, key) = second_device_write_unopened(&s).await;
    assert_eq!(
        ids(a
            .protocol_get("sample", b"accepted-items")
            .await
            .unwrap()
            .as_deref()),
        ["a", "x"],
    );
    a.receive(None).await.unwrap();
    assert_eq!(
        ids(a
            .protocol_get("sample", b"accepted-items")
            .await
            .unwrap()
            .as_deref()),
        ["a", "x", "y"],
    );
    let held = a.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["a", "x", "y"]);
    assert_eq!(
        ids(a.record_seen(&key).await.unwrap().as_deref()),
        ["a", "x", "y"],
        "the mark once the record reopens"
    );
    put_items(&mut phone, &target, &["a", "x"]).await;
    let report = a.receive(None).await.unwrap();
    assert!(
        flagged_by(&report.events, &key, phone.app_id()),
        "{:?}",
        report.events
    );
    let held = a.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["a", "x", "y"], "not taken");
}

/// The same when A takes the key in a write of its own elsewhere (`409 stale_epoch`): the
/// key fetch reopens the record there (`reopen_unreadable`), with no read of its feed.
#[tokio::test]
async fn test_records_second_device_write_reopened_by_a_key_fetch_marks_its_value() {
    let s = Setup::new();
    let (mut a, mut phone, target, key) = second_device_write_unopened(&s).await;
    put_items(&mut a, &s.target("n2"), &["z"]).await;
    assert_eq!(a.data_epoch(), 2, "the key taken by the write");
    let held = a.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["a", "x", "y"], "reopened");
    assert_eq!(
        ids(a.record_seen(&key).await.unwrap().as_deref()),
        ["a", "x", "y"],
        "the mark once the record reopens"
    );
    put_items(&mut phone, &target, &["a", "x"]).await;
    let report = a.receive(None).await.unwrap();
    assert!(
        flagged_by(&report.events, &key, phone.app_id()),
        "{:?}",
        report.events
    );
}
