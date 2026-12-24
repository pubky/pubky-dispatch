//! The copy an app keeps of a record that another app deleted once it had moved to a history
//! file (Dispatch spec 8.2, 10.4): what the app shows, and how it writes the record again.

use std::sync::atomic::Ordering::SeqCst;

use super::*;
use crate::app::SharedRecord;

/// How the reader learns that the record is gone from the Dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Learned {
    /// It reads the record and is shown the delete.
    Read,
    /// It reads the delete in the feed.
    Feed,
    /// It lists the collection, which leaves the record out.
    Listing,
    /// The service has forgotten the delete, and the reader reads the record.
    Forgotten,
}

/// A live record both apps hold, and the creator's delete of it, not sent yet. From then on
/// the collection's records belong to a history.
async fn moving_record() -> (Setup, App, App, RecordTarget, OpKind) {
    let s = Setup::new();
    let mut creator = s.join("creator").await;
    let mut phone = s.join("phone").await;
    let target = s.target("shared");
    creator
        .put_record(&target, &value(&["original"]), vec![])
        .await
        .unwrap();
    phone.read_record_fresh(&target).await.unwrap();
    let (_, delete) = creator.record_op(&target, None, vec![]).await.unwrap();
    s.protocol.has_history.store(true, SeqCst);
    (s, creator, phone, target, delete)
}

fn send_delete(s: &Setup, delete: OpKind) {
    s.w.dispatch
        .app_op(&app_keys("creator"), delete)
        .map(drop)
        .unwrap();
}

async fn learn(s: &Setup, app: &mut App, target: &RecordTarget, how: Learned) -> Vec<AppEvent> {
    let key = app.record_key(target).unwrap();
    if how == Learned::Forgotten {
        s.w.dispatch.drop_record(&key).unwrap();
    }
    app.take_events();
    match how {
        Learned::Feed => return app.receive(None).await.unwrap().events,
        Learned::Listing => {
            app.list_collection(&target.collection).await.unwrap();
        }
        Learned::Read | Learned::Forgotten => {
            let (read, head) = app.read_record_fresh_with_head(target).await.unwrap();
            let RecordRead::Kept {
                record: Some(record),
                reason: KeptReason::NotFound,
            } = read
            else {
                panic!("{how:?}: {read:?}");
            };
            assert!(record.deleted, "{how:?}");
            assert!(head.is_some(), "{how:?}");
        }
    }
    app.take_events()
}

async fn held(app: &App, key: &[u8; 32]) -> SharedRecord {
    app.shared_record(key).await.unwrap().unwrap()
}

fn is_conflict(error: &AppError) -> bool {
    error.code() == Some(ErrorCode::Conflict)
}

#[tokio::test]
async fn test_moved_record_keeps_the_copy_and_names_nobody() {
    for how in [
        Learned::Read,
        Learned::Feed,
        Learned::Listing,
        Learned::Forgotten,
    ] {
        let (s, _creator, mut phone, target, delete) = Box::pin(moving_record()).await;
        // Neither of the protocol's own checks of a delete is asked.
        s.protocol.forbids_deletes.store(true, SeqCst);
        s.protocol.refuses_deletes.store(true, SeqCst);
        s.protocol.hold_deletes.store(true, SeqCst);
        phone.receive(None).await.unwrap();
        let key = phone.record_key(&target).unwrap();
        assert!(!held(&phone, &key).await.deleted);
        send_delete(&s, delete);
        let events = learn(&s, &mut phone, &target, how).await;
        assert!(
            events.contains(&AppEvent::RecordChanged { key }),
            "{how:?}: {events:?}"
        );
        assert!(
            !events.iter().any(|event| matches!(
                event,
                AppEvent::WriteFlagged { .. }
                    | AppEvent::WriteNotTaken { .. }
                    | AppEvent::PutBackWaits { .. }
            )),
            "{how:?}: {events:?}"
        );
        let record = held(&phone, &key).await;
        assert!(
            record.deleted && !record.flagged && !record.not_taken,
            "{how:?}"
        );
        assert_eq!(ids(record.content.value()), ["original"], "{how:?}");
        assert!(phone.flagged_writes().await.unwrap().is_empty(), "{how:?}");
        assert_eq!(phone.alarm(), None, "{how:?}");
        let care = phone
            .records_needing_care(&target.collection.name)
            .await
            .unwrap();
        assert_eq!(care, [record], "{how:?}");
    }
}

/// One listing can find many of them gone.
#[tokio::test]
async fn test_moved_records_missing_from_one_listing_all_need_care() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let mut keys = Vec::new();
    for natural in ["a", "b", "c"] {
        let target = s.target(natural);
        phone
            .put_record(&target, &value(&[natural]), vec![])
            .await
            .unwrap();
        keys.push(phone.record_key(&target).unwrap());
    }
    s.protocol.has_history.store(true, SeqCst);
    s.w.dispatch.drop_record(&keys[0]).unwrap();
    s.w.dispatch.drop_record(&keys[2]).unwrap();
    phone.list_collection(&items()).await.unwrap();
    let care = phone.records_needing_care(&items().name).await.unwrap();
    assert!(care.iter().all(|record| record.deleted));
    let care = std::collections::BTreeSet::from_iter(care.iter().map(|record| record.key));
    assert_eq!(care, [keys[0], keys[2]].into());
}

/// A listing after a gap in the chain leaves out records whose deletes the feed never brings. A
/// record that belongs to a history keeps its copy at once. Any other is read by its key, which
/// shows the delete.
#[tokio::test]
async fn test_moved_record_from_before_a_gap_keeps_its_copy_unread() {
    for has_history in [true, false] {
        let s = Setup::new();
        s.w.dispatch.set_retention(Some(crate::testing::Retention {
            checkpoint_behind: 1,
            at_head: true,
            ..Default::default()
        }));
        let mut writer = s.join("writer").await;
        let mut reader = s.join("reader").await;
        let targets = ["a", "b"].map(|natural| s.target(natural));
        for target in &targets {
            let first = value(&["first"]);
            writer.put_record(target, &first, vec![]).await.unwrap();
        }
        reader.receive(None).await.unwrap();
        writer.receive(None).await.unwrap();
        // The reader never sees the second write either.
        for target in &targets {
            let second = value(&["first", "second"]);
            writer.put_record(target, &second, vec![]).await.unwrap();
            writer.delete_record(target, vec![]).await.unwrap();
        }
        for _ in 0..2 {
            s.w.clock.advance_ms(31 * DAY_MS);
            writer.receive(None).await.unwrap();
            let later = value(&["later"]);
            writer
                .put_record(&s.target("later"), &later, vec![])
                .await
                .unwrap();
        }
        let keys = [&targets[0], &targets[1]].map(|target| writer.record_key(target).unwrap());
        let (_, dropped) = s.w.dispatch.retained();
        for key in &keys {
            let deleted = held(&writer, key).await;
            assert!(deleted.version.version <= dropped, "the feed still has it");
        }
        s.protocol.has_history.store(has_history, SeqCst);
        s.w.dispatch.lock().shared.record_reads.clear();
        let mut events = Vec::new();
        for _ in 0..3 {
            events.extend(reader.receive(None).await.unwrap().events);
        }
        assert!(reader.chain_gap());
        let read = s.w.dispatch.lock().shared.record_reads.clone();
        for key in &keys {
            let record = held(&reader, key).await;
            assert!(events.contains(&AppEvent::RecordChanged { key: *key }));
            assert_eq!(read.contains(key), !has_history);
            assert_eq!(record.deleted, has_history);
            if has_history {
                assert_eq!(ids(record.content.value()), ["first"]);
            } else {
                assert_eq!(record.content, RecordContent::Deleted);
            }
        }
        let care = reader.records_needing_care(&items().name).await.unwrap();
        assert_eq!(care.len(), if has_history { 2 } else { 0 });
        assert_eq!(reader.alarm(), None);
    }
}

/// A copy whose key arrives after its record was gone still needs care once it opens.
#[tokio::test]
async fn test_moved_record_opened_late_still_needs_care() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let key = record_at_a_new_epoch(&s, &mut wallet, &mut phone).await;
    wallet.receive(None).await.unwrap();
    s.protocol.has_history.store(true, SeqCst);
    s.w.dispatch.drop_record(&key).unwrap();
    wallet.list_collection(&items()).await.unwrap();
    let record = held(&wallet, &key).await;
    assert!(record.deleted && record.content.value().is_none());
    store_parts_for(&s, &wallet.cert().clone());
    wallet.receive(None).await.unwrap();
    let record = held(&wallet, &key).await;
    assert!(record.deleted);
    assert_eq!(ids(record.content.value()), ["a"]);
    let care = wallet.records_needing_care(&items().name).await.unwrap();
    assert_eq!(care, [record]);
}

#[tokio::test]
async fn test_moved_record_is_written_again_from_the_copy() {
    for how in [
        Learned::Read,
        Learned::Feed,
        Learned::Listing,
        Learned::Forgotten,
    ] {
        let (s, _creator, mut phone, target, delete) = Box::pin(moving_record()).await;
        phone.receive(None).await.unwrap();
        let key = phone.record_key(&target).unwrap();
        send_delete(&s, delete);
        learn(&s, &mut phone, &target, how).await;
        if how == Learned::Feed {
            // A listing after it doesn't take the delete's version away again.
            phone.list_collection(&target.collection).await.unwrap();
        }
        let next = value(&["original", "next"]);
        // A listing doesn't tell a delete the service keeps from one it forgot. The app takes it
        // for forgotten, and the conflict shows it the delete.
        if how == Learned::Listing {
            let error = phone.put_record(&target, &next, vec![]).await.unwrap_err();
            assert!(is_conflict(&error), "{error:?}");
            assert!(held(&phone, &key).await.deleted);
        }
        let written = phone.put_record(&target, &next, vec![]).await.unwrap();
        assert!(!written.deleted, "{how:?}");
        assert_eq!(ids(written.content.value()), ["original", "next"]);
        assert!(
            phone
                .records_needing_care(&target.collection.name)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

/// The service forgets the delete after the app has followed it: the write that names it
/// meets a conflict, and the next one creates the record.
#[tokio::test]
async fn test_moved_record_is_written_again_after_its_delete_is_forgotten() {
    let (s, _creator, mut phone, target, delete) = Box::pin(moving_record()).await;
    let key = phone.record_key(&target).unwrap();
    send_delete(&s, delete);
    learn(&s, &mut phone, &target, Learned::Read).await;
    s.w.dispatch.drop_record(&key).unwrap();
    let next = value(&["original", "next"]);
    let error = phone.put_record(&target, &next, vec![]).await.unwrap_err();
    assert!(is_conflict(&error), "{error:?}");
    let record = held(&phone, &key).await;
    assert!(record.deleted);
    assert_eq!(ids(record.content.value()), ["original"]);
    let written = phone.put_record(&target, &next, vec![]).await.unwrap();
    assert!(!written.deleted);
}

/// A delete shown without its proof has only the service's word for its version. The app
/// follows it all the same: refusing to would leave the record that nobody can write again.
#[tokio::test]
async fn test_moved_record_is_written_again_over_a_delete_without_its_proof() {
    let (s, _creator, mut phone, target, delete) = Box::pin(moving_record()).await;
    let key = phone.record_key(&target).unwrap();
    send_delete(&s, delete);
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .proof = None;
    learn(&s, &mut phone, &target, Learned::Read).await;
    let written = phone
        .put_record(&target, &value(&["original", "next"]), vec![])
        .await
        .unwrap();
    assert!(!written.deleted);
}

/// An update that started on a live record isn't made again by itself over a delete it
/// meets: the caller decides, from the copy.
#[tokio::test]
async fn test_moved_record_ends_an_update_that_meets_the_delete() {
    for forgotten in [false, true] {
        let (s, _creator, mut phone, target, delete) = Box::pin(moving_record()).await;
        let key = phone.record_key(&target).unwrap();
        send_delete(&s, delete);
        if forgotten {
            s.w.dispatch.drop_record(&key).unwrap();
        }
        let mut asked = Vec::new();
        let mut add = |held: Option<&[u8]>| {
            asked.push(ids(held));
            Some(value(&["original", "next"]))
        };
        let error = phone
            .update_record(&target, vec![], &mut add)
            .await
            .unwrap_err();
        assert!(is_conflict(&error), "{error:?}");
        let record = held(&phone, &key).await;
        assert!(record.deleted, "forgotten: {forgotten}");
        assert_eq!(ids(record.content.value()), ["original"]);
        // Asked again, now that the app knows of the delete, it is given the copy.
        let written = phone
            .update_record(&target, vec![], &mut add)
            .await
            .unwrap()
            .unwrap();
        assert!(!written.deleted);
        assert_eq!(ids(written.content.value()), ["original", "next"]);
        assert_eq!(
            asked,
            [["original"], ["original"]],
            "forgotten: {forgotten}"
        );
    }
}

/// The app that signed the delete keeps its copy too where it reads the delete rather than
/// the answer to it, as after a restore from an older backup.
#[tokio::test]
async fn test_moved_record_keeps_the_copy_over_the_apps_own_delete() {
    for how in [Learned::Read, Learned::Feed] {
        let (s, mut creator, _phone, target, delete) = Box::pin(moving_record()).await;
        creator.receive(None).await.unwrap();
        let key = creator.record_key(&target).unwrap();
        send_delete(&s, delete);
        learn(&s, &mut creator, &target, how).await;
        let record = held(&creator, &key).await;
        assert!(record.deleted, "{how:?}");
        assert_eq!(ids(record.content.value()), ["original"], "{how:?}");
    }
}

/// An app that never had the record holds the delete, as in any collection, and names nobody.
#[tokio::test]
async fn test_moved_record_reads_as_deleted_to_an_app_without_a_copy() {
    let (s, _creator, _phone, target, delete) = Box::pin(moving_record()).await;
    s.protocol.forbids_deletes.store(true, SeqCst);
    s.protocol.refuses_deletes.store(true, SeqCst);
    s.protocol.hold_deletes_without_value.store(true, SeqCst);
    send_delete(&s, delete);
    let mut tablet = s.join("tablet").await;
    let read = tablet.read_record_fresh(&target).await.unwrap();
    let RecordRead::Fresh(record) = read else {
        panic!("{read:?}");
    };
    assert_eq!(record.content, RecordContent::Deleted);
    assert!(!record.deleted && !record.flagged);
    assert!(tablet.flagged_writes().await.unwrap().is_empty());
    // The protocol isn't asked to put the record back.
    assert_eq!(s.protocol.deletion_calls.load(SeqCst), 0);
    assert!(tablet.state.deletions.is_empty());
    let written = tablet
        .put_record(&target, &value(&["next"]), vec![])
        .await
        .unwrap();
    assert_eq!(ids(written.content.value()), ["next"]);
}

/// Only the move deletes such a record: every other local delete is refused before it is
/// signed.
#[tokio::test]
async fn test_moved_record_refuses_a_local_delete() {
    let (s, mut creator, _phone, target, delete) = Box::pin(moving_record()).await;
    let usage = |error: AppError| matches!(error, AppError::Refused(Refusal::Usage(_)));
    let sent = s.w.dispatch.applied().len();
    assert!(usage(
        creator.delete_record(&target, vec![]).await.unwrap_err()
    ));
    assert!(usage(
        creator.record_op(&target, None, vec![]).await.unwrap_err()
    ));
    let batch = OpBatch::new().entry((vec![], delete.clone()));
    assert!(usage(creator.submit_batch(batch).await.unwrap_err()));
    let mut cx = crate::app::ReceiveContext::new(
        &creator.state,
        &creator.protocols,
        "sample",
        s.w.store.as_ref(),
        &creator.ns,
        true,
        &[],
        &[],
        &[],
    );
    assert!(usage(cx.delete_record(&target, vec![]).unwrap_err()));
    assert_eq!(s.w.dispatch.applied().len(), sent);
    // The same delete goes through where the collection has no history.
    s.protocol.has_history.store(false, SeqCst);
    let batch = OpBatch::new().entry((vec![], delete));
    creator.submit_batch(batch).await.unwrap();
}

/// A record left out of a listing is deleted only in a collection with a history. In another
/// collection the copy stays as it is until the record itself is read.
#[tokio::test]
async fn test_moved_record_unlisted_without_a_history_changes_nothing() {
    let (s, _creator, mut phone, target, delete) = Box::pin(moving_record()).await;
    s.protocol.has_history.store(false, SeqCst);
    let key = phone.record_key(&target).unwrap();
    let before = held(&phone, &key).await;
    send_delete(&s, delete);
    let events = learn(&s, &mut phone, &target, Learned::Listing).await;
    assert!(
        !events.contains(&AppEvent::RecordChanged { key }),
        "{events:?}"
    );
    assert_eq!(held(&phone, &key).await, before);
}

/// A listing leaves out a record whose read scope the app's certificate no longer holds,
/// which says nothing of the record.
#[tokio::test]
async fn test_moved_record_unlisted_for_want_of_the_read_scope_stays_live() {
    let s = Setup::new();
    s.protocol.has_history.store(true, SeqCst);
    let family =
        Collection::with_sub_scopes("sample.items", Policy::new("sample-a", &["sample-a"]));
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a:kiosk", "sample-a:till"]).await;
    let target = RecordTarget::new(family.sub_scope("till").unwrap(), b"n1");
    let key = wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap()
        .key;
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a:kiosk"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    wallet.list_collection(&family).await.unwrap();
    assert!(!held(&wallet, &key).await.deleted);
}
