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

/// Follow the loss of the service: upload what the app holds, and read the new sequence.
async fn follow_loss(app: &mut App) {
    app.refresh_identity().await.unwrap();
    app.receive(None).await.unwrap();
    assert_eq!(app.alarm(), None);
}

/// Whether the service holds the record at `key` as deleted, `None` where it holds nothing.
fn deleted_at_service(s: &Setup, key: &[u8; 32]) -> Option<bool> {
    let record = s.w.dispatch.record(key)?;
    let op = SignedOp::peek(&record.op).unwrap();
    let OpKind::RecordPut(put) = &op.body().kind else {
        panic!("not a record write");
    };
    Some(put.value_sealed.looks_like_delete())
}

/// After a provider loss an app uploads the delete it read, not the copy it keeps over it, and
/// nothing for a record it only found gone: the copy would make the record live again.
#[tokio::test]
async fn test_moved_record_stays_deleted_after_a_provider_loss() {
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
        lose_service(&s, 1);
        follow_loss(&mut phone).await;
        phone.read_record_fresh(&target).await.unwrap();
        assert_eq!(phone.alarm(), None, "{how:?}");
        let record = held(&phone, &key).await;
        assert!(record.deleted, "{how:?}");
        assert_eq!(ids(record.content.value()), ["original"], "{how:?}");
        let read_it = matches!(how, Learned::Read | Learned::Feed);
        let there = deleted_at_service(&s, &key);
        assert_eq!(there, read_it.then_some(true), "{how:?}");
    }
}

/// A delete shown without the proof that dates it, by a certificate renewed since, is followed
/// without being taken for its writer's. The app read it, so it uploads it all the same.
#[tokio::test]
async fn test_moved_record_uploads_a_delete_that_nothing_dates() {
    let (s, creator, mut phone, target, delete) = Box::pin(moving_record()).await;
    let key = phone.record_key(&target).unwrap();
    send_delete(&s, delete);
    let first = creator.cert().clone();
    s.w.clock.advance_ms(HOUR);
    let renewed = renewed_cert(&s, "creator", &["sample-a"]);
    s.w.next_doc(|body| list_renewal(body, &first, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &first, &renewed, Some(until)));
    phone.refresh_identity().await.unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    let read = phone.read_record_fresh(&target).await.unwrap();
    assert!(
        !matches!(
            read,
            RecordRead::Kept {
                reason: KeptReason::NotFound,
                ..
            }
        ),
        "{read:?}"
    );
    assert!(held(&phone, &key).await.deleted);
    lose_service(&s, 1);
    follow_loss(&mut phone).await;
    assert_eq!(deleted_at_service(&s, &key), Some(true));
    assert!(held(&phone, &key).await.deleted);
}

/// An app that never read the delete uploads the record as it holds it. The delete another app
/// uploads wins, whichever comes first, and the app keeps its copy over it.
#[tokio::test]
async fn test_moved_record_uploaded_live_and_deleted_is_deleted() {
    for live_first in [false, true] {
        let (s, _creator, mut phone, target, delete) = Box::pin(moving_record()).await;
        let mut tablet = s.join("tablet").await;
        tablet.read_record_fresh(&target).await.unwrap();
        let key = phone.record_key(&target).unwrap();
        send_delete(&s, delete);
        learn(&s, &mut phone, &target, Learned::Read).await;
        lose_service(&s, 1);
        if live_first {
            follow_loss(&mut tablet).await;
            assert!(!held(&tablet, &key).await.deleted);
            follow_loss(&mut phone).await;
        } else {
            follow_loss(&mut phone).await;
            follow_loss(&mut tablet).await;
        }
        for app in [&mut phone, &mut tablet] {
            app.receive(None).await.unwrap();
            assert_eq!(app.alarm(), None, "{live_first}");
            let record = held(app, &key).await;
            assert!(record.deleted && !record.flagged, "{live_first}");
            assert_eq!(ids(record.content.value()), ["original"], "{live_first}");
        }
        assert_eq!(deleted_at_service(&s, &key), Some(true), "{live_first}");
    }
}

/// Where the new service has no delete, one it forgot since included, an own app that never read
/// it puts the record back. Nothing went back on the delete: the record is live again, for an
/// app with a copy and for one without.
#[tokio::test]
async fn test_moved_record_put_back_after_a_provider_loss_is_live_again() {
    for how in [
        Learned::Read,
        Learned::Feed,
        Learned::Listing,
        Learned::Forgotten,
    ] {
        for listed in [false, true] {
            let (s, _creator, mut phone, target, delete) = Box::pin(moving_record()).await;
            phone.receive(None).await.unwrap();
            let mut tablet = s.join("tablet").await;
            tablet.read_record_fresh(&target).await.unwrap();
            let key = phone.record_key(&target).unwrap();
            send_delete(&s, delete);
            let mut late = s.join("late").await;
            late.read_record_fresh(&target).await.unwrap();
            learn(&s, &mut phone, &target, how).await;
            lose_service(&s, 1);
            follow_loss(&mut phone).await;
            follow_loss(&mut late).await;
            // The delete the two uploaded, if either read it.
            let _ = s.w.dispatch.drop_record(&key);
            follow_loss(&mut tablet).await;
            for (app, had_copy) in [(&mut phone, true), (&mut late, false)] {
                app.take_events();
                if listed {
                    app.list_collection(&target.collection).await.unwrap();
                } else {
                    app.read_record_fresh(&target).await.unwrap();
                }
                assert_eq!(app.alarm(), None, "{how:?} {listed}");
                let events = app.take_events();
                assert!(
                    events.contains(&AppEvent::RecordChanged { key }),
                    "{how:?} {listed}: {events:?}"
                );
                let record = held(app, &key).await;
                assert!(!record.deleted && !record.not_taken, "{how:?} {listed}");
                assert_eq!(ids(record.content.value()), ["original"], "{how:?}");
                let care = app
                    .records_needing_care(&target.collection.name)
                    .await
                    .unwrap();
                // An app that takes it anew has only the service's word for its version, as for
                // every record of before the loss (Dispatch spec 10.3).
                let unproved = (!had_copy).then_some(record);
                assert_eq!(care, Vec::from_iter(unproved), "{how:?} {listed}");
            }
            let next = value(&["original", "next"]);
            phone.put_record(&target, &next, vec![]).await.unwrap();
        }
    }
}

/// The record put back can be older than the copy. The app keeps the newer copy, and its next
/// write brings that to the service.
#[tokio::test]
async fn test_moved_record_put_back_older_leaves_the_newer_copy() {
    let (s, mut creator, mut phone, target, _) = Box::pin(moving_record()).await;
    let mut tablet = s.join("tablet").await;
    tablet.read_record_fresh(&target).await.unwrap();
    let newer = value(&["original", "next"]);
    creator.put_record(&target, &newer, vec![]).await.unwrap();
    phone.read_record_fresh(&target).await.unwrap();
    s.protocol.has_history.store(false, SeqCst);
    let (_, delete) = creator.record_op(&target, None, vec![]).await.unwrap();
    s.protocol.has_history.store(true, SeqCst);
    let key = phone.record_key(&target).unwrap();
    send_delete(&s, delete);
    learn(&s, &mut phone, &target, Learned::Listing).await;
    lose_service(&s, 1);
    follow_loss(&mut phone).await;
    follow_loss(&mut tablet).await;
    phone.read_record_fresh(&target).await.unwrap();
    assert_eq!(phone.alarm(), None);
    let record = held(&phone, &key).await;
    assert!(!record.deleted && record.not_taken);
    assert_eq!(ids(record.content.value()), ["original", "next"]);
    let written = phone.put_record(&target, &newer, vec![]).await.unwrap();
    assert!(!written.not_taken);
}

/// A delete made at the new service stands there: showing the record of before it is a rollback,
/// also a record that came by an upload.
#[tokio::test]
async fn test_moved_record_older_than_a_delete_at_the_new_service_is_a_rollback() {
    let s = Setup::new();
    let (mut writer, mut reader, target, _) = Box::pin(record_after_one_loss(&s)).await;
    follow_loss(&mut reader).await;
    let key = reader.record_key(&target).unwrap();
    let uploaded = s.w.dispatch.lock().shared.records[&key].clone();
    let delete = writer.record_op(&target, None, vec![]).await.unwrap();
    let batch = OpBatch::new().entry(delete);
    writer.submit_batch(batch).await.unwrap();
    s.protocol.has_history.store(true, SeqCst);
    learn(&s, &mut reader, &target, Learned::Read).await;
    s.w.dispatch
        .lock()
        .shared
        .records
        .insert(key, uploaded)
        .unwrap();
    let read = reader.read_record_fresh(&target).await;
    assert!(
        matches!(read, Err(AppError::Alarm(Alarm::Rollback { .. }))),
        "{read:?}"
    );
}

/// Only a value that opens to nothing is a delete. One of that size that doesn't open names the
/// app that signed it, as in any collection, and deletes nothing.
#[tokio::test]
async fn test_moved_record_delete_that_does_not_open_names_its_writer() {
    for how in [Learned::Read, Learned::Feed] {
        let (s, creator, mut phone, target, delete) = Box::pin(moving_record()).await;
        phone.receive(None).await.unwrap();
        let key = phone.record_key(&target).unwrap();
        send_delete(&s, sealed_with_another_key(&s, delete));
        phone.take_events();
        let events = if how == Learned::Feed {
            phone.receive(None).await.unwrap().events
        } else {
            phone.read_record_fresh(&target).await.unwrap();
            phone.take_events()
        };
        assert_eq!(flagged_rules(&events).len(), 1, "{how:?}: {events:?}");
        let record = held(&phone, &key).await;
        assert!(record.flagged && !record.deleted, "{how:?}");
        assert_eq!(ids(record.content.value()), ["original"], "{how:?}");
        let flagged = phone.flagged_writes().await.unwrap();
        assert_eq!(flagged[0].writer, creator.app_id(), "{how:?}");
    }
}

/// `delete`, its value sealed with a key that isn't its scope's.
fn sealed_with_another_key(s: &Setup, delete: OpKind) -> OpKind {
    let OpKind::RecordPut(mut put) = delete else {
        panic!("not a record write");
    };
    put.value_sealed = pubky_dispatch_core::sealed::SealedValue::delete(
        &[3; 32],
        &s.w.alice.public(),
        put.value_sealed.data_epoch,
        "sample-a",
        &put.key,
    )
    .unwrap();
    OpKind::RecordPut(put)
}

/// A delete sealed under a key the app doesn't hold yet proves nothing so far. The app keeps its
/// copy without calling it deleted, and judges the delete once the key arrives.
#[tokio::test]
async fn test_moved_record_delete_waits_for_its_key() {
    for how in [Learned::Read, Learned::Feed] {
        for opens in [true, false] {
            let s = Setup::new();
            let mut wallet = s.join("wallet").await;
            let mut creator = s.join("creator").await;
            let target = s.target("shared");
            let first = value(&["original"]);
            creator.put_record(&target, &first, vec![]).await.unwrap();
            wallet.receive(None).await.unwrap();
            let key = wallet.record_key(&target).unwrap();
            s.w.next_doc(|body| body.data_epoch = 2);
            store_parts_for(&s, &creator.cert().clone());
            creator.receive(None).await.unwrap();
            let (_, mut delete) = creator.record_op(&target, None, vec![]).await.unwrap();
            if !opens {
                delete = sealed_with_another_key(&s, delete);
            }
            s.protocol.has_history.store(true, SeqCst);
            send_delete(&s, delete);
            wallet.take_events();
            let events = if how == Learned::Feed {
                wallet.receive(None).await.unwrap().events
            } else {
                wallet.read_record_fresh(&target).await.unwrap();
                wallet.take_events()
            };
            assert!(events.contains(&AppEvent::WriteNotTaken { key }));
            let record = held(&wallet, &key).await;
            assert!(record.not_taken && !record.deleted && !record.flagged);
            assert_eq!(ids(record.content.value()), ["original"]);
            // It uploads what the service holds, and overwrites nothing it can't judge.
            assert_eq!(uploaded(&wallet, &key).await, Some(true));
            let error = wallet
                .update_record(&target, vec![], |_| Some(value(&["next"])))
                .await
                .unwrap_err();
            assert!(
                matches!(&error, AppError::Refused(Refusal::NotNow(reason)) if reason.contains("3.5")),
                "{error:?}"
            );

            store_parts_for(&s, &wallet.cert().clone());
            let report = wallet.receive(None).await.unwrap();
            let record = held(&wallet, &key).await;
            assert_eq!(ids(record.content.value()), ["original"]);
            assert_eq!(record.deleted, opens, "{how:?}");
            assert_eq!(record.flagged, !opens, "{how:?}");
            assert_eq!(uploaded(&wallet, &key).await, Some(opens), "{how:?}");
            assert_eq!(flagged_rules(&report.events).len(), usize::from(!opens));
            assert_eq!(
                report.events.contains(&AppEvent::RecordChanged { key }),
                opens
            );
            let current = wallet
                .current_collection(&items(), &report)
                .await
                .unwrap()
                .unwrap();
            assert!(current.live.is_empty());
            let uncertain = (!opens).then_some(key);
            assert_eq!(current.uncertain_keys, Vec::from_iter(uncertain), "{how:?}");
            let report = wallet.receive(None).await.unwrap();
            assert!(!report.events.contains(&AppEvent::RecordChanged { key }));
        }
    }
}

/// What `app` uploads of the record at `key` for a move or a recovery: a delete, a live write,
/// or nothing.
async fn uploaded(app: &App, key: &[u8; 32]) -> Option<bool> {
    let evidence = app.shared_evidence().await.unwrap();
    let mut puts = evidence.ops.iter().filter_map(|kept| {
        let op = SignedOp::peek(&kept.op).unwrap();
        match &op.body().kind {
            OpKind::RecordPut(put) if put.key == *key => Some(put.value_sealed.looks_like_delete()),
            _ => None,
        }
    });
    let first = puts.next();
    assert_eq!(puts.next(), None);
    first
}

/// The evidence for a planned move is the same as for a loss: the delete, never the copy.
#[tokio::test]
async fn test_moved_record_gives_its_delete_as_evidence() {
    for (how, expected) in [
        (Learned::Read, Some(true)),
        (Learned::Feed, Some(true)),
        (Learned::Listing, None),
        (Learned::Forgotten, None),
    ] {
        let (s, _creator, mut phone, target, delete) = Box::pin(moving_record()).await;
        phone.receive(None).await.unwrap();
        let key = phone.record_key(&target).unwrap();
        assert_eq!(uploaded(&phone, &key).await, Some(false));
        send_delete(&s, delete);
        learn(&s, &mut phone, &target, how).await;
        assert_eq!(uploaded(&phone, &key).await, expected, "{how:?}");
    }
}

/// A moved record is no member of its collection any more, and leaves nothing uncertain.
#[tokio::test]
async fn test_moved_record_is_not_in_the_current_collection() {
    for how in [
        Learned::Read,
        Learned::Feed,
        Learned::Listing,
        Learned::Forgotten,
    ] {
        let (s, mut creator, mut phone, target, delete) = Box::pin(moving_record()).await;
        let other = s.target("other");
        let stays = value(&["stays"]);
        creator.put_record(&other, &stays, vec![]).await.unwrap();
        let mut report = phone.receive(None).await.unwrap();
        let there = phone
            .current_collection(&items(), &report)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(there.live.len(), 2);
        send_delete(&s, delete);
        if how == Learned::Feed {
            report = phone.receive(None).await.unwrap();
        } else {
            learn(&s, &mut phone, &target, how).await;
        }
        let key = phone.record_key(&other).unwrap();
        // The feed brings the delete after another way did, too.
        for later in [false, true] {
            if later {
                report = phone.receive(None).await.unwrap();
            }
            let current = phone
                .current_collection(&items(), &report)
                .await
                .unwrap()
                .unwrap();
            let live: Vec<_> = current.live.iter().map(|record| record.key).collect();
            assert_eq!(live, [key], "{how:?} {later}");
            assert!(current.uncertain_keys.is_empty(), "{how:?} {later}");
        }
    }
}

/// A batch whose answer was lost settles from the write the app read back, also where it keeps
/// that write only as a copy, and also where the write is the delete itself.
#[tokio::test]
async fn test_moved_record_settles_a_batch_whose_answer_was_lost() {
    for own_delete in [false, true] {
        let s = Setup::new();
        let mut creator = s.join("creator").await;
        let mut phone = s.join("phone").await;
        let target = s.target("shared");
        let key = phone.record_key(&target).unwrap();
        let original = value(&["original"]);
        if own_delete {
            phone.put_record(&target, &original, vec![]).await.unwrap();
        }
        let written = (!own_delete).then_some(original.as_slice());
        let entry = phone.record_op(&target, written, vec![]).await.unwrap();
        s.w.dispatch
            .fail_next(Fault::LoseAnswer { path: "ops".into() });
        let batch = OpBatch::new()
            .entry(entry)
            .first_send_before(s.w.clock.now_ms() + 60_000);
        let error = phone.submit_batch(batch).await.unwrap_err();
        let id = error.kept_batch().unwrap();
        if !own_delete {
            phone.read_record_fresh(&target).await.unwrap();
            creator.read_record_fresh(&target).await.unwrap();
            let (_, delete) = creator.record_op(&target, None, vec![]).await.unwrap();
            send_delete(&s, delete);
        }
        s.protocol.has_history.store(true, SeqCst);
        phone.read_record_fresh(&target).await.unwrap();
        assert!(held(&phone, &key).await.deleted);
        s.w.clock
            .advance_ms(crate::app::provider::KEPT_BATCH_ANSWER_MS);
        let report = phone.receive(None).await.unwrap();
        assert!(
            report
                .events
                .contains(&AppEvent::KeptBatchApplied { batch_id: id }),
            "{own_delete}: {:?}",
            report.events
        );
        // The copy stays over another app's delete. Its own, now settled, ends it.
        let record = held(&phone, &key).await;
        assert_eq!(record.deleted, !own_delete);
        assert_eq!(record.content == RecordContent::Deleted, own_delete);
        assert_eq!(phone.alarm(), None);
    }
}

/// An update that starts on the copy writes the record again over the delete the app read. A
/// listing shows no delete: the conflict does, and the caller decides again, since the delete
/// may be of a later write that the app never saw.
#[tokio::test]
async fn test_moved_record_is_updated_from_the_copy() {
    for how in [
        Learned::Read,
        Learned::Feed,
        Learned::Listing,
        Learned::Forgotten,
    ] {
        let (s, _creator, mut phone, target, delete) = Box::pin(moving_record()).await;
        phone.receive(None).await.unwrap();
        send_delete(&s, delete);
        learn(&s, &mut phone, &target, how).await;
        let mut asked = Vec::new();
        let mut add = |held: Option<&[u8]>| {
            asked.push(ids(held));
            Some(value(&["original", "next"]))
        };
        if how == Learned::Listing {
            let error = phone
                .update_record(&target, vec![], &mut add)
                .await
                .unwrap_err();
            assert!(is_conflict(&error), "{error:?}");
        }
        let written = phone
            .update_record(&target, vec![], &mut add)
            .await
            .unwrap()
            .unwrap();
        assert!(!written.deleted, "{how:?}");
        assert!(asked.iter().all(|held| *held == ["original"]), "{how:?}");
        assert_eq!(asked.len(), 1 + usize::from(how == Learned::Listing));
    }
}

/// A copy whose own value waits for its key isn't written over unseen, however the app learned
/// that the record is gone.
#[tokio::test]
async fn test_moved_record_unopened_copy_waits_for_its_key() {
    for listed in [false, true] {
        let s = Setup::new();
        let mut wallet = s.join("wallet").await;
        let mut phone = s.join("phone").await;
        let key = record_at_a_new_epoch(&s, &mut wallet, &mut phone).await;
        wallet.receive(None).await.unwrap();
        s.protocol.has_history.store(true, SeqCst);
        s.w.dispatch.drop_record(&key).unwrap();
        let target = s.target("n1");
        if listed {
            wallet.list_collection(&items()).await.unwrap();
        } else {
            wallet.read_record_fresh(&target).await.unwrap();
        }
        assert!(held(&wallet, &key).await.deleted);
        let mut asked = false;
        let error = wallet
            .update_record(&target, vec![], |_| {
                asked = true;
                None
            })
            .await
            .unwrap_err();
        assert!(!asked);
        assert!(
            matches!(&error, AppError::Refused(Refusal::NotNow(_))),
            "{error:?}"
        );
    }
}

/// A stored delete goes out in uploads and is opened later. One that isn't the delete of this
/// record that the row follows makes the row corrupt, as a held write that doesn't check does.
#[tokio::test]
async fn test_moved_record_stored_delete_is_bound_to_its_record() {
    let s = Setup::new();
    let mut creator = s.join("creator").await;
    let mut phone = s.join("phone").await;
    let targets = ["first", "second"].map(|natural| s.target(natural));
    let mut deletes = Vec::new();
    for target in &targets {
        let live = value(&["original"]);
        creator.put_record(target, &live, vec![]).await.unwrap();
        deletes.push(creator.record_op(target, None, vec![]).await.unwrap().1);
    }
    phone.receive(None).await.unwrap();
    s.protocol.has_history.store(true, SeqCst);
    for delete in deletes {
        send_delete(&s, delete);
    }
    phone.receive(None).await.unwrap();
    let keys = [0, 1].map(|n| phone.record_key(&targets[n]).unwrap());
    let path = crate::app::records::record_key_of(&keys[0]);
    let mut row: serde_json::Value = phone.reader().get(&path).await.unwrap().unwrap();
    // A proof names the write followed as well, and a row may have none.
    row["follow"].as_object_mut().unwrap().remove("proof");
    let other: serde_json::Value = phone
        .reader()
        .get(&crate::app::records::record_key_of(&keys[1]))
        .await
        .unwrap()
        .unwrap();
    let mut changed = Vec::new();
    let mut change = |what: &'static str, change: &dyn Fn(&mut serde_json::Value)| {
        let mut row = row.clone();
        change(&mut row["follow"]);
        changed.push((what, row));
    };
    change("another record's delete", &|follow| {
        *follow = other["follow"].clone();
        follow.as_object_mut().unwrap().remove("proof");
    });
    change("another item hash", &|follow| {
        follow["applied"][2] = other["follow"]["applied"][2].clone();
    });
    change("another app's certificate", &|follow| {
        follow["delete"]["cert"] = json!(phone.cert().signed());
    });
    change("a row that follows no delete", &|follow| {
        follow["deleted"] = json!(false);
    });
    change("a live write", &|follow| {
        follow["applied"] = row["applied"].clone();
        follow["version"]["version"] = row["version"].clone();
        follow["version"]["expected"] = row["expected"].clone();
        follow["delete"]["op"] = row["op"].clone();
        follow["delete"]["cert"] = row["cert"].clone();
    });
    for (what, stored) in changed.into_iter().chain([("the row itself", row.clone())]) {
        // Only the binding tells the changed rows from a whole one.
        serde_json::from_value::<crate::app::records::HeldRecord>(stored.clone()).unwrap();
        let mut tx = phone.tx().unwrap();
        tx.put(&path, &stored).unwrap();
        phone.commit(tx).await.unwrap();
        let read = phone.shared_record(&keys[0]).await;
        let evidence = phone.shared_evidence().await;
        if stored == row {
            assert!(read.unwrap().unwrap().deleted);
            assert_eq!(uploaded(&phone, &keys[0]).await, Some(true));
            continue;
        }
        for result in [read.map(drop), evidence.map(drop)] {
            assert!(
                matches!(result, Err(AppError::Store(crate::StoreError::Corrupt))),
                "{what}: {result:?}"
            );
        }
    }
}
