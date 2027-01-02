//! The copy an app keeps of a record that another app deleted once it had moved to a history
//! file (Dispatch spec 8.2, 10.4): what the app shows, and how it writes the record again.

use std::sync::atomic::Ordering::SeqCst;

use super::writer_standing::marked_write;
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

impl Learned {
    const ALL: [Self; 4] = [Self::Read, Self::Feed, Self::Listing, Self::Forgotten];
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
    for how in Learned::ALL {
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
        assert!(!record.may_be_deleted, "{how:?}");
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
    for how in Learned::ALL {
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
    assert!(tablet.state.holds.deletions_is_empty());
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
        creator.context_state(),
        &creator.protocols,
        "sample",
        crate::store::ReadOnly::new(s.w.store.as_ref()),
        creator.session.ns(),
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
    for how in Learned::ALL {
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

/// A delete by the creator under a certificate renewed and closed since, which the service shows
/// without the proof that dates it. The report is of the phone's read before the delete.
async fn undated_delete() -> (Setup, App, RecordTarget, crate::app::ReceiveReport) {
    let (s, creator, mut phone, target, delete) = Box::pin(moving_record()).await;
    let report = phone.receive(None).await.unwrap();
    send_delete(&s, delete);
    close_first_cert(&s, "creator", creator.cert(), &["sample-a"]);
    phone.refresh_identity().await.unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    phone.take_events();
    (s, phone, target, report)
}

/// Renew `name`'s certificate with `scopes` and close the renewal of `first`.
fn close_first_cert(s: &Setup, name: &str, first: &AppCert, scopes: &[&str]) {
    s.w.clock.advance_ms(HOUR);
    let renewed = renewed_cert(s, name, scopes);
    s.w.next_doc(|body| list_renewal(body, first, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, first, &renewed, Some(until)));
}

/// The record at `key` is the copy `app` trusts, under a delete it doesn't take: it isn't
/// deleted, but may be as `granted` says, and nobody is named.
async fn assert_not_taken(app: &App, key: &[u8; 32], events: &[AppEvent], granted: bool) {
    assert!(events.contains(&AppEvent::WriteNotTaken { key: *key }));
    assert!(!events.contains(&AppEvent::RecordChanged { key: *key }));
    assert!(flagged_rules(events).is_empty(), "{events:?}");
    let record = held(app, key).await;
    assert!(record.not_taken && !record.deleted && !record.flagged);
    assert_eq!(record.may_be_deleted, granted);
    assert_eq!(ids(record.content.value()), ["original"]);
}

/// A delete that nothing dates, under a certificate renewed since, isn't taken for its writer's.
/// That certificate grants it, so the app uploads it and not the copy.
#[tokio::test]
async fn test_moved_record_uploads_a_delete_that_nothing_dates() {
    let (s, mut phone, target, _) = Box::pin(undated_delete()).await;
    let key = phone.record_key(&target).unwrap();
    phone.read_record_fresh(&target).await.unwrap();
    let events = phone.take_events();
    assert_not_taken(&phone, &key, &events, true).await;
    lose_service(&s, 1);
    follow_loss(&mut phone).await;
    assert_eq!(deleted_at_service(&s, &key), Some(true));
    assert!(!held(&phone, &key).await.deleted);
}

#[tokio::test]
async fn test_moved_record_undated_delete_counts_once_it_is_dated() {
    for how in [Learned::Read, Learned::Feed] {
        let (s, mut phone, target, mut report) = Box::pin(undated_delete()).await;
        let key = phone.record_key(&target).unwrap();
        phone.read_record_fresh(&target).await.unwrap();
        let events = phone.take_events();
        assert_not_taken(&phone, &key, &events, true).await;
        let current = phone.current_collection(&items(), &report).await.unwrap();
        assert_eq!(current.unwrap().uncertain_keys, [key], "{how:?}");
        s.w.dispatch.lock().shared.hide_proofs = false;
        let events = if how == Learned::Feed {
            report = phone.receive(None).await.unwrap();
            report.events.clone()
        } else {
            learn(&s, &mut phone, &target, how).await
        };
        assert!(events.contains(&AppEvent::RecordChanged { key }), "{how:?}");
        let record = held(&phone, &key).await;
        assert!(record.deleted && !record.not_taken, "{how:?}");
        let events = learn(&s, &mut phone, &target, Learned::Read).await;
        assert!(!events.contains(&AppEvent::RecordChanged { key }));
        let current = phone.current_collection(&items(), &report).await.unwrap();
        let current = current.unwrap();
        assert!(current.live.is_empty() && current.uncertain_keys.is_empty());
    }
}

/// An app without a copy has nothing to keep: it takes the delete, and writes the record again
/// over it.
#[tokio::test]
async fn test_moved_record_undated_delete_is_taken_without_a_copy() {
    let (s, _phone, target, _) = Box::pin(undated_delete()).await;
    let mut late = s.join("late").await;
    let key = late.record_key(&target).unwrap();
    // Nor does a refused write show the proof.
    drop_proof(&s, &key);
    let read = late.read_record_fresh(&target).await.unwrap();
    let RecordRead::Fresh(record) = read else {
        panic!("{read:?}");
    };
    assert_eq!(record.content, RecordContent::Deleted);
    assert!(record.doubtful && !record.flagged && !record.not_taken);
    assert!(flagged_rules(&late.take_events()).is_empty());
    let next = value(&["next"]);
    let written = late.put_record(&target, &next, vec![]).await.unwrap();
    assert_eq!(ids(written.content.value()), ["next"]);
}

/// Where the collection has no history, a delete the app doesn't take is like any such write.
#[tokio::test]
async fn test_moved_record_may_be_deleted_only_with_a_history() {
    let (s, mut phone, target, _) = Box::pin(undated_delete()).await;
    s.protocol.has_history.store(false, SeqCst);
    phone.read_record_fresh(&target).await.unwrap();
    let key = phone.record_key(&target).unwrap();
    let record = held(&phone, &key).await;
    assert!(record.not_taken && !record.may_be_deleted);
    assert_eq!(ids(record.content.value()), ["original"]);
    assert_nothing_taken(&mut s.join("late").await, &target).await;
}

/// `app`, which holds nothing of the record, doesn't take the write that the service shows, and
/// names nobody.
async fn assert_nothing_taken(app: &mut App, target: &RecordTarget) {
    app.take_events();
    let read = app.read_record_fresh(target).await.unwrap();
    let RecordRead::Kept { record: None, .. } = read else {
        panic!("{read:?}");
    };
    assert!(flagged_rules(&app.take_events()).is_empty());
}

/// An ordinary write that nothing dates isn't taken either, but says nothing of a delete, also
/// while the app can't open it: it is too large for one.
#[tokio::test]
async fn test_moved_record_ordinary_write_deletes_nothing() {
    for opens in [true, false] {
        for dated in [true, false] {
            let s = Setup::new();
            let mut wallet = s.join("wallet").await;
            let mut creator = s.join("creator").await;
            let target = s.target("shared");
            let first = value(&["original"]);
            creator.put_record(&target, &first, vec![]).await.unwrap();
            wallet.receive(None).await.unwrap();
            s.protocol.has_history.store(true, SeqCst);
            if !opens {
                s.w.next_doc(|body| body.data_epoch = 2);
                store_parts_for(&s, &creator.cert().clone());
                creator.receive(None).await.unwrap();
            }
            let next = value(&["original", "next"]);
            creator.put_record(&target, &next, vec![]).await.unwrap();
            if !dated {
                close_first_cert(&s, "creator", creator.cert(), &["sample-a"]);
                wallet.refresh_identity().await.unwrap();
                s.w.dispatch.lock().shared.hide_proofs = true;
            }
            wallet.read_record_fresh(&target).await.unwrap();
            let key = wallet.record_key(&target).unwrap();
            let record = held(&wallet, &key).await;
            assert_eq!(record.not_taken, !dated, "{opens}");
            assert!(!record.may_be_deleted, "{opens} {dated}");
            assert!(!record.deleted && !record.flagged, "{opens} {dated}");
            if !dated {
                assert_nothing_taken(&mut s.join("late").await, &target).await;
            }
        }
    }
}

/// A delete the app took stays taken when the service later shows it with less.
#[tokio::test]
async fn test_moved_record_delete_once_taken_stays_taken() {
    let (s, creator, mut phone, target, delete) = Box::pin(moving_record()).await;
    let key = phone.record_key(&target).unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    send_delete(&s, delete);
    learn(&s, &mut phone, &target, Learned::Read).await;
    close_first_cert(&s, "creator", creator.cert(), &["sample-a"]);
    phone.refresh_identity().await.unwrap();
    phone.take_events();
    phone.read_record_fresh(&target).await.unwrap();
    let events = phone.take_events();
    assert!(!events.contains(&AppEvent::WriteNotTaken { key }));
    let record = held(&phone, &key).await;
    assert!(record.deleted && !record.not_taken);
}

/// A collection that every app with `sample-a` reads, and one with `sample-c` writes.
fn guarded_items() -> Collection {
    Collection::new("sample.items", Policy::new("sample-a", &["sample-c"]))
}

/// A record the creator wrote and the phone holds, in [`guarded_items`], with the creator's
/// delete of it, not sent. The reader holds only the read scope. From then on the collection's
/// records belong to a history.
async fn guarded_record() -> (Setup, App, App, RecordTarget, OpKind) {
    let s = Setup::new();
    *s.protocol.collections.lock().unwrap() = Some(vec![guarded_items()]);
    let scopes = ["sample-a", "sample-c"];
    let mut creator = join_scoped(&s, "creator", &scopes).await;
    let mut reader = join_scoped(&s, "reader", &["sample-a"]).await;
    let mut phone = join_scoped(&s, "phone", &scopes).await;
    let target = RecordTarget::new(guarded_items(), b"shared");
    let original = value(&["original"]);
    creator
        .put_record(&target, &original, vec![])
        .await
        .unwrap();
    reader.receive(None).await.unwrap();
    phone.receive(None).await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let (_, delete) = creator.record_op(&target, None, vec![]).await.unwrap();
    s.protocol.has_history.store(true, SeqCst);
    (s, reader, phone, target, delete)
}

/// The service has no proof of the current write at `key`, and answers nothing with one.
fn drop_proof(s: &Setup, key: &[u8; 32]) {
    let mut dispatch = s.w.dispatch.lock();
    dispatch.shared.records.get_mut(key).unwrap().proof = None;
}

/// The service shows the record at `key` with `cert`, as if it had checked its write against that.
fn show_with(s: &Setup, key: &[u8; 32], cert: &AppCert) {
    let mut dispatch = s.w.dispatch.lock();
    let shown = dispatch.shared.records.get_mut(key).unwrap();
    shown.cert = Some(cert.signed().clone());
}

/// The service shows `delete`, signed by the reader, as the record's current write, with `cert`
/// and without a proof. An honest one refuses it where no certificate of the reader grants it.
fn show_readers_delete(s: &Setup, delete: OpKind, cert: &AppCert) {
    let OpKind::RecordPut(put) = &delete else {
        panic!("not a record write");
    };
    let key = put.key;
    let keys = app_keys("reader");
    let writer = keys.app_id_bytes();
    let seq =
        s.w.dispatch
            .chain_unchecked(&keys, Some(writer), delete)
            .unwrap();
    let mut inner = s.w.dispatch.lock();
    let shown = inner.items.iter().find_map(|stored| match stored {
        crate::testing::Item::Chain {
            seq: at,
            item,
            stub,
            ..
        } if *at == seq => {
            let envelope = pubky_dispatch_core::chain::ChainEnvelope::parse(&stub.envelope);
            Some((item.clone(), envelope.unwrap().item_hash))
        }
        _ => None,
    });
    let (op, item_hash) = shown.unwrap();
    let stored = inner.shared.records.get_mut(&key).unwrap();
    stored.op = op;
    stored.cert = Some(cert.signed().clone());
    stored.writer = writer;
    stored.seq = seq;
    stored.state.version = RecordVersion::new(1, seq);
    stored.state.deleted = true;
    stored.revision = pubky_dispatch_core::shared::ApplicationRef {
        generation: 1,
        seq,
        item_hash,
    };
    stored.proof = None;
}

/// Every reader can seal an empty value. One whose certificate doesn't grant the write deletes
/// nothing by it, also where nothing dates it, and the app uploads its copy. An app without one
/// doesn't take it either, and names nobody.
#[tokio::test]
async fn test_moved_record_delete_without_the_write_scope_deletes_nothing() {
    let (s, mut reader, mut phone, target, delete) = Box::pin(guarded_record()).await;
    let key = phone.record_key(&target).unwrap();
    let first = reader.cert().clone();
    close_first_cert(&s, "reader", &first, &["sample-a"]);
    reader.receive(None).await.unwrap();
    phone.refresh_identity().await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    show_readers_delete(&s, delete, &first);
    phone.take_events();
    phone.read_record_fresh(&target).await.unwrap();
    let events = phone.take_events();
    assert_not_taken(&phone, &key, &events, false).await;
    assert_eq!(uploaded(&phone, &key).await, Some(false));
    let mut late = join_scoped(&s, "late", &["sample-a", "sample-c"]).await;
    assert_nothing_taken(&mut late, &target).await;
    lose_service(&s, 1);
    follow_loss(&mut phone).await;
    assert_eq!(deleted_at_service(&s, &key), Some(false));
    let record = held(&phone, &key).await;
    assert!(!record.deleted && !record.not_taken);
}

/// While the app doesn't hold the newest certificate of the writer, and the one shown doesn't
/// grant the delete, it doesn't count. Once the app holds the newest one, that decides.
#[tokio::test]
async fn test_moved_record_delete_counts_once_its_certificate_is_held() {
    for grants in [true, false] {
        let (s, mut reader, mut phone, target, delete) = Box::pin(guarded_record()).await;
        let key = phone.record_key(&target).unwrap();
        let first = reader.cert().clone();
        s.w.clock.advance_ms(HOUR);
        let scopes = ["sample-a", "sample-c"];
        let scopes = if grants { &scopes[..] } else { &scopes[..1] };
        let renewed = renewed_cert(&s, "reader", scopes);
        s.w.next_doc(|body| list_renewal(body, &first, &renewed, None));
        reader.receive(None).await.unwrap();
        assert_eq!(reader.cert().hash(), renewed.hash());
        phone.refresh_identity().await.unwrap();
        show_readers_delete(&s, delete, &first);
        s.w.dispatch.fail_next(Fault::Unreachable {
            path: "/directory".into(),
            after: 0,
        });
        phone.take_events();
        phone.read_record_fresh(&target).await.unwrap();
        let events = phone.take_events();
        assert_not_taken(&phone, &key, &events, false).await;
        assert_eq!(uploaded(&phone, &key).await, Some(false), "{grants}");

        s.w.clock.advance_ms(crate::app::feed::SENDER_REREAD_MS);
        phone.read_record_fresh(&target).await.unwrap();
        let events = phone.take_events();
        let record = held(&phone, &key).await;
        assert_eq!(record.deleted, grants);
        assert_eq!(record.flagged, !grants);
        assert_eq!(events.contains(&AppEvent::RecordChanged { key }), grants);
        assert_eq!(flagged_rules(&events).len(), usize::from(!grants));
        assert_eq!(uploaded(&phone, &key).await, Some(grants));
    }
}

/// A delete by a certificate that the `identity.json` the app holds doesn't list yet names nobody
/// and leaves the copy, also where the service proves it. Once the app has the newest one, the
/// delete counts. An app without a copy doesn't take it and doesn't name its writer while the
/// Homeserver is unreachable; once the Homeserver is reachable it takes the delete.
#[tokio::test]
async fn test_moved_record_delete_counts_once_its_certificate_is_listed() {
    for proved in [true, false] {
        let (s, mut reader, mut phone, target, delete) = Box::pin(guarded_record()).await;
        let key = phone.record_key(&target).unwrap();
        s.w.clock.advance_ms(HOUR);
        let first = reader.cert().clone();
        let mut late = join_scoped(&s, "late", &["sample-a", "sample-c"]).await;
        late.refresh_own_apps().await.unwrap();
        let renewed = renewed_cert(&s, "reader", &["sample-a", "sample-c"]);
        s.w.next_doc(|body| list_renewal(body, &first, &renewed, None));
        reader.receive(None).await.unwrap();
        assert_eq!(reader.cert().hash(), renewed.hash());
        s.w.dispatch.app_op(&app_keys("reader"), delete).unwrap();
        s.w.dispatch.lock().shared.hide_proofs = !proved;
        s.w.homeserver.set_down(true);
        phone.take_events();
        phone.read_record_fresh(&target).await.unwrap();
        let events = phone.take_events();
        assert_not_taken(&phone, &key, &events, true).await;
        assert!(phone.flagged_writes().await.unwrap().is_empty());
        assert_eq!(phone.alarm(), None);
        assert_eq!(uploaded(&phone, &key).await, Some(true));
        assert!(marked_write(&phone, &key).await.is_some());
        late.take_events();
        late.read_record_fresh(&target).await.unwrap();
        assert!(flagged_rules(&late.take_events()).is_empty());
        assert!(late.flagged_writes().await.unwrap().is_empty());
        let late_record = held(&late, &key).await;
        assert!(late_record.not_taken && !late_record.flagged && !late_record.may_be_deleted);
        assert_eq!(
            late_record.content,
            RecordContent::Unreadable(Unopened::Unconfirmed)
        );
        s.w.homeserver.set_down(false);
        s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
        let events = phone.receive(None).await.unwrap().events;
        assert!(events.contains(&AppEvent::RecordChanged { key }));
        let record = held(&phone, &key).await;
        assert!(record.deleted && !record.not_taken);
        assert_eq!(uploaded(&phone, &key).await, Some(true));
        late.read_record_fresh(&target).await.unwrap();
        let late_record = held(&late, &key).await;
        assert_eq!(late_record.content, RecordContent::Deleted);
        assert!(!late_record.not_taken && !late_record.flagged);
        assert!(late.flagged_writes().await.unwrap().is_empty());
    }
}

/// The delete by an app that `identity.json` doesn't list yet stays beside the copy while the
/// Homeserver is unreachable, however often it is read. The app takes it by itself afterwards.
#[tokio::test]
async fn test_moved_record_delete_by_a_new_app_counts_once_the_app_is_listed() {
    let (s, _reader, mut phone, target, delete) = Box::pin(guarded_record()).await;
    let key = phone.record_key(&target).unwrap();
    s.w.clock.advance_ms(HOUR);
    let _late = join_scoped(&s, "late", &["sample-a", "sample-c"]).await;
    s.w.dispatch.app_op(&app_keys("late"), delete).unwrap();
    s.w.homeserver.set_down(true);
    phone.take_events();
    phone.read_record_fresh(&target).await.unwrap();
    let events = phone.take_events();
    assert_not_taken(&phone, &key, &events, true).await;
    phone.read_record_fresh(&target).await.unwrap();
    let record = held(&phone, &key).await;
    assert!(record.may_be_deleted && !record.flagged && !record.deleted);
    assert_eq!(uploaded(&phone, &key).await, Some(true));

    s.w.homeserver.set_down(false);
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    phone.receive(None).await.unwrap();
    let record = held(&phone, &key).await;
    assert!(record.deleted && !record.not_taken && !record.flagged);
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    assert_eq!(marked_write(&phone, &key).await, None);
}

/// A delete that counts under the listed certificate of its writer is taken, though the service
/// shows it with one that isn't listed yet.
#[tokio::test]
async fn test_moved_record_delete_counts_under_the_listed_certificate() {
    let (s, _creator, mut phone, target, delete) = Box::pin(moving_record()).await;
    let key = phone.record_key(&target).unwrap();
    s.w.clock.advance_ms(HOUR);
    let renewed = renewed_cert(&s, "creator", &["sample-a"]);
    send_delete(&s, delete);
    show_with(&s, &key, &renewed);
    learn(&s, &mut phone, &target, Learned::Read).await;
    let record = held(&phone, &key).await;
    assert!(record.deleted && !record.not_taken && !record.flagged);
}

/// Nobody is named for a delete by an app removed since, distrusted from before it. A write of
/// that size that doesn't open is no delete, and names it.
#[tokio::test]
async fn test_moved_record_delete_by_a_removed_app_names_nobody() {
    for opens in [true, false] {
        let (s, creator, mut phone, target, mut delete) = Box::pin(moving_record()).await;
        let key = phone.record_key(&target).unwrap();
        s.w.clock.advance_ms(HOUR);
        if !opens {
            delete = sealed_with_another_key(&s, delete);
        }
        send_delete(&s, delete);
        remove_app(&s, creator.app_id());
        phone.refresh_identity().await.unwrap();
        phone.take_events();
        phone.read_record_fresh(&target).await.unwrap();
        let events = phone.take_events();
        if opens {
            assert_not_taken(&phone, &key, &events, true).await;
            assert_eq!(uploaded(&phone, &key).await, Some(true));
        } else {
            assert_eq!(flagged_rules(&events).len(), 1, "{events:?}");
            assert!(held(&phone, &key).await.flagged);
        }
        assert_eq!(phone.alarm(), None);
    }
}

/// A delete that an app made before the time it is distrusted from counts as any other, also once
/// the app is removed: the device keeps its copy over it, and one without a copy has no doubt.
#[tokio::test]
async fn test_moved_record_delete_from_before_the_distrust_counts() {
    let (s, creator, mut phone, target, delete) = Box::pin(moving_record()).await;
    let key = phone.record_key(&target).unwrap();
    let mut late = s.join("late").await;
    late.refresh_own_apps().await.unwrap();
    s.w.clock.advance_ms(HOUR);
    send_delete(&s, delete);
    let distrust_from = s.w.clock.now_ms() + HOUR;
    s.w.clock.advance_ms(2 * HOUR);
    let app_id = creator.app_id();
    s.w.dispatch.revoke(app_id).unwrap();
    s.w.next_doc(|body| {
        body.apps.retain(|app| app.app_id != app_id);
        body.removed.push(RemovedApp {
            app_id,
            distrust_from,
        });
    });
    for (app, has_copy) in [(&mut phone, true), (&mut late, false)] {
        app.refresh_identity().await.unwrap();
        app.read_record_fresh(&target).await.unwrap();
        let record = held(app, &key).await;
        assert!(
            !record.flagged && !record.not_taken && !record.doubtful,
            "{record:?}"
        );
        assert_eq!(record.deleted, has_copy);
        assert_eq!(record.content == RecordContent::Deleted, !has_copy);
    }
}

/// Its newest certificate decides where the service shows none, as in the feed. Where it shows one
/// that doesn't grant the delete, the app names the writer and takes nothing.
#[tokio::test]
async fn test_moved_record_delete_by_a_removed_app_goes_by_its_newest_certificate() {
    let (s, mut reader, mut phone, target, delete) = Box::pin(guarded_record()).await;
    let key = phone.record_key(&target).unwrap();
    s.w.clock.advance_ms(HOUR);
    let first = reader.cert().clone();
    let scopes = ["sample-a", "sample-c"];
    // An app reads the certificates it knows in the order of their hashes: here the first one
    // comes before the newest.
    let by_hash = |cert: &AppCert| pubky_dispatch_core::enc::b64(&cert.hash());
    while by_hash(&renewal_of(&s, "reader", &scopes)) < by_hash(&first) {
        s.w.clock.advance_ms(HOUR);
    }
    let renewed = renewed_cert(&s, "reader", &scopes);
    s.w.next_doc(|body| list_renewal(body, &first, &renewed, None));
    reader.receive(None).await.unwrap();
    let mut late = join_scoped(&s, "late", &scopes).await;
    for app in [&mut phone, &mut late] {
        app.refresh_identity().await.unwrap();
        app.refresh_own_apps().await.unwrap();
    }
    s.w.dispatch.app_op(&app_keys("reader"), delete).unwrap();
    remove_app(&s, reader.app_id());
    phone.refresh_identity().await.unwrap();
    let events = phone.receive(None).await.unwrap().events;
    assert_not_taken(&phone, &key, &events, true).await;
    show_with(&s, &key, &first);
    late.refresh_identity().await.unwrap();
    assert_names_its_writer(&mut late, &target).await;
}

/// Where the service shows no certificate, one that grants the delete decides before a newer one
/// that doesn't. So after a provider loss the app uploads the delete, and never its copy.
#[tokio::test]
async fn test_moved_record_delete_by_a_removed_app_goes_by_a_certificate_that_grants_it() {
    let (s, mut reader, mut phone, target, delete) = Box::pin(guarded_record()).await;
    let key = phone.record_key(&target).unwrap();
    let mut delete = Some(delete);
    for scopes in [&["sample-a", "sample-c"][..], &["sample-a"]] {
        s.w.clock.advance_ms(HOUR);
        let earlier = reader.cert().clone();
        let renewed = renewed_cert(&s, "reader", scopes);
        s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
        reader.receive(None).await.unwrap();
        if let Some(delete) = delete.take() {
            s.w.dispatch.app_op(&app_keys("reader"), delete).unwrap();
        }
        phone.refresh_identity().await.unwrap();
        phone.refresh_own_apps().await.unwrap();
    }
    remove_app(&s, reader.app_id());
    phone.refresh_identity().await.unwrap();
    let events = phone.receive(None).await.unwrap().events;
    assert_not_taken(&phone, &key, &events, true).await;
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    assert_eq!(uploaded(&phone, &key).await, Some(true));
}

/// `app` doesn't take the delete that the service shows, and names its writer. Whether it has a
/// copy makes no difference.
async fn assert_names_its_writer(app: &mut App, target: &RecordTarget) {
    app.take_events();
    app.read_record_fresh(target).await.unwrap();
    assert_eq!(flagged_rules(&app.take_events()).len(), 1);
    let record = held(app, &app.record_key(target).unwrap()).await;
    assert!(record.flagged && !record.may_be_deleted, "{record:?}");
    assert_ne!(record.content, RecordContent::Deleted);
}

/// An earlier certificate granted the delete, and the `identity.json` no longer names it. It counts
/// for nothing, whichever certificate the service shows.
#[tokio::test]
async fn test_moved_record_delete_by_a_purged_certificate_names_its_writer() {
    for shows_listed in [true, false] {
        let (s, _reader, mut phone, target, delete) = Box::pin(guarded_record()).await;
        let scopes = ["sample-a", "sample-c"];
        let mut late = join_scoped(&s, "late", &scopes).await;
        late.refresh_own_apps().await.unwrap();
        send_delete(&s, delete);
        let key = phone.record_key(&target).unwrap();
        let shown = s.w.dispatch.lock().shared.records[&key].cert.clone();
        let first = AppCert::verify(&shown.unwrap(), &s.w.alice.public()).unwrap();
        s.w.clock.advance_ms(HOUR);
        let renewed = renewed_cert(&s, "creator", &["sample-a"]);
        s.w.next_doc(|body| list_renewal(body, &first, &renewed, None));
        // The creator takes it, so its app record has it.
        let me = first.app_id();
        let creator = App::load(s.env(), s.protocol.clone(), World::config(), me);
        creator.await.unwrap().receive(None).await.unwrap();
        s.w.next_doc(|body| body.renewed.clear());
        show_with(&s, &key, if shows_listed { &renewed } else { &first });
        drop_proof(&s, &key);
        for app in [&mut phone, &mut late] {
            app.refresh_identity().await.unwrap();
            assert_names_its_writer(app, &target).await;
        }
    }
}

/// Nor does the certificate of a removed app that the signer has purged, where nothing dates the
/// delete. One that had expired before it, or whose renewal had closed, doesn't either where the
/// service shows that one, though the app holds the newest.
#[tokio::test]
async fn test_moved_record_delete_by_a_removed_app_without_a_certificate_names_it() {
    for case in ["purged", "expired", "closed"] {
        let (s, mut creator, mut phone, target, delete) = Box::pin(moving_record()).await;
        let first = creator.cert().clone();
        close_first_cert(&s, "creator", &first, &["sample-a"]);
        s.w.clock.advance_ms(HOUR);
        creator.receive(None).await.unwrap();
        let mut late = s.join("late").await;
        for app in [&mut phone, &mut late] {
            app.refresh_own_apps().await.unwrap();
        }
        send_delete(&s, delete);
        remove_app(&s, creator.app_id());
        let key = phone.record_key(&target).unwrap();
        if case == "purged" {
            s.w.next_doc(|body| {
                body.removed.clear();
                body.renewed.clear();
            });
            drop_proof(&s, &key);
        } else if case == "expired" {
            let app = AppSpec::new(&["sample-a"]).with_permissions(&ALL_PERMISSIONS);
            let keys = app_keys("creator");
            let long_ago = START - 800 * DAY_MS;
            let expired = crate::testing::issue_cert(&s.w.alice, &keys, &app, long_ago).unwrap();
            show_with(&s, &key, &expired);
        } else {
            show_with(&s, &key, &first);
        }
        for app in [&mut phone, &mut late] {
            app.refresh_identity().await.unwrap();
            assert_names_its_writer(app, &target).await;
        }
    }
}

/// A delete by a removed app, dated after the user distrusts it, is only what the next write of an
/// app without a copy builds on. It ends no lifetime of the record, and what the app saw of that
/// before stays.
#[tokio::test]
async fn test_moved_record_delete_by_a_removed_app_ends_no_lifetime() {
    use crate::app::records::{SeenMark, seen_key};

    let (s, creator, phone, target, delete) = Box::pin(moving_record()).await;
    s.protocol.end_mark_at_delete.store(true, SeqCst);
    s.w.clock.advance_ms(HOUR);
    send_delete(&s, delete);
    remove_app(&s, creator.app_id());
    let mut late = s.join("late").await;
    let key = late.record_key(&target).unwrap();
    // As after a restore that brought the mark and not the record.
    let mark = phone.record_seen(&key).await.unwrap().unwrap();
    let mut tx = late.tx().unwrap();
    let seen = SeenMark { mark: mark.clone() };
    tx.put(&seen_key(&key), &seen).unwrap();
    late.commit(tx).await.unwrap();
    late.read_record_fresh(&target).await.unwrap();
    let record = held(&late, &key).await;
    assert_eq!(record.content, RecordContent::Deleted);
    assert_eq!(late.record_seen(&key).await.unwrap(), Some(mark));
    assert_eq!(late.protocol_get("sample", &key).await.unwrap(), None);
    assert!(record.doubtful && !record.flagged);
    let next = value(&["original", "next"]);
    let written = late.put_record(&target, &next, vec![]).await.unwrap();
    assert!(!written.doubtful);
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
    for how in Learned::ALL {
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
    phone.take_events();
    phone.read_record_fresh(&target).await.unwrap();
    assert_eq!(phone.alarm(), None);
    let events = phone.take_events();
    assert!(events.contains(&AppEvent::RecordChanged { key }));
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

/// The same for a record that a listing of the new service left out: an older one shown in a later
/// listing doesn't make it live again.
#[tokio::test]
async fn test_moved_record_gone_from_the_new_service_stays_deleted() {
    let (s, mut creator, mut phone, target, _) = Box::pin(moving_record()).await;
    let mut tablet = s.join("tablet").await;
    tablet.read_record_fresh(&target).await.unwrap();
    let newer = value(&["original", "next"]);
    creator.put_record(&target, &newer, vec![]).await.unwrap();
    phone.read_record_fresh(&target).await.unwrap();
    let key = phone.record_key(&target).unwrap();
    lose_service(&s, 1);
    follow_loss(&mut phone).await;
    follow_loss(&mut creator).await;
    phone.read_record_fresh(&target).await.unwrap();
    let there = phone.read_record_application(&target).await.unwrap();
    assert_eq!(there.unwrap().application.generation, 2);
    s.w.dispatch.drop_record(&key).unwrap();
    phone.list_collection(&target.collection).await.unwrap();
    assert!(held(&phone, &key).await.deleted);
    follow_loss(&mut tablet).await;
    assert_eq!(deleted_at_service(&s, &key), Some(false));
    phone.list_collection(&target.collection).await.unwrap();
    let record = held(&phone, &key).await;
    assert!(record.deleted && !record.not_taken);
    assert_eq!(ids(record.content.value()), ["original", "next"]);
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
    // The second time nothing dates the delete either.
    let ways = [
        (Learned::Read, true),
        (Learned::Read, false),
        (Learned::Feed, true),
    ];
    for (how, dated) in ways {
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
            if !dated {
                close_first_cert(&s, "creator", creator.cert(), &["sample-a"]);
                wallet.refresh_identity().await.unwrap();
                s.w.dispatch.lock().shared.hide_proofs = true;
            }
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
            assert!(record.may_be_deleted, "{how:?}");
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
            assert!(!record.may_be_deleted, "{how:?}");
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

/// An app can hold the key it writes with and still lack the one a delete is sealed under. It
/// doesn't write its copy over what may be that delete.
#[tokio::test]
async fn test_moved_record_delete_of_an_unheld_epoch_is_not_written_over() {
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
    let (_, delete) = creator.record_op(&target, None, vec![]).await.unwrap();
    s.protocol.has_history.store(true, SeqCst);
    send_delete(&s, delete);
    // The epoch rises again, and the wallet gets the newest key only.
    s.w.next_doc(|body| body.data_epoch = 3);
    store_epoch_for(&s, &wallet.cert().clone(), 3);
    wallet.receive(None).await.unwrap();
    wallet.read_record_fresh(&target).await.unwrap();
    let record = held(&wallet, &key).await;
    assert!(record.not_taken && !record.deleted);
    let other = s.target("other");
    wallet.put_record(&other, &first, vec![]).await.unwrap();

    let mut asked = false;
    let written = wallet
        .update_record(&target, vec![], |_| {
            asked = true;
            Some(value(&["original", "next"]))
        })
        .await;
    assert!(
        matches!(&written, Err(AppError::Refused(Refusal::NotNow(reason))) if reason.contains("3.5")),
        "{written:?}"
    );
    assert!(!asked);
    assert_eq!(deleted_at_service(&s, &key), Some(true));
    let record = held(&wallet, &key).await;
    assert!(record.not_taken && !record.deleted);
    assert_eq!(ids(record.content.value()), ["original"]);
}

/// Store the signer's bundle of the one data epoch `epoch` for `cert`.
fn store_epoch_for(s: &Setup, cert: &AppCert, epoch: u64) {
    let has_keys = |scope: &str| SampleProtocol::default().has_keys(scope);
    for part in seal_bundle_parts(&s.w.alice, cert, epoch, epoch, &has_keys).unwrap() {
        s.w.dispatch
            .signer_op(OpKind::KeyBundlePut(KeyBundlePut {
                target_app_id: cert.app_id(),
                bundle: part.bundle,
                first_epoch: part.first_epoch,
                last_epoch: part.last_epoch,
            }))
            .unwrap();
    }
}

/// The creator's delete under a key that "late", an app without a copy, doesn't hold yet. It opens
/// only where `opens`. The tablet holds the record from before it. The creator is the second.
async fn delete_of_a_later_epoch(opens: bool) -> (Setup, App, App, App, RecordTarget) {
    let s = Setup::new();
    let mut late = s.join("late").await;
    late.receive(None).await.unwrap();
    let mut creator = s.join("creator").await;
    let mut tablet = s.join("tablet").await;
    let target = s.target("shared");
    let first = value(&["original"]);
    creator.put_record(&target, &first, vec![]).await.unwrap();
    s.w.next_doc(|body| body.data_epoch = 2);
    tablet.receive(None).await.unwrap();
    store_parts_for(&s, &creator.cert().clone());
    creator.receive(None).await.unwrap();
    s.w.clock.advance_ms(HOUR);
    let (_, mut delete) = creator.record_op(&target, None, vec![]).await.unwrap();
    if !opens {
        delete = sealed_with_another_key(&s, delete);
    }
    s.protocol.has_history.store(true, SeqCst);
    send_delete(&s, delete);
    (s, creator, late, tablet, target)
}

/// As [`delete_of_a_later_epoch`], and "late" read it, by `how`.
async fn unopened_delete(how: Learned, opens: bool) -> (Setup, App, App, RecordTarget) {
    let later = Box::pin(delete_of_a_later_epoch(opens));
    let (s, _creator, mut late, tablet, target) = later.await;
    if how == Learned::Feed {
        late.receive(None).await.unwrap();
    } else {
        late.read_record_fresh(&target).await.unwrap();
    }
    let key = late.record_key(&target).unwrap();
    assert_waits_for_its_key(&held(&late, &key).await);
    (s, late, tablet, target)
}

/// `record` is a write the app can't open yet, and nothing more is known of it.
fn assert_waits_for_its_key(record: &SharedRecord) {
    let waits = RecordContent::Unreadable(Unopened::KeyNotHeld { data_epoch: 2 });
    assert_eq!(record.content, waits);
    assert!(!record.deleted && !record.not_taken && !record.flagged);
}

/// An app that joined without the record holds no copy of it, only a delete it can't open. It
/// opens that once the key arrives, also where a listing left the record out in between.
#[tokio::test]
async fn test_moved_record_delete_opens_later_in_an_app_without_a_copy() {
    for how in [Learned::Read, Learned::Feed] {
        for listed in [false, true] {
            for opens in [true, false] {
                let case = format!("{how:?} {listed} {opens}");
                let (s, mut late, _tablet, target) = Box::pin(unopened_delete(how, opens)).await;
                let key = late.record_key(&target).unwrap();
                if listed {
                    late.take_events();
                    late.list_collection(&target.collection).await.unwrap();
                    let changed = AppEvent::RecordChanged { key };
                    assert!(!late.take_events().contains(&changed), "{case}");
                    assert_waits_for_its_key(&held(&late, &key).await);
                }
                assert_eq!(uploaded(&late, &key).await, Some(true), "{case}");

                store_parts_for(&s, &late.cert().clone());
                let report = late.receive(None).await.unwrap();
                let record = held(&late, &key).await;
                assert_eq!(record.content == RecordContent::Deleted, opens, "{case}");
                assert!(!record.deleted && !record.not_taken, "{case}");
                assert_eq!(flagged_rules(&report.events).len(), usize::from(!opens));
                if !opens {
                    let refused = RecordContent::Unreadable(Unopened::DoesNotOpen);
                    assert_eq!(record.content, refused, "{case}");
                } else {
                    let current = late.current_collection(&items(), &report).await.unwrap();
                    let current = current.unwrap();
                    assert!(current.live.is_empty(), "{case}");
                    assert!(current.uncertain_keys.is_empty(), "{case}");
                }
                let next = value(&["next"]);
                late.put_record(&target, &next, vec![]).await.unwrap();
                assert_eq!(ids(held(&late, &key).await.content.value()), ["next"]);
            }
        }
    }
}

/// Where its writer's standing speaks against what may be a delete, an app without a copy takes
/// nothing that it can't open. By a certificate renewed and closed since, the feed dates it, which
/// decides once the app holds the key.
#[tokio::test]
async fn test_moved_record_unopened_delete_is_not_taken_without_a_standing() {
    for opens in [true, false] {
        let later = Box::pin(delete_of_a_later_epoch(opens));
        let (s, creator, mut late, _tablet, target) = later.await;
        close_first_cert(&s, "creator", creator.cert(), &["sample-a"]);
        s.w.dispatch.lock().shared.hide_proofs = true;
        late.refresh_identity().await.unwrap();
        assert_nothing_taken(&mut late, &target).await;
        store_parts_for(&s, &late.cert().clone());
        late.receive(None).await.unwrap();
        let record = held(&late, &late.record_key(&target).unwrap()).await;
        let refused = RecordContent::Unreadable(Unopened::DoesNotOpen);
        assert_eq!(
            record.content,
            if opens {
                RecordContent::Deleted
            } else {
                refused
            }
        );

        let later = Box::pin(delete_of_a_later_epoch(opens));
        let (s, creator, mut late, _tablet, target) = later.await;
        remove_app(&s, creator.app_id());
        late.refresh_identity().await.unwrap();
        assert_names_its_writer(&mut late, &target).await;
    }
}

/// The service forgets a delete the app never opened. The app keeps no copy over it, and takes the
/// delete once the key arrives.
#[tokio::test]
async fn test_moved_record_forgotten_delete_opens_later_in_an_app_without_a_copy() {
    let (s, mut late, _tablet, target) = Box::pin(unopened_delete(Learned::Read, true)).await;
    let key = late.record_key(&target).unwrap();
    s.w.dispatch.drop_record(&key).unwrap();
    late.read_record_fresh(&target).await.unwrap();
    assert_waits_for_its_key(&held(&late, &key).await);
    store_parts_for(&s, &late.cert().clone());
    late.receive(None).await.unwrap();
    let record = held(&late, &key).await;
    assert_eq!(record.content, RecordContent::Deleted);
    assert!(!record.deleted && !record.not_taken);
    let next = value(&["next"]);
    late.put_record(&target, &next, vec![]).await.unwrap();
    assert_eq!(ids(held(&late, &key).await.content.value()), ["next"]);
}

/// After a provider loss an own app that never read the delete puts the record back. That goes
/// back on nothing for an app that couldn't open the delete either: it takes the record.
#[tokio::test]
async fn test_moved_record_put_back_over_an_unopened_delete_is_live() {
    for listed in [false, true] {
        let (s, mut late, mut tablet, target) =
            Box::pin(unopened_delete(Learned::Read, true)).await;
        let key = late.record_key(&target).unwrap();
        lose_service(&s, 1);
        follow_loss(&mut late).await;
        assert_eq!(deleted_at_service(&s, &key), Some(true), "{listed}");
        s.w.dispatch.drop_record(&key).unwrap();
        follow_loss(&mut tablet).await;
        assert_eq!(deleted_at_service(&s, &key), Some(false), "{listed}");
        if listed {
            late.list_collection(&target.collection).await.unwrap();
        } else {
            late.read_record_fresh(&target).await.unwrap();
        }
        assert_eq!(late.alarm(), None, "{listed}");
        let record = held(&late, &key).await;
        assert!(!record.deleted && !record.not_taken, "{listed}");
        assert_eq!(ids(record.content.value()), ["original"], "{listed}");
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
    for how in Learned::ALL {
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

/// What a later read at the position of the listing settles is no longer uncertain, and what it
/// leaves open takes nothing from the listing.
#[tokio::test]
async fn test_current_collection_takes_the_certain_answer_at_one_position() {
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
    let (_, delete) = creator.record_op(&target, None, vec![]).await.unwrap();
    s.protocol.has_history.store(true, SeqCst);
    send_delete(&s, delete);
    // A faulty service lists the deleted record, before the app holds the key of its delete.
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .state
        .deleted = false;
    wallet.receive(None).await.unwrap();
    assert!(!wallet.list_collections().await.unwrap());
    let report = wallet.receive(None).await.unwrap();
    let current = wallet.current_collection(&items(), &report).await.unwrap();
    assert_eq!(current.unwrap().uncertain_keys, [key]);
    store_parts_for(&s, &wallet.cert().clone());
    let report = wallet.receive(None).await.unwrap();
    assert!(held(&wallet, &key).await.deleted);
    let current = wallet.current_collection(&items(), &report).await.unwrap();
    let current = current.unwrap();
    assert!(current.live.is_empty());
    assert_eq!(current.uncertain_keys, <[[u8; 32]; 0]>::default());

    let (s, _wallet, mut phone, target, _, older) = older_write_held().await;
    let key = phone.record_key(&target).unwrap();
    assert!(!phone.list_collections().await.unwrap());
    let report = phone.receive(None).await.unwrap();
    show_older(&s, &phone, &target, older, false);
    phone.read_record_fresh(&target).await.unwrap();
    let current = phone.current_collection(&items(), &report).await.unwrap();
    let current = current.unwrap();
    assert_eq!(current.live.len(), 1);
    assert_eq!(current.live[0].key, key);
    assert!(current.uncertain_keys.is_empty());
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
    for how in Learned::ALL {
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
