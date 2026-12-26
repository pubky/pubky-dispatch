//! Records moved by an app that the user removes with a distrust time from before the move: the
//! copies stay, nobody is named for the deletes, and the history answers (Dispatch spec 8.2,
//! 10.4).

use std::collections::BTreeSet;

use super::*;

const MOVED: [&str; 3] = ["a", "b", "c"];
/// One the removed app deleted without moving it.
const UNFILED: &str = "unfiled";

/// The phone wrote the records [`MOVED`], [`UNFILED`] and one more, "live". Another app moved the
/// first ones, deleted the next and wrote the last, and then the user removed it, distrusted since
/// before it did. The phone knows of the removal before it reads anything of all that. The
/// Dispatch keeps the deletes for an app that is away. The removed app is the third.
async fn moved_by_a_removed_app() -> (Setup, App, [u8; 16]) {
    let s = with_history();
    s.join("away").await;
    let mut phone = joined(&s, "phone").await;
    let mut mover = joined(&s, "mover").await;
    let live = s.target("live");
    let others = [s.target(UNFILED), live.clone()];
    for target in MOVED.map(|n| s.target(n)).iter().chain(&others) {
        let first = value(&["first"]);
        phone.put_record(target, &first, vec![]).await.unwrap();
    }
    mover.receive(None).await.unwrap();
    s.w.clock.advance_ms(HOUR);
    let mut files = Vec::new();
    for natural in MOVED {
        files.push(move_record_after(&s, &mut mover, natural, &["first"], files.clone()).await);
    }
    delete_as_moved(&s, &mut mover, UNFILED).await;
    let next = value(&["first", "next"]);
    mover.put_record(&live, &next, vec![]).await.unwrap();
    let removed = mover.app_id();
    remove_app(&s, removed);
    phone.refresh_identity().await.unwrap();
    phone.take_events();
    (s, phone, removed)
}

/// The app's other writes still show it: the one of a live record, and the history record.
#[tokio::test]
async fn test_history_records_moved_by_a_removed_app_name_nobody() {
    let (s, mut phone, removed) = Box::pin(moved_by_a_removed_app()).await;
    // One of them by its key, and all of them from the feed.
    let first = s.target(MOVED[0]);
    phone.read_record_fresh(&first).await.unwrap();
    let mut events = phone.take_events();
    events.extend(phone.receive(None).await.unwrap().events);
    let named: BTreeSet<_> = events
        .iter()
        .filter_map(|event| match event {
            AppEvent::WriteFlagged { key, writer, .. } if *writer == removed => Some(*key),
            _ => None,
        })
        .collect();
    let others = [s.target("live"), history()].map(|t| phone.record_key(&t).unwrap());
    assert_eq!(named, BTreeSet::from(others));
    let flagged = phone.flagged_writes().await.unwrap();
    assert!(flagged.iter().all(|write| others.contains(&write.key)));
    for natural in MOVED.into_iter().chain([UNFILED]) {
        let key = phone.record_key(&s.target(natural)).unwrap();
        let record = phone.shared_record(&key).await.unwrap().unwrap();
        assert!(record.may_be_deleted && !record.flagged, "{record:?}");
        assert_eq!(ids(record.content.value()), ["first"]);
    }
    assert_eq!(phone.alarm(), None);
}

/// The copies stand in the way of nothing. The history answers for the records, and the phone
/// writes one again from its copy. An app that joins later has no copy: it takes the delete, and
/// writes the record again over it.
#[tokio::test]
async fn test_history_records_moved_by_a_removed_app_are_looked_up_and_written_again() {
    let (s, mut phone, _) = Box::pin(moved_by_a_removed_app()).await;
    phone.receive(None).await.unwrap();
    background(&s, &mut phone).await;
    let mut late = joined(&s, "late").await;
    background(&s, &mut late).await;
    let filed = || Found::Values(vec![value(&["first"])]);
    for app in [&phone, &late] {
        let found = look_up(&s, app, &MOVED).await;
        assert_eq!(found, [filed(), filed(), filed()]);
    }
    let target = s.target("b");
    let read = late.read_record_fresh(&target).await.unwrap();
    let RecordRead::Fresh(read) = read else {
        panic!("{read:?}");
    };
    assert_eq!(read.content, RecordContent::Deleted);
    assert!(read.doubtful && !read.flagged && !read.not_taken);
    for (app, natural) in [(&mut phone, "a"), (&mut late, "b")] {
        let again = value(&["first", "again"]);
        let written = app.put_record(&s.target(natural), &again, vec![]).await;
        assert!(!written.unwrap().not_taken, "{natural}");
    }
    let key = late.record_key(&target).unwrap();
    let flagged = late.flagged_writes().await.unwrap();
    assert!(flagged.iter().all(|write| write.key != key));
}

/// To an app without a copy, a record that was deleted and never moved reads as deleted, also once
/// the Dispatch forgot it, and never as one that nobody wrote. So does a moved one whose file is
/// gone, but the index lists only that one, and its values can't be told.
#[tokio::test]
async fn test_history_record_deleted_by_a_removed_app_never_reads_as_unwritten() {
    let (s, mut phone, _) = Box::pin(moved_by_a_removed_app()).await;
    phone.receive(None).await.unwrap();
    background(&s, &mut phone).await;
    let [lost, ..] = MOVED;
    let Moved::Listed(files) = moved(&s, &phone, lost).await else {
        panic!("the index lists it");
    };
    spoil(&s, StoredKind::File, &files[0], None);
    let mut late = joined(&s, "late").await;
    background(&s, &mut late).await;
    for forgotten in [false, true] {
        for natural in [lost, UNFILED] {
            let target = s.target(natural);
            let key = late.record_key(&target).unwrap();
            if forgotten {
                s.w.dispatch.drop_record(&key).unwrap();
            }
            let read = late.read_record_fresh(&target).await.unwrap();
            let record = match read {
                RecordRead::Fresh(record) if !forgotten => record,
                RecordRead::Kept {
                    record: Some(record),
                    reason: KeptReason::NotFound,
                } if forgotten => record,
                read => panic!("{natural}: {read:?}"),
            };
            assert_eq!(record.content, RecordContent::Deleted, "{natural}");
        }
        background(&s, &mut late).await;
        let never = late.record_key(&s.target("never")).unwrap();
        assert_eq!(late.shared_record(&never).await.unwrap(), None);
        assert_eq!(moved(&s, &late, lost).await, Moved::Listed(files.clone()));
        assert_eq!(moved(&s, &late, UNFILED).await, Moved::NotListed);
        let found = look_up(&s, &late, &[lost, UNFILED]).await;
        assert_eq!(found, [FOUND_LOST, Found::NotListed]);
    }
}
