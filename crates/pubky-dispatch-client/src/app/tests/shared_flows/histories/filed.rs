//! What the device keeps of the history files it opened, to show what moved.

use std::collections::BTreeSet;

use super::super::collection_index::{Counting, wallet_on};
use super::copies::error_of;
use super::moving::{
    MOVE_AFTER, RECORDS, big, finished_since, held, live_at_dispatch, move_all, paths,
    with_finished_records,
};
use super::*;
use crate::app::FiledCopy;
use crate::app::records::{SeenMark, seen_key};
use crate::testing::Retention;

/// What `app` has of the record in history files, without asking anybody.
pub(super) async fn filed(s: &Setup, app: &App, natural: &str) -> Vec<FiledCopy> {
    let key = app.record_key(&s.target(natural)).unwrap();
    app.filed_record(&items().name, &key).await.unwrap()
}

/// The values of [`filed`].
pub(super) async fn filed_values(s: &Setup, app: &App, natural: &str) -> Vec<Vec<u8>> {
    let copies = filed(s, app, natural).await;
    copies.into_iter().map(|copy| copy.value).collect()
}

/// How many records a list of `app` lacks, which shows those it has a value of.
pub(super) async fn left(app: &App) -> usize {
    let held = app.records_of(&items().name).await.unwrap();
    let filed = app.filed_records(&items().name).await.unwrap();
    let held = held.into_iter().filter(|r| r.content.value().is_some());
    let held = held.map(|record| record.key);
    let here = held.chain(filed.into_iter().map(|copy| copy.key));
    app.filed_left(&items().name, &here.collect())
        .await
        .unwrap()
}

/// The rows the device has of the files.
async fn rows(app: &App) -> usize {
    let mut rows = 0;
    for prefix in ["histr/", "histf/"] {
        rows += app.reader().scan_raw(prefix).await.unwrap().len();
    }
    rows
}

/// What a list of `app` shows of the record: what it holds, a copy over a delete included, and
/// what the files have.
async fn shown(s: &Setup, app: &App, natural: &str) -> BTreeSet<Vec<u8>> {
    let held = held(s, app, natural).await;
    let held = held.and_then(|held| held.content.value().map(<[u8]>::to_vec));
    let filed = filed_values(s, app, natural).await;
    held.into_iter().chain(filed).collect()
}

/// A run with nothing to move, which gets what the device lacks of the files.
pub(super) async fn fill(s: &Setup, app: &mut App) -> usize {
    finish(s, app, &mut HistoryRun::moving(vec![])).await
}

/// Files with one record each, listed in this order, whose records are nowhere else.
async fn filed_alone(s: &Setup, phone: &mut App, natural: &[&str]) -> Vec<ListedFile> {
    let files = natural.iter().map(|n| put_file(s, phone, &[(n, &["1"])]));
    let files: Vec<_> = files.collect();
    let root = put_index(s, phone, &files);
    name_root(phone, root).await;
    files
}

/// Each of [`RECORDS`] is shown with its value: how many of them `app` holds nothing of.
async fn assert_all_shown(s: &Setup, app: &App) -> usize {
    let mut gone = 0;
    for natural in RECORDS {
        let shown = shown(s, app, natural).await;
        assert_eq!(shown, BTreeSet::from([big(natural)]), "{natural}");
        gone += usize::from(held(s, app, natural).await.is_none());
    }
    gone
}

/// Every record is shown with its value after each step, whatever moved, by the app that moves and
/// by one that reads of it. So a stop after any of them loses nothing. None is counted as lacking
/// but by a device that hasn't read its first index, a root and a page.
#[tokio::test]
async fn test_history_shows_a_record_at_every_step_of_its_move() {
    let (s, mut phone) = Box::pin(with_finished_records()).await;
    let mut tablet = joined(&s, "tablet").await;
    tablet.list_collection(&items()).await.unwrap();
    for (app, first_index) in [(&mut phone, 0), (&mut tablet, 2)] {
        app.receive(None).await.unwrap();
        let mut run = HistoryRun::moving(finished_since(&s, app, 0).await);
        let mut tasks = 0;
        while let Some(task) = app.next_history_task(&mut run).await.unwrap() {
            assert_all_shown(&s, app).await;
            assert_eq!(left(app).await, usize::from(tasks < first_index), "{tasks}");
            tasks += 1;
            let answer = task.run(s.w.homeserver.as_ref()).await;
            app.finish_history_task(&mut run, answer).await.unwrap();
            assert_all_shown(&s, app).await;
        }
        assert_eq!(assert_all_shown(&s, app).await, 8);
        let all = app.filed_records(&items().name).await.unwrap();
        assert_eq!(all.len(), 8);
        assert!(all.iter().all(|copy| copy.policy == items().policy));
        assert_eq!(left(app).await, 0);
        let care = app.records_needing_care(&items().name).await.unwrap();
        assert!(care.is_empty());
    }
}

/// The device has the values before the app that moves sends a delete: here the answer to the
/// deletes is lost, and the app goes on after a restart.
#[tokio::test]
async fn test_history_keeps_the_values_before_the_deletes_go_out() {
    let (s, mut phone) = Box::pin(with_finished_records()).await;
    let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
    s.w.dispatch.fail_next(Fault::LoseAnswer {
        path: "/ops".into(),
    });
    let homeserver = s.w.homeserver.as_ref();
    let (_, error) = failed_at(homeserver, &mut phone, &mut run).await;
    assert!(error.kept_batch().is_some());
    let mut phone = restarted(&s, phone).await;
    for natural in &RECORDS[..4] {
        assert!(!live_at_dispatch(&s, &phone, natural), "{natural}");
        assert_eq!(filed_values(&s, &phone, natural).await, [big(natural)]);
    }
    phone.receive(None).await.unwrap();
    assert_all_shown(&s, &phone).await;
    move_all(&s, &mut phone).await;
    assert_eq!(assert_all_shown(&s, &phone).await, 8);
}

/// Where the store doesn't take the values, no copy goes and no delete goes out.
#[tokio::test]
async fn test_history_lets_nothing_go_where_the_store_refuses_the_values() {
    for moves in [true, false] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let mut tablet = joined(&s, "tablet").await;
        tablet.list_collection(&items()).await.unwrap();
        if !moves {
            move_all(&s, &mut phone).await;
            tablet.receive(None).await.unwrap();
        }
        let app = if moves { &mut phone } else { &mut tablet };
        let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
        app.env.store = StoreHandle::inline(store.clone());
        store.fail_put_once(b"histr/");
        let run = HistoryRun::moving(finished_since(&s, app, 0).await);
        let error = error_of(&s, app, run).await;
        assert!(matches!(error, AppError::Store(_)), "{error:?}");
        app.receive(None).await.unwrap();
        assert_eq!(rows(app).await, 0);
        for natural in RECORDS {
            assert!(held(&s, app, natural).await.is_some(), "{natural}");
        }
        assert_eq!(live_at_dispatch(&s, app, "r0"), moves);
        move_all(&s, app).await;
        assert_eq!(assert_all_shown(&s, app).await, 8);
    }
}

/// A device without the files reads one in each task, the latest first, and only in a run that
/// moves. It says how many records it lacks meanwhile.
#[tokio::test]
async fn test_history_fills_a_new_device_from_the_latest_file_on() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    filed_alone(&s, &mut phone, &["a", "b", "c"]).await;
    let mut late = joined(&s, "late").await;
    // It doesn't know the index yet.
    assert_eq!(left(&late).await, 1);
    assert_eq!(background(&s, &mut late).await, 2);
    assert_eq!((left(&late).await, rows(&late).await), (3, 0));
    let mut run = HistoryRun::moving(vec![]);
    for (lacks, natural) in ["a", "b", "c"].iter().enumerate().rev() {
        let task = late.next_history_task(&mut run).await.unwrap().unwrap();
        let answer = task.run(s.w.homeserver.as_ref()).await;
        late.finish_history_task(&mut run, answer).await.unwrap();
        assert_eq!(filed_values(&s, &late, natural).await, [value(&["1"])]);
        assert_eq!(left(&late).await, lacks);
        let all = late.filed_records(&items().name).await.unwrap();
        assert_eq!(all.len(), 3 - lacks);
    }
    assert!(late.next_history_task(&mut run).await.unwrap().is_none());
    assert_eq!(fill(&s, &mut late).await, 0);
}

/// A record that the caller has from the app is none that its list lacks, whatever file lists it.
#[tokio::test]
async fn test_history_counts_no_record_that_the_app_holds_as_lacking() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let live = value(&["1"]);
    let put = phone.put_record(&s.target("a"), &live, vec![]).await;
    put.unwrap();
    let file = put_file(&s, &phone, &[("a", &["1"]), ("b", &["1"])]);
    let root = put_index(&s, &phone, &[file]);
    name_root(&mut phone, root).await;
    for is_live in [true, false] {
        if !is_live {
            delete_as_moved(&s, &mut phone, "a").await;
        }
        tablet.receive(None).await.unwrap();
        index_of(&s, &mut tablet, &["a"]).await;
        assert_eq!(live_at_dispatch(&s, &tablet, "a"), is_live);
        assert_eq!(left(&tablet).await, 1);
    }
    fill(&s, &mut tablet).await;
    assert_eq!(left(&tablet).await, 0);
}

/// A device that has had an index lacks nothing of a move it follows, before it reads the new
/// index. Of a record that was written and moved while it was away it has only the delete, and that
/// one it lacks. After a provider loss it can't tell until the indexes are joined.
#[tokio::test]
async fn test_history_counts_no_move_that_the_device_followed_as_lacking() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let one = value(&["1"]);
    let mut files = Vec::new();
    for (natural, follows, lacks) in [("a", true, 1), ("b", true, 0), ("c", false, 1)] {
        let put = phone.put_record(&s.target(natural), &one, vec![]).await;
        put.unwrap();
        if follows {
            tablet.receive(None).await.unwrap();
        }
        let earlier = files.clone();
        files.push(move_record_after(&s, &mut phone, natural, &["1"], earlier).await);
        tablet.receive(None).await.unwrap();
        let shown = shown(&s, &tablet, natural).await;
        assert_eq!(shown.is_empty(), !follows, "{natural}");
        assert_eq!(left(&tablet).await, lacks, "{natural}");
        fill(&s, &mut tablet).await;
        assert_eq!(left(&tablet).await, 0, "{natural}");
    }
    lose_service(&s, 1);
    follow_the_loss(&mut tablet).await;
    assert_eq!(left(&tablet).await, 1);
    fill(&s, &mut tablet).await;
    assert_eq!(left(&tablet).await, 0);
}

/// A list asks at each refresh, also while the Homeserver doesn't give the newer index. It then
/// goes by the last one, which it opens once: asking again reads as much, however many have moved.
#[tokio::test]
async fn test_history_counts_what_is_lacking_without_opening_the_index_again() {
    let mut costs = Vec::new();
    for each in [10, 100] {
        let s = with_history();
        let store = Arc::new(Counting::default());
        let collections = vec![items(), history().collection];
        let mut phone = wallet_on(&s, store.clone(), collections).await;
        phone.receive(None).await.unwrap();
        let mut files = Vec::new();
        for file in 0..5 {
            let named: Vec<_> = (0..each).map(|n| format!("{file}-{n}")).collect();
            let records: Vec<(_, &[&str])> =
                named.iter().map(|n| (n.as_str(), &["1"][..])).collect();
            files.push(put_file(&s, &phone, &records));
        }
        let root = put_index(&s, &phone, &files);
        name_root(&mut phone, root).await;
        assert_eq!(left(&phone).await, 1);
        fill(&s, &mut phone).await;
        name_root(&mut phone, [7; 32]).await;
        let filed = phone.filed_records(&items().name).await.unwrap();
        assert_eq!(filed.len(), 5 * each);
        let here = filed.into_iter().map(|copy| copy.key).collect();
        let name = items().name;
        assert_eq!(phone.filed_left(&name, &here).await.unwrap(), 0);
        store.take();
        assert_eq!(phone.filed_left(&name, &here).await.unwrap(), 0);
        costs.push(store.take());
    }
    assert_eq!(costs[0], costs[1]);
}

/// After a failed save the app still shows what moved, before its next read loads its state again.
/// It says of no record that it has everything meanwhile.
#[tokio::test]
async fn test_history_shows_what_moved_after_a_failed_save() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    filed_alone(&s, &mut phone, &["a"]).await;
    fill(&s, &mut phone).await;
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    phone.env.store = StoreHandle::inline(store.clone());
    store.fail_put_once(b"");
    let put = phone
        .put_record(&s.target("b"), &value(&["1"]), vec![])
        .await;
    assert!(put.is_err());
    let asked = [wanted(&s, &phone, "a")];
    let refused = phone.look_up(&asked).await;
    assert!(matches!(
        refused,
        Err(AppError::Refused(Refusal::NotNow(_)))
    ));
    assert_eq!(filed_values(&s, &phone, "a").await, [value(&["1"])]);
    assert_eq!(phone.filed_records(&items().name).await.unwrap().len(), 1);
    assert_eq!(left(&phone).await, 0);
    assert_eq!(in_full(&s, &phone, &["a"], 0).await, [false]);
    phone.receive(None).await.unwrap();
    assert_eq!(in_full(&s, &phone, &["a"], 0).await, [true]);
}

/// Whether `app` says that it has everything the files hold of each of these records, dated
/// `dated_ms`.
pub(super) async fn in_full(s: &Setup, app: &App, natural: &[&str], dated_ms: u64) -> Vec<bool> {
    let mut asked: Vec<_> = natural.iter().map(|n| wanted(s, app, n)).collect();
    for one in &mut asked {
        one.dated_ms = dated_ms;
    }
    let whole = app.filed_in_full(&asked).await.unwrap();
    asked.iter().map(|one| whole.contains(&one.key)).collect()
}

/// The device has everything of a record once it has each file that lists it. After each move, also
/// of another record, it says so again once it has read the index, and after a provider loss once
/// the indexes are joined.
#[tokio::test]
async fn test_history_says_what_the_device_has_in_full() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let mut files = Vec::new();
    // Both come back and move again: the tablet has its copy over the delete, or the delete alone.
    for (natural, reads) in [("a", true), ("b", true), ("a", true), ("b", false)] {
        let value = value(&["1"]);
        phone.receive(None).await.unwrap();
        let put = phone.put_record(&s.target(natural), &value, vec![]).await;
        put.unwrap();
        if reads {
            tablet.receive(None).await.unwrap();
        }
        let earlier = files.clone();
        files.push(move_record_after(&s, &mut phone, natural, &["1"], earlier).await);
        tablet.receive(None).await.unwrap();
        let known = in_full(&s, &tablet, &["a", "b"], 0).await;
        assert_eq!(known, [false, false], "{natural} {reads}");
        // This reads the files of that record, and lets go what the tablet kept of it.
        background(&s, &mut tablet).await;
        let known = in_full(&s, &tablet, &["a", "b", "c"], 0).await;
        assert_eq!(known, [true, files.len() > 1, false], "{natural} {reads}");
    }
    lose_service(&s, 1);
    follow_the_loss(&mut tablet).await;
    assert_eq!(in_full(&s, &tablet, &["a"], 0).await, [false]);
    fill(&s, &mut tablet).await;
    assert_eq!(in_full(&s, &tablet, &["a"], 0).await, [true]);
}

/// The tablet has read the file that the phone moved "a" to.
async fn with_a_read() -> (Setup, App, App, ListedFile) {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let (target, first) = (s.target("a"), value(&["1"]));
    phone.put_record(&target, &first, vec![]).await.unwrap();
    let file = move_record_after(&s, &mut phone, "a", &["1"], vec![]).await;
    tablet.receive(None).await.unwrap();
    fill(&s, &mut tablet).await;
    assert!(held(&s, &tablet, "a").await.is_none());
    assert_eq!(in_full(&s, &tablet, &["a"], 0).await, [true]);
    (s, phone, tablet, file)
}

/// "a" comes back with more, and the phone moves it to another file than `first`.
async fn move_again(s: &Setup, phone: &mut App, first: ListedFile) {
    let (target, more) = (s.target("a"), value(&["1", "2"]));
    phone.put_record(&target, &more, vec![]).await.unwrap();
    move_record_after(s, phone, "a", &["1", "2"], vec![first]).await;
}

/// The Dispatch has forgotten that delete, and `tablet` read the feed on: it holds nothing of "a"
/// and has the first file alone, and says so until it has the other one.
async fn assert_lacks_the_second_file(s: &Setup, tablet: &mut App) {
    assert!(held(s, tablet, "a").await.is_none());
    assert_eq!(filed_values(s, tablet, "a").await, [value(&["1"])]);
    assert_eq!(in_full(s, tablet, &["a"], 0).await, [false]);
    fill(s, tablet).await;
    assert_eq!(filed(s, tablet, "a").await.len(), 2);
    assert_eq!(in_full(s, tablet, &["a"], 0).await, [true]);
}

/// A device that finds the record gone ahead of the feed can't go by the index from before that.
#[tokio::test]
async fn test_history_says_nothing_in_full_of_a_record_found_gone_since_the_index() {
    let (s, mut phone, mut tablet, first) = with_a_read().await;
    move_again(&s, &mut phone, first).await;
    let target = s.target("a");
    let key = phone.record_key(&target).unwrap();
    s.w.dispatch.drop_record(&key).unwrap();
    tablet.read_record_fresh(&target).await.unwrap();
    assert_eq!(in_full(&s, &tablet, &["a"], 0).await, [false]);
    tablet.receive(None).await.unwrap();
    assert_lacks_the_second_file(&s, &mut tablet).await;
}

/// A device that was away for longer than the Dispatch keeps the feed goes on from a checkpoint and
/// a listing, which has no deleted record.
#[tokio::test]
async fn test_history_says_nothing_in_full_after_a_checkpoint_until_it_read_the_index() {
    let (s, mut phone, mut tablet, first) = with_a_read().await;
    move_again(&s, &mut phone, first).await;
    let key = phone.record_key(&s.target("a")).unwrap();
    s.w.dispatch.drop_record(&key).unwrap();
    s.w.dispatch.set_retention(Some(Retention {
        checkpoint_behind: 1,
        at_head: true,
        ..Retention::default()
    }));
    s.w.clock.advance_ms(31 * 24 * 60 * 60 * 1000);
    phone.receive(None).await.unwrap();
    phone.receive(None).await.unwrap();
    assert!(tablet.cursor().seq < s.w.dispatch.retained().1);
    tablet.receive(None).await.unwrap();
    assert!(tablet.chain_gap());
    // It lists what is live at the next read.
    tablet.receive(None).await.unwrap();
    assert_lacks_the_second_file(&s, &mut tablet).await;
}

/// So does one restored in place from a backup of before the record came back: the feed says only
/// that something was written and deleted.
#[tokio::test]
async fn test_history_says_nothing_in_full_after_a_restore_in_place_until_it_read_the_index() {
    let (s, mut phone, mut tablet, first) = with_a_read().await;
    let earlier = tablet.backup().await.unwrap();
    move_again(&s, &mut phone, first).await;
    tablet.receive(None).await.unwrap();
    let key = phone.record_key(&s.target("a")).unwrap();
    s.w.dispatch.drop_record(&key).unwrap();
    drop(tablet);
    let restored = App::restore(s.env(), s.protocol.clone(), World::config(), &earlier);
    let mut tablet = Box::pin(restored).await.unwrap();
    tablet.receive(None).await.unwrap();
    assert_lacks_the_second_file(&s, &mut tablet).await;
}

/// A lost part of the index may have listed a record of before the loss in another file too, and a
/// file that isn't there may show more of it.
#[tokio::test]
async fn test_history_says_nothing_in_full_that_a_lost_part_may_have_listed() {
    for lost in [0, 1] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let first = put_file(&s, &phone, &[("a", &["1"]), ("b", &["1"])]);
        let again = put_file(&s, &phone, &[("b", &["1", "2"])]);
        let files = [first, again];
        let root = put_index_after_a_loss(&s, &phone, &files, Some(5_000));
        spoil(&s, StoredKind::File, &files[lost].name, None);
        name_root(&mut phone, root).await;
        fill(&s, &mut phone).await;
        let both = ["a", "b"];
        assert_eq!(in_full(&s, &phone, &both, 4_999).await, [false, false]);
        assert_eq!(in_full(&s, &phone, &both, 5_000).await, [lost == 1, false]);
        assert_eq!(filed(&s, &phone, "b").await.len(), 1);
    }
}

/// What moved is read first: a write that the Dispatch refuses, of a record that would move, holds
/// none of it up.
#[tokio::test]
async fn test_history_fills_the_device_before_it_moves() {
    let (s, mut phone) = Box::pin(with_finished_records()).await;
    let mut tablet = joined(&s, "tablet").await;
    filed_alone(&s, &mut tablet, &["old"]).await;
    phone.receive(None).await.unwrap();
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::TooLarge,
        current: json!(null),
    });
    let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
    let homeserver = s.w.homeserver.as_ref();
    let (_, error) = failed_at(homeserver, &mut phone, &mut run).await;
    assert_eq!(error.code(), Some(ErrorCode::TooLarge));
    assert_eq!(filed_values(&s, &phone, "old").await, [value(&["1"])]);
    assert!(live_at_dispatch(&s, &phone, "r0"));
}

/// A record that came back and moved again has a value from each file, whether it changed or not.
/// One that is at the Dispatch besides keeps those of the files.
#[tokio::test]
async fn test_history_shows_a_record_that_came_back_from_each_file() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let target = s.target("a");
    let (first, second) = (value(&["1"]), value(&["1", "2"]));
    phone.put_record(&target, &first, vec![]).await.unwrap();
    let mut files = vec![move_record_after(&s, &mut phone, "a", &["1"], vec![]).await];
    tablet.receive(None).await.unwrap();
    fill(&s, &mut tablet).await;
    phone.put_record(&target, &second, vec![]).await.unwrap();
    tablet.receive(None).await.unwrap();
    assert!(held(&s, &tablet, "a").await.is_some());
    assert_eq!(filed_values(&s, &tablet, "a").await, vec![first.clone()]);
    let earlier = files.clone();
    files.push(move_record_after(&s, &mut phone, "a", &["1", "2"], earlier).await);
    tablet.receive(None).await.unwrap();
    fill(&s, &mut tablet).await;
    assert!(held(&s, &tablet, "a").await.is_none());
    let mut copies = filed(&s, &tablet, "a").await;
    copies.sort_by_key(|copy| copy.file != files[0].name);
    let names: Vec<_> = copies.iter().map(|copy| copy.file).collect();
    assert_eq!(names, [files[0].name, files[1].name]);
    let values: Vec<_> = copies.into_iter().map(|copy| copy.value).collect();
    assert_eq!(values, [first, second]);
}

/// A file that isn't there, has other bytes or can't be read yet is asked for once, and the run
/// goes on with the next. What it holds is lacking until the app gets it.
#[tokio::test]
async fn test_history_asks_once_for_a_file_that_cant_be_read() {
    for case in ["gone", "changed", "closed"] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut file = put_file(&s, &phone, &[("a", &["1"])]);
        let path = StoredKind::File.path(FOLDER, &file.name);
        let stored = s.w.homeserver.file(s.w.alice.public(), &path).unwrap();
        match case {
            "gone" => spoil(&s, StoredKind::File, &file.name, None),
            "changed" => spoil(&s, StoredKind::File, &file.name, Some(b"{}")),
            _ => {
                let json = stored_json(&s, &phone, StoredKind::File, &file.name);
                let json = serde_json::to_vec(&json).unwrap();
                let name = put_closed(&s, &phone, StoredKind::File, &json);
                let key = phone.record_key(&s.target("a")).unwrap();
                file = ListedFile::new(name, &[key]).unwrap();
            }
        }
        let other = put_file(&s, &phone, &[("b", &["1"])]);
        let root = put_index(&s, &phone, &[other, file.clone()]);
        name_root(&mut phone, root).await;
        // The root, its page and the two files.
        for tasks in [4, 0] {
            assert_eq!(fill(&s, &mut phone).await, tasks, "{case}");
            assert!(filed(&s, &phone, "a").await.is_empty(), "{case}");
            assert_eq!(filed(&s, &phone, "b").await.len(), 1, "{case}");
            assert_eq!(left(&phone).await, 1, "{case}");
        }
        if case == "closed" {
            phone.state.scope_keys.keys.extend(next_key(&s).keys);
        } else {
            spoil(&s, StoredKind::File, &file.name, Some(&stored));
            phone = restarted(&s, phone).await;
        }
        assert_eq!(fill(&s, &mut phone).await, 1, "{case}");
        assert_eq!(filed(&s, &phone, "a").await.len(), 1, "{case}");
        assert_eq!(left(&phone).await, 0, "{case}");
    }
}

/// What the device keeps of a file answers a look-up without the Homeserver. For a record in
/// another file besides it says nothing alone.
#[tokio::test]
async fn test_history_looks_up_from_the_device_what_it_keeps() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"]), ("b", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&first));
    name_root(&mut phone, root).await;
    fill(&s, &mut phone).await;
    s.w.homeserver.set_down(true);
    let asked = ["a", "b"].map(|natural| wanted(&s, &phone, natural));
    assert!(phone.look_up(&asked).await.unwrap().is_local());
    let found = [value(&["1"])].to_vec();
    let both = [Found::Values(found.clone()), Found::Values(found.clone())];
    assert_eq!(look_up(&s, &phone, &["a", "b"]).await, both);
    // A row of another history says nothing of this one.
    let (rest, kept) = phone.reader().scan_raw("histr/").await.unwrap().remove(0);
    let mut other: Value = serde_json::from_slice(&kept).unwrap();
    other["d"]["history"] = json!(b64(&[1; 32]));
    for (row, is_local) in [(serde_json::to_vec(&other).unwrap(), false), (kept, true)] {
        let mut tx = phone.tx().unwrap();
        tx.put_raw(&format!("histr/{rest}"), row).unwrap();
        phone.commit(tx).await.unwrap();
        assert_eq!(phone.look_up(&asked).await.unwrap().is_local(), is_local);
    }
    s.w.homeserver.set_down(false);
    let second = put_file(&s, &phone, &[("a", &["1", "2"])]);
    let root = put_index(&s, &phone, &[first, second.clone()]);
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let two = vec![value(&["1"]), value(&["1", "2"])];
    let found_two = [Found::Values(two), Found::Values(found.clone())];
    assert_eq!(look_up(&s, &phone, &["a", "b"]).await, found_two);
    spoil(&s, StoredKind::File, &second.name, None);
    let lost = Found::CantTell {
        later: false,
        values: found,
    };
    assert_eq!(look_up(&s, &phone, &["a"]).await, [lost]);
}

/// A file can name any collection. The device shows its record only in one whose history that file
/// belongs to.
#[tokio::test]
async fn test_history_shows_no_record_of_a_collection_with_another_history() {
    let s = with_history();
    let policy = history().collection.policy;
    let [closed, other] =
        ["sample.closed", "sample.others"].map(|n| Collection::new(n, policy.clone()));
    let mut collections = vec![items(), closed.clone(), history().collection];
    *s.protocol.collections.lock().unwrap() = Some(collections.clone());
    let mut phone = joined(&s, "phone").await;
    let mut file = HistoryFile::default();
    for (natural, collection) in [("a", &items().name), ("b", &closed.name)] {
        let key = phone.record_key(&s.target(natural)).unwrap();
        file.add(collection, key, &value(&["1"])).unwrap();
    }
    let name = put_stored(&s, &phone, StoredKind::File, &file.to_json().unwrap());
    let root = put_index(&s, &phone, &[file.listed(name).unwrap()]);
    name_root(&mut phone, root).await;
    fill(&s, &mut phone).await;
    assert_eq!(rows(&phone).await, 3);
    // This one has no history.
    assert_eq!(phone.filed_records(&closed.name).await.unwrap(), []);
    let shown = phone.filed_records(&items().name).await.unwrap();
    assert_eq!(shown.len(), 1);
    assert_eq!(in_full(&s, &phone, &["a", "b"], 0).await, [true, false]);
    // The index lists "b" for a record of the first one, of which the file says nothing.
    let cant_tell = Found::CantTell {
        later: false,
        values: vec![],
    };
    assert_eq!(look_up(&s, &phone, &["b"]).await, [cant_tell]);
    // From now on its history is another one.
    collections.push(other.clone());
    *s.protocol.collections.lock().unwrap() = Some(collections);
    *s.protocol.history_record.lock().unwrap() = Some(other);
    assert_eq!(phone.filed_records(&items().name).await.unwrap(), []);
}

/// A restored app can have a mark, and what the protocol keeps beside a record, of one that moved
/// since and that it holds nothing of. Both go once the device has what the file says of it. They
/// stay where the mark has more than that, where the app holds the record, and where it found the
/// record gone later than it knows the index, since it can't tell yet what became of it.
#[tokio::test]
async fn test_history_lets_go_what_a_backup_brought_back_of_a_moved_record() {
    for case in ["filed", "more seen", "live", "gone later"] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        filed_alone(&s, &mut phone, &["a"]).await;
        let mut late = joined(&s, "late").await;
        let target = s.target("a");
        match case {
            "live" => {
                let live = value(&["1"]);
                phone.put_record(&target, &live, vec![]).await.unwrap();
                late.receive(None).await.unwrap();
            }
            "gone later" => {
                let other = s.target("b");
                let live = value(&["1"]);
                phone.put_record(&other, &live, vec![]).await.unwrap();
                late.read_record_fresh(&target).await.unwrap();
            }
            _ => {}
        }
        let key = late.record_key(&target).unwrap();
        let kept = LocalWrite::Put {
            key: kept_beside(&key),
            value: b"kept".to_vec(),
        };
        late.protocol_commit("sample", &[kept]).await.unwrap();
        let seen: &[&str] = if case == "more seen" {
            &["1", "2"]
        } else {
            &["1"]
        };
        let mark = SeenMark { mark: value(seen) };
        let mut tx = late.tx().unwrap();
        tx.put(&seen_key(&key), &mark).unwrap();
        late.commit(tx).await.unwrap();
        fill(&s, &mut late).await;
        assert_eq!(filed(&s, &late, "a").await.len(), 1, "{case}");
        let goes = case == "filed";
        let mark = late.record_seen(&key).await.unwrap();
        assert_eq!(mark.is_none(), goes, "{case}");
        let kept = late.protocol_get("sample", &kept_beside(&key)).await;
        assert_eq!(kept.unwrap().is_none(), goes, "{case}");
    }
}

/// A restore in place leaves the values, and one on a new device has none: they are in no backup.
/// There the app reads the files again.
#[tokio::test]
async fn test_history_values_stay_over_a_restore_in_place_and_are_in_no_backup() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let earlier = phone.backup().await.unwrap();
    filed_alone(&s, &mut phone, &["a", "b"]).await;
    fill(&s, &mut phone).await;
    let backup = phone.backup().await.unwrap();
    drop(phone);
    let restored = App::restore(s.env(), s.protocol.clone(), World::config(), &earlier);
    let mut phone = Box::pin(restored).await.unwrap();
    assert_eq!(rows(&phone).await, 4);
    phone.receive(None).await.unwrap();
    assert_eq!(fill(&s, &mut phone).await, 0);
    assert_eq!(filed(&s, &phone, "a").await.len(), 1);
    drop(phone);
    let env = s.env_on(Arc::new(MemoryStore::new()));
    let restored = App::restore(env, s.protocol.clone(), World::config(), &backup);
    let mut new = Box::pin(restored).await.unwrap();
    assert_eq!(rows(&new).await, 0);
    assert_eq!(left(&new).await, 1);
    new.receive(None).await.unwrap();
    // The root, its page and the two files.
    assert_eq!(fill(&s, &mut new).await, 4);
    assert_eq!((rows(&new).await, left(&new).await), (4, 0));
}

/// The values are no copies of records: after a provider loss the app uploads none of them, and
/// shows them as before.
#[tokio::test]
async fn test_history_uploads_no_value_after_a_provider_loss() {
    let (s, mut phone) = Box::pin(with_finished_records()).await;
    move_all(&s, &mut phone).await;
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    move_all(&s, &mut phone).await;
    for (at, natural) in RECORDS.iter().enumerate() {
        assert_eq!(live_at_dispatch(&s, &phone, natural), at >= 8, "{natural}");
    }
    assert_eq!(assert_all_shown(&s, &phone).await, 8);
}

/// A loss whose steps are done still owes the listing, which the next read makes. Until then a run
/// asks for nothing and moves nothing, and what moved before shows as it did. After it the same
/// records move.
#[tokio::test]
async fn test_history_move_waits_for_the_listing_a_loss_owes() {
    let (s, mut phone) = Box::pin(with_finished_records()).await;
    lose_service(&s, 1);
    phone.refresh_identity().await.unwrap();
    assert!(phone.receive(None).await.unwrap().more);
    let loss = phone.recovery_info().await.unwrap().unwrap();
    assert!(loss.steps_done);
    assert!(phone.listing_owed().await.unwrap());
    // What the loss brought back has no date but this one.
    s.w.clock.set_ms(loss.loss.uncertain_until_ms + MOVE_AFTER);
    let asked = s.log().len();
    assert_eq!(move_all(&s, &mut phone).await, 0);
    assert_eq!(s.log().len(), asked);
    assert_eq!(paths(&s, StoredKind::File), Vec::<String>::new());
    assert_eq!(assert_all_shown(&s, &phone).await, 0);

    assert!(!phone.receive(None).await.unwrap().more);
    move_all(&s, &mut phone).await;
    assert_eq!(assert_all_shown(&s, &phone).await, 8);
    assert_eq!(left(&phone).await, 0);

    // The same with records that moved before the loss.
    lose_service(&s, 2);
    phone.refresh_identity().await.unwrap();
    phone.receive(None).await.unwrap();
    assert!(phone.listing_owed().await.unwrap());
    assert_eq!(move_all(&s, &mut phone).await, 0);
    assert_eq!(assert_all_shown(&s, &phone).await, 8);
    let files = paths(&s, StoredKind::File);
    phone.receive(None).await.unwrap();
    move_all(&s, &mut phone).await;
    assert_eq!(assert_all_shown(&s, &phone).await, 8);
    assert_eq!(paths(&s, StoredKind::File), files);
}

#[tokio::test]
async fn test_history_values_go_when_the_app_leaves() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    filed_alone(&s, &mut phone, &["a"]).await;
    fill(&s, &mut phone).await;
    assert_eq!(rows(&phone).await, 2);
    let confirmed = LeaveMode::Immediate(UserConfirmed::new());
    phone.leave(confirmed).await.unwrap();
    assert_eq!(rows(&phone).await, 0);
}

/// A restore in place that stops leaves the damaged row where the device still counts as having all
/// of a file, so that the next one finds it.
#[tokio::test]
async fn test_history_counts_no_file_as_whole_without_a_damaged_row() {
    let mut has_stopped = [false; 2];
    for commit in 1.. {
        let mut are_done = 0;
        for (at, fault) in [
            StoreFault::StopBefore(commit),
            StoreFault::StopAfter(commit),
        ]
        .into_iter()
        .enumerate()
        {
            let s = with_history();
            let mut phone = joined(&s, "phone").await;
            let backup = phone.backup().await.unwrap();
            filed_alone(&s, &mut phone, &["a", "b"]).await;
            fill(&s, &mut phone).await;
            let (rest, _) = phone.reader().scan_raw("histr/").await.unwrap().remove(0);
            let mut tx = phone.tx().unwrap();
            let damaged = b"not a value".to_vec();
            tx.put_raw(&format!("histr/{rest}"), damaged.clone())
                .unwrap();
            phone.commit(tx).await.unwrap();
            let reader = phone.reader();
            drop(phone);
            let store = Arc::new(FaultStore::new(s.w.store.clone(), fault));
            let env = s.env_on(store.clone());
            let restored = App::restore(env, s.protocol.clone(), World::config(), &backup);
            let is_restored = Box::pin(restored).await.is_ok();
            assert!(is_restored || store.stopped());
            are_done += usize::from(!store.stopped());
            let is_damaged = |rows: Vec<(String, Vec<u8>)>| rows.iter().any(|(_, v)| *v == damaged);
            let is_damaged = is_damaged(reader.scan_raw("histr/").await.unwrap());
            let files: Vec<(String, Value)> = reader.scan("histf/").await.unwrap();
            assert_eq!(files.len(), 2);
            assert!(files.iter().all(|(_, row)| row["whole"] == is_damaged));
            has_stopped[at] |= store.stopped() && is_damaged != (at == 1);
        }
        if are_done == 2 {
            break;
        }
    }
    assert_eq!(has_stopped, [true; 2]);
}

/// A row that the device can't read goes with a restore in place, and the app reads the files
/// again that it may have lost something of. Another restore from the same backup then has nothing
/// to do.
#[tokio::test]
async fn test_history_reads_the_files_again_after_a_damaged_row() {
    // A damaged row of a value may not tell its file, so with it all of them are read again.
    for (prefix, is_name, tasks) in [
        ("histr/", false, 2),
        ("histr/", true, 2),
        ("histf/", false, 1),
        ("histf/", true, 0),
        ("histp/", true, 0),
    ] {
        let case = format!("{prefix}, its name: {is_name}");
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let backup = phone.backup().await.unwrap();
        filed_alone(&s, &mut phone, &["a", "b"]).await;
        fill(&s, &mut phone).await;
        let (rest, row) = phone.reader().scan_raw(prefix).await.unwrap().remove(0);
        let (rest, row) = if is_name {
            (rest.replacen('/', "/x/", 1), row)
        } else {
            (rest, b"not a value".to_vec())
        };
        let mut tx = phone.tx().unwrap();
        tx.put_raw(&format!("{prefix}{rest}"), row).unwrap();
        phone.commit(tx).await.unwrap();
        for already in [false, true] {
            drop(phone);
            let restored = App::restore(s.env(), s.protocol.clone(), World::config(), &backup);
            phone = Box::pin(restored).await.unwrap();
            assert_eq!(phone.already_restored(), already, "{case}");
        }
        phone.receive(None).await.unwrap();
        assert_eq!(fill(&s, &mut phone).await, tasks, "{case}");
        for natural in ["a", "b"] {
            let values = filed_values(&s, &phone, natural).await;
            assert_eq!(values, [value(&["1"])], "{case}");
        }
        assert_eq!(left(&phone).await, 0, "{case}");
    }
}
