//! The records of one history file leave the Dispatch, and their copies the device, in short calls
//! (Dispatch spec 10.4): one batch of deletes in each, and the copies of one file. The app's other
//! calls come in between.

use super::copies::error_of;
use super::filed::{filed_values, in_full};
#[cfg(feature = "tokio")]
use super::interrupted::joined_on;
use super::interrupted::{SMALL, assert_settled, move_small, put_small, small, small_run};
use super::moving::{
    RECORDS, assert_no_left_overs, found_by, held, live_at_dispatch, move_all, put_value,
    with_finished_records,
};
use super::*;
use crate::app::state::PROTOCOL_PREFIX;
#[cfg(feature = "tokio")]
use crate::app::tests::undecided::Asked;

/// The last record of the file of [`SMALL`], which goes in the last batch.
const LAST: &str = SMALL[15];

/// How many of [`SMALL`] are at the Dispatch.
fn left(s: &Setup, app: &App) -> usize {
    let live = SMALL.iter().filter(|n| live_at_dispatch(s, app, n));
    live.count()
}

/// Go on with `run`, which moves [`SMALL`], to the task after so many `batches` of deletes.
async fn after_batches(
    s: &Setup,
    app: &mut App,
    run: &mut HistoryRun,
    batches: usize,
) -> HistoryTask {
    let mut sent = 0;
    loop {
        let before = left(s, app);
        let task = app.next_history_task(run).await.unwrap().unwrap();
        sent += usize::from(left(s, app) < before);
        if sent == batches {
            return task;
        }
        let answer = task.run(s.w.homeserver.as_ref()).await;
        app.finish_history_task(run, answer).await.unwrap();
    }
}

/// One call deletes one batch at most, the first one with the write of the history record. The
/// task after it asks the Homeserver nothing, so that it doesn't matter whether that answers.
#[tokio::test]
async fn test_history_deletes_one_batch_in_each_call() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    Box::pin(put_small(&s, &mut phone)).await;
    let mut run = small_run(&s, &phone).await;
    let mut batches = Vec::new();
    let mut before = left(&s, &phone);
    while let Some(task) = phone.next_history_task(&mut run).await.unwrap() {
        let now = left(&s, &phone);
        if now < before {
            batches.push(before - now);
        }
        s.w.homeserver.set_down(now < before);
        let answer = task.run(s.w.homeserver.as_ref()).await;
        s.w.homeserver.set_down(false);
        phone.finish_history_task(&mut run, answer).await.unwrap();
        before = now;
    }
    assert_eq!(batches, [7, 8, 1]);
    assert_no_left_overs(&s, 1);
    assert_settled(&phone, "the end").await;
}

/// A record that is written between two batches, by the app itself or by another one, stays with
/// that write, whether or not the app heard of it: each delete goes over the version in the file.
/// The others go, and the device still has the value that the file has of it.
#[tokio::test]
async fn test_history_record_written_between_batches_stays() {
    for batches in [1, 2] {
        for by in ["the app", "another app", "another app, heard"] {
            let what = format!("{by} after {batches}");
            let s = with_history();
            let mut phone = joined(&s, "phone").await;
            let mut tablet = joined(&s, "tablet").await;
            Box::pin(put_small(&s, &mut phone)).await;
            tablet.receive(None).await.unwrap();
            let mut run = small_run(&s, &phone).await;
            let task = after_batches(&s, &mut phone, &mut run, batches).await;
            assert!(live_at_dispatch(&s, &phone, LAST), "{what}");
            let later = value(&[LAST, &"x".repeat(16_000), "later"]);
            let is_own = by == "the app";
            let writer = if is_own { &mut phone } else { &mut tablet };
            let written = writer.put_record(&s.target(LAST), &later, vec![]).await;
            written.unwrap();
            if by == "another app, heard" {
                phone.receive(None).await.unwrap();
            }
            let answer = task.run(s.w.homeserver.as_ref()).await;
            phone.finish_history_task(&mut run, answer).await.unwrap();
            finish(&s, &mut phone, &mut run).await;
            phone.receive(None).await.unwrap();
            for natural in SMALL {
                let stays = [LAST, SMALL[16]].contains(&natural);
                let live = live_at_dispatch(&s, &phone, natural);
                assert_eq!(live, stays, "{what}: {natural}");
            }
            let mut other = joined(&s, "other").await;
            background(&s, &mut other).await;
            for app in [&phone, &other] {
                let record = held(&s, app, LAST).await.unwrap();
                assert!(!record.deleted && !record.divergent, "{what}");
                assert_eq!(record.content.value(), Some(later.as_slice()), "{what}");
            }
            let key = phone.record_key(&s.target(LAST)).unwrap();
            let filed = phone.filed_record(&items().name, &key).await.unwrap();
            let filed: Vec<_> = filed.into_iter().map(|copy| copy.value).collect();
            assert_eq!(filed, [small(LAST)], "{what}");
            assert_no_left_overs(&s, 1);
            assert_settled(&phone, &what).await;
        }
    }
}

/// An app that the user removes between two batches deletes nothing more, whether or not it knows
/// yet. The records it left are at the Dispatch, and another app ends the move with the same file.
#[tokio::test]
async fn test_history_app_removed_between_batches_deletes_nothing_more() {
    for batches in [1, 2] {
        for knows in [false, true] {
            let what = format!("after {batches}, knows: {knows}");
            let s = with_history();
            let mut phone = joined(&s, "phone").await;
            let mut tablet = joined(&s, "tablet").await;
            Box::pin(put_small(&s, &mut phone)).await;
            tablet.receive(None).await.unwrap();
            let mut run = small_run(&s, &phone).await;
            let task = after_batches(&s, &mut phone, &mut run, batches).await;
            let before = left(&s, &phone);
            assert_eq!(before, [10, 2][batches - 1], "{what}");
            let (me, now) = (phone.app_id(), s.w.clock.now_ms());
            s.w.dispatch.revoke(me).unwrap();
            s.w.next_doc(|body| {
                body.apps.retain(|app| app.app_id != me);
                body.removed.push(RemovedApp {
                    app_id: me,
                    distrust_from: now + 1,
                })
            });
            if knows {
                phone.refresh_identity().await.unwrap();
            }
            let asked = s.router.log().len();
            // The run ends, with the refusal where the app didn't know.
            let mut next = Some(task);
            while let Some(task) = next.take() {
                let answer = task.run(s.w.homeserver.as_ref()).await;
                if phone.finish_history_task(&mut run, answer).await.is_ok() {
                    next = phone.next_history_task(&mut run).await.unwrap_or_default();
                }
            }
            assert_eq!(left(&s, &phone), before, "{what}");
            assert!(!knows || s.router.log().len() == asked, "{what}");
            tablet.receive(None).await.unwrap();
            found_by(&s, &mut tablet, &SMALL, small).await;
            Box::pin(move_small(&s, &mut tablet)).await;
            let mut other = joined(&s, "other").await;
            let filed = found_by(&s, &mut other, &SMALL, small).await;
            assert_eq!(filed.len(), 16, "{what}");
            assert_no_left_overs(&s, 1);
            assert_settled(&tablet, &what).await;
        }
    }
}

/// The key of the row that lists the record as one the app keeps something of after its delete.
fn care_row(s: &Setup, app: &App, natural: &str) -> String {
    let collection = b64(&app.collection_id(&items().name));
    let key = app.record_key(&s.target(natural)).unwrap();
    format!("rcare/{collection}/{}", b64(&key))
}

/// A call dropped right after the Dispatch took its batch loses nothing, before the app saved that
/// and before it let the copies go. The same run or the next one goes on.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn test_history_moves_on_after_a_call_dropped_behind_a_batch() {
    // The first record of each batch, with how many records stay behind it.
    for (batches, first, stay) in [(0, SMALL[0], 10), (1, SMALL[7], 2), (2, LAST, 1)] {
        for (is_saved, goes_on) in [(false, false), (false, true), (true, false), (true, true)] {
            let what = format!("batch of {first}, saved: {is_saved}, same run: {goes_on}");
            let s = with_history();
            let store = Arc::new(Asked::default());
            let mut phone = joined_on(&s, "phone", &store).await;
            Box::pin(put_small(&s, &mut phone)).await;
            let mut run = small_run(&s, &phone).await;
            // The first batch comes once the file and its index are written.
            let tasks = if batches == 0 { 2 } else { 1 };
            let mut task = Some(after_batches(&s, &mut phone, &mut run, batches).await);
            for at in 1..=tasks {
                let task = match task.take() {
                    Some(task) => task,
                    None => phone.next_history_task(&mut run).await.unwrap().unwrap(),
                };
                let answer = task.run(s.w.homeserver.as_ref()).await;
                phone.finish_history_task(&mut run, answer).await.unwrap();
                assert!(left(&s, &phone) > stay, "{what}: {at}");
            }
            // The row is read as the app saves the delete, and again as it lets the copy go.
            let row = care_row(&s, &phone, first);
            let next = async {
                let next = phone.next_history_task(&mut run).await;
                next.map(|task| task.is_some())
            };
            store.drop_at(row, usize::from(is_saved), next).await;
            assert_eq!(left(&s, &phone), stay, "{what}");
            let copy = held(&s, &phone, first).await.unwrap();
            assert_eq!(copy.content == RecordContent::Deleted, is_saved, "{what}");

            if goes_on {
                finish(&s, &mut phone, &mut run).await;
            }
            drop(run);
            phone.receive(None).await.unwrap();
            Box::pin(move_small(&s, &mut phone)).await;
            for natural in &SMALL[..16] {
                assert_eq!(held(&s, &phone, natural).await, None, "{what}: {natural}");
            }
            let mut other = joined(&s, "other").await;
            let filed = found_by(&s, &mut other, &SMALL, small).await;
            assert_eq!(filed.len(), 16, "{what}");
            assert_no_left_overs(&s, 1);
            assert_settled(&phone, &what).await;
        }
    }
}

/// How many of `records` the app keeps a copy of over their delete.
async fn copies(s: &Setup, app: &App, records: &[&str]) -> usize {
    let mut copies = 0;
    for natural in records {
        let held = held(s, app, natural).await;
        let is_copy = held.is_some_and(|held| held.deleted && held.content.value().is_some());
        copies += usize::from(is_copy);
    }
    copies
}

/// The copies of one file go in one commit, with what the protocol keeps beside each. A call that
/// is dropped before that changes nothing on the device, and the next step does the whole file
/// again. In that commit the protocol is told of each record once.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn test_history_lets_the_copies_of_a_file_go_in_one_commit() {
    let s = with_history();
    let store = Arc::new(Asked::default());
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined_on(&s, "tablet", &store).await;
    Box::pin(put_small(&s, &mut phone)).await;
    tablet.receive(None).await.unwrap();
    let keys = SMALL.map(|natural| tablet.record_key(&s.target(natural)).unwrap());
    let writes = keys.map(|key| LocalWrite::Put {
        key: kept_beside(&key),
        value: b"kept".to_vec(),
    });
    tablet.protocol_commit("sample", &writes).await.unwrap();
    Box::pin(move_small(&s, &mut phone)).await;
    tablet.receive(None).await.unwrap();

    let mut run = HistoryRun::reading();
    // The root and its page.
    for _ in 0..2 {
        let task = tablet.next_history_task(&mut run).await.unwrap().unwrap();
        let answer = task.run(s.w.homeserver.as_ref()).await;
        tablet.finish_history_task(&mut run, answer).await.unwrap();
    }
    let mut filed = keys[..16].to_vec();
    filed.sort_unstable();
    let last = SMALL[..16].iter().map(|n| care_row(&s, &tablet, n)).max();
    for (dropped, stay) in [(true, 16), (false, 0)] {
        s.protocol.told_let_go.lock().unwrap().clear();
        let task = tablet.next_history_task(&mut run).await.unwrap().unwrap();
        let answer = task.run(s.w.homeserver.as_ref()).await;
        let taken = tablet.finish_history_task(&mut run, answer);
        if dropped {
            store.drop_at(last.clone().unwrap(), 0, taken).await;
        } else {
            taken.await.unwrap();
        }
        let told = s.protocol.told_let_go.lock().unwrap().clone();
        let mut told: Vec<_> = told.into_iter().map(|(key, _)| key).collect();
        told.sort_unstable();
        assert_eq!(told, filed, "dropped: {dropped}");
        assert_eq!(
            copies(&s, &tablet, &SMALL).await,
            stay,
            "dropped: {dropped}"
        );
        let mut beside = 0;
        for key in &keys {
            let kept = tablet.protocol_get("sample", &kept_beside(key)).await;
            beside += usize::from(kept.unwrap().is_some());
        }
        // The record that didn't move keeps its own.
        assert_eq!(beside, stay + 1, "dropped: {dropped}");
    }
    assert!(tablet.next_history_task(&mut run).await.unwrap().is_none());
    assert_settled(&tablet, "the end").await;
}

/// The protocol writes 3 MiB for each record it lets go, which is more than one commit takes for a
/// whole file. The copies then go one by one, each with what the protocol keeps beside it.
#[tokio::test]
async fn test_history_lets_copies_go_one_by_one_where_one_commit_cant_take_them() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    Box::pin(put_small(&s, &mut phone)).await;
    tablet.receive(None).await.unwrap();
    let beside = SMALL.map(|n| kept_beside(&tablet.record_key(&s.target(n)).unwrap()));
    let writes = beside.clone().map(|key| LocalWrite::Put {
        key,
        value: b"kept".to_vec(),
    });
    tablet.protocol_commit("sample", &writes).await.unwrap();
    Box::pin(move_small(&s, &mut phone)).await;
    tablet.receive(None).await.unwrap();
    assert_eq!(copies(&s, &tablet, &SMALL).await, 16);

    s.protocol.told_let_go.lock().unwrap().clear();
    s.protocol.list_bytes.store(3 << 20, SeqCst);
    background(&s, &mut tablet).await;
    // Some of them twice: first for the commit that didn't fit.
    assert!(s.protocol.told_let_go.lock().unwrap().len() > 16);
    assert_eq!(copies(&s, &tablet, &SMALL).await, 0);
    for (at, key) in beside.iter().enumerate() {
        let kept = tablet.protocol_get("sample", key).await.unwrap();
        // The last record didn't move.
        assert_eq!(kept.is_some(), at == 16, "{at}");
    }
    assert_settled(&tablet, "the end").await;
}

/// The commit that takes the copies of a file can also be refused as it is made. They go one by one
/// then too, and right after that call, with no other before, the app says what became of them.
#[tokio::test]
async fn test_history_lets_copies_go_one_by_one_after_a_refused_commit() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let (mut tablet, store) = join_with_faults(&s).await;
    Box::pin(put_small(&s, &mut phone)).await;
    tablet.receive(None).await.unwrap();
    let writes = SMALL.map(|natural| LocalWrite::Put {
        key: kept_beside(&tablet.record_key(&s.target(natural)).unwrap()),
        value: b"kept".to_vec(),
    });
    tablet.protocol_commit("sample", &writes).await.unwrap();
    Box::pin(move_small(&s, &mut phone)).await;
    tablet.receive(None).await.unwrap();
    assert_eq!(copies(&s, &tablet, &SMALL).await, 16);

    let mut run = HistoryRun::reading();
    // The root and its page.
    for _ in 0..2 {
        let task = tablet.next_history_task(&mut run).await.unwrap().unwrap();
        let answer = task.run(s.w.homeserver.as_ref()).await;
        tablet.finish_history_task(&mut run, answer).await.unwrap();
    }
    let task = tablet.next_history_task(&mut run).await.unwrap().unwrap();
    let answer = task.run(s.w.homeserver.as_ref()).await;
    // The protocol writes something for each record it lets go, so the refusal meets the commit
    // that lets all of them go.
    s.protocol.told_let_go.lock().unwrap().clear();
    s.protocol.list_bytes.store(1, SeqCst);
    let cap = crate::store::MAX_BATCH_BYTES;
    let refused = StoreError::TooLarge { size: cap + 1, cap };
    store.fail_put_once_with(PROTOCOL_PREFIX, refused);
    tablet.finish_history_task(&mut run, answer).await.unwrap();
    // Each of the 16 twice: first for the commit that was refused.
    assert_eq!(s.protocol.told_let_go.lock().unwrap().len(), 32);
    assert_eq!(copies(&s, &tablet, &SMALL).await, 0);
    for natural in &SMALL[..16] {
        let answer = moved(&s, &tablet, natural).await;
        assert!(matches!(answer, Moved::Listed(_)), "{natural}: {answer:?}");
    }
    let whole = in_full(&s, &tablet, &SMALL[..16], 0).await;
    assert_eq!(whole, [true; 16]);
    assert!(tablet.next_history_task(&mut run).await.unwrap().is_none());
    assert_settled(&tablet, "the end").await;
}

/// The protocol writes more for one record than it may, and nothing for the others of the file. Then
/// none of them goes, though the others come first and would fit.
#[tokio::test]
async fn test_history_lets_no_copy_go_where_the_protocol_writes_too_much_for_one() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    Box::pin(put_small(&s, &mut phone)).await;
    tablet.receive(None).await.unwrap();
    // The app goes through its copies in the order of these rows.
    let last = SMALL[..16].iter().max_by_key(|n| care_row(&s, &tablet, n));
    let beside = kept_beside(&tablet.record_key(&s.target(last.unwrap())).unwrap());
    let write = LocalWrite::Put {
        key: beside.clone(),
        value: b"kept".to_vec(),
    };
    tablet.protocol_commit("sample", &[write]).await.unwrap();
    Box::pin(move_small(&s, &mut phone)).await;
    tablet.receive(None).await.unwrap();

    s.protocol.large_receipt.store(true, SeqCst);
    let error = error_of(&s, &mut tablet, HistoryRun::reading()).await;
    s.protocol.large_receipt.store(false, SeqCst);
    assert!(matches!(error, AppError::Store(_)), "{error:?}");
    assert_eq!(copies(&s, &tablet, &SMALL).await, 16);
    let kept = tablet.protocol_get("sample", &beside).await.unwrap();
    assert_eq!(kept, Some(b"kept".to_vec()));
    background(&s, &mut tablet).await;
    assert_eq!(copies(&s, &tablet, &SMALL).await, 0);
}

/// No call has the copies of more than one file to let go.
#[tokio::test]
async fn test_history_lets_the_copies_of_one_file_go_in_each_step() {
    let (s, mut phone) = Box::pin(with_finished_records()).await;
    let mut tablet = joined(&s, "tablet").await;
    tablet.list_collection(&items()).await.unwrap();
    move_all(&s, &mut phone).await;
    tablet.receive(None).await.unwrap();
    let mut before = copies(&s, &tablet, &RECORDS).await;
    let mut run = HistoryRun::reading();
    let mut went = Vec::new();
    while let Some(task) = tablet.next_history_task(&mut run).await.unwrap() {
        let answer = task.run(s.w.homeserver.as_ref()).await;
        tablet.finish_history_task(&mut run, answer).await.unwrap();
        let now = copies(&s, &tablet, &RECORDS).await;
        went.extend((now < before).then_some(before - now));
        before = now;
    }
    assert_eq!((went, before), (vec![4, 4], 0));
}

/// A record that moved twice is in two files. What the app keeps of it goes once both are read,
/// also where the one with another record comes first: the device then has all there is of it.
#[tokio::test]
async fn test_history_lets_a_copy_go_once_all_its_files_are_read() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    for natural in ["a", "b"] {
        put_value(&s, &mut phone, natural, &value(&["1"])).await;
    }
    tablet.receive(None).await.unwrap();
    // The app goes through what it keeps in the order of these rows.
    let mut records = ["a", "b"];
    records.sort_by_key(|natural| care_row(&s, &tablet, natural));
    let [once, twice] = records;
    let one: &[&str] = &["1"];
    let files = [
        put_file(&s, &phone, &[(once, one), (twice, one)]),
        put_file(&s, &phone, &[(twice, one)]),
    ];
    let root = put_index(&s, &phone, &files);
    name_root(&mut phone, root).await;
    for natural in records {
        delete_as_moved(&s, &mut phone, natural).await;
    }
    tablet.receive(None).await.unwrap();
    assert_eq!(copies(&s, &tablet, &records).await, 2);
    background(&s, &mut tablet).await;
    assert_eq!(copies(&s, &tablet, &records).await, 0);
    assert_eq!(in_full(&s, &tablet, &records, 0).await, [true, true]);
}

/// A record can be in more files than one task reads. Several tasks read them then, and the copy
/// goes once the device has all there is of the record. Any file that accounts for the copy lets
/// it go, also one of those read first, and those that lack it or aren't there don't hold it up.
#[tokio::test]
async fn test_history_lets_a_copy_go_after_more_files_than_one_task_reads() {
    // Which of the files account for the copy, and how many files each task reads.
    let cases = [
        ("each", 0..20, [8, 8, 8]),
        ("the first", 0..1, [8, 8, 5]),
        ("the last", 19..20, [8, 8, 4]),
        ("none", 0..0, [8, 8, 4]),
    ];
    for (which, accounts, reads) in cases {
        for lost in [0, 6] {
            let what = format!("{which} accounts for it, {lost} lost");
            let s = with_history();
            let mut phone = joined(&s, "phone").await;
            let mut tablet = joined(&s, "tablet").await;
            put_value(&s, &mut phone, "a", &value(&["1"])).await;
            tablet.receive(None).await.unwrap();
            let files: Vec<_> = (0..20)
                .map(|at| {
                    let held: &[&str] = if accounts.contains(&at) {
                        &["1"]
                    } else {
                        &["0"]
                    };
                    put_file(&s, &phone, &[("a", held), (&format!("f{at}"), &["1"])])
                })
                .collect();
            let root = put_index(&s, &phone, &files);
            name_root(&mut phone, root).await;
            for file in files.iter().skip(2).step_by(3).take(lost) {
                spoil(&s, StoredKind::File, &file.name, None);
            }
            delete_as_moved(&s, &mut phone, "a").await;
            tablet.receive(None).await.unwrap();
            assert_eq!(copies(&s, &tablet, &["a"]).await, 1, "{what}");

            let identity = s.w.alice.public();
            let read = || -> u64 {
                let paths = files.iter().map(|f| StoredKind::File.path(FOLDER, &f.name));
                paths.map(|p| s.w.homeserver.reads(&identity, &p)).sum()
            };
            let mut run = HistoryRun::reading();
            let mut tasks = Vec::new();
            while let Some(task) = tablet.next_history_task(&mut run).await.unwrap() {
                assert!(tasks.len() < 10, "{what}: the run doesn't end");
                let before = read();
                let answer = task.run(s.w.homeserver.as_ref()).await;
                tasks.push(read() - before);
                tablet.finish_history_task(&mut run, answer).await.unwrap();
                if copies(&s, &tablet, &["a"]).await == 0 {
                    let filed = filed_values(&s, &tablet, "a").await;
                    assert_eq!(filed.len(), 20 - lost, "{what}");
                }
            }
            // The root and its page come first.
            assert_eq!(tasks, [[0, 0].as_slice(), &reads].concat(), "{what}");
            let stays = usize::from(which == "none");
            assert_eq!(copies(&s, &tablet, &["a"]).await, stays, "{what}");
            assert_eq!(background(&s, &mut tablet).await, 0, "{what}");
        }
    }
}

/// Two files list the same record, so the device asks for both in one task. A timeout
/// must not lose the answer it got or the copy it still needs (Dispatch spec 10.4).
#[tokio::test]
async fn test_history_partial_file_read_survives_restart() {
    for missing in [0usize, 1] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        let mut records = ["a", "b", "c"];
        // Compare the record in both files first.
        records.sort_by_key(|n| care_row(&s, &tablet, n));
        let [shared, a, b] = records;
        for n in records {
            put_value(&s, &mut phone, n, &value(&[n])).await;
        }
        tablet.receive(None).await.unwrap();
        let files = [a, b].map(|n| put_file(&s, &phone, &[(shared, &[shared]), (n, &[n])]));
        let root = put_index(&s, &phone, &files);
        name_root(&mut phone, root).await;
        for n in records {
            delete_as_moved(&s, &mut phone, n).await;
        }
        tablet.receive(None).await.unwrap();
        assert_eq!(copies(&s, &tablet, &records).await, 3);

        let mut homeserver = Lists::new(&s, |_, names| names);
        homeserver.unanswered = Some(StoredKind::File.path(FOLDER, &files[missing].name));
        finish_at(&homeserver, &mut tablet, &mut HistoryRun::reading()).await;
        assert!(homeserver.timeouts.load(SeqCst) > 0);
        let mut tablet = restarted(&s, tablet).await;
        assert_eq!(copies(&s, &tablet, &records).await, 2);
        let good = [a, b][1 - missing];
        let pending = [a, b][missing];
        assert_eq!(filed_values(&s, &tablet, good).await, vec![value(&[good])]);
        assert!(filed_values(&s, &tablet, pending).await.is_empty());
        for n in [shared, pending] {
            let copy = held(&s, &tablet, n).await.unwrap();
            assert_eq!(copy.content.value().unwrap(), value(&[n]).as_slice());
        }

        background(&s, &mut tablet).await;
        assert_eq!(copies(&s, &tablet, &records).await, 0);
        assert_eq!(in_full(&s, &tablet, &records, 0).await, [true; 3]);
        for n in [a, b] {
            assert_eq!(filed_values(&s, &tablet, n).await, vec![value(&[n])]);
        }
        assert!(
            filed_values(&s, &tablet, shared)
                .await
                .contains(&value(&[shared]))
        );
        assert_eq!(background(&s, &mut tablet).await, 0);
    }
}
