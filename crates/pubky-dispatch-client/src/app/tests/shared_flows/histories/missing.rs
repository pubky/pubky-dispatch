//! History files the Homeserver lost, which an app that still has their values writes again.

use std::collections::BTreeSet;

use super::super::collection_index::{Counting, Reads, wallet_on};
use super::filed::{filed_values, fill, left};
use super::moving::{
    Failing, MOVE_AFTER, RECORDS, big, finished_of, live_at_dispatch, move_all, paths, put_value,
    with_finished_records,
};
use super::*;

/// Records of which each four fill another file, beside the two that [`RECORDS`] leaves.
const MORE: [[&str; 4]; 3] = [
    ["s0", "s1", "s2", "s3"],
    ["t0", "t1", "t2", "t3"],
    ["u0", "u1", "u2", "u3"],
];

/// The paths of the history files the Homeserver has.
fn files(s: &Setup) -> Vec<String> {
    paths(s, StoredKind::File)
}

/// A device that moved two files of [`RECORDS`], the first of which the Homeserver has lost.
async fn with_a_missing_file() -> (Setup, App) {
    let (s, mut phone) = Box::pin(with_finished_records()).await;
    move_all(&s, &mut phone).await;
    assert_eq!(files(&s).len(), 2);
    s.w.homeserver.remove(s.w.alice.public(), &files(&s)[0]);
    (s, phone)
}

/// `app` writes `records` and moves what is finished at `homeserver`, which fills one file: how
/// many files are there then beside those before, and how many listings that took.
async fn move_more(
    s: &Setup,
    app: &mut App,
    homeserver: &Lists<'_>,
    records: &[&str; 4],
) -> (usize, u64) {
    let (before, listings) = (files(s).len(), homeserver.listings.load(SeqCst));
    let mut run = run_with(s, app, records).await;
    finish_at(homeserver, app, &mut run).await;
    let listings = homeserver.listings.load(SeqCst) - listings;
    (files(s).len() - before, listings)
}

/// The run in which `app` moves `records`, once it wrote them, with all others that are finished.
async fn run_with(s: &Setup, app: &mut App, records: &[&str; 4]) -> HistoryRun {
    for natural in records {
        put_value(s, app, natural, &big(natural)).await;
    }
    s.w.clock.advance_ms(MOVE_AFTER);
    app.receive(None).await.unwrap();
    let all: Vec<_> = RECORDS.iter().chain(MORE.iter().flatten()).collect();
    let all: Vec<_> = all.into_iter().copied().collect();
    HistoryRun::moving(finished_of(s, app, &all, 0).await)
}

/// A new device gets the values of `records` from the files, and lacks none.
async fn assert_a_new_device_has(s: &Setup, name: &str, records: &[&str]) -> App {
    let mut late = joined(s, name).await;
    fill(s, &mut late).await;
    for natural in records {
        let values = filed_values(s, &late, natural).await;
        assert_eq!(values, [big(natural)], "{name}: {natural}");
    }
    assert_eq!(left(&late).await, 0, "{name}");
    late
}

/// The app writes again what it has of a missing file, once: the index goes on listing that one,
/// and later runs only list the folder. The files written again are written once more when they
/// are lost too.
#[tokio::test]
async fn test_history_writes_a_missing_file_again_once() {
    let (s, mut phone) = Box::pin(with_a_missing_file()).await;
    let homeserver = Lists::new(&s, |_, names| names);
    let before = files(&s);
    // What moves now, and the missing file. It is listed before that is written, then to see that
    // all is there, and then no other is missing.
    let more = move_more(&s, &mut phone, &homeserver, &MORE[0]).await;
    assert_eq!(more, (2, 3));
    let late = assert_a_new_device_has(&s, "late", &RECORDS).await;
    // A look-up goes by all files the index lists.
    let mut told = BTreeSet::new();
    for natural in &RECORDS[..8] {
        let found = look_up(&s, &late, &[natural]).await.remove(0);
        let values = vec![big(natural)];
        if found == Found::Values(values.clone()) {
            told.insert(*natural);
        } else {
            let later = false;
            assert_eq!(found, Found::CantTell { later, values }, "{natural}");
        }
    }
    assert_eq!(told.len(), 4);
    let mut phone = restarted(&s, phone).await;
    let again = move_more(&s, &mut phone, &homeserver, &MORE[1]).await;
    assert_eq!(again, (1, 1));
    // Nothing is listed where nothing moves.
    assert_eq!(move_all(&s, &mut phone).await, 0);
    let second = files(&s);
    for path in second.iter().filter(|path| !before.contains(path)) {
        s.w.homeserver.remove(s.w.alice.public(), path);
    }
    // Three were lost: two that moved, and the one written again, for both that had its values.
    let again = move_more(&s, &mut phone, &homeserver, &MORE[2]).await;
    assert_eq!(again, (4, 7));
    let all: Vec<_> = RECORDS.iter().chain(&MORE[0]).copied().collect();
    assert_a_new_device_has(&s, "later", &all).await;
}

/// An app that never read the missing file has nothing to write, and says what it lacks.
#[tokio::test]
async fn test_history_writes_no_missing_file_it_never_read() {
    let (s, mut phone) = Box::pin(with_a_missing_file()).await;
    let mut tablet = joined(&s, "tablet").await;
    tablet.list_collection(&items()).await.unwrap();
    let homeserver = Lists::new(&s, |_, names| names);
    let more = move_more(&s, &mut tablet, &homeserver, &MORE[0]).await;
    assert_eq!(more, (1, 1));
    assert_eq!(left(&tablet).await, 4);
    // The other one still does.
    phone.receive(None).await.unwrap();
    let more = move_more(&s, &mut phone, &homeserver, &MORE[1]).await;
    assert_eq!(more, (2, 3));
    tablet.receive(None).await.unwrap();
    fill(&s, &mut tablet).await;
    assert_eq!(left(&tablet).await, 0);
}

/// Without a whole listing no file is missing: nothing is written again, nothing is lacking, and
/// the next run that moves goes on.
#[tokio::test]
async fn test_history_takes_no_file_for_missing_without_a_whole_listing() {
    for case in ["no answer", "a name cut off", "names left out"] {
        let (s, mut phone) = Box::pin(with_a_missing_file()).await;
        let mut homeserver = Lists::new(&s, |_, names| names);
        match case {
            "no answer" => homeserver.unlisted = true,
            "a name cut off" => {
                homeserver.names = |_, mut names| {
                    names.push("cut".into());
                    names
                }
            }
            _ => homeserver.names = |_, _| Vec::new(),
        }
        let more = move_more(&s, &mut phone, &homeserver, &MORE[0]).await;
        assert_eq!(more, (1, 1), "{case}");
        assert_eq!(left(&phone).await, 0, "{case}");
        let homeserver = Lists::new(&s, |_, names| names);
        let more = move_more(&s, &mut phone, &homeserver, &MORE[1]).await;
        assert_eq!(more, (2, 3), "{case}");
        assert_a_new_device_has(&s, "late", &RECORDS).await;
    }
}

/// The app stops while it writes a missing file again, before that file is at the Homeserver or
/// before an index lists it. It goes on after a restart and writes nothing twice.
#[tokio::test]
async fn test_history_writes_a_missing_file_again_after_a_stop() {
    for is_there in [true, false] {
        let (s, mut phone) = Box::pin(with_a_missing_file()).await;
        let mut run = run_with(&s, &mut phone, &MORE[0]).await;
        let mut stops = false;
        while let Some(task) = phone.next_history_task(&mut run).await.unwrap() {
            let before = files(&s);
            let answer = task.run(s.w.homeserver.as_ref()).await;
            // The second new file, after the one with what moves now.
            if files(&s).len() == 3 && before.len() == 2 {
                if !is_there {
                    let new = files(&s).into_iter().find(|path| !before.contains(path));
                    s.w.homeserver.remove(s.w.alice.public(), &new.unwrap());
                }
                stops = true;
                break;
            }
            phone.finish_history_task(&mut run, answer).await.unwrap();
        }
        assert!(stops);
        drop(run);
        assert_eq!(files(&s).len(), 2 + usize::from(is_there));
        let mut phone = restarted(&s, phone).await;
        let homeserver = Lists::new(&s, |_, names| names);
        move_more(&s, &mut phone, &homeserver, &MORE[1]).await;
        assert_eq!(files(&s).len(), 4, "{is_there}");
        assert_a_new_device_has(&s, "late", &RECORDS).await;
        let more = move_more(&s, &mut phone, &homeserver, &MORE[2]).await;
        assert_eq!(more, (1, 1), "{is_there}");
    }
}

/// A value that another file there has isn't written again. One that differs is, whichever file
/// the index lists last: it may be the one with what was added.
#[tokio::test]
async fn test_history_writes_again_what_no_other_file_has() {
    for lost_first in [true, false] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let lost = put_file(&s, &phone, &[("a", &["1"]), ("b", &["1", "2"])]);
        let other = put_file(&s, &phone, &[("a", &["1"]), ("b", &["1"])]);
        let mut listed = vec![lost.clone(), other];
        if !lost_first {
            listed.reverse();
        }
        let root = put_index(&s, &phone, &listed);
        name_root(&mut phone, root).await;
        fill(&s, &mut phone).await;
        spoil(&s, StoredKind::File, &lost.name, None);
        move_all(&s, &mut phone).await;
        // The other one, two with what moved and the new one.
        assert_eq!(files(&s).len(), 4);
        let mut late = joined(&s, "late").await;
        fill(&s, &mut late).await;
        assert_eq!(filed_values(&s, &late, "a").await, [value(&["1"])]);
        let mut both = filed_values(&s, &late, "b").await;
        both.sort_by_key(Vec::len);
        assert_eq!(both, [value(&["1"]), value(&["1", "2"])]);
    }
}

/// A record of the missing file came back with the same value. It goes with the file that has it
/// again only where this run may move it.
#[tokio::test]
async fn test_history_deletes_only_due_records_with_a_file_written_again() {
    for is_due in [true, false] {
        let (s, mut phone) = Box::pin(with_a_missing_file()).await;
        let mut lost = Vec::new();
        for natural in &RECORDS[..8] {
            let copies = super::filed::filed(&s, &phone, natural).await;
            if paths(&s, StoredKind::File) != [StoredKind::File.path(FOLDER, &copies[0].file)] {
                lost.push(*natural);
            }
        }
        assert_eq!(lost.len(), 4);
        let back = lost[0];
        for natural in &MORE[0] {
            put_value(&s, &mut phone, natural, &big(natural)).await;
        }
        if !is_due {
            s.w.clock.advance_ms(MOVE_AFTER);
        }
        phone.read_record(&s.target(back)).await.unwrap();
        put_value(&s, &mut phone, back, &big(back)).await;
        if is_due {
            s.w.clock.advance_ms(MOVE_AFTER);
        }
        phone.receive(None).await.unwrap();
        let all: Vec<_> = RECORDS.iter().chain(&MORE[0]).copied().collect();
        let mut run = HistoryRun::moving(finished_of(&s, &phone, &all, 0).await);
        finish(&s, &mut phone, &mut run).await;
        // It is the last one, so it is in no file with what moved.
        assert_eq!(files(&s).len(), 3);
        assert_eq!(live_at_dispatch(&s, &phone, back), !is_due);
        let mut late = joined(&s, "late").await;
        fill(&s, &mut late).await;
        assert_eq!(filed_values(&s, &late, back).await, [big(back)]);
    }
}

/// A missing file whose values are too large for the Homeserver waits for a restart, and the next
/// run writes another one.
#[tokio::test]
async fn test_history_missing_file_too_large_for_the_homeserver_holds_no_other_up() {
    let (s, mut phone) = Box::pin(with_a_missing_file()).await;
    s.w.homeserver.remove(s.w.alice.public(), &files(&s)[0]);
    let mut refuses = Failing::after(&s.w.homeserver, usize::MAX);
    refuses.refuses = Some((StoredKind::File, TransportError::TooLarge(1)));
    let mut run = run_with(&s, &mut phone, &MORE[0]).await;
    while let Some(task) = phone.next_history_task(&mut run).await.unwrap() {
        let homeserver: &dyn HistoryHomeserver = match files(&s).len() {
            0 => s.w.homeserver.as_ref(),
            _ => &refuses,
        };
        let answer = task.run(homeserver).await;
        phone.finish_history_task(&mut run, answer).await.unwrap();
    }
    drop(run);
    assert_eq!(files(&s).len(), 1);
    let homeserver = Lists::new(&s, |_, names| names);
    let more = move_more(&s, &mut phone, &homeserver, &MORE[1]).await;
    assert_eq!(more, (2, 3));
    let mut phone = restarted(&s, phone).await;
    let more = move_more(&s, &mut phone, &homeserver, &MORE[2]).await;
    assert_eq!(more, (2, 3));
    assert_a_new_device_has(&s, "late", &RECORDS).await;
}

/// The device may have lost a row of any file with a damaged one. It still writes a missing file
/// again, with all it has of it. Should that file come back, the app reads the rest of it, and
/// writes that again too once the file is missing once more.
#[tokio::test]
async fn test_history_writes_a_missing_file_again_after_a_damaged_row() {
    for is_of_missing in [false, true] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        move_all(&s, &mut phone).await;
        let (identity, missing) = (s.w.alice.public(), files(&s).remove(0));
        let bytes = s.w.homeserver.file(identity, &missing).unwrap();
        s.w.homeserver.remove(identity, &missing);
        let backup = phone.backup().await.unwrap();
        let there = files(&s)[0].rsplit('/').next().unwrap().to_owned();
        let rows = phone.reader().scan_raw("histr/").await.unwrap();
        let mut rows = rows.into_iter().map(|(rest, _)| rest);
        let damaged = rows.find(|rest| rest.ends_with(&there) != is_of_missing);
        let damaged = damaged.unwrap();
        let mut tx = phone.tx().unwrap();
        let key = format!("histr/{damaged}");
        tx.put_raw(&key, b"not a value".to_vec()).unwrap();
        phone.commit(tx).await.unwrap();
        drop(phone);
        let restored = App::restore(s.env(), s.protocol.clone(), World::config(), &backup);
        let mut phone = Box::pin(restored).await.unwrap();
        phone.receive(None).await.unwrap();
        let homeserver = Lists::new(&s, |_, names| names);
        let more = move_more(&s, &mut phone, &homeserver, &MORE[0]).await;
        assert_eq!(more, (2, 3), "{is_of_missing}");
        let mut late = joined(&s, "late").await;
        fill(&s, &mut late).await;
        for app in [&phone, &late] {
            assert_eq!(left(app).await, usize::from(is_of_missing));
            let mut lacks = Vec::new();
            for natural in &RECORDS[..8] {
                if filed_values(&s, app, natural).await.is_empty() {
                    lacks.push(*natural);
                }
            }
            assert_eq!(lacks.len(), usize::from(is_of_missing));
            for natural in lacks {
                assert_eq!(look_up(&s, app, &[natural]).await, [FOUND_LOST]);
            }
        }
        // With what is left of it there, it is looked at no more.
        let more = move_more(&s, &mut phone, &homeserver, &MORE[1]).await;
        assert_eq!(more, (1, 1), "{is_of_missing}");
        s.w.homeserver.put(identity, &missing, bytes);
        let mut phone = restarted(&s, phone).await;
        fill(&s, &mut phone).await;
        assert_eq!(left(&phone).await, 0);
        s.w.homeserver.remove(identity, &missing);
        let (more, _) = move_more(&s, &mut phone, &homeserver, &MORE[2]).await;
        assert_eq!(more, 1 + usize::from(is_of_missing));
        assert_a_new_device_has(&s, "later", &RECORDS[..8]).await;
    }
}

/// A file that no index on the device lists stays as it is: nothing says which values it has.
#[tokio::test]
async fn test_history_settles_no_missing_file_that_no_index_lists() {
    let (s, mut phone) = Box::pin(with_a_missing_file()).await;
    let place = b64(&phone.record_key(&history()).unwrap());
    let unlisted = format!("histf/{place}/{}", b64(&[7; 32]));
    let row = json!({ "whole": true, "again": false });
    let mut tx = phone.tx().unwrap();
    tx.put(&unlisted, &row).unwrap();
    phone.commit(tx).await.unwrap();
    let homeserver = Lists::new(&s, |_, names| names);
    let more = move_more(&s, &mut phone, &homeserver, &MORE[0]).await;
    assert_eq!(more, (2, 3));
    let rows: Vec<(String, Value)> = phone.reader().scan("histf/").await.unwrap();
    let settled = rows.iter().filter(|(_, row)| row["again"] == true);
    assert_eq!(settled.count(), 1);
    let kept: Value = phone.reader().get(&unlisted).await.unwrap().unwrap();
    assert_eq!(kept, row);
}

/// Once the missing files are there again, a run that moves records reads as much of the store as
/// one that finds none missing, however many were and whatever they had. So it does where it never
/// read them.
#[tokio::test]
async fn test_history_run_after_a_repair_reads_no_missing_file_again() {
    let mut costs = Vec::new();
    for (lost, each, is_read) in [
        (0, 50, true),
        (1, 50, true),
        (1, 500, true),
        (10, 50, true),
        (10, 50, false),
    ] {
        let s = with_history();
        let store = Arc::new(Counting::default());
        let collections = vec![items(), history().collection];
        let mut phone = wallet_on(&s, store.clone(), collections).await;
        phone.receive(None).await.unwrap();
        for natural in &RECORDS[8..] {
            put_value(&s, &mut phone, natural, &big(natural)).await;
        }
        let mut listed = Vec::new();
        for file in 0..10 {
            let named: Vec<_> = (0..each).map(|n| format!("{file}-{n}")).collect();
            let records = named.iter().map(|n| (n.as_str(), &["1"][..]));
            listed.push(put_file(&s, &phone, &records.collect::<Vec<_>>()));
        }
        let root = put_index(&s, &phone, &listed);
        name_root(&mut phone, root).await;
        if is_read {
            fill(&s, &mut phone).await;
        }
        for file in &listed[..lost] {
            spoil(&s, StoredKind::File, &file.name, None);
        }
        let homeserver = Lists::new(&s, |_, names| names);
        let (more, listings) = move_more(&s, &mut phone, &homeserver, &MORE[0]).await;
        let again = if is_read { lost } else { 0 };
        assert_eq!((more, listings), (1 + again, 1 + 2 * again as u64));
        let mut run = run_with(&s, &mut phone, &MORE[1]).await;
        store.take();
        finish(&s, &mut phone, &mut run).await;
        let Reads { scans, gets, .. } = store.take();
        costs.push((scans, gets));
    }
    assert!(costs.iter().all(|cost| *cost == costs[0]), "{costs:?}");
}

/// A Homeserver that has nothing of the folder, as a new one without a copy, gets everything the
/// device has, one file in each task.
#[tokio::test]
async fn test_history_gives_an_empty_homeserver_all_it_has() {
    let (s, mut phone) = Box::pin(with_a_missing_file()).await;
    for kind in [StoredKind::File, StoredKind::Page, StoredKind::Root] {
        for path in paths(&s, kind) {
            s.w.homeserver.remove(s.w.alice.public(), &path);
        }
    }
    let homeserver = Lists::new(&s, |_, names| names);
    let (more, _) = move_more(&s, &mut phone, &homeserver, &MORE[0]).await;
    assert_eq!(more, 3);
    assert_a_new_device_has(&s, "late", &RECORDS).await;
}
