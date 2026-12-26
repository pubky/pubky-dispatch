//! History files the Homeserver lost, which an app that still has their values writes again.

use std::collections::BTreeSet;

use super::filed::{filed_values, fill, left};
use super::moving::{
    MOVE_AFTER, RECORDS, big, finished_of, move_all, paths, put_value, with_finished_records,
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
/// and later runs only list the folder. The same after the other file is lost too.
#[tokio::test]
async fn test_history_writes_a_missing_file_again_once() {
    let (s, mut phone) = Box::pin(with_a_missing_file()).await;
    let homeserver = Lists::new(&s, |_, names| names);
    let before = files(&s);
    // What moves now, and the missing file.
    let more = move_more(&s, &mut phone, &homeserver, &MORE[0]).await;
    assert_eq!(more, (2, 1));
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
    let again = move_more(&s, &mut phone, &homeserver, &MORE[1]).await;
    assert_eq!(again, (1, 1));
    // Nothing is listed where nothing moves.
    assert_eq!(move_all(&s, &mut phone).await, 0);
    let second = files(&s);
    for path in second.iter().filter(|path| !before.contains(path)) {
        s.w.homeserver.remove(s.w.alice.public(), path);
    }
    // Three were lost: two that moved, and the one written again, once for both that had it.
    let again = move_more(&s, &mut phone, &homeserver, &MORE[2]).await;
    assert_eq!(again, (4, 1));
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
    assert_eq!(more, (2, 1));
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
        assert_eq!(more, (2, 1), "{case}");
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
    }
}

/// A value that another file there has isn't written again. One that differs is.
#[tokio::test]
async fn test_history_writes_again_what_no_other_file_has() {
    let (s, mut phone) = Box::pin(with_finished_records()).await;
    let lost = put_file(&s, &phone, &[("a", &["1"]), ("b", &["1"])]);
    let other = put_file(&s, &phone, &[("a", &["1"]), ("b", &["1", "2"])]);
    let root = put_index(&s, &phone, &[lost.clone(), other]);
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
