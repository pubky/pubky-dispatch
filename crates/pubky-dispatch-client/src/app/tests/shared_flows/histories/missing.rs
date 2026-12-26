//! History files the Homeserver lost, which an app that still has all of them puts back.

use super::super::collection_index::{Counting, Reads, wallet_on};
use super::filed::{filed_values, fill, left};
use super::movable::all_movable;
use super::moving::{
    Failing, MOVE_AFTER, RECORDS, big, finished_now, finished_of, move_all, paths, put_value,
    with_finished_records,
};
use super::*;

/// Records of which each four fill another file, beside the two that [`RECORDS`] leaves.
const MORE: [[&str; 4]; 3] = [
    ["s0", "s1", "s2", "s3"],
    ["t0", "t1", "t2", "t3"],
    ["u0", "u1", "u2", "u3"],
];

/// The path of a file and its bytes.
type Lost = (String, Vec<u8>);

/// The paths of the history files the Homeserver has.
fn files(s: &Setup) -> Vec<String> {
    paths(s, StoredKind::File)
}

/// The Homeserver loses the file at `path`.
fn lose(s: &Setup, path: &str) -> Lost {
    let identity = s.w.alice.public();
    let bytes = s.w.homeserver.file(identity, path).unwrap();
    s.w.homeserver.remove(identity, path);
    (path.to_owned(), bytes)
}

/// Whether the file is there as it was.
fn is_back(s: &Setup, (path, bytes): &Lost) -> bool {
    let there = s.w.homeserver.file(s.w.alice.public(), path);
    assert!(there.as_ref().is_none_or(|there| there == bytes));
    there.is_some()
}

/// A device that moved two files of [`RECORDS`], the first of which the Homeserver has lost.
async fn with_a_missing_file() -> (Setup, App, Lost) {
    let (s, mut phone) = Box::pin(with_finished_records()).await;
    move_all(&s, &mut phone).await;
    assert_eq!(files(&s).len(), 2);
    let lost = lose(&s, &files(&s)[0]);
    (s, phone, lost)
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

/// A new device finds the values of `records` in the files, and lacks none.
async fn assert_a_new_device_finds(s: &Setup, name: &str, records: &[&str]) {
    let mut late = joined(s, name).await;
    background(s, &mut late).await;
    for natural in records {
        let found = look_up(s, &late, &[natural]).await;
        assert_eq!(found, [Found::Values(vec![big(natural)])], "{natural}");
    }
    fill(s, &mut late).await;
    assert_eq!(left(&late).await, 0, "{name}");
}

/// The app puts a missing file back as it was, whenever it is lost, and all of them in one run that
/// lists the folder once. The index lists each file once, as before.
#[tokio::test]
async fn test_history_puts_a_missing_file_back() {
    let (s, mut phone, lost) = Box::pin(with_a_missing_file()).await;
    let homeserver = Lists::new(&s, |_, names| names);
    // What moves now, and the missing file.
    let more = move_more(&s, &mut phone, &homeserver, &MORE[0]).await;
    assert_eq!(more, (2, 1));
    assert!(is_back(&s, &lost));
    assert_a_new_device_finds(&s, "late", &RECORDS[..8]).await;
    let mut phone = restarted(&s, phone).await;
    let more = move_more(&s, &mut phone, &homeserver, &MORE[1]).await;
    assert_eq!(more, (1, 1));
    let all: Vec<_> = files(&s).iter().map(|path| lose(&s, path)).collect();
    assert_eq!(all.len(), 4);
    // Nothing is listed where nothing moves.
    assert_eq!(move_all(&s, &mut phone).await, 0);
    let more = move_more(&s, &mut phone, &homeserver, &MORE[2]).await;
    assert_eq!(more, (5, 1));
    assert!(all.iter().all(|lost| is_back(&s, lost)));
    let mut listed = 0;
    for page in pages_there(&s) {
        let page = unb64_array(&page).unwrap();
        let page = stored_json(&s, &phone, StoredKind::Page, &page);
        listed += page["files"].as_array().unwrap().len();
    }
    assert_eq!(listed, 5);
}

/// An app that never read the missing file has nothing to put back, and says what it lacks.
#[tokio::test]
async fn test_history_puts_no_missing_file_back_that_it_never_read() {
    let (s, mut phone, lost) = Box::pin(with_a_missing_file()).await;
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
    assert!(is_back(&s, &lost));
    let mut tablet = restarted(&s, tablet).await;
    fill(&s, &mut tablet).await;
    assert_eq!(left(&tablet).await, 0);
}

/// Without a whole listing no file is missing: nothing is put back, nothing is lacking, and the
/// next run that moves goes on.
#[tokio::test]
async fn test_history_takes_no_file_for_missing_without_a_whole_listing() {
    for case in ["no answer", "a name cut off", "names left out"] {
        let (s, mut phone, lost) = Box::pin(with_a_missing_file()).await;
        let mut homeserver = Lists::new(&s, |_, names| names);
        match case {
            "no answer" => homeserver.unlisted = Some(StoredKind::File),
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
        assert!(is_back(&s, &lost));
    }
}

/// The app stops as it puts a file back, before that is at the Homeserver or before it took the
/// answer. The next run after a restart puts it back if it isn't there.
#[tokio::test]
async fn test_history_puts_a_missing_file_back_after_a_stop() {
    for is_there in [true, false] {
        let (s, mut phone, lost) = Box::pin(with_a_missing_file()).await;
        let mut run = run_with(&s, &mut phone, &MORE[0]).await;
        let mut stops = false;
        while let Some(task) = phone.next_history_task(&mut run).await.unwrap() {
            let answer = task.run(s.w.homeserver.as_ref()).await;
            if is_back(&s, &lost) {
                stops = true;
                break;
            }
            phone.finish_history_task(&mut run, answer).await.unwrap();
        }
        assert!(stops);
        drop(run);
        if !is_there {
            lose(&s, &lost.0);
        }
        let mut phone = restarted(&s, phone).await;
        let homeserver = Lists::new(&s, |_, names| names);
        let more = move_more(&s, &mut phone, &homeserver, &MORE[1]).await;
        assert_eq!(more, (2 - usize::from(is_there), 1));
        assert!(is_back(&s, &lost));
    }
}

/// Two devices find the same file missing and write the same.
#[tokio::test]
async fn test_history_two_devices_put_a_missing_file_back() {
    let (s, mut phone) = Box::pin(with_finished_records()).await;
    move_all(&s, &mut phone).await;
    let mut tablet = joined(&s, "tablet").await;
    fill(&s, &mut tablet).await;
    let lost = lose(&s, &files(&s)[0]);
    let homeserver = Lists::new(&s, |_, names| names);
    let mut run = run_with(&s, &mut phone, &MORE[0]).await;
    let mut has_moved = false;
    while let Some(task) = phone.next_history_task(&mut run).await.unwrap() {
        // The phone has listed the folder: this task is the write.
        if homeserver.listings.load(SeqCst) == 1 {
            tablet.receive(None).await.unwrap();
            let more = move_more(&s, &mut tablet, &homeserver, &MORE[1]).await;
            assert_eq!(more, (2, 1));
            assert!(is_back(&s, &lost));
            has_moved = true;
        }
        let answer = task.run(&homeserver).await;
        phone.finish_history_task(&mut run, answer).await.unwrap();
    }
    assert!(has_moved && is_back(&s, &lost));
    assert_eq!(files(&s).len(), 4);
    assert_a_new_device_finds(&s, "late", &RECORDS[..8]).await;
}

/// Missing files that the Homeserver takes no more, for their size, wait for a restart. Each is
/// tried once, so one doesn't hold up the others.
#[tokio::test]
async fn test_history_missing_file_too_large_for_the_homeserver_holds_no_other_up() {
    let (s, mut phone, first) = Box::pin(with_a_missing_file()).await;
    let second = lose(&s, &files(&s)[0]);
    let mut refuses = Failing::after(&s.w.homeserver, usize::MAX);
    refuses.refuses = Some((StoredKind::File, TransportError::TooLarge(1)));
    let mut run = run_with(&s, &mut phone, &MORE[0]).await;
    let mut tasks = 0;
    while let Some(task) = phone.next_history_task(&mut run).await.unwrap() {
        let is_moved = !files(&s).is_empty();
        let homeserver: &dyn HistoryHomeserver = if is_moved {
            &refuses
        } else {
            s.w.homeserver.as_ref()
        };
        tasks += usize::from(is_moved);
        let answer = task.run(homeserver).await;
        phone.finish_history_task(&mut run, answer).await.unwrap();
    }
    drop(run);
    assert_eq!(files(&s).len(), 1);
    // The pause after the deletes. The root and the page that the move replaced go, then the
    // listing and the two files.
    assert_eq!(tasks, 5);
    let homeserver = Lists::new(&s, |_, names| names);
    let more = move_more(&s, &mut phone, &homeserver, &MORE[1]).await;
    assert_eq!(more, (1, 1));
    let mut phone = restarted(&s, phone).await;
    let more = move_more(&s, &mut phone, &homeserver, &MORE[2]).await;
    assert_eq!(more, (3, 1));
    assert!(is_back(&s, &first) && is_back(&s, &second));
}

/// An index can list a record twice in a file. That file is put back all the same, and so is
/// another one that is missing.
#[tokio::test]
async fn test_history_puts_a_missing_file_back_that_an_index_lists_a_record_twice_in() {
    let (s, mut phone) = Box::pin(with_finished_records()).await;
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    let key = phone.record_key(&s.target("a")).unwrap();
    let twice = ListedFile::new(files[0].name, [&key, &key]).unwrap();
    assert_eq!(twice.keys().len(), 2);
    let root = put_index(&s, &phone, &[twice, files[1].clone()]);
    name_root(&mut phone, root).await;
    fill(&s, &mut phone).await;
    let lost = files.map(|file| lose(&s, &StoredKind::File.path(FOLDER, &file.name)));
    let homeserver = Lists::new(&s, |_, names| names);
    // Three with what moves, and the two.
    let more = move_more(&s, &mut phone, &homeserver, &MORE[0]).await;
    assert_eq!(more, (5, 1));
    assert!(lost.iter().all(|lost| is_back(&s, lost)));
}

/// With a damaged row the device may lack a value of any file. It still puts a missing one back
/// that it has all of, and nothing in place of the one it lacks something of. Should that one come
/// back, the app reads it, and has all of it again.
#[tokio::test]
async fn test_history_puts_a_missing_file_back_after_a_damaged_row() {
    for is_of_missing in [false, true] {
        let (s, mut phone, lost) = Box::pin(with_a_missing_file()).await;
        let backup = phone.backup().await.unwrap();
        let there = files(&s)[0].rsplit('/').next().unwrap().to_owned();
        let rows = phone.reader().scan_raw("histr/").await.unwrap();
        let mut rows = rows.into_iter().map(|(rest, _)| rest);
        let damaged = rows.find(|rest| rest.ends_with(&there) != is_of_missing);
        let mut tx = phone.tx().unwrap();
        let key = format!("histr/{}", damaged.unwrap());
        tx.put_raw(&key, b"not a value".to_vec()).unwrap();
        phone.commit(tx).await.unwrap();
        drop(phone);
        let restored = App::restore(s.env(), s.protocol.clone(), World::config(), &backup);
        let mut phone = Box::pin(restored).await.unwrap();
        phone.receive(None).await.unwrap();
        let homeserver = Lists::new(&s, |_, names| names);
        let lacks = usize::from(is_of_missing);
        let more = move_more(&s, &mut phone, &homeserver, &MORE[0]).await;
        assert_eq!(more, (2 - lacks, 1));
        assert_eq!(is_back(&s, &lost), !is_of_missing);
        assert_eq!(left(&phone).await, lacks);
        let mut without = 0;
        for natural in &RECORDS[..8] {
            if filed_values(&s, &phone, natural).await.is_empty() {
                assert_eq!(look_up(&s, &phone, &[natural]).await, [FOUND_LOST]);
                without += 1;
            }
        }
        assert_eq!(without, lacks);
        let (path, bytes) = &lost;
        s.w.homeserver.put(s.w.alice.public(), path, bytes.clone());
        let mut phone = restarted(&s, phone).await;
        fill(&s, &mut phone).await;
        assert_eq!(left(&phone).await, 0);
        lose(&s, path);
        let more = move_more(&s, &mut phone, &homeserver, &MORE[1]).await;
        assert_eq!(more, (2, 1));
        assert!(is_back(&s, &lost));
    }
}

/// An app that doesn't know a collection yet can't tell its records in a file, so it doesn't put
/// that file back. It does once it knows the collection, without what another file has of a record.
#[tokio::test]
async fn test_history_puts_a_file_with_an_unknown_collection_back_once_it_knows_it() {
    let (s, mut phone) = Box::pin(with_finished_records()).await;
    let others = Collection::new("sample.others", items().policy);
    let mut file = HistoryFile::default();
    for (natural, collection) in [("a", &items().name), ("b", &others.name)] {
        let key = phone.record_key(&s.target(natural)).unwrap();
        file.add(collection, key, &value(&["1"])).unwrap();
    }
    let name = put_stored(&s, &phone, StoredKind::File, &file.to_json().unwrap());
    let again = put_file(&s, &phone, &[("a", &["1", "2"])]);
    let root = put_index(&s, &phone, &[file.listed(name).unwrap(), again]);
    name_root(&mut phone, root).await;
    fill(&s, &mut phone).await;
    let lost = lose(&s, &StoredKind::File.path(FOLDER, &name));
    let homeserver = Lists::new(&s, |_, names| names);
    // Three with what moves, and nothing for the lost one.
    let more = move_more(&s, &mut phone, &homeserver, &MORE[0]).await;
    assert_eq!(more, (3, 1));
    assert!(!is_back(&s, &lost));
    let collections = vec![items(), others, history().collection];
    *s.protocol.collections.lock().unwrap() = Some(collections);
    let mut phone = restarted(&s, phone).await;
    let more = move_more(&s, &mut phone, &homeserver, &MORE[1]).await;
    assert_eq!(more, (2, 1));
    assert!(is_back(&s, &lost));
}

/// A listing that isn't answered after the moves of one history holds up no other history.
#[tokio::test]
async fn test_history_failed_look_for_missing_files_holds_no_other_history_up() {
    let fixed = Policy::new("sample-a", &["sample-a"]);
    let items = Collection::with_sub_scopes("sample.items", fixed.clone());
    let histories = Collection::with_sub_scopes("sample.history", fixed.permanent(None));
    let s = with_history();
    *s.protocol.collections.lock().unwrap() = Some(vec![items.clone(), histories]);
    let mut phone = joined(&s, "phone").await;
    let members = [items.clone(), items.sub_scope("shop").unwrap()];
    for member in &members {
        for natural in RECORDS {
            let target = RecordTarget::new(member.clone(), natural.as_bytes());
            let value = big(natural);
            phone.put_record(&target, &value, vec![]).await.unwrap();
        }
    }
    s.w.clock.advance_ms(MOVE_AFTER);
    phone.receive(None).await.unwrap();
    let movable = all_movable(&phone, &[&items.name], &Default::default()).await;
    let finished = movable.iter().map(finished_now).collect();
    let mut homeserver = Lists::new(&s, |_, names| names);
    homeserver.unlisted = Some(StoredKind::File);
    let mut run = HistoryRun::moving(finished);
    finish_at(&homeserver, &mut phone, &mut run).await;
    for member in &members {
        let folder = s.protocol.history_of("", &member.policy).unwrap().folder;
        let files = StoredKind::File.folder(&folder);
        let files = s.w.homeserver.paths(&s.w.alice.public(), &files);
        assert_eq!(files.len(), 2, "{folder}");
    }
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
        let more = move_more(&s, &mut phone, &homeserver, &MORE[0]).await;
        assert_eq!(more, (1 + if is_read { lost } else { 0 }, 1));
        let mut run = run_with(&s, &mut phone, &MORE[1]).await;
        store.take();
        finish(&s, &mut phone, &mut run).await;
        let Reads { scans, gets, .. } = store.take();
        costs.push((scans, gets));
    }
    assert!(costs.iter().all(|cost| *cost == costs[0]), "{costs:?}");
}

/// A Homeserver that has nothing of the folder, as a new one without a copy, gets every file the
/// device has all of.
#[tokio::test]
async fn test_history_gives_an_empty_homeserver_all_it_has() {
    let (s, mut phone, lost) = Box::pin(with_a_missing_file()).await;
    let second = lose(&s, &files(&s)[0]);
    for kind in [StoredKind::Page, StoredKind::Root] {
        for path in paths(&s, kind) {
            s.w.homeserver.remove(s.w.alice.public(), &path);
        }
    }
    let homeserver = Lists::new(&s, |_, names| names);
    let (more, _) = move_more(&s, &mut phone, &homeserver, &MORE[0]).await;
    assert_eq!(more, 3);
    assert!(is_back(&s, &lost) && is_back(&s, &second));
    assert_a_new_device_finds(&s, "late", &RECORDS[..8]).await;
}
