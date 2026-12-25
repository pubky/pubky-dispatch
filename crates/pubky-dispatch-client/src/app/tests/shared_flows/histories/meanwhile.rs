//! Moving records after a part of the index was lost, while another app names an index or the app
//! has a file of its own to list (Dispatch spec 10.4 "A lost part", "Left-over files").

use super::moving::{
    Failing, RECORDS, big, finished_of, finished_since, found_in_files, live_at_dispatch, move_all,
    paths, with_finished_records,
};
use super::*;

/// `phone` moves records. Before its task `at`, `tablet` does so too, and with `hears`, `phone`
/// receives that then. Whether the run of `phone` had so many tasks.
async fn move_beside(s: &Setup, phone: &mut App, tablet: &mut App, at: usize, hears: bool) -> bool {
    let mut run = HistoryRun::moving(finished_since(s, phone, 0).await);
    let mut tasks = 0;
    loop {
        if tasks == at {
            let finished = finished_of(s, tablet, &RECORDS[..5], 0).await;
            finish(s, tablet, &mut HistoryRun::moving(finished)).await;
            if hears {
                phone.receive(None).await.unwrap();
            }
        }
        let Some(task) = phone.next_history_task(&mut run).await.unwrap() else {
            return tasks > at;
        };
        tasks += 1;
        assert!(tasks < 50, "{at}: the run doesn't end");
        let answer = task.run(s.w.homeserver.as_ref()).await;
        phone.finish_history_task(&mut run, answer).await.unwrap();
    }
}

/// What is left of an index when a run begins that has to list its files again.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Left {
    /// The pages on the device. There is no history record, and no root in the folder.
    OnTheDevice,
    /// Nothing. The history record names a root that is gone, and the app stopped before it wrote
    /// the file it noted.
    Nothing,
}

async fn begin_with(s: &Setup, phone: &mut App, left: Left) {
    let mut run = HistoryRun::moving(finished_since(s, phone, 0).await);
    if left == Left::Nothing {
        let stops = Failing::after(&s.w.homeserver, 0);
        finish_at(&stops, phone, &mut run).await;
        assert_eq!(phone.reader().scan_raw("histn").await.unwrap().len(), 1);
        name_root(phone, [9; 32]).await;
        return;
    }
    let file = put_file(s, phone, &[("a", &["1"])]);
    let root = put_index(s, phone, &[file]);
    // The listing, the root and the page.
    for _ in 0..3 {
        let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
        let answer = task.run(s.w.homeserver.as_ref()).await;
        phone.finish_history_task(&mut run, answer).await.unwrap();
    }
    assert_eq!(kept(phone).await.1.len(), 1);
    spoil(s, StoredKind::Root, &root, None);
}

/// Another app names an index at any point of a run that lists a lost part again. The run goes on
/// from that index: it ends, and each record is found where it is.
async fn goes_by_the_index_named_meanwhile(left: Left) {
    let mut at = 0;
    loop {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        Box::pin(begin_with(&s, &mut phone, left)).await;
        let mut tablet = joined(&s, "tablet").await;
        tablet.list_collection(&items()).await.unwrap();
        tablet.receive(None).await.unwrap();
        // Without a history record the app reads that one itself before it names the first.
        let hears = left == Left::Nothing;
        let went_on = Box::pin(move_beside(&s, &mut phone, &mut tablet, at, hears)).await;
        found_in_files(&s, "during").await;
        for app in [&mut phone, &mut tablet] {
            app.receive(None).await.unwrap();
            move_all(&s, app).await;
            assert!(app.flagged_writes().await.unwrap().is_empty(), "{at}");
        }
        assert_eq!(found_in_files(&s, "after").await.len(), 8, "{at}");
        if !went_on {
            break;
        }
        at += 1;
    }
    assert!(at > 4, "{at}");
}

#[tokio::test]
async fn test_history_first_join_goes_by_an_index_named_meanwhile() {
    Box::pin(goes_by_the_index_named_meanwhile(Left::OnTheDevice)).await;
}

#[tokio::test]
async fn test_history_begun_anew_goes_by_an_index_named_meanwhile() {
    Box::pin(goes_by_the_index_named_meanwhile(Left::Nothing)).await;
}

/// The file an app wrote before it stopped is listed next, also where the listing of the folder
/// leaves it out and nothing is left of the index.
#[tokio::test]
async fn test_history_lists_its_noted_file_beside_nothing_else() {
    let (s, mut phone) = with_finished_records().await;
    let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
    let stops = Failing::after(&s.w.homeserver, 1);
    finish_at(&stops, &mut phone, &mut run).await;
    drop(run);
    let [file] = &paths(&s, StoredKind::File)[..] else {
        panic!("the app stopped before or after its file");
    };
    let name = unb64_array::<32>(file.rsplit('/').next().unwrap()).unwrap();
    name_root(&mut phone, [9; 32]).await;
    let homeserver = Lists::new(&s, |_, _| Vec::new());
    let finished = finished_of(&s, &phone, &RECORDS[..5], 0).await;
    finish_at(&homeserver, &mut phone, &mut HistoryRun::moving(finished)).await;
    for natural in &RECORDS[..4] {
        assert!(!live_at_dispatch(&s, &phone, natural), "{natural}");
        assert_eq!(
            moved(&s, &phone, natural).await,
            Moved::Listed(vec![name]),
            "{natural}"
        );
    }
    assert_eq!(paths(&s, StoredKind::File).len(), 1);
}

/// `phone` noted a file with the first four records and can't read it yet.
async fn note_a_closed_file(s: &Setup, phone: &mut App) -> ListedFile {
    let mut file = HistoryFile::default();
    for natural in &RECORDS[..4] {
        let target = s.target(natural);
        let key = phone.record_key(&target).unwrap();
        let added = file.add(&target.collection.name, key, &big(natural));
        assert!(added.unwrap(), "{natural}");
    }
    let name = put_closed(s, phone, StoredKind::File, &file.to_json().unwrap());
    let note = json!({ "file": b64(&name), "replaced": [], "own": [] });
    let noted = format!("histn/{}", b64(&phone.record_key(&history()).unwrap()));
    let mut tx = phone.tx().unwrap();
    tx.put(&noted, &note).unwrap();
    phone.commit(tx).await.unwrap();
    file.listed(name).unwrap()
}

/// The file an app noted, and can't read yet, isn't forgotten: the app writes no other, asks for it
/// once, and lists it when the key is there.
#[tokio::test]
async fn test_history_keeps_the_note_of_a_file_it_cant_read_yet() {
    let (s, mut phone) = with_finished_records().await;
    let ListedFile { name, .. } = note_a_closed_file(&s, &mut phone).await;
    for tasks in [1, 0] {
        assert_eq!(move_all(&s, &mut phone).await, tasks);
        assert_eq!(phone.reader().scan_raw("histn").await.unwrap().len(), 1);
        assert_eq!(paths(&s, StoredKind::File).len(), 1);
        assert!(live_at_dispatch(&s, &phone, "r0"));
    }
    phone.state.scope_keys.keys.extend(next_key(&s).keys);
    move_all(&s, &mut phone).await;
    let listed = Moved::Listed(vec![name]);
    assert_eq!(moved(&s, &phone, "r0").await, listed);
    assert!(!live_at_dispatch(&s, &phone, "r0"));
    // The next records went into a file of their own.
    assert!(!live_at_dispatch(&s, &phone, "r4"));
    assert_eq!(paths(&s, StoredKind::File).len(), 2);
    assert!(phone.reader().scan_raw("histn").await.unwrap().is_empty());
}

/// Another app lists the file that this one can't read. The next file this one notes is another
/// one, which it can read.
#[tokio::test]
async fn test_history_lists_its_next_file_after_one_it_cant_read() {
    let (s, mut phone) = with_finished_records().await;
    let closed = note_a_closed_file(&s, &mut phone).await;
    assert_eq!(move_all(&s, &mut phone).await, 1);
    let root = put_index(&s, &phone, &[closed]);
    name_root(&mut phone, root).await;
    let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
    let stops = Failing::after(&s.w.homeserver, 1);
    finish_at(&stops, &mut phone, &mut run).await;
    drop(run);
    assert_eq!(paths(&s, StoredKind::File).len(), 2);
    move_all(&s, &mut phone).await;
    // It moves the first four too: it can't tell what the file it can't read has of them.
    for natural in ["r0", "r4"] {
        assert!(!live_at_dispatch(&s, &phone, natural), "{natural}");
    }
    assert_eq!(paths(&s, StoredKind::File).len(), 3);
}
