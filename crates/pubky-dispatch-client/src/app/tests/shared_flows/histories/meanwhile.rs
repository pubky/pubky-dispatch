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

/// Another app names an index at any point of a run that lists a lost part again. The run goes on
/// from that index: it ends, and each record is found where it is.
async fn goes_by_the_index_named_meanwhile(
    lose: fn(&Setup, &App) -> Option<[u8; 32]>,
    hears: bool,
) {
    let mut at = 0;
    loop {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        if let Some(root) = lose(&s, &phone) {
            name_root(&mut phone, root).await;
        }
        let mut tablet = joined(&s, "tablet").await;
        tablet.list_collection(&items()).await.unwrap();
        tablet.receive(None).await.unwrap();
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
    assert!(at > 5, "{at}");
}

/// There is no history record yet, and a root in the folder whose page is gone.
#[tokio::test]
async fn test_history_first_move_goes_by_an_index_named_meanwhile() {
    fn lose(s: &Setup, app: &App) -> Option<[u8; 32]> {
        let file = put_file(s, app, &[("a", &["1"])]);
        put_index(s, app, &[file]);
        spoil_all(s, StoredKind::Page);
        None
    }
    Box::pin(goes_by_the_index_named_meanwhile(lose, false)).await;
}

/// Nothing is left of the index that the history record names.
#[tokio::test]
async fn test_history_begun_anew_goes_by_an_index_named_meanwhile() {
    fn lose(s: &Setup, app: &App) -> Option<[u8; 32]> {
        let file = put_file(s, app, &[("a", &["1"])]);
        let root = put_index(s, app, &[file]);
        for kind in [StoredKind::Root, StoredKind::Page, StoredKind::File] {
            spoil_all(s, kind);
        }
        Some(root)
    }
    Box::pin(goes_by_the_index_named_meanwhile(lose, true)).await;
}

/// The Homeserver has no file of `kind` any more.
fn spoil_all(s: &Setup, kind: StoredKind) {
    for path in paths(s, kind) {
        s.w.homeserver.remove(s.w.alice.public(), &path);
    }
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

/// The file an app noted, and can't read yet, isn't forgotten: the app writes no other, asks for it
/// once, and lists it when the key is there.
#[tokio::test]
async fn test_history_keeps_the_note_of_a_file_it_cant_read_yet() {
    let (s, mut phone) = with_finished_records().await;
    let mut file = HistoryFile::default();
    for natural in &RECORDS[..4] {
        let target = s.target(natural);
        let key = phone.record_key(&target).unwrap();
        let added = file.add(&target.collection.name, key, &big(natural));
        assert!(added.unwrap(), "{natural}");
    }
    let name = put_closed(&s, &phone, StoredKind::File, &file.to_json().unwrap());
    let note = json!({ "file": b64(&name), "replaced": [], "own": [] });
    let noted = format!("histn/{}", b64(&phone.record_key(&history()).unwrap()));
    let mut tx = phone.tx().unwrap();
    tx.put(&noted, &note).unwrap();
    phone.commit(tx).await.unwrap();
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
