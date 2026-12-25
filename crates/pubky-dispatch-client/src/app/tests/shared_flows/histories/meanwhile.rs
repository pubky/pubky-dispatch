//! Moving records after a part of the index was lost, while another app names an index, the
//! Dispatch doesn't say what it has, or the app has a file of its own to list (Dispatch spec 10.4
//! "A lost part", "Left-over files").

use pubky_dispatch_core::http::not_hosted_current;

use super::idle::renew_with;
use super::moving::{
    Failing, RECORDS, big, finished_of, finished_since, found_in_files, live_at_dispatch, move_all,
    paths, with_finished_records,
};
use super::*;
use crate::testing::HeldRecord;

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

/// The Dispatch says once that it doesn't host the identity, which says nothing of its records.
pub(super) fn not_hosted(s: &Setup) {
    s.w.dispatch.fail_next(Fault::Error {
        path: "/records/".into(),
        code: ErrorCode::NotFound,
        current: not_hosted_current(),
    });
}

/// The place of the Dispatch's feed and its history record.
pub(super) fn at_the_dispatch(s: &Setup, app: &App) -> (u64, Option<HeldRecord>) {
    let key = app.record_key(&history()).unwrap();
    (s.w.dispatch.seq(), s.w.dispatch.record(&key))
}

/// The Dispatch answers once as it did when it had `before`. What puts the history record back.
pub(super) fn answers_from(
    s: &Setup,
    app: &App,
    before: (u64, Option<HeldRecord>),
) -> impl FnOnce() + use<> {
    let key = app.record_key(&history()).unwrap();
    let dispatch = s.w.dispatch.clone();
    let put = move |record: Option<HeldRecord>| {
        let mut dispatch = dispatch.lock();
        match record {
            Some(record) => dispatch.shared.records.insert(key, record),
            None => dispatch.shared.records.remove(&key),
        }
    };
    let (seq, record) = before;
    let now = put(record);
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(seq),
        forked: false,
    });
    move || {
        put(now);
    }
}

/// Move all that may, while the Dispatch doesn't say what the history record names: it doesn't
/// host the identity for now, or it answers as it did `before` the app saw the record.
async fn move_unanswered(s: &Setup, app: &mut App, before: Option<(u64, Option<HeldRecord>)>) {
    if before.is_none() {
        not_hosted(s);
    }
    let put_back = before.map(|before| answers_from(s, app, before));
    let mut run = HistoryRun::moving(finished_since(s, app, 0).await);
    while let Ok(Some(task)) = app.next_history_task(&mut run).await {
        let answer = task.run(s.w.homeserver.as_ref()).await;
        app.finish_history_task(&mut run, answer).await.unwrap();
    }
    if let Some(put_back) = put_back {
        put_back();
    }
}

/// The names of the stored files of `kind`.
fn names(s: &Setup, kind: StoredKind) -> Vec<[u8; 32]> {
    let paths = paths(s, kind).into_iter();
    let name = |path: String| unb64_array(path.rsplit('/').next().unwrap()).unwrap();
    paths.map(name).collect()
}

/// The history record names an index that this app wrote, and the app doesn't know, as after a
/// batch whose answer never came. It removes no part of that index while the Dispatch doesn't say
/// what the record names now, also where the app has seen no more than how far the feed is.
#[tokio::test]
async fn test_history_removes_no_index_without_an_answer_about_the_record() {
    for (written, answer) in [
        (1, "not hosted"),
        (2, "not hosted"),
        (2, "of the start"),
        (1, "of before"),
        (2, "of before"),
    ] {
        let case = format!("{written}, {answer}");
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let first = at_the_dispatch(&s, &phone);
        let mut tablet = joined(&s, "tablet").await;
        let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
        while paths(&s, StoredKind::File).len() < written {
            let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
            let answer = task.run(s.w.homeserver.as_ref()).await;
            phone.finish_history_task(&mut run, answer).await.unwrap();
        }
        drop(run);
        let key = phone.record_key(&history()).unwrap();
        let mut roots = names(&s, StoredKind::Root);
        if phone.shared_record(&key).await.unwrap().is_some() {
            let known = named_root(&phone).await;
            roots.retain(|root| *root != known);
        }
        let [root] = roots[..] else {
            panic!("{case}: {} roots that the record doesn't name", roots.len());
        };
        let last = at_the_dispatch(&s, &phone);
        tablet.read_record(&history()).await.unwrap();
        name_root(&mut tablet, root).await;
        phone.read_record(&s.target("r9")).await.unwrap();
        let index = || [StoredKind::Root, StoredKind::Page].map(|kind| paths(&s, kind));
        let before = index();
        let from = match answer {
            "not hosted" => None,
            "of the start" => Some(first),
            _ => Some(last),
        };
        move_unanswered(&s, &mut phone, from).await;
        assert_eq!(index(), before, "{case}");
        phone.receive(None).await.unwrap();
        for _ in 0..2 {
            move_all(&s, &mut phone).await;
        }
        assert_eq!(found_in_files(&s, "after").await.len(), 8, "{case}");
        // No part of the index was lost, so a record it doesn't list never moved.
        assert_eq!(moved(&s, &phone, "z").await, Moved::NotListed, "{case}");
    }
}

/// Another app replaced the index, and this one hasn't heard of it. While the Dispatch doesn't say
/// so, it takes no part of the index for lost, and writes none.
#[tokio::test]
async fn test_history_takes_nothing_for_lost_without_an_answer_about_the_record() {
    for answer in ["not hosted", "of the start", "of before"] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let first = at_the_dispatch(&s, &phone);
        let mut tablet = joined(&s, "tablet").await;
        let file = put_file(&s, &phone, &[("a", &["1"])]);
        let earlier = put_index(&s, &phone, std::slice::from_ref(&file));
        name_root(&mut phone, earlier).await;
        let pages = names(&s, StoredKind::Page);
        let other = put_file(&s, &phone, &[("b", &["2"])]);
        let root = put_index(&s, &phone, &[file, other]);
        let last = at_the_dispatch(&s, &phone);
        tablet.read_record(&history()).await.unwrap();
        name_root(&mut tablet, root).await;
        phone.read_record(&s.target("r9")).await.unwrap();
        spoil(&s, StoredKind::Root, &earlier, None);
        for page in &pages {
            spoil(&s, StoredKind::Page, page, None);
        }
        let from = match answer {
            "not hosted" => None,
            "of the start" => Some(first),
            _ => Some(last),
        };
        move_unanswered(&s, &mut phone, from).await;
        assert_eq!(names(&s, StoredKind::Root), [root], "{answer}");
        move_all(&s, &mut phone).await;
        assert_eq!(paths(&s, StoredKind::Root).len(), 1, "{answer}");
        assert_eq!(found_in_files(&s, "after").await.len(), 8, "{answer}");
        assert_eq!(moved(&s, &phone, "z").await, Moved::NotListed, "{answer}");
    }
}

/// `phone` stops after the Dispatch took its history record and before it kept the index. Then the
/// Homeserver loses the page and the file. The app, started again.
async fn left_with_a_root(s: &Setup, mut phone: App) -> App {
    let mut run = HistoryRun::moving(finished_since(s, &phone, 0).await);
    while paths(s, StoredKind::File).is_empty() {
        let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
        let answer = task.run(s.w.homeserver.as_ref()).await;
        phone.finish_history_task(&mut run, answer).await.unwrap();
    }
    s.w.dispatch.fail_next(Fault::LoseAnswer {
        path: "/ops".into(),
    });
    assert!(phone.next_history_task(&mut run).await.is_err());
    drop(run);
    for kind in [StoredKind::Page, StoredKind::File] {
        for name in names(s, kind) {
            spoil(s, kind, &name, None);
        }
    }
    restarted(s, phone).await
}

/// The root stays for as long as the history record names it.
#[tokio::test]
async fn test_history_keeps_the_root_the_record_names_when_all_else_is_lost() {
    let (s, phone) = with_finished_records().await;
    let mut phone = left_with_a_root(&s, phone).await;
    phone.receive(None).await.unwrap();
    assert_eq!(names(&s, StoredKind::Root), [named_root(&phone).await]);
    let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
    while let Some(task) = phone.next_history_task(&mut run).await.unwrap() {
        let answer = task.run(s.w.homeserver.as_ref()).await;
        let named = named_root(&phone).await;
        assert!(names(&s, StoredKind::Root).contains(&named));
        phone.finish_history_task(&mut run, answer).await.unwrap();
    }
    // The next file began another index.
    assert_eq!(paths(&s, StoredKind::File).len(), 1);
    assert!(!live_at_dispatch(&s, &phone, "r4"));
}

/// The service that took the history record is lost before the app hears of it. The root is all
/// that shows that something moved, so it stays, and no app says that there is no history.
#[tokio::test]
async fn test_history_keeps_the_last_root_after_a_provider_loss() {
    let (s, phone) = with_finished_records().await;
    let mut phone = left_with_a_root(&s, phone).await;
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    finish(&s, &mut phone, &mut HistoryRun::moving(Vec::new())).await;
    assert_eq!(paths(&s, StoredKind::Root).len(), 1);
    let mut tablet = joined(&s, "tablet").await;
    background(&s, &mut tablet).await;
    assert_eq!(moved(&s, &tablet, "z").await, MOVED_LOST);
}

/// A renewed certificate lacks the scope that writes the history record, which the app had when it
/// wrote the index to name there. The run ends without the write, and without an error.
#[tokio::test]
async fn test_history_names_no_index_without_the_scope_for_the_record() {
    let s = with_history();
    let policy = Policy::new("sample-a", &["sample-update"]);
    let items = Collection::new("sample.items", policy.clone());
    let record = Collection::new("sample.history", policy.permanent(None));
    *s.protocol.collections.lock().unwrap() = Some(vec![items, record.clone()]);
    let mut writer = join_scoped(&s, "writer", &["sample-a", "sample-update"]).await;
    let [root, _] = ["a", "b"].map(|natural| {
        let file = put_file(&s, &writer, &[(natural, &["1"])]);
        put_index(&s, &writer, &[file])
    });
    let value = HistoryPointer::new(root).to_json().unwrap();
    let target = RecordTarget::new(record, b"");
    writer.put_record(&target, &value, vec![]).await.unwrap();
    let key = writer.record_key(&target).unwrap();
    let tablet = app_keys("tablet").app_id_bytes();
    s.w.dispatch.make_divergent(tablet, key, [1; 32]).unwrap();
    writer.receive(None).await.unwrap();
    let mut run = HistoryRun::reading();
    let answer = loop {
        let task = writer.next_history_task(&mut run).await.unwrap().unwrap();
        let answer = task.run(s.w.homeserver.as_ref()).await;
        if paths(&s, StoredKind::Root).len() > 2 {
            break answer;
        }
        writer.finish_history_task(&mut run, answer).await.unwrap();
    };
    renew_with(&s, &mut writer, "writer", &["sample-a"]).await;
    let applied = s.w.dispatch.applied().len();
    writer.finish_history_task(&mut run, answer).await.unwrap();
    assert_eq!(finish(&s, &mut writer, &mut run).await, 0);
    assert_eq!(s.w.dispatch.applied().len(), applied);
}

/// `phone` has a message whose effect the Dispatch doesn't answer for, once it looks again.
async fn hears_a_message(s: &Setup, phone: &mut App) {
    let shop = s.peer.apps()[0].cert.app_id();
    let (body, to) = (json!({ "text": "hello" }), [phone.app_id()]);
    let sent = s
        .peer
        .send_to(&s.w.dispatch, shop, "sample.note", body, &to);
    sent.unwrap();
    phone.receive(None).await.unwrap();
}

/// The effect of a message has no answer when the index is written: it may be about a record that
/// would move. The app names that index, or one that joins others, only once it has the answer.
#[tokio::test]
async fn test_history_names_no_index_beside_an_unanswered_effect() {
    for joins in [false, true] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        if joins {
            let [root, _] = ["a", "b"].map(|natural| {
                let file = put_file(&s, &phone, &[(natural, &["1"])]);
                put_index(&s, &phone, &[file])
            });
            name_root(&mut phone, root).await;
            let key = phone.record_key(&history()).unwrap();
            let tablet = app_keys("tablet").app_id_bytes();
            s.w.dispatch.make_divergent(tablet, key, [1; 32]).unwrap();
        }
        hears_a_message(&s, &mut phone).await;
        let mut run = if joins {
            HistoryRun::reading()
        } else {
            HistoryRun::moving(finished_since(&s, &phone, 0).await)
        };
        let before = paths(&s, StoredKind::Root).len();
        let answer = loop {
            let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
            let answer = task.run(s.w.homeserver.as_ref()).await;
            if paths(&s, StoredKind::Root).len() > before {
                break answer;
            }
            phone.finish_history_task(&mut run, answer).await.unwrap();
        };
        s.w.dispatch.fail_next(Fault::Unanswered {
            path: "/ops".into(),
            after: 0,
        });
        assert!(phone.receive_and_look_up(None).await.is_err(), "{joins}");
        assert!(phone.state.pending_effect.is_some(), "{joins}");
        let applied = s.w.dispatch.applied().len();
        phone.finish_history_task(&mut run, answer).await.unwrap();
        assert_eq!(finish(&s, &mut phone, &mut run).await, 0, "{joins}");
        assert_eq!(s.w.dispatch.applied().len(), applied, "{joins}");
        phone.receive(None).await.unwrap();
        move_all(&s, &mut phone).await;
        assert!(!live_at_dispatch(&s, &phone, "r0"), "{joins}");
    }
}
