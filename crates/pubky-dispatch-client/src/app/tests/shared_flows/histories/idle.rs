//! Background work that has nothing new to ask for: an app that is idle again and again makes no
//! request at the Homeserver or the Dispatch.

use super::super::collection_index::{Counting, Reads, fill, wallet_on};
use super::join::put_history_of;
use super::movable::movable;
use super::moving::{
    Failing, RECORDS, finished_since, live_at_dispatch, move_all, paths, with_finished_records,
};
use super::*;

/// The second and the third run at `homeserver` have no task, and ask the Dispatch nothing.
async fn assert_rests(s: &Setup, app: &mut App, homeserver: &dyn HistoryHomeserver, case: &str) {
    let asked = s.router.log().len();
    for run in 2..=3 {
        let tasks = finish_at(homeserver, app, &mut HistoryRun::reading()).await;
        assert_eq!(tasks, 0, "{case}: run {run}");
    }
    assert_eq!(s.router.log().len(), asked, "{case}");
}

/// `app`, which joined as `name`, takes a renewed certificate, which may have access that the
/// earlier one lacked.
async fn renew(s: &Setup, app: &mut App, name: &str) {
    renew_with(s, app, name, &["sample-a", "sample-b", "sample-c"]).await;
}

/// `app`, which joined as `name`, takes a renewed certificate with `scopes`.
pub(super) async fn renew_with(s: &Setup, app: &mut App, name: &str, scopes: &[&str]) {
    s.w.clock.advance_ms(HOUR);
    let renewed = renewed_cert(s, name, scopes);
    let earlier = app.cert().clone();
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    app.receive(None).await.unwrap();
    assert_eq!(app.cert().hash(), renewed.hash());
}

/// The next three runs that move all of [`RECORDS`] have no task, and ask the Dispatch nothing.
pub(super) async fn assert_moving_rests(
    s: &Setup,
    app: &mut App,
    homeserver: &dyn HistoryHomeserver,
    case: &str,
) {
    let asked = s.router.log().len();
    for run in 2..=4 {
        let mut moving = HistoryRun::moving(finished_since(s, app, 0).await);
        let tasks = finish_at(homeserver, app, &mut moving).await;
        assert_eq!(tasks, 0, "{case}: run {run}");
    }
    assert_eq!(s.router.log().len(), asked, "{case}");
}

async fn run_at(app: &mut App, homeserver: &dyn HistoryHomeserver) -> usize {
    finish_at(homeserver, app, &mut HistoryRun::reading()).await
}

#[tokio::test]
async fn test_history_rests_after_an_index_the_homeserver_doesnt_give() {
    for refused in [true, false] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let file = put_file(&s, &phone, &[("a", &["1"])]);
        let root = put_index(&s, &phone, &[file]);
        name_root(&mut phone, root).await;
        let refuses = Refuses {
            homeserver: &s.w.homeserver,
            writes: false,
        };
        let homeserver: &dyn HistoryHomeserver = if refused {
            &refuses
        } else {
            spoil(&s, StoredKind::Root, &root, None);
            s.w.homeserver.as_ref()
        };
        assert_eq!(run_at(&mut phone, homeserver).await, 1);
        assert_rests(&s, &mut phone, homeserver, &format!("refused: {refused}")).await;
        // A renewed certificate may have the access that this one lacks.
        renew(&s, &mut phone, "phone").await;
        assert_eq!(run_at(&mut phone, homeserver).await, 1);
        assert_rests(&s, &mut phone, homeserver, "renewed").await;
    }
}

/// An index sealed under a key the app lacks is read again once the key is there, and one of a
/// later version isn't.
#[tokio::test]
async fn test_history_rests_after_an_index_it_cant_read_yet() {
    for later_version in [true, false] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let file = put_file(&s, &phone, &[("a", &["1"])]);
        let root = if later_version {
            put_stored(&s, &phone, StoredKind::Root, br#"{"v":2}"#)
        } else {
            let update = Index::with_files(None, [&file], None).unwrap().unwrap();
            let page = update.pages[0].to_json().unwrap();
            let page = put_stored(&s, &phone, StoredKind::Page, &page);
            let root = update.root(&[page]).unwrap().to_json().unwrap();
            put_closed(&s, &phone, StoredKind::Root, &root)
        };
        name_root(&mut phone, root).await;
        let homeserver = s.w.homeserver.as_ref();
        assert_eq!(run_at(&mut phone, homeserver).await, 1);
        assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
        assert_rests(&s, &mut phone, homeserver, "closed").await;
        phone.state.scope_keys.keys.extend(next_key(&s).keys);
        let tasks = if later_version { 0 } else { 2 };
        assert_eq!(run_at(&mut phone, homeserver).await, tasks);
        let listed = Moved::Listed(vec![file.name]);
        let now = moved(&s, &phone, "a").await;
        assert_eq!(now, if later_version { MOVED_LATER } else { listed });
    }
}

/// After a provider loss, an app that can't join the indexes asks once: where the Homeserver
/// refuses the listing or the write, and where a root is gone, of a later version, or beside a name
/// that isn't one.
#[tokio::test]
async fn test_history_rests_after_indexes_it_cant_join() {
    for case in ["listing", "write", "lost", "later version", "name"] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        for natural in ["a", "b"] {
            let file = put_file(&s, &phone, &[(natural, &["1"])]);
            put_index(&s, &phone, &[file]);
        }
        match case {
            "lost" => spoil(&s, StoredKind::Root, &[1; 32], Some(b"{}")),
            "later version" => {
                put_stored(&s, &phone, StoredKind::Root, br#"{"v":2}"#);
            }
            _ => {}
        }
        lose_service(&s, 1);
        follow_the_loss(&mut phone).await;
        let refuses = Refuses {
            homeserver: &s.w.homeserver,
            writes: case == "write",
        };
        let names = Lists::new(&s, |_, mut names| {
            names.push("cut".into());
            names
        });
        let homeserver: &dyn HistoryHomeserver = match case {
            "listing" | "write" => &refuses,
            "name" => &names,
            _ => s.w.homeserver.as_ref(),
        };
        assert!(run_at(&mut phone, homeserver).await > 0, "{case}");
        let later = case == "later version";
        let cant_tell = Moved::CantTell { later };
        assert_eq!(moved(&s, &phone, "a").await, cant_tell, "{case}");
        assert_rests(&s, &mut phone, homeserver, case).await;
        // A record somebody waits for has it asked again, once.
        assert_eq!(index_of(&s, &mut phone, &["a"]).await, 0);
        assert!(run_at(&mut phone, homeserver).await > 0, "{case}");
        assert_rests(&s, &mut phone, homeserver, case).await;
    }
}

/// An app that may not write the history record doesn't ask what it could join it from, and one
/// that can't read the write it refuses leaves that one alone.
#[tokio::test]
async fn test_history_rests_where_it_may_not_write_over_the_record() {
    let s = with_history();
    let policy = Policy::new("sample-a", &["sample-update"]);
    let items = Collection::new("sample.items", policy.clone());
    let record = Collection::new("sample.history", policy.permanent(None));
    *s.protocol.collections.lock().unwrap() = Some(vec![items, record.clone()]);
    let mut reader = joined(&s, "reader").await;
    let mut writer = join_scoped(&s, "writer", &["sample-a", "sample-update"]).await;
    writer.receive(None).await.unwrap();
    let unread = json!({ "v": 1 }).to_string().into_bytes();
    let target = RecordTarget::new(record, b"");
    writer.put_record(&target, &unread, vec![]).await.unwrap();
    reader.receive(None).await.unwrap();
    assert_eq!(background(&s, &mut reader).await, 0);
    let homeserver = s.w.homeserver.as_ref();
    assert_rests(&s, &mut reader, homeserver, "may not write").await;

    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, &[file]);
    name_root(&mut phone, root).await;
    tablet.receive(None).await.unwrap();
    *s.protocol.forbidden.lock().unwrap() = Some("x".into());
    let later = json!({ "v": 2, "index": b64(&root), "items": ["x"] });
    let later = later.to_string().into_bytes();
    tablet.put_record(&history(), &later, vec![]).await.unwrap();
    phone.receive(None).await.unwrap();
    background(&s, &mut phone).await;
    let homeserver = s.w.homeserver.as_ref();
    assert_rests(&s, &mut phone, homeserver, "refused, of a later version").await;
}

/// Copies whose files the Homeserver refuses, or hasn't, or that have less than the copy, are
/// compared once.
#[tokio::test]
async fn test_history_rests_with_copies_that_stay() {
    for case in ["refused", "gone", "less", "later version"] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        let target = s.target("a");
        let live = phone.put_record(&target, &value(&["1"]), vec![]).await;
        live.unwrap();
        tablet.receive(None).await.unwrap();
        let mut file = put_file(
            &s,
            &phone,
            &[("a", if case == "less" { &[] } else { &["1"] })],
        );
        if case == "later version" {
            let name = put_stored(&s, &phone, StoredKind::File, br#"{"v":2}"#);
            let key = phone.record_key(&target).unwrap();
            file = ListedFile::new(name, &[key]).unwrap();
        }
        let root = put_index(&s, &phone, std::slice::from_ref(&file));
        name_root(&mut phone, root).await;
        s.protocol.has_history.store(false, SeqCst);
        phone.delete_record(&target, vec![]).await.unwrap();
        s.protocol.has_history.store(true, SeqCst);
        tablet.receive(None).await.unwrap();
        assert_eq!(index_of(&s, &mut tablet, &["a"]).await, 2);
        if case == "gone" {
            spoil(&s, StoredKind::File, &file.name, None);
        }
        let refuses = Refuses {
            homeserver: &s.w.homeserver,
            writes: false,
        };
        let homeserver: &dyn HistoryHomeserver = match case {
            "refused" => &refuses,
            _ => s.w.homeserver.as_ref(),
        };
        assert_eq!(run_at(&mut tablet, homeserver).await, 1, "{case}");
        let key = tablet.record_key(&target).unwrap();
        let copy = tablet.shared_record(&key).await.unwrap();
        assert!(copy.unwrap().deleted, "{case}");
        assert_rests(&s, &mut tablet, homeserver, case).await;
        if case == "refused" {
            // A renewed certificate may have the access that this one lacks.
            renew(&s, &mut tablet, "tablet").await;
            assert_eq!(background(&s, &mut tablet).await, 1);
            assert!(tablet.shared_record(&key).await.unwrap().is_none());
        }
    }
}

/// An app that moves records and may not read or write the folder is refused once: for the root
/// that another app named, for the listing before the first file, or for the write of that file.
/// It deletes nothing meanwhile. With a renewed certificate or after a restart it asks again, and
/// moves.
#[tokio::test]
async fn test_history_moving_app_is_refused_once() {
    for case in ["root", "listing", "write"] {
        for restarts in [false, true] {
            let what = format!("{case}, restarts: {restarts}");
            let (s, mut phone) = Box::pin(with_finished_records()).await;
            if case == "root" {
                let file = put_file(&s, &phone, &[("z", &["1"])]);
                let root = put_index(&s, &phone, &[file]);
                name_root(&mut phone, root).await;
            }
            let files = paths(&s, StoredKind::File).len();
            let refuses = Refuses {
                homeserver: &s.w.homeserver,
                writes: case == "write",
            };
            let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
            let tasks = finish_at(&refuses, &mut phone, &mut run).await;
            // Before the first write, the folder is listed.
            assert_eq!(tasks, if case == "write" { 2 } else { 1 }, "{what}");
            assert_moving_rests(&s, &mut phone, &refuses, &what).await;
            // Nothing tells the app that the user granted the folder.
            assert_moving_rests(&s, &mut phone, s.w.homeserver.as_ref(), &what).await;
            assert!(RECORDS.iter().all(|r| live_at_dispatch(&s, &phone, r)));
            assert_eq!(paths(&s, StoredKind::File).len(), files, "{what}");
            if case == "root" {
                assert_eq!(moved(&s, &phone, "z").await, MOVED_LOST, "{what}");
            }
            if restarts {
                phone = restarted(&s, phone).await;
            } else {
                renew(&s, &mut phone, "phone").await;
            }
            move_all(&s, &mut phone).await;
            assert_eq!(paths(&s, StoredKind::File).len(), files + 2, "{what}");
            assert!(!live_at_dispatch(&s, &phone, "r0"), "{what}");
        }
    }
}

/// An app whose access ended after it read the index keeps each copy whose file it is refused, and
/// comes to rest too.
#[tokio::test]
async fn test_history_moving_app_keeps_a_copy_whose_file_is_refused() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let target = s.target("a");
    let live = value(&["1"]);
    phone.put_record(&target, &live, vec![]).await.unwrap();
    tablet.receive(None).await.unwrap();
    move_record(&s, &mut phone, "a", &["1"]).await;
    let key = tablet.record_key(&target).unwrap();
    tablet.receive(None).await.unwrap();
    // The root and its page, with access, then the file without.
    let mut run = HistoryRun::moving(Vec::new());
    for _ in 0..2 {
        let task = tablet.next_history_task(&mut run).await.unwrap().unwrap();
        let answer = task.run(s.w.homeserver.as_ref()).await;
        tablet.finish_history_task(&mut run, answer).await.unwrap();
    }
    let refuses = Refuses {
        homeserver: &s.w.homeserver,
        writes: false,
    };
    assert_eq!(finish_at(&refuses, &mut tablet, &mut run).await, 1);
    // A run that only reads takes the refusal as one that says nothing of the copy.
    let mut run = HistoryRun::moving(Vec::new());
    assert_eq!(finish_at(&refuses, &mut tablet, &mut run).await, 1);
    assert_moving_rests(&s, &mut tablet, &refuses, "file").await;
    let copy = tablet.shared_record(&key).await.unwrap().unwrap();
    assert!(copy.deleted);
    assert_eq!(copy.content.value(), Some(live.as_slice()));
    renew(&s, &mut tablet, "tablet").await;
    let mut run = HistoryRun::moving(Vec::new());
    assert_eq!(finish(&s, &mut tablet, &mut run).await, 1);
    assert_eq!(tablet.shared_record(&key).await.unwrap(), None);
}

/// The records of a history file that is too large for the Homeserver stay at the Dispatch, and
/// the app moves others. After a restart, or with a renewed certificate, it tries that file again.
#[tokio::test]
async fn test_history_file_too_large_for_the_homeserver_holds_nothing_else_up() {
    for renewed in [false, true] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let mut homeserver = Failing::after(&s.w.homeserver, usize::MAX);
        homeserver.refuses = Some((StoredKind::File, TransportError::TooLarge(1)));
        let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
        // The folder's listing, and the file.
        assert_eq!(finish_at(&homeserver, &mut phone, &mut run).await, 2);
        move_all(&s, &mut phone).await;
        for (at, natural) in RECORDS.iter().enumerate() {
            let moved_away = (4..8).contains(&at);
            assert_eq!(
                live_at_dispatch(&s, &phone, natural),
                !moved_away,
                "{natural}"
            );
        }
        assert_moving_rests(&s, &mut phone, s.w.homeserver.as_ref(), "one file").await;
        // The two left of the others don't fill a file.
        assert!(movable(&s, &phone).await.is_empty());
        if renewed {
            renew(&s, &mut phone, "phone").await;
        } else {
            phone = restarted(&s, phone).await;
        }
        move_all(&s, &mut phone).await;
        assert_eq!(paths(&s, StoredKind::File).len(), 2);
        assert!(!live_at_dispatch(&s, &phone, "r0"));
    }
}

/// Each file is tried once where the Homeserver takes none of that size. Where a page or a root is
/// too large, no file can be listed, so the app writes no other.
#[tokio::test]
async fn test_history_rests_where_everything_is_too_large_for_the_homeserver() {
    for (kind, runs) in [
        (StoredKind::File, 3),
        (StoredKind::Page, 1),
        (StoredKind::Root, 1),
    ] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let mut homeserver = Failing::after(&s.w.homeserver, usize::MAX);
        homeserver.refuses = Some((kind, TransportError::TooLarge(1)));
        for _ in 0..runs {
            let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
            assert!(finish_at(&homeserver, &mut phone, &mut run).await > 0);
        }
        assert_moving_rests(&s, &mut phone, &homeserver, &format!("{kind:?}")).await;
        assert!(RECORDS.iter().all(|r| live_at_dispatch(&s, &phone, r)));
        let files = usize::from(kind != StoredKind::File);
        assert_eq!(paths(&s, StoredKind::File).len(), files, "{kind:?}");
        let mut phone = restarted(&s, phone).await;
        for _ in 0..2 {
            move_all(&s, &mut phone).await;
        }
        assert_eq!(paths(&s, StoredKind::File).len(), 2, "{kind:?}");
        assert!(!live_at_dispatch(&s, &phone, "r0"), "{kind:?}");
    }
}

/// A run that moves records, at `homeserver`, with those of [`RECORDS`] that `moves` says: how many
/// tasks it had.
async fn moving_run(
    s: &Setup,
    app: &mut App,
    homeserver: &dyn HistoryHomeserver,
    moves: bool,
) -> usize {
    let mut finished = finished_since(s, app, 0).await;
    finished.retain(|_| moves);
    finish_at(homeserver, app, &mut HistoryRun::moving(finished)).await
}

/// The next run that moves records has no task, and asks the Dispatch nothing.
async fn assert_moving_run_rests(
    s: &Setup,
    app: &mut App,
    homeserver: &dyn HistoryHomeserver,
    moves: bool,
) {
    let asked = s.router.log().len();
    assert_eq!(moving_run(s, app, homeserver, moves).await, 0);
    assert_eq!(s.router.log().len(), asked);
}

/// With nothing left of the index, an app that moves records has nothing to do until it has a
/// history file to begin another one with.
#[tokio::test]
async fn test_history_moving_app_rests_after_all_of_the_index_was_lost() {
    let (s, mut phone) = with_finished_records().await;
    let lost = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&lost));
    name_root(&mut phone, root).await;
    for kind in [StoredKind::Root, StoredKind::Page, StoredKind::File] {
        for path in paths(&s, kind) {
            s.w.homeserver.remove(s.w.alice.public(), &path);
        }
    }
    let homeserver = s.w.homeserver.as_ref();
    assert!(moving_run(&s, &mut phone, homeserver, false).await > 0);
    assert_moving_run_rests(&s, &mut phone, homeserver, false).await;
    assert_rests(&s, &mut phone, homeserver, "lost").await;
    assert!(moving_run(&s, &mut phone, homeserver, true).await > 0);
    assert!(!live_at_dispatch(&s, &phone, "r0"));
    assert_eq!(paths(&s, StoredKind::File).len(), 2);
}

/// A listing with a name that isn't a file's stops the first move and, after a provider loss, the
/// joining, in the run that finds it and not again.
#[tokio::test]
async fn test_history_moving_app_rests_after_a_listing_it_cant_read() {
    for lost in [false, true] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        if lost {
            lose_service(&s, 1);
            follow_the_loss(&mut phone).await;
        }
        let homeserver = Lists::new(&s, |_, mut names| {
            names.push("cut".into());
            names
        });
        let tasks = moving_run(&s, &mut phone, &homeserver, true).await;
        assert_eq!(tasks, 1, "{lost}");
        assert_moving_run_rests(&s, &mut phone, &homeserver, true).await;
        assert!(live_at_dispatch(&s, &phone, "r0"), "{lost}");
        // It is listed again for a record somebody waits for, or after a restart.
        if lost {
            assert_eq!(index_of(&s, &mut phone, &["z"]).await, 0);
        } else {
            phone = restarted(&s, phone).await;
            phone.receive(None).await.unwrap();
        }
        assert!(moving_run(&s, &mut phone, s.w.homeserver.as_ref(), true).await > 0);
        assert!(!live_at_dispatch(&s, &phone, "r0"), "{lost}");
        assert_eq!(moved(&s, &phone, "z").await, Moved::NotListed, "{lost}");
    }
}

/// While a batch has no answer, an app that moves records can't list a lost part of the index
/// again. It asks for it once, and goes on after the answer.
#[tokio::test]
async fn test_history_moving_app_rests_while_it_cant_write() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&file));
    name_root(&mut phone, root).await;
    spoil(&s, StoredKind::Root, &root, None);
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    let unanswered = phone
        .put_record(&s.target("b"), &value(&["1"]), vec![])
        .await;
    assert!(unanswered.unwrap_err().kept_batch().is_some());
    let homeserver = s.w.homeserver.as_ref();
    assert_eq!(moving_run(&s, &mut phone, homeserver, false).await, 1);
    assert_moving_run_rests(&s, &mut phone, homeserver, false).await;
    phone.receive(None).await.unwrap();
    assert!(moving_run(&s, &mut phone, homeserver, false).await > 1);
    let listed = Moved::Listed(vec![file.name]);
    assert_eq!(moved(&s, &phone, "a").await, listed);
}

/// A joined index that the account has no room to name is refused once, whether the run moves
/// records or not. With room, a restart asks again.
#[tokio::test]
async fn test_history_join_without_room_for_the_record_is_refused_once() {
    for moving in [false, true] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        phone
            .put_record(&s.target("b"), &value(&["1"]), vec![])
            .await
            .unwrap();
        for natural in ["a", "c"] {
            let file = put_file(&s, &phone, &[(natural, &["1"])]);
            put_index(&s, &phone, &[file]);
        }
        lose_service(&s, 1);
        follow_the_loss(&mut phone).await;
        let limit = std::mem::take(&mut s.w.dispatch.lock().ops_limits.max_record_keys);
        let run = || {
            if moving {
                HistoryRun::moving(Vec::new())
            } else {
                HistoryRun::reading()
            }
        };
        let homeserver = s.w.homeserver.as_ref();
        let (_, error) = failed_at(homeserver, &mut phone, &mut run()).await;
        assert_eq!(error.code(), Some(ErrorCode::QuotaExceeded), "{moving}");
        let asked = s.router.log().len();
        for mut run in [run(), HistoryRun::reading()] {
            assert_eq!(finish(&s, &mut phone, &mut run).await, 0, "{moving}");
        }
        assert_eq!(s.router.log().len(), asked, "{moving}");
        s.w.dispatch.lock().ops_limits.max_record_keys = limit;
        let mut phone = restarted(&s, phone).await;
        finish(&s, &mut phone, &mut run()).await;
        assert!(matches!(moved(&s, &phone, "a").await, Moved::Listed(_)));
    }
}

/// An idle run reads what waits for a file, not every record the app holds or ever saw deleted:
/// those of its histories' own collections neither, nor those of others.
#[tokio::test]
async fn test_history_idle_run_goes_through_no_collection() {
    let s = with_history();
    s.protocol.only_sub_histories.store(true, SeqCst);
    let fixed = Policy::new("sample-a", &["sample-a"]);
    let items = Collection::with_sub_scopes("sample.items", fixed.clone());
    let histories = Collection::with_sub_scopes("sample.history", fixed.clone().permanent(None));
    let closed = Collection::new("sample.closed", fixed.clone().permanent(None));
    let loose = Collection::new("sample.loose", fixed);
    let store = Arc::new(Counting::default());
    let collections = vec![
        items.clone(),
        histories.clone(),
        closed.clone(),
        loose.clone(),
    ];
    let mut phone = wallet_on(&s, store.clone(), collections).await;
    phone.receive(None).await.unwrap();
    let shop = items.sub_scope("shop").unwrap();
    let (gone, file) = put_history_of(&s, &phone, &shop);
    let folder = format!("{FOLDER}shop/");
    let roots = StoredKind::Root.folder(&folder);
    let root = s.w.homeserver.paths(&s.w.alice.public(), &roots).remove(0);
    let root = unb64_array(root.rsplit('/').next().unwrap()).unwrap();
    let record = RecordTarget::new(histories.sub_scope("shop").unwrap(), b"");
    let pointer = HistoryPointer::new(root).to_json().unwrap();
    phone.put_record(&record, &pointer, vec![]).await.unwrap();
    for collection in [&shop, &closed, &loose] {
        fill(&mut phone, collection, 5, 0).await;
    }
    for n in 0..5 {
        let target = RecordTarget::new(loose.clone(), format!("n{n}").as_bytes());
        phone.delete_record(&target, vec![]).await.unwrap();
    }
    background(&s, &mut phone).await;
    let answer = phone.moved(&shop.name, &shop.policy, &gone, 0).await;
    assert_eq!(answer.unwrap(), Moved::Listed(vec![file.name]));
    for mut run in [HistoryRun::reading(), HistoryRun::moving(Vec::new())] {
        store.take();
        assert_eq!(finish(&s, &mut phone, &mut run).await, 0);
        assert_eq!(store.take().index_scans, 0);
    }
}

/// After a provider loss any record held may name a history of a sub-scope, so a run goes through
/// them, once: an idle one costs the same however many there are. It still finds the history of a
/// record written since.
#[tokio::test]
async fn test_history_idle_run_goes_through_the_records_held_once() {
    let s = with_history();
    let fixed = Policy::new("sample-a", &["sample-a"]);
    let items = Collection::with_sub_scopes("sample.items", fixed.clone());
    let histories = Collection::with_sub_scopes("sample.history", fixed.permanent(None));
    let store = Arc::new(Counting::default());
    let mut phone = wallet_on(&s, store.clone(), vec![items.clone(), histories]).await;
    phone.receive(None).await.unwrap();
    let shop = items.sub_scope("shop").unwrap();
    fill(&mut phone, &shop, 1, 0).await;
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    let mut costs = Vec::new();
    for more in [1, 20] {
        fill(&mut phone, &shop, more, 0).await;
        background(&s, &mut phone).await;
        store.take();
        assert_eq!(background(&s, &mut phone).await, 0);
        let Reads { scans, gets, .. } = store.take();
        costs.push((scans, gets));
    }
    assert_eq!(costs[0], costs[1]);
    let cafe = items.sub_scope("cafe").unwrap();
    let (gone, file) = put_history_of(&s, &phone, &cafe);
    background(&s, &mut phone).await;
    let answer = phone.moved(&cafe.name, &cafe.policy, &gone, 0).await;
    assert_eq!(answer.unwrap(), MOVED_LATER);
    fill(&mut phone, &cafe, 1, 0).await;
    background(&s, &mut phone).await;
    let answer = phone.moved(&cafe.name, &cafe.policy, &gone, 0).await;
    assert_eq!(answer.unwrap(), Moved::Listed(vec![file.name]));
}

/// The Homeserver refuses an index, or the file of a copy, and the app takes a renewed certificate
/// before that answer. It says nothing of the renewed one, under which the next run asks again.
#[tokio::test]
async fn test_history_refusal_from_before_a_renewal_is_asked_for_again() {
    for of_copy in [false, true] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        let (target, first) = (s.target("a"), value(&["1"]));
        phone.put_record(&target, &first, vec![]).await.unwrap();
        tablet.receive(None).await.unwrap();
        let file = move_record(&s, &mut phone, "a", &["1"]).await;
        tablet.receive(None).await.unwrap();
        if of_copy {
            assert_eq!(index_of(&s, &mut tablet, &["a"]).await, 2);
        }
        let refuses = Refuses {
            homeserver: &s.w.homeserver,
            writes: false,
        };
        let mut run = HistoryRun::reading();
        let task = tablet.next_history_task(&mut run).await.unwrap().unwrap();
        let answer = task.run(&refuses).await;
        renew(&s, &mut tablet, "tablet").await;
        tablet.finish_history_task(&mut run, answer).await.unwrap();
        drop(run);
        if !of_copy {
            assert_eq!(moved(&s, &tablet, "a").await, MOVED_LATER);
        }
        // The root and its page, where it hasn't read them, then the file.
        let tasks = background(&s, &mut tablet).await;
        assert_eq!(tasks, if of_copy { 1 } else { 3 });
        let key = tablet.record_key(&s.target("a")).unwrap();
        assert!(tablet.shared_record(&key).await.unwrap().is_none());
        assert_eq!(moved(&s, &tablet, "a").await, Moved::Listed(vec![file]));
    }
}
