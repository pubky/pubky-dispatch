//! Moving records while something goes wrong (Dispatch spec 10.4): a stop anywhere, for a moment or
//! for months, a provider loss, another Homeserver, and a side that refuses or doesn't answer.

use std::collections::BTreeSet;

use super::movable::movable;
use super::moving::{
    Failing, MOVE_AFTER, RECORDS, assert_no_left_overs, big, finished_of, finished_since, found_by,
    found_in_files, held, live_at_dispatch, move_all, paths, put_value, with_finished_records,
};
use super::*;
#[cfg(feature = "tokio")]
use crate::app::tests::undecided::Asked;

/// One more than fit a history file, whose records take three batches to delete.
pub(super) const SMALL: [&str; 17] = [
    "s00", "s01", "s02", "s03", "s04", "s05", "s06", "s07", "s08", "s09", "s10", "s11", "s12",
    "s13", "s14", "s15", "s16",
];

/// A value of which sixteen fill a history file.
pub(super) fn small(id: &str) -> Vec<u8> {
    value(&[id, &"x".repeat(16_000)])
}

/// `app` writes [`SMALL`], and their time comes.
pub(super) async fn put_small(s: &Setup, app: &mut App) {
    for natural in SMALL {
        put_value(s, app, natural, &small(natural)).await;
    }
    s.w.clock.advance_ms(MOVE_AFTER);
    app.receive(None).await.unwrap();
}

pub(super) async fn small_run(s: &Setup, app: &App) -> HistoryRun {
    HistoryRun::moving(finished_of(s, app, &SMALL, 0).await)
}

/// The app moves what it can of [`SMALL`]: a first run ends what an earlier one left, the second
/// finds what is still to move.
pub(super) async fn move_small(s: &Setup, app: &mut App) {
    for _ in 0..2 {
        let mut run = small_run(s, app).await;
        finish(s, app, &mut run).await;
    }
}

/// Where a run stops.
#[derive(Clone, Copy, Debug)]
enum Stop {
    /// After so many writes and deletes at the Homeserver, which then answers no more.
    Homeserver(usize),
    /// After so many answers of the Homeserver: the next task runs, and its answer isn't taken.
    Answers(usize),
    /// So many batches go through, and the next one doesn't leave the device.
    Unsent(usize),
    /// So many batches go through, and the next one isn't applied, which the app can't tell.
    Unanswered(usize),
    /// So many batches go through, and the next one is applied, which the app can't tell.
    AnswerLost(usize),
}

const STOPS: [fn(usize) -> Stop; 5] = [
    Stop::Homeserver,
    Stop::Answers,
    Stop::Unsent,
    Stop::Unanswered,
    Stop::AnswerLost,
];

/// Go on with `run` until `stop`: whether that came, with the answer the app didn't take.
async fn run_until(
    s: &Setup,
    app: &mut App,
    run: &mut HistoryRun,
    stop: Stop,
) -> (bool, Option<HistoryAnswer>) {
    let path = "/ops".to_owned();
    let (mut writes, mut answers) = (usize::MAX, usize::MAX);
    match stop {
        Stop::Homeserver(after) => writes = after,
        Stop::Answers(after) => answers = after,
        Stop::Unsent(after) => s.w.dispatch.fail_next(Fault::Unreachable { path, after }),
        Stop::Unanswered(after) => s.w.dispatch.fail_next(Fault::Unanswered { path, after }),
        Stop::AnswerLost(after) => {
            s.w.dispatch
                .fail_next(Fault::LoseAnswerAfter { path, after });
        }
    }
    let homeserver = Failing::after(&s.w.homeserver, writes);
    loop {
        match app.next_history_task(run).await {
            Ok(Some(task)) => {
                let answer = task.run(&homeserver).await;
                if answers == 0 {
                    return (true, Some(answer));
                }
                answers -= 1;
                if app.finish_history_task(run, answer).await.is_err() {
                    return (true, None);
                }
            }
            Ok(None) => {
                s.w.dispatch.lock().faults.clear();
                return (homeserver.left.load(SeqCst) == 0, None);
            }
            Err(_) => return (true, None),
        }
    }
}

/// Nothing that `app` holds is in doubt, and no note is left.
pub(super) async fn assert_settled(app: &App, what: &str) {
    assert_eq!(app.alarm(), None, "{what}");
    assert!(app.flagged_writes().await.unwrap().is_empty(), "{what}");
    let notes = app.reader().scan_raw("histn/").await.unwrap();
    assert!(notes.is_empty(), "{what}");
}

/// The sole page of the named index lists exactly the files at the Homeserver.
async fn assert_all_files_listed(s: &Setup, app: &App) {
    let root = stored_json(s, app, StoredKind::Root, &named_root(app).await);
    let pages = root["pages"].as_array().unwrap();
    assert_eq!(pages.len(), 1);
    let name = unb64_array(pages[0].as_str().unwrap()).unwrap();
    let page = stored_json(s, app, StoredKind::Page, &name);
    let files = page["files"].as_array().unwrap();
    assert_no_left_overs(s, files.len());
    let listed = files.iter().map(|file| {
        let name = unb64_array(file["name"].as_str().unwrap()).unwrap();
        StoredKind::File.path(FOLDER, &name)
    });
    assert_eq!(
        BTreeSet::from_iter(paths(s, StoredKind::File)),
        BTreeSet::from_iter(listed)
    );
}

/// An app whose calls can be dropped at a read of `store`.
#[cfg(feature = "tokio")]
pub(super) async fn joined_on(s: &Setup, name: &str, store: &Arc<Asked>) -> App {
    let request = s.approve(&app_keys(name), &ALL_PERMISSIONS);
    let env = s.env_on(store.clone());
    let app = App::join(env, s.protocol.clone(), World::config(), request);
    let mut app = app.await.unwrap();
    app.env.store = StoreHandle::blocking(store.clone());
    app
}

/// A copy goes only once the device keeps what its file has, so that it shows without the
/// Homeserver. Where the call that takes a written index is dropped before that, the index is
/// written once more, and the file isn't.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn test_history_copy_stays_until_the_device_keeps_its_file() {
    let s = with_history();
    let store = Arc::new(Asked::default());
    let mut phone = joined_on(&s, "phone", &store).await;
    for natural in RECORDS {
        put_value(&s, &mut phone, natural, &big(natural)).await;
    }
    s.w.clock.advance_ms(MOVE_AFTER);
    phone.receive(None).await.unwrap();

    let history = b64(&phone.record_key(&history()).unwrap());
    let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
    let mut file = None;
    while let Some(task) = phone.next_history_task(&mut run).await.unwrap() {
        s.w.homeserver.set_down(true);
        for natural in RECORDS {
            if held(&s, &phone, natural).await.is_none() {
                let found = look_up(&s, &phone, &[natural]).await;
                assert_eq!(found, [Found::Values(vec![big(natural)])], "{natural}");
            }
        }
        s.w.homeserver.set_down(false);
        let answer = task.run(s.w.homeserver.as_ref()).await;
        let taken = phone.finish_history_task(&mut run, answer);
        match &paths(&s, StoredKind::File)[..] {
            [path] if file.is_none() => {
                let name = path.rsplit('/').next().unwrap();
                store
                    .drop_at(format!("histf/{history}/{name}"), 0, taken)
                    .await;
                file = Some(path.clone());
            }
            _ => taken.await.unwrap(),
        }
    }
    assert!(paths(&s, StoredKind::File).contains(&file.unwrap()));
    assert!(held(&s, &phone, RECORDS[7]).await.is_none());
    assert_no_left_overs(&s, 2);
    assert_settled(&phone, "the end").await;
}

/// A file of many records takes several batches. A stop before, between and after them loses
/// nothing, and the next run ends the move with no second file.
#[tokio::test]
async fn test_history_moves_on_after_a_stop_between_batches() {
    for stops in STOPS {
        for after in 0.. {
            let stop = stops(after);
            let s = with_history();
            let mut phone = joined(&s, "phone").await;
            Box::pin(put_small(&s, &mut phone)).await;
            let mut run = small_run(&s, &phone).await;
            let (stopped, _) = Box::pin(run_until(&s, &mut phone, &mut run, stop)).await;
            drop(run);
            let mut other = joined(&s, "during").await;
            found_by(&s, &mut other, &SMALL, small).await;
            let mut phone = restarted(&s, phone).await;
            phone.receive(None).await.unwrap();
            Box::pin(move_small(&s, &mut phone)).await;
            let mut other = joined(&s, "after").await;
            let filed = found_by(&s, &mut other, &SMALL, small).await;
            assert_eq!(filed.len(), 16, "{stop:?}");
            assert_no_left_overs(&s, 1);
            assert_settled(&phone, &format!("{stop:?}")).await;
            if !stopped {
                break;
            }
            assert!(after < 12, "the run doesn't end");
        }
    }
}

/// The app comes back 40 days after the stop, past the time in which its kept batch may go again.
/// Meanwhile another app moved the same records, and the scope keys changed.
#[tokio::test]
async fn test_history_moves_on_after_a_stop_for_months() {
    for stops in STOPS {
        for after in 0.. {
            let stop = stops(after);
            let s = with_history();
            let mut phone = joined(&s, "phone").await;
            let mut tablet = joined(&s, "tablet").await;
            Box::pin(put_small(&s, &mut phone)).await;
            let mut run = small_run(&s, &phone).await;
            let (stopped, _) = Box::pin(run_until(&s, &mut phone, &mut run, stop)).await;
            drop(run);
            s.w.clock.advance_ms(40 * DAY_MS);
            tablet.receive(None).await.unwrap();
            s.w.next_doc(|body| body.data_epoch = 2);
            store_parts_for(&s, &tablet.cert().clone());
            store_parts_for(&s, &phone.cert().clone());
            tablet.receive(None).await.unwrap();
            Box::pin(move_small(&s, &mut tablet)).await;
            found_by(&s, &mut tablet, &SMALL, small).await;

            let mut phone = restarted(&s, phone).await;
            phone.receive(None).await.unwrap();
            Box::pin(move_small(&s, &mut phone)).await;
            let mut other = joined(&s, "after").await;
            let filed = found_by(&s, &mut other, &SMALL, small).await;
            assert_eq!(filed.len(), 16, "{stop:?}");
            assert_all_files_listed(&s, &other).await;
            assert!(paths(&s, StoredKind::File).len() <= 2, "{stop:?}");
            assert_settled(&phone, &format!("{stop:?}")).await;
            if !stopped {
                break;
            }
            assert!(after < 12, "the run doesn't end");
        }
    }
}

/// Two apps that hold an index already move the same file of many records at once.
#[tokio::test]
async fn test_history_two_apps_move_many_records_at_once() {
    for ahead in 0..6 {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let mut tablet = joined(&s, "tablet").await;
        move_all(&s, &mut phone).await;
        Box::pin(put_small(&s, &mut phone)).await;
        tablet.receive(None).await.unwrap();
        background(&s, &mut tablet).await;
        let mut runs = [small_run(&s, &phone).await, small_run(&s, &tablet).await];
        let mut apps = [phone, tablet];
        let mut tasks = [0, 0];
        loop {
            // The first one is ahead by so many tasks.
            let next = usize::from(tasks[0] >= tasks[1] + ahead);
            let mut went = false;
            for at in [next, 1 - next] {
                let task = apps[at].next_history_task(&mut runs[at]).await.unwrap();
                let Some(task) = task else {
                    continue;
                };
                let answer = task.run(s.w.homeserver.as_ref()).await;
                let run = &mut runs[at];
                apps[at].finish_history_task(run, answer).await.unwrap();
                tasks[at] += 1;
                went = true;
                break;
            }
            if !went {
                break;
            }
            assert!(tasks[0] + tasks[1] < 80);
        }
        for app in &mut apps {
            app.receive(None).await.unwrap();
            move_small(&s, app).await;
            assert_settled(app, &format!("{ahead}")).await;
        }
        let mut other = joined(&s, "after").await;
        assert_eq!(found_by(&s, &mut other, &SMALL, small).await.len(), 16);
        assert_eq!(found_by(&s, &mut other, &RECORDS, big).await.len(), 8);
        assert_all_files_listed(&s, &other).await;
    }
}

/// An app that hears of another one's index before it names its own builds on that one, with an
/// index there before both and without.
#[tokio::test]
async fn test_history_names_no_index_over_one_it_heard_of() {
    for begun in [false, true] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        if begun {
            let file = put_file(&s, &phone, &[("z", &["1"])]);
            let root = put_index(&s, &phone, &[file]);
            name_root(&mut phone, root).await;
        }
        Box::pin(put_small(&s, &mut phone)).await;
        background(&s, &mut phone).await;
        let mut tablet = joined(&s, "tablet").await;
        tablet.list_collection(&items()).await.unwrap();
        tablet.read_record(&history()).await.unwrap();
        background(&s, &mut tablet).await;
        let mut run = small_run(&s, &phone).await;
        // Without an index the app lists the roots first. Then it writes the file and its index.
        let stop = Stop::Answers(usize::from(!begun));
        let (_, written) = run_until(&s, &mut phone, &mut run, stop).await;
        move_all(&s, &mut tablet).await;
        phone.receive(None).await.unwrap();
        phone
            .finish_history_task(&mut run, written.unwrap())
            .await
            .unwrap();
        finish(&s, &mut phone, &mut run).await;
        let mut other = joined(&s, "after").await;
        assert_eq!(found_by(&s, &mut other, &RECORDS, big).await.len(), 8);
        assert_eq!(found_by(&s, &mut other, &SMALL, small).await.len(), 16);
        let listed = matches!(moved(&s, &other, "z").await, Moved::Listed(_));
        assert_eq!(listed, begun);
        move_small(&s, &mut phone).await;
        assert_no_left_overs(&s, 3 + usize::from(begun));
        assert_settled(&phone, &format!("{begun}")).await;
    }
}

/// An app that stopped before its first index was named goes on to remove that index, at any point
/// of another app's first move, which joins it. The index that is named then has all its parts, and
/// nothing counts as lost.
#[tokio::test]
async fn test_history_joins_an_index_that_its_app_removes() {
    for ahead in 0.. {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let mut tablet = joined(&s, "tablet").await;
        tablet.list_collection(&items()).await.unwrap();
        let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
        let (stopped, _) = run_until(&s, &mut phone, &mut run, Stop::Answers(1)).await;
        assert!(stopped);
        drop(run);
        let left = paths(&s, StoredKind::Root);
        assert_eq!(left.len(), 1);
        // The app that stopped finds no history record, and is about to remove its index.
        let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
        let removal = phone.next_history_task(&mut run).await.unwrap().unwrap();
        let mut joins = HistoryRun::moving(finished_since(&s, &tablet, 0).await);
        let stop = Stop::Answers(ahead);
        let (goes_on, answer) = Box::pin(run_until(&s, &mut tablet, &mut joins, stop)).await;
        let removed = removal.run(s.w.homeserver.as_ref()).await;
        assert!(!paths(&s, StoredKind::Root).contains(&left[0]), "{ahead}");
        if let Some(answer) = answer {
            let taken = tablet.finish_history_task(&mut joins, answer);
            taken.await.unwrap();
        }
        Box::pin(finish(&s, &mut tablet, &mut joins)).await;
        phone.finish_history_task(&mut run, removed).await.unwrap();
        found_in_files(&s, "during").await;
        finish(&s, &mut phone, &mut run).await;
        for app in [&mut tablet, &mut phone] {
            app.receive(None).await.unwrap();
            move_all(&s, app).await;
            assert_settled(app, &format!("{ahead}")).await;
        }
        assert_eq!(found_in_files(&s, "after").await.len(), 8, "{ahead}");
        assert_eq!(paths(&s, StoredKind::Root).len(), 1, "{ahead}");
        assert_eq!(paths(&s, StoredKind::Page).len(), 1, "{ahead}");
        assert_eq!(moved(&s, &tablet, "z").await, Moved::NotListed, "{ahead}");
        if !goes_on {
            break;
        }
        assert!(ahead < 14, "the run doesn't end");
    }
}

/// An app that the Homeserver refuses the folder writes and removes nothing there, and goes on to
/// delete what another app's listed file has. Where it is refused that file too, it asks once more
/// and rests.
#[tokio::test]
async fn test_history_refused_app_deletes_what_a_listed_file_has() {
    for writes in [true, false] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        Box::pin(put_small(&s, &mut phone)).await;
        tablet.receive(None).await.unwrap();
        let refuses = Refuses {
            homeserver: &s.w.homeserver,
            writes,
        };
        if writes {
            // The listing, and the write that is refused.
            let mut run = small_run(&s, &phone).await;
            assert_eq!(finish_at(&refuses, &mut phone, &mut run).await, 2);
        }
        let mut run = small_run(&s, &tablet).await;
        let (stopped, _) = run_until(&s, &mut tablet, &mut run, Stop::Unsent(1)).await;
        assert!(stopped);
        phone.receive(None).await.unwrap();
        if !writes {
            background(&s, &mut phone).await;
        }
        let left = |s: &Setup, app: &App| {
            let live = SMALL.iter().filter(|r| live_at_dispatch(s, app, r));
            live.count()
        };
        let before = left(&s, &phone);
        assert!(before > 1);
        let there = paths_of_all(&s);
        let mut run = small_run(&s, &phone).await;
        let tasks = finish_at(&refuses, &mut phone, &mut run).await;
        // The root, its page and the file, then the pause after each batch, or the file alone.
        assert_eq!(tasks, if writes { 5 } else { 1 });
        let mut run = small_run(&s, &phone).await;
        let tasks = finish_at(&refuses, &mut phone, &mut run).await;
        assert_eq!(tasks, usize::from(!writes));
        let asked = s.router.log().len();
        let mut run = small_run(&s, &phone).await;
        assert_eq!(finish_at(&refuses, &mut phone, &mut run).await, 0);
        assert_eq!(s.router.log().len(), asked);
        assert_eq!(left(&s, &phone), if writes { 1 } else { before });
        assert_eq!(paths_of_all(&s), there);
        let mut other = joined(&s, "after").await;
        found_by(&s, &mut other, &SMALL, small).await;
    }
}

/// The provider is lost at any point of a move, with a history record this app never read: another
/// app moved records of its own meanwhile. The host goes on with the same run, a batch the app
/// kept may go out again, and the files of both apps are listed before any record is taken for one
/// that isn't.
#[tokio::test]
async fn test_history_moves_on_over_a_provider_loss_at_any_step() {
    for stops in STOPS {
        for after in 0.. {
            let stop = stops(after);
            let (s, mut phone) = Box::pin(with_finished_records()).await;
            let mut tablet = joined(&s, "tablet").await;
            // The phone doesn't read on from here, and holds none of these.
            Box::pin(put_small(&s, &mut tablet)).await;
            let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
            let (stopped, answer) = Box::pin(run_until(&s, &mut phone, &mut run, stop)).await;
            tablet.receive(None).await.unwrap();
            Box::pin(move_small(&s, &mut tablet)).await;
            lose_service(&s, 1);
            follow_the_loss(&mut phone).await;
            if let Some(answer) = answer {
                phone.finish_history_task(&mut run, answer).await.unwrap();
            }
            finish(&s, &mut phone, &mut run).await;
            for natural in &SMALL[..16] {
                assert_ne!(
                    moved(&s, &phone, natural).await,
                    Moved::NotListed,
                    "{stop:?}"
                );
            }
            let mut phone = restarted(&s, phone).await;
            phone.receive(None).await.unwrap();
            for _ in 0..2 {
                move_all(&s, &mut phone).await;
            }
            for natural in &SMALL[..16] {
                let told = moved(&s, &phone, natural).await;
                assert!(matches!(told, Moved::Listed(_)), "{stop:?}: {told:?}");
            }
            assert_eq!(found_in_files(&s, "after").await.len(), 8, "{stop:?}");
            assert_settled(&phone, &format!("{stop:?}")).await;
            if !stopped {
                break;
            }
            assert!(after < 14, "the run doesn't end");
        }
    }
}

/// A record this app first read after a provider loss has no date: another app brought it back. It
/// moves as one written at the end of the time in which the lost service could still take a write.
#[tokio::test]
async fn test_history_moves_an_undated_record_by_the_end_of_the_loss() {
    let s = with_history();
    let mut tablet = joined(&s, "tablet").await;
    let mut phone = joined(&s, "phone").await;
    for natural in RECORDS {
        put_value(&s, &mut phone, natural, &big(natural)).await;
    }
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    follow_the_loss(&mut tablet).await;
    tablet.list_collection(&items()).await.unwrap();
    let record = held(&s, &tablet, "r0").await.unwrap();
    assert_eq!(record.written_at_ms, None);
    let loss = tablet.recovery_info().await.unwrap().unwrap().loss;
    let written = tablet.last_write_ms(&record).await.unwrap();
    assert_eq!(written, Some(loss.uncertain_until_ms));
    let start = loss.uncertain_until_ms + MOVE_AFTER;
    for (now, there, files) in [(start - 1, 0, 0), (start, RECORDS.len(), 2)] {
        s.w.clock.set_ms(now);
        tablet.receive(None).await.unwrap();
        assert_eq!(movable(&s, &tablet).await.len(), there, "{now}");
        move_all(&s, &mut tablet).await;
        assert_eq!(paths(&s, StoredKind::File).len(), files, "{now}");
    }
    assert_eq!(found_in_files(&s, "after").await.len(), 8);
}

/// The files of `from` that `to` lacks, as when the user copies them over.
fn copy_files(s: &Setup, from: &TestHomeserver, to: &TestHomeserver) {
    let identity = s.w.alice.public();
    for path in from.paths(&identity, FOLDER) {
        let bytes = from.file(identity, &path).unwrap();
        to.put(identity, &path, bytes);
    }
}

/// What the Homeserver the user changes to has of the files.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Copied {
    Nothing,
    BeforeTheMove,
    AtTheChange,
}

/// The user changes the Homeserver at any point of a move, and the files come over late. No record
/// is ever taken for one that isn't listed, and in the end each is found.
#[tokio::test]
async fn test_history_moves_on_when_the_homeserver_changes_at_any_step() {
    for copied in [Copied::Nothing, Copied::BeforeTheMove, Copied::AtTheChange] {
        for after in 0.. {
            let (s, mut phone) = Box::pin(with_finished_records()).await;
            move_all(&s, &mut phone).await;
            Box::pin(put_small(&s, &mut phone)).await;
            let before = TestHomeserver::new();
            copy_files(&s, &s.w.homeserver, &before);
            let mut run = small_run(&s, &phone).await;
            let stop = Stop::Answers(after);
            let (stopped, answer) = Box::pin(run_until(&s, &mut phone, &mut run, stop)).await;
            let old = TestHomeserver::new();
            copy_files(&s, &s.w.homeserver, &old);
            // From here the same handles reach the new one, as after the user signed in there.
            for path in paths_of_all(&s) {
                s.w.homeserver.remove(s.w.alice.public(), &path);
            }
            match copied {
                Copied::Nothing => {}
                Copied::BeforeTheMove => copy_files(&s, &before, &s.w.homeserver),
                Copied::AtTheChange => copy_files(&s, &old, &s.w.homeserver),
            }
            // The old one was asked last while it was still the user's.
            if let Some(answer) = answer {
                phone.finish_history_task(&mut run, answer).await.unwrap();
            }
            finish(&s, &mut phone, &mut run).await;
            let mut phone = restarted(&s, phone).await;
            phone.receive(None).await.unwrap();
            Box::pin(move_small(&s, &mut phone)).await;
            let mut other = joined(&s, "early").await;
            background(&s, &mut other).await;
            for natural in SMALL[..16].iter().chain(&RECORDS[..8]) {
                if !live_at_dispatch(&s, &other, natural) {
                    for app in [&phone, &other] {
                        let told = moved(&s, app, natural).await;
                        assert_ne!(told, Moved::NotListed, "{copied:?} {after} {natural}");
                    }
                }
            }
            copy_files(&s, &old, &s.w.homeserver);
            Box::pin(move_small(&s, &mut phone)).await;
            let mut other = joined(&s, "after").await;
            let what = format!("{copied:?} {after}");
            assert_eq!(
                found_by(&s, &mut other, &RECORDS, big).await.len(),
                8,
                "{what}"
            );
            assert_eq!(
                found_by(&s, &mut other, &SMALL, small).await.len(),
                16,
                "{what}"
            );
            assert_settled(&phone, &what).await;
            if !stopped {
                break;
            }
            assert!(after < 12, "the run doesn't end");
        }
    }
}

fn paths_of_all(s: &Setup) -> Vec<String> {
    s.w.homeserver.paths(&s.w.alice.public(), FOLDER)
}

/// What goes wrong at each run.
#[derive(Clone, Debug)]
enum Trouble {
    /// The Homeserver takes no file of this kind.
    Homeserver(StoredKind, TransportError),
    /// The Dispatch refuses the first batch with this code.
    Dispatch(ErrorCode),
    /// The Homeserver doesn't answer at all.
    NoHomeserver,
    /// The Dispatch can't be reached.
    NoDispatch,
}

/// While one side takes nothing, each run ends without a record lost, and the runs leave no pile of
/// files at the Homeserver and none of paths in the note. Then the move goes on.
#[tokio::test]
async fn test_history_leaves_no_pile_while_nothing_gets_through() {
    let kinds = [StoredKind::File, StoredKind::Page, StoredKind::Root];
    let full = kinds.map(|kind| Trouble::Homeserver(kind, TransportError::Other("full".into())));
    let refused = kinds.map(|kind| Trouble::Homeserver(kind, TransportError::Refused("".into())));
    let codes = [
        ErrorCode::QuotaExceeded,
        ErrorCode::RateLimited,
        ErrorCode::Conflict,
    ];
    let mut troubles = Vec::from_iter(full.into_iter().chain(refused));
    troubles.extend(codes.map(Trouble::Dispatch));
    troubles.extend([Trouble::NoHomeserver, Trouble::NoDispatch]);
    for trouble in troubles {
        for has_index in [false, true] {
            let what = format!("{trouble:?} {has_index}");
            let (s, mut phone) = Box::pin(with_finished_records()).await;
            if has_index {
                let mut run = HistoryRun::moving(finished_of(&s, &phone, &RECORDS[..5], 0).await);
                finish(&s, &mut phone, &mut run).await;
            }
            let files = paths(&s, StoredKind::File).len();
            let written = s.w.dispatch.applied().len();
            for _ in 0..4 {
                let mut homeserver = Failing::after(&s.w.homeserver, usize::MAX);
                match &trouble {
                    Trouble::Homeserver(kind, error) => {
                        homeserver.refuses = Some((*kind, error.clone()));
                    }
                    Trouble::Dispatch(code) => s.w.dispatch.fail_next(Fault::Error {
                        path: "/ops".into(),
                        code: *code,
                        current: json!({ "server_time": "2026-01-01T00:00:00.000Z" }),
                    }),
                    Trouble::NoHomeserver => s.w.homeserver.set_down(true),
                    Trouble::NoDispatch => s.w.dispatch.fail_next(Fault::Unreachable {
                        path: "/ops".into(),
                        after: 0,
                    }),
                }
                let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
                while let Ok(Some(task)) = phone.next_history_task(&mut run).await {
                    let answer = task.run(&homeserver).await;
                    if phone.finish_history_task(&mut run, answer).await.is_err() {
                        break;
                    }
                }
                drop(run);
                s.w.homeserver.set_down(false);
                s.w.dispatch.lock().faults.clear();
                phone = restarted(&s, phone).await;
            }
            assert_eq!(s.w.dispatch.applied().len(), written, "{what}");
            for kind in [StoredKind::Root, StoredKind::Page] {
                let most = 1 + usize::from(has_index);
                assert!(
                    paths(&s, kind).len() <= most,
                    "{what}: {:?}",
                    paths(&s, kind)
                );
            }
            assert!(paths(&s, StoredKind::File).len() <= files + 1, "{what}");
            for (_, note) in phone.reader().scan_raw("histn/").await.unwrap() {
                let note: serde_json::Value = serde_json::from_slice(&note).unwrap();
                let own = note["d"]["own"].as_array().unwrap();
                assert!(own.len() <= 2, "{what}: {note}");
            }
            // A batch refused for a limit, or never sent, is kept and goes now.
            phone.receive(None).await.unwrap();
            found_in_files(&s, "during").await;
            for _ in 0..2 {
                move_all(&s, &mut phone).await;
            }
            assert_eq!(found_in_files(&s, "after").await.len(), 8, "{what}");
            assert_no_left_overs(&s, 2);
            assert_settled(&phone, &what).await;
        }
    }
}

/// The history record always goes with deletes, which make room for it at an account at its limits:
/// also after a stop between the first root and the batch that names it.
#[tokio::test]
async fn test_history_names_no_index_without_deletes_after_a_stop() {
    let (s, mut phone) = with_finished_records().await;
    let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
    let (stopped, _) = run_until(&s, &mut phone, &mut run, Stop::Answers(1)).await;
    assert!(stopped);
    drop(run);
    let files = paths(&s, StoredKind::File);
    assert_eq!(files.len(), 1);
    let mut phone = restarted(&s, phone).await;
    let written = s.w.dispatch.applied().len();
    // Resume one full file so the next one hasn't replaced its index yet.
    let mut run = HistoryRun::moving(finished_of(&s, &phone, &RECORDS[..5], 0).await);
    finish(&s, &mut phone, &mut run).await;
    let key = phone.record_key(&history()).unwrap();
    let applied = s.w.dispatch.applied();
    let resumed = &applied[written..];
    let body = resumed[0].body();
    let OpKind::RecordPut(first) = &body.kind else {
        panic!("not a record write");
    };
    assert_ne!(first.key, key);
    assert!(first.value_sealed.looks_like_delete());
    let mut writes = resumed.iter().filter_map(|op| {
        let OpKind::RecordPut(put) = &op.body().kind else {
            return None;
        };
        (put.key == key).then_some((op.body().batch.id, put))
    });
    let (batch, pointer) = writes.next().expect("the batch must name the index");
    assert_eq!(batch, body.batch.id);
    assert!(!pointer.value_sealed.looks_like_delete());
    assert!(writes.next().is_none());
    assert_all_files_listed(&s, &phone).await;
    assert_eq!(paths(&s, StoredKind::File), files);
    move_all(&s, &mut phone).await;
}

/// An app reads the history record anew before it removes a root or a page. While the Dispatch
/// can't be reached for that, the index it replaced stays, and the next run removes it.
#[tokio::test]
async fn test_history_removes_no_index_before_it_reads_the_record_anew() {
    let (s, mut phone) = with_finished_records().await;
    let file = put_file(&s, &phone, &[("z", &["1"])]);
    let root = put_index(&s, &phone, &[file]);
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/records/".into(),
        after: 0,
    });
    let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
    let (_, error) = failed_at(s.w.homeserver.as_ref(), &mut phone, &mut run).await;
    assert!(matches!(error, AppError::Transport(_)), "{error}");
    assert!(!live_at_dispatch(&s, &phone, "r0"));
    assert_eq!(paths(&s, StoredKind::Root).len(), 2);
    move_all(&s, &mut phone).await;
    assert_eq!(found_in_files(&s, "after").await.len(), 8);
    assert_no_left_overs(&s, 3);
}

/// A restore in place takes the records back and not the note of a move that stopped, so the next
/// run lists the file that one wrote. It takes back the history record too, and drops the kept
/// batch. Where the Dispatch took that one, the run removes nothing of the index it names.
#[tokio::test]
async fn test_history_moves_on_after_a_restore_in_place() {
    for stop in [Stop::Answers(0), Stop::AnswerLost(0)] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let file = put_file(&s, &phone, &[("z", &["1"])]);
        let root = put_index(&s, &phone, &[file]);
        name_root(&mut phone, root).await;
        background(&s, &mut phone).await;
        let backup = phone.backup().await.unwrap();
        let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
        let (stopped, _) = run_until(&s, &mut phone, &mut run, stop).await;
        assert!(stopped, "{stop:?}");
        drop(run);
        drop(phone);
        let restored = App::restore(s.env(), s.protocol.clone(), World::config(), &backup);
        let mut phone = Box::pin(restored).await.unwrap();
        move_all(&s, &mut phone).await;
        phone.receive(None).await.unwrap();
        move_all(&s, &mut phone).await;
        let mut other = joined(&s, "after").await;
        let found = found_by(&s, &mut other, &RECORDS, big).await;
        assert_eq!(found.len(), 8, "{stop:?}");
        // No part of the index was lost, so a record it doesn't list never moved.
        assert_eq!(moved(&s, &other, "y").await, Moved::NotListed, "{stop:?}");
        assert_no_left_overs(&s, 3);
        assert_settled(&phone, "restored").await;
    }
}

/// A record whose value a file wouldn't give back byte for byte stays at the Dispatch, and the
/// others move without it.
#[tokio::test]
async fn test_history_leaves_a_value_that_a_file_would_change() {
    let (s, mut phone) = with_finished_records().await;
    let mut spaced = big("r1");
    spaced.push(b'\n');
    put_value(&s, &mut phone, "r1", &spaced).await;
    s.w.clock.advance_ms(MOVE_AFTER);
    phone.receive(None).await.unwrap();
    for _ in 0..3 {
        move_all(&s, &mut phone).await;
    }
    assert!(live_at_dispatch(&s, &phone, "r1"));
    let record = held(&s, &phone, "r1").await.unwrap();
    assert_eq!(record.content.value(), Some(spaced.as_slice()));
    let left = RECORDS.map(|natural| live_at_dispatch(&s, &phone, natural));
    assert_eq!(left.iter().filter(|live| **live).count(), 2);
    assert_no_left_overs(&s, 2);
    assert_settled(&phone, "spaced").await;
}

/// A record nested too deep for a file stays at the Dispatch and cuts no file short: the ones
/// written after it still move four to a file.
#[tokio::test]
async fn test_history_leaves_a_value_nested_too_deep_for_a_file() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let deep = |natural: &str| {
        let nested = format!("{}{}", "[".repeat(124), "]".repeat(124));
        format!(r#"{{"items":["{natural}"],"nested":{nested}}}"#).into_bytes()
    };
    for (at, natural) in RECORDS.into_iter().enumerate() {
        let content = if at == 1 { deep(natural) } else { big(natural) };
        put_value(&s, &mut phone, natural, &content).await;
    }
    s.w.clock.advance_ms(MOVE_AFTER);
    phone.receive(None).await.unwrap();
    for _ in 0..3 {
        move_all(&s, &mut phone).await;
    }
    assert!(live_at_dispatch(&s, &phone, RECORDS[1]));
    let left = RECORDS.map(|natural| live_at_dispatch(&s, &phone, natural));
    assert_eq!(left.iter().filter(|live| **live).count(), RECORDS.len() - 8);
    assert_no_left_overs(&s, 2);
    assert_settled(&phone, "deep").await;
}

/// A note that names anything but a root or a page of this history is damaged, and nothing is
/// removed by it.
#[tokio::test]
async fn test_history_removes_nothing_a_damaged_note_names() {
    let (s, mut phone) = with_finished_records().await;
    move_all(&s, &mut phone).await;
    let file = paths(&s, StoredKind::File).remove(0);
    let name = file.rsplit('/').next().unwrap().to_owned();
    let root = StoredKind::Root.folder(FOLDER);
    let key = b64(&phone.record_key(&history()).unwrap());
    let index = paths(&s, StoredKind::Root).remove(0);
    let bad = [
        file.clone(),
        "/priv/sample/other".to_owned(),
        format!("/priv/sample/other/root/{name}"),
        format!("{root}../file/{name}"),
        format!("{root}{name}/"),
        format!("{root}not-a-name"),
        root.clone(),
    ];
    let all = paths_of_all(&s);
    for path in bad {
        for (replaced, own) in [(vec![path.clone()], vec![]), (vec![], vec![path.clone()])] {
            let note = json!({ "file": name, "replaced": replaced, "own": own });
            let mut tx = phone.tx().unwrap();
            tx.put(&format!("histn/{key}"), &note).unwrap();
            phone.commit(tx).await.unwrap();
            let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
            let error = phone.next_history_task(&mut run).await.err();
            let corrupt = matches!(
                error,
                Some(AppError::Store(crate::error::StoreError::Corrupt))
            );
            assert!(corrupt, "{path}: {error:?}");
        }
    }
    assert_eq!(paths_of_all(&s), all);
    assert!(all.contains(&index));
}
