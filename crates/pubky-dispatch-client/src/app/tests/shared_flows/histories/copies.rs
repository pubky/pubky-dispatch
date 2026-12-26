//! When a copy kept over a delete may go: once the files that the app knows of account for all it
//! has seen of the record.

use pubky_dispatch_core::history::IndexUpdate;

use super::moving::{
    RECORDS, finished_since, held, live_at_dispatch, move_all, with_finished_records,
};
use super::*;
use crate::app::records::{SeenMark, seen_key};

/// A record both apps hold with `held`, moved by the phone with `filed` in its file. The tablet
/// has read that it is gone. The file as the index lists it.
async fn moved_away(held: &[&str], filed: &[&str]) -> (Setup, App, App, ListedFile) {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let target = s.target("a");
    let live = phone.put_record(&target, &value(held), vec![]).await;
    live.unwrap();
    tablet.receive(None).await.unwrap();
    let file = move_record_after(&s, &mut phone, "a", filed, vec![]).await;
    tablet.receive(None).await.unwrap();
    assert_eq!(copy(&s, &tablet).await, Some(ids(Some(&value(held)))));
    (s, phone, tablet, file)
}

/// The items of the copy `app` keeps of the record.
async fn copy(s: &Setup, app: &App) -> Option<Vec<String>> {
    let key = app.record_key(&s.target("a")).unwrap();
    let held = app.shared_record(&key).await.unwrap()?;
    assert!(held.deleted);
    Some(ids(held.content.value()))
}

/// A delete made of the very write the app holds shows that nothing was written in between. One made
/// of a later write doesn't, nor does a record that is absent, whether or not its delete was read.
#[tokio::test]
async fn test_history_copy_says_whether_the_delete_was_made_of_it() {
    for case in ["as held", "changed", "absent", "forgotten"] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        let target = s.target("a");
        let live = phone.put_record(&target, &value(&["1"]), vec![]).await;
        live.unwrap();
        tablet.receive(None).await.unwrap();
        let key = tablet.record_key(&target).unwrap();
        let held = tablet.shared_record(&key).await.unwrap().unwrap();
        assert!(!held.deleted && !held.deleted_as_held, "{case}");
        if case == "changed" {
            let changed = value(&["1", "2"]);
            phone.put_record(&target, &changed, vec![]).await.unwrap();
        }
        delete_as_moved(&s, &mut phone, "a").await;
        if case != "absent" {
            tablet.receive(None).await.unwrap();
        }
        if ["absent", "forgotten"].contains(&case) {
            s.w.dispatch.drop_record(&key).unwrap();
            tablet.read_record_fresh(&target).await.unwrap();
        }
        let held = tablet.shared_record(&key).await.unwrap();
        let tablet = restarted(&s, tablet).await;
        assert_eq!(tablet.shared_record(&key).await.unwrap(), held, "{case}");
        let held = held.unwrap();
        assert_eq!(ids(held.content.value()), ["1"], "{case}");
        assert!(held.deleted, "{case}");
        assert_eq!(held.deleted_as_held, case == "as held", "{case}");
    }
}

/// An app that only heard of a record's delete lets nothing go by an index alone, also not what the
/// protocol keeps beside the record: the file that the index names has to be there, and to have the
/// record.
#[tokio::test]
async fn test_history_lets_nothing_go_before_the_file_was_read() {
    for case in ["gone", "of another record", "there"] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut late = joined(&s, "late").await;
        let live = value(&["1"]);
        phone
            .put_record(&s.target("a"), &live, vec![])
            .await
            .unwrap();
        let key = phone.record_key(&s.target("a")).unwrap();
        let beside = kept_beside(&key);
        let kept = LocalWrite::Put {
            key: beside.clone(),
            value: b"kept".to_vec(),
        };
        late.protocol_commit("sample", &[kept]).await.unwrap();
        let mut file = put_file(&s, &phone, &[("a", &["1"])]);
        match case {
            "gone" => spoil(&s, StoredKind::File, &file.name, None),
            "of another record" => {
                let other = put_file(&s, &phone, &[("b", &["1"])]);
                file = ListedFile::new(other.name, &[key]).unwrap();
            }
            _ => {}
        }
        let root = put_index(&s, &phone, &[file]);
        name_root(&mut phone, root).await;
        delete_as_moved(&s, &mut phone, "a").await;
        late.receive(None).await.unwrap();
        let held = late.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(held.content, RecordContent::Deleted, "{case}");
        let seen = late.record_seen(&key).await.unwrap();
        assert!(ids(seen.as_deref()).is_empty(), "{case}");
        // It waits for a file, which is nothing the protocol has to care for.
        let care = late.records_needing_care(&items().name).await.unwrap();
        assert!(care.is_empty(), "{case}");
        // The root, its page and the file.
        assert_eq!(background(&s, &mut late).await, 3, "{case}");
        let goes = case == "there";
        let held = late.shared_record(&key).await.unwrap();
        assert_eq!(held.is_none(), goes, "{case}");
        let kept = late.protocol_get("sample", &beside).await.unwrap();
        assert_eq!(kept.is_none(), goes, "{case}");
        assert_eq!(background(&s, &mut late).await, 0, "{case}");
    }
}

/// The record comes back, changes and moves again, to a file that only a later index names. An
/// app that reads the second delete ahead of the feed goes by the earlier index, whose file has all
/// of its copy: the copy stays until it knows the later one, or that file would be missed.
#[tokio::test]
async fn test_history_keeps_a_copy_while_a_later_index_may_name_its_file() {
    for by_feed in [false, true] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        let target = s.target("a");
        let (first, second) = (value(&["1"]), value(&["1", "2"]));
        phone.put_record(&target, &first, vec![]).await.unwrap();
        let earlier = move_record_after(&s, &mut phone, "a", &["1"], vec![]).await;
        phone.put_record(&target, &first, vec![]).await.unwrap();
        tablet.receive(None).await.unwrap();
        background(&s, &mut tablet).await;
        phone.put_record(&target, &second, vec![]).await.unwrap();
        move_record_after(&s, &mut phone, "a", &["1", "2"], vec![earlier]).await;
        tablet.read_record_fresh(&target).await.unwrap();
        assert_eq!(moved(&s, &tablet, "a").await, MOVED_LATER);
        assert_eq!(background(&s, &mut tablet).await, 0);
        assert_eq!(copy(&s, &tablet).await, Some(vec!["1".into()]));
        assert_eq!(moved(&s, &tablet, "a").await, MOVED_LATER);
        assert_eq!(look_up(&s, &tablet, &["a"]).await, [FOUND_LATER]);
        if by_feed {
            tablet.receive(None).await.unwrap();
        } else {
            index_of(&s, &mut tablet, &["a"]).await;
        }
        background(&s, &mut tablet).await;
        assert_eq!(copy(&s, &tablet).await, None);
        let found = look_up(&s, &tablet, &["a"]).await;
        assert_eq!(found, [Found::Values(vec![first, second])]);
    }
}

/// The same where the app hears of the second delete by a listing that hasn't got the record.
#[tokio::test]
async fn test_history_keeps_a_copy_that_a_later_listing_didnt_find() {
    let (s, mut phone, mut tablet, earlier) = moved_away(&["1"], &["1"]).await;
    index_of(&s, &mut tablet, &["a"]).await;
    let target = s.target("a");
    let back = value(&["1", "2"]);
    phone.put_record(&target, &back, vec![]).await.unwrap();
    move_record_after(&s, &mut phone, "a", &["1", "2"], vec![earlier]).await;
    let key = phone.record_key(&target).unwrap();
    s.w.dispatch.drop_record(&key).unwrap();
    tablet.list_collection(&items()).await.unwrap();
    assert_eq!(background(&s, &mut tablet).await, 0);
    assert_eq!(copy(&s, &tablet).await, Some(vec!["1".into()]));
    tablet.receive(None).await.unwrap();
    background(&s, &mut tablet).await;
    assert_eq!(copy(&s, &tablet).await, None);
    let found = look_up(&s, &tablet, &["a"]).await;
    assert_eq!(found, [Found::Values(vec![value(&["1"]), back])]);
}

/// A collection whose history the protocol can't have, with a copy of its own, holds up no copy
/// of another one. The run says so once it has nothing left.
#[tokio::test]
async fn test_history_lets_a_copy_go_beside_a_collection_that_can_have_no_history() {
    let (s, phone, tablet, _) = moved_away(&["1"], &["1"]).await;
    let policy = Policy::new("sample-a", &["sample-a", "sample-b"]);
    let other = Collection::new("sample.other", policy);
    *s.protocol.collections.lock().unwrap() =
        Some(vec![other.clone(), items(), history().collection]);
    let mut phone = restarted(&s, phone).await;
    let mut tablet = restarted(&s, tablet).await;
    s.protocol.has_history.store(false, SeqCst);
    let target = RecordTarget::new(other, b"o");
    let live = phone.put_record(&target, &value(&["1"]), vec![]).await;
    live.unwrap();
    tablet.receive(None).await.unwrap();
    phone.delete_record(&target, vec![]).await.unwrap();
    s.protocol.has_history.store(true, SeqCst);
    tablet.receive(None).await.unwrap();
    let key = tablet.record_key(&target).unwrap();
    assert!(tablet.shared_record(&key).await.unwrap().unwrap().deleted);
    let mut run = HistoryRun::reading();
    let (tasks, error) = failed_at(s.w.homeserver.as_ref(), &mut tablet, &mut run).await;
    assert!(matches!(error, AppError::Refused(Refusal::Usage(_))));
    // The root, its page and the file.
    assert_eq!(tasks, 3);
    assert_eq!(copy(&s, &tablet).await, None);
}

/// The same while the file is read: the copy is judged by what the app knows once it came.
#[tokio::test]
async fn test_history_keeps_a_copy_found_gone_again_while_its_file_was_read() {
    let (s, mut phone, mut tablet, earlier) = moved_away(&["1"], &["1"]).await;
    let mut run = HistoryRun::index_of(&[wanted(&s, &tablet, "a")]);
    finish_at(s.w.homeserver.as_ref(), &mut tablet, &mut run).await;
    let mut run = HistoryRun::reading();
    let task = tablet.next_history_task(&mut run).await.unwrap().unwrap();
    let target = s.target("a");
    let back = value(&["1", "2"]);
    phone.put_record(&target, &back, vec![]).await.unwrap();
    move_record_after(&s, &mut phone, "a", &["1", "2"], vec![earlier]).await;
    tablet.read_record_fresh(&target).await.unwrap();
    let answer = task.run(s.w.homeserver.as_ref()).await;
    tablet.finish_history_task(&mut run, answer).await.unwrap();
    assert_eq!(copy(&s, &tablet).await, Some(vec!["1".into()]));
}

/// The app may have seen more of the record than its copy has, which its mark says: a file equal
/// to the copy doesn't account for that.
#[tokio::test]
async fn test_history_keeps_a_copy_whose_mark_has_more_than_the_file() {
    for (filed, goes) in [(&["1"][..], false), (&["1", "2"][..], true)] {
        let (s, _phone, mut tablet, _) = moved_away(&["1"], filed).await;
        let key = tablet.record_key(&s.target("a")).unwrap();
        let mark = SeenMark {
            mark: value(&["1", "2"]),
        };
        let mut tx = tablet.tx().unwrap();
        tx.put(&seen_key(&key), &mark).unwrap();
        tablet.commit(tx).await.unwrap();
        background(&s, &mut tablet).await;
        assert_eq!(copy(&s, &tablet).await.is_none(), goes, "{filed:?}");
    }
}

/// Without its mark the copy itself is what the app has seen, and a mark that can't be made says
/// nothing, even of a file equal to the copy.
#[tokio::test]
async fn test_history_keeps_a_copy_whose_mark_cant_be_made() {
    let (s, _phone, mut tablet, _) = moved_away(&["1"], &["1"]).await;
    let key = tablet.record_key(&s.target("a")).unwrap();
    let mut tx = tablet.tx().unwrap();
    tx.delete(&seen_key(&key)).unwrap();
    tablet.commit(tx).await.unwrap();
    *s.protocol.pad.lock().unwrap() = MAX_SEEN_MARK_BYTES;
    background(&s, &mut tablet).await;
    assert_eq!(copy(&s, &tablet).await, Some(vec!["1".into()]));
    *s.protocol.pad.lock().unwrap() = 0;
    let mut tablet = restarted(&s, tablet).await;
    background(&s, &mut tablet).await;
    assert_eq!(copy(&s, &tablet).await, None);
}

/// A protocol can have a rule only for a write that builds on what the app holds, or only for one
/// that doesn't. The file has to stand by both.
#[tokio::test]
async fn test_history_keeps_a_copy_the_file_goes_back_on_by_either_rule() {
    for held in [false, true] {
        for (filed, goes) in [(&["1", "2"][..], false), (&["1"][..], true)] {
            let (s, _phone, mut tablet, _) = moved_away(&["1"], filed).await;
            *s.protocol.fixed_where_held.lock().unwrap() = Some(held);
            background(&s, &mut tablet).await;
            let gone = copy(&s, &tablet).await.is_none();
            assert_eq!(gone, goes, "{held}: {filed:?}");
        }
    }
}

/// A file the app can't read yet is read once, and again once its key is there.
#[tokio::test]
async fn test_history_reads_a_closed_file_again_once_its_key_is_there() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let target = s.target("a");
    let live = phone.put_record(&target, &value(&["1"]), vec![]).await;
    live.unwrap();
    tablet.receive(None).await.unwrap();
    let mut file = HistoryFile::default();
    let key = tablet.record_key(&target).unwrap();
    file.add(&items().name, key, &value(&["1"])).unwrap();
    let name = put_closed(&s, &phone, StoredKind::File, &file.to_json().unwrap());
    let root = put_index(&s, &phone, &[file.listed(name).unwrap()]);
    name_root(&mut phone, root).await;
    s.protocol.has_history.store(false, SeqCst);
    phone.delete_record(&target, vec![]).await.unwrap();
    s.protocol.has_history.store(true, SeqCst);
    tablet.receive(None).await.unwrap();
    // The root, its page, then the file.
    for tasks in [3, 0] {
        assert_eq!(background(&s, &mut tablet).await, tasks);
        assert_eq!(copy(&s, &tablet).await, Some(vec!["1".into()]));
    }
    let next = next_key(&s).keys;
    tablet.state.scope_keys.keys.extend(next);
    assert_eq!(background(&s, &mut tablet).await, 1);
    assert_eq!(copy(&s, &tablet).await, None);
}

/// A record whose copy went is no member of its collection, whatever a listing showed before, and
/// the writes the app refused of it go with the copy.
#[tokio::test]
async fn test_history_leaves_nothing_of_a_record_whose_copy_goes() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let target = s.target("a");
    let live = phone.put_record(&target, &value(&["1"]), vec![]).await;
    live.unwrap();
    let mut tablet = s.join("tablet").await;
    let report = tablet.receive(None).await.unwrap();
    let there = tablet.current_collection(&items(), &report).await.unwrap();
    assert_eq!(there.unwrap().live.len(), 1);
    // The tablet refuses this one, and reads that the record is gone.
    *s.protocol.forbidden.lock().unwrap() = Some("x".into());
    let refused = value(&["1", "x"]);
    phone.put_record(&target, &refused, vec![]).await.unwrap();
    tablet.read_record_fresh(&target).await.unwrap();
    assert_eq!(tablet.flagged_writes().await.unwrap().len(), 1);
    *s.protocol.forbidden.lock().unwrap() = None;
    move_record(&s, &mut phone, "a", &["1", "x"]).await;
    let key = tablet.record_key(&target).unwrap();
    s.w.dispatch.drop_record(&key).unwrap();
    tablet.read_record_fresh(&target).await.unwrap();
    assert_eq!(copy(&s, &tablet).await, Some(vec!["1".into()]));
    index_of(&s, &mut tablet, &["a"]).await;
    background(&s, &mut tablet).await;
    assert_eq!(copy(&s, &tablet).await, None);
    assert!(tablet.flagged_writes().await.unwrap().is_empty());
    let current = tablet.current_collection(&items(), &report).await.unwrap();
    let current = current.unwrap();
    assert!(current.live.is_empty() && current.uncertain_keys.is_empty());
}

/// Two pages can list one file with different keys. Every key counts.
#[tokio::test]
async fn test_history_index_with_a_file_in_two_pages_lists_all_its_keys() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let file = put_file(&s, &phone, &[("a", &["1"]), ("b", &["2"])]);
    let keys = ["a", "b"].map(|natural| phone.record_key(&s.target(natural)).unwrap());
    let pages = keys.map(|key| {
        let part = ListedFile::new(file.name, &[key]).unwrap();
        let update: IndexUpdate = Index::with_files(None, [&part], None).unwrap().unwrap();
        let page = update.pages[0].to_json().unwrap();
        put_stored(&s, &phone, StoredKind::Page, &page)
    });
    let root = IndexRoot::new(pages.to_vec()).unwrap().to_json().unwrap();
    let root = put_stored(&s, &phone, StoredKind::Root, &root);
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    for natural in ["a", "b"] {
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, natural).await, listed);
    }
}

/// The protocol hears of the end of a record's lifetime only for a collection that has them, and
/// only by a delete that the service proved: with that delete's version, not the copy's.
#[tokio::test]
async fn test_history_ends_a_lifetime_only_by_the_delete_that_ended_it() {
    for (has_lifetimes, forgotten) in [(true, false), (true, true), (false, false)] {
        let case = format!("{has_lifetimes} {forgotten}");
        let s = with_history();
        s.protocol.end_mark_at_delete.store(has_lifetimes, SeqCst);
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        let target = s.target("a");
        let live = phone.put_record(&target, &value(&["1"]), vec![]).await;
        live.unwrap();
        tablet.receive(None).await.unwrap();
        move_record(&s, &mut phone, "a", &["1"]).await;
        let key = tablet.record_key(&target).unwrap();
        if forgotten {
            s.w.dispatch.drop_record(&key).unwrap();
        }
        tablet.read_record_fresh(&target).await.unwrap();
        let version = tablet.shared_record(&key).await.unwrap().unwrap().version;
        index_of(&s, &mut tablet, &["a"]).await;
        background(&s, &mut tablet).await;
        assert_eq!(copy(&s, &tablet).await, None, "{case}");
        assert_eq!(tablet.record_seen(&key).await.unwrap(), None, "{case}");
        let told = tablet.protocol_get("sample", &key).await.unwrap();
        assert_eq!(told.is_some(), has_lifetimes && !forgotten, "{case}");
        assert_ne!(told, Some(lifetime_version(version)), "{case}");
    }
}

/// Which of [`RECORDS`] the protocol keeps something beside in `app`.
async fn beside(s: &Setup, app: &App) -> Vec<&'static str> {
    let mut kept = Vec::new();
    for natural in RECORDS {
        let key = kept_beside(&app.record_key(&s.target(natural)).unwrap());
        if app.protocol_get("sample", &key).await.unwrap().is_some() {
            kept.push(natural);
        }
    }
    kept
}

/// The error that ends `run`.
pub(super) async fn error_of(s: &Setup, app: &mut App, mut run: HistoryRun) -> AppError {
    loop {
        let task = match app.next_history_task(&mut run).await {
            Ok(task) => task.expect("the run ended without an error"),
            Err(error) => return error,
        };
        let answer = task.run(s.w.homeserver.as_ref()).await;
        if let Err(error) = app.finish_history_task(&mut run, answer).await {
            return error;
        }
    }
}

/// What the protocol keeps beside a record goes with what the app keeps of it, in one commit: in
/// the app that moved the record, in one with a copy, and in one that only heard of the delete.
/// Neither goes by the delete alone, nor where the protocol fails or writes too much. The protocol
/// is told what the device keeps of the record from its file.
#[tokio::test]
async fn test_history_has_the_protocol_let_go_together_with_the_app() {
    let (s, mut phone) = Box::pin(with_finished_records()).await;
    let mut tablet = joined(&s, "tablet").await;
    tablet.list_collection(&items()).await.unwrap();
    let mut late = joined(&s, "late").await;
    for app in [&mut phone, &mut tablet, &mut late] {
        let writes = RECORDS.map(|natural| LocalWrite::Put {
            key: kept_beside(&app.record_key(&s.target(natural)).unwrap()),
            value: b"kept".to_vec(),
        });
        app.protocol_commit("sample", &writes).await.unwrap();
    }
    for app in [&mut phone, &mut tablet, &mut late] {
        app.receive(None).await.unwrap();
        for fails in [
            &s.protocol.observation_unavailable,
            &s.protocol.large_receipt,
        ] {
            fails.store(true, SeqCst);
            let run = HistoryRun::moving(finished_since(&s, app, 0).await);
            let error = error_of(&s, app, run).await;
            fails.store(false, SeqCst);
            assert!(
                matches!(error, AppError::Protocol(_) | AppError::Store(_)),
                "{error:?}"
            );
            assert_eq!(beside(&s, app).await, RECORDS);
            assert!(!live_at_dispatch(&s, app, "r0"));
            assert!(held(&s, app, "r0").await.is_some());
        }
        s.protocol.told_let_go.lock().unwrap().clear();
        move_all(&s, app).await;
        assert_eq!(beside(&s, app).await, RECORDS[8..]);
        let told = std::mem::take(&mut *s.protocol.told_let_go.lock().unwrap());
        for natural in &RECORDS[..8] {
            assert_eq!(held(&s, app, natural).await, None, "{natural}");
            let key = app.record_key(&s.target(natural)).unwrap();
            let filed = app.filed_record(&items().name, &key).await.unwrap();
            assert_eq!(filed.len(), 1, "{natural}");
            let mut of_it = told.iter().filter(|(let_go, _)| *let_go == key);
            assert_eq!(of_it.next(), Some(&(key, filed)), "{natural}");
            assert_eq!(of_it.next(), None, "{natural}");
        }
    }
}

/// The current index leaves out a file that an earlier one named. Only a device that read the
/// earlier one finds the record there, and a backup has neither, so its copy stays. It goes once
/// the current index lists that file.
#[tokio::test]
async fn test_history_keeps_a_copy_whose_file_only_an_earlier_index_has() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let live = value(&["1"]);
    let put = phone.put_record(&s.target("a"), &live, vec![]).await;
    put.unwrap();
    let (file, _) = name_index_with_a(&s, &mut phone).await;
    tablet.receive(None).await.unwrap();
    background(&s, &mut tablet).await;
    let other = put_file(&s, &phone, &[("b", &["1"])]);
    for (files, stays) in [
        (vec![other.clone()], true),
        (vec![other, file.clone()], false),
    ] {
        let root = put_index(&s, &phone, &files);
        name_root(&mut phone, root).await;
        if stays {
            delete_as_moved(&s, &mut phone, "a").await;
        }
        tablet.receive(None).await.unwrap();
        background(&s, &mut tablet).await;
        let expected = stays.then(|| vec!["1".to_owned()]);
        assert_eq!(copy(&s, &tablet).await, expected);
        assert_eq!(
            moved(&s, &tablet, "a").await,
            Moved::Listed(vec![file.name])
        );
        assert_eq!(background(&s, &mut tablet).await, 0);
    }
}
