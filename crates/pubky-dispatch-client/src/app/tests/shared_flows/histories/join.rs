//! Joining the indexes after a provider loss.

use super::*;

/// Run `run` until `app` wrote its joined index at the Homeserver: that task's answer. First come
/// the listing, the roots and the pages.
async fn joined_index(s: &Setup, app: &mut App, run: &mut HistoryRun) -> HistoryAnswer {
    for _ in 0..3 {
        let task = app.next_history_task(run).await.unwrap().unwrap();
        let answer = task.run(s.w.homeserver.as_ref()).await;
        app.finish_history_task(run, answer).await.unwrap();
    }
    let task = app.next_history_task(run).await.unwrap().unwrap();
    task.run(s.w.homeserver.as_ref()).await
}

/// `app` names `root` in a write of the history record that the other apps refuse.
async fn refused_by_others(s: &Setup, app: &mut App, root: [u8; 32]) {
    *s.protocol.forbidden.lock().unwrap() = Some("x".into());
    let value = json!({ "v": 1, "index": b64(&root), "items": ["x"] });
    let value = value.to_string().into_bytes();
    app.put_record(&history(), &value, vec![]).await.unwrap();
}

/// One more name, of a file that isn't there, and another one at each listing.
pub(super) fn with_another_root(listings: u64, mut names: Vec<String>) -> Vec<String> {
    let mut name = [0; 32];
    name[..8].copy_from_slice(&listings.to_be_bytes());
    names.push(b64(&name));
    names
}

/// An app that may read the folder and not write there can't join the indexes, so it has nothing
/// to wait for. Once another own app joined them it goes by that one's.
#[tokio::test]
async fn test_history_without_write_access_to_the_folder_has_nothing_to_wait_for() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    for file in &files {
        put_index(&s, &phone, std::slice::from_ref(file));
    }
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    follow_the_loss(&mut tablet).await;
    let refuses = Refuses {
        homeserver: &s.w.homeserver,
        writes: true,
    };
    // The listing, the roots, the pages, then the write. A refusal counts only from the
    // Homeserver the user has.
    let mut run = HistoryRun::reading();
    for _ in 0..3 {
        let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
        let answer = task.run(&refuses).await;
        phone.finish_history_task(&mut run, answer).await.unwrap();
    }
    s.w.homeserver.set_left(true);
    assert_eq!(finish_at(&refuses, &mut phone, &mut run).await, 1);
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    s.w.homeserver.set_left(false);
    finish_at(&refuses, &mut phone, &mut HistoryRun::reading()).await;
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LOST);
    background(&s, &mut tablet).await;
    phone.receive(None).await.unwrap();
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    finish_at(&refuses, &mut phone, &mut HistoryRun::reading()).await;
    let [first, _] = files;
    let listed = Moved::Listed(vec![first.name]);
    assert_eq!(moved(&s, &phone, "a").await, listed);
}

/// An index the Homeserver doesn't give back after the write isn't named.
#[tokio::test]
async fn test_history_names_no_index_that_isnt_there_after_its_write() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    for file in &files {
        put_index(&s, &phone, std::slice::from_ref(file));
    }
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    let written = s.w.dispatch.applied().len();
    s.w.homeserver.drop_writes(true);
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    assert_eq!(s.w.dispatch.applied().len(), written);
    s.w.homeserver.drop_writes(false);
    background(&s, &mut phone).await;
    let [first, _] = files;
    let listed = Moved::Listed(vec![first.name]);
    assert_eq!(moved(&s, &phone, "a").await, listed);
}

/// Of several indexes the joined one keeps the latest time of a loss.
#[tokio::test]
async fn test_history_joined_after_lost_parts_keeps_the_latest_time() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    for (natural, lost_before) in [("a", Some(5_000)), ("b", None), ("c", Some(7_000))] {
        let file = put_file(&s, &phone, &[(natural, &["1"])]);
        put_index_after_a_loss(&s, &phone, &[file], lost_before);
    }
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    background(&s, &mut phone).await;
    assert_eq!(moved_of(&s, &phone, "d", 6_999).await, MOVED_LOST);
    assert_eq!(moved_of(&s, &phone, "d", 7_000).await, Moved::NotListed);
}

/// An app that writes a new root removes the one before. A run that listed that one lists the
/// folder again.
#[tokio::test]
async fn test_history_join_lists_again_when_a_root_goes_meanwhile() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let replaced = put_index(&s, &phone, std::slice::from_ref(&first));
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    let mut run = HistoryRun::reading();
    let list = phone.next_history_task(&mut run).await.unwrap().unwrap();
    let answer = list.run(s.w.homeserver.as_ref()).await;
    phone.finish_history_task(&mut run, answer).await.unwrap();
    let second = put_file(&s, &phone, &[("b", &["2"])]);
    put_index(&s, &phone, &[first.clone(), second.clone()]);
    spoil(&s, StoredKind::Root, &replaced, None);
    finish_at(s.w.homeserver.as_ref(), &mut phone, &mut run).await;
    assert_eq!(
        moved(&s, &phone, "a").await,
        Moved::Listed(vec![first.name])
    );
    assert_eq!(
        moved(&s, &phone, "b").await,
        Moved::Listed(vec![second.name])
    );
}

/// A run lists the folder again once, whatever the Homeserver names, and the next one doesn't.
#[tokio::test]
async fn test_history_join_ends_when_every_listing_names_another_root() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    let homeserver = Lists::new(&s, with_another_root);
    for _ in 0..2 {
        finish_at(&homeserver, &mut phone, &mut HistoryRun::reading()).await;
        assert_eq!(homeserver.listings.load(SeqCst), 2);
        assert_eq!(moved(&s, &phone, "a").await, MOVED_LOST);
    }
}

/// A name that is no file's may stand for one the app can't see, so a listing with it is neither
/// empty nor whole. The Homeserver answered, so there is nothing to wait for while it is there.
#[tokio::test]
async fn test_history_listing_with_a_name_that_doesnt_read_says_nothing() {
    for with_a_root in [false, true] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        if with_a_root {
            let file = put_file(&s, &phone, &[("a", &["1"])]);
            put_index(&s, &phone, &[file]);
        }
        lose_service(&s, 1);
        follow_the_loss(&mut phone).await;
        let homeserver = Lists::new(&s, |_, mut names| {
            names.push("root/cut".into());
            names
        });
        let written = s.w.dispatch.applied().len();
        assert_eq!(moved(&s, &phone, "b").await, MOVED_LATER);
        finish_at(&homeserver, &mut phone, &mut HistoryRun::reading()).await;
        assert_eq!(moved(&s, &phone, "b").await, MOVED_LOST);
        assert_eq!(s.w.dispatch.applied().len(), written);
        assert_eq!(index_of(&s, &mut phone, &["b"]).await, 0);
        background(&s, &mut phone).await;
        let now = [Moved::NoHistory, Moved::NotListed];
        assert_eq!(moved(&s, &phone, "b").await, now[usize::from(with_a_root)]);
    }
}

/// After a provider loss the history record that comes back may be older than an index another
/// app wrote: the files of every root at the Homeserver go into one.
#[tokio::test]
async fn test_history_joins_every_index_after_a_provider_loss() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&first));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    tablet.receive(None).await.unwrap();
    background(&s, &mut tablet).await;
    // Another app wrote this one, and the loss took the record that named it.
    let second = put_file(&s, &phone, &[("b", &["2"])]);
    put_index(&s, &phone, std::slice::from_ref(&second));
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    follow_the_loss(&mut tablet).await;
    for natural in ["a", "b"] {
        assert_eq!(moved(&s, &phone, natural).await, MOVED_LATER);
    }
    background(&s, &mut phone).await;
    let listed = |file: &ListedFile| Moved::Listed(vec![file.name]);
    assert_eq!(moved(&s, &phone, "a").await, listed(&first));
    assert_eq!(moved(&s, &phone, "b").await, listed(&second));
    assert_eq!(moved(&s, &phone, "c").await, Moved::NotListed);
    // The other app reads what was joined, and joins nothing again.
    tablet.receive(None).await.unwrap();
    let written = s.w.dispatch.applied().len();
    background(&s, &mut tablet).await;
    assert_eq!(moved(&s, &tablet, "b").await, listed(&second));
    assert_eq!(s.w.dispatch.applied().len(), written);
    assert_eq!(background(&s, &mut phone).await, 0);
}

/// Another app joins the indexes and adds a file while this app's joined index is on its way.
/// What this app then reads of that isn't written over.
#[tokio::test]
async fn test_history_join_gives_way_to_a_record_written_meanwhile() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    for file in &files {
        put_index(&s, &phone, std::slice::from_ref(file));
    }
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    follow_the_loss(&mut tablet).await;
    let mut run = HistoryRun::reading();
    let written = joined_index(&s, &mut phone, &mut run).await;
    let later = put_file(&s, &tablet, &[("c", &["3"])]);
    let [first, second] = files;
    let root = put_index(&s, &tablet, &[first.clone(), second, later.clone()]);
    name_root(&mut tablet, root).await;
    phone.receive(None).await.unwrap();
    phone.finish_history_task(&mut run, written).await.unwrap();
    finish_at(s.w.homeserver.as_ref(), &mut phone, &mut run).await;
    let key = phone.record_key(&history()).unwrap();
    let record = phone.shared_record(&key).await.unwrap().unwrap();
    let named = HistoryPointer::read(record.content.value().unwrap()).unwrap();
    assert_eq!(named.index, root);
    assert_eq!(
        moved(&s, &phone, "a").await,
        Moved::Listed(vec![first.name])
    );
    assert_eq!(
        moved(&s, &phone, "c").await,
        Moved::Listed(vec![later.name])
    );
}

/// As above, where this app hears of the other one's write by its own being refused.
#[tokio::test]
async fn test_history_join_goes_on_from_the_write_that_came_first() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    for file in &files {
        put_index(&s, &phone, std::slice::from_ref(file));
    }
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    follow_the_loss(&mut tablet).await;
    let mut run = HistoryRun::reading();
    let written = joined_index(&s, &mut phone, &mut run).await;
    let later = put_file(&s, &tablet, &[("c", &["3"])]);
    let root = put_index(&s, &tablet, std::slice::from_ref(&later));
    name_root(&mut tablet, root).await;
    phone.finish_history_task(&mut run, written).await.unwrap();
    finish_at(s.w.homeserver.as_ref(), &mut phone, &mut run).await;
    // The tablet's index lacks the first two files, which the phone goes on to know.
    for (natural, file) in ["a", "b", "c"].iter().zip(files.iter().chain([&later])) {
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, natural).await, listed);
    }
}

/// A write of the history record that this app refuses may name an index nothing else does, as
/// may the one it goes by that is no longer the current one. Both count, also when no listing
/// shows them.
#[tokio::test]
async fn test_history_joins_the_index_of_a_write_the_app_refuses() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    let [first, second] = files
        .each_ref()
        .map(|file| put_index(&s, &phone, std::slice::from_ref(file)));
    name_root(&mut phone, first).await;
    tablet.receive(None).await.unwrap();
    refused_by_others(&s, &mut tablet, second).await;
    phone.receive(None).await.unwrap();
    let key = phone.record_key(&history()).unwrap();
    assert!(phone.shared_record(&key).await.unwrap().unwrap().flagged);
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    let homeserver = Lists::new(&s, |_, _| Vec::new());
    finish_at(&homeserver, &mut phone, &mut HistoryRun::reading()).await;
    for (natural, file) in ["a", "b"].iter().zip(&files) {
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, natural).await, listed);
    }
    assert!(!phone.shared_record(&key).await.unwrap().unwrap().flagged);
    // A new app goes by what was written.
    let mut other = joined(&s, "other").await;
    background(&s, &mut other).await;
    assert_eq!(moved(&s, &other, "c").await, Moved::NotListed);
}

/// A write the app refuses that also has a later version stays: only an app that reads it can say
/// what it names.
#[tokio::test]
async fn test_history_record_refused_with_a_later_version_is_left_as_it_is() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, &[file]);
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    tablet.receive(None).await.unwrap();
    *s.protocol.forbidden.lock().unwrap() = Some("x".into());
    let later = json!({ "v": 2, "index": b64(&root), "items": ["x"] });
    let later = later.to_string().into_bytes();
    tablet.put_record(&history(), &later, vec![]).await.unwrap();
    phone.receive(None).await.unwrap();
    let key = phone.record_key(&history()).unwrap();
    assert!(phone.shared_record(&key).await.unwrap().unwrap().flagged);
    let written = s.w.dispatch.applied().len();
    background(&s, &mut phone).await;
    assert_eq!(s.w.dispatch.applied().len(), written);
    assert_eq!(moved(&s, &phone, "b").await, MOVED_LATER);
}

/// A write this app refuses while its joined index is on its way changes nothing of what it goes
/// by, and is still not written over unread. The app lists the folder again, since the other one may
/// have replaced a root.
#[tokio::test]
async fn test_history_join_gives_way_to_a_write_the_app_refuses() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    let [first, _] = files
        .each_ref()
        .map(|file| put_index(&s, &phone, std::slice::from_ref(file)));
    name_root(&mut phone, first).await;
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    follow_the_loss(&mut tablet).await;
    let mut run = HistoryRun::reading();
    let written = joined_index(&s, &mut phone, &mut run).await;
    let key = phone.record_key(&history()).unwrap();
    let before = phone.shared_record(&key).await.unwrap().unwrap();
    let later = put_file(&s, &tablet, &[("c", &["3"])]);
    let root = put_index(&s, &tablet, std::slice::from_ref(&later));
    refused_by_others(&s, &mut tablet, root).await;
    phone.receive(None).await.unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(held.flagged && held.version == before.version);
    phone.finish_history_task(&mut run, written).await.unwrap();
    let homeserver = Lists::new(&s, |_, names| names);
    finish_at(&homeserver, &mut phone, &mut run).await;
    assert_eq!(homeserver.listings.load(SeqCst), 1);
    let listed = Moved::Listed(vec![later.name]);
    assert_eq!(moved(&s, &phone, "c").await, listed);
}

/// Once another write of the history record came before the app's own, the root that one replaced
/// can go, and so can the one the app joined first. The next one it joins has no page of theirs.
#[tokio::test]
async fn test_history_join_takes_its_own_index_for_the_same_write_only() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    let first = put_index(&s, &phone, &files);
    name_root(&mut phone, first).await;
    put_index_after_a_loss(&s, &phone, &files[1..], Some(5_000));
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    follow_the_loss(&mut tablet).await;
    let there = || s.w.homeserver.paths(&s.w.alice.public(), FOLDER);
    let before = there();
    let mut run = HistoryRun::reading();
    let written = joined_index(&s, &mut phone, &mut run).await;
    let with_own = there();
    assert!(with_own.len() > before.len());
    let root = put_index(&s, &tablet, &files[..1]);
    refused_by_others(&s, &mut tablet, root).await;
    phone.finish_history_task(&mut run, written).await.unwrap();
    finish_at(s.w.homeserver.as_ref(), &mut phone, &mut run).await;
    for path in &with_own {
        s.w.homeserver.remove(s.w.alice.public(), path);
    }
    let mut other = joined(&s, "other").await;
    background(&s, &mut other).await;
    for (natural, file) in ["a", "b"].iter().zip(&files) {
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &other, natural).await, listed);
    }
}

/// The same where the root of the history record names every file, so that the app writes none, and
/// only then hears of the write that came first.
#[tokio::test]
async fn test_history_whose_one_root_gives_way_to_a_write_lists_again() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&file));
    name_root(&mut phone, root).await;
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    follow_the_loss(&mut tablet).await;
    let later = put_file(&s, &tablet, &[("c", &["3"])]);
    let homeserver = Lists::new(&s, |_, names| names);
    let mut run = HistoryRun::reading();
    // The listing, the root and its page.
    for _ in 0..3 {
        let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
        let answer = task.run(&homeserver).await;
        phone.finish_history_task(&mut run, answer).await.unwrap();
    }
    let root = put_index(&s, &tablet, std::slice::from_ref(&later));
    refused_by_others(&s, &mut tablet, root).await;
    finish_at(&homeserver, &mut phone, &mut run).await;
    assert_eq!(homeserver.listings.load(SeqCst), 2);
    for (natural, file) in ["a", "c"].iter().zip([&file, &later]) {
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, natural).await, listed);
    }
}

/// The write that came first replaced a root which this app has read, and its app removed that one
/// and its page. No history record names them again: an app that had that index in full joins the
/// other one with what it knows, and one that hadn't leaves the record as it is.
#[tokio::test]
async fn test_history_names_no_root_that_another_app_removed_meanwhile() {
    for knows in [true, false] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
        let replaced = put_index(&s, &phone, &files);
        let pages = pages_there(&s);
        name_root(&mut phone, replaced).await;
        if knows {
            background(&s, &mut phone).await;
        }
        lose_service(&s, 1);
        follow_the_loss(&mut phone).await;
        follow_the_loss(&mut tablet).await;
        // The listing, the root and, for the first time, its page.
        let mut run = HistoryRun::reading();
        for _ in 0..if knows { 2 } else { 3 } {
            let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
            let answer = task.run(s.w.homeserver.as_ref()).await;
            phone.finish_history_task(&mut run, answer).await.unwrap();
        }
        let root = put_index(&s, &tablet, &files[..1]);
        refused_by_others(&s, &mut tablet, root).await;
        spoil(&s, StoredKind::Root, &replaced, None);
        for page in &pages {
            let page = unb64_array(page).unwrap();
            spoil(&s, StoredKind::Page, &page, None);
        }
        finish_at(s.w.homeserver.as_ref(), &mut phone, &mut run).await;
        // What the Dispatch has now names files that are there.
        let mut other = joined(&s, "other").await;
        background(&s, &mut other).await;
        let [first, second] = files.each_ref().map(|file| Moved::Listed(vec![file.name]));
        assert_eq!(moved(&s, &other, "a").await, first);
        if knows {
            assert_eq!(moved(&s, &other, "b").await, second);
            assert_eq!(moved(&s, &phone, "b").await, second);
        } else {
            assert_eq!(moved(&s, &other, "b").await, Moved::NotListed);
            assert_eq!(moved(&s, &phone, "b").await, MOVED_LOST);
        }
    }
}

/// While the history record can't be written, the app reads and writes nothing for it: until its
/// evidence is uploaded after the loss, and behind a batch kept from an earlier call.
#[tokio::test]
async fn test_history_join_waits_until_the_record_can_be_written() {
    for uploaded in [false, true] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
        for file in &files {
            put_index(&s, &phone, std::slice::from_ref(file));
        }
        lose_service(&s, 1);
        phone.refresh_identity().await.unwrap();
        if uploaded {
            phone.receive(None).await.unwrap();
        }
        let path = if uploaded { "ops" } else { "recovery/upload" }.into();
        s.w.dispatch
            .fail_next(Fault::Unreachable { path, after: 0 });
        if uploaded {
            let target = s.target("c");
            let kept = phone.put_record(&target, &value(&["1"]), vec![]).await;
            assert!(kept.unwrap_err().kept_batch().is_some());
        } else {
            assert!(phone.receive(None).await.is_err());
        }
        assert_eq!(background(&s, &mut phone).await, 0, "{uploaded}");
        assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
        phone.receive(None).await.unwrap();
        // The listing the loss owes once its steps are done.
        phone.receive(None).await.unwrap();
        background(&s, &mut phone).await;
        for (natural, file) in ["a", "b"].iter().zip(&files) {
            let listed = Moved::Listed(vec![file.name]);
            assert_eq!(moved(&s, &phone, natural).await, listed);
        }
    }
}

/// A joined index whose history record the Dispatch then refused is there for the next run, which
/// writes no other one for the same files.
#[tokio::test]
async fn test_history_join_writes_the_same_index_once() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let naturals = ["a", "b", "c", "d", "e", "f", "g", "h"];
    let files = naturals.map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    for file in &files {
        put_index(&s, &phone, std::slice::from_ref(file));
    }
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::TooLarge,
        current: json!(null),
    });
    let homeserver = s.w.homeserver.as_ref();
    let mut run = HistoryRun::reading();
    let (_, error) = failed_at(homeserver, &mut phone, &mut run).await;
    assert_eq!(error.code(), Some(ErrorCode::TooLarge));
    let there = || s.w.homeserver.paths(&s.w.alice.public(), FOLDER);
    let before = there();
    background(&s, &mut phone).await;
    assert_eq!(there(), before);
    for (natural, file) in naturals.iter().zip(&files) {
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, natural).await, listed);
    }
}

/// A history record no app reads, written or first read so, is joined and written again.
#[tokio::test]
async fn test_history_record_without_a_value_is_written_again() {
    let written: [fn([u8; 32]) -> serde_json::Value; 3] = [
        |_| json!({ "v": 1 }),
        |root| json!({ "v": 0, "index": b64(&root) }),
        |root| json!({ "v": 1, "index": b64(&root), "items": ["x"] }),
    ];
    for (case, written) in written.into_iter().enumerate() {
        let s = with_history();
        let mut tablet = joined(&s, "tablet").await;
        let file = put_file(&s, &tablet, &[("a", &["1"])]);
        let root = put_index(&s, &tablet, std::slice::from_ref(&file));
        let written = written(root).to_string().into_bytes();
        // The last one is no write the phone takes.
        *s.protocol.forbidden.lock().unwrap() = Some("x".into());
        tablet
            .put_record(&history(), &written, vec![])
            .await
            .unwrap();
        let mut phone = joined(&s, "phone").await;
        let key = phone.record_key(&history()).unwrap();
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(held.content.value().is_none(), case == 2);
        assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
        background(&s, &mut phone).await;
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, "a").await, listed, "{case}");
        tablet.receive(None).await.unwrap();
        background(&s, &mut tablet).await;
        assert_eq!(moved(&s, &tablet, "a").await, listed, "{case}");
    }
}

/// With no root at the Homeserver either there is nothing to join, and nothing to wait for. A root
/// that is there later is joined for a record somebody waits for.
#[tokio::test]
async fn test_history_record_without_a_value_or_an_index_has_nothing_to_wait_for() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let unread = json!({ "v": 1 }).to_string().into_bytes();
    let put = phone.put_record(&history(), &unread, vec![]).await;
    put.unwrap();
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    let written = s.w.dispatch.applied().len();
    // The listing alone.
    assert_eq!(background(&s, &mut phone).await, 1);
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LOST);
    assert_eq!(s.w.dispatch.applied().len(), written);
    put_index(&s, &phone, std::slice::from_ref(&file));
    assert_eq!(background(&s, &mut phone).await, 0);
    assert_eq!(index_of(&s, &mut phone, &["a"]).await, 0);
    background(&s, &mut phone).await;
    let listed = Moved::Listed(vec![file.name]);
    assert_eq!(moved(&s, &phone, "a").await, listed);
}

/// With one root at the Homeserver there is nothing to join: the record names it again, so
/// that the generation after the loss has its own word for it.
#[tokio::test]
async fn test_history_names_the_only_index_again_after_a_provider_loss() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&file));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    // It is back as it was written before the loss.
    let key = phone.record_key(&history()).unwrap();
    let record = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(record.version.generation, 1);
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, Moved::Listed(vec![file.name]));
    let record = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(record.version.generation, 2);
    let paths =
        s.w.homeserver
            .paths(&s.w.alice.public(), &StoredKind::Root.folder(FOLDER));
    assert_eq!(paths, [StoredKind::Root.path(FOLDER, &root)]);
}

/// The history record can go with the provider. The roots at the Homeserver still say that
/// records moved. The app that wrote one that no history record names may remove it and its pages,
/// so the joined index has none of them.
#[tokio::test]
async fn test_history_whose_record_a_loss_took_is_found_at_the_homeserver() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    phone.receive(None).await.unwrap();
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let found = put_index(&s, &phone, std::slice::from_ref(&file));
    let pages = pages_there(&s);
    assert_eq!(moved(&s, &phone, "a").await, Moved::NoHistory);
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    background(&s, &mut phone).await;
    let listed = Moved::Listed(vec![file.name]);
    assert_eq!(moved(&s, &phone, "a").await, listed);
    spoil(&s, StoredKind::Root, &found, None);
    for page in &pages {
        spoil(&s, StoredKind::Page, &unb64_array(page).unwrap(), None);
    }
    let mut other = joined(&s, "other").await;
    background(&s, &mut other).await;
    assert_eq!(moved(&s, &other, "a").await, listed);
}

#[tokio::test]
async fn test_history_a_loss_with_no_index_at_the_homeserver_moved_nothing() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    // Neither a Homeserver that fails nor one the user has left says so.
    s.w.homeserver.set_down(true);
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    s.w.homeserver.set_down(false);
    s.w.homeserver.set_left(true);
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    s.w.homeserver.set_left(false);
    assert_eq!(background(&s, &mut phone).await, 1);
    assert_eq!(moved(&s, &phone, "a").await, Moved::NoHistory);
    assert_eq!(background(&s, &mut phone).await, 0);
}

/// Another write of the history record, brought back by an upload, may name an index with more
/// files. The app joins every index there is and writes the record again, which settles it.
#[tokio::test]
async fn test_history_joins_the_indexes_of_a_divergent_record() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&first));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let second = put_file(&s, &phone, &[("b", &["2"])]);
    put_index(&s, &phone, std::slice::from_ref(&second));
    let key = phone.record_key(&history()).unwrap();
    s.w.dispatch
        .make_divergent(app_keys("tablet").app_id_bytes(), key, [1; 32])
        .unwrap();
    phone.receive(None).await.unwrap();
    assert!(phone.shared_record(&key).await.unwrap().unwrap().divergent);
    assert_eq!(moved(&s, &phone, "b").await, MOVED_LATER);
    background(&s, &mut phone).await;
    for (natural, file) in [("a", &first), ("b", &second)] {
        assert_eq!(
            moved(&s, &phone, natural).await,
            Moved::Listed(vec![file.name])
        );
    }
    assert!(!s.w.dispatch.lock().shared.divergent.contains_key(&key));
    assert_eq!(background(&s, &mut phone).await, 0);
}

/// Joining ends with a write of the history record, so an app that may not write it leaves the
/// indexes to one that may. It doesn't wait for that: the identity may have none any more.
#[tokio::test]
async fn test_history_is_joined_by_an_app_that_may_write_the_record() {
    let s = with_history();
    let policy = Policy::new("sample-a", &["sample-update"]);
    let items = Collection::new("sample.items", policy.clone());
    let record = Collection::new("sample.history", policy.permanent(None));
    *s.protocol.collections.lock().unwrap() = Some(vec![items.clone(), record.clone()]);
    let mut reader = joined(&s, "reader").await;
    let mut writer = join_scoped(&s, "writer", &["sample-a", "sample-update"]).await;
    writer.receive(None).await.unwrap();
    let target = RecordTarget::new(record, b"");
    let file = put_file(&s, &writer, &[("a", &["1"])]);
    let root = put_index(&s, &writer, std::slice::from_ref(&file));
    let value = HistoryPointer::new(root).to_json().unwrap();
    writer.put_record(&target, &value, vec![]).await.unwrap();
    lose_service(&s, 1);
    follow_the_loss(&mut writer).await;
    follow_the_loss(&mut reader).await;
    background(&s, &mut reader).await;
    let key = reader.record_key(&s.target("a")).unwrap();
    let (name, policy) = (&items.name, &items.policy);
    let unjoined = reader.moved(name, policy, &key, 0).await.unwrap();
    assert_eq!(unjoined, MOVED_LOST);
    background(&s, &mut writer).await;
    reader.receive(None).await.unwrap();
    background(&s, &mut reader).await;
    let joined = reader.moved(name, policy, &key, 0).await.unwrap();
    assert_eq!(joined, Moved::Listed(vec![file.name]));
}

/// An index that can't be read may name files no other does, so nothing is joined without it.
#[tokio::test]
async fn test_history_joins_nothing_while_an_index_cant_be_read() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&first));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let second = put_file(&s, &phone, &[("b", &["2"])]);
    let other = put_index(&s, &phone, std::slice::from_ref(&second));
    spoil(&s, StoredKind::Root, &other, Some(b"{}"));
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    let written = s.w.dispatch.applied().len();
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LOST);
    assert_eq!(moved(&s, &phone, "b").await, MOVED_LOST);
    assert_eq!(s.w.dispatch.applied().len(), written);
}

/// After a provider loss a history of a sub-scope may have no record any more, and no app's
/// certificate may name the sub-scope. A record of it that the app holds does, or one that
/// somebody waits for, also where the protocol has histories of sub-scopes only.
#[tokio::test]
async fn test_history_of_a_sub_scope_is_found_after_a_provider_loss() {
    for holds in [true, false] {
        for only_sub_scopes in [true, false] {
            Box::pin(found_after_a_loss(holds, only_sub_scopes)).await;
        }
    }
}

/// Put the file of a record of `member`, a collection of a sub-scope, at the Homeserver with an
/// index: the record's key and the file.
pub(super) fn put_history_of(s: &Setup, app: &App, member: &Collection) -> ([u8; 32], ListedFile) {
    let gone = RecordTarget::new(member.clone(), b"gone");
    let gone = app.record_key(&gone).unwrap();
    let mut file = HistoryFile::default();
    file.add(&member.name, gone, &value(&["2"])).unwrap();
    let put = |kind, json: Vec<u8>| put_stored_of(s, app, &member.policy, kind, &json);
    let file = file
        .listed(put(StoredKind::File, file.to_json().unwrap()))
        .unwrap();
    let update = Index::with_files(None, [&file], None).unwrap().unwrap();
    let page = put(StoredKind::Page, update.pages[0].to_json().unwrap());
    let root = update.root(&[page]).unwrap();
    put(StoredKind::Root, root.to_json().unwrap());
    (gone, file)
}

async fn found_after_a_loss(holds: bool, only_sub_scopes: bool) {
    let fixed = Policy::new("sample-a", &["sample-a"]);
    let items = Collection::with_sub_scopes("sample.items", fixed.clone());
    let histories = Collection::with_sub_scopes("sample.history", fixed.permanent(None));
    let shop = items.sub_scope("shop").unwrap();
    let s = with_history();
    s.protocol.only_sub_histories.store(only_sub_scopes, SeqCst);
    *s.protocol.collections.lock().unwrap() = Some(vec![items, histories]);
    let mut phone = joined(&s, "phone").await;
    let (gone, file) = put_history_of(&s, &phone, &shop);
    if holds {
        let held = RecordTarget::new(shop.clone(), b"held");
        let held = phone.put_record(&held, &value(&["1"]), vec![]).await;
        held.unwrap();
    }
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    background(&s, &mut phone).await;
    if !holds {
        let answer = phone.moved(&shop.name, &shop.policy, &gone, 0).await;
        assert_eq!(answer.unwrap(), MOVED_LATER);
        let asked = Wanted {
            collection: shop.name.clone(),
            policy: shop.policy.clone(),
            key: gone,
            dated_ms: 0,
        };
        let mut run = HistoryRun::index_of(&[asked]);
        let homeserver = s.w.homeserver.as_ref();
        assert_eq!(finish_at(homeserver, &mut phone, &mut run).await, 0);
        background(&s, &mut phone).await;
    }
    let answer = phone.moved(&shop.name, &shop.policy, &gone, 0).await;
    assert_eq!(answer.unwrap(), Moved::Listed(vec![file.name]));
}

/// Nothing is joined at a service the identity has left, also not what was read before the app
/// knew of that.
#[tokio::test]
async fn test_history_joins_nothing_at_a_service_the_identity_left() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    for file in &files {
        put_index(&s, &phone, std::slice::from_ref(file));
    }
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    let mut run = HistoryRun::reading();
    let written = joined_index(&s, &mut phone, &mut run).await;
    lose_service(&s, 2);
    let applied = s.w.dispatch.applied().len();
    // It knows of the loss, and hasn't followed it yet.
    phone.refresh_identity().await.unwrap();
    phone.finish_history_task(&mut run, written).await.unwrap();
    assert_eq!(background(&s, &mut phone).await, 0);
    assert_eq!(s.w.dispatch.applied().len(), applied);
    phone.receive(None).await.unwrap();
    // The listing the loss owes once its steps are done.
    phone.receive(None).await.unwrap();
    background(&s, &mut phone).await;
    let [first, _] = files;
    let listed = Moved::Listed(vec![first.name]);
    assert_eq!(moved(&s, &phone, "a").await, listed);
}

/// Without the key of the current data epoch the app can write no index. It leaves the history for
/// later, before it asks the Homeserver and when the epoch changes while its index is written.
#[tokio::test]
async fn test_history_join_waits_for_the_key_of_the_current_epoch() {
    for while_written in [false, true] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
        for file in &files {
            put_index(&s, &phone, std::slice::from_ref(file));
        }
        lose_service(&s, 1);
        follow_the_loss(&mut phone).await;
        let mut run = HistoryRun::reading();
        let written = joined_index(&s, &mut phone, &mut run).await;
        s.w.next_doc(|body| body.data_epoch = 2);
        if while_written {
            phone.finish_history_task(&mut run, written).await.unwrap();
        }
        drop(run);
        phone.receive(None).await.unwrap();
        assert_eq!(background(&s, &mut phone).await, 0);
        assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
        store_parts_for(&s, &phone.cert().clone());
        phone.receive(None).await.unwrap();
        background(&s, &mut phone).await;
        let [first, _] = files;
        let listed = Moved::Listed(vec![first.name]);
        assert_eq!(moved(&s, &phone, "a").await, listed, "{while_written}");
    }
}

/// An app that opened a part of an index knows that records moved, though the Homeserver has no
/// root any more.
#[tokio::test]
async fn test_history_whose_index_the_app_opened_isnt_none_without_a_root() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let roots = ["a", "b"].map(|natural| {
        let file = put_file(&s, &phone, &[(natural, &["1"])]);
        put_index(&s, &phone, &[file])
    });
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    // The listing, the roots and the pages. The run ends before it writes.
    let mut run = HistoryRun::reading();
    for _ in 0..3 {
        let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
        let answer = task.run(s.w.homeserver.as_ref()).await;
        phone.finish_history_task(&mut run, answer).await.unwrap();
    }
    drop(run);
    assert_eq!(kept(&phone).await.1.len(), 2);
    for root in &roots {
        spoil(&s, StoredKind::Root, root, None);
    }
    // The listing alone.
    assert_eq!(background(&s, &mut phone).await, 1);
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LOST);
    assert_eq!(background(&s, &mut phone).await, 0);
}

/// The members the app doesn't know stay in the joined index, those of every root and of every
/// entry of a file, and not those of a page. Where two indexes give one different values, the one
/// that the history record names counts, else the first by name. The files lie in one page.
#[tokio::test]
async fn test_history_joined_index_keeps_the_members_the_app_doesnt_know() {
    for named in [false, true] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
        // Both have the first file. Each has a member of its own and one that the other has too.
        let put_noted = |files: &[ListedFile], note: &str| {
            let put = |kind, json: Value| put_stored(&s, &phone, kind, json.to_string().as_bytes());
            let update = Index::with_files(None, files, None).unwrap().unwrap();
            let json = update.pages[0].to_json().unwrap();
            let mut page: Value = serde_json::from_slice(&json).unwrap();
            page["of the page"] = json!(note);
            page["files"][0]["note"] = json!(note);
            page["files"][0][note] = json!(note);
            let page = put(StoredKind::Page, page);
            let json = update.root(&[page]).unwrap().to_json().unwrap();
            let mut root: Value = serde_json::from_slice(&json).unwrap();
            root["note"] = json!(note);
            root[note] = json!(note);
            (put(StoredKind::Root, root), page)
        };
        let (first, first_page) = put_noted(&files[..1], "first");
        let (second, second_page) = put_noted(&files, "second");
        let mut counts = [first < second, first_page < second_page];
        if named {
            // The one that wouldn't count by its name.
            counts = [first > second; 2];
            let root = if counts[0] { first } else { second };
            name_root(&mut phone, root).await;
        }
        let counts = counts.map(|first| if first { "first" } else { "second" });
        lose_service(&s, 1);
        follow_the_loss(&mut phone).await;
        background(&s, &mut phone).await;
        let root = named_root(&phone).await;
        let root = stored_json(&s, &phone, StoredKind::Root, &root);
        let pages = root["pages"].as_array().unwrap();
        assert_eq!(pages.len(), 1);
        let page = unb64_array(pages[0].as_str().unwrap()).unwrap();
        let page = stored_json(&s, &phone, StoredKind::Page, &page);
        assert_eq!(page.get("of the page"), None);
        let entries = page["files"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        let entry = entries.iter().find(|e| e["name"] == b64(&files[0].name));
        for (noted, counts) in [&root, entry.unwrap()].into_iter().zip(counts) {
            assert_eq!(noted["note"], counts, "named: {named}");
            assert_eq!([&noted["first"], &noted["second"]], ["first", "second"]);
        }
        for (natural, file) in ["a", "b"].iter().zip(&files) {
            let listed = Moved::Listed(vec![file.name]);
            assert_eq!(moved(&s, &phone, natural).await, listed);
        }
        assert_eq!(background(&s, &mut phone).await, 0);
    }
}

/// A file with `keys` records, the first of them the one of `natural`, in an index entry alone.
fn entry_of(s: &Setup, app: &App, natural: &str, keys: u32) -> ListedFile {
    let key = app.record_key(&s.target(natural)).unwrap();
    let others = (1..keys).map(|number| {
        let mut other = [key[0]; 32];
        other[1..5].copy_from_slice(&number.to_be_bytes());
        other
    });
    let keys: Vec<_> = [key].into_iter().chain(others).collect();
    ListedFile::new(key, &keys).unwrap()
}

/// The history record names a root that has no room for another page, for a member the app doesn't
/// know. The joined index gets a root of its own where its pages, filled anew, are no more. That
/// one has the member too. Where they are more, the indexes stay as they are.
#[tokio::test]
async fn test_history_joins_into_another_root_where_the_current_one_is_full() {
    for has_room in [true, false] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let entry = |natural, keys| entry_of(&s, &phone, natural, keys);
        // The file of the other index fits into no page beside those of the second page here.
        let pages = match has_room {
            true => vec![vec![entry("a", 1)], vec![entry("c", 300), entry("d", 300)]],
            false => vec![vec![entry("a", 9_000)]],
        };
        let others = match has_room {
            true => vec![entry("b", 16_000), entry("e", 1), entry("f", 1)],
            false => vec![entry("b", 9_000)],
        };
        let names = pages.iter().map(|files| {
            let update = Index::with_files(None, files, None).unwrap().unwrap();
            let page = update.pages[0].to_json().unwrap();
            put_stored(&s, &phone, StoredKind::Page, &page)
        });
        let root = IndexRoot::new(names.collect()).unwrap();
        let root = root.to_json().unwrap();
        let room = 262_140 - root.len() - r#","note":"""#.len();
        let note = "x".repeat(room);
        let mut root: Value = serde_json::from_slice(&root).unwrap();
        root["note"] = json!(note);
        let root = root.to_string();
        let full = put_stored(&s, &phone, StoredKind::Root, root.as_bytes());
        name_root(&mut phone, full).await;
        put_index(&s, &phone, &others);
        lose_service(&s, 1);
        follow_the_loss(&mut phone).await;
        background(&s, &mut phone).await;
        let root = named_root(&phone).await;
        assert_eq!(root != full, has_room);
        let root = stored_json(&s, &phone, StoredKind::Root, &root);
        assert!(root["note"] == note.as_str());
        for (natural, file) in [("a", &pages[0][0]), ("b", &others[0])] {
            let expected = match has_room {
                true => Moved::Listed(vec![file.name]),
                false => MOVED_LOST,
            };
            assert_eq!(moved(&s, &phone, natural).await, expected);
        }
        assert_eq!(background(&s, &mut phone).await, 0);
    }
}

/// The Dispatch can answer with an earlier write than the one the app refuses. Nothing goes over
/// a write the app hasn't seen: its index may name files that no other does.
#[tokio::test]
async fn test_history_joins_nothing_by_an_earlier_write_than_the_refused_one() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    let [first, second] = files
        .each_ref()
        .map(|file| put_index(&s, &phone, std::slice::from_ref(file)));
    name_root(&mut phone, first).await;
    tablet.receive(None).await.unwrap();
    let key = phone.record_key(&history()).unwrap();
    let earlier = s.w.dispatch.record(&key).unwrap();
    refused_by_others(&s, &mut tablet, second).await;
    phone.receive(None).await.unwrap();
    let applied = s.w.dispatch.applied().len();
    let records = |record| s.w.dispatch.lock().shared.records.insert(key, record);
    let refused = records(earlier).unwrap();
    let homeserver = Lists::new(&s, |_, _| Vec::new());
    let mut run = HistoryRun::reading();
    assert_eq!(finish_at(&homeserver, &mut phone, &mut run).await, 0);
    assert_eq!(moved(&s, &phone, "b").await, MOVED_LATER);
    assert_eq!(s.w.dispatch.applied().len(), applied);
    records(refused);
    let mut run = HistoryRun::reading();
    finish_at(&homeserver, &mut phone, &mut run).await;
    for (natural, file) in ["a", "b"].iter().zip(&files) {
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, natural).await, listed);
    }
}

/// Whether the app may write the history record goes by the write its own goes over: an app that
/// may only update joins the indexes over one it refuses, and leaves them where a loss took the
/// record it still holds.
#[tokio::test]
async fn test_history_is_joined_by_an_app_that_may_write_over_the_record_there() {
    for gone in [false, true] {
        let s = with_history();
        let policy = Policy::new("sample-a", &["sample-update"]).with_create_scope("sample-create");
        let items = Collection::new("sample.items", policy.clone());
        let record = Collection::new("sample.history", policy.permanent(None));
        *s.protocol.collections.lock().unwrap() = Some(vec![items.clone(), record.clone()]);
        *s.protocol.history_record.lock().unwrap() = Some(record.clone());
        let mut phone = join_scoped(&s, "phone", &["sample-a", "sample-update"]).await;
        phone.receive(None).await.unwrap();
        let scopes = ["sample-a", "sample-update", "sample-create"];
        let mut creator = join_scoped(&s, "creator", &scopes).await;
        creator.receive(None).await.unwrap();
        let file = put_file(&s, &creator, &[("a", &["1"])]);
        let root = put_index(&s, &creator, std::slice::from_ref(&file));
        if !gone {
            *s.protocol.forbidden.lock().unwrap() = Some("x".into());
        }
        let value = json!({ "v": 1, "index": b64(&root), "items": ["x"] });
        let value = value.to_string().into_bytes();
        let target = RecordTarget::new(record, b"");
        creator.put_record(&target, &value, vec![]).await.unwrap();
        phone.receive(None).await.unwrap();
        let mut now = Moved::Listed(vec![file.name]);
        if gone {
            lose_service(&s, 1);
            follow_the_loss(&mut phone).await;
            // As the app holds it once it read that no app has uploaded it.
            let key = phone.record_key(&target).unwrap();
            s.w.dispatch.drop_record(&key).unwrap();
            let row = record_key_of(&key);
            let mut held: Value = phone.reader().get(&row).await.unwrap().unwrap();
            held["gone"] = json!(true);
            let mut tx = phone.tx().unwrap();
            tx.put(&row, &held).unwrap();
            phone.commit(tx).await.unwrap();
            now = MOVED_LOST;
        }
        background(&s, &mut phone).await;
        let key = phone.record_key(&s.target("a")).unwrap();
        let answer = phone.moved(&items.name, &items.policy, &key, 0).await;
        assert_eq!(answer.unwrap(), now, "{gone}");
    }
}
