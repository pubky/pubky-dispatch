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
fn with_another_root(listings: u64, mut names: Vec<String>) -> Vec<String> {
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

/// A run lists the folder again once, whatever the Homeserver names.
#[tokio::test]
async fn test_history_join_ends_when_every_listing_names_another_root() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    let homeserver = Lists::new(&s, with_another_root);
    for run in 1..=2 {
        finish_at(&homeserver, &mut phone, &mut HistoryRun::reading()).await;
        assert_eq!(homeserver.listings.load(SeqCst), 2 * run);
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
/// by, and is still not written over unread.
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
    finish_at(s.w.homeserver.as_ref(), &mut phone, &mut run).await;
    let listed = Moved::Listed(vec![later.name]);
    assert_eq!(moved(&s, &phone, "c").await, listed);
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
/// that is there later is joined.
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
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, Moved::Listed(vec![file.name]));
    let key = phone.record_key(&history()).unwrap();
    let record = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(record.version.generation, 2);
    let paths =
        s.w.homeserver
            .paths(&s.w.alice.public(), &StoredKind::Root.folder(FOLDER));
    assert_eq!(paths, [StoredKind::Root.path(FOLDER, &root)]);
}

/// The history record can go with the provider. The roots at the Homeserver still say that
/// records moved.
#[tokio::test]
async fn test_history_whose_record_a_loss_took_is_found_at_the_homeserver() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    phone.receive(None).await.unwrap();
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    put_index(&s, &phone, std::slice::from_ref(&file));
    assert_eq!(moved(&s, &phone, "a").await, Moved::NoHistory);
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, Moved::Listed(vec![file.name]));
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
/// certificate may name the sub-scope. A record of it that the app holds does.
#[tokio::test]
async fn test_history_of_a_sub_scope_is_found_after_a_provider_loss() {
    let fixed = Policy::new("sample-a", &["sample-a"]);
    let items = Collection::with_sub_scopes("sample.items", fixed.clone());
    let histories = Collection::with_sub_scopes("sample.history", fixed.permanent(None));
    let shop = items.sub_scope("shop").unwrap();
    let s = with_history();
    *s.protocol.collections.lock().unwrap() = Some(vec![items, histories]);
    let mut phone = joined(&s, "phone").await;
    let gone = RecordTarget::new(shop.clone(), b"gone");
    let gone = phone.record_key(&gone).unwrap();
    let mut file = HistoryFile::default();
    file.add(&shop.name, gone, &value(&["2"])).unwrap();
    let put = |kind, json: Vec<u8>| put_stored_of(&s, &phone, &shop.policy, kind, &json);
    let file = file
        .listed(put(StoredKind::File, file.to_json().unwrap()))
        .unwrap();
    let update = Index::with_files(None, [&file], None).unwrap().unwrap();
    let page = put(StoredKind::Page, update.pages[0].to_json().unwrap());
    let root = update.root(&[page]).unwrap();
    put(StoredKind::Root, root.to_json().unwrap());
    let held = RecordTarget::new(shop.clone(), b"held");
    let held = phone.put_record(&held, &value(&["1"]), vec![]).await;
    held.unwrap();
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    background(&s, &mut phone).await;
    let answer = phone.moved(&shop.name, &shop.policy, &gone, 0).await;
    assert_eq!(answer.unwrap(), Moved::Listed(vec![file.name]));
}
