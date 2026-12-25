//! Looking records up in the history files, and letting copies go.

use super::*;

fn file_reads(s: &Setup, name: &[u8; 32]) -> u64 {
    s.w.homeserver
        .reads(&s.w.alice.public(), &StoredKind::File.path(FOLDER, name))
}

#[tokio::test]
async fn test_history_look_up_reads_each_file_once_and_gives_every_value() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"]), ("b", &["2"])]);
    let second = put_file(&s, &phone, &[("a", &["1", "3"])]);
    let root = put_index(&s, &phone, &[first.clone(), second.clone()]);
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let found = look_up(&s, &phone, &["a", "b", "c"]).await;
    assert_eq!(
        found,
        [
            Found::Values(vec![value(&["1"]), value(&["1", "3"])]),
            Found::Values(vec![value(&["2"])]),
            Found::NotListed,
        ]
    );
    assert_eq!(file_reads(&s, &first.name), 1);
    assert_eq!(file_reads(&s, &second.name), 1);
    assert!(!format!("{found:?}").contains('3'));
}

/// A file that is gone, changed or out of reach is no word on the record, even where another
/// file has a value of it. That one comes with the answer, so that what it shows isn't lost.
#[tokio::test]
async fn test_history_look_up_of_a_file_it_cant_read_cant_tell() {
    for spoiled in ["down", "gone", "changed"] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let first = put_file(&s, &phone, &[("a", &["1"]), ("b", &["2"])]);
        let second = put_file(&s, &phone, &[("a", &["1", "3"])]);
        let root = put_index(&s, &phone, &[first.clone(), second.clone()]);
        name_root(&mut phone, root).await;
        background(&s, &mut phone).await;
        match spoiled {
            "down" => s.w.homeserver.set_down(true),
            "gone" => spoil(&s, StoredKind::File, &second.name, None),
            _ => spoil(&s, StoredKind::File, &second.name, Some(b"{}")),
        }
        let found = look_up(&s, &phone, &["a", "b"]).await;
        let cant_tell = if spoiled == "down" {
            FOUND_LATER
        } else {
            let values = vec![value(&["1"])];
            Found::CantTell {
                later: false,
                values,
            }
        };
        assert_eq!(found.first(), Some(&cant_tell), "{spoiled}");
        assert_eq!(
            found.get(1) == Some(&Found::Values(vec![value(&["2"])])),
            spoiled != "down",
            "{spoiled}: {found:?}"
        );
    }
}

/// Of two files that list the record, the first an earlier state of it, one may be gone or not
/// answered for now, or both may be gone.
#[tokio::test]
async fn test_history_look_up_gives_what_it_read_beside_a_missing_file() {
    for (gone, missing) in [(false, 0), (false, 1), (true, 0), (true, 1)] {
        let case = format!("gone {gone}, missing {missing}");
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let states = [&["1"][..], &["1", "3"]];
        let files = states.map(|items| put_file(&s, &phone, &[("a", items)]));
        let root = put_index(&s, &phone, &files);
        name_root(&mut phone, root).await;
        background(&s, &mut phone).await;
        let mut homeserver = Lists::new(&s, |_, names| names);
        if gone {
            spoil(&s, StoredKind::File, &files[missing].name, None);
        } else {
            homeserver.unanswered = Some(StoredKind::File.path(FOLDER, &files[missing].name));
        }
        let asked = [wanted(&s, &phone, "a")];
        let read = phone.look_up(&asked).await.unwrap().read(&homeserver).await;
        let found = phone.finish_look_up(read).await.unwrap();
        let shown = format!("{found:?}");
        assert_eq!(shown, format!("[CantTell(later: {}, values: 1)]", !gone));
        let (later, values) = (!gone, vec![value(states[1 - missing])]);
        assert_eq!(found, [Found::CantTell { later, values }], "{case}");
        if gone {
            spoil(&s, StoredKind::File, &files[1 - missing].name, None);
            assert_eq!(look_up(&s, &phone, &["a"]).await, [FOUND_LOST], "{case}");
        }
    }
}

/// A look-up that the app of another identity began says nothing of this one's records.
#[tokio::test]
async fn test_history_look_up_of_another_identity_cant_tell() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let asked = [wanted(&s, &phone, "a")];
    let own = phone.state.meta.identity;
    for (identity, expected) in [(own, Found::NoHistory), ([9; 32], FOUND_LATER)] {
        let look_up = phone.look_up(&asked).await.unwrap();
        let read = look_up.read(s.w.homeserver.as_ref()).await;
        phone.state.meta.identity = identity;
        assert_eq!(phone.finish_look_up(read).await.unwrap(), [expected]);
    }
}

/// A file refused to the app has nothing to wait for. One the app can't read yet has, unless
/// another file of the record is lost, and so has one that another Homeserver than the user's
/// doesn't have or give.
#[tokio::test]
async fn test_history_look_up_says_whether_a_file_may_come_later() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let later = put_stored(&s, &phone, StoredKind::File, br#"{"v":2}"#);
    let keys = ["b", "c"].map(|natural| phone.record_key(&s.target(natural)).unwrap());
    let later = ListedFile::new(later, &keys).unwrap();
    let gone = put_file(&s, &phone, &[("c", &["1"])]);
    spoil(&s, StoredKind::File, &gone.name, None);
    let root = put_index(&s, &phone, &[first.clone(), later, gone]);
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let found = look_up(&s, &phone, &["b", "c"]).await;
    assert_eq!(found, [FOUND_LATER, FOUND_LOST]);
    let refuses = Refuses {
        homeserver: &s.w.homeserver,
        writes: false,
    };
    let asked = [wanted(&s, &phone, "a")];
    for (left, found) in [(false, FOUND_LOST), (true, FOUND_LATER)] {
        s.w.homeserver.set_left(left);
        let read = phone.look_up(&asked).await.unwrap().read(&refuses).await;
        assert_eq!(phone.finish_look_up(read).await.unwrap(), [found]);
    }
    // Its file has other bytes there, then none.
    for bytes in [Some(&b"{}"[..]), None] {
        spoil(&s, StoredKind::File, &first.name, bytes);
        assert_eq!(look_up(&s, &phone, &["a"]).await, [FOUND_LATER]);
    }
    s.w.homeserver.set_left(false);
    assert_eq!(look_up(&s, &phone, &["a"]).await, [FOUND_LOST]);
}

/// A run for a record somebody waits for reads its current index and nothing else.
#[tokio::test]
async fn test_history_index_of_a_record_reads_only_its_index() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let asked = [wanted(&s, &phone, "a"), wanted(&s, &phone, "b")];
    let homeserver = Lists::new(&s, |_, names| names);
    let index_of = async |phone: &mut App| {
        let mut run = HistoryRun::index_of(&asked);
        finish_at(&homeserver, phone, &mut run).await
    };
    assert_eq!(index_of(&mut phone).await, 0);
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&file));
    name_root(&mut phone, root).await;
    // The root, then its page.
    assert_eq!(index_of(&mut phone).await, 2);
    assert_eq!(moved(&s, &phone, "a").await, Moved::Listed(vec![file.name]));
    assert_eq!(moved(&s, &phone, "b").await, Moved::NotListed);
    assert_eq!(index_of(&mut phone).await, 0);
    // One that is lost isn't looked for in the folder.
    let root = put_index(&s, &phone, &[file, put_file(&s, &phone, &[("b", &["2"])])]);
    name_root(&mut phone, root).await;
    spoil(&s, StoredKind::Root, &root, None);
    assert_eq!(index_of(&mut phone).await, 1);
    assert_eq!(moved(&s, &phone, "b").await, MOVED_LOST);
    // After a provider loss the joining is left to the background work.
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    assert_eq!(index_of(&mut phone).await, 0);
    assert_eq!(homeserver.listings.load(SeqCst), 0);
}

/// Nor the index of another history.
#[tokio::test]
async fn test_history_index_of_a_record_leaves_other_histories_alone() {
    let s = with_history();
    let fixed = Policy::new("sample-a", &["sample-a"]);
    let items = Collection::with_sub_scopes("sample.items", fixed.clone());
    let histories = Collection::with_sub_scopes("sample.history", fixed.permanent(None));
    *s.protocol.collections.lock().unwrap() = Some(vec![items.clone(), histories.clone()]);
    let mut phone = joined(&s, "phone").await;
    let shop = items.sub_scope("shop").unwrap();
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let update = Index::with_files(None, [&file], None).unwrap().unwrap();
    let put = |kind, json: Vec<u8>| put_stored_of(&s, &phone, &shop.policy, kind, &json);
    let page = put(StoredKind::Page, update.pages[0].to_json().unwrap());
    let root = update.root(&[page]).unwrap();
    let root = put(StoredKind::Root, root.to_json().unwrap());
    let record = RecordTarget::new(histories.sub_scope("shop").unwrap(), b"");
    let named = HistoryPointer::new(root).to_json().unwrap();
    phone.put_record(&record, &named, vec![]).await.unwrap();
    for (policy, tasks) in [(&items.policy, 0), (&shop.policy, 2)] {
        let asked = Wanted {
            collection: items.name.clone(),
            policy: policy.clone(),
            key: [1; 32],
            dated_ms: 0,
        };
        let mut run = HistoryRun::index_of(&[asked]);
        let homeserver = s.w.homeserver.as_ref();
        assert_eq!(finish_at(homeserver, &mut phone, &mut run).await, tasks);
    }
}

/// Nor does it read the files of the copies the app keeps.
#[tokio::test]
async fn test_history_index_of_a_record_compares_no_copy() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let target = s.target("a");
    let live = value(&["1"]);
    phone.put_record(&target, &live, vec![]).await.unwrap();
    tablet.receive(None).await.unwrap();
    let file = move_record(&s, &mut phone, "a", &["1"]).await;
    tablet.receive(None).await.unwrap();
    let mut run = HistoryRun::index_of(&[wanted(&s, &tablet, "a")]);
    assert_eq!(
        finish_at(s.w.homeserver.as_ref(), &mut tablet, &mut run).await,
        2
    );
    assert_eq!(file_reads(&s, &file), 0);
    let key = tablet.record_key(&target).unwrap();
    assert!(tablet.shared_record(&key).await.unwrap().is_some());
    assert_eq!(background(&s, &mut tablet).await, 1);
    assert!(tablet.shared_record(&key).await.unwrap().is_none());
}

/// It goes on while the background work is under way or was cut off, and doesn't let a second
/// one of that begin.
#[tokio::test]
async fn test_history_index_of_a_record_goes_beside_the_background_work() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&file));
    name_root(&mut phone, root).await;
    let mut first = HistoryRun::reading();
    let task = phone.next_history_task(&mut first).await.unwrap().unwrap();
    let mut run = HistoryRun::index_of(&[wanted(&s, &phone, "a")]);
    assert_eq!(
        finish_at(s.w.homeserver.as_ref(), &mut phone, &mut run).await,
        2
    );
    let listed = Moved::Listed(vec![file.name]);
    assert_eq!(moved(&s, &phone, "a").await, listed);
    let other = put_index(&s, &phone, &[file, put_file(&s, &phone, &[("b", &["2"])])]);
    name_root(&mut phone, other).await;
    assert_eq!(background(&s, &mut phone).await, 0);
    let answer = task.run(s.w.homeserver.as_ref()).await;
    phone.finish_history_task(&mut first, answer).await.unwrap();
    assert_eq!(
        finish_at(s.w.homeserver.as_ref(), &mut phone, &mut first).await,
        2
    );
    assert_eq!(moved(&s, &phone, "a").await, listed);
}

/// A record may have moved while the look-up ran, one that the index didn't list when it began and
/// one that it did: then it is in one more file.
#[tokio::test]
async fn test_history_look_up_over_a_changed_index_cant_tell() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&first));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let asked = [wanted(&s, &phone, "a"), wanted(&s, &phone, "b")];
    let began = phone.look_up(&asked).await.unwrap();
    let second = put_file(&s, &phone, &[("b", &["2"])]);
    let root = put_index(&s, &phone, &[first, second]);
    name_root(&mut phone, root).await;
    let read = began.read(s.w.homeserver.as_ref()).await;
    assert_eq!(
        phone.finish_look_up(read).await.unwrap(),
        [FOUND_LATER, FOUND_LATER]
    );
    background(&s, &mut phone).await;
    assert_eq!(
        look_up(&s, &phone, &["a", "b"]).await,
        ["1", "2"].map(|item| Found::Values(vec![value(&[item])]))
    );
}

/// Two keys can begin alike, so a file can turn out not to have a record its page lists. By then
/// the record may be in another file.
#[tokio::test]
async fn test_history_look_up_of_a_file_without_the_record_goes_by_the_index_now() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let keys = ["a", "b"].map(|natural| phone.record_key(&s.target(natural)).unwrap());
    let first = ListedFile::new(first.name, &keys).unwrap();
    let root = put_index(&s, &phone, std::slice::from_ref(&first));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let asked = [wanted(&s, &phone, "b")];
    for (moves, found) in [(false, Found::NotListed), (true, FOUND_LATER)] {
        let began = phone.look_up(&asked).await.unwrap();
        if moves {
            let second = put_file(&s, &phone, &[("b", &["2"])]);
            let root = put_index(&s, &phone, &[first.clone(), second]);
            name_root(&mut phone, root).await;
            background(&s, &mut phone).await;
        }
        let read = began.read(s.w.homeserver.as_ref()).await;
        assert_eq!(phone.finish_look_up(read).await.unwrap(), [found]);
    }
    let found = look_up(&s, &phone, &["b"]).await;
    assert_eq!(found, [Found::Values(vec![value(&["2"])])]);
}

/// A copy kept over a delete goes once a history file accounts for all the app has seen of the
/// record, and stays where the file has less.
#[tokio::test]
async fn test_history_lets_a_copy_go_that_a_file_accounts_for() {
    let cases: [(&[&str], bool); 4] = [
        (&["original"], true),
        (&["original", "later"], true),
        (&["other"], false),
        (&[], false),
    ];
    for (filed, goes) in cases {
        let (s, mut creator, mut phone, target) = Box::pin(delete_scoped_record()).await;
        let (_, delete) = creator.record_op(&target, None, vec![]).await.unwrap();
        s.protocol.has_history.store(true, SeqCst);
        let collections = vec![target.collection.clone(), history().collection];
        *s.protocol.collections.lock().unwrap() = Some(collections);
        phone.receive(None).await.unwrap();
        let mut content = HistoryFile::default();
        let key = phone.record_key(&target).unwrap();
        content
            .add(&target.collection.name, key, &value(filed))
            .unwrap();
        let name = put_stored(&s, &phone, StoredKind::File, &content.to_json().unwrap());
        let root = put_index(&s, &phone, &[content.listed(name).unwrap()]);
        name_root(&mut phone, root).await;
        s.w.dispatch
            .app_op(&app_keys("creator"), delete)
            .map(drop)
            .unwrap();
        phone.receive(None).await.unwrap();
        let copy = phone.shared_record(&key).await.unwrap().unwrap();
        assert!(copy.deleted);
        assert_eq!(ids(copy.content.value()), ["original"]);
        background(&s, &mut phone).await;
        let care = phone
            .records_needing_care(&target.collection.name)
            .await
            .unwrap();
        assert_eq!(care.is_empty(), goes, "{filed:?}");
        let held = phone.shared_record(&key).await.unwrap();
        assert_eq!(
            held.is_some_and(|record| record.deleted),
            !goes,
            "{filed:?}"
        );
        // Either way the record is found by its key.
        assert_eq!(
            phone
                .moved(&target.collection.name, &target.collection.policy, &key, 0)
                .await
                .unwrap(),
            Moved::Listed(vec![name])
        );
        // A copy that stays is compared with a file once, until the app starts again.
        assert_eq!(background(&s, &mut phone).await, 0);
        let mut phone = restarted(&s, phone).await;
        // It has to list the history record's collection first, which it didn't have when it joined.
        phone.receive(None).await.unwrap();
        assert_eq!(background(&s, &mut phone).await, usize::from(!goes));
    }
}

/// A file that was compared with one copy is read again for a copy the app keeps later.
#[tokio::test]
async fn test_history_compares_a_later_copy_with_the_same_file() {
    let (s, mut creator, mut phone, first) = Box::pin(delete_scoped_record()).await;
    let collection = first.collection.clone();
    let second = RecordTarget::new(collection.clone(), b"second");
    let original = value(&["original"]);
    creator
        .put_record(&second, &original, vec![])
        .await
        .unwrap();
    let (_, first_delete) = creator.record_op(&first, None, vec![]).await.unwrap();
    let (_, second_delete) = creator.record_op(&second, None, vec![]).await.unwrap();
    s.protocol.has_history.store(true, SeqCst);
    let collections = vec![collection.clone(), history().collection];
    *s.protocol.collections.lock().unwrap() = Some(collections);
    phone.receive(None).await.unwrap();
    let mut content = HistoryFile::default();
    // The file has less than the app of the first record, and all of the second.
    for (target, filed) in [(&first, value(&["other"])), (&second, original)] {
        let key = phone.record_key(target).unwrap();
        content.add(&collection.name, key, &filed).unwrap();
    }
    let name = put_stored(&s, &phone, StoredKind::File, &content.to_json().unwrap());
    let root = put_index(&s, &phone, &[content.listed(name).unwrap()]);
    name_root(&mut phone, root).await;
    // The root and its page, then the file for each copy.
    for (delete, tasks, stay) in [(first_delete, 3, 1), (second_delete, 1, 1)] {
        s.w.dispatch
            .app_op(&app_keys("creator"), delete)
            .map(drop)
            .unwrap();
        phone.receive(None).await.unwrap();
        assert_eq!(background(&s, &mut phone).await, tasks);
        let copies = phone.records_needing_care(&collection.name).await.unwrap();
        assert_eq!(copies.len(), stay);
        assert_eq!(background(&s, &mut phone).await, 0);
    }
}
