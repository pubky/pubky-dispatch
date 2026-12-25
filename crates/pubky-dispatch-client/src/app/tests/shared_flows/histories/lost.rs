//! Indexes the Homeserver lost a part of (Dispatch spec 10.4 "A lost part").

use pubky_dispatch_core::history::IndexRoot;

use super::join::with_another_root;
use super::moving::{found_in_files, move_all, paths, with_finished_records};
use super::*;

/// An index with a page for each of `pages`: the names of the pages, and of the root.
fn put_pages(s: &Setup, app: &App, pages: &[&[ListedFile]]) -> (Vec<[u8; 32]>, [u8; 32]) {
    let mut names = Vec::new();
    for files in pages {
        let update = Index::with_files(None, *files, None).unwrap().unwrap();
        let json = update.pages[0].to_json().unwrap();
        names.push(put_stored(s, app, StoredKind::Page, &json));
    }
    let root = IndexRoot::new(names.clone()).unwrap().to_json().unwrap();
    let root = put_stored(s, app, StoredKind::Root, &root);
    (names, root)
}

/// The run of an app that moves records, with none to move.
async fn repair(s: &Setup, app: &mut App) -> usize {
    finish(s, app, &mut HistoryRun::moving(Vec::new())).await
}

/// An index the history record names, by an app that has read none of it: the files with "a" and
/// "b", each on a page of its own, the pages and the root.
async fn unread_index(s: &Setup) -> (App, [ListedFile; 2], Vec<[u8; 32]>, [u8; 32]) {
    let mut phone = joined(s, "phone").await;
    let files = ["a", "b"].map(|natural| put_file(s, &phone, &[(natural, &["1"])]));
    let (pages, root) = put_pages(s, &phone, &[&files[..1], &files[1..]]);
    name_root(&mut phone, root).await;
    (phone, files, pages, root)
}

/// What is left of the index is listed again, and what the folder has besides. A record that may
/// have been in what is gone can't be told, by its date.
#[tokio::test]
async fn test_history_lost_part_is_listed_again_from_the_folder() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Case {
        Root,
        ChangedRoot,
        Page,
        PageAndFile,
        Everything,
    }
    for case in [
        Case::Root,
        Case::ChangedRoot,
        Case::Page,
        Case::PageAndFile,
        Case::Everything,
    ] {
        let s = with_history();
        let (mut phone, files, pages, root) = unread_index(&s).await;
        match case {
            Case::Root => spoil(&s, StoredKind::Root, &root, None),
            Case::ChangedRoot => spoil(&s, StoredKind::Root, &root, Some(b"{}")),
            _ => spoil(&s, StoredKind::Page, &pages[0], None),
        }
        if matches!(case, Case::PageAndFile | Case::Everything) {
            spoil(&s, StoredKind::File, &files[0].name, None);
        }
        if case == Case::Everything {
            spoil(&s, StoredKind::Page, &pages[1], None);
            spoil(&s, StoredKind::File, &files[1].name, None);
        }
        // An app that moves nothing leaves it to one that does.
        background(&s, &mut phone).await;
        assert_eq!(moved(&s, &phone, "b").await, MOVED_LOST, "{case:?}");
        repair(&s, &mut phone).await;
        let now = phone.highest_service_time().unwrap();
        if case == Case::Everything {
            assert_eq!(moved_of(&s, &phone, "a", now).await, MOVED_LOST);
            // Nothing is listed again before a file begins another index.
            assert_eq!(repair(&s, &mut phone).await, 0);
            continue;
        }
        let gone = case == Case::PageAndFile;
        let first = if gone {
            MOVED_LOST
        } else {
            Moved::Listed(vec![files[0].name])
        };
        let mut tablet = joined(&s, "tablet").await;
        tablet.read_record(&history()).await.unwrap();
        background(&s, &mut tablet).await;
        for app in [&phone, &tablet] {
            assert_eq!(moved(&s, app, "a").await, first, "{case:?}");
            assert_eq!(
                moved(&s, app, "b").await,
                Moved::Listed(vec![files[1].name]),
                "{case:?}"
            );
            assert_eq!(moved(&s, app, "c").await, MOVED_LOST, "{case:?}");
            assert_eq!(
                moved_of(&s, app, "c", now).await,
                Moved::NotListed,
                "{case:?}"
            );
        }
        assert_eq!(repair(&s, &mut phone).await, 0, "{case:?}");
    }
}

/// A root in the folder that nothing names and that isn't an index is a lost part: the files are
/// joined without it. More of them than one read takes don't hold a run up either.
#[tokio::test]
async fn test_history_joins_without_roots_that_are_no_index() {
    let answers: [Answer; 3] = [
        || Ok(None),
        || Ok(Some(b"{}".to_vec())),
        || Err(TransportError::TooLarge(u64::MAX)),
    ];
    for (case, absent) in answers.into_iter().enumerate() {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let file = put_file(&s, &phone, &[("a", &["1"])]);
        let root = put_index(&s, &phone, std::slice::from_ref(&file));
        name_root(&mut phone, root).await;
        background(&s, &mut phone).await;
        lose_service(&s, 1);
        follow_the_loss(&mut phone).await;
        let homeserver = Lists {
            absent,
            ..Lists::new(&s, |_, mut names| {
                names.extend((1..=9).map(|n| b64(&[n; 32])));
                names
            })
        };
        // An app that moves nothing leaves it to one that does.
        finish_at(&homeserver, &mut phone, &mut HistoryRun::reading()).await;
        assert_eq!(moved(&s, &phone, "a").await, MOVED_LOST, "{case}");
        let mut run = HistoryRun::moving(Vec::new());
        finish_at(&homeserver, &mut phone, &mut run).await;
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, "a").await, listed, "{case}");
        // One of them may have been an index with files that are gone too.
        assert_eq!(moved(&s, &phone, "c").await, MOVED_LOST, "{case}");
        let now = phone.highest_service_time().unwrap();
        assert_eq!(moved_of(&s, &phone, "c", now).await, Moved::NotListed);
        let mut run = HistoryRun::moving(Vec::new());
        assert_eq!(finish_at(&homeserver, &mut phone, &mut run).await, 0);
    }
}

/// A root that was listed for the first time when it is gone may have been replaced meanwhile:
/// it isn't lost yet, and the run ends.
#[tokio::test]
async fn test_history_root_gone_from_one_listing_is_not_lost() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    put_index(&s, &phone, std::slice::from_ref(&file));
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    let written = s.w.dispatch.applied().len();
    let homeserver = Lists::new(&s, with_another_root);
    finish_at(&homeserver, &mut phone, &mut HistoryRun::moving(Vec::new())).await;
    assert_eq!(homeserver.listings.load(SeqCst), 2);
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    assert_eq!(s.w.dispatch.applied().len(), written);
}

/// With nothing left of the index, the next file that moves begins another one.
#[tokio::test]
async fn test_history_goes_on_after_all_of_the_index_was_lost() {
    let (s, mut phone) = with_finished_records().await;
    let lost = put_file(&s, &phone, &[("a", &["1"])]);
    let (pages, root) = put_pages(&s, &phone, &[std::slice::from_ref(&lost)]);
    name_root(&mut phone, root).await;
    spoil(&s, StoredKind::Root, &root, None);
    spoil(&s, StoredKind::Page, &pages[0], None);
    spoil(&s, StoredKind::File, &lost.name, None);
    move_all(&s, &mut phone).await;
    assert_eq!(found_in_files(&s, "new").await.len(), 8);
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LOST);
    let now = phone.highest_service_time().unwrap();
    assert_eq!(moved_of(&s, &phone, "a", now).await, Moved::NotListed);
}

/// A history record without a value any app reads was written for an index all the same. Where the
/// folder has none that one is lost, and the next file that moves begins another one.
#[tokio::test]
async fn test_history_goes_on_from_a_record_that_names_no_index() {
    let (s, mut phone) = with_finished_records().await;
    let unnamed = json!({ "v": 1 }).to_string().into_bytes();
    phone
        .put_record(&history(), &unnamed, vec![])
        .await
        .unwrap();
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LOST);
    move_all(&s, &mut phone).await;
    assert_eq!(found_in_files(&s, "new").await.len(), 8);
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LOST);
    let now = phone.highest_service_time().unwrap();
    assert_eq!(moved_of(&s, &phone, "a", now).await, Moved::NotListed);
}

/// An app that has the index on the device lists all of it again, so nothing is in doubt.
#[tokio::test]
async fn test_history_lost_part_is_listed_again_from_the_device() {
    for lost in [StoredKind::Root, StoredKind::Page] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
        let (pages, root) = put_pages(&s, &phone, &[&files[..1], &files[1..]]);
        name_root(&mut phone, root).await;
        background(&s, &mut phone).await;
        let name = if lost == StoredKind::Root {
            root
        } else {
            pages[0]
        };
        spoil(&s, lost, &name, None);
        move_all(&s, &mut phone).await;
        let mut tablet = joined(&s, "tablet").await;
        tablet.read_record(&history()).await.unwrap();
        background(&s, &mut tablet).await;
        for (natural, file) in [("a", &files[0]), ("b", &files[1])] {
            assert_eq!(
                moved(&s, &tablet, natural).await,
                Moved::Listed(vec![file.name]),
                "{lost:?}"
            );
        }
        assert_eq!(moved(&s, &tablet, "c").await, Moved::NotListed, "{lost:?}");
    }
}

/// After a provider loss the joined index names what the device has of a page or root the
/// Homeserver lost, also in a run that moves nothing.
#[tokio::test]
async fn test_history_join_lists_a_lost_part_from_the_device() {
    for lost in [StoredKind::Root, StoredKind::Page] {
        let s = with_history();
        let (mut phone, files, pages, root) = unread_index(&s).await;
        background(&s, &mut phone).await;
        let name = if lost == StoredKind::Root {
            root
        } else {
            pages[0]
        };
        spoil(&s, lost, &name, None);
        lose_service(&s, 1);
        follow_the_loss(&mut phone).await;
        background(&s, &mut phone).await;
        for (natural, file) in [("a", &files[0]), ("b", &files[1])] {
            assert_eq!(
                moved(&s, &phone, natural).await,
                Moved::Listed(vec![file.name]),
                "{lost:?}"
            );
        }
        assert_eq!(moved(&s, &phone, "c").await, Moved::NotListed, "{lost:?}");
    }
}

/// A history record that is written again since its writes diverged names no index of which the
/// Homeserver lost a part, though the app that writes it has all of that index.
#[tokio::test]
async fn test_history_record_written_again_names_no_index_with_a_lost_part() {
    for lost in [StoredKind::Root, StoredKind::Page] {
        let s = with_history();
        let (mut phone, files, pages, root) = unread_index(&s).await;
        background(&s, &mut phone).await;
        let name = if lost == StoredKind::Root {
            root
        } else {
            pages[0]
        };
        spoil(&s, lost, &name, None);
        let key = phone.record_key(&history()).unwrap();
        let tablet = app_keys("tablet").app_id_bytes();
        s.w.dispatch.make_divergent(tablet, key, [1; 32]).unwrap();
        phone.receive(None).await.unwrap();
        background(&s, &mut phone).await;
        let mut other = joined(&s, "other").await;
        background(&s, &mut other).await;
        for (natural, file) in [("a", &files[0]), ("b", &files[1])] {
            assert_eq!(
                moved(&s, &other, natural).await,
                Moved::Listed(vec![file.name]),
                "{lost:?}"
            );
        }
    }
}

/// A part this app can't read, of a later version or sealed under a key it lacks, isn't lost:
/// nothing is written over it.
#[tokio::test]
async fn test_history_part_of_a_later_version_is_no_lost_one() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let page = put_stored(&s, &phone, StoredKind::Page, b"{\"v\":2,\"files\":[]}");
    let root = IndexRoot::new(vec![page]).unwrap().to_json().unwrap();
    let root = put_stored(&s, &phone, StoredKind::Root, &root);
    name_root(&mut phone, root).await;
    let written = s.w.dispatch.applied().len();
    repair(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    assert_eq!(s.w.dispatch.applied().len(), written);
    assert_eq!(paths(&s, StoredKind::Root).len(), 1);
}

/// Beside a lost part, a history file that no page lists and that this app can't read yet keeps
/// the index from being listed again: another app can, and a new root without that file would say
/// for good that its records can't be told.
#[tokio::test]
async fn test_history_lost_part_waits_for_a_file_the_app_cant_read_yet() {
    for later_version in [true, false] {
        let s = with_history();
        let (mut phone, files, _, root) = unread_index(&s).await;
        spoil(&s, StoredKind::Root, &root, None);
        let mut content = HistoryFile::default();
        let key = phone.record_key(&s.target("c")).unwrap();
        content.add(&items().name, key, &value(&["1"])).unwrap();
        let closed = if later_version {
            put_stored(&s, &phone, StoredKind::File, br#"{"v":2}"#)
        } else {
            put_closed(&s, &phone, StoredKind::File, &content.to_json().unwrap())
        };
        let written = s.w.dispatch.applied().len();
        repair(&s, &mut phone).await;
        assert_eq!(s.w.dispatch.applied().len(), written);
        assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
        // Nothing asks again while that lasts.
        assert_eq!(repair(&s, &mut phone).await, 0);
        phone.state.scope_keys.keys.extend(next_key(&s).keys);
        repair(&s, &mut phone).await;
        let now = [moved(&s, &phone, "a").await, moved(&s, &phone, "c").await];
        let expected = if later_version {
            [MOVED_LATER, MOVED_LATER]
        } else {
            [files[0].name, closed].map(|name| Moved::Listed(vec![name]))
        };
        assert_eq!(now, expected);
    }
}
