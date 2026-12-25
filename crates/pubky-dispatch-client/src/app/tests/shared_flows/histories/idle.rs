//! Background work that has nothing new to ask for: an app that is idle again and again makes no
//! request at the Homeserver or the Dispatch.

use super::super::collection_index::{Counting, Reads, fill, wallet_on};
use super::join::put_history_of;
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

async fn run_at(app: &mut App, homeserver: &dyn HistoryHomeserver) -> usize {
    finish_at(homeserver, app, &mut HistoryRun::reading()).await
}

/// `app`, which joined as `name`, takes a renewed certificate.
async fn renew(s: &Setup, app: &mut App, name: &str) {
    s.w.clock.advance_ms(HOUR);
    let renewed = renewed_cert(s, name, &["sample-a", "sample-b", "sample-c"]);
    let earlier = app.cert().clone();
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    app.receive(None).await.unwrap();
    assert_eq!(app.cert().hash(), renewed.hash());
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
