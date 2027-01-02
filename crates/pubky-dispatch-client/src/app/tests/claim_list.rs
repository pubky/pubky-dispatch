//! The list of claims (Dispatch wire 7.4.8): what the app takes from it is what single reads
//! of the same claims tell it, in a request a page.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use pubky_dispatch_core::claims::{Basis, ClaimStatus, ClaimView, Outcome, RECONCILIATION_MS};
use pubky_dispatch_core::enc::{b64, unb64_array};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::records::{DAY_MS, Inbox};
use pubky_dispatch_core::scopes::Permission;

use super::claim_evidence::{DEADLINE, Wrote, follow, lose};
use super::own_store::{entries, put_back};
use super::providers::{Router, join_on, next_key, publish_at};
use super::*;
use crate::TransportError;
use crate::app::claims::check_claim_page;
use crate::app::{Alarm, AppError, AppEvent, ClaimLookup, ClaimOp, ObligationDeadline, Refusal};
use crate::store::{Fault as StoreFault, FaultStore};
use crate::testing::{DISPATCH_ORIGIN as ORIGIN, Fault};
use crate::transport::{BoxFuture, Request, Response, Transport};

/// The deadline of the claims that may be deleted at [`LATER`].
const EARLY: u64 = START + DAY_MS;

/// When claims pinned to [`EARLY`] may be deleted, and those pinned to [`DEADLINE`] not.
const LATER: u64 = EARLY + RECONCILIATION_MS + DAY_MS;

/// The phone's attempt on the claim of 32 times `key`, pinning `deadline`, left as `wrote`.
fn leave(w: &World, at: &ScriptedDispatch, phone: &AppKeys, key: u8, wrote: Wrote, deadline: u64) {
    let (claim, attempt) = ([key; 32], [key; 16]);
    let opened = ClaimOp::attempt(claim, 0, attempt, 60, Some(deadline));
    at.app_op(phone, opened.kind()).unwrap();
    let outcome = match wrote {
        Wrote::Open => return,
        Wrote::Done => ClaimOp::done(claim, 1, attempt, Basis::Owner, None).unwrap(),
        Wrote::Failed => ClaimOp::failed(claim, 1, attempt),
        Wrote::Unknown => {
            w.clock.advance_ms(61_000);
            ClaimOp::unknown(claim, 1, attempt)
        }
    };
    at.app_op(phone, outcome.kind()).unwrap();
}

/// A wallet with every permission, on `store`, and the keys of the phone.
pub(super) async fn wallet_and_phone(store: Arc<dyn StateStore>) -> (World, Router, App, AppKeys) {
    let w = World::new();
    let router = Router::of(&w);
    let app = join_on(&w, &router, store, w.protocol.clone(), &Permission::ALL).await;
    let phone = w.other_app("phone", &Permission::ALL);
    (w, router, app, phone)
}

/// Put the claim of [7; 32], which `wrote` leaves, at `keys` too, as at a service that holds
/// that many.
fn spread(w: &World, phone: &AppKeys, wrote: Wrote, keys: impl Iterator<Item = [u8; 32]>) {
    leave(w, &w.dispatch, phone, 7, wrote, DEADLINE);
    let mut service = w.dispatch.lock();
    let claim = service.shared.claims.get(&[7; 32]).unwrap().clone();
    for key in keys {
        service.shared.claims.insert(key, claim.clone());
    }
}

/// `count` keys in order, none of one byte repeated.
fn keys(count: u16) -> Vec<[u8; 32]> {
    (0..count)
        .map(|n| {
            let mut key = [9; 32];
            key[..2].copy_from_slice(&n.to_be_bytes());
            key
        })
        .collect()
}

/// The requests for the list and for single claims in the router's log from `from` on.
fn reads(router: &Router, from: usize) -> (usize, usize) {
    let log = router.log();
    let count = |of: &dyn Fn(&&String) -> bool| log[from..].iter().filter(of).count();
    (
        count(&|line| {
            line.starts_with("GET ") && line.contains("/claims") && !line.contains("/claims/")
        }),
        count(&|line| line.starts_with("GET ") && line.contains("/claims/")),
    )
}

/// Everything the app keeps of claims: the claims, where it saw them, their entries and the
/// marks to read them again.
async fn kept(app: &App) -> Vec<(String, Value)> {
    let mut rows = Vec::new();
    for prefix in ["claim/", "clseen/", "clent/", "clread/"] {
        for (rest, value) in app.reader().scan(prefix).await.unwrap() {
            rows.push((format!("{prefix}{rest}"), value));
        }
    }
    rows
}

/// For every kind of claim, held by the app or not, the list leaves the app with the answers and
/// the store that a read of each claim leaves it with; after a provider loss too, over the
/// evidence of the lost service, for claims rebuilt from uploads and a new one.
#[tokio::test]
async fn test_claim_list_tells_what_single_reads_tell() {
    for lost in [false, true] {
        for page_bytes in [None, Some(1)] {
            let case = format!("lost: {lost}, {page_bytes:?}");
            let store = Arc::new(MemoryStore::new());
            let (w, router, mut app, phone) =
                wallet_and_phone(Arc::clone(&store) as Arc<dyn StateStore>).await;
            // Asked for: 1 nobody wrote; 2 to 6 the phone left. 6 settled beside an unknown
            // attempt, so it isn't a tombstone.
            for (key, wrote) in [
                (2, Wrote::Open),
                (3, Wrote::Unknown),
                (4, Wrote::Failed),
                (5, Wrote::Done),
                (6, Wrote::Unknown),
            ] {
                leave(&w, &w.dispatch, &phone, key, wrote, DEADLINE);
            }
            let again = ClaimOp::attempt([6; 32], 2, [60; 16], 60, Some(DEADLINE));
            w.dispatch.app_op(&phone, again.kind()).unwrap();
            let done = ClaimOp::done([6; 32], 3, [60; 16], Basis::Owner, None).unwrap();
            w.dispatch.app_op(&phone, done.kind()).unwrap();
            // The app's own, finished; and one of another label, which it neither holds nor
            // asks for.
            let own = ObligationDeadline::At(DEADLINE);
            let attempt = ClaimOp::attempt([10; 32], 0, [10; 16], 3600, Some(DEADLINE));
            app.write_claim(attempt, vec![], own).await.unwrap();
            let done = ClaimOp::done([10; 32], 1, [10; 16], Basis::Owner, None).unwrap();
            app.write_claim(done, vec![], own).await.unwrap();
            leave(&w, &w.dispatch, &phone, 11, Wrote::Done, DEADLINE);
            leave(&w, &w.dispatch, &phone, 12, Wrote::Open, DEADLINE);
            // Held and not asked for: open, and finished since the app read it.
            leave(&w, &w.dispatch, &phone, 13, Wrote::Open, DEADLINE);
            leave(&w, &w.dispatch, &phone, 14, Wrote::Open, DEADLINE);
            // Past their deletion time later: one held, one not.
            leave(&w, &w.dispatch, &phone, 15, Wrote::Done, EARLY);
            leave(&w, &w.dispatch, &phone, 16, Wrote::Done, EARLY);
            app.refresh_identity().await.unwrap();
            for key in [13, 14, 15] {
                app.read_claim(&[key; 32]).await.unwrap().unwrap();
            }
            let mut service = Arc::clone(&w.dispatch);
            if lost {
                // The app keeps the entries of these too, and brings them to the next service.
                for key in 2..=6 {
                    app.read_claim(&[key; 32]).await.unwrap().unwrap();
                }
                app.receive(None).await.unwrap();
                service = lose(&w, &router, &phone);
                follow(&mut app).await;
                // New ones there: one asked for, and two of another label.
                leave(&w, &service, &phone, 17, Wrote::Done, DEADLINE);
                leave(&w, &service, &phone, 18, Wrote::Done, DEADLINE);
                leave(&w, &service, &phone, 19, Wrote::Open, DEADLINE);
                let held = service.lock().shared.claims.clone();
                assert!(held.values().any(|claim| claim.rebuilt), "{case}");
            } else {
                let done = ClaimOp::done([14; 32], 1, [14; 16], Basis::Owner, None).unwrap();
                w.dispatch.app_op(&phone, done.kind()).unwrap();
            }
            w.clock.set_ms(LATER);
            if let Some(bytes) = page_bytes {
                service.lock().max_page_bytes = bytes;
            }
            let me = app.app_id();
            drop(app);

            // Two copies of the app, each reading its own way.
            let before = entries(&store, &me);
            let (listing, single) = (put_back(&before, &me), put_back(&before, &me));
            let load = async |store: &Arc<MemoryStore>| {
                let env = router.env(&w, Arc::clone(store) as Arc<dyn StateStore>);
                App::load(env, w.protocol.clone(), World::config(), me)
                    .await
                    .unwrap()
            };
            let asked: Vec<[u8; 32]> = [1, 2, 3, 4, 5, 6, 10, 16, 17].map(|key| [key; 32]).into();
            let mut app = load(&listing).await;
            let from = router.log().len();
            let found = app.read_claims(&asked).await.unwrap();
            let (pages, _) = reads(&router, from);
            assert_eq!(pages > 1, page_bytes.is_some(), "{case}: {pages}");
            assert_eq!(app.alarm(), None, "{case}");
            let events = app.take_events();

            let mut app_single = load(&single).await;
            let mut expected = std::collections::BTreeMap::new();
            // What it asks for, and what it holds: in its feed it saw the claims of every label.
            let held = app_single.reader().scan::<Value>("claim/").await.unwrap();
            let held = held.iter().map(|(key, _)| unb64_array(key).unwrap());
            for key in asked.iter().copied().chain(held.collect::<Vec<_>>()) {
                let lookup = app_single.read_claim_with_evidence(&key).await.unwrap();
                expected.insert(key, lookup);
            }
            assert_eq!(found, expected, "{case}");
            assert_eq!(kept(&app).await, kept(&app_single).await, "{case}");
            let mut single_events = app_single.take_events();
            for event in events {
                let at = single_events.iter().position(|other| *other == event);
                single_events.remove(at.unwrap_or_else(|| panic!("{case}: {event:?}")));
            }
            assert_eq!(single_events, [], "{case}");

            // Every kind was there.
            let view = |key: u8| match &found[&[key; 32]] {
                ClaimLookup::Found { read, .. } => read.view.clone(),
                other => panic!("{case}, {key}: {other:?}"),
            };
            assert_eq!(found[&[1; 32]], ClaimLookup::Absent, "{case}");
            assert_eq!(found[&[16; 32]], ClaimLookup::Absent, "{case}");
            assert!(matches!(
                found[&[15; 32]],
                ClaimLookup::DeletedAfterFinish(_)
            ));
            assert_eq!(view(2).status, ClaimStatus::Attempting, "{case}");
            assert_eq!(view(4).status, ClaimStatus::Free, "{case}");
            if lost {
                assert!(view(17).tombstone && view(2).rebuilt, "{case}");
            } else {
                assert!(view(3).next_possibly_duplicate);
                assert!(view(5).tombstone && view(10).tombstone && view(14).tombstone);
                assert!(view(6).status == ClaimStatus::Settled && !view(6).tombstone);
            }
            // Nothing is kept of the claims of another label.
            for key in if lost { [18, 19] } else { [11, 12] } {
                assert!(!found.contains_key(&[key; 32]), "{case}");
                assert_eq!(app.claim_evidence(&[key; 32]).await.unwrap(), None);
            }
        }
    }
}

/// What the list shows, and what it no longer does, tells the app whether a claim is gone and
/// whether the service that showed its view is lost.
#[tokio::test]
async fn test_claim_list_tells_a_claim_gone_or_its_service_lost() {
    // Whether each claim is gone and its view lost, after a call that read `singly` of them
    // one by one.
    async fn read(app: &mut App, router: &Router, singly: usize) -> [(bool, bool); 4] {
        let asked = [2, 3, 4, 5].map(|key| [key; 32]);
        let from = router.log().len();
        app.read_claims(&asked).await.unwrap();
        assert_eq!(reads(router, from), (1, singly));
        assert_eq!(app.alarm(), None);
        let mut told = [(false, false); 4];
        for (told, key) in told.iter_mut().zip(&asked) {
            let kept = app.claim_evidence(key).await.unwrap().unwrap();
            *told = (kept.gone, kept.view_lost);
        }
        told
    }
    let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
    for (key, wrote, deadline) in [
        (2, Wrote::Done, EARLY),
        (3, Wrote::Failed, EARLY),
        (4, Wrote::Done, DEADLINE),
        (5, Wrote::Open, DEADLINE),
    ] {
        leave(&w, &w.dispatch, &phone, key, wrote, deadline);
    }
    app.refresh_identity().await.unwrap();
    let (there, deleted, lost) = ((false, false), (true, false), (true, true));
    assert_eq!(read(&mut app, &router, 2).await, [there; 4]);
    // The service has deleted the first two.
    w.clock.set_ms(LATER);
    assert_eq!(
        read(&mut app, &router, 3).await,
        [deleted, deleted, there, there]
    );

    // The next service holds none of them, not even from an upload.
    let next = lose(&w, &router, &phone);
    follow(&mut app).await;
    next.lock().shared.claims.clear();
    assert_eq!(read(&mut app, &router, 4).await, [lost; 4]);
    // Then it shows the first settled, the second open, and the third only failed.
    for (key, wrote) in [(2, Wrote::Done), (3, Wrote::Open), (4, Wrote::Failed)] {
        leave(&w, &next, &phone, key, wrote, LATER + DAY_MS);
    }
    let settled_before = (false, true);
    assert_eq!(
        read(&mut app, &router, 3).await,
        [there, there, settled_before, lost]
    );
}

/// A thousand finished claims take one request, no read of a claim, and one commit; and a
/// request and a commit for each page.
#[tokio::test]
async fn test_claim_list_of_finished_claims_takes_a_request_a_page() {
    for page_bytes in [None, Some(100_000)] {
        let store = Arc::new(FaultStore::new(
            Arc::new(MemoryStore::new()),
            StoreFault::None,
        ));
        let (w, router, mut app, phone) =
            wallet_and_phone(Arc::clone(&store) as Arc<dyn StateStore>).await;
        let asked = keys(999);
        spread(&w, &phone, Wrote::Done, asked.iter().copied());
        if let Some(bytes) = page_bytes {
            w.dispatch.lock().max_page_bytes = bytes;
        }
        let asked = [asked, vec![[7; 32]]].concat();
        // A read of what nobody wrote keeps the time of the service, which the pages show too.
        app.read_claims(&[[1; 32]]).await.unwrap();
        let (from, commits) = (router.log().len(), store.commits());
        let found = app.read_claims(&asked).await.unwrap();
        let (pages, singly) = reads(&router, from);
        assert_eq!(router.log().len() - from, pages, "nothing but the list");
        assert_eq!((pages > 1, singly), (page_bytes.is_some(), 0));
        assert_eq!(store.commits() - commits, pages as u64);
        assert_eq!(found.len(), 1000);
        for (key, lookup) in &found {
            assert!(
                matches!(lookup, ClaimLookup::Found { read, .. } if read.view.tombstone),
                "{key:?}: {lookup:?}"
            );
            assert!(app.claim_evidence(key).await.unwrap().is_some());
        }
    }
}

/// With nothing asked for and nothing held there is nothing to read.
#[tokio::test]
async fn test_claim_list_isnt_read_for_nothing() {
    let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
    leave(&w, &w.dispatch, &phone, 2, Wrote::Done, DEADLINE);
    let from = router.log().len();
    assert!(app.read_claims(&[]).await.unwrap().is_empty());
    assert_eq!(router.log().len(), from);
}

/// What happens before the second page of the list is served.
type Act = Box<dyn FnOnce() + Send>;

/// The Dispatch at `inner`, where `act` happens once two pages were asked for.
struct BetweenPages {
    inner: Arc<dyn Transport>,
    pages: AtomicUsize,
    act: Mutex<Option<Act>>,
}

impl BetweenPages {
    fn route(router: &Router, w: &World, act: impl FnOnce() + Send + 'static) {
        router.add_transport(
            ORIGIN,
            Arc::new(Self {
                inner: w.dispatch.transport(),
                pages: AtomicUsize::new(0),
                act: Mutex::new(Some(Box::new(act))),
            }),
        );
    }
}

impl Transport for BetweenPages {
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.inner.sleep(ms)
    }

    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        let list = request.path_and_query.contains("/claims?")
            || request.path_and_query.ends_with("/claims");
        if list && self.pages.fetch_add(1, Ordering::SeqCst) == 1 {
            let act = self.act.lock().unwrap().take();
            act.unwrap()();
        }
        self.inner.send(request)
    }
}

/// A claim that appears between two pages is shown by a later one, or had none when its place
/// was read; one that finishes after its page was served is read finished.
#[tokio::test]
async fn test_claim_list_with_a_change_between_two_pages() {
    let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
    leave(&w, &w.dispatch, &phone, 3, Wrote::Open, DEADLINE);
    leave(&w, &w.dispatch, &phone, 5, Wrote::Done, DEADLINE);
    w.dispatch.lock().max_page_bytes = 1;
    app.refresh_identity().await.unwrap();
    let service = Arc::clone(&w.dispatch);
    let clock = Arc::clone(&w.clock);
    BetweenPages::route(&router, &w, move || {
        clock.advance_ms(1);
        for key in [2, 6] {
            let opened = ClaimOp::attempt([key; 32], 0, [key; 16], 60, Some(DEADLINE));
            service.app_op(&phone, opened.kind()).unwrap();
        }
        let done = ClaimOp::done([3; 32], 1, [3; 16], Basis::Owner, None).unwrap();
        service.app_op(&phone, done.kind()).unwrap();
    });
    let asked = [2, 3, 5, 6].map(|key| [key; 32]);
    let found = app.read_claims(&asked).await.unwrap();
    assert_eq!(found[&[2; 32]], ClaimLookup::Absent);
    for (key, tombstone) in [(3, true), (5, true), (6, false)] {
        let lookup = &found[&[key; 32]];
        assert!(
            matches!(lookup, ClaimLookup::Found { read, .. } if read.view.tombstone == tombstone),
            "{key}: {lookup:?}"
        );
    }
    // The next call finds the one that came behind the page.
    let found = app.read_claims(&asked).await.unwrap();
    assert!(matches!(found[&[2; 32]], ClaimLookup::Found { .. }));
}

/// A page that fails fails the call, whatever the pages before it showed; the next call reads the
/// list from its start.
#[tokio::test]
async fn test_claim_list_with_a_page_that_fails_is_read_again() {
    let after = || "claims?after".to_owned();
    let unavailable = Fault::Error {
        path: after(),
        code: ErrorCode::Unavailable,
        current: json!(null),
    };
    let faults = [
        unavailable,
        Fault::Unreachable {
            path: after(),
            after: 0,
        },
    ];
    for fault in faults {
        let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
        for key in [2, 3, 4] {
            leave(&w, &w.dispatch, &phone, key, Wrote::Done, DEADLINE);
        }
        w.dispatch.lock().max_page_bytes = 1;
        w.dispatch.fail_next(fault);
        let asked = [1, 2, 3, 4].map(|key| [key; 32]);
        app.read_claims(&asked).await.unwrap_err();
        assert_eq!(app.alarm(), None);
        assert!(app.claim_evidence(&[2; 32]).await.unwrap().is_some());
        assert!(app.claim_evidence(&[3; 32]).await.unwrap().is_none());
        let from = router.log().len();
        let found = app.read_claims(&asked).await.unwrap();
        assert_eq!(reads(&router, from), (3, 0));
        assert_eq!(found.len(), 4);
        assert_eq!(found[&[1; 32]], ClaimLookup::Absent);
    }
}

/// A key change in place between two pages fails the call, with no alarm: the app follows the
/// new key first, then reads the list from its start.
#[tokio::test]
async fn test_claim_list_with_a_generation_change_between_two_pages() {
    let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
    for key in [2, 3] {
        leave(&w, &w.dispatch, &phone, key, Wrote::Done, DEADLINE);
    }
    w.dispatch.lock().max_page_bytes = 1;
    let next = w.dispatch.change_key_into(next_key().to_bytes());
    // The first page is of the old generation, the second of the new one.
    let changed = Arc::new(Changed {
        old: w.dispatch.transport(),
        new: next.transport(),
    });
    router.add_transport(ORIGIN, changed);
    let inbox = Inbox::new(ORIGIN, next.service_key());
    let asked = [2, 3].map(|key| [key; 32]);
    app.read_claims(&asked).await.unwrap_err();
    assert_eq!(app.alarm(), None);
    assert!(app.claim_evidence(&[3; 32]).await.unwrap().is_none());
    publish_at(&w, &next, inbox, 2, None);
    router.add(ORIGIN, &next);
    follow(&mut app).await;
    assert_eq!(app.cursor().generation, 2);
    let found = app.read_claims(&asked).await.unwrap();
    for lookup in found.values() {
        assert!(matches!(lookup, ClaimLookup::Found { .. }), "{lookup:?}");
    }
}

/// A Dispatch whose key changed once a first page of the list was served.
struct Changed {
    old: Arc<dyn Transport>,
    new: Arc<dyn Transport>,
}

impl Transport for Changed {
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.old.sleep(ms)
    }

    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        if request.path_and_query.contains("claims?after") {
            self.new.send(request)
        } else {
            self.old.send(request)
        }
    }
}

/// A page whose head is before the one of the page before it isn't of the same state: the call
/// fails with no alarm and may be made again. A head that contradicts the chain is a rollback.
#[tokio::test]
async fn test_claim_list_with_a_head_that_goes_back() {
    for forked in [false, true] {
        let (w, _, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
        for key in [2, 3] {
            leave(&w, &w.dispatch, &phone, key, Wrote::Done, DEADLINE);
        }
        app.receive(None).await.unwrap();
        w.dispatch.lock().max_page_bytes = 1;
        let at = w.dispatch.lock().seq - 1;
        w.dispatch.fail_next(Fault::Head {
            path: "claims?after".into(),
            at: Some(at),
            forked,
        });
        let asked = [2, 3].map(|key| [key; 32]);
        let error = app.read_claims(&asked).await.unwrap_err();
        assert!(app.claim_evidence(&[3; 32]).await.unwrap().is_none());
        if forked {
            assert!(
                matches!(error, AppError::Alarm(Alarm::Rollback { .. })),
                "{error:?}"
            );
            continue;
        }
        assert!(
            matches!(error, AppError::Refused(Refusal::NotNow(_))),
            "{error:?}"
        );
        assert_eq!(app.alarm(), None);
        assert_eq!(app.read_claims(&asked).await.unwrap().len(), 2);
    }
}

/// A first page older than what the app has seen says nothing: a claim it doesn't show may be
/// there. A page out of order is a rollback, however old it is.
#[tokio::test]
async fn test_claim_list_with_a_first_page_of_an_earlier_head() {
    for out_of_order in [false, true] {
        let (w, _, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
        for key in [2, 3] {
            leave(&w, &w.dispatch, &phone, key, Wrote::Done, DEADLINE);
        }
        app.receive(None).await.unwrap();
        if out_of_order {
            let page = app.client.claims(None, None).await.unwrap();
            let views: Vec<_> = page.claims.iter().rev().map(ClaimView::to_value).collect();
            w.dispatch.fail_next(Fault::Replace {
                path: "/claims".into(),
                member: "claims".into(),
                value: json!(views),
            });
            // As after an answer of a later state.
            let chain = app.state.chain.as_mut().unwrap();
            chain.newest.as_mut().unwrap().seq += 1;
        } else {
            let at = w.dispatch.lock().seq - 1;
            w.dispatch.fail_next(Fault::Head {
                path: "/claims".into(),
                at: Some(at),
                forked: false,
            });
        }
        let asked = [1, 2, 3].map(|key| [key; 32]);
        let error = app.read_claims(&asked).await.unwrap_err();
        if out_of_order {
            assert!(
                matches!(error, AppError::Alarm(Alarm::Rollback { .. })),
                "{error:?}"
            );
            continue;
        }
        assert!(
            matches!(error, AppError::Refused(Refusal::NotNow(_))),
            "{error:?}"
        );
        assert!(app.claim_evidence(&[2; 32]).await.unwrap().is_none());
        assert_eq!(app.read_claims(&asked).await.unwrap().len(), 3);
    }
}

/// A claim the app holds that the list doesn't show is a rollback before its deletion time, as
/// for a read of that claim.
#[tokio::test]
async fn test_claim_list_without_a_held_claim_is_a_rollback() {
    for wrote in [Wrote::Done, Wrote::Open] {
        let (w, _, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
        leave(&w, &w.dispatch, &phone, 2, wrote, DEADLINE);
        app.refresh_identity().await.unwrap();
        assert_eq!(app.read_claims(&[[2; 32]]).await.unwrap().len(), 1);
        w.dispatch.lock().shared.delete_claim(&[2; 32]);
        let error = app.read_claims(&[]).await.unwrap_err();
        assert!(
            matches!(error, AppError::Alarm(Alarm::Rollback { .. })),
            "{error:?}"
        );
    }
}

/// A page out of order, or whose `next` isn't its last claim, isn't taken.
#[tokio::test]
async fn test_claim_list_page_out_of_order_is_refused() {
    let (w, _, app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
    for key in [2, 3, 4] {
        leave(&w, &w.dispatch, &phone, key, Wrote::Done, DEADLINE);
    }
    let page = app.client.claims(Some(&[2; 32]), Some(1)).await.unwrap();
    assert_eq!((page.claims.len(), page.next), (1, Some([3; 32])));
    let ok = |after: Option<[u8; 32]>, page: &_| check_claim_page(after, page).is_ok();
    assert!(ok(None, &page) && ok(Some([2; 32]), &page));
    assert!(!ok(Some([3; 32]), &page), "a claim shown before");
    let mut other = page.clone();
    other.next = Some([4; 32]);
    assert!(!ok(None, &other), "a next that isn't its last claim");
    other.claims.clear();
    assert!(!ok(None, &other), "a next without a claim");
    other.next = None;
    assert!(ok(Some([2; 32]), &other), "the last page may be empty");
    let mut other = app.client.claims(None, None).await.unwrap();
    assert!(ok(None, &other), "{}", b64(&other.claims[0].claim_key));
    other.claims.swap(0, 1);
    assert!(!ok(None, &other), "out of order");
}

/// Past its time budget the call asks for no other page and reads no claim, and names only what
/// it learned: a claim it didn't reach isn't one nobody wrote.
#[tokio::test]
async fn test_claim_list_stops_at_its_time_budget() {
    for page_bytes in [Some(1), None] {
        let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
        leave(&w, &w.dispatch, &phone, 2, Wrote::Done, DEADLINE);
        leave(&w, &w.dispatch, &phone, 3, Wrote::Open, DEADLINE);
        if let Some(bytes) = page_bytes {
            w.dispatch.lock().max_page_bytes = bytes;
        }
        app.refresh_identity().await.unwrap();
        let budget = std::mem::replace(&mut app.config.call_budget_ms, 0);
        let asked = [1, 2, 3].map(|key| [key; 32]);
        let from = router.log().len();
        let found = app.read_claims(&asked).await.unwrap();
        assert_eq!(reads(&router, from), (1, 0));
        assert!(matches!(found[&[2; 32]], ClaimLookup::Found { .. }));
        assert_eq!(found.get(&[3; 32]), None, "shown unfinished, or not shown");
        // Only a list read to its end says that nobody wrote a claim.
        let nobody = page_bytes.is_none().then_some(&ClaimLookup::Absent);
        assert_eq!(found.get(&[1; 32]), nobody);
        app.config.call_budget_ms = budget;
        assert_eq!(app.read_claims(&asked).await.unwrap().len(), 3);
    }
}

/// The claims asked for are read before the others the app keeps evidence of.
#[tokio::test]
async fn test_claim_list_reads_the_claims_asked_for_first() {
    let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
    for key in [2, 3] {
        leave(&w, &w.dispatch, &phone, key, Wrote::Open, DEADLINE);
    }
    app.refresh_identity().await.unwrap();
    app.read_claim(&[2; 32]).await.unwrap().unwrap();
    // The attempt held is orphaned by then, so the list doesn't answer for its claim.
    w.clock.advance_ms(61_000);
    let from = router.log().len();
    assert_eq!(app.read_claims(&[[3; 32]]).await.unwrap().len(), 2);
    let log = router.log();
    let place = |key: u8| {
        let path = format!("/claims/{}", b64(&[key; 32]));
        log[from..].iter().position(|line| line.contains(&path))
    };
    assert!(place(3).unwrap() < place(2).unwrap());
}

/// The head a page came with is kept with what was taken from the page, also where a later page
/// ends the call: a restart forgets neither.
#[tokio::test]
async fn test_claim_list_keeps_the_head_of_each_page() {
    let older = |at| Fault::Head {
        path: "claims?after".into(),
        at: Some(at),
        forked: false,
    };
    let unavailable = |_| Fault::Error {
        path: "claims?after".into(),
        code: ErrorCode::Unavailable,
        current: json!(null),
    };
    let faults: [Option<&dyn Fn(u64) -> Fault>; 3] = [None, Some(&older), Some(&unavailable)];
    for fault in faults {
        let store = Arc::new(MemoryStore::new());
        let (w, router, mut app, phone) =
            wallet_and_phone(Arc::clone(&store) as Arc<dyn StateStore>).await;
        app.receive(None).await.unwrap();
        for key in [2, 3] {
            leave(&w, &w.dispatch, &phone, key, Wrote::Done, DEADLINE);
        }
        let newest = |app: &App| app.state.chain.as_ref().unwrap().newest.unwrap().seq;
        let (before, tip) = (newest(&app), w.dispatch.lock().seq);
        assert!(before < tip);
        w.dispatch.lock().max_page_bytes = 1;
        if let Some(fault) = fault {
            w.dispatch.fail_next(fault(tip - 1));
        }
        let read = app.read_claims(&[[2; 32], [3; 32]]).await;
        assert_eq!(read.is_ok(), fault.is_none(), "{read:?}");
        let me = app.app_id();
        drop(app);
        let env = router.env(&w, store as Arc<dyn StateStore>);
        let app = App::load(env, w.protocol.clone(), World::config(), me)
            .await
            .unwrap();
        assert!(app.claim_evidence(&[2; 32]).await.unwrap().is_some());
        assert_eq!(newest(&app), tip);
    }
}

/// A tombstone is a finished claim's (Dispatch wire 6.8): one of any other is a rollback, in the
/// list and in a read of the claim.
#[tokio::test]
async fn test_claim_list_refuses_a_tombstone_of_an_unfinished_claim() {
    let (w, _, app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
    leave(&w, &w.dispatch, &phone, 2, Wrote::Done, DEADLINE);
    leave(&w, &w.dispatch, &phone, 3, Wrote::Failed, DEADLINE);
    let page = app.client.claims(None, None).await.unwrap();
    check_claim_page(None, &page).unwrap();
    let refused = |claim: usize, change: &dyn Fn(&mut ClaimView)| {
        let mut other = page.clone();
        other.claims[claim].tombstone = true;
        change(&mut other.claims[claim]);
        check_claim_page(None, &other).unwrap_err();
    };
    refused(1, &|_| ());
    refused(1, &|view| view.status = ClaimStatus::Settled);
    refused(0, &|view| view.status = ClaimStatus::Attempting);
    refused(0, &|view| view.attempts.clear());
    refused(0, &|view| view.attempts[0].outcome = Outcome::Unknown);
    refused(0, &|view| view.owner = Some([9; 16]));
    refused(0, &|view| view.attempt_id = Some([9; 16]));
    refused(0, &|view| view.next_possibly_duplicate = true);

    for list in [true, false] {
        let (w, _, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
        leave(&w, &w.dispatch, &phone, 2, Wrote::Open, DEADLINE);
        app.refresh_identity().await.unwrap();
        let page = app.client.claims(None, None).await.unwrap();
        let mut view = page.claims[0].to_value();
        view["tombstone"] = json!(true);
        let (path, member, value) = if list {
            ("/claims", "claims", json!([view]))
        } else {
            ("/claims/", "claim", view)
        };
        w.dispatch.fail_next(Fault::Replace {
            path: path.into(),
            member: member.into(),
            value,
        });
        let error = if list {
            app.read_claims(&[[2; 32]]).await.unwrap_err()
        } else {
            app.read_claim(&[2; 32]).await.unwrap_err()
        };
        assert!(
            matches!(error, AppError::Alarm(Alarm::Rollback { .. })),
            "{list}: {error:?}"
        );
        assert!(app.claim_evidence(&[2; 32]).await.unwrap().is_none());
    }
}

/// A page that doesn't say whether another follows isn't the last one.
#[tokio::test]
async fn test_claim_list_page_without_next_is_refused() {
    let (w, _, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
    leave(&w, &w.dispatch, &phone, 2, Wrote::Done, DEADLINE);
    w.dispatch.fail_next(Fault::LeaveOut {
        path: "/claims".into(),
        member: "next".into(),
    });
    app.read_claims(&[[2; 32]]).await.unwrap_err();
    assert_eq!(app.alarm(), None);
    assert_eq!(app.read_claims(&[[2; 32]]).await.unwrap().len(), 1);
}

/// The phone leaves the claims of `keys` failed, and the app follows its feed, which shows it
/// every entry.
pub(super) async fn follow_failed(
    w: &World,
    app: &mut App,
    phone: &AppKeys,
    keys: std::ops::Range<u8>,
) {
    for key in keys {
        leave(w, &w.dispatch, phone, key, Wrote::Failed, DEADLINE);
    }
    app.receive(None).await.unwrap();
}

/// The claims of [key; 32] for each of `keys`.
fn claims_of(keys: std::ops::Range<u8>) -> Vec<[u8; 32]> {
    keys.map(|key| [key; 32]).collect()
}

/// Mark every claim the app follows to read again, as a feed that showed a stub does, and read
/// them within `budget`. Returns whether marks are left past it, and the requests.
async fn reread(app: &mut App, router: &Router, budget: Option<u64>) -> (bool, (usize, usize)) {
    let mut tx = app.tx().unwrap();
    tx.put(crate::app::claims::STUB_SEEN, &()).unwrap();
    app.commit(tx).await.unwrap();
    reread_marked(app, router, budget).await
}

/// [`reread`], of the claims marked before.
async fn reread_marked(
    app: &mut App,
    router: &Router,
    budget: Option<u64>,
) -> (bool, (usize, usize)) {
    if let Some(budget) = budget {
        app.config.call_budget_ms = budget;
    }
    let (from, budget) = (router.log().len(), app.begin_budget());
    let left = app.reread_claims(Some(&budget)).await.unwrap();
    (left, reads(router, from))
}

/// The claims marked to read again.
async fn marked(app: &App) -> usize {
    let marks = app.reader().scan::<Value>("clread/").await.unwrap();
    marks.len()
}

/// The claims `app` was told changed, and forget them.
fn changed(app: &mut App) -> Vec<[u8; 32]> {
    let events = app.take_events().into_iter();
    let claims = events.filter_map(|event| match event {
        AppEvent::ClaimChanged { claim_key } => Some(claim_key),
        _ => None,
    });
    claims.collect()
}

/// Claims on which nothing was written since the app's feed showed them take the list and no
/// read of their own, however many they are; the answers and the store are those of a read of
/// each.
#[tokio::test]
async fn test_claim_list_answers_for_unchanged_claims() {
    for count in [1, 10, 40] {
        let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
        follow_failed(&w, &mut app, &phone, 1..count + 1).await;
        let asked = claims_of(1..count + 1);
        let from = router.log().len();
        let found = app.read_claims(&asked).await.unwrap();
        assert_eq!(reads(&router, from), (1, 0), "{count}");
        let listed = kept(&app).await;
        let mut expected = std::collections::BTreeMap::new();
        for key in &asked {
            let lookup = app.read_claim_with_evidence(key).await.unwrap();
            assert!(
                matches!(&lookup, ClaimLookup::Found { entries, .. } if entries.len() == 2),
                "{lookup:?}"
            );
            expected.insert(*key, lookup);
        }
        assert_eq!(found, expected);
        assert_eq!(listed, kept(&app).await);
    }
}

/// After the stub of another claim's entry the app reads the claims it follows again: one by one
/// below five, and from five on with one request for all on which nothing was written.
#[tokio::test]
async fn test_claim_list_serves_the_reads_after_a_stub() {
    for (count, expected) in [
        (1, (0, 1)),
        (4, (0, 4)),
        (5, (1, 0)),
        (10, (1, 0)),
        (40, (1, 0)),
    ] {
        let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
        follow_failed(&w, &mut app, &phone, 1..count + 1).await;
        leave(&w, &w.dispatch, &phone, 200, Wrote::Done, DEADLINE);
        app.take_events();
        let from = router.log().len();
        let report = app.receive(None).await.unwrap();
        assert_eq!(reads(&router, from), expected, "{count}");
        assert!(!report.more);
        assert_eq!(marked(&app).await, 0);
        let is_change = |event: &AppEvent| matches!(event, AppEvent::ClaimChanged { .. });
        assert!(!report.events.iter().any(is_change), "{:?}", report.events);
    }
}

/// What another own app wrote is seen by the first read after it: a late `done` on a failed
/// attempt in the list itself, a new attempt by a read of that claim alone.
#[tokio::test]
async fn test_claim_list_shows_what_another_app_wrote_at_once() {
    for after_stub in [false, true] {
        let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
        follow_failed(&w, &mut app, &phone, 1..11).await;
        assert_eq!(app.read_claims(&[]).await.unwrap().len(), 10);
        let done = ClaimOp::done([3; 32], 2, [3; 16], Basis::Evidence, Some([1; 32])).unwrap();
        w.dispatch.app_op(&phone, done.kind()).unwrap();
        let again = ClaimOp::attempt([4; 32], 2, [44; 16], 3600, Some(DEADLINE));
        w.dispatch.app_op(&phone, again.kind()).unwrap();
        app.take_events();
        if after_stub {
            let (left, requests) = reread(&mut app, &router, None).await;
            assert_eq!((left, requests), (false, (1, 1)));
            let mut changed = changed(&mut app);
            changed.sort_unstable();
            assert_eq!(changed, [[3; 32], [4; 32]]);
        } else {
            let from = router.log().len();
            let found = app.read_claims(&claims_of(1..11)).await.unwrap();
            assert_eq!(reads(&router, from), (1, 1));
            let settled = &found[&[3; 32]];
            assert!(
                matches!(settled, ClaimLookup::Found { read, .. } if read.view.tombstone),
                "{settled:?}"
            );
            let open = &found[&[4; 32]];
            assert!(
                matches!(open, ClaimLookup::Found { read, .. } if read.entries.len() == 3),
                "{open:?}"
            );
        }
        let view = async |key| app.claim_evidence(&[key; 32]).await.unwrap().unwrap().view;
        assert_eq!(view(3).await.status, ClaimStatus::Settled);
        assert_eq!(view(4).await.status, ClaimStatus::Attempting);
        assert_eq!(view(5).await.status, ClaimStatus::Free);
    }
}

#[tokio::test]
async fn test_claim_list_changed_tombstone_notifies_on_unknown_commit() {
    use crate::error::StoreError;
    use crate::store::StoreHandle;

    let backing: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
    let (w, router, mut app, phone) = wallet_and_phone(Arc::clone(&backing)).await;
    follow_failed(&w, &mut app, &phone, 1..11).await;
    assert_eq!(app.read_claims(&[]).await.unwrap().len(), 10);

    let done = ClaimOp::done([3; 32], 2, [3; 16], Basis::Evidence, Some([1; 32])).unwrap();
    w.dispatch.app_op(&phone, done.kind()).unwrap();

    // Mark all 10 followed claims as needing reread so `reread_claims` uses the listed path.
    let mut tx = app.tx().unwrap();
    tx.put(crate::app::claims::STUB_SEEN, &()).unwrap();
    app.commit(tx).await.unwrap();
    app.take_events();

    let fault = Arc::new(FaultStore::new(Arc::clone(&backing), StoreFault::None));
    fault.apply_put_once_as_unknown(format!("claim/{}", b64(&[3; 32])).as_bytes());
    app.set_store(StoreHandle::inline(
        Arc::clone(&fault) as Arc<dyn StateStore>
    ));

    let from = router.log().len();
    let budget = app.begin_budget();
    let err = app.reread_claims(Some(&budget)).await.unwrap_err();
    assert_eq!(err, AppError::Store(StoreError::Unknown));
    assert_eq!(reads(&router, from), (1, 0));
    assert_eq!(changed(&mut app), vec![[3; 32]]);

    // The unknown commit already applied the tombstone update and deleted every reread mark;
    // restoring the healthy store reloads and leaves `[3; 32]` settled with zero marks left.
    app.set_store(StoreHandle::inline(Arc::clone(&backing)));
    assert_eq!(marked(&app).await, 0);
    app.receive(None).await.unwrap();
    assert_eq!(marked(&app).await, 0);
    assert_eq!(
        app.claim_evidence(&[3; 32])
            .await
            .unwrap()
            .unwrap()
            .view
            .status,
        ClaimStatus::Settled
    );
}

/// An open attempt that aged is another view at the same step, so its claim is read once more;
/// from then on the list answers for it, and still notes when it showed the attempt open.
#[tokio::test]
async fn test_claim_list_with_an_open_attempt() {
    let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
    leave(&w, &w.dispatch, &phone, 2, Wrote::Open, DEADLINE);
    app.receive(None).await.unwrap();
    let shown_open = async |app: &App| {
        let key = format!("claim/{}", b64(&[2; 32]));
        let kept: Value = app.reader().get(&key).await.unwrap().unwrap();
        kept["unresolved_at_ms"].as_u64()
    };
    assert_eq!(shown_open(&app).await, None);
    let mut last = None;
    for singly in [0, 1, 0] {
        let from = router.log().len();
        let found = app.read_claims(&[[2; 32]]).await.unwrap();
        assert_eq!(reads(&router, from), (1, singly));
        assert!(matches!(found[&[2; 32]], ClaimLookup::Found { .. }));
        let at = shown_open(&app).await;
        assert!(at > last, "{at:?} after {last:?}");
        last = at;
        w.clock.advance_ms(61_000);
    }
}

/// The view alone isn't enough: a claim is read where the app lacks an entry of it, holds one of
/// the claim before it in its place, found it deleted before, or where it was rebuilt from
/// uploads or is divergent.
#[tokio::test]
async fn test_claim_list_reads_a_claim_it_cant_answer_for() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Case {
        EntryMissing,
        EntryOfTheClaimBefore,
        FoundDeleted,
        Rebuilt,
        Divergent,
    }
    for case in [
        Case::EntryMissing,
        Case::EntryOfTheClaimBefore,
        Case::FoundDeleted,
        Case::Rebuilt,
        Case::Divergent,
    ] {
        let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
        leave(&w, &w.dispatch, &phone, 2, Wrote::Failed, EARLY);
        app.receive(None).await.unwrap();
        let row = async |app: &App, step: u64| {
            let rows = app.reader().scan::<Value>("clent/").await.unwrap();
            let (rest, value) = rows
                .into_iter()
                .nth(usize::try_from(step).unwrap())
                .unwrap();
            (format!("clent/{rest}"), value)
        };
        let (first, before) = row(&app, 0).await;
        let mut again = false;
        match case {
            Case::EntryMissing => {
                let mut tx = app.tx().unwrap();
                tx.delete(&first).unwrap();
                app.commit(tx).await.unwrap();
            }
            Case::EntryOfTheClaimBefore => {
                w.clock.set_ms(LATER);
                w.dispatch.lock().shared.delete_claim(&[2; 32]);
                let opened = ClaimOp::attempt([2; 32], 0, [22; 16], 3600, Some(DEADLINE * 2));
                w.dispatch.app_op(&phone, opened.kind()).unwrap();
                let failed = ClaimOp::failed([2; 32], 1, [22; 16]);
                w.dispatch.app_op(&phone, failed.kind()).unwrap();
                app.refresh_identity().await.unwrap();
                app.receive(None).await.unwrap();
                assert_ne!(row(&app, 0).await.1, before);
                let mut tx = app.tx().unwrap();
                tx.put(&first, &before).unwrap();
                app.commit(tx).await.unwrap();
            }
            Case::FoundDeleted => {
                // As a read keeps it that found the claim gone.
                let key = format!("claim/{}", b64(&[2; 32]));
                let mut kept: Value = app.reader().get(&key).await.unwrap().unwrap();
                kept["deleted"] = json!(true);
                let mut tx = app.tx().unwrap();
                tx.put(&key, &kept).unwrap();
                app.commit(tx).await.unwrap();
            }
            Case::Rebuilt | Case::Divergent => {
                {
                    let mut service = w.dispatch.lock();
                    let claim = service.shared.claims.get_mut(&[2; 32]).unwrap();
                    claim.rebuilt = case == Case::Rebuilt;
                    claim.divergent = case == Case::Divergent;
                }
                // Held as listed after this read, and read each time all the same.
                app.read_claim(&[2; 32]).await.unwrap().unwrap();
                again = true;
            }
        }
        let from = router.log().len();
        let found = app.read_claims(&[[2; 32]]).await.unwrap();
        assert_eq!(reads(&router, from), (1, 1), "{case:?}");
        assert_eq!(app.alarm(), None);
        if case == Case::EntryOfTheClaimBefore {
            let lookup = &found[&[2; 32]];
            assert!(
                matches!(lookup, ClaimLookup::Found { read, .. }
                    if read.entries[0].entry.attempt_id == [22; 16]),
                "{lookup:?}"
            );
        }
        let from = router.log().len();
        app.read_claims(&[[2; 32]]).await.unwrap();
        assert_eq!(reads(&router, from), (1, usize::from(again)), "{case:?}");
    }
}

/// A claim the list doesn't show isn't taken as gone from the list: a read of it decides.
#[tokio::test]
async fn test_claim_list_leaves_a_claim_it_doesnt_show_to_its_read() {
    for deleted in [true, false] {
        let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
        follow_failed(&w, &mut app, &phone, 1..11).await;
        let deadline = if deleted { EARLY } else { DEADLINE };
        leave(&w, &w.dispatch, &phone, 20, Wrote::Open, deadline);
        app.receive(None).await.unwrap();
        w.dispatch.lock().shared.delete_claim(&[20; 32]);
        if deleted {
            w.clock.set_ms(LATER);
            app.refresh_identity().await.unwrap();
            assert_eq!(reread(&mut app, &router, None).await, (false, (1, 1)));
            let kept = app.claim_evidence(&[20; 32]).await.unwrap().unwrap();
            assert!(kept.gone);
            assert_eq!(marked(&app).await, 0);
        } else {
            let mut tx = app.tx().unwrap();
            tx.put(crate::app::claims::STUB_SEEN, &()).unwrap();
            app.commit(tx).await.unwrap();
            let error = app.reread_claims(None).await.unwrap_err();
            assert!(
                matches!(error, AppError::Alarm(Alarm::Rollback { .. })),
                "{error:?}"
            );
        }
    }
}

/// Without the list, for whatever reason, the claims are read one by one as before, and every
/// mark goes; a list that contradicts the chain is a rollback.
#[tokio::test]
async fn test_claim_list_that_fails_leaves_the_claims_to_their_reads() {
    const PATH: &str = "/claims";
    let unreachable = Fault::Unreachable {
        path: PATH.into(),
        after: 0,
    };
    let error = |code| Fault::Error {
        path: PATH.into(),
        code,
        current: json!(null),
    };
    let head = |forked| {
        move |seq: u64| Fault::Head {
            path: "/claims".into(),
            at: Some(seq - 1),
            forked,
        }
    };
    type Make = Box<dyn Fn(u64) -> Fault>;
    let faults: [Make; 4] = [
        Box::new(move |_| unreachable.clone()),
        Box::new(move |_| error(ErrorCode::Unavailable)),
        Box::new(move |_| error(ErrorCode::NotFound)),
        Box::new(head(false)),
    ];
    for fault in faults {
        let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
        follow_failed(&w, &mut app, &phone, 1..31).await;
        let seq = w.dispatch.lock().seq;
        w.dispatch.fail_next(fault(seq));
        assert_eq!(reread(&mut app, &router, None).await, (true, (1, 16)));
        assert_eq!(app.alarm(), None);
        assert_eq!(marked(&app).await, 14);
        w.dispatch.fail_next(fault(seq));
        let next = reread_marked(&mut app, &router, None).await;
        assert_eq!(next, (false, (1, 14)));
        assert_eq!(marked(&app).await, 0);
    }
    let (w, _, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
    follow_failed(&w, &mut app, &phone, 1..11).await;
    let seq = w.dispatch.lock().seq;
    w.dispatch.fail_next(head(true)(seq));
    let mut tx = app.tx().unwrap();
    tx.put(crate::app::claims::STUB_SEEN, &()).unwrap();
    app.commit(tx).await.unwrap();
    let error = app.reread_claims(None).await.unwrap_err();
    assert!(
        matches!(error, AppError::Alarm(Alarm::Rollback { .. })),
        "{error:?}"
    );
}

/// A list of a later generation than the app follows ends the call, as a read of a claim does:
/// no claim is asked for at an account that may not hold it, so none counts as gone.
#[tokio::test]
async fn test_claim_list_of_a_later_generation_ends_the_reads() {
    let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
    follow_failed(&w, &mut app, &phone, 1..11).await;
    let mut tx = app.tx().unwrap();
    tx.put(crate::app::claims::STUB_SEEN, &()).unwrap();
    app.commit(tx).await.unwrap();
    {
        let mut service = w.dispatch.lock();
        service.tip.generation = 2;
        for key in claims_of(1..11) {
            service.shared.delete_claim(&key);
        }
    }
    let from = router.log().len();
    let error = app.reread_claims(None).await.unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::NotNow(_))),
        "{error:?}"
    );
    assert_eq!(reads(&router, from), (1, 0));
    assert_eq!(app.alarm(), None);
    assert_eq!(marked(&app).await, 10);
}

/// The pages of the list are read while each answers for five claims or more. One with fewer is
/// the last, and the other claims are read one by one.
#[tokio::test]
async fn test_claim_list_pages_are_read_while_they_pay() {
    for (a_page, expected) in [(6, (2, 0)), (4, (1, 8))] {
        let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
        follow_failed(&w, &mut app, &phone, 1..13).await;
        let page = app.client.claims(None, None).await.unwrap();
        let bytes = page.claims[0].to_value().to_string().len();
        // Room for the views of `a_page` claims with what separates them, not of one more.
        w.dispatch.lock().max_page_bytes = bytes * a_page + bytes / 2;
        assert_eq!(reread(&mut app, &router, None).await, (false, expected));
        assert_eq!(marked(&app).await, 0);
    }
}

/// Past its time budget a read asks for no page of the list, and still reads one claim, the one
/// marked longest, so every mark goes in the end. A claim whose page wasn't read stays marked.
#[tokio::test]
async fn test_claim_list_past_the_budget_keeps_the_marks() {
    let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
    follow_failed(&w, &mut app, &phone, 1..8).await;
    assert_eq!(reread(&mut app, &router, Some(0)).await, (true, (0, 1)));
    for left in (0..6).rev() {
        assert_eq!(marked(&app).await, left + 1);
        let read = reread_marked(&mut app, &router, Some(0)).await;
        assert_eq!(read, (left > 0, (0, 1)));
    }
    assert_eq!(marked(&app).await, 0);

    // The time runs out while the first of two pages is on its way.
    let (w, router, mut app, phone) = wallet_and_phone(Arc::new(MemoryStore::new())).await;
    follow_failed(&w, &mut app, &phone, 1..13).await;
    let page = app.client.claims(None, None).await.unwrap();
    let bytes = page.claims[0].to_value().to_string().len();
    w.dispatch.lock().max_page_bytes = bytes * 6 + bytes / 2;
    let clock = Arc::clone(&w.clock);
    BetweenPages::route(&router, &w, move || clock.advance_ms(1_000));
    app.client.claims(None, None).await.unwrap();
    assert_eq!(reread(&mut app, &router, Some(500)).await, (true, (1, 1)));
    assert_eq!(marked(&app).await, 5);
}
