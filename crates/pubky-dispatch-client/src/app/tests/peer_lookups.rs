//! A counterparty's `identity.json`, its Dispatch's copy, its directory and its app records
//! asked for without the app (`directory.rs`, `peer.rs`): the app stays free meanwhile, one
//! request serves all who want the same, and an answer counts as of when its read began
//! (Dispatch spec 4.3).

use std::sync::atomic::{AtomicBool, Ordering};

use futures_util::FutureExt;
use pubky_dispatch_core::http::ErrorCode;

use super::protocol_api::{BOB_ORIGIN, Pair, config};
use super::*;
use crate::app::{
    AppError, DOC_CACHE_MS, DispatchCopy, HomeserverCopy, HomeserverReader, IdentityLookup,
    Initiator, MayAct, Refusal,
};
use crate::error::TransportError;
use crate::testing::Fault;
use crate::transport::{BoxFuture, Request, Response, Transport};

const FILE: &str = "/pub/sample/file.json";

/// Bob's servers, each silent while its flag is set, and alice's Dispatch, which can fail.
struct Silent {
    pair: Arc<Pair>,
    own_fails: AtomicBool,
    homeserver: AtomicBool,
    dispatch: AtomicBool,
}

impl Silent {
    async fn answers(flag: &AtomicBool) {
        while flag.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    }
}

struct BobsHomeserver(Arc<Silent>);

impl HomeserverReader for BobsHomeserver {
    fn get(
        &self,
        identity: [u8; 32],
        path: String,
        limit_ms: Option<u64>,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        let answer = self.0.pair.bob.homeserver().get(identity, path, limit_ms);
        let silent = &self.0;
        Box::pin(async move {
            if identity == silent.pair.bob.identity().public() {
                Silent::answers(&silent.homeserver).await;
            }
            answer.await
        })
    }
}

struct BobsDispatch(Arc<Silent>);

impl Transport for BobsDispatch {
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.0.pair.router.sleep(ms)
    }

    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        let answer = self.0.pair.router.send(request.clone());
        Box::pin(async move {
            if request.origin == BOB_ORIGIN {
                Silent::answers(&self.0.dispatch).await;
            } else if self.0.own_fails.load(Ordering::SeqCst) {
                return Err(TransportError::Connect("unreachable".into()));
            }
            answer.await
        })
    }
}

struct Lookups {
    servers: Arc<Silent>,
    store: Arc<MemoryStore>,
    bob: [u8; 32],
}

impl Lookups {
    /// Alice's app, which knows nothing of bob.
    async fn new() -> (Self, App) {
        let pair = Arc::new(Pair::new());
        let store = Arc::new(MemoryStore::new());
        let on = Arc::clone(&store) as Arc<dyn StateStore>;
        drop(pair.join_on(&pair.alice, "wallet", protocol(), on).await);
        let shop = Arc::new(MemoryStore::new());
        drop(pair.join_on(&pair.bob, "shop", protocol(), shop).await);
        let bob = pair.bob.identity().public();
        // His Dispatch shows its directory to those it admits.
        pair.bob.dispatch().admit_everyone(true);
        let servers = Arc::new(Silent {
            pair,
            own_fails: AtomicBool::new(false),
            homeserver: AtomicBool::new(false),
            dispatch: AtomicBool::new(false),
        });
        let lookups = Self {
            servers,
            store,
            bob,
        };
        let app = lookups.load().await;
        (lookups, app)
    }

    fn pair(&self) -> &Pair {
        &self.servers.pair
    }

    /// The app loaded from its store.
    async fn load(&self) -> App {
        let pair = self.pair();
        let transport = Arc::new(BobsDispatch(Arc::clone(&self.servers)));
        let store = Arc::clone(&self.store) as Arc<dyn StateStore>;
        let mut env = pair.alice.env_with(store, transport);
        env.homeserver = Arc::new(BobsHomeserver(Arc::clone(&self.servers)));
        let id = pair.alice.identity().app_keys("wallet").app_id_bytes();
        App::load(env, protocol(), config(), id).await.unwrap()
    }

    fn silence(&self, homeserver: bool, dispatch: bool) {
        let servers = &self.servers;
        servers.homeserver.store(homeserver, Ordering::SeqCst);
        servers.dispatch.store(dispatch, Ordering::SeqCst);
    }

    /// Bob's `identity.json` in its next version, on his Homeserver.
    fn publish_next(&self) -> IdentityDoc {
        self.publish_next_with(|_| ())
    }

    /// The same, with a change of its body.
    fn publish_next_with(&self, change: impl FnOnce(&mut IdentityBody)) -> IdentityDoc {
        let bob = &self.pair().bob;
        let mut body = bob
            .homeserver()
            .identity_doc(&self.bob)
            .unwrap()
            .body()
            .clone();
        body.version += 1;
        change(&mut body);
        let next = IdentityDoc::sign(bob.identity().key(), body).unwrap();
        bob.homeserver().publish(&next).unwrap();
        next
    }

    fn homeserver_reads(&self) -> u64 {
        self.pair().bob.homeserver().identity_reads(&self.bob)
    }

    fn dispatch_reads(&self) -> usize {
        self.asked_of_bob("/identity")
    }

    fn directory_reads(&self) -> usize {
        self.asked_of_bob("/directory")
    }

    fn asked_of_bob(&self, what: &str) -> usize {
        let log = self.pair().router.log();
        log.iter()
            .filter(|r| r.contains(BOB_ORIGIN) && r.ends_with(what))
            .count()
    }

    /// `app` reads another body of bob's `identity.json` at the version it holds.
    async fn equivocate(&self, app: &mut App) {
        let bob = &self.pair().bob;
        let mut body = bob.body();
        body.policy.connect_requests.push = !body.policy.connect_requests.push;
        let other = IdentityDoc::sign(bob.identity().key(), body).unwrap();
        bob.homeserver().publish(&other).unwrap();
        assert!(app.identity_of(&self.bob, true).await.is_err());
    }

    /// The certificates `app` holds of bob's apps, by App ID and hash.
    async fn certificates(&self, app: &App) -> Vec<([u8; 16], [u8; 32])> {
        let held = app.peer_certificates(&self.bob).await.unwrap();
        held.iter()
            .map(|cert| (cert.app_id(), cert.hash()))
            .collect()
    }
}

fn protocol() -> Arc<SampleProtocol> {
    Arc::new(SampleProtocol::default())
}

/// Ask what `lookup` wants next.
async fn ask(lookup: &IdentityLookup) -> crate::app::PeerAnswer {
    lookup.ask.clone().expect("something to ask").ask().await
}

#[tokio::test]
async fn test_peer_lookups_silent_servers_hold_up_no_other_call() {
    let (l, mut app) = Lookups::new().await;
    l.silence(true, true);
    let begun = app.begin_identity_lookup(&l.bob, false).await.unwrap();
    let file = app.ask_file(&l.bob, FILE.into());
    let asked = tokio::spawn(begun.ask.unwrap().ask());
    let filed = tokio::spawn(file.ask());
    app.receive(None).await.unwrap();
    assert!(!asked.is_finished() && !filed.is_finished());
    l.silence(false, true);
    let lookup = app
        .continue_identity_lookup(asked.await.unwrap())
        .await
        .unwrap();
    assert_eq!(copy_of(&lookup).dispatch_copy, DispatchCopy::Pending);
    assert!(filed.await.unwrap().file().unwrap().bytes.is_ok());
    let asked = tokio::spawn(lookup.ask.unwrap().ask());
    app.receive(None).await.unwrap();
    assert!(!asked.is_finished());
    l.silence(false, false);
    let found = take_answer(&mut app, asked.await.unwrap()).await;
    assert_eq!(found.dispatch_copy, DispatchCopy::Read);
    assert_eq!((l.homeserver_reads(), l.dispatch_reads()), (1, 1));
}

/// Two who look bob up at the same time share both requests, and a third who holds his copy
/// by then waits for the Dispatch with them, without another read of the Homeserver.
#[tokio::test]
async fn test_peer_lookups_one_request_for_all_who_want_the_same() {
    let (l, mut app) = Lookups::new().await;
    let one = app.begin_identity_lookup(&l.bob, false).await.unwrap();
    let two = app.begin_identity_lookup(&l.bob, false).await.unwrap();
    let (first, second) = tokio::join!(ask(&one), ask(&two));
    let one = app.continue_identity_lookup(first).await.unwrap();
    let two = app.continue_identity_lookup(second).await.unwrap();
    let three = app.begin_identity_lookup(&l.bob, false).await.unwrap();
    assert_eq!(copy_of(&three).homeserver, HomeserverCopy::Held);
    assert_eq!(copy_of(&three).dispatch_copy, DispatchCopy::Pending);
    for lookup in [&one, &two, &three] {
        let found = take_answer(&mut app, ask(lookup).await).await;
        assert_eq!(found.dispatch_copy, DispatchCopy::Read);
    }
    assert_eq!((l.homeserver_reads(), l.dispatch_reads()), (1, 1));
    // The same file is asked for once, another by itself.
    let [file, same, other] =
        [FILE, FILE, "/pub/sample/other.json"].map(|path| app.ask_file(&l.bob, path.into()));
    let _ = file.clone().ask().await;
    l.silence(true, false);
    assert!(same.answered().is_some());
    assert!(other.answered().is_none());
}

/// Nothing is left of a request whose ask was dropped: the next one asks anew.
#[tokio::test]
async fn test_peer_lookups_dropped_ask_is_forgotten() {
    let (l, mut app) = Lookups::new().await;
    drop(app.begin_identity_lookup(&l.bob, false).await.unwrap());
    let lookup = homeserver_half(&mut app, &l.bob, false).await;
    l.silence(false, true);
    assert!(ask(&lookup).now_or_never().is_none());
    drop(lookup);
    l.silence(false, false);
    let lookup = app.begin_identity_lookup(&l.bob, false).await.unwrap();
    assert!(lookup.identity.is_none(), "the Homeserver is asked again");
    let found = app.identity_of(&l.bob, false).await.unwrap();
    assert_eq!(found.dispatch_copy, DispatchCopy::Read);
    assert_eq!(l.dispatch_reads(), 2);
}

/// A request that began over 10 minutes ago answers nobody new: what it brings counts from
/// then.
#[tokio::test]
async fn test_peer_lookups_request_over_ten_minutes_old_is_not_shared() {
    let (l, mut app) = Lookups::new().await;
    let old = homeserver_half(&mut app, &l.bob, false).await;
    l.pair().clock.advance_ms(DOC_CACHE_MS);
    let new = homeserver_half(&mut app, &l.bob, false).await;
    let began = copy_of(&new).dispatch_lookup_ms;
    assert_eq!(began, l.pair().clock.now_ms());
    drop(old);
    take_answer(&mut app, ask(&new).await).await;
    assert_eq!(l.dispatch_reads(), 1);
}

/// However late an answer is taken, its copy is as old as the read that brought it.
#[tokio::test]
async fn test_peer_lookups_copy_counts_from_when_its_read_began() {
    let (l, mut app) = Lookups::new().await;
    let began = l.pair().clock.now_ms();
    let begun = app.begin_identity_lookup(&l.bob, false).await.unwrap();
    let answer = ask(&begun).await;
    l.pair().clock.advance_ms(DOC_CACHE_MS);
    let found = app.continue_identity_lookup(answer).await.unwrap();
    assert_eq!(copy_of(&found).homeserver_read_ms, Some(began));
    let next = app.begin_identity_lookup(&l.bob, false).await.unwrap();
    assert!(next.identity.is_none(), "the Homeserver is asked again");
}

/// The Dispatch's copy asked for under a document that a newer one replaced since doesn't
/// answer for the newer one.
#[tokio::test]
async fn test_peer_lookups_newer_document_has_its_own_dispatch_ask() {
    let (l, mut app) = Lookups::new().await;
    let older = homeserver_half(&mut app, &l.bob, false).await;
    let next = l.publish_next();
    let newer = homeserver_half(&mut app, &l.bob, true).await;
    assert_eq!(copy_of(&newer).doc.version(), next.version());
    let answers = tokio::join!(ask(&older), ask(&newer));
    assert_eq!(l.dispatch_reads(), 2);
    let found = take_answer(&mut app, answers.1).await;
    assert_eq!(found.dispatch_copy, DispatchCopy::Read);
    let late = take_answer(&mut app, answers.0).await;
    assert_eq!(late.doc.version(), next.version());
    assert_eq!(late.dispatch_copy, DispatchCopy::Read);
}

/// A Homeserver's answer taken after a newer copy came replaces nothing, and one with no newer
/// document, taken after the identity was seen equivocating, counts for nothing.
#[tokio::test]
async fn test_peer_lookups_late_homeserver_answer_takes_nothing_back() {
    let (l, mut app) = Lookups::new().await;
    let begun = app.begin_identity_lookup(&l.bob, false).await.unwrap();
    let older = ask(&begun).await;
    let again = app.begin_identity_lookup(&l.bob, false).await.unwrap();
    let same = ask(&again).await;
    let next = l.publish_next();
    l.pair().clock.advance_ms(1_000);
    app.identity_of(&l.bob, true).await.unwrap();
    let found = app.continue_identity_lookup(older).await.unwrap();
    assert_eq!(copy_of(&found).doc.version(), next.version());
    assert_eq!(
        copy_of(&found).homeserver_read_ms,
        Some(l.pair().clock.now_ms())
    );

    let mut body = next.body().clone();
    body.policy.connect_requests.push = !body.policy.connect_requests.push;
    let bob = &l.pair().bob;
    let other = IdentityDoc::sign(bob.identity().key(), body).unwrap();
    bob.homeserver().publish(&other).unwrap();
    assert!(app.identity_of(&l.bob, true).await.is_err());
    assert!(app.continue_identity_lookup(same).await.is_err());
    assert!(app.begin_identity_lookup(&l.bob, false).await.is_err());
}

/// A newer document ends an equivocation wherever the app gets it (Dispatch spec 11): from the
/// Homeserver, and from the Dispatch's copy or the directory that was asked for before.
#[tokio::test]
async fn test_peer_lookups_newer_document_ends_an_equivocation() {
    for source in ["homeserver", "dispatch", "directory"] {
        let (l, mut app) = Lookups::new().await;
        let half = homeserver_half(&mut app, &l.bob, false).await;
        let directory = app.ask_peer_directory(&l.bob).await.unwrap();
        l.equivocate(&mut app).await;
        app.identity_of(&l.bob, false).await.unwrap_err();
        let next = l.publish_next();
        let bob = &l.pair().bob;
        bob.dispatch().deliver_identity(&next).unwrap();
        match source {
            "homeserver" => {}
            "dispatch" => {
                let found = take_answer(&mut app, ask(&half).await).await;
                assert_eq!(found.doc.version(), next.version());
            }
            _ => {
                let answer = directory.ask().await;
                app.take_peer_directory(answer).await.unwrap();
            }
        }
        let ended = !app.has_equivocated(&l.bob).await.unwrap();
        assert_eq!(ended, source != "homeserver", "{source}");
        let found = app.identity_of(&l.bob, true).await.unwrap();
        assert_eq!(found.doc.version(), next.version(), "{source}");
        assert_eq!(found.dispatch_copy, DispatchCopy::Read, "{source}");
        assert!(app.ask_peer_directory(&l.bob).await.is_ok(), "{source}");
    }
}

/// An answer the app got before it was closed, or restored from an older store, has a number
/// that says nothing there: it is not taken, and the lookup begins anew.
#[tokio::test]
async fn test_peer_lookups_answer_of_an_earlier_load_is_not_taken() {
    let (l, mut app) = Lookups::new().await;
    for _ in 0..3 {
        homeserver_half(&mut app, &l.bob, true).await;
    }
    let lookup = homeserver_half(&mut app, &l.bob, true).await;
    let answer = ask(&lookup).await;
    drop(app);
    let mut app = l.load().await;
    l.pair().clock.advance_ms(DOC_CACHE_MS);
    let anew = app.continue_identity_lookup(answer).await.unwrap();
    assert!(anew.identity.is_none());
    let anew = app
        .continue_identity_lookup(ask(&anew).await)
        .await
        .unwrap();
    let found = take_answer(&mut app, ask(&anew).await).await;
    assert_eq!(found.dispatch_lookup_ms, l.pair().clock.now_ms());
    assert_eq!(l.dispatch_reads(), 2);
}

/// An app just loaded that can't read its own entry yet still says what to ask of the
/// counterparty: never that nothing is, as if the old copy were fresh.
#[tokio::test]
async fn test_peer_lookups_failed_own_entry_never_hides_an_ask() {
    let (l, mut app) = Lookups::new().await;
    app.identity_of(&l.bob, false).await.unwrap();
    l.pair().clock.advance_ms(DOC_CACHE_MS);
    drop(app);
    let mut app = l.load().await;
    l.servers.own_fails.store(true, Ordering::SeqCst);
    assert!(app.check_own_key().await.is_err());
    let lookup = homeserver_half(&mut app, &l.bob, false).await;
    assert_eq!(copy_of(&lookup).dispatch_copy, DispatchCopy::Pending);
    let found = take_answer(&mut app, ask(&lookup).await).await;
    let now = l.pair().clock.now_ms();
    assert_eq!(found.may_act(now, Initiator::Automatic, 0), MayAct::Now);
    assert_eq!((l.homeserver_reads(), l.dispatch_reads()), (2, 2));
}

/// The answer to one ask is no answer to another.
#[tokio::test]
async fn test_peer_lookups_file_is_no_answer_to_a_lookup() {
    let (l, mut app) = Lookups::new().await;
    let homeserver = l.pair().bob.homeserver();
    homeserver.put(l.bob, FILE, b"{}".to_vec());
    let began = l.pair().clock.now_ms();
    homeserver.slow_reads(l.bob, Arc::clone(&l.pair().clock), 300);
    let answer = app.ask_file(&l.bob, FILE.into()).ask().await;
    assert!(answer.dispatch().is_none());
    let file = answer.file().unwrap();
    assert_eq!((file.began_ms, file.ended_ms), (began, began + 300));
    assert_eq!(file.bytes, Ok(Some(b"{}".to_vec())));
    assert!(is_usage(
        &app.continue_identity_lookup(answer).await.unwrap_err()
    ));
}

/// Two lookups share the Dispatch's request, one of which couldn't read the Homeserver: each
/// gets back what it found there itself, whichever began the request.
#[tokio::test]
async fn test_peer_lookups_shared_ask_keeps_what_each_found_at_the_homeserver() {
    for unread_first in [true, false] {
        let (l, mut app) = Lookups::new().await;
        app.identity_of(&l.bob, false).await.unwrap();
        l.pair().clock.advance_ms(DOC_CACHE_MS);
        let homeserver = l.pair().bob.homeserver();
        let mut lookups = Vec::new();
        // The answers are taken one after the other, so that the copy is old for both.
        let mut answers = Vec::new();
        for unread in [unread_first, !unread_first] {
            homeserver.set_down(unread);
            let begun = app.begin_identity_lookup(&l.bob, false).await.unwrap();
            answers.push(ask(&begun).await);
        }
        for answer in answers {
            lookups.push(app.continue_identity_lookup(answer).await.unwrap());
        }
        assert!(lookups[0].ask == lookups[1].ask);
        for lookup in &lookups {
            let found = take_answer(&mut app, ask(lookup).await).await;
            assert_eq!(found.homeserver, copy_of(lookup).homeserver);
        }
        let [first, second] = [0, 1].map(|n| copy_of(&lookups[n]).homeserver);
        assert_eq!(first == HomeserverCopy::Unavailable, unread_first);
        assert_eq!(second == HomeserverCopy::Read, unread_first);
    }
}

/// A shared lookup of the Dispatch counts from when its request was made: for an ask nobody
/// made yet, a caller that joins it waited for nothing.
#[tokio::test]
async fn test_peer_lookups_joined_ask_counts_from_when_it_was_made() {
    let (l, mut app) = Lookups::new().await;
    l.silence(false, true);
    let clock = &l.pair().clock;
    let first = homeserver_half(&mut app, &l.bob, false).await;
    clock.advance_ms(1_500);
    let made = clock.now_ms();
    let joined = app.begin_identity_lookup(&l.bob, false).await.unwrap();
    assert!(joined.ask == first.ask);
    assert_eq!(copy_of(&joined).dispatch_lookup_ms, made);
    assert!(ask(&first).now_or_never().is_none());
    clock.advance_ms(1_500);
    let joined = app.begin_identity_lookup(&l.bob, false).await.unwrap();
    assert!(joined.ask == first.ask);
    assert_eq!(copy_of(&joined).dispatch_lookup_ms, made);
}

/// A caller that refreshes gets only answers to requests that began after its call, from the
/// Homeserver and from the Dispatch; those under way still answer the callers that hold them.
#[tokio::test]
async fn test_peer_lookups_refresh_joins_no_earlier_request() {
    let (l, mut app) = Lookups::new().await;
    l.silence(true, true);
    let older = app.begin_identity_lookup(&l.bob, false).await.unwrap();
    assert!(ask(&older).now_or_never().is_none());
    let begun = app.begin_identity_lookup(&l.bob, true).await.unwrap();
    assert!(begun.ask != older.ask);
    // A caller that doesn't refresh shares the newer one.
    let same = app.begin_identity_lookup(&l.bob, false).await.unwrap();
    assert!(same.ask == begun.ask);

    l.silence(false, true);
    let older = app.continue_identity_lookup(ask(&older).await).await;
    let older = older.unwrap();
    assert!(ask(&older).now_or_never().is_none());
    let begun = homeserver_half(&mut app, &l.bob, true).await;
    assert!(begun.ask != older.ask);
    l.silence(false, false);
    for lookup in [older, begun] {
        let found = take_answer(&mut app, ask(&lookup).await).await;
        assert_eq!(found.dispatch_copy, DispatchCopy::Read);
    }
    assert_eq!((l.homeserver_reads(), l.dispatch_reads()), (2, 2));
}

/// The own `identity.json` has checks of its own: an answer that brings it is refused, as the
/// lookup is.
#[tokio::test]
async fn test_peer_lookups_own_identity_is_refused() {
    let (l, mut app) = Lookups::new().await;
    let own = l.pair().alice.identity().public();
    assert!(is_usage(
        &app.begin_identity_lookup(&own, false).await.unwrap_err()
    ));
    let answer = app.ask_identity(&own, None).ask().await;
    assert!(is_usage(
        &app.continue_identity_lookup(answer).await.unwrap_err()
    ));
}

/// The Homeserver's answer the app got before it was closed isn't taken either.
#[tokio::test]
async fn test_peer_lookups_homeserver_answer_of_an_earlier_load_is_not_taken() {
    let (l, mut app) = Lookups::new().await;
    let begun = app.begin_identity_lookup(&l.bob, false).await.unwrap();
    let answer = ask(&begun).await;
    drop(app);
    let mut app = l.load().await;
    let anew = app.continue_identity_lookup(answer).await.unwrap();
    assert!(anew.identity.is_none());
    let anew = app
        .continue_identity_lookup(ask(&anew).await)
        .await
        .unwrap();
    assert_eq!(copy_of(&anew).homeserver, HomeserverCopy::Read);
    assert_eq!(l.homeserver_reads(), 2);
}

fn is_usage(refused: &AppError) -> bool {
    matches!(refused, AppError::Refused(Refusal::Usage(_)))
}

/// Bob's directory is asked for once for all who want it, while the app stays free, and shows
/// the certificates his `identity.json` lists. The next send goes by it.
#[tokio::test]
async fn test_peer_lookups_directory_brings_the_certificates() {
    let (l, mut app) = Lookups::new().await;
    let doc = app.identity_of(&l.bob, false).await.unwrap().doc;
    assert!(l.certificates(&app).await.is_empty());
    l.silence(false, true);
    let one = app.ask_peer_directory(&l.bob).await.unwrap();
    let two = app.ask_peer_directory(&l.bob).await.unwrap();
    assert!(one == two);
    let asked = tokio::spawn(one.ask());
    app.receive(None).await.unwrap();
    assert!(!asked.is_finished());
    l.silence(false, false);
    app.take_peer_directory(asked.await.unwrap()).await.unwrap();
    app.take_peer_directory(two.ask().await).await.unwrap();

    let shop = l.pair().bob.identity().app_keys("shop").app_id_bytes();
    let listed = doc.listed_cert(&shop).unwrap();
    assert_eq!(l.certificates(&app).await, [(shop, listed)]);
    let certs = app.peer_certificates(&l.bob).await.unwrap();
    assert_eq!(certs[0].scopes(), ["sample-a"]);
    app.directory_of(&l.bob, None).await.unwrap();
    assert_eq!(l.directory_reads(), 1);
}

/// A look-up anew shares no earlier read of the document, but a directory that is being read stays
/// shared: it is asked for once.
#[tokio::test]
async fn test_peer_lookups_directory_stays_shared_beside_a_lookup_anew() {
    let (l, mut app) = Lookups::new().await;
    app.identity_of(&l.bob, false).await.unwrap();
    let one = app.ask_peer_directory(&l.bob).await.unwrap();
    app.begin_identity_lookup(&l.bob, true).await.unwrap();
    let two = app.ask_peer_directory(&l.bob).await.unwrap();
    assert!(one == two);
    app.take_peer_directory(one.ask().await).await.unwrap();
    app.take_peer_directory(two.ask().await).await.unwrap();
    assert_eq!(l.directory_reads(), 1);
}

/// A directory is asked for only of a counterparty the app holds a document of that counts.
#[tokio::test]
async fn test_peer_lookups_directory_needs_a_copy_of_the_document() {
    let (l, mut app) = Lookups::new().await;
    let not_now = |refused: AppError| {
        let refusal = matches!(refused, AppError::Refused(Refusal::NotNow(_)));
        assert!(refusal, "{refused:?}");
    };
    not_now(app.ask_peer_directory(&l.bob).await.unwrap_err());
    let own = l.pair().alice.identity().public();
    assert!(is_usage(&app.ask_peer_directory(&own).await.unwrap_err()));

    app.identity_of(&l.bob, false).await.unwrap();
    let answer = app.ask_peer_directory(&l.bob).await.unwrap().ask().await;
    l.equivocate(&mut app).await;
    app.take_peer_directory(answer).await.unwrap();
    assert_eq!(app.cached_directory(&l.bob).await.unwrap(), None);
    not_now(app.ask_peer_directory(&l.bob).await.unwrap_err());
    assert_eq!(l.directory_reads(), 1);
}

/// The directory held of an identity seen equivocating since shows no certificate: nothing of
/// that identity counts.
#[tokio::test]
async fn test_peer_lookups_directory_of_an_equivocating_identity_shows_no_certificate() {
    let (l, mut app) = Lookups::new().await;
    app.identity_of(&l.bob, false).await.unwrap();
    let answer = app.ask_peer_directory(&l.bob).await.unwrap().ask().await;
    app.take_peer_directory(answer).await.unwrap();
    assert_eq!(l.certificates(&app).await.len(), 1);
    l.equivocate(&mut app).await;
    assert!(app.cached_directory(&l.bob).await.unwrap().is_some());
    assert!(l.certificates(&app).await.is_empty());
}

/// An app stopped while a directory was asked for takes no answer: nothing is written.
#[tokio::test]
async fn test_peer_lookups_directory_is_not_taken_by_a_stopped_app() {
    let (l, mut app) = Lookups::new().await;
    app.identity_of(&l.bob, false).await.unwrap();
    let answer = app.ask_peer_directory(&l.bob).await.unwrap().ask().await;
    app.raise_rollback("sample", "a rule").await.unwrap();
    let before = super::feed_wait::snapshot(&app, &l.store);
    let refused = app.take_peer_directory(answer).await;
    assert_eq!(super::feed_wait::snapshot(&app, &l.store), before);
    assert_eq!(refused.unwrap_err(), AppError::Refused(Refusal::Stopped));
}

/// A Dispatch that gives no directory leaves none held, and is asked again by the next call.
#[tokio::test]
async fn test_peer_lookups_directory_not_read_changes_nothing() {
    let (l, mut app) = Lookups::new().await;
    app.identity_of(&l.bob, false).await.unwrap();
    for code in [ErrorCode::NotAdmitted, ErrorCode::Staged] {
        l.pair().bob.dispatch().fail_next(Fault::Error {
            path: "/directory".into(),
            code,
            current: serde_json::Value::Null,
        });
        let answer = app.ask_peer_directory(&l.bob).await.unwrap().ask().await;
        app.take_peer_directory(answer).await.unwrap();
        assert!(l.certificates(&app).await.is_empty(), "{code:?}");
    }
    let answer = app.ask_peer_directory(&l.bob).await.unwrap().ask().await;
    app.take_peer_directory(answer).await.unwrap();
    assert_eq!(l.certificates(&app).await.len(), 1);
    assert_eq!(l.directory_reads(), 3);
}

/// What bob's Dispatch answered counts for nothing once he moved to another one, nor for the app
/// loaded since.
#[tokio::test]
async fn test_peer_lookups_directory_of_another_place_or_load_is_not_taken() {
    let (l, mut app) = Lookups::new().await;
    app.identity_of(&l.bob, false).await.unwrap();
    let ask = app.ask_peer_directory(&l.bob).await.unwrap();
    let answer = ask.ask().await;
    drop(app);
    let mut app = l.load().await;
    app.take_peer_directory(answer).await.unwrap();
    assert!(l.certificates(&app).await.is_empty());

    let answer = app.ask_peer_directory(&l.bob).await.unwrap().ask().await;
    l.publish_next_with(|body| body.inbox.url = "https://new.example".into());
    app.identity_of(&l.bob, true).await.unwrap();
    app.take_peer_directory(answer).await.unwrap();
    assert!(l.certificates(&app).await.is_empty());
}

/// An app of bob's takes nothing from a directory of bob's that another app asked for, in its
/// store either: it takes its own document only with all that depends on it.
#[tokio::test]
async fn test_peer_lookups_directory_of_the_own_identity_leaves_the_own_document() {
    let (l, mut app) = Lookups::new().await;
    app.identity_of(&l.bob, false).await.unwrap();
    let pair = l.pair();
    let store = Arc::new(MemoryStore::new());
    let mut phone = pair.join_on(&pair.bob, "phone", protocol(), store).await;
    let version = phone.own_identity().version();
    assert!(pair.bob.next_doc(|_| ()).unwrap().version() > version);
    let answer = app.ask_peer_directory(&l.bob).await.unwrap().ask().await;
    phone.take_peer_directory(answer).await.unwrap();
    assert_eq!(phone.own_identity().version(), version);
    let held = crate::app::identity::held_copy(&phone.reader(), &l.bob).await;
    let (doc, _) = held.unwrap().unwrap();
    assert_eq!(doc.version(), version);
}

/// Nor does it count once the app acts by another `identity.json` of its own than the one it
/// asked under. A later ask is another request.
#[tokio::test]
async fn test_peer_lookups_directory_asked_under_an_earlier_own_document_is_not_taken() {
    let (l, mut app) = Lookups::new().await;
    app.identity_of(&l.bob, false).await.unwrap();
    let earlier = app.ask_peer_directory(&l.bob).await.unwrap();
    let authority = app.authority();
    l.pair().alice.next_doc(|_| ()).unwrap();
    app.receive(None).await.unwrap();
    app.receive(None).await.unwrap();
    assert!(app.authority() != authority);
    let later = app.ask_peer_directory(&l.bob).await.unwrap();
    assert!(later != earlier);
    app.take_peer_directory(earlier.ask().await).await.unwrap();
    assert!(l.certificates(&app).await.is_empty());
    app.take_peer_directory(later.ask().await).await.unwrap();
    assert_eq!(l.certificates(&app).await.len(), 1);
}

/// The answer to a directory's ask is no answer to a lookup, nor the other way round.
#[tokio::test]
async fn test_peer_lookups_directory_is_no_answer_to_a_lookup() {
    let (l, mut app) = Lookups::new().await;
    let begun = app.begin_identity_lookup(&l.bob, false).await.unwrap();
    let document = ask(&begun).await;
    assert!(is_usage(
        &app.take_peer_directory(document).await.unwrap_err()
    ));
    app.identity_of(&l.bob, false).await.unwrap();
    let directory = app.ask_peer_directory(&l.bob).await.unwrap().ask().await;
    assert!(directory.dispatch().is_none() && directory.file().is_none());
    assert!(is_usage(
        &app.continue_identity_lookup(directory).await.unwrap_err()
    ));
}

/// A directory dropped while an ask for it is out is read again: the answer to that ask isn't
/// kept, and a later ask is another request, whose answer is.
#[tokio::test]
async fn test_peer_lookups_directory_asked_for_before_it_was_dropped_is_not_kept() {
    let (l, mut app) = Lookups::new().await;
    app.identity_of(&l.bob, false).await.unwrap();
    let earlier = app.ask_peer_directory(&l.bob).await.unwrap();
    app.forget_directory(&l.bob).await.unwrap();
    let later = app.ask_peer_directory(&l.bob).await.unwrap();
    assert!(later != earlier);
    app.take_peer_directory(earlier.ask().await).await.unwrap();
    assert!(l.certificates(&app).await.is_empty());
    app.take_peer_directory(later.ask().await).await.unwrap();
    assert_eq!(l.certificates(&app).await.len(), 1);
}

#[tokio::test]
async fn test_peer_certificates_samples_clock_after_directory_read() {
    use crate::error::StoreError;
    use crate::store::{
        AcquireOutcome, CommitOutcome, KeyValue, StoreHandle, StoreOwner, WriteBatch,
    };

    struct AdvanceOnDirGetStore {
        inner: Arc<dyn StateStore>,
        clock: Arc<crate::clock::TestClock>,
        advance_ms: u64,
    }

    impl StateStore for AdvanceOnDirGetStore {
        fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
            let value = self.inner.get(ns, key)?;
            if key.starts_with(b"dir/") {
                self.clock.advance_ms(self.advance_ms);
            }
            Ok(value)
        }
        fn scan(
            &self,
            ns: &str,
            prefix: &[u8],
            after: Option<&[u8]>,
            limit: u32,
        ) -> Result<Vec<KeyValue>, StoreError> {
            self.inner.scan(ns, prefix, after, limit)
        }
        fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
            self.inner.commit(batch)
        }
        fn acquire(&self, ns: &str, owner: StoreOwner) -> Result<AcquireOutcome, StoreError> {
            self.inner.acquire(ns, owner)
        }
        fn commit_if(
            &self,
            ns: &str,
            owner: StoreOwner,
            batch: WriteBatch,
        ) -> Result<CommitOutcome, StoreError> {
            self.inner.commit_if(ns, owner, batch)
        }
    }

    let (l, mut app) = Lookups::new().await;
    app.identity_of(&l.bob, false).await.unwrap();
    let dir = app.ask_peer_directory(&l.bob).await.unwrap().ask().await;
    app.take_peer_directory(dir).await.unwrap();
    let certs = app.peer_certificates(&l.bob).await.unwrap();
    assert_eq!(certs.len(), 1);
    let expires_at = certs[0].expires_at();
    let clock = &l.pair().clock;
    clock.advance_ms(expires_at.saturating_sub(1).saturating_sub(clock.now_ms()));
    assert_eq!(clock.now_ms(), expires_at - 1);

    app.set_store(StoreHandle::inline(Arc::new(AdvanceOnDirGetStore {
        inner: Arc::clone(&l.store) as Arc<dyn StateStore>,
        clock: Arc::clone(clock),
        advance_ms: 2,
    })));
    assert!(app.peer_certificates(&l.bob).await.unwrap().is_empty());
}

#[tokio::test]
async fn test_take_dispatch_answer_commits_unavailable_before_ident_doc_read() {
    use crate::error::StoreError;
    use crate::store::{Fault as StoreFault, FaultStore, StoreHandle};

    // Subcase A: one-shot `ident_doc` read error after committing DispatchCopy::Unavailable
    // still leaves Unavailable durable so a subsequent ordinary lookup returns MayAct::No.
    let (l, mut app) = Lookups::new().await;
    let first = app.identity_of(&l.bob, false).await.unwrap();
    assert_eq!(first.dispatch_copy, DispatchCopy::Read);
    assert_eq!(
        first.may_act(l.pair().clock.now_ms(), Initiator::Automatic, 0),
        MayAct::Now
    );

    l.pair().bob.dispatch().fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    let refresh = homeserver_half(&mut app, &l.bob, true).await;
    let answer = ask(&refresh).await;
    let fault = Arc::new(FaultStore::new(
        Arc::clone(&l.store) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    fault.fail_get(crate::app::state::key::ident_doc(&l.bob).as_bytes(), 0);
    app.set_store(StoreHandle::inline(
        Arc::clone(&fault) as Arc<dyn StateStore>
    ));

    let err = app.continue_identity_lookup(answer).await.unwrap_err();
    assert!(matches!(err, AppError::Store(StoreError::Unavailable)));

    app.set_store(StoreHandle::inline(
        Arc::clone(&l.store) as Arc<dyn StateStore>
    ));
    let after = app.identity_of(&l.bob, false).await.unwrap();
    assert_eq!(after.dispatch_copy, DispatchCopy::Unavailable);
    assert_eq!(
        after.may_act(l.pair().clock.now_ms(), Initiator::Automatic, 0),
        MayAct::No
    );

    // Subcase C: an older lookup answer (`Read`) arriving after a newer committed
    // (`Unavailable`) outcome does not overwrite `dispatch_read` and preserves `Unavailable`.
    let older_lookup = homeserver_half(&mut app, &l.bob, true).await;
    let older_ans = ask(&older_lookup).await;
    drop(older_lookup);
    l.pair().bob.dispatch().fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    let newer_lookup = homeserver_half(&mut app, &l.bob, true).await;
    let newer_ans = ask(&newer_lookup).await;
    let newer_done = take_answer(&mut app, newer_ans).await;
    assert_eq!(newer_done.dispatch_copy, DispatchCopy::Unavailable);

    let dispatch_read_key = format!(
        "ident/{}/dispatch_read",
        pubky_dispatch_core::enc::pubky_id(&l.bob)
    );
    let before_dispatch_read = app
        .reader()
        .get_raw(dispatch_read_key.as_bytes())
        .await
        .unwrap();
    let counting = Arc::new(FaultStore::new(
        Arc::clone(&l.store) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    counting.fail_put_once(dispatch_read_key.as_bytes());
    app.set_store(StoreHandle::inline(
        Arc::clone(&counting) as Arc<dyn StateStore>
    ));
    let late = take_answer(&mut app, older_ans).await;
    assert_eq!(
        app.reader()
            .get_raw(dispatch_read_key.as_bytes())
            .await
            .unwrap(),
        before_dispatch_read
    );
    assert_eq!(late.dispatch_copy, DispatchCopy::Unavailable);
    assert_eq!(
        late.may_act(l.pair().clock.now_ms(), Initiator::Automatic, 0),
        MayAct::No
    );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn test_take_dispatch_answer_commits_unavailable_before_ident_doc_cancel() {
    use crate::error::StoreError;
    use crate::store::{
        AcquireOutcome, CommitOutcome, KeyValue, StoreHandle, StoreOwner, WriteBatch,
    };

    struct GateOnIdentDocGetStore {
        inner: Arc<dyn StateStore>,
        target: Vec<u8>,
        armed: AtomicBool,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    }

    impl StateStore for GateOnIdentDocGetStore {
        fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
            if key == self.target.as_slice() && self.armed.swap(false, Ordering::AcqRel) {
                self.entered.notify_one();
                let (lock, cvar) = &*self.release;
                let mut open = lock.lock().unwrap();
                while !*open {
                    open = cvar.wait(open).unwrap();
                }
            }
            self.inner.get(ns, key)
        }
        fn scan(
            &self,
            ns: &str,
            prefix: &[u8],
            after: Option<&[u8]>,
            limit: u32,
        ) -> Result<Vec<KeyValue>, StoreError> {
            self.inner.scan(ns, prefix, after, limit)
        }
        fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
            self.inner.commit(batch)
        }
        fn acquire(&self, ns: &str, owner: StoreOwner) -> Result<AcquireOutcome, StoreError> {
            self.inner.acquire(ns, owner)
        }
        fn commit_if(
            &self,
            ns: &str,
            owner: StoreOwner,
            batch: WriteBatch,
        ) -> Result<CommitOutcome, StoreError> {
            self.inner.commit_if(ns, owner, batch)
        }
    }

    // Subcase B: cancelling `continue_identity_lookup` while blocked in the `ident_doc` read
    // after `DispatchRead` committed still preserves `DispatchCopy::Unavailable` / `MayAct::No`.
    let (l, mut app) = Lookups::new().await;
    let first = app.identity_of(&l.bob, false).await.unwrap();
    assert_eq!(first.dispatch_copy, DispatchCopy::Read);

    l.pair().bob.dispatch().fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    let refresh = homeserver_half(&mut app, &l.bob, true).await;
    let answer = ask(&refresh).await;

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let gated = Arc::new(GateOnIdentDocGetStore {
        inner: Arc::clone(&l.store) as Arc<dyn StateStore>,
        target: crate::app::state::key::ident_doc(&l.bob).into_bytes(),
        armed: AtomicBool::new(true),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    app.set_store(StoreHandle::blocking(gated as Arc<dyn StateStore>));

    {
        let fut = app.continue_identity_lookup(answer);
        tokio::pin!(fut);
        tokio::select! {
            biased;
            () = entered.notified() => {}
            res = &mut fut => panic!("expected cancellation at ident_doc get, got {res:?}"),
        }
    }
    {
        let (lock, cvar) = &*release;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }

    app.set_store(StoreHandle::inline(
        Arc::clone(&l.store) as Arc<dyn StateStore>
    ));
    let after = app.identity_of(&l.bob, false).await.unwrap();
    assert_eq!(after.dispatch_copy, DispatchCopy::Unavailable);
    assert_eq!(
        after.may_act(l.pair().clock.now_ms(), Initiator::Automatic, 0),
        MayAct::No
    );
}

#[tokio::test]
async fn test_take_directory_read_commits_receive_key_floor_before_cache_read_failure() {
    use crate::error::StoreError;
    use crate::store::{Fault as StoreFault, FaultStore, StoreHandle};
    use pubky_dispatch_core::enc::pubky_id;
    use pubky_dispatch_core::keys::ReceiveKey;
    use pubky_dispatch_core::records::{ReceiveKeyBody, ReceiveKeyRecord};

    // Start a peer directory ask, then supersede its mark with another cached directory
    // holding receive key n = 1. Rotate Bob's receive key to n = 2 before completing the
    // superseded ask, and fail only the subsequent `dir/<bob>` cache lookup.
    // The higher floor n = 2 must still be durable across reload and reject the cached key 1.
    let (l, mut app) = Lookups::new().await;
    app.identity_of(&l.bob, false).await.unwrap();
    let initial = app.ask_peer_directory(&l.bob).await.unwrap().ask().await;
    app.take_peer_directory(initial).await.unwrap();
    let bob_certs = app.peer_certificates(&l.bob).await.unwrap();
    assert_eq!(bob_certs.len(), 1);
    let shop_cert = bob_certs[0].clone();
    let shop_keys = l.pair().bob.identity().app_keys("shop");

    // Rotate Bob's shop receive key from initial 0 to n = 1, start an ask, then supersede it
    // with another cached directory holding receive key n = 1 (floor = 1).
    let key_1 = ReceiveKeyRecord::sign(
        &shop_keys,
        &shop_cert,
        ReceiveKeyBody::new(&shop_cert, &ReceiveKey::from_secret(1, [76; 32])),
    )
    .unwrap();
    l.pair()
        .bob
        .dispatch()
        .app_op(
            &shop_keys,
            OpKind::ReceiveKeyPut {
                record: key_1.signed().clone(),
            },
        )
        .unwrap();
    let earlier = app.ask_peer_directory(&l.bob).await.unwrap();

    // Supersede `earlier` and cache Bob's directory with receive key n = 1.
    app.forget_directory(&l.bob).await.unwrap();
    let current = app.ask_peer_directory(&l.bob).await.unwrap().ask().await;
    app.take_peer_directory(current).await.unwrap();
    assert_eq!(
        app.reader()
            .scan::<u64>("rkn/")
            .await
            .unwrap()
            .into_iter()
            .map(|(_, n)| n)
            .collect::<Vec<_>>(),
        vec![1]
    );

    // Rotate Bob's shop receive key to n = 2 before polling `earlier`, so the superseded
    // answer brings a valid higher key number n = 2.
    let next_key = ReceiveKey::from_secret(2, [77; 32]);
    let key_record = ReceiveKeyRecord::sign(
        &shop_keys,
        &shop_cert,
        ReceiveKeyBody::new(&shop_cert, &next_key),
    )
    .unwrap();
    l.pair()
        .bob
        .dispatch()
        .app_op(
            &shop_keys,
            OpKind::ReceiveKeyPut {
                record: key_record.signed().clone(),
            },
        )
        .unwrap();
    let superseded = earlier.ask().await;

    // Fail the `dir/<bob>` cache read in `see_directory_version` after `stage_receive_keys`.
    let dir_key = format!("dir/{}", pubky_id(&l.bob));
    let fault = Arc::new(FaultStore::new(
        Arc::clone(&l.store) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    fault.fail_get(dir_key.as_bytes(), 0);
    app.set_store(StoreHandle::inline(
        Arc::clone(&fault) as Arc<dyn StateStore>
    ));

    let err = app.take_peer_directory(superseded).await.unwrap_err();
    assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
    drop(app);

    // After reload on the clean store, the durable floor is 2 while the cached directory
    // still holds key 1 (stale was not written due to the failed cache read). Sending while
    // Bob's `/directory` is unreachable forces evaluation of the cached directory, which must
    // reject key 1 rather than encrypting to it.
    let mut reloaded = l.load().await;
    assert_eq!(
        reloaded
            .reader()
            .scan::<u64>("rkn/")
            .await
            .unwrap()
            .into_iter()
            .map(|(_, n)| n)
            .collect::<Vec<_>>(),
        vec![2]
    );
    l.pair().bob.dispatch().fail_next(Fault::Unreachable {
        path: "/directory".into(),
        after: 0,
    });
    let (_, delivery) = reloaded
        .send(Pair::note(&l.pair().bob, "must-not-use-key-1"))
        .await
        .unwrap();
    assert!(
        !matches!(delivery, crate::app::Delivery::Accepted { .. }),
        "cached receive key 1 must be rejected once floor 2 is durable: {delivery:?}"
    );
    assert!(
        reloaded.take_events().iter().any(|e| matches!(
            e,
            crate::app::AppEvent::UnreachableApp { identity, app_id }
                if *identity == l.bob && *app_id == shop_keys.app_id_bytes()
        )),
        "expected UnreachableApp for receive key below durable floor"
    );
}
