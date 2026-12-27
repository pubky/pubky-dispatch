//! Messages sent without holding the app (`lane.rs`): a contact whose servers are silent delays
//! only its own messages, whatever request it leaves unanswered, and what changed while a
//! request was out decides what the answer still leads to.

use std::collections::BTreeSet;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::{Either, FutureExt, select};
use pubky_dispatch_core::admission::PeerReason;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::{
    AppRecord, AppRecordBody, IDENTITY_PATH, IdentityBody, IdentityDoc, IdentityPolicy, Inbox,
};
use serde_json::{Map, json};

use super::feed_wait::{
    Latent, Setup, SlowFailing, note_to, note_to_bob, queue_to, received, snapshot, tries,
};
use super::*;
use crate::app::provider::FRESH_SERVICE_TIME_MS;
use crate::app::{
    Alarm, AppError, AppEvent, DOC_CACHE_MS, Delivery, LeaveMode, OutgoingMessage,
    PEERS_ASKED_AT_ONCE, PeerWork, Refusal, ReplyGrantOnRelease, SENDER_REREAD_MS,
    SENT_RETENTION_MS, StepAnswer, StepAsk, drive_peers,
};
use crate::error::TransportError;
use crate::store::{Fault as StoreFault, FaultStore};
use crate::testing::DISPATCH_ORIGIN as ORIGIN;
use crate::testing::{Fault, PeerDispatch};
use crate::transport::{BoxFuture, Request, Response, Transport};

mod limited;
mod turns;

/// The requests of a first message to a contact, in the order its lane makes them: its
/// `identity.json`, the delivery of the own one, its directory, and the message.
pub(super) const FIRST_MESSAGE: [&str; 4] = ["identity.json", "peers", "directory", "inbox"];

/// How many of them are answered before the message itself leaves.
const APPEND: usize = 3;

/// Another person with a Dispatch of their own.
pub(super) struct Contact {
    pub(super) pubky: [u8; 32],
    pub(super) dispatch: Arc<PeerDispatch>,
    silent: Arc<Silent>,
}

/// A Dispatch that never answers the requests to one of its routes, or can't be reached for
/// them, while one is set.
struct Silent {
    inner: Arc<dyn Transport>,
    clock: Arc<crate::clock::TestClock>,
    route: Mutex<Option<&'static str>>,
    fails: Mutex<Option<&'static str>>,
    /// It answers the next request to the route it leaves unanswered.
    answers_one: AtomicBool,
    /// It takes the requests it leaves unanswered.
    takes: AtomicBool,
    /// How long after a request its answer comes, by the clock.
    slow_ms: AtomicU64,
    /// When a request without an answer ends, by the clock, and how many did.
    limit_ms: AtomicU64,
    timed_out: AtomicUsize,
    /// Whose requests under way are counted together, if they are.
    counted: Mutex<Option<Arc<Latent>>>,
    /// The paths asked, in order.
    paths: Mutex<Vec<String>>,
}

impl Silent {
    fn new(inner: Arc<dyn Transport>, clock: &Arc<crate::clock::TestClock>) -> Self {
        Self {
            inner,
            clock: Arc::clone(clock),
            route: Mutex::default(),
            fails: Mutex::default(),
            answers_one: AtomicBool::default(),
            takes: AtomicBool::default(),
            slow_ms: AtomicU64::default(),
            limit_ms: AtomicU64::new(u64::MAX),
            timed_out: AtomicUsize::default(),
            counted: Mutex::default(),
            paths: Mutex::default(),
        }
    }
}

impl Transport for Silent {
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.inner.sleep(ms)
    }

    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        Box::pin(async move {
            let path = request.path_and_query.split('?').next().unwrap_or_default();
            let route = path.rsplit('/').next().unwrap_or_default().to_owned();
            self.paths.lock().unwrap().push(path.to_owned());
            let counted = self.counted.lock().unwrap().clone();
            let _under_way = counted.as_deref().map(Latent::one_under_way);
            let began_ms = self.clock.now_ms();
            let took_ms = || self.clock.now_ms() - began_ms;
            let mut request = Some(request);
            let mut answer = None;
            if self.takes.load(Ordering::SeqCst) {
                answer = Some(self.inner.send(request.take().unwrap()).await);
            }
            let is_silent = || *self.route.lock().unwrap() == Some(route.as_str());
            let answers = is_silent() && self.answers_one.swap(false, Ordering::SeqCst);
            while is_silent() && !answers || took_ms() < self.slow_ms.load(Ordering::SeqCst) {
                if took_ms() >= self.limit_ms.load(Ordering::SeqCst) {
                    self.timed_out.fetch_add(1, Ordering::SeqCst);
                    return Err(TransportError::Timeout);
                }
                tokio::task::yield_now().await;
            }
            if *self.fails.lock().unwrap() == Some(route.as_str()) {
                return Err(TransportError::Timeout);
            }
            match (answer, request) {
                (Some(answer), _) => answer,
                (None, Some(request)) => self.inner.send(request).await,
                (None, None) => unreachable!("it was sent, so there is an answer"),
            }
        })
    }
}

impl Contact {
    /// `name`'s Dispatch at `origin`, with one app.
    fn at(s: &Setup, name: &str, origin: &str) -> Self {
        let key = identity(name);
        let pubky = key.public();
        let clock = Arc::clone(&s.w.clock);
        let homeserver = Arc::clone(&s.w.homeserver);
        let dispatch = PeerDispatch::new(key, origin, clock, homeserver);
        dispatch
            .add_app(
                "shop",
                &AppSpec::new(&["sample-a"]),
                &["sample.note"],
                false,
            )
            .unwrap();
        let silent = Arc::new(Silent::new(dispatch.transport(), &s.w.clock));
        s.router
            .add(origin, Arc::clone(&silent) as Arc<dyn Transport>);
        Self {
            pubky,
            dispatch,
            silent,
        }
    }

    pub(super) fn new(s: &Setup, name: &str) -> Self {
        Self::at(s, name, &format!("https://{name}.example"))
    }

    /// Leave the requests for `part` of [`FIRST_MESSAGE`] unanswered from now on.
    pub(super) fn silence(&self, latent: &Latent, part: &'static str) {
        if part == FIRST_MESSAGE[0] {
            latent.silent.lock().unwrap().insert(self.pubky);
        }
        *self.silent.route.lock().unwrap() = Some(part);
    }

    /// Answer everything again.
    pub(super) fn answer(&self, latent: &Latent) {
        latent.silent.lock().unwrap().remove(&self.pubky);
        *self.silent.route.lock().unwrap() = None;
    }

    /// Refuse the next request to `route` for its timestamp, naming the time now.
    fn refuse_time(&self, s: &Setup, route: &str) {
        let at = pubky_dispatch_core::time::rfc3339(s.w.clock.now_ms());
        let current = json!({ "server_time": at });
        let refused = ErrorCode::StaleTimestamp;
        self.dispatch.fail_next(route, refused, current);
    }

    /// Publish the contact's `identity.json` in its next version, with a change of its body.
    fn next_doc(&self, change: impl FnOnce(&mut IdentityBody)) {
        let mut dispatch = self.dispatch.lock();
        change(&mut dispatch.body);
        dispatch.body.version += 1;
        dispatch.publish().unwrap();
    }

    /// How often `route` was asked, as `"METHOD route"`.
    fn asked(&self, route: &str) -> usize {
        let routes = self.dispatch.routes();
        routes.iter().filter(|asked| *asked == route).count()
    }
}

/// Show `app` another document of the contact `name` at the version it holds.
async fn contradict(s: &Setup, app: &mut App, name: &str) {
    let pubky = identity(name).public();
    let version = s.w.homeserver.identity_doc(&pubky).unwrap().version();
    let other = document(name, version, "https://two.example");
    s.w.homeserver.publish(&other).unwrap();
    app.peer_identity(&pubky, true).await.unwrap_err();
}

/// The signer renews `app`'s certificate, and the app takes the renewal.
async fn renew(s: &Setup, app: &mut App) {
    s.w.clock.advance_ms(1_000);
    let renewed = super::flows::renew_listed(&s.w, app);
    app.receive(None).await.unwrap();
    app.receive(None).await.unwrap();
    assert_eq!(app.cert().hash(), renewed.hash());
}

pub(super) async fn latent_app(s: &Setup) -> (App, Arc<Latent>) {
    s.join_latent(Arc::new(MemoryStore::new())).await
}

/// Take up the lane to `to`, and answer its first `answered` requests. Returns the next.
async fn lane_after(app: &mut App, to: &[u8; 32], answered: usize) -> (PeerWork, StepAsk) {
    let due = app.work_due();
    let work = due.iter().find(|work| work.contact() == *to);
    let work = work.expect("its lane is due").clone();
    let mut ask = app.peer_step(&work, None).await.unwrap().expect("an ask");
    for _ in 0..answered {
        let answer = ask.ask().await;
        let next = app.peer_step(&work, Some(answer)).await.unwrap();
        ask = next.expect("another ask");
    }
    (work, ask)
}

/// Queue messages for Carol and stop with the next request after `answered` replies.
async fn outgoing_lane<const MESSAGES: usize>(
    s: &Setup,
    answered: usize,
) -> (App, Contact, Vec<String>, PeerWork, StepAsk) {
    let (mut app, _) = latent_app(s).await;
    let carol = Contact::new(s, "carol");
    let ids = queue_to(s, &mut app, &[carol.pubky; MESSAGES]).await;
    app.flush_outbox_apart().await.unwrap();
    let (work, ask) = lane_after(&mut app, &carol.pubky, answered).await;
    (app, carol, ids, work, ask)
}

/// Make `ask`, a request for `part` of [`FIRST_MESSAGE`], which gets its answer once the
/// returned future is polled again. What is asked meanwhile is answered.
async fn out(
    contact: &Contact,
    latent: &Latent,
    part: &'static str,
    ask: StepAsk,
) -> BoxFuture<'static, StepAnswer> {
    contact.silence(latent, part);
    let mut out: BoxFuture<'static, StepAnswer> = Box::pin(ask.ask());
    assert!(out.as_mut().now_or_never().is_none());
    contact.answer(latent);
    out
}

/// The highest number of a receive key `app` has seen, for each app of another identity.
async fn highest_seen(app: &App) -> Vec<u64> {
    let floors = app.reader().scan::<u64>("rkn/").await.unwrap();
    floors.into_iter().map(|(_, n)| n).collect()
}

/// Make `ask` and every request that follows from it, also in the next turns.
async fn finish(app: &mut App, work: &PeerWork, ask: StepAsk) {
    let mut next = Some(ask);
    while let Some(ask) = next {
        let answer = ask.ask().await;
        next = next_ask(app, work, answer).await;
    }
}

/// The request that follows from `answer`, in the next turn if this one ends with it.
async fn next_ask(app: &mut App, work: &PeerWork, answer: StepAnswer) -> Option<StepAsk> {
    let next = app.peer_step(work, Some(answer)).await.unwrap();
    if next.is_none() && app.work_due().contains(work) {
        return app.peer_step(work, None).await.unwrap();
    }
    next
}

async fn drive(app: &mut App) {
    let app = &tokio::sync::Mutex::new(app);
    drive_peers(|turn| async move { turn.run(&mut **app.lock().await).await })
        .await
        .unwrap();
}

/// Contacts whose servers leave a request unanswered, whichever it is, hold up nothing of
/// anyone else: the app reads, writes and sends meanwhile, and nobody is asked again. Once they
/// answer, each gets its message.
#[tokio::test]
async fn test_lanes_silent_contacts_hold_up_nobody_else() {
    for part in FIRST_MESSAGE {
        let s = Setup::new(false);
        let (mut app, latent) = latent_app(&s).await;
        let silent: Vec<Contact> = (0..PEERS_ASKED_AT_ONCE + 15)
            .map(|n| Contact::new(&s, &format!("silent-{n}")))
            .collect();
        let mut ids = Vec::new();
        for contact in &silent {
            contact.silence(&latent, part);
            ids.extend(queue_to(&s, &mut app, &[contact.pubky]).await);
        }
        app.flush_outbox_apart().await.unwrap();
        assert_eq!(app.work_due().len(), PEERS_ASKED_AT_ONCE);

        let shared = &tokio::sync::Mutex::new(app);
        let start = || drive_peers(|turn| async move { turn.run(&mut *shared.lock().await).await });
        let meanwhile = async {
            while !shared.lock().await.work_due().is_empty() {
                tokio::task::yield_now().await;
            }
            let bob = s.w.bob.public();
            let mut app = shared.lock().await;
            let id = app.queue(note_to_bob(&s, "apart")).await.unwrap();
            app.flush_message_at_once(&id).await.unwrap();
            assert_eq!(app.work_due().len(), 1);
            drop(app);
            // Whichever of the two takes it up.
            start().await.unwrap();
            while s.peer.received().is_empty() {
                tokio::task::yield_now().await;
            }
            let mut app = shared.lock().await;
            let (_, sent) = app.send(note_to_bob(&s, "held")).await.unwrap();
            assert!(matches!(sent, Delivery::Accepted { .. }), "{sent:?}");
            let seq = s.note(app.app_id());
            app.know(&bob).await;
            let report = app.receive(None).await.unwrap();
            assert_eq!(received(&report.events), [seq]);
        };
        let (driving, meanwhile) = (pin!(start()), pin!(meanwhile));
        let Either::Right(((), driving)) = select(driving, meanwhile).await else {
            panic!("{part}: the contacts gave no answer")
        };
        for contact in &silent {
            contact.answer(&latent);
        }
        driving.await.unwrap();
        for (contact, id) in silent.iter().zip(&ids) {
            assert_eq!(&contact.dispatch.received(), std::slice::from_ref(id));
            assert_eq!(contact.asked("PUT peers"), 1);
            assert_eq!(contact.asked("GET directory"), 1);
            assert_eq!(s.reads_of(&contact.pubky), 1);
        }
    }
}

/// How many reply grants for `to` the own Dispatch took.
fn grants_to(s: &Setup, to: &[u8; 32]) -> usize {
    let applied = s.w.dispatch.applied();
    let grants = applied.iter().filter(|op| {
        matches!(op.body().kind, OpKind::AllowPut { pubky, reason: PeerReason::Reply } if pubky == *to)
    });
    grants.count()
}

/// A contact that leaves a request unanswered, whichever it is, has its reply grant all the
/// same: it is written before anything is asked of the contact. Nobody else waits for the
/// contact meanwhile.
#[tokio::test]
async fn test_lanes_reply_grant_waits_for_no_answer_of_the_contact() {
    for part in FIRST_MESSAGE {
        let s = Setup::new(false);
        let (mut app, latent) = latent_app(&s).await;
        let [carol, dave] = ["carol", "dave"].map(|name| Contact::new(&s, name));
        carol.silence(&latent, part);
        let ids = queue_to(&s, &mut app, &[carol.pubky, dave.pubky]).await;
        app.flush_outbox_apart().await.unwrap();
        let others_message = tokio::time::timeout(Duration::from_secs(10), async {
            while dave.dispatch.received().is_empty() {
                tokio::task::yield_now().await;
            }
        });
        let (driving, others_message) = (pin!(drive(&mut app)), pin!(others_message));
        let Either::Right((arrived, driving)) = select(driving, others_message).await else {
            panic!("{part}: the contact gave no answer")
        };
        arrived.expect("the other contact's message arrives");
        assert_eq!(grants_to(&s, &carol.pubky), 1, "{part}");
        assert!(carol.dispatch.received().is_empty());
        carol.answer(&latent);
        driving.await;
        assert_eq!(carol.dispatch.received(), ids[..1]);
        assert_eq!(grants_to(&s, &carol.pubky), 1, "{part}");
    }
}

/// The reply grant is written once for a contact that refuses its messages, however many there
/// are and however often they are tried. None is written for a message that is held, for one
/// whose protocol adds none, nor for a contact seen equivocating, which nothing is sent to. The
/// first message that adds one has it written also when an earlier one to the contact just went
/// unanswered.
#[tokio::test]
async fn test_lanes_reply_grant_is_written_once_for_a_message_that_may_go() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let contacts = ["carol", "dave", "erin", "frank"].map(|name| Contact::new(&s, name));
    let [carol, dave, erin, frank] = &contacts;
    let grants = || contacts.each_ref().map(|to| grants_to(&s, &to.pubky));
    carol.dispatch.admit_only(Some(&[]));
    *erin.silent.fails.lock().unwrap() = Some("peers");
    let to = [carol.pubky, carol.pubky, dave.pubky, frank.pubky];
    let ids = queue_to(&s, &mut app, &to).await;
    let mut asking = note_to(erin.pubky, "asking");
    asking.kind = "sample.resend".into();
    let asking = app.queue(asking).await.unwrap();
    app.hold_queued(&dave.pubky).await.unwrap();
    app.know(&frank.pubky).await;
    contradict(&s, &mut app, "frank").await;
    for _ in 0..3 {
        app.flush_outbox().await.unwrap();
    }
    assert_eq!(tries(&app, &ids[..2]).await, [3, 3]);
    let left = app.outbox_delivery(&asking).await.unwrap().unwrap();
    assert!(left.tries > 0 && left.unreached, "{left:?}");
    assert_eq!(grants(), [1, 0, 0, 0]);
    app.release_queued(&dave.pubky).await.unwrap();
    carol.dispatch.admit_only(None);
    queue_to(&s, &mut app, &[erin.pubky]).await;
    app.flush_outbox().await.unwrap();
    assert_eq!(carol.dispatch.received(), ids[..2]);
    assert_eq!(dave.dispatch.received(), ids[2..3]);
    assert_eq!(grants(), [1, 1, 1, 0]);
}

/// An app that ends right after its reply grant, before it asked the contact anything, goes on
/// from there once loaded again: the grant isn't written a second time, also when its answer
/// never came.
#[tokio::test]
async fn test_lanes_reply_grant_is_written_once_over_a_crash() {
    for lost in [false, true] {
        let s = Setup::new(false);
        let store: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
        let (mut app, _) = s.join_latent(Arc::clone(&store)).await;
        let carol = Contact::new(&s, "carol");
        let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        if lost {
            s.w.dispatch.fail_next(Fault::LoseAnswer {
                path: "/ops".into(),
            });
        }
        app.flush_outbox_apart().await.unwrap();
        let work = app.work_due().remove(0);
        let ask = app.peer_step(&work, None).await.unwrap();
        assert_eq!(ask.is_none(), lost);
        assert_eq!(grants_to(&s, &carol.pubky), 1);
        assert_eq!(s.reads_of(&carol.pubky), 0);
        drop((ask, app));
        let (mut app, _) = s.load_latent(store).await;
        app.flush_outbox().await.unwrap();
        assert_eq!(carol.dispatch.received(), ids);
        assert_eq!(grants_to(&s, &carol.pubky), 1);
    }
}

/// A reply grant removed while a request of the lane is out is written again before the message
/// goes.
#[tokio::test]
async fn test_lanes_reply_grant_removed_meanwhile_is_written_before_the_append() {
    let s = Setup::new(false);
    let (mut app, carol, ids, work, ask) = outgoing_lane::<1>(&s, APPEND - 1).await;
    assert_eq!(grants_to(&s, &carol.pubky), 1);
    app.remove_reply(&carol.pubky).await.unwrap();
    finish(&mut app, &work, ask).await;
    assert_eq!(carol.dispatch.received(), ids);
    assert_eq!(grants_to(&s, &carol.pubky), 2);
}

/// The next message of a lane looks for the reply grant itself: what the lane found for the one
/// before may have been removed since. The grant is there although the contact then refuses it.
#[tokio::test]
async fn test_lanes_reply_grant_is_looked_for_by_each_message() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    carol.dispatch.admit_only(Some(&[]));
    app.keep_peer(&carol.pubky).await.unwrap();
    let ids = queue_to(&s, &mut app, &[carol.pubky; 2]).await;
    app.flush_outbox_apart().await.unwrap();
    let (work, ask) = lane_after(&mut app, &carol.pubky, 0).await;
    app.remove_kept_peer(&carol.pubky).await.unwrap();
    assert!(app.withdraw_message("sample", &ids[0]).await.unwrap());
    assert_eq!(grants_to(&s, &carol.pubky), 0);
    finish(&mut app, &work, ask).await;
    assert_eq!(tries(&app, &ids[1..]).await, [1]);
    assert!(carol.dispatch.received().is_empty());
    assert_eq!(grants_to(&s, &carol.pubky), 1);
}

/// An own Dispatch that gives no answer is asked for one reply grant, not for one of each contact
/// written to first, and no contact is asked anything. It makes no difference whether the grant
/// left the device.
#[tokio::test]
async fn test_lanes_reply_grants_ask_a_silent_own_dispatch_once() {
    let no_answer: [fn(String) -> Fault; 2] = [
        |path| Fault::Unreachable { path, after: 0 },
        |path| Fault::Unanswered { path, after: 0 },
    ];
    for fault in no_answer {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let to = ["carol", "dave", "erin"].map(|name| Contact::new(&s, name).pubky);
        queue_to(&s, &mut app, &to).await;
        for _ in &to {
            s.w.dispatch.fail_next(fault("/ops".into()));
        }
        let before = s.router.log().len();
        app.flush_outbox().await.unwrap();
        let log = s.router.log();
        let asked = log[before..].iter().filter(|asked| asked.ends_with("/ops"));
        assert_eq!(asked.count(), 1);
        assert_eq!(to.map(|to| s.reads_of(&to)), [0; 3]);
    }
}

/// A message adds no reply grant any more once its envelope may have gone: one removed after that
/// isn't written again when the same envelope is sent once more.
#[tokio::test]
async fn test_lanes_reply_grant_is_owed_until_the_envelope_goes() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    *carol.silent.fails.lock().unwrap() = Some("inbox");
    let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
    app.flush_outbox().await.unwrap();
    assert_eq!(tries(&app, &ids).await, [1]);
    assert_eq!(grants_to(&s, &carol.pubky), 1);
    app.remove_reply(&carol.pubky).await.unwrap();
    *carol.silent.fails.lock().unwrap() = None;
    app.flush_outbox().await.unwrap();
    assert_eq!(carol.dispatch.received(), ids);
    assert_eq!(grants_to(&s, &carol.pubky), 1);
}

/// A message taken back while a request of its lane is out isn't sent, whatever the answer. The
/// lane goes on with the next one.
#[tokio::test]
async fn test_lanes_message_taken_back_meanwhile_isnt_sent() {
    for answered in 0..APPEND {
        let s = Setup::new(false);
        let (mut app, carol, ids, work, ask) = outgoing_lane::<2>(&s, answered).await;
        assert!(app.withdraw_message("sample", &ids[0]).await.unwrap());
        finish(&mut app, &work, ask).await;
        assert_eq!(carol.dispatch.received(), ids[1..], "{answered}");
        assert_eq!(app.outbox_delivery(&ids[0]).await.unwrap(), None);
        assert!(app.work_due().is_empty());
    }
}

/// A contact held while a request of its lane is out gets nothing more: no request and no
/// message. The try under way counts, the next message has none. Both go once the hold ends.
#[tokio::test]
async fn test_lanes_contact_held_meanwhile_gets_nothing() {
    for answered in 0..APPEND {
        let s = Setup::new(false);
        let (mut app, carol, ids, work, ask) = outgoing_lane::<2>(&s, answered).await;
        app.hold_queued(&carol.pubky).await.unwrap();
        let answer = ask.ask().await;
        let requests = s.router.log().len();
        let next = app.peer_step(&work, Some(answer)).await.unwrap();
        assert!(next.is_none(), "{answered}");
        assert_eq!(s.router.log().len(), requests);
        assert!(carol.dispatch.received().is_empty());
        assert_eq!(tries(&app, &ids).await, [1, 0]);
        app.release_queued(&carol.pubky).await.unwrap();
        assert_eq!(app.flush_outbox().await.unwrap().done, ids);
        assert_eq!(carol.dispatch.received(), ids);
    }
}

/// An answer to a request of a lane that was dropped, or of the app before it was loaded again,
/// changes nothing. The message is due again, and goes as it was signed: once more, if the
/// answer lost was its acceptance.
#[tokio::test]
async fn test_lanes_answer_of_another_lane_changes_nothing() {
    for answered in 0..FIRST_MESSAGE.len() {
        let s = Setup::new(false);
        let store = Arc::new(MemoryStore::new());
        let (mut app, _) = s
            .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
            .await;
        let carol = Contact::new(&s, "carol");
        let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        app.flush_outbox_apart().await.unwrap();
        // The first step of all writes the reply grant, and no other changes anything.
        drop(lane_after(&mut app, &carol.pubky, 0).await);
        let before = snapshot(&app, &store);
        let (_, dropped) = lane_after(&mut app, &carol.pubky, 0).await;
        assert!(app.work_due().is_empty(), "it is being asked");
        drop(dropped);
        assert_eq!(snapshot(&app, &store).0, before.0);
        let (work, ask) = lane_after(&mut app, &carol.pubky, answered).await;
        let answer = ask.ask().await;
        drop(app);

        let (mut app, _) = s
            .load_latent(Arc::clone(&store) as Arc<dyn StateStore>)
            .await;
        assert!(app.work_due().is_empty(), "nothing is due before a flush");
        app.flush_outbox_apart().await.unwrap();
        let (own_work, own) = lane_after(&mut app, &carol.pubky, 0).await;
        let before = snapshot(&app, &store);
        assert!(app.peer_step(&work, Some(answer)).await.unwrap().is_none());
        assert_eq!(snapshot(&app, &store), before);
        finish(&mut app, &own_work, own).await;
        assert_eq!(carol.dispatch.received(), ids, "{answered}");
        let sent = 1 + usize::from(answered == APPEND);
        assert_eq!(carol.asked("POST inbox"), sent, "{answered}");
    }
}

/// A contact that moves while its old Dispatch is being asked: what that one answers counts for
/// nothing, and the message goes to the new one with all it needs.
#[tokio::test]
async fn test_lanes_contact_that_moved_meanwhile_is_asked_at_its_new_dispatch() {
    for (answered, read_meanwhile) in [(1, false), (1, true), (2, false), (2, true)] {
        let s = Setup::new(false);
        let (mut app, old, ids, work, ask) = outgoing_lane::<1>(&s, answered).await;
        let new = Contact::at(&s, "carol", "https://new.example");
        app.know(&new.pubky).await;
        if read_meanwhile {
            // What the new one answered meanwhile stands too.
            app.directory_of(&new.pubky, None).await.unwrap();
        }
        finish(&mut app, &work, ask).await;
        assert_eq!(new.dispatch.received(), ids, "{answered}");
        let mut asked = new.dispatch.routes();
        asked.sort_unstable();
        assert_eq!(asked, ["GET directory", "POST inbox", "PUT peers"]);
        assert!(old.dispatch.received().is_empty());
        assert_eq!(old.asked("PUT peers"), 1);
        assert_eq!(old.asked("GET directory"), answered - 1);
    }
}

/// A Dispatch that says it doesn't host the contact has the contact's `identity.json` read
/// again: a message for one that moved goes to the new address in the same lane.
#[tokio::test]
async fn test_lanes_contact_no_longer_hosted_is_looked_up_again() {
    for (answered, part) in FIRST_MESSAGE.into_iter().enumerate().skip(1) {
        let s = Setup::new(false);
        let (mut app, old, ids, work, ask) = outgoing_lane::<1>(&s, answered).await;
        let gone = pubky_dispatch_core::http::not_hosted_current();
        old.dispatch.fail_next(part, ErrorCode::NotFound, gone);
        let new = Contact::at(&s, "carol", "https://new.example");
        finish(&mut app, &work, ask).await;
        assert_eq!(new.dispatch.received(), ids, "{part}");
        assert!(old.dispatch.received().is_empty(), "{part}");
        assert_eq!(old.dispatch.routes().len(), answered, "{part}");
        assert!(app.outbox_delivery(&ids[0]).await.unwrap().is_none());
    }
}

/// A Dispatch that says the contact moved, or whose answer doesn't verify, has the contact's
/// `identity.json` read again, and the message goes to the one named there now. As long as it names
/// the same one, that isn't asked again before the next flush, also if the document changed in
/// something else, or the app took a renewed certificate during the read.
#[tokio::test]
async fn test_lanes_dispatch_still_named_is_not_asked_again() {
    for moved in [true, false] {
        for case in ["new service", "newer document", "certificate renewed"] {
            let s = Setup::new(false);
            let (mut app, _) = latent_app(&s).await;
            let old = Contact::new(&s, "carol");
            let ids = queue_to(&s, &mut app, &[old.pubky]).await;
            app.flush_outbox_apart().await.unwrap();
            let (work, ask) = lane_after(&mut app, &old.pubky, APPEND).await;
            if moved {
                old.dispatch
                    .fail_next("inbox", ErrorCode::Moved, json!(null));
            } else {
                old.dispatch.sign_with(Some([7; 32]));
            }
            let answer = ask.ask().await;
            old.dispatch.sign_with(None);
            let next = next_ask(&mut app, &work, answer).await;
            let ask = next.expect("the contact is looked up");
            let new = || Contact::at(&s, "carol", "https://new.example");
            let mut at_new = None;
            match case {
                "new service" => at_new = Some(new()),
                "newer document" => old.next_doc(|_| {}),
                _ => renew(&s, &mut app).await,
            }
            finish(&mut app, &work, ask).await;
            assert_eq!(old.asked("POST inbox"), 1, "{case}, moved: {moved}");
            let at_new = if let Some(at_new) = at_new {
                at_new
            } else {
                let left = app.delivery(&ids[0]).await.unwrap();
                assert!(
                    matches!(left, Some(Delivery::Queued { tries: 1, .. })),
                    "{case}, moved: {moved}: {left:?}"
                );
                let at_new = new();
                s.w.clock.advance_ms(DOC_CACHE_MS);
                app.flush_outbox().await.unwrap();
                at_new
            };
            assert_eq!(at_new.dispatch.received(), ids, "{case}, moved: {moved}");
        }
    }
}

/// A look-up of `contact` by the host, whose answer from the Homeserver is there but comes only
/// once somebody waits for it.
async fn look_up_under_way(
    app: &mut App,
    contact: &Contact,
    latent: &Latent,
) -> BoxFuture<'static, crate::app::PeerAnswer> {
    let begun = app.begin_identity_lookup(&contact.pubky, true).await;
    let ask = begun.unwrap().ask.unwrap();
    contact.silence(latent, FIRST_MESSAGE[0]);
    let mut under_way: BoxFuture<'static, _> = Box::pin(ask.ask());
    assert!(under_way.as_mut().now_or_never().is_none());
    contact.answer(latent);
    under_way
}

/// A contact whose Dispatch never hosts it again reaches the last refusal of a message: each try
/// counts whose reads show the same document, also where a look-up is under way at every one.
#[tokio::test]
async fn test_lanes_not_hosted_for_good_ends_a_message_whatever_is_looked_up() {
    for looks_up in [false, true] {
        let s = Setup::new(false);
        let (mut app, latent) = latent_app(&s).await;
        let carol = Contact::new(&s, "carol");
        let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        for left in (0..crate::app::UNDELIVERABLE_TRIES).rev() {
            app.flush_outbox_apart().await.unwrap();
            let due = app.work_due();
            let work = due.iter().find(|work| work.contact() == carol.pubky);
            let work = work.expect("its lane is due").clone();
            let gone = pubky_dispatch_core::http::not_hosted_current();
            carol.dispatch.fail_next("peers", ErrorCode::NotFound, gone);
            let (mut next, mut look_up) = (app.peer_step(&work, None).await.unwrap(), None);
            while let Some(ask) = next {
                if looks_up && look_up.is_none() {
                    look_up = Some(look_up_under_way(&mut app, &carol, &latent).await);
                }
                let answer = ask.ask().await;
                next = next_ask(&mut app, &work, answer).await;
            }
            let delivery = app.delivery(&ids[0]).await.unwrap();
            assert_eq!(delivery.is_some(), left > 0, "{looks_up}: {delivery:?}");
            s.w.clock
                .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
        }
        assert!(carol.dispatch.received().is_empty());
    }
}

/// The `404` of a Dispatch that doesn't host the contact counts only with a read of the
/// contact's `identity.json` after it that brings the one it was for, to the app it was for. At
/// what would be the last refusal of a message, the contact is there again under the next
/// generation, also where a look-up already under way still shows the earlier one or is the only
/// one that shows the next, the app takes a renewed certificate meanwhile, the read or the look-up
/// under way failed, the read brought an earlier document, or another message had it made just
/// before: none of them ends the message.
#[tokio::test]
async fn test_lanes_not_hosted_counts_only_once_the_contact_is_looked_up_again() {
    for case in [
        "next generation",
        "next generation after a look-up under way",
        "next generation and an earlier clock after a look-up under way",
        "next generation by a look-up under way",
        "certificate renewed",
        "read failed",
        "read failed that was under way",
        "read brought an earlier one",
        "read just before",
    ] {
        let s = Setup::new(false);
        let (mut app, latent) = latent_app(&s).await;
        let carol = Contact::new(&s, "carol");
        let earlier = s.w.homeserver.file(carol.pubky, IDENTITY_PATH).unwrap();
        carol.next_doc(|body| body.generation += 1);
        let gone = || {
            let gone = pubky_dispatch_core::http::not_hosted_current();
            carol.dispatch.fail_next("peers", ErrorCode::NotFound, gone);
        };
        let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        for _ in 1..crate::app::UNDELIVERABLE_TRIES {
            gone();
            assert_eq!(app.flush_outbox().await.unwrap().queued, ids, "{case}");
            s.w.clock
                .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
        }
        if case == "read just before" {
            let other = queue_to(&s, &mut app, &[carol.pubky]).await;
            gone();
            app.flush_message(&other[0]).await.unwrap();
            assert!(app.withdraw_message("sample", &other[0]).await.unwrap());
        }
        app.flush_message_apart(&ids[0]).await.unwrap();
        let answered = usize::from(case != "read just before");
        let (work, mut ask) = lane_after(&mut app, &carol.pubky, answered).await;
        gone();
        let published = s.w.homeserver.file(carol.pubky, IDENTITY_PATH).unwrap();
        let next_generation = || carol.next_doc(|body| body.generation += 1);
        let mut look_up = None;
        match case {
            "next generation" => next_generation(),
            "next generation after a look-up under way"
            | "next generation and an earlier clock after a look-up under way" => {
                look_up = Some(look_up_under_way(&mut app, &carol, &latent).await);
                if case.contains("clock") {
                    s.w.clock.set_ms(s.w.clock.now_ms() - 1);
                }
                next_generation();
            }
            "next generation by a look-up under way" => {
                next_generation();
                look_up = Some(look_up_under_way(&mut app, &carol, &latent).await);
                s.w.homeserver.put(carol.pubky, IDENTITY_PATH, earlier);
            }
            "certificate renewed" => {
                let refused = ask.ask().await;
                let next = next_ask(&mut app, &work, refused).await;
                ask = next.expect("the contact is looked up");
                renew(&s, &mut app).await;
            }
            "read failed" => s.w.homeserver.remove(carol.pubky, IDENTITY_PATH),
            "read failed that was under way" => {
                s.w.homeserver.remove(carol.pubky, IDENTITY_PATH);
                look_up = Some(look_up_under_way(&mut app, &carol, &latent).await);
                let same = published.clone();
                s.w.homeserver.put(carol.pubky, IDENTITY_PATH, same);
            }
            "read brought an earlier one" => {
                s.w.homeserver.put(carol.pubky, IDENTITY_PATH, earlier);
            }
            _ => {}
        }
        finish(&mut app, &work, ask).await;
        drop(look_up);
        if !case.starts_with("read") {
            assert_eq!(carol.dispatch.received(), ids, "{case}");
            continue;
        }
        let delivery = app.delivery(&ids[0]).await.unwrap();
        assert!(
            matches!(delivery, Some(Delivery::Queued { .. })),
            "{case}: {delivery:?}"
        );
        if case == "read brought an earlier one" {
            // That a read confirmed the tries before says nothing about this one, nor the next.
            s.w.clock.advance_ms(SENDER_REREAD_MS);
            gone();
            assert_eq!(app.flush_outbox().await.unwrap().queued, ids, "{case}");
        }
        // The next refusal counts, as the read after it shows no change.
        s.w.homeserver.put(carol.pubky, IDENTITY_PATH, published);
        s.w.clock.advance_ms(SENDER_REREAD_MS);
        gone();
        assert_eq!(app.flush_outbox().await.unwrap().undelivered, ids, "{case}");
    }
}

/// A message sent to a contact being asked goes in the same lane, after the one before it, and
/// needs no request of its own for what the lane has.
#[tokio::test]
async fn test_lanes_message_queued_meanwhile_goes_after_the_first() {
    for answered in 0..FIRST_MESSAGE.len() {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let carol = Contact::new(&s, "carol");
        let mut ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        app.flush_message_apart(&ids[0]).await.unwrap();
        let (work, ask) = lane_after(&mut app, &carol.pubky, answered).await;
        ids.extend(queue_to(&s, &mut app, &[carol.pubky]).await);
        app.flush_message_apart(&ids[1]).await.unwrap();
        assert!(app.work_due().is_empty(), "one lane for each contact");
        let held = app.flush_message(&ids[1]).await.unwrap();
        assert!(
            matches!(held, Some(Delivery::Queued { tries: 0, .. })),
            "{held:?}"
        );
        finish(&mut app, &work, ask).await;
        assert_eq!(carol.dispatch.received(), ids, "{answered}");
        assert_eq!(s.reads_of(&carol.pubky), 1);
        assert_eq!(carol.asked("PUT peers"), 1);
        assert_eq!(carol.asked("GET directory"), 1);
    }
}

/// A message sent by itself takes no other along, neither to the same contact nor to anybody
/// else.
#[tokio::test]
async fn test_lanes_message_sent_by_itself_goes_alone() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let [carol, dave] = ["carol", "dave"].map(|name| Contact::new(&s, name));
    let to = [carol.pubky, dave.pubky, carol.pubky, carol.pubky];
    let mut ids = queue_to(&s, &mut app, &to).await;
    let sent = app.flush_message(&ids[2]).await.unwrap();
    assert!(matches!(sent, Some(Delivery::Accepted { .. })), "{sent:?}");
    assert_eq!(carol.dispatch.received(), [ids.remove(2)]);
    assert_eq!(tries(&app, &ids).await, [0, 0, 0]);
    assert!(app.work_due().is_empty());
}

/// A call that sends ends with its own message, accepted or not: what else is due to the same
/// contact, noted before the call or during it, goes afterwards.
#[tokio::test]
async fn test_lanes_call_waits_for_its_own_message_alone() {
    for down in [false, true] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let carol = Contact::new(&s, "carol");
        let ids = queue_to(&s, &mut app, &[carol.pubky; 2]).await;
        app.flush_outbox_apart().await.unwrap();
        carol.dispatch.set_down(down);
        let (new, delivery) = app.send(note_to(carol.pubky, "new")).await.unwrap();
        assert_eq!(matches!(delivery, Delivery::Accepted { .. }), !down);
        assert_eq!(carol.dispatch.received().len(), usize::from(!down));
        assert_eq!(tries(&app, &ids).await, [0, 0]);
        assert_eq!(app.messages_to_send(), ids.iter().cloned().collect());
        assert_eq!(app.work_due().len(), 1);
        carol.dispatch.set_down(false);
        drive(&mut app).await;
        app.flush_outbox().await.unwrap();
        let mut received = ids;
        received.insert(if down { 2 } else { 0 }, new);
        assert_eq!(carol.dispatch.received(), received);
    }
}

/// The contact of a message a call sends at once needs no free place, but takes one: a flush has
/// that many fewer contacts asked meanwhile. One of a message sent by itself waits for its turn.
#[tokio::test]
async fn test_lanes_contact_of_a_message_sent_at_once_takes_a_place() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let to: Vec<_> = (0..PEERS_ASKED_AT_ONCE + 2)
        .map(|n| Contact::new(&s, &format!("contact-{n}")).pubky)
        .collect();
    let ids = queue_to(&s, &mut app, &to).await;
    app.flush_message_at_once(&ids[0]).await.unwrap();
    let mut open = vec![lane_after(&mut app, &to[0], 0).await];
    for id in &ids[1..] {
        app.flush_message_apart(id).await.unwrap();
    }
    for contact in &to[1..PEERS_ASKED_AT_ONCE] {
        open.push(lane_after(&mut app, contact, 0).await);
    }
    assert!(app.work_due().is_empty());

    let last = PEERS_ASKED_AT_ONCE + 1;
    app.flush_message_at_once(&ids[last]).await.unwrap();
    let due = app.work_due();
    assert_eq!(
        due.iter().map(PeerWork::contact).collect::<Vec<_>>(),
        [to[last]]
    );
    open.push(lane_after(&mut app, &to[last], 0).await);
    open.pop();
    open.pop();
    assert_eq!(app.work_due().len(), 1);
}

/// While a lane works through what a flush noted, a message sent by itself goes right after the
/// one being tried, whether it is new or was due there already. Two of them go in the order of
/// the calls.
#[tokio::test]
async fn test_lanes_message_sent_by_itself_goes_next() {
    for answered in 0..FIRST_MESSAGE.len() {
        let s = Setup::new(false);
        let (mut app, carol, ids, work, ask) = outgoing_lane::<5>(&s, answered).await;
        let new = queue_to(&s, &mut app, &[carol.pubky]).await;
        app.flush_message_apart(&new[0]).await.unwrap();
        app.flush_message_apart(&ids[3]).await.unwrap();
        finish(&mut app, &work, ask).await;
        let went = [&ids[0], &new[0], &ids[3], &ids[1], &ids[2], &ids[4]];
        assert_eq!(carol.dispatch.received(), went.map(String::clone));
    }
}

/// A message that its protocol held back in a step goes first again, before one that a call sent
/// after it. Noted like any other, it goes after that. Of two, the one noted last goes first.
#[tokio::test]
async fn test_lanes_message_held_back_goes_first_again() {
    for first in [true, false] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let carol = Contact::new(&s, "carol");
        let mut ids = queue_to(&s, &mut app, &[carol.pubky; 2]).await;
        for id in &ids {
            app.flush_message_apart(id).await.unwrap();
        }
        let work = app.work_due().remove(0);
        s.protocol.holds_back.store(true, Ordering::SeqCst);
        let ask = app.peer_step(&work, None).await.unwrap();
        s.protocol.holds_back.store(false, Ordering::SeqCst);
        assert_eq!(app.messages_to_send(), [ids[1].clone()].into());
        if first {
            app.flush_message_first(&ids[0]).await.unwrap();
        } else {
            app.flush_message_apart(&ids[0]).await.unwrap();
        }
        finish(&mut app, &work, ask.expect("the other is due")).await;
        if !first {
            ids.reverse();
        }
        assert_eq!(carol.dispatch.received(), ids);

        let more = queue_to(&s, &mut app, &[carol.pubky; 2]).await;
        app.flush_outbox_apart().await.unwrap();
        s.protocol.holds_back.store(true, Ordering::SeqCst);
        assert!(app.peer_step(&work, None).await.unwrap().is_none());
        s.protocol.holds_back.store(false, Ordering::SeqCst);
        for id in more.iter().rev() {
            app.flush_message_first(id).await.unwrap();
        }
        drive(&mut app).await;
        assert_eq!(carol.dispatch.received()[2..], more);
    }
}

/// A flush sends the first deliveries before the re-sends, the oldest first.
#[tokio::test]
async fn test_lanes_flush_sends_first_deliveries_before_re_sends() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    let sent = queue_to(&s, &mut app, &[carol.pubky; 2]).await;
    app.flush_outbox().await.unwrap();
    for id in &sent {
        s.w.clock.advance_ms(1);
        app.queue_again(id).await.unwrap();
    }
    let new = queue_to(&s, &mut app, &[carol.pubky; 2]).await;
    app.flush_outbox().await.unwrap();
    let went = [&sent[..], &new[..], &sent[..]].concat();
    assert_eq!(carol.dispatch.received(), went);
}

/// The app in `store`, which can refuse writes as too large.
async fn faulty_app(s: &Setup) -> (App, Arc<FaultStore>) {
    let inner = Arc::new(MemoryStore::new());
    let store = Arc::new(FaultStore::new(inner, StoreFault::None));
    let (app, _) = s
        .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    (app, store)
}

/// What the store can't take of the answer to the own `identity.json` or of a directory isn't
/// noted, and the message that asked for it stays queued: only its own size gives a message up.
#[tokio::test]
async fn test_lanes_answer_too_large_for_the_store_leaves_the_message_queued() {
    for (prefix, asked) in [("peer/", "PUT peers"), ("dir/", "GET directory")] {
        let s = Setup::new(false);
        let (mut app, store) = faulty_app(&s).await;
        let carol = Contact::new(&s, "carol");
        let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        store.refuse_puts_as_too_large(Some(prefix.as_bytes()));
        app.flush_outbox().await.unwrap();
        assert_eq!(carol.asked(asked), 1);
        let queued = app.delivery(&ids[0]).await.unwrap();
        assert!(
            matches!(queued, Some(Delivery::Queued { tries: 1, .. })),
            "{prefix}: {queued:?}"
        );
        store.refuse_puts_as_too_large(None);
        app.flush_outbox().await.unwrap();
        assert_eq!(carol.dispatch.received(), ids);
    }
}

/// A directory the store can't take once `409 stale_key` brought it up to date is read again,
/// and the message goes in the same try. The newer receive key counts all the same: an older one
/// is refused from then on.
#[tokio::test]
async fn test_lanes_stale_key_answer_too_large_for_the_store_reads_the_directory_again() {
    let s = Setup::new(false);
    let (mut app, store) = faulty_app(&s).await;
    let carol = Contact::new(&s, "carol");
    let mut ids = queue_to(&s, &mut app, &[carol.pubky]).await;
    app.flush_outbox().await.unwrap();
    let held = app.cached_directory(&carol.pubky).await.unwrap().unwrap();
    let size = crate::app::state::encode(&held).unwrap().len();
    store.refuse_puts_as_too_large_over(Some(b"dir/"), size / 2);
    carol.dispatch.rotate(0).unwrap();
    ids.extend(queue_to(&s, &mut app, &[carol.pubky]).await);
    app.flush_outbox_apart().await.unwrap();
    let (work, ask) = lane_after(&mut app, &carol.pubky, 1).await;
    assert_eq!(carol.asked("GET directory"), 1);
    assert_eq!(highest_seen(&app).await, [1]);
    finish(&mut app, &work, ask).await;
    assert_eq!(carol.dispatch.received(), ids);
    assert_eq!(carol.asked("GET directory"), 2);
}

/// A directory that itself names the generation after a provider loss is read again there. The
/// messages the lost Dispatch accepted since the read before that one go again, those of the
/// time up to now included.
#[tokio::test]
async fn test_lanes_directory_that_names_a_provider_loss_leaves_no_message_behind() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    let mut ids = Vec::new();
    for _ in 0..2 {
        ids.extend(queue_to(&s, &mut app, &[carol.pubky]).await);
        app.flush_outbox().await.unwrap();
        s.w.clock.advance_ms(1_000);
    }
    assert_eq!(carol.asked("GET directory"), 1);
    app.mark_directory_stale(&carol.pubky).await.unwrap();
    let service = carol.dispatch.lock().service.to_bytes();
    carol.dispatch.recover_in_place(service).unwrap();
    carol.dispatch.set_staged(false);
    app.take_events();
    ids.extend(queue_to(&s, &mut app, &[carol.pubky]).await);
    app.flush_outbox().await.unwrap();
    assert_eq!(carol.asked("GET directory"), 3);
    let events = app.take_events();
    let again = events.iter().find_map(|event| match event {
        AppEvent::ResendAfterLoss { messages, .. } => Some(*messages),
        _ => None,
    });
    assert_eq!(again, Some(2), "{events:?}");
    let arrived = |id: &&String| carol.dispatch.received().iter().filter(|r| r == id).count();
    assert_eq!(
        ids.iter().map(|id| arrived(&id)).collect::<Vec<_>>(),
        [2, 2, 1]
    );
}

/// `contact`'s directory as its Dispatch shows it now, asked for by itself and not taken yet.
async fn directory_of(app: &mut App, contact: &Contact) -> crate::app::PeerAnswer {
    let ask = app.ask_peer_directory(&contact.pubky).await.unwrap();
    ask.ask().await
}

/// A directory with another document of the contact at the version held is taken once another
/// read of the directory is held: it still shows that the identity equivocated (Dispatch spec
/// 4.3). So it does whether a send read it or it was asked for by itself.
#[tokio::test]
async fn test_lanes_late_directory_answer_shows_an_equivocation() {
    for by_itself in [true, false] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let carol = Contact::new(&s, "carol");
        app.know(&carol.pubky).await;
        let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        let other_document = |other| {
            let mut dispatch = carol.dispatch.lock();
            dispatch.body.policy.connect_requests.push = other;
        };
        let (mut asked, mut lane) = (None, None);
        if by_itself {
            other_document(true);
            asked = Some(directory_of(&mut app, &carol).await);
        } else {
            app.flush_outbox_apart().await.unwrap();
            let (work, ask) = lane_after(&mut app, &carol.pubky, 1).await;
            other_document(true);
            lane = Some((work, ask.ask().await));
        }
        other_document(false);
        s.w.clock.advance_ms(1);
        app.directory_of(&carol.pubky, None).await.unwrap();
        assert_eq!(carol.asked("GET directory"), 2);
        assert!(!app.has_equivocated(&carol.pubky).await.unwrap());

        if let Some(answer) = asked {
            app.take_peer_directory(answer).await.unwrap();
        }
        if let Some((work, answer)) = lane {
            assert!(app.peer_step(&work, Some(answer)).await.unwrap().is_none());
        }
        let events = app.take_events();
        let alarm = |e: &_| matches!(e, AppEvent::PeerEquivocation { identity, .. } if *identity == carol.pubky);
        assert!(events.iter().any(alarm), "{by_itself}: {events:?}");
        app.flush_outbox().await.unwrap();
        assert!(carol.dispatch.received().is_empty());
        let queued = app.delivery(&ids[0]).await.unwrap();
        assert!(
            matches!(queued, Some(Delivery::Queued { .. })),
            "{queued:?}"
        );
    }
}

/// A directory asked for before an append's answer showed a newer one is taken after it. An
/// older one isn't kept: the next send reads the newer one (Dispatch spec 8.1), here to find that
/// the app takes no such message any more, which no answer to an append says. The newer one itself
/// is kept. Who asks once the app knows of the newer one gets no answer to the earlier ask.
#[tokio::test]
async fn test_lanes_directory_answer_older_than_one_shown_since_is_not_kept() {
    for older in [true, false] {
        let s = Setup::new(false);
        let (mut app, latent) = latent_app(&s).await;
        let carol = Contact::new(&s, "carol");
        let mut ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        app.flush_outbox().await.unwrap();
        let ask = app.ask_peer_directory(&carol.pubky).await.unwrap();
        carol.silence(&latent, "directory");
        let mut out = ask.clone().ask().boxed();
        assert!((&mut out).now_or_never().is_none());
        carol.answer(&latent);
        let mut answer = None;
        if older {
            answer = Some((&mut out).await);
        }
        let version = {
            let now = s.w.clock.now_ms();
            let mut dispatch = carol.dispatch.lock();
            let shop = &mut dispatch.apps[0];
            let body = AppRecordBody::new(&shop.cert, Vec::new(), now);
            let record = AppRecord::sign(&shop.keys, body).unwrap();
            shop.record = record.signed().clone();
            dispatch.directory_version += 1;
            dispatch.directory_version
        };
        ids.extend(queue_to(&s, &mut app, &[carol.pubky]).await);
        app.flush_outbox().await.unwrap();
        assert_eq!(carol.dispatch.received(), ids);
        assert!(app.ask_peer_directory(&carol.pubky).await.unwrap() != ask);
        if !older {
            answer = Some(out.await);
        }
        assert_eq!(carol.asked("GET directory"), 2);

        app.take_peer_directory(answer.unwrap()).await.unwrap();
        let held = app.cached_directory(&carol.pubky).await.unwrap().unwrap();
        assert_eq!(held.stale, older);
        let last = queue_to(&s, &mut app, &[carol.pubky]).await;
        app.flush_outbox().await.unwrap();
        assert_eq!(carol.dispatch.received(), ids);
        assert_eq!(tries(&app, &last).await, [1]);
        assert_eq!(carol.asked("GET directory"), 3);
        let held = app.cached_directory(&carol.pubky).await.unwrap().unwrap();
        assert_eq!((held.directory_version, held.stale), (version, false));
    }
}

/// An answer that isn't kept takes nothing from a read asked for later. So a send and an ask that
/// read the directory by turns, the earlier read dropped each time, end with a directory, and
/// the message goes.
#[tokio::test]
async fn test_lanes_directory_answer_not_kept_drops_no_later_read() {
    for send_first in [true, false] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let carol = Contact::new(&s, "carol");
        app.know(&carol.pubky).await;
        let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        let mut dropped = None;
        if !send_first {
            dropped = Some(directory_of(&mut app, &carol).await);
            app.forget_directory(&carol.pubky).await.unwrap();
        }
        app.flush_outbox_apart().await.unwrap();
        let (work, ask) = lane_after(&mut app, &carol.pubky, 1).await;
        let read = ask.ask().await;
        match dropped {
            Some(answer) => app.take_peer_directory(answer).await.unwrap(),
            None => app.forget_directory(&carol.pubky).await.unwrap(),
        }
        assert_eq!(app.cached_directory(&carol.pubky).await.unwrap(), None);
        let asked = directory_of(&mut app, &carol).await;
        let next = app.peer_step(&work, Some(read)).await.unwrap();
        let mut next = next.expect("the send goes on");
        let held = app.cached_directory(&carol.pubky).await.unwrap();
        assert_eq!(held.is_none(), send_first);
        if send_first {
            // The send reads it again, and the answer to the ask comes first.
            let read = next.ask().await;
            app.take_peer_directory(asked).await.unwrap();
            let held = app.cached_directory(&carol.pubky).await.unwrap();
            assert!(held.is_some_and(|held| !held.stale));
            next = app.peer_step(&work, Some(read)).await.unwrap().unwrap();
        } else {
            app.take_peer_directory(asked).await.unwrap();
        }
        finish(&mut app, &work, next).await;
        assert_eq!(carol.dispatch.received(), ids, "{send_first}");
        assert_eq!(carol.asked("GET directory"), 3, "{send_first}");
        assert_eq!(carol.asked("POST inbox"), 1, "{send_first}");
    }
}

/// A later read whose answer turns out to be older than what an earlier one showed isn't kept:
/// its receive key was replaced since. The next send reads the directory again and reaches the
/// app.
#[tokio::test]
async fn test_lanes_later_read_older_than_a_directory_shown_is_not_kept() {
    let s = Setup::new(false);
    let (mut app, latent) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    app.know(&carol.pubky).await;
    let ask = app.ask_peer_directory(&carol.pubky).await.unwrap();
    carol.silence(&latent, "directory");
    let mut slow = ask.ask().boxed();
    assert!((&mut slow).now_or_never().is_none());
    carol.answer(&latent);
    app.forget_directory(&carol.pubky).await.unwrap();
    let later = directory_of(&mut app, &carol).await;
    carol.dispatch.rotate(0).unwrap();
    app.take_peer_directory(slow.await).await.unwrap();
    app.take_peer_directory(later).await.unwrap();
    assert_eq!(app.cached_directory(&carol.pubky).await.unwrap(), None);
    assert_eq!(highest_seen(&app).await, [1]);
    let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
    app.flush_outbox().await.unwrap();
    assert_eq!(carol.dispatch.received(), ids);
    assert_eq!(carol.asked("GET directory"), 3);
}

/// What an answer says of the own `identity.json` its Dispatch holds counts, though the
/// directory isn't kept: a Dispatch that went back to none is given it before the next message
/// (Dispatch spec 6.1).
#[tokio::test]
async fn test_lanes_directory_answer_not_kept_shows_the_own_document_is_missing() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    let mut ids = queue_to(&s, &mut app, &[carol.pubky]).await;
    app.flush_outbox().await.unwrap();
    let earlier = directory_of(&mut app, &carol).await;
    carol.dispatch.lock().peers.clear();
    let later = directory_of(&mut app, &carol).await;
    app.take_peer_directory(earlier).await.unwrap();
    let kept = app.cached_directory(&carol.pubky).await.unwrap();
    app.take_peer_directory(later).await.unwrap();
    assert_eq!(app.cached_directory(&carol.pubky).await.unwrap(), kept);
    ids.extend(queue_to(&s, &mut app, &[carol.pubky]).await);
    app.flush_outbox().await.unwrap();
    assert_eq!(carol.dispatch.received(), ids);
    assert_eq!(carol.asked("PUT peers"), 2);
    assert_eq!(carol.asked("POST inbox"), 2, "none is refused for it");
}

/// The answer to an earlier ask doesn't replace the directory a send read since. One that shows
/// a newer directory than that, as its Dispatch took longer to answer, has it read again
/// before the next send.
#[tokio::test]
async fn test_lanes_late_directory_answer_replaces_no_later_read() {
    for shows_newer in [false, true] {
        let s = Setup::new(false);
        let (mut app, latent) = latent_app(&s).await;
        let carol = Contact::new(&s, "carol");
        app.know(&carol.pubky).await;
        let ask = app.ask_peer_directory(&carol.pubky).await.unwrap();
        carol.silence(&latent, "directory");
        let mut late = ask.ask().boxed();
        assert!((&mut late).now_or_never().is_none());
        carol.answer(&latent);
        let mut answer = None;
        if !shows_newer {
            answer = Some((&mut late).await);
            carol.dispatch.rotate(0).unwrap();
        }
        let mut ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        app.flush_outbox().await.unwrap();
        let held = app.cached_directory(&carol.pubky).await.unwrap().unwrap();
        if shows_newer {
            carol.dispatch.rotate(0).unwrap();
            answer = Some(late.await);
        }
        app.take_peer_directory(answer.unwrap()).await.unwrap();
        let after = app.cached_directory(&carol.pubky).await.unwrap().unwrap();
        assert_eq!(after.stale, shows_newer);
        assert_eq!((after.apps, after.read_ms), (held.apps, held.read_ms));
        ids.extend(queue_to(&s, &mut app, &[carol.pubky]).await);
        app.flush_outbox().await.unwrap();
        assert_eq!(carol.dispatch.received(), ids);
        let reads = 2 + usize::from(shows_newer);
        assert_eq!(carol.asked("GET directory"), reads, "{shows_newer}");
        assert_eq!(carol.asked("POST inbox"), 2, "{shows_newer}");
    }
}

/// The number of a receive key counts as seen once a directory shows it, though no message went
/// by that directory: from then on an older key is refused (Dispatch spec 8.1, check 4). That
/// holds for one asked for by itself, kept or not.
#[tokio::test]
async fn test_lanes_receive_key_shown_by_a_directory_counts_as_seen() {
    for kept in [true, false] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let carol = Contact::new(&s, "carol");
        app.know(&carol.pubky).await;
        carol.dispatch.rotate(0).unwrap();
        let shown = directory_of(&mut app, &carol).await;
        // Her Dispatch goes back to the key before, which she signed too.
        let newest = carol.dispatch.lock().apps[0].receive_keys.pop().unwrap();
        if kept {
            app.take_peer_directory(shown).await.unwrap();
            let older = directory_of(&mut app, &carol).await;
            app.take_peer_directory(older).await.unwrap();
        } else {
            app.directory_of(&carol.pubky, None).await.unwrap();
            assert!(highest_seen(&app).await.is_empty());
            app.take_peer_directory(shown).await.unwrap();
        }
        assert_eq!(highest_seen(&app).await, [1], "{kept}");
        let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        app.flush_outbox().await.unwrap();
        assert_eq!(carol.asked("POST inbox"), 0, "{kept}");
        assert_eq!(tries(&app, &ids).await, [1]);
        carol.dispatch.lock().apps[0].receive_keys.push(newest);
        app.flush_outbox().await.unwrap();
        assert_eq!(carol.dispatch.received(), ids);
        assert_eq!(carol.asked("POST inbox"), 1);
    }
}

/// The certificates the app gives of a contact are those a send would go by (Dispatch wire 3.8):
/// one that was renewed counts while the renewal is open, and no longer once it is closed. The
/// new one is there once the directory is read again, also after the contact moved to another
/// Dispatch, and until it expires. The directory held for the next send stays as it was.
#[tokio::test]
async fn test_lanes_certificate_of_a_contact_counts_while_it_is_current() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    app.know(&carol.pubky).await;
    let answer = directory_of(&mut app, &carol).await;
    app.take_peer_directory(answer).await.unwrap();
    let earlier = carol.dispatch.apps()[0].cert.clone();
    let certs = app.peer_certificates(&carol.pubky).await.unwrap();
    assert_eq!(certs, std::slice::from_ref(&earlier));

    s.w.clock.advance_ms(1_000);
    let spec = AppSpec::new(&["sample-a"]);
    let renewed = carol.dispatch.renew(0, &spec).unwrap();
    let held = app.cached_directory(&carol.pubky).await.unwrap();
    app.know(&carol.pubky).await;
    let certs = app.peer_certificates(&carol.pubky).await.unwrap();
    assert_eq!(certs, std::slice::from_ref(&earlier));

    let until = s.w.clock.now_ms();
    carol.next_doc(|body| {
        assert_eq!(body.close_renewals(&earlier.app_id(), until), 1);
    });
    // Until the app reads the newer document, the earlier one is what it knows.
    let certs = app.peer_certificates(&carol.pubky).await.unwrap();
    assert_eq!(certs, std::slice::from_ref(&earlier));
    app.know(&carol.pubky).await;
    let certs = app.peer_certificates(&carol.pubky).await.unwrap();
    assert!(certs.is_empty(), "{certs:?}");
    assert_eq!(app.cached_directory(&carol.pubky).await.unwrap(), held);

    let answer = directory_of(&mut app, &carol).await;
    app.take_peer_directory(answer).await.unwrap();
    carol.next_doc(|body| body.inbox.url = "https://new.example".into());
    app.know(&carol.pubky).await;
    let certs = app.peer_certificates(&carol.pubky).await.unwrap();
    assert_eq!(certs, std::slice::from_ref(&renewed));
    let left = renewed.expires_at() - s.w.clock.now_ms();
    s.w.clock.advance_ms(left - 1);
    let certs = app.peer_certificates(&carol.pubky).await.unwrap();
    assert_eq!(certs, [renewed]);
    s.w.clock.advance_ms(1);
    let certs = app.peer_certificates(&carol.pubky).await.unwrap();
    assert!(certs.is_empty(), "{certs:?}");
}

/// A directory that doesn't count any more, as the contact moved to another Dispatch since or the
/// app was loaded again, still shows another document of the contact at the version held: the
/// identity equivocated (Dispatch spec 4.3), which is told once. So it does whether a send read
/// it or it was asked for by itself.
#[tokio::test]
async fn test_lanes_directory_answer_that_counts_no_more_shows_an_equivocation() {
    for (by_itself, moved) in [(true, true), (false, true), (true, false)] {
        let s = Setup::new(false);
        let store: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
        let (mut app, _) = s.join_latent(Arc::clone(&store)).await;
        let carol = Contact::new(&s, "carol");
        app.know(&carol.pubky).await;
        let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        // Her Dispatch holds another next document than her Homeserver shows later.
        {
            let mut dispatch = carol.dispatch.lock();
            dispatch.body.version += 1;
            dispatch.body.policy.connect_requests.push = true;
        }
        let (mut asked, mut lane) = (Vec::new(), None);
        if by_itself {
            for _ in 0..2 {
                asked.push(directory_of(&mut app, &carol).await);
            }
        } else {
            app.flush_outbox_apart().await.unwrap();
            let (work, ask) = lane_after(&mut app, &carol.pubky, 1).await;
            lane = Some((work, ask.ask().await));
        }
        assert_eq!(carol.asked("GET directory"), 1 + usize::from(by_itself));
        {
            let mut dispatch = carol.dispatch.lock();
            dispatch.body.policy.connect_requests.push = false;
            if moved {
                dispatch.body.inbox.url = "https://new.example".into();
            }
            dispatch.publish().unwrap();
        }
        app.know(&carol.pubky).await;
        if !moved {
            drop(app);
            app = s.load_latent(Arc::clone(&store)).await.0;
        }
        assert!(!app.has_equivocated(&carol.pubky).await.unwrap());
        app.take_events();

        for answer in asked {
            app.take_peer_directory(answer).await.unwrap();
        }
        if let Some((work, answer)) = lane {
            assert!(app.peer_step(&work, Some(answer)).await.unwrap().is_none());
        }
        let events = app.take_events();
        let alarm = |e: &&_| matches!(e, AppEvent::PeerEquivocation { identity, .. } if *identity == carol.pubky);
        let alarms = events.iter().filter(alarm).count();
        assert_eq!(alarms, 1, "{by_itself} {moved}: {events:?}");
        assert!(app.has_equivocated(&carol.pubky).await.unwrap());
        let held = app.cached_directory(&carol.pubky).await.unwrap();
        assert_eq!(held, None);
        app.flush_outbox().await.unwrap();
        assert!(carol.dispatch.received().is_empty());
        let queued = app.delivery(&ids[0]).await.unwrap();
        assert!(
            matches!(queued, Some(Delivery::Queued { .. })),
            "{queued:?}"
        );
    }
}

/// A newer document of the contact in a directory that isn't kept counts, though the directory
/// doesn't: it was dropped while it was read, or the contact moved to another Dispatch since.
#[tokio::test]
async fn test_lanes_directory_answer_not_kept_brings_a_newer_document() {
    for moved in [false, true] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let carol = Contact::new(&s, "carol");
        app.know(&carol.pubky).await;
        let newest = {
            let mut dispatch = carol.dispatch.lock();
            dispatch.body.version += 2;
            dispatch.body.version
        };
        let answer = directory_of(&mut app, &carol).await;
        if moved {
            carol.next_doc(|body| {
                body.version -= 2;
                body.inbox.url = "https://new.example".into();
            });
            app.know(&carol.pubky).await;
        } else {
            app.forget_directory(&carol.pubky).await.unwrap();
        }
        app.take_peer_directory(answer).await.unwrap();
        let held = crate::app::identity::held_copy(&app.reader(), &carol.pubky).await;
        let (doc, _) = held.unwrap().unwrap();
        assert_eq!(doc.version(), newest, "{moved}");
        let held = app.cached_directory(&carol.pubky).await.unwrap();
        assert_eq!(held, None, "{moved}");
    }
}

/// Two callers share one ask of a directory: the second to take its answer changes nothing, and
/// an app the directory leaves out is told once.
#[tokio::test]
async fn test_lanes_directory_answer_shared_by_two_counts_once() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    let spec = AppSpec::new(&["sample-a"]);
    let till = carol.dispatch.add_app("till", &spec, &[], true).unwrap();
    app.know(&carol.pubky).await;
    {
        let mut dispatch = carol.dispatch.lock();
        dispatch.apps[1].record = dispatch.apps[0].record.clone();
    }
    let one = app.ask_peer_directory(&carol.pubky).await.unwrap();
    let two = app.ask_peer_directory(&carol.pubky).await.unwrap();
    let (one, two) = (one.ask().await, two.ask().await);
    assert_eq!(carol.asked("GET directory"), 1);
    app.take_peer_directory(one).await.unwrap();
    let held = app.cached_directory(&carol.pubky).await.unwrap();
    assert!(held.is_some());
    app.take_peer_directory(two).await.unwrap();
    assert_eq!(app.cached_directory(&carol.pubky).await.unwrap(), held);
    let events = app.take_events();
    let left_out = |e: &&_| matches!(e, AppEvent::UnreachableApp { app_id, .. } if *app_id == till);
    assert_eq!(events.iter().filter(left_out).count(), 1, "{events:?}");
}

/// A directory that `409 stale_key` had marked to be read again isn't replaced by an answer from
/// before, though it was read in the same millisecond: it stays marked.
#[tokio::test]
async fn test_lanes_directory_marked_stale_is_not_replaced_by_an_earlier_answer() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    app.know(&carol.pubky).await;
    app.directory_of(&carol.pubky, None).await.unwrap();
    let answer = directory_of(&mut app, &carol).await;
    app.mark_directory_stale(&carol.pubky).await.unwrap();
    let held = app.cached_directory(&carol.pubky).await.unwrap();
    assert!(held.as_ref().is_some_and(|held| held.stale));
    app.take_peer_directory(answer).await.unwrap();
    assert_eq!(app.cached_directory(&carol.pubky).await.unwrap(), held);
}

/// A contact may list an app with the signing key of this app, and so with its App ID: that app's
/// receive key counts as seen like any other.
#[tokio::test]
async fn test_lanes_receive_key_of_an_app_with_the_own_app_id_counts_as_seen() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    let spec = AppSpec::new(&["sample-a"]);
    let keys = app_keys("wallet");
    let same = carol
        .dispatch
        .add_app_of(keys, "same", &spec, &["sample.note"], true)
        .unwrap();
    assert_eq!(same, app.app_id());
    carol.dispatch.rotate(1).unwrap();
    app.know(&carol.pubky).await;
    let answer = directory_of(&mut app, &carol).await;
    app.take_peer_directory(answer).await.unwrap();
    assert_eq!(highest_seen(&app).await, [1]);
}

/// The receive key of an app whose certificate the contact's `identity.json` doesn't list
/// counts for nothing, also not as seen: a certificate that was replaced decides nothing about
/// the app's later keys.
#[tokio::test]
async fn test_lanes_receive_key_under_a_replaced_certificate_doesnt_count_as_seen() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    app.know(&carol.pubky).await;
    carol.dispatch.rotate(0).unwrap();
    let list = |hash| {
        let mut dispatch = carol.dispatch.lock();
        dispatch.body.version += 1;
        std::mem::replace(&mut dispatch.body.apps[0].cert, hash)
    };
    let listed = list([9; 32]);
    let answer = directory_of(&mut app, &carol).await;
    app.take_peer_directory(answer).await.unwrap();
    assert!(highest_seen(&app).await.is_empty());
    list(listed);
    let answer = directory_of(&mut app, &carol).await;
    app.take_peer_directory(answer).await.unwrap();
    assert_eq!(highest_seen(&app).await, [1]);
}

/// A Dispatch whose directory names a newer document, of the next generation, at each of its
/// next `left` reads.
struct Restless {
    dispatch: Arc<PeerDispatch>,
    left: AtomicUsize,
}

impl Transport for Restless {
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.dispatch.transport().sleep(ms)
    }

    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        let left = self.left.load(Ordering::SeqCst);
        if request.path_and_query.ends_with("/directory") && left > 0 {
            self.left.store(left - 1, Ordering::SeqCst);
            let mut dispatch = self.dispatch.lock();
            dispatch.body.version += 1;
            dispatch.body.generation += 1;
        }
        let answer = self.dispatch.transport();
        Box::pin(async move { answer.send(request).await })
    }
}

/// A directory that names another Dispatch or generation than the one it was read at is read
/// again there, once a flush. A contact that names a newer one each time gets no further
/// request: its messages wait for the next flush, as those to one out of reach, and hold up
/// nobody. Once it stays where it is they go.
#[tokio::test]
async fn test_lanes_contact_that_moves_at_each_read_ends_its_lane() {
    for (moves, reads, arrives) in [(1, 2, true), (20, 2, false)] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let [carol, dave] = ["carol", "dave"].map(|name| Contact::new(&s, name));
        let to = [carol.pubky, carol.pubky, dave.pubky];
        let ids = queue_to(&s, &mut app, &to).await;
        let restless = Restless {
            dispatch: Arc::clone(&carol.dispatch),
            left: AtomicUsize::new(moves),
        };
        let restless = Arc::new(restless);
        let transport = Arc::clone(&restless) as Arc<dyn Transport>;
        s.router.add("https://carol.example", transport);
        app.flush_outbox().await.unwrap();
        assert_eq!(carol.asked("GET directory"), reads, "{moves}");
        assert_eq!(dave.dispatch.received(), ids[2..]);
        if !arrives {
            assert_eq!(carol.asked("POST inbox"), 0);
            assert_eq!(tries(&app, &ids[..2]).await, [1, 1]);
            for id in &ids[..2] {
                let owed = app.outbox_delivery(id).await.unwrap().unwrap();
                assert!(owed.unreached, "{owed:?}");
            }
            app.flush_outbox().await.unwrap();
            assert_eq!(carol.asked("GET directory"), 2 * reads);
            restless.left.store(0, Ordering::SeqCst);
            app.flush_outbox().await.unwrap();
        }
        assert_eq!(carol.dispatch.received(), ids[..2], "{moves}");
    }
}

/// A directory that isn't kept, as it was dropped while it was read, counts as read: it is read
/// again once a flush, also where it named a newer document. The messages then keep their
/// places until the next flush, as those to a contact out of reach.
#[tokio::test]
async fn test_lanes_directory_not_kept_is_read_again_once() {
    for moves in [false, true] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let carol = Contact::new(&s, "carol");
        let restless = Arc::new(Restless {
            dispatch: Arc::clone(&carol.dispatch),
            left: AtomicUsize::new(if moves { 20 } else { 0 }),
        });
        let transport = Arc::clone(&restless) as Arc<dyn Transport>;
        s.router.add("https://carol.example", transport);
        let ids = queue_to(&s, &mut app, &[carol.pubky; 2]).await;
        app.flush_outbox_apart().await.unwrap();
        let (work, ask) = lane_after(&mut app, &carol.pubky, 0).await;
        let mut next = Some(ask);
        while let Some(ask) = next {
            let read = carol.asked("GET directory");
            let answer = ask.ask().await;
            assert!(
                carol.asked("GET directory") <= 2,
                "{moves}: read a third time"
            );
            // The second one, which names a newer document still, isn't kept for that alone.
            if carol.asked("GET directory") > read && !(moves && read == 1) {
                app.forget_directory(&carol.pubky).await.unwrap();
            }
            next = app.peer_step(&work, Some(answer)).await.unwrap();
        }
        assert_eq!(carol.asked("GET directory"), 2, "{moves}");
        assert_eq!(carol.asked("POST inbox"), 0);
        assert_eq!(tries(&app, &ids).await, [1, 1]);
        for id in &ids {
            let owed = app.outbox_delivery(id).await.unwrap().unwrap();
            assert!(owed.unreached, "{owed:?}");
        }
        restless.left.store(0, Ordering::SeqCst);
        app.flush_outbox().await.unwrap();
        assert_eq!(carol.dispatch.received(), ids, "{moves}");
    }
}

/// Loaded again, the app looks at its own entry before it asks a contact anything. While its
/// own Dispatch doesn't answer that look, the message stays queued, untried, and nothing at all
/// is asked of the contact: there is no request to make without the app. The next flush begins
/// with the own entry again, and the message goes.
#[tokio::test]
async fn test_lanes_unread_own_entry_leaves_the_message_queued() {
    let s = Setup::new(false);
    let store: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
    let (mut app, _) = s.join_latent(Arc::clone(&store)).await;
    let carol = Contact::new(&s, "carol");
    let ids = queue_to(&s, &mut app, &[carol.pubky; 2]).await;
    drop(app);
    let (mut app, _) = s.load_latent(store).await;
    let own = s.own_dispatch();
    let silent = SlowFailing::new(&s, 1_000);
    s.router.add(ORIGIN, Arc::new(silent) as Arc<dyn Transport>);
    for one in [true, false] {
        if one {
            app.flush_message_apart(&ids[0]).await.unwrap();
        } else {
            app.flush_outbox_apart().await.unwrap();
        }
        let requests = s.router.log().len();
        let due = app.work_due();
        assert_eq!(due.len(), 1);
        assert!(app.peer_step(&due[0], None).await.unwrap().is_none());
        let asked = s.sent_since(requests);
        assert!(
            asked.len() == 1 && asked[0].contains("directory"),
            "{asked:?}"
        );
        assert!(app.work_due().is_empty());
        assert_eq!(tries(&app, &ids).await, [0, 0]);
    }
    s.router.add(ORIGIN, own);
    let requests = s.router.log().len();
    app.flush_outbox_apart().await.unwrap();
    drive(&mut app).await;
    assert!(s.sent_since(requests)[0].contains("directory"));
    assert_eq!(carol.dispatch.received(), ids);
    assert_eq!(s.reads_of(&carol.pubky), 1);
}

/// A Dispatch that gives no answer is asked once a flush, not once for each message, whatever
/// its lane asks for: what every message to its account needs, or the messages themselves,
/// sealed before or not. Each of them counts a try, and is told as one to a contact out of
/// reach. The lane remembers it past the message a call sends by itself.
#[tokio::test]
async fn test_lanes_dispatch_without_an_answer_is_asked_once_for_all_messages() {
    let asked_for = [("peers", "PUT "), ("directory", "GET "), ("inbox", "POST ")];
    for ((part, route), by_itself) in asked_for.into_iter().flat_map(|a| [(a, false), (a, true)]) {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let carol = Contact::new(&s, "carol");
        let mut ids = queue_to(&s, &mut app, &[carol.pubky; 3]).await;
        if part != "peers" {
            // What comes before is there already.
            for _ in &ids {
                carol
                    .dispatch
                    .fail_next(part, ErrorCode::RateLimited, json!(null));
            }
            app.flush_outbox().await.unwrap();
        }
        ids.extend(queue_to(&s, &mut app, &[carol.pubky]).await);
        let before = tries(&app, &ids).await;
        carol.dispatch.set_down(true);
        let requests = s.router.log().len();
        if by_itself {
            app.flush_message_apart(&ids[3]).await.unwrap();
        }
        app.flush_outbox().await.unwrap();
        let log = s.router.log()[requests..].to_vec();
        let asked = log.iter().filter(|line| line.contains("carol.example"));
        let asked: Vec<_> = asked.collect();
        assert_eq!(asked.len(), 1, "{part}: {log:?}");
        assert!(asked[0].starts_with(route) && asked[0].contains(part));
        for (id, before) in ids.iter().zip(before) {
            let owed = app.outbox_delivery(id).await.unwrap().unwrap();
            assert_eq!(owed.tries, before + 1);
            assert!(owed.unreached, "{owed:?}");
        }
    }
}

/// `name`'s `identity.json` at `version`, naming a Dispatch at `origin`.
fn document(name: &str, version: u64, origin: &str) -> IdentityDoc {
    let key = identity(name);
    let inbox = Inbox::new(origin, [3; 32]);
    let policy = IdentityPolicy::default();
    let mut body = IdentityBody::first(key.public(), key.signer_id(), inbox, policy);
    body.version = version;
    IdentityDoc::sign(key.key(), body).unwrap()
}

/// The version of `pubky`'s `identity.json` the app holds, and when it was last read.
async fn held_of(app: &App, pubky: &[u8; 32]) -> Option<(u64, Option<u64>)> {
    let held = crate::app::identity::held_copy(&app.reader(), pubky).await;
    let (doc, reads) = held.unwrap()?;
    Some((doc.version(), reads.latest()))
}

/// A copy taken late, after a reload too, replaces no newer one, whose version stays the
/// floor. One the app holds nothing newer than counts from when its read began.
#[tokio::test]
async fn test_lanes_document_taken_late_keeps_the_newer_copy() {
    let s = Setup::new(false);
    let store: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
    let (mut app, _) = s.join_latent(Arc::clone(&store)).await;
    let [carol, dave] = ["carol", "dave"].map(|name| identity(name).public());
    let publish = |doc| s.w.homeserver.publish(&doc).unwrap();
    publish(document("carol", 1, "https://one.example"));
    publish(document("dave", 1, "https://one.example"));
    let first = app.identity_read(&carol).await;
    let late = [app.identity_read(&dave).await, first.clone()];
    let began = s.w.clock.now_ms();
    s.w.clock.advance_ms(1_000);
    publish(document("carol", 2, "https://two.example"));
    app.peer_identity(&carol, false).await.unwrap();
    let newer = held_of(&app, &carol).await;
    assert_eq!(newer, Some((2, Some(began + 1_000))));
    app.take_identity(&first).await.unwrap();
    assert_eq!(held_of(&app, &carol).await, newer);
    drop(app);
    let (mut app, _) = s.load_latent(store).await;
    s.w.clock.set_ms(began + DOC_CACHE_MS - 1);
    for read in &late {
        app.take_identity(read).await.unwrap();
    }
    assert_eq!(held_of(&app, &carol).await, newer);
    assert_eq!(held_of(&app, &dave).await, Some((1, Some(began))));
    app.peer_identity(&dave, false).await.unwrap();
    assert_eq!(s.reads_of(&dave), 1);
    s.w.clock.advance_ms(1);
    app.peer_identity(&dave, false).await.unwrap();
    assert_eq!(s.reads_of(&dave), 2);
}

/// The answer to a read that began over 10 minutes ago, as on a device that slept, doesn't
/// count as a failed read, whether it brought a document or not: the lane reads once more, and
/// the message goes in the same try.
#[tokio::test]
async fn test_lanes_document_asked_for_long_ago_is_read_once_more() {
    for failed in [false, true] {
        let s = Setup::new(false);
        let (mut app, carol, ids, work, ask) = outgoing_lane::<1>(&s, 0).await;
        s.w.homeserver.set_down(failed);
        let answer = ask.ask().await;
        s.w.homeserver.set_down(false);
        s.w.clock.advance_ms(DOC_CACHE_MS);
        let again = app.peer_step(&work, Some(answer)).await.unwrap();
        assert_eq!(tries(&app, &ids).await, [0], "failed: {failed}");
        finish(&mut app, &work, again.expect("another read")).await;
        assert_eq!(s.reads_of(&carol.pubky), 2, "failed: {failed}");
        assert_eq!(carol.dispatch.received(), ids);
    }
}

/// A contact written to before, whose Homeserver doesn't answer now: the lane reads its
/// document once for all its messages, and they go on the copy held. When its Dispatch refuses
/// them too, they are told as messages to a contact out of reach; once a read is answered they
/// aren't, also when it brought an older copy than the one held.
#[tokio::test]
async fn test_lanes_failed_read_marks_the_messages_it_was_for() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    app.send(note_to(carol.pubky, "first")).await.unwrap();
    let older = s.w.homeserver.identity_doc(&carol.pubky).unwrap();
    carol.dispatch.recover_in_place([7; 32]).unwrap();
    s.w.clock.advance_ms(DOC_CACHE_MS);
    app.peer_identity(&carol.pubky, false).await.unwrap();
    s.w.clock.advance_ms(DOC_CACHE_MS);
    let ids = queue_to(&s, &mut app, &[carol.pubky; 2]).await;
    for reached in [false, true] {
        s.w.homeserver.set_down(!reached);
        if reached {
            s.w.homeserver.publish(&older).unwrap();
        }
        let reads = s.reads_of(&carol.pubky);
        app.flush_outbox().await.unwrap();
        assert_eq!(s.reads_of(&carol.pubky), reads + 1);
        for id in &ids {
            let owed = app.outbox_delivery(id).await.unwrap().unwrap();
            assert_eq!(owed.unreached, !reached, "{owed:?}");
            assert_eq!(owed.tries, 1 + u64::from(reached));
        }
        s.w.clock.advance_ms(DOC_CACHE_MS);
    }
}

/// Whichever request a contact's servers leave unanswered, once a message is marked, a try that
/// finds the contact still out of reach writes nothing and isn't counted: only a newer copy of
/// its `identity.json` is kept, in one commit. No turn of a lane scans the store.
#[tokio::test]
async fn test_lanes_try_writes_nothing_while_the_contact_stays_out_of_reach() {
    for (answered, part) in FIRST_MESSAGE.into_iter().enumerate() {
        let s = Setup::new(false);
        let store = Arc::new(FaultStore::new(
            Arc::new(MemoryStore::new()),
            StoreFault::None,
        ));
        let (mut app, _) = s.join_latent(store.clone()).await;
        let carol = Contact::new(&s, "carol");
        s.w.homeserver.set_down(answered == 0);
        *carol.silent.fails.lock().unwrap() = Some(part);
        let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        app.flush_outbox().await.unwrap();
        for (aged, commits) in [(0, 0), (DOC_CACHE_MS, u64::from(answered > 0)), (0, 0)] {
            s.w.clock.advance_ms(aged);
            app.flush_outbox_apart().await.unwrap();
            let (committed, scanned) = (store.commits(), store.scans());
            drive(&mut app).await;
            assert_eq!(store.commits() - committed, commits, "{part}");
            assert_eq!(store.scans(), scanned, "{part}");
            assert_eq!(tries(&app, &ids).await, [1], "{part}");
            let left = app.outbox_delivery(&ids[0]).await.unwrap().unwrap();
            assert!(left.unreached, "{part}");
        }
    }
}

/// What a flush reads to note what is due doesn't grow with the messages queued, but for the
/// one scan of them, and each lane reads what its own message needs.
#[tokio::test]
async fn test_lanes_flush_reads_the_outbox_once() {
    let mut costs = Vec::new();
    for contacts in [1, 47] {
        let s = Setup::new(false);
        let store = Arc::new(FaultStore::new(
            Arc::new(MemoryStore::new()),
            StoreFault::None,
        ));
        let (mut app, _) = s.join_latent(store.clone()).await;
        s.w.homeserver.set_down(true);
        let to: Vec<_> = (0..contacts)
            .map(|n| identity(&format!("contact {n}")).public())
            .collect();
        queue_to(&s, &mut app, &to).await;
        app.flush_outbox().await.unwrap();
        let counts = || (store.gets(), store.scans(), store.commits());
        let before = counts();
        app.flush_outbox_apart().await.unwrap();
        let noted = counts();
        assert_eq!(app.messages_to_send().len(), contacts);
        drive(&mut app).await;
        let tried = counts();
        costs.push((
            (noted.0 - before.0, noted.1 - before.1, noted.2 - before.2),
            (tried.0 - noted.0, tried.1 - noted.1, tried.2 - noted.2),
        ));
    }
    // Values read by key, scans and commits, first of the flush, then of the lanes. A lane takes
    // two steps here, before and after the read that fails, and each looks up the one row of the
    // reply grant the app holds. That asks nothing of any server.
    let (flush, lane) = ((1, 5, 0), 16);
    assert_eq!(costs, [(flush, (lane, 0, 0)), (flush, (47 * lane, 0, 0))]);
}

/// Asking where a message is reads its outbox entry and its sent copy once each, whatever the
/// answer; one the app doesn't keep is also looked up among the kept batches.
#[tokio::test]
async fn test_delivery_reads_each_copy_once() {
    let s = Setup::new(false);
    let store = Arc::new(FaultStore::new(
        Arc::new(MemoryStore::new()),
        StoreFault::None,
    ));
    let (mut app, _) = s.join_latent(store.clone()).await;
    let carol = Contact::new(&s, "carol");
    let sent = queue_to(&s, &mut app, &[carol.pubky]).await;
    app.flush_outbox().await.unwrap();
    s.w.homeserver.set_down(true);
    let queued = queue_to(&s, &mut app, &[identity("dave").public()]).await;
    let mut reads = Vec::new();
    for msg_id in [&queued[0], &sent[0], &"unknown".to_owned()] {
        let before = (store.gets(), store.scans());
        let delivery = app.delivery(msg_id).await.unwrap();
        reads.push((
            delivery.map(|delivery| matches!(delivery, Delivery::Accepted { .. })),
            store.gets() - before.0,
            store.scans() - before.1,
        ));
    }
    assert_eq!(
        reads,
        [(Some(false), 2, 1), (Some(true), 2, 1), (None, 3, 1)]
    );
}

/// Each further message that waits for a contact without an answer reads one row more than one
/// that adds no reply grant: that of the grant the app holds.
#[tokio::test]
async fn test_lanes_waiting_message_reads_one_row_for_its_reply_grant() {
    let mut reads = Vec::new();
    for (messages, kind) in [
        (1, "sample.resend"),
        (1, "sample.note"),
        (4, "sample.resend"),
        (4, "sample.note"),
    ] {
        let s = Setup::new(false);
        let store = Arc::new(FaultStore::new(
            Arc::new(MemoryStore::new()),
            StoreFault::None,
        ));
        let (mut app, _) = s.join_latent(store.clone()).await;
        s.w.homeserver.set_down(true);
        let carol = identity("carol").public();
        app.invite(&carol).await.unwrap();
        for _ in 0..messages {
            let mut message = note_to(carol, "hello");
            message.kind = kind.into();
            app.queue(message).await.unwrap();
        }
        app.flush_outbox().await.unwrap();
        let before = store.gets();
        app.flush_outbox().await.unwrap();
        reads.push(store.gets() - before);
    }
    // A `sample.resend` adds no grant. The first message looks in both its steps, before and
    // after the read that fails, and each of the three others once.
    assert_eq!([reads[1] - reads[0], reads[3] - reads[2]], [2, 2 + 3]);
}

/// A lane sends nothing to an identity whose documents contradict each other, which it reads no
/// more, and keeps no directory it had asked for, nor what a refusal says of one. An app stopped
/// meanwhile takes no answer and asks nobody.
#[tokio::test]
async fn test_lanes_leave_equivocating_and_stopped_alone() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let [carol, dave, erin] = ["carol", "dave", "erin"].map(|name| Contact::new(&s, name));
    let to = [carol.pubky, dave.pubky, erin.pubky];
    let ids = queue_to(&s, &mut app, &to).await;
    app.flush_outbox_apart().await.unwrap();
    for (name, contact, answered) in [("carol", &carol, 1), ("erin", &erin, 2)] {
        let (work, ask) = lane_after(&mut app, &contact.pubky, answered).await;
        let answer = ask.ask().await;
        contradict(&s, &mut app, name).await;
        let next = app.peer_step(&work, Some(answer)).await.unwrap();
        assert!(next.is_none(), "{name}");
        assert_eq!(contact.dispatch.routes().len(), answered, "{name}");
        let directory = app.cached_directory(&contact.pubky).await.unwrap();
        assert_eq!(directory, None, "{name}");
    }
    assert_eq!(tries(&app, &ids).await, [1, 0, 1]);
    let frank = Contact::new(&s, "frank");
    queue_to(&s, &mut app, &[frank.pubky]).await;
    app.flush_outbox_apart().await.unwrap();
    let (work, ask) = lane_after(&mut app, &frank.pubky, APPEND).await;
    frank.dispatch.rotate(0).unwrap();
    let answer = ask.ask().await;
    contradict(&s, &mut app, "frank").await;
    let directory = app.cached_directory(&frank.pubky).await.unwrap();
    let next = app.peer_step(&work, Some(answer)).await.unwrap();
    assert!(next.is_none());
    let kept = app.cached_directory(&frank.pubky).await.unwrap();
    assert!(kept.is_some() && kept == directory);
    let reads = s.reads_of(&carol.pubky);

    app.flush_outbox_apart().await.unwrap();
    let (work, ask) = lane_after(&mut app, &dave.pubky, 0).await;
    let answer = ask.ask().await;
    app.raise_rollback("sample", "a rule").await.unwrap();
    let stopped = AppError::Refused(Refusal::Stopped);
    let refused = app.peer_step(&work, Some(answer)).await;
    assert_eq!(refused.unwrap_err(), stopped);
    assert_eq!(held_of(&app, &dave.pubky).await, None);
    assert!(app.work_due().is_empty());
    assert_eq!(app.flush_outbox_apart().await.unwrap_err(), stopped);
    assert_eq!(s.reads_of(&carol.pubky), reads);
}

/// What was due to a contact came to nothing before its lane asked for anything. Each lane is
/// over with its one step, and not listed again, so a host that goes on until nothing is listed
/// comes to an end: also with more such contacts than places, who leave theirs to the last one.
#[tokio::test]
async fn test_lanes_step_without_a_request_takes_its_contact_off_the_list() {
    for case in ["taken back", "held", "too old", "equivocating", "identity"] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let contacts: Vec<Contact> = (0..=PEERS_ASKED_AT_ONCE)
            .map(|n| Contact::new(&s, &format!("contact-{n}")))
            .collect();
        let to: Vec<[u8; 32]> = contacts.iter().map(|contact| contact.pubky).collect();
        let first = queue_to(&s, &mut app, &to).await;
        if case == "too old" {
            // Only a message sealed before has a deadline.
            for contact in &contacts {
                let limited = ErrorCode::RateLimited;
                contact.dispatch.fail_next("inbox", limited, json!(null));
            }
        }
        if ["too old", "identity"].contains(&case) {
            app.flush_outbox().await.unwrap();
        }
        if case == "identity" {
            s.remove_an_app(&mut app).await;
        }
        app.flush_outbox_apart().await.unwrap();
        assert_eq!(app.work_due().len(), PEERS_ASKED_AT_ONCE, "{case}");
        let listed = |app: &App| -> BTreeSet<_> {
            let due = app.work_due();
            due.iter().map(PeerWork::contact).collect()
        };
        let before = listed(&app);
        let mut waiting = to.iter().filter(|to| !before.contains(*to));
        let stays = *waiting.next().expect("one has no place yet");
        for (n, (to, id)) in to.iter().zip(&first).enumerate() {
            if *to == stays {
                continue;
            }
            match case {
                "taken back" => assert!(app.withdraw_message("sample", id).await.unwrap()),
                "held" => assert!(app.hold_message("sample", id).await.unwrap()),
                "too old" => {}
                "equivocating" => {
                    let version = s.w.homeserver.identity_doc(to).unwrap().version();
                    app.know(to).await;
                    let other = document(&format!("contact-{n}"), version, "https://two.example");
                    s.w.homeserver.publish(&other).unwrap();
                    app.peer_identity(to, true).await.unwrap_err();
                }
                _ => {
                    let own = s.w.homeserver.identity_doc(&s.w.alice.public()).unwrap();
                    app.note_known_version(to, Some(own.version()))
                        .await
                        .unwrap();
                }
            }
        }
        if case == "too old" {
            s.w.clock.advance_ms(SENT_RETENTION_MS + 1);
        }
        let mut steps = 0;
        while listed(&app).iter().any(|to| *to != stays) {
            for work in app.work_due() {
                if work.contact() != stays {
                    steps += 1;
                    assert!(
                        app.peer_step(&work, None).await.unwrap().is_none(),
                        "{case}"
                    );
                    assert!(!listed(&app).contains(&work.contact()), "{case}");
                }
            }
        }
        assert_eq!(steps, contacts.len() - 1, "{case}: one step each");
        assert_eq!(listed(&app), [stays].into(), "{case}");
        drive(&mut app).await;
        assert!(app.work_due().is_empty() && app.messages_to_send().is_empty());
        for contact in &contacts {
            let messages = usize::from(case == "identity" || contact.pubky == stays);
            let asked = usize::from(contact.pubky == stays) + usize::from(case == "identity");
            if case != "too old" {
                assert_eq!(contact.dispatch.received().len(), messages, "{case}");
                assert_eq!(contact.asked("PUT peers"), asked, "{case}");
            }
        }
    }
}

/// The own `identity.json` owed to a Dispatch written to lately goes in its contact's lane, once
/// to each address: an answer older than the contact's move isn't noted for the new Dispatch.
#[tokio::test]
async fn test_lanes_owed_identity_goes_to_the_address_named_now() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    app.send(note_to(carol.pubky, "first")).await.unwrap();
    s.remove_an_app(&mut app).await;
    app.flush_outbox_apart().await.unwrap();
    let (work, ask) = lane_after(&mut app, &carol.pubky, 0).await;
    let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
    app.flush_message_apart(&ids[0]).await.unwrap();
    let new = Contact::at(&s, "carol", "https://new.example");
    app.know(&new.pubky).await;
    finish(&mut app, &work, ask).await;
    assert_eq!(carol.asked("PUT peers"), 2);
    assert_eq!(new.asked("PUT peers"), 1);
    assert_eq!(new.dispatch.received(), ids);
    app.flush_outbox().await.unwrap();
    assert_eq!((carol.asked("PUT peers"), new.asked("PUT peers")), (2, 1));
    let own = s.w.homeserver.identity_doc(&s.w.alice.public()).unwrap();
    let copy = new.dispatch.peer_copy(&s.w.alice.public()).unwrap();
    assert_eq!(json!(copy.version()), json!(own.version()));
}

/// An own `identity.json` taken while a message is out goes in the same lane, after it.
#[tokio::test]
async fn test_lanes_owed_identity_goes_after_the_message_out() {
    let s = Setup::new(false);
    let (mut app, carol, ids, work, ask) = outgoing_lane::<1>(&s, APPEND).await;
    s.remove_an_app(&mut app).await;
    finish(&mut app, &work, ask).await;
    assert_eq!(carol.dispatch.received(), ids);
    let went = ["PUT peers", "GET directory", "POST inbox", "PUT peers"];
    assert_eq!(carol.dispatch.routes(), went);
    let copy = carol.dispatch.peer_copy(&s.w.alice.public()).unwrap();
    assert_eq!(copy.version(), app.own_identity().version());
}

/// A Dispatch that gives a request no answer is silent, whatever changed at the app since the
/// request went: it is asked nothing more until the next flush, and the message was tried once.
#[tokio::test]
async fn test_lanes_silence_counts_whatever_the_request_was_made_under() {
    for (answered, part) in FIRST_MESSAGE.into_iter().enumerate().skip(1) {
        let s = Setup::new(false);
        let (mut app, carol, ids, work, ask) = outgoing_lane::<1>(&s, answered).await;
        *carol.silent.fails.lock().unwrap() = Some(part);
        let answer = ask.ask().await;
        s.remove_an_app(&mut app).await;
        let next = app.peer_step(&work, Some(answer)).await.unwrap();
        assert!(next.is_none(), "{part}");
        assert!(app.work_due().is_empty(), "{part}");
        let left = app.outbox_delivery(&ids[0]).await.unwrap().unwrap();
        assert_eq!((left.tries, left.unreached), (1, true), "{part}");
        *carol.silent.fails.lock().unwrap() = None;
        app.flush_outbox().await.unwrap();
        assert_eq!(carol.dispatch.received(), ids, "{part}");
    }
}

/// The delivery of an own `identity.json` owed to a contact is no message's. A host that drops
/// it finds it due again, one refused for its time or under a certificate renewed meanwhile goes
/// once more, and one refused for good says nothing of a message queued meanwhile, which goes in
/// the same lane. A Dispatch that gave
/// a message no answer isn't asked for it, nor is it due then: the next message brings it.
#[tokio::test]
async fn test_lanes_owed_identity_stays_owed_until_it_is_answered() {
    for case in ["dropped", "wrong time", "renewed", "refused", "silent"] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let carol = Contact::new(&s, "carol");
        app.send(note_to(carol.pubky, "first")).await.unwrap();
        s.remove_an_app(&mut app).await;
        app.flush_outbox_apart().await.unwrap();
        let (work, ask) = lane_after(&mut app, &carol.pubky, 0).await;
        match case {
            "dropped" => {
                drop(ask);
                drive(&mut app).await;
                assert_eq!(carol.asked("PUT peers"), 2, "{case}");
            }
            "wrong time" => {
                carol.refuse_time(&s, "peers");
                finish(&mut app, &work, ask).await;
                assert_eq!(carol.asked("PUT peers"), 3, "{case}");
            }
            "renewed" => {
                let refused = ErrorCode::NotCurrent;
                carol.dispatch.fail_next("peers", refused, json!(null));
                let answer = ask.ask().await;
                renew(&s, &mut app).await;
                let next = app.peer_step(&work, Some(answer)).await.unwrap();
                finish(&mut app, &work, next.expect("once more")).await;
                assert_eq!(carol.asked("PUT peers"), 3, "{case}");
            }
            "silent" => {
                let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
                app.flush_outbox_apart().await.unwrap();
                carol.dispatch.set_down(true);
                finish(&mut app, &work, ask).await;
                let requests = s.router.log().len();
                assert!(app.work_due().is_empty(), "{case}");
                drive(&mut app).await;
                assert_eq!(s.router.log().len(), requests, "{case}");
                carol.dispatch.set_down(false);
                app.flush_outbox().await.unwrap();
                assert_eq!(carol.dispatch.received().last(), ids.last());
            }
            _ => {
                let refused = ErrorCode::NotAdmitted;
                carol.dispatch.fail_next("peers", refused, json!(null));
                let answer = ask.ask().await;
                let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
                app.flush_outbox_apart().await.unwrap();
                let next = app.peer_step(&work, Some(answer)).await.unwrap();
                assert_eq!(tries(&app, &ids).await, [0], "{case}");
                finish(&mut app, &work, next.expect("the message's")).await;
                assert_eq!(carol.dispatch.received().last(), ids.last());
            }
        }
        let copy = carol.dispatch.peer_copy(&s.w.alice.public()).unwrap();
        assert_eq!(copy.version(), app.own_identity().version(), "{case}");
        assert!(app.work_due().is_empty(), "{case}");
    }
}

/// The owed `identity.json` goes once more after a refusal for its time, as the request signed
/// under the time that one named, so a second refusal is its answer.
#[tokio::test]
async fn test_lanes_owed_identity_refused_twice_for_its_time_goes_no_third_time() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    app.send(note_to(carol.pubky, "first")).await.unwrap();
    s.remove_an_app(&mut app).await;
    app.flush_outbox_apart().await.unwrap();
    let (work, ask) = lane_after(&mut app, &carol.pubky, 0).await;
    for _ in 0..2 {
        carol.refuse_time(&s, "peers");
    }
    finish(&mut app, &work, ask).await;
    assert_eq!(carol.asked("PUT peers"), 3);
    assert!(app.work_due().is_empty());
}

/// A Dispatch that gave a message no answer isn't asked for the own `identity.json` that came to
/// be owed since, while the lane stopped for the call that sent the message.
#[tokio::test]
async fn test_lanes_silent_dispatch_is_not_asked_for_the_identity_owed_meanwhile() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    app.send(note_to(carol.pubky, "first")).await.unwrap();
    let ids = queue_to(&s, &mut app, &[carol.pubky; 2]).await;
    app.flush_outbox_apart().await.unwrap();
    app.flush_message_apart(&ids[0]).await.unwrap();
    let (work, ask) = lane_after(&mut app, &carol.pubky, 0).await;
    carol.dispatch.set_down(true);
    let answer = ask.ask().await;
    let stopped = app.peer_step(&work, Some(answer)).await.unwrap();
    s.remove_an_app(&mut app).await;
    app.flush_outbox_apart().await.unwrap();
    let requests = s.router.log().len();
    finish(
        &mut app,
        &work,
        stopped.expect("the lane stops for the call"),
    )
    .await;
    let log = s.router.log();
    let asked = &log[requests..];
    assert!(
        !asked.iter().any(|line| line.contains("carol.example")),
        "{asked:?}"
    );
    assert!(app.work_due().is_empty());
}

/// What the app told of the message `id`.
fn told(app: &mut App, id: &str) -> Vec<AppEvent> {
    let mut events = app.take_events();
    events.retain(|event| match event {
        AppEvent::MessageUndelivered { msg_id, .. } | AppEvent::DeliveryUnknown { msg_id, .. } => {
            msg_id == id
        }
        _ => false,
    });
    events
}

/// Before a message leaves, the store says that it may have arrived: taken back then, or after
/// the app was killed with the request out, it is told as unknown. A request earlier it is told
/// as undelivered.
#[tokio::test]
async fn test_lanes_message_is_kept_as_possibly_sent_before_it_leaves() {
    for (answered, killed) in [(APPEND - 1, true), (APPEND, false), (APPEND, true)] {
        let s = Setup::new(false);
        let store: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
        let (mut app, _) = s.join_latent(Arc::clone(&store)).await;
        let carol = Contact::new(&s, "carol");
        let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        app.flush_outbox_apart().await.unwrap();
        let (_, ask) = lane_after(&mut app, &carol.pubky, answered).await;
        assert_eq!(carol.asked("POST inbox"), 0);
        if killed {
            drop(app);
            app = s.load_latent(store).await.0;
        }
        assert!(app.withdraw_message("sample", &ids[0]).await.unwrap());
        let told = told(&mut app, &ids[0]);
        let unknown = matches!(told[..], [AppEvent::DeliveryUnknown { .. }]);
        assert!(
            told.len() == 1 && unknown == (answered == APPEND),
            "{told:?}"
        );
        drop(ask);
    }
}

/// A message taken back only if it never left goes until its own request does. From then on it
/// stays, and its acceptance counts.
#[tokio::test]
async fn test_lanes_message_being_sent_isnt_taken_back_as_unsent() {
    for answered in 0..=APPEND {
        let s = Setup::new(false);
        let (mut app, carol, ids, work, ask) = outgoing_lane::<1>(&s, answered).await;
        let taken = app
            .withdraw_unsent_message("sample", &ids[0])
            .await
            .unwrap();
        assert_eq!(taken, answered < APPEND, "{answered}");
        assert_eq!(told(&mut app, &ids[0]).len(), usize::from(taken));
        finish(&mut app, &work, ask).await;
        let delivery = app.delivery(&ids[0]).await.unwrap();
        if taken {
            assert_eq!(delivery, None, "{answered}");
            assert!(carol.dispatch.received().is_empty(), "{answered}");
        } else {
            assert!(matches!(delivery, Some(Delivery::Accepted { .. })));
            assert_eq!(carol.dispatch.received(), ids);
        }
        assert!(told(&mut app, &ids[0]).is_empty(), "{answered}");
    }
}

/// The acceptance of a message taken back while it was out changes nothing: it stays unknown,
/// nothing is told or written, and the lane goes on with the next one.
#[tokio::test]
async fn test_lanes_acceptance_of_a_message_taken_back_changes_nothing() {
    for alone in [true, false] {
        let s = Setup::new(false);
        let store = Arc::new(MemoryStore::new());
        let (mut app, _) = s
            .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
            .await;
        let carol = Contact::new(&s, "carol");
        let ids = queue_to(&s, &mut app, &[carol.pubky; 2]).await;
        if alone {
            app.flush_message_apart(&ids[0]).await.unwrap();
        } else {
            app.flush_outbox_apart().await.unwrap();
        }
        let (work, ask) = lane_after(&mut app, &carol.pubky, APPEND).await;
        assert!(app.withdraw_message("sample", &ids[0]).await.unwrap());
        assert_eq!(told(&mut app, &ids[0]).len(), 1);
        let answer = ask.ask().await;
        let before = snapshot(&app, &store);
        let next = app.peer_step(&work, Some(answer)).await.unwrap();
        assert_eq!(next.is_none(), alone);
        if alone {
            assert_eq!(snapshot(&app, &store), before);
        }
        assert!(app.take_events().is_empty());
        assert_eq!(app.delivery(&ids[0]).await.unwrap(), None);
        match next {
            Some(ask) => finish(&mut app, &work, ask).await,
            None => drop(app.flush_outbox().await.unwrap()),
        }
        assert_eq!(carol.dispatch.received(), ids, "the first one had left");
        assert!(told(&mut app, &ids[0]).is_empty());
    }
}

/// A contact held while a message is out: its acceptance counts, a refusal is noted, and one the
/// app would answer by sending again, or by reading what the contact added since, leads to no
/// request. The next message isn't sent.
#[tokio::test]
async fn test_lanes_contact_held_meanwhile_gets_no_more_than_the_message_out() {
    let refused = [
        None,
        Some(ErrorCode::NotAdmitted),
        Some(ErrorCode::StaleTimestamp),
        Some(ErrorCode::StaleKey),
        Some(ErrorCode::IdentityNeeded),
        Some(ErrorCode::Moved),
    ];
    for code in refused {
        let s = Setup::new(false);
        let (mut app, carol, ids, work, ask) = outgoing_lane::<2>(&s, APPEND).await;
        match code {
            None => {}
            Some(ErrorCode::StaleTimestamp) => carol.refuse_time(&s, "inbox"),
            Some(ErrorCode::StaleKey) => {
                let app = AppSpec::new(&["sample-a"]);
                let accepts = &["sample.note"];
                carol
                    .dispatch
                    .add_app("phone", &app, accepts, true)
                    .unwrap();
            }
            Some(code) => carol.dispatch.fail_next("inbox", code, json!(null)),
        }
        app.hold_queued(&carol.pubky).await.unwrap();
        let answer = ask.ask().await;
        let requests = (s.router.log().len(), s.reads_of(&carol.pubky));
        let next = app.peer_step(&work, Some(answer)).await.unwrap();
        assert!(next.is_none(), "{code:?}");
        let since = (s.router.log().len(), s.reads_of(&carol.pubky));
        assert_eq!(since, requests, "{code:?}");
        let first = app.delivery(&ids[0]).await.unwrap().unwrap();
        match (code, &first) {
            (None, Delivery::Accepted { .. }) => {}
            (
                Some(ErrorCode::NotAdmitted),
                Delivery::Queued {
                    undeliverable_since_ms: Some(_),
                    ..
                },
            ) => {}
            (Some(code), Delivery::Queued { tries: 1, .. }) if code != ErrorCode::NotAdmitted => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(tries(&app, &ids[1..]).await, [0]);
        app.release_queued(&carol.pubky).await.unwrap();
        app.flush_outbox().await.unwrap();
        assert_eq!(carol.dispatch.received(), ids, "{code:?}");
    }
}

/// What a contact answered counts, whatever the app has to look at before it asks anybody
/// again: here its own entry, as after its own provider was lost, at a Dispatch that is silent.
#[tokio::test]
async fn test_lanes_answer_counts_before_the_own_entry_is_read_again() {
    let s = Setup::new(false);
    let (mut app, carol, ids, work, ask) = outgoing_lane::<2>(&s, APPEND).await;
    let refused = ErrorCode::NotAdmitted;
    carol.dispatch.fail_next("inbox", refused, json!(null));
    let answer = ask.ask().await;
    app.uncheck_own_key();
    let silent = SlowFailing::new(&s, 1_000);
    s.router.add(ORIGIN, Arc::new(silent) as Arc<dyn Transport>);
    assert!(app.peer_step(&work, Some(answer)).await.unwrap().is_none());
    let first = app.delivery(&ids[0]).await.unwrap();
    assert!(
        matches!(
            first,
            Some(Delivery::Queued {
                tries: 1,
                undeliverable_since_ms: Some(_),
                ..
            })
        ),
        "{first:?}"
    );
    assert_eq!(tries(&app, &ids[1..]).await, [0]);
    assert_eq!(carol.asked("POST inbox"), 1);
}

/// A message accepted at an address the contact left since counts as not answered: nothing of
/// that answer is noted, and the message goes to the new address with all it needs, the same
/// one, as it was signed.
#[tokio::test]
async fn test_lanes_acceptance_at_an_address_left_since_is_lost() {
    let s = Setup::new(false);
    let (mut app, old, ids, work, ask) = outgoing_lane::<1>(&s, APPEND).await;
    let answer = ask.ask().await;
    assert_eq!(old.dispatch.received(), ids);
    let new = Contact::at(&s, "carol", "https://new.example");
    app.know(&new.pubky).await;
    let next = app.peer_step(&work, Some(answer)).await.unwrap();
    let next = next.expect("it goes on");
    let queued = app.delivery(&ids[0]).await.unwrap();
    assert!(
        matches!(queued, Some(Delivery::Queued { tries: 0, .. })),
        "{queued:?}"
    );
    let noted = app.peer_dispatch(&old.pubky).await.unwrap();
    assert_eq!(noted.last_sent_ms, None);
    s.w.clock.advance_ms(1_000);
    finish(&mut app, &work, next).await;
    assert_eq!(new.dispatch.received(), ids);
    assert_eq!((new.asked("PUT peers"), new.asked("GET directory")), (1, 1));
    let sent = app.delivery(&ids[0]).await.unwrap();
    let accepted_at_ms = s.w.clock.now_ms();
    assert_eq!(sent, Some(Delivery::Accepted { accepted_at_ms }));
    let deadline = app.sent_replay_until_ms(&ids[0]).await;
    assert!(deadline.is_some(), "the first one may have arrived too");
}

/// So is one accepted while the contact showed another body of the version held, of a later
/// generation and at another Dispatch: that one names the address left. Nothing goes there while
/// the equivocation stands. A later document ends it, and the same message goes to its address.
#[tokio::test]
async fn test_lanes_acceptance_at_the_lower_generation_of_two_bodies_is_lost() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let old = Contact::new(&s, "carol");
    let ids = queue_to(&s, &mut app, &[old.pubky]).await;
    app.flush_outbox_apart().await.unwrap();
    let (work, ask) = lane_after(&mut app, &old.pubky, APPEND).await;
    let answer = ask.ask().await;
    assert_eq!(old.dispatch.received(), ids);
    let held = app.peer_identity(&old.pubky, false).await.unwrap();
    let new = Contact::at(&s, "carol", "https://new.example");
    {
        let mut dispatch = new.dispatch.lock();
        dispatch.body.version = held.version();
        dispatch.body.generation = held.generation() + 1;
        dispatch.publish().unwrap();
    }
    app.know(&new.pubky).await;
    assert!(app.has_equivocated(&new.pubky).await.unwrap());
    let next = app.peer_step(&work, Some(answer)).await.unwrap();
    assert!(next.is_none());
    let queued = app.delivery(&ids[0]).await.unwrap();
    assert!(
        matches!(queued, Some(Delivery::Queued { .. })),
        "{queued:?}"
    );
    app.flush_outbox().await.unwrap();
    assert!(new.dispatch.received().is_empty());
    new.next_doc(|_| ());
    app.know(&new.pubky).await;
    app.flush_outbox().await.unwrap();
    assert_eq!(new.dispatch.received(), ids);
    assert_eq!(old.dispatch.received(), ids);
}

/// Without a verified service time to judge its deadline by, a message that may have arrived
/// waits. That is no try, and says nothing of its contact.
#[tokio::test]
async fn test_lanes_message_without_a_service_time_is_not_tried() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
    *carol.silent.fails.lock().unwrap() = Some("inbox");
    app.flush_outbox().await.unwrap();
    *carol.silent.fails.lock().unwrap() = None;
    s.w.clock.advance_ms(FRESH_SERVICE_TIME_MS + 1);
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/feed".into(),
        after: 0,
    });
    for (tries, unreached) in [(1, true), (1, false)] {
        let left = app.outbox_delivery(&ids[0]).await.unwrap().unwrap();
        assert_eq!((left.tries, left.unreached), (tries, unreached));
        app.flush_outbox().await.unwrap();
    }
    assert_eq!(carol.dispatch.received(), ids);
}

/// The service time one step of a lane goes by serves the next, but only while the app follows
/// the same service: another one's is asked for anew.
#[tokio::test]
async fn test_lanes_service_time_is_of_the_service_followed_now() {
    for changed in [false, true] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let carol = Contact::new(&s, "carol");
        let ids = queue_to(&s, &mut app, &[carol.pubky; 2]).await;
        // Each may have arrived, so its deadline is judged by a verified time from now on.
        *carol.silent.fails.lock().unwrap() = Some("inbox");
        for id in &ids {
            app.flush_message_apart(id).await.unwrap();
            drive(&mut app).await;
        }
        *carol.silent.fails.lock().unwrap() = None;
        s.w.clock.advance_ms(FRESH_SERVICE_TIME_MS + 1);
        let requests = s.router.log().len();
        let times = |s: &Setup| {
            let own = s.sent_since(requests);
            own.iter().filter(|line| line.contains("/feed")).count()
        };
        app.flush_outbox_apart().await.unwrap();
        let (work, mut ask) = lane_after(&mut app, &carol.pubky, 0).await;
        while times(&s) == 0 {
            let answer = ask.ask().await;
            let next = app.peer_step(&work, Some(answer)).await.unwrap();
            ask = next.expect("the time is asked before the message goes");
        }
        assert_eq!(times(&s), 1);
        if changed {
            app.state.meta.service_key = identity("dave").public();
            app.rebuild_client().unwrap();
        }
        finish(&mut app, &work, ask).await;
        assert_eq!(times(&s), 1 + usize::from(changed));
        let went = if changed { 1 } else { 2 };
        assert_eq!(carol.dispatch.received(), ids[..went]);
    }
}

/// A message out to a contact is judged by the service time its step verified, also after a step
/// to another one read the app's own `identity.json` in between: refused for its timestamp, it
/// goes once more in the same flush.
#[tokio::test]
async fn test_lanes_service_time_outlasts_the_step_to_another_contact() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let [carol, dave] = ["carol", "dave"].map(|name| Contact::new(&s, name));
    let ids = queue_to(&s, &mut app, &[carol.pubky, dave.pubky]).await;
    let limited = ErrorCode::RateLimited;
    carol.dispatch.fail_next("inbox", limited, json!(null));
    app.flush_message_apart(&ids[0]).await.unwrap();
    drive(&mut app).await;
    app.flush_outbox_apart().await.unwrap();
    let (work, ask) = lane_after(&mut app, &carol.pubky, 0).await;
    carol.refuse_time(&s, "inbox");
    let answer = ask.ask().await;
    let newer = json!({ "version": app.own_identity().version() + 1 });
    let stale = ErrorCode::StaleIdentity;
    dave.dispatch.fail_next("peers", stale, newer);
    let own = s.w.alice.public();
    let reads = s.reads_of(&own);
    lane_after(&mut app, &dave.pubky, 2).await;
    assert_eq!(s.reads_of(&own), reads + 1);
    let next = app.peer_step(&work, Some(answer)).await.unwrap();
    finish(&mut app, &work, next.expect("the message once more")).await;
    assert_eq!(carol.dispatch.received(), ids[..1]);
}

/// A newer own `identity.json` that a contact's Dispatch names has the app read its Homeserver. A
/// read that found none isn't made again for the next such answer, whoever gives it, until a
/// minute later; one that found it was right, so the next is made.
#[tokio::test]
async fn test_lanes_own_version_nobody_can_show_is_read_for_once_a_minute() {
    for shown in [false, true] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let own = s.w.alice.public();
        let before = s.reads_of(&own);
        let mut reads = Vec::new();
        for (name, wait) in [("carol", 0), ("dave", 0), ("erin", SENDER_REREAD_MS)] {
            s.w.clock.advance_ms(wait);
            let contact = Contact::new(&s, name);
            let ids = queue_to(&s, &mut app, &[contact.pubky]).await;
            let newer = json!({ "version": app.own_identity().version() + 1 });
            let stale = ErrorCode::StaleIdentity;
            contact.dispatch.fail_next("peers", stale, newer);
            if shown {
                s.w.next_doc(|_| {});
            }
            app.flush_message(&ids[0]).await.unwrap();
            assert_eq!(contact.dispatch.received(), ids);
            reads.push(s.reads_of(&own) - before);
        }
        assert_eq!(reads, if shown { [1, 2, 3] } else { [1, 1, 2] });
    }
}

/// An app that has to look at its own entry again, as after a leave that got no answer, does so
/// before the lane's next request, however lately the lane saw it checked.
#[tokio::test]
async fn test_lanes_own_entry_is_read_again_before_the_next_request() {
    let s = Setup::new(false);
    let (mut app, carol, ids, work, ask) = outgoing_lane::<1>(&s, 1).await;
    let answer = ask.ask().await;
    let own = s.own_dispatch();
    let silent = SlowFailing::new(&s, 1_000);
    s.router.add(ORIGIN, Arc::new(silent) as Arc<dyn Transport>);
    app.leave(LeaveMode::TwoStep).await.unwrap_err();
    let requests = s.router.log().len();
    assert!(app.peer_step(&work, Some(answer)).await.unwrap().is_none());
    let asked = s.sent_since(requests);
    assert!(
        asked.len() == 1 && asked[0].contains("directory"),
        "{asked:?}"
    );
    assert_eq!(carol.asked("GET directory"), 0);
    assert_eq!(tries(&app, &ids).await, [0]);
    s.router.add(ORIGIN, own);
    app.flush_outbox().await.unwrap();
    assert_eq!(carol.dispatch.received(), ids);
}

/// The acceptance of a message counts though its time to be sent again ended while it was out.
#[tokio::test]
async fn test_lanes_acceptance_counts_past_the_replay_deadline() {
    let s = Setup::new(false);
    let (mut app, _carol, ids, work, ask) = outgoing_lane::<1>(&s, APPEND).await;
    let answer = ask.ask().await;
    let accepted_at_ms = s.w.clock.now_ms();
    s.w.clock.advance_ms(SENT_RETENTION_MS);
    app.take_events();
    assert!(app.peer_step(&work, Some(answer)).await.unwrap().is_none());
    let events = app.take_events();
    assert!(
        matches!(&events[..], [AppEvent::MessageAccepted { msg_id, .. }] if *msg_id == ids[0]),
        "{events:?}"
    );
    let sent = app.delivery(&ids[0]).await.unwrap();
    assert_eq!(sent, Some(Delivery::Accepted { accepted_at_ms }));
}

/// What came about while a request refused for its timestamp was out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Meanwhile {
    Nothing,
    TakenBack,
    MessageHeld,
    ContactHeld,
    Equivocated,
    Renewed,
}

/// Refused for its time by a verified answer, a request goes once more under the time that one
/// named, as another request of its lane, whichever it is, and a second refusal is the answer.
/// What came about in between is looked at first: nothing goes for a message taken back or held,
/// nor to a contact held or seen equivocating, and an app that took another certificate begins
/// again under that one.
#[tokio::test]
async fn test_lanes_corrected_time_is_another_request() {
    let routes = ["PUT peers", "GET directory", "POST inbox"];
    let cases = [
        (1, Meanwhile::Nothing),
        (2, Meanwhile::Nothing),
        (1, Meanwhile::TakenBack),
        (1, Meanwhile::MessageHeld),
        (1, Meanwhile::ContactHeld),
        (1, Meanwhile::Equivocated),
        (1, Meanwhile::Renewed),
    ];
    let asked_for = (1..=APPEND).flat_map(|answered| cases.map(|case| (answered, case)));
    for (answered, (refusals, meanwhile)) in asked_for {
        let case = format!("{} {refusals} {meanwhile:?}", routes[answered - 1]);
        let s = Setup::new(false);
        let (mut app, carol, ids, work, ask) = outgoing_lane::<1>(&s, answered).await;
        for _ in 0..refusals {
            carol.refuse_time(&s, FIRST_MESSAGE[answered]);
        }
        let answer = ask.ask().await;
        assert_eq!(carol.dispatch.routes(), routes[..answered], "{case}");
        match meanwhile {
            Meanwhile::Nothing => {}
            Meanwhile::TakenBack => {
                assert!(app.withdraw_message("sample", &ids[0]).await.unwrap());
            }
            Meanwhile::MessageHeld => {
                assert!(app.hold_message("sample", &ids[0]).await.unwrap());
            }
            Meanwhile::ContactHeld => app.hold_queued(&carol.pubky).await.unwrap(),
            Meanwhile::Equivocated => contradict(&s, &mut app, "carol").await,
            Meanwhile::Renewed => renew(&s, &mut app).await,
        }
        let requests = s.router.log().len();
        let next = app.peer_step(&work, Some(answer)).await.unwrap();
        assert_eq!(s.router.log().len(), requests, "{case}");
        let goes = matches!(meanwhile, Meanwhile::Nothing | Meanwhile::Renewed);
        assert_eq!(next.is_some(), goes, "{case}");
        if let Some(ask) = next {
            finish(&mut app, &work, ask).await;
        }
        let mut expected = routes[..answered].to_vec();
        match (meanwhile, refusals) {
            (Meanwhile::Nothing, 1) => expected.extend(&routes[answered - 1..]),
            (Meanwhile::Nothing, _) => expected.push(routes[answered - 1]),
            // The certificate comes with another `identity.json`, which goes first.
            (Meanwhile::Renewed, _) => {
                expected.push(routes[0]);
                expected.extend(&routes[1.max(answered - 1)..]);
            }
            _ => {}
        }
        assert_eq!(carol.dispatch.routes(), expected, "{case}");
        let arrives = usize::from(goes && refusals == 1);
        assert_eq!(carol.dispatch.received(), ids[..arrives], "{case}");
    }
}

/// The delivery of the own `identity.json` can bring the proof that it was signed twice at one
/// version. The app stops at it, whoever's Dispatch shows it: also that of a contact seen
/// equivocating meanwhile, whom it asks nothing more, and also if the app took a newer one with
/// another certificate meanwhile.
#[tokio::test]
async fn test_lanes_own_document_signed_twice_stops_the_app() {
    for meanwhile in [
        Meanwhile::Nothing,
        Meanwhile::Equivocated,
        Meanwhile::Renewed,
    ] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let carol = Contact::new(&s, "carol");
        queue_to(&s, &mut app, &[carol.pubky]).await;
        app.flush_outbox_apart().await.unwrap();
        let (work, ask) = lane_after(&mut app, &carol.pubky, 1).await;
        let version = app.own_identity().version();
        let mut body = app.own_identity().body().clone();
        body.data_epoch += 1;
        let other = IdentityDoc::sign(&s.w.alice, body).unwrap();
        let held = carol
            .dispatch
            .lock()
            .peers
            .insert(s.w.alice.public(), other);
        assert_eq!(held, None);
        let answer = ask.ask().await;
        match meanwhile {
            Meanwhile::Equivocated => contradict(&s, &mut app, "carol").await,
            Meanwhile::Renewed => renew(&s, &mut app).await,
            _ => {}
        }
        let stopped = app.peer_step(&work, Some(answer)).await;
        let alarm = AppError::Alarm(Alarm::Equivocation { version });
        assert_eq!(stopped.unwrap_err(), alarm, "{meanwhile:?}");
    }
}

const INVITE_CODE: &str = "AAAAAAAAAAAAAAAAAAAAAA";

/// A message with an invite code to a contact who admits by it alone, one of whose requests is
/// refused, each in turn and for each reason, while `meanwhile` came about. Returns the app, the
/// contact and the message once the refusal was taken, with the request that follows from it.
async fn refused_meanwhile(
    s: &Setup,
    (answered, code): (usize, Option<ErrorCode>),
    meanwhile: Meanwhile,
) -> (App, Contact, String, Option<(PeerWork, StepAsk)>) {
    let (mut app, _) = latent_app(s).await;
    let carol = Contact::new(s, "carol");
    carol.dispatch.admit_only(Some(&[]));
    carol.dispatch.add_invite_code(INVITE_CODE, 1);
    let mut note = note_to(carol.pubky, "hello");
    note.invite_code = Some(INVITE_CODE.into());
    let id = app.queue(note).await.unwrap();
    app.flush_outbox_apart().await.unwrap();
    let (work, ask) = lane_after(&mut app, &carol.pubky, answered).await;
    match code {
        Some(code) => {
            let route = FIRST_MESSAGE[answered];
            carol.dispatch.fail_next(route, code, json!(null));
        }
        None => carol.dispatch.sign_with(Some([7; 32])),
    }
    let answer = ask.ask().await;
    carol.dispatch.sign_with(None);
    match meanwhile {
        Meanwhile::Equivocated => contradict(s, &mut app, "carol").await,
        Meanwhile::Renewed => renew(s, &mut app).await,
        _ => {}
    }
    let next = next_ask(&mut app, &work, answer).await;
    (app, carol, id, next.map(|ask| (work, ask)))
}

/// The requests to a contact's Dispatch, each refused for good, for want of admission, for the
/// app's certificate, and by an answer signed with a key the contact's document doesn't name.
fn refusals() -> impl Iterator<Item = (usize, Option<ErrorCode>)> {
    let codes = [
        Some(ErrorCode::PermissionMissing),
        Some(ErrorCode::NotAdmitted),
        Some(ErrorCode::NotCurrent),
        None,
    ];
    (1..=APPEND).flat_map(move |answered| codes.map(|code| (answered, code)))
}

/// How often the message `id` was tried, and whether a refusal holds it back.
async fn queued(app: &App, id: &str) -> Option<(u64, bool)> {
    match app.delivery(id).await.unwrap() {
        Some(Delivery::Queued {
            tries,
            undeliverable_since_ms,
            ..
        }) => Some((tries, undeliverable_since_ms.is_some())),
        _ => None,
    }
}

/// A refusal counts while what its request was made under stands: one for good ends the message,
/// one that can change holds it back and takes the invite code from it if it was for want of
/// admission, and an answer that doesn't verify has the contact's `identity.json` read again.
#[tokio::test]
async fn test_lanes_refusal_counts_while_its_request_stands() {
    for (answered, code) in refusals() {
        let case = format!("{} {code:?}", FIRST_MESSAGE[answered]);
        let s = Setup::new(false);
        let refused = refused_meanwhile(&s, (answered, code), Meanwhile::Nothing).await;
        let (app, _, id, next) = refused;
        assert_eq!(next.is_some(), code.is_none(), "{case}");
        let left = match code {
            Some(ErrorCode::PermissionMissing) => None,
            Some(_) => Some((1, true)),
            None => Some((0, false)),
        };
        assert_eq!(queued(&app, &id).await, left, "{case}");
        let kept = code != Some(ErrorCode::NotAdmitted);
        let record = app.outbox_record(&id).await.unwrap();
        assert_eq!(record.invite_code().is_some(), kept, "{case}");
    }
}

/// Nothing a contact seen equivocating refuses is taken from it: the message stays queued as it
/// was, with its invite code, and nobody's servers are asked anything more for it.
#[tokio::test]
async fn test_lanes_refusal_of_a_contact_seen_equivocating_counts_for_nothing() {
    for (answered, code) in refusals() {
        let case = format!("{} {code:?}", FIRST_MESSAGE[answered]);
        let s = Setup::new(false);
        let refused = refused_meanwhile(&s, (answered, code), Meanwhile::Equivocated).await;
        let (app, carol, id, next) = refused;
        assert!(next.is_none(), "{case}");
        assert_eq!(queued(&app, &id).await, Some((1, false)), "{case}");
        let record = app.outbox_record(&id).await.unwrap();
        assert_eq!(record.invite_code(), Some(INVITE_CODE), "{case}");
        assert_eq!(carol.dispatch.routes().len(), answered, "{case}");
        assert!(app.work_due().is_empty(), "{case}");
    }
}

/// A refusal under a certificate the app replaced meanwhile says nothing about the message under
/// the new one: it goes again at once, with its invite code, and arrives. The append whose
/// answer doesn't count may have been accepted, so the message keeps its replay deadline.
#[tokio::test]
async fn test_lanes_refusal_under_an_earlier_certificate_counts_for_nothing() {
    for (answered, code) in refusals() {
        let case = format!("{} {code:?}", FIRST_MESSAGE[answered]);
        let s = Setup::new(false);
        let refused = refused_meanwhile(&s, (answered, code), Meanwhile::Renewed).await;
        let (mut app, carol, id, next) = refused;
        assert_eq!(queued(&app, &id).await, Some((0, false)), "{case}");
        let reads = s.reads_of(&carol.pubky);
        let (work, ask) = next.expect("the message goes on");
        finish(&mut app, &work, ask).await;
        assert_eq!(
            carol.dispatch.received(),
            std::slice::from_ref(&id),
            "{case}"
        );
        assert_eq!(s.reads_of(&carol.pubky), reads, "{case}");
        let deadline = app.sent_replay_until_ms(&id).await;
        assert_eq!(deadline.is_some(), answered == APPEND, "{case}");
    }
}

/// Accepted is accepted: the message isn't sent again because the contact was seen equivocating,
/// or the app took another certificate, while the append was out.
#[tokio::test]
async fn test_lanes_acceptance_counts_whatever_the_request_was_made_under() {
    for meanwhile in [Meanwhile::Equivocated, Meanwhile::Renewed] {
        let s = Setup::new(false);
        let (mut app, carol, ids, work, ask) = outgoing_lane::<1>(&s, APPEND).await;
        let answer = ask.ask().await;
        match meanwhile {
            Meanwhile::Equivocated => contradict(&s, &mut app, "carol").await,
            _ => renew(&s, &mut app).await,
        }
        app.peer_step(&work, Some(answer)).await.unwrap();
        let left = app.delivery(&ids[0]).await.unwrap();
        assert!(
            matches!(left, Some(Delivery::Accepted { .. })),
            "{meanwhile:?}: {left:?}"
        );
        assert_eq!(carol.asked("POST inbox"), 1, "{meanwhile:?}");
    }
}

/// Once an append may have been accepted, the message goes again only by its replay deadline, in
/// the same try too: judged by a verified service time, without which it waits (Dispatch spec 11).
#[tokio::test]
async fn test_lanes_message_that_may_have_arrived_waits_for_a_service_time() {
    let s = Setup::new(false);
    let (mut app, old, ids, work, ask) = outgoing_lane::<1>(&s, APPEND).await;
    let answer = ask.ask().await;
    assert_eq!(old.dispatch.received(), ids);
    let new = Contact::at(&s, "carol", "https://new.example");
    app.know(&new.pubky).await;
    s.w.clock.advance_ms(FRESH_SERVICE_TIME_MS + 1);
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/feed".into(),
        after: 0,
    });
    let next = app.peer_step(&work, Some(answer)).await.unwrap();
    finish(&mut app, &work, next.expect("it goes on")).await;
    assert_eq!(new.asked("GET directory"), 1);
    assert_eq!(new.asked("POST inbox"), 0);
    assert_eq!(tries(&app, &ids).await, [0]);
    app.flush_outbox().await.unwrap();
    assert_eq!(new.dispatch.received(), ids);
}

/// A message that goes by its replay deadline is refused for its timestamp, and meanwhile the
/// service time it was judged by grew too old: it waits for the next flush, which reads a new one,
/// and nothing was tried.
#[tokio::test]
async fn test_lanes_corrected_append_without_a_service_time_is_no_try() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
    *carol.silent.fails.lock().unwrap() = Some("inbox");
    app.flush_outbox().await.unwrap();
    *carol.silent.fails.lock().unwrap() = None;
    assert_eq!(tries(&app, &ids).await, [1]);
    app.flush_outbox_apart().await.unwrap();
    let (work, ask) = lane_after(&mut app, &carol.pubky, 0).await;
    carol.refuse_time(&s, "inbox");
    let answer = ask.ask().await;
    s.w.clock.advance_ms(FRESH_SERVICE_TIME_MS + 1);
    assert!(app.peer_step(&work, Some(answer)).await.unwrap().is_none());
    assert_eq!(carol.asked("POST inbox"), 1);
    assert_eq!(tries(&app, &ids).await, [1]);
    app.flush_outbox().await.unwrap();
    assert_eq!(carol.dispatch.received(), ids);
}

/// The own Dispatch answers a message to the own apps with `410 moved`: the app follows its own
/// service by itself, so the message stays queued and nobody's `identity.json` is read for it.
#[tokio::test]
async fn test_lanes_own_dispatch_that_moved_has_no_document_read() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let _phone = s.join("phone").await;
    let own = s.w.alice.public();
    let message = OutgoingMessage::new(own, "sample.notice", Map::new());
    let id = app.queue(message).await.unwrap();
    s.w.dispatch.fail_next(Fault::Error {
        path: "/inbox".into(),
        code: ErrorCode::Moved,
        current: json!(null),
    });
    let reads = s.reads_of(&own);
    app.flush_outbox().await.unwrap();
    let left = app.delivery(&id).await.unwrap();
    assert!(
        matches!(
            &left,
            Some(Delivery::Queued { tries: 1, last_error: Some(why), .. }) if why == "moved"
        ),
        "{left:?}"
    );
    assert_eq!(s.reads_of(&own), reads);
}

/// A request out for longer, by the device clock, than the transport lets one take, as after
/// the device slept, doesn't keep the contact from its messages: another lane is due for them,
/// and what the old request still brings counts for nothing, good or bad. Until then it does,
/// and so does one whose limit nobody knows. The time counts from when the request is made, not
/// from when the app gave it.
#[tokio::test]
async fn test_lanes_request_older_than_its_limit_is_replaced() {
    let limit = 40_000;
    let cases = (0..FIRST_MESSAGE.len()).flat_map(|n| [(n, true, true), (n, true, false)]);
    let unlimited = (0..FIRST_MESSAGE.len()).map(|n| (n, false, true));
    for (answered, knows_limit, succeeds) in cases.chain(unlimited) {
        let s = Setup::new(false);
        if knows_limit {
            s.router.set_limit_ms(limit);
        }
        let store = Arc::new(MemoryStore::new());
        let (mut app, latent) = s
            .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
            .await;
        let carol = Contact::new(&s, "carol");
        let ids = queue_to(&s, &mut app, &[carol.pubky; 2]).await;
        app.flush_outbox_apart().await.unwrap();
        let (work, late) = lane_after(&mut app, &carol.pubky, answered).await;
        s.w.clock.advance_ms(limit + 1);
        assert!(app.work_due().is_empty(), "{answered}: not made yet");
        let late = out(&carol, &latent, FIRST_MESSAGE[answered], late).await;
        s.w.clock.advance_ms(limit);
        assert!(app.work_due().is_empty(), "{answered}");
        s.w.clock.advance_ms(1);
        if !knows_limit || answered == 0 {
            assert!(app.work_due().is_empty(), "{answered}");
            let next = app.peer_step(&work, Some(late.await)).await.unwrap();
            finish(&mut app, &work, next.expect("another ask")).await;
            assert_eq!(carol.dispatch.received(), ids);
            continue;
        }
        assert_eq!(app.work_due().len(), 1, "{answered}");
        // What the late answer shows is older than what the next lane finds.
        s.remove_an_app(&mut app).await;
        carol.dispatch.rotate(0).unwrap();
        drive(&mut app).await;
        assert_eq!(carol.dispatch.received(), ids);
        let before = snapshot(&app, &store);
        carol.dispatch.set_down(!succeeds);
        let answer = late.await;
        assert!(app.peer_step(&work, Some(answer)).await.unwrap().is_none());
        assert_eq!(snapshot(&app, &store), before, "{answered} {succeeds}");
        assert!(app.work_due().is_empty());
    }
}

/// Only a request that is still out gets late: an answer may wait for its turn for as long as
/// it takes, as while the own Dispatch is slow. It counts then, and nobody is asked again.
#[tokio::test]
async fn test_lanes_answer_that_waits_for_its_turn_is_not_late() {
    for answered in 1..FIRST_MESSAGE.len() {
        let s = Setup::new(false);
        s.router.set_limit_ms(1_000);
        let (mut app, _) = latent_app(&s).await;
        let carol = Contact::new(&s, "carol");
        let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        app.flush_outbox_apart().await.unwrap();
        let (work, ask) = lane_after(&mut app, &carol.pubky, answered).await;
        let answer = ask.ask().await;
        s.w.clock.advance_ms(60_000);
        assert!(app.work_due().is_empty(), "{answered}");
        if let Some(ask) = app.peer_step(&work, Some(answer)).await.unwrap() {
            finish(&mut app, &work, ask).await;
        }
        assert_eq!(carol.dispatch.received(), ids);
        assert_eq!(carol.dispatch.routes().len(), APPEND, "{answered}");
    }
}

/// Each contact's step asks the own Dispatch for something, which takes so long that a request
/// given at the start of the turn would be too old at its end, were it made already. The turn
/// comes to an end all the same, and nobody is asked twice.
#[tokio::test]
async fn test_lanes_turn_ends_on_a_slow_own_dispatch() {
    let s = Setup::new(false);
    s.router.set_limit_ms(1_000);
    let (mut app, _) = latent_app(&s).await;
    let contacts = ["carol", "dave", "erin"].map(|name| Contact::new(&s, name));
    queue_to(
        &s,
        &mut app,
        &contacts.each_ref().map(|contact| contact.pubky),
    )
    .await;
    let slow = SlowFor {
        inner: s.own_dispatch(),
        clock: Arc::clone(&s.w.clock),
        left: AtomicUsize::new(12),
    };
    s.router.add(ORIGIN, Arc::new(slow) as Arc<dyn Transport>);
    let requests = s.router.log().len();
    app.flush_outbox_apart().await.unwrap();
    drive(&mut app).await;
    for contact in &contacts {
        assert_eq!(contact.asked("POST inbox"), 1);
        assert_eq!(contact.dispatch.received().len(), 1);
    }
    let mut own = s.sent_since(requests);
    own.retain(|line| line.ends_with("/ops"));
    assert_eq!(own.len(), contacts.len(), "one reply grant each");
}

/// The own Dispatch, which takes 600 ms of the app's clock for each of its next `left` requests.
struct SlowFor {
    inner: Arc<dyn Transport>,
    clock: Arc<crate::clock::TestClock>,
    left: AtomicUsize,
}

impl Transport for SlowFor {
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        Box::pin(Arc::clone(&self.clock).sleep(ms))
    }

    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        Box::pin(async move {
            let left = self.left.load(Ordering::SeqCst);
            if left > 0 {
                self.left.store(left - 1, Ordering::SeqCst);
                self.clock.advance_ms(600);
            }
            self.inner.send(request).await
        })
    }
}

/// The answer to a request that another lane replaced comes while that one has the same message
/// out: it counts for nothing, an acceptance as little as a refusal. The message ends once, with
/// the answer of the newer lane.
#[tokio::test]
async fn test_lanes_late_answer_counts_for_nothing_while_the_message_is_out_again() {
    for accepted in [true, false] {
        let s = Setup::new(false);
        s.router.set_limit_ms(1_000);
        let store = Arc::new(MemoryStore::new());
        let (mut app, latent) = s
            .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
            .await;
        let carol = Contact::new(&s, "carol");
        let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        app.flush_outbox_apart().await.unwrap();
        let (work, late) = lane_after(&mut app, &carol.pubky, APPEND).await;
        let late = out(&carol, &latent, FIRST_MESSAGE[APPEND], late).await;
        s.w.clock.advance_ms(1_001);
        let (newer_work, newer) = lane_after(&mut app, &carol.pubky, 0).await;
        carol.dispatch.set_down(!accepted);
        let answer = late.await;
        carol.dispatch.set_down(false);
        app.take_events();
        let before = snapshot(&app, &store);
        assert!(app.peer_step(&work, Some(answer)).await.unwrap().is_none());
        assert_eq!(snapshot(&app, &store), before);
        assert!(app.take_events().is_empty());
        assert_eq!(app.messages_to_send(), ids.iter().cloned().collect());
        finish(&mut app, &newer_work, newer).await;
        let ended = app.take_events();
        assert!(
            matches!(&ended[..], [AppEvent::MessageAccepted { msg_id, .. }] if *msg_id == ids[0]),
            "{ended:?}"
        );
        assert_eq!(carol.dispatch.received(), ids);
        assert_eq!(carol.asked("POST inbox"), 1 + usize::from(accepted));
        assert!(app.work_due().is_empty());
    }
}

/// Late requests take no place from the others: those they were made for are listed again, in
/// their order, before one who waited meanwhile. One nobody replaced still counts.
#[tokio::test]
async fn test_lanes_late_request_nobody_replaced_counts() {
    let s = Setup::new(false);
    s.router.set_limit_ms(1_000);
    let (mut app, latent) = latent_app(&s).await;
    let contacts = (0..=PEERS_ASKED_AT_ONCE).map(|n| Contact::new(&s, &format!("contact-{n}")));
    let mut contacts: Vec<Contact> = contacts.collect();
    contacts.sort_by_key(|contact| contact.pubky);
    let (waiting, asked) = contacts.split_first().unwrap();
    let to: Vec<[u8; 32]> = asked.iter().map(|contact| contact.pubky).collect();
    let ids = queue_to(&s, &mut app, &to).await;
    app.flush_outbox_apart().await.unwrap();
    let mut late = Vec::new();
    for contact in asked {
        let (work, ask) = lane_after(&mut app, &contact.pubky, APPEND).await;
        late.push((
            work,
            out(contact, &latent, FIRST_MESSAGE[APPEND], ask).await,
        ));
    }
    let id = queue_to(&s, &mut app, &[waiting.pubky]).await;
    app.flush_outbox_apart().await.unwrap();
    assert!(app.work_due().is_empty(), "every place is taken");
    s.w.clock.advance_ms(1_001);
    let due = app.work_due();
    assert_eq!(due.iter().map(PeerWork::contact).collect::<Vec<_>>(), to);
    app.put_off(&late.remove(0).0);
    let (work, ask) = lane_after(&mut app, &waiting.pubky, 0).await;
    finish(&mut app, &work, ask).await;
    assert_eq!(waiting.dispatch.received(), id);
    for ((work, late), (contact, id)) in late.into_iter().zip(asked.iter().zip(&ids).skip(1)) {
        let answer = late.await;
        assert!(app.peer_step(&work, Some(answer)).await.unwrap().is_none());
        assert_eq!(contact.dispatch.received(), std::slice::from_ref(id));
        let sent = app.delivery(id).await.unwrap();
        assert!(matches!(sent, Some(Delivery::Accepted { .. })), "{sent:?}");
    }
    assert!(app.work_due().is_empty());
}

/// The messages a call asked to send are listed until their try ended. Work that is put off is
/// due no more, and what was being asked for it counts for nothing: the messages go with the
/// next flush, the first one after a load included, at the same time of the clock.
#[tokio::test]
async fn test_lanes_work_put_off_waits_for_the_next_flush() {
    for loaded in [false, true] {
        let s = Setup::new(false);
        let store: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
        let (mut app, _) = s.join_latent(Arc::clone(&store)).await;
        let carol = Contact::new(&s, "carol");
        let ids = queue_to(&s, &mut app, &[carol.pubky; 2]).await;
        assert!(app.messages_to_send().is_empty());
        app.flush_outbox_apart().await.unwrap();
        app.flush_message_apart(&ids[1]).await.unwrap();
        let both: BTreeSet<String> = ids.iter().cloned().collect();
        assert_eq!(app.messages_to_send(), both);
        let (work, ask) = lane_after(&mut app, &carol.pubky, APPEND).await;
        assert_eq!(app.messages_to_send(), both, "one is being tried");
        app.put_off(&work);
        assert!(app.work_due().is_empty() && app.messages_to_send().is_empty());
        let answer = ask.ask().await;
        assert!(app.peer_step(&work, Some(answer)).await.unwrap().is_none());
        assert_eq!(tries(&app, &ids).await, [0, 0]);
        if loaded {
            drop(app);
            app = s.load_latent(store).await.0;
        }
        app.flush_outbox_apart().await.unwrap();
        assert_eq!(app.messages_to_send(), both);
        drive(&mut app).await;
        assert!(app.messages_to_send().is_empty());
        // The one that was out goes again, under its `msg_id`.
        assert_eq!(carol.asked("POST inbox"), 3);
        assert_eq!(carol.dispatch.received(), [ids[1].clone(), ids[0].clone()]);
    }
}

/// A message a call sends by itself isn't listed to be sent while it is held. Past its replay
/// deadline the call ends it, with nobody asked, and another message out to the same contact
/// goes on.
#[tokio::test]
async fn test_lanes_message_sent_by_itself_is_judged_at_the_call() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Contact::new(&s, "carol");
    let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
    app.hold_message("sample", &ids[0]).await.unwrap();
    app.flush_message_apart(&ids[0]).await.unwrap();
    assert!(app.messages_to_send().is_empty() && app.work_due().is_empty());
    let grant = ReplyGrantOnRelease::Withheld;
    app.release_message("sample", &ids[0], grant).await.unwrap();
    app.flush_message_apart(&ids[0]).await.unwrap();
    let (work, ask) = lane_after(&mut app, &carol.pubky, APPEND).await;
    drop(ask);
    app.put_off(&work);
    app.hold_message("sample", &ids[0]).await.unwrap();
    s.w.clock.advance_ms(SENT_RETENTION_MS + 1);
    let requests = s.router.log().len();
    app.flush_message_apart(&ids[0]).await.unwrap();
    assert!(app.messages_to_send().is_empty() && app.work_due().is_empty());
    assert_eq!(app.outbox_delivery(&ids[0]).await.unwrap(), None);
    let told = told(&mut app, &ids[0]);
    assert!(
        matches!(told[..], [AppEvent::DeliveryUnknown { .. }]),
        "{told:?}"
    );
    assert_eq!(s.router.log().len(), requests);

    let ids = queue_to(&s, &mut app, &[carol.pubky; 2]).await;
    let limited = ErrorCode::RateLimited;
    carol.dispatch.fail_next("inbox", limited, json!(null));
    app.flush_message_apart(&ids[0]).await.unwrap();
    drive(&mut app).await;
    s.w.clock.advance_ms(SENT_RETENTION_MS);
    app.flush_message_apart(&ids[1]).await.unwrap();
    let (work, ask) = lane_after(&mut app, &carol.pubky, 0).await;
    s.w.clock.advance_ms(1);
    app.flush_message_apart(&ids[0]).await.unwrap();
    assert_eq!(app.outbox_delivery(&ids[0]).await.unwrap(), None);
    assert_eq!(app.messages_to_send(), [ids[1].clone()].into());
    finish(&mut app, &work, ask).await;
    assert_eq!(carol.dispatch.received(), ids[1..]);
}
