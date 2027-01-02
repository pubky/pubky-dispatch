//! Other people's servers asked without the app (`peer.rs`): a read of the feed waits for no
//! sender (Dispatch spec 8.2), one silent sender delays only its own messages, one request
//! serves all who want it, and what a waiting entry is judged by (Dispatch wire 5.1 check 7).

use std::collections::BTreeSet;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Waker};
use std::time::Duration;

use pubky_dispatch_core::keys::IdentityKey;
use pubky_dispatch_core::records::{AppCert, IDENTITY_PATH, IdentityDoc, ListedApp};

use super::feed_wait::{Latent, Setup, note_to_bob, poll_once, queue_to, received};
use super::flows::{SlowStore, denies, join_holding, manager_of};
use super::providers::{NEXT, next_key};
use super::shared_flows::ItemsProtocol;
use super::*;
use crate::app::directory::CopySource;
use crate::app::peer::StoredTurn;
use crate::app::provider::FRESH_SERVICE_TIME_MS;
use crate::app::{
    Alarm, AppEvent, DOC_CACHE_MS, Delivery, HeldCursor, MAX_UNVERIFIED_AGE_MS,
    PARKED_RETRIES_PER_READ, PEERS_ASKED_AT_ONCE, PeerWork, ReceiveReport, SENDER_REREAD_MS,
    StepAnswer, StepAsk, WaitingCalls, Woken, drive_peers,
};
use crate::store::{Fault as StoreFault, FaultStore};
use crate::testing::{DISPATCH_ORIGIN, Fault, Retention};
use crate::transport::Transport;

/// Another person with one app, who writes to alice.
pub(super) struct Sender {
    key: IdentityKey,
    keys: AppKeys,
    cert: AppCert,
}

impl Sender {
    pub(super) fn new(w: &World, name: &str) -> Self {
        let named = identity(name);
        let keys = named.app_keys("shop");
        let cert = cert_for(named.key(), &keys, START - 1000, &["sample-a"]);
        let sender = Self {
            key: IdentityKey::from_secret(named.key().secret_bytes()),
            keys,
            cert,
        };
        let inbox = Inbox::new(PEER_ORIGIN, [3; 32]);
        let policy = IdentityPolicy::default();
        let mut body = IdentityBody::first(named.public(), named.signer_id(), inbox, policy);
        body.apps = vec![listed(&sender.cert)];
        let doc = IdentityDoc::sign(&sender.key, body).unwrap();
        w.homeserver.publish(&doc).unwrap();
        sender
    }

    pub(super) fn pubky(&self) -> [u8; 32] {
        self.key.public()
    }

    /// Publish the next version of its document, with `apps` listed.
    fn publish(&self, w: &World, apps: &[&AppCert]) {
        let held = w.homeserver.identity_doc(&self.pubky()).unwrap();
        let mut body = held.body().clone();
        body.version += 1;
        body.apps = apps.iter().map(|cert| listed(cert)).collect();
        let doc = IdentityDoc::sign(&self.key, body).unwrap();
        w.homeserver.publish(&doc).unwrap();
    }

    /// Another certificate of its app, in no document yet.
    fn renewed(&self, w: &World) -> AppCert {
        cert_for(&self.key, &self.keys, w.clock.now_ms(), &["sample-a"])
    }

    fn note_under(&self, w: &World, cert: &AppCert, to: [u8; 16]) -> u64 {
        let body = json!({ "text": "hello" });
        w.dispatch
            .send(&self.key, &self.keys, cert, "sample.note", body, &[to])
            .unwrap()
            .0
    }

    pub(super) fn note(&self, w: &World, to: [u8; 16]) -> u64 {
        self.note_under(w, &self.cert, to)
    }
}

fn listed(cert: &AppCert) -> ListedApp {
    ListedApp {
        app_id: cert.app_id(),
        cert: cert.hash(),
    }
}

fn held(events: &[AppEvent]) -> Vec<u64> {
    let seq = |event: &AppEvent| match event {
        AppEvent::Held { seq } => Some(*seq),
        _ => None,
    };
    events.iter().filter_map(seq).collect()
}

fn dropped(events: &[AppEvent], entry: u64) -> bool {
    has(
        events,
        |e| matches!(e, AppEvent::MessageDropped { seq, check: 7, .. } if *seq == entry),
    )
}

async fn latent_app(s: &Setup) -> (App, Arc<Latent>) {
    s.join_latent(Arc::new(MemoryStore::new())).await
}

/// The work for `sender`, and its ask.
async fn ask_of(app: &mut App, sender: &Sender) -> (PeerWork, StepAsk) {
    let due = app.work_due();
    let work = due.iter().find(|work| work.contact() == sender.pubky());
    let work = work.expect("the sender is awaited").clone();
    assert!(work.looks_up());
    let ask = app.peer_step(&work, None).await.unwrap().expect("an ask");
    (work, ask)
}

/// The lane of a message to `contact`, and its first ask.
async fn lane_of(s: &Setup, app: &mut App, contact: &Sender) -> (PeerWork, StepAsk) {
    let ids = queue_to(s, app, &[contact.pubky()]).await;
    app.flush_message_apart(&ids[0]).await.unwrap();
    let due = app.work_due();
    let lane = due.last().expect("its lane is due").clone();
    assert!(!lane.looks_up());
    let ask = app.peer_step(&lane, None).await.unwrap().expect("an ask");
    (lane, ask)
}

async fn take(app: &mut App, work: &PeerWork, answer: StepAnswer) {
    assert!(app.peer_step(work, Some(answer)).await.unwrap().is_none());
}

/// Let `call` go on. It must have something left to wait for.
fn poll_pending<F: Future>(call: &mut std::pin::Pin<Box<F>>) {
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(call.as_mut().poll(cx).is_pending());
}

pub(super) async fn drive(app: &mut App) {
    let app = &tokio::sync::Mutex::new(app);
    drive_peers(|turn| async move { turn.run(&mut **app.lock().await).await })
        .await
        .unwrap();
}

/// How many requests the own Dispatch got.
fn own_requests(s: &Setup) -> usize {
    let log = s.router.log();
    log.iter().filter(|r| r.contains(DISPATCH_ORIGIN)).count()
}

/// One sender's Homeserver never answers. The messages of the ten others come in the same
/// read, and the app reads and sends on while that request is open. Once it is answered, the
/// wait for the feed ends and the next read has the message, once.
#[tokio::test]
async fn test_peers_silent_sender_delays_only_its_own_messages() {
    let s = Setup::new(true);
    let (mut app, latent) = latent_app(&s).await;
    let me = app.app_id();
    let others: Vec<Sender> = (0..10)
        .map(|n| Sender::new(&s.w, &format!("sender-{n}")))
        .collect();
    let silent = Sender::new(&s.w, "silent");
    for other in &others {
        app.know(&other.pubky()).await;
    }
    *latent.hangs.lock().unwrap() = Some(silent.pubky());
    let first = silent.note(&s.w, me);
    let mut seqs: Vec<u64> = others.iter().map(|other| other.note(&s.w, me)).collect();
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), seqs);
    assert_eq!(held(&report.events), [first]);
    assert_eq!(report.senders_awaited, 1);
    assert!(app.cursor().seq < first);
    // The read asked nobody else's server.
    assert_eq!(s.reads_of(&silent.pubky()), 0);
    assert!(others.iter().all(|other| s.reads_of(&other.pubky()) == 1));

    let (work, ask) = ask_of(&mut app, &silent).await;
    assert_eq!(format!("{work:?}"), "PeerWork");
    let asked = tokio::spawn(ask.ask());
    while s.reads_of(&silent.pubky()) == 0 {
        tokio::task::yield_now().await;
    }
    assert!(app.work_due().is_empty(), "it is being asked");
    let (_, sent) = app.send(note_to_bob(&s, "meanwhile")).await.unwrap();
    assert!(matches!(sent, Delivery::Accepted { .. }), "{sent:?}");
    seqs.push(others[0].note(&s.w, me));
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), seqs[10..]);
    assert_eq!(report.senders_awaited, 1);
    assert!(!asked.is_finished());

    // The feed's end, past what the messages' own effects added.
    app.receive(None).await.unwrap();
    let mut wait = Box::pin(app.feed_wait(25).wait());
    assert!(poll_once(&mut wait).is_pending());
    *latent.hangs.lock().unwrap() = None;
    take(&mut app, &work, asked.await.unwrap()).await;
    let woken = tokio::time::timeout(Duration::from_secs(10), wait).await;
    assert_eq!(woken, Ok(Woken::Ready), "the answer ends the wait");
    // One taken before the next read ends at once.
    assert_eq!(app.feed_wait(25).wait().await, Woken::Ready);
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [first]);
    assert_eq!(report.senders_awaited, 0);
    assert!(app.cursor().seq >= *seqs.last().unwrap());
    assert!(app.work_due().is_empty());
    assert!(!app.peer_requests.to_judge());
    let report = app.receive(None).await.unwrap();
    assert!(received(&report.events).is_empty());
    assert_eq!(s.reads_of(&silent.pubky()), 1);
}

/// The driver asks all at the same time, and the messages of those who answered are read
/// while one still doesn't. A second driver meanwhile asks nobody twice.
#[tokio::test]
async fn test_peers_driver_takes_each_answer_as_it_comes() {
    let s = Setup::new(false);
    let (mut app, latent) = latent_app(&s).await;
    let me = app.app_id();
    let names = ["silent", "carol", "dave", "erin"];
    let senders = names.map(|name| Sender::new(&s.w, name));
    let seqs: Vec<u64> = senders.iter().map(|sender| sender.note(&s.w, me)).collect();
    *latent.hangs.lock().unwrap() = Some(senders[0].pubky());
    let report = app.receive(None).await.unwrap();
    assert_eq!(held(&report.events), seqs);
    assert_eq!(report.senders_awaited, 4);

    let app = &tokio::sync::Mutex::new(app);
    let start = || {
        Box::pin(drive_peers(|turn| async move {
            turn.run(&mut *app.lock().await).await
        }))
    };
    let mut driving = start();
    let cx = &mut Context::from_waker(Waker::noop());
    for _ in 0..50 {
        assert!(driving.as_mut().poll(cx).is_pending());
    }
    assert!(start().await.is_ok(), "nothing left to ask");
    let report = app.lock().await.receive(None).await.unwrap();
    assert_eq!(received(&report.events), seqs[1..]);
    assert_eq!(report.senders_awaited, 1);
    *latent.hangs.lock().unwrap() = None;
    driving.await.unwrap();
    let report = app.lock().await.receive(None).await.unwrap();
    assert_eq!(received(&report.events), seqs[..1]);
    assert!(
        senders
            .iter()
            .all(|sender| s.reads_of(&sender.pubky()) == 1)
    );
}

/// A failed turn ends the driver, and what it was asking for is due again.
#[tokio::test]
async fn test_peers_driver_ends_with_a_failed_turn() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Sender::new(&s.w, "carol");
    carol.note(&s.w, app.app_id());
    app.receive(None).await.unwrap();
    let mut turns = 0;
    let shared = &tokio::sync::Mutex::new(&mut app);
    let ended = drive_peers(|turn| {
        turns += 1;
        let fails = turns == 2;
        async move {
            if fails {
                return Err(crate::app::Refusal::NotNow("the app is gone".into()).into());
            }
            turn.run(&mut **shared.lock().await).await
        }
    })
    .await;
    assert!(ended.is_err());
    assert_eq!(app.work_due().len(), 1);
}

/// Two messages of one sender make one request, and one who is also written to is asked once for
/// both, whichever wants it first.
#[tokio::test]
async fn test_peers_one_request_for_all_who_want_it() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let me = app.app_id();
    let [carol, dave] = ["carol", "dave"].map(|name| Sender::new(&s.w, name));
    let seqs = [carol.note(&s.w, me), carol.note(&s.w, me)];
    let report = app.receive(None).await.unwrap();
    assert_eq!(report.senders_awaited, 1);
    let (work, ask) = ask_of(&mut app, &carol).await;
    let (lane, lookup) = lane_of(&s, &mut app, &carol).await;
    let (answer, looked_up) = tokio::join!(ask.ask(), lookup.ask());
    take(&mut app, &work, answer).await;
    assert!(
        app.peer_step(&lane, Some(looked_up))
            .await
            .unwrap()
            .is_some()
    );
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), seqs);
    assert_eq!(s.reads_of(&carol.pubky()), 1);

    let seq = dave.note(&s.w, me);
    let (lane, lookup) = lane_of(&s, &mut app, &dave).await;
    let report = app.receive(None).await.unwrap();
    assert_eq!(report.senders_awaited, 1);
    let due = app.work_due();
    assert!(
        due.iter().all(|work| work.contact() != dave.pubky()),
        "it is being asked"
    );
    let answer = lookup.ask().await;
    assert!(app.peer_step(&lane, Some(answer)).await.unwrap().is_some());
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [seq]);
    assert_eq!(s.reads_of(&dave.pubky()), 1);
}

/// A host drops the ask halfway: the sender is due again at once. The app loaded again finds
/// it from what it stored, and the message comes once.
#[tokio::test]
async fn test_peers_dropped_ask_is_asked_anew() {
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let (mut app, latent) = s
        .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let carol = Sender::new(&s.w, "carol");
    let seq = carol.note(&s.w, app.app_id());
    *latent.hangs.lock().unwrap() = Some(carol.pubky());
    app.receive(None).await.unwrap();
    let (work, ask) = ask_of(&mut app, &carol).await;
    {
        let mut asking = pin!(ask.ask());
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(asking.as_mut().poll(cx).is_pending());
        assert!(app.work_due().is_empty());
    }
    assert_eq!(app.work_due(), [work]);
    drop(app);
    let (mut app, _) = s.load_latent(store).await;
    assert_eq!(app.work_due().len(), 1, "known from the store");
    drive(&mut app).await;
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [seq]);
    assert_eq!(s.reads_of(&carol.pubky()), 2);
}

/// An aged copy lists the sender's app, but its Homeserver can't be read: the message is held,
/// neither accepted on that copy nor dropped, and nothing ends the wait for the feed. Each
/// read has it asked again.
#[tokio::test]
async fn test_peers_failed_look_up_judges_nothing() {
    let s = Setup::new(true);
    let (mut app, _) = latent_app(&s).await;
    let carol = Sender::new(&s.w, "carol");
    app.know(&carol.pubky()).await;
    s.w.clock.advance_ms(DOC_CACHE_MS);
    s.w.homeserver.set_down(true);
    let seq = carol.note(&s.w, app.app_id());
    for reads in 2..4 {
        let report = app.receive(None).await.unwrap();
        assert_eq!(held(&report.events), [seq]);
        assert_eq!(report.senders_awaited, 1);
        let mut wait = Box::pin(app.feed_wait(25).wait());
        assert!(poll_once(&mut wait).is_pending());
        drive(&mut app).await;
        assert!(poll_once(&mut wait).is_pending());
        assert!(app.work_due().is_empty(), "not before the next read");
        assert_eq!(s.reads_of(&carol.pubky()), reads);
    }
    s.w.homeserver.set_down(false);
    let report = app.receive_and_look_up(None).await.unwrap();
    assert_eq!(received(&report.events), [seq]);
    assert!(held(&report.events).is_empty(), "told once");
}

/// The sender's app was removed since the aged copy that lists it: its message is dropped by
/// the answer, not accepted on that copy.
#[tokio::test]
async fn test_peers_removed_app_is_not_accepted_on_an_aged_copy() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Sender::new(&s.w, "carol");
    app.know(&carol.pubky()).await;
    s.w.clock.advance_ms(DOC_CACHE_MS);
    carol.publish(&s.w, &[]);
    let seq = carol.note(&s.w, app.app_id());
    let report = app.receive(None).await.unwrap();
    assert_eq!(held(&report.events), [seq]);
    drive(&mut app).await;
    let report = app.receive(None).await.unwrap();
    assert!(dropped(&report.events, seq), "{:?}", report.events);
    assert!(received(&report.events).is_empty());
}

/// A request that began before a message was first held doesn't drop it, though its answer
/// comes after: the sender is asked once more, and that answer does. The next message under a
/// certificate their document doesn't list has them asked again a minute later.
#[tokio::test]
async fn test_peers_answer_older_than_the_message_drops_nothing() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Sender::new(&s.w, "carol");
    app.know(&carol.pubky()).await;
    s.w.clock.advance_ms(DOC_CACHE_MS);
    let read = app.identity_read(&carol.pubky()).await;
    s.w.clock.advance_ms(1_000);
    let renewed = carol.renewed(&s.w);
    let seq = carol.note_under(&s.w, &renewed, app.app_id());
    let report = app.receive(None).await.unwrap();
    assert_eq!(held(&report.events), [seq]);
    app.take_identity(&read).await.unwrap();
    let report = app.receive(None).await.unwrap();
    assert_eq!(held(&report.events), [seq], "{:?}", report.events);
    assert_eq!(report.senders_awaited, 1);
    drive(&mut app).await;
    let report = app.receive(None).await.unwrap();
    assert!(dropped(&report.events, seq), "{:?}", report.events);
    s.w.clock.advance_ms(1_000);
    let seq = carol.note_under(&s.w, &renewed, app.app_id());
    let report = app.receive(None).await.unwrap();
    assert_eq!(held(&report.events), [seq], "{:?}", report.events);
    assert_eq!(report.senders_awaited, 0, "asked less than a minute ago");
    s.w.clock.advance_ms(SENDER_REREAD_MS);
    let report = app.receive(None).await.unwrap();
    assert_eq!(report.senders_awaited, 1);
}

/// A contact read a moment ago renews their app and writes: they are asked at once, however
/// lately they were, and the next read takes the message.
#[tokio::test]
async fn test_peers_renewal_right_after_a_look_up() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Sender::new(&s.w, "carol");
    s.w.clock.advance_ms(1_000);
    app.know(&carol.pubky()).await;
    let renewed = carol.renewed(&s.w);
    carol.publish(&s.w, &[&renewed]);
    let seq = carol.note_under(&s.w, &renewed, app.app_id());
    let report = app.receive(None).await.unwrap();
    assert_eq!(held(&report.events), [seq], "{:?}", report.events);
    assert_eq!(report.senders_awaited, 1);
    drive(&mut app).await;
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [seq], "{:?}", report.events);
}

/// The sender's new document came, but its commit failed: the read judges nothing. The message
/// under the certificate only that document lists is held, and comes once they were asked again.
#[tokio::test]
async fn test_peers_answer_that_is_not_committed_drops_nothing() {
    for lookup in [false, true] {
        let s = Setup::new(false);
        let inner = Arc::new(MemoryStore::new());
        let store = Arc::new(FaultStore::new(inner, StoreFault::None));
        let (mut app, _) = s
            .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
            .await;
        let carol = Sender::new(&s.w, "carol");
        app.know(&carol.pubky()).await;
        s.w.clock.advance_ms(1_000);
        let renewed = carol.renewed(&s.w);
        carol.publish(&s.w, &[&renewed]);
        let seq = carol.note_under(&s.w, &renewed, app.app_id());
        let report = app.receive(None).await.unwrap();
        assert_eq!(held(&report.events), [seq]);
        s.w.clock.advance_ms(1_000);
        store.fail_put_once(b"ident/");
        let failed = if lookup {
            let begun = app.begin_identity_lookup(&carol.pubky(), true).await;
            let answer = begun.unwrap().ask.unwrap().ask().await;
            app.continue_identity_lookup(answer).await.is_err()
        } else {
            let (work, ask) = ask_of(&mut app, &carol).await;
            let failed = app.peer_step(&work, Some(ask.ask().await)).await.is_err();
            assert!(app.work_due().is_empty(), "not before the next read");
            failed
        };
        assert!(failed && app.awaits_first_answers());
        let report = app.receive(None).await.unwrap();
        assert_eq!(held(&report.events), [seq], "{:?}", report.events);
        assert_eq!(report.senders_awaited, 1);
        drive(&mut app).await;
        let report = app.receive(None).await.unwrap();
        assert_eq!(received(&report.events), [seq], "{:?}", report.events);
    }
}

/// A read already under way as the message is met may bring a document older than it, so it
/// drops nothing, also when the device clock shows the same time for both, or was set back in
/// between. The next read does judge it.
#[tokio::test]
async fn test_peers_read_open_as_a_message_is_met_drops_nothing() {
    for (stored, back_ms) in [(false, 0), (false, 1_000), (true, 0), (true, 1_000)] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let carol = Sender::new(&s.w, "carol");
        app.know(&carol.pubky()).await;
        s.w.clock.advance_ms(DOC_CACHE_MS);
        let renewed = carol.renewed(&s.w);
        if stored {
            app.config.park_after_ms = 0;
        }
        let (lane, ask) = lane_of(&s, &mut app, &carol).await;
        s.w.clock.advance_ms(2_000);
        let older = ask.ask().await;
        let began_ms = s.w.clock.now_ms();
        s.w.clock.set_ms(began_ms - back_ms);
        carol.publish(&s.w, &[&renewed]);
        let seq = carol.note_under(&s.w, &renewed, app.app_id());
        app.receive(None).await.unwrap();
        assert_eq!(app.stored_seqs() == [seq], stored);
        s.w.clock.set_ms(began_ms);
        drop(app.peer_step(&lane, Some(older)).await.unwrap());
        for _ in 0..2 {
            let report = app.receive(None).await.unwrap();
            assert!(!dropped(&report.events, seq), "{:?}", report.events);
            assert_eq!(report.senders_awaited, 1);
        }
        drive(&mut app).await;
        let report = app.receive(None).await.unwrap();
        assert_eq!(received(&report.events), [seq], "{:?}", report.events);
    }
}

/// The sender's Homeserver is down, and a newer document came from their Dispatch. A message
/// waits under a certificate the copy held didn't list, on the feed or stored: it is tried by
/// the newer one, and accepted if that lists it. If it doesn't, only the Homeserver's answer to
/// a later request drops it.
#[tokio::test]
async fn test_peers_newer_document_from_elsewhere_judges_a_message() {
    for (stored, lists) in [(false, true), (true, true), (false, false), (true, false)] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let carol = Sender::new(&s.w, "carol");
        app.know(&carol.pubky()).await;
        s.w.clock.advance_ms(1_000);
        let renewed = carol.renewed(&s.w);
        if stored {
            app.config.park_after_ms = 0;
        }
        let seq = carol.note_under(&s.w, &renewed, app.app_id());
        assert_eq!(app.receive(None).await.unwrap().senders_awaited, 1);
        assert_eq!(app.stored_seqs() == [seq], stored);
        s.w.homeserver.set_down(true);
        drive(&mut app).await;
        carol.publish(&s.w, &[if lists { &renewed } else { &carol.cert }]);
        let newer = s.w.homeserver.identity_doc(&carol.pubky()).unwrap();
        let source = CopySource::Dispatch(s.w.clock.now_ms());
        app.observe_peer_copy(&carol.pubky(), newer, source)
            .await
            .unwrap();
        assert_eq!(app.feed_wait(1).wait().await, Woken::Ready);
        let report = app.receive(None).await.unwrap();
        assert!(!dropped(&report.events, seq), "{:?}", report.events);
        assert_eq!(received(&report.events) == [seq], lists);
        if lists {
            continue;
        }
        s.w.clock.advance_ms(SENDER_REREAD_MS);
        s.w.homeserver.set_down(false);
        assert_eq!(app.receive(None).await.unwrap().senders_awaited, 1);
        drive(&mut app).await;
        let report = app.receive(None).await.unwrap();
        assert!(dropped(&report.events, seq), "{:?}", report.events);
    }
}

/// Two messages of one sender, whose Homeserver is down, and a fresh document that lists the
/// app of the first alone. That the second was tried by it doesn't keep the first, stored
/// before the app was loaded or while no fresh copy was held, from being tried by it too.
#[tokio::test]
async fn test_peers_message_not_tried_by_the_copy_held_is_tried() {
    for loaded in [true, false] {
        let s = Setup::new(false);
        let store = Arc::new(MemoryStore::new());
        let (mut app, _) = s.join_latent(Arc::clone(&store) as _).await;
        let me = app.app_id();
        let carol = Sender::new(&s.w, "carol");
        let unlisted = carol.renewed(&s.w);
        let doc = s.w.homeserver.identity_doc(&carol.pubky()).unwrap();
        s.w.homeserver.set_down(true);
        let from_dispatch = || (doc.clone(), CopySource::Dispatch(s.w.clock.now_ms()));
        let first = if loaded {
            app.config.park_after_ms = 0;
            let first = carol.note(&s.w, me);
            app.receive(None).await.unwrap();
            let (copy, source) = from_dispatch();
            app.observe_peer_copy(&carol.pubky(), copy, source)
                .await
                .unwrap();
            drop(app);
            app = s.load_latent(store).await.0;
            carol.note_under(&s.w, &unlisted, me);
            app.receive(None).await.unwrap();
            first
        } else {
            let (copy, source) = from_dispatch();
            app.observe_peer_copy(&carol.pubky(), copy, source)
                .await
                .unwrap();
            app.config.park_after_ms = 0;
            carol.note_under(&s.w, &unlisted, me);
            app.receive(None).await.unwrap();
            s.w.clock.advance_ms(DOC_CACHE_MS);
            let first = carol.note(&s.w, me);
            app.receive(None).await.unwrap();
            let (copy, source) = from_dispatch();
            app.observe_peer_copy(&carol.pubky(), copy, source)
                .await
                .unwrap();
            first
        };
        assert!(app.stored_seqs().contains(&first));
        drive(&mut app).await;
        assert!(app.awaits_first_answers());
        let report = app.receive(None).await.unwrap();
        assert_eq!(received(&report.events), [first], "{:?}", report.events);
        // The other waits on, and its sender is asked for it.
        assert_eq!(report.senders_awaited, 1);
        let asked = s.reads_of(&carol.pubky());
        drive(&mut app).await;
        assert_eq!(s.reads_of(&carol.pubky()), asked + 1);
        assert!(!app.awaits_first_answers());
    }
}

/// An answer with an older document, taken after a newer one, takes nothing back.
#[tokio::test]
async fn test_peers_older_answer_after_a_newer_copy() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Sender::new(&s.w, "carol");
    let me = app.app_id();
    let first = carol.note(&s.w, me);
    app.receive(None).await.unwrap();
    let (work, ask) = ask_of(&mut app, &carol).await;
    let older = ask.ask().await;
    s.w.clock.advance_ms(1_000);
    let renewed = carol.renewed(&s.w);
    carol.publish(&s.w, &[&renewed]);
    app.know(&carol.pubky()).await;
    take(&mut app, &work, older).await;
    let second = carol.note_under(&s.w, &renewed, me);
    let report = app.receive(None).await.unwrap();
    assert!(dropped(&report.events, first), "{:?}", report.events);
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [second]);
}

/// An identity seen equivocating while its request was out: an answer with one of those two
/// documents counts for nothing, and it isn't asked again right after.
#[tokio::test]
async fn test_peers_equivocation_while_the_ask_is_out() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Sender::new(&s.w, "carol");
    let one = s.w.homeserver.identity_doc(&carol.pubky()).unwrap();
    let mut body = one.body().clone();
    body.apps.clear();
    let two = IdentityDoc::sign(&carol.key, body).unwrap();
    app.know(&carol.pubky()).await;
    s.w.clock.advance_ms(DOC_CACHE_MS);
    let seq = carol.note(&s.w, app.app_id());
    app.receive(None).await.unwrap();
    let (work, ask) = ask_of(&mut app, &carol).await;
    let answer = ask.ask().await;
    s.w.homeserver.publish(&two).unwrap();
    app.know(&carol.pubky()).await;
    take(&mut app, &work, answer).await;
    let report = app.receive(None).await.unwrap();
    assert_eq!(held(&report.events), [seq]);
    assert_eq!(report.senders_awaited, 0);
    assert!(app.work_due().is_empty());
}

/// A host that asks nobody: the message is held, then stored locally after the bounded wait,
/// and isn't lost. The app loaded again has its sender asked, and the message comes.
#[tokio::test]
async fn test_peers_nobody_asked_loses_nothing() {
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let (mut app, _) = s
        .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let carol = Sender::new(&s.w, "carol");
    let seq = carol.note(&s.w, app.app_id());
    assert_eq!(held(&app.receive(None).await.unwrap().events), [seq]);
    s.w.clock.advance_ms(app.config.park_after_ms + 1);
    app.receive(None).await.unwrap();
    assert_eq!(app.stored_seqs(), [seq]);
    assert!(app.cursor().seq >= seq);
    let report = app.receive(None).await.unwrap();
    assert_eq!(report.senders_awaited, 1);
    assert_eq!(s.reads_of(&carol.pubky()), 0);
    drop(app);
    let (mut app, _) = s.load_latent(store).await;
    assert_eq!(app.work_due().len(), 1, "known from the store");
    drive(&mut app).await;
    assert_eq!(app.feed_wait(25).wait().await, Woken::Ready);
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [seq]);
    assert!(app.stored_seqs().is_empty());
}

/// As many messages stored as there may be, all but one of two senders who don't answer: one is
/// being asked, the other failed. The one of the sender who answers is judged by the first
/// read after, whatever turn the round of the retries is at.
#[tokio::test]
async fn test_peers_senders_who_do_not_answer_take_no_turn_of_another() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let me = app.app_id();
    let [silent, gone, carol] = ["silent", "gone", "carol"].map(|name| Sender::new(&s.w, name));
    for _ in 0..64 {
        silent.note(&s.w, me);
    }
    let seq = carol.note(&s.w, me);
    for _ in 0..63 {
        gone.note(&s.w, me);
    }
    while app.receive(None).await.unwrap().more {}
    s.w.clock.advance_ms(app.config.park_after_ms + 1);
    while app.receive(None).await.unwrap().more {}
    assert_eq!(app.stored_seqs().len(), 128);
    let round = app.state.feed.parked_round();
    for _ in 0..3 {
        let report = app.receive(None).await.unwrap();
        assert_eq!(report.senders_awaited, 3);
    }
    assert!(app.state.feed.parked_round() == round, "none took a turn");
    let (_, _out) = ask_of(&mut app, &silent).await;
    let (work, ask) = ask_of(&mut app, &gone).await;
    s.w.homeserver.set_down(true);
    let answer = ask.ask().await;
    s.w.homeserver.set_down(false);
    take(&mut app, &work, answer).await;
    let (work, ask) = ask_of(&mut app, &carol).await;
    take(&mut app, &work, ask.ask().await).await;
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [seq]);
    assert_eq!(app.stored_seqs().len(), 127);
}

/// The messages of 40 senders who don't answer are stored. A read has only some of them asked
/// again, and the reads go round them all.
#[tokio::test]
async fn test_peers_senders_of_stored_messages_are_asked_again_in_turn() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let me = app.app_id();
    for n in 0..40 {
        Sender::new(&s.w, &format!("away {n}")).note(&s.w, me);
    }
    while app.receive(None).await.unwrap().more {}
    s.w.clock.advance_ms(app.config.park_after_ms + 1);
    while app.receive(None).await.unwrap().more {}
    assert_eq!(app.stored_seqs().len(), 40);
    s.w.homeserver.set_down(true);
    drive(&mut app).await;

    let mut asked = BTreeSet::new();
    for _ in 0..3 {
        let report = app.receive(None).await.unwrap();
        assert_eq!(report.senders_awaited, PARKED_RETRIES_PER_READ);
        asked.extend(app.work_due().iter().map(PeerWork::contact));
        drive(&mut app).await;
    }
    assert_eq!(asked.len(), 40);

    // Those still to be asked take no place of another's.
    for awaited in [16, 32, 40, 40] {
        let report = app.receive(None).await.unwrap();
        assert_eq!(report.senders_awaited, awaited);
    }
}

/// A read asked for before the app was closed, for a message to send or for one that waits, may
/// bring a document older than a message met since the load, so it drops nothing, and its sender
/// is still to be asked once, also when it failed. The next read does judge it.
#[tokio::test]
async fn test_peers_read_of_an_earlier_load_drops_nothing() {
    for (in_lane, failed) in [(false, false), (false, true), (true, false), (true, true)] {
        let s = Setup::new(false);
        let store = Arc::new(MemoryStore::new());
        let (mut app, _) = s.join_latent(Arc::clone(&store) as _).await;
        let me = app.app_id();
        let carol = Sender::new(&s.w, "carol");
        app.know(&carol.pubky()).await;
        s.w.clock.advance_ms(DOC_CACHE_MS);
        let (work, ask) = if in_lane {
            lane_of(&s, &mut app, &carol).await
        } else {
            carol.note(&s.w, me);
            app.receive(None).await.unwrap();
            ask_of(&mut app, &carol).await
        };
        s.w.homeserver.set_down(failed);
        let older = ask.ask().await;
        s.w.homeserver.set_down(false);
        drop(app);
        let (mut app, _) = s.load_latent(store).await;
        s.w.clock.advance_ms(1_000);
        let renewed = carol.renewed(&s.w);
        carol.publish(&s.w, &[&renewed]);
        let seq = carol.note_under(&s.w, &renewed, me);
        let report = app.receive(None).await.unwrap();
        assert!(held(&report.events).contains(&seq));
        take(&mut app, &work, older).await;
        let report = app.receive(None).await.unwrap();
        assert!(held(&report.events).contains(&seq), "{:?}", report.events);
        assert_eq!(report.senders_awaited, 1);
        assert!(app.awaits_first_answers(), "{in_lane} {failed}");
        drive(&mut app).await;
        let report = app.receive(None).await.unwrap();
        assert!(
            received(&report.events).contains(&seq),
            "{:?}",
            report.events
        );
    }
}

/// Once the messages of senders who never answered are gone, evicted by the bounds of saved
/// inputs or forgotten by the host, nothing is kept of those senders.
#[tokio::test]
async fn test_peers_nothing_is_kept_of_senders_no_message_waits_for() {
    for forgotten in [false, true] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let me = app.app_id();
        for n in 0..40 {
            Sender::new(&s.w, &format!("away {n}")).note(&s.w, me);
        }
        while app.receive(None).await.unwrap().more {}
        s.w.clock.advance_ms(app.config.park_after_ms + 1);
        while app.receive(None).await.unwrap().more {}
        assert_eq!(app.stored_seqs().len(), 40);
        s.w.homeserver.set_down(true);
        drive(&mut app).await;
        assert_eq!(app.receive(None).await.unwrap().senders_awaited, 16);
        assert_eq!(app.peer_requests.sizes(), [40, 40, 0, 40]);
        if forgotten {
            s.w.clock.advance_ms(DOC_CACHE_MS);
            for entry in app.parked_entries().await.unwrap() {
                app.forget_parked(entry.stored_id, &entry.hash)
                    .await
                    .unwrap();
            }
        } else {
            // The first read brings the service time they are too old by.
            s.w.clock.advance_ms(MAX_UNVERIFIED_AGE_MS);
            app.receive(None).await.unwrap();
            assert_eq!(app.receive(None).await.unwrap().senders_awaited, 0);
        }
        assert!(app.stored_seqs().is_empty());
        assert_eq!(app.peer_requests.sizes(), [0; 4]);
        assert!(app.peer_requests.kept_page().is_none());
        assert!(app.work_due().is_empty());
    }
}

/// The service lost a message whose sender is awaited, and a commit of the read that passes it
/// fails, whichever. The message is held again once the state is loaded, so its sender is
/// awaited on, and no longer once a read passed it.
#[tokio::test]
async fn test_peers_senders_are_awaited_on_after_a_failed_commit() {
    let (mut first, mut last, mut passed) = (0, 0, 0);
    for nth in 0.. {
        let fault = match nth {
            0 => StoreFault::None,
            _ if first + nth > last => break,
            _ => StoreFault::FailBefore(first + nth),
        };
        let s = Setup::new(false);
        let store = Arc::new(FaultStore::new(Arc::new(MemoryStore::new()), fault));
        let (mut app, _) = s.join_latent(Arc::clone(&store) as _).await;
        let carol = Sender::new(&s.w, "carol");
        let seq = carol.note(&s.w, app.app_id());
        assert_eq!(app.receive(None).await.unwrap().senders_awaited, 1);
        first = store.commits();
        s.w.dispatch.lose_entry(seq);
        loop {
            match app.receive(None).await {
                Ok(report) if report.more => {}
                Ok(_) => break,
                Err(_) => {
                    passed += u32::from(!app.state.feed.held().contains_key(&seq));
                    assert!(app.awaits_first_answers(), "commit {nth}");
                }
            }
        }
        assert!(!app.awaits_first_answers(), "commit {nth}");
        assert_eq!(app.peer_requests.sizes()[0], 0);
        if nth == 0 {
            last = store.commits();
        }
    }
    assert!(
        passed > 0,
        "a commit fails after the message was passed in memory"
    );
}

/// 500 unknown senders write: no more than the limit are asked at the same time, also with a
/// second driver beside the first, and each is asked once.
#[tokio::test]
async fn test_peers_many_senders_are_asked_few_at_a_time() {
    let s = Setup::new(false);
    let (mut app, latent) = latent_app(&s).await;
    let me = app.app_id();
    let senders: Vec<Sender> = (0..500)
        .map(|n| Sender::new(&s.w, &format!("sender {n}")))
        .collect();
    let mut seqs: Vec<u64> = senders.iter().map(|sender| sender.note(&s.w, me)).collect();
    let mut told = Vec::new();
    while told.len() < seqs.len() {
        while app.receive(None).await.unwrap().more {}
        assert!(app.work_due().len() <= PEERS_ASKED_AT_ONCE);
        {
            let silent = senders.iter().map(Sender::pubky).collect();
            *latent.silent.lock().unwrap() = silent;
            let app = &tokio::sync::Mutex::new(&mut app);
            let start = || {
                Box::pin(drive_peers(|turn| async move {
                    turn.run(&mut **app.lock().await).await
                }))
            };
            let mut first = start();
            for _ in 0..50 {
                poll_pending(&mut first);
            }
            start().await.unwrap();
            latent.silent.lock().unwrap().clear();
            first.await.unwrap();
        }
        let before = told.len();
        loop {
            let report = app.receive(None).await.unwrap();
            told.extend(received(&report.events));
            if !report.more {
                break;
            }
        }
        assert!(told.len() > before, "each round brings messages");
    }
    told.sort_unstable();
    seqs.sort_unstable();
    assert_eq!(told, seqs);
    assert_eq!(latent.under_way.lock().unwrap().1, PEERS_ASKED_AT_ONCE);
    assert!(
        senders
            .iter()
            .all(|sender| s.reads_of(&sender.pubky()) == 1)
    );
}

/// More senders than may be asked at once need no request, as after a load with fresh copies of
/// their documents. They leave their places to the others, who don't wait for the one who is
/// asked and doesn't answer.
#[tokio::test]
async fn test_peers_senders_who_need_no_request_leave_their_places() {
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let (mut app, _) = s.join_latent(Arc::clone(&store) as _).await;
    let me = app.app_id();
    let mut senders: Vec<Sender> = (0..2 * PEERS_ASKED_AT_ONCE)
        .map(|n| Sender::new(&s.w, &format!("sender {n}")))
        .collect();
    senders.sort_unstable_by_key(Sender::pubky);
    for sender in &senders {
        sender.note(&s.w, me);
    }
    while app.receive(None).await.unwrap().more {}
    for sender in &senders[1..] {
        app.know(&sender.pubky()).await;
    }
    drop(app);
    let (app, latent) = s.load_latent(store).await;
    assert_eq!(app.senders_awaited(), senders.len());
    *latent.silent.lock().unwrap() = [senders[0].pubky()].into();
    let app = &tokio::sync::Mutex::new(app);
    let mut driving = Box::pin(drive_peers(|turn| async move {
        turn.run(&mut *app.lock().await).await
    }));
    for _ in 0..50 {
        poll_pending(&mut driving);
    }
    assert_eq!(app.lock().await.senders_awaited(), 1);
}

/// Contacts written to and senders the app knows nothing of share the places, half for each, and a
/// message the host sends at once needs none.
#[tokio::test]
async fn test_peers_contacts_and_senders_share_the_places() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let me = app.app_id();
    let mut to = Vec::new();
    for n in 0..40 {
        Sender::new(&s.w, &format!("sender {n}")).note(&s.w, me);
        to.push(Sender::new(&s.w, &format!("contact {n}")).pubky());
    }
    assert_eq!(app.receive(None).await.unwrap().senders_awaited, 40);
    assert_eq!(app.work_due().len(), 40);
    queue_to(&s, &mut app, &to).await;
    app.flush_outbox_apart().await.unwrap();
    let due = app.work_due();
    assert_eq!(due.len(), PEERS_ASKED_AT_ONCE);
    let contacts = due.iter().filter(|work| to.contains(&work.contact()));
    assert_eq!(contacts.count(), PEERS_ASKED_AT_ONCE / 2);
    let mut asks = Vec::new();
    while let Some(work) = app.work_due().first() {
        asks.push(app.peer_step(work, None).await.unwrap().expect("an ask"));
    }
    assert_eq!(asks.len(), PEERS_ASKED_AT_ONCE);
    let carol = Sender::new(&s.w, "carol").pubky();
    let ids = queue_to(&s, &mut app, &[carol]).await;
    app.flush_message_apart(&ids[0]).await.unwrap();
    assert!(app.work_due().is_empty());
    app.flush_message_at_once(&ids[0]).await.unwrap();
    assert_eq!(app.work_due()[0].contact(), carol);
    asks.pop();
    assert_eq!(app.work_due().len(), 1, "it counts");
    asks.pop();
    assert_eq!(app.work_due().len(), 2);
}

/// One call that reads twice tells the events of both reads, each once, and ends where the
/// second did. What a page of the first said of the held cursor isn't lost.
#[tokio::test]
async fn test_peers_receive_and_look_up_reports_both_reads() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let me = app.app_id();
    let [carol, dave] = ["carol", "dave"].map(|name| Sender::new(&s.w, name));
    app.peer_identity(&dave.pubky(), false).await.unwrap();
    let seqs = [carol.note(&s.w, me), dave.note(&s.w, me)];
    let report = app.receive_and_look_up(None).await.unwrap();
    assert_eq!(received(&report.events), [seqs[1], seqs[0]]);
    assert!(held(&report.events).is_empty());
    assert!(report.cursor.seq >= seqs[1]);
    assert_eq!(report.held_cursor, Some(HeldCursor::Clean));

    let ahead = Some(HeldCursor::Ahead {
        held: 9,
        position: 3,
    });
    let unknown = Some(HeldCursor::Unknown);
    let clean = Some(HeldCursor::Clean);
    for (first, second, both) in [
        (ahead, clean, ahead),
        (unknown, clean, unknown),
        (clean, unknown, unknown),
        (ahead, None, ahead),
        (None, clean, clean),
        (None, None, None),
    ] {
        let said = |held_cursor| ReceiveReport {
            held_cursor,
            ..ReceiveReport::default()
        };
        assert_eq!(said(second).after(&said(first)).held_cursor, both);
    }
}

/// A read that stopped would stop there again, so it isn't made twice: the call the protocol
/// failed is tried once. The sender is asked all the same, so the next read judges his message
/// in its place, before it goes on to his block. An app halted since awaits nobody.
#[tokio::test]
async fn test_peers_receive_and_look_up_tries_a_failed_call_once() {
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let permissions = [Permission::ListsRead, Permission::ReplyAdd];
    let mut reader = join_holding(&w, "reader", &permissions).await;
    let bob = w.bob.public();
    let (seq, _) = w.note(reader.app_id(), "hello");
    manager.deny(&[1; 32]).await.unwrap();
    manager.deny(&bob).await.unwrap();
    *w.protocol.failing_deny.lock().unwrap() = 1;
    let report = reader.receive_and_look_up(None).await.unwrap();
    assert!(report.stopped);
    assert_eq!(held(&report.events), [seq]);
    assert_eq!(report.senders_awaited, 0);
    assert_eq!(w.homeserver.identity_reads(&bob), 1);
    assert!(denies(&w.protocol).is_empty(), "not tried again");
    assert_eq!(reader.owed_protocol_calls().await.unwrap(), 1);

    let report = reader.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [seq], "{:?}", report.events);
    assert_eq!(denies(&w.protocol), [([1; 32], true), (bob, true)]);

    w.clock.advance_ms(DOC_CACHE_MS);
    let carol = Sender::new(&w, "carol");
    carol.note(&w, reader.app_id());
    assert_eq!(reader.receive(None).await.unwrap().senders_awaited, 1);
    let reason = "test".to_owned();
    reader.raise(Alarm::Rollback { reason }).await;
    assert_eq!(reader.senders_awaited(), 0);
}

/// Neither cancelling the sender lookup nor failing its second read delivers
/// the first read's duties. Inspecting their IDs cannot authorize a write.
#[tokio::test]
async fn test_peers_unfinished_lookup_keeps_duties_until_handled() {
    for cancel in [true, false] {
        let s = Setup::new(false);
        let store = Arc::new(FaultStore::new(
            Arc::new(MemoryStore::new()),
            StoreFault::None,
        ));
        let (mut app, latent) = s.join_latent(Arc::clone(&store) as _).await;
        let carol = Sender::new(&s.w, "carol");
        let seq = carol.note(&s.w, app.app_id());
        let mut tx = app.tx().unwrap();
        app.keep_duty(
            &mut tx,
            crate::app::events::Duty::KeptBatchDropped { batch_id: [9; 16] },
        )
        .unwrap();
        app.commit(tx).await.unwrap();

        if cancel {
            *latent.hangs.lock().unwrap() = Some(carol.pubky());
            let mut lookup = Box::pin(app.receive_and_look_up(None));
            poll_pending(&mut lookup);
            assert_eq!(latent.under_way.lock().unwrap().0, 1);
        } else {
            store.fail_put_once(b"pending/effect");
            assert!(app.receive_and_look_up(None).await.is_err());
        }

        let pending = app.pending_duty_events().await.unwrap();
        let [duty] = pending.as_slice() else {
            panic!("{pending:?}")
        };
        let id = duty.event.id().unwrap();
        let owner = duty.owners.first().unwrap();
        let writes = [crate::app::LocalWrite::Put {
            key: b"handled".to_vec(),
            value: vec![1],
        }];
        assert!(matches!(
            app.ack_event_with(owner, id, &writes).await,
            Err(crate::app::AppError::Refused(crate::app::Refusal::Usage(_)))
        ));
        assert_eq!(app.protocol_get(owner, b"handled").await.unwrap(), None);
        app.ack_events(id).await.unwrap();
        assert_eq!(app.pending_duty_events().await.unwrap(), pending);

        let delivered = app.take_events();
        assert!(held(&delivered).contains(&seq));
        assert_eq!(
            delivered
                .iter()
                .filter_map(AppEvent::id)
                .collect::<Vec<_>>(),
            [id]
        );
        app.ack_event_with(owner, id, &writes).await.unwrap();
        assert_eq!(
            app.protocol_get(owner, b"handled").await.unwrap(),
            Some(vec![1])
        );
        assert!(app.pending_duty_events().await.unwrap().is_empty());
    }
}

/// The second read of such a call fails: what the first told, the held messages among it, stays
/// queued. One that goes well tells a message still held once.
#[tokio::test]
async fn test_peers_receive_and_look_up_keeps_what_the_first_read_told() {
    for fails in [true, false] {
        let s = Setup::new(false);
        let store = Arc::new(FaultStore::new(
            Arc::new(MemoryStore::new()),
            StoreFault::None,
        ));
        let (mut app, _) = s.join_latent(Arc::clone(&store) as _).await;
        let me = app.app_id();
        let [carol, dave] = ["carol", "dave"].map(|name| Sender::new(&s.w, name));
        s.w.homeserver.remove(dave.pubky(), IDENTITY_PATH);
        let seqs = [&dave, &carol].map(|sender| sender.note(&s.w, me));
        if fails {
            // No message of the first read has an effect.
            store.fail_put_once(b"pending/effect");
        }
        let result = app.receive_and_look_up(None).await;
        assert_eq!(result.is_err(), fails);
        let events = result.map_or_else(|_| app.take_events(), |report| report.events);
        if fails {
            assert!(held(&events).starts_with(&seqs), "{events:?}");
        } else {
            assert_eq!(held(&events), seqs[..1], "{events:?}");
        }
        assert_eq!(received(&events) == seqs[1..], !fails);
    }
}

/// A restored app isn't caught up before each sender was asked once, those past the places
/// included. The end of the last request has it read again at once, also with several who don't
/// answer, and only then. After a load they are asked once more. No sender who can't be read
/// holds it up after that.
#[tokio::test]
async fn test_peers_restored_app_is_caught_up_once_all_were_asked() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = app.backup().await.unwrap();
    let me = app.app_id();
    drop(app);
    let senders: Vec<Sender> = (0..PEERS_ASKED_AT_ONCE + 3)
        .map(|n| Sender::new(&w, &format!("sender {n}")))
        .collect();
    let seqs: Vec<u64> = senders.iter().map(|sender| sender.note(&w, me)).collect();
    let env = w.env();
    let mut app = App::restore(env.clone(), w.protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    let mut woken = Vec::new();
    for loaded in [false, true] {
        if loaded {
            drop(app);
            app = App::load(env.clone(), w.protocol.clone(), World::config(), me)
                .await
                .unwrap();
        }
        while app.receive(None).await.unwrap().more {}
        assert!(app.reconcile_mode() && app.awaits_first_answers());
        assert_eq!(app.work_due().len(), PEERS_ASKED_AT_ONCE);
        w.homeserver.set_down(true);
        for left in (0..senders.len()).rev() {
            let work = app.work_due().into_iter().find(|work| !work.unreached());
            let work = work.expect("a sender not asked yet");
            // One dropped halfway counts on, and is asked again.
            drop(app.peer_step(&work, None).await.unwrap().unwrap());
            assert!(app.awaits_first_answers());
            let ask = app.peer_step(&work, None).await.unwrap().unwrap();
            let answer = ask.ask().await;
            assert!(app.awaits_first_answers(), "not taken yet");
            assert!(!app.peer_requests.to_judge());
            take(&mut app, &work, answer).await;
            assert_eq!(app.peer_requests.to_judge(), left == 0);
        }
        assert!(app.awaits_first_answers(), "not read yet");
        woken.push(app.feed_wait(1).wait().await);
        let report = app.receive_and_look_up(None).await.unwrap();
        assert_eq!(held(&report.events), seqs);
        assert!(!app.awaits_first_answers());
        assert!(!app.peer_requests.to_judge(), "read again once");
        w.homeserver.set_down(false);
    }
    assert_eq!(woken, [Woken::Ready; 2]);
}

/// A sender the host put off, asked already or not, is left until the next read of the feed.
/// They still count as one to be asked, so a restored app isn't caught up without them.
#[tokio::test]
async fn test_peers_sender_put_off_is_still_to_be_asked() {
    for (asked, stored) in [(false, false), (true, false), (false, true)] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        if stored {
            app.config.park_after_ms = 0;
        }
        let carol = Sender::new(&s.w, "carol");
        let seq = carol.note(&s.w, app.app_id());
        app.receive(None).await.unwrap();
        assert_eq!(app.stored_seqs() == [seq], stored);
        let work = app.work_due().remove(0);
        if asked {
            drop(app.peer_step(&work, None).await.unwrap().unwrap());
        }
        for _ in 0..2 {
            app.put_off(&work);
            assert!(app.work_due().is_empty() && app.awaits_first_answers());
        }
        assert!(app.peer_step(&work, None).await.unwrap().is_none());
        assert_eq!(app.receive(None).await.unwrap().senders_awaited, 1);
        assert_eq!(app.work_due(), std::slice::from_ref(&work));
        drive(&mut app).await;
        let report = app.receive(None).await.unwrap();
        assert_eq!(received(&report.events), [seq]);
    }
}

/// The place of a sender the host put off goes to the next one, though their look-up goes on.
#[tokio::test]
async fn test_peers_sender_put_off_leaves_the_place() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    for n in 0..=PEERS_ASKED_AT_ONCE {
        Sender::new(&s.w, &format!("sender-{n}")).note(&s.w, app.app_id());
    }
    app.receive(None).await.unwrap();
    let asked = app.work_due();
    assert_eq!(asked.len(), PEERS_ASKED_AT_ONCE);
    let mut held = Vec::new();
    for work in &asked {
        held.push(app.peer_step(work, None).await.unwrap().unwrap());
    }
    assert!(app.work_due().is_empty(), "every place is taken");
    app.put_off(&asked[0]);
    let next = app.work_due();
    assert_eq!(next.len(), 1);
    assert!(!asked.contains(&next[0]));
}

/// An app restored from a backup, whose feed shows a message of carol's, read to its end.
async fn restored(w: &World) -> (App, Sender, u64) {
    let mut app = w.join("wallet").await;
    let backup = app.backup().await.unwrap();
    let me = app.app_id();
    drop(app);
    let carol = Sender::new(w, "carol");
    let seq = carol.note(w, me);
    let mut app = App::restore(w.env(), w.protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    while app.receive(None).await.unwrap().more {}
    assert!(app.reconcile_mode() && app.awaits_first_answers());
    (app, carol, seq)
}

/// A sender's Homeserver serves an older document than the app holds: no message can be judged
/// by it, so it was asked in vain. It holds a restored app up for one request, and has it read
/// again at once only that one time, however often and long it goes on. The same goes for one
/// seen equivocating, whose messages only a later document judges.
#[tokio::test]
async fn test_peers_older_document_holds_a_restored_app_up_once() {
    for equivocates in [false, true] {
        let w = World::new();
        let (mut app, carol, seq) = restored(&w).await;
        let older = w.homeserver.identity_doc(&carol.pubky()).unwrap();
        carol.publish(&w, &[&carol.cert]);
        let newer = w.homeserver.identity_doc(&carol.pubky()).unwrap();
        app.observe_peer_copy(&carol.pubky(), newer.clone(), CopySource::Directory)
            .await
            .unwrap();
        if equivocates {
            contradict(&mut app, &carol, &newer).await;
        }
        w.homeserver.publish(&older).unwrap();
        drive(&mut app).await;
        assert_eq!(app.feed_wait(1).wait().await, Woken::Ready);
        for wait_ms in [0, 0, DOC_CACHE_MS] {
            w.clock.advance_ms(wait_ms);
            let report = app.receive(None).await.unwrap();
            assert_eq!(held(&report.events), [seq], "{:?}", report.events);
            assert_eq!(report.senders_awaited, 1, "asked again all the same");
            assert!(!app.awaits_first_answers(), "{equivocates}");
            drive(&mut app).await;
            assert!(!app.peer_requests.to_judge(), "read again once");
        }
        w.homeserver.publish(&newer).unwrap();
        if equivocates {
            carol.publish(&w, &[&carol.cert]);
        }
        app.receive(None).await.unwrap();
        drive(&mut app).await;
        let report = app.receive(None).await.unwrap();
        assert_eq!(received(&report.events), [seq], "{:?}", report.events);
    }
}

/// A message of a sender seen equivocating waits at a restored app, on the feed or stored
/// locally. Whatever their Homeserver gives from then on, an older document, either body of the
/// version held or nothing, a host in its loop pauses, and the app is caught up. After either
/// body it asks nobody for 10 minutes.
#[tokio::test]
async fn test_peers_equivocating_sender_makes_no_loop() {
    let given = ["older", "held", "other", "nothing"];
    for (gives, stored) in given.into_iter().flat_map(|g| [(g, false), (g, true)]) {
        let w = World::new();
        let (mut app, carol, seq) = restored(&w).await;
        if stored {
            app.config.park_after_ms = 0;
        }
        let pubky = carol.pubky();
        let older = w.homeserver.identity_doc(&pubky).unwrap();
        carol.publish(&w, &[&carol.cert]);
        let held_doc = w.homeserver.identity_doc(&pubky).unwrap();
        app.observe_peer_copy(&pubky, held_doc.clone(), CopySource::Directory)
            .await
            .unwrap();
        let other = contradict(&mut app, &carol, &held_doc).await;
        match gives {
            "older" => w.homeserver.publish(&older).unwrap(),
            "held" => w.homeserver.publish(&held_doc).unwrap(),
            "other" => w.homeserver.publish(&other).unwrap(),
            _ => w.homeserver.set_down(true),
        }
        let mut asked = Vec::new();
        for wait_ms in [0, DOC_CACHE_MS - 1, 1] {
            w.clock.advance_ms(wait_ms);
            let before = w.homeserver.identity_reads(&pubky);
            for reads in 0.. {
                assert!(reads < 5, "{gives} {stored}: no pause");
                let report = app.receive(None).await.unwrap();
                assert!(received(&report.events).is_empty(), "{gives}");
                drive(&mut app).await;
                if !report.more && app.feed_wait(1).wait().await != Woken::Ready {
                    break;
                }
            }
            asked.push(w.homeserver.identity_reads(&pubky) - before);
            assert_eq!(app.stored_seqs() == [seq], stored, "{gives}");
            assert_eq!(app.state.feed.held().contains_key(&seq), !stored, "{gives}");
            assert!(app.reconcile_mode() && !app.awaits_first_answers());
        }
        let is_fresh = ["held", "other"].contains(&gives);
        let expected = if is_fresh { [1, 0, 1] } else { [2, 1, 1] };
        assert_eq!(asked, expected, "{gives} {stored}");
    }
}

/// `app`, which holds `doc` of `sender`, takes another body of theirs at its version.
async fn contradict(app: &mut App, sender: &Sender, doc: &IdentityDoc) -> IdentityDoc {
    let mut body = doc.body().clone();
    body.policy.connect_requests.push = !body.policy.connect_requests.push;
    let other = IdentityDoc::sign(&sender.key, body).unwrap();
    let taken = app
        .observe_peer_copy(&sender.pubky(), other.clone(), CopySource::Directory)
        .await
        .unwrap();
    assert!(taken.is_none());
    other
}

/// A hostile sender's Homeserver serves a document of a higher version but a lower generation
/// than the app holds, which counts as an older one. A host in its loop pauses after a few
/// reads all the same, a restored app is caught up, and the message of another sender comes.
#[tokio::test]
async fn test_peers_lower_generation_makes_no_loop() {
    let w = World::new();
    let (mut app, _, seq) = restored(&w).await;
    let mallory = Sender::new(&w, "mallory");
    let first = w.homeserver.identity_doc(&mallory.pubky()).unwrap();
    let [held_doc, served] = [(2, 2), (3, 1)].map(|(version, generation)| {
        let mut body = first.body().clone();
        body.version = version;
        body.generation = generation;
        IdentityDoc::sign(&mallory.key, body).unwrap()
    });
    app.observe_peer_copy(&mallory.pubky(), held_doc, CopySource::Directory)
        .await
        .unwrap();
    w.homeserver.publish(&served).unwrap();
    let hostile = mallory.note(&w, app.app_id());
    let mut told = Vec::new();
    loop {
        let report = app.receive(None).await.unwrap();
        told.extend(received(&report.events));
        if report.senders_awaited != 0 {
            drive(&mut app).await;
        }
        let asked = w.homeserver.identity_reads(&mallory.pubky());
        assert!(asked <= 3, "asked {asked} times without a pause");
        if !report.more && app.feed_wait(1).wait().await != Woken::Ready {
            break;
        }
    }
    assert_eq!(told, [seq]);
    assert!(app.state.feed.held().contains_key(&hostile));
    assert!(app.reconcile_mode() && !app.awaits_first_answers());
}

/// The device slept between the request and its answer. The document is too old to judge by,
/// but its sender did answer: they are asked again, and a restored app waits for that.
#[tokio::test]
async fn test_peers_answer_after_a_sleep_is_not_a_failed_one() {
    let w = World::new();
    let (mut app, carol, seq) = restored(&w).await;
    let (work, ask) = ask_of(&mut app, &carol).await;
    let answer = ask.ask().await;
    w.clock.advance_ms(DOC_CACHE_MS);
    take(&mut app, &work, answer).await;
    let report = app.receive(None).await.unwrap();
    assert_eq!(held(&report.events), [seq], "{:?}", report.events);
    assert!(app.awaits_first_answers());
    assert!(app.work_due().iter().all(|work| !work.unreached()));
    drive(&mut app).await;
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [seq], "{:?}", report.events);
    assert!(!app.awaits_first_answers());
}

/// After such a sleep the sender is asked again at once, without a read of the feed in between,
/// also for a message stored locally, and awaited until then. That makes one more request.
#[tokio::test]
async fn test_peers_answer_after_a_sleep_has_the_sender_asked_at_once() {
    for stored in [false, true] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let carol = Sender::new(&s.w, "carol");
        if stored {
            app.config.park_after_ms = 0;
        }
        let seq = carol.note(&s.w, app.app_id());
        app.receive(None).await.unwrap();
        assert_eq!(app.stored_seqs() == [seq], stored);
        let (work, ask) = ask_of(&mut app, &carol).await;
        let answer = ask.ask().await;
        s.w.clock.advance_ms(DOC_CACHE_MS);
        take(&mut app, &work, answer).await;
        assert!(app.awaits_first_answers());
        assert_eq!(app.work_due(), [work]);
        drive(&mut app).await;
        assert_eq!(s.reads_of(&carol.pubky()), 2);
        assert_eq!(app.feed_wait(1).wait().await, Woken::Ready);
        let report = app.receive(None).await.unwrap();
        assert_eq!(received(&report.events), [seq], "{:?}", report.events);
        assert!(!app.awaits_first_answers());
    }
}

/// A stored message's sender answered, and the try that went first for it fails. It waits for
/// its turn among the others, so it doesn't end every read, but it isn't judged yet: that
/// counts until a try is committed, or the message is gone, and ends no wait for the feed.
#[tokio::test]
async fn test_peers_failed_first_try_is_still_to_be_judged() {
    for forgotten in [false, true] {
        let s = Setup::new(false);
        let store = Arc::new(FaultStore::new(
            Arc::new(MemoryStore::new()),
            StoreFault::None,
        ));
        let (mut app, _) = s.join_latent(Arc::clone(&store) as _).await;
        let me = app.app_id();
        app.config.park_after_ms = 0;
        let [carol, dave] = ["carol", "dave"].map(|name| Sender::new(&s.w, name));
        let seqs = [&dave, &carol, &dave].map(|sender| sender.note(&s.w, me));
        while app.receive(None).await.unwrap().more {}
        assert_eq!(app.stored_seqs(), seqs);
        let (work, ask) = ask_of(&mut app, &dave).await;
        s.w.homeserver.set_down(true);
        let answer = ask.ask().await;
        take(&mut app, &work, answer).await;
        s.w.homeserver.set_down(false);
        let (work, ask) = ask_of(&mut app, &carol).await;
        take(&mut app, &work, ask.ask().await).await;
        // Those of dave's are in the round of them all, and a read tries one.
        let ids: Vec<u64> = app.state.feed.parked().keys().copied().collect();
        for id in [ids[0], ids[2]] {
            app.peer_requests.set_turn(id, StoredTurn::Round);
        }
        app.config.call_budget_ms = 0;
        store.fail_put_once(b"pending/effect");
        app.receive(None).await.unwrap_err();
        assert!(app.awaits_first_answers());
        let report = app.receive(None).await.unwrap();
        assert!(received(&report.events).is_empty(), "another's turn");
        assert!(!report.more && app.awaits_first_answers());
        assert_ne!(app.feed_wait(1).wait().await, Woken::Ready, "it pauses");
        if forgotten {
            let entries = app.parked_entries().await.unwrap();
            let entry = entries.iter().find(|e| e.stored_id == ids[1]).unwrap();
            app.forget_parked(ids[1], &entry.hash).await.unwrap();
        } else {
            let report = app.receive(None).await.unwrap();
            assert_eq!(received(&report.events), seqs[1..2]);
        }
        assert!(!app.awaits_first_answers());
    }
}

/// The device slept while the document was committed: it is too old to judge by, as after a
/// sleep during the request, and its sender is asked again at once.
#[tokio::test]
async fn test_peers_document_that_aged_in_its_commit_judges_nothing() {
    let s = Setup::new(false);
    let store = Arc::new(SlowStore {
        inner: MemoryStore::new(),
        clock: Arc::clone(&s.w.clock),
        delay_ms: 0.into(),
    });
    let (mut app, _) = s.join_latent(Arc::clone(&store) as _).await;
    let carol = Sender::new(&s.w, "carol");
    carol.note(&s.w, app.app_id());
    app.receive(None).await.unwrap();
    let (work, ask) = ask_of(&mut app, &carol).await;
    let answer = ask.ask().await;
    store.delay_ms.store(DOC_CACHE_MS, Ordering::SeqCst);
    take(&mut app, &work, answer).await;
    store.delay_ms.store(0, Ordering::SeqCst);
    assert!(!app.peer_requests.to_judge());
    assert_eq!(app.work_due(), [work]);
}

/// An older request that failed is taken after a newer one, whose document aged on the way: the
/// sender is still asked again at once for that.
#[tokio::test]
async fn test_peers_older_failed_answer_leaves_the_sender_due() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Sender::new(&s.w, "carol");
    carol.note(&s.w, app.app_id());
    app.receive(None).await.unwrap();
    let (work, ask) = ask_of(&mut app, &carol).await;
    s.w.homeserver.set_down(true);
    let older = ask.ask().await;
    s.w.homeserver.set_down(false);
    let (lane, ask) = lane_of(&s, &mut app, &carol).await;
    let newer = ask.ask().await;
    s.w.clock.advance_ms(DOC_CACHE_MS);
    for (work, answer) in [(&lane, newer), (&work, older)] {
        drop(app.peer_step(work, Some(answer)).await.unwrap());
        assert_eq!(app.senders_awaited(), 1);
    }
    assert!(app.work_due().contains(&work));
}

/// An answer that was taken counts until a read judged the message by it.
#[tokio::test]
async fn test_peers_answer_counts_until_the_message_is_judged() {
    let s = Setup::new(false);
    let (mut app, _, _, seq) = answered(&s, Arc::new(MemoryStore::new())).await;
    assert!(app.work_due().is_empty() && app.awaits_first_answers());
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [seq]);
    assert!(!app.awaits_first_answers());
}

/// A read that ends before it gets to the message, at a call the protocol fails or a request
/// that does, leaves the answer to the next one.
#[tokio::test]
async fn test_peers_answer_counts_on_after_a_read_that_did_not_get_there() {
    let w = World::new();
    let mut manager = manager_of(&w).await;
    let permissions = [Permission::ListsRead, Permission::ReplyAdd];
    let mut reader = join_holding(&w, "reader", &permissions).await;
    let (seq, _) = w.note(reader.app_id(), "hello");
    manager.deny(&[1; 32]).await.unwrap();
    *w.protocol.failing_deny.lock().unwrap() = 2;
    assert!(reader.receive(None).await.unwrap().stopped);
    drive(&mut reader).await;
    let report = reader.receive(None).await.unwrap();
    assert!(report.stopped && received(&report.events).is_empty());
    assert!(reader.awaits_first_answers());
    let report = reader.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [seq], "{:?}", report.events);
    assert!(!reader.awaits_first_answers());

    let s = Setup::new(false);
    let (mut app, _, _, seq) = answered(&s, Arc::new(MemoryStore::new())).await;
    // The feed's head moved, so the page kept no longer counts and the read asks.
    app.invite(&s.w.bob.public()).await.unwrap();
    s.w.dispatch.fail_next(Fault::LoseAnswer {
        path: "/feed?".to_owned(),
    });
    app.receive(None).await.unwrap_err();
    assert!(app.awaits_first_answers());
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [seq], "{:?}", report.events);
    assert!(!app.awaits_first_answers());
}

/// A read that begins with the entries and doesn't get to the feed's end, on its budget or
/// stopped by a frozen service, leaves the answer to the reads after it, until one gets there.
#[tokio::test]
async fn test_peers_answer_counts_until_a_read_gets_to_the_end() {
    for stopped in [false, true] {
        let s = Setup::new(false);
        let (mut app, _) = latent_app(&s).await;
        let carol = Sender::new(&s.w, "carol");
        let seqs = [(); 3].map(|()| carol.note(&s.w, app.app_id()));
        assert_eq!(app.receive(None).await.unwrap().senders_awaited, 1);
        drive(&mut app).await;
        let mut told = Vec::new();
        if stopped {
            // The service time of the page kept isn't fresh any more, so the read asks.
            s.w.clock.advance_ms(FRESH_SERVICE_TIME_MS + 1);
            app.know(&carol.pubky()).await;
            let freeze = s.freeze();
            let next = s.w.dispatch.import_into(next_key().to_bytes());
            s.router.add_dispatch(NEXT, &next);
            let report = app.receive(None).await.unwrap();
            assert!(report.stopped && received(&report.events).is_empty());
            assert!(app.awaits_first_answers(), "stopped");
            assert_ne!(app.feed_wait(1).wait().await, Woken::Ready, "it pauses");
            s.w.dispatch.unfreeze(&freeze).unwrap();
        } else {
            // The feed's head moved, so the page kept no longer counts and the read asks.
            app.invite(&s.w.bob.public()).await.unwrap();
            s.w.dispatch.lock().max_page_scan = Some(1);
            app.config.call_budget_ms = 0;
        }
        for left in (0..10).rev() {
            assert!(app.awaits_first_answers(), "{told:?}");
            let report = app.receive(None).await.unwrap();
            told.extend(received(&report.events));
            if !report.more {
                break;
            }
            assert!(left > 0, "the reads get to the end");
        }
        assert_eq!(told, seqs);
        assert!(!app.awaits_first_answers() && !app.peer_requests.to_judge());
    }
}

fn feed_requests(s: &Setup) -> usize {
    let log = s.router.log();
    log.iter().filter(|r| r.contains("/feed?")).count()
}

/// The app read a message of carol's, whose document came since: the next read can judge it.
async fn answered(s: &Setup, store: Arc<MemoryStore>) -> (App, Arc<Latent>, Sender, u64) {
    let (mut app, latent) = s.join_latent(store).await;
    let carol = Sender::new(&s.w, "carol");
    let seq = carol.note(&s.w, app.app_id());
    assert_eq!(app.receive(None).await.unwrap().senders_awaited, 1);
    drive(&mut app).await;
    (app, latent, carol, seq)
}

/// The page that left a message waiting is judged again once the sender's document came,
/// without a request for the feed, and for one read only. It never counts as newer than it is:
/// the read says that there is more, and the next one asks and brings what came meanwhile.
#[tokio::test]
async fn test_peers_page_is_judged_again_once_without_a_request() {
    let s = Setup::new(false);
    let (mut app, _, carol, seq) = answered(&s, Arc::new(MemoryStore::new())).await;
    let meanwhile = carol.note(&s.w, app.app_id());
    s.w.clock.advance_ms(1_000);
    let asked = feed_requests(&s);
    let read = app.feed.last_collection_read().cloned().unwrap();
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [seq]);
    assert_eq!(feed_requests(&s), asked);
    assert!(report.more && report.page_kept);
    assert!(report.coverage.is_some_and(|now| Arc::ptr_eq(&now, &read)));

    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [meanwhile]);
    assert_eq!(feed_requests(&s), asked + 1);
    assert!(!report.more && !report.page_kept);
    assert!(report.coverage.is_some_and(|now| !Arc::ptr_eq(&now, &read)));
}

/// One call that gets the page and judges it again got what the feed holds, and a service time
/// with it: its report says so, as one that got the page a read before kept doesn't.
#[tokio::test]
async fn test_peers_receive_and_look_up_says_that_it_got_the_page() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let carol = Sender::new(&s.w, "carol");
    let seq = carol.note(&s.w, app.app_id());
    let asked = feed_requests(&s);
    let report = app.receive_and_look_up(None).await.unwrap();
    assert_eq!(received(&report.events), [seq]);
    assert_eq!(feed_requests(&s), asked + 1);
    assert!(!report.page_kept);

    let s = Setup::new(false);
    let (mut app, _, _, seq) = answered(&s, Arc::new(MemoryStore::new())).await;
    let asked = feed_requests(&s);
    let report = app.receive_and_look_up(None).await.unwrap();
    assert_eq!(received(&report.events), [seq]);
    assert_eq!(feed_requests(&s), asked);
    assert!(report.page_kept && report.more);
}

/// A page counts for one read: a second sender's document has the next one ask the feed.
#[tokio::test]
async fn test_peers_page_counts_for_one_read() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let [carol, dave] = ["carol", "dave"].map(|name| Sender::new(&s.w, name));
    let seqs = [&dave, &carol].map(|sender| sender.note(&s.w, app.app_id()));
    app.receive(None).await.unwrap();
    let asked = feed_requests(&s);
    for (sender, seq, requests) in [(&carol, seqs[1], 0), (&dave, seqs[0], 1)] {
        let (work, ask) = ask_of(&mut app, sender).await;
        let answer = ask.ask().await;
        take(&mut app, &work, answer).await;
        let report = app.receive(None).await.unwrap();
        assert_eq!(received(&report.events), [seq]);
        assert_eq!(feed_requests(&s), asked + requests);
        assert!(app.peer_requests.kept_page().is_none());
    }
}

/// The message comes all the same, by a request for the feed, when the page no longer counts:
/// another read came between, a write of the app's moved the feed's head, the app was loaded
/// anew, or the page's service time no longer counts as fresh.
#[tokio::test]
async fn test_peers_page_is_dropped_once_something_changed() {
    for case in ["read", "write", "load", "time"] {
        let s = Setup::new(false);
        let store = Arc::new(MemoryStore::new());
        let (mut app, _) = s.join_latent(store.clone()).await;
        let carol = Sender::new(&s.w, "carol");
        let seq = carol.note(&s.w, app.app_id());
        assert_eq!(app.receive(None).await.unwrap().senders_awaited, 1);
        if case == "time" {
            s.w.clock.advance_ms(FRESH_SERVICE_TIME_MS + 1);
        }
        let (work, ask) = ask_of(&mut app, &carol).await;
        let answer = ask.ask().await;
        if case == "read" {
            // Nothing came yet to judge by, so this read asks too.
            let asked = feed_requests(&s);
            assert!(received(&app.receive(None).await.unwrap().events).is_empty());
            assert_eq!(feed_requests(&s), asked + 1);
        }
        take(&mut app, &work, answer).await;
        match case {
            "write" => {
                let bob = s.w.bob.public();
                app.invite(&bob).await.unwrap();
            }
            "load" => {
                drop(app);
                app = s.load_latent(store).await.0;
            }
            _ => {}
        }
        let asked = feed_requests(&s);
        let report = app.receive(None).await.unwrap();
        assert_eq!(received(&report.events), [seq], "{case}");
        // The read between kept its own page.
        assert_eq!(report.page_kept, case == "read", "{case}");
        let requests = usize::from(case != "read");
        assert_eq!(feed_requests(&s), asked + requests, "{case}");
    }
}

/// A restored app is exempt from the rule on missing chain items until it moved its cursor and
/// then read the feed to its end (Dispatch wire 7.4.4). The page it kept from before the move
/// is no such read: the next one asks the feed.
#[tokio::test]
async fn test_peers_page_from_before_a_restored_apps_cursor_move_ends_nothing() {
    use crate::app::state::RestorePending;
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.receive(None).await.unwrap();
    let backup = app.backup().await.unwrap();
    let me = app.app_id();
    drop(app);
    let other = w.other_app("other", &[Permission::ListsManage]);
    let deny = OpKind::DenyPut { pubky: [1; 32] };
    w.dispatch.app_op(&other, deny).unwrap();
    let carol = Sender::new(&w, "carol");
    let seq = carol.note(&w, me);
    let mut app = App::restore(w.env(), w.protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    while app.receive(None).await.unwrap().more {}
    app.end_reconcile_all().await.unwrap();
    assert!(!app.reconcile_mode());
    let restore = |app: &App| app.state.chain.as_ref().unwrap().restore;
    assert_eq!(restore(&app), Some(RestorePending::Cursor));
    app.flush_cursor().await.unwrap();
    assert_eq!(restore(&app), Some(RestorePending::Read));
    assert!(app.peer_requests.kept_page().is_some(), "no page kept");
    drive(&mut app).await;
    let report = app.receive(None).await.unwrap();
    assert!(!report.page_kept);
    assert_eq!(received(&report.events), [seq]);
    assert_eq!(restore(&app), None);
}

/// An alarm ends the page, also one that the user resolved since, and also the rest of a page
/// that a read stopped inside.
#[tokio::test]
async fn test_peers_page_is_dropped_by_an_alarm() {
    for (alarm, rest) in [(false, false), (true, false), (false, true), (true, true)] {
        let s = Setup::new(false);
        let (mut app, _, carol, _) = answered(&s, Arc::new(MemoryStore::new())).await;
        if rest {
            carol.note(&s.w, app.app_id());
            carol.note(&s.w, app.app_id());
            let calls = WaitingCalls::default();
            let _waiting = calls.add();
            while app.cursor().seq < s.w.dispatch.seq() {
                let kept = app.peer_requests.kept_page();
                if kept.is_some_and(|kept| kept.rest.is_some() && !kept.page.items.is_empty()) {
                    break;
                }
                app.receive_until_called(&calls).await.unwrap();
            }
        }
        let kept = app.peer_requests.kept_page().expect("a page kept");
        assert_eq!(kept.rest.is_some(), rest);
        if alarm {
            let reason = "test".to_owned();
            app.raise(Alarm::Rollback { reason }).await;
            app.state.commit.alarm = None;
        }
        app.peer_requests.read_begins(None);
        app.feed.advance_reads_begun();
        let taken = app.take_page(app.cursor().seq).await.unwrap();
        assert_eq!(taken.is_none(), alarm, "the rest of a page: {rest}");
    }
}

/// The service no longer shows the message it showed before, but that it is missed: the app
/// has it from the page it kept, and goes past the gap with the next reads.
#[tokio::test]
async fn test_peers_page_brings_a_message_the_service_lost_since() {
    let s = Setup::new(false);
    let (mut app, _, _, seq) = answered(&s, Arc::new(MemoryStore::new())).await;
    let missed = s.w.dispatch.lose_entry(seq);
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [seq]);
    while app.receive(None).await.unwrap().more {}
    assert!(app.cursor().seq >= missed);
}

/// The page with the message begins with a gap in the chain, after a time away. What the gap
/// owes, a read of the deny list among it, is asked for once, as when the page kept doesn't
/// count and the feed is asked anew, and the message comes once.
#[tokio::test]
async fn test_peers_page_after_a_gap_in_the_chain() {
    for reads_lists in [true, false] {
        let mut asked = Vec::new();
        for keeps in [true, false] {
            let s = Setup::new(false);
            s.w.dispatch.set_retention(Some(Retention {
                checkpoint_behind: 1,
                at_head: true,
                ..Retention::default()
            }));
            let permissions = [Permission::ListsRead, Permission::ReplyAdd];
            let permissions = &permissions[usize::from(!reads_lists)..];
            let spec = AppSpec::new(&["sample-a"]).with_permissions(permissions);
            let signer = &s.w.signer;
            let request = signer.approve(&app_keys("reader"), &spec).unwrap();
            let transport = Arc::clone(&s.router) as Arc<dyn Transport>;
            let env = signer.env_with(Arc::new(MemoryStore::new()), transport);
            let protocol = Arc::new(ItemsProtocol::default());
            let mut app = App::join(env, protocol, World::config(), request)
                .await
                .unwrap();
            app.receive(None).await.unwrap();
            // Nothing of the app's own moves the feed's head as it comes back.
            app.config.rotation_interval_ms = u64::MAX;
            let mut manager = manager_of(&s.w).await;
            for n in 0..2 {
                s.w.clock.advance_ms(31 * 24 * 60 * 60 * 1000);
                manager.receive(None).await.unwrap();
                manager.deny(&[n; 32]).await.unwrap();
            }
            assert!(s.w.dispatch.retained().1 > app.cursor().seq, "none dropped");
            let seq = Sender::new(&s.w, "carol").note(&s.w, app.app_id());

            let before = s.router.log().len();
            let (mut events, mut page_kept) = (Vec::new(), false);
            for _ in 0..5 {
                let report = app.receive(None).await.unwrap();
                page_kept |= report.page_kept;
                events.extend(report.events);
                drive(&mut app).await;
                if !keeps {
                    app.peer_requests.forget_page();
                }
            }
            assert!(app.chain_gap());
            let told = |event: &&AppEvent| matches!(event, AppEvent::ContinuityUnverified { .. });
            assert_eq!(events.iter().filter(told).count(), 1, "{events:?}");
            // A listing made before the page has the feed asked anew.
            assert!(page_kept == keeps || !reads_lists);
            assert_eq!(received(&events), [seq]);
            let mut log = s.router.log().split_off(before);
            log.retain(|request| !request.contains("/feed?"));
            let of_the_list = log.iter().filter(|r| r.contains("/allow")).count();
            assert_eq!(of_the_list, usize::from(reads_lists), "{log:?}");
            let listings = log.iter().filter(|r| r.contains("/records?")).count();
            assert_eq!(listings, 1, "{log:?}");
            asked.push(log);
        }
        assert_eq!(asked[0], asked[1]);
    }
}

/// What a message costs until it is processed, in requests to the own Dispatch and to the
/// sender's Homeserver. A fresh copy costs nothing more; an aged or unknown one costs one read
/// of the Homeserver, and the page that brought the message is judged again; a sender who
/// can't be read costs its own requests alone.
#[tokio::test]
async fn test_peers_requests_of_a_message() {
    let s = Setup::new(false);
    let (mut app, _) = latent_app(&s).await;
    let [carol, dave] = ["carol", "dave"].map(|name| Sender::new(&s.w, name));
    let me = app.app_id();
    dave.note(&s.w, me);
    app.receive_and_look_up(None).await.unwrap();
    let mut counts = Vec::new();
    for case in ["unknown", "fresh", "aged", "down"] {
        // The deferred cursor moves of the case before are sent, so none is counted here.
        s.w.clock.advance_ms(3_000);
        app.receive(None).await.unwrap();
        if case == "aged" || case == "down" {
            s.w.clock.advance_ms(DOC_CACHE_MS);
            app.receive(None).await.unwrap();
        }
        s.w.homeserver.set_down(case == "down");
        let seq = carol.note(&s.w, me);
        let before = (own_requests(&s), s.reads_of(&carol.pubky()));
        let report = app.receive_and_look_up(None).await.unwrap();
        assert_eq!(received(&report.events) == [seq], case != "down");
        assert_eq!(held(&report.events) == [seq], case == "down");
        let own = own_requests(&s) - before.0;
        counts.push((case, own, s.reads_of(&carol.pubky()) - before.1));
    }
    let fresh = counts[1].1;
    let expected = [
        ("unknown", fresh, 1),
        ("fresh", fresh, 0),
        ("aged", fresh, 1),
        ("down", counts[3].1, 1),
    ];
    assert_eq!(counts, expected);
    assert!(counts[3].1 <= fresh, "{counts:?}");
}
