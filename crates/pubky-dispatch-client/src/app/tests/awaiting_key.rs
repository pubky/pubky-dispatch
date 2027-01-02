//! Entries that wait for a scope key the app doesn't hold yet (Dispatch spec 3.5, 8.2; Dispatch
//! wire 5.1): stored locally and passed at once, tried again once a key bundle brings the
//! key, and bounded together with the entries whose sender couldn't be checked.

use std::sync::{Arc, Mutex};

use pubky_dispatch_core::http::{ErrorCode, not_hosted_current};
use pubky_dispatch_core::keys::IdentityKey;
use pubky_dispatch_core::message::{MessagePlaintext, Sender};
use pubky_dispatch_core::ops::{KeyBundlePut, OpKind};
use pubky_dispatch_core::records::{AppCert, seal_bundle_parts};

use super::shared_flows::{ItemsProtocol, items, list_renewal, value};
use super::*;
use crate::app::{
    AppEvent, Collection, DOC_CACHE_MS, DropReason, MAX_CURSOR_DEFER_MS, MAX_UNVERIFIED_AGE_MS,
    MAX_UNVERIFIED_PER_SENDER, MAX_UNVERIFIED_TOTAL, ParkReason, ProtocolSet, ReceiveContext,
    RecordTarget, StoreFailure,
};
use crate::error::StoreError;
use crate::testing::Fault;
use crate::transport::MockTransport;

/// What [`Keyed`]'s receive step does with a note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// Write the note's record whatever the keys held, and apply.
    Write,
    /// Without the current data epoch's key, answer [`Outcome::AwaitKey`] for it; with it,
    /// write the note's record.
    Check,
    /// Without the key of this epoch, answer [`Outcome::AwaitKey`] for it; with it, write
    /// the note's record.
    Await(u64),
    /// Wait for a scope the certificate does not grant, at the given or current epoch.
    MissingScope(Option<u64>),
}

/// [`ItemsProtocol`] with a receive step that can wait for a key before writing a note.
struct Keyed {
    items: ItemsProtocol,
    mode: Mutex<Mode>,
    /// How many of the next steps fail for want of the store, for now.
    unavailable: Mutex<u32>,
    /// The `msg_id` of every step run, in order.
    runs: Mutex<Vec<String>>,
}

impl Keyed {
    fn new(mode: Mode) -> Arc<Self> {
        Arc::new(Self {
            items: ItemsProtocol::default(),
            mode: Mutex::new(mode),
            unavailable: Mutex::new(0),
            runs: Mutex::new(Vec::new()),
        })
    }

    fn runs(&self) -> usize {
        self.runs.lock().unwrap().len()
    }

    fn runs_of(&self, msg_id: &str) -> usize {
        self.runs
            .lock()
            .unwrap()
            .iter()
            .filter(|id| *id == msg_id)
            .count()
    }
}

fn note_target(msg_id: &str) -> RecordTarget {
    RecordTarget::new(items(), msg_id.as_bytes())
}

impl Protocol for Keyed {
    fn name(&self) -> String {
        "sample".into()
    }

    fn has_keys(&self, scope: &str) -> bool {
        self.items.has_keys(scope)
    }

    fn sent_between_own_apps(&self, kind: &str) -> bool {
        self.items.sent_between_own_apps(kind)
    }

    fn check_scopes(
        &self,
        message: &Message,
        sender: &AppCert,
        own: &AppCert,
    ) -> Result<(), String> {
        self.items.check_scopes(message, sender, own)
    }

    fn accepts(&self, cert: &AppCert) -> Vec<String> {
        self.items.accepts(cert)
    }

    fn check_body(&self, message: &ReceivedMessage) -> Result<(), String> {
        self.items.check_body(message)
    }

    fn receive(&self, message: &ReceivedMessage, cx: &mut ReceiveContext<'_>) -> Outcome {
        let msg_id = message.message.msg_id.clone();
        self.runs.lock().unwrap().push(msg_id.clone());
        {
            let mut unavailable = self.unavailable.lock().unwrap();
            if *unavailable > 0 {
                *unavailable -= 1;
                return Outcome::Retry(StoreFailure::unavailable(StoreError::Unavailable));
            }
        }
        let waits_for = match *self.mode.lock().unwrap() {
            Mode::Write => None,
            Mode::Check => Some(cx.data_epoch()),
            Mode::Await(epoch) => Some(epoch),
            Mode::MissingScope(epoch) => {
                let data_epoch = epoch.unwrap_or(cx.data_epoch());
                if !cx.holds_scope_key("sample-z", data_epoch) {
                    return Outcome::AwaitKey { data_epoch };
                }
                return Outcome::Apply(Effect::default());
            }
        };
        if let Some(data_epoch) = waits_for
            && !cx.holds_scope_key("sample-a", data_epoch)
        {
            return Outcome::AwaitKey { data_epoch };
        }
        // Written anyway in `Mode::Write`: without the key the context refuses it, and the
        // effect applies without it.
        let _ = cx.put_record(&note_target(&msg_id), &value(&[&msg_id]), Vec::new());
        Outcome::Apply(Effect::default())
    }

    fn resend_needed(
        &self,
        needed: &ResendNeeded,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.items.resend_needed(needed)
    }

    fn missed(&self, missed: &MissedEntries) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.items.missed(missed)
    }

    fn collections(&self) -> Vec<Collection> {
        vec![items()]
    }
}

/// alice's wallet with `protocol`, talking through `transport`, read once so the join's
/// listing is done.
async fn wallet(w: &World, protocol: &Arc<Keyed>, transport: &Arc<MockTransport>) -> App {
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let env = w.signer.env_with(
        Arc::new(MemoryStore::new()),
        Arc::clone(transport) as Arc<dyn crate::transport::Transport>,
    );
    let mut app = App::join(env, protocol.clone(), World::config(), request)
        .await
        .unwrap();
    app.receive_and_look_up(None).await.unwrap();
    app
}

/// The record writes the Dispatch applied: effects done.
fn record_puts(w: &World) -> usize {
    w.dispatch
        .applied()
        .iter()
        .filter(|op| matches!(op.body().kind, OpKind::RecordPut(_)))
        .count()
}

/// The requests sent since `from`, as method and path without the query.
fn requests_since(transport: &MockTransport, from: usize) -> Vec<String> {
    transport
        .requests()
        .iter()
        .skip(from)
        .map(|request| {
            let path = request.path_and_query.split('?').next().unwrap_or_default();
            format!("{} {path}", request.method)
        })
        .collect()
}

/// How many of `requests` go to the key bundle routes, `GET` and `POST`.
fn key_requests(requests: &[String], method: &str) -> usize {
    requests
        .iter()
        .filter(|line| line.starts_with(method) && line.ends_with("/keys"))
        .count()
}

/// The signer stores `me`'s parts over `first..=last`.
pub(super) fn store_parts(w: &World, me: [u8; 16], cert: &AppCert, first: u64, last: u64) {
    store_parts_at(w, &w.dispatch, me, cert, first, last);
}

/// [`store_parts`] at `service`, which follows alice's first one.
pub(super) fn store_parts_at(
    w: &World,
    service: &ScriptedDispatch,
    me: [u8; 16],
    cert: &AppCert,
    first: u64,
    last: u64,
) {
    let has_keys = |scope: &str| SampleProtocol::default().has_keys(scope);
    for part in seal_bundle_parts(&w.alice, cert, first, last, &has_keys).unwrap() {
        service
            .signer_op(OpKind::KeyBundlePut(KeyBundlePut {
                target_app_id: me,
                bundle: part.bundle,
                first_epoch: part.first_epoch,
                last_epoch: part.last_epoch,
            }))
            .unwrap();
    }
}

/// The certificate `request`'s approval gives the app.
pub(super) fn approved_cert(request: &JoinRequest) -> AppCert {
    let approval: serde_json::Value = serde_json::from_slice(&request.approval).unwrap();
    let signed = serde_json::from_value(approval["cert"].clone()).unwrap();
    AppCert::verify(&signed, &request.identity).unwrap()
}

fn awaiting(epoch: u64) -> Option<ParkReason> {
    Some(ParkReason::AwaitingKey { data_epoch: epoch })
}

fn store_failing(events: &[AppEvent]) -> bool {
    has(events, |e| matches!(e, AppEvent::StoreFailing { .. }))
}

/// A sender identity other than alice's, its `identity.json` published and listing its one
/// app, so its entries pass check 7.
pub(super) struct Peer {
    pub(super) identity: IdentityKey,
    pub(super) keys: AppKeys,
    pub(super) cert: AppCert,
}

pub(super) fn published_peer(w: &World, name: &str) -> Peer {
    let peer = super::identity(name);
    let keys = peer.app_keys("app");
    let cert = cert_for(peer.key(), &keys, w.clock.now_ms() - 1000, &["sample-a"]);
    let mut body = IdentityBody::first(
        peer.public(),
        peer.signer_id(),
        Inbox::new(PEER_ORIGIN, [3; 32]),
        IdentityPolicy::default(),
    );
    body.apps.push(ListedApp {
        app_id: cert.app_id(),
        cert: cert.hash(),
    });
    w.homeserver
        .publish(&IdentityDoc::sign(peer.key(), body).unwrap())
        .unwrap();
    Peer {
        identity: IdentityKey::from_secret(peer.key().secret_bytes()),
        keys,
        cert,
    }
}

/// `n` notes from `peer` to `to`, a millisecond apart; their `seq`s.
fn notes_from(w: &World, peer: &Peer, to: [u8; 16], n: usize) -> Vec<u64> {
    (0..n)
        .map(|_| {
            w.clock.advance_ms(1);
            w.dispatch
                .send(
                    &peer.identity,
                    &peer.keys,
                    &peer.cert,
                    "sample.note",
                    json!({ "text": "waits" }),
                    &[to],
                )
                .unwrap()
                .0
        })
        .collect()
}

/// A read with nothing new on the feed, after one that sends the cursor move a read may
/// have deferred: the requests it sends.
async fn idle_read(w: &World, app: &mut App, transport: &MockTransport) -> Vec<String> {
    w.clock.advance_ms(MAX_CURSOR_DEFER_MS + 1);
    app.receive_and_look_up(None).await.unwrap();
    let from = transport.requests().len();
    app.receive_and_look_up(None).await.unwrap();
    requests_since(transport, from)
}

/// A key that never comes: the entry is stored at once with the cursor past it, and the
/// key costs one bundle fetch and one full-bundle request, however many reads follow. No
/// later read runs the step again or asks for keys. At the bound the entry goes, with one
/// duty event, and nothing waits after.
#[tokio::test]
async fn test_awaiting_key_that_never_comes_costs_one_request_then_goes_at_the_bound() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Write);
    let transport = w.dispatch.transport();
    let mut app = wallet(&w, &protocol, &transport).await;
    // A new data epoch whose keys never reach the app.
    w.next_doc(|body| body.data_epoch = 2);
    let (seq, note) = w.note(app.app_id(), "hello");
    let from = transport.requests().len();
    let report = app.receive_known(None).await.unwrap();
    let sent = requests_since(&transport, from);
    assert_eq!(app.stored_at(seq).map(|s| s.reason), awaiting(2));
    assert!(app.cursor().seq >= seq, "the cursor passes the entry");
    assert_eq!(record_puts(&w), 0);
    assert_eq!(key_requests(&sent, "POST"), 1, "{sent:?}");
    assert_eq!(protocol.runs_of(&note.msg_id), 1);
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::Parked {
            id: None,
            reason: ParkReason::AwaitingKey { data_epoch: 2 },
            ..
        }
    )));
    assert!(has(&report.events, |e| *e
        == AppEvent::AwaitingKeys {
            epochs: vec![2],
            entries: 1,
        }
        && !e.is_duty()));
    // Reads days apart: none runs the step or asks for a key.
    let from = transport.requests().len();
    let mut events = Vec::new();
    for _ in 0..5 {
        w.clock.advance_ms(3 * pubky_dispatch_core::records::DAY_MS);
        events.extend(app.receive_known(None).await.unwrap().events);
    }
    let sent = requests_since(&transport, from);
    assert_eq!(
        key_requests(&sent, "GET") + key_requests(&sent, "POST"),
        0,
        "{sent:?}"
    );
    assert_eq!(protocol.runs_of(&note.msg_id), 1);
    assert!(!store_failing(&events));
    assert_eq!(app.stored_at(seq).map(|s| s.reason), awaiting(2));
    // Past the bound from its acceptance, by the service time verified: it goes, told once.
    w.clock.advance_ms(MAX_UNVERIFIED_AGE_MS);
    for _ in 0..3 {
        events.extend(app.receive_known(None).await.unwrap().events);
    }
    let dropped: Vec<&AppEvent> = events
        .iter()
        .filter(|e| matches!(e, AppEvent::StoredEntryDropped { .. }))
        .collect();
    assert_eq!(dropped.len(), 1, "{dropped:?}");
    assert!(matches!(
        dropped[0],
        AppEvent::StoredEntryDropped {
            seq: s,
            reason: DropReason::Age,
            waiting: crate::app::WaitingReason::Key { data_epoch: 2 },
            ..
        } if *s == seq && dropped[0].is_duty()
    ));
    assert!(app.stored_at(seq).is_none());
    let report = app.receive_known(None).await.unwrap();
    assert!(!has(&report.events, |e| matches!(
        e,
        AppEvent::AwaitingKeys { .. }
    )));
    assert_eq!(protocol.runs_of(&note.msg_id), 1);
    assert!(!store_failing(&events));
}

/// A key that comes late: the read whose feed brings the key bundle part takes the entry,
/// once, and no later read hands it over again.
#[tokio::test]
async fn test_awaiting_key_that_comes_late_takes_the_entry_once() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Check);
    let transport = w.dispatch.transport();
    let mut app = wallet(&w, &protocol, &transport).await;
    let cert = app.cert().clone();
    w.next_doc(|body| body.data_epoch = 2);
    let (seq, note) = w.note(app.app_id(), "hello");
    app.receive_known(None).await.unwrap();
    assert_eq!(app.stored_at(seq).map(|s| s.reason), awaiting(2));
    let id = app.stored_id_at(seq).unwrap();
    assert_eq!(protocol.runs_of(&note.msg_id), 1);
    // Reads before the key run nothing.
    app.receive_known(None).await.unwrap();
    assert_eq!(protocol.runs_of(&note.msg_id), 1);
    // The signer answers the full-bundle request: the read that brings the part takes the
    // entry.
    store_parts(&w, app.app_id(), &cert, 1, 2);
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(record_puts(&w), 1);
    assert_eq!(protocol.runs_of(&note.msg_id), 2);
    assert!(app.stored_at(seq).is_none());
    assert!(has(&report.events, |e| *e
        == AppEvent::Unparked { seq, stored_id: id }));
    assert!(!has(&report.events, |e| matches!(
        e,
        AppEvent::AwaitingKeys { .. }
    )));
    for _ in 0..3 {
        w.clock.advance_ms(MAX_CURSOR_DEFER_MS + 1);
        app.receive_known(None).await.unwrap();
    }
    assert_eq!(record_puts(&w), 1);
    assert_eq!(protocol.runs_of(&note.msg_id), 2);
}

/// A step's [`Outcome::AwaitKey`] and a step that writes without the key both end in an
/// entry stored as waiting, the cursor past it. The first fetches the bundle and asks for
/// a full one; the second, with the request out, asks for nothing. A step that waits for a
/// later epoch's key asks for nothing either: that key comes once the epoch rises.
#[tokio::test]
async fn test_awaiting_key_from_await_key_and_from_a_write_without_the_key() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Check);
    let transport = w.dispatch.transport();
    let mut app = wallet(&w, &protocol, &transport).await;
    w.next_doc(|body| body.data_epoch = 2);
    let (checked, _) = w.note(app.app_id(), "checks first");
    let from = transport.requests().len();
    app.receive_known(None).await.unwrap();
    let sent = requests_since(&transport, from);
    assert_eq!(app.stored_at(checked).map(|s| s.reason), awaiting(2));
    assert!(app.cursor().seq >= checked);
    assert_eq!(key_requests(&sent, "POST"), 1, "{sent:?}");

    *protocol.mode.lock().unwrap() = Mode::Write;
    let (written, _) = w.note(app.app_id(), "writes anyway");
    let from = transport.requests().len();
    app.receive_known(None).await.unwrap();
    let sent = requests_since(&transport, from);
    assert_eq!(app.stored_at(written).map(|s| s.reason), awaiting(2));
    assert!(app.cursor().seq >= written, "the cursor passes the entry");
    assert_eq!(
        key_requests(&sent, "GET") + key_requests(&sent, "POST"),
        0,
        "{sent:?}"
    );
    assert_eq!(record_puts(&w), 0);

    *protocol.mode.lock().unwrap() = Mode::Await(3);
    let (later, _) = w.note(app.app_id(), "a later epoch");
    let from = transport.requests().len();
    let report = app.receive_known(None).await.unwrap();
    let sent = requests_since(&transport, from);
    assert_eq!(app.stored_at(later).map(|s| s.reason), awaiting(3));
    assert_eq!(
        key_requests(&sent, "GET") + key_requests(&sent, "POST"),
        0,
        "{sent:?}"
    );
    assert!(has(&report.events, |e| *e
        == AppEvent::AwaitingKeys {
            epochs: vec![2, 3],
            entries: 3,
        }));
}

#[tokio::test]
async fn test_awaiting_key_keeps_first_observation_through_a_failed_fetch() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Check);
    let transport = w.dispatch.transport();
    let mut app = wallet_on(&w, &protocol, &transport, w.store.clone()).await;
    let me = app.app_id();
    w.next_doc(|body| body.data_epoch = 2);
    let (seq, note) = w.note(me, "checks first");
    w.dispatch.fail_next(crate::testing::Fault::Unreachable {
        path: "/keys".into(),
        after: 0,
    });
    assert!(app.receive_known(None).await.is_err());
    assert_eq!(protocol.runs_of(&note.msg_id), 1);
    drop(app);

    let mut app = App::load(w.env(), protocol.clone(), World::config(), me)
        .await
        .unwrap();
    let held = app.state.feed.held()[&seq];
    assert!(app.cursor().seq < seq);
    w.clock.advance_ms(1);
    app.receive_known(None).await.unwrap();
    let stored = app.stored_at(seq).unwrap();
    assert_eq!(stored.receipt, held.receipt);
    assert_eq!(stored.accepted_at_ms, held.accepted_at_ms);
    assert_eq!(Some(stored.reason), awaiting(2));
    assert!(app.cursor().seq >= seq);
    assert!(!app.state.feed.held().contains_key(&seq));
}

/// An entry that waits for a key raises no [`AppEvent::StoreFailing`] however long it
/// waits, and keeps no count of the store's retries: one its step retried for want of the
/// store before it waited for the key ends that count.
#[tokio::test]
async fn test_awaiting_key_raises_no_store_failing_and_keeps_no_retry_count() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Check);
    let transport = w.dispatch.transport();
    let mut app = wallet(&w, &protocol, &transport).await;
    w.next_doc(|body| body.data_epoch = 2);
    *protocol.unavailable.lock().unwrap() = 2;
    let (seq, _) = w.note(app.app_id(), "hello");
    let mut events = Vec::new();
    for _ in 0..2 {
        events.extend(app.receive_known(None).await.unwrap().events);
    }
    assert_eq!(app.retry_reads_at(seq), Some(2));
    assert!(
        app.cursor().seq < seq,
        "held while the store is unavailable"
    );
    events.extend(app.receive_known(None).await.unwrap().events);
    assert_eq!(app.stored_at(seq).map(|s| s.reason), awaiting(2));
    assert!(
        app.no_retries(),
        "the count ends when the step waits for a key"
    );
    for _ in 0..(RETRY_READS + 2) {
        w.clock.advance_ms(World::config().park_after_ms + 1);
        events.extend(app.receive_known(None).await.unwrap().events);
    }
    assert!(!store_failing(&events), "{events:?}");
    assert_eq!(app.stored_at(seq).map(|s| s.reason), awaiting(2));
    assert!(app.no_retries());
}

const RETRY_READS: u32 = crate::app::RETRY_EVENT_READS;

/// Many senders' entries waiting for a key: the bounds hold, per sender and in all, and a
/// read with 128 entries waiting sends the requests a read with one waiting sends, and runs
/// no step.
#[tokio::test]
async fn test_awaiting_key_many_senders_bounded_and_reads_stay_flat() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Write);
    let transport = w.dispatch.transport();
    let mut app = wallet(&w, &protocol, &transport).await;
    w.next_doc(|body| body.data_epoch = 2);
    let (first, _) = w.note(app.app_id(), "the first to wait");
    app.receive_and_look_up(None).await.unwrap();
    assert_eq!(app.stored_at(first).map(|s| s.reason), awaiting(2));
    let one_waiting = idle_read(&w, &mut app, &transport).await;

    let peers: Vec<Peer> = ["carol", "dave", "erin"]
        .iter()
        .map(|name| published_peer(&w, name))
        .collect();
    let over = MAX_UNVERIFIED_PER_SENDER + 6;
    let mut seqs = Vec::new();
    for peer in &peers {
        seqs.push(notes_from(&w, peer, app.app_id(), over));
    }
    let mut events = app.receive_and_look_up(None).await.unwrap().events;
    assert!(app.state.feed.parked().len() <= MAX_UNVERIFIED_TOTAL);
    // The input-inclusive bounds already hold; another read does not admit a larger pool.
    events.extend(app.receive_and_look_up(None).await.unwrap().events);
    let waiting: Vec<_> = app
        .state
        .feed
        .parked()
        .values()
        .filter(|stored| stored.reason == ParkReason::AwaitingKey { data_epoch: 2 })
        .collect();
    assert_eq!(waiting.len(), MAX_UNVERIFIED_TOTAL);
    for peer in &peers {
        let held = waiting
            .iter()
            .filter(|stored| stored.sender == peer.identity.public())
            .count();
        assert!(held <= MAX_UNVERIFIED_PER_SENDER, "{held}");
    }
    let dropped = events
        .iter()
        .filter(|e| matches!(e, AppEvent::StoredEntryDropped { .. }))
        .count();
    assert_eq!(dropped, 1 + 3 * over - MAX_UNVERIFIED_TOTAL);
    assert!(has(&events, |e| matches!(
        e,
        AppEvent::StoredEntryDropped {
            reason: DropReason::PerSender,
            ..
        }
    )));
    assert!(has(&events, |e| matches!(
        e,
        AppEvent::StoredEntryDropped {
            reason: DropReason::Total,
            ..
        }
    )));
    // A read with them all waiting: the same requests as with one, and no step run.
    let runs = protocol.runs();
    let many_waiting = idle_read(&w, &mut app, &transport).await;
    assert_eq!(many_waiting, one_waiting);
    assert_eq!(protocol.runs(), runs);
}

/// Entries that wait for a key and entries whose sender couldn't be checked count together
/// against the per-sender bound: 40 of each from one sender are 16 over, and those accepted
/// earliest, the waiting ones, go.
#[tokio::test]
async fn test_awaiting_key_counts_with_unverified_entries_against_the_bounds() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Write);
    let transport = w.dispatch.transport();
    let mut app = wallet(&w, &protocol, &transport).await;
    w.next_doc(|body| body.data_epoch = 2);
    let peer = published_peer(&w, "carol");
    let waiting = notes_from(&w, &peer, app.app_id(), 40);
    app.receive_and_look_up(None).await.unwrap();
    // The sender's Homeserver goes down, and its copy grows stale: its next entries are
    // held, then stored as unverifiable.
    w.homeserver.set_down(true);
    w.clock.advance_ms(DOC_CACHE_MS + 1);
    let unverified = notes_from(&w, &peer, app.app_id(), 40);
    app.receive_and_look_up(None).await.unwrap();
    w.clock.advance_ms(World::config().park_after_ms + 1);
    let mut events = app.receive_and_look_up(None).await.unwrap().events;
    for seq in &unverified {
        assert_eq!(
            app.stored_at(*seq).map(|s| s.reason),
            Some(ParkReason::Unverifiable),
            "{seq}"
        );
    }
    events.extend(app.receive_and_look_up(None).await.unwrap().events);
    let dropped: Vec<u64> = events
        .iter()
        .filter_map(|e| match e {
            AppEvent::StoredEntryDropped {
                seq,
                reason: DropReason::PerSender,
                waiting: crate::app::WaitingReason::Key { data_epoch: 2 },
                ..
            } => Some(*seq),
            _ => None,
        })
        .collect();
    assert_eq!(dropped, waiting[..16].to_vec());
    assert!(unverified.iter().all(|seq| app.stored_at(*seq).is_some()));
}

/// A key that arrives in a read that ends owing a listing: the entry waiting for it isn't
/// handed over in that read. The next read lists first, then takes it (Dispatch spec 8.2).
#[tokio::test]
async fn test_awaiting_key_waits_for_an_owed_listing() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Check);
    let transport = w.dispatch.transport();
    let mut app = wallet(&w, &protocol, &transport).await;
    let cert = app.cert().clone();
    w.next_doc(|body| body.data_epoch = 2);
    let (seq, note) = w.note(app.app_id(), "hello");
    app.receive_known(None).await.unwrap();
    assert_eq!(app.stored_at(seq).map(|s| s.reason), awaiting(2));
    // A `missed` item, which the read lists for, the key's part, and a second `missed`
    // item, which owes another listing and ends the read: it lists at most once.
    w.dispatch.push_missed(3, START, START + 1);
    store_parts(&w, app.app_id(), &cert, 1, 2);
    w.dispatch.push_missed(3, START, START + 1);
    app.receive_known(None).await.unwrap();
    assert!(app.holds_epoch_keys(2), "the key came in that read");
    assert!(app.listing_owed().await.unwrap());
    assert_eq!(protocol.runs_of(&note.msg_id), 1, "not handed over");
    assert_eq!(record_puts(&w), 0);
    let from = transport.requests().len();
    app.receive_known(None).await.unwrap();
    let sent = requests_since(&transport, from);
    assert_eq!(protocol.runs_of(&note.msg_id), 2);
    assert_eq!(record_puts(&w), 1);
    let listed = sent
        .iter()
        .position(|line| line.ends_with("/records"))
        .unwrap();
    let effect = sent
        .iter()
        .position(|line| line.starts_with("POST") && line.ends_with("/ops"));
    assert!(effect.is_some_and(|effect| listed < effect), "{sent:?}");
}

/// A step that waits for a later epoch's key, with no full bundle asked for: no fetch can
/// bring a key past the current epoch, so neither entry asks for one. The key comes once the
/// epoch rises.
#[tokio::test]
async fn test_awaiting_key_of_a_later_epoch_fetches_nothing() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Await(2));
    let transport = w.dispatch.transport();
    let mut app = wallet(&w, &protocol, &transport).await;
    let (first, _) = w.note(app.app_id(), "one");
    let (second, _) = w.note(app.app_id(), "two");
    let from = transport.requests().len();
    app.receive_known(None).await.unwrap();
    let sent = requests_since(&transport, from);
    assert_eq!(app.stored_at(first).map(|s| s.reason), awaiting(2));
    assert_eq!(app.stored_at(second).map(|s| s.reason), awaiting(2));
    assert!(app.cursor().seq >= second);
    assert_eq!(
        key_requests(&sent, "GET") + key_requests(&sent, "POST"),
        0,
        "{sent:?}"
    );
}

/// Every lost copy names its authenticated message; standing is recorded separately.
#[tokio::test]
async fn test_awaiting_key_drop_names_both_messages_with_separate_standing() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Write);
    let transport = w.dispatch.transport();
    let mut app = wallet(&w, &protocol, &transport).await;
    w.next_doc(|body| body.data_epoch = 2);
    let peer = published_peer(&w, "carol");
    let (waiting, sent) = w
        .dispatch
        .send(
            &peer.identity,
            &peer.keys,
            &peer.cert,
            "sample.note",
            json!({ "text": "waits" }),
            &[app.app_id()],
        )
        .unwrap();
    app.receive_and_look_up(None).await.unwrap();
    assert_eq!(app.stored_at(waiting).map(|s| s.reason), awaiting(2));
    w.homeserver.set_down(true);
    w.clock.advance_ms(DOC_CACHE_MS + 1);
    let unverified = notes_from(&w, &peer, app.app_id(), 1)[0];
    app.receive_and_look_up(None).await.unwrap();
    w.clock.advance_ms(World::config().park_after_ms + 1);
    app.receive_and_look_up(None).await.unwrap();
    assert_eq!(
        app.stored_at(unverified).map(|s| s.reason),
        Some(ParkReason::Unverifiable)
    );
    let unverified_id =
        crate::app::parked::stored_msg_id(app.stored_at(unverified).unwrap()).unwrap();
    w.clock.advance_ms(MAX_UNVERIFIED_AGE_MS);
    let mut events = Vec::new();
    for _ in 0..2 {
        events.extend(app.receive_and_look_up(None).await.unwrap().events);
    }
    let dropped: Vec<(u64, String, bool)> = events
        .iter()
        .filter_map(|e| match e {
            AppEvent::StoredEntryDropped {
                seq,
                message,
                sender_verified,
                ..
            } => Some((*seq, message.msg_id.clone(), *sender_verified)),
            _ => None,
        })
        .collect();
    assert_eq!(
        dropped,
        vec![
            (waiting, sent.msg_id, true),
            (unverified, unverified_id, false)
        ],
        "{events:?}"
    );
}

// -------------------------------------------------------------------------------------
// Exits of the wait: a restore, a failed commit, a reload, a second copy of a message,
// and a step that waits for a key its certificate isn't given.

/// A store whose next commit that deletes a key under `prefix` fails, while armed.
struct FailingDelete {
    inner: MemoryStore,
    prefix: &'static [u8],
    armed: std::sync::atomic::AtomicBool,
}

impl StateStore for FailingDelete {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.get(ns, key)
    }

    fn scan(
        &self,
        ns: &str,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: u32,
    ) -> Result<Vec<crate::store::KeyValue>, StoreError> {
        self.inner.scan(ns, prefix, after, limit)
    }

    fn commit(&self, batch: crate::store::WriteBatch) -> Result<(), StoreError> {
        let deletes = batch.writes().iter().any(|write| {
            matches!(write, crate::store::Write::Delete { key, .. } if key.starts_with(self.prefix))
        });
        if deletes && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        self.inner.commit(batch)
    }

    fn acquire(
        &self,
        ns: &str,
        owner: crate::store::StoreOwner,
    ) -> Result<crate::store::AcquireOutcome, crate::store::StoreError> {
        self.inner.acquire(ns, owner)
    }

    fn commit_if(
        &self,
        ns: &str,
        owner: crate::store::StoreOwner,
        batch: crate::store::WriteBatch,
    ) -> Result<crate::store::CommitOutcome, crate::store::StoreError> {
        let deletes = batch.writes().iter().any(|write| {
            matches!(write, crate::store::Write::Delete { key, .. } if key.starts_with(self.prefix))
        });
        if deletes && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        self.inner.commit_if(ns, owner, batch)
    }
}

/// alice's wallet with `protocol` on `store`, read once.
async fn wallet_on(
    w: &World,
    protocol: &Arc<Keyed>,
    transport: &Arc<MockTransport>,
    store: Arc<dyn StateStore>,
) -> App {
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let env = w.signer.env_with(
        store,
        Arc::clone(transport) as Arc<dyn crate::transport::Transport>,
    );
    let mut app = App::join(env, protocol.clone(), World::config(), request)
        .await
        .unwrap();
    app.receive_known(None).await.unwrap();
    app
}

/// A layered backup carries an entry waiting for a key; the app restored from it keeps it
/// waiting, and takes it once when the key comes.
#[tokio::test]
async fn test_awaiting_key_layered_restore_keeps_the_entry_and_takes_it_once() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Check);
    let transport = w.dispatch.transport();
    let mut app = wallet(&w, &protocol, &transport).await;
    let cert = app.cert().clone();
    w.next_doc(|body| body.data_epoch = 2);
    let (seq, note) = w.note(app.app_id(), "hello");
    app.receive_known(None).await.unwrap();
    assert_eq!(app.stored_at(seq).map(|s| s.reason), awaiting(2));
    let backup = app.backup_layered().await.unwrap();
    drop(app);
    let env = w.signer.env_with(
        Arc::new(MemoryStore::new()),
        Arc::clone(&transport) as Arc<dyn crate::transport::Transport>,
    );
    let mut restored = App::restore(env, protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    assert_eq!(restored.stored_at(seq).map(|s| s.reason), awaiting(2));
    restored.receive_known(None).await.unwrap();
    assert_eq!(restored.stored_at(seq).map(|s| s.reason), awaiting(2));
    assert_eq!(protocol.runs_of(&note.msg_id), 1);
    store_parts(&w, restored.app_id(), &cert, 1, 2);
    let mut events = Vec::new();
    for _ in 0..3 {
        w.clock.advance_ms(MAX_CURSOR_DEFER_MS + 1);
        events.extend(restored.receive_known(None).await.unwrap().events);
    }
    assert!(restored.stored_at(seq).is_none(), "{events:?}");
    assert_eq!(record_puts(&w), 1);
    let received = events
        .iter()
        .filter(|e| matches!(e, AppEvent::MessageReceived { msg_id, .. } if *msg_id == note.msg_id))
        .count();
    assert_eq!(received, 1, "{events:?}");
}

/// The commit that settles a waiting entry's effect fails after the Dispatch applied it: the
/// app loaded again settles it, and the record is written once, the entry gone.
#[tokio::test]
async fn test_awaiting_key_effect_commit_failure_applies_once_after_a_reload() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Check);
    let transport = w.dispatch.transport();
    let store = Arc::new(FailingDelete {
        inner: MemoryStore::new(),
        prefix: b"parked/",
        armed: std::sync::atomic::AtomicBool::new(false),
    });
    let mut app = wallet_on(
        &w,
        &protocol,
        &transport,
        Arc::clone(&store) as Arc<dyn StateStore>,
    )
    .await;
    let cert = app.cert().clone();
    let app_id = app.app_id();
    w.next_doc(|body| body.data_epoch = 2);
    let (seq, note) = w.note(app_id, "hello");
    app.receive_known(None).await.unwrap();
    assert_eq!(app.stored_at(seq).map(|s| s.reason), awaiting(2));
    store.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    store_parts(&w, app_id, &cert, 1, 2);
    let failed = app.receive_known(None).await;
    assert!(failed.is_err(), "{failed:?}");
    assert!(!store.armed.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(record_puts(&w), 1, "the Dispatch applied it");
    drop(app);
    let env = w.signer.env_with(
        Arc::clone(&store) as Arc<dyn StateStore>,
        Arc::clone(&transport) as Arc<dyn crate::transport::Transport>,
    );
    let mut app = App::load(env, protocol.clone(), World::config(), app_id)
        .await
        .unwrap();
    let mut events = Vec::new();
    for _ in 0..3 {
        w.clock.advance_ms(MAX_CURSOR_DEFER_MS + 1);
        events.extend(app.receive_known(None).await.unwrap().events);
    }
    assert!(app.stored_at(seq).is_none(), "{events:?}");
    assert_eq!(record_puts(&w), 1, "{events:?}");
    assert!(protocol.runs_of(&note.msg_id) <= 2);
}

/// A waiting entry dropped past the bounds is told as a duty event that a reload before the
/// host acknowledges it delivers again.
#[tokio::test]
async fn test_awaiting_key_drop_is_delivered_again_after_a_reload() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Check);
    let transport = w.dispatch.transport();
    let store = Arc::new(MemoryStore::new());
    let mut app = wallet_on(
        &w,
        &protocol,
        &transport,
        Arc::clone(&store) as Arc<dyn StateStore>,
    )
    .await;
    let app_id = app.app_id();
    w.next_doc(|body| body.data_epoch = 2);
    let (seq, note) = w.note(app_id, "hello");
    app.receive_known(None).await.unwrap();
    assert_eq!(app.stored_at(seq).map(|s| s.reason), awaiting(2));
    w.clock.advance_ms(MAX_UNVERIFIED_AGE_MS + 1);
    let mut events = Vec::new();
    for _ in 0..2 {
        events.extend(app.receive_known(None).await.unwrap().events);
    }
    let told = |events: &[AppEvent]| {
        events
            .iter()
            .filter(|e| {
                matches!(e, AppEvent::StoredEntryDropped { seq: s, waiting: crate::app::WaitingReason::Key { data_epoch: 2 }, message, .. }
                    if *s == seq && message.msg_id == note.msg_id)
            })
            .count()
    };
    assert_eq!(told(&events), 1, "{events:?}");
    drop(app);
    let env = w.signer.env_with(
        Arc::clone(&store) as Arc<dyn StateStore>,
        Arc::clone(&transport) as Arc<dyn crate::transport::Transport>,
    );
    let mut app = App::load(env, protocol.clone(), World::config(), app_id)
        .await
        .unwrap();
    let again = app.unacknowledged_events().await.unwrap();
    assert_eq!(told(&again), 1, "{again:?}");
    assert_eq!(protocol.runs_of(&note.msg_id), 1);
}

/// Sign once so both deliveries carry the same message ID and bytes.
fn signed_note(w: &World) -> (Message, MessagePlaintext) {
    let mut body = serde_json::Map::new();
    body.insert("text".into(), json!("twice"));
    let message = Message::new(
        "sample.note",
        Sender::of_app(w.bob.public(), &w.bob_keys),
        w.alice.public(),
        w.clock.now_ms(),
        vec![],
        body,
    )
    .unwrap();
    let plaintext = message.sign(&w.bob_keys).unwrap();
    (message, plaintext)
}

fn send_copy(w: &World, app_id: [u8; 16], note: &MessagePlaintext) -> u64 {
    w.dispatch
        .send_plaintext(w.bob.public(), &w.bob_cert, note, &[app_id])
        .unwrap()
}

/// Two copies of one message wait for the key, accepted ten days apart. The earlier one
/// ages out first: its drop still names that copy, while the later copy remains and is
/// taken once the key comes.
#[tokio::test]
async fn test_awaiting_key_drop_names_the_copy_while_another_waits() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Check);
    let transport = w.dispatch.transport();
    let mut app = wallet(&w, &protocol, &transport).await;
    let cert = app.cert().clone();
    let app_id = app.app_id();
    w.next_doc(|body| body.data_epoch = 2);
    let (message, note) = signed_note(&w);
    let first = send_copy(&w, app_id, &note);
    app.receive_known(None).await.unwrap();
    w.clock
        .advance_ms(10 * pubky_dispatch_core::records::DAY_MS);
    let second = send_copy(&w, app_id, &note);
    app.receive_known(None).await.unwrap();
    assert_eq!(app.stored_at(first).map(|s| s.reason), awaiting(2));
    assert_eq!(app.stored_at(second).map(|s| s.reason), awaiting(2));
    w.clock
        .advance_ms(12 * pubky_dispatch_core::records::DAY_MS);
    let mut events = Vec::new();
    for _ in 0..2 {
        events.extend(app.receive_known(None).await.unwrap().events);
    }
    assert!(app.stored_at(first).is_none(), "{events:?}");
    assert_eq!(app.stored_at(second).map(|s| s.reason), awaiting(2));
    assert!(has(&events, |e| matches!(
        e,
        AppEvent::StoredEntryDropped { seq, message: identity, waiting: crate::app::WaitingReason::Key { data_epoch: 2 }, .. } if *seq == first && identity.msg_id == message.msg_id
    )));
    store_parts(&w, app_id, &cert, 1, 2);
    for _ in 0..2 {
        w.clock.advance_ms(MAX_CURSOR_DEFER_MS + 1);
        events.extend(app.receive_known(None).await.unwrap().events);
    }
    assert!(app.stored_at(second).is_none());
    assert_eq!(
        record_puts(&w),
        1,
        "the message the other copy held is applied"
    );
}

/// Two copies waiting when the key comes: the message is applied once and the other copy
/// goes as a duplicate.
#[tokio::test]
async fn test_awaiting_key_two_copies_apply_once_when_the_key_comes() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Check);
    let transport = w.dispatch.transport();
    let mut app = wallet(&w, &protocol, &transport).await;
    let cert = app.cert().clone();
    let app_id = app.app_id();
    w.next_doc(|body| body.data_epoch = 2);
    let (_, note) = signed_note(&w);
    let first = send_copy(&w, app_id, &note);
    let second = send_copy(&w, app_id, &note);
    app.receive_known(None).await.unwrap();
    assert_eq!(app.stored_at(first).map(|s| s.reason), awaiting(2));
    assert_eq!(app.stored_at(second).map(|s| s.reason), awaiting(2));
    store_parts(&w, app_id, &cert, 1, 2);
    let mut events = Vec::new();
    for _ in 0..2 {
        w.clock.advance_ms(MAX_CURSOR_DEFER_MS + 1);
        events.extend(app.receive_known(None).await.unwrap().events);
    }
    assert!(app.stored_seqs().is_empty(), "{events:?}");
    assert_eq!(record_puts(&w), 1);
    assert!(has(&events, |e| matches!(e, AppEvent::Duplicate { .. })));
}

/// The step of a key the certificate is never given runs once, then not again while the
/// keys the app holds stay as they are.
#[tokio::test]
async fn test_awaiting_key_for_a_scope_not_given_runs_the_step_only_once() {
    let w = World::new();
    let protocol = Keyed::new(Mode::MissingScope(None));
    let transport = w.dispatch.transport();
    let mut app = wallet_on(&w, &protocol, &transport, Arc::new(MemoryStore::new())).await;
    let (seq, _) = w.note(app.app_id(), "hello");
    app.receive_known(None).await.unwrap();
    assert_eq!(app.stored_at(seq).map(|s| s.reason), awaiting(1));
    let after_first = protocol.runs();
    assert_eq!(after_first, 1);
    for _ in 0..5 {
        app.receive_known(None).await.unwrap();
    }
    let runs = protocol.runs();
    assert_eq!(
        runs, after_first,
        "later reads run the step: {after_first} then {runs}"
    );
}

fn parked_events(events: &[AppEvent]) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, AppEvent::Parked { .. }))
        .count()
}

/// A waiting entry due again once a key comes, whose step waits for the same epoch again,
/// stays stored as it was: it isn't stored again or told again, and isn't due again until
/// the keys change once more.
#[tokio::test]
async fn test_awaiting_key_waiting_again_for_the_same_epoch_is_not_stored_again() {
    let w = World::new();
    let protocol = Keyed::new(Mode::MissingScope(Some(1)));
    let transport = w.dispatch.transport();
    let mut app = wallet_on(&w, &protocol, &transport, Arc::new(MemoryStore::new())).await;
    let cert = app.cert().clone();
    let (seq, _) = w.note(app.app_id(), "hello");
    let mut events = app.receive_known(None).await.unwrap().events;
    assert_eq!(app.stored_at(seq).map(|s| s.reason), awaiting(1));
    assert_eq!(protocol.runs(), 1);
    // A rotation brings the next epoch's keys: the entry is due and runs once.
    w.next_doc(|body| body.data_epoch = 2);
    store_parts(&w, app.app_id(), &cert, 1, 2);
    for _ in 0..4 {
        w.clock.advance_ms(MAX_CURSOR_DEFER_MS + 1);
        events.extend(app.receive_known(None).await.unwrap().events);
    }
    assert!(app.scope_key(2, "sample-a").is_some());
    assert_eq!(protocol.runs(), 2);
    assert_eq!(app.stored_at(seq).map(|s| s.reason), awaiting(1));
    assert_eq!(parked_events(&events), 1, "{events:?}");
}

/// A due entry whose retry at the start of a read is held, for a store unavailable for
/// now, isn't run again at the end of the same read.
#[tokio::test]
async fn test_awaiting_key_held_at_the_start_runs_once_a_read() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Check);
    let transport = w.dispatch.transport();
    let mut app = wallet(&w, &protocol, &transport).await;
    let cert = app.cert().clone();
    w.next_doc(|body| body.data_epoch = 2);
    let (seq, note) = w.note(app.app_id(), "hello");
    app.receive_known(None).await.unwrap();
    assert_eq!(app.stored_at(seq).map(|s| s.reason), awaiting(2));
    // The key comes; the run at the end of that read is held.
    store_parts(&w, app.app_id(), &cert, 1, 2);
    *protocol.unavailable.lock().unwrap() = 1;
    app.receive_known(None).await.unwrap();
    assert_eq!(protocol.runs_of(&note.msg_id), 2);
    assert!(app.stored_at(seq).is_some());
    // Due at the next read's start, and held there again: once in that read.
    *protocol.unavailable.lock().unwrap() = 1;
    app.receive_known(None).await.unwrap();
    assert_eq!(protocol.runs_of(&note.msg_id), 3, "once a read");
    assert!(app.stored_at(seq).is_some());
    app.receive_known(None).await.unwrap();
    assert!(app.stored_at(seq).is_none());
    assert_eq!(record_puts(&w), 1);
}

/// More waiting entries than one read retries whose key comes in one read: the end of that
/// read takes `PARKED_RETRIES_PER_READ` of them, and the next read the rest.
#[tokio::test]
async fn test_awaiting_key_entries_a_key_brings_are_retried_within_the_per_read_bound() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Check);
    let transport = w.dispatch.transport();
    let mut app = wallet(&w, &protocol, &transport).await;
    let cert = app.cert().clone();
    w.next_doc(|body| body.data_epoch = 2);
    let many = crate::app::PARKED_RETRIES_PER_READ + 4;
    for n in 0..many {
        w.note(app.app_id(), &format!("note {n}"));
    }
    app.receive_known(None).await.unwrap();
    assert_eq!(app.stored_seqs().len(), many);
    store_parts(&w, app.app_id(), &cert, 1, 2);
    app.receive_known(None).await.unwrap();
    assert_eq!(record_puts(&w), crate::app::PARKED_RETRIES_PER_READ);
    app.receive_known(None).await.unwrap();
    assert_eq!(record_puts(&w), many);
    assert!(app.stored_seqs().is_empty());
}

/// A wait for an epoch past the current one isn't due when keys of earlier epochs come:
/// its epoch's keys are still missing, so its step doesn't run.
#[tokio::test]
async fn test_awaiting_key_of_a_later_epoch_isnt_due_for_an_earlier_epochs_keys() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Await(3));
    let transport = w.dispatch.transport();
    let mut app = wallet(&w, &protocol, &transport).await;
    let cert = app.cert().clone();
    let (seq, note) = w.note(app.app_id(), "hello");
    app.receive_known(None).await.unwrap();
    assert_eq!(app.stored_at(seq).map(|s| s.reason), awaiting(3));
    w.next_doc(|body| body.data_epoch = 2);
    store_parts(&w, app.app_id(), &cert, 1, 2);
    for _ in 0..3 {
        w.clock.advance_ms(MAX_CURSOR_DEFER_MS + 1);
        app.receive_known(None).await.unwrap();
    }
    assert!(app.scope_key(2, "sample-a").is_some());
    assert_eq!(protocol.runs_of(&note.msg_id), 1);
    assert_eq!(app.stored_at(seq).map(|s| s.reason), awaiting(3));
}

/// Two rotations between the approval and the join: the parts and the versions lie before the
/// app's registration, where its feed starts. The first read takes the newest version and the
/// parts with it, before its cursor moves (Dispatch spec 3.5).
#[tokio::test]
async fn test_join_after_rotations_reads_the_keys_before_the_feed() {
    // Whether the first fetch of the keys fails, and whether the app is loaded again before
    // the read that takes them.
    for (fails, loaded) in [(false, false), (false, true), (true, false), (true, true)] {
        let case = format!("fails {fails}, loaded {loaded}");
        let w = World::new();
        let protocol = Keyed::new(Mode::Write);
        let transport = w.dispatch.transport();
        let env = || {
            let transport = Arc::clone(&transport) as Arc<dyn crate::transport::Transport>;
            w.signer
                .env_with(Arc::clone(&w.store) as Arc<dyn StateStore>, transport)
        };
        let request = w.approve(&app_keys("wallet"), &["sample-a"]);
        let cert = approved_cert(&request);
        let me = cert.app_id();
        for epoch in [2, 3] {
            store_parts(&w, me, &cert, epoch, epoch);
            w.next_doc(|body| body.data_epoch = epoch);
        }
        let mut app = App::join(env(), protocol.clone(), World::config(), request)
            .await
            .unwrap();
        assert_eq!(app.own_identity().data_epoch(), 1, "{case}");
        let (seq, _) = w.note(me, "hello");
        let from = transport.requests().len();
        if fails {
            let cursor = app.cursor();
            w.dispatch.fail_next(crate::testing::Fault::Unreachable {
                path: "/keys".into(),
                after: 0,
            });
            assert!(app.receive_known(None).await.is_err(), "{case}");
            assert_eq!(app.cursor(), cursor, "{case}");
        }
        if loaded {
            drop(app);
            app = App::load(env(), protocol.clone(), World::config(), me)
                .await
                .unwrap();
        }
        app.receive_known(None).await.unwrap();
        assert!(app.cursor().seq >= seq, "{case}");
        assert_eq!(app.keys_through(), 3, "{case}");
        assert!((1..=3).all(|epoch| app.scope_key(epoch, "sample-a").is_some()));
        // Once: a later read asks for none, and no full bundle was asked for.
        w.clock.advance_ms(MAX_CURSOR_DEFER_MS + 1);
        app.receive_known(None).await.unwrap();
        let sent = requests_since(&transport, from);
        assert_eq!(
            key_requests(&sent, "GET"),
            1 + usize::from(fails),
            "{case}: {sent:?}"
        );
        assert_eq!(key_requests(&sent, "POST"), 0, "{case}: {sent:?}");
    }
}

/// An app that joins between a rotation's parts and the version that makes their epoch current
/// (Dispatch spec 3.2, 12.2 steps 2 and 3): nothing the service lists shows the rotation. The
/// app takes its part before its cursor moves, which lets the service drop it, whether or not
/// its protocol names a collection or its certificate a scope with keys, and also where it goes
/// on from a backup taken before its first read, or the service first says for a while that it
/// doesn't host the account. So the version finds the keys held.
#[tokio::test]
async fn test_join_during_a_rotation_reads_its_part_before_the_version() {
    for (scope, collections, restored, refused) in [
        ("sample-a", true, false, false),
        ("sample-a", false, false, false),
        ("sample-a", false, true, false),
        ("sample-a", false, false, true),
        ("sample-b", false, false, false),
    ] {
        let case = format!("{scope}, {collections}, restored {restored}, refused {refused}");
        let w = World::new();
        let transport = w.dispatch.transport();
        let env = || {
            w.signer.env_with(
                Arc::new(MemoryStore::new()),
                Arc::clone(&transport) as Arc<dyn crate::transport::Transport>,
            )
        };
        let protocol = || -> ProtocolSet {
            if collections {
                Keyed::new(Mode::Write).into()
            } else {
                Arc::new(SampleProtocol::default()).into()
            }
        };
        let request = w.approve(&app_keys("wallet"), &[scope]);
        let cert = approved_cert(&request);
        let me = cert.app_id();
        store_parts(&w, me, &cert, 2, 2);
        let mut app = App::join(env(), protocol(), World::config(), request)
            .await
            .unwrap();
        if restored {
            let backup = app.backup().await.unwrap();
            app = App::restore(env(), protocol(), World::config(), &backup)
                .await
                .unwrap();
            // The restored app sends its cursor again, but not past a part it hasn't read.
            app.flush_cursor().await.unwrap();
            assert!(!w.dispatch.bundle_parts_of(&me).is_empty(), "{case}");
        }
        if refused {
            w.dispatch.fail_next(Fault::Error {
                path: "/keys".into(),
                code: ErrorCode::NotFound,
                current: not_hosted_current(),
            });
            app.receive_known(None).await.unwrap_err();
        }
        let from = transport.requests().len();
        // The second read's cursor move is due.
        for _ in 0..2 {
            w.note(me, "hello");
            app.receive_known(None).await.unwrap();
            w.clock.advance_ms(MAX_CURSOR_DEFER_MS + 1);
        }
        let sent = requests_since(&transport, from);
        assert_eq!(key_requests(&sent, "GET"), 1, "{case}: {sent:?}");
        assert!(w.dispatch.bundle_parts_of(&me).is_empty(), "{case}");
        assert_eq!(app.keys_through(), 1, "{case}");
        w.next_doc(|body| body.data_epoch = 2);
        app.receive_known(None).await.unwrap();
        assert_eq!(app.keys_through(), 2, "{case}");
        let sent = requests_since(&transport, from);
        assert_eq!(key_requests(&sent, "POST"), 0, "{case}: {sent:?}");
    }
}

/// The signer renews the certificate of an app that registered and hasn't read yet. The data
/// epoch rose since its approval, with a rotation before it joined and once more with a
/// renewal that changes its scopes (Dispatch spec 3.2, 12.2). The parts stored are for the
/// renewed certificate then. The app leaves them, however far they go, and its feed goes on,
/// which brings the renewal and its parts; one its protocols refuse costs the later reads
/// nothing.
#[tokio::test]
async fn test_join_before_a_renewal_leaves_its_parts_to_the_feed() {
    let (same, reduced) = (["sample-a", "sample-b"], ["sample-a"]);
    // No protocol owns `news`.
    let refused = ["sample-a", "news"];
    // The renewal's scopes, and whether the protocol names a collection, whose listing goes
    // before the feed.
    for (scopes, collections) in [
        (&same[..], false),
        (&reduced[..], false),
        (&reduced[..], true),
        (&refused[..], false),
    ] {
        let case = format!("{scopes:?}, collections {collections}");
        let w = World::new();
        let transport = w.dispatch.transport();
        let env = w.signer.env_with(
            Arc::new(MemoryStore::new()),
            Arc::clone(&transport) as Arc<dyn crate::transport::Transport>,
        );
        let protocol: ProtocolSet = if collections {
            Keyed::new(Mode::Write).into()
        } else {
            Arc::new(SampleProtocol::default()).into()
        };
        let request = w.approve(&app_keys("wallet"), &same);
        let cert = approved_cert(&request);
        let me = cert.app_id();
        store_parts(&w, me, &cert, 2, 2);
        w.next_doc(|body| body.data_epoch = 2);
        let mut app = App::join(env, protocol, World::config(), request)
            .await
            .unwrap();
        w.clock.advance_ms(1_000);
        let renewed = cert_for(&w.alice, &app_keys("wallet"), w.clock.now_ms(), scopes);
        w.dispatch
            .signer_op(OpKind::CertPut {
                target_app_id: me,
                cert: renewed.signed().clone(),
            })
            .unwrap();
        let epoch = if scopes == same { 2 } else { 3 };
        store_parts(&w, me, &renewed, 1, epoch);
        w.next_doc(|body| {
            body.data_epoch = epoch;
            list_renewal(body, &cert, &renewed, None);
        });
        let from = transport.requests().len();
        app.receive_known(None).await.unwrap();
        let first = requests_since(&transport, from);
        let from = transport.requests().len();
        app.receive_known(None).await.unwrap();
        let second = requests_since(&transport, from);
        if scopes == refused {
            assert_eq!(app.cert().hash(), cert.hash(), "{case}");
            assert_eq!(key_requests(&second, "GET"), 0, "{case}: {second:?}");
            continue;
        }
        assert_eq!(app.cert().hash(), renewed.hash(), "{case}");
        assert_eq!(app.keys_through(), epoch, "{case}");
        assert!(app.scope_key(epoch, "sample-a").is_some(), "{case}");
        if !collections {
            let pages = first.iter().filter(|line| line.ends_with("/feed")).count();
            assert_eq!(pages, 1, "{case}: {first:?}");
            assert_eq!(key_requests(&first, "POST"), 0, "{case}: {first:?}");
            let directory = first.iter().any(|line| line.ends_with("/directory"));
            assert!(!directory, "{case}: {first:?}");
        }
        let (seq, _) = w.note(me, "after the renewal");
        app.receive_known(None).await.unwrap();
        assert!(app.cursor().seq >= seq, "{case}");
    }
}

/// The first read's answer holds a part for a renewal beside the one for the certificate
/// presented, as when the renewal's delivery was cut short. The app judges the whole answer
/// (Dispatch wire 3.5 "Reading"): it takes none of it when any two parts overlap or are out of
/// order, alerts the user of another naming key, and otherwise takes its own part.
#[tokio::test]
async fn test_join_judges_every_part_of_the_first_answer() {
    use pubky_dispatch_core::ident::NamingKey;
    use pubky_dispatch_core::records::{KeyBundle, KeyBundleContents};
    // The parts in the answer's order, each for the renewal or not, with its epochs; whether
    // the renewal's names another naming key; and whether the app takes its own part.
    for (case, parts, other_naming, takes) in [
        ("in order", [(true, 1, 1), (false, 2, 3)], false, true),
        ("naming key", [(true, 1, 1), (false, 2, 3)], true, true),
        ("overlapping", [(true, 1, 2), (false, 2, 3)], false, false),
        ("out of order", [(false, 3, 3), (true, 2, 2)], false, false),
    ] {
        let w = World::new();
        let transport = w.dispatch.transport();
        let env = w.signer.env_with(
            Arc::new(MemoryStore::new()),
            Arc::clone(&transport) as Arc<dyn crate::transport::Transport>,
        );
        let request = w.approve(&app_keys("wallet"), &["sample-a"]);
        let cert = approved_cert(&request);
        let me = cert.app_id();
        for epoch in [2, 3] {
            store_parts(&w, me, &cert, epoch, epoch);
            w.next_doc(|body| body.data_epoch = epoch);
        }
        let protocol: ProtocolSet = Arc::new(SampleProtocol::default()).into();
        let mut app = App::join(env, protocol, World::config(), request)
            .await
            .unwrap();
        let now = w.clock.now_ms() + 1_000;
        let renewed = cert_for(&w.alice, &app_keys("wallet"), now, &["sample-a"]);
        let has_keys = |scope: &str| SampleProtocol::default().has_keys(scope);
        let bundles: Vec<_> = parts
            .iter()
            .map(|(renewal, first, last)| {
                let cert = if *renewal { &renewed } else { &cert };
                let mut contents =
                    KeyBundleContents::derive(&w.alice, cert, *first, *last, &has_keys).unwrap();
                if *renewal && other_naming {
                    contents.naming_key = NamingKey::from_bytes([9; 32]);
                }
                let bundle = KeyBundle::seal(&w.alice, cert, &contents).unwrap();
                serde_json::json!({
                    "bundle": bundle, "seq": 1, "first_epoch": first, "last_epoch": last,
                })
            })
            .collect();
        w.dispatch.fail_next(crate::testing::Fault::Replace {
            path: "/keys".into(),
            member: "bundles".into(),
            value: bundles.into(),
        });
        let from = transport.requests().len();
        let report = app.receive_known(None).await.unwrap();
        let sent = requests_since(&transport, from);
        assert_eq!(key_requests(&sent, "GET"), 1, "{case}: {sent:?}");
        assert_eq!(app.scope_key(3, "sample-a").is_some(), takes, "{case}");
        let alerts =
            |event: &AppEvent| matches!(event, AppEvent::BundlePartSkipped { alert, .. } if *alert);
        assert_eq!(has(&report.events, alerts), other_naming, "{case}");
        // Without the keys it asks the signer for all of them.
        let asked = key_requests(&sent, "POST");
        assert_eq!(asked, usize::from(!takes), "{case}: {sent:?}");
    }
}

#[tokio::test]
async fn test_bundle_part_skipped_alert_delivered_even_when_bundle_save_fails() {
    use pubky_dispatch_core::ident::NamingKey;
    use pubky_dispatch_core::records::{KeyBundle, KeyBundleContents};

    use crate::app::AppError;
    use crate::app::state::key;
    use crate::store::{Fault as StoreFault, FaultStore, StateStore, StoreHandle};

    let w = World::new();
    let backing: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
    let transport = w.dispatch.transport();
    let env = w.signer.env_with(
        Arc::clone(&backing),
        Arc::clone(&transport) as Arc<dyn crate::transport::Transport>,
    );
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let cert = approved_cert(&request);
    let me = cert.app_id();
    for epoch in [2, 3] {
        store_parts(&w, me, &cert, epoch, epoch);
        w.next_doc(|body| body.data_epoch = epoch);
    }
    let protocol: ProtocolSet = Arc::new(SampleProtocol::default()).into();
    let mut app = App::join(env, protocol, World::config(), request)
        .await
        .unwrap();

    // Inject a naming-key mismatch on a renewal part beside a valid own part, and fail the
    // `key::BUNDLE` commit so the durable save does not persist.
    let now = w.clock.now_ms() + 1_000;
    let renewed = cert_for(&w.alice, &app_keys("wallet"), now, &["sample-a"]);
    let has_keys = |scope: &str| SampleProtocol::default().has_keys(scope);
    let mut bad_contents = KeyBundleContents::derive(&w.alice, &renewed, 1, 1, &has_keys).unwrap();
    bad_contents.naming_key = NamingKey::from_bytes([9; 32]);
    let bad_bundle = KeyBundle::seal(&w.alice, &renewed, &bad_contents).unwrap();
    let good_contents = KeyBundleContents::derive(&w.alice, &cert, 2, 3, &has_keys).unwrap();
    let good_bundle = KeyBundle::seal(&w.alice, &cert, &good_contents).unwrap();
    w.dispatch.fail_next(Fault::Replace {
        path: "/keys".into(),
        member: "bundles".into(),
        value: serde_json::json!([
            { "bundle": bad_bundle, "seq": 1, "first_epoch": 1, "last_epoch": 1 },
            { "bundle": good_bundle, "seq": 1, "first_epoch": 2, "last_epoch": 3 },
        ]),
    });

    let fault_store = Arc::new(FaultStore::new(Arc::clone(&backing), StoreFault::None));
    fault_store.fail_put_once(key::BUNDLE.as_bytes());
    app.set_store(StoreHandle::inline(
        Arc::clone(&fault_store) as Arc<dyn StateStore>
    ));

    let err = app.receive_known(None).await.unwrap_err();
    assert!(matches!(err, AppError::Store(StoreError::Unavailable)));

    // Exactly one alert `BundlePartSkipped` is delivered despite the failed commit, and zero
    // false `KeysThrough` progress events are emitted.
    let failed_events = app.take_events();
    let alerts: Vec<_> = failed_events
        .iter()
        .filter(|e| matches!(e, AppEvent::BundlePartSkipped { alert: true, .. }))
        .collect();
    assert_eq!(alerts.len(), 1, "{failed_events:?}");
    assert!(
        !failed_events
            .iter()
            .any(|e| matches!(e, AppEvent::KeysThrough { .. })),
        "{failed_events:?}"
    );
    assert!(
        app.reader()
            .get::<crate::app::state::BundleState>(key::BUNDLE)
            .await
            .unwrap()
            .is_none_or(|b| b.keys_through < 3)
    );

    // Retry cleanly against the healthy store and normal clean `/keys` response: coverage
    // completes with `KeysThrough { epoch: 3 }` and zero duplicate alerts.
    app.set_store(StoreHandle::inline(Arc::clone(&backing)));
    let report = app.receive_known(None).await.unwrap();
    assert!(app.scope_key(3, "sample-a").is_some());
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::KeysThrough { epoch: 3 }
    )));
    assert!(!has(&report.events, |e| matches!(
        e,
        AppEvent::BundlePartSkipped { alert: true, .. }
    )));
}

#[tokio::test]
async fn test_awaiting_key_processed_copy_retires_waiting_entry() {
    let w = World::new();
    let protocol = Keyed::new(Mode::Await(3));
    let transport = w.dispatch.transport();
    let mut app = wallet(&w, &protocol, &transport).await;
    let app_id = app.app_id();
    let (_, note) = signed_note(&w);
    let waiting = send_copy(&w, app_id, &note);
    app.receive_known(None).await.unwrap();
    assert_eq!(app.stored_at(waiting).map(|s| s.reason), awaiting(3));
    // A second copy is processed while the first still waits.
    *protocol.mode.lock().unwrap() = Mode::Write;
    send_copy(&w, app_id, &note);
    let report = app.receive_known(None).await.unwrap();
    assert!(app.stored_at(waiting).is_none());
    assert!(has(&report.events, |event| matches!(event,
        AppEvent::Duplicate { seq, conflicting: false } if *seq == waiting)));
    w.clock.advance_ms(MAX_UNVERIFIED_AGE_MS + 1);
    let mut events = Vec::new();
    for _ in 0..2 {
        events.extend(app.receive_known(None).await.unwrap().events);
    }
    assert!(app.stored_at(waiting).is_none());
    assert!(
        !has(&events, |e| matches!(
            e,
            AppEvent::StoredEntryDropped { seq, .. } if *seq == waiting
        )),
        "{events:?}"
    );
}
