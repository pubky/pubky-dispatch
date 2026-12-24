//! The public `testing` module, used as a crate built on the Dispatch uses it: an identity and
//! an app with a neutral sample protocol join a scripted Dispatch, receive a message from a
//! peer, write a shared record, and write a claim attempt and its `done`; another own app's
//! operations, injected, are applied as the Dispatch applies a submitted batch.

// The helpers set up fixed test state, where a failure is a test failure.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use pubky_dispatch_client::app::{
    App, AppConfig, AppEvent, ClaimOp, Collection, ObligationDeadline, RecordContent, RecordTarget,
};
use pubky_dispatch_client::clock::{Clock, TestClock};
use pubky_dispatch_client::store::{MemoryStore, StateStore};
use pubky_dispatch_client::testing::{
    AppSpec, DISPATCH_ORIGIN, PEER_ORIGIN, PeerDispatch, ProtocolSpec, Router, START_MS,
    ScriptError, Seeds, TestHomeserver, TestIdentity, TestProtocol, TestSigner,
};
use pubky_dispatch_client::transport::{Header, Request, Response, Transport};
use pubky_dispatch_core::claims::{Basis, ClaimFields, ClaimStatus, ClaimType};
use pubky_dispatch_core::ident::{NamingKey, Policy, collection_id, record_key_from_blinded};
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::ops::{IdInputs, OpKind, RecordPut, RecordVersion};
use pubky_dispatch_core::records::DAY_MS;
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sealed::SealedValue;
use serde_json::json;

/// A neutral sample protocol: scope `notes` has keys, apps accept `notes.note`, and one
/// collection, `example.items`, is read and written under `notes`.
fn sample_spec() -> ProtocolSpec {
    ProtocolSpec {
        name: "notes".into(),
        keyed_scopes: vec!["notes".into()],
        collections: vec![items()],
        accepts: vec!["notes.note".into()],
    }
}

fn items() -> Collection {
    Collection::new("example.items", Policy::new("notes", &["notes"]))
}

/// Alice's signer and account, bob's Dispatch with one app, and a router between them.
struct Setup {
    clock: Arc<TestClock>,
    alice: TestSigner,
    bob: Arc<PeerDispatch>,
    shop: [u8; 16],
    router: Arc<Router>,
    protocol: Arc<TestProtocol>,
}

impl Setup {
    fn new() -> Self {
        let seeds = Seeds::default();
        let clock = Arc::new(TestClock::new(START_MS));
        let homeserver = Arc::new(TestHomeserver::new());
        let alice = TestSigner::new(
            TestIdentity::new(&seeds, "alice"),
            Arc::clone(&clock),
            Arc::clone(&homeserver),
            sample_spec(),
        );
        let bob = PeerDispatch::new(
            TestIdentity::new(&seeds, "bob"),
            PEER_ORIGIN,
            Arc::clone(&clock),
            Arc::clone(&homeserver),
        );
        let shop = bob
            .add_app("shop", &AppSpec::new(&["notes"]), &["notes.note"], false)
            .unwrap();
        let router = Arc::new(Router::new());
        router.add_dispatch(DISPATCH_ORIGIN, alice.dispatch());
        router.add(PEER_ORIGIN, bob.transport());
        Self {
            clock,
            alice,
            bob,
            shop,
            router,
            protocol: Arc::new(TestProtocol::new(sample_spec())),
        }
    }

    async fn join(&self, name: &str) -> App {
        let keys = self.alice.identity().app_keys(name);
        let app = AppSpec::new(&["notes"]).with_permissions(&Permission::ALL);
        let request = self.alice.approve(&keys, &app).unwrap();
        let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
        let env = self
            .alice
            .env_with(store, Arc::clone(&self.router) as Arc<dyn Transport>);
        App::join(env, self.protocol.clone(), AppConfig::default(), request)
            .await
            .unwrap()
    }

    /// Another own app, `name`, registered with `app`, whose operations the test injects.
    fn other_app(&self, name: &str, app: &AppSpec) -> AppKeys {
        let keys = self.alice.identity().app_keys(name);
        self.alice.register_app(&keys, app).unwrap();
        keys
    }

    /// A first write of `value` at `natural_key` of `example.items`, as an app of alice
    /// builds it.
    fn create(&self, natural_key: &[u8], value: &[u8]) -> RecordPut {
        let identity = self.alice.identity().key();
        let policy = items().policy;
        let naming = NamingKey::from_root(&identity.dispatch_root());
        let collection = collection_id(&identity.public(), &naming, "example.items");
        let blinded = naming.record_blind(&collection, natural_key);
        let key = record_key_from_blinded(&collection, &blinded, &policy.hash().unwrap());
        let scope_key = identity.scope_key(1, "notes");
        let sealed =
            SealedValue::seal(&scope_key, &identity.public(), 1, "notes", &key, value).unwrap();
        RecordPut {
            key,
            collection,
            policy,
            expected_version: RecordVersion::NONE,
            value_sealed: sealed,
            id_inputs: IdInputs {
                blinded_key: blinded,
            },
        }
    }
}

fn attempt(claim_key: [u8; 32], attempt_id: [u8; 16], expected_step: u64) -> OpKind {
    OpKind::Claim(ClaimFields {
        claim_key: claim_key.to_vec(),
        kind: ClaimType::Attempt,
        expected_step,
        attempt_id: attempt_id.to_vec(),
        orphan_after: Some(3600),
        deadline: Some(START_MS + DAY_MS),
        basis: None,
        evidence_ref: None,
    })
}

#[tokio::test]
async fn test_testing_app_joins_and_receives_a_peer_message() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let me = app.app_id();
    assert!(s.alice.dispatch().app(&me).receive_key.is_some());
    let (seq, message) = s
        .bob
        .send_to(
            s.alice.dispatch(),
            s.shop,
            "notes.note",
            json!({ "text": "hello" }),
            &[me],
        )
        .unwrap();
    let report = app.receive_and_look_up(None).await.unwrap();
    assert!(
        report.events.iter().any(
            |e| matches!(e, AppEvent::MessageReceived { seq: s, msg_id, .. }
                         if *s == seq && *msg_id == message.msg_id)
        ),
        "{:?}",
        report.events
    );
    let received = s.protocol.received();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].sender, s.bob.identity());
    assert_eq!(received[0].message.kind, "notes.note");
    assert_eq!(received[0].message.body["text"], json!("hello"));
    assert!(app.cursor().seq >= seq);
}

#[tokio::test]
async fn test_testing_app_refuses_a_kind_the_protocol_does_not_accept() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let me = app.app_id();
    let (seq, _) = s
        .bob
        .send_to(
            s.alice.dispatch(),
            s.shop,
            "example.other",
            json!({ "text": "hello" }),
            &[me],
        )
        .unwrap();
    let report = app.receive_and_look_up(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::MessageDropped { seq: s, check: 8, .. } if *s == seq)),
        "{:?}",
        report.events
    );
    assert!(s.protocol.received().is_empty());
}

#[tokio::test]
async fn test_testing_app_writes_a_shared_record() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let target = RecordTarget::new(items(), b"n1");
    let value = json!({ "items": ["a"] }).to_string().into_bytes();
    let written = app.put_record(&target, &value, vec![]).await.unwrap();
    assert_eq!(written.content, RecordContent::Value(value.clone()));
    let key = app.record_key(&target).unwrap();
    let held = s.alice.dispatch().record(&key).unwrap();
    assert_eq!(held.writer, app.app_id());
    assert!(!held.state.deleted);
    let read = app.read_record(&target).await.unwrap().unwrap();
    assert_eq!(read.content.value(), Some(value.as_slice()));
}

#[tokio::test]
async fn test_testing_app_writes_a_claim_attempt_and_done() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let claim_key = [5; 32];
    let attempt_id = [6; 16];
    let deadline = START_MS + DAY_MS;
    let attempt = app
        .write_claim(
            ClaimOp::attempt(claim_key, 0, attempt_id, 3600, Some(deadline)),
            vec![],
            ObligationDeadline::At(deadline),
        )
        .await
        .unwrap();
    assert_eq!(attempt.view.status, ClaimStatus::Attempting);
    assert_eq!(attempt.view.owner, Some(app.app_id()));
    let condition = app.claim_condition(&claim_key).await.unwrap();
    let done = app
        .write_claim(
            ClaimOp::done(claim_key, 1, attempt_id, Basis::Owner, None).unwrap(),
            vec![condition],
            ObligationDeadline::At(deadline),
        )
        .await
        .unwrap();
    assert_eq!(done.view.status, ClaimStatus::Settled);
    assert!(s.alice.dispatch().claim(&claim_key).unwrap().settled);
    // A second attempt on the settled claim is refused.
    let refused = app
        .write_claim(
            ClaimOp::attempt(claim_key, 2, [7; 16], 3600, Some(deadline)),
            vec![],
            ObligationDeadline::At(deadline),
        )
        .await;
    assert!(refused.is_err());
}

#[tokio::test]
async fn test_testing_injected_claim_attempt_is_applied() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let phone = s.other_app(
        "phone",
        &AppSpec::new(&["notes"]).with_permissions(&Permission::ALL),
    );
    let dispatch = s.alice.dispatch();
    let (claim_key, attempt_id) = ([5; 32], [6; 16]);
    let seq = dispatch
        .app_op(&phone, attempt(claim_key, attempt_id, 0))
        .unwrap();
    assert_eq!(seq, dispatch.seq());
    let claim = dispatch.claim(&claim_key).unwrap();
    assert_eq!(claim.step, 1);
    let current = claim.current_attempt().unwrap();
    assert_eq!(
        (current.attempt_id, current.owner),
        (attempt_id, phone.app_id_bytes())
    );
    // The wallet reads and checks the claim the phone wrote, with its entry and proof.
    let read = wallet.read_claim(&claim_key).await.unwrap().unwrap();
    assert_eq!(read.view.status, ClaimStatus::Attempting);
    assert_eq!(read.view.owner, Some(phone.app_id_bytes()));
    assert_eq!(read.entries.len(), 1);
}

#[tokio::test]
async fn test_testing_injected_claim_refused_changes_nothing() {
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    let phone = s.other_app(
        "phone",
        &AppSpec::new(&["notes"]).with_permissions(&Permission::ALL),
    );
    let reader = s.other_app("reader", &AppSpec::new(&["notes"]));
    let claim_key = [5; 32];
    dispatch
        .app_op(&phone, attempt(claim_key, [6; 16], 0))
        .unwrap();
    let seq = dispatch.seq();
    // Without `claims.write`, and at a step the claim isn't at.
    let missing = dispatch.app_op(&reader, attempt(claim_key, [7; 16], 1));
    assert!(
        matches!(missing, Err(ScriptError::Refused { status: 403, .. })),
        "{missing:?}"
    );
    let stale = dispatch.app_op(&phone, attempt(claim_key, [7; 16], 0));
    assert!(
        matches!(stale, Err(ScriptError::Refused { status: 409, .. })),
        "{stale:?}"
    );
    // An app that never delivered its record.
    let stranger = s.alice.identity().app_keys("stranger");
    let unknown = dispatch.app_op(&stranger, attempt([8; 32], [9; 16], 0));
    assert!(
        matches!(unknown, Err(ScriptError::Refused { status: 403, .. })),
        "{unknown:?}"
    );
    assert_eq!(dispatch.seq(), seq);
    assert_eq!(dispatch.claim(&claim_key).unwrap().step, 1);
    assert!(dispatch.claim(&[8; 32]).is_none());
}

#[tokio::test]
async fn test_testing_injected_record_write_is_applied() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let phone = s.other_app("phone", &AppSpec::new(&["notes"]));
    let dispatch = s.alice.dispatch();
    let value = json!({ "items": ["b"] }).to_string().into_bytes();
    let put = s.create(b"n1", &value);
    let key = put.key;
    let seq = dispatch.app_op(&phone, OpKind::RecordPut(put)).unwrap();
    let held = dispatch.record(&key).unwrap();
    assert_eq!(held.writer, phone.app_id_bytes());
    assert_eq!(held.seq, seq);
    assert_eq!(held.state.version, RecordVersion::new(1, seq));
    // The wallet reads the phone's write.
    let target = RecordTarget::new(items(), b"n1");
    assert_eq!(wallet.record_key(&target).unwrap(), key);
    let read = wallet.read_record(&target).await.unwrap().unwrap();
    assert_eq!(read.content.value(), Some(value.as_slice()));
}

#[tokio::test]
async fn test_testing_injected_record_conflict_changes_nothing() {
    let s = Setup::new();
    let phone = s.other_app("phone", &AppSpec::new(&["notes"]));
    let dispatch = s.alice.dispatch();
    let other = s.other_app("other", &AppSpec::new(&["other"]));
    let first = s.create(b"n1", b"{}");
    let key = first.key;
    let seq = dispatch.app_op(&phone, OpKind::RecordPut(first)).unwrap();
    // A second create of the same record: its expected version isn't the record's.
    let again = dispatch.app_op(&phone, OpKind::RecordPut(s.create(b"n1", b"[]")));
    assert!(
        matches!(again, Err(ScriptError::Refused { status: 409, .. })),
        "{again:?}"
    );
    // Without a write scope of the record.
    let unscoped = dispatch.app_op(&other, OpKind::RecordPut(s.create(b"n2", b"{}")));
    assert!(
        matches!(unscoped, Err(ScriptError::Refused { status: 403, .. })),
        "{unscoped:?}"
    );
    assert_eq!(dispatch.seq(), seq);
    assert_eq!(dispatch.record(&key).unwrap().seq, seq);
}

/// A feed read by `app` past everything it has read, with `wait`, as the client sends it.
fn waiting_read(s: &Setup, app: &App, wait: &str) -> Request {
    let cursor = app.cursor();
    Request {
        method: "GET".into(),
        origin: DISPATCH_ORIGIN.into(),
        path_and_query: format!(
            "/v1/{}/feed?after={}:{}&wait={wait}",
            s.alice.identity().key().id(),
            cursor.generation,
            cursor.seq
        ),
        headers: vec![Header::new(
            "dispatch-app",
            &pubky_dispatch_core::enc::zbase32_encode(&app.app_id()),
        )],
        body: Vec::new(),
        timeout: match wait.parse() {
            Ok(wait_s @ 1..=25) => {
                pubky_dispatch_client::transport::TimeoutClass::LongPoll { wait_s }
            }
            _ => pubky_dispatch_client::transport::TimeoutClass::Bulk,
        },
    }
}

/// Poll `read` once: its answer, or `None` while the Dispatch holds it.
fn poll_once(
    read: &mut std::pin::Pin<Box<dyn std::future::Future<Output = AnswerOrError> + Send + '_>>,
) -> Option<Response> {
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match read.as_mut().poll(&mut context) {
        std::task::Poll::Ready(answer) => Some(answer.unwrap()),
        std::task::Poll::Pending => None,
    }
}

fn sign_signer_request(s: &Setup, request: &mut Request) {
    use pubky_dispatch_core::http::{self, RequestHeaders, RequestTarget, header};
    use pubky_dispatch_core::time::{rfc3339, rfc3339_seconds};
    let fields = RequestHeaders {
        identity: s.alice.identity().key().id(),
        timestamp: rfc3339_seconds(s.clock.now_ms()),
        created: Some(rfc3339(s.alice.dispatch().created())),
        ..RequestHeaders::default()
    };
    let signature = http::sign_request(
        s.alice.identity().key(),
        &RequestTarget {
            method: &request.method,
            origin: &request.origin,
            path_and_query: &request.path_and_query,
            body: &request.body,
        },
        &fields,
    );
    request.headers.extend([
        Header::new(header::IDENTITY, &fields.identity),
        Header::new(header::TIMESTAMP, &fields.timestamp),
        Header::new(header::CREATED, fields.created.as_deref().unwrap()),
        Header::new(
            header::SIGNATURE,
            &pubky_dispatch_core::enc::b64(&signature),
        ),
    ]);
}

type AnswerOrError = Result<Response, pubky_dispatch_client::TransportError>;

fn items_of(answer: &Response) -> usize {
    let body: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
    body["items"].as_array().unwrap().len()
}

#[tokio::test]
async fn test_testing_holding_transport_holds_a_waiting_read_until_an_item_comes() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive_and_look_up(None).await.unwrap();
    let me = app.app_id();
    let dispatch = s.alice.dispatch();
    let transport = dispatch.holding_transport();

    // Nothing to show: the read is held (Dispatch wire 7.4.4).
    let mut read = transport.send(waiting_read(&s, &app, "25"));
    assert!(poll_once(&mut read).is_none());
    assert_eq!(dispatch.held_reads(), 1);
    // An entry for the app comes: the read is woken and answered with it.
    s.bob
        .send_to(
            dispatch,
            s.shop,
            "notes.note",
            json!({ "text": "hello" }),
            &[me],
        )
        .unwrap();
    assert_eq!(dispatch.held_reads(), 0, "the entry woke the read");
    let answer = poll_once(&mut read).expect("answered");
    assert_eq!((answer.status, items_of(&answer)), (200, 1));
}

#[tokio::test]
async fn test_testing_held_read_doesnt_hold_up_other_requests() {
    // The wallet's read is held. Meanwhile an entry for the phone is appended, the phone
    // holds a read of its own, and the wallet writes a record through the same transport:
    // each is answered while the first read is held (Dispatch wire 7.4.4).
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    let transport = dispatch.holding_transport();
    s.router.add(DISPATCH_ORIGIN, Arc::clone(&transport));
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    wallet.receive_and_look_up(None).await.unwrap();
    phone.receive_and_look_up(None).await.unwrap();
    let mut first = transport.send(waiting_read(&s, &wallet, "25"));
    assert!(poll_once(&mut first).is_none());
    let mut second = transport.send(waiting_read(&s, &phone, "25"));
    assert!(poll_once(&mut second).is_none());
    assert_eq!(dispatch.held_reads(), 2);
    // The append wakes the phone's read only.
    note(&s, &[phone.app_id()]);
    let answer = poll_once(&mut second).expect("the phone's read is answered");
    assert_eq!((answer.status, items_of(&answer)), (200, 1));
    assert!(
        poll_once(&mut first).is_none(),
        "the wallet's read is still held"
    );
    // The wallet's write goes through while its read is held, and its record wakes it.
    let target = RecordTarget::new(items(), b"n1");
    let value = json!({ "items": ["a"] }).to_string().into_bytes();
    let write = wallet.put_record(&target, &value, vec![]);
    tokio::time::timeout(std::time::Duration::from_secs(10), write)
        .await
        .expect("the write isn't held up")
        .unwrap();
    let answer = poll_once(&mut first).expect("the wallet's read is answered");
    assert_eq!(answer.status, 200);
    assert!(items_of(&answer) > 0);
    assert_eq!(dispatch.held_reads(), 0);
}

#[tokio::test]
async fn test_testing_holding_transport_answers_a_waiting_read_once_its_wait_passed() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive_and_look_up(None).await.unwrap();
    let dispatch = s.alice.dispatch();
    let transport = dispatch.holding_transport();

    let mut read = transport.send(waiting_read(&s, &app, "25"));
    assert!(poll_once(&mut read).is_none());
    // One second short of the wait: still held, and told to look, it holds on.
    s.clock.advance_ms(24_000);
    dispatch.release_held_reads();
    assert!(poll_once(&mut read).is_none());
    assert_eq!(dispatch.held_reads(), 1);
    // The wait has passed by the Dispatch's clock: an empty page.
    s.clock.advance_ms(1_000);
    dispatch.release_held_reads();
    assert_eq!(dispatch.held_reads(), 0);
    let answer = poll_once(&mut read).expect("answered");
    assert_eq!((answer.status, items_of(&answer)), (200, 0));
}

#[tokio::test]
async fn test_testing_waiting_read_is_not_held_without_cause() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive_and_look_up(None).await.unwrap();
    let me = app.app_id();
    let dispatch = s.alice.dispatch();
    let holding = dispatch.holding_transport();

    // A `wait` out of its range is refused at once.
    for wait in ["26", "soon"] {
        let mut read = holding.send(waiting_read(&s, &app, wait));
        let answer = poll_once(&mut read).expect("refused at once");
        assert_eq!(answer.status, 400, "wait={wait}");
    }
    // `wait=0` is no wait.
    let mut read = holding.send(waiting_read(&s, &app, "0"));
    assert_eq!(poll_once(&mut read).map(|answer| answer.status), Some(200));
    // The plain transport holds nothing.
    let plain = dispatch.transport();
    let mut read = plain.send(waiting_read(&s, &app, "25"));
    let answer = poll_once(&mut read).expect("answered at once");
    assert_eq!((answer.status, items_of(&answer)), (200, 0));
    // With something to show, a waiting read is answered at once.
    s.bob
        .send_to(
            dispatch,
            s.shop,
            "notes.note",
            json!({ "text": "hello" }),
            &[me],
        )
        .unwrap();
    let mut read = holding.send(waiting_read(&s, &app, "25"));
    let answer = poll_once(&mut read).expect("answered at once");
    assert_eq!((answer.status, items_of(&answer)), (200, 1));
    assert_eq!(dispatch.held_reads(), 0);
}

/// The items of `app`'s feed past `after`, read without moving anything: their types, and
/// the whole page.
async fn feed_past(s: &Setup, app: &App, after: u64) -> (Vec<String>, serde_json::Value) {
    let request = Request {
        method: "GET".into(),
        origin: DISPATCH_ORIGIN.into(),
        path_and_query: format!(
            "/v1/{}/feed?after={}:{after}",
            s.alice.identity().key().id(),
            app.cursor().generation
        ),
        headers: vec![Header::new(
            "dispatch-app",
            &pubky_dispatch_core::enc::zbase32_encode(&app.app_id()),
        )],
        body: Vec::new(),
        timeout: pubky_dispatch_client::transport::TimeoutClass::Bulk,
    };
    let answer = s.alice.dispatch().transport().send(request).await.unwrap();
    assert_eq!(answer.status, 200);
    let page: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
    let types = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["type"].as_str())
        .filter(|kind| *kind != "chain" && *kind != "stub")
        .map(str::to_owned)
        .collect();
    (types, page)
}

fn note(s: &Setup, to: &[[u8; 16]]) -> u64 {
    s.bob
        .send_to(
            s.alice.dispatch(),
            s.shop,
            "notes.note",
            json!({ "text": "hello" }),
            to,
        )
        .unwrap()
        .0
}

#[tokio::test]
async fn test_testing_entry_goes_once_its_reader_passed_it() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive_and_look_up(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let before = app.cursor().seq;
    // Read and not yet passed: the entry waits for its target (Dispatch wire 9.1).
    note(&s, &[app.app_id()]);
    app.receive_and_look_up(None).await.unwrap();
    assert_eq!(feed_past(&s, &app, before).await.0, ["entry"]);
    // Passed: it goes.
    app.flush_cursor().await.unwrap();
    assert!(feed_past(&s, &app, before).await.0.is_empty());
    // Unless the test keeps passed entries, to read one again.
    s.alice.dispatch().keep_passed_entries();
    let before = app.cursor().seq;
    note(&s, &[app.app_id()]);
    app.receive_and_look_up(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    assert_eq!(feed_past(&s, &app, before).await.0, ["entry"]);
}

#[tokio::test]
async fn test_testing_lagging_app_is_marked_and_told_what_it_missed() {
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    // Two apps share 4 KiB: more than one unread note of 1 KiB and its overhead passes a
    // share (Dispatch wire 7.4.4).
    dispatch.set_inbox_quota(4096);
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    for app in [&mut wallet, &mut phone] {
        app.receive_and_look_up(None).await.unwrap();
        app.flush_cursor().await.unwrap();
    }
    let both = [wallet.app_id(), phone.app_id()];
    let start = phone.cursor().seq;

    // The wallet reads each note; the phone reads none.
    note(&s, &both);
    wallet.receive_and_look_up(None).await.unwrap();
    wallet.flush_cursor().await.unwrap();
    assert!(!dispatch.app(&phone.app_id()).lagging, "within its share");
    note(&s, &both);
    assert!(dispatch.app(&phone.app_id()).lagging, "past its share");
    assert!(!dispatch.app(&wallet.app_id()).lagging, "the wallet reads");
    wallet.receive_and_look_up(None).await.unwrap();
    wallet.flush_cursor().await.unwrap();

    // One `missed` item covers both notes, shown to the phone alone.
    let (types, page) = feed_past(&s, &phone, start).await;
    assert_eq!(types, ["missed"]);
    let missed = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["type"] == "missed")
        .unwrap();
    assert_eq!(missed["entries"], json!(2));
    assert!(feed_past(&s, &wallet, start).await.0.is_empty());
    // The phone's read ended its mark.
    assert!(!dispatch.app(&phone.app_id()).lagging);
}

#[tokio::test]
async fn test_testing_entry_without_a_reader_becomes_unreadable_with_its_entry_id() {
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    for app in [&mut wallet, &mut phone] {
        app.receive_and_look_up(None).await.unwrap();
        app.flush_cursor().await.unwrap();
    }
    let start = wallet.cursor().seq;
    // A note for the phone alone, which the phone never reads.
    note(&s, &[phone.app_id()]);
    let (types, page) = feed_past(&s, &phone, start).await;
    assert_eq!(types, ["entry"]);
    let entry_id = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["type"] == "entry")
        .unwrap()["entry_id"]
        .clone();
    assert!(feed_past(&s, &wallet, start).await.0.is_empty());

    // The phone is revoked: the wallet finds the entry as an unreadable item, under the
    // entry's ID (Dispatch wire 7.4.4).
    dispatch.revoke(phone.app_id()).unwrap();
    let (types, page) = feed_past(&s, &wallet, start).await;
    assert_eq!(types, ["unreadable"]);
    let unreadable = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["type"] == "unreadable")
        .unwrap();
    assert_eq!(unreadable["entry_id"], entry_id);
}

/// The `code` of an error answer.
#[tokio::test]
async fn test_testing_upload_in_neither_stage_is_404() {
    // An account neither after a provider loss nor in a move answers a recovery upload
    // `404`, as the service does (Dispatch wire 7.4.14 "Which stage").
    let s = Setup::new();
    let app = s.join("wallet").await;
    let request = Request {
        method: "POST".into(),
        origin: DISPATCH_ORIGIN.into(),
        path_and_query: format!("/v1/{}/recovery/upload", s.alice.identity().key().id()),
        headers: vec![Header::new(
            "dispatch-app",
            &pubky_dispatch_core::enc::zbase32_encode(&app.app_id()),
        )],
        body: b"not json".to_vec(),
        timeout: pubky_dispatch_client::transport::TimeoutClass::Bulk,
    };
    // Before the body is read.
    let answer = s.alice.dispatch().handle(&request).unwrap();
    assert_eq!(
        (answer.status, code_of(&answer).as_str()),
        (404, "not_found")
    );
}

fn code_of(answer: &Response) -> String {
    let body: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
    body["code"].as_str().unwrap_or_default().to_owned()
}

/// A wallet that has read to the end, and its read with `wait`, held by the Dispatch.
async fn held_read(s: &Setup) -> (App, Request) {
    let mut app = s.join("wallet").await;
    app.receive_and_look_up(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let request = waiting_read(s, &app, "25");
    (app, request)
}

#[tokio::test]
async fn test_testing_held_read_of_a_revoked_app_is_refused() {
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    let (app, request) = held_read(&s).await;
    let transport = dispatch.holding_transport();
    let mut read = transport.send(request);
    assert!(poll_once(&mut read).is_none());
    // The signer revokes the reader while its read is held: the read is woken, and
    // answered as the account answers a revoked app, with no page.
    dispatch.revoke(app.app_id()).unwrap();
    assert_eq!(dispatch.held_reads(), 0, "the revocation woke the read");
    let answer = poll_once(&mut read).expect("answered");
    assert_eq!(
        (answer.status, code_of(&answer).as_str()),
        (403, "not_current")
    );
}

#[tokio::test]
async fn test_testing_held_read_of_a_departed_app_is_refused() {
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    let (app, request) = held_read(&s).await;
    let transport = dispatch.holding_transport();
    let mut read = transport.send(request);
    assert!(poll_once(&mut read).is_none());
    // The reader leaves while its read is held.
    dispatch.leave(app.app_id()).unwrap();
    assert_eq!(dispatch.held_reads(), 0, "the departure woke the read");
    let answer = poll_once(&mut read).expect("answered");
    assert_eq!(
        (answer.status, code_of(&answer).as_str()),
        (403, "not_current")
    );
}

#[tokio::test]
async fn test_testing_held_read_of_an_erased_account_gets_the_not_hosted_404() {
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    let (_app, request) = held_read(&s).await;
    let transport = dispatch.holding_transport();
    let mut read = transport.send(request.clone());
    assert!(poll_once(&mut read).is_none());
    // The signer erases the account while the read is held (Dispatch wire 7.4.16).
    let mut erase = Request {
        method: "POST".into(),
        origin: DISPATCH_ORIGIN.into(),
        path_and_query: format!("/v1/{}/erase", s.alice.identity().key().id()),
        headers: Vec::new(),
        body: pubky_dispatch_core::http::erase_body(
            Some(dispatch.created()),
            dispatch.identity_doc().map(|doc| doc.hash()).as_ref(),
        ),
        timeout: pubky_dispatch_client::transport::TimeoutClass::Bulk,
    };
    sign_signer_request(&s, &mut erase);
    let erased = dispatch.transport().send(erase).await.unwrap();
    assert_eq!(erased.status, 200);
    assert_eq!(dispatch.held_reads(), 0, "the erasure woke the read");
    // The held read is answered as for an account the Dispatch doesn't host: the `404` with
    // `current: { "hosted": false }`, never a page of the erased account (Dispatch wire 7.3
    // step 2).
    let answer = poll_once(&mut read).expect("answered");
    assert_eq!(
        (answer.status, code_of(&answer).as_str()),
        (404, "not_found")
    );
    let body: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
    assert_eq!(body["current"], json!({ "hosted": false }));
    assert!(
        answer.header("dispatch-head").is_none(),
        "no head of the erased account"
    );
    let signature = answer
        .header("dispatch-service-signature")
        .and_then(|text| pubky_dispatch_core::enc::unb64_array::<64>(text).ok())
        .expect("a signature");
    let sent = pubky_dispatch_client::client::SentRequest::of(&request);
    let verifies = |key: &[u8; 32]| {
        pubky_dispatch_core::http::verify_response(
            key,
            &pubky_dispatch_core::http::ResponseParts {
                status: answer.status,
                request: sent.received(true),
                server_time: answer.header("dispatch-server-time").expect("a time"),
                head: answer.header("dispatch-head"),
                body: &answer.body,
            },
            &signature,
        )
        .is_ok()
    };
    // Signed with the Dispatch's one key, bound to the read's method and path (Dispatch wire
    // 7.1).
    assert!(verifies(&dispatch.service_key()), "signed with the one key");
}

/// A feed read by `app` after `seq`, with `wait`.
fn waiting_read_after(s: &Setup, app: &App, seq: u64, wait: &str) -> Request {
    let mut request = waiting_read(s, app, wait);
    request.path_and_query = format!(
        "/v1/{}/feed?after={}:{seq}&wait={wait}",
        s.alice.identity().key().id(),
        app.cursor().generation
    );
    request
}

/// Two apps of alice that have read to the end, sharing a quota of 4 KiB: a share holds one
/// unread note of 1 KiB with its overhead, not two.
async fn two_apps_at_a_small_quota(s: &Setup) -> (App, App) {
    s.alice.dispatch().set_inbox_quota(4096);
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    for app in [&mut wallet, &mut phone] {
        app.receive_and_look_up(None).await.unwrap();
        app.flush_cursor().await.unwrap();
    }
    (wallet, phone)
}

/// `app` reads its feed and moves its cursor past what it read.
async fn read_and_pass(app: &mut App) {
    app.receive_and_look_up(None).await.unwrap();
    app.flush_cursor().await.unwrap();
}

#[tokio::test]
async fn test_testing_held_read_ends_its_apps_lagging_mark_when_it_arrives() {
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    let (mut wallet, phone) = two_apps_at_a_small_quota(&s).await;
    let both = [wallet.app_id(), phone.app_id()];
    let start = phone.cursor().seq;
    note(&s, &both);
    read_and_pass(&mut wallet).await;
    note(&s, &both);
    assert!(dispatch.app(&phone.app_id()).lagging, "past its share");
    // The phone's read with `wait`, past everything: held, and its mark ends as it arrives,
    // before any wait (Dispatch wire 7.4.4).
    let transport = dispatch.holding_transport();
    let mut read = transport.send(waiting_read_after(&s, &phone, dispatch.seq(), "25"));
    assert!(poll_once(&mut read).is_none(), "held");
    assert!(!dispatch.app(&phone.app_id()).lagging);
    // The wallet passes the second note, which now waits for the phone: nothing new shows
    // to the held read, and no `missed` item is written for the note.
    read_and_pass(&mut wallet).await;
    assert!(poll_once(&mut read).is_none(), "still held");
    assert_eq!(feed_past(&s, &phone, start).await.0, ["entry", "missed"]);
}

#[tokio::test]
async fn test_testing_held_read_is_seen_when_it_arrives_only() {
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    let (app, request) = held_read(&s).await;
    let transport = dispatch.holding_transport();
    s.clock.advance_ms(1_000);
    let arrived = s.clock.now_ms();
    let mut read = transport.send(request);
    assert!(poll_once(&mut read).is_none());
    assert_eq!(dispatch.app(&app.app_id()).last_seen, Some(arrived));
    // Answered once its wait passed: the app isn't seen again (Dispatch wire 7.4.12).
    s.clock.advance_ms(25_000);
    dispatch.release_held_reads();
    let answer = poll_once(&mut read).expect("answered once its wait passed");
    assert_eq!(answer.status, 200);
    assert_eq!(dispatch.app(&app.app_id()).last_seen, Some(arrived));
}

#[tokio::test]
async fn test_testing_waiting_read_at_a_staged_account_is_refused_at_once() {
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    let (app, _) = held_read(&s).await;
    // The account as imported at another Dispatch, staged until a delivery names it (Dispatch
    // wire 7.3 step 7): it serves no feed read, and holds none.
    let next = dispatch.import_into([7; 32]);
    let transport = next.holding_transport();
    let mut read = transport.send(waiting_read_after(&s, &app, next.seq(), "25"));
    let answer = poll_once(&mut read).map(|answer| (answer.status, code_of(&answer)));
    assert_eq!(answer, Some((503, "staged".to_owned())));
    assert_eq!(next.held_reads(), 0);
}

#[tokio::test]
async fn test_testing_waiting_read_of_a_gone_account_or_app_is_answered_at_once() {
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    let (app, request) = held_read(&s).await;
    let transport = dispatch.holding_transport();
    // An app revoked before its read: refused when it arrives, never held.
    dispatch.revoke(app.app_id()).unwrap();
    let mut read = transport.send(waiting_read_after(&s, &app, dispatch.seq(), "25"));
    let answer = poll_once(&mut read).expect("refused at once");
    assert_eq!(
        (answer.status, code_of(&answer).as_str()),
        (403, "not_current")
    );
    // An account erased before the read: the not-hosted `404` at once.
    let mut erase = Request {
        method: "POST".into(),
        origin: DISPATCH_ORIGIN.into(),
        path_and_query: format!("/v1/{}/erase", s.alice.identity().key().id()),
        headers: Vec::new(),
        body: pubky_dispatch_core::http::erase_body(
            Some(dispatch.created()),
            dispatch.identity_doc().map(|doc| doc.hash()).as_ref(),
        ),
        timeout: pubky_dispatch_client::transport::TimeoutClass::Bulk,
    };
    sign_signer_request(&s, &mut erase);
    assert_eq!(dispatch.transport().send(erase).await.unwrap().status, 200);
    let mut read = transport.send(request);
    let answer = poll_once(&mut read).expect("answered at once");
    assert_eq!(
        (answer.status, code_of(&answer).as_str()),
        (404, "not_found")
    );
    assert_eq!(dispatch.held_reads(), 0);
}

#[tokio::test]
async fn test_testing_held_reads_counts_each_held_read_once() {
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    let (_app, request) = held_read(&s).await;
    let transport = dispatch.holding_transport();
    let mut read = transport.send(request);
    assert!(poll_once(&mut read).is_none());
    assert!(poll_once(&mut read).is_none());
    assert_eq!(dispatch.held_reads(), 1);
}

#[tokio::test]
async fn test_testing_departed_apps_lagging_mark_ends() {
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    let (mut wallet, phone) = two_apps_at_a_small_quota(&s).await;
    let both = [wallet.app_id(), phone.app_id()];
    note(&s, &both);
    read_and_pass(&mut wallet).await;
    note(&s, &both);
    assert!(dispatch.app(&phone.app_id()).lagging);
    // The phone is revoked: its mark ends with it (Dispatch wire 7.4.4).
    dispatch.revoke(phone.app_id()).unwrap();
    assert!(!dispatch.app(&phone.app_id()).lagging);
}

#[tokio::test]
async fn test_testing_marked_app_within_its_share_is_not_reading() {
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    let (mut wallet, phone) = two_apps_at_a_small_quota(&s).await;
    let both = [wallet.app_id(), phone.app_id()];
    // The phone is marked, and what it hadn't read goes: it is within its share again, and
    // still marked, for it has read nothing.
    note(&s, &both);
    read_and_pass(&mut wallet).await;
    note(&s, &both);
    read_and_pass(&mut wallet).await;
    assert!(dispatch.app(&phone.app_id()).lagging);
    // Two notes for the wallet alone, unread: the wallet passes its share. No current app
    // is reading, unmarked and within its share, so none is marked and the marks set before
    // end (Dispatch wire 7.4.4): a marked app doesn't count as reading.
    note(&s, &[wallet.app_id()]);
    assert!(
        dispatch.app(&phone.app_id()).lagging,
        "the wallet still reads"
    );
    note(&s, &[wallet.app_id()]);
    assert!(!dispatch.app(&wallet.app_id()).lagging);
    assert!(!dispatch.app(&phone.app_id()).lagging);
}

#[tokio::test]
async fn test_testing_lagging_marks_are_judged_only_when_the_current_apps_change() {
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    dispatch.set_inbox_quota(4096);
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let mut tablet = s.join("tablet").await;
    for app in [&mut wallet, &mut phone, &mut tablet] {
        read_and_pass(app).await;
    }
    // Three apps share 4 KiB: two unread notes pass a share. With both notes unread by
    // all three, none is reading, and none is marked.
    let all = [wallet.app_id(), phone.app_id(), tablet.app_id()];
    note(&s, &all);
    note(&s, &all);
    assert!(!dispatch.app(&phone.app_id()).lagging);
    // The wallet and the tablet read; a cursor move sets no mark.
    read_and_pass(&mut wallet).await;
    read_and_pass(&mut tablet).await;
    assert!(!dispatch.app(&phone.app_id()).lagging);
    // A delivery that leaves the current apps as they were judges no mark: it lists a new
    // app, which isn't current before it registers its record.
    let desk = s.alice.identity().app_keys("desk");
    s.alice.approve(&desk, &AppSpec::new(&["notes"])).unwrap();
    assert!(!dispatch.app(&phone.app_id()).lagging);
    // A revocation changes them, and with them the shares: the marks are judged, and the
    // phone, past its share while the wallet reads, is marked.
    dispatch.revoke(tablet.app_id()).unwrap();
    assert!(dispatch.app(&phone.app_id()).lagging);
}

#[tokio::test]
async fn test_testing_held_read_given_up_is_held_no_more() {
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    let (_app, request) = held_read(&s).await;
    let transport = dispatch.holding_transport();
    let mut read = transport.send(request);
    assert!(poll_once(&mut read).is_none());
    assert_eq!(dispatch.held_reads(), 1);
    // Its caller gives the read up, as at a timeout of its own.
    drop(read);
    assert_eq!(dispatch.held_reads(), 0);
}

#[tokio::test]
async fn test_testing_refusals_as_received_bind_the_request_as_it_arrived() {
    // As at the service: a body over its call's cap is `413 too_large` over the empty body
    // field, and a signed request header sent twice, or with an empty or non-ASCII value, is
    // `400 bad_request`, both signed with the service key, without a head (Dispatch wire 7.1).
    use pubky_dispatch_client::client::SentRequest;
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    let id = s.alice.identity().key().id();
    let service = dispatch.service_key();
    let verifies = |request: &Request, answer: &Response, body_read: bool| {
        let signature = answer
            .header("dispatch-service-signature")
            .and_then(|text| pubky_dispatch_core::enc::unb64_array::<64>(text).ok())
            .expect("a signature");
        pubky_dispatch_core::http::verify_response(
            &service,
            &pubky_dispatch_core::http::ResponseParts {
                status: answer.status,
                request: SentRequest::of(request).received(body_read),
                server_time: answer.header("dispatch-server-time").expect("a time"),
                head: answer.header("dispatch-head"),
                body: &answer.body,
            },
            &signature,
        )
        .is_ok()
    };
    let over = Request {
        method: "POST".into(),
        origin: DISPATCH_ORIGIN.into(),
        path_and_query: format!("/v1/{id}/inbox?apps_version=1"),
        headers: Vec::new(),
        body: vec![0; 65_537],
        timeout: pubky_dispatch_client::transport::TimeoutClass::Bulk,
    };
    let answer = dispatch.transport().send(over.clone()).await.unwrap();
    assert_eq!(
        (answer.status, code_of(&answer).as_str()),
        (413, "too_large")
    );
    assert!(answer.header("dispatch-head").is_none());
    assert!(verifies(&over, &answer, false));
    assert!(!verifies(&over, &answer, true));
    let repeated = Request {
        method: "GET".into(),
        origin: DISPATCH_ORIGIN.into(),
        path_and_query: format!("/v1/{id}/feed"),
        headers: vec![
            Header::new("dispatch-app", "a"),
            Header::new("dispatch-app", "a"),
        ],
        body: Vec::new(),
        timeout: pubky_dispatch_client::transport::TimeoutClass::Bulk,
    };
    let answer = dispatch.transport().send(repeated.clone()).await.unwrap();
    assert_eq!(
        (answer.status, code_of(&answer).as_str()),
        (400, "bad_request")
    );
    assert!(verifies(&repeated, &answer, true));
    // A signed header present with an empty value, or one that isn't printable ASCII, is
    // refused the same way; a header no received request covers isn't looked at.
    for (name, value) in [
        ("dispatch-invite-code", ""),
        ("dispatch-app", "\u{e9}"),
        ("x-other", ""),
    ] {
        let mut odd = Request {
            headers: Vec::new(),
            ..repeated.clone()
        };
        sign_signer_request(&s, &mut odd);
        odd.headers.push(Header::new(name, value));
        let answer = dispatch.transport().send(odd.clone()).await.unwrap();
        if name == "x-other" {
            assert_ne!(answer.status, 400, "{name}");
            continue;
        }
        assert_eq!(
            (answer.status, code_of(&answer).as_str()),
            (400, "bad_request"),
            "{name}"
        );
        assert!(verifies(&odd, &answer, true), "{name}");
        // The public read uses no header, so it is answered as any public read.
        let read = Request {
            path_and_query: format!("/v1/{id}/identity"),
            ..odd
        };
        let answer = dispatch.transport().send(read).await.unwrap();
        assert_ne!(answer.status, 400, "{name}");
    }
    // The public read uses no header, so it is answered as any public read.
    let read = Request {
        path_and_query: format!("/v1/{id}/identity"),
        ..repeated
    };
    let answer = dispatch.transport().send(read).await.unwrap();
    assert_ne!(answer.status, 400);
}

#[tokio::test]
async fn test_account_binding_held_read_refuses_creation_before_arrival() {
    let s = Setup::new();
    let dispatch = s.alice.dispatch();
    let (app, mut request) = held_read(&s).await;
    let before = dispatch.app(&app.app_id()).last_seen;
    assert_eq!(dispatch.held_reads(), 0);
    request.headers.push(Header::new(
        pubky_dispatch_core::http::header::CREATED,
        &pubky_dispatch_core::time::rfc3339(START_MS),
    ));
    s.clock.advance_ms(1_000);
    let transport = dispatch.holding_transport();
    let mut read = transport.send(request.clone());
    let answer = poll_once(&mut read);
    let observed = (
        answer.as_ref().map(|answer| answer.status),
        dispatch.app(&app.app_id()).last_seen,
        dispatch.held_reads(),
    );
    assert_eq!(
        observed,
        (Some(400), before, 0),
        "request={request:?}; before_last_seen={before:?}; now={}",
        s.clock.now_ms(),
    );
}
