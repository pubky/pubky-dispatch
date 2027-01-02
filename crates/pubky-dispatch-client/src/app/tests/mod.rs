//! The app layer's flow tests, against the scripted Dispatch of [`crate::testing`], its
//! Homeserver, and a neutral sample protocol. Keys come from the test seeds.

mod alarm_ends;
mod awaiting_key;
mod claim_evidence;
mod claim_list;
mod consumed;
mod equivocation_ends;
mod evidence_pages;
mod feed_wait;
mod flows;
mod forget;
mod gives_way;
mod held_cursor;
mod held_reads;
mod identity_beside_claim;
mod kept_status;
mod lanes;
mod leave;
pub(crate) mod moves;
mod not_registered;
mod order_model;
mod own_record;
mod own_store;
mod parked;
mod passed;
mod pause;
mod peer_lookups;
mod peers;
mod protocol_api;
mod protocol_reads;
mod protocol_set;
pub(super) mod providers;
mod push;
mod reads_at_once;
mod received_position;
mod record_beside_claim;
mod rest_of_page;
mod restore_again;
mod restore_duties;
mod retention;
mod send_futures;
mod sender_document;
mod sender_key;
mod service_time;
mod shared_flows;
mod silent_service;
mod store_failures;
mod undecided;
mod unverified;
mod uploads;
mod waiting;
mod waiting_calls;
mod waits_behind;
mod writer_certs;
mod writes_at_once;

use std::sync::{Arc, Mutex};

use pubky_dispatch_core::admission::PeerReason;
use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
use pubky_dispatch_core::message::Message;
use pubky_dispatch_core::ops::{Condition, OpKind};
use pubky_dispatch_core::records::{
    AppCert, IdentityBody, IdentityDoc, IdentityPolicy, Inbox, ListedApp, ReceiveKeyBody,
    ReceiveKeyRecord,
};
use pubky_dispatch_core::scopes::Permission;
use serde_json::{Value, json};

use super::{
    App, AppConfig, AppEnv, AppEvent, Effect, JoinRequest, LocalWrite, MissedEntries, Outcome,
    Protocol, ReceivedMessage, ResendNeeded,
};
// The modules that the files under `shared_flows/` reach as `super::super`.
use super::{deletion, put_back, records};
use crate::clock::{Clock, TestClock};
use crate::store::{MemoryStore, StateStore};
use crate::testing::{
    AppSpec, PEER_ORIGIN, ProtocolSpec, ScriptedDispatch, Seeds, TestHomeserver, TestIdentity,
    TestSigner, issue_cert,
};

/// 2026-01-01T00:00:00Z.
pub(crate) const START: u64 = crate::testing::START_MS;

fn has(events: &[AppEvent], pred: impl Fn(&AppEvent) -> bool) -> bool {
    events.iter().any(pred)
}

fn received(events: &[AppEvent], seq: u64) -> bool {
    has(
        events,
        |e| matches!(e, AppEvent::MessageReceived { seq: s, .. } if *s == seq),
    )
}

/// The duty events [`App::pending_duty_events`] inspects, without their owners.
pub(crate) async fn pending_events(app: &mut App) -> Result<Vec<super::AppEvent>, super::AppError> {
    Ok(app
        .pending_duty_events()
        .await?
        .into_iter()
        .map(|pending| pending.event)
        .collect())
}

/// A lookup of `of`, begun and past its Homeserver's half.
pub(crate) async fn homeserver_half(
    app: &mut App,
    of: &[u8; 32],
    refresh: bool,
) -> super::IdentityLookup {
    let lookup = app.begin_identity_lookup(of, refresh).await.unwrap();
    match (&lookup.identity, lookup.ask.clone()) {
        (None, Some(ask)) => app.continue_identity_lookup(ask.ask().await).await.unwrap(),
        _ => lookup,
    }
}

/// The document as a lookup past its Homeserver's half has it.
pub(crate) fn copy_of(lookup: &super::IdentityLookup) -> &super::PeerIdentity {
    lookup.identity.as_ref().expect("the Homeserver was asked")
}

/// The answer to a lookup's Dispatch half.
pub(crate) async fn dispatch_half(lookup: &super::IdentityLookup) -> super::PeerAnswer {
    let ask = lookup.ask.clone().expect("the Dispatch is to be asked");
    ask.ask().await
}

pub(crate) fn said(answer: &super::PeerAnswer) -> &super::DispatchAnswer {
    answer.dispatch().expect("a Dispatch answered")
}

/// End a lookup with its Dispatch half's `answer`.
pub(crate) async fn take_answer(app: &mut App, answer: super::PeerAnswer) -> super::PeerIdentity {
    let done = app.continue_identity_lookup(answer).await.unwrap();
    assert!(done.ask.is_none());
    done.identity.unwrap()
}

/// The registrations told as another copy's, each with its service time.
pub(crate) fn elsewhere(events: &[super::AppEvent]) -> Vec<(u64, Option<u64>)> {
    events
        .iter()
        .filter_map(|e| match e {
            super::AppEvent::RegisteredElsewhere { n, at_ms, .. } => Some((*n, *at_ms)),
            _ => None,
        })
        .collect()
}

/// The numbers of the registrations a restore took as the app's own.
pub(crate) fn taken(app: &App) -> Vec<u64> {
    app.state
        .receive
        .registrations
        .iter()
        .filter(|(_, r)| r.status == super::state::RegStatus::Own)
        .filter(|(_, r)| !app.state.receive.known_kids.contains_key(&r.kid))
        .map(|(n, _)| *n)
        .collect()
}

/// Another copy of the wallet registers key `n` at `dispatch`, made there and signed with the
/// app's signing key: the `seq` of its chain item.
pub(crate) fn other_copy_registers(dispatch: &ScriptedDispatch, cert: &AppCert, n: u64) -> u64 {
    other_copy_of("wallet", dispatch, cert, n)
}

/// [`other_copy_registers`] for alice's app `name`.
pub(crate) fn other_copy_of(
    name: &str,
    dispatch: &ScriptedDispatch,
    cert: &AppCert,
    n: u64,
) -> u64 {
    let key = pubky_dispatch_core::keys::ReceiveKey::from_secret(n, [47; 32]);
    let record =
        ReceiveKeyRecord::sign(&app_keys(name), cert, ReceiveKeyBody::new(cert, &key)).unwrap();
    dispatch
        .app_op(
            &app_keys(name),
            OpKind::ReceiveKeyPut {
                record: record.signed().clone(),
            },
        )
        .unwrap()
}

/// A fixed secret of the test seeds.
pub(crate) fn seed(label: &str) -> [u8; 32] {
    Seeds::default().seed(label)
}

/// A test identity of the default seeds.
pub(crate) fn identity(name: &str) -> TestIdentity {
    TestIdentity::new(&Seeds::default(), name)
}

/// The keys of alice's app `name`.
pub(crate) fn app_keys(name: &str) -> AppKeys {
    identity("alice").app_keys(name)
}

/// What the signer needs of the sample protocol: `sample-a` has keys.
pub(crate) fn sample_spec() -> ProtocolSpec {
    ProtocolSpec {
        name: "sample".into(),
        keyed_scopes: vec!["sample-a".into(), "tasks".into(), "chat".into()],
        ..ProtocolSpec::default()
    }
}

/// A neutral protocol: scope `sample-a` has keys and sends and receives `sample.note`;
/// `sample.notice` goes between own apps. A note writes a reply grant for its sender
/// with the cursor move, and keeps its text locally.
#[derive(Default)]
pub(crate) struct SampleProtocol {
    collections: Mutex<Vec<super::Collection>>,
    pub(crate) received: Mutex<Vec<(u64, String, bool)>>,
    /// The record a reply grant depends on and the condition prepared before its first send.
    reply_guard: Mutex<Option<([u8; 32], Option<Condition>)>>,
    pub(crate) resends: Mutex<Vec<ResendNeeded>>,
    pub(crate) missed: Mutex<Vec<MissedEntries>>,
    /// How many of the next re-send and missed calls fail, as when the protocol can't read
    /// its own state.
    pub(crate) failing: Mutex<u32>,
    /// The `seq`s of missed items whose call always fails.
    pub(crate) failing_missed: Mutex<Vec<u64>>,
    /// The deny list changes handed over, in the order they came.
    pub(crate) denies: Mutex<Vec<crate::app::DenyListChange>>,
    /// How many of the next deny list change calls fail.
    pub(crate) failing_deny: Mutex<u32>,
    /// The deny list gaps handed over.
    pub(crate) deny_gaps: Mutex<Vec<crate::app::DenyListGap>>,
}

impl SampleProtocol {
    /// Prepare the reply grant while the record is absent, then create that record
    /// in another batch. The original condition fails and the rebuilt entry names the new write.
    async fn contend_reply_grant(&self, app: &mut App) {
        let collection = super::Collection::new(
            "sample.guard",
            pubky_dispatch_core::ident::Policy::new("sample-a", &["sample-a"]),
        );
        self.collections.lock().unwrap().push(collection.clone());
        let target = super::RecordTarget::new(collection, b"guard");
        let key = app.record_key(&target).unwrap();
        let prepared = app.record_condition(&key).await.unwrap();
        app.put_record(&target, b"{}", vec![]).await.unwrap();
        *self.reply_guard.lock().unwrap() = Some((key, Some(prepared)));
    }

    /// Whether this call fails, counting it down.
    fn fails(&self) -> bool {
        let mut failing = self.failing.lock().unwrap();
        let fails = *failing > 0;
        *failing = failing.saturating_sub(1);
        fails
    }
}

impl Protocol for SampleProtocol {
    fn collections(&self) -> Vec<super::Collection> {
        self.collections.lock().unwrap().clone()
    }

    fn name(&self) -> String {
        "sample".into()
    }

    fn has_keys(&self, scope: &str) -> bool {
        scope == "sample-a" || scope.starts_with("sample-a:")
    }

    fn sent_between_own_apps(&self, kind: &str) -> bool {
        kind == "sample.notice"
    }

    fn check_scopes(
        &self,
        message: &Message,
        sender: &AppCert,
        own: &AppCert,
    ) -> Result<(), String> {
        match message.kind.as_str() {
            "sample.note" if sender.holds_scope("sample-a") && own.holds_scope("sample-a") => {
                Ok(())
            }
            "sample.notice" => Ok(()),
            _ => Err("sample: a kind these scopes don't send or receive".into()),
        }
    }

    fn accepts(&self, cert: &AppCert) -> Vec<String> {
        if cert.holds_scope("sample-a") {
            vec!["sample.note".into(), "sample.notice".into()]
        } else {
            Vec::new()
        }
    }

    fn check_body(&self, message: &ReceivedMessage) -> Result<(), String> {
        match message.message.body.get("text") {
            Some(Value::String(_)) => Ok(()),
            _ => Err("sample: body.text isn't text".into()),
        }
    }

    fn receive(
        &self,
        message: &ReceivedMessage,
        cx: &mut crate::app::ReceiveContext<'_>,
    ) -> Outcome {
        let Some(text) = message.message.body.get("text").and_then(Value::as_str) else {
            return Outcome::Drop {
                reason: "sample: body.text isn't text".into(),
            };
        };
        self.received.lock().unwrap().push((
            message.seq,
            message.message.msg_id.clone(),
            message.conflict.is_some(),
        ));
        let local = vec![LocalWrite::Put {
            key: format!("notes/{}", message.message.msg_id).into_bytes(),
            value: text.as_bytes().to_vec(),
        }];
        let ops = if message.message.kind == "sample.note" {
            let mut conditions = Vec::new();
            if let Some((key, prepared)) = self.reply_guard.lock().unwrap().as_mut() {
                conditions.push(
                    prepared
                        .take()
                        .unwrap_or_else(|| cx.record_condition(key).unwrap()),
                );
            }
            vec![(
                conditions,
                OpKind::AllowPut {
                    pubky: message.sender,
                    reason: PeerReason::Reply,
                },
            )]
        } else {
            Vec::new()
        };
        Outcome::Apply(Effect { ops, local })
    }

    fn resend_needed(
        &self,
        needed: &ResendNeeded,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        if self.fails() {
            return Err(crate::error::StoreError::Unavailable.into());
        }
        self.resends.lock().unwrap().push(needed.clone());
        Ok(vec![LocalWrite::Put {
            key: format!("resend/{}", needed.accepted_from_ms).into_bytes(),
            value: b"1".to_vec(),
        }])
    }

    fn missed(&self, missed: &MissedEntries) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        if self.failing_missed.lock().unwrap().contains(&missed.seq) || self.fails() {
            return Err(crate::error::StoreError::Unavailable.into());
        }
        self.missed.lock().unwrap().push(missed.clone());
        Ok(vec![LocalWrite::Put {
            key: format!("missed/{}", missed.seq).into_bytes(),
            value: b"1".to_vec(),
        }])
    }

    fn deny_list_changed(
        &self,
        change: &crate::app::DenyListChange,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        {
            let mut failing = self.failing_deny.lock().unwrap();
            if *failing > 0 {
                *failing -= 1;
                return Err(crate::error::StoreError::Unavailable.into());
            }
        }
        self.denies.lock().unwrap().push(change.clone());
        Ok(vec![LocalWrite::Put {
            key: format!("deny/{}", change.seq).into_bytes(),
            value: vec![u8::from(change.added)],
        }])
    }

    fn deny_list_gap(
        &self,
        gap: &crate::app::DenyListGap,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.deny_gaps.lock().unwrap().push(gap.clone());
        Ok(Vec::new())
    }
}

/// Alice's account, bob as her counterparty, and the signer's documents.
pub(crate) struct World {
    pub(crate) clock: Arc<TestClock>,
    pub(crate) alice: IdentityKey,
    pub(crate) bob: IdentityKey,
    pub(crate) bob_keys: AppKeys,
    pub(crate) bob_cert: AppCert,
    /// Alice's signer, with her account's Dispatch.
    pub(crate) signer: TestSigner,
    pub(crate) dispatch: Arc<ScriptedDispatch>,
    pub(crate) homeserver: Arc<TestHomeserver>,
    pub(crate) store: Arc<MemoryStore>,
    pub(crate) protocol: Arc<SampleProtocol>,
}

/// A certificate for `keys` with `scopes` and `reply.add`, as [`World::approve`]
/// grants.
pub(crate) fn cert_for(
    identity: &IdentityKey,
    keys: &AppKeys,
    issued: u64,
    scopes: &[&str],
) -> AppCert {
    issue_cert(identity, keys, &sample_app(scopes), issued).unwrap()
}

/// What the sample protocol's apps are approved for: `scopes`, and `reply.add` for its
/// reply grants.
pub(crate) fn sample_app(scopes: &[&str]) -> AppSpec {
    AppSpec::new(scopes).with_permissions(&[Permission::ReplyAdd])
}

impl World {
    pub(crate) fn new() -> Self {
        let clock = Arc::new(TestClock::new(START));
        let alice = identity("alice");
        let bob = identity("bob");
        let bob_keys = bob.app_keys("shop");
        let bob_cert = cert_for(bob.key(), &bob_keys, START - 1000, &["sample-a"]);
        let homeserver = Arc::new(TestHomeserver::new());
        let mut bob_body = IdentityBody::first(
            bob.public(),
            bob.signer_id(),
            Inbox::new(PEER_ORIGIN, [3; 32]),
            IdentityPolicy::default(),
        );
        bob_body.apps.push(ListedApp {
            app_id: bob_cert.app_id(),
            cert: bob_cert.hash(),
        });
        homeserver
            .publish(&IdentityDoc::sign(bob.key(), bob_body).unwrap())
            .unwrap();
        let signer = TestSigner::new(
            alice.clone(),
            Arc::clone(&clock),
            Arc::clone(&homeserver),
            sample_spec(),
        );
        Self {
            clock,
            alice: IdentityKey::from_secret(alice.key().secret_bytes()),
            bob: IdentityKey::from_secret(bob.key().secret_bytes()),
            bob_keys,
            bob_cert,
            dispatch: Arc::clone(signer.dispatch()),
            signer,
            homeserver,
            store: Arc::new(MemoryStore::new()),
            protocol: Arc::new(SampleProtocol::default()),
        }
    }

    pub(crate) fn env_on(&self, store: Arc<dyn StateStore>) -> AppEnv {
        self.signer.env(store)
    }

    pub(crate) fn env(&self) -> AppEnv {
        self.env_on(Arc::clone(&self.store) as Arc<dyn StateStore>)
    }

    pub(crate) fn config() -> AppConfig {
        AppConfig::default()
    }

    /// The next version of alice's document, changed by `change`, delivered to the Dispatch
    /// and published.
    pub(crate) fn next_doc(&self, change: impl FnOnce(&mut IdentityBody)) -> IdentityDoc {
        self.signer.next_doc(change).unwrap()
    }

    /// The signer approves `keys` for [`sample_app`] with `scopes`: a certificate, the
    /// document that lists it, and the approval.
    pub(crate) fn approve(&self, keys: &AppKeys, scopes: &[&str]) -> JoinRequest {
        self.signer.approve(keys, &sample_app(scopes)).unwrap()
    }

    /// Another own app, `name`, listed and registered at the Dispatch with `permissions`, as
    /// another device of the account: for operations a test injects with
    /// [`ScriptedDispatch::app_op`].
    pub(crate) fn other_app(&self, name: &str, permissions: &[Permission]) -> AppKeys {
        let keys = app_keys(name);
        let spec = AppSpec::new(&["sample-a"]).with_permissions(permissions);
        self.signer.register_app(&keys, &spec).unwrap();
        keys
    }

    pub(crate) async fn join(&self, name: &str) -> App {
        let mut app = self.join_knowing_nobody(name).await;
        app.know(&self.bob.public()).await;
        app
    }

    /// As [`World::join`], but the app holds no copy of bob's document yet.
    pub(crate) async fn join_knowing_nobody(&self, name: &str) -> App {
        let request = self.approve(&app_keys(name), &["sample-a"]);
        App::join(self.env(), self.protocol.clone(), Self::config(), request)
            .await
            .unwrap()
    }

    pub(crate) async fn load(&self, app: [u8; 16]) -> App {
        App::load(self.env(), self.protocol.clone(), Self::config(), app)
            .await
            .unwrap()
    }

    /// A note from bob's app to `to`.
    pub(crate) fn note(&self, to: [u8; 16], text: &str) -> (u64, Message) {
        self.dispatch
            .send(
                &self.bob,
                &self.bob_keys,
                &self.bob_cert,
                "sample.note",
                json!({ "text": text }),
                &[to],
            )
            .unwrap()
    }

    /// How many reply grants the Dispatch applied: effects done.
    pub(crate) fn effects(&self) -> usize {
        self.dispatch
            .applied()
            .iter()
            .filter(|op| matches!(op.body().kind, OpKind::AllowPut { .. }))
            .count()
    }
}

impl App {
    /// What `pubky`'s Homeserver gives now, for [`App::take_identity`] to take later.
    pub(super) async fn identity_read(&mut self, pubky: &[u8; 32]) -> super::peer::IdentityRead {
        let answer = self.ask_identity(pubky, None).ask().await;
        answer.identity().unwrap().clone()
    }

    /// Hold a fresh copy of `pubky`'s document, so a read of the feed judges its messages.
    pub(crate) async fn know(&mut self, pubky: &[u8; 32]) {
        let answer = self.ask_identity(pubky, None).ask().await;
        self.take_identity(answer.identity().unwrap())
            .await
            .unwrap();
    }

    /// [`App::receive`] as a host calls it that had bob asked before: bob is who writes to the
    /// app in most tests. While his Homeserver doesn't answer, his messages are held.
    pub(crate) async fn receive_known(
        &mut self,
        wait: Option<u32>,
    ) -> Result<super::ReceiveReport, super::AppError> {
        let bob = identity("bob").public();
        if self.read_is_due(&bob).await.unwrap_or(false) {
            let answer = self.ask_identity(&bob, None).ask().await;
            let _ = self.take_identity(answer.identity().unwrap()).await;
        }
        self.receive(wait).await
    }

    /// [`App::receive_known`] with no wait, for a host whose call waits: the read ends after its
    /// first item ([`App::receive_until_called`]).
    pub(crate) async fn receive_known_and_stop(
        &mut self,
    ) -> Result<super::ReceiveReport, super::AppError> {
        let bob = identity("bob").public();
        if self.read_is_due(&bob).await.unwrap_or(false) {
            self.know(&bob).await;
        }
        let calls = super::WaitingCalls::default();
        let _waiting = calls.add();
        self.receive_until_called(&calls).await
    }

    /// End reconcile mode as each registered protocol does, in turn.
    pub(crate) async fn end_reconcile_all(&mut self) -> Result<(), super::AppError> {
        for name in self.protocols.names() {
            self.end_reconcile_for(&name).await?;
        }
        Ok(())
    }

    /// Test helper reading kept batches under `opq/`.
    pub(crate) async fn kept_batches(
        &self,
    ) -> Result<Vec<([u8; 16], super::batch::PendingBatch)>, super::AppError> {
        super::batch::read_kept_batches(&self.reader(), &self.state.meta, &self.state.cert).await
    }

    /// Test helper reading kept batches under `opq/` in send order.
    pub(crate) async fn kept_in_order(
        &self,
    ) -> Result<Vec<([u8; 16], super::batch::PendingBatch)>, super::AppError> {
        super::batch::read_kept_in_order(&self.reader(), &self.state.meta, &self.state.cert).await
    }
}

/// What the tests read of the entries stored locally, by the `seq` each was read at.
impl App {
    /// The entry stored locally that was read at `seq`.
    pub(crate) fn stored_at(&self, seq: u64) -> Option<&crate::app::state::ParkedEntry> {
        self.state
            .feed
            .parked()
            .values()
            .find(|entry| entry.seq == seq)
    }

    /// The local ID of the entry stored locally that was read at `seq`.
    pub(crate) fn stored_id_at(&self, seq: u64) -> Option<u64> {
        self.state
            .feed
            .parked()
            .iter()
            .find(|(_, entry)| entry.seq == seq)
            .map(|(id, _)| *id)
    }

    /// The `seq`s the entries stored locally were read at, in local ID order.
    pub(crate) fn stored_seqs(&self) -> Vec<u64> {
        self.state
            .feed
            .parked()
            .values()
            .map(|entry| entry.seq)
            .collect()
    }

    /// The reads in a row the store kept the entry read at `seq` from finishing, whether it
    /// is on the feed or stored locally.
    pub(crate) fn retry_reads_at(&self, seq: u64) -> Option<u32> {
        let stored = self
            .stored_id_at(seq)
            .and_then(|id| self.state.feed.stored_retries().get(&id));
        stored
            .or_else(|| self.state.feed.retries().get(&seq))
            .map(|retry| retry.reads)
    }

    /// Whether no count of the store's retries is kept, for entries on the feed or stored.
    pub(crate) fn no_retries(&self) -> bool {
        self.state.feed.retries().is_empty() && self.state.feed.stored_retries().is_empty()
    }
}
