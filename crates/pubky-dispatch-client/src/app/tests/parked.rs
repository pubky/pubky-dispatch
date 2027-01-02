//! What a host sees and settles of the entries stored locally (Dispatch spec 8.2): listing
//! and viewing them, forgetting one that isn't tried again, and releasing one whose effect
//! was uncertain to be tried once more; each change in one commit.

use std::sync::{Arc, Mutex};

use pubky_dispatch_core::message::Message;
use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::DAY_MS;

use super::flows::restore_fresh;
use super::*;
use crate::app::{AppError, AppEvent, ParkReason, ParkedSummary, Refusal, StoreFailure};
use crate::error::StoreError;
use crate::store::{Fault as StoreFault, FaultStore};
use crate::testing::Fault;

/// What [`ParkingProtocol`]'s receive step does with a note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// The sample protocol's effect.
    Plain,
    /// The sample protocol's local effect without remote operations.
    Local,
    /// Reject the message in the receive callback.
    Drop,
    /// Reject the message's body before the receive callback.
    RejectBody,
    /// Eight operations: more than one batch takes, stored and not tried again.
    Wide,
    /// The store fails for the entry: stored and tried again.
    Rejected,
    /// The sample protocol's effect, but a run the host released is declined.
    DeclineReleased,
    /// The sample protocol's effect, but the first run of an entry stored locally can't
    /// finish ([`Outcome::Retry`]).
    RetryFirstStoredRun,
    /// The protocol's store is unavailable: held, then stored after the bounded wait.
    Unavailable,
}

/// The sample protocol, whose receive step follows [`Mode`].
struct ParkingProtocol {
    sample: SampleProtocol,
    mode: Mutex<Mode>,
    /// [`ReceivedMessage::released`] at each receive step, in order.
    released: Mutex<Vec<bool>>,
    /// How many runs of entries stored locally there were.
    stored_runs: Mutex<u32>,
}

impl ParkingProtocol {
    fn new(mode: Mode) -> Arc<Self> {
        Arc::new(Self {
            sample: SampleProtocol::default(),
            mode: Mutex::new(mode),
            released: Mutex::new(Vec::new()),
            stored_runs: Mutex::new(0),
        })
    }

    fn set(&self, mode: Mode) {
        *self.mode.lock().unwrap() = mode;
    }

    /// How many times a note was handed over.
    fn handed(&self) -> usize {
        self.sample.received.lock().unwrap().len()
    }

    fn released(&self) -> Vec<bool> {
        self.released.lock().unwrap().clone()
    }
}

impl Protocol for ParkingProtocol {
    fn collections(&self) -> Vec<crate::app::Collection> {
        self.sample.collections()
    }

    fn name(&self) -> String {
        "sample".into()
    }

    fn has_keys(&self, scope: &str) -> bool {
        self.sample.has_keys(scope)
    }

    fn sent_between_own_apps(&self, kind: &str) -> bool {
        self.sample.sent_between_own_apps(kind)
    }

    fn check_scopes(
        &self,
        message: &Message,
        sender: &AppCert,
        own: &AppCert,
    ) -> Result<(), String> {
        self.sample.check_scopes(message, sender, own)
    }

    fn accepts(&self, cert: &AppCert) -> Vec<String> {
        self.sample.accepts(cert)
    }

    fn check_body(&self, message: &ReceivedMessage) -> Result<(), String> {
        if *self.mode.lock().unwrap() == Mode::RejectBody {
            return Err("the message is not needed".into());
        }
        self.sample.check_body(message)
    }

    fn receive(
        &self,
        message: &ReceivedMessage,
        cx: &mut crate::app::ReceiveContext<'_>,
    ) -> Outcome {
        self.released.lock().unwrap().push(message.released);
        let mode = *self.mode.lock().unwrap();
        match mode {
            Mode::Plain => self.sample.receive(message, cx),
            Mode::Drop => Outcome::Drop {
                reason: "the message is not needed".into(),
            },
            Mode::RejectBody => unreachable!(),
            Mode::Local => {
                let Outcome::Apply(mut effect) = self.sample.receive(message, cx) else {
                    unreachable!()
                };
                effect.ops.clear();
                Outcome::Apply(effect)
            }
            Mode::Wide => {
                self.sample.received.lock().unwrap().push((
                    message.seq,
                    message.message.msg_id.clone(),
                    false,
                ));
                Outcome::Apply(Effect {
                    ops: (0..8u8)
                        .map(|n| (Vec::new(), OpKind::DenyPut { pubky: [n; 32] }))
                        .collect(),
                    local: Vec::new(),
                })
            }
            Mode::Rejected => Outcome::Retry(StoreFailure::of_entry(StoreError::Corrupt)),
            Mode::Unavailable => Outcome::Retry(StoreError::Unavailable.into()),
            Mode::DeclineReleased if message.released => Outcome::Drop {
                reason: "sample: it may have been applied".into(),
            },
            Mode::DeclineReleased => self.sample.receive(message, cx),
            Mode::RetryFirstStoredRun => {
                if message.parked {
                    let mut runs = self.stored_runs.lock().unwrap();
                    *runs += 1;
                    if *runs == 1 {
                        return Outcome::Retry(StoreError::Unavailable.into());
                    }
                }
                self.sample.receive(message, cx)
            }
        }
    }

    fn resend_needed(&self, needed: &ResendNeeded) -> Result<Vec<LocalWrite>, StoreFailure> {
        self.sample.resend_needed(needed)
    }

    fn missed(&self, missed: &MissedEntries) -> Result<Vec<LocalWrite>, StoreFailure> {
        self.sample.missed(missed)
    }
}

/// Alice's wallet with `protocol`, on `store`.
async fn wallet_on(w: &World, protocol: &Arc<ParkingProtocol>, store: Arc<dyn StateStore>) -> App {
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    App::join(w.env_on(store), protocol.clone(), World::config(), request)
        .await
        .unwrap()
}

async fn fresh_wallet(mode: Mode) -> (World, Arc<ParkingProtocol>, App) {
    let w = World::new();
    let protocol = ParkingProtocol::new(mode);
    let app = wallet_on(&w, &protocol, w.store.clone()).await;
    (w, protocol, app)
}

/// The wallet loaded again on `store`.
async fn load_on(w: &World, protocol: &Arc<ParkingProtocol>, store: Arc<dyn StateStore>) -> App {
    App::load(
        w.env_on(store),
        protocol.clone(),
        World::config(),
        app_keys("wallet").app_id_bytes(),
    )
    .await
    .unwrap()
}

/// The entry stored locally at local ID `id`, as listed.
async fn listed(app: &mut App, id: u64) -> Option<ParkedSummary> {
    let entries = app.parked_entries().await.unwrap();
    entries.into_iter().find(|entry| entry.stored_id == id)
}

/// The reasons the entries stored locally were stored for, by local ID.
async fn reasons(app: &mut App) -> Vec<(u64, ParkReason)> {
    let entries = app.parked_entries().await.unwrap();
    entries.iter().map(|e| (e.stored_id, e.reason)).collect()
}

/// A note from bob stored as `mode` makes it. Returns its listing and message.
async fn parked_as(
    w: &World,
    app: &mut App,
    protocol: &ParkingProtocol,
    mode: Mode,
) -> (ParkedSummary, Message) {
    protocol.set(mode);
    let (seq, message) = w.note(app.app_id(), "parked note");
    app.receive_known(None).await.unwrap();
    protocol.set(Mode::Plain);
    let id = app.stored_id_at(seq).unwrap();
    (listed(app, id).await.unwrap(), message)
}

/// A note whose effect was applied but whose answer was lost, kept past the window in
/// which a resend tells: stored as uncertain. Returns its listing and message.
async fn uncertain(w: &World, app: &mut App) -> (ParkedSummary, Message) {
    let (seq, message) = w.note(app.app_id(), "uncertain note");
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    w.clock.advance_ms(31 * DAY_MS);
    w.dispatch.lock().batches.clear();
    app.receive_known(None).await.unwrap();
    let id = app.stored_id_at(seq).unwrap();
    let entry = listed(app, id).await.unwrap();
    assert_eq!(entry.reason, ParkReason::Uncertain);
    assert!(
        !app.state.feed.held().contains_key(&seq),
        "stored, its feed observation goes"
    );
    (entry, message)
}

/// Bob sends `message` again; returns its `seq`.
fn resend(w: &World, app: &App, message: &Message) -> u64 {
    let plaintext = message.sign(&w.bob_keys).unwrap();
    w.dispatch
        .send_plaintext(w.bob.public(), &w.bob_cert, &plaintext, &[app.app_id()])
        .unwrap()
}

/// Bob sends `message` again; returns whether the read took it as a duplicate.
async fn resent_is_duplicate(w: &World, app: &mut App, message: &Message) -> bool {
    let again = resend(w, app, message);
    let report = app.receive_known(None).await.unwrap();
    has(
        &report.events,
        |e| matches!(e, AppEvent::Duplicate { seq, conflicting: false } if *seq == again),
    )
}

/// The host acknowledges every duty event it was handed.
async fn ack_all(app: &mut App) {
    let events = app.unacknowledged_events().await.unwrap();
    if let Some(last) = events.iter().filter_map(AppEvent::id).next_back() {
        app.ack_events(last).await.unwrap();
    }
}

fn usage<T: std::fmt::Debug>(result: Result<T, AppError>) -> bool {
    matches!(result, Err(AppError::Refused(Refusal::Usage(_))))
}

#[tokio::test]
async fn test_parked_entries_are_listed_and_viewed_by_local_id() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (wide, message) = parked_as(&w, &mut app, &protocol, Mode::Wide).await;
    let (rejected, _) = parked_as(&w, &mut app, &protocol, Mode::Rejected).await;
    assert!(wide.stored_id < rejected.stored_id && wide.seq < rejected.seq);
    assert_eq!(
        reasons(&mut app).await,
        vec![
            (wide.stored_id, ParkReason::TooManyOperations),
            (rejected.stored_id, ParkReason::StoreRejected)
        ]
    );
    let plaintext = message.sign(&w.bob_keys).unwrap();
    assert_eq!(wide.hash, plaintext.hash());
    assert!(wide.readable);
    assert_eq!(wide.generation, 1);
    let view = app.parked_entry(wide.stored_id).await.unwrap().unwrap();
    assert_eq!((view.stored_id, view.seq), (wide.stored_id, wide.seq));
    assert_eq!(view.sender, w.bob.public());
    assert!(view.sender_verified);
    assert_eq!(view.reason, ParkReason::TooManyOperations);
    let read = view.message.clone().unwrap();
    assert_eq!(read.msg_id, message.msg_id);
    assert_eq!(read.kind, "sample.note");
    assert_eq!(view.plaintext.hash(), plaintext.hash());
    assert_eq!(view.retry_reads, 0);
    // Its Debug names the entry, never its content.
    let shown = format!("{view:?}");
    assert!(shown.contains(&message.msg_id) && shown.contains("TooManyOperations"));
    assert!(!shown.contains("parked note"), "{shown}");
}

#[tokio::test]
async fn test_parked_forget_of_a_final_entry_keeps_its_message_a_duplicate() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (wide, message) = parked_as(&w, &mut app, &protocol, Mode::Wide).await;
    let handed = protocol.handed();
    ack_all(&mut app).await;
    assert_eq!(
        app.forget_parked(wide.stored_id, &wide.hash).await.unwrap(),
        1
    );
    assert!(app.parked_entries().await.unwrap().is_empty());
    assert!(app.parked_entry(wide.stored_id).await.unwrap().is_none());
    // So it stays after a reload, and a re-send of the message is a duplicate.
    let mut app = load_on(&w, &protocol, Arc::clone(&w.store) as Arc<dyn StateStore>).await;
    assert!(app.parked_entries().await.unwrap().is_empty());
    assert!(resent_is_duplicate(&w, &mut app, &message).await);
    assert_eq!(protocol.handed(), handed);
}

#[tokio::test]
async fn test_parked_forget_removes_every_stored_copy_of_the_message() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    // The message stored as refused, then a re-send of it stored for the store's failure.
    let (wide, message) = parked_as(&w, &mut app, &protocol, Mode::Wide).await;
    protocol.set(Mode::Rejected);
    let again = resend(&w, &app, &message);
    app.receive_known(None).await.unwrap();
    protocol.set(Mode::Plain);
    let copy = app.stored_id_at(again).unwrap();
    assert_eq!(
        reasons(&mut app).await,
        vec![
            (wide.stored_id, ParkReason::TooManyOperations),
            (copy, ParkReason::StoreRejected)
        ]
    );
    // An entry of another message stays.
    let (other, _) = parked_as(&w, &mut app, &protocol, Mode::Rejected).await;
    ack_all(&mut app).await;
    let handed = protocol.handed();
    assert_eq!(
        app.forget_parked(wide.stored_id, &wide.hash).await.unwrap(),
        2
    );
    assert_eq!(
        reasons(&mut app).await,
        vec![(other.stored_id, ParkReason::StoreRejected)]
    );
    // Both copies went in the commit: none is left to run after a reload.
    let mut app = load_on(&w, &protocol, Arc::clone(&w.store) as Arc<dyn StateStore>).await;
    assert_eq!(app.stored_id_at(again), None);
    app.receive_known(None).await.unwrap();
    assert_eq!(protocol.handed(), handed + 1);
}

#[tokio::test]
async fn test_parked_forget_while_a_duty_event_names_it_is_refused() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (wide, _) = parked_as(&w, &mut app, &protocol, Mode::Wide).await;
    // `EffectRefused` and `Parked` name the entry and aren't acknowledged yet.
    let kept = app.unacknowledged_events().await.unwrap();
    assert!(has(&kept, |e| matches!(
        e,
        AppEvent::EffectRefused { stored_id, .. } if *stored_id == wide.stored_id
    )));
    assert!(usage(app.forget_parked(wide.stored_id, &wide.hash).await));
    assert_eq!(reasons(&mut app).await.len(), 1);
    ack_all(&mut app).await;
    assert_eq!(
        app.forget_parked(wide.stored_id, &wide.hash).await.unwrap(),
        1
    );
}

#[tokio::test]
async fn test_parked_forget_with_another_hash_is_refused() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (wide, _) = parked_as(&w, &mut app, &protocol, Mode::Wide).await;
    let (uncertain, _) = uncertain(&w, &mut app).await;
    ack_all(&mut app).await;
    // Each named with the other's hash.
    assert!(usage(
        app.forget_parked(wide.stored_id, &uncertain.hash).await
    ));
    assert!(usage(
        app.release_parked(uncertain.stored_id, &wide.hash).await
    ));
    assert_eq!(reasons(&mut app).await.len(), 2);
    assert_eq!(listed(&mut app, uncertain.stored_id).await, Some(uncertain));
}

/// The host forgets `entry` once the duty events are acknowledged: it goes alone, and a
/// re-send of `message` is a duplicate.
async fn forgotten(w: &World, app: &mut App, entry: ParkedSummary, message: &Message) {
    ack_all(app).await;
    assert_eq!(
        app.forget_parked(entry.stored_id, &entry.hash)
            .await
            .unwrap(),
        1
    );
    assert!(app.parked_entries().await.unwrap().is_empty(), "{entry:?}");
    assert!(resent_is_duplicate(w, app, message).await, "{entry:?}");
}

#[tokio::test]
async fn test_parked_forget_of_an_entry_stored_for_any_reason() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    // Tried again: a write over the quota.
    let (seq, message) = w.note(app.app_id(), "over the quota");
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: pubky_dispatch_core::http::ErrorCode::QuotaExceeded,
        current: serde_json::json!({}),
    });
    app.receive_known(None).await.unwrap();
    let id = app.stored_id_at(seq).unwrap();
    let quota = listed(&mut app, id).await.unwrap();
    assert_eq!(quota.reason, ParkReason::Quota);
    forgotten(&w, &mut app, quota, &message).await;
    // Tried again: the protocol's store refused the entry.
    let (rejected, message) = parked_as(&w, &mut app, &protocol, Mode::Rejected).await;
    assert_eq!(rejected.reason, ParkReason::StoreRejected);
    forgotten(&w, &mut app, rejected, &message).await;
    // Tried again: the protocol's store unavailable past the bounded wait.
    protocol.set(Mode::Unavailable);
    let (seq, message) = w.note(app.app_id(), "unavailable");
    app.receive_known(None).await.unwrap();
    w.clock.advance_ms(World::config().park_after_ms + 1);
    app.receive_known(None).await.unwrap();
    protocol.set(Mode::Plain);
    let id = app.stored_id_at(seq).unwrap();
    let unavailable = listed(&mut app, id).await.unwrap();
    assert_eq!(unavailable.reason, ParkReason::StoreUnavailable);
    // Stored after the app's checks of its sender passed.
    let view = app
        .parked_entry(unavailable.stored_id)
        .await
        .unwrap()
        .unwrap();
    assert!(view.sender_verified);
    forgotten(&w, &mut app, unavailable, &message).await;
    // Not tried again: an uncertain effect.
    let (uncertain_entry, message) = uncertain(&w, &mut app).await;
    forgotten(&w, &mut app, uncertain_entry, &message).await;
    // Tried again: an uncertain one the host released.
    let (released, message) = uncertain(&w, &mut app).await;
    app.release_parked(released.stored_id, &released.hash)
        .await
        .unwrap();
    let released = listed(&mut app, released.stored_id).await.unwrap();
    assert_eq!(released.reason, ParkReason::Released);
    forgotten(&w, &mut app, released, &message).await;
}

#[tokio::test]
async fn test_parked_forget_of_an_unverifiable_copy_keeps_a_checked_message_processed() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    // The message stored once with its sender checked, its effect over one batch.
    let (wide, message) = parked_as(&w, &mut app, &protocol, Mode::Wide).await;
    // A re-send of it stored once more, its sender's standing not checked.
    w.homeserver.set_down(true);
    w.clock.advance_ms(11 * 60_000);
    let again = resend(&w, &app, &message);
    app.receive_known(None).await.unwrap();
    w.clock.advance_ms(25 * 3_600_000);
    app.receive_known(None).await.unwrap();
    let id = app.stored_id_at(again).unwrap();
    let unverified = listed(&mut app, id).await.unwrap();
    assert_eq!(unverified.reason, ParkReason::Unverifiable);
    assert_eq!(unverified.hash, wide.hash);
    // Forgetting the unverified copy is being done with the message: both go, and since
    // one of them was checked, the message stays processed.
    ack_all(&mut app).await;
    let handed = protocol.handed();
    assert_eq!(
        app.forget_parked(unverified.stored_id, &unverified.hash)
            .await
            .unwrap(),
        2
    );
    assert!(app.parked_entries().await.unwrap().is_empty());
    w.homeserver.set_down(false);
    assert!(resent_is_duplicate(&w, &mut app, &message).await);
    assert_eq!(protocol.handed(), handed);
}

#[tokio::test]
async fn test_parked_forget_of_an_unverifiable_entry_keeps_no_processed_pair() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    w.homeserver.set_down(true);
    let (seq, message) = w.note(app.app_id(), "unverifiable note");
    app.receive_known(None).await.unwrap();
    w.clock.advance_ms(25 * 3_600_000);
    app.receive_known(None).await.unwrap();
    let id = app.stored_id_at(seq).unwrap();
    let entry = listed(&mut app, id).await.unwrap();
    assert_eq!(entry.reason, ParkReason::Unverifiable);
    // Its sender wasn't checked: the view says so.
    let view = app.parked_entry(id).await.unwrap().unwrap();
    assert!(!view.sender_verified);
    assert!(format!("{view:?}").contains("sender_verified: false"));
    let handed = protocol.handed();
    assert_eq!(app.forget_parked(id, &entry.hash).await.unwrap(), 1);
    assert!(app.parked_entries().await.unwrap().is_empty());
    // A re-send once the sender can be checked is checked and applied as new.
    w.homeserver.set_down(false);
    w.clock.advance_ms(DAY_MS);
    assert!(!resent_is_duplicate(&w, &mut app, &message).await);
    assert_eq!(protocol.handed(), handed + 1);
}

#[tokio::test]
async fn test_parked_forget_of_a_corrupt_entry_removes_it() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (rejected, _) = parked_as(&w, &mut app, &protocol, Mode::Rejected).await;
    // Its stored plaintext no longer reads.
    let mut stored = app
        .state
        .feed
        .parked()
        .get(&rejected.stored_id)
        .unwrap()
        .clone();
    stored.plaintext = b"not a plaintext".to_vec();
    let mut tx = app.tx().unwrap();
    tx.put(&crate::app::state::key::parked(rejected.stored_id), &stored)
        .unwrap();
    app.commit(tx).await.unwrap();
    app.state.feed.insert_parked(rejected.stored_id, stored);
    let entry = listed(&mut app, rejected.stored_id).await.unwrap();
    assert!(!entry.readable);
    assert_eq!(
        entry.hash,
        pubky_dispatch_core::message::message_hash(b"not a plaintext")
    );
    assert!(matches!(
        app.parked_entry(rejected.stored_id).await,
        Err(AppError::Store(StoreError::Corrupt))
    ));
    assert!(usage(
        app.forget_parked(rejected.stored_id, &rejected.hash).await
    ));
    assert_eq!(
        app.forget_parked(rejected.stored_id, &entry.hash)
            .await
            .unwrap(),
        1
    );
    assert!(app.parked_entries().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_parked_release_of_an_uncertain_entry_runs_it_once() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (entry, message) = uncertain(&w, &mut app).await;
    let id = entry.stored_id;
    // Before the release, a re-send is a duplicate.
    assert!(resent_is_duplicate(&w, &mut app, &message).await);
    let handed = protocol.handed();
    app.release_parked(id, &entry.hash).await.unwrap();
    assert_eq!(reasons(&mut app).await, vec![(id, ParkReason::Released)]);
    // The next read runs it as a fresh receive, once, telling the protocol it was released.
    let report = app.receive_known(None).await.unwrap();
    assert!(
        has(
            &report.events,
            |e| matches!(e, AppEvent::Unparked { stored_id, .. } if *stored_id == id)
        ),
        "{:?}",
        report.events
    );
    assert_eq!(protocol.handed(), handed + 1);
    assert_eq!(protocol.released().last(), Some(&true));
    assert!(app.parked_entries().await.unwrap().is_empty());
    app.receive_known(None).await.unwrap();
    assert_eq!(protocol.handed(), handed + 1);
    // After its run, a re-send is a duplicate again, and not a released run.
    assert!(resent_is_duplicate(&w, &mut app, &message).await);
    assert_eq!(protocol.handed(), handed + 1);
    assert_eq!(protocol.released().iter().filter(|r| **r).count(), 1);
}

#[tokio::test]
async fn test_parked_release_declined_by_the_protocol_stays_processed() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (entry, message) = uncertain(&w, &mut app).await;
    protocol.set(Mode::DeclineReleased);
    let handed = protocol.handed();
    app.release_parked(entry.stored_id, &entry.hash)
        .await
        .unwrap();
    let report = app.receive_known(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::MessageDropped { check: 10, .. }
    )));
    assert_eq!(protocol.handed(), handed);
    assert!(app.parked_entries().await.unwrap().is_empty());
    // Declined, the message stays processed: a re-send is a duplicate.
    assert!(resent_is_duplicate(&w, &mut app, &message).await);
    assert_eq!(protocol.handed(), handed);
}

/// An uncertain entry released, then a re-send of its message that arrives before the
/// released entry's run finishes: its first run can't finish, so the re-send is applied
/// first. Returns the entry's listing and the effects applied.
async fn resent_before_the_released_run(
    w: &World,
    app: &mut App,
    protocol: &ParkingProtocol,
) -> (ParkedSummary, usize) {
    let (entry, message) = uncertain(w, app).await;
    ack_all(app).await;
    protocol.set(Mode::RetryFirstStoredRun);
    let applied = w.effects();
    app.release_parked(entry.stored_id, &entry.hash)
        .await
        .unwrap();
    let again = resend(w, app, &message);
    let report = app.receive_known(None).await.unwrap();
    assert!(received(&report.events, again), "{:?}", report.events);
    assert_eq!(w.effects(), applied + 1);
    (entry, applied + 1)
}

#[tokio::test]
async fn test_parked_resend_between_release_and_run_is_applied_once() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (_, applied) = resent_before_the_released_run(&w, &mut app, &protocol).await;
    // The released entry runs next, and is a duplicate: not applied again.
    app.receive_known(None).await.unwrap();
    assert_eq!(w.effects(), applied, "applied twice");
    assert!(app.parked_entries().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_parked_released_entry_run_as_a_duplicate_keeps_a_duty_event() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (entry, _) = resent_before_the_released_run(&w, &mut app, &protocol).await;
    app.receive_known(None).await.unwrap();
    // Kept, so the host learns how its release ended after a reload too.
    let mut app = load_on(&w, &protocol, Arc::clone(&w.store) as Arc<dyn StateStore>).await;
    let kept = app.unacknowledged_events().await.unwrap();
    assert!(
        has(&kept, |e| matches!(
            e,
            AppEvent::ReleasedDuplicate { stored_id, seq, conflicting: false, .. }
                if *stored_id == entry.stored_id && *seq == entry.seq
        )),
        "{kept:?}"
    );
}

#[tokio::test]
async fn test_parked_release_of_another_reason_is_refused() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (wide, _) = parked_as(&w, &mut app, &protocol, Mode::Wide).await;
    let (rejected, _) = parked_as(&w, &mut app, &protocol, Mode::Rejected).await;
    assert!(usage(app.release_parked(wide.stored_id, &wide.hash).await));
    assert!(usage(
        app.release_parked(rejected.stored_id, &rejected.hash).await
    ));
    assert_eq!(
        reasons(&mut app).await,
        vec![
            (wide.stored_id, ParkReason::TooManyOperations),
            (rejected.stored_id, ParkReason::StoreRejected)
        ]
    );
}

#[tokio::test]
async fn test_parked_unknown_id_is_refused() {
    let (_w, _protocol, mut app) = fresh_wallet(Mode::Plain).await;
    assert!(app.parked_entry(99).await.unwrap().is_none());
    assert!(usage(app.forget_parked(99, &[0; 32]).await));
    assert!(usage(app.release_parked(99, &[0; 32]).await));
}

/// The store's keys for the wallet, to compare before and after a change.
fn snapshot(store: &MemoryStore) -> Vec<(Vec<u8>, Vec<u8>)> {
    let ns = crate::store::client_namespace(&app_keys("wallet").app_id_bytes());
    store.scan(&ns, b"", None, u32::MAX).unwrap()
}

#[tokio::test]
async fn test_parked_forget_crash_is_all_or_nothing() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (entry, message) = parked_as(&w, &mut app, &protocol, Mode::Wide).await;
    ack_all(&mut app).await;
    drop(app);
    let before = snapshot(&w.store);
    // The process stops before the forget's commit: nothing of it happened.
    let fault = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        StoreFault::StopBefore(1),
    ));
    let mut app = load_on(&w, &protocol, fault.clone() as Arc<dyn StateStore>).await;
    assert!(
        app.forget_parked(entry.stored_id, &entry.hash)
            .await
            .is_err()
    );
    assert_eq!(fault.commits(), 1);
    assert_eq!(snapshot(&w.store), before);
    // It stops after the commit: all of it happened.
    let fault = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        StoreFault::StopAfter(1),
    ));
    let mut app = load_on(&w, &protocol, fault.clone() as Arc<dyn StateStore>).await;
    assert!(
        app.forget_parked(entry.stored_id, &entry.hash)
            .await
            .is_err()
    );
    let mut app = load_on(&w, &protocol, Arc::clone(&w.store) as Arc<dyn StateStore>).await;
    assert!(app.parked_entries().await.unwrap().is_empty());
    assert!(resent_is_duplicate(&w, &mut app, &message).await);
}

#[tokio::test]
async fn test_parked_release_crash_is_all_or_nothing() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (entry, _) = uncertain(&w, &mut app).await;
    drop(app);
    let before = snapshot(&w.store);
    let fault = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        StoreFault::StopBefore(1),
    ));
    let mut app = load_on(&w, &protocol, fault.clone() as Arc<dyn StateStore>).await;
    assert!(
        app.release_parked(entry.stored_id, &entry.hash)
            .await
            .is_err()
    );
    assert_eq!(fault.commits(), 1);
    assert_eq!(snapshot(&w.store), before);
    let fault = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        StoreFault::StopAfter(1),
    ));
    let mut app = load_on(&w, &protocol, fault.clone() as Arc<dyn StateStore>).await;
    assert!(
        app.release_parked(entry.stored_id, &entry.hash)
            .await
            .is_err()
    );
    let mut app = load_on(&w, &protocol, Arc::clone(&w.store) as Arc<dyn StateStore>).await;
    assert_eq!(
        reasons(&mut app).await,
        vec![(entry.stored_id, ParkReason::Released)]
    );
    // The processed pair went in the same commit: the next read runs the entry.
    let handed = protocol.handed();
    app.receive_known(None).await.unwrap();
    assert_eq!(protocol.handed(), handed + 1);
}

#[tokio::test]
async fn test_parked_forget_while_its_effect_is_kept_is_refused_until_a_read_settles_it() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (entry, _) = parked_as(&w, &mut app, &protocol, Mode::Rejected).await;
    assert_eq!(entry.reason, ParkReason::StoreRejected);
    // Its retry builds the effect, keeps it and sends it: applied, the answer lost.
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    ack_all(&mut app).await;
    let error = app
        .forget_parked(entry.stored_id, &entry.hash)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, AppError::Refused(Refusal::NotNow(why)) if why.contains("kept unanswered")),
        "{error:?}"
    );
    assert_eq!(listed(&mut app, entry.stored_id).await, Some(entry));
    // The next read settles it: the effect applied, the entry is processed and gone.
    let report = app.receive_known(None).await.unwrap();
    assert!(
        has(&report.events, |e| matches!(
            e,
            AppEvent::MessageReceived { .. }
        )),
        "{:?}",
        report.events
    );
    assert_eq!(listed(&mut app, entry.stored_id).await, None);
    assert!(usage(app.forget_parked(entry.stored_id, &entry.hash).await));
}

/// Bob's note `message` again under the same `msg_id` with other bytes, signed by an app of
/// his that isn't listed: stored as unverifiable while his Homeserver can't be reached.
async fn forged_copy(w: &World, app: &mut App, message: &Message) -> ParkedSummary {
    let keys = app_keys("removed-app");
    let cert = cert_for(&w.bob, &keys, w.clock.now_ms(), &["sample-a"]);
    let mut forged = message.clone();
    forged.from = pubky_dispatch_core::message::Sender::of_app(w.bob.public(), &keys);
    forged
        .body
        .insert("text".into(), serde_json::Value::from("forged"));
    let plaintext = forged.sign(&keys).unwrap();
    w.homeserver.set_down(true);
    w.clock.advance_ms(11 * 60_000);
    let seq = w
        .dispatch
        .send_plaintext(w.bob.public(), &cert, &plaintext, &[app.app_id()])
        .unwrap();
    app.receive_known(None).await.unwrap();
    w.clock.advance_ms(25 * 3_600_000);
    app.receive_known(None).await.unwrap();
    w.homeserver.set_down(false);
    let id = app.stored_id_at(seq).unwrap();
    let entry = listed(app, id).await.unwrap();
    assert_eq!(entry.reason, ParkReason::Unverifiable);
    entry
}

async fn processed(app: &App, message: &Message) -> bool {
    let pair = crate::app::state::key::processed(&message.from.identity, &message.msg_id);
    app.reader().exists(&pair).await.unwrap()
}

#[tokio::test]
async fn test_parked_forget_of_a_forgery_keeps_the_genuine_copy() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    // The genuine message, checked and stored for good; a forgery under its `msg_id`.
    let (genuine, message) = parked_as(&w, &mut app, &protocol, Mode::Wide).await;
    let forgery = forged_copy(&w, &mut app, &message).await;
    assert_ne!(forgery.hash, genuine.hash);
    ack_all(&mut app).await;
    // Forgetting the forgery takes it alone, and leaves the message unprocessed.
    assert_eq!(
        app.forget_parked(forgery.stored_id, &forgery.hash)
            .await
            .unwrap(),
        1
    );
    assert_eq!(listed(&mut app, genuine.stored_id).await, Some(genuine));
    assert!(!processed(&app, &message).await);
}

#[tokio::test]
async fn test_parked_forget_of_a_genuine_copy_takes_a_forgery_under_its_msg_id() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (genuine, message) = parked_as(&w, &mut app, &protocol, Mode::Wide).await;
    let forgery = forged_copy(&w, &mut app, &message).await;
    ack_all(&mut app).await;
    // Forgetting the checked copy is being done with its message, as the processed pairs
    // name it: the forgery under its `msg_id` goes too, and the message stays processed.
    assert_eq!(
        app.forget_parked(genuine.stored_id, &genuine.hash)
            .await
            .unwrap(),
        2
    );
    assert!(listed(&mut app, forgery.stored_id).await.is_none());
    assert!(processed(&app, &message).await);
}

/// An uncertain entry the host released, whose released run is stored again for `again`:
/// a quota the Dispatch answers, a store that refuses the entry's state, or a sender that
/// can't be checked. Returns its listing.
async fn released_then_stored(
    w: &World,
    app: &mut App,
    protocol: &ParkingProtocol,
    again: ParkReason,
) -> ParkedSummary {
    let (entry, _) = uncertain(w, app).await;
    app.release_parked(entry.stored_id, &entry.hash)
        .await
        .unwrap();
    match again {
        ParkReason::Quota => w.dispatch.fail_next(Fault::Error {
            path: "ops".into(),
            code: pubky_dispatch_core::http::ErrorCode::QuotaExceeded,
            current: serde_json::json!({}),
        }),
        ParkReason::StoreRejected => protocol.set(Mode::Rejected),
        ParkReason::Unverifiable => {
            w.homeserver.set_down(true);
            w.clock.advance_ms(crate::app::DOC_CACHE_MS);
        }
        _ => unreachable!(),
    }
    let _ = app.receive_and_look_up(None).await;
    protocol.set(Mode::Plain);
    w.homeserver.set_down(false);
    // A quota stores it again for its own reason; a store that refuses its state, or a
    // sender that can't be checked, leaves it stored as released, tried again.
    let stored = match again {
        ParkReason::Quota => ParkReason::Quota,
        _ => ParkReason::Released,
    };
    assert_eq!(reasons(app).await, vec![(entry.stored_id, stored)]);
    entry
}

/// The next run of `entry` is handed over as released: a protocol that declines released
/// runs drops it, and its effect isn't applied again.
async fn next_run_is_released(
    w: &World,
    app: &mut App,
    protocol: &ParkingProtocol,
    entry: &ParkedSummary,
) {
    protocol.set(Mode::DeclineReleased);
    let effects = w.effects();
    app.receive_and_look_up(None).await.unwrap();
    assert_eq!(protocol.released().last(), Some(&true));
    assert_eq!(w.effects(), effects);
    assert!(listed(app, entry.stored_id).await.is_none());
}

#[tokio::test]
async fn test_parked_release_survives_a_quota() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let entry = released_then_stored(&w, &mut app, &protocol, ParkReason::Quota).await;
    next_run_is_released(&w, &mut app, &protocol, &entry).await;
}

#[tokio::test]
async fn test_parked_release_survives_a_store_that_refuses() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let entry = released_then_stored(&w, &mut app, &protocol, ParkReason::StoreRejected).await;
    next_run_is_released(&w, &mut app, &protocol, &entry).await;
}

#[tokio::test]
async fn test_parked_release_survives_an_unverifiable_sender() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let entry = released_then_stored(&w, &mut app, &protocol, ParkReason::Unverifiable).await;
    next_run_is_released(&w, &mut app, &protocol, &entry).await;
}

#[tokio::test]
async fn test_parked_release_survives_a_backup_and_restore() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let entry = released_then_stored(&w, &mut app, &protocol, ParkReason::Quota).await;
    let backup = app.backup_layered().await.unwrap();
    drop(app);
    let restored_protocol = ParkingProtocol::new(Mode::Plain);
    let mut restored = restore_fresh(&w, restored_protocol.clone(), &backup)
        .await
        .unwrap();
    assert!(listed(&mut restored, entry.stored_id).await.is_some());
    next_run_is_released(&w, &mut restored, &restored_protocol, &entry).await;
}

#[tokio::test]
async fn test_parked_backup_of_a_kept_effect_whose_stored_entry_is_gone_is_corrupt() {
    // A kept effect names an entry stored locally that the store no longer holds, which no
    // path leaves: the backup is refused as a corrupt store, never given a made-up ID.
    let (w, _protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (entry, _) = uncertain(&w, &mut app).await;
    app.release_parked(entry.stored_id, &entry.hash)
        .await
        .unwrap();
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    let mut tx = app.tx().unwrap();
    tx.delete(&crate::app::state::key::parked(entry.stored_id))
        .unwrap();
    app.commit(tx).await.unwrap();
    let error = app.backup_layered().await.unwrap_err();
    assert_eq!(error, AppError::Store(crate::error::StoreError::Corrupt));
}

#[tokio::test]
async fn test_parked_release_survives_a_backup_of_its_kept_effect() {
    // A released entry whose run applies its effect and loses the answer: the effect is
    // kept, and a backup holds the entry as uncertain, still released.
    let (w, _protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (entry, _) = uncertain(&w, &mut app).await;
    app.release_parked(entry.stored_id, &entry.hash)
        .await
        .unwrap();
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    assert_eq!(
        app.state.feed.pending_effect().and_then(|p| p.stored),
        Some(entry.stored_id)
    );
    let backup = app.backup_layered().await.unwrap();
    let restored = restore_fresh(&w, ParkingProtocol::new(Mode::Plain), &backup)
        .await
        .unwrap();
    let copy = restored.state.feed.parked().get(&entry.stored_id).unwrap();
    assert_eq!(copy.reason, ParkReason::Uncertain);
    assert!(copy.released, "the copy lost its release");
}

#[tokio::test]
async fn test_parked_backup_of_a_kept_effect_never_hands_its_entry_over_again() {
    // A feed entry's effect is applied and its answer lost: the effect is kept. A backup
    // then holds the entry as uncertain. Restored after the processed pair of its message
    // has aged out, the app still never hands the entry over again by itself; the host's
    // release of the stored copy hands it over once.
    let (w, _protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (seq, _) = w.note(app.app_id(), "kept note");
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    assert!(
        app.state
            .feed
            .pending_effect()
            .is_some_and(|p| p.seq == seq && p.stored.is_none())
    );
    let backup = app.backup_layered().await.unwrap();
    drop(app);
    // Past the processed pair's 30 days and the tolerance.
    w.clock.advance_ms(31 * DAY_MS);
    w.dispatch.lock().batches.clear();
    let restored_protocol = ParkingProtocol::new(Mode::Plain);
    let mut restored = restore_fresh(&w, restored_protocol.clone(), &backup)
        .await
        .unwrap();
    restored.receive_known(None).await.unwrap();
    assert_eq!(
        restored_protocol.handed(),
        0,
        "the entry was handed over again"
    );
    restored.receive_known(None).await.unwrap();
    assert_eq!(
        restored_protocol.handed(),
        0,
        "the entry was handed over again"
    );
    let id = restored.stored_id_at(seq).unwrap();
    let entry = listed(&mut restored, id).await.unwrap();
    assert_eq!(entry.reason, ParkReason::Uncertain);
    restored
        .release_parked(entry.stored_id, &entry.hash)
        .await
        .unwrap();
    restored.receive_known(None).await.unwrap();
    assert_eq!(restored_protocol.handed(), 1);
    assert_eq!(restored_protocol.released(), vec![true]);
}

#[tokio::test]
async fn test_parked_backup_of_a_released_kept_effect_never_hands_its_entry_over_again() {
    // A released entry's run applies its effect and loses the answer: the backup's copy is
    // uncertain (released kept). Restored past 31 days, its feed entry and its copy are
    // never handed over again until the host releases the copy again.
    let (w, _protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (entry, _) = uncertain(&w, &mut app).await;
    app.release_parked(entry.stored_id, &entry.hash)
        .await
        .unwrap();
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    assert_eq!(
        app.state.feed.pending_effect().and_then(|p| p.stored),
        Some(entry.stored_id)
    );
    let effects = w.effects();
    let backup = app.backup_layered().await.unwrap();
    drop(app);
    w.clock.advance_ms(31 * DAY_MS);
    w.dispatch.lock().batches.clear();
    let restored_protocol = ParkingProtocol::new(Mode::Plain);
    let mut restored = restore_fresh(&w, restored_protocol.clone(), &backup)
        .await
        .unwrap();
    assert!(!restored.state.feed.seen().contains(&entry.seq));
    assert!(restored.cursor().seq >= entry.seq, "the entry was passed");
    restored.receive_known(None).await.unwrap();
    restored.receive_known(None).await.unwrap();
    assert_eq!(restored_protocol.handed(), 0, "handed over again");
    assert_eq!(w.effects(), effects);
    let copy = listed(&mut restored, entry.stored_id).await.unwrap();
    assert_eq!(copy.reason, ParkReason::Uncertain);
    restored
        .release_parked(copy.stored_id, &copy.hash)
        .await
        .unwrap();
    restored.receive_known(None).await.unwrap();
    assert_eq!(restored_protocol.handed(), 1);
    assert_eq!(restored_protocol.released(), vec![true]);
}

#[tokio::test]
async fn test_parked_backup_of_a_kept_effect_leaves_the_live_store_to_settle_it() {
    // The backup puts the kept effect's `seq` in its own `seen`, never the live one; the
    // live app's next read settles the effect, handing nothing over again.
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (seq, _) = w.note(app.app_id(), "kept note");
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    assert!(
        app.state
            .feed
            .pending_effect()
            .is_some_and(|p| p.seq == seq && p.stored.is_none())
    );
    let seen_before = app.state.feed.seen().clone();
    let stored_before = app.reader().scan_numbers("seen/").await.unwrap();
    let backup = app.backup_layered().await.unwrap();
    assert!(
        backup
            .beyond_cursor
            .as_ref()
            .is_some_and(|beyond| beyond.seen.contains(&seq)),
        "the backup's seen lacks the kept effect's seq"
    );
    assert_eq!(app.state.feed.seen(), &seen_before);
    assert!(!app.state.feed.seen().contains(&seq));
    assert_eq!(
        app.reader().scan_numbers("seen/").await.unwrap(),
        stored_before
    );
    assert!(app.state.feed.pending_effect().is_some());
    let report = app.receive_known(None).await.unwrap();
    assert!(
        app.state.feed.pending_effect().is_none(),
        "the kept effect stayed"
    );
    assert!(app.cursor().seq >= seq);
    assert!(has(
        &report.events,
        |e| matches!(e, AppEvent::MessageReceived { seq: s, .. } if *s == seq)
    ));
    assert_eq!(protocol.handed(), 1, "handed over again");
    assert_eq!(w.effects(), 1);
    // A load of the live store reads the same.
    drop(app);
    let app = load_on(&w, &protocol, Arc::clone(&w.store) as Arc<dyn StateStore>).await;
    assert!(app.state.feed.pending_effect().is_none());
    assert!(!app.state.feed.seen().contains(&seq));
}

async fn stored_copies(w: &World, app: &mut App, protocol: &ParkingProtocol) -> Message {
    let (_, message) = parked_as(w, app, protocol, Mode::Wide).await;
    protocol.set(Mode::Wide);
    let mut different = message.clone();
    different
        .body
        .insert("text".into(), Value::from("another body"));
    resend(w, app, &different);
    app.receive_known(None).await.unwrap();
    assert_eq!(app.parked_entries().await.unwrap().len(), 2);
    message
}

#[tokio::test]
async fn test_parked_processing_retires_all_copies_with_local_effect() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Wide).await;
    let (before, _) = parked_as(&w, &mut app, &protocol, Mode::Wide).await;
    let (_, message) = parked_as(&w, &mut app, &protocol, Mode::Wide).await;
    protocol.set(Mode::Wide);
    resend(&w, &app, &message);
    app.receive_known(None).await.unwrap();
    let (after, _) = parked_as(&w, &mut app, &protocol, Mode::Wide).await;
    let duties = app.unacknowledged_events().await.unwrap();
    let handed = protocol.handed();
    protocol.set(Mode::Local);
    resend(&w, &app, &message);
    app.receive_known(None).await.unwrap();
    assert_eq!(
        reasons(&mut app).await,
        vec![
            (before.stored_id, ParkReason::TooManyOperations),
            (after.stored_id, ParkReason::TooManyOperations),
        ]
    );
    assert_eq!(app.unacknowledged_events().await.unwrap(), duties);
    assert_eq!(protocol.handed(), handed + 1);
    assert!(processed(&app, &message).await);
    assert!(
        app.forget_processed("sample", w.bob.public(), &message.msg_id, &[])
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn test_parked_processing_retires_conflicting_copies_after_effect_settles() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Wide).await;
    let message = stored_copies(&w, &mut app, &protocol).await;
    protocol.set(Mode::Plain);
    resend(&w, &app, &message);
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    assert_eq!(app.parked_entries().await.unwrap().len(), 2);
    assert!(!processed(&app, &message).await);
    let applied = w.effects();
    let mut app = load_on(&w, &protocol, w.store.clone()).await;
    app.receive_known(None).await.unwrap();
    assert!(app.parked_entries().await.unwrap().is_empty());
    assert_eq!(w.effects(), applied);
    assert!(processed(&app, &message).await);
}

#[tokio::test]
async fn test_parked_processing_from_a_retry_retires_other_copies() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Wide).await;
    let (_, message) = parked_as(&w, &mut app, &protocol, Mode::Wide).await;
    protocol.set(Mode::Rejected);
    resend(&w, &app, &message);
    app.receive_known(None).await.unwrap();
    assert_eq!(app.parked_entries().await.unwrap().len(), 2);
    protocol.set(Mode::Local);
    app.receive_known(None).await.unwrap();
    assert!(app.parked_entries().await.unwrap().is_empty());
    assert!(processed(&app, &message).await);
}

#[tokio::test]
async fn test_parked_processed_copy_waiting_for_sender_is_dropped() {
    let (w, _protocol, mut app) = fresh_wallet(Mode::Local).await;
    let (_, message) = w.note(app.app_id(), "kept");
    app.receive_known(None).await.unwrap();
    w.homeserver.set_down(true);
    w.clock.advance_ms(11 * 60_000);
    let seq = resend(&w, &app, &message);
    let report = app.receive_known(None).await.unwrap();
    assert!(has(
        &report.events,
        |e| matches!(e, AppEvent::Duplicate { seq: got, conflicting: false } if *got == seq)
    ));
    assert!(app.state.feed.held().is_empty());
    assert!(app.parked_entries().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_parked_unprocessed_copy_does_not_prevent_forgetting_no_pair() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Wide).await;
    let (entry, message) = parked_as(&w, &mut app, &protocol, Mode::Wide).await;
    assert!(!processed(&app, &message).await);
    assert!(
        !app.forget_processed(
            "sample",
            w.bob.public(),
            &message.msg_id,
            &[LocalWrite::Put {
                key: b"evicted".to_vec(),
                value: b"yes".to_vec(),
            }]
        )
        .await
        .expect("an absent pair permits locals beside ordinary stored input")
    );
    assert!(listed(&mut app, entry.stored_id).await.is_some());
    assert_eq!(
        app.protocol_get("sample", b"evicted").await.unwrap(),
        Some(b"yes".to_vec())
    );
}

#[tokio::test]
async fn test_parked_processing_retires_copies_atomically_at_every_commit() {
    let receive = |fault| async move {
        let (w, protocol, mut app) = fresh_wallet(Mode::Wide).await;
        let message = stored_copies(&w, &mut app, &protocol).await;
        protocol.set(Mode::Local);
        resend(&w, &app, &message);
        drop(app);

        let store = Arc::new(FaultStore::new(w.store.clone(), fault));
        let mut app = load_on(&w, &protocol, store.clone()).await;
        let result = app.receive_known(None).await;
        (w, protocol, message, store, result)
    };
    let commits = {
        let (w, protocol, message, store, result) = receive(StoreFault::None).await;
        result.unwrap();
        let mut app = load_on(&w, &protocol, w.store.clone()).await;
        assert!(processed(&app, &message).await);
        assert!(app.parked_entries().await.unwrap().is_empty());
        store.commits()
    };
    assert!(commits > 0, "processing the copies must commit");

    for n in 1..=commits {
        for fault in [StoreFault::StopBefore(n), StoreFault::StopAfter(n)] {
            let (w, protocol, message, store, _) = receive(fault).await;
            assert!(store.stopped(), "{fault:?} did not fire");
            let mut app = load_on(&w, &protocol, w.store.clone()).await;
            let applied = processed(&app, &message).await;
            assert_eq!(
                app.parked_entries().await.unwrap().len(),
                if applied { 0 } else { 2 },
                "{fault:?}"
            );
            let local = app
                .reader()
                .get_raw(format!("p/sample/notes/{}", message.msg_id).as_bytes())
                .await
                .unwrap();
            assert_eq!(
                local.is_some(),
                applied,
                "the processed pair and local effect share the completion commit"
            );
            app.receive_known(None).await.unwrap();
            assert!(app.parked_entries().await.unwrap().is_empty());
            assert!(processed(&app, &message).await);
        }
    }
}

#[tokio::test]
async fn test_parked_processing_keeps_the_same_id_from_another_sender() {
    let w = World::new();
    let phone = app_keys("phone");
    let phone_app = w.join("phone").await;
    let protocol = ParkingProtocol::new(Mode::Wide);
    let mut app = wallet_on(&w, &protocol, w.store.clone()).await;
    let message = stored_copies(&w, &mut app, &protocol).await;
    let mut own = message.clone();
    own.kind = "sample.notice".into();
    own.from = pubky_dispatch_core::message::Sender::of_app(w.alice.public(), &phone);
    let cert = phone_app.cert().clone();
    let seq = w
        .dispatch
        .send_plaintext(
            w.alice.public(),
            &cert,
            &own.sign(&phone).unwrap(),
            &[app.app_id()],
        )
        .unwrap();
    app.receive_known(None).await.unwrap();
    let other = app.stored_id_at(seq).unwrap();
    protocol.set(Mode::Local);
    resend(&w, &app, &message);
    let report = app.receive_known(None).await.unwrap();
    assert!(has(&report.events, |event| matches!(
        event,
        AppEvent::Duplicate {
            conflicting: true,
            ..
        }
    )));
    assert_eq!(
        reasons(&mut app).await,
        vec![(other, ParkReason::TooManyOperations)]
    );
}

#[tokio::test]
async fn test_parked_processed_pair_drops_unchecked_changed_bytes_without_conflict() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Local).await;
    let (_, message) = w.note(app.app_id(), "kept");
    app.receive_known(None).await.unwrap();
    let keys = app_keys("unlisted-app");
    let cert = cert_for(&w.bob, &keys, w.clock.now_ms(), &["sample-a"]);
    let mut changed = message.clone();
    changed.from = pubky_dispatch_core::message::Sender::of_app(w.bob.public(), &keys);
    changed.body.insert("text".into(), Value::from("changed"));
    w.homeserver.set_down(true);
    w.clock.advance_ms(11 * 60_000);
    let seq = w
        .dispatch
        .send_plaintext(
            w.bob.public(),
            &cert,
            &changed.sign(&keys).unwrap(),
            &[app.app_id()],
        )
        .unwrap();
    let report = app.receive_known(None).await.unwrap();
    assert!(has(
        &report.events,
        |e| matches!(e, AppEvent::MessageDropped { seq: got, check: 9, .. } if *got == seq)
    ));
    assert!(!has(&report.events, |e| matches!(
        e,
        AppEvent::Duplicate {
            conflicting: true,
            ..
        }
    )));
    assert!(app.state.feed.held().is_empty());
    assert!(app.parked_entries().await.unwrap().is_empty());
    assert_eq!(protocol.handed(), 1);
}

#[tokio::test]
async fn test_parked_processing_refused_effect_keeps_copies_until_success() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Wide).await;
    let message = stored_copies(&w, &mut app, &protocol).await;
    protocol.set(Mode::Plain);
    resend(&w, &app, &message);
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: pubky_dispatch_core::http::ErrorCode::QuotaExceeded,
        current: serde_json::json!({}),
    });
    app.receive_known(None).await.unwrap();
    assert_eq!(app.parked_entries().await.unwrap().len(), 3);
    assert!(!processed(&app, &message).await);
    protocol.set(Mode::Local);
    app.receive_known(None).await.unwrap();
    assert!(app.parked_entries().await.unwrap().is_empty());
    assert!(processed(&app, &message).await);
}

#[tokio::test]
async fn test_parked_processing_backup_keeps_unknown_effect_and_copies() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Wide).await;
    let message = stored_copies(&w, &mut app, &protocol).await;
    protocol.set(Mode::Plain);
    resend(&w, &app, &message);
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    let backup = app.backup_layered().await.unwrap();
    let mut restored = restore_fresh(&w, protocol.clone(), &backup).await.unwrap();
    let applied = w.effects();
    restored.receive_known(None).await.unwrap();
    let entries = restored.parked_entries().await.unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.reason == ParkReason::Uncertain)
            .count(),
        1
    );
    assert_eq!(w.effects(), applied);
    assert!(matches!(
        restored
            .forget_processed("sample", w.bob.public(), &message.msg_id, &[])
            .await,
        Err(AppError::Refused(Refusal::NotNow(_)))
    ));
    app.receive_known(None).await.unwrap();
    assert!(app.parked_entries().await.unwrap().is_empty());
    assert_eq!(w.effects(), applied);
}

async fn rejected_completion(mode: Mode) {
    let (w, protocol, mut app) = fresh_wallet(Mode::Wide).await;
    let message = stored_copies(&w, &mut app, &protocol).await;
    let duties = app.unacknowledged_events().await.unwrap();
    protocol.set(mode);
    resend(&w, &app, &message);
    app.receive_known(None).await.unwrap();
    assert!(
        app.parked_entries().await.unwrap().is_empty(),
        "rejection completes all eligible copies"
    );
    assert!(processed(&app, &message).await);
    assert_eq!(app.unacknowledged_events().await.unwrap(), duties);
    assert_eq!(w.effects(), 0);
}

#[tokio::test]
async fn test_parked_drop_completion_retires_other_copies() {
    rejected_completion(Mode::Drop).await;
}

#[tokio::test]
async fn test_parked_body_rejection_retires_other_copies() {
    rejected_completion(Mode::RejectBody).await;
}

#[tokio::test]
async fn test_parked_absent_pair_locals_commit_atomically_across_reload() {
    for after in [false, true] {
        let (w, protocol, mut app) = fresh_wallet(Mode::Wide).await;
        let (entry, message) = parked_as(&w, &mut app, &protocol, Mode::Wide).await;
        let duties = app.unacknowledged_events().await.unwrap();
        app.protocol_commit(
            "sample",
            &[LocalWrite::Put {
                key: b"retained".to_vec(),
                value: b"old".to_vec(),
            }],
        )
        .await
        .unwrap();
        let fault = Arc::new(FaultStore::new(
            w.store.clone(),
            if after {
                StoreFault::FailAfter(1)
            } else {
                StoreFault::FailBefore(1)
            },
        ));
        let mut app = load_on(&w, &protocol, fault.clone()).await;
        let local = [
            LocalWrite::Put {
                key: b"evicted".to_vec(),
                value: b"yes".to_vec(),
            },
            LocalWrite::Delete {
                key: b"retained".to_vec(),
            },
        ];
        let result = app
            .forget_processed("sample", w.bob.public(), &message.msg_id, &local)
            .await;
        assert!(
            matches!(
                result,
                Err(AppError::Store(
                    StoreError::Unknown | StoreError::Unavailable
                ))
            ),
            "{result:?}"
        );
        assert_eq!(
            fault.commits(),
            1,
            "the local decision reached its atomic commit"
        );
        let restored = load_on(&w, &protocol, w.store.clone()).await;
        assert_eq!(
            restored
                .protocol_get("sample", b"evicted")
                .await
                .unwrap()
                .is_some(),
            after
        );
        assert_eq!(
            restored
                .protocol_get("sample", b"retained")
                .await
                .unwrap()
                .is_none(),
            after,
            "the retained value and its drop mark change in one local decision"
        );
        assert!(!processed(&restored, &message).await);
        assert!(
            !app.forget_processed("sample", w.bob.public(), &message.msg_id, &local)
                .await
                .unwrap()
        );
        assert_eq!(
            app.protocol_get("sample", b"evicted").await.unwrap(),
            Some(b"yes".to_vec())
        );
        assert!(listed(&mut app, entry.stored_id).await.is_some());
        assert_eq!(app.unacknowledged_events().await.unwrap(), duties);
        let backup = app.backup_layered().await.unwrap();
        let mut restored = restore_fresh(&w, protocol, &backup).await.unwrap();
        assert!(listed(&mut restored, entry.stored_id).await.is_some());
        assert!(!processed(&restored, &message).await);
        assert_eq!(
            restored.protocol_get("sample", b"evicted").await.unwrap(),
            Some(b"yes".to_vec())
        );
    }
}

#[tokio::test]
async fn test_parked_forget_preserves_pending_and_uncertain_effect_locals() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (_, message) = w.note(app.app_id(), "pending");
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    assert!(!processed(&app, &message).await);
    let local = [LocalWrite::Put {
        key: b"evicted".to_vec(),
        value: b"yes".to_vec(),
    }];
    assert!(
        matches!(
            app.forget_processed("sample", w.bob.public(), &message.msg_id, &local)
                .await,
            Err(AppError::Refused(Refusal::NotNow(_)))
        ),
        "pending effect protects the absent pair"
    );
    assert!(
        app.protocol_get("sample", b"evicted")
            .await
            .unwrap()
            .is_none()
    );
    let backup = app.backup_layered().await.unwrap();
    let mut restored = restore_fresh(&w, protocol, &backup).await.unwrap();
    restored.receive_known(None).await.unwrap();
    let entry = restored.parked_entries().await.unwrap().pop().unwrap();
    assert_eq!(entry.reason, ParkReason::Uncertain);
    assert!(
        matches!(
            restored
                .forget_processed("sample", w.bob.public(), &message.msg_id, &local)
                .await,
            Err(AppError::Refused(Refusal::NotNow(_)))
        ),
        "uncertainty protects its held pair"
    );
    assert!(
        restored
            .protocol_get("sample", b"evicted")
            .await
            .unwrap()
            .is_none()
    );
    w.clock.advance_ms(super::super::PROCESSED_RETENTION_MS + 1);
    restored.receive_known(None).await.unwrap();
    assert!(
        !processed(&restored, &message).await,
        "the ordinary retention path removes the pair"
    );
    assert!(
        matches!(
            restored
                .forget_processed("sample", w.bob.public(), &message.msg_id, &local)
                .await,
            Err(AppError::Refused(Refusal::NotNow(_)))
        ),
        "uncertainty still protects locals after pair retention"
    );
    assert!(
        restored
            .protocol_get("sample", b"evicted")
            .await
            .unwrap()
            .is_none()
    );
    assert!(listed(&mut restored, entry.stored_id).await.is_some());
}

#[tokio::test]
async fn test_parked_completion_keeps_release_ended_and_existing_duties() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Wide).await;
    let message = stored_copies(&w, &mut app, &protocol).await;
    protocol.set(Mode::Plain);
    resend(&w, &app, &message);
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    let backup = app.backup_layered().await.unwrap();
    let mut restored = restore_fresh(&w, protocol.clone(), &backup).await.unwrap();
    restored.receive_known(None).await.unwrap();
    let entry = restored
        .parked_entries()
        .await
        .unwrap()
        .into_iter()
        .find(|entry| entry.reason == ParkReason::Uncertain)
        .unwrap();
    let duties = restored.unacknowledged_events().await.unwrap();
    restored
        .release_parked(entry.stored_id, &entry.hash)
        .await
        .unwrap();
    protocol.set(Mode::RetryFirstStoredRun);
    resend(&w, &restored, &message);
    restored.receive_known(None).await.unwrap();
    assert!(
        restored.parked_entries().await.unwrap().is_empty(),
        "the completed copy retires the released sibling"
    );
    let owed = restored.unacknowledged_events().await.unwrap();
    assert!(
        duties.iter().all(|duty| owed.contains(duty)),
        "earlier duties stay owed"
    );
    assert!(
        has(
            &owed,
            |event| matches!(event, AppEvent::ReleasedDuplicate { stored_id, .. } if *stored_id == entry.stored_id)
        ),
        "retired release keeps its durable completion notice"
    );
}

#[tokio::test]
async fn test_parked_completion_keeps_an_independently_uncertain_copy() {
    let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
    let (_, mut message) = w.note(app.app_id(), "uncertain");
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    let backup = app.backup_layered().await.unwrap();
    let mut restored = restore_fresh(&w, protocol.clone(), &backup).await.unwrap();
    restored.receive_known(None).await.unwrap();
    let original = restored.parked_entries().await.unwrap().pop().unwrap();
    assert_eq!(original.reason, ParkReason::Uncertain);
    w.clock.advance_ms(super::super::PROCESSED_RETENTION_MS + 1);
    restored.receive_known(None).await.unwrap();
    assert!(!processed(&restored, &message).await);
    // A newly signed copy after pair retention is judged by the protocol's own state.
    message.created_at_ms = w.clock.now_ms();
    message
        .body
        .insert("text".into(), Value::from("a new copy"));
    protocol.set(Mode::Local);
    resend(&w, &restored, &message);
    restored.receive_known(None).await.unwrap();
    assert!(
        processed(&restored, &message).await,
        "the eligible new copy completed"
    );
    let kept = listed(&mut restored, original.stored_id).await;
    assert_eq!(
        kept,
        Some(original),
        "completion cannot resolve an independently uncertain effect"
    );
}

#[tokio::test]
async fn test_parked_move_settlement_retires_prior_copies() {
    use super::providers::{NEXT, Router, freeze_for, next_key, publish_at};

    let w = World::new();
    let router = Router::of(&w);
    let protocol = ParkingProtocol::new(Mode::Wide);
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(
        router.env(&w, w.store.clone()),
        protocol.clone(),
        World::config(),
        request,
    )
    .await
    .unwrap();
    let message = stored_copies(&w, &mut app, &protocol).await;
    let stored = app.parked_entries().await.unwrap();
    let duties = app.unacknowledged_events().await.unwrap();
    assert_eq!(stored.len(), 2);
    assert!(
        stored
            .iter()
            .all(|entry| entry.reason == ParkReason::TooManyOperations)
    );
    assert!(!processed(&app, &message).await);

    protocol.set(Mode::Plain);
    let seq = resend(&w, &app, &message);
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    app.ready_local().await.unwrap();
    assert_eq!(app.parked_entries().await.unwrap(), stored);
    assert!(!processed(&app, &message).await);
    let pending = app.state.feed.pending_effect().unwrap();
    assert_eq!(pending.seq, seq);
    assert_eq!(pending.stored, None);
    let effects = w.effects();
    assert_eq!(effects, 1);

    let n_key = next_key();
    w.dispatch.freeze(&freeze_for(&w, &n_key, 2)).unwrap();
    let next = w.dispatch.import_into(n_key.to_bytes());
    router.add(NEXT, &next);
    publish_at(
        &w,
        &next,
        Inbox::new(NEXT, n_key.verifying_key().to_bytes()),
        2,
        None,
    );
    let report = app.receive_known(None).await.unwrap();
    assert!(has(&report.events, |event| matches!(
        event,
        AppEvent::ProviderFollowed { generation: 2 }
    )));
    assert!(has(&report.events, |event| matches!(
        event,
        AppEvent::MessageReceived { seq: got, .. } if *got == seq
    )));
    assert!(app.state.feed.pending_effect().is_none());
    assert!(processed(&app, &message).await);
    assert_eq!(w.effects(), effects);
    assert_eq!(
        app.protocol_get("sample", format!("notes/{}", message.msg_id).as_bytes())
            .await
            .unwrap(),
        Some(b"parked note".to_vec())
    );
    assert_eq!(app.unacknowledged_events().await.unwrap(), duties);

    let me = app.app_id();
    let mut loaded = App::load(
        router.env(&w, w.store.clone()),
        protocol,
        World::config(),
        me,
    )
    .await
    .unwrap();
    assert!(processed(&loaded, &message).await);
    assert!(
        loaded.parked_entries().await.unwrap().is_empty(),
        "provider settlement retires eligible prior copies with its completed local effect"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompletionPoint {
    Effect,
    Provider,
}

/// Observe the separate effect and provider transactions and fail exactly the chosen one.
struct CompletionStore {
    inner: Arc<dyn StateStore>,
    pair: Vec<u8>,
    fault: Mutex<StoreFault>,
    at: CompletionPoint,
    completed: Mutex<Vec<crate::store::WriteBatch>>,
    providers: Mutex<Vec<crate::store::WriteBatch>>,
}

impl CompletionStore {
    fn new(
        inner: Arc<dyn StateStore>,
        message: &Message,
        fault: StoreFault,
        at: CompletionPoint,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            pair: crate::app::state::key::processed(&message.from.identity, &message.msg_id)
                .into_bytes(),
            fault: Mutex::new(fault),
            at,
            completed: Mutex::new(Vec::new()),
            providers: Mutex::new(Vec::new()),
        })
    }
}

impl StateStore for CompletionStore {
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
        use crate::store::Write;
        let puts = |wanted: &[u8]| {
            batch
                .writes()
                .iter()
                .any(|write| matches!(write, Write::Put { key, .. } if key == wanted))
        };
        let point = if puts(&self.pair) {
            self.completed.lock().unwrap().push(batch.clone());
            Some(CompletionPoint::Effect)
        } else if puts(crate::app::state::key::META.as_bytes()) {
            self.providers.lock().unwrap().push(batch.clone());
            Some(CompletionPoint::Provider)
        } else {
            None
        };
        if point != Some(self.at) {
            return self.inner.commit(batch);
        }
        let fault = std::mem::replace(&mut *self.fault.lock().unwrap(), StoreFault::None);
        match fault {
            StoreFault::FailBefore(1) => Err(StoreError::Unavailable),
            StoreFault::FailAfter(1) => {
                self.inner.commit(batch)?;
                Err(StoreError::Unknown)
            }
            StoreFault::None => self.inner.commit(batch),
            _ => panic!("the completion store fails only its selected transaction"),
        }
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
        use crate::store::Write;
        let puts = |wanted: &[u8]| {
            batch
                .writes()
                .iter()
                .any(|write| matches!(write, Write::Put { key, .. } if key == wanted))
        };
        let point = if puts(&self.pair) {
            self.completed.lock().unwrap().push(batch.clone());
            Some(CompletionPoint::Effect)
        } else if puts(crate::app::state::key::META.as_bytes()) {
            self.providers.lock().unwrap().push(batch.clone());
            Some(CompletionPoint::Provider)
        } else {
            None
        };
        if point != Some(self.at) {
            return self.inner.commit_if(ns, owner, batch);
        }
        let fault = std::mem::replace(&mut *self.fault.lock().unwrap(), StoreFault::None);
        match fault {
            StoreFault::FailBefore(1) => Err(StoreError::Unavailable),
            StoreFault::FailAfter(1) => {
                self.inner.commit_if(ns, owner, batch)?;
                Err(StoreError::Unknown)
            }
            StoreFault::None => self.inner.commit_if(ns, owner, batch),
            _ => panic!("the completion store fails only its selected transaction"),
        }
    }
}

struct PendingCompletion {
    world: World,
    router: super::providers::Router,
    protocol: Arc<ParkingProtocol>,
    app: App,
    message: Message,
    store: Arc<dyn StateStore>,
}

impl PendingCompletion {
    async fn new() -> Self {
        let world = World::new();
        let router = super::providers::Router::of(&world);
        let protocol = ParkingProtocol::new(Mode::Wide);
        let store: Arc<dyn StateStore> = world.store.clone();
        let request = world.approve(&app_keys("wallet"), &["sample-a"]);
        let mut app = App::join(
            router.env(&world, store.clone()),
            protocol.clone(),
            World::config(),
            request,
        )
        .await
        .unwrap();
        let message = stored_copies(&world, &mut app, &protocol).await;
        Self {
            world,
            router,
            protocol,
            app,
            message,
            store,
        }
    }

    async fn send_without_answer(&mut self) {
        self.protocol.set(Mode::Plain);
        resend(&self.world, &self.app, &self.message);
        self.world
            .dispatch
            .fail_next(Fault::LoseAnswer { path: "ops".into() });
        assert!(self.app.receive_known(None).await.is_err());
        self.app.ready_local().await.unwrap();
        assert!(self.app.state.feed.pending_effect().is_some());
        assert!(!processed(&self.app, &self.message).await);
    }

    fn publish_move(&self) {
        use super::providers::{NEXT, freeze_for, next_key, publish_at};
        let key = next_key();
        self.world
            .dispatch
            .freeze(&freeze_for(&self.world, &key, 2))
            .unwrap();
        let next = self.world.dispatch.import_into(key.to_bytes());
        self.router.add(NEXT, &next);
        publish_at(
            &self.world,
            &next,
            Inbox::new(NEXT, key.verifying_key().to_bytes()),
            2,
            None,
        );
    }

    async fn reload(&mut self, store: Arc<dyn StateStore>) {
        self.app = App::load(
            self.router.env(&self.world, store),
            self.protocol.clone(),
            World::config(),
            self.app.app_id(),
        )
        .await
        .unwrap();
    }

    async fn add_uncertain_copy(&mut self) -> ParkedSummary {
        self.send_without_answer().await;
        let backup = self.app.backup_layered().await.unwrap();
        self.store = Arc::new(MemoryStore::new());
        self.app = App::restore(
            self.router.env(&self.world, self.store.clone()),
            self.protocol.clone(),
            World::config(),
            &backup,
        )
        .await
        .unwrap();
        self.app.receive_known(None).await.unwrap();
        let copy = self
            .app
            .parked_entries()
            .await
            .unwrap()
            .into_iter()
            .find(|entry| entry.reason == ParkReason::Uncertain)
            .unwrap();
        self.world
            .clock
            .advance_ms(crate::app::PROCESSED_RETENTION_MS + 1);
        self.app.receive_known(None).await.unwrap();
        assert!(!processed(&self.app, &self.message).await);
        self.message.created_at_ms = self.world.clock.now_ms();
        copy
    }
}

#[tokio::test]
async fn test_provider_completion_preserves_independent_uncertainty() {
    let mut pending = PendingCompletion::new().await;
    let uncertain = pending.add_uncertain_copy().await;
    pending.send_without_answer().await;
    let duties = pending.app.unacknowledged_events().await.unwrap();
    let effects = pending.world.effects();
    pending.publish_move();
    pending.app.receive_known(None).await.unwrap();
    pending.reload(pending.store.clone()).await;
    assert!(processed(&pending.app, &pending.message).await);
    assert!(pending.app.state.feed.pending_effect().is_none());
    assert_eq!(pending.world.effects(), effects);
    assert_eq!(
        pending.app.parked_entries().await.unwrap(),
        vec![uncertain],
        "provider completion preserves the independently uncertain copy only"
    );
    assert_eq!(pending.app.unacknowledged_events().await.unwrap(), duties);
}

#[tokio::test]
async fn test_provider_completion_release_remains_owed() {
    let mut pending = PendingCompletion::new().await;
    let uncertain = pending.add_uncertain_copy().await;
    // The effect's pre-send reservation includes this later host release.
    pending.send_without_answer().await;
    pending
        .app
        .release_parked(uncertain.stored_id, &uncertain.hash)
        .await
        .unwrap();
    let duties = pending.app.unacknowledged_events().await.unwrap();
    let store = CompletionStore::new(
        pending.store.clone(),
        &pending.message,
        StoreFault::None,
        CompletionPoint::Effect,
    );
    pending.reload(store.clone()).await;
    pending.publish_move();
    pending.app.receive_known(None).await.unwrap();
    pending.reload(pending.store.clone()).await;
    assert!(
        pending.app.parked_entries().await.unwrap().is_empty(),
        "provider completion retires the released copy"
    );
    let owed = pending.app.unacknowledged_events().await.unwrap();
    assert!(duties.iter().all(|duty| owed.contains(duty)));
    assert!(
        has(
            &owed,
            |event| matches!(event, AppEvent::ReleasedDuplicate { stored_id, .. }
        if *stored_id == uncertain.stored_id)
        ),
        "provider retirement keeps the release-ended duty"
    );
    let batches = store.completed.lock().unwrap();
    assert_eq!(batches.len(), 1);
    let batch = &batches[0];
    use crate::store::Write;
    assert!(
        !batch
            .writes()
            .iter()
            .any(|write| matches!(write, Write::Put { key, .. } if key == b"meta")),
        "effect completion precedes the provider transaction"
    );
    assert!(batch.writes().iter().any(
        |write| matches!(write, Write::Put { key, .. } if key.starts_with(b"p/sample/notes/"))
    ));
    assert!(
        batch
            .writes()
            .iter()
            .any(|write| matches!(write, Write::Delete { key, .. } if key.starts_with(b"parked/")))
    );
    assert!(
        batch
            .writes()
            .iter()
            .any(|write| matches!(write, Write::Put { key, .. } if key.starts_with(b"duty/")))
    );
    let retirement: u64 = batch
        .writes()
        .iter()
        .filter(|write| match write {
            Write::Delete { key, .. } => key.starts_with(b"parked/") || key.starts_with(b"sretry/"),
            Write::Put { key, .. } => {
                key.starts_with(b"duty/") || key == crate::app::state::key::DUTY_NEXT.as_bytes()
            }
            _ => false,
        })
        .map(Write::size)
        .sum();
    assert!(retirement > 0);
    assert!(
        batch
            .writes()
            .iter()
            .any(|write| matches!(write, Write::Delete { key, .. }
        if key == crate::app::state::key::PENDING_EFFECT.as_bytes()))
    );
    assert_eq!(store.providers.lock().unwrap().len(), 1);
    assert!(batch.size() <= crate::store::MAX_BATCH_BYTES);
}

#[tokio::test]
async fn test_provider_completion_failure_and_unknown_are_atomic() {
    for at in [CompletionPoint::Effect, CompletionPoint::Provider] {
        for fault in [StoreFault::FailBefore(1), StoreFault::FailAfter(1)] {
            for fresh in [false, true] {
                let mut pending = PendingCompletion::new().await;
                let released = pending.add_uncertain_copy().await;
                pending.send_without_answer().await;
                pending
                    .app
                    .release_parked(released.stored_id, &released.hash)
                    .await
                    .unwrap();
                let effects = pending.world.effects();
                let before = pending.app.parked_entries().await.unwrap();
                let duties = pending.app.unacknowledged_events().await.unwrap();
                let cursor_to = pending
                    .app
                    .state
                    .feed
                    .pending_effect()
                    .unwrap()
                    .cursor_to
                    .unwrap();
                let store =
                    CompletionStore::new(pending.store.clone(), &pending.message, fault, at);
                pending.reload(store.clone()).await;
                pending.publish_move();
                let error = pending.app.receive_known(None).await.unwrap_err();
                assert!(matches!(
                    error,
                    AppError::Store(StoreError::Unavailable | StoreError::Unknown)
                ));
                assert_eq!(
                    store.completed.lock().unwrap().len(),
                    1,
                    "the effect commit was reached"
                );
                assert_eq!(
                    store.providers.lock().unwrap().len(),
                    usize::from(at == CompletionPoint::Provider),
                    "the provider commit follows successful effect completion"
                );
                let mut loaded = App::load(
                    pending.router.env(&pending.world, store.clone()),
                    pending.protocol.clone(),
                    World::config(),
                    pending.app.app_id(),
                )
                .await
                .unwrap();
                let effect_done =
                    at == CompletionPoint::Provider || matches!(fault, StoreFault::FailAfter(_));
                let provider_done =
                    at == CompletionPoint::Provider && matches!(fault, StoreFault::FailAfter(_));
                assert_eq!(processed(&loaded, &pending.message).await, effect_done);
                assert_eq!(
                    loaded
                        .protocol_get(
                            "sample",
                            format!("notes/{}", pending.message.msg_id).as_bytes()
                        )
                        .await
                        .unwrap()
                        .is_some(),
                    effect_done
                );
                assert_eq!(
                    loaded.parked_entries().await.unwrap(),
                    if effect_done { vec![] } else { before },
                    "pair, local effect and eligible retirement share the standalone completion"
                );
                assert_eq!(
                    loaded.state.meta.generation,
                    if provider_done { 2 } else { 1 }
                );
                assert_eq!(loaded.state.feed.pending_effect().is_none(), effect_done);
                if effect_done {
                    assert!(
                        loaded.state.cursor.at_service >= cursor_to,
                        "completion preserves the applied pending cursor move"
                    );
                }
                let owed = loaded.unacknowledged_events().await.unwrap();
                assert!(duties.iter().all(|duty| owed.contains(duty)));
                assert_eq!(
                    has(
                        &owed,
                        |event| matches!(event, AppEvent::ReleasedDuplicate { stored_id, .. }
                    if *stored_id == released.stored_id)
                    ),
                    effect_done,
                    "the release-ended duty shares the completion commit"
                );
                if fresh {
                    pending.app = loaded;
                }
                pending.app.receive_known(None).await.unwrap();
                assert!(pending.app.parked_entries().await.unwrap().is_empty());
                assert!(processed(&pending.app, &pending.message).await);
                assert_eq!(
                    pending.world.effects(),
                    effects,
                    "recovery never repeats the remote effect"
                );
                // A failed effect commit retries it; a committed effect is never written again.
                let expected = if at == CompletionPoint::Effect
                    && matches!(fault, StoreFault::FailBefore(_))
                {
                    2
                } else {
                    1
                };
                assert_eq!(
                    store.completed.lock().unwrap().len(),
                    expected,
                    "a durable local completion is not repeated"
                );
            }
        }
    }
}

#[tokio::test]
async fn test_provider_loss_completion_retires_prior_copies() {
    let mut pending = PendingCompletion::new().await;
    pending.send_without_answer().await;
    let store = CompletionStore::new(
        pending.store.clone(),
        &pending.message,
        StoreFault::FailBefore(1),
        CompletionPoint::Effect,
    );
    pending.reload(store.clone()).await;
    pending.publish_move();
    assert!(pending.app.receive_known(None).await.is_err());
    assert_eq!(store.completed.lock().unwrap().len(), 1);
    // The old authenticated chain is retained, but neither completion nor the provider
    // transaction committed. A declared loss supersedes the follow (Dispatch spec 12.6).
    pending.reload(pending.store.clone()).await;
    assert_eq!(pending.app.state.meta.generation, 1);
    assert!(pending.app.state.feed.pending_effect().is_some());
    let key = super::providers::next_key();
    let next = ScriptedDispatch::recovering(
        &pending.world.alice,
        key.to_bytes(),
        pending.world.clock.clone(),
        3,
        1,
    )
    .unwrap();
    pending.router.add(super::providers::NEXT, &next);
    super::providers::publish_at(
        &pending.world,
        &next,
        Inbox::new(super::providers::NEXT, key.verifying_key().to_bytes()),
        3,
        Some(1),
    );
    pending.world.dispatch.lock().not_hosted_unpinned = true;
    pending.app.refresh_identity().await.unwrap();
    pending.app.receive_known(None).await.unwrap();
    pending.reload(pending.store.clone()).await;
    assert_eq!(pending.app.state.meta.generation, 3);
    assert!(processed(&pending.app, &pending.message).await);
    assert!(pending.app.state.feed.pending_effect().is_none());
    assert!(
        pending.app.parked_entries().await.unwrap().is_empty(),
        "ordinary loss settlement retires eligible prior copies"
    );
    assert_eq!(pending.world.effects(), 1);
}

#[tokio::test]
async fn test_effect_replay_retires_its_observation_before_another_page() {
    // Stop after each successive commit until the cursor first passes the entry.
    for uncertain in [false, true] {
        let mut reached = false;
        for cut in 1..30 {
            let (w, protocol, mut app) = fresh_wallet(Mode::Plain).await;
            let (seq, _) = w.note(app.app_id(), "effect with a lost answer");
            w.dispatch
                .fail_next(Fault::LoseAnswer { path: "ops".into() });
            assert!(app.receive_known(None).await.is_err());
            assert!(app.state.feed.held().contains_key(&seq));
            if uncertain {
                w.clock.advance_ms(31 * DAY_MS);
                w.dispatch.lock().batches.clear();
            }
            drop(app);
            let store = Arc::new(FaultStore::new(w.store.clone(), StoreFault::StopAfter(cut)));
            let mut app = load_on(&w, &protocol, store).await;
            let _ = app.receive_known(None).await;
            drop(app);
            let app = load_on(&w, &protocol, w.store.clone()).await;
            if app.state.feed.pending_effect().is_none() && app.cursor().seq >= seq {
                assert!(
                    !app.state.feed.held().contains_key(&seq),
                    "retained after cursor passed in commit {cut}, uncertain={uncertain}"
                );
                reached = true;
                break;
            }
        }
        assert!(reached, "no cursor commit observed, uncertain={uncertain}");
    }
}

fn assert_interleaved_page_duties(report: &[AppEvent], unacked: &[AppEvent], expect_cleared: bool) {
    use std::collections::HashSet;

    let report_ids: Vec<_> = report.iter().filter_map(AppEvent::id).collect();
    let unique_ids: HashSet<_> = report_ids.iter().copied().collect();
    assert_eq!(
        report_ids.len(),
        unique_ids.len(),
        "report must not reuse duty IDs across interleaved commits: {report:?}"
    );
    assert!(
        report
            .iter()
            .any(|e| matches!(e, AppEvent::RecoveryRequired { .. })),
        "expected RecoveryRequired in report: {report:?}"
    );
    if expect_cleared {
        assert!(
            report
                .iter()
                .any(|e| matches!(e, AppEvent::RecoveryNoticeCleared { .. })),
            "expected RecoveryNoticeCleared in report: {report:?}"
        );
    }
    assert!(
        report
            .iter()
            .any(|e| matches!(e, AppEvent::Parked { id: Some(_), .. })),
        "expected durable Parked duty in report: {report:?}"
    );
    assert!(
        report
            .iter()
            .any(|e| matches!(e, AppEvent::EffectRefused { .. })),
        "expected EffectRefused duty in report: {report:?}"
    );
    // Verify interleaved health commits took the earlier IDs and the open page's
    // staged duties were rebound strictly above every recovery notice.
    let recovery_max = report
        .iter()
        .filter_map(|e| match e {
            AppEvent::RecoveryRequired { id, .. } | AppEvent::RecoveryNoticeCleared { id, .. } => {
                Some(id.counter())
            }
            _ => None,
        })
        .max()
        .expect("recovery duty IDs");
    let page_min = report
        .iter()
        .filter_map(|e| match e {
            AppEvent::Parked { id: Some(id), .. } | AppEvent::EffectRefused { id, .. } => {
                Some(id.counter())
            }
            _ => None,
        })
        .min()
        .expect("page duty IDs");
    assert!(
        page_min > recovery_max,
        "expected open-page duties ({page_min}) above interleaved recovery duties ({recovery_max}): {report:?}"
    );

    let unacked_ids: HashSet<_> = unacked.iter().filter_map(AppEvent::id).collect();
    assert_eq!(
        unacked_ids, unique_ids,
        "reopened store must keep every unacknowledged event without overwrites: {unacked:?}"
    );
    assert!(
        unacked
            .iter()
            .any(|e| matches!(e, AppEvent::RecoveryRequired { .. })),
        "RecoveryRequired lost on reopen: {unacked:?}"
    );
    if expect_cleared {
        assert!(
            unacked
                .iter()
                .any(|e| matches!(e, AppEvent::RecoveryNoticeCleared { .. })),
            "RecoveryNoticeCleared lost on reopen: {unacked:?}"
        );
    }
    assert!(
        unacked
            .iter()
            .any(|e| matches!(e, AppEvent::Parked { id: Some(_), .. })),
        "Parked lost on reopen: {unacked:?}"
    );
    assert!(
        unacked
            .iter()
            .any(|e| matches!(e, AppEvent::EffectRefused { .. })),
        "EffectRefused lost on reopen: {unacked:?}"
    );
}

#[tokio::test]
async fn test_interleaved_health_commits_during_open_page_keep_distinct_duty_ids_and_survive_reopen()
 {
    use pubky_dispatch_core::http::{ErrorCode, NoticeReason, RecoveryNotice};
    use pubky_dispatch_core::ident::Policy;

    let w = World::new();
    let collection =
        crate::app::Collection::new("sample.interleaved", Policy::new("sample-a", &["sample-a"]));

    // Join `writer` first so `reader`'s cursor starts after `writer`'s `app.put`: `reader`'s
    // own `identity.json` lists `writer`, yet `reader` holds no cached certificate for it.
    let writer_proto = Arc::new(SampleProtocol::default());
    writer_proto
        .collections
        .lock()
        .unwrap()
        .push(collection.clone());
    let writer_req = w.approve(&app_keys("writer"), &["sample-a"]);
    let mut writer = App::join(w.env(), writer_proto, World::config(), writer_req)
        .await
        .unwrap();

    let protocol = ParkingProtocol::new(Mode::Wide);
    protocol
        .sample
        .collections
        .lock()
        .unwrap()
        .push(collection.clone());
    let mut reader = wallet_on(&w, &protocol, w.store.clone()).await;
    // Complete initial join/key upkeep before staging the open-page scenario so the
    // `/directory` fault fires mid-page during `writer`'s record lookup, not pre-feed.
    reader.receive(None).await.unwrap();

    // Item 1 on the page: oversized effect stages `Parked` and `EffectRefused` in the open page tx.
    w.note(reader.app_id(), "wide entry before writer record");
    // Item 2 on the same page: shared record from `writer`, whose cert lookup hits `/directory`.
    let target = crate::app::RecordTarget::new(collection, b"item-1");
    writer.put_record(&target, b"{}", vec![]).await.unwrap();

    // Directory lookup returns a temporary RecoveryRequired (`keep_health` commits warning),
    // then record_view fallback succeeds with a same-generation head (`keep_health` commits
    // clearance), both while the page transaction still holds staged Parked + EffectRefused.
    w.dispatch.fail_next(Fault::Error {
        path: "/directory".into(),
        code: ErrorCode::RecoveryRequired,
        current: RecoveryNotice {
            generation: 1,
            reason: NoticeReason::Behind,
            permanent: false,
        }
        .to_current(),
    });

    let report = reader.receive_known(None).await.unwrap();
    // Reopening before acknowledgment must retain every unacknowledged recovery and page event.
    let mut reopened = load_on(&w, &protocol, w.store.clone()).await;
    let unacked = reopened.unacknowledged_events().await.unwrap();
    assert_interleaved_page_duties(&report.events, &unacked, true);
}

#[tokio::test]
async fn test_mid_page_health_commit_lost_ack_aborts_without_overwriting_recovery_duty_and_reopen_reconciles()
 {
    use pubky_dispatch_core::http::{ErrorCode, NoticeReason, RecoveryNotice};
    use pubky_dispatch_core::ident::Policy;

    let w = World::new();
    let collection =
        crate::app::Collection::new("sample.lost_ack", Policy::new("sample-a", &["sample-a"]));

    let writer_proto = Arc::new(SampleProtocol::default());
    writer_proto
        .collections
        .lock()
        .unwrap()
        .push(collection.clone());
    let writer_req = w.approve(&app_keys("writer-la"), &["sample-a"]);
    let mut writer = App::join(w.env(), writer_proto, World::config(), writer_req)
        .await
        .unwrap();

    let protocol = ParkingProtocol::new(Mode::Wide);
    protocol
        .sample
        .collections
        .lock()
        .unwrap()
        .push(collection.clone());
    let mut reader = wallet_on(&w, &protocol, w.store.clone()).await;
    // Complete initial join/key upkeep and cache Bob's sender doc before attaching `FaultStore`
    // so Commit #1 on the faulted read is the mid-page `/directory` `keep_health` save.
    reader.receive_known(None).await.unwrap();
    let reader_id = reader.app_id();
    drop(reader);

    // Stage an open-page write followed by a record whose `/directory` lookup triggers a
    // mid-page `keep_health` commit whose acknowledgement is lost (`FailAfter(1)` applies
    // commit #1, returns `StoreError::Unknown`, and lets later commits pass through).
    w.note(reader_id, "wide entry before lost-ack dir");
    let target = crate::app::RecordTarget::new(collection, b"item-la-1");
    writer.put_record(&target, b"{}", vec![]).await.unwrap();

    let fault = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        StoreFault::FailAfter(1),
    ));
    let mut reader = load_on(&w, &protocol, fault.clone() as Arc<dyn StateStore>).await;
    w.dispatch.fail_next(Fault::Error {
        path: "/directory".into(),
        code: ErrorCode::RecoveryRequired,
        current: RecoveryNotice {
            generation: 1,
            reason: NoticeReason::Behind,
            permanent: false,
        }
        .to_current(),
    });

    let err = reader.receive(None).await.unwrap_err();
    assert!(
        matches!(err, AppError::Store(StoreError::Unknown)),
        "mid-page lost ack must abort instead of committing stale duty IDs: {err:?}"
    );
    assert_eq!(
        fault.commits(),
        1,
        "open page must not attempt a second commit after lost-ack health save"
    );

    // Reopening immediately after the lost ack must show the durable RecoveryRequired intact
    // and no page duties overwritten onto its ID.
    let mut after_loss = load_on(&w, &protocol, w.store.clone()).await;
    let unacked_after_loss = after_loss.unacknowledged_events().await.unwrap();
    assert!(
        unacked_after_loss
            .iter()
            .any(|e| matches!(e, AppEvent::RecoveryRequired { .. })),
        "RecoveryRequired must remain durable after lost acknowledgment: {unacked_after_loss:?}"
    );
    assert!(
        !unacked_after_loss
            .iter()
            .any(|e| matches!(e, AppEvent::Parked { .. } | AppEvent::EffectRefused { .. })),
        "aborted page must not commit duties over RecoveryRequired: {unacked_after_loss:?}"
    );

    // Continuing on the same handle reloads `next_duty` via `ready_local`, replays the
    // durable RecoveryRequired, clears it on the now-healthy `/directory`, and commits the
    // page's Parked + EffectRefused duties strictly above both recovery notices.
    let report = reader.receive(None).await.unwrap();
    let mut reopened = load_on(&w, &protocol, w.store.clone()).await;
    let unacked = reopened.unacknowledged_events().await.unwrap();
    assert_interleaved_page_duties(&report.events, &unacked, true);
}

#[tokio::test]
async fn test_commit_refuses_staged_duties_while_save_needs_reload_and_allows_duty_free_save() {
    use crate::app::events::Duty;

    let (w, protocol, app) = fresh_wallet(Mode::Plain).await;
    drop(app);
    let fault = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    let mut app = load_on(&w, &protocol, fault.clone() as Arc<dyn StateStore>).await;
    app.session.mark_save_needs_reload();

    let mut duty_tx = app.tx().unwrap();
    app.keep_duty(
        &mut duty_tx,
        Duty::MessageUndelivered {
            msg_id: "guarded".into(),
            resend: false,
        },
    )
    .unwrap();
    let err = app.commit(duty_tx).await.unwrap_err();
    assert!(
        matches!(err, AppError::Store(StoreError::Unavailable)),
        "expected Unavailable when committing staged duties before reload: {err:?}"
    );
    assert_eq!(
        fault.commits(),
        0,
        "guarded staged-duty commit must not touch the store"
    );
    assert!(app.session.save_needs_reload());

    // Duty-free observation saves during reload remain permitted and keep `save_needs_reload`.
    let mut obs_tx = app.tx().unwrap();
    obs_tx
        .put(crate::app::state::key::CURSOR, &app.state.cursor)
        .unwrap();
    app.commit(obs_tx).await.unwrap();
    assert_eq!(fault.commits(), 1);
    assert!(app.session.save_needs_reload());
}

#[tokio::test]
async fn test_detached_feed_wait_health_commit_during_open_page_keeps_distinct_duty_ids_and_survives_reopen()
 {
    use crate::app::{FeedWait, Woken};
    use crate::transport::{BoxFuture, Request, Response, Transport, TransportError};
    use pubky_dispatch_core::http::{ErrorCode, NoticeReason, RecoveryNotice};
    use pubky_dispatch_core::ident::Policy;
    use std::sync::Mutex as StdMutex;

    struct RunWaitOnDirectory {
        inner: Arc<dyn Transport>,
        dispatch: Arc<crate::testing::ScriptedDispatch>,
        wait: StdMutex<Option<FeedWait>>,
    }

    impl Transport for RunWaitOnDirectory {
        fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
            Box::pin(async move {
                let wait = request
                    .path_and_query
                    .contains("/directory")
                    .then(|| self.wait.lock().unwrap().take())
                    .flatten();
                if let Some(wait) = wait {
                    self.dispatch.fail_next(Fault::Error {
                        path: "/feed".into(),
                        code: ErrorCode::RecoveryRequired,
                        current: RecoveryNotice {
                            generation: 1,
                            reason: NoticeReason::Behind,
                            permanent: false,
                        }
                        .to_current(),
                    });
                    assert_eq!(wait.wait().await, Woken::ReadNow);
                }
                self.inner.send(request).await
            })
        }

        fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
            self.inner.sleep(ms)
        }
    }

    let w = World::new();
    let collection = crate::app::Collection::new(
        "sample.detached_wait",
        Policy::new("sample-a", &["sample-a"]),
    );

    let writer_proto = Arc::new(SampleProtocol::default());
    writer_proto
        .collections
        .lock()
        .unwrap()
        .push(collection.clone());
    let writer_req = w.approve(&app_keys("writer-dw"), &["sample-a"]);
    let mut writer = App::join(w.env(), writer_proto, World::config(), writer_req)
        .await
        .unwrap();

    let protocol = ParkingProtocol::new(Mode::Wide);
    protocol
        .sample
        .collections
        .lock()
        .unwrap()
        .push(collection.clone());
    let interceptor = Arc::new(RunWaitOnDirectory {
        inner: w.env().transport,
        dispatch: Arc::clone(&w.dispatch),
        wait: StdMutex::new(None),
    });
    let reader_req = w.approve(&app_keys("reader-dw"), &["sample-a"]);
    let reader_env = w.signer.env_with(
        w.store.clone(),
        Arc::clone(&interceptor) as Arc<dyn Transport>,
    );
    let mut reader = App::join(reader_env, protocol.clone(), World::config(), reader_req)
        .await
        .unwrap();
    reader.receive(None).await.unwrap();

    // Arm a detached `FeedWait` that will complete with signed `RecoveryRequired` into shared
    // `OwnReads` right as Item 2's mid-page `/directory` lookup runs while `read.tx` is open.
    *interceptor.wait.lock().unwrap() = Some(reader.feed_wait(1));

    w.note(reader.app_id(), "wide entry before writer record");
    let target = crate::app::RecordTarget::new(collection, b"item-dw-1");
    writer.put_record(&target, b"{}", vec![]).await.unwrap();

    let report = reader.receive_known(None).await.unwrap();
    assert!(
        interceptor.wait.lock().unwrap().is_none(),
        "detached FeedWait must have fired during mid-page /directory lookup"
    );
    let mut reopened = App::load(
        w.env_on(w.store.clone()),
        protocol,
        World::config(),
        reader.app_id(),
    )
    .await
    .unwrap();
    let unacked = reopened.unacknowledged_events().await.unwrap();
    assert_interleaved_page_duties(&report.events, &unacked, false);
}

/// Test store wrapper that, once armed, commits the first batch writing `trigger_key`, then
/// stops the store as a process crash immediately after that commit succeeds.
struct StopAfterPutKeyStore {
    inner: Arc<dyn StateStore>,
    trigger_key: Vec<u8>,
    armed: std::sync::atomic::AtomicBool,
    stopped: std::sync::atomic::AtomicBool,
}

impl StopAfterPutKeyStore {
    fn new(inner: Arc<dyn StateStore>, trigger_key: impl Into<Vec<u8>>) -> Self {
        Self {
            inner,
            trigger_key: trigger_key.into(),
            armed: std::sync::atomic::AtomicBool::new(false),
            stopped: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn arm(&self) {
        self.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn triggered(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn batch_puts_trigger(&self, batch: &crate::store::WriteBatch) -> bool {
        self.armed.load(std::sync::atomic::Ordering::SeqCst)
            && batch.writes().iter().any(|write| {
                matches!(write, crate::store::Write::Put { key, .. } if key.as_slice() == self.trigger_key.as_slice())
            })
    }
}

impl StateStore for StopAfterPutKeyStore {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        if self.triggered() {
            return Err(StoreError::Unavailable);
        }
        self.inner.get(ns, key)
    }

    fn scan(
        &self,
        ns: &str,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: u32,
    ) -> Result<Vec<crate::store::KeyValue>, StoreError> {
        if self.triggered() {
            return Err(StoreError::Unavailable);
        }
        self.inner.scan(ns, prefix, after, limit)
    }

    fn commit(&self, batch: crate::store::WriteBatch) -> Result<(), StoreError> {
        if self.triggered() {
            return Err(StoreError::Unavailable);
        }
        let stop = self.batch_puts_trigger(&batch);
        self.inner.commit(batch)?;
        if stop {
            self.stopped
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }

    fn acquire(
        &self,
        ns: &str,
        owner: crate::store::StoreOwner,
    ) -> Result<crate::store::AcquireOutcome, StoreError> {
        if self.triggered() {
            return Err(StoreError::Unavailable);
        }
        self.inner.acquire(ns, owner)
    }

    fn commit_if(
        &self,
        ns: &str,
        owner: crate::store::StoreOwner,
        batch: crate::store::WriteBatch,
    ) -> Result<crate::store::CommitOutcome, StoreError> {
        if self.triggered() {
            return Err(StoreError::Unavailable);
        }
        let stop = self.batch_puts_trigger(&batch);
        let outcome = self.inner.commit_if(ns, owner, batch)?;
        if stop {
            self.stopped
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(outcome)
    }
}

/// Test store wrapper that records whether `note_key` was already durable in `inner` when
/// `reopen_unreadable` scans `rec/` while `REOPEN_DUE` is present, then fails that scan once
/// so `reopen_if_due` enters its `ready_local` error branch.
struct ObserveReopenScanStore {
    inner: Arc<dyn StateStore>,
    ns: String,
    note_key: Vec<u8>,
    saw_reopen_scan: std::sync::atomic::AtomicBool,
    note_durable_at_scan: std::sync::atomic::AtomicBool,
}

impl ObserveReopenScanStore {
    fn new(inner: Arc<dyn StateStore>, ns: String, note_key: Vec<u8>) -> Self {
        Self {
            inner,
            ns,
            note_key,
            saw_reopen_scan: std::sync::atomic::AtomicBool::new(false),
            note_durable_at_scan: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn saw_reopen_scan(&self) -> bool {
        self.saw_reopen_scan
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn note_durable_at_scan(&self) -> bool {
        self.note_durable_at_scan
            .load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl StateStore for ObserveReopenScanStore {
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
        if ns == self.ns
            && prefix == b"rec/"
            && self
                .inner
                .get(ns, crate::app::records::REOPEN_DUE.as_bytes())?
                .is_some()
            && !self
                .saw_reopen_scan
                .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            let durable = self.inner.get(ns, &self.note_key)?.is_some();
            self.note_durable_at_scan
                .store(durable, std::sync::atomic::Ordering::SeqCst);
            return Err(StoreError::Unavailable);
        }
        self.inner.scan(ns, prefix, after, limit)
    }

    fn commit(&self, batch: crate::store::WriteBatch) -> Result<(), StoreError> {
        self.inner.commit(batch)
    }

    fn acquire(
        &self,
        ns: &str,
        owner: crate::store::StoreOwner,
    ) -> Result<crate::store::AcquireOutcome, StoreError> {
        self.inner.acquire(ns, owner)
    }

    fn commit_if(
        &self,
        ns: &str,
        owner: crate::store::StoreOwner,
        batch: crate::store::WriteBatch,
    ) -> Result<crate::store::CommitOutcome, StoreError> {
        self.inner.commit_if(ns, owner, batch)
    }
}

async fn setup_mid_page_renewal_scenario(
    label: &str,
    page_size: Option<u32>,
    trigger_key_for: impl FnOnce(&World) -> Vec<u8>,
) -> (
    World,
    Arc<ParkingProtocol>,
    Arc<StopAfterPutKeyStore>,
    App,
    AppCert,
    String,
    String,
) {
    use pubky_dispatch_core::ident::Policy;

    let w = World::new();
    let collection_name = format!("sample.midpage_renewal_{label}");
    let collection =
        crate::app::Collection::new(&collection_name, Policy::new("sample-a", &["sample-a"]));

    // Join `writer` before `reader` so `reader` knows `writer` is listed yet has no cached
    // certificate for it, forcing `reads_directory` -> `refresh_own_apps` mid-page.
    let writer_proto = Arc::new(SampleProtocol::default());
    writer_proto
        .collections
        .lock()
        .unwrap()
        .push(collection.clone());
    let writer_keys = app_keys(&format!("writer-mpr-{label}"));
    let writer_req = w.approve(&writer_keys, &["sample-a"]);
    let writer_store = Arc::new(crate::store::MemoryStore::new());
    let mut writer = App::join(
        w.env_on(writer_store),
        writer_proto,
        World::config(),
        writer_req,
    )
    .await
    .unwrap();

    let stop_store = Arc::new(StopAfterPutKeyStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        trigger_key_for(&w),
    ));
    let protocol = ParkingProtocol::new(Mode::Local);
    protocol
        .sample
        .collections
        .lock()
        .unwrap()
        .push(collection.clone());
    let mut config = World::config();
    if let Some(size) = page_size {
        config.page_size = size;
    }
    let reader_req = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut reader = App::join(
        w.env_on(Arc::clone(&stop_store) as Arc<dyn StateStore>),
        protocol.clone(),
        config,
        reader_req,
    )
    .await
    .unwrap();
    reader.receive_known(None).await.unwrap();
    let me = reader.app_id();
    let old = reader.cert().clone();

    // Stage a pending renewal `cert.put` on an earlier page so `reader.state.renewal` is set
    // while `reader` stays live (`base_read == true`, so the next read enters the feed page).
    let renewed = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms() + 1000,
        &["sample-a"],
    );
    w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: me,
            cert: renewed.signed().clone(),
        })
        .unwrap();
    let report = reader.receive_known(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(e, AppEvent::RenewalSeen)));
    assert_eq!(reader.cert().hash(), old.hash());

    // Next feed page:
    // Item 1: local-only entry whose writes stay uncommitted in `read.tx` while cursor advances.
    // Item 2: record write by uncached `writer`, triggering `/directory` -> `take_own_copy`.
    // Item 3: newer `identity.json` listing `renewed` (already served by `/directory` at Item 2).
    let note_text = format!("local-entry-{label}");
    let (_, msg) = w.note(me, &note_text);
    let target = crate::app::RecordTarget::new(collection, b"mpr-item-1");
    writer.put_record(&target, b"{}", vec![]).await.unwrap();
    w.clock.advance_ms(1);
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
        body.apps.push(ListedApp {
            app_id: me,
            cert: renewed.hash(),
        });
        body.renewed
            .push(pubky_dispatch_core::records::RenewedCert {
                app_id: me,
                cert: old.hash(),
                until: None,
            });
    });

    stop_store.arm();
    (
        w, protocol, stop_store, reader, renewed, msg.msg_id, note_text,
    )
}

#[tokio::test]
async fn test_mid_page_renewal_stop_after_identity_copy_preserves_earlier_local_entry() {
    let (w, protocol, stop_store, mut reader, renewed, msg_id, note_text) =
        setup_mid_page_renewal_scenario("copy", None, |w| {
            crate::app::state::key::ident_doc(&w.alice.public()).into_bytes()
        })
        .await;
    let me = reader.app_id();
    let err = reader.receive_known(None).await.unwrap_err();
    assert!(
        matches!(err, AppError::Store(StoreError::Unavailable)),
        "expected simulated stop after own_doc commit: {err:?}"
    );
    assert!(
        stop_store.triggered(),
        "mid-page writer lookup must have committed the refreshed own_doc"
    );

    let mut reopened = App::load(w.env_on(w.store.clone()), protocol, World::config(), me)
        .await
        .unwrap();
    reopened.receive_known(None).await.unwrap();
    let stored = reopened
        .protocol_get("sample", format!("notes/{msg_id}").as_bytes())
        .await
        .unwrap();
    assert_eq!(
        stored,
        Some(note_text.into_bytes()),
        "earlier local-only entry must not be lost after mid-page own_doc commit stop"
    );
    assert_eq!(reopened.cert().hash(), renewed.hash());
}

#[tokio::test]
async fn test_mid_page_renewal_stop_after_record_delivery_preserves_earlier_local_entry() {
    // Cover both same-page `ItemType::Identity` adoption (`page_size = None`) and deferred
    // post-`end_page` adoption when `ItemType::Identity` falls on the next page (`page_size = 2`).
    for (label, page_size) in [
        ("delivery_same_page", None),
        ("delivery_post_page", Some(2)),
    ] {
        let (w, protocol, stop_store, mut reader, renewed, msg_id, note_text) =
            setup_mid_page_renewal_scenario(label, page_size, |_| {
                crate::app::state::key::ACCEPTED_RECORD.as_bytes().to_vec()
            })
            .await;
        let me = reader.app_id();
        let result = reader.receive_known(None).await;
        assert!(
            stop_store.triggered(),
            "{label}: renewal record delivery must have committed ACCEPTED_RECORD (result={result:?})"
        );

        let mut reopened = App::load(w.env_on(w.store.clone()), protocol, World::config(), me)
            .await
            .unwrap();
        let immediate = reopened
            .protocol_get("sample", format!("notes/{msg_id}").as_bytes())
            .await
            .unwrap();
        assert_eq!(
            immediate,
            Some(note_text.as_bytes().to_vec()),
            "{label}: earlier local-only entry must already be durable before record delivery"
        );
        reopened.receive_known(None).await.unwrap();
        let stored = reopened
            .protocol_get("sample", format!("notes/{msg_id}").as_bytes())
            .await
            .unwrap();
        assert_eq!(stored, Some(note_text.into_bytes()));
        assert_eq!(reopened.cert().hash(), renewed.hash());
    }
}

#[tokio::test]
async fn test_resolve_writer_propagates_alarm_without_flagging() {
    use pubky_dispatch_core::ident::Policy;

    let w = World::new();
    let collection = crate::app::Collection::new(
        "sample.alarm_resolve",
        Policy::new("sample-a", &["sample-a"]),
    );
    let reader_proto = Arc::new(SampleProtocol::default());
    reader_proto
        .collections
        .lock()
        .unwrap()
        .push(collection.clone());
    let reader_req = w.approve(&app_keys("reader-ar"), &["sample-a"]);
    let mut reader = App::join(w.env(), reader_proto, World::config(), reader_req)
        .await
        .unwrap();
    reader.receive(None).await.unwrap();
    let held_doc = reader.own_identity().clone();

    let writer_proto = Arc::new(SampleProtocol::default());
    writer_proto
        .collections
        .lock()
        .unwrap()
        .push(collection.clone());
    let writer_req = w.approve(&app_keys("writer-ar"), &["sample-a"]);
    let writer_store = Arc::new(crate::store::MemoryStore::new());
    let mut writer = App::join(
        w.env_on(writer_store),
        writer_proto,
        World::config(),
        writer_req,
    )
    .await
    .unwrap();
    let target = crate::app::RecordTarget::new(collection, b"ar-1");
    writer.put_record(&target, b"{}", vec![]).await.unwrap();

    // Publish an equivocating own_doc at `reader`'s held version on Homeserver.
    let mut bad_body = held_doc.body().clone();
    bad_body.data_epoch += 1;
    let equiv = pubky_dispatch_core::records::IdentityDoc::sign(&w.alice, bad_body).unwrap();
    w.homeserver.publish(&equiv).unwrap();

    let err = reader.read_record_fresh(&target).await.unwrap_err();
    assert_eq!(
        err,
        AppError::Alarm(crate::app::Alarm::Equivocation {
            version: held_doc.version()
        })
    );
    let ns = crate::store::client_namespace(&reader.app_id());
    let flags = w.store.scan(&ns, b"flag/", None, 10).unwrap();
    assert!(
        flags.is_empty(),
        "equivocation in resolve_writer must not falsely flag writer: {flags:?}"
    );
}

#[tokio::test]
async fn test_mid_page_reads_directory_propagates_alarm_without_advancing_cursor() {
    use pubky_dispatch_core::ident::Policy;

    let w = World::new();
    let collection =
        crate::app::Collection::new("sample.alarm_dir", Policy::new("sample-a", &["sample-a"]));
    let writer_proto = Arc::new(SampleProtocol::default());
    writer_proto
        .collections
        .lock()
        .unwrap()
        .push(collection.clone());
    let writer_req = w.approve(&app_keys("writer-ad"), &["sample-a"]);
    let writer_store = Arc::new(crate::store::MemoryStore::new());
    let mut writer = App::join(
        w.env_on(writer_store),
        writer_proto,
        World::config(),
        writer_req,
    )
    .await
    .unwrap();

    let removed_keys = app_keys("removed-ad");
    let _removed_req = w.approve(&removed_keys, &["sample-a"]);
    let removed_id = removed_keys.app_id_bytes();

    let protocol = ParkingProtocol::new(Mode::Local);
    protocol
        .sample
        .collections
        .lock()
        .unwrap()
        .push(collection.clone());
    let mut reader = wallet_on(&w, &protocol, w.store.clone()).await;
    reader.receive_known(None).await.unwrap();
    let removed_cert_hash = reader
        .own_identity()
        .listed_cert(&removed_id)
        .expect("removed_id listed before removal");

    // Remove `removed_id` and let `reader` observe the removal.
    w.clock.advance_ms(1);
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != removed_id);
        body.removed.push(pubky_dispatch_core::records::RemovedApp {
            app_id: removed_id,
            distrust_from: w.clock.now_ms(),
        });
    });
    reader.receive_known(None).await.unwrap();
    let cursor_before = reader.cursor().seq;

    // Stage local-only Item 1 + uncached `writer` RecordPut Item 2, then deliver a bad
    // successor relisting `removed_id` so `/directory` returns it during Item 2.
    w.note(reader.app_id(), "before-dir-alarm");
    let target = crate::app::RecordTarget::new(collection, b"ad-1");
    let written = writer.put_record(&target, b"{}", vec![]).await.unwrap();
    let record_seq = written.version.version;
    let mut relisted_body = reader.own_identity().body().clone();
    relisted_body.version += 1;
    relisted_body.removed.retain(|r| r.app_id != removed_id);
    relisted_body.apps.push(ListedApp {
        app_id: removed_id,
        cert: removed_cert_hash,
    });
    let relisted =
        pubky_dispatch_core::records::IdentityDoc::sign(&w.alice, relisted_body).unwrap();
    w.dispatch.deliver_identity(&relisted).unwrap();

    let err = reader.receive_known(None).await.unwrap_err();
    assert!(
        matches!(
            err,
            AppError::Alarm(crate::app::Alarm::IdentityRollback { .. })
        ),
        "mid-page reads_directory must propagate Alarm instead of swallowing it: {err:?}"
    );
    let reopened = load_on(&w, &protocol, w.store.clone()).await;
    assert!(
        reopened.alarm().is_some(),
        "alarm must be durable after mid-page reads_directory abort"
    );
    assert!(
        reopened.cursor().seq < record_seq && reopened.cursor().seq == cursor_before,
        "mid-page alarm must not advance cursor past record_seq {record_seq}: before={cursor_before}, after={}",
        reopened.cursor().seq
    );
}

#[tokio::test]
async fn test_mid_page_epoch_rise_defers_key_bundle_reopen_until_after_page_commit() {
    use pubky_dispatch_core::ident::Policy;

    let w = World::new();
    let collection = crate::app::Collection::new(
        "sample.midpage_epoch",
        Policy::new("sample-a", &["sample-a"]),
    );

    let writer_proto = Arc::new(SampleProtocol::default());
    writer_proto
        .collections
        .lock()
        .unwrap()
        .push(collection.clone());
    let writer_req = w.approve(&app_keys("writer-mpe"), &["sample-a"]);
    let writer_store = Arc::new(crate::store::MemoryStore::new());
    let mut writer = App::join(
        w.env_on(writer_store),
        writer_proto,
        World::config(),
        writer_req,
    )
    .await
    .unwrap();

    let protocol = ParkingProtocol::new(Mode::Local);
    protocol
        .sample
        .collections
        .lock()
        .unwrap()
        .push(collection.clone());
    let mut reader = wallet_on(&w, &protocol, w.store.clone()).await;
    reader.receive_known(None).await.unwrap();
    let me = reader.app_id();
    let reader_cert = reader.cert().clone();
    drop(reader);

    // Item 1: local-only entry staged in uncommitted `read.tx`.
    // Item 2: record write by uncached `writer` -> `/directory` sees `data_epoch = 2`.
    // Item 3+4: `data_epoch = 2` doc + epoch-2 key bundle part already live on Dispatch.
    let (_, msg) = w.note(me, "local-before-epoch-rise");
    let target = crate::app::RecordTarget::new(collection, b"mpe-item-1");
    writer.put_record(&target, b"{}", vec![]).await.unwrap();
    w.clock.advance_ms(1);
    w.next_doc(|body| body.data_epoch = 2);
    let end_seq = super::flows::store_part(&w, me, &reader_cert, 2, 2);

    let ns = crate::store::client_namespace(&me);
    let note_key = format!("p/sample/notes/{}", msg.msg_id).into_bytes();
    let obs_store = Arc::new(ObserveReopenScanStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        ns,
        note_key,
    ));
    let mut reader = App::load(
        w.env_on(Arc::clone(&obs_store) as Arc<dyn StateStore>),
        protocol.clone(),
        World::config(),
        me,
    )
    .await
    .unwrap();
    let report = reader.receive_known(None).await.unwrap();

    assert!(
        obs_store.saw_reopen_scan(),
        "test must exercise reopen_unreadable after fetching epoch-2 key part"
    );
    assert!(
        obs_store.note_durable_at_scan(),
        "reopen_if_due must not run while the feed page's earlier local entry is still uncommitted"
    );
    assert!(
        has(&report.events, |e| matches!(
            e,
            AppEvent::ReopeningOwed { .. }
        )),
        "failed post-page reopen must report ReopeningOwed: {:?}",
        report.events
    );
    assert!(reader.scope_key(2, "sample-a").is_some());
    let stored = reader
        .protocol_get("sample", format!("notes/{}", msg.msg_id).as_bytes())
        .await
        .unwrap();
    assert_eq!(stored, Some(b"local-before-epoch-rise".to_vec()));

    let reopened = load_on(&w, &protocol, w.store.clone()).await;
    assert_eq!(
        reopened
            .protocol_get("sample", format!("notes/{}", msg.msg_id).as_bytes())
            .await
            .unwrap(),
        Some(b"local-before-epoch-rise".to_vec())
    );
    assert!(reopened.cursor().seq >= end_seq);
}

#[tokio::test]
async fn test_non_page_commit_writing_cursor_or_told_while_page_tx_dirty_fails_closed() {
    let w = World::new();
    let protocol = ParkingProtocol::new(Mode::Local);
    let mut app = wallet_on(&w, &protocol, w.store.clone()).await;

    let _page_open = app.enter_page().unwrap();
    let mut page_tx = app.page_tx().unwrap();
    page_tx.put("custom/uncommitted", &1u64).unwrap();
    assert!(app.session.has_dirty_page_tx());

    // A nested non-page commit touching CURSOR or told/ must fail closed while page_tx is dirty.
    let mut bad_cursor = app.tx().unwrap();
    bad_cursor
        .put(crate::app::state::key::CURSOR, &app.state.cursor)
        .unwrap();
    assert!(matches!(
        app.commit(bad_cursor).await,
        Err(AppError::Store(StoreError::Unavailable))
    ));

    let mut bad_told = app.tx().unwrap();
    bad_told.put("told/sample", &1u64).unwrap();
    assert!(matches!(
        app.commit(bad_told).await,
        Err(AppError::Store(StoreError::Unavailable))
    ));

    // A nested non-page commit touching unrelated keys still succeeds (e.g., own_doc refresh).
    let mut ok_nested = app.tx().unwrap();
    ok_nested.put("custom/nested", &2u64).unwrap();
    app.commit(ok_nested).await.unwrap();

    // Once the dirty page transaction commits, dirty_page_txs drops to 0 and a non-page CURSOR
    // commit (such as commit_effect after send_effect flushes read.tx) succeeds while page_open.
    let committed = app.replace_tx(&mut page_tx);
    app.commit(committed).await.unwrap();
    assert!(!app.session.has_dirty_page_tx());
    assert!(app.session.page_open());

    let mut post_flush = app.tx().unwrap();
    post_flush
        .put(crate::app::state::key::CURSOR, &app.state.cursor)
        .unwrap();
    app.commit(post_flush).await.unwrap();
}

#[tokio::test]
async fn test_commit_effect_after_commit_read_succeeds_while_page_open() {
    let w = World::new();
    let protocol = ParkingProtocol::new(Mode::Plain);
    let mut app = wallet_on(&w, &protocol, w.store.clone()).await;
    let me = app.app_id();

    // Two remote-effect entries on one page exercise send_effect flushing read.tx via
    // replace_tx and commit_effect committing CURSOR + chain while OpenPageGuard stays live.
    let (s1, m1) = w.note(me, "effect-one");
    let (s2, m2) = w.note(me, "effect-two");
    let report = app.receive_known(None).await.unwrap();
    assert!(!app.session.page_open());
    assert!(!app.session.has_dirty_page_tx());
    assert!(!report.stopped);
    assert!(report.cursor.seq >= s2.max(s1));
    assert_eq!(
        app.protocol_get("sample", format!("notes/{}", m1.msg_id).as_bytes())
            .await
            .unwrap(),
        Some(b"effect-one".to_vec())
    );
    assert_eq!(
        app.protocol_get("sample", format!("notes/{}", m2.msg_id).as_bytes())
            .await
            .unwrap(),
        Some(b"effect-two".to_vec())
    );
}

#[tokio::test]
async fn test_ready_local_mid_page_preserves_clean_state_and_fails_when_reload_owed() {
    let w = World::new();
    let protocol = ParkingProtocol::new(Mode::Local);
    let mut app = wallet_on(&w, &protocol, w.store.clone()).await;

    let sample = crate::app::ServiceTimeSample {
        key: app.state.meta.service_key,
        local: app.clock.sample(),
        service_ms: 123_456,
    };
    app.time_fresh_at = Some(sample);

    let _page_open = app.enter_page().unwrap();
    // Clean mid-page ready_local returns early Ok(()) without clearing time_fresh_at.
    app.ready_local().await.unwrap();
    assert!(app.time_fresh_at.is_some());

    // Once a reload is owed, mid-page ready_local fails closed instead of reloading under the page.
    app.request_reload();
    assert!(matches!(
        app.ready_local().await,
        Err(AppError::Store(StoreError::Unavailable))
    ));
}

#[tokio::test]
async fn test_service_time_mid_page_sample_persists_after_commit_read() {
    let w = World::new();
    let protocol = ParkingProtocol::new(Mode::Local);
    let mut app = wallet_on(&w, &protocol, w.store.clone()).await;
    let key = app.state.meta.service_key;

    let _page_open = app.enter_page().unwrap();
    let mut page_tx = app.page_tx().unwrap();
    page_tx.put("custom/first", &1u64).unwrap();

    // A fresh service-time sample arrives after `page_tx` was created; replacing and committing
    // `page_tx` must persist the newer sample and clear `service_time_dirty`.
    app.state.commit.service_time = Some(crate::app::state::ServiceTime {
        key,
        highest_ms: 9_999_001,
        offset_ms: Some(0),
    });
    app.session.mark_service_time_dirty();
    let flushed = app.replace_tx(&mut page_tx);
    app.commit(flushed).await.unwrap();
    assert!(!app.session.service_time_dirty());
    let stored: crate::app::state::ServiceTime = app
        .reader()
        .get(crate::app::state::key::SERVICE_TIME)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.highest_ms, 9_999_001);

    // If a subsequent commit fails while a newer sample is dirty, `service_time_dirty` stays set
    // so the next successful commit persists it.
    page_tx.put("custom/second", &2u64).unwrap();
    app.state.commit.service_time = Some(crate::app::state::ServiceTime {
        key,
        highest_ms: 9_999_002,
        offset_ms: Some(0),
    });
    app.session.mark_service_time_dirty();
    let mut rejected = app.tx().unwrap();
    rejected
        .put(crate::app::state::key::CURSOR, &app.state.cursor)
        .unwrap();
    assert!(matches!(
        app.commit(rejected).await,
        Err(AppError::Store(StoreError::Unavailable))
    ));
    assert!(app.session.service_time_dirty());

    let final_tx = app.replace_tx(&mut page_tx);
    app.commit(final_tx).await.unwrap();
    assert!(!app.session.service_time_dirty());
    let stored2: crate::app::state::ServiceTime = app
        .reader()
        .get(crate::app::state::key::SERVICE_TIME)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored2.highest_ms, 9_999_002);
}

#[tokio::test]
async fn test_reload_now_mid_page_fails_closed_then_next_receive_progresses() {
    let w = World::new();
    let protocol = ParkingProtocol::new(Mode::Local);
    let mut app = wallet_on(&w, &protocol, w.store.clone()).await;
    let me = app.app_id();

    let (seq, msg) = w.note(me, "after-mid-page-reload-fail");
    // Simulate a reload_now() triggered while a feed page is open: it must fail closed with
    // StoreError::Unavailable without mutating committed cursor or leaving page_open stuck.
    {
        let _page_open = app.enter_page().unwrap();
        assert!(matches!(
            app.reload_now().await,
            Err(AppError::Store(StoreError::Unavailable))
        ));
        assert!(app.needs_reload());
    }
    assert!(!app.session.page_open());

    // The next receive reloads cleanly from the store and makes progress on the feed.
    let report = app.receive_known(None).await.unwrap();
    assert!(!report.stopped);
    assert!(report.cursor.seq >= seq);
    assert_eq!(
        app.protocol_get("sample", format!("notes/{}", msg.msg_id).as_bytes())
            .await
            .unwrap(),
        Some(b"after-mid-page-reload-fail".to_vec())
    );
}

#[tokio::test]
async fn test_take_own_copy_mid_page_defers_renewal_and_epoch_without_writing_cursor() {
    use pubky_dispatch_core::records::{ListedApp, RenewedCert};

    let w = World::new();
    let protocol = ParkingProtocol::new(Mode::Local);
    let mut app = wallet_on(&w, &protocol, w.store.clone()).await;
    let me = app.app_id();
    let old = app.cert().clone();
    app.receive_known(None).await.unwrap();

    // Stage a pending renewal `cert.put` so `app.state.renewal` is set.
    let renewed = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms() + 1_000,
        &["sample-a"],
    );
    w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: me,
            cert: renewed.signed().clone(),
        })
        .unwrap();
    let report = app.receive_known(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(e, AppEvent::RenewalSeen)));
    let initial_at = app.state.renewal.as_ref().unwrap().at;
    let cursor_before = app
        .reader()
        .get::<crate::app::state::Cursor>(crate::app::state::key::CURSOR)
        .await
        .unwrap();

    // Build a newer own document listing `renewed` and advancing `data_epoch`.
    w.clock.advance_ms(1);
    let newer_doc = w.next_doc(|body| {
        body.data_epoch += 1;
        body.apps.retain(|a| a.app_id != me);
        body.apps.push(ListedApp {
            app_id: me,
            cert: renewed.hash(),
        });
        body.renewed.push(RenewedCert {
            app_id: me,
            cert: old.hash(),
            until: None,
        });
    });

    // While a feed page holds an open dirty page transaction, `take_own_copy_with` must commit
    // only the identity document without writing `CURSOR`/`told/`, mutating `renewal.at`, or
    // adopting the renewal mid-page, and must record both deferred follow-ups on `FeedRuntime`.
    let _page_open = app.enter_page().unwrap();
    let mut page_tx = app.page_tx().unwrap();
    page_tx.put("custom/mid-page-defer", &1u64).unwrap();
    assert!(app.session.has_dirty_page_tx());

    let updated = app
        .take_own_copy_with(newer_doc, Some((1, 99)), None, |_| Ok(()))
        .await
        .unwrap();
    assert!(updated);
    assert_eq!(app.cert().hash(), old.hash());
    assert_eq!(app.state.renewal.as_ref().unwrap().at, initial_at);
    assert_eq!(
        app.reader()
            .get::<crate::app::state::Cursor>(crate::app::state::key::CURSOR)
            .await
            .unwrap(),
        cursor_before
    );
    // Re-entrant `enter_page()` must fail closed without clearing `page_open` or resetting
    // the outer page's deferred follow-up flags.
    assert!(matches!(app.enter_page(), Err(AppError::InvalidData(_))));
    assert!(app.session.page_open());
    assert_eq!(app.feed.take_page_follow_up(), (true, true));
    // Dropping an aborted page with both follow-up flags still pending must clear both when a
    // fresh page is entered through `App::enter_page()`.
    app.feed.note_page_epoch_rose();
    app.feed.note_page_renewal_due();
    drop(page_tx);
    drop(_page_open);
    let _fresh = app.enter_page().unwrap();
    assert_eq!(app.feed.take_page_follow_up(), (false, false));
}

#[tokio::test]
async fn test_service_time_commit_fails_atomically_without_partial_writes_at_batch_limit() {
    use crate::app::state::{
        SERVICE_TIME_VALUE_RESERVE_BYTES, ServiceTime, Tx, encode, service_time_reserve,
    };
    use crate::store::{MAX_BATCH_BYTES, MAX_VALUE_BYTES};

    let worst_case = ServiceTime {
        key: [0xFF; 32],
        highest_ms: u64::MAX,
        offset_ms: Some(i64::MIN),
    };
    assert!(
        u64::try_from(encode(&worst_case).unwrap().len()).unwrap()
            <= SERVICE_TIME_VALUE_RESERVE_BYTES
    );

    let w = World::new();
    let protocol = ParkingProtocol::new(Mode::Local);
    let mut app = wallet_on(&w, &protocol, w.store.clone()).await;
    let service_key = app.state.meta.service_key;
    let prior_time = app.state.commit.service_time;

    // An unchunked batch already at exact MAX_BATCH_BYTES cannot fit `SERVICE_TIME`: it must
    // fail with `TooLarge` before calling the store so zero caller writes persist without the
    // newer service time (verified from a newly loaded App).
    let mut full = app.tx().unwrap();
    let first_val = vec![0xAB; usize::try_from(MAX_VALUE_BYTES).unwrap()];
    full.put_raw("custom/atomic_full_1", first_val).unwrap();
    let second_key = "custom/atomic_full_2";
    let overhead = u64::try_from(app.session.ns().len() + second_key.len()).unwrap();
    let rem = MAX_BATCH_BYTES - full.size() - overhead;
    full.put_raw(second_key, vec![0xCD; usize::try_from(rem).unwrap()])
        .unwrap();
    assert_eq!(full.size(), MAX_BATCH_BYTES);

    app.state.commit.service_time = Some(ServiceTime {
        key: service_key,
        highest_ms: 8_888_001,
        offset_ms: Some(0),
    });
    app.session.mark_service_time_dirty();
    assert!(matches!(
        app.commit(full).await,
        Err(AppError::Store(StoreError::TooLarge {
            cap: MAX_BATCH_BYTES,
            ..
        }))
    ));
    assert!(app.session.service_time_dirty());
    assert!(app.needs_reload());

    let fresh_after_reject = load_on(&w, &protocol, w.store.clone()).await;
    assert_eq!(
        fresh_after_reject
            .reader()
            .get_raw(b"custom/atomic_full_1")
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        fresh_after_reject
            .reader()
            .get_raw(b"custom/atomic_full_2")
            .await
            .unwrap(),
        None
    );
    assert_eq!(fresh_after_reject.state.commit.service_time, prior_time);
    drop(fresh_after_reject);

    // Chunked listing writes reserve `service_time_reserve`: when combining `tx` and `writes`
    // would reach exact MAX_BATCH_BYTES, `append_listing_writes` flushes `tx` first with room
    // for `SERVICE_TIME`, committing both chunks and the newer sample atomically.
    app.ready_local().await.unwrap();
    let mut tx = app.tx().unwrap();
    tx.put_raw(
        "custom/chunk1",
        vec![0x11; usize::try_from(MAX_VALUE_BYTES).unwrap()],
    )
    .unwrap();
    let mut writes = Tx::new(app.session.ns());
    let chunk2_key = "custom/chunk2";
    let chunk2_overhead = u64::try_from(app.session.ns().len() + chunk2_key.len()).unwrap();
    let chunk2_len = MAX_BATCH_BYTES - tx.size() - chunk2_overhead;
    writes
        .put_raw(chunk2_key, vec![0x22; usize::try_from(chunk2_len).unwrap()])
        .unwrap();
    assert_eq!(tx.size() + writes.size(), MAX_BATCH_BYTES);
    assert!(tx.size() + service_time_reserve(app.session.ns()) <= MAX_BATCH_BYTES);

    app.state.commit.service_time = Some(ServiceTime {
        key: service_key,
        highest_ms: 8_888_002,
        offset_ms: Some(0),
    });
    app.session.mark_service_time_dirty();
    app.append_listing_writes(&mut tx, writes).await.unwrap();
    assert!(!app.session.service_time_dirty());
    app.commit(tx).await.unwrap();
    drop(app);

    let fresh_after_chunk = load_on(&w, &protocol, w.store.clone()).await;
    assert_eq!(
        fresh_after_chunk
            .reader()
            .get_raw(b"custom/chunk1")
            .await
            .unwrap()
            .map(|b| b.len()),
        Some(usize::try_from(MAX_VALUE_BYTES).unwrap())
    );
    assert_eq!(
        fresh_after_chunk
            .reader()
            .get_raw(b"custom/chunk2")
            .await
            .unwrap()
            .map(|b| b.len()),
        Some(usize::try_from(chunk2_len).unwrap())
    );
    assert_eq!(
        fresh_after_chunk
            .state
            .commit
            .service_time
            .map(|time| time.highest_ms),
        Some(8_888_002)
    );
}

#[tokio::test]
async fn test_service_time_commit_interrupted_outcomes_preserve_atomicity_on_fresh_load() {
    use crate::app::state::{ServiceTime, key};
    use crate::store::StoreHandle;

    let w = World::new();
    let protocol = ParkingProtocol::new(Mode::Local);
    let mut app = wallet_on(&w, &protocol, w.store.clone()).await;
    let service_key = app.state.meta.service_key;
    let prior_time = app.state.commit.service_time;

    // Commit fails before applying: fresh load sees neither the caller write nor the sample,
    // while the same instance persists the sample on `ready_local`.
    app.state.commit.service_time = Some(ServiceTime {
        key: service_key,
        highest_ms: 9_100_001,
        offset_ms: Some(0),
    });
    app.session.mark_service_time_dirty();
    let mut tx1 = app.tx().unwrap();
    tx1.put("custom/one", &1u64).unwrap();
    app.set_store(StoreHandle::inline(Arc::new(FaultStore::new(
        w.store.clone(),
        StoreFault::FailBefore(1),
    ))));
    assert!(matches!(
        app.commit(tx1).await,
        Err(AppError::Store(StoreError::Unavailable))
    ));
    assert!(app.session.service_time_dirty());
    assert!(app.needs_reload());

    let fresh_unapplied = load_on(&w, &protocol, w.store.clone()).await;
    assert_eq!(
        fresh_unapplied
            .reader()
            .get::<u64>("custom/one")
            .await
            .unwrap(),
        None
    );
    assert_eq!(fresh_unapplied.state.commit.service_time, prior_time);
    drop(fresh_unapplied);

    app.set_store(StoreHandle::inline(w.store.clone()));
    app.ready_local().await.unwrap();
    assert!(!app.session.service_time_dirty());
    let persisted1: ServiceTime = app.reader().get(key::SERVICE_TIME).await.unwrap().unwrap();
    assert_eq!(persisted1.highest_ms, 9_100_001);

    // Commit applies on store but acknowledgment is lost (`Unknown`): fresh load observes BOTH
    // the caller write and the newer service time together, and a subsequent newer sample
    // commits and survives another restart.
    app.state.commit.service_time = Some(ServiceTime {
        key: service_key,
        highest_ms: 9_100_002,
        offset_ms: Some(0),
    });
    app.session.mark_service_time_dirty();
    let mut tx2 = app.tx().unwrap();
    tx2.put("custom/two", &2u64).unwrap();
    app.set_store(StoreHandle::inline(Arc::new(FaultStore::new(
        w.store.clone(),
        StoreFault::FailAfter(1),
    ))));
    assert!(matches!(
        app.commit(tx2).await,
        Err(AppError::Store(StoreError::Unknown))
    ));
    assert!(app.session.service_time_dirty());
    assert!(app.needs_reload());
    drop(app);

    let mut restarted = load_on(&w, &protocol, w.store.clone()).await;
    assert_eq!(
        restarted.reader().get::<u64>("custom/two").await.unwrap(),
        Some(2)
    );
    assert_eq!(
        restarted
            .state
            .commit
            .service_time
            .map(|time| time.highest_ms),
        Some(9_100_002)
    );
    assert!(!restarted.session.service_time_dirty());
    restarted.state.commit.service_time = Some(ServiceTime {
        key: service_key,
        highest_ms: 9_100_003,
        offset_ms: Some(5),
    });
    restarted.session.mark_service_time_dirty();
    let mut tx3 = restarted.tx().unwrap();
    tx3.put("custom/three", &3u64).unwrap();
    restarted.commit(tx3).await.unwrap();
    assert!(!restarted.session.service_time_dirty());
    drop(restarted);

    let reloaded = load_on(&w, &protocol, w.store.clone()).await;
    assert_eq!(
        reloaded.reader().get::<u64>("custom/three").await.unwrap(),
        Some(3)
    );
    assert_eq!(
        reloaded.state.commit.service_time,
        Some(ServiceTime {
            key: service_key,
            highest_ms: 9_100_003,
            offset_ms: Some(5),
        })
    );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn test_service_time_commit_cancelled_before_ack_is_all_or_nothing_on_fresh_load() {
    use std::sync::mpsc;

    use crate::app::state::{ServiceTime, key};
    use crate::store::{
        AcquireOutcome, CommitOutcome, KeyValue, StoreHandle, StoreOwner, WriteBatch,
    };

    struct GatedCommitStore {
        inner: Arc<MemoryStore>,
        entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: Mutex<Option<mpsc::Receiver<()>>>,
        done: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    }

    impl StateStore for GatedCommitStore {
        fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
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
            if let Some(tx) = self.entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release.lock().unwrap().take() {
                let _ = rx.recv();
            }
            let result = self.inner.commit(batch);
            if let Some(tx) = self.done.lock().unwrap().take() {
                let _ = tx.send(());
            }
            result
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

    let w = World::new();
    let protocol = ParkingProtocol::new(Mode::Local);
    let backing = Arc::clone(&w.store);
    let mut app = wallet_on(&w, &protocol, backing.clone()).await;
    let service_key = app.state.meta.service_key;
    let prior_time = app.state.commit.service_time;

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let gated = Arc::new(GatedCommitStore {
        inner: Arc::clone(&backing),
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(Some(release_rx)),
        done: Mutex::new(Some(done_tx)),
    });
    app.set_store(StoreHandle::blocking(gated));
    app.state.commit.service_time = Some(ServiceTime {
        key: service_key,
        highest_ms: 9_200_001,
        offset_ms: Some(0),
    });
    app.session.mark_service_time_dirty();
    let mut tx = app.tx().unwrap();
    tx.put("custom/cancel", &1u64).unwrap();

    // Drop the commit future while the blocking store thread is blocked before applying.
    {
        use futures_util::future::{Either, select};

        let commit_fut = std::pin::pin!(app.commit(tx));
        let entered_fut = std::pin::pin!(entered_rx);
        match select(commit_fut, entered_fut).await {
            Either::Left((result, _)) => {
                panic!("commit returned before gate released: {result:?}")
            }
            Either::Right((ready, _)) => ready.unwrap(),
        }
    }
    assert!(app.needs_reload());
    assert!(app.session.service_time_dirty());

    // Before the store applies: a fresh App::load observes neither caller write nor sample.
    let before_apply = load_on(&w, &protocol, backing.clone()).await;
    assert_eq!(
        before_apply
            .reader()
            .get::<u64>("custom/cancel")
            .await
            .unwrap(),
        None
    );
    assert_eq!(before_apply.state.commit.service_time, prior_time);
    drop(before_apply);

    // Once the single atomic write completes: a fresh App::load observes BOTH together.
    release_tx.send(()).unwrap();
    done_rx.await.unwrap();

    let restarted = load_on(&w, &protocol, backing.clone()).await;
    assert_eq!(
        restarted
            .reader()
            .get::<u64>("custom/cancel")
            .await
            .unwrap(),
        Some(1)
    );
    assert_eq!(
        restarted
            .state
            .commit
            .service_time
            .map(|time| time.highest_ms),
        Some(9_200_001)
    );
    drop(restarted);

    // And the original instance persists a newer sample cleanly on reload.
    app.set_store(StoreHandle::inline(backing.clone()));
    app.state.commit.service_time = Some(ServiceTime {
        key: service_key,
        highest_ms: 9_200_002,
        offset_ms: Some(1),
    });
    app.session.mark_service_time_dirty();
    app.ready_local().await.unwrap();
    assert!(!app.session.service_time_dirty());
    let stored: ServiceTime = app.reader().get(key::SERVICE_TIME).await.unwrap().unwrap();
    assert_eq!(stored.highest_ms, 9_200_002);
}

#[tokio::test]
async fn test_app_commit_rejects_sub_scopes_while_commit_with_scopes_forwards_post_commit() {
    use crate::app::AppError;
    use crate::error::StoreError;
    use crate::store::{Fault, FaultStore, StateStore, StoreHandle};

    let w = World::new();
    let protocol = ParkingProtocol::new(Mode::Local);
    let mut app = wallet_on(&w, &protocol, w.store.clone()).await;
    app.history_index.seed_scanned_collection_for_test("sample");

    // 1. `App::commit` fails closed when a transaction carries `sub_scopes`.
    let mut blocked_tx = app.tx().unwrap();
    blocked_tx.put("custom/scope-gate", &1u64).unwrap();
    blocked_tx
        .sub_scopes
        .push(("sample".into(), "sample/child".into()));
    let err = app.commit(blocked_tx).await.unwrap_err();
    assert_eq!(err, AppError::Store(StoreError::Corrupt));
    assert!(!app.session.save_needs_reload());
    assert_eq!(
        app.reader().get::<u64>("custom/scope-gate").await.unwrap(),
        None
    );
    assert!(
        !app.history_index
            .has_sub_scope_for_test("sample", "sample/child")
    );

    // 2. Failing `App::commit_with_scopes` does not advance `HistoryIndex` before durable commit.
    let fault = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        Fault::FailBefore(1),
    ));
    app.set_store(StoreHandle::inline(
        Arc::clone(&fault) as Arc<dyn StateStore>
    ));
    let mut fail_tx = app.tx().unwrap();
    fail_tx.put("custom/scope-gate", &2u64).unwrap();
    fail_tx
        .sub_scopes
        .push(("sample".into(), "sample/child".into()));
    let err = app.commit_with_scopes(fail_tx).await.unwrap_err();
    assert_eq!(err, AppError::Store(StoreError::Unavailable));
    assert!(app.session.save_needs_reload());
    assert!(
        !app.history_index
            .has_sub_scope_for_test("sample", "sample/child")
    );

    // 3. Reload + retry via `App::commit_with_scopes` commits durably and updates `HistoryIndex`.
    app.ready_local().await.unwrap();
    let mut ok_tx = app.tx().unwrap();
    ok_tx.put("custom/scope-gate", &2u64).unwrap();
    ok_tx
        .sub_scopes
        .push(("sample".into(), "sample/child".into()));
    app.commit_with_scopes(ok_tx).await.unwrap();
    assert_eq!(
        app.reader().get::<u64>("custom/scope-gate").await.unwrap(),
        Some(2)
    );
    assert!(
        app.history_index
            .has_sub_scope_for_test("sample", "sample/child")
    );
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_scoped_commit_cancelled_after_apply_preserves_history_scope_across_reload() {
    use std::sync::mpsc;
    use std::time::Duration;

    use crate::store::{
        AcquireOutcome, CommitOutcome, KeyValue, StoreHandle, StoreOwner, WriteBatch,
    };

    struct GatedApplyStore {
        inner: Arc<MemoryStore>,
        applied: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: Mutex<Option<mpsc::Receiver<()>>>,
        done: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    }

    impl StateStore for GatedApplyStore {
        fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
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
            let result = self.inner.commit(batch);
            if let Some(tx) = self.applied.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
            if let Some(tx) = self.done.lock().unwrap().take() {
                let _ = tx.send(());
            }
            result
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

    let w = World::new();
    let protocol = ParkingProtocol::new(Mode::Local);
    let backing = Arc::clone(&w.store);
    let mut app = wallet_on(&w, &protocol, backing.clone()).await;
    app.history_index.seed_scanned_collection_for_test("sample");

    let (applied_tx, applied_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let gated = Arc::new(GatedApplyStore {
        inner: Arc::clone(&backing),
        applied: Mutex::new(Some(applied_tx)),
        release: Mutex::new(Some(release_rx)),
        done: Mutex::new(Some(done_tx)),
    });
    app.set_store(StoreHandle::blocking(gated));

    let mut tx = app.tx().unwrap();
    tx.put("custom/scope-cancel", &42u64).unwrap();
    tx.sub_scopes.push(("sample".into(), "sample/child".into()));

    {
        let commit = app.commit_with_scopes(tx);
        tokio::pin!(commit);
        tokio::select! {
            biased;
            applied = tokio::time::timeout(Duration::from_secs(5), applied_rx) => {
                applied
                    .expect("timed out waiting for store commit to apply")
                    .expect("applied channel closed before store commit applied");
            }
            res = &mut commit => {
                panic!("scoped commit finished before release gate: {res:?}");
            }
        }
    }
    let _ = release_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), done_rx)
        .await
        .expect("timed out waiting for gated store commit worker to finish")
        .expect("done channel closed before gated store commit worker finished");

    // Dropping the scoped commit after store application and before reply arms reload,
    // preserves the applied write on disk, and notes the history sub-scope via SubScopeGuard.
    assert!(app.session.save_needs_reload());
    assert!(
        app.history_index
            .has_sub_scope_for_test("sample", "sample/child"),
        "cancelled scoped commit after apply must preserve sub-scope in HistoryIndex"
    );
    assert_eq!(
        app.reader()
            .get::<u64>("custom/scope-cancel")
            .await
            .unwrap(),
        Some(42)
    );

    // Reloading local state clears the reload latch while keeping both durable storage and
    // HistoryIndex sub-scope visibility intact.
    app.ready_local().await.unwrap();
    assert!(!app.session.save_needs_reload());
    assert!(
        app.history_index
            .has_sub_scope_for_test("sample", "sample/child"),
        "HistoryIndex sub-scope visibility must survive reload after post-apply cancellation"
    );
    assert_eq!(
        app.reader()
            .get::<u64>("custom/scope-cancel")
            .await
            .unwrap(),
        Some(42)
    );
}
