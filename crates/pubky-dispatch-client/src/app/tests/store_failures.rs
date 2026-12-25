//! A protocol whose store or host fails: a receive step that can't finish for now
//! ([`Outcome::Retry`]) leaves its entry unprocessed until a later read (Dispatch spec 8.2),
//! and a restore installs the protocol's backup layer with the app's state, in one commit,
//! or neither (Dispatch spec 12.4). A receive step reads its own local state as the earlier
//! entries of the same read left it, before they are committed.

use std::sync::Mutex;

use super::*;
use crate::app::{
    AppBackup, AppError, AppEvent, BackupRefusal, DeferCustody, Need, ParkReason, Peeked,
    ProtocolLayer, RETRY_EVENT_READS, ReceiveContext, Refusal, RestoreContext, StoreFailure,
};
use crate::error::StoreError;
use crate::store::{Fault as StoreFault, FaultStore, MAX_BATCH_BYTES, MAX_VALUE_BYTES};
use crate::testing::Fault;
use pubky_dispatch_core::http::ErrorCode;

/// When [`FlakyProtocol`]'s receive step fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// At its first call for the entry.
    Plain,
    /// After it asked for a claim ([`Need::Claim`]) and was given it.
    AfterNeed,
    /// When it builds the effect again after a `409 conflict`.
    AfterConflict,
    /// Until the protocol can read the data it needs.
    Defer(DeferCustody),
}

/// The input of the claim [`Mode::AfterNeed`] asks for.
const OBLIGATION: &[u8] = b"sample obligation";

/// [`SampleProtocol`], whose receive step fails with `error` while `fails` is above zero, for
/// a note whose text is [`FLAKY`], at the point `mode` names: it adds a record write and a
/// local write through the context first, which must never be committed.
struct FlakyProtocol {
    sample: SampleProtocol,
    fails: Mutex<u32>,
    calls: Mutex<u32>,
    error: StoreError,
    mode: Mode,
}

/// The text of a note whose receive step fails while the store does.
const FLAKY: &str = "flaky";

/// The local key the failed step writes through the context.
const FAILED_STEP: &[u8] = b"failed-step";

impl FlakyProtocol {
    fn new(fails: u32) -> Arc<Self> {
        Self::failing(fails, StoreError::Unavailable, Mode::Plain)
    }

    fn failing(fails: u32, error: StoreError, mode: Mode) -> Arc<Self> {
        Arc::new(Self {
            sample: SampleProtocol::default(),
            fails: Mutex::new(fails),
            calls: Mutex::new(0),
            error,
            mode,
        })
    }

    fn heal(&self) {
        *self.fails.lock().unwrap() = 0;
    }

    fn calls(&self) -> u32 {
        *self.calls.lock().unwrap()
    }

    /// How many notes were applied.
    fn applied(&self) -> usize {
        self.sample.received.lock().unwrap().len()
    }
}

impl Protocol for FlakyProtocol {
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
        self.sample.check_body(message)
    }

    fn receive(&self, message: &ReceivedMessage, cx: &mut ReceiveContext<'_>) -> Outcome {
        *self.calls.lock().unwrap() += 1;
        let flaky = message.message.body.get("text").and_then(Value::as_str) == Some(FLAKY);
        if flaky && self.mode == Mode::AfterNeed {
            let claim_key = cx.blind(OBLIGATION);
            if cx.dispatch_claim(&claim_key).is_none() {
                return Outcome::Need(vec![Need::Claim(claim_key)]);
            }
        }
        let at_point = match self.mode {
            Mode::Plain | Mode::AfterNeed | Mode::Defer(_) => true,
            Mode::AfterConflict => message.conflict.is_some(),
        };
        let mut fails = self.fails.lock().unwrap();
        if flaky && at_point && *fails > 0 {
            *fails -= 1;
            cx.op(
                Vec::new(),
                OpKind::AllowPut {
                    pubky: message.sender,
                    reason: PeerReason::Reply,
                },
            )
            .unwrap();
            cx.local(LocalWrite::Put {
                key: FAILED_STEP.to_vec(),
                value: b"1".to_vec(),
            })
            .unwrap();
            if let Mode::Defer(custody) = self.mode {
                return Outcome::Defer {
                    reason: "list unavailable",
                    custody,
                };
            }
            // A read of the protocol's own state whose store failed: the error that read
            // gives is a store failure, so the step is retried.
            let read = AppError::Store(self.error.clone());
            return match StoreFailure::try_from(read) {
                Ok(failure) => Outcome::Retry(failure),
                Err(error) => Outcome::Drop {
                    reason: error.to_string(),
                },
            };
        }
        drop(fails);
        self.sample.receive(message, cx)
    }

    fn resend_needed(
        &self,
        needed: &ResendNeeded,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.sample.resend_needed(needed)
    }

    fn missed(&self, missed: &MissedEntries) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.sample.missed(missed)
    }
}

/// The bounded wait of the tests' apps.
const PARK_AFTER_MS: u64 = 60_000;

fn flaky_config() -> AppConfig {
    AppConfig {
        park_after_ms: PARK_AFTER_MS,
        ..World::config()
    }
}

async fn join_flaky(w: &World, protocol: &Arc<FlakyProtocol>, name: &str) -> App {
    let request = w.approve(&app_keys(name), &["sample-a"]);
    App::join(w.env(), protocol.clone(), flaky_config(), request)
        .await
        .unwrap()
}

async fn load_flaky(w: &World, protocol: &Arc<FlakyProtocol>, app: [u8; 16]) -> App {
    App::load(w.env(), protocol.clone(), flaky_config(), app)
        .await
        .unwrap()
}

fn store_failing(events: &[AppEvent]) -> Vec<(u64, u32)> {
    events
        .iter()
        .filter_map(|e| match e {
            AppEvent::StoreFailing { seq, reads, .. } => Some((*seq, *reads)),
            _ => None,
        })
        .collect()
}

/// The note's text the protocol stored locally once it was applied.
async fn note_kept(app: &App, message: &Message) -> Option<Vec<u8>> {
    app.protocol_get("sample", format!("notes/{}", message.msg_id).as_bytes())
        .await
        .unwrap()
}

#[tokio::test]
async fn test_receive_retry_keeps_the_entry_and_applies_it_at_the_next_read() {
    let w = World::new();
    let protocol = FlakyProtocol::new(1);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let (seq, message) = w.note(app.app_id(), FLAKY);
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(protocol.calls(), 1, "one try in the read, no loop");
    // Not processed: no event of it, the cursor before it, here and at the service.
    assert!(!report.events.iter().any(|e| matches!(
        e,
        AppEvent::MessageReceived { .. } | AppEvent::MessageDropped { .. }
    )));
    assert!(store_failing(&report.events).is_empty(), "below the bound");
    assert!(report.cursor.seq < seq);
    app.flush_cursor().await.unwrap();
    assert!(w.dispatch.app(&app.app_id()).cursor < seq);
    // Nothing of the failed step committed: no operation, no local write, no note.
    assert_eq!(w.effects(), 0);
    assert_eq!(app.protocol_get("sample", FAILED_STEP).await.unwrap(), None);
    assert_eq!(note_kept(&app, &message).await, None);
    assert_eq!(app.retry_reads_at(seq), Some(1));
    // A peek still shows it: it runs no receive step.
    let peeked = app.peek().await.unwrap();
    assert!(
        peeked
            .items
            .iter()
            .any(|p| matches!(p, Peeked::Show { seq: s, .. } if *s == seq))
    );

    // The next read gives it again, and it applies once, with the cursor.
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(protocol.calls(), 2);
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::MessageReceived { seq: s, .. } if *s == seq))
    );
    assert_eq!(report.cursor.seq, seq);
    assert_eq!(w.dispatch.app(&app.app_id()).cursor, seq);
    assert_eq!(w.effects(), 1);
    assert_eq!(protocol.applied(), 1);
    assert_eq!(
        note_kept(&app, &message).await,
        Some(FLAKY.as_bytes().to_vec())
    );
    assert_eq!(app.protocol_get("sample", FAILED_STEP).await.unwrap(), None);
    assert!(app.no_retries(), "the count goes with the entry");
    // Reloaded from the store: nothing of the retry is left.
    let app = load_flaky(&w, &protocol, app.app_id()).await;
    assert!(app.no_retries());
}

#[tokio::test]
async fn test_receive_retry_later_entries_go_on_and_the_cursor_stays_before_it() {
    let w = World::new();
    let protocol = FlakyProtocol::new(1);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let (first, _) = w.note(app.app_id(), FLAKY);
    let (second, _) = w.note(app.app_id(), "steady");
    let report = app.receive_known(None).await.unwrap();
    // The later note is applied past it; the cursor stays before the unprocessed one.
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::MessageReceived { seq: s, .. } if *s == second))
    );
    assert_eq!(w.effects(), 1);
    assert!(report.cursor.seq < first);
    app.flush_cursor().await.unwrap();
    assert!(w.dispatch.app(&app.app_id()).cursor < first);
    // The next read applies the first, and passes both without applying the second again.
    let report = app.receive_known(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::MessageReceived { seq: s, .. } if *s == first))
    );
    assert!(report.cursor.seq >= second, "past both");
    assert_eq!(w.effects(), 2);
    assert_eq!(protocol.applied(), 2);
}

#[tokio::test]
async fn test_receive_retry_repeated_raises_store_failing_and_keeps_the_entry() {
    let w = World::new();
    let protocol = FlakyProtocol::new(u32::MAX);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let (seq, _) = w.note(app.app_id(), FLAKY);
    for read in 1..RETRY_EVENT_READS {
        let report = app.receive_known(None).await.unwrap();
        assert!(store_failing(&report.events).is_empty(), "read {read}");
    }
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(
        store_failing(&report.events),
        vec![(seq, RETRY_EVENT_READS)]
    );
    let Some(AppEvent::StoreFailing { failure, .. }) = report
        .events
        .iter()
        .find(|e| matches!(e, AppEvent::StoreFailing { .. }))
    else {
        panic!("no event: {:?}", report.events)
    };
    assert_eq!(failure.error(), &StoreError::Unavailable);
    // Still unprocessed: never stored and passed, the inbox keeps it.
    assert!(report.cursor.seq < seq);
    assert!(app.state.parked.is_empty());
    app.flush_cursor().await.unwrap();
    assert!(w.dispatch.app(&app.app_id()).cursor < seq);
    assert_eq!(w.effects(), 0);

    // The count is kept in the store: an app loaded again counts on, and raises it again.
    let mut app = load_flaky(&w, &protocol, app.app_id()).await;
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(
        store_failing(&report.events),
        vec![(seq, RETRY_EVENT_READS + 1)]
    );
    // Once the store works, the entry applies and the count goes.
    protocol.heal();
    let report = app.receive_known(None).await.unwrap();
    assert!(store_failing(&report.events).is_empty());
    assert_eq!(report.cursor.seq, seq);
    assert_eq!(w.effects(), 1);
    assert!(app.no_retries());
}

#[test]
fn test_store_failure_is_built_only_from_a_store_error() {
    let failure = StoreFailure::try_from(AppError::Store(StoreError::Full)).unwrap();
    assert_eq!(failure.error(), &StoreError::Full);
    assert!(!failure.is_of_entry(), "a full store frees");
    // A corrupt value fails for the entry every time.
    let corrupt = StoreFailure::try_from(AppError::Store(StoreError::Corrupt)).unwrap();
    assert!(corrupt.is_of_entry());
    // So do writes over the store's sizes: refused again however often they are retried.
    let too_large = StoreError::TooLarge { size: 2, cap: 1 };
    assert!(StoreFailure::from(too_large).is_of_entry());
    assert!(StoreFailure::of_entry(StoreError::Other("refused".into())).is_of_entry());
    // Any other error isn't a store failure, and is given back.
    let other = AppError::InvalidData("a body".into());
    assert_eq!(StoreFailure::try_from(other.clone()).unwrap_err(), other);
}

#[tokio::test]
async fn test_receive_retry_after_a_need_commits_nothing_and_applies_later() {
    let w = World::new();
    let protocol = FlakyProtocol::failing(1, StoreError::Unavailable, Mode::AfterNeed);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let (seq, message) = w.note(app.app_id(), FLAKY);
    let report = app.receive_known(None).await.unwrap();
    // Asked for the claim, given it, then retried.
    assert_eq!(protocol.calls(), 2);
    assert!(report.cursor.seq < seq);
    assert_eq!(w.effects(), 0);
    assert_eq!(app.protocol_get("sample", FAILED_STEP).await.unwrap(), None);
    assert_eq!(app.retry_reads_at(seq), Some(1));
    // The next read asks again, and applies.
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(protocol.calls(), 4);
    assert!(report.cursor.seq >= seq);
    assert_eq!(w.effects(), 1);
    assert_eq!(
        note_kept(&app, &message).await,
        Some(FLAKY.as_bytes().to_vec())
    );
}

#[tokio::test]
async fn test_receive_retry_after_a_conflict_commits_nothing_and_applies_later() {
    let w = World::new();
    let protocol = FlakyProtocol::failing(1, StoreError::Unavailable, Mode::AfterConflict);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    protocol.sample.contend_reply_grant(&mut app).await;
    let (seq, message) = w.note(app.app_id(), FLAKY);
    let report = app.receive_known(None).await.unwrap();
    // Built, refused with a conflict, built again and retried: no batch kept or applied.
    assert_eq!(protocol.calls(), 2);
    assert!(report.cursor.seq < seq);
    assert!(app.state.pending_effect.is_none());
    assert_eq!(w.effects(), 0);
    assert_eq!(app.protocol_get("sample", FAILED_STEP).await.unwrap(), None);
    assert_eq!(note_kept(&app, &message).await, None);
    let report = app.receive_known(None).await.unwrap();
    assert!(report.cursor.seq >= seq);
    assert_eq!(w.effects(), 1);
    assert_eq!(
        note_kept(&app, &message).await,
        Some(FLAKY.as_bytes().to_vec())
    );
}

fn parked_for(events: &[AppEvent], seq: u64) -> Option<ParkReason> {
    events.iter().find_map(|e| match e {
        AppEvent::Parked { seq: s, reason, .. } if *s == seq => Some(*reason),
        _ => None,
    })
}

#[tokio::test]
async fn test_protocol_deferral_keeps_the_input_until_its_data_returns() {
    for custody in [DeferCustody::AfterBoundedWait, DeferCustody::Immediate] {
        let w = World::new();
        let protocol =
            FlakyProtocol::failing(u32::MAX, StoreError::Unavailable, Mode::Defer(custody));
        let mut app = join_flaky(&w, &protocol, "wallet").await;
        let accepted_at = w.clock.now_ms();
        let (seq, message) = w.note(app.app_id(), FLAKY);
        let mut report = app.receive_known(None).await.unwrap();
        let deferred = |stored_id| AppEvent::ProtocolDeferred {
            seq,
            stored_id,
            protocol: "sample".into(),
            reason: "list unavailable",
        };
        assert!(report.events.contains(&deferred(None)));
        if custody == DeferCustody::AfterBoundedWait {
            w.clock.advance_ms(PARK_AFTER_MS - 1);
            for _ in 0..RETRY_EVENT_READS {
                report = app.receive_known(None).await.unwrap();
                assert!(report.cursor.seq < seq);
                assert!(report.events.contains(&deferred(None)));
                assert!(store_failing(&report.events).is_empty());
            }
            w.clock.advance_ms(1);
            report = app.receive_known(None).await.unwrap();
        }
        assert_eq!(
            parked_for(&report.events, seq),
            Some(ParkReason::ProtocolDeferred)
        );
        assert!(report.cursor.seq >= seq);
        let stored = app.parked_entries().await.unwrap().pop().unwrap();
        assert_eq!(stored.seq, seq);
        assert!(!stored.reason.bounded());
        let mut app = load_flaky(&w, &protocol, app.app_id()).await;
        // A shared-pool input this old would be dropped once the service time advances.
        w.clock.advance_ms(22 * 86_400_000);
        app.receive_known(None).await.unwrap();
        let report = app.receive_known(None).await.unwrap();
        assert!(report.events.contains(&deferred(Some(stored.stored_id))));
        assert!(store_failing(&report.events).is_empty());
        assert_eq!(app.parked_entries().await.unwrap(), vec![stored]);
        let entry = app.parked_entry(stored.stored_id).await.unwrap().unwrap();
        assert_eq!(entry.accepted_at_ms, accepted_at);
        assert_eq!(entry.message.as_ref().unwrap().msg_id, message.msg_id);
        assert_eq!(app.protocol_get("sample", FAILED_STEP).await.unwrap(), None);
        assert_eq!(w.effects(), 0);
        protocol.heal();
        app.receive_known(None).await.unwrap();
        app.receive_known(None).await.unwrap();
        assert!(app.parked_entries().await.unwrap().is_empty());
        assert_eq!(
            note_kept(&app, &message).await,
            Some(FLAKY.as_bytes().to_vec())
        );
        assert_eq!(protocol.applied(), 1);
        assert_eq!(w.effects(), 1);
    }
}

#[tokio::test]
async fn test_protocol_deferral_breaks_the_run_of_store_failures() {
    let w = World::new();
    let failing = FlakyProtocol::new(u32::MAX);
    let mut app = join_flaky(&w, &failing, "wallet").await;
    let id = app.app_id();
    let (seq, _) = w.note(id, FLAKY);
    for _ in 1..RETRY_EVENT_READS {
        assert!(store_failing(&app.receive_known(None).await.unwrap().events).is_empty());
    }
    let waiting = FlakyProtocol::failing(
        1,
        StoreError::Unavailable,
        Mode::Defer(DeferCustody::AfterBoundedWait),
    );
    let mut app = load_flaky(&w, &waiting, id).await;
    assert!(store_failing(&app.receive_known(None).await.unwrap().events).is_empty());
    let mut app = load_flaky(&w, &failing, id).await;
    for _ in 1..RETRY_EVENT_READS {
        assert!(store_failing(&app.receive_known(None).await.unwrap().events).is_empty());
    }
    assert_eq!(
        store_failing(&app.receive_known(None).await.unwrap().events),
        vec![(seq, RETRY_EVENT_READS)]
    );
}

#[tokio::test]
async fn test_protocol_deferral_propagates_a_failed_custody_commit() {
    let w = World::new();
    let protocol = FlakyProtocol::failing(
        u32::MAX,
        StoreError::Unavailable,
        Mode::Defer(DeferCustody::Immediate),
    );
    let fault = Arc::new(FaultStore::new(w.store.clone(), StoreFault::None));
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(
        w.env_on(fault.clone()),
        protocol.clone(),
        flaky_config(),
        request,
    )
    .await
    .unwrap();
    let (seq, _) = w.note(app.app_id(), FLAKY);
    fault.fail_put_once(b"parked/");
    assert!(matches!(
        app.receive_known(None).await,
        Err(AppError::Store(StoreError::Unavailable))
    ));
    assert!(w.dispatch.app(&app.app_id()).cursor < seq);
    assert!(!app.take_events().iter().any(|event| matches!(
        event,
        AppEvent::Parked { .. } | AppEvent::ProtocolDeferred { .. }
    )));
    assert!(app.parked_entries().await.unwrap().is_empty());
    let report = app.receive_known(None).await.unwrap();
    let parked = app.parked_entries().await.unwrap();
    assert_eq!(parked.len(), 1);
    let reported: Vec<_> = report
        .events
        .iter()
        .filter_map(|event| match event {
            AppEvent::Parked {
                seq,
                stored_id,
                reason,
                ..
            } => Some((*seq, *stored_id, *reason)),
            _ => None,
        })
        .collect();
    assert_eq!(
        reported,
        [(seq, parked[0].stored_id, ParkReason::ProtocolDeferred)]
    );
    assert_eq!(parked[0].seq, seq);
    assert_eq!(parked[0].reason, ParkReason::ProtocolDeferred);
    protocol.heal();
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(parked_for(&report.events, seq), None);
    assert_eq!(w.effects(), 1);
}

#[tokio::test]
async fn test_receive_retry_unavailable_is_held_for_the_wait_then_parked_and_processed() {
    let w = World::new();
    let protocol = FlakyProtocol::new(u32::MAX);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let (seq, message) = w.note(app.app_id(), FLAKY);
    let report = app.receive_known(None).await.unwrap();
    assert!(report.cursor.seq < seq, "held");
    assert_eq!(parked_for(&report.events, seq), None);
    // Just short of the wait: still held.
    w.clock.advance_ms(PARK_AFTER_MS - 1);
    let report = app.receive_known(None).await.unwrap();
    assert!(report.cursor.seq < seq);
    // Past it: stored locally, and the cursor passes it, here and at the service.
    w.clock.advance_ms(1);
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(
        parked_for(&report.events, seq),
        Some(ParkReason::StoreUnavailable)
    );
    assert!(report.cursor.seq >= seq, "the cursor isn't pinned");
    app.flush_cursor().await.unwrap();
    assert!(w.dispatch.app(&app.app_id()).cursor >= seq);
    assert_eq!(w.effects(), 0);
    // Stored, it is tried at the next read and stays stored while the store fails.
    let calls = protocol.calls();
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(protocol.calls(), calls + 1);
    assert!(app.stored_at(seq).is_some());
    assert!(
        !report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::Unparked { .. }))
    );
    assert_eq!(app.protocol_get("sample", FAILED_STEP).await.unwrap(), None);
    // Once the store works it is processed, once.
    protocol.heal();
    let report = app.receive_known(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::Unparked { seq: s, .. } if *s == seq))
    );
    assert!(app.state.parked.is_empty());
    assert!(app.no_retries(), "the count goes once it is processed");
    assert_eq!(w.effects(), 1);
    assert_eq!(protocol.applied(), 1);
    assert_eq!(
        note_kept(&app, &message).await,
        Some(FLAKY.as_bytes().to_vec())
    );
    app.receive_known(None).await.unwrap();
    assert_eq!(protocol.applied(), 1);
}

#[tokio::test]
async fn test_receive_retry_count_goes_on_while_the_entry_is_stored_locally() {
    let w = World::new();
    let protocol = FlakyProtocol::new(u32::MAX);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let (seq, _) = w.note(app.app_id(), FLAKY);
    // Read 1: held. Read 2, past the wait: stored locally.
    let report = app.receive_known(None).await.unwrap();
    assert!(store_failing(&report.events).is_empty());
    w.clock.advance_ms(PARK_AFTER_MS);
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(
        parked_for(&report.events, seq),
        Some(ParkReason::StoreUnavailable)
    );
    assert!(store_failing(&report.events).is_empty());
    assert_eq!(app.retry_reads_at(seq), Some(2));
    // Stored, it is tried at each read with the store still failing: the count goes on,
    // and the host learns of it from the third read in a row.
    for reads in RETRY_EVENT_READS..RETRY_EVENT_READS + 3 {
        let report = app.receive_known(None).await.unwrap();
        assert_eq!(store_failing(&report.events), vec![(seq, reads)]);
        assert!(app.stored_at(seq).is_some());
    }
    // Kept in the store with the entry: loaded again, the app counts on.
    let mut app = load_flaky(&w, &protocol, app.app_id()).await;
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(
        store_failing(&report.events),
        vec![(seq, RETRY_EVENT_READS + 3)]
    );
    assert_eq!(w.effects(), 0);
}

#[tokio::test]
async fn test_receive_retries_a_bounded_number_of_stored_entries_each_read_in_turn() {
    let w = World::new();
    let protocol = FlakyProtocol::new(u32::MAX);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let cap = crate::app::PARKED_RETRIES_PER_READ;
    let count = cap + cap / 2;
    let seqs: Vec<u64> = (0..count).map(|_| w.note(app.app_id(), FLAKY).0).collect();
    // Held, then past the wait stored locally for the store.
    app.receive_known(None).await.unwrap();
    w.clock.advance_ms(PARK_AFTER_MS);
    app.receive_known(None).await.unwrap();
    for seq in &seqs {
        assert_eq!(
            app.stored_at(*seq).map(|p| p.reason),
            Some(ParkReason::StoreUnavailable)
        );
    }
    // Each read tries at most the cap, from where the last stopped, and the host hears of
    // the failing store at each.
    let mut tried = std::collections::BTreeSet::new();
    for _ in 0..2 {
        let calls = protocol.calls();
        let report = app.receive_known(None).await.unwrap();
        let tries = u32::try_from(cap).unwrap();
        assert_eq!(protocol.calls(), calls + tries);
        let failing = store_failing(&report.events);
        assert_eq!(failing.len(), cap, "{failing:?}");
        tried.extend(failing.iter().map(|(seq, _)| *seq));
    }
    // Two reads reached every entry.
    assert_eq!(tried, seqs.iter().copied().collect());
    // Healed, every one is processed, once.
    protocol.heal();
    for _ in 0..2 {
        app.receive_known(None).await.unwrap();
    }
    assert!(app.state.parked.is_empty());
    assert_eq!(protocol.applied(), count);
}

#[tokio::test]
async fn test_receive_retry_rotation_goes_on_after_a_load() {
    let w = World::new();
    let protocol = FlakyProtocol::new(u32::MAX);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let cap = crate::app::PARKED_RETRIES_PER_READ;
    let seqs: Vec<u64> = (0..cap + 1)
        .map(|_| w.note(app.app_id(), FLAKY).0)
        .collect();
    app.receive_known(None).await.unwrap();
    w.clock.advance_ms(PARK_AFTER_MS);
    app.receive_known(None).await.unwrap();
    let report = app.receive_known(None).await.unwrap();
    assert!(
        !store_failing(&report.events)
            .iter()
            .any(|(seq, _)| seq == seqs.last().unwrap())
    );
    // Loaded again, the next read starts at the one the last read didn't reach.
    let mut app = load_flaky(&w, &protocol, app.app_id()).await;
    let report = app.receive_known(None).await.unwrap();
    let failing = store_failing(&report.events);
    assert_eq!(failing.first().map(|(seq, _)| *seq), seqs.last().copied());
}

#[tokio::test]
async fn test_receive_retry_count_goes_when_a_resumed_effect_applies_a_stored_entry() {
    let w = World::new();
    let protocol = FlakyProtocol::new(u32::MAX);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let (seq, _) = w.note(app.app_id(), FLAKY);
    app.receive_known(None).await.unwrap();
    w.clock.advance_ms(PARK_AFTER_MS);
    app.receive_known(None).await.unwrap();
    assert_eq!(app.retry_reads_at(seq), Some(2));
    // The store heals; the stored entry's effect is applied, but its answer is lost.
    protocol.heal();
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    assert!(app.state.pending_effect.is_some());
    // The next read sends it again: applied once, the entry processed, its count gone.
    app.receive_known(None).await.unwrap();
    assert!(app.state.parked.is_empty());
    assert!(app.no_retries(), "{:?}", app.state.retries);
    assert_eq!(w.effects(), 1);
    let app = load_flaky(&w, &protocol, app.app_id()).await;
    assert!(app.no_retries(), "and in the store");
}

#[tokio::test]
async fn test_receive_retry_count_goes_when_a_stored_entry_is_parked_as_uncertain() {
    let w = World::new();
    let protocol = FlakyProtocol::new(u32::MAX);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let (seq, _) = w.note(app.app_id(), FLAKY);
    app.receive_known(None).await.unwrap();
    w.clock.advance_ms(PARK_AFTER_MS);
    app.receive_known(None).await.unwrap();
    assert_eq!(app.retry_reads_at(seq), Some(2));
    // The store heals; the stored entry's effect is sent, its answer lost.
    protocol.heal();
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    assert!(app.state.pending_effect.is_some());
    // Past the window it isn't sent again: stored as uncertain, its count gone.
    w.clock
        .advance_ms(crate::app::provider::KEPT_BATCH_ANSWER_MS);
    app.receive_known(None).await.unwrap();
    assert_eq!(
        app.stored_at(seq).map(|p| p.reason),
        Some(ParkReason::Uncertain)
    );
    assert!(app.no_retries(), "{:?}", app.state.retries);
    let app = load_flaky(&w, &protocol, app.app_id()).await;
    assert!(app.no_retries(), "and in the store");
}

#[tokio::test]
async fn test_receive_retry_of_the_entry_is_parked_at_once() {
    let w = World::new();
    let protocol = FlakyProtocol::failing(1, StoreError::Corrupt, Mode::Plain);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let (seq, _) = w.note(app.app_id(), FLAKY);
    let (later, _) = w.note(app.app_id(), "steady");
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(
        parked_for(&report.events, seq),
        Some(ParkReason::StoreRejected)
    );
    // Not held: the cursor passes it and the later note in the same read.
    assert!(report.cursor.seq >= later);
    assert!(app.no_retries());
    assert_eq!(w.effects(), 1, "the later note only");
    assert_eq!(app.protocol_get("sample", FAILED_STEP).await.unwrap(), None);
    // Tried again at the next read, in case the host repaired the store.
    let report = app.receive_known(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::Unparked { seq: s, .. } if *s == seq))
    );
    assert_eq!(w.effects(), 2);
}

// -------------------------------------------------------------------------------------
// Restoring the protocol's layer with the app's (Dispatch spec 12.4)

/// The backup name of [`JournalProtocol`].
const JOURNAL: &str = "sample";

/// The local key the protocol keeps its journal under.
const JOURNAL_KEY: &[u8] = b"journal";

/// A journal [`JournalProtocol`] backs up as a layer over the store's value size.
const HUGE: &[u8] = b"huge";

/// [`SampleProtocol`], with a journal it backs up as a layer: the journal's bytes, under the
/// name `name`, refused when empty.
struct JournalProtocol {
    sample: SampleProtocol,
    name: Option<String>,
    /// Refuse every layer, as a later version of the protocol might.
    refuse: bool,
    /// Take only a journal that is [`JOURNAL_BINDING`] blinded under the naming key the
    /// restore gives, as a protocol checks the keys its layer holds.
    bound: bool,
    /// The identity and [`JOURNAL_BINDING`] blinded, as each restore step was given them.
    restoring: Mutex<Vec<([u8; 32], [u8; 32])>>,
}

/// The input a bound journal is [`RestoreContext::blind`] of.
const JOURNAL_BINDING: &[u8] = b"sample journal binding";

impl JournalProtocol {
    fn with(name: Option<&str>, refuse: bool, bound: bool) -> Arc<Self> {
        Arc::new(Self {
            sample: SampleProtocol::default(),
            name: name.map(str::to_owned),
            refuse,
            bound,
            restoring: Mutex::new(Vec::new()),
        })
    }

    fn new(name: Option<&str>) -> Arc<Self> {
        Self::with(name, false, false)
    }

    fn refusing() -> Arc<Self> {
        Self::with(Some(JOURNAL), true, false)
    }

    fn bound() -> Arc<Self> {
        Self::with(Some(JOURNAL), false, true)
    }
}

impl Protocol for JournalProtocol {
    fn name(&self) -> String {
        self.name.clone().unwrap_or_else(|| "sample".into())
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
        self.sample.check_body(message)
    }

    fn resend_needed(
        &self,
        needed: &ResendNeeded,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.sample.resend_needed(needed)
    }

    fn missed(&self, missed: &MissedEntries) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.sample.missed(missed)
    }

    /// The journal's value, empty without one; a journal of [`HUGE`] stands for one over
    /// the store's value size.
    fn backup_layer(&self, state: Vec<crate::store::KeyValue>) -> Result<Vec<u8>, String> {
        let journal = state
            .into_iter()
            .find(|(key, _)| key.as_slice() == JOURNAL_KEY)
            .map(|(_, value)| value)
            .unwrap_or_default();
        if journal == HUGE {
            return Ok(vec![7u8; usize::try_from(MAX_VALUE_BYTES).unwrap() + 1]);
        }
        Ok(journal)
    }

    fn restore_layer(
        &self,
        layer: Option<&ProtocolLayer>,
        restoring: &RestoreContext<'_>,
    ) -> Result<Vec<LocalWrite>, String> {
        self.restoring
            .lock()
            .unwrap()
            .push((restoring.identity(), restoring.blind(JOURNAL_BINDING)));
        let Some(layer) = layer else {
            return Err("journal: the backup has no journal".into());
        };
        if layer.data.is_empty() {
            return Err("journal: the journal is empty".into());
        }
        if self.refuse {
            return Err("journal: a journal of another version".into());
        }
        if self.bound && layer.data != restoring.blind(JOURNAL_BINDING) {
            return Err("journal: a journal the naming key doesn't derive".into());
        }
        Ok(vec![LocalWrite::Put {
            key: JOURNAL_KEY.to_vec(),
            value: layer.data.clone(),
        }])
    }
}

/// A journal layer of `data`, under `name`.
fn journal_layer(name: &str, data: &[u8]) -> ProtocolLayer {
    ProtocolLayer {
        protocol: name.into(),
        data: data.to_vec(),
    }
}

/// An app with the journal protocol on `store`, its journal at `journal`, and its layered
/// backup, read back from its bytes.
async fn journaled(
    w: &World,
    protocol: &Arc<JournalProtocol>,
    store: &Arc<MemoryStore>,
    journal: &[u8],
) -> (App, AppBackup) {
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(
        w.env_on(Arc::clone(store) as Arc<dyn StateStore>),
        protocol.clone(),
        World::config(),
        request,
    )
    .await
    .unwrap();
    app.protocol_commit(
        "sample",
        &[LocalWrite::Put {
            key: JOURNAL_KEY.to_vec(),
            value: journal.to_vec(),
        }],
    )
    .await
    .unwrap();
    let backup = app.backup_layered().await.unwrap();
    let backup = AppBackup::from_bytes(&backup.to_bytes().unwrap()).unwrap();
    (app, backup)
}

async fn restore_on(
    w: &World,
    protocol: Arc<dyn Protocol>,
    store: Arc<dyn StateStore>,
    backup: &AppBackup,
) -> Result<App, AppError> {
    App::restore(w.env_on(store), protocol, World::config(), backup).await
}

fn snapshot(store: &MemoryStore, app: &[u8; 16]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let ns = crate::store::client_namespace(app);
    store.scan(&ns, b"", None, u32::MAX).unwrap()
}

/// The msg IDs `protocol` was handed, in order.
fn handed(protocol: &FlakyProtocol) -> Vec<String> {
    protocol
        .sample
        .received
        .lock()
        .unwrap()
        .iter()
        .map(|(_, msg_id, _)| msg_id.clone())
        .collect()
}

/// `app`'s layered backup, read back from its bytes.
async fn layered(app: &mut App) -> AppBackup {
    let backup = app.backup_layered().await.unwrap();
    AppBackup::from_bytes(&backup.to_bytes().unwrap()).unwrap()
}

#[tokio::test]
async fn test_restore_of_a_backup_taken_during_a_hold_hands_no_entry_over_twice() {
    let w = World::new();
    let protocol = FlakyProtocol::new(1);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let (held, held_message) = w.note(app.app_id(), FLAKY);
    let (past, past_message) = w.note(app.app_id(), "steady");
    app.receive_known(None).await.unwrap();
    assert!(app.cursor().seq < held, "held");
    assert_eq!(handed(&protocol), vec![past_message.msg_id.clone()]);
    assert_eq!(w.effects(), 1);
    // The layer reflects the note applied past the held one.
    let backup = layered(&mut app).await;
    let again = FlakyProtocol::new(0);
    let store = Arc::new(MemoryStore::new());
    let mut restored = App::restore(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        again.clone(),
        flaky_config(),
        &backup,
    )
    .await
    .unwrap();
    // The processed pair came back with the layer.
    let pair: Option<crate::app::state::Processed> = restored
        .reader()
        .get(&crate::app::state::key::processed(
            &w.bob.public(),
            &past_message.msg_id,
        ))
        .await
        .unwrap();
    assert!(pair.is_some());
    let report = restored.receive_known(None).await.unwrap();
    // Only the held note is handed over; the one applied past it isn't, again.
    assert_eq!(handed(&again), vec![held_message.msg_id.clone()]);
    assert_eq!(w.effects(), 2, "one effect per message");
    assert!(report.cursor.seq >= past);
    restored.receive_known(None).await.unwrap();
    assert_eq!(handed(&again).len(), 1);
}

#[tokio::test]
async fn test_restore_of_a_layered_backup_keeps_the_entries_stored_locally() {
    let w = World::new();
    let protocol = FlakyProtocol::failing(u32::MAX, StoreError::Corrupt, Mode::Plain);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let (seq, message) = w.note(app.app_id(), FLAKY);
    app.receive_known(None).await.unwrap();
    assert!(app.stored_at(seq).is_some());
    assert!(app.cursor().seq >= seq, "passed");
    let backup = layered(&mut app).await;
    // Restored with a store that works: the entry the cursor passed is still processed.
    let again = FlakyProtocol::new(0);
    let mut restored = App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        again.clone(),
        flaky_config(),
        &backup,
    )
    .await
    .unwrap();
    let report = restored.receive_known(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::Unparked { seq: s, .. } if *s == seq))
    );
    assert_eq!(handed(&again), vec![message.msg_id.clone()]);
    assert_eq!(w.effects(), 1);
}

#[tokio::test]
async fn test_restore_of_a_layered_backup_stores_the_next_entry_under_a_new_id() {
    let w = World::new();
    let protocol = FlakyProtocol::failing(u32::MAX, StoreError::Corrupt, Mode::Plain);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let (first, _) = w.note(app.app_id(), FLAKY);
    app.receive_known(None).await.unwrap();
    let first_id = app.stored_id_at(first).unwrap();
    let backup = layered(&mut app).await;
    // Restored into an empty store, whose protocol still fails: the next entry stored
    // takes an ID past the restored one's, so neither replaces the other.
    let mut restored = App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        protocol.clone(),
        flaky_config(),
        &backup,
    )
    .await
    .unwrap();
    let (second, _) = w.note(restored.app_id(), FLAKY);
    restored.receive_known(None).await.unwrap();
    assert_eq!(restored.stored_id_at(first), Some(first_id));
    let second_id = restored.stored_id_at(second).unwrap();
    assert!(second_id > first_id, "{second_id} after {first_id}");
    assert_eq!(restored.stored_seqs(), vec![first, second]);
}

#[tokio::test]
async fn test_restore_of_a_layered_backup_in_place_keeps_what_the_app_owes_its_protocol() {
    let w = World::new();
    let protocol = FlakyProtocol::new(0);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let me = app.app_id();
    let backup = app.backup_layered().await.unwrap();
    // After the backup: a duty event, and a call the protocol couldn't answer.
    w.note(me, "refused");
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::PermissionMissing,
        current: serde_json::json!(null),
    });
    let report = app.receive_known(None).await.unwrap();
    let duties: Vec<AppEvent> = report
        .events
        .into_iter()
        .filter(AppEvent::is_duty)
        .collect();
    assert!(!duties.is_empty());
    let now = w.clock.now_ms();
    w.dispatch.push_missed(1, now.saturating_sub(1000), now);
    *protocol.sample.failing.lock().unwrap() = 1;
    app.receive_known(None).await.unwrap();
    assert_eq!(app.owed_protocol_calls().await.unwrap(), 1);
    drop(app);
    // Restored in place from the layered backup: both stay, the duty events with their
    // IDs, and the store's epoch and counter go on.
    let mut restored = App::restore(w.env(), protocol.clone(), flaky_config(), &backup)
        .await
        .unwrap();
    assert_eq!(restored.take_events(), duties);
    assert_eq!(restored.owed_protocol_calls().await.unwrap(), 1);
    let last = duties
        .iter()
        .filter_map(AppEvent::id)
        .max_by_key(crate::app::EventId::counter)
        .unwrap();
    restored.receive_known(None).await.unwrap();
    w.note(me, "refused again");
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::PermissionMissing,
        current: serde_json::json!(null),
    });
    let report = restored.receive_known(None).await.unwrap();
    let next: Vec<_> = report.events.iter().filter_map(AppEvent::id).collect();
    assert!(!next.is_empty(), "{:?}", report.events);
    for id in next {
        assert_eq!(id.cmp_same_store(&last), Some(std::cmp::Ordering::Greater));
    }
}

#[tokio::test]
async fn test_restore_installs_the_protocol_layer_with_the_app_state() {
    let w = World::new();
    let protocol = JournalProtocol::new(Some(JOURNAL));
    let (app, backup) = journaled(
        &w,
        &protocol,
        &Arc::new(MemoryStore::new()),
        b"at the backup",
    )
    .await;
    assert_eq!(
        backup.layers().unwrap(),
        vec![journal_layer(JOURNAL, b"at the backup")]
    );
    let store = Arc::new(MemoryStore::new());
    let restored = restore_on(
        &w,
        protocol.clone(),
        Arc::clone(&store) as Arc<dyn StateStore>,
        &backup,
    )
    .await
    .unwrap();
    assert!(restored.reconcile_mode());
    assert_eq!(
        restored.protocol_get("sample", JOURNAL_KEY).await.unwrap(),
        Some(b"at the backup".to_vec())
    );
    // Both layers load from the store.
    let loaded = App::load(
        w.env_on(store as Arc<dyn StateStore>),
        protocol,
        World::config(),
        app.app_id(),
    )
    .await
    .unwrap();
    assert!(loaded.reconcile_mode());
    assert_eq!(
        loaded.protocol_get("sample", JOURNAL_KEY).await.unwrap(),
        Some(b"at the backup".to_vec())
    );
}

#[tokio::test]
async fn test_restore_failed_commit_writes_neither_layer() {
    let w = World::new();
    let protocol = JournalProtocol::new(Some(JOURNAL));
    let store = Arc::new(MemoryStore::new());
    let (mut app, backup) = journaled(&w, &protocol, &store, b"from the backup").await;
    app.protocol_commit(
        "sample",
        &[LocalWrite::Put {
            key: JOURNAL_KEY.to_vec(),
            value: b"before the restore".to_vec(),
        }],
    )
    .await
    .unwrap();
    let before = snapshot(&store, &app.app_id());
    let fault = Arc::new(FaultStore::new(
        Arc::clone(&store) as Arc<dyn StateStore>,
        StoreFault::FailBefore(1),
    ));
    let error = restore_on(
        &w,
        protocol.clone(),
        fault.clone() as Arc<dyn StateStore>,
        &backup,
    )
    .await
    .unwrap_err();
    assert_eq!(error, AppError::Store(StoreError::Unavailable));
    assert_eq!(fault.commits(), 1, "one commit for both layers");
    // The store holds what it held: neither the app's restored state nor the journal.
    assert_eq!(snapshot(&store, &app.app_id()), before);
    let loaded = App::load(
        w.env_on(store as Arc<dyn StateStore>),
        protocol,
        World::config(),
        app.app_id(),
    )
    .await
    .unwrap();
    assert!(!loaded.reconcile_mode());
    assert_eq!(
        loaded.protocol_get("sample", JOURNAL_KEY).await.unwrap(),
        Some(b"before the restore".to_vec())
    );
}

#[tokio::test]
async fn test_restore_commit_of_unknown_outcome_holds_both_layers_or_neither() {
    let w = World::new();
    let protocol = JournalProtocol::new(Some(JOURNAL));
    let (app, backup) = journaled(
        &w,
        &protocol,
        &Arc::new(MemoryStore::new()),
        b"at the backup",
    )
    .await;
    let store = Arc::new(MemoryStore::new());
    let fault = Arc::new(FaultStore::new(
        Arc::clone(&store) as Arc<dyn StateStore>,
        StoreFault::FailAfter(1),
    ));
    let error = restore_on(&w, protocol.clone(), fault as Arc<dyn StateStore>, &backup)
        .await
        .unwrap_err();
    assert_eq!(error, AppError::Store(StoreError::Unknown));
    // Applied after all: the store, read again, holds both.
    let loaded = App::load(
        w.env_on(store as Arc<dyn StateStore>),
        protocol,
        World::config(),
        app.app_id(),
    )
    .await
    .unwrap();
    assert!(loaded.reconcile_mode());
    assert_eq!(
        loaded.protocol_get("sample", JOURNAL_KEY).await.unwrap(),
        Some(b"at the backup".to_vec())
    );
}

#[tokio::test]
async fn test_restore_refused_protocol_layer_writes_nothing() {
    let w = World::new();
    let protocol = JournalProtocol::new(Some(JOURNAL));
    // The app's own store, holding its state and journal: a refused restore leaves it as
    // it was.
    let store = Arc::new(MemoryStore::new());
    let (mut app, backup) = journaled(&w, &protocol, &store, b"at the backup").await;
    let before = snapshot(&store, &app.app_id());
    assert!(!before.is_empty());
    let fault = Arc::new(FaultStore::new(
        Arc::clone(&store) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    let error = restore_on(
        &w,
        JournalProtocol::refusing(),
        fault.clone() as Arc<dyn StateStore>,
        &backup,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&error, AppError::InvalidData(why) if why.contains("another version")),
        "{error:?}"
    );
    assert_eq!(fault.commits(), 0);
    assert_eq!(snapshot(&store, &app.app_id()), before);
    // A backup without the layer the protocol needs is refused the same way.
    let bare = AppBackup::from_bytes(&app.backup().await.unwrap().to_bytes().unwrap()).unwrap();
    assert!(bare.layers().unwrap().is_empty());
    let error = restore_on(&w, protocol, fault.clone() as Arc<dyn StateStore>, &bare)
        .await
        .unwrap_err();
    assert!(matches!(error, AppError::InvalidData(_)), "{error:?}");
    assert_eq!(fault.commits(), 0);
    assert_eq!(snapshot(&store, &app.app_id()), before);
}

#[tokio::test]
async fn test_restore_layer_is_given_the_identitys_naming_key() {
    let w = World::new();
    let protocol = JournalProtocol::bound();
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(w.env(), protocol.clone(), World::config(), request)
        .await
        .unwrap();
    let journal = app.blind(JOURNAL_BINDING);
    app.protocol_commit(
        "sample",
        &[LocalWrite::Put {
            key: JOURNAL_KEY.to_vec(),
            value: journal.to_vec(),
        }],
    )
    .await
    .unwrap();
    // The layered backup checks the restore, with the same key.
    let backup = layered(&mut app).await;
    let store = Arc::new(MemoryStore::new());
    let restored = restore_on(
        &w,
        protocol.clone(),
        Arc::clone(&store) as Arc<dyn StateStore>,
        &backup,
    )
    .await
    .unwrap();
    assert_eq!(
        restored.protocol_get("sample", JOURNAL_KEY).await.unwrap(),
        Some(journal.to_vec())
    );
    let expected = (app.identity(), journal);
    assert_eq!(*protocol.restoring.lock().unwrap(), vec![expected; 2]);
    assert_eq!(restored.blind(JOURNAL_BINDING), journal);
}

#[tokio::test]
async fn test_restore_layer_refused_by_the_naming_key_writes_neither_layer() {
    let w = World::new();
    // A journal that isn't what the naming key derives, backed up by a protocol that
    // doesn't check it.
    let store = Arc::new(MemoryStore::new());
    let (app, backup) =
        journaled(&w, &JournalProtocol::new(Some(JOURNAL)), &store, &[9u8; 32]).await;
    let before = snapshot(&store, &app.app_id());
    assert!(!before.is_empty());
    // Restored in place and onto an empty store: refused before any commit.
    let empty = Arc::new(MemoryStore::new());
    for target in [&store, &empty] {
        let fault = Arc::new(FaultStore::new(
            Arc::clone(target) as Arc<dyn StateStore>,
            StoreFault::None,
        ));
        let protocol = JournalProtocol::bound();
        let error = restore_on(
            &w,
            protocol.clone(),
            fault.clone() as Arc<dyn StateStore>,
            &backup,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&error, AppError::InvalidData(why) if why.contains("naming key")),
            "{error:?}"
        );
        assert_eq!(fault.commits(), 0);
        assert_eq!(
            *protocol.restoring.lock().unwrap(),
            vec![(app.identity(), app.blind(JOURNAL_BINDING))]
        );
    }
    assert_eq!(snapshot(&store, &app.app_id()), before);
    assert!(snapshot(&empty, &app.app_id()).is_empty());
}

#[test]
fn test_restore_build_error_is_labelled_too_large_only_for_its_size() {
    let too_large = AppError::Store(StoreError::TooLarge { size: 2, cap: 1 });
    assert!(matches!(
        crate::app::restore_build_error(too_large),
        Ok(crate::app::Restorable::TooLarge(_))
    ));
    // A write that can't be encoded is no matter of size: returned as it is.
    let other = AppError::Store(StoreError::Other("a record can't be written".into()));
    assert!(matches!(
        crate::app::restore_build_error(other.clone()),
        Err(error) if error == other
    ));
}

#[tokio::test]
async fn test_backup_with_a_layer_that_could_never_be_restored_is_refused() {
    let w = World::new();
    let protocol = JournalProtocol::new(Some(JOURNAL));
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(w.env(), protocol.clone(), World::config(), request)
        .await
        .unwrap();
    let journal = |value: &[u8]| {
        vec![LocalWrite::Put {
            key: JOURNAL_KEY.to_vec(),
            value: value.to_vec(),
        }]
    };
    // A layer the protocol refuses: no journal. Not a matter of size.
    let error = app.backup_layered().await.unwrap_err();
    assert!(
        matches!(&error, AppError::InvalidData(why) if why.contains("the journal is empty")),
        "{error:?}"
    );
    assert!(app.take_events().is_empty());
    // A layer whose value is over the store's value size: refused, and the host told.
    app.protocol_commit("sample", &journal(HUGE)).await.unwrap();
    let error = app.backup_layered().await.unwrap_err();
    assert!(
        matches!(&error, AppError::Store(StoreError::TooLarge { cap, .. }) if *cap == MAX_VALUE_BYTES),
        "{error:?}"
    );
    assert_eq!(
        app.take_events(),
        vec![AppEvent::BackupRefused {
            reason: BackupRefusal::TooLarge
        }]
    );
    // Within the sizes, it backs up.
    app.protocol_commit("sample", &journal(b"fits"))
        .await
        .unwrap();
    app.backup_layered().await.unwrap();
    assert!(app.take_events().is_empty());
}

/// A peer for the size tests: `kind` sets it apart, `n` numbers it.
fn sized_peer(n: u16, kind: u8) -> [u8; 32] {
    let mut pubky = [kind; 32];
    pubky[..2].copy_from_slice(&n.to_be_bytes());
    pubky
}

/// An app whose protocol state leaves about 100 KiB of the batch size for the rest, beside
/// the deletes every restore's wipe takes, with `kept` kept rows and `denied` deny rows of
/// its own.
async fn nearly_full(w: &World, protocol: &Arc<FlakyProtocol>, kept: u16, denied: u16) -> App {
    use crate::app::admission::{allow_key, deny_key};
    let mut app = join_flaky(w, protocol, "wallet").await;
    let kept_prefixes: Vec<_> = crate::app::send::KEPT_IN_PLACE
        .into_iter()
        .chain([crate::app::put_back::RELEASED_PREFIX])
        .chain(crate::app::history::KEPT_IN_PLACE)
        .collect();
    let mut wipe = app.tx().unwrap();
    wipe.delete_all_but(&kept_prefixes).unwrap();
    let part = usize::try_from(MAX_BATCH_BYTES - (100 << 10) - wipe.size()).unwrap() / 4;
    for n in 0..4u8 {
        app.protocol_commit(
            "sample",
            &[LocalWrite::Put {
                key: vec![b'b', n],
                value: vec![n; part],
            }],
        )
        .await
        .unwrap();
    }
    let mut tx = app.tx().unwrap();
    for n in 0..kept {
        tx.put_raw(
            &allow_key(
                pubky_dispatch_core::admission::PeerReason::Kept,
                &sized_peer(n, 1),
            ),
            Vec::new(),
        )
        .unwrap();
    }
    for n in 0..denied {
        tx.put_raw(&deny_key(&sized_peer(n, 2)), Vec::new())
            .unwrap();
    }
    app.commit(tx).await.unwrap();
    app
}

#[tokio::test]
async fn test_backup_lists_too_large_to_carry_keep_their_deny_entries() {
    // The kept peers don't fit beside the rest: the backup carries the deny entries alone,
    // which do.
    let w = World::new();
    let protocol = FlakyProtocol::new(0);
    let mut app = nearly_full(&w, &protocol, 2000, 1).await;
    let backup = app.backup_layered().await.unwrap();
    assert_eq!(
        backup.peers.denies(),
        [pubky_dispatch_core::enc::pubky_id(&sized_peer(0, 2))]
    );
    assert_eq!(
        backup.peers.left_out(),
        crate::app::ListsLeftOut::KeptAndReplies,
        "the backup carries more than the deny entries"
    );
    assert!(app.take_events().is_empty());
    assert_eq!(
        restored_left_out(&w, &protocol, &backup).await,
        Some(crate::app::ListsLeftOut::KeptAndReplies)
    );
}

/// What the restore of `backup` onto an empty store tells the host the backup left out.
async fn restored_left_out(
    w: &World,
    protocol: &Arc<FlakyProtocol>,
    backup: &crate::app::AppBackup,
) -> Option<crate::app::ListsLeftOut> {
    let mut restored = App::restore(
        w.env_on(Arc::new(crate::store::MemoryStore::new())),
        protocol.clone(),
        flaky_config(),
        backup,
    )
    .await
    .unwrap();
    restored
        .take_events()
        .into_iter()
        .find_map(|event| match event {
            AppEvent::ListsUnverified { left_out, .. } => Some(left_out),
            _ => None,
        })
}

#[tokio::test]
async fn test_backup_deny_entries_too_large_to_carry_are_left_out_last() {
    // Not even the deny entries fit: the backup carries no lists, and still goes through.
    let w = World::new();
    let protocol = FlakyProtocol::new(0);
    let mut app = nearly_full(&w, &protocol, 0, 2000).await;
    let backup = app.backup_layered().await.unwrap();
    assert!(backup.peers.is_empty());
    assert!(app.take_events().is_empty());
    assert_eq!(
        restored_left_out(&w, &protocol, &backup).await,
        Some(crate::app::ListsLeftOut::Everything)
    );
}

#[tokio::test]
async fn test_backup_layered_over_the_batch_size_is_refused_until_it_drains() {
    let w = World::new();
    let protocol = FlakyProtocol::new(0);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    // Three values, each within the value size, together over the batch size.
    let part = usize::try_from(MAX_BATCH_BYTES / 3).unwrap() + 1;
    for n in 0..3u8 {
        app.protocol_commit(
            "sample",
            &[LocalWrite::Put {
                key: vec![b'b', n],
                value: vec![n; part],
            }],
        )
        .await
        .unwrap();
    }
    let error = app.backup_layered().await.unwrap_err();
    assert!(
        matches!(&error, AppError::Store(StoreError::TooLarge { cap, .. }) if *cap == MAX_BATCH_BYTES),
        "{error:?}"
    );
    assert_eq!(
        app.take_events(),
        vec![AppEvent::BackupRefused {
            reason: BackupRefusal::TooLarge
        }]
    );
    // Once the state drains below it, the backup goes through.
    app.protocol_commit("sample", &[LocalWrite::Delete { key: vec![b'b', 0] }])
        .await
        .unwrap();
    app.backup_layered().await.unwrap();
    assert!(app.take_events().is_empty());
}

#[tokio::test]
async fn test_backup_with_a_layer_is_told_by_its_protocol_member() {
    let w = World::new();
    let protocol = JournalProtocol::new(Some(JOURNAL));
    let (mut app, _) = journaled(
        &w,
        &protocol,
        &Arc::new(MemoryStore::new()),
        b"at the backup",
    )
    .await;
    let version = |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).unwrap()["v"].clone();
    let bare = app.backup().await.unwrap().to_bytes().unwrap();
    let layered = app.backup_layered().await.unwrap().to_bytes().unwrap();
    // Both carry the schema's version; only the layered one holds a layer.
    assert_eq!(version(&bare), json!(crate::app::SCHEMA_VERSION));
    assert_eq!(version(&layered), json!(crate::app::SCHEMA_VERSION));
    let bare = AppBackup::from_bytes(&bare).unwrap();
    let layered = AppBackup::from_bytes(&layered).unwrap();
    assert!(bare.layers().unwrap().is_empty());
    assert_eq!(
        layered
            .layers()
            .unwrap()
            .into_iter()
            .map(|layer| layer.protocol)
            .collect::<Vec<_>>(),
        vec![JOURNAL.to_owned()]
    );
}

#[tokio::test]
async fn test_restore_layer_of_a_protocol_not_registered_is_refused() {
    let w = World::new();
    let protocol = JournalProtocol::new(Some(JOURNAL));
    // The app's own store, holding its state and journal: a refused restore leaves it as
    // it was.
    let store = Arc::new(MemoryStore::new());
    let (app, backup) = journaled(&w, &protocol, &store, b"at the backup").await;
    let before = snapshot(&store, &app.app_id());
    assert!(!before.is_empty());
    let fault = Arc::new(FaultStore::new(
        Arc::clone(&store) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    // A layer named for a protocol the restore doesn't register isn't any registered
    // protocol's: the restore is refused rather than drop it.
    let mut bytes: serde_json::Value = serde_json::from_slice(&backup.to_bytes().unwrap()).unwrap();
    bytes["layers"][0]["name"] = serde_json::Value::String("other".into());
    let foreign = AppBackup::from_bytes(&serde_json::to_vec(&bytes).unwrap()).unwrap();
    let error = restore_on(&w, protocol, fault.clone() as Arc<dyn StateStore>, &foreign)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, AppError::InvalidData(why) if why.contains("of no registered protocol")),
        "{error:?}"
    );
    assert_eq!(fault.commits(), 0);
    assert_eq!(snapshot(&store, &app.app_id()), before);
}

#[tokio::test]
async fn test_restore_without_a_layer_by_a_protocol_that_takes_none() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.protocol_commit(
        "sample",
        &[LocalWrite::Put {
            key: JOURNAL_KEY.to_vec(),
            value: b"not in the backup".to_vec(),
        }],
    )
    .await
    .unwrap();
    let backup = AppBackup::from_bytes(&app.backup().await.unwrap().to_bytes().unwrap()).unwrap();
    // The bytes of a backup without a layer carry no member for it.
    let text = String::from_utf8(backup.to_bytes().unwrap()).unwrap();
    assert!(!text.contains("\"layers\"") && !text.contains("\"beyond_cursor\""));
    let store = Arc::new(MemoryStore::new());
    let restored = restore_on(
        &w,
        w.protocol.clone(),
        Arc::clone(&store) as Arc<dyn StateStore>,
        &backup,
    )
    .await
    .unwrap();
    assert_eq!(
        restored.protocol_get("sample", JOURNAL_KEY).await.unwrap(),
        None
    );
}

// -------------------------------------------------------------------------------------
// A receive step reads the local writes of the read's earlier entries

/// The local key of [`CounterProtocol`]'s count.
const COUNT: &[u8] = b"count";

/// [`SampleProtocol`], whose receive step counts the notes in its local state, reading the
/// count and writing it plus one, with no operation, so only the cursor moves. A note whose
/// text is [`FLAKY`] fails while `fails` is above zero, after writing a count of 99 through
/// the context, which must never be seen.
struct CounterProtocol {
    sample: SampleProtocol,
    fails: Mutex<u32>,
}

fn count_of(value: Option<Vec<u8>>) -> u64 {
    value
        .and_then(|v| String::from_utf8(v).ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

impl Protocol for CounterProtocol {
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
        self.sample.check_body(message)
    }

    fn receive(&self, message: &ReceivedMessage, cx: &mut ReceiveContext<'_>) -> Outcome {
        let count = match cx.local_get(COUNT) {
            Ok(value) => count_of(value),
            Err(error) => {
                return match StoreFailure::try_from(error) {
                    Ok(failure) => Outcome::Retry(failure),
                    Err(error) => Outcome::Drop {
                        reason: error.to_string(),
                    },
                };
            }
        };
        let flaky = message.message.body.get("text").and_then(Value::as_str) == Some(FLAKY);
        let mut fails = self.fails.lock().unwrap();
        if flaky && *fails > 0 {
            *fails -= 1;
            cx.local(LocalWrite::Put {
                key: COUNT.to_vec(),
                value: b"99".to_vec(),
            })
            .unwrap();
            return Outcome::Retry(StoreError::Unavailable.into());
        }
        let scanned = cx.local_scan(COUNT).unwrap();
        assert_eq!(
            scanned
                .first()
                .map(|(_, v)| count_of(Some(v.clone())))
                .unwrap_or(0),
            count,
            "a scan reads what a get reads"
        );
        Outcome::Apply(Effect {
            ops: Vec::new(),
            local: vec![LocalWrite::Put {
                key: COUNT.to_vec(),
                value: (count + 1).to_string().into_bytes(),
            }],
        })
    }

    fn resend_needed(
        &self,
        needed: &ResendNeeded,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.sample.resend_needed(needed)
    }

    fn missed(&self, missed: &MissedEntries) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.sample.missed(missed)
    }
}

#[tokio::test]
async fn test_receive_context_reads_the_local_writes_of_earlier_entries_in_the_read() {
    let w = World::new();
    let protocol = Arc::new(CounterProtocol {
        sample: SampleProtocol::default(),
        fails: Mutex::new(1),
    });
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(w.env(), protocol.clone(), World::config(), request)
        .await
        .unwrap();
    w.note(app.app_id(), "one");
    w.note(app.app_id(), FLAKY);
    w.note(app.app_id(), "two");
    app.receive_known(None).await.unwrap();
    // Both notes counted in one read; the retried step's write stays unseen.
    assert_eq!(
        count_of(app.protocol_get("sample", COUNT).await.unwrap()),
        2
    );
    app.receive_known(None).await.unwrap();
    assert_eq!(
        count_of(app.protocol_get("sample", COUNT).await.unwrap()),
        3
    );
}

// -------------------------------------------------------------------------------------
// A backup is of committed state

/// The commit of the read below that commits its page, the first of the read: the test
/// checks that memory is ahead of the store after it fails.
const FAILING_COMMIT: u64 = 1;

#[tokio::test]
async fn test_backup_after_a_failed_commit_is_refused_until_the_store_is_read_again() {
    let w = World::new();
    let protocol = Arc::new(CounterProtocol {
        sample: SampleProtocol::default(),
        fails: Mutex::new(0),
    });
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(w.env(), protocol.clone(), World::config(), request)
        .await
        .unwrap();
    // A first read does what the join left due, so the next read's first commit is its
    // page's.
    app.receive_known(None).await.unwrap();
    let me = app.app_id();
    drop(app);
    // The page's commit fails: memory moves past the note, the store doesn't.
    let fault = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        StoreFault::FailBefore(FAILING_COMMIT),
    ));
    let mut app = App::load(
        w.env_on(fault as Arc<dyn StateStore>),
        protocol.clone(),
        World::config(),
        me,
    )
    .await
    .unwrap();
    let (seq, _) = w.note(me, "one");
    let error = app.receive_known(None).await.unwrap_err();
    assert_eq!(error, AppError::Store(StoreError::Unavailable));
    assert!(app.cursor().seq >= seq, "memory is ahead");
    assert_eq!(
        app.protocol_get("sample", COUNT).await.unwrap(),
        None,
        "the store isn't"
    );
    let error = app.backup().await.unwrap_err();
    assert!(
        matches!(error, AppError::Refused(crate::app::Refusal::NotNow(_))),
        "{error:?}"
    );
    // The next call reads the store again and processes the note; then it backs up.
    app.receive_known(None).await.unwrap();
    assert_eq!(
        count_of(app.protocol_get("sample", COUNT).await.unwrap()),
        1
    );
    let backup = app.backup().await.unwrap();
    let restored = App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        protocol,
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    assert!(restored.cursor().seq >= seq);
}

#[tokio::test]
async fn test_backup_layered_after_a_failed_commit_is_of_the_store_not_memory() {
    let w = World::new();
    let protocol = Arc::new(CounterProtocol {
        sample: SampleProtocol::default(),
        fails: Mutex::new(0),
    });
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(w.env(), protocol.clone(), World::config(), request)
        .await
        .unwrap();
    app.receive_known(None).await.unwrap();
    let me = app.app_id();
    drop(app);
    let fault = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        StoreFault::FailBefore(FAILING_COMMIT),
    ));
    let mut app = App::load(
        w.env_on(fault as Arc<dyn StateStore>),
        protocol.clone(),
        World::config(),
        me,
    )
    .await
    .unwrap();
    let (seq, _) = w.note(me, "one");
    app.receive_known(None).await.unwrap_err();
    assert!(app.cursor().seq >= seq, "memory is ahead");
    // The layered backup reads the store: its cursor is before the note, its layer
    // without it.
    let backup = app.backup_layered().await.unwrap();
    let backup = AppBackup::from_bytes(&backup.to_bytes().unwrap()).unwrap();
    let store = Arc::new(MemoryStore::new());
    let mut restored = App::restore(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        protocol,
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    assert!(restored.cursor().seq < seq);
    assert_eq!(restored.protocol_get("sample", COUNT).await.unwrap(), None);
    // So the restored app applies the note.
    restored.receive_known(None).await.unwrap();
    assert_eq!(
        count_of(restored.protocol_get("sample", COUNT).await.unwrap()),
        1
    );
}

/// What a restore must bring back of an app: its protocol's local state, its cursor, the
/// entries processed past a held one and stored locally, and the processed pairs.
type Restorable = (
    Vec<crate::store::KeyValue>,
    pubky_dispatch_core::ops::Position,
    std::collections::BTreeSet<u64>,
    Vec<u64>,
    Vec<(String, crate::app::state::Processed)>,
);

async fn restorable(app: &App) -> Restorable {
    let processed: Vec<(String, crate::app::state::Processed)> =
        app.reader().scan("proc/").await.unwrap();
    (
        app.protocol_scan("sample", b"").await.unwrap(),
        app.cursor(),
        app.state.seen.clone(),
        app.stored_seqs(),
        processed,
    )
}

#[tokio::test]
async fn test_backup_layered_right_after_a_read_restores_exactly_that_state() {
    let w = World::new();
    let protocol = FlakyProtocol::new(1);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    w.note(app.app_id(), "first");
    w.note(app.app_id(), FLAKY);
    w.note(app.app_id(), "past the held one");
    app.receive_known(None).await.unwrap();
    assert!(
        !app.state.seen.is_empty(),
        "a note processed past the held one"
    );
    let before = restorable(&app).await;
    let backup = layered(&mut app).await;
    let restored = App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        FlakyProtocol::new(0),
        flaky_config(),
        &backup,
    )
    .await
    .unwrap();
    assert_eq!(restorable(&restored).await, before);
}

/// Bob's note, its effect refused for good at the service: stored for good. Returns the
/// local ID it was stored under.
async fn stored_for_good(w: &World, app: &mut App, text: &str) -> u64 {
    let (seq, _) = w.note(app.app_id(), text);
    // The fault may meet another request first: the note is tried until it is stored.
    for _ in 0..3 {
        w.dispatch.fail_next(Fault::Error {
            path: "ops".into(),
            code: ErrorCode::PermissionMissing,
            current: serde_json::json!(null),
        });
        app.receive_known(None).await.unwrap();
        if let Some(id) = app.stored_id_at(seq) {
            return id;
        }
    }
    panic!("the note at seq {seq} wasn't stored");
}

#[tokio::test]
async fn test_restore_in_place_gives_out_no_stored_id_a_carried_duty_event_names() {
    let w = World::new();
    let protocol = FlakyProtocol::new(0);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let me = app.app_id();
    // A backup with no entry stored, then one stored for good after it, which duty events
    // name; a later note moves the cursor at the service past it.
    let backup = app.backup_layered().await.unwrap();
    let old_id = stored_for_good(&w, &mut app, "refused").await;
    w.note(me, "steady");
    app.receive_known(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    drop(app);
    // Restored in place from the older backup: the duty events are carried, and the entry
    // stored after the backup is read again and applies.
    let mut restored = App::restore(w.env(), protocol.clone(), flaky_config(), &backup)
        .await
        .unwrap();
    let carried: Vec<u64> = restored
        .take_events()
        .iter()
        .filter_map(|e| match e {
            AppEvent::Parked { stored_id, .. } | AppEvent::EffectRefused { stored_id, .. } => {
                Some(*stored_id)
            }
            _ => None,
        })
        .collect();
    assert!(carried.contains(&old_id), "{carried:?}");
    restored.receive_known(None).await.unwrap();
    // An entry stored for good now takes an ID no carried event names.
    let new_id = stored_for_good(&w, &mut restored, "refused again").await;
    assert!(new_id > old_id, "ID {new_id} given out again");
}

#[tokio::test]
async fn test_restore_of_a_current_backup_gives_out_no_id_of_an_entry_processed_before() {
    let w = World::new();
    let protocol = FlakyProtocol::new(0);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let first = stored_for_good(&w, &mut app, "refused").await;
    drop(app);
    // A later entry stored for the store's failure, then processed: the highest ID is gone.
    let flaky = FlakyProtocol::failing(1, StoreError::Corrupt, Mode::Plain);
    let mut app = load_flaky(&w, &flaky, app_keys("wallet").app_id_bytes()).await;
    let (later, _) = w.note(app.app_id(), FLAKY);
    app.receive_known(None).await.unwrap();
    let processed = app.stored_id_at(later).unwrap();
    assert!(processed > first);
    app.receive_known(None).await.unwrap();
    assert_eq!(app.stored_id_at(later), None);
    assert_eq!(app.stored_seqs().len(), 1);
    // A backup of that state, restored onto a new store: the next entry stored takes an
    // ID past the processed one's, which the host may have been handed.
    let backup = layered(&mut app).await;
    let mut restored = App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        protocol.clone(),
        flaky_config(),
        &backup,
    )
    .await
    .unwrap();
    restored.receive_known(None).await.unwrap();
    let new_id = stored_for_good(&w, &mut restored, "refused again").await;
    assert!(new_id > processed, "ID {new_id} given out again");
}

#[tokio::test]
async fn test_stored_id_counter_survives_a_reload_after_the_highest_is_processed() {
    let w = World::new();
    let flaky = FlakyProtocol::failing(1, StoreError::Corrupt, Mode::Plain);
    let mut app = join_flaky(&w, &flaky, "wallet").await;
    let (seq, _) = w.note(app.app_id(), FLAKY);
    app.receive_known(None).await.unwrap();
    let id = app.stored_id_at(seq).unwrap();
    app.receive_known(None).await.unwrap();
    assert!(app.stored_seqs().is_empty());
    drop(app);
    // Loaded again with no entry stored: the counter, not the entries, gives the next ID.
    let flaky = FlakyProtocol::failing(1, StoreError::Corrupt, Mode::Plain);
    let mut app = load_flaky(&w, &flaky, app_keys("wallet").app_id_bytes()).await;
    let (next, _) = w.note(app.app_id(), FLAKY);
    app.receive_known(None).await.unwrap();
    let next_id = app.stored_id_at(next).unwrap();
    assert!(next_id > id, "ID {next_id} given out again");
}

#[tokio::test]
async fn test_restore_in_place_of_an_older_backup_gives_out_no_id_the_store_gave_out() {
    let w = World::new();
    // The note stays at the Dispatch after the app's cursor passed it, to be read again.
    w.dispatch.keep_passed_entries();
    let flaky = FlakyProtocol::failing(1, StoreError::Corrupt, Mode::Plain);
    let mut app = join_flaky(&w, &flaky, "wallet").await;
    let backup = app.backup_layered().await.unwrap();
    // After the backup, an entry stored for the store's failure, then processed: no duty
    // event names it, and no entry is stored.
    let (seq, _) = w.note(app.app_id(), FLAKY);
    app.receive_known(None).await.unwrap();
    let id = app.stored_id_at(seq).unwrap();
    app.receive_known(None).await.unwrap();
    assert!(app.stored_seqs().is_empty());
    app.flush_cursor().await.unwrap();
    drop(app);
    // Restored in place from the older backup, the store still failing once: the note is
    // read again and stored again, under an ID the store's counter puts past the first.
    let flaky = FlakyProtocol::failing(1, StoreError::Corrupt, Mode::Plain);
    let mut restored = App::restore(w.env(), flaky.clone(), flaky_config(), &backup)
        .await
        .unwrap();
    restored.receive_known(None).await.unwrap();
    let again = restored.stored_id_at(seq).unwrap();
    assert!(again > id, "ID {again} given out again");
}

#[tokio::test]
async fn test_restore_in_place_over_an_unreadable_counter_gives_out_no_id_an_event_names() {
    let w = World::new();
    let protocol = FlakyProtocol::new(0);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let backup = app.backup_layered().await.unwrap();
    let old_id = stored_for_good(&w, &mut app, "refused").await;
    // The store's counter no longer reads, and the entry's record is gone: only the duty
    // events that name it are left of its ID.
    let mut tx = app.tx().unwrap();
    tx.put(crate::app::state::key::STORED_NEXT, &"unreadable")
        .unwrap();
    tx.delete(&crate::app::state::key::parked(old_id)).unwrap();
    app.commit(tx).await.unwrap();
    drop(app);
    let mut restored = App::restore(w.env(), protocol.clone(), flaky_config(), &backup)
        .await
        .unwrap();
    restored.receive_known(None).await.unwrap();
    let new_id = stored_for_good(&w, &mut restored, "refused again").await;
    assert!(new_id > old_id, "ID {new_id} given out again");
}

#[tokio::test]
async fn test_restore_in_place_over_an_unreadable_counter_gives_out_no_id_the_store_holds() {
    let w = World::new();
    let flaky = FlakyProtocol::failing(u32::MAX, StoreError::Corrupt, Mode::Plain);
    let mut app = join_flaky(&w, &flaky, "wallet").await;
    let backup = app.backup_layered().await.unwrap();
    // An entry stored for the store's failure, which no duty event names; then the
    // store's counter no longer reads.
    let (seq, _) = w.note(app.app_id(), FLAKY);
    app.receive_known(None).await.unwrap();
    let id = app.stored_id_at(seq).unwrap();
    let mut tx = app.tx().unwrap();
    tx.put(crate::app::state::key::STORED_NEXT, &"unreadable")
        .unwrap();
    app.commit(tx).await.unwrap();
    drop(app);
    // Restored in place from the older backup: the note is read again and stored again,
    // past the ID the store held.
    let mut restored = App::restore(w.env(), flaky.clone(), flaky_config(), &backup)
        .await
        .unwrap();
    restored.receive_known(None).await.unwrap();
    let again = restored.stored_id_at(seq).unwrap();
    assert!(again > id, "ID {again} given out again");
}

/// What [`retold`] counts: the `Parked` duty events naming `id` among `events`.
fn retold(events: &[AppEvent], id: u64) -> usize {
    events
        .iter()
        .filter(
            |e| matches!(e, AppEvent::Parked { id: Some(_), stored_id, .. } if *stored_id == id),
        )
        .count()
}

#[tokio::test]
async fn test_restore_tells_the_protocol_again_of_an_entry_forgotten_after_the_backup() {
    let w = World::new();
    let protocol = FlakyProtocol::new(0);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    // Stored for good by a refusal, the host told and done with the events; then a backup,
    // and the entry forgotten after it.
    let id = stored_for_good(&w, &mut app, "refused").await;
    let events = app.unacknowledged_events().await.unwrap();
    let last = events.iter().filter_map(AppEvent::id).next_back().unwrap();
    app.ack_events(last).await.unwrap();
    let backup = layered(&mut app).await;
    let entry = app
        .parked_entries()
        .await
        .unwrap()
        .into_iter()
        .find(|e| e.stored_id == id)
        .unwrap();
    assert_eq!(app.forget_parked(id, &entry.hash).await.unwrap(), 1);
    drop(app);
    // Restored onto a new store: the entry is back, and the protocol is told of it again.
    let mut restored = App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        protocol.clone(),
        flaky_config(),
        &backup,
    )
    .await
    .unwrap();
    assert!(restored.stored_id_at(entry.seq).is_some());
    let events = restored.unacknowledged_events().await.unwrap();
    assert_eq!(retold(&events, id), 1, "{events:?}");
    // Once only: a read and a reload don't tell it again.
    restored.receive_known(None).await.unwrap();
    let events = restored.unacknowledged_events().await.unwrap();
    assert_eq!(retold(&events, id), 1);
}

/// A store that counts, for each commit, the duty events it keeps.
struct DutyCounting {
    inner: Arc<MemoryStore>,
    kept: Mutex<Vec<usize>>,
}

impl StateStore for DutyCounting {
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
        let kept = batch
            .writes()
            .iter()
            .filter(|write| {
                matches!(write, crate::store::Write::Put { key, .. } if key.starts_with(b"duty/"))
            })
            .count();
        self.kept.lock().unwrap().push(kept);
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
        let kept = batch
            .writes()
            .iter()
            .filter(|write| {
                matches!(write, crate::store::Write::Put { key, .. } if key.starts_with(b"duty/"))
            })
            .count();
        self.kept.lock().unwrap().push(kept);
        self.inner.commit_if(ns, owner, batch)
    }
}

#[tokio::test]
async fn test_restore_tells_the_protocol_again_in_steps() {
    let w = World::new();
    let protocol = FlakyProtocol::new(0);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    // 151 entries stored for good, as a store may hold, and backed up.
    let first = stored_for_good(&w, &mut app, "refused").await;
    let model = app.state.parked.get(&first).cloned().unwrap();
    let mut ids = vec![first];
    for chunk in 0..3u64 {
        let mut tx = app.tx().unwrap();
        for n in 0..50u64 {
            let id = app.state.next_stored_id;
            app.state.next_stored_id += 1;
            let stored = crate::app::state::ParkedEntry {
                seq: 1_000 + chunk * 50 + n,
                ..model.clone()
            };
            tx.put(&crate::app::state::key::parked(id), &stored)
                .unwrap();
            app.state.parked.insert(id, stored);
            ids.push(id);
        }
        tx.put(
            crate::app::state::key::STORED_NEXT,
            &app.state.next_stored_id,
        )
        .unwrap();
        app.commit(tx).await.unwrap();
    }
    let backup = layered(&mut app).await;
    drop(app);
    let counting = Arc::new(DutyCounting {
        inner: Arc::new(MemoryStore::new()),
        kept: Mutex::new(Vec::new()),
    });
    let mut restored = App::restore(
        w.env_on(Arc::clone(&counting) as Arc<dyn StateStore>),
        protocol.clone(),
        flaky_config(),
        &backup,
    )
    .await
    .unwrap();
    // Every entry told once, in commits after the restore's, at most 64 each. The
    // restore's own commit keeps only the duty events the backup carried.
    let kept = counting.kept.lock().unwrap().clone();
    assert_eq!(kept[0], backup.duties.len(), "{kept:?}");
    assert!(kept.iter().all(|n| *n <= 64), "{kept:?}");
    assert!(kept.iter().filter(|n| **n > 0).count() >= 3, "{kept:?}");
    let events = restored.unacknowledged_events().await.unwrap();
    assert!(ids.iter().all(|id| retold(&events, *id) == 1), "{events:?}");
}

#[tokio::test]
async fn test_restore_in_place_carrying_a_parked_event_tells_the_protocol_once() {
    let w = World::new();
    let protocol = FlakyProtocol::new(0);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    // Stored for good, its duty events not acknowledged; a backup holding it.
    let id = stored_for_good(&w, &mut app, "refused").await;
    let backup = layered(&mut app).await;
    assert_eq!(retold(&app.kept_duties().await.unwrap(), id), 1);
    drop(app);
    // Restored in place: the `Parked` event is carried, so the entry isn't told again.
    let mut restored = App::restore(w.env(), protocol.clone(), flaky_config(), &backup)
        .await
        .unwrap();
    assert!(restored.state.parked.contains_key(&id));
    restored.receive_known(None).await.unwrap();
    let events = restored.unacknowledged_events().await.unwrap();
    assert_eq!(retold(&events, id), 1, "{events:?}");
}

/// [`SampleProtocol`] whose restore step checks the certificate the restore installs, as
/// a protocol with stricter rules than the Dispatch's does: it takes only one that holds
/// `required`, and records each certificate it was given.
struct CertCheckProtocol {
    sample: SampleProtocol,
    name: Option<String>,
    required: Mutex<Option<String>>,
    given: Mutex<Vec<AppCert>>,
}

impl CertCheckProtocol {
    fn new(name: Option<&str>, required: Option<&str>) -> Arc<Self> {
        Arc::new(Self {
            sample: SampleProtocol::default(),
            name: name.map(str::to_owned),
            required: Mutex::new(required.map(str::to_owned)),
            given: Mutex::new(Vec::new()),
        })
    }

    fn given(&self) -> Vec<AppCert> {
        self.given.lock().unwrap().clone()
    }
}

impl Protocol for CertCheckProtocol {
    fn name(&self) -> String {
        self.name.clone().unwrap_or_else(|| "sample".into())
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
        self.sample.check_body(message)
    }

    fn resend_needed(
        &self,
        needed: &ResendNeeded,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.sample.resend_needed(needed)
    }

    fn missed(&self, missed: &MissedEntries) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.sample.missed(missed)
    }

    fn restore_layer(
        &self,
        layer: Option<&ProtocolLayer>,
        restoring: &RestoreContext<'_>,
    ) -> Result<Vec<LocalWrite>, String> {
        let cert = restoring.cert();
        self.given.lock().unwrap().push(cert.clone());
        if let Some(required) = self.required.lock().unwrap().as_deref()
            && !cert.holds_scope(required)
        {
            return Err(format!("sample: the certificate doesn't hold {required}"));
        }
        let Some(layer) = layer else {
            return Ok(Vec::new());
        };
        let state = crate::app::decode_local_state(&layer.data)
            .ok_or_else(|| String::from("sample: the layer doesn't read"))?;
        Ok(state
            .into_iter()
            .map(|(key, value)| LocalWrite::Put { key, value })
            .collect())
    }
}

/// An app of `protocol` on `store`, with a value in its local state.
async fn cert_checked(
    w: &World,
    protocol: &Arc<CertCheckProtocol>,
    store: &Arc<MemoryStore>,
) -> App {
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(
        w.env_on(Arc::clone(store) as Arc<dyn StateStore>),
        protocol.clone(),
        World::config(),
        request,
    )
    .await
    .unwrap();
    app.protocol_commit(
        "sample",
        &[LocalWrite::Put {
            key: b"note".to_vec(),
            value: b"kept".to_vec(),
        }],
    )
    .await
    .unwrap();
    app
}

/// `backup` restored on `store` by a protocol that requires a scope the certificate
/// doesn't hold: refused before any commit, the store as it was, and the protocol given the
/// backup's certificate.
async fn refused_on_its_cert(
    w: &World,
    name: Option<&str>,
    store: &Arc<MemoryStore>,
    backup: &AppBackup,
    cert: &AppCert,
) {
    let app_id = cert.app_id();
    let before = snapshot(store, &app_id);
    let fault = Arc::new(FaultStore::new(
        Arc::clone(store) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    let strict = CertCheckProtocol::new(name, Some("sample-b"));
    let error = restore_on(
        w,
        strict.clone(),
        fault.clone() as Arc<dyn StateStore>,
        backup,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&error, AppError::InvalidData(why) if why.contains("doesn't hold sample-b")),
        "{error:?}"
    );
    assert_eq!(fault.commits(), 0);
    assert_eq!(snapshot(store, &app_id), before);
    assert_eq!(strict.given(), vec![cert.clone()]);
}

#[tokio::test]
async fn test_restore_refused_on_its_cert_from_a_plain_backup_writes_nothing() {
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = cert_checked(&w, &CertCheckProtocol::new(None, None), &store).await;
    let backup = AppBackup::from_bytes(&app.backup().await.unwrap().to_bytes().unwrap()).unwrap();
    let cert = app.cert().clone();
    refused_on_its_cert(&w, None, &Arc::new(MemoryStore::new()), &backup, &cert).await;
    // The same protocol, taking the certificate, restores it.
    let taking = CertCheckProtocol::new(None, Some("sample-a"));
    let empty = Arc::new(MemoryStore::new());
    restore_on(&w, taking.clone(), empty as Arc<dyn StateStore>, &backup)
        .await
        .unwrap();
    assert_eq!(taking.given(), vec![cert]);
}

#[tokio::test]
async fn test_restore_refused_on_its_cert_from_a_layered_backup_writes_nothing() {
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let protocol = CertCheckProtocol::new(Some(JOURNAL), None);
    let mut app = cert_checked(&w, &protocol, &store).await;
    let backup = layered(&mut app).await;
    let cert = app.cert().clone();
    refused_on_its_cert(
        &w,
        Some(JOURNAL),
        &Arc::new(MemoryStore::new()),
        &backup,
        &cert,
    )
    .await;
}

#[tokio::test]
async fn test_restore_in_place_refused_on_its_cert_leaves_the_store_untouched() {
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let protocol = CertCheckProtocol::new(Some(JOURNAL), None);
    let mut app = cert_checked(&w, &protocol, &store).await;
    let backup = layered(&mut app).await;
    let cert = app.cert().clone();
    drop(app);
    assert!(!snapshot(&store, &cert.app_id()).is_empty());
    refused_on_its_cert(&w, Some(JOURNAL), &store, &backup, &cert).await;
}

#[tokio::test]
async fn test_backup_layered_check_gives_the_current_cert_and_a_refusal_refuses_it() {
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let protocol = CertCheckProtocol::new(Some(JOURNAL), None);
    let mut app = cert_checked(&w, &protocol, &store).await;
    // The check before the backup is handed over is given the app's own certificate.
    app.backup_layered().await.unwrap();
    assert_eq!(protocol.given(), vec![app.cert().clone()]);
    // One the protocol wouldn't restore with refuses the backup, writing nothing.
    *protocol.required.lock().unwrap() = Some("sample-b".into());
    let before = snapshot(&store, &app.app_id());
    let error = app.backup_layered().await.unwrap_err();
    assert!(
        matches!(&error, AppError::InvalidData(why) if why.contains("doesn't hold sample-b")),
        "{error:?}"
    );
    assert_eq!(snapshot(&store, &app.app_id()), before);
}

#[tokio::test]
async fn test_restore_in_place_refused_for_what_it_carries_says_so_and_writes_nothing() {
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let protocol = CertCheckProtocol::new(Some(JOURNAL), None);
    let mut app = cert_checked(&w, &protocol, &store).await;
    let backup = layered(&mut app).await;
    // Three duty events not acknowledged, each of 12 MiB: the backup fits one commit, but
    // not with them beside it.
    let carried_before = app.kept_duties().await.unwrap().len() as u64;
    for _ in 0..3 {
        let mut tx = app.tx().unwrap();
        app.keep_duty(
            &mut tx,
            crate::app::events::Duty::EffectRefused {
                seq: 1,
                stored_id: 1,
                sender: w.bob.public(),
                msg_id: "m".repeat(12 << 20),
                kind: "sample.note".into(),
                code: None,
            },
        )
        .unwrap();
        app.commit(tx).await.unwrap();
    }
    // A new backup would carry them, too large for the restore's one commit on a new
    // device: it is refused, naming them. The earlier one still fits on its own.
    assert!(matches!(
        app.backup_layered().await,
        Err(AppError::Refused(
            crate::app::Refusal::DutiesTooLarge { .. }
        ))
    ));
    let app_id = app.app_id();
    drop(app);
    let before = snapshot(&store, &app_id);
    let fault = Arc::new(FaultStore::new(
        Arc::clone(&store) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    let error = restore_on(
        &w,
        protocol.clone(),
        fault.clone() as Arc<dyn StateStore>,
        &backup,
    )
    .await
    .unwrap_err();
    assert_eq!(
        error,
        AppError::Refused(crate::app::Refusal::CarriedTooLarge {
            duty_events: carried_before + 3,
            owed_calls: 0,
        })
    );
    assert_eq!(fault.commits(), 0);
    assert_eq!(snapshot(&store, &app_id), before);
    // Onto an empty store, which carries nothing, the same backup restores.
    restore_on(
        &w,
        protocol.clone(),
        Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
        &backup,
    )
    .await
    .unwrap();
}

/// A duty event of `len` bytes of message ID, carried by a backup.
fn padding_duty(w: &World, len: usize) -> crate::app::events::Duty {
    crate::app::events::Duty::EffectRefused {
        seq: 1,
        stored_id: 1,
        sender: w.bob.public(),
        msg_id: "m".repeat(len),
        kind: "sample.note".into(),
        code: None,
    }
}

/// An app whose store holds, unacknowledged, duty events that bring its backup to within
/// `slack` bytes of what a restore's one commit takes on an empty store; with `owed`, it
/// also owes its protocol a call, and it holds `holds` recipients, which its backups carry.
async fn app_at_the_size_edge(
    w: &World,
    protocol: &Arc<CertCheckProtocol>,
    store: &Arc<MemoryStore>,
    slack: usize,
    owed: bool,
    holds: u8,
) -> App {
    let mut app = cert_checked(w, protocol, store).await;
    for n in 1..=holds {
        app.hold_queued(&[n; 32]).await.unwrap();
    }
    if owed {
        let cursor = app.cursor();
        let call = crate::app::feed::Owed {
            to: app.protocols.names(),
            call: crate::app::protocol::MissedEntries {
                read_at_ms: 1,
                seq: cursor.seq,
                entries: 2,
                accepted_from_ms: 1,
                accepted_until_ms: 2,
            }
            .into(),
        };
        let mut tx = app.tx().unwrap();
        tx.put(&call.call.stored_at(cursor.generation, cursor.seq), &call)
            .unwrap();
        app.commit(tx).await.unwrap();
    }
    // Two of 12 MiB, distinct, then the third sized to the edge.
    let fixed: usize = 12 << 20;
    for n in 0..2 {
        let mut tx = app.tx().unwrap();
        app.keep_duty(&mut tx, padding_duty(w, fixed - n)).unwrap();
        app.commit(tx).await.unwrap();
    }
    let base = layered(&mut app).await;
    let owners = base.duties[0].to.clone();
    let third = |len: usize| {
        let mut backup = base.clone();
        backup.duties.push(crate::app::events::KeptDuty {
            to: owners.clone(),
            duty: padding_duty(w, len),
        });
        backup
    };
    let set = crate::app::ProtocolSet::from(protocol.clone() as Arc<dyn Protocol>);
    // The longest third duty event the backup restores with onto an empty store: what the
    // restore's one commit leaves of a batch with an empty one, a byte of it for each byte.
    let built = Box::pin(App::restore_commit(
        w.env_on(Arc::new(MemoryStore::new())),
        set,
        World::config(),
        &third(0),
        crate::app::LayerCheck::Full,
    ))
    .await
    .unwrap();
    let crate::app::Restorable::Ready(_, tx, ..) = built else {
        panic!("the rest doesn't fit")
    };
    let fits = usize::try_from(MAX_BATCH_BYTES - tx.size()).unwrap();
    // The edge itself, by the restore: this length fits, one byte more doesn't.
    let restore = async |len| {
        let store = Arc::new(MemoryStore::new());
        restore_on(w, protocol.clone(), store, &third(len)).await
    };
    restore(fits).await.unwrap();
    let over = restore(fits + 1).await.map(|_| ());
    assert!(
        matches!(over, Err(AppError::Store(StoreError::TooLarge { .. }))),
        "{over:?}"
    );
    let mut tx = app.tx().unwrap();
    app.keep_duty(&mut tx, padding_duty(w, fits - slack))
        .unwrap();
    app.commit(tx).await.unwrap();
    app
}

/// Both backup forms are refused for the duty events they carry, and the app's state is
/// left as it was.
async fn both_backups_refused_for_their_duties(app: &mut App, store: &Arc<MemoryStore>) {
    let before = snapshot(store, &app.app_id());
    for layered in [false, true] {
        let refused = if layered {
            app.backup_layered().await
        } else {
            app.backup().await
        };
        assert!(
            matches!(
                refused,
                Err(AppError::Refused(
                    crate::app::Refusal::DutiesTooLarge { .. }
                ))
            ),
            "layered {layered}: {:?}",
            refused.map(|_| ())
        );
    }
    assert_eq!(snapshot(store, &app.app_id()), before);
}

#[tokio::test]
async fn test_backup_check_counts_a_duty_the_store_also_holds_as_the_backups_own() {
    // The check builds the restore onto an empty store: a duty event the live store also
    // holds is the backup's own there, and one that takes the backup past the restore's one
    // commit refuses it, though a restore in place would count it as carried (Dispatch spec
    // 12.4).
    Box::pin(async {
        let w = World::new();
        let store = Arc::new(MemoryStore::new());
        let protocol = CertCheckProtocol::new(Some(JOURNAL), None);
        let mut app = app_at_the_size_edge(&w, &protocol, &store, 64, false, 0).await;
        let fits = layered(&mut app).await;
        restore_on(
            &w,
            protocol.clone(),
            Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
            &fits,
        )
        .await
        .unwrap();
        let mut tx = app.tx().unwrap();
        app.keep_duty(&mut tx, padding_duty(&w, 256)).unwrap();
        app.commit(tx).await.unwrap();
        both_backups_refused_for_their_duties(&mut app, &store).await;
    })
    .await;
}

#[tokio::test]
async fn test_backup_check_passes_a_backup_that_fits_beside_nothing_of_the_store() {
    // The store holds duty events a backup never carries, which take a build in place past
    // the one commit: both backup forms still pass, since the check builds onto an empty
    // store, and the backup restores there (Dispatch spec 12.4).
    Box::pin(async {
        let w = World::new();
        let store = Arc::new(MemoryStore::new());
        let protocol = CertCheckProtocol::new(Some(JOURNAL), None);
        let mut app = app_at_the_size_edge(&w, &protocol, &store, 64, false, 0).await;
        for generation in 1..=16 {
            let mut tx = app.tx().unwrap();
            app.keep_duty(
                &mut tx,
                crate::app::events::Duty::RecoveryNoticeCleared { generation },
            )
            .unwrap();
            app.commit(tx).await.unwrap();
        }
        app.backup().await.unwrap();
        let backup = layered(&mut app).await;
        restore_on(
            &w,
            protocol.clone(),
            Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
            &backup,
        )
        .await
        .unwrap();
    })
    .await;
}

#[tokio::test]
async fn test_backup_check_counts_times_at_their_longest() {
    // On a device whose clock reads 2001, a backup at the size edge as that clock writes its
    // times: a device whose clock reads later writes them in more digits, so the check, which
    // counts the longest times a clock can say, refuses it (Dispatch spec 12.4).
    Box::pin(async {
        let w = World::new();
        w.clock.set_ms(999_999_999_999);
        let store = Arc::new(MemoryStore::new());
        let protocol = CertCheckProtocol::new(Some(JOURNAL), None);
        let mut app = app_at_the_size_edge(&w, &protocol, &store, 0, false, 0).await;
        // The edge is a layered backup's.
        let refused = app.backup_layered().await;
        assert!(
            matches!(
                refused,
                Err(AppError::Refused(
                    crate::app::Refusal::DutiesTooLarge { .. }
                ))
            ),
            "{:?}",
            refused.map(|_| ())
        );
    })
    .await;
}

#[tokio::test]
async fn test_restore_in_place_counts_none_of_the_backups_duties_wherever_it_overflows() {
    // The store acknowledged the backup's large duty events and holds its two small ones,
    // and a refused certificate the restore writes first takes it past the one commit while
    // the large ones are written: the two small ones are still the backup's own, not ones
    // the store adds (Dispatch spec 12.4).
    Box::pin(async {
        let w = World::new();
        let store = Arc::new(MemoryStore::new());
        let protocol = CertCheckProtocol::new(Some(JOURNAL), None);
        let mut app = app_at_the_size_edge(&w, &protocol, &store, 1024, false, 0).await;
        let large = app
            .unacknowledged_events_for(JOURNAL)
            .await
            .unwrap()
            .iter()
            .filter_map(AppEvent::id)
            .next_back()
            .unwrap();
        for n in 0..2 {
            let mut tx = app.tx().unwrap();
            app.keep_duty(&mut tx, padding_duty(&w, 8 + n)).unwrap();
            app.commit(tx).await.unwrap();
        }
        let backup = layered(&mut app).await;
        app.ack_events_for(JOURNAL, large).await.unwrap();
        let kept = app.kept_duties().await.unwrap().len() as u64;
        let mut tx = app.tx().unwrap();
        tx.put(crate::app::state::key::CERT_REFUSED, &"r".repeat(1 << 20))
            .unwrap();
        app.commit(tx).await.unwrap();
        let app_id = app.app_id();
        drop(app);
        let before = snapshot(&store, &app_id);
        let error = restore_on(
            &w,
            protocol.clone(),
            Arc::clone(&store) as Arc<dyn StateStore>,
            &backup,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            AppError::Refused(crate::app::Refusal::CarriedTooLarge {
                duty_events: kept - 2,
                owed_calls: 0,
            })
        );
        assert_eq!(snapshot(&store, &app_id), before);
    })
    .await;
}

/// An app near the size edge, with recipient holds or an owed call it backs up, restored in
/// place over a store that holds nothing else: the backup's values are written once.
async fn restored_in_place_unchanged(slack: usize, holds: u8, owed: bool) {
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let protocol = CertCheckProtocol::new(Some(JOURNAL), None);
    let mut app = app_at_the_size_edge(&w, &protocol, &store, slack, owed, holds).await;
    let backup = layered(&mut app).await;
    assert_eq!(backup.held_counterparties.len(), usize::from(holds));
    assert_eq!(backup.owed.len(), usize::from(owed));
    drop(app);
    let restored = restore_on(
        &w,
        protocol.clone(),
        Arc::clone(&store) as Arc<dyn StateStore>,
        &backup,
    )
    .await
    .unwrap();
    // Both are still held and owed, once.
    let reader = restored.reader();
    let held = reader
        .scan_raw(crate::app::send::HOLD_PREFIX)
        .await
        .unwrap();
    assert_eq!(held.len(), usize::from(holds));
    let owes = reader
        .scan_raw(crate::app::state::key::OWED_PREFIX)
        .await
        .unwrap();
    assert_eq!(owes.len(), usize::from(owed));
}

#[tokio::test]
async fn test_restore_in_place_writes_the_backups_recipient_holds_once() {
    // The holds the store and the backup both keep are written once, so the backup restores
    // in place over the store it came from (Dispatch spec 12.4).
    Box::pin(restored_in_place_unchanged(20, 3, false)).await;
}

#[tokio::test]
async fn test_restore_in_place_writes_the_backups_owed_call_once() {
    // The missed-entries call the store and the backup both owe is written once (Dispatch spec
    // 12.4).
    Box::pin(restored_in_place_unchanged(20, 0, true)).await;
}

#[tokio::test]
async fn test_restore_in_place_counts_no_call_it_owes_no_more_wherever_it_overflows() {
    // The store owes a missed-entries call at the backup's cursor, which the backup's layer
    // has seen, so the restore doesn't owe it again; a refused certificate the restore writes
    // first takes it past the one commit before it reaches the calls: that call isn't one
    // the store adds (Dispatch spec 8.3, 12.4).
    Box::pin(async {
        let w = World::new();
        let store = Arc::new(MemoryStore::new());
        let protocol = CertCheckProtocol::new(Some(JOURNAL), None);
        let mut app = app_at_the_size_edge(&w, &protocol, &store, 1024, false, 0).await;
        let backup = layered(&mut app).await;
        let own = backup.duties.len() as u64;
        let kept = app.kept_duties().await.unwrap().len() as u64;
        let cursor = app.cursor();
        let call = crate::app::feed::Owed {
            to: app.protocols.names(),
            call: crate::app::protocol::MissedEntries {
                read_at_ms: 1,
                seq: cursor.seq,
                entries: 2,
                accepted_from_ms: 1,
                accepted_until_ms: 2,
            }
            .into(),
        };
        let mut tx = app.tx().unwrap();
        tx.put(&call.call.stored_at(cursor.generation, cursor.seq), &call)
            .unwrap();
        tx.put(crate::app::state::key::CERT_REFUSED, &"r".repeat(1 << 20))
            .unwrap();
        app.commit(tx).await.unwrap();
        let app_id = app.app_id();
        drop(app);
        let error = restore_on(
            &w,
            protocol.clone(),
            Arc::clone(&store) as Arc<dyn StateStore>,
            &backup,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            AppError::Refused(crate::app::Refusal::CarriedTooLarge {
                duty_events: kept - own,
                owed_calls: 0,
            })
        );
        let _ = app_id;
    })
    .await;
}

#[tokio::test]
async fn test_restore_onto_an_empty_store_counts_the_backups_held_gap_as_its_own() {
    // The gap a backup records as handed is its own: onto an empty store, one that takes
    // the restore past its one commit is the backup's size refusal, never what a restore in
    // place carries (Dispatch spec 12.4).
    Box::pin(async {
        let w = World::new();
        let store = Arc::new(MemoryStore::new());
        let protocol = CertCheckProtocol::new(Some(JOURNAL), None);
        let mut app = app_at_the_size_edge(&w, &protocol, &store, 20, false, 0).await;
        let mut backup = layered(&mut app).await;
        let onto_empty = |backup: AppBackup| {
            let protocol = protocol.clone();
            let w = &w;
            async move {
                restore_on(
                    w,
                    protocol,
                    Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
                    &backup,
                )
                .await
                .map(|_| ())
            }
        };
        onto_empty(backup.clone()).await.unwrap();
        backup.beyond_cursor.as_mut().unwrap().held_gap = Some((0, u64::MAX));
        let error = onto_empty(backup).await.unwrap_err();
        assert!(
            matches!(error, AppError::Store(StoreError::TooLarge { .. })),
            "{error:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn test_restore_in_place_refused_for_the_stores_own_state_says_it_carries_it() {
    // A backup that fits on its own, restored in place over a store whose recipient holds
    // take it past the one commit: the refusal says what the store holds beside the backup is
    // what doesn't fit, whatever the order of the writes, and the backup restores onto an
    // empty store (Dispatch spec 12.4).
    Box::pin(async {
        let w = World::new();
        let store = Arc::new(MemoryStore::new());
        let protocol = CertCheckProtocol::new(Some(JOURNAL), None);
        let mut app = app_at_the_size_edge(&w, &protocol, &store, 64, true, 0).await;
        let backup = layered(&mut app).await;
        for n in 1..=8u8 {
            app.hold_queued(&[n; 32]).await.unwrap();
        }
        // The backup carries the duty events that bring it to the edge: the store adds only
        // those a backup never carries.
        let kept = app.kept_duties().await.unwrap().len() as u64;
        let own = backup.duties.len() as u64;
        assert!(own >= 3);
        // And the call it owes, which the store owes too, is the backup's own as well.
        assert_eq!(backup.owed.len(), 1);
        let app_id = app.app_id();
        drop(app);
        let before = snapshot(&store, &app_id);
        let error = restore_on(
            &w,
            protocol.clone(),
            Arc::clone(&store) as Arc<dyn StateStore>,
            &backup,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            AppError::Refused(crate::app::Refusal::CarriedTooLarge {
                duty_events: kept - own,
                owed_calls: 0,
            })
        );
        assert_eq!(snapshot(&store, &app_id), before);
        restore_on(
            &w,
            protocol.clone(),
            Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
            &backup,
        )
        .await
        .unwrap();
    })
    .await;
}

#[tokio::test]
async fn test_restore_in_place_refused_when_newly_held_messages_overflow_the_commit() {
    // A backup that fits on its own, restored in place over a store that queued messages after
    // the backup: the newly written restore holds (`outrheld/`) and `MessagesHeldAtRestore`
    // duty event naming their `msg_id`s push the commit past its size limit, refusing with
    // `CarriedTooLarge` and leaving the store untouched (Dispatch spec 12.4).
    Box::pin(async {
        let w = World::new();
        let store = Arc::new(MemoryStore::new());
        let protocol = CertCheckProtocol::new(Some(JOURNAL), None);
        let mut app = app_at_the_size_edge(&w, &protocol, &store, 64, false, 0).await;
        let backup = layered(&mut app).await;
        // In place the wipe is smaller by the deletes of what it keeps, some 60 bytes each.
        for _ in 0..4 {
            app.queue(crate::app::OutgoingMessage::new(
                [9; 32],
                "sample.note",
                serde_json::Map::new(),
            ))
            .await
            .unwrap();
        }
        let app_id = app.app_id();
        drop(app);
        let before = snapshot(&store, &app_id);
        let error = restore_on(
            &w,
            protocol.clone(),
            Arc::clone(&store) as Arc<dyn StateStore>,
            &backup,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                error,
                AppError::Refused(crate::app::Refusal::CarriedTooLarge { .. })
            ),
            "{error:?}"
        );
        assert_eq!(snapshot(&store, &app_id), before);
        restore_on(
            &w,
            protocol.clone(),
            Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
            &backup,
        )
        .await
        .unwrap();
    })
    .await;
}

#[tokio::test]
async fn test_restore_in_place_keeps_the_gap_a_carried_call_holds() {
    // A gap the store still owes its protocol, past the backup's cursor, is carried by a
    // restore in place: the gap it holds is recorded as handed, past what the backup holds
    // (Dispatch spec 8.3).
    Box::pin(async {
        let w = World::new();
        let store = Arc::new(MemoryStore::new());
        let protocol = CertCheckProtocol::new(Some(JOURNAL), None);
        let mut app = cert_checked(&w, &protocol, &store).await;
        let backup = app.backup().await.unwrap();
        let cursor = app.cursor();
        assert!(cursor.generation > 0);
        let held = cursor.seq + 5;
        let owed = crate::app::feed::Owed {
            to: app.protocols.names(),
            call: crate::app::protocol::MissedEntries {
                read_at_ms: 1,
                seq: held,
                entries: 0,
                accepted_from_ms: 1,
                accepted_until_ms: u64::MAX,
            }
            .into(),
        };
        let mut tx = app.tx().unwrap();
        tx.put(
            &owed.call.stored_at(cursor.generation, cursor.seq + 1),
            &owed,
        )
        .unwrap();
        app.commit(tx).await.unwrap();
        drop(app);
        let restored = restore_on(
            &w,
            protocol.clone(),
            Arc::clone(&store) as Arc<dyn StateStore>,
            &backup,
        )
        .await
        .unwrap();
        assert_eq!(
            restored
                .reader()
                .get::<(u64, u64)>(crate::app::held_cursor::GAP_HANDED)
                .await
                .unwrap(),
            Some((0, held))
        );
    })
    .await;
}

#[tokio::test]
async fn test_restore_of_a_backup_whose_app_record_carries_another_cert_writes_nothing() {
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let protocol = CertCheckProtocol::new(Some(JOURNAL), None);
    let mut app = cert_checked(&w, &protocol, &store).await;
    let backup = layered(&mut app).await;
    let cert = app.cert().clone();
    // The app record swapped for one carrying another certificate of the same app and keys,
    // with a scope the backup's doesn't hold, signed by the app's own key.
    let keys = app_keys("wallet");
    let other = crate::testing::issue_cert(
        &w.alice,
        &keys,
        &crate::testing::AppSpec::new(&["sample-a", "sample-b"]),
        w.clock.now_ms(),
    )
    .unwrap();
    assert_ne!(other.hash(), cert.hash());
    let record = pubky_dispatch_core::records::AppRecord::sign(
        &keys,
        pubky_dispatch_core::records::AppRecordBody::new(&other, vec![], w.clock.now_ms()),
    )
    .unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&backup.to_bytes().unwrap()).unwrap();
    value["record"] = serde_json::to_value(record.signed()).unwrap();
    let swapped = AppBackup::from_bytes(&serde_json::to_vec(&value).unwrap()).unwrap();
    // Refused in place and onto an empty store, before any commit and before the protocol
    // is asked, which would have taken the backup's certificate.
    let empty = Arc::new(MemoryStore::new());
    for target in [&store, &empty] {
        let before = snapshot(target, &cert.app_id());
        let fault = Arc::new(FaultStore::new(
            Arc::clone(target) as Arc<dyn StateStore>,
            StoreFault::None,
        ));
        let checking = CertCheckProtocol::new(Some(JOURNAL), Some("sample-a"));
        let error = restore_on(
            &w,
            checking.clone(),
            fault.clone() as Arc<dyn StateStore>,
            &swapped,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&error, AppError::InvalidData(why) if why.contains("another certificate")),
            "{error:?}"
        );
        assert_eq!(fault.commits(), 0);
        assert_eq!(snapshot(target, &cert.app_id()), before);
        assert!(checking.given().is_empty());
    }
    // The backup as taken restores.
    restore_on(
        &w,
        protocol.clone(),
        Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
        &backup,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn test_restore_past_31_days_of_a_kept_effect_past_a_held_entry_hands_only_the_held() {
    // A note is held (its step can't finish), the note after it is applied past it and its
    // answer lost: a kept effect past a held entry (`past_held`). Restored past 31 days,
    // only the held note is handed over; the kept one is passed, not applied again.
    let w = World::new();
    let protocol = FlakyProtocol::new(u32::MAX);
    let mut app = join_flaky(&w, &protocol, "wallet").await;
    let (held, held_message) = w.note(app.app_id(), FLAKY);
    let (past, _) = w.note(app.app_id(), "steady");
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive_known(None).await.is_err());
    assert!(app.cursor().seq < held, "held");
    assert!(
        app.state
            .pending_effect
            .as_ref()
            .is_some_and(|p| p.seq == past && p.past_held && p.stored.is_none())
    );
    assert_eq!(w.effects(), 1);
    let backup = layered(&mut app).await;
    drop(app);
    w.clock
        .advance_ms(31 * pubky_dispatch_core::records::DAY_MS);
    w.dispatch.lock().batches.clear();
    let again = FlakyProtocol::new(0);
    let mut restored = App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        again.clone(),
        flaky_config(),
        &backup,
    )
    .await
    .unwrap();
    assert!(restored.state.seen.contains(&past));
    let report = restored.receive_known(None).await.unwrap();
    assert_eq!(handed(&again), vec![held_message.msg_id.clone()]);
    assert_eq!(w.effects(), 2, "one effect per message");
    assert!(report.cursor.seq >= past);
    assert!(restored.state.seen.is_empty(), "seen pruned once passed");
    restored.receive_known(None).await.unwrap();
    assert_eq!(handed(&again).len(), 1);
}

/// A write whose commits fail one at a time, before or after they apply: keeping the batch,
/// stamping its first send, settling its answer. The error says [`AppError::Kept`] exactly
/// when the store still keeps the batch, whichever commit failed.
#[tokio::test]
async fn test_batch_error_after_a_failed_commit_says_kept_exactly_when_the_batch_stays() {
    let mut seen = (false, false);
    for applied in [false, true] {
        for nth in 1..=3 {
            let w = World::new();
            let me = w.join("wallet").await.app_id();
            let load = |fault: StoreFault| {
                let store = Arc::new(FaultStore::new(
                    Arc::clone(&w.store) as Arc<dyn StateStore>,
                    fault,
                ));
                let env = w.env_on(Arc::clone(&store) as Arc<dyn StateStore>);
                (store, env)
            };
            // The commits the load makes come before the write's.
            let (counting, env) = load(StoreFault::None);
            drop(
                App::load(env, w.protocol.clone(), World::config(), me)
                    .await
                    .unwrap(),
            );
            let at = counting.commits() + nth;
            let (_, env) = load(if applied {
                StoreFault::FailAfter(at)
            } else {
                StoreFault::FailBefore(at)
            });
            let mut app = App::load(env, w.protocol.clone(), World::config(), me)
                .await
                .unwrap();
            let error = app
                .submit_batch(
                    crate::app::OpBatch::new()
                        .op(pubky_dispatch_core::ops::OpKind::DenyPut { pubky: [9; 32] }),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(error.unkept(), AppError::Store(_)),
                "commit {nth} ({applied}): {error:?}"
            );
            let kept = app.kept_batches().await.unwrap();
            assert_eq!(
                error.kept_batch(),
                kept.first().map(|(id, _)| *id),
                "commit {nth} ({applied}): {error:?}"
            );
            if kept.is_empty() {
                seen.0 = true;
            } else {
                seen.1 = true;
            }
        }
    }
    assert_eq!(seen, (true, true), "both a kept and a gone batch were met");
}

async fn hold_listed_renewal(w: &World, app: &mut App) -> AppCert {
    w.clock.advance_ms(1_000);
    let renewed = super::flows::renew_listed(w, app);
    app.refresh_identity().await.unwrap();
    let mut tx = app.tx().unwrap();
    app.note_renewal(renewed.signed(), (1, w.dispatch.tip_seq()), &mut tx)
        .unwrap();
    app.commit(tx).await.unwrap();
    renewed
}

#[tokio::test]
async fn test_certificate_adoption_failed_save_keeps_old_credentials() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let id = app.app_id();
    let old = app.cert().clone();
    let record = app.record().clone();
    let renewed = hold_listed_renewal(&w, &mut app).await;
    let store = Arc::new(FaultStore::new(w.store.clone(), StoreFault::None));
    app.env.store = crate::store::StoreHandle::inline(store.clone());
    store.fail_put_once(crate::app::state::key::PENDING_RECORD.as_bytes());

    assert!(matches!(
        app.receive(None).await,
        Err(AppError::Store(StoreError::Unavailable))
    ));
    assert_eq!(app.cert(), &old);
    assert!(matches!(
        app.client.credentials(),
        crate::client::Credentials::App { cert, .. } if cert == &old
    ));
    assert_eq!(app.record(), &record);
    assert!(app.state.pending_record.is_none());
    assert_eq!(app.kept_renewal(), Some(&renewed));
    assert!(
        !app.take_events()
            .iter()
            .any(|event| matches!(event, AppEvent::CertificateTaken { .. }))
    );
    assert_eq!(w.dispatch.app(&id).record.as_ref(), Some(&record));

    let mut loaded = w.load(id).await;
    assert_eq!(loaded.cert(), &old);
    assert_eq!(loaded.kept_renewal(), Some(&renewed));
    loaded.receive(None).await.unwrap();
    assert_eq!(loaded.cert(), &renewed);
    assert_eq!(w.dispatch.app(&id).record.as_ref(), Some(loaded.record()));
}

#[tokio::test]
async fn test_certificate_adoption_unknown_save_reloads_exact_record() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let old = app.cert().clone();
    let id = app.app_id();
    let renewed = hold_listed_renewal(&w, &mut app).await;
    app.fresh_service_time().await.unwrap();
    let store = Arc::new(FaultStore::new(w.store.clone(), StoreFault::FailAfter(1)));
    app.env.store = crate::store::StoreHandle::inline(store);

    assert!(matches!(
        app.adopt_renewal(None).await,
        Err(AppError::Store(StoreError::Unknown))
    ));
    assert_eq!(app.cert(), &old);
    assert!(app.reload);
    let saved = w.load(id).await;
    assert_eq!(saved.cert(), &renewed);
    let signed = saved.record().clone();
    let body = saved.state.pending_record.unwrap().body;
    let batch = crate::client::Batch::from_body(body.clone()).unwrap();
    assert_eq!(
        crate::app::renewal::delivered_record(&batch).unwrap(),
        signed
    );

    w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    app.publish_record().await.unwrap_err();
    assert_eq!(w.dispatch.unreached_bodies().last(), Some(&body));
    app.publish_record().await.unwrap();
    assert_eq!(app.cert(), &renewed);
    assert_eq!(app.record(), &signed);
    assert_eq!(w.dispatch.app(&id).record, Some(signed));
    assert!(app.state.pending_record.is_none());
}

/// The wallet and its backup, which holds receive key `n = 0` and the certificate of a
/// scope-removing renewal that cut off the keys `n = 1..3` it registered since (Dispatch spec
/// 3.6; Dispatch wire 6.2).
async fn cut_off_backup(w: &World) -> (AppBackup, [u8; 16]) {
    let request = w.approve(&app_keys("wallet"), &["sample-a", "sample-b"]);
    let mut wallet = App::join(w.env(), w.protocol.clone(), World::config(), request)
        .await
        .unwrap();
    let me = wallet.app_id();
    let old_backup = wallet.backup().await.unwrap();

    // Rotate through n = 1, 2, 3 after the backup.
    for expected_n in 1..=3 {
        w.clock.advance_ms(1_000);
        assert!(wallet.rotate().await.unwrap());
        assert!(wallet.state.receive_keys.contains_key(&expected_n));
    }

    // Deliver a scope-removing renewal (`["sample-a", "sample-b"]` -> `["sample-a"]`) and close
    // the old cert so the service cuts off receive key `n = 3` (`current: None, highest_n: 3`).
    w.clock.advance_ms(1_000);
    let old_cert = wallet.cert().clone();
    let renewed = super::flows::renew_listed(w, &wallet);
    let until = w.clock.now_ms() + pubky_dispatch_core::records::CLOCK_TOLERANCE_MS;
    w.next_doc(|body| {
        body.renewed
            .retain(|r| !(r.app_id == me && r.cert == old_cert.hash()));
        body.renewed
            .push(pubky_dispatch_core::records::RenewedCert {
                app_id: me,
                cert: old_cert.hash(),
                until: Some(until),
            });
    });
    assert!(w.dispatch.app(&me).receive_key.is_none());
    // Have `wallet` adopt the reduced certificate (and deliver `app.put`) without registering
    // a new receive key yet, then carry its adopted cert/record/identity onto `old_backup` so
    // the restored app finds no key in the directory, discovers `highest_n = 3` via `409` to
    // register `n = 4`, and walks `n = 1..3` in the feed afterward.
    wallet.refresh_identity().await.unwrap();
    let mut tx = wallet.tx().unwrap();
    wallet
        .note_renewal(renewed.signed(), (1, w.dispatch.tip_seq()), &mut tx)
        .unwrap();
    wallet.commit(tx).await.unwrap();
    wallet.adopt_renewal(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert!(w.dispatch.app(&me).receive_key.is_none());
    let adopted_backup = wallet.backup().await.unwrap();
    drop(wallet);

    let mut reduced_backup = old_backup;
    reduced_backup.cert = adopted_backup.cert;
    reduced_backup.record = adopted_backup.record;
    reduced_backup.own_doc = adopted_backup.own_doc;
    (reduced_backup, me)
}

/// A restore of [`cut_off_backup`], stopped by a store failure right after the service
/// accepted its fresh key `n = 4`: the store holds that key with its registration not
/// answered yet, the registrations `n = 1..3` since the backup still to meet in the feed
/// (Dispatch spec 3.6, 12.4; Dispatch wire 6.2).
async fn cut_off_mid_restore(w: &World) -> (App, Arc<MemoryStore>, [u8; 16]) {
    let (reduced_backup, me) = cut_off_backup(w).await;
    // Restore onto a `FaultStore` and fail the `key_registered(4)` commit (`key::CURSOR` is
    // written only in `key_registered`, after the service has already accepted `n = 4`).
    let inner = Arc::new(MemoryStore::new());
    let store = Arc::new(FaultStore::new(inner.clone(), StoreFault::None));
    let mut restored = App::restore(
        w.env_on(store.clone()),
        Arc::new(SampleProtocol::default()),
        World::config(),
        &reduced_backup,
    )
    .await
    .unwrap();
    store.fail_put_once(crate::app::state::key::CURSOR.as_bytes());

    assert!(matches!(
        restored.receive_known(None).await,
        Err(AppError::Store(StoreError::Unavailable))
    ));
    // The service already accepted `n = 4`, while the store holds it as not answered.
    assert_eq!(
        w.dispatch.app(&me).receive_key.as_ref().map(|r| {
            pubky_dispatch_core::records::ReceiveKeyRecord::verify(r, restored.cert())
                .unwrap()
                .n()
        }),
        Some(4)
    );
    assert!(restored.reload);
    (restored, inner, me)
}

#[tokio::test]
async fn test_restore_cutoff_registration_store_failure_registers_one_key() {
    // The store fails when it commits that the service accepted the restore's key `n = 4`
    // above the cutoff `highest_n = 3`: the next read sends the same registration again, so
    // the restore has one key of its own, and it takes `n = 1..3` as the app's (Dispatch spec
    // 3.6, 12.4; Dispatch wire 6.2).
    let w = World::new();
    let (mut restored, inner, me) = cut_off_mid_restore(&w).await;
    let reloaded = App::load(
        w.env_on(inner.clone()),
        Arc::new(SampleProtocol::default()),
        World::config(),
        me,
    )
    .await
    .unwrap();
    let mid_restore = reloaded.state.restore.as_ref().expect("restore state");
    assert!(mid_restore.key_checked && mid_restore.key_open && !mid_restore.key_current);
    assert!(!reloaded.state.receive_keys[&4].pending.is_empty());

    restored.receive(None).await.unwrap();
    assert_eq!(restored.pause(), None);
    let done = restored.state.restore.as_ref().expect("restore state");
    assert!(done.key_checked && !done.key_open && !done.key_current);
    assert_eq!(restored.receive_key_numbers().last(), Some(&4));
    assert_eq!(w.dispatch.app(&me).receive_n, Some(4));
    assert_eq!(taken(&restored), vec![1, 2, 3]);
}

#[tokio::test]
async fn test_restore_cutoff_registration_unanswered_is_sent_before_the_feed() {
    // Senders seal to the fresh key only once it is registered: while its registration
    // doesn't reach the service, no read passes an entry (Dispatch spec 12.4).
    let w = World::new();
    let (backup, me) = cut_off_backup(&w).await;
    let mut restored = App::restore(
        w.env_on(Arc::new(MemoryStore::new())),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    let start = restored.cursor();
    // The first key goes unanswered. Sent again, it is answered with `highest_n = 3`, and
    // the key above that goes unanswered twice.
    for after in [0, 1, 0] {
        w.dispatch.fail_next(Fault::Unreachable {
            path: "ops".into(),
            after,
        });
        assert!(restored.receive(None).await.is_err());
        assert_eq!(restored.cursor(), start);
    }
    restored.receive(None).await.unwrap();
    assert_eq!(w.dispatch.app(&me).receive_n, Some(4));
    assert!(!restored.restore_key_open());
    assert_eq!(taken(&restored), vec![1, 2, 3]);
}

#[tokio::test]
async fn test_restore_cut_off_key_holds_reconcile_until_it_is_registered() {
    // The registration of the restore's own key isn't answered yet: the restore isn't
    // checked, so the protocol's call is refused for now. The next read registers it and
    // takes the registrations since the backup as the app's own, and then the mode ends
    // (Dispatch spec 3.6, 12.4).
    let w = World::new();
    let (restored, inner, me) = cut_off_mid_restore(&w).await;
    drop(restored);
    let mut app = App::load(
        w.env_on(inner.clone()),
        Arc::new(SampleProtocol::default()),
        World::config(),
        me,
    )
    .await
    .unwrap();
    // Held by the key check alone, as once a page was read since the restore.
    let mut tx = app.tx().unwrap();
    tx.delete(crate::app::state::key::RESTORE_PAGE).unwrap();
    app.commit(tx).await.unwrap();
    app.state.restore_page_owed = false;
    let error = app.end_reconcile_for("sample").await.unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::NotNow(_))),
        "{error:?}"
    );
    assert!(app.reconcile_mode());
    app.receive(None).await.unwrap();
    assert!(app.end_reconcile_for("sample").await.unwrap());
    assert!(app.state.restore.is_none());
    assert_eq!(app.pause(), None);
    assert_eq!(app.receive_key_numbers().last(), Some(&4));
    assert_eq!(taken(&app), vec![1, 2, 3]);
}

#[tokio::test]
async fn test_restore_end_reconcile_store_failure_keeps_reconcile_mode() {
    // The commit that ends reconcile mode fails: the app answers as the store holds it,
    // still in reconcile mode, until a commit that ends it is done.
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = app.backup().await.unwrap();
    drop(app);
    let store = Arc::new(MemoryStore::new());
    let mut restored = App::restore(
        w.env_on(store.clone()),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    restored.receive(None).await.unwrap();
    let id = restored.app_id();
    drop(restored);
    let store = Arc::new(FaultStore::new(store, StoreFault::FailBefore(1)));
    let mut restored = App::load(w.env_on(store), w.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    assert!(matches!(
        restored.end_reconcile_for("sample").await,
        Err(AppError::Store(StoreError::Unavailable))
    ));
    assert!(restored.reconcile_mode());
    assert!(restored.may_attempt(false).is_err());
    assert!(restored.end_reconcile_for("sample").await.unwrap());
    assert!(!restored.reconcile_mode());
}
