//! Whether a message of one sender waits undecided ([`App::has_undecided_from`]): an entry
//! the cursor stays before that isn't processed, or one stored locally because its sender
//! couldn't be checked or that doesn't read as a message (Dispatch spec 8.2).

use pubky_dispatch_core::message::MessagePlaintext;

use super::sender_document::{note_under, publish_renewal};
use super::unverified::peer;
use super::*;
use crate::app::{
    AppError, AppEvent, DropReason, LeaveMode, MAX_UNVERIFIED_AGE_MS, ParkReason, UserConfirmed,
    key,
};
use crate::error::StoreError;
use crate::store::{AcquireOutcome, CommitOutcome, KeyValue, StoreOwner, Write, WriteBatch};

/// Bob's note to a new app, read while no Homeserver can be reached.
async fn app_with_bobs_note_held(w: &World) -> (App, u64) {
    let mut app = w.join_knowing_nobody("wallet").await;
    w.homeserver.set_down(true);
    let (seq, _) = w.note(app.app_id(), "waits");
    let report = app.receive_known(None).await.unwrap();
    assert!(has(
        &report.events,
        |e| matches!(e, AppEvent::Held { seq: s } if *s == seq)
    ));
    (app, seq)
}

/// The same note once the bounded wait passed: stored locally, the cursor past it.
async fn app_with_bobs_note_stored(w: &World) -> (App, u64) {
    let (mut app, seq) = app_with_bobs_note_held(w).await;
    w.clock.advance_ms(World::config().park_after_ms + 1);
    app.receive_known(None).await.unwrap();
    assert_eq!(app.stored_at(seq).unwrap().reason, ParkReason::Unverifiable);
    assert!(app.state.feed.held().is_empty());
    (app, seq)
}

#[tokio::test]
async fn test_undecided_held_entry_counts_for_its_sender_until_processed() {
    let w = World::new();
    let bob = w.bob.public();
    let (mut app, seq) = app_with_bobs_note_held(&w).await;
    assert!(app.has_undecided_from(&bob).await.unwrap());
    let other = peer(&w, "other").identity.public();
    assert!(!app.has_undecided_from(&other).await.unwrap());
    assert!(!app.has_undecided_from(&w.alice.public()).await.unwrap());

    // The answer is the store's, not only this run's, and reading it asks nothing.
    let me = app.app_id();
    drop(app);
    let mut app = w.load(me).await;
    let reads = w.homeserver.identity_reads(&bob);
    assert!(app.has_undecided_from(&bob).await.unwrap());
    assert_eq!(w.homeserver.identity_reads(&bob), reads);

    w.homeserver.set_down(false);
    let report = app.receive_known(None).await.unwrap();
    assert!(has(
        &report.events,
        |e| matches!(e, AppEvent::MessageReceived { seq: s, .. } if *s == seq)
    ));
    assert!(!app.has_undecided_from(&bob).await.unwrap());
}

/// Leaving removes what the feed held back too, with the senders it names.
#[tokio::test]
async fn test_undecided_held_entry_goes_when_the_app_leaves() {
    let w = World::new();
    let (mut app, seq) = app_with_bobs_note_held(&w).await;
    let bob = w.bob.public();
    assert!(app.has_undecided_from(&bob).await.unwrap());
    w.homeserver.set_down(false);
    app.leave(LeaveMode::Immediate(UserConfirmed::new()))
        .await
        .unwrap();
    assert!(!app.has_undecided_from(&bob).await.unwrap());
    assert!(!app.reader().exists(&key::held(seq)).await.unwrap());
}

/// An entry processed past another sender's held one keeps its observation, and counts for
/// nobody.
#[tokio::test]
async fn test_undecided_entry_processed_ahead_of_the_cursor_doesnt_count() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    // Her `identity.json` is nowhere to be read.
    let carol = peer(&w, "carol");
    let (held, _) = w
        .dispatch
        .send(
            &carol.identity,
            &carol.keys,
            &carol.cert,
            "sample.note",
            json!({ "text": "waits" }),
            &[app.app_id()],
        )
        .unwrap();
    let (ahead, _) = w.note(app.app_id(), "goes on");
    app.receive(None).await.unwrap();
    assert!(app.cursor().seq < held);
    assert!(app.state.feed.held().contains_key(&ahead));
    assert!(app.state.feed.seen().contains(&ahead));
    let carol = carol.identity.public();
    let bob = w.bob.public();
    assert!(app.has_undecided_from(&carol).await.unwrap());
    assert!(!app.has_undecided_from(&bob).await.unwrap());
    let me = app.app_id();
    drop(app);
    let mut app = w.load(me).await;
    assert!(app.has_undecided_from(&carol).await.unwrap());
    assert!(!app.has_undecided_from(&bob).await.unwrap());
}

/// A stored entry whose sender couldn't be checked counts until the read that finds the
/// sender again, which applies it.
#[tokio::test]
async fn test_undecided_stored_entry_counts_until_its_sender_is_checked() {
    let w = World::new();
    let bob = w.bob.public();
    let (mut app, seq) = app_with_bobs_note_stored(&w).await;
    assert!(app.has_undecided_from(&bob).await.unwrap());
    let other = peer(&w, "other").identity.public();
    assert!(!app.has_undecided_from(&other).await.unwrap());
    let me = app.app_id();
    drop(app);
    let mut app = w.load(me).await;
    app.receive_known(None).await.unwrap();
    assert!(app.has_undecided_from(&bob).await.unwrap());

    w.homeserver.set_down(false);
    let report = app.receive_known(None).await.unwrap();
    assert!(has(
        &report.events,
        |e| matches!(e, AppEvent::MessageReceived { seq: s, .. } if *s == seq)
    ));
    assert!(app.stored_at(seq).is_none());
    assert!(!app.has_undecided_from(&bob).await.unwrap());
}

/// The same, where the sender's document no longer lists the app that signed: the read that
/// finds it drops the entry.
#[tokio::test]
async fn test_undecided_stored_entry_counts_until_it_is_dropped() {
    let w = World::new();
    let bob = w.bob.public();
    let mut app = w.join_knowing_nobody("wallet").await;
    let unlisted = cert_for(&w.bob, &w.bob_keys, w.clock.now_ms(), &["sample-a"]);
    w.homeserver.set_down(true);
    let seq = note_under(&w, &w.bob_cert, app.app_id(), "waits");
    app.receive_known(None).await.unwrap();
    w.clock.advance_ms(World::config().park_after_ms + 1);
    app.receive_known(None).await.unwrap();
    assert!(app.has_undecided_from(&bob).await.unwrap());

    publish_renewal(&w, &unlisted);
    w.homeserver.set_down(false);
    app.receive_known(None).await.unwrap();
    assert!(app.stored_at(seq).is_none());
    assert!(w.protocol.received.lock().unwrap().is_empty());
    assert!(!app.has_undecided_from(&bob).await.unwrap());
}

/// The same, where the sender can never be checked: the entry goes past the bounds of what is
/// stored unverified.
#[tokio::test]
async fn test_undecided_stored_entry_counts_until_it_is_dropped_past_its_bounds() {
    let w = World::new();
    let bob = w.bob.public();
    let (mut app, seq) = app_with_bobs_note_stored(&w).await;
    w.clock.advance_ms(MAX_UNVERIFIED_AGE_MS);
    // The age is judged on the service time verified: the first read verifies it.
    app.receive(None).await.unwrap();
    let report = app.receive(None).await.unwrap();
    let events = [report.events, app.kept_duties().await.unwrap()].concat();
    assert!(has(&events, |e| matches!(
        e,
        AppEvent::StoredEntryDropped { seq: s, reason: DropReason::Age, .. } if *s == seq
    )));
    assert!(app.stored_at(seq).is_none());
    assert!(w.protocol.received.lock().unwrap().is_empty());
    assert!(!app.has_undecided_from(&bob).await.unwrap());
}

/// An entry that doesn't read ends at its next retry: dropped by its checks, or, when its
/// bytes don't even decode, as the corrupt store it is.
#[tokio::test]
async fn test_undecided_stored_entry_that_doesnt_read_ends_at_its_retry() {
    for decodes in [true, false] {
        let w = World::new();
        let bob = w.bob.public();
        let (mut app, seq) = app_with_bobs_note_stored(&w).await;
        w.homeserver.set_down(false);
        let id = app.stored_id_at(seq).unwrap();
        app.state.feed.update_parked(id, |stored| {
            stored.reason = ParkReason::StoreUnavailable;
            let read = MessagePlaintext::decode(&stored.plaintext).unwrap();
            stored.plaintext = if decodes {
                let json = b"no message".to_vec();
                MessagePlaintext::from_parts(read.sender_app_id(), read.signature(), json)
                    .unwrap()
                    .encode()
            } else {
                b"no message".to_vec()
            };
        });
        assert!(app.has_undecided_from(&bob).await.unwrap());
        let read = app.receive_known(None).await;
        if decodes {
            assert!(has(
                &read.unwrap().events,
                |e| matches!(e, AppEvent::MessageDropped { seq: s, .. } if *s == seq)
            ));
        } else {
            assert!(matches!(read, Err(AppError::Store(StoreError::Corrupt))));
        }
        assert_eq!(app.has_undecided_from(&bob).await.unwrap(), !decodes);
    }
}

/// Every reason of an entry whose sender was checked before it was stored.
const SENDER_CHECKED: [ParkReason; 13] = [
    ParkReason::AwaitingAdmission,
    ParkReason::Quota,
    ParkReason::Refused,
    ParkReason::TooManyOperations,
    ParkReason::EffectTooLarge,
    ParkReason::TooManyReads,
    ParkReason::LifecycleOperation,
    ParkReason::StoreUnavailable,
    ParkReason::StoreRejected,
    ParkReason::ProtocolDeferred,
    ParkReason::Uncertain,
    ParkReason::Released,
    ParkReason::AwaitingKey { data_epoch: 2 },
];

/// An entry stored for another reason had its sender checked: while it reads as a message,
/// it doesn't count.
#[tokio::test]
async fn test_undecided_entry_stored_for_another_reason_doesnt_count() {
    let w = World::new();
    let bob = w.bob.public();
    let (mut app, seq) = app_with_bobs_note_stored(&w).await;
    let id = app.stored_id_at(seq).unwrap();
    for reason in SENDER_CHECKED {
        app.state
            .feed
            .update_parked(id, |stored| stored.reason = reason);
        assert!(!app.has_undecided_from(&bob).await.unwrap(), "{reason:?}");
    }
}

/// An entry that doesn't read as a message counts for its sender alone, whatever it is stored
/// for, until the host forgets it.
#[tokio::test]
async fn test_undecided_stored_entry_that_doesnt_read_counts_until_forgotten() {
    let w = World::new();
    let bob = w.bob.public();
    let other = peer(&w, "other").identity.public();
    let (mut app, seq) = app_with_bobs_note_stored(&w).await;
    let id = app.stored_id_at(seq).unwrap();
    app.state
        .feed
        .update_parked(id, |stored| stored.plaintext = b"no message".to_vec());
    for reason in SENDER_CHECKED {
        app.state
            .feed
            .update_parked(id, |stored| stored.reason = reason);
        assert!(app.has_undecided_from(&bob).await.unwrap(), "{reason:?}");
        assert!(!app.has_undecided_from(&other).await.unwrap(), "{reason:?}");
    }
    let stored = app.parked_entries().await.unwrap();
    assert!(!stored[0].readable);
    app.forget_parked(id, &stored[0].hash).await.unwrap();
    assert!(!app.has_undecided_from(&bob).await.unwrap());
}

/// A store that notes what it is asked: every key read, every prefix listed, and every key
/// written with its value.
#[derive(Default)]
pub(super) struct Asked {
    inner: MemoryStore,
    read: Mutex<Vec<Vec<u8>>>,
    written: Mutex<Vec<KeyValue>>,
    #[cfg(feature = "tokio")]
    gate: Mutex<Option<ReadGate>>,
}

impl Asked {
    /// Run `call`, of an app whose store runs its calls beside it, until it reads `key` after so
    /// many reads of it `before`, and drop it there.
    #[cfg(feature = "tokio")]
    pub(super) async fn drop_at<T: std::fmt::Debug>(
        &self,
        key: String,
        before: usize,
        call: impl Future<Output = T>,
    ) {
        let (reached, waiting) = tokio::sync::oneshot::channel();
        let (resume, paused) = tokio::sync::oneshot::channel();
        *self.gate.lock().unwrap() = Some(ReadGate {
            key,
            before,
            reached,
            resume: paused,
        });
        tokio::select! {
            result = call => panic!("the call ended before the gate: {result:?}"),
            reached = waiting => reached.unwrap(),
        }
        resume.send(()).unwrap();
    }

    fn note(&self, batch: &WriteBatch) {
        for write in batch.writes() {
            let (key, value) = match write {
                Write::Put { key, value, .. } => (key.clone(), value.clone()),
                Write::Delete { key, .. } | Write::DeletePrefix { prefix: key, .. } => {
                    (key.clone(), Vec::new())
                }
            };
            self.written.lock().unwrap().push((key, value));
        }
    }

    /// What was read and written since the last call, in order.
    fn take(&self) -> (Vec<Vec<u8>>, Vec<KeyValue>) {
        (
            std::mem::take(&mut *self.read.lock().unwrap()),
            std::mem::take(&mut *self.written.lock().unwrap()),
        )
    }
}

impl StateStore for Asked {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        #[cfg(feature = "tokio")]
        if let Some(gate) = self.gate.lock().unwrap().take_if(|gate| gate.is_at(key)) {
            gate.reached.send(()).unwrap();
            let _ = gate.resume.blocking_recv();
        }
        self.read.lock().unwrap().push(key.to_vec());
        self.inner.get(ns, key)
    }

    fn scan(
        &self,
        ns: &str,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: u32,
    ) -> Result<Vec<KeyValue>, StoreError> {
        self.read.lock().unwrap().push(prefix.to_vec());
        self.inner.scan(ns, prefix, after, limit)
    }

    fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
        self.note(&batch);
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
        self.note(&batch);
        self.inner.commit_if(ns, owner, batch)
    }
}

/// Only the read that observes an entry keeps its sender: a read that brings nothing
/// neither reads nor writes a held entry's record, with one held or none.
#[tokio::test]
async fn test_undecided_read_that_brings_nothing_leaves_held_entries_alone() {
    let w = World::new();
    let store = Arc::new(Asked::default());
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        request,
    )
    .await
    .unwrap();
    app.receive(None).await.unwrap();
    let observed = |keys: &[Vec<u8>]| keys.iter().any(|key| key.starts_with(b"held/"));
    let keys = |written: &[KeyValue]| -> Vec<Vec<u8>> {
        written.iter().map(|(key, _)| key.clone()).collect()
    };
    for held in [false, true] {
        if held {
            w.homeserver.set_down(true);
            let (seq, _) = w.note(app.app_id(), "waits");
            store.take();
            app.receive(None).await.unwrap();
            let written = keys(&store.take().1);
            assert!(observed(&written));
            assert!(app.state.feed.held().contains_key(&seq));
        }
        // The first read after a change may still settle something: compare those after it.
        app.receive(None).await.unwrap();
        store.take();
        app.receive(None).await.unwrap();
        let (read, written) = store.take();
        for _ in 0..3 {
            app.receive(None).await.unwrap();
            let (read_again, written_again) = store.take();
            assert_eq!(read_again, read, "held: {held}");
            assert_eq!(written_again.len(), written.len(), "held: {held}");
            assert!(!observed(&read_again), "held: {held}");
            assert!(!observed(&keys(&written_again)), "held: {held}");
        }
        assert_eq!(app.state.feed.held().len(), usize::from(held));
    }
}

#[cfg(feature = "tokio")]
struct ReadGate {
    key: String,
    /// How many reads of the key come first.
    before: usize,
    reached: tokio::sync::oneshot::Sender<()>,
    resume: tokio::sync::oneshot::Receiver<()>,
}

#[cfg(feature = "tokio")]
impl ReadGate {
    fn is_at(&mut self, key: &[u8]) -> bool {
        let is_key = key == self.key.as_bytes();
        let is_there = is_key && self.before == 0;
        self.before -= usize::from(is_key && !is_there);
        is_there
    }
}

#[cfg(feature = "tokio")]
async fn drop_page(write_record: bool) {
    use super::feed_wait::{Setup, received};
    use super::flows::notice;
    use super::shared_flows::{items, value};
    use crate::app::RecordTarget;
    use crate::store::StoreHandle;

    let s = Setup::new(false);
    let phone = s.join("phone").await;
    let store = Arc::new(Asked::default());
    let mut app = s.join_on("wallet", store.clone()).await;
    let me = app.app_id();
    let bob = s.w.bob.public();
    app.know(&bob).await;

    // Leave a real cursor move for either write to send.
    let (saved, _) = notice(&s.w, &phone, me, "saved");
    app.receive(None).await.unwrap();
    assert!(app.state.cursor.deferred_since_ms.is_some());

    // The first entry has only local writes. Stop the second at the read
    // of its sender's cached document, before the page commits.
    let (first, message) = notice(&s.w, &phone, me, "first");
    let second = s.note(me);
    app.set_store(StoreHandle::blocking(store.clone()));
    let sender = key::ident_doc(&bob);
    store.drop_at(sender, 0, app.receive(None)).await;
    assert_eq!(app.cursor().seq, first);
    let note = format!("notes/{}", message.msg_id);
    assert_eq!(
        app.protocol_get("sample", note.as_bytes()).await.unwrap(),
        None
    );

    if write_record {
        app.put_record(&RecordTarget::new(items(), b"n1"), &value(&["a"]), vec![])
            .await
            .unwrap();
    } else {
        app.flush_cursor().await.unwrap();
    }
    assert_eq!(s.w.dispatch.app(&me).cursor, saved);
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [first, second]);
    for event in &report.events {
        if let AppEvent::MessageReceived { seq, msg_id, .. } = event {
            let key = format!("notes/{msg_id}");
            let text = if *seq == first { "first" } else { "hello" };
            assert_eq!(
                app.protocol_get("sample", key.as_bytes()).await.unwrap(),
                Some(text.as_bytes().to_vec())
            );
        }
    }
    let again = app.receive(None).await.unwrap();
    assert!(received(&again.events).is_empty());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn test_dropped_receive_flushes_only_the_saved_cursor() {
    drop_page(false).await;
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn test_dropped_receive_record_carries_only_the_saved_cursor() {
    drop_page(true).await;
}

#[tokio::test]
async fn test_successful_receive_needs_no_reload() {
    let s = super::feed_wait::Setup::new(false);
    let phone = s.join("phone").await;
    let store = Arc::new(Asked::default());
    let mut app = s.join_on("wallet", store.clone()).await;
    let (seq, _) = super::flows::notice(&s.w, &phone, app.app_id(), "one");
    store.take();
    let report = app.receive(None).await.unwrap();
    assert_eq!(super::feed_wait::received(&report.events), [seq]);
    app.flush_cursor().await.unwrap();
    let (read, _) = store.take();
    assert_eq!(
        read.iter()
            .filter(|k| k.as_slice() == key::META.as_bytes())
            .count(),
        0
    );
}
