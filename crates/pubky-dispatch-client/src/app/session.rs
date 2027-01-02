//! Persistence session and capability-narrow commit writer: transaction
//! construction, commit invariants, reload guards, and observation durability flags.
//!
//! Strictly isolated from domain state (`AppState`, `FeedState`, `DeletionHolds`, keys,
//! certificates, identity docs, protocols, network clients, clocks, and host event queues).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::duty_delivery::EventDelivery;
use super::error::{Alarm, Refusal};
use super::history::HistoryIndex;
use super::list_settlement;
use super::order::FeedEpoch;
use super::state::{DutyEpoch, Reader, ReloadGuard, ServiceTime, Tx, key};
use super::{AppError, FeedPosition};
use crate::error::StoreError;
use crate::store::{OwnedReadOnly, ReadOnly, StoreHandle};

/// Durable commit-coupled metadata held on [`super::AppState`]: verified service time,
/// active rollback/equivocation alarm, durable duty counter, and store duty epoch.
#[derive(Clone, Debug)]
pub(crate) struct CommitMetaState {
    /// Highest verified service time persisted in `stime`.
    pub(crate) service_time: Option<ServiceTime>,
    /// Active durable rollback or equivocation alarm persisted in `alarm`.
    pub(crate) alarm: Option<Alarm>,
    /// The ID the next duty event takes (`dutyn`).
    pub(crate) next_duty: u64,
    /// The store's event epoch (`dutye`).
    pub(crate) duty_epoch: DutyEpoch,
}

impl CommitMetaState {
    /// Snapshot the duty counter and epoch alongside `protocols` without borrowing the rest
    /// of [`super::AppState`].
    pub(crate) fn duty_target<'a>(
        &self,
        protocols: &'a super::ProtocolSet,
    ) -> super::feed::DutyTarget<'a> {
        super::feed::DutyTarget::new(protocols, self.next_duty, self.duty_epoch)
    }
}

impl CommitMetaState {
    /// Highest verified service time persisted across generations, or `0` if none is held.
    pub(super) fn highest_service_ms(&self) -> u64 {
        self.service_time.map_or(0, |time| time.highest_ms)
    }

    /// Borrow per-commit metadata for [`StoreSession::writer`] at `epoch`.
    pub(super) fn meta(&mut self, epoch: FeedEpoch) -> CommitMeta<'_> {
        CommitMeta {
            epoch,
            service_time: self.service_time.as_ref(),
            alarm: self.alarm.as_ref(),
            next_duty: &mut self.next_duty,
            duty_epoch: self.duty_epoch,
        }
    }
}

/// Narrow per-commit metadata supplied by the session owner so [`CommitWriter::commit`]
/// enforces list-position retention, atomic observation durability, and duty rebinding
/// without borrowing `App` or `AppState`.
pub(super) struct CommitMeta<'a> {
    pub(super) epoch: FeedEpoch,
    pub(super) service_time: Option<&'a ServiceTime>,
    pub(super) alarm: Option<&'a Alarm>,
    pub(super) next_duty: &'a mut u64,
    pub(super) duty_epoch: DutyEpoch,
}

/// Strictly-scoped persistence session for one app namespace.
///
/// Owns only the store handle, namespace, reload guards, open page-transaction tracker,
/// retained list-position floor cache, and observation durability dirty flags. Holds no
/// domain state and no host event delivery queue.
pub(super) struct StoreSession {
    store: StoreHandle,
    reader: Reader,
    /// A step failed, was dropped or saw another session's changes. Only a reload
    /// clears this flag, even if a later step or save succeeds.
    step_needs_reload: Arc<AtomicBool>,
    /// A failed or interrupted save also blocks reads until the app reloads.
    save_needs_reload: bool,
    /// True while a feed page lifecycle is open. Stored in an `Arc<AtomicBool>` so
    /// [`OpenPageGuard`] always clears it on early return, error, panic, or dropped future.
    open_page: Arc<AtomicBool>,
    /// Count of live page transactions currently holding uncommitted writes. A non-page
    /// commit may write `CURSOR` or `told/` during an open page only when this count is 0
    /// (for example, `commit_effect` after `send_effect_body` has already flushed `read.tx`).
    dirty_page_txs: Arc<AtomicUsize>,
    /// The earliest list position kept ahead of the cursor, once known; `Some(None)` when
    /// none is kept. A commit that only advances the cursor scans the kept positions once the
    /// cursor reaches it (Dispatch spec 7, 8.3).
    retained_floor: Option<Option<FeedPosition>>,
    /// The service time record changed and goes with the next commit.
    service_time_dirty: bool,
    /// The held alarm still needs a confirmed durable commit.
    alarm_dirty: bool,
}

/// Capability-narrow commit handle handed to subsystem writers.
///
/// Exposes only namespace lookup, read/transaction construction, read-only duty numbering
/// metadata, and atomic [`Self::commit`]. Callers cannot read, drain, replay, or acknowledge
/// host events, cannot clear reload flags, cannot mutate observation dirty flags, and cannot
/// reach [`HistoryIndex`] unless constructed with scope access.
pub(super) struct CommitWriter<'a> {
    session: &'a mut StoreSession,
    meta: CommitMeta<'a>,
    events: &'a mut EventDelivery,
    sub_scopes: Option<&'a mut HistoryIndex>,
}

/// Clears [`StoreSession::open_page`] on every exit path from an open feed page, including
/// early error returns, panics, and dropped futures.
pub(super) struct OpenPageGuard(Arc<AtomicBool>);

impl Drop for OpenPageGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl StoreSession {
    /// Start a fresh store session for namespace `ns`.
    pub(super) fn new(store: StoreHandle, ns: String) -> Self {
        Self {
            reader: Reader::new(ns, store.clone()),
            store,
            step_needs_reload: Arc::default(),
            save_needs_reload: false,
            open_page: Arc::default(),
            dirty_page_txs: Arc::default(),
            retained_floor: None,
            service_time_dirty: false,
            alarm_dirty: false,
        }
    }

    /// Mark that a feed page lifecycle is open until the returned guard drops.
    ///
    /// Fails if a feed page lifecycle is already open so a re-entrant entry cannot clobber
    /// the outer page's lifetime or deferred follow-up state.
    pub(super) fn try_enter_page(&self) -> Result<OpenPageGuard, AppError> {
        self.open_page
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| OpenPageGuard(Arc::clone(&self.open_page)))
            .map_err(|_| AppError::InvalidData("feed page already open".into()))
    }

    /// Whether a feed page lifecycle is currently open.
    pub(super) fn page_open(&self) -> bool {
        self.open_page.load(Ordering::Acquire)
    }

    /// Namespace owned by this session.
    pub(super) fn ns(&self) -> &str {
        self.reader.ns()
    }

    /// Borrowed read-only view of this session's store.
    pub(super) fn read_only(&self) -> ReadOnly<'_> {
        self.reader.read_only()
    }

    /// Owned read-only view of this session's store for protocol receive/resend callbacks.
    pub(super) fn owned_read_only(&self) -> OwnedReadOnly {
        self.reader.owned_read_only()
    }

    /// Commit an inactive-bank staging chunk directly without advancing session duty counters
    /// or event queues. Fails closed if `tx` carries live session state (page tracking,
    /// `CURSOR`/`told/` writes, staged duties, reports, list positions, or history sub-scopes).
    pub(super) async fn commit_inactive_chunk(&self, tx: Tx) -> Result<(), AppError> {
        if tx.is_page_tx()
            || tx.touches_cursor_or_told()
            || tx.staged_next_duty().is_some()
            || !tx.reports_is_empty()
            || !tx.sub_scopes.is_empty()
            || !tx.list_positions.is_empty()
            || tx.advanced_list_cursor
        {
            return Err(AppError::InvalidData(
                "inactive chunk commit cannot carry live session state".into(),
            ));
        }
        tx.commit(&self.store).await
    }

    /// Commit an initial join or restore bootstrap snapshot on a newly constructed session
    /// before any feed page or observation tracking is active.
    pub(super) async fn commit_initial_snapshot(&self, tx: Tx) -> Result<(), AppError> {
        if self.page_open()
            || self.has_dirty_page_tx()
            || self.has_dirty_observations()
            || tx.is_page_tx()
            || tx.staged_next_duty().is_some()
            || !tx.reports_is_empty()
            || !tx.sub_scopes.is_empty()
            || !tx.list_positions.is_empty()
            || tx.advanced_list_cursor
        {
            return Err(AppError::InvalidData(
                "initial snapshot commit cannot run with live session state".into(),
            ));
        }
        tx.commit(&self.store).await
    }

    /// Borrowed store reader scoped to this session's namespace.
    pub(super) fn reader_ref(&self) -> &Reader {
        &self.reader
    }

    /// Cloneable store reader scoped to this session's namespace.
    pub(super) fn reader(&self) -> Reader {
        self.reader.clone()
    }

    /// A transaction bound to this session's namespace and step reload guard.
    pub(super) fn tx(&self) -> Tx {
        Tx::new_with_reload(self.ns(), Arc::clone(&self.step_needs_reload))
    }

    /// A feed page transaction (`Read::tx`) tracked against [`Self::has_dirty_page_tx`].
    pub(super) fn page_tx(&self) -> Tx {
        let mut tx = self.tx();
        tx.attach_page_tracker(Arc::clone(&self.dirty_page_txs));
        tx
    }

    /// Replace an open transaction right before committing it, preserving page-tx tracking on
    /// the fresh empty replacement.
    pub(super) fn replace_tx(&self, tx: &mut Tx) -> Tx {
        let mut next = self.tx();
        if let Some(counter) = tx.page_tracker_counter() {
            next.attach_page_tracker(counter);
        }
        std::mem::replace(tx, next)
    }

    /// Shared step reload flag for open feed page checkpoints (`Read::checkpoint`).
    pub(super) fn step_reload_flag(&self) -> &Arc<AtomicBool> {
        &self.step_needs_reload
    }

    /// Take before the first await or fallible call of a step that changes memory first.
    pub(super) fn guard_step(&self) -> ReloadGuard {
        ReloadGuard::arm(Arc::clone(&self.step_needs_reload))
    }

    /// Request a store reload before the next change, as after dropping a step.
    pub(super) fn request_reload(&self) {
        self.step_needs_reload.store(true, Ordering::Relaxed);
    }

    /// Mark that an in-flight save or staging step requires a reload before further reads.
    #[cfg(test)]
    pub(super) fn mark_save_needs_reload(&mut self) {
        self.save_needs_reload = true;
    }

    /// Whether the state in memory may differ from the store.
    pub(super) fn needs_reload(&self) -> bool {
        self.save_needs_reload || self.step_needs_reload.load(Ordering::Relaxed)
    }

    /// Whether an earlier save failed or was interrupted and has not been reloaded yet.
    pub(super) fn save_needs_reload(&self) -> bool {
        self.save_needs_reload
    }

    /// Refuse reads after a failed or interrupted save until the app reloads from the store.
    pub(super) fn require_loaded(&self) -> Result<(), AppError> {
        if self.save_needs_reload {
            return Err(Refusal::NotNow(
                "call receive to reload local state after a failed or interrupted save".into(),
            )
            .into());
        }
        Ok(())
    }

    /// Mark that a reload succeeded, clearing both reload flags and pending service-time dirtiness.
    pub(super) fn clear_reloaded(&mut self) {
        self.service_time_dirty = false;
        self.step_needs_reload.store(false, Ordering::Relaxed);
        self.save_needs_reload = false;
    }

    /// Whether an open page transaction currently holds uncommitted writes.
    pub(super) fn has_dirty_page_tx(&self) -> bool {
        self.dirty_page_txs.load(Ordering::Acquire) > 0
    }

    /// Mark the verified service time record dirty so the next commit persists it atomically.
    pub(super) fn mark_service_time_dirty(&mut self) {
        self.service_time_dirty = true;
    }

    /// Clear service-time dirtiness right after reloading persisted state.
    pub(super) fn clear_service_time_dirty(&mut self) {
        self.service_time_dirty = false;
    }

    /// Whether the verified service time still needs a confirmed durable commit.
    #[cfg(test)]
    pub(super) fn service_time_dirty(&self) -> bool {
        self.service_time_dirty
    }

    /// Mark the held alarm dirty so every subsequent commit carries it until confirmed durable.
    pub(super) fn mark_alarm_dirty(&mut self) {
        self.alarm_dirty = true;
    }

    /// Whether the held alarm still needs a confirmed durable commit.
    pub(super) fn alarm_dirty(&self) -> bool {
        self.alarm_dirty
    }

    /// Whether either verified service time or a held alarm still needs a durable commit.
    pub(super) fn has_dirty_observations(&self) -> bool {
        self.service_time_dirty || self.alarm_dirty
    }

    /// Whether committing `tx` has durable writes, staged reports, or pending dirty
    /// observations (`SERVICE_TIME` / `ALARM`) to persist.
    pub(super) fn has_commit_work(&self, tx: &Tx) -> bool {
        tx.has_effects() || self.has_dirty_observations()
    }

    /// Replace the backing store handle in tests that inject mid-run store faults.
    #[cfg(test)]
    pub(super) fn set_store(&mut self, store: StoreHandle) {
        let ns = self.reader.ns().to_owned();
        self.reader = Reader::new(ns, store.clone());
        self.store = store;
    }

    /// Direct access to the session's backing store handle in tests.
    #[cfg(test)]
    pub(crate) fn store_for_test(&self) -> &StoreHandle {
        &self.store
    }

    /// Build a non-record [`CommitWriter`] with no service time or alarm for unit tests.
    #[cfg(test)]
    pub(super) fn test_writer<'a>(
        &'a mut self,
        epoch: FeedEpoch,
        next_duty: &'a mut u64,
        duty_epoch: DutyEpoch,
        events: &'a mut EventDelivery,
    ) -> CommitWriter<'a> {
        self.writer(
            CommitMeta {
                epoch,
                service_time: None,
                alarm: None,
                next_duty,
                duty_epoch,
            },
            events,
            None,
        )
    }

    /// Build a capability-narrow [`CommitWriter`] over this session. Pass `sub_scopes: None`
    /// for non-record callers so any transaction staging history sub-scopes fails closed.
    pub(super) fn writer<'a>(
        &'a mut self,
        meta: CommitMeta<'a>,
        events: &'a mut EventDelivery,
        sub_scopes: Option<&'a mut HistoryIndex>,
    ) -> CommitWriter<'a> {
        CommitWriter {
            session: self,
            meta,
            events,
            sub_scopes,
        }
    }
}

impl CommitWriter<'_> {
    /// Namespace of the underlying persistence session.
    pub(super) fn ns(&self) -> &str {
        self.session.ns()
    }

    /// Cloneable store reader scoped to this session's namespace.
    pub(super) fn reader(&self) -> Reader {
        self.session.reader()
    }

    /// Start a new transaction bound to this session's namespace and step reload guard.
    pub(super) fn tx(&self) -> Tx {
        Tx::new_with_reload(self.ns(), Arc::clone(&self.session.step_needs_reload))
    }

    /// Whether committing `tx` has durable writes, staged reports, or pending dirty
    /// observations (`SERVICE_TIME` / `ALARM`) to persist.
    pub(super) fn has_commit_work(&self, tx: &Tx) -> bool {
        self.session.has_commit_work(tx)
    }

    /// Current durable duty counter for staging duties inside a transaction.
    pub(super) fn next_duty(&self) -> u64 {
        *self.meta.next_duty
    }

    /// Current store duty epoch for staging duties inside a transaction.
    pub(super) fn duty_epoch(&self) -> DutyEpoch {
        self.meta.duty_epoch
    }

    /// Commit `tx` atomically while enforcing page-tx isolation, scope-write confinement,
    /// unconfirmed-save duty gating, list-position retention, dirty observation piggybacking,
    /// and post-commit duty rebinding and event delivery.
    pub(super) async fn commit(&mut self, mut tx: Tx) -> Result<(), AppError> {
        // Never allow a nested non-page commit to move `CURSOR` or `told/` while an open
        // feed page transaction still holds uncommitted writes.
        if !tx.is_page_tx() && self.session.has_dirty_page_tx() && tx.touches_cursor_or_told() {
            return Err(AppError::Store(StoreError::Unavailable));
        }
        // Reject history sub-scope staging through a non-record commit handle before
        // touching reload flags or durable storage.
        if self.sub_scopes.is_none() && !tx.sub_scopes.is_empty() {
            return Err(AppError::Store(StoreError::Corrupt));
        }
        // Dropping the future can lose the store's answer. A successful save resolves
        // only this transaction, even when it runs during a reload.
        let save_needs_reload = std::mem::replace(&mut self.session.save_needs_reload, true);
        // Never commit staged duties while an earlier save's outcome is unconfirmed: the
        // in-memory `next_duty` counter may lag behind durable duties written by that save.
        if save_needs_reload && tx.staged_next_duty().is_some() {
            return Err(AppError::Store(StoreError::Unavailable));
        }
        struct SubScopeGuard<'a> {
            history_index: Option<&'a mut HistoryIndex>,
            sub_scopes: Vec<(String, String)>,
        }

        impl Drop for SubScopeGuard<'_> {
            fn drop(&mut self) {
                if !self.sub_scopes.is_empty()
                    && let Some(history_index) = &mut self.history_index
                {
                    history_index.note_scopes(std::mem::take(&mut self.sub_scopes));
                }
            }
        }

        let sub_scopes = std::mem::take(&mut tx.sub_scopes);
        // Box the list checks and store write so a nested receive step can save on a small stack.
        let result = Box::pin(async {
            if !(tx.is_empty()
                && !self.session.has_dirty_observations()
                && tx.list_positions.is_empty()
                && !tx.advanced_list_cursor)
                && let Err(error) = list_settlement::retain_list_positions(
                    &self.session.reader,
                    &mut self.session.retained_floor,
                    self.meta.epoch.known,
                    self.meta.epoch.recovery_from,
                    &mut tx,
                )
                .await
            {
                self.session.retained_floor = None;
                return Err(error);
            }
            // Persist the latest observed service time atomically inside this same commit until
            // one confirms it durable, even when the sample arrived after `tx` was created
            // (Dispatch spec 10.1). Never split `SERVICE_TIME` into a second commit: if an
            // unchunked batch leaves no headroom, fail before committing so caller writes never
            // persist without the newer verified service time.
            if self.session.service_time_dirty
                && let Some(time) = self.meta.service_time
            {
                tx.put(key::SERVICE_TIME, time)?;
            }
            // An alarm may be raised after this transaction was built. Carry its exact
            // evidence in every commit until one confirms it durable (Dispatch spec 10.1).
            if self.session.alarm_dirty
                && let Some(alarm) = self.meta.alarm
            {
                tx.put(key::ALARM, alarm)?;
            }
            // An independent commit (such as a health notice or detached wait) may have
            // advanced `next_duty` while this transaction was open. Rebind any staged
            // duties above the committed counter before writing the batch.
            tx.rebind_duties(self.next_duty(), self.duty_epoch())?;
            let duties = tx.take_duties();
            // Arm sub-scope noting right before awaiting the store commit: if the commit
            // succeeds, returns `StoreError::Unknown`, or is cancelled mid-await, the guard
            // notes the scopes so cached history sub-scopes never lag durable storage; on a
            // definite pre-commit failure, disarm it so uncommitted scopes are not recorded.
            let mut scope_guard = SubScopeGuard {
                history_index: self.sub_scopes.as_deref_mut(),
                sub_scopes,
            };
            match tx.commit(&self.session.store).await {
                Ok(()) => Ok(duties),
                Err(error) => {
                    if !matches!(error, AppError::Store(StoreError::Unknown)) {
                        scope_guard.sub_scopes.clear();
                    }
                    Err(error)
                }
            }
        })
        .await;
        match result {
            Ok(duties) => {
                self.session.save_needs_reload = save_needs_reload;
                self.session.service_time_dirty = false;
                self.session.alarm_dirty = false;
                duties.apply(self.meta.next_duty, self.meta.duty_epoch, self.events);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::events::{AppEvent, Duty, EventId, KeptDuty};
    use crate::app::records::ShownWrite;
    use crate::app::state::Cursor;
    use crate::store::{Fault, FaultStore, MemoryStore, StateStore};

    const NS: &str = "client/session-test";

    fn epoch() -> FeedEpoch {
        FeedEpoch::new(1, None)
    }

    #[tokio::test]
    async fn test_session_commit_rejects_nested_cursor_write_while_page_tx_dirty() {
        let store = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&store) as Arc<dyn StateStore>);
        let mut session = StoreSession::new(handle, NS.to_owned());
        let mut events = EventDelivery::default();
        let mut history_index = HistoryIndex::default();
        let mut next_duty = 1;
        let duty_epoch = DutyEpoch { epoch: [7; 16] };

        let mut page_tx = session.page_tx();
        page_tx.put("custom/page", &1u64).unwrap();
        assert!(session.has_dirty_page_tx());

        let mut bad_cursor = session.tx();
        bad_cursor.put(key::CURSOR, &Cursor::default()).unwrap();
        let err = session
            .writer(
                CommitMeta {
                    epoch: epoch(),
                    service_time: None,
                    alarm: None,
                    next_duty: &mut next_duty,
                    duty_epoch,
                },
                &mut events,
                Some(&mut history_index),
            )
            .commit(bad_cursor)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
        assert!(!session.save_needs_reload());

        let mut bad_told = session.tx();
        bad_told.put("told/sample", &1u64).unwrap();
        let err = session
            .writer(
                CommitMeta {
                    epoch: epoch(),
                    service_time: None,
                    alarm: None,
                    next_duty: &mut next_duty,
                    duty_epoch,
                },
                &mut events,
                Some(&mut history_index),
            )
            .commit(bad_told)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Store(StoreError::Unavailable)));

        // Unrelated nested non-page commit still succeeds.
        let mut ok_nested = session.tx();
        ok_nested.put("custom/other", &2u64).unwrap();
        session
            .writer(
                CommitMeta {
                    epoch: epoch(),
                    service_time: None,
                    alarm: None,
                    next_duty: &mut next_duty,
                    duty_epoch,
                },
                &mut events,
                Some(&mut history_index),
            )
            .commit(ok_nested)
            .await
            .unwrap();
        assert_eq!(
            session.reader().get::<u64>("custom/other").await.unwrap(),
            Some(2)
        );

        // Once the dirty page tx is flushed and committed, CURSOR writes are permitted again.
        let flushed = session.replace_tx(&mut page_tx);
        session
            .writer(
                CommitMeta {
                    epoch: epoch(),
                    service_time: None,
                    alarm: None,
                    next_duty: &mut next_duty,
                    duty_epoch,
                },
                &mut events,
                Some(&mut history_index),
            )
            .commit(flushed)
            .await
            .unwrap();
        assert!(!session.has_dirty_page_tx());

        let mut good_cursor = session.tx();
        good_cursor
            .put(
                key::CURSOR,
                &Cursor {
                    generation: 1,
                    seq: 9,
                    ..Cursor::default()
                },
            )
            .unwrap();
        session
            .writer(
                CommitMeta {
                    epoch: epoch(),
                    service_time: None,
                    alarm: None,
                    next_duty: &mut next_duty,
                    duty_epoch,
                },
                &mut events,
                Some(&mut history_index),
            )
            .commit(good_cursor)
            .await
            .unwrap();
        assert_eq!(
            session
                .reader()
                .get::<Cursor>(key::CURSOR)
                .await
                .unwrap()
                .map(|c| c.seq),
            Some(9)
        );
    }

    #[tokio::test]
    async fn test_session_commit_rejects_staged_duty_while_save_needs_reload() {
        let backing = Arc::new(MemoryStore::new());
        let store = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::None,
        ));
        let handle = StoreHandle::inline(Arc::clone(&store) as Arc<dyn StateStore>);
        let mut session = StoreSession::new(handle, NS.to_owned());
        let mut events = EventDelivery::default();
        let mut next_duty = 1;
        let duty_epoch = DutyEpoch { epoch: [8; 16] };

        session.mark_save_needs_reload();
        assert!(session.require_loaded().is_err());

        let mut duty_tx = session.tx();
        duty_tx
            .stage_duty(
                next_duty,
                duty_epoch,
                vec!["sample".to_owned()],
                Duty::MessageUndelivered {
                    msg_id: "blocked".to_owned(),
                    resend: false,
                },
            )
            .unwrap();
        let err = session
            .test_writer(epoch(), &mut next_duty, duty_epoch, &mut events)
            .commit(duty_tx)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
        assert_eq!(store.commits(), 0);
        assert!(session.save_needs_reload());
        assert_eq!(next_duty, 1);
        assert!(events.pending().is_empty());

        // Duty-free observation saves remain allowed during reload and preserve `save_needs_reload`.
        let mut obs_tx = session.tx();
        obs_tx.put("custom/obs", &42u64).unwrap();
        session
            .test_writer(epoch(), &mut next_duty, duty_epoch, &mut events)
            .commit(obs_tx)
            .await
            .unwrap();
        assert_eq!(store.commits(), 1);
        assert!(session.save_needs_reload());
        assert_eq!(
            session.reader().get::<u64>("custom/obs").await.unwrap(),
            Some(42)
        );
    }

    #[tokio::test]
    async fn test_session_commit_piggybacks_dirty_observations_and_retains_on_failure() {
        let backing = Arc::new(MemoryStore::new());
        let store = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        let handle = StoreHandle::inline(Arc::clone(&store) as Arc<dyn StateStore>);
        let mut session = StoreSession::new(handle, NS.to_owned());
        let mut events = EventDelivery::default();
        let mut next_duty = 1;
        let duty_epoch = DutyEpoch { epoch: [9; 16] };

        let sample = ServiceTime {
            key: [3; 32],
            highest_ms: 55_000,
            offset_ms: Some(-10),
        };
        let alarm = Alarm::Rollback {
            reason: "fork".to_owned(),
        };
        session.mark_service_time_dirty();
        session.mark_alarm_dirty();
        assert!(session.has_dirty_observations());

        // Failing commit leaves both dirty flags set and persists nothing.
        let mut tx_fail = session.tx();
        tx_fail.put("custom/x", &1u64).unwrap();
        let err = session
            .writer(
                CommitMeta {
                    epoch: epoch(),
                    service_time: Some(&sample),
                    alarm: Some(&alarm),
                    next_duty: &mut next_duty,
                    duty_epoch,
                },
                &mut events,
                None,
            )
            .commit(tx_fail)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
        assert!(session.service_time_dirty());
        assert!(session.alarm_dirty());
        assert!(session.save_needs_reload());
        assert_eq!(
            session
                .reader()
                .get::<ServiceTime>(key::SERVICE_TIME)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            session.reader().get::<Alarm>(key::ALARM).await.unwrap(),
            None
        );

        // Once the store succeeds, both observations piggyback atomically and flags clear.
        let mut tx_ok = session.tx();
        tx_ok.put("custom/y", &2u64).unwrap();
        session
            .writer(
                CommitMeta {
                    epoch: epoch(),
                    service_time: Some(&sample),
                    alarm: Some(&alarm),
                    next_duty: &mut next_duty,
                    duty_epoch,
                },
                &mut events,
                None,
            )
            .commit(tx_ok)
            .await
            .unwrap();
        assert!(!session.service_time_dirty());
        assert!(!session.alarm_dirty());
        assert!(!session.has_dirty_observations());
        assert_eq!(
            session
                .reader()
                .get::<ServiceTime>(key::SERVICE_TIME)
                .await
                .unwrap(),
            Some(sample)
        );
        assert_eq!(
            session.reader().get::<Alarm>(key::ALARM).await.unwrap(),
            Some(alarm)
        );
        assert_eq!(
            session.reader().get::<u64>("custom/y").await.unwrap(),
            Some(2)
        );
    }

    #[tokio::test]
    async fn test_session_commit_rebinds_duties_and_delivers_only_after_commit() {
        let backing = Arc::new(MemoryStore::new());
        let store = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        let handle = StoreHandle::inline(Arc::clone(&store) as Arc<dyn StateStore>);
        let mut session = StoreSession::new(handle, NS.to_owned());
        let mut events = EventDelivery::default();
        let duty_epoch = DutyEpoch { epoch: [10; 16] };

        // Stage a duty and an informational report at base counter 1, then advance `next_duty`
        // to 4 (simulating an independent interleaved commit).
        let mut tx = session.tx();
        tx.stage_duty(
            1,
            duty_epoch,
            vec!["sample".to_owned()],
            Duty::MessageUndelivered {
                msg_id: "m1".to_owned(),
                resend: false,
            },
        )
        .unwrap();
        tx.report(AppEvent::PushRemoved);

        // Failing commit must neither advance `next_duty` nor deliver queued events.
        let mut next_duty = 4;
        assert!(
            session
                .test_writer(epoch(), &mut next_duty, duty_epoch, &mut events)
                .commit(tx)
                .await
                .is_err()
        );
        assert_eq!(next_duty, 4);
        assert!(events.pending().is_empty());

        // Clear reload state and succeed: duty rebinds to ID 4, persists under `duty/4`, and
        // both the rebound duty and staged informational event are delivered only post-commit.
        session.clear_reloaded();
        let mut tx2 = session.tx();
        tx2.stage_duty(
            1,
            duty_epoch,
            vec!["sample".to_owned()],
            Duty::MessageUndelivered {
                msg_id: "m2".to_owned(),
                resend: true,
            },
        )
        .unwrap();
        tx2.report(AppEvent::PushRemoved);
        session
            .test_writer(epoch(), &mut next_duty, duty_epoch, &mut events)
            .commit(tx2)
            .await
            .unwrap();
        assert_eq!(next_duty, 5);
        assert_eq!(
            session
                .reader()
                .get::<KeptDuty>(&key::duty(1))
                .await
                .unwrap(),
            None
        );
        assert!(
            session
                .reader()
                .get::<KeptDuty>(&key::duty(4))
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            session.reader().get::<u64>(key::DUTY_NEXT).await.unwrap(),
            Some(5)
        );
        let delivered = events.take_report();
        assert_eq!(delivered.len(), 2);
        assert_eq!(delivered[0].id().map(|id| id.counter()), Some(4));
        assert_eq!(delivered[1], AppEvent::PushRemoved);
    }

    #[tokio::test]
    async fn test_commit_writer_without_scopes_rejects_sub_scopes_and_forwards_when_scoped() {
        let backing = Arc::new(MemoryStore::new());
        let store = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        let handle = StoreHandle::inline(Arc::clone(&store) as Arc<dyn StateStore>);
        let mut session = StoreSession::new(handle, NS.to_owned());
        let mut events = EventDelivery::default();
        let mut next_duty = 1;
        let duty_epoch = DutyEpoch { epoch: [11; 16] };

        let mut tx = session.tx();
        tx.put("custom/record", &1u64).unwrap();
        tx.sub_scopes
            .push(("sample".to_owned(), "sample/child".to_owned()));

        // Non-record writer (`sub_scopes: None`) fails closed without touching the store or
        // setting `save_needs_reload`.
        let err = session
            .test_writer(epoch(), &mut next_duty, duty_epoch, &mut events)
            .commit(tx)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Store(StoreError::Corrupt)));
        assert_eq!(store.commits(), 0);
        assert!(!session.save_needs_reload());
        assert_eq!(
            session.reader().get::<u64>("custom/record").await.unwrap(),
            None
        );

        // Definite pre-commit failure (`StoreError::Unavailable`) disarms `SubScopeGuard` so
        // uncommitted `tx.sub_scopes` are not recorded; uncertain `StoreError::Unknown` is
        // covered separately in `test_commit_notes_sub_scopes_before_uncertain_failure_and_tracks_dirty_time`.
        let mut history_index = HistoryIndex::default();
        history_index.seed_scanned_collection_for_test("sample");
        let mut tx_fail = session.tx();
        tx_fail.put("custom/record", &2u64).unwrap();
        tx_fail
            .sub_scopes
            .push(("sample".to_owned(), "sample/child".to_owned()));
        let err = session
            .writer(
                CommitMeta {
                    epoch: epoch(),
                    service_time: None,
                    alarm: None,
                    next_duty: &mut next_duty,
                    duty_epoch,
                },
                &mut events,
                Some(&mut history_index),
            )
            .commit(tx_fail)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
        assert!(!history_index.has_sub_scope_for_test("sample", "sample/child"));

        // Retry succeeds and leaves `HistoryIndex` recording the scope cleanly.
        session.clear_reloaded();
        let mut tx2 = session.tx();
        tx2.put("custom/record", &2u64).unwrap();
        tx2.sub_scopes
            .push(("sample".to_owned(), "sample/child".to_owned()));
        session
            .writer(
                CommitMeta {
                    epoch: epoch(),
                    service_time: None,
                    alarm: None,
                    next_duty: &mut next_duty,
                    duty_epoch,
                },
                &mut events,
                Some(&mut history_index),
            )
            .commit(tx2)
            .await
            .unwrap();
        assert_eq!(store.commits(), 2);
        assert_eq!(
            session.reader().get::<u64>("custom/record").await.unwrap(),
            Some(2)
        );
        assert!(history_index.has_sub_scope_for_test("sample", "sample/child"));
    }

    #[tokio::test]
    async fn test_commit_writer_delivers_report_only_empty_tx_without_store_commit() {
        let backing = Arc::new(MemoryStore::new());
        let store = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::None,
        ));
        let handle = StoreHandle::inline(Arc::clone(&store) as Arc<dyn StateStore>);
        let mut session = StoreSession::new(handle, NS.to_owned());
        let mut events = EventDelivery::default();
        let mut next_duty = 1;
        let duty_epoch = DutyEpoch { epoch: [14; 16] };

        let key = [44; 32];
        let write = ShownWrite {
            version: pubky_dispatch_core::ops::RecordVersion::new(1, 3),
            authenticated: false,
            item_hash: [45; 32],
            writer: [46; 16],
        };
        let mut tx = session.tx();
        tx.arm_reload();
        tx.report(AppEvent::RecordShownOlder { key, write });
        assert!(tx.is_empty());
        assert!(tx.has_effects());

        store.fail_get(key::CURSOR.as_bytes(), 0);
        let gets_before = store.gets();
        let scans_before = store.scans();
        session
            .test_writer(epoch(), &mut next_duty, duty_epoch, &mut events)
            .commit(tx)
            .await
            .unwrap();
        assert_eq!(store.commits(), 0);
        assert_eq!(store.gets(), gets_before);
        assert_eq!(store.scans(), scans_before);
        assert!(store.withdraw_failing_get());
        assert!(!session.needs_reload());
        assert_eq!(
            events.take_report(),
            vec![AppEvent::RecordShownOlder { key, write }]
        );

        // Even on an empty report-only tx, a non-record writer still rejects `sub_scopes`.
        let mut bad_empty = session.tx();
        bad_empty.report(AppEvent::RecordShownOlder { key, write });
        bad_empty
            .sub_scopes
            .push(("sample".into(), "sample/child".into()));
        let err = session
            .test_writer(epoch(), &mut next_duty, duty_epoch, &mut events)
            .commit(bad_empty)
            .await
            .unwrap_err();
        assert_eq!(err, AppError::Store(StoreError::Corrupt));
        assert!(events.pending().is_empty());

        // When `service_time_dirty` is set on a report-only `tx`, the commit carries
        // `SERVICE_TIME` atomically and must NOT deliver `RecordShownOlder` on failure or
        // `StoreError::Unknown`; reload + replay delivers it once with `SERVICE_TIME` durable.
        for fault in [Fault::FailBefore(1), Fault::FailAfter(1)] {
            let backing = Arc::new(MemoryStore::new());
            let store = Arc::new(FaultStore::new(
                Arc::clone(&backing) as Arc<dyn StateStore>,
                fault,
            ));
            let mut session = StoreSession::new(
                StoreHandle::inline(Arc::clone(&store) as Arc<dyn StateStore>),
                NS.to_owned(),
            );
            let mut events = EventDelivery::default();
            let mut next_duty = 1;
            let sample = ServiceTime {
                key: [7; 32],
                highest_ms: 88_000,
                offset_ms: Some(0),
            };
            session.mark_service_time_dirty();

            let mut tx_fail = session.tx();
            tx_fail.report(AppEvent::RecordShownOlder { key, write });
            assert!(tx_fail.is_empty());
            assert!(tx_fail.has_effects());

            let err = session
                .writer(
                    CommitMeta {
                        epoch: epoch(),
                        service_time: Some(&sample),
                        alarm: None,
                        next_duty: &mut next_duty,
                        duty_epoch,
                    },
                    &mut events,
                    None,
                )
                .commit(tx_fail)
                .await
                .unwrap_err();
            let expected_unknown = matches!(fault, Fault::FailAfter(_));
            assert_eq!(
                matches!(err, AppError::Store(StoreError::Unknown)),
                expected_unknown
            );
            assert!(session.save_needs_reload());
            assert!(session.service_time_dirty());
            assert!(events.pending().is_empty());
            assert_eq!(store.commits(), 1);

            session.clear_reloaded();
            if !expected_unknown {
                session.mark_service_time_dirty();
            }
            let mut tx_ok = session.tx();
            tx_ok.report(AppEvent::RecordShownOlder { key, write });
            session
                .writer(
                    CommitMeta {
                        epoch: epoch(),
                        service_time: Some(&sample),
                        alarm: None,
                        next_duty: &mut next_duty,
                        duty_epoch,
                    },
                    &mut events,
                    None,
                )
                .commit(tx_ok)
                .await
                .unwrap();
            assert!(!session.service_time_dirty());
            assert_eq!(
                session
                    .reader()
                    .get::<ServiceTime>(key::SERVICE_TIME)
                    .await
                    .unwrap(),
                Some(sample)
            );
            assert_eq!(
                events.take_report(),
                vec![AppEvent::RecordShownOlder { key, write }]
            );
        }
    }

    #[test]
    fn test_open_page_guard_rejects_reentry_and_clears_on_drop() {
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let session = StoreSession::new(store, NS.to_owned());
        assert!(!session.page_open());
        {
            let _guard = session.try_enter_page().unwrap();
            assert!(session.page_open());
            // Re-entrant entry fails closed without clearing `page_open`.
            assert!(matches!(
                session.try_enter_page(),
                Err(AppError::InvalidData(_))
            ));
            assert!(session.page_open());
        }
        assert!(!session.page_open());
        // Dropping the outer guard restores clean entry for the next page.
        let _next = session.try_enter_page().unwrap();
        assert!(session.page_open());
    }

    #[tokio::test]
    async fn test_commit_inactive_chunk_and_initial_snapshot_reject_live_session_state() {
        let backing = Arc::new(MemoryStore::new());
        let store = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::None,
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&store) as Arc<dyn StateStore>),
            NS.to_owned(),
        );
        let duty_epoch = DutyEpoch { epoch: [15; 16] };

        // Reject page transaction.
        let mut page_tx = session.page_tx();
        page_tx.put("loss/l/1/a", &1u64).unwrap();
        assert!(matches!(
            session.commit_inactive_chunk(page_tx).await,
            Err(AppError::InvalidData(_))
        ));

        // Reject CURSOR write.
        let mut cursor_tx = session.tx();
        cursor_tx.put(key::CURSOR, &Cursor::default()).unwrap();
        assert!(matches!(
            session.commit_inactive_chunk(cursor_tx).await,
            Err(AppError::InvalidData(_))
        ));

        // Reject told/ write.
        let mut told_tx = session.tx();
        told_tx.put("told/sample", &1u64).unwrap();
        assert!(matches!(
            session.commit_inactive_chunk(told_tx).await,
            Err(AppError::InvalidData(_))
        ));

        // Reject staged duty.
        let mut duty_tx = session.tx();
        duty_tx
            .stage_duty(
                1,
                duty_epoch,
                vec!["sample".into()],
                Duty::MessageUndelivered {
                    msg_id: "m1".into(),
                    resend: false,
                },
            )
            .unwrap();
        assert!(matches!(
            session.commit_inactive_chunk(duty_tx).await,
            Err(AppError::InvalidData(_))
        ));

        // Reject staged report.
        let mut report_tx = session.tx();
        report_tx.put("loss/l/1/b", &1u64).unwrap();
        report_tx.report(AppEvent::PushRemoved);
        assert!(matches!(
            session.commit_inactive_chunk(report_tx).await,
            Err(AppError::InvalidData(_))
        ));

        // Reject sub_scopes.
        let mut scope_tx = session.tx();
        scope_tx.put("loss/l/1/c", &1u64).unwrap();
        scope_tx
            .sub_scopes
            .push(("sample".into(), "sample/child".into()));
        assert!(matches!(
            session.commit_inactive_chunk(scope_tx).await,
            Err(AppError::InvalidData(_))
        ));

        // Reject list_positions and advanced_list_cursor on both inactive chunk and initial snapshot.
        let mut list_pos_tx = session.tx();
        list_pos_tx.put("loss/l/1/d", &1u64).unwrap();
        list_pos_tx.list_positions.insert(
            "listpos/a".into(),
            FeedPosition {
                generation: 1,
                seq: 1,
            },
        );
        assert!(matches!(
            session.commit_inactive_chunk(list_pos_tx).await,
            Err(AppError::InvalidData(_))
        ));

        let mut list_cur_tx = session.tx();
        list_cur_tx.put("loss/l/1/e", &1u64).unwrap();
        list_cur_tx.advanced_list_cursor = true;
        assert!(matches!(
            session.commit_inactive_chunk(list_cur_tx).await,
            Err(AppError::InvalidData(_))
        ));

        let mut snap_pos_tx = Tx::new(NS);
        snap_pos_tx.put(key::CURSOR, &Cursor::default()).unwrap();
        snap_pos_tx.list_positions.insert(
            "listpos/b".into(),
            FeedPosition {
                generation: 1,
                seq: 2,
            },
        );
        assert!(matches!(
            session.commit_initial_snapshot(snap_pos_tx).await,
            Err(AppError::InvalidData(_))
        ));

        let mut snap_cur_tx = Tx::new(NS);
        snap_cur_tx.put(key::CURSOR, &Cursor::default()).unwrap();
        snap_cur_tx.advanced_list_cursor = true;
        assert!(matches!(
            session.commit_initial_snapshot(snap_cur_tx).await,
            Err(AppError::InvalidData(_))
        ));

        // None of the rejected transactions touched the backing store.
        assert_eq!(store.commits(), 0);

        // A legitimate inactive-bank chunk commits cleanly.
        let mut ok_chunk = Tx::new(NS);
        ok_chunk.put("loss/l/1/row", &42u64).unwrap();
        session.commit_inactive_chunk(ok_chunk).await.unwrap();
        assert_eq!(store.commits(), 1);
        assert_eq!(
            session.reader().get::<u64>("loss/l/1/row").await.unwrap(),
            Some(42)
        );

        // `commit_initial_snapshot` allows CURSOR on an idle session, but rejects an open page
        // or dirty observations.
        {
            let _guard = session.try_enter_page().unwrap();
            let mut tx = Tx::new(NS);
            tx.put(key::CURSOR, &Cursor::default()).unwrap();
            assert!(matches!(
                session.commit_initial_snapshot(tx).await,
                Err(AppError::InvalidData(_))
            ));
        }
        session.mark_service_time_dirty();
        let mut tx = Tx::new(NS);
        tx.put(key::CURSOR, &Cursor::default()).unwrap();
        assert!(matches!(
            session.commit_initial_snapshot(tx).await,
            Err(AppError::InvalidData(_))
        ));
        assert_eq!(store.commits(), 1);

        session.clear_service_time_dirty();
        let mut snap = Tx::new(NS);
        snap.put(key::CURSOR, &Cursor::default()).unwrap();
        session.commit_initial_snapshot(snap).await.unwrap();
        assert_eq!(store.commits(), 2);
    }

    async fn reload_and_replay_duties(
        session: &mut StoreSession,
        events: &mut EventDelivery,
        duty_epoch: DutyEpoch,
    ) -> u64 {
        let reader = session.reader();
        let next_duty = reader.get::<u64>(key::DUTY_NEXT).await.unwrap().unwrap();
        let mut kept = Vec::new();
        for (raw_n, entry) in reader.scan::<KeptDuty>(key::DUTY_PREFIX).await.unwrap() {
            let n: u64 = raw_n.parse().unwrap();
            kept.push((n, entry));
        }
        kept.sort_by_key(|(n, _)| *n);
        let mut replayed = Vec::with_capacity(kept.len());
        for (n, entry) in kept {
            events.note([(n, entry.to)]);
            replayed.push(entry.duty.event(EventId::new(duty_epoch.epoch, n)));
        }
        events.replay(replayed);
        session.clear_reloaded();
        next_duty
    }

    #[tokio::test]
    async fn test_session_commit_unknown_outcome_blocks_duties_until_reload_and_replays_once() {
        let backing = Arc::new(MemoryStore::new());
        let store = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailAfter(1),
        ));
        let handle = StoreHandle::inline(Arc::clone(&store) as Arc<dyn StateStore>);
        let mut session = StoreSession::new(handle, NS.to_owned());
        let mut events = EventDelivery::default();
        let mut next_duty = 1;
        let duty_epoch = DutyEpoch { epoch: [12; 16] };

        let mut tx = session.tx();
        tx.stage_duty(
            next_duty,
            duty_epoch,
            vec!["sample".to_owned()],
            Duty::MessageUndelivered {
                msg_id: "lost-ack".to_owned(),
                resend: false,
            },
        )
        .unwrap();
        let err = session
            .test_writer(epoch(), &mut next_duty, duty_epoch, &mut events)
            .commit(tx)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Store(StoreError::Unknown)));
        assert!(session.save_needs_reload());
        assert!(session.needs_reload());
        assert_eq!(next_duty, 1);
        assert!(events.pending().is_empty());
        assert_eq!(
            session.reader().get::<u64>(key::DUTY_NEXT).await.unwrap(),
            Some(2)
        );
        assert!(
            session
                .reader()
                .get::<KeptDuty>(&key::duty(1))
                .await
                .unwrap()
                .is_some()
        );

        // Subsequent duty-staging commit fails closed without hitting the store or reusing ID 1.
        let mut blocked_tx = session.tx();
        blocked_tx
            .stage_duty(
                next_duty,
                duty_epoch,
                vec!["sample".to_owned()],
                Duty::MessageUndelivered {
                    msg_id: "would-collide".to_owned(),
                    resend: false,
                },
            )
            .unwrap();
        let blocked = session
            .test_writer(epoch(), &mut next_duty, duty_epoch, &mut events)
            .commit(blocked_tx)
            .await
            .unwrap_err();
        assert!(matches!(blocked, AppError::Store(StoreError::Unavailable)));
        assert_eq!(store.commits(), 1);

        // Reload durable DUTY_NEXT and replay stored duties: lost duty is delivered once,
        // and the next commit allocates duty 2 without overwriting duty 1.
        next_duty = reload_and_replay_duties(&mut session, &mut events, duty_epoch).await;
        assert_eq!(next_duty, 2);
        assert!(!session.save_needs_reload());
        let first_report = events.take_report();
        assert_eq!(first_report.len(), 1);
        assert_eq!(first_report[0].id().map(|id| id.counter()), Some(1));

        let mut next_tx = session.tx();
        next_tx
            .stage_duty(
                next_duty,
                duty_epoch,
                vec!["sample".to_owned()],
                Duty::MessageUndelivered {
                    msg_id: "after-reload".to_owned(),
                    resend: true,
                },
            )
            .unwrap();
        session
            .test_writer(epoch(), &mut next_duty, duty_epoch, &mut events)
            .commit(next_tx)
            .await
            .unwrap();
        assert_eq!(next_duty, 3);
        assert_eq!(
            session.reader().get::<u64>(key::DUTY_NEXT).await.unwrap(),
            Some(3)
        );
        let second_report = events.take_report();
        assert_eq!(second_report.len(), 1);
        assert_eq!(second_report[0].id().map(|id| id.counter()), Some(2));
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_session_commit_cancelled_mid_await_blocks_duties_until_reload() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

        use crate::store::{AcquireOutcome, CommitOutcome, KeyValue, StoreOwner, WriteBatch};

        struct GatedApplyStore {
            inner: Arc<MemoryStore>,
            applied: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
            release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
            commits: AtomicUsize,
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
                self.commits.fetch_add(1, AtomicOrdering::SeqCst);
                self.inner.commit(batch)?;
                if let Some(tx) = self.applied.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release.lock().unwrap().take() {
                    let _ = rx.recv();
                }
                Ok(())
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

        let backing = Arc::new(MemoryStore::new());
        let (applied_tx, applied_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let store = Arc::new(GatedApplyStore {
            inner: Arc::clone(&backing),
            applied: Mutex::new(Some(applied_tx)),
            release: Mutex::new(Some(release_rx)),
            commits: AtomicUsize::new(0),
        });
        let handle = StoreHandle::blocking(Arc::clone(&store) as Arc<dyn StateStore>);
        let mut session = StoreSession::new(handle, NS.to_owned());
        let mut events = EventDelivery::default();
        let mut next_duty = 1;
        let duty_epoch = DutyEpoch { epoch: [13; 16] };

        let mut tx = session.tx();
        tx.stage_duty(
            next_duty,
            duty_epoch,
            vec!["sample".to_owned()],
            Duty::MessageUndelivered {
                msg_id: "cancelled-mid-await".to_owned(),
                resend: false,
            },
        )
        .unwrap();

        {
            let mut writer = session.writer(
                CommitMeta {
                    epoch: epoch(),
                    service_time: None,
                    alarm: None,
                    next_duty: &mut next_duty,
                    duty_epoch,
                },
                &mut events,
                None,
            );
            let commit = writer.commit(tx);
            tokio::pin!(commit);
            tokio::select! {
                biased;
                _ = applied_rx => {}
                res = &mut commit => {
                    panic!("commit completed before gate released: {res:?}");
                }
            }
        }
        let _ = release_tx.send(());

        // Dropping the in-flight commit after store apply leaves `save_needs_reload` armed,
        // `duty/1` durable on disk, and in-memory `next_duty` / `events` unadvanced.
        assert!(session.save_needs_reload());
        assert!(session.needs_reload());
        assert_eq!(next_duty, 1);
        assert!(events.pending().is_empty());
        assert_eq!(
            session.reader().get::<u64>(key::DUTY_NEXT).await.unwrap(),
            Some(2)
        );
        assert!(
            session
                .reader()
                .get::<KeptDuty>(&key::duty(1))
                .await
                .unwrap()
                .is_some()
        );

        // Subsequent duty-staging commit fails closed until reloaded.
        let mut blocked_tx = session.tx();
        blocked_tx
            .stage_duty(
                next_duty,
                duty_epoch,
                vec!["sample".to_owned()],
                Duty::MessageUndelivered {
                    msg_id: "blocked-after-cancel".to_owned(),
                    resend: false,
                },
            )
            .unwrap();
        let blocked = session
            .writer(
                CommitMeta {
                    epoch: epoch(),
                    service_time: None,
                    alarm: None,
                    next_duty: &mut next_duty,
                    duty_epoch,
                },
                &mut events,
                None,
            )
            .commit(blocked_tx)
            .await
            .unwrap_err();
        assert!(matches!(blocked, AppError::Store(StoreError::Unavailable)));
        assert_eq!(store.commits.load(AtomicOrdering::SeqCst), 1);

        // Reload + replay recovers duty 1 once and allocates duty 2 next.
        next_duty = reload_and_replay_duties(&mut session, &mut events, duty_epoch).await;
        assert_eq!(next_duty, 2);
        let first_report = events.take_report();
        assert_eq!(first_report.len(), 1);
        assert_eq!(first_report[0].id().map(|id| id.counter()), Some(1));

        let mut next_tx = session.tx();
        next_tx
            .stage_duty(
                next_duty,
                duty_epoch,
                vec!["sample".to_owned()],
                Duty::MessageUndelivered {
                    msg_id: "post-cancel-reload".to_owned(),
                    resend: false,
                },
            )
            .unwrap();
        session
            .writer(
                CommitMeta {
                    epoch: epoch(),
                    service_time: None,
                    alarm: None,
                    next_duty: &mut next_duty,
                    duty_epoch,
                },
                &mut events,
                None,
            )
            .commit(next_tx)
            .await
            .unwrap();
        assert_eq!(next_duty, 3);
        let second_report = events.take_report();
        assert_eq!(second_report.len(), 1);
        assert_eq!(second_report[0].id().map(|id| id.counter()), Some(2));
    }

    #[tokio::test]
    async fn test_store_session_reader_ref_tracks_set_store() {
        let store1 = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let store2 = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let mut tx1 = Tx::new(NS);
        tx1.put_raw("k", b"from-1".to_vec()).unwrap();
        tx1.commit(&store1).await.unwrap();
        let mut tx2 = Tx::new(NS);
        tx2.put_raw("k", b"from-2".to_vec()).unwrap();
        tx2.commit(&store2).await.unwrap();

        let mut session = StoreSession::new(store1, NS.to_owned());
        assert_eq!(
            session.reader_ref().get_raw(b"k").await.unwrap(),
            Some(b"from-1".to_vec())
        );
        session.set_store(store2);
        assert_eq!(
            session.reader_ref().get_raw(b"k").await.unwrap(),
            Some(b"from-2".to_vec())
        );
    }

    #[tokio::test]
    async fn test_commit_notes_sub_scopes_before_uncertain_failure_and_tracks_dirty_time() {
        use crate::app::events::EPOCH_LEN;

        let backing = Arc::new(MemoryStore::new());
        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::None,
        ));
        fault.apply_put_once_as_unknown(b"rec/");
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            NS.to_owned(),
        );
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [7; EPOCH_LEN],
        };
        let mut history = HistoryIndex::default();
        history.seed_scanned_collection_for_test("sample.items");

        let mut tx = session.tx();
        tx.put_raw("rec/k", b"v".to_vec()).unwrap();
        tx.sub_scopes
            .push(("sample.items".into(), "sample-a/sub".into()));
        let err = session
            .writer(
                CommitMeta {
                    epoch: epoch(),
                    service_time: None,
                    alarm: None,
                    next_duty: &mut next_duty,
                    duty_epoch,
                },
                &mut events,
                Some(&mut history),
            )
            .commit(tx)
            .await
            .unwrap_err();
        assert_eq!(err, AppError::Store(StoreError::Unknown));
        assert!(
            history.has_sub_scope_for_test("sample.items", "sample-a/sub"),
            "uncertain commit must not leave cached history sub-scopes stale"
        );

        // Dirty verified service time marks even an empty transaction as having commit work.
        session.clear_reloaded();
        let empty = session.tx();
        assert!(!session.has_dirty_observations());
        session.mark_service_time_dirty();
        let writer = session.writer(
            CommitMeta {
                epoch: epoch(),
                service_time: None,
                alarm: None,
                next_duty: &mut next_duty,
                duty_epoch,
            },
            &mut events,
            None,
        );
        assert!(writer.has_commit_work(&empty));
    }
}
