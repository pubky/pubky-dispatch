//! The pause of a copy of the app that another copy took over from (Dispatch spec 3.6).
//!
//! Another copy of the app's state, such as one restored on another device, holds the same
//! keys. It shows itself by a receive key: a registration of the own app whose key no device
//! of the app made means that another copy registered it, and this one is left behind. The
//! rule is the same wherever the app meets it:
//!
//! - in its feed ([`App::own_registration`]);
//! - in a `409 conflict` answering its own registration ([`App::registered_elsewhere`]);
//! - in its own entry in the directory: at the next service after a move, and once before the
//!   first write or backup after a load or a provider loss ([`App::check_own_key`]);
//! - at a device sync that neither knows a key another device was said to have made nor
//!   brings one above it.
//!
//! Only one above the app's own newest registered key is that sign: below it, this copy is
//! the one that took over. A key whose registration went unanswered doesn't count, and after
//! a provider loss none does until the next service registers one. A restore takes what it
//! finds as the app's own until its own key is registered ([`shows_another_copy`]).
//!
//! The pause is kept in the store (`pause`) with a duty event that tells the host
//! ([`AppEvent::RegisteredElsewhere`]). Only a restore on this device ends it, whose commit
//! deletes the app's namespace.

use std::collections::BTreeMap;

use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::ReceiveKeyRecord;
use serde::{Deserialize, Serialize};

use super::events::Duty;
use super::peer::PeerRequests;
use super::records::store::DutyCursor;
use super::session::CommitWriter;
use super::state::{HeldKey, JoinStep, LeaveState, Reader, RegStatus, RestoreState, Tx, key};
use super::{App, AppError, Refusal};
use crate::client::answers::OwnDirectory;

#[cfg(doc)]
use super::AppEvent;

/// The app's pause (Dispatch spec 3.6): another copy of the app registered a receive key, so
/// that copy goes on and this one doesn't.
///
/// Kept until a restore on this device ([`App::restore`]), whose commit deletes it; no other
/// call ends it. While it stands the app writes nothing to a Dispatch or the Homeserver and
/// reads no further in its feed: such calls are refused with [`Refusal::Paused`], as are
/// [`App::may_attempt`], [`App::backup`], [`App::backup_layered`], a two-step [`App::leave`]
/// and the end of reconcile mode. An immediate leave only deletes the keys on this device.
/// What the app holds stays readable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Pause {
    /// The number of the receive key the other copy registered.
    pub n: u64,
    /// The device clock when this copy learned of it.
    pub seen_at_ms: u64,
}

/// Candidate foreign receive-key registration that may trigger a pause (Dispatch spec 3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PauseCandidate {
    pub(crate) n: u64,
    pub(crate) kid: [u8; 8],
    pub(crate) at_ms: Option<u64>,
}

/// Outcome of staging a pause in `tx` against the persisted `kid/` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PauseStage {
    /// Another session of this store already registered `kid`; caller must request reload and
    /// return [`Refusal::NotNow`].
    ReloadNeeded,
    /// Pause, optional unanswered-leave cleanup, and [`Duty::RegisteredElsewhere`] staged in `tx`.
    Staged(Pause),
}

/// Outcome of staging and committing a pause through [`CommitWriter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PauseCommit {
    /// Another session of this store already registered the candidate `kid`; nothing was
    /// committed and the caller must request a reload.
    ReloadNeeded,
    /// The pause committed durably and was applied to in-memory state.
    Paused,
}

/// Refusal returned when another session of the same store already persisted the foreign key.
pub(super) fn pause_reload_refusal() -> AppError {
    Refusal::NotNow(
        "another session of this app's store registered a receive key: call again".into(),
    )
    .into()
}

/// Whether `n` is above the newest registered receive key in `receive_keys`.
pub(crate) fn above_registered(receive_keys: &BTreeMap<u64, HeldKey>, n: u64) -> bool {
    receive_keys
        .values()
        .filter(|held| held.registered)
        .all(|held| held.key.n < n)
}

/// Whether an unknown registration `n` shows that another copy of the app took over
/// (Dispatch spec 3.6): one above the newest registered key, unless a restore still has to
/// register its own key.
pub(crate) fn shows_another_copy(
    restore: Option<&RestoreState>,
    receive_keys: &BTreeMap<u64, HeldKey>,
    n: u64,
) -> bool {
    !restore.is_some_and(|r| r.key_open) && above_registered(receive_keys, n)
}

/// Return `leave` only once the service has answered it.
pub(crate) fn answered_leave(leave: Option<LeaveState>) -> Option<LeaveState> {
    leave.filter(|l| l.left_at_ms.is_some())
}

/// Stage the pause for `candidate` in `tx`, clearing an unanswered leave and staging
/// [`Duty::RegisteredElsewhere`]. Returns [`PauseStage::ReloadNeeded`] if another session of
/// this store already persisted `candidate.kid`.
pub(crate) async fn stage_pause(
    reader: &Reader,
    leave: Option<LeaveState>,
    now_ms: impl FnOnce() -> u64,
    duty: DutyCursor,
    recipients: Vec<String>,
    candidate: PauseCandidate,
    tx: &mut Tx,
) -> Result<PauseStage, AppError> {
    if reader.exists(&key::kid(&candidate.kid)).await? {
        return Ok(PauseStage::ReloadNeeded);
    }
    let pause = Pause {
        n: candidate.n,
        seen_at_ms: now_ms(),
    };
    tx.put(key::PAUSE, &pause)?;
    if answered_leave(leave).is_none() {
        tx.delete(key::LEAVE)?;
    }
    tx.stage_duty(
        duty.next,
        duty.epoch,
        recipients,
        Duty::RegisteredElsewhere {
            n: candidate.n,
            at_ms: candidate.at_ms,
        },
    )?;
    Ok(PauseStage::Staged(pause))
}

/// Apply a committed [`Pause`] to in-memory pause, leave, and peer-request pagination state.
pub(crate) fn apply_pause(
    pause: Pause,
    state_pause: &mut Option<Pause>,
    leave: &mut Option<LeaveState>,
    peer_requests: &mut PeerRequests,
) {
    peer_requests.forget_page();
    *state_pause = Some(pause);
    *leave = answered_leave(*leave);
}

/// Stage and commit a pause for `candidate` through `writer`, applying in-memory pause/leave/
/// peer-request state only after the durable commit succeeds.
#[allow(clippy::too_many_arguments)]
pub(super) async fn commit_pause(
    candidate: PauseCandidate,
    now_ms: impl FnOnce() -> u64,
    recipients: Vec<String>,
    mut tx: Tx,
    writer: &mut CommitWriter<'_>,
    state_pause: &mut Option<Pause>,
    state_leave: &mut Option<LeaveState>,
    peer_requests: &mut PeerRequests,
) -> Result<PauseCommit, AppError> {
    let pause = match stage_pause(
        &writer.reader(),
        *state_leave,
        now_ms,
        DutyCursor::new(writer.next_duty(), writer.duty_epoch()),
        recipients,
        candidate,
        &mut tx,
    )
    .await?
    {
        PauseStage::ReloadNeeded => return Ok(PauseCommit::ReloadNeeded),
        PauseStage::Staged(pause) => pause,
    };
    writer.commit(tx).await?;
    apply_pause(pause, state_pause, state_leave, peer_requests);
    Ok(PauseCommit::Paused)
}

impl App {
    /// The app's pause, if another copy of it took over (Dispatch spec 3.6). It is read from
    /// the app's own state, with no request, so a host can ask right after [`App::load`].
    pub fn pause(&self) -> Option<Pause> {
        self.state.pause
    }

    /// Refuse a call a paused app doesn't make (Dispatch spec 3.6).
    pub(crate) fn refuse_paused(&self) -> Result<(), Refusal> {
        match self.state.pause {
            Some(_) => Err(Refusal::Paused),
            None => Ok(()),
        }
    }

    /// Whether a restore still has to register its own receive key: until then it takes
    /// every registration it meets as the app's own (Dispatch spec 3.6, 12.4).
    pub(crate) fn restore_key_open(&self) -> bool {
        self.state.restore.as_ref().is_some_and(|r| r.key_open)
    }

    /// The app's leave, once the service answered it.
    pub(crate) fn answered_leave(&self) -> Option<LeaveState> {
        answered_leave(self.state.leave)
    }

    /// Pause on `record`, the key another copy registered, committing `tx` with it.
    pub(crate) async fn pause_on(
        &mut self,
        record: &ReceiveKeyRecord,
        tx: Tx,
    ) -> Result<(), AppError> {
        let clock = self.env.clock.as_ref();
        let recipients = self.protocols.names();
        let outcome = {
            let state = &mut *self.state;
            let epoch = state.feed_epoch();
            let mut writer = self
                .session
                .writer(state.commit.meta(epoch), &mut self.events, None);
            commit_pause(
                PauseCandidate {
                    n: record.n(),
                    kid: record.kid(),
                    at_ms: None,
                },
                || clock.now_ms(),
                recipients,
                tx,
                &mut writer,
                &mut state.pause,
                &mut state.leave,
                &mut self.peer_requests,
            )
            .await?
        };
        match outcome {
            PauseCommit::ReloadNeeded => {
                self.request_reload();
                Err(pause_reload_refusal())
            }
            PauseCommit::Paused => Err(Refusal::Paused.into()),
        }
    }

    /// Judge the key the directory shows for the app (Dispatch spec 3.6, 12.5 step 4).
    /// Devices that share the app's keys learn of theirs from their sync.
    ///
    /// # Errors
    ///
    /// [`Refusal::Paused`] when it pauses the app; a store or commit failure.
    pub(crate) async fn judge_directory_key(
        &mut self,
        shown: &ReceiveKeyRecord,
    ) -> Result<(), AppError> {
        if self.state.receive.known_kids.contains_key(&shown.kid())
            || self.state.device.multi_device
            || !shows_another_copy(
                self.state.restore.as_ref(),
                &self.state.receive.keys,
                shown.n(),
            )
        {
            return Ok(());
        }
        let tx = self.tx()?;
        self.pause_on(shown, tx).await
    }

    /// Whether the app still has to look at its own directory entry since it was loaded, or
    /// since a provider loss changed the service it follows.
    /// Never for one that can't be left behind or has nothing to compare: a join not
    /// answered yet, a restore whose own key isn't registered, devices that share the app's
    /// keys, and an app that is stopped, left or gone. A leave the service hasn't answered is
    /// still to be sent, so it looks.
    pub(crate) fn own_key_unchecked(&self) -> bool {
        !self.own_key_checked
            && !matches!(self.state.join, JoinStep::Registering { .. })
            && !self.restore_key_open()
            && !self.state.device.multi_device
            && self.state.commit.alarm.is_none()
            && self
                .state
                .leave
                .is_none_or(|leave| leave.left_at_ms.is_none())
            && self.state.provider.gone().is_none()
    }

    /// The app looks at its own directory entry again before its next write, and before it asks
    /// anybody else for something: what its lanes know of the last look ends too.
    pub(super) fn uncheck_own_key(&mut self) {
        self.own_key_checked = false;
        self.lanes.own_entry_unchecked();
    }

    /// Judge the app's key in `own`, the first answer with its own entry since the load, also
    /// when that verifies beside a record that doesn't. One that doesn't verify shows no key:
    /// the feed and a conflict still show it.
    pub(crate) async fn check_shown_key(&mut self, own: &OwnDirectory) -> Result<(), AppError> {
        if !self.own_key_unchecked() {
            return Ok(());
        }
        if let Some(shown) = own.entry.receive_key.verified() {
            self.judge_directory_key(shown).await?;
        }
        self.own_key_checked = true;
        Ok(())
    }

    /// Before the first write or backup after a load or a provider loss, read the app's own
    /// directory entry once: a copy left behind learns that it is paused before it changes anything
    /// (Dispatch spec 3.6). Every remote write calls it, before the write is noted as sent.
    ///
    /// Returns `false` when the service showed the app nothing to compare: it holds no record
    /// of the app yet, as after a provider change, or no longer, or the app's certificate has
    /// expired (Dispatch wire 7.2). The next write then reads again. A write to the Dispatch
    /// goes all the same, and gets the service's own answer, and so does a backup. The
    /// Homeserver gives no such answer: what the app writes there it checks itself
    /// ([`App::publish_owed`], [`App::unpublish_to_leave`]).
    ///
    /// # Errors
    ///
    /// [`Refusal::Paused`] when the app is paused or this read pauses it; the read's failure,
    /// after which nothing is written and the next write reads again.
    pub(crate) fn check_own_key(
        &mut self,
    ) -> crate::transport::BoxFuture<'_, Result<bool, AppError>> {
        // Boxed, as `App::receive_inner` says: writes await it from inside a read.
        Box::pin(async move {
            self.refuse_paused()?;
            if !self.own_key_unchecked() {
                return Ok(true);
            }
            match self.read_own_directory().await {
                Ok(_) => Ok(true),
                Err(error)
                    if matches!(
                        error.code(),
                        Some(ErrorCode::NotCurrent | ErrorCode::CertExpired)
                    ) =>
                {
                    Ok(false)
                }
                Err(error) => Err(error),
            }
        })
    }

    /// The first registration the last restore took as the app's own, with the service time
    /// it was accepted at: what the host is told once the restore read its feed.
    pub(crate) fn first_taken(&self) -> Option<(u64, Option<u64>)> {
        self.state
            .receive
            .registrations
            .iter()
            .find(|(_, r)| {
                r.status == RegStatus::Own && !self.state.receive.known_kids.contains_key(&r.kid)
            })
            .map(|(n, r)| (*n, r.at_ms))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pubky_dispatch_core::keys::ReceiveKey;
    use pubky_dispatch_core::sig::SignedDoc;

    use super::*;
    use crate::app::events::EPOCH_LEN;
    use crate::app::state::{DutyEpoch, KnownKid};
    use crate::store::{MemoryStore, StoreHandle};

    fn held_key(n: u64, registered: bool) -> HeldKey {
        HeldKey {
            key: ReceiveKey::generate(n).unwrap(),
            record: SignedDoc::from_parts(b"rk", &[1; 64]),
            reg_seq: None,
            reg_time_ms: None,
            registered,
            pending: Vec::new(),
        }
    }

    #[tokio::test]
    async fn test_pause_stage_pause_reload_collision_and_leave_preservation() {
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/p", store.clone());
        let duty = DutyCursor::new(
            1,
            DutyEpoch {
                epoch: [2; EPOCH_LEN],
            },
        );

        // `shows_another_copy`: open restore suppresses pause; registered key n=2 blocks n<=2.
        let keys = BTreeMap::from([(2, held_key(2, true)), (3, held_key(3, false))]);
        let open_restore = RestoreState {
            n_floor: 2,
            key_checked: false,
            key_open: true,
            key_current: false,
        };
        assert!(!shows_another_copy(Some(&open_restore), &keys, 5));
        assert!(!shows_another_copy(None, &keys, 2));
        assert!(shows_another_copy(None, &keys, 3));

        // Cross-session collision: if `kid/` already exists in store, return ReloadNeeded.
        let existing_kid = [7; 8];
        let mut setup = Tx::new("client/p");
        setup
            .put(&key::kid(&existing_kid), &KnownKid { n: 4 })
            .unwrap();
        setup.commit(&store).await.unwrap();
        let mut tx = Tx::new("client/p");
        let res = stage_pause(
            &reader,
            None,
            || 1_000,
            duty,
            vec!["sample".into()],
            PauseCandidate {
                n: 4,
                kid: existing_kid,
                at_ms: Some(900),
            },
            &mut tx,
        )
        .await
        .unwrap();
        assert_eq!(res, PauseStage::ReloadNeeded);
        assert!(tx.is_empty());

        // Unanswered leave is deleted on pause; answered leave is preserved.
        let unanswered = LeaveState {
            left_at_ms: None,
            removed_seen_ms: None,
            keys_deleted_ms: None,
        };
        let mut tx = Tx::new("client/p");
        let staged = stage_pause(
            &reader,
            Some(unanswered),
            || 2_000,
            duty,
            vec!["sample".into()],
            PauseCandidate {
                n: 5,
                kid: [8; 8],
                at_ms: Some(1_900),
            },
            &mut tx,
        )
        .await
        .unwrap();
        let PauseStage::Staged(pause) = staged else {
            panic!("expected staged pause");
        };
        assert_eq!(
            pause,
            Pause {
                n: 5,
                seen_at_ms: 2_000
            }
        );
        assert_eq!(tx.pending_state(key::PAUSE), Some(true));
        assert_eq!(tx.pending_state(key::LEAVE), Some(false));
        assert!(tx.staged_next_duty().is_some());

        let answered = LeaveState {
            left_at_ms: Some(1_500),
            removed_seen_ms: None,
            keys_deleted_ms: None,
        };
        let mut tx2 = Tx::new("client/p");
        assert!(matches!(
            stage_pause(
                &reader,
                Some(answered),
                || 3_000,
                duty,
                vec!["sample".into()],
                PauseCandidate {
                    n: 6,
                    kid: [9; 8],
                    at_ms: None,
                },
                &mut tx2,
            )
            .await
            .unwrap(),
            PauseStage::Staged(_)
        ));
        assert_eq!(tx2.pending_state(key::LEAVE), None);

        // `apply_pause` clears unanswered leave and retains answered leave.
        let mut state_pause = None;
        let mut leave = Some(unanswered);
        let mut peer_requests = PeerRequests::default();
        apply_pause(pause, &mut state_pause, &mut leave, &mut peer_requests);
        assert_eq!(state_pause, Some(pause));
        assert_eq!(leave, None);
    }

    #[tokio::test]
    async fn test_commit_pause_persists_or_preserves_state_on_failed_save_without_app() {
        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::AppEvent;
        use crate::app::order::FeedEpoch;
        use crate::app::session::StoreSession;
        use crate::error::StoreError;
        use crate::store::{Fault, FaultStore, StateStore};

        let ns = "client/commit-pause-test";
        let backing = Arc::new(MemoryStore::new());
        let unanswered = LeaveState {
            left_at_ms: None,
            removed_seen_ms: None,
            keys_deleted_ms: None,
        };
        let existing_kid = [4; 8];
        let mut seed_tx = Tx::new(ns);
        seed_tx.put(key::LEAVE, &unanswered).unwrap();
        seed_tx
            .put(&key::kid(&existing_kid), &KnownKid { n: 3 })
            .unwrap();
        seed_tx
            .commit(&StoreHandle::inline(
                Arc::clone(&backing) as Arc<dyn StateStore>
            ))
            .await
            .unwrap();

        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            ns.to_owned(),
        );
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [5; EPOCH_LEN],
        };
        let mut state_pause = None;
        let mut state_leave = Some(unanswered);
        let mut peer_requests = PeerRequests::default();
        let candidate = PauseCandidate {
            n: 5,
            kid: [9; 8],
            at_ms: Some(1_900),
        };

        // 1. Cross-session `kid/` collision returns ReloadNeeded without committing or mutating.
        let tx_collision = session.tx();
        let collision = {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_pause(
                PauseCandidate {
                    n: 3,
                    kid: existing_kid,
                    at_ms: Some(1_100),
                },
                || 2_000,
                vec!["sample".into()],
                tx_collision,
                &mut writer,
                &mut state_pause,
                &mut state_leave,
                &mut peer_requests,
            )
            .await
            .unwrap()
        };
        assert_eq!(collision, PauseCommit::ReloadNeeded);
        assert_eq!(fault.commits(), 0);
        assert_eq!(state_pause, None);
        assert_eq!(state_leave, Some(unanswered));
        assert!(events.pending().is_empty());

        // 2. Failed save leaves pause/leave/events/store untouched and marks reload needed.
        let tx_fail = session.tx();
        let err = {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_pause(
                candidate,
                || 2_000,
                vec!["sample".into()],
                tx_fail,
                &mut writer,
                &mut state_pause,
                &mut state_leave,
                &mut peer_requests,
            )
            .await
            .unwrap_err()
        };
        assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
        assert!(session.needs_reload());
        assert!(session.save_needs_reload());
        assert_eq!(state_pause, None);
        assert_eq!(state_leave, Some(unanswered));
        assert_eq!(next_duty, 1);
        assert!(events.pending().is_empty());
        assert!(!session.reader().exists(key::PAUSE).await.unwrap());
        assert!(session.reader().exists(key::LEAVE).await.unwrap());

        // 3. Reload and replay commits PAUSE, deletes unanswered LEAVE, delivers duty post-commit.
        session.clear_reloaded();
        let tx_ok = session.tx();
        let outcome = {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_pause(
                candidate,
                || 2_000,
                vec!["sample".into()],
                tx_ok,
                &mut writer,
                &mut state_pause,
                &mut state_leave,
                &mut peer_requests,
            )
            .await
            .unwrap()
        };
        assert_eq!(outcome, PauseCommit::Paused);
        assert!(!session.needs_reload());
        assert_eq!(
            state_pause,
            Some(Pause {
                n: 5,
                seen_at_ms: 2_000,
            })
        );
        assert_eq!(state_leave, None);
        assert_eq!(next_duty, 2);
        assert_eq!(
            session.reader().get::<Pause>(key::PAUSE).await.unwrap(),
            state_pause
        );
        assert!(!session.reader().exists(key::LEAVE).await.unwrap());
        assert!(session.reader().exists(&key::duty(1)).await.unwrap());
        assert_eq!(events.pending().len(), 1);
        assert!(matches!(
            events.pending()[0],
            AppEvent::RegisteredElsewhere {
                n: 5,
                at_ms: Some(1_900),
                ..
            }
        ));
    }
}
