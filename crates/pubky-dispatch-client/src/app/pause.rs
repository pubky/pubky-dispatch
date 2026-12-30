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
//! finds as the app's own until its own key is registered ([`App::shows_another_copy`]).
//!
//! The pause is kept in the store (`pause`) with a duty event that tells the host
//! ([`AppEvent::RegisteredElsewhere`]). Only a restore on this device ends it, whose commit
//! deletes the app's namespace.

use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::ReceiveKeyRecord;
use serde::{Deserialize, Serialize};

use super::events::Duty;
use super::state::{JoinStep, LeaveState, RegStatus, Tx, key};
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

    /// Whether the registration `n`, whose key no device of the app made, shows that another
    /// copy of the app took over (Dispatch spec 3.6): one above the app's newest registered
    /// key, unless a restore still has to register its own, which goes above it.
    pub(crate) fn shows_another_copy(&self, n: u64) -> bool {
        !self.restore_key_open() && self.above_registered(n)
    }

    /// Whether `n` is above the app's newest registered receive key.
    pub(crate) fn above_registered(&self, n: u64) -> bool {
        self.state
            .receive_keys
            .values()
            .filter(|held| held.registered)
            .all(|held| held.key.n < n)
    }

    /// Put the pause for the registration `n` of the key `kid` in `tx`, with the duty event
    /// that tells it; `at_ms` is the service time it was accepted at, when known. A leave the
    /// service hasn't answered goes with it: the App ID is the other copy's too. An answered
    /// one stays, to be finished. The caller commits, and then keeps the pause returned in
    /// memory ([`App::take_pause`]).
    ///
    /// # Errors
    ///
    /// [`Refusal::NotNow`] for a key another session of this store made since this one read
    /// it: the next call reads the store again.
    pub(crate) async fn put_pause(
        &mut self,
        n: u64,
        kid: &[u8; 8],
        at_ms: Option<u64>,
        tx: &mut Tx,
    ) -> Result<Pause, AppError> {
        if self.reader().exists(&key::kid(kid)).await? {
            self.request_reload();
            return Err(Refusal::NotNow(
                "another session of this app's store registered a receive key: call again".into(),
            )
            .into());
        }
        let pause = Pause {
            n,
            seen_at_ms: self.now(),
        };
        tx.put(key::PAUSE, &pause)?;
        if self.answered_leave().is_none() {
            tx.delete(key::LEAVE)?;
        }
        self.keep_duty(tx, Duty::RegisteredElsewhere { n, at_ms })?;
        Ok(pause)
    }

    /// Keep in memory what the commit of [`App::put_pause`] put in the store.
    pub(crate) fn take_pause(&mut self, pause: Pause) {
        self.peer_requests.forget_page();
        self.state.pause = Some(pause);
        self.state.leave = self.answered_leave();
    }

    /// The app's leave, once the service answered it.
    pub(crate) fn answered_leave(&self) -> Option<LeaveState> {
        self.state.leave.filter(|leave| leave.left_at_ms.is_some())
    }

    /// Pause on `record`, the key another copy registered, committing `tx` with it.
    pub(crate) async fn pause_on(
        &mut self,
        record: &ReceiveKeyRecord,
        mut tx: Tx,
    ) -> Result<(), AppError> {
        let pause = self
            .put_pause(record.n(), &record.kid(), None, &mut tx)
            .await?;
        self.commit(tx).await?;
        self.take_pause(pause);
        Err(Refusal::Paused.into())
    }

    /// Judge the key the directory shows for the app (Dispatch spec 3.6, 12.5 step 4).
    /// Devices that share the app's keys learn of theirs from their sync.
    ///
    /// # Errors
    ///
    /// [`Refusal::Paused`] when it pauses the app; as [`App::put_pause`]; a failed commit.
    pub(crate) async fn judge_directory_key(
        &mut self,
        shown: &ReceiveKeyRecord,
    ) -> Result<(), AppError> {
        if self.state.known_kids.contains_key(&shown.kid())
            || self.state.device.multi_device
            || !self.shows_another_copy(shown.n())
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
            && self.state.alarm.is_none()
            && self
                .state
                .leave
                .is_none_or(|leave| leave.left_at_ms.is_none())
            && self.state.gone.is_none()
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
            .registrations
            .iter()
            .find(|(_, r)| {
                r.status == RegStatus::Own && !self.state.known_kids.contains_key(&r.kid)
            })
            .map(|(n, r)| (*n, r.at_ms))
    }
}
