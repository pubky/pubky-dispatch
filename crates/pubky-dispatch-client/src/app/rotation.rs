//! Receive keys (Dispatch spec 3.6, 12.4; Dispatch wire 3.4): rotation, deletion, the
//! registrations of the own app the feed shows, devices, and the key after a restore.
//!
//! - **Rotation:** at the first read at least the interval after the last rotation, if an
//!   envelope wrapped to the current key was opened since. The new key and its signed
//!   registration batch are committed before the batch is first sent.
//! - **Deletion:** a retired key goes once the cursor has passed the `seq` of the next
//!   key's registration; the cursor's commit comes first.
//! - **Unexpected registrations:** one of the own app with a kid no device of the app made
//!   is another copy's, which took over: the app pauses (`pause` module). So does a
//!   `409 conflict` naming such a key.
//! - **Devices:** an app that shares its keys across devices learns its devices' kids
//!   through its own device sync ([`App::device_keys`], [`App::take_device_keys`]); a
//!   registration it doesn't know waits for that sync, and one newer than every key it holds
//!   stops its reads until the key arrives.
//! - **After a restore:** a registration whose kid the app doesn't know, before the key the
//!   restored app registers itself, is taken as its own: the backup didn't know it yet. The
//!   host is told once ([`AppEvent::RegisteredElsewhere`]). One after that key pauses the app
//!   as at any time.

use std::collections::BTreeMap;

use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::ReceiveKey;
use pubky_dispatch_core::ops::{Condition, OpKind};
use pubky_dispatch_core::records::{ReceiveKeyBody, ReceiveKeyRecord};
use pubky_dispatch_core::sig::SignedDoc;

use super::error::Refusal;
use super::events::{AppEvent, Duty};
use super::renewal::Look;
use super::state::{Device, HeldKey, KnownKid, RegStatus, Registration, Rotation, Tx, key};
use super::{App, AppError, CallBudget, DeviceKeys, HeldKeyOut, Pause};
use crate::client::Batch;
use crate::client::answers::{EntryPart, OwnDirectory, receive_key_n};
use crate::error::ClientError;

/// Where the receive key numbers end that an app takes from an answer it can't verify
/// (Dispatch wire 6.2). An app that registered a key every second would reach it after 136
/// years, and the numbers left above it never run out.
const UNVERIFIED_N_END: u64 = 1 << 32;

/// What a registration of the own app seen in the feed means for the read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RegistrationStep {
    /// Read on.
    Continue,
    /// Read no further: a key another device made and this one lacks.
    Stop,
    /// Another copy of the app registered it: the app pauses, in the commit of the page.
    Pause(Pause),
}

/// A key is retired once the cursor reaches any later key's registration
/// (Dispatch spec 3.6). The highest such number suffices at this cursor.
/// A key without its registration sequence proves nothing.
fn retired_before(
    cursor: u64,
    held: &BTreeMap<u64, HeldKey>,
    seen: &BTreeMap<u64, Registration>,
) -> u64 {
    let held = held
        .iter()
        .rfind(|(_, key)| key.reg_seq.is_some_and(|seq| seq <= cursor));
    let seen = seen
        .iter()
        .rfind(|(_, reg)| reg.seq.is_some_and(|seq| seq <= cursor));
    held.map(|(&n, _)| n)
        .max(seen.map(|(&n, _)| n))
        .unwrap_or(0)
}

impl App {
    /// The highest `n` the app holds a key for.
    pub(super) fn current_n(&self) -> Option<u64> {
        self.state.receive_keys.keys().next_back().copied()
    }

    /// The kid of the key with the highest `n` the app holds.
    pub(super) fn current_kid(&self) -> Option<[u8; 8]> {
        let newest = self.state.receive_keys.values().next_back();
        newest.map(|held| held.key.kid)
    }

    /// Rotate if due (Dispatch spec 3.2, 3.6): immediately after taking a renewed
    /// certificate that removes any scope (delivering the updated `app.put` first if still
    /// pending), or at the first read after the interval has passed since the last rotation
    /// and an envelope wrapped to the current key was opened since. A push extension's peek
    /// never gets here.
    ///
    /// The interval's rotation waits while the read left more of the feed for the next one
    /// (`feed_left`): the rest may show a renewed certificate with fewer scopes, and the
    /// service refuses a key until the app's record carries it (Dispatch wire 6.2). The read
    /// that gets to the feed's end rotates.
    pub(crate) async fn maybe_rotate(&mut self, feed_left: bool) -> Result<(), AppError> {
        let rotation = self.state.rotation;
        if rotation.due_now {
            if self.state.pending_record.is_some() {
                self.deliver_pending_record().await?;
            }
            if self.state.pending_record.is_none() && self.current_n().is_some() {
                self.rotate().await?;
            }
            return Ok(());
        }
        let due = rotation.last_ms.saturating_add(self.config.rotation_ms());
        if !feed_left && rotation.opened_since && self.now() >= due {
            self.rotate().await?;
        }
        Ok(())
    }

    /// Register a fresh receive key, `n` one higher than the current one (Dispatch spec 3.6).
    /// Returns `false` when another device of the app registered first, or when a key sent
    /// before, its answer lost, was cut off since: the next call registers above it.
    ///
    /// # Errors
    ///
    /// A failed call or commit; the key and its batch are kept and sent again.
    pub async fn rotate(&mut self) -> Result<bool, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.may_write_own()?;
            if self.restore_key_open() {
                let budget = self.begin_budget();
                if !self.register_restore_key(&budget).await? {
                    return Err(Refusal::NotNow(
                        "the look for the listed certificate goes on at the next call".into(),
                    )
                    .into());
                }
                return Ok(true);
            }
            let current = self
                .current_n()
                .ok_or_else(|| AppError::Refused(Refusal::NotNow("no receive key held".into())))?;
            if let Some(held) = self.state.receive_keys.get(&current)
                && !held.pending.is_empty()
            {
                // A key kept before a crash, its registration not answered yet.
                return self.register(current).await;
            }
            let n = current
                .checked_add(1)
                .ok_or_else(|| AppError::InvalidData("receive key numbers ran out".into()))?;
            self.new_key(n).await?;
            self.register(n).await
        })
        .await
    }

    /// Make and keep key `n` with its signed registration batch, before anything is sent.
    pub(crate) async fn new_key(&mut self, n: u64) -> Result<(), AppError> {
        let mut tx = self.tx()?;
        self.put_new_key(n, &mut tx)?;
        self.commit(tx).await
    }

    /// As [`App::new_key`], in `tx` and memory: the caller commits.
    fn put_new_key(&mut self, n: u64, tx: &mut Tx) -> Result<(), AppError> {
        let key = ReceiveKey::generate(n)?;
        let record = ReceiveKeyRecord::sign(
            &self.state.keys,
            &self.state.cert,
            ReceiveKeyBody::new(&self.state.cert, &key),
        )?;
        // The batch is kept and may be sent again after the cursor moved on: a cursor move
        // in it could take the service's cursor back, so it carries none (Dispatch spec 8.2).
        let batch = self.sign_ops(
            vec![(
                Vec::<Condition>::new(),
                OpKind::ReceiveKeyPut {
                    record: record.signed().clone(),
                },
            )],
            None,
        )?;
        let held = HeldKey {
            key: key.clone(),
            record: record.signed().clone(),
            reg_seq: None,
            reg_time_ms: None,
            registered: false,
            pending: batch.body().to_vec(),
        };
        tx.put(&key::receive_key(n), &held)?;
        tx.put(&key::kid(&key.kid), &KnownKid { n })?;
        self.state.receive_keys.insert(n, held);
        self.state.known_kids.insert(key.kid, n);
        Ok(())
    }

    /// Send key `n`'s registration batch until answered, and take the answer.
    ///
    /// A `409 conflict` can say the highest `n` registered: in `current.highest_n`, after a
    /// scope-removing reduction cut off the app's receive key, or, for a restore's own key,
    /// as the `n` of the record it names, also when that record doesn't verify (Dispatch spec
    /// 3.6, 12.4; Dispatch wire 6.2). This device then lets go of `n` ([`App::let_go`]) and
    /// tries once more, one above that number. A wrong number only brings another conflict.
    async fn register(&mut self, mut n: u64) -> Result<bool, AppError> {
        let mut retried = false;
        loop {
            let Some(held) = self.state.receive_keys.get(&n).cloned() else {
                return Ok(false);
            };
            let batch = Batch::from_body(held.pending.clone())?;
            match self.submit(&batch).await {
                Ok(submitted) => {
                    let at = submitted
                        .proofs
                        .first()
                        .map(|p| (p.envelope().seq, p.envelope().server_time));
                    self.key_registered(n, at).await?;
                    return Ok(true);
                }
                Err(AppError::Dispatch(ClientError::Dispatch {
                    code: ErrorCode::Conflict,
                    current,
                    ..
                })) => {
                    if !retried && let Some(next) = self.number_after(&held, &current) {
                        let mut tx = self.tx()?;
                        let guard = self.guard_step();
                        self.put_new_key(next, &mut tx)?;
                        // The number may even be this key's own, cut off by a reduction: the
                        // next registration tells ([`App::note_registered`]).
                        self.let_go(n, true, &mut tx)?;
                        // Only a restore's own key goes above a key named: one made since the
                        // backup, which its feed may not show any more.
                        if let Some(named) = self.named_receive_key(&current) {
                            self.take_unknown(&named, &mut tx)?;
                        }
                        guard.done();
                        self.commit(tx).await?;
                        n = next;
                        retried = true;
                        continue;
                    }
                    return self.registration_conflict(n, &held, &current).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// The number to register at instead of `held`'s, refused with a `409 conflict` whose
    /// `current` is given; `None` when it says none, or one no app reaches
    /// ([`UNVERIFIED_N_END`]), or names `held` itself.
    fn number_after(&self, held: &HeldKey, current: &serde_json::Value) -> Option<u64> {
        let open = self.restore_key_open();
        let named = current
            .get("receive_key")
            .filter(|_| open)
            .and_then(|value| SignedDoc::from_strict_value(value).ok())
            .filter(|doc| *doc != held.record)
            .and_then(|doc| receive_key_n(&doc));
        let highest = conflict_highest_n(current).filter(|n| open || *n >= held.key.n);
        let next = named
            .or(highest)
            .filter(|n| *n < UNVERIFIED_N_END)?
            .checked_add(1)?;
        // A key of the backup no service registered gives way; a registered one never. The
        // service names the highest number it ever registered for the app, a retired one
        // included (Dispatch wire 6.2), and no number can be skipped: the one after it was
        // never registered, whatever this app holds under it.
        let free = self
            .state
            .receive_keys
            .get(&next)
            .is_none_or(|other| !other.registered);
        (next != held.key.n && free).then_some(next)
    }

    /// Whether the key held under `n` isn't one the service is known to have registered.
    fn holds_unregistered(&self, n: u64) -> bool {
        self.state
            .receive_keys
            .get(&n)
            .is_some_and(|held| !held.registered)
    }

    /// The held key `n` isn't the one registered under its number, or not any more, in `tx`
    /// and memory: its batch isn't sent again. One the service took, or may have taken with
    /// its answer lost, stays until the feed passes the registration after it
    /// ([`App::delete_retired_keys`]): senders sealed to it until then (Dispatch spec 3.6).
    /// Any other was never registered, and goes with its kid, so its number counts for
    /// nothing.
    fn let_go(&mut self, n: u64, may_be_registered: bool, tx: &mut Tx) -> Result<(), AppError> {
        let Some(held) = self.state.receive_keys.get_mut(&n) else {
            return Ok(());
        };
        if held.registered || may_be_registered {
            held.pending.clear();
            return tx.put(&key::receive_key(n), held);
        }
        let kid = held.key.kid;
        tx.delete(&key::receive_key(n))?;
        tx.delete(&key::kid(&kid))?;
        self.state.receive_keys.remove(&n);
        self.state.known_kids.remove(&kid);
        Ok(())
    }

    /// Note in `tx` and memory that the service followed holds the registration of the held
    /// key `n`, with the `seq` and service time of its chain item when known.
    ///
    /// Every way of registering a key ends here, a rotation's as a move's and a loss's: once
    /// a key made since a restore is registered, the app takes no registration it meets as
    /// its own (Dispatch spec 3.6, 12.4). Such a key has a batch to send, since a restore
    /// drops the ones its backup kept, or, its batch signed again for another service, a
    /// number above the backup's.
    pub(super) fn note_registered(
        &mut self,
        n: u64,
        at: Option<(u64, u64)>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let Some(held) = self.state.receive_keys.get_mut(&n) else {
            return Ok(());
        };
        if let Some((seq, time)) = at {
            held.reg_seq = Some(seq);
            held.reg_time_ms = Some(time);
        }
        let sent = !std::mem::take(&mut held.pending).is_empty();
        let new = !std::mem::replace(&mut held.registered, true);
        tx.put(&key::receive_key(n), held)?;
        if let Some(restore) = self.state.restore.as_mut()
            && restore.key_open
            && (sent || (new && n > restore.n_floor))
        {
            restore.key_open = false;
            tx.put(key::RESTORE, restore)?;
            // One tried above it was refused, and never was registered: the service takes
            // only the number after its highest (Dispatch wire 6.2). One whose batch is
            // still to be answered stays: nothing refused it yet. One another device made and
            // still has to register goes too, and comes again with that device's next sync.
            let refused: Vec<u64> = self
                .state
                .receive_keys
                .range(n.saturating_add(1)..)
                .filter(|(_, held)| !held.registered && held.pending.is_empty())
                .map(|(above, _)| *above)
                .collect();
            for above in refused {
                self.let_go(above, false, tx)?;
            }
        }
        Ok(())
    }

    /// Key `n` is registered, its rotation done: [`App::note_registered`], committed.
    async fn key_registered(&mut self, n: u64, at: Option<(u64, u64)>) -> Result<(), AppError> {
        let mut tx = self.tx()?;
        self.note_registered(n, at, &mut tx)?;
        self.rotation_done(&mut tx)?;
        tx.put(key::CURSOR, &self.state.cursor)?;
        if let Some(chain) = self.state.chain.as_mut() {
            chain.write(&mut tx)?;
        }
        self.commit(tx).await?;
        self.events.push(AppEvent::Rotated { n });
        Ok(())
    }

    /// No rotation is due, in `tx` and memory: the next one's interval starts now.
    pub(super) fn rotation_done(&mut self, tx: &mut Tx) -> Result<(), AppError> {
        self.state.rotation = Rotation {
            last_ms: self.now(),
            opened_since: false,
            due_now: false,
        };
        tx.put(key::ROTATION, &self.state.rotation)
    }

    /// The attempt to register key `n` ends, refused for a later key whose record can't be
    /// read: the key the rotation was to replace is replaced already, and no other try would
    /// tell more. The key stays, since an earlier send may have been applied, its answer
    /// lost. The next rotation, an interval from now, goes above it.
    pub(super) async fn end_registration(&mut self, n: u64) -> Result<(), AppError> {
        let mut tx = self.tx()?;
        self.let_go(n, true, &mut tx)?;
        self.state.rotation.last_ms = self.now();
        self.state.rotation.due_now = false;
        tx.put(key::ROTATION, &self.state.rotation)?;
        self.commit(tx).await
    }

    /// A `409 conflict` on a registration (Dispatch wire 6.2): its `current.receive_key` is
    /// the key registered. The own key again is a lost answer; another device's makes this
    /// one discard its key; a key no device made pauses the app (Dispatch spec 3.6). A later
    /// one that can't be read ends the attempt ([`App::end_registration`]).
    pub(super) async fn registration_conflict(
        &mut self,
        n: u64,
        held: &HeldKey,
        current: &serde_json::Value,
    ) -> Result<bool, AppError> {
        let record = match self.conflict_receive_key(current).await? {
            EntryPart::Verified(record) => record,
            EntryPart::Unreadable => {
                self.end_registration(n).await?;
                return Ok(false);
            }
            // Without any `current`, the service applied this very batch before, and its
            // proofs are gone (Dispatch wire 6.4 step 5): the key was registered, and a
            // reduction cut it off since. The next registration goes above it.
            EntryPart::Missing if current.is_null() => {
                let mut tx = self.tx()?;
                self.let_go(n, true, &mut tx)?;
                self.commit(tx).await?;
                return Ok(false);
            }
            EntryPart::Missing => return Err(Self::no_key_named()),
        };
        if record.kid() == held.key.kid {
            self.key_registered(n, None).await?;
            return Ok(true);
        }
        self.registered_elsewhere(n, &record).await?;
        Ok(false)
    }

    /// The key a registration's `409 conflict` names in `current.receive_key`, if it verifies
    /// with the app's certificate (Dispatch wire 6.2).
    pub(super) fn named_receive_key(
        &self,
        current: &serde_json::Value,
    ) -> Option<ReceiveKeyRecord> {
        current
            .get("receive_key")
            .and_then(|value| SignedDoc::from_strict_value(value).ok())
            .and_then(|doc| ReceiveKeyRecord::verify(&doc, &self.state.cert).ok())
    }

    /// The key that holds the place of a registration refused with a `409 conflict`:
    /// [`App::named_receive_key`]; without one, the own entry's in the directory (Dispatch
    /// wire 6.2). One whose record can't be read holds it only if the number the answer or
    /// the entry shows is above the app's newest registered key. Otherwise nothing shows that
    /// a later key is registered, and the refusal names none.
    pub(crate) async fn conflict_receive_key(
        &mut self,
        current: &serde_json::Value,
    ) -> Result<EntryPart<ReceiveKeyRecord>, AppError> {
        if let Some(record) = self.named_receive_key(current) {
            return Ok(EntryPart::Verified(record));
        }
        let Some(OwnDirectory { entry, .. }) = self.own_directory_entry().await? else {
            return Err(Refusal::NotNow("the app is not current at this service".into()).into());
        };
        if let EntryPart::Verified(record) = entry.receive_key {
            return Ok(EntryPart::Verified(record));
        }
        let named = current
            .get("receive_key")
            .and_then(|value| SignedDoc::from_strict_value(value).ok())
            .and_then(|doc| receive_key_n(&doc));
        let later = named
            .max(entry.key_n)
            .is_some_and(|n| self.above_registered(n));
        Ok(if later {
            EntryPart::Unreadable
        } else {
            EntryPart::Missing
        })
    }

    pub(super) fn no_key_named() -> AppError {
        AppError::InvalidData(
            "Dispatch wire 6.2: a registration conflict that names no later receive key".into(),
        )
    }

    /// Another key holds the place this device's key `n` was registered for (Dispatch spec
    /// 3.6): this device lets go of its own ([`App::let_go`]), which may have been registered
    /// only if the other's number is higher. A key one of the app's devices
    /// made is adopted; with keys shared across devices, an unknown one waits for the
    /// device sync. A restore whose own key isn't registered pauses on none: whoever made the
    /// key, it registers its own above it at the next read (Dispatch spec 12.4). Any other
    /// above the app's own newest registered key is another copy's, and pauses the app; one
    /// below it, as a service that went back to an earlier state names, was the app's own
    /// before (Dispatch spec 3.6).
    ///
    /// # Errors
    ///
    /// [`Refusal::Paused`] when it pauses the app; a failed commit.
    pub(crate) async fn registered_elsewhere(
        &mut self,
        n: u64,
        record: &ReceiveKeyRecord,
    ) -> Result<(), AppError> {
        let mut tx = self.tx()?;
        self.let_go(n, record.n() > n, &mut tx)?;
        let known = self.state.known_kids.contains_key(&record.kid());
        let awaits_sync = !known && self.state.device.multi_device;
        if !known && !awaits_sync {
            if self.restore_key_open() {
                self.take_registration(record.n(), record.kid(), &mut tx)?;
                return self.commit(tx).await;
            }
            if self.shows_another_copy(record.n()) {
                return self.pause_on(record, tx).await;
            }
        }
        let registration = Registration {
            kid: record.kid(),
            seq: None,
            at_ms: None,
            status: if awaits_sync {
                RegStatus::AwaitingSync
            } else {
                RegStatus::Own
            },
        };
        tx.put(&key::registration(record.n()), &registration)?;
        self.state.registrations.insert(record.n(), registration);
        if self.state.rotation.due_now {
            self.state.rotation.due_now = false;
            tx.put(key::ROTATION, &self.state.rotation)?;
        }
        self.commit(tx).await?;
        self.events.push(if awaits_sync {
            AppEvent::AwaitingDeviceSync { n: record.n() }
        } else {
            AppEvent::RotationLost { n: record.n() }
        });
        Ok(())
    }

    /// Keep the registration of `record` as the app's own, in `tx` and memory, when the app
    /// doesn't know its key: one made since the backup a restore came from. Devices that
    /// share the app's keys learn of theirs from their sync.
    fn take_unknown(&mut self, record: &ReceiveKeyRecord, tx: &mut Tx) -> Result<(), AppError> {
        if self.state.known_kids.contains_key(&record.kid()) || self.state.device.multi_device {
            return Ok(());
        }
        self.take_registration(record.n(), record.kid(), tx)
    }

    /// Keep the registration `n` as the app's own, in `tx` and memory, met without its feed
    /// item: a restore takes it (Dispatch spec 3.6, 12.4).
    fn take_registration(&mut self, n: u64, kid: [u8; 8], tx: &mut Tx) -> Result<(), AppError> {
        let registration = Registration {
            kid,
            seq: None,
            at_ms: None,
            status: RegStatus::Own,
        };
        tx.put(&key::registration(n), &registration)?;
        self.state.registrations.insert(n, registration);
        Ok(())
    }

    /// Read the own entry in the directory, taking any newer `identity.json` the answer
    /// carries, and nothing else of it (Dispatch spec 12.5 step 4, Dispatch wire 7.4.10).
    pub(crate) async fn own_directory_entry(&mut self) -> Result<Option<OwnDirectory>, AppError> {
        let own = self.read_own_directory().await?;
        if !self
            .take_directory_identity(&own.directory, &own.head)
            .await?
        {
            return Ok(None);
        }
        Ok(Some(own))
    }

    /// A registration of the own app seen in the feed at `seq`, accepted at `at_ms`.
    pub(crate) async fn own_registration(
        &mut self,
        seq: u64,
        at_ms: u64,
        record: &SignedDoc,
        tx: &mut Tx,
    ) -> Result<RegistrationStep, AppError> {
        let Ok(record) = ReceiveKeyRecord::verify(record, &self.state.cert) else {
            return Ok(RegistrationStep::Continue);
        };
        let n = record.n();
        let current = self.current_n();
        if let Some(held) = self.state.receive_keys.get(&n)
            && held.key.kid == record.kid()
        {
            // A registration whose answer was lost shows here: the rotation is done.
            let was_pending = !held.pending.is_empty() || held.reg_seq.is_none();
            self.note_registered(n, Some((seq, at_ms)), tx)?;
            if was_pending && current == Some(n) && n > 0 {
                self.rotation_done(tx)?;
            }
            return Ok(RegistrationStep::Continue);
        }
        // A number is registered once: a key held under it, its registration not answered,
        // never was.
        if self.holds_unregistered(n) {
            self.let_go(n, false, tx)?;
        }
        let highest = self.current_n().unwrap_or(0);
        let known = self.state.known_kids.contains_key(&record.kid());
        let mut registration = Registration {
            kid: record.kid(),
            seq: Some(seq),
            at_ms: Some(at_ms),
            status: RegStatus::Own,
        };
        let step = if known {
            if n > highest {
                // Made by another device of the app: wait for its key.
                registration.status = RegStatus::AwaitingSync;
                self.events.push(AppEvent::AwaitingDeviceSync { n });
                RegistrationStep::Stop
            } else {
                RegistrationStep::Continue
            }
        } else if self.state.device.multi_device {
            registration.status = RegStatus::AwaitingSync;
            self.events.push(AppEvent::AwaitingDeviceSync { n });
            if n > highest {
                RegistrationStep::Stop
            } else {
                RegistrationStep::Continue
            }
        } else if !self.shows_another_copy(n) {
            RegistrationStep::Continue
        } else {
            let pause = self.put_pause(n, &record.kid(), Some(at_ms), tx).await?;
            return Ok(RegistrationStep::Pause(pause));
        };
        tx.put(&key::registration(n), &registration)?;
        self.state.registrations.insert(n, registration);
        Ok(step)
    }

    /// Delete every retired key whose successor's registration the cursor has passed
    /// (Dispatch spec 3.6). Called after the cursor's commit.
    pub(crate) async fn delete_retired_keys(&mut self) -> Result<(), AppError> {
        let held = &self.state.receive_keys;
        if held.len() < 2 {
            return Ok(());
        }
        let limit = retired_before(self.state.cursor.seq, held, &self.state.registrations);
        // Never delete the newest held key, even when a later registration is known.
        let mut keys = held.keys().copied();
        keys.next_back();
        let due: Vec<_> = keys.take_while(|n| *n < limit).collect();
        if due.is_empty() {
            return Ok(());
        }
        let mut tx = self.tx()?;
        for n in &due {
            tx.delete(&key::receive_key(*n))?;
        }
        self.commit(tx).await?;
        for n in &due {
            self.state.receive_keys.remove(n);
        }
        self.events.push(AppEvent::KeysDeleted {
            count: u64::try_from(due.len()).unwrap_or(u64::MAX),
        });
        Ok(())
    }

    /// After a restore, compare its keys once with `current`, the own receive key record the
    /// directory shows, read with the listed certificate ([`App::take_listed_cert`]): whether
    /// the backup's key was still the current one decides whether the restore was clean
    /// (Dispatch spec 12.4 "The held cursor", condition 6). A key it doesn't know is a
    /// registration since the backup, taken as the app's own. An entry that didn't verify
    /// shows no key: the comparison waits for one that does.
    pub(crate) async fn check_key_after_restore(
        &mut self,
        current: Option<&ReceiveKeyRecord>,
    ) -> Result<(), AppError> {
        let Some(restore) = self.state.restore.as_ref().filter(|r| !r.key_checked) else {
            return Ok(());
        };
        let (n_floor, key_open) = (restore.n_floor, restore.key_open);
        let mut tx = self.tx()?;
        let mut held_current = false;
        if let Some(record) = current {
            let n = record.n();
            if let Some(held) = self.state.receive_keys.get(&n)
                && held.key.kid == record.kid()
            {
                // The restore's own key, its answer lost, is registered. Once it is, the
                // current key is that one or a later one, whatever its number. One above the
                // backup's is one a device made since and shared before this read: the app
                // may lack a key between the two.
                held_current = key_open && held.pending.is_empty() && n <= n_floor;
                self.note_registered(n, None, &mut tx)?;
            } else {
                self.take_unknown(record, &mut tx)?;
            }
        }
        if let Some(restore) = self.state.restore.as_mut() {
            restore.key_checked = true;
            restore.key_current = held_current;
            tx.put(key::RESTORE, restore)?;
        }
        self.commit(tx).await
    }

    /// After a restore, before its first feed read: register a key of its own, also when the
    /// backup's key is still the current one, so the copy the backup came from learns that
    /// this one took over (Dispatch spec 3.6, 12.4 "Receive keys"). Until it is registered no
    /// read hands anything over. It is kept before it is sent, and sent again at each read
    /// until answered.
    ///
    /// A service that cut off the app's keys for a removed scope takes a new one only under
    /// the certificate the own `identity.json` lists, which the backup may not hold
    /// ([`App::take_listed_cert_ahead`]). Returns whether the read can go on: not while the
    /// look for that one has more of the feed to go through.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotNow`] when the listed certificate can't be taken yet; as
    /// [`App::try_restore_key`].
    pub(crate) async fn register_restore_key(
        &mut self,
        budget: &CallBudget,
    ) -> Result<bool, AppError> {
        match self.try_restore_key().await {
            Err(error) if error.code() == Some(ErrorCode::BadRequest) => {}
            answered => return answered.map(|()| true),
        }
        // Boxed, as `App::receive_inner` says: every read awaits this.
        let waits = match Box::pin(self.take_listed_cert_ahead(budget)).await? {
            Look::Taken => return self.try_restore_key().await.map(|()| true),
            Look::More => return Ok(false),
            Look::NotThere => {
                "the certificate the own identity.json lists for the app can't be taken yet"
            }
            Look::NotCurrent => "the app is not current at this service",
        };
        Err(Refusal::NotNow(waits.into()).into())
    }

    /// [`App::register_restore_key`] under the certificate the app presents, once.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::BadRequest`] while the service takes no key under that certificate;
    /// [`Refusal::NotNow`] when the number was taken meanwhile; a failed call or commit.
    pub(super) async fn try_restore_key(&mut self) -> Result<(), AppError> {
        if self.restore_key_open() && !self.register_own_key().await? {
            return Err(Refusal::NotNow(
                "the number of its receive key was taken meanwhile".into(),
            )
            .into());
        }
        Ok(())
    }

    /// Whether `batch` is the kept registration of the restore's own key.
    pub(super) fn registers_restore_key(&self, batch: &Batch) -> bool {
        let mut held = self.state.receive_keys.values();
        self.restore_key_open() && held.any(|held| held.pending == batch.body())
    }

    /// Register the restore's own key, made first if there is none: the one key held with a
    /// batch to send. Whether it is registered.
    async fn register_own_key(&mut self) -> Result<bool, AppError> {
        let own = self
            .state
            .receive_keys
            .values()
            .find(|held| !held.pending.is_empty());
        let n = match own.map(|held| held.key.n) {
            Some(n) => n,
            None => {
                let n = self.unused_key_n()?;
                self.new_key(n).await?;
                n
            }
        };
        self.register(n).await
    }

    /// A receive key number above every one the app knows of (Dispatch spec 3.6).
    pub(super) fn unused_key_n(&self) -> Result<u64, AppError> {
        self.state
            .receive_keys
            .keys()
            .chain(self.state.registrations.keys())
            .chain(self.state.known_kids.values())
            .max()
            .map_or(Some(0), |highest| highest.checked_add(1))
            .ok_or_else(|| AppError::InvalidData("receive key numbers ran out".into()))
    }

    /// Whether the app runs on several devices sharing its keys (Dispatch spec 3.1).
    ///
    /// Its devices share its cursor at the Dispatch, so another device may move it past stubs
    /// that the Dispatch then drops honestly behind a checkpoint. A multi-device app therefore
    /// takes no rollback evidence from stubs missing between its position and a checkpoint:
    /// not from a verified item under 30 days old, nor from a held head or own write
    /// (Dispatch wire 7.4.4). A device behind such a checkpoint continues from it in reconcile
    /// mode ([`App::reconcile_mode`]); its host reconciles its state with the other devices'
    /// and then each protocol calls [`App::end_reconcile_for`], and until then the app makes
    /// no new attempt for any of its protocols ([`App::may_attempt`]).
    ///
    /// What that gives up: a dishonest Dispatch can drop or hide the recent chain between a
    /// device's position and a checkpoint it signs, and the device only reconciles. What is
    /// left is a rollback all the same: a page's head behind the newest head seen, a
    /// checkpoint behind one accepted, a checkpoint that doesn't match the chain hash the
    /// device verified there, and stubs after the checkpoint that don't extend it.
    ///
    /// Set it on every device of the app. [`App::take_device_keys`] sets it on the device
    /// that takes the keys; the device that gave them ([`App::device_keys`]) stays
    /// single-device until its host sets it. Until then, if it falls behind its app's cursor
    /// across a checkpoint without the stubs, it raises the rollback alarm while its verified
    /// item is under 30 days old, or while it holds a head or own write between its position
    /// and the checkpoint from an answer that recent; otherwise it reconciles.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn set_multi_device(&mut self, multi_device: bool) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.state.device.multi_device = multi_device;
            let mut tx = self.tx()?;
            tx.put(key::DEVICE, &self.state.device)?;
            self.commit(tx).await
        })
        .await
    }

    /// The receive keys and kids this device shares with the app's other devices through
    /// the app's own device sync (Dispatch spec 3.6). Sensitive.
    pub fn device_keys(&self) -> DeviceKeys {
        DeviceKeys {
            generation: self.state.meta.generation,
            receive_keys: self
                .state
                .receive_keys
                .values()
                .map(|held| HeldKeyOut {
                    key: held.key.clone(),
                    record: held.record.clone(),
                    registered: held.registered,
                })
                .collect(),
            known: self
                .state
                .known_kids
                .iter()
                .map(|(kid, n)| (b64(kid), *n))
                .collect(),
            rotation_ms: self.state.rotation.last_ms,
        }
    }

    /// The registration `n` this app met and holds no key for yet, if it is of the key `kid`.
    fn registration_of(&self, n: u64, kid: &[u8; 8]) -> Option<&Registration> {
        self.state
            .registrations
            .get(&n)
            .filter(|registration| registration.kid == *kid)
    }

    /// Take what another device of the app shares (Dispatch spec 3.6): its keys and the kids
    /// its devices made. A registration this device waited on that no device made is another
    /// copy's, and pauses the app (Dispatch spec 3.6).
    ///
    /// # Errors
    ///
    /// [`Refusal::Paused`] when the app is paused or this pauses it; [`Refusal::Left`] once
    /// the service answered its leave, and [`Refusal::Stopped`] on an alarm: a pause would end
    /// the leave before the keys are deleted, or the backup that gets a stopped app going
    /// again. A store failure.
    pub async fn take_device_keys(&mut self, keys: DeviceKeys) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_paused()?;
            if self.state.alarm.is_some() {
                return Err(Refusal::Stopped.into());
            }
            if self.answered_leave().is_some() {
                return Err(Refusal::Left.into());
            }
            // Everything is read and checked into locals first, and memory takes it only
            // once the commit is done: a set that fails a check changes nothing.
            let mut kids = Vec::new();
            for (kid, n) in &keys.known {
                let kid = pubky_dispatch_core::enc::unb64_array::<8>(kid)
                    .map_err(|_| AppError::InvalidData("device sync: a kid doesn't read".into()))?;
                if !self.state.known_kids.contains_key(&kid) && !kids.iter().any(|(k, _)| *k == kid)
                {
                    kids.push((kid, *n));
                }
            }
            // What the sharing device knows of its keys' registrations counts only for the
            // sequence this one is in: after a provider loss those of the lost service
            // mean nothing (Dispatch spec 3.6).
            let same_sequence = self.current_sequence(keys.generation);
            let mut held_keys = Vec::new();
            let mut answered = Vec::new();
            let mut retirement = None;
            for shared in keys.receive_keys {
                let n = shared.key.n;
                // One this device holds already, whose registration only the other one saw.
                if let Some(held) = self.state.receive_keys.get(&n)
                    && held.key.kid == shared.key.kid
                    && !held.registered
                    && shared.registered
                    && same_sequence
                {
                    // That answers a registration this device still had to send, if it had
                    // one: a key it only holds from another device says nothing of its own.
                    let mut held = held.clone();
                    if !std::mem::take(&mut held.pending).is_empty() {
                        answered.push(n);
                    }
                    held.registered = true;
                    held_keys.push((n, held));
                    continue;
                }
                let registration = self.registration_of(n, &shared.key.kid);
                let registered = registration.is_some() || (shared.registered && same_sequence);
                // A number is registered once: a key the service registered takes the place of
                // one held under its number that never was. A retired key this device deleted
                // once the cursor passed its successor's registration doesn't come back from
                // another device (Dispatch spec 3.6).
                if (self.state.receive_keys.contains_key(&n)
                    && !(registered && self.holds_unregistered(n)))
                    || held_keys.iter().any(|(m, _)| *m == n)
                {
                    continue;
                }
                let limit = retirement.get_or_insert_with(|| {
                    retired_before(
                        self.state.cursor.seq,
                        &self.state.receive_keys,
                        &self.state.registrations,
                    )
                });
                if n < *limit {
                    continue;
                }
                if !ReceiveKeyRecord::verify(&shared.record, &self.state.cert)
                    .is_ok_and(|record| record.n() == n && record.kid() == shared.key.kid)
                {
                    return Err(AppError::InvalidData(
                        "device sync: a receive key record doesn't verify for its key".into(),
                    ));
                }
                let held = HeldKey {
                    key: shared.key,
                    record: shared.record,
                    reg_seq: registration.and_then(|r| r.seq),
                    reg_time_ms: registration.and_then(|r| r.at_ms),
                    registered,
                    pending: Vec::new(),
                };
                held_keys.push((n, held));
            }
            let known = |kid: &[u8; 8]| {
                self.state.known_kids.contains_key(kid) || kids.iter().any(|(k, _)| k == kid)
            };
            let taken = |n: &u64, r: &Registration| {
                held_keys
                    .iter()
                    .any(|(m, held)| m == n && held.key.kid == r.kid)
            };
            let below = |n: &u64| held_keys.iter().any(|(m, held)| held.registered && m > n);
            // One no device made is the app's own if a restore takes it, and otherwise shows
            // another copy, unless a device registered a key above it since (Dispatch spec
            // 3.6, 12.4).
            let (synced, unmade): (Vec<_>, Vec<_>) = self
                .state
                .registrations
                .iter()
                .filter(|(n, r)| r.status == RegStatus::AwaitingSync && !taken(n, r))
                .map(|(n, r)| (*n, r.clone()))
                .partition(|(n, r)| known(&r.kid) || below(n) || !self.shows_another_copy(*n));
            // What is taken only now is told now, unless a restore still reads its feed or
            // the pause tells it.
            let told = synced
                .iter()
                .find(|(_, r)| !known(&r.kid) && !self.state.restore_page_owed && unmade.is_empty())
                .map(|(n, r)| (*n, r.at_ms));
            let synced: Vec<u64> = synced.into_iter().map(|(n, _)| n).collect();
            let device = Device { multi_device: true };
            let rotation_ms = keys.rotation_ms.max(self.state.rotation.last_ms);
            let mut tx = self.tx()?;
            tx.put(key::DEVICE, &device)?;
            for (kid, n) in &kids {
                tx.put(&key::kid(kid), &KnownKid { n: *n })?;
            }
            if rotation_ms > self.state.rotation.last_ms {
                let rotation = Rotation {
                    last_ms: rotation_ms,
                    ..self.state.rotation
                };
                tx.put(key::ROTATION, &rotation)?;
            }
            for n in &synced {
                if let Some(registration) = self.state.registrations.get(n) {
                    let own = Registration {
                        status: RegStatus::Own,
                        ..registration.clone()
                    };
                    tx.put(&key::registration(*n), &own)?;
                }
            }
            if let Some((n, at_ms)) = told {
                self.keep_duty(&mut tx, Duty::RegisteredElsewhere { n, at_ms })?;
            }
            let guard = self.guard_step();
            let pause = match unmade.first() {
                Some((n, r)) => Some(self.put_pause(*n, &r.kid, r.at_ms, &mut tx).await?),
                None => None,
            };
            self.put_synced_keys(&answered, &held_keys, &mut tx)
                .inspect_err(|_| self.save_needs_reload = true)?;
            guard.done();
            self.commit(tx).await?;
            if let Some(pause) = pause {
                self.take_pause(pause);
            }
            self.state.device = device;
            self.state.known_kids.extend(kids);
            for (n, held) in held_keys {
                if self.registration_of(n, &held.key.kid).is_some() {
                    self.state.registrations.remove(&n);
                }
                self.state.known_kids.insert(held.key.kid, n);
                self.state.receive_keys.insert(n, held);
            }
            self.state.rotation.last_ms = rotation_ms;
            for n in synced {
                if let Some(registration) = self.state.registrations.get_mut(&n) {
                    registration.status = RegStatus::Own;
                }
            }
            Ok(self.refuse_paused()?)
        })
        .await
    }

    /// Write in `tx` the keys a device sync brought, or told are registered, noting those of
    /// `answered` in memory too: their registration was this device's own to send.
    fn put_synced_keys(
        &mut self,
        answered: &[u64],
        held_keys: &[(u64, HeldKey)],
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        for n in answered {
            self.note_registered(*n, None, tx)?;
        }
        for (n, held) in held_keys {
            tx.put(&key::receive_key(*n), held)?;
            // Noting one registration may let go of a key the same sync tells is
            // registered, its kid with it.
            tx.put(&key::kid(&held.key.kid), &KnownKid { n: *n })?;
            if self.registration_of(*n, &held.key.kid).is_some() {
                tx.delete(&key::registration(*n))?;
            }
        }
        Ok(())
    }

    /// Refuse a call that would read or write while the app is stopped or gone: `gone`
    /// stops every read (`STATE.md`).
    pub(crate) fn refuse_when_stopped(&self) -> Result<(), AppError> {
        self.refuse_when_halted()?;
        if self.state.gone.is_some() {
            return Err(Refusal::Gone.into());
        }
        Ok(())
    }

    /// Refuse a call that follows the own identity once nothing can come of it: the app left,
    /// or another copy of it took over (Dispatch spec 3.6). An app stopped on an alarm passes:
    /// what ends the alarm is what the call looks for (Dispatch spec 10.1).
    pub(crate) fn refuse_to_follow(&self) -> Result<(), AppError> {
        if self.state.leave.is_some() {
            return Err(Refusal::Left.into());
        }
        Ok(self.refuse_paused()?)
    }

    /// Refuse a call while the app is stopped on an alarm, left or paused. A gone app passes:
    /// the read and the provider follow report it as stopped, without asking the service.
    pub(crate) fn refuse_when_halted(&self) -> Result<(), AppError> {
        if self.state.alarm.is_some() {
            return Err(Refusal::Stopped.into());
        }
        if self.state.leave.is_some() {
            return Err(Refusal::Left.into());
        }
        Ok(self.refuse_paused()?)
    }
}

/// After a scope-removing reduction cut off the app's receive key, a `409 conflict` on
/// `receive_key.put` carries `current.receive_key: null` and `current.highest_n: <int>`
/// (Dispatch wire 6.2).
fn conflict_highest_n(current: &serde_json::Value) -> Option<u64> {
    if !current
        .get("receive_key")
        .is_some_and(serde_json::Value::is_null)
    {
        return None;
    }
    current.get("highest_n").and_then(serde_json::Value::as_u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registration(seq: Option<u64>) -> Registration {
        Registration {
            kid: [0; 8],
            seq,
            at_ms: None,
            status: RegStatus::AwaitingSync,
        }
    }

    #[test]
    fn test_retirement_uses_only_registrations_reached_by_the_cursor() {
        let seen = BTreeMap::from([
            (2, registration(Some(8))),
            (3, registration(Some(15))),
            (4, registration(Some(11))),
            (5, registration(None)),
        ]);
        let held = BTreeMap::new();
        for (cursor, expected) in [(7, 0), (8, 2), (10, 2), (11, 4), (15, 4), (u64::MAX, 4)] {
            assert_eq!(retired_before(cursor, &held, &seen), expected);
        }
    }

    #[tokio::test]
    async fn test_retirement_keeps_the_newest_held_key_until_sync() {
        let w = crate::app::tests::World::new();
        let mut app = w.join("wallet").await;
        assert!(app.rotate().await.unwrap());
        let seq = w.dispatch.tip_seq();
        let seen = BTreeMap::from([(2, registration(Some(seq + 1)))]);
        let held = &app.state.receive_keys;
        assert_eq!(retired_before(seq, held, &seen), 1);
        assert_eq!(retired_before(seq + 1, held, &seen), 2);

        // A newer registration is known but its key hasn't arrived on this device.
        app.state.registrations = seen;
        app.state.cursor.seq = seq + 1;
        app.delete_retired_keys().await.unwrap();
        assert_eq!(app.receive_key_numbers(), vec![1]);
    }
}
