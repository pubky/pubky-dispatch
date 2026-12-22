//! Receive keys (Dispatch spec 3.6, 12.4; Dispatch wire 3.4): rotation, deletion, the
//! registrations of the own app the feed shows, devices, and the restore question.
//!
//! - **Rotation:** at the first read at least the interval after the last rotation, if an
//!   envelope wrapped to the current key was opened since. The new key and its signed
//!   registration batch are committed before the batch is first sent.
//! - **Deletion:** a retired key goes once the cursor has passed the `seq` of the next
//!   key's registration; the cursor's commit comes first.
//! - **Unexpected registrations:** one of the own app with a kid no device of the app made
//!   is a compromise: the app stops, alerts the user, leaves at once and reports the
//!   `distrust_from` to ask the signer for, the service time of the registration's chain
//!   item. So is a `409 conflict` naming such a key; without its chain item, the app gives
//!   the later of the newest verified chain item's and its own last registration's times.
//! - **Devices:** an app that shares its keys across devices learns its devices' kids
//!   through its own device sync ([`App::device_keys`], [`App::take_device_keys`]); a
//!   registration it doesn't know waits for that sync, and one newer than every key it holds
//!   stops its reads until the key arrives.
//! - **After a restore:** a registration after the backup's newest key whose kid the app
//!   doesn't know, up to the key the restored app registers itself, may be its own or a
//!   thief's: the user is asked ([`App::restore_question`]), and no attempt is made until
//!   the answer. One after its own new key is a compromise at once.

use pubky_dispatch_core::chain::SignedHead;
use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::ReceiveKey;
use pubky_dispatch_core::ops::{Condition, OpKind};
use pubky_dispatch_core::records::{ReceiveKeyBody, ReceiveKeyRecord};
use pubky_dispatch_core::sig::SignedDoc;

use super::chain::ChainView;
use super::error::{Alarm, Refusal};
use super::events::AppEvent;
use super::state::{Device, HeldKey, KnownKid, RegStatus, Registration, Rotation, Tx, key};
use super::{App, AppError, DeviceKeys, HeldKeyOut, UserConfirmed};
use crate::client::Batch;
use crate::client::answers::OwnDirectory;
use crate::error::ClientError;

/// What [`App::own_directory_key`] read from the own directory.
pub(crate) enum DirectoryKey {
    /// The app's current receive key record, if the directory shows one, and the answer's
    /// head.
    Key(Option<ReceiveKeyRecord>, Box<SignedHead>),
    /// The directory's `identity.json` stopped the app here (removed, unlisted, or another
    /// generation): nothing more to do at this service (Dispatch wire 7.4.10).
    NotCurrentHere,
}

/// What a registration of the own app seen in the feed means for the read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RegistrationStep {
    /// Read on.
    Continue,
    /// Read no further: a key another device made and this one lacks.
    Stop,
    /// A registration no device of the app made: the app stops on this alarm.
    Compromise(Alarm),
}

impl App {
    /// The highest `n` the app holds a key for.
    fn current_n(&self) -> Option<u64> {
        self.state.receive_keys.keys().next_back().copied()
    }

    /// Rotate if due (Dispatch spec 3.2, 3.6): immediately after taking a renewed
    /// certificate that removes any scope (delivering the updated `app.put` first if still
    /// pending), or at the first read after the interval has passed since the last rotation
    /// and an envelope wrapped to the current key was opened since. A push extension's peek
    /// never gets here.
    pub(crate) async fn maybe_rotate(&mut self) -> Result<(), AppError> {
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
        if rotation.opened_since && self.now() >= due {
            self.rotate().await?;
        }
        Ok(())
    }

    /// Register a fresh receive key, `n` one higher than the current one (Dispatch spec 3.6).
    /// Returns `false` when another device of the app registered first and this device
    /// discarded its key.
    ///
    /// # Errors
    ///
    /// A failed call or commit; the key and its batch are kept and sent again.
    pub async fn rotate(&mut self) -> Result<bool, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.may_write_own()?;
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
            pending: batch.body().to_vec(),
        };
        let mut tx = self.tx()?;
        tx.put(&key::receive_key(n), &held)?;
        tx.put(&key::kid(&key.kid), &KnownKid { n })?;
        self.state.receive_keys.insert(n, held);
        self.state.known_kids.insert(key.kid, n);
        self.commit(tx).await
    }

    /// Send key `n`'s registration batch until answered, and take the answer.
    ///
    /// After a scope-removing reduction cut off the app's receive key, a `409 conflict` with
    /// `current.receive_key: null` and `current.highest_n` tells the app the highest `n`
    /// registered at the service (Dispatch spec 3.6; Dispatch wire 6.2). When `highest_n >= n`,
    /// this device discards the unregistered `n` and retries once at `highest_n + 1`.
    async fn register(&mut self, mut n: u64) -> Result<bool, AppError> {
        let mut retried_floor = false;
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
                    if !retried_floor
                        && let Some(highest_n) = conflict_highest_n(&current)
                        && highest_n >= n
                    {
                        let next_n = highest_n.checked_add(1).ok_or_else(|| {
                            AppError::InvalidData("receive key numbers ran out".into())
                        })?;
                        let mut tx = self.tx()?;
                        tx.delete(&key::receive_key(n))?;
                        self.state.receive_keys.remove(&n);
                        self.commit(tx).await?;
                        self.new_key(next_n).await?;
                        n = next_n;
                        retried_floor = true;
                        continue;
                    }
                    return self.registration_conflict(n, &held, &current).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Key `n` is registered: note it with the `seq` and service time of its chain item
    /// when known. If a restore's key check was deferred (for example after a scope-removing
    /// reduction cut off the app's receive key), record `own_key_n = Some(n)` here so the
    /// app's own earlier registrations below `n` are asked about rather than treated as a
    /// compromise (Dispatch spec 3.6, 12.4).
    async fn key_registered(&mut self, n: u64, at: Option<(u64, u64)>) -> Result<(), AppError> {
        let now = self.now();
        let mut tx = self.tx()?;
        if let Some(held) = self.state.receive_keys.get_mut(&n) {
            if let Some((seq, time)) = at {
                held.reg_seq = Some(seq);
                held.reg_time_ms = Some(time);
            }
            held.pending.clear();
            tx.put(&key::receive_key(n), held)?;
        }
        let mut completed_restore = false;
        if let Some(restore) = self.state.restore.as_mut()
            && restore.key_checked
            && restore.own_key_n.is_none()
        {
            restore.own_key_n = Some(n);
            restore.key_current = Some(false);
            tx.put(key::RESTORE, restore)?;
            completed_restore = true;
        }
        self.state.rotation.last_ms = now;
        self.state.rotation.opened_since = false;
        self.state.rotation.due_now = false;
        tx.put(key::ROTATION, &self.state.rotation)?;
        tx.put(key::CURSOR, &self.state.cursor)?;
        if let Some(chain) = self.state.chain.as_mut() {
            chain.write(&mut tx)?;
        }
        self.commit(tx).await?;
        if completed_restore {
            self.push_restore_question();
        }
        self.events.push(AppEvent::Rotated { n });
        Ok(())
    }

    /// A `409 conflict` on a registration (Dispatch wire 6.2): its `current.receive_key` is
    /// the key registered. The own key again is a lost answer; another device's makes this
    /// one discard its key; a key no device made is a compromise (Dispatch spec 3.6).
    async fn registration_conflict(
        &mut self,
        n: u64,
        held: &HeldKey,
        current: &serde_json::Value,
    ) -> Result<bool, AppError> {
        let record = self.conflict_receive_key(current).await?;
        if record.kid() == held.key.kid {
            self.key_registered(n, None).await?;
            return Ok(true);
        }
        self.registered_elsewhere(n, &record).await?;
        Ok(false)
    }

    /// The key a registration's `409 conflict` names in `current.receive_key`, verified
    /// with the app's certificate; without one, the own entry in the directory (Dispatch wire
    /// 6.2).
    pub(crate) async fn conflict_receive_key(
        &mut self,
        current: &serde_json::Value,
    ) -> Result<ReceiveKeyRecord, AppError> {
        let named = current
            .get("receive_key")
            .and_then(|value| SignedDoc::from_strict_value(value).ok())
            .and_then(|doc| ReceiveKeyRecord::verify(&doc, &self.state.cert).ok());
        let record = match named {
            Some(record) => Some(record),
            None => match self.own_directory_key().await? {
                DirectoryKey::Key(record, _) => record,
                DirectoryKey::NotCurrentHere => {
                    return Err(
                        Refusal::NotNow("the app is not current at this service".into()).into(),
                    );
                }
            },
        };
        record.ok_or_else(|| {
            AppError::InvalidData(
                "Dispatch wire 6.2: a registration conflict that names no receive key".into(),
            )
        })
    }

    /// Another key holds the place this device's key `n` was registered for (Dispatch spec
    /// 3.6): this device discards its own, never registered. A key one of the app's devices
    /// made is adopted; with keys shared across devices, an unknown one waits for the
    /// device sync; any other is a compromise: the app stops, leaves at once and returns
    /// the alarm.
    pub(crate) async fn registered_elsewhere(
        &mut self,
        n: u64,
        record: &ReceiveKeyRecord,
    ) -> Result<(), AppError> {
        let mut tx = self.tx()?;
        tx.delete(&key::receive_key(n))?;
        self.state.receive_keys.remove(&n);
        let known = self.state.known_kids.contains_key(&record.kid());
        if known || self.state.device.multi_device {
            let registration = Registration {
                kid: record.kid(),
                seq: None,
                at_ms: None,
                status: if known {
                    RegStatus::Own
                } else {
                    RegStatus::AwaitingSync
                },
            };
            tx.put(&key::registration(record.n()), &registration)?;
            self.state.registrations.insert(record.n(), registration);
            if self.state.rotation.due_now {
                self.state.rotation.due_now = false;
                tx.put(key::ROTATION, &self.state.rotation)?;
            }
            self.commit(tx).await?;
            self.events.push(if known {
                AppEvent::RotationLost { n: record.n() }
            } else {
                AppEvent::AwaitingDeviceSync { n: record.n() }
            });
            return Ok(());
        }
        // A restore asks the user about it (Dispatch spec 12.4).
        if self.restore_asks_about(record.n()) {
            self.ask_about_registration(record.n(), record.kid(), None, &mut tx)?;
            self.commit(tx).await?;
            self.push_restore_question();
            return Ok(());
        }
        self.commit(tx).await?;
        let alarm = Alarm::Compromise {
            n: record.n(),
            distrust_from: self.distrust_bound(),
        };
        let error = self.raise(alarm).await;
        self.leave_on_compromise().await;
        Err(error)
    }

    /// Whether a restore asks the user about the registration `n` whose kid no device of
    /// the app made (Dispatch spec 12.4 "Registrations since the backup"): one after the
    /// backup's newest key, while the restore is held, and, once the restore's key check
    /// has run, below the bound it set: the key it registered, or one above the backup's
    /// newest when the restored key was current, so nothing is asked about then. The one rule wherever such a registration is met: the restore's
    /// key check, the feed, a registration conflict (a fresh key's, a provider loss's), the
    /// re-registration after a move or a key change in place, and the device sync. Such a
    /// registration is unaccounted, and only the user's "no" makes it a compromise
    /// ([`App::refuse_restored_registrations`]); any other is a compromise at once, or, on
    /// an app that shares its keys, waits for the device sync.
    pub(crate) fn restore_asks_about(&self, n: u64) -> bool {
        self.state
            .restore
            .as_ref()
            .is_some_and(|r| n > r.n_floor && r.own_key_n.is_none_or(|own| n < own))
    }

    /// Keep the registration `n` as unaccounted, in `tx` and memory: a restore asks the
    /// user about it ([`App::restore_asks_about`]).
    pub(crate) fn ask_about_registration(
        &mut self,
        n: u64,
        kid: [u8; 8],
        at_ms: Option<u64>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let registration = Registration {
            kid,
            seq: None,
            at_ms,
            status: RegStatus::Unaccounted,
        };
        tx.put(&key::registration(n), &registration)?;
        self.state.registrations.insert(n, registration);
        Ok(())
    }

    /// Tell the host of the open restore question, once its registrations are committed.
    pub(crate) fn push_restore_question(&mut self) {
        let n = self.restore_question();
        if !n.is_empty() {
            self.events.push(AppEvent::RestoreQuestion { n });
        }
    }

    /// The `distrust_from` for a registration of the own app learned of without its chain
    /// item, from a `409 conflict` or a directory (Dispatch spec 3.6): the later of the service
    /// times of the newest chain item the app verified and of its own last registration. The
    /// foreign registration lies after both, and service time never goes back, so this
    /// distrusts no less than the registration's own time. `None` when the app holds
    /// neither.
    pub(crate) fn distrust_bound(&self) -> Option<u64> {
        let chain = self.state.chain.as_ref().and_then(ChainView::highest_time);
        let own = self
            .state
            .receive_keys
            .values()
            .filter_map(|held| held.reg_time_ms)
            .max();
        chain.max(own)
    }

    /// Read the own directory for the app's current receive key record, taking any newer
    /// `identity.json` the answer carries as [`App::take_directory_cert`] does (Dispatch
    /// spec 12.5 step 4, Dispatch wire 7.4.10).
    pub(crate) async fn own_directory_key(&mut self) -> Result<DirectoryKey, AppError> {
        let OwnDirectory {
            directory,
            head,
            unverified,
        } = self.read_own_directory().await?;
        let me = self.state.meta.app_id;
        self.answer_ends_go_ahead(unverified);
        let at = (head.generation == directory.identity.generation())
            .then_some((head.generation, head.seq));
        if directory.identity.version() > self.state.own_doc.version() {
            self.take_own_copy_with(
                directory.identity.clone(),
                at,
                Some(head.generation),
                |_| Ok(()),
            )
            .await?;
        }
        if self.not_current_here().is_some() {
            return Ok(DirectoryKey::NotCurrentHere);
        }
        if head.generation > self.state.meta.generation {
            return Err(Self::later_generation_answer());
        }
        Ok(DirectoryKey::Key(
            directory
                .apps
                .into_iter()
                .find(|app| app.app_id == me)
                .and_then(|app| app.receive_key),
            Box::new(head),
        ))
    }

    /// A registration of the own app seen in the feed at `seq`, accepted at `at_ms`.
    pub(crate) fn own_registration(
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
        let now = self.now();
        let current = self.current_n();
        if let Some(held) = self.state.receive_keys.get_mut(&n)
            && held.key.kid == record.kid()
        {
            // A registration whose answer was lost shows here: the rotation is done.
            let was_pending = !held.pending.is_empty() || held.reg_seq.is_none();
            held.reg_seq = Some(seq);
            held.reg_time_ms = Some(at_ms);
            held.pending.clear();
            tx.put(&key::receive_key(n), held)?;
            if was_pending && current == Some(n) {
                if n > 0 {
                    self.state.rotation.last_ms = now;
                    self.state.rotation.opened_since = false;
                    self.state.rotation.due_now = false;
                    tx.put(key::ROTATION, &self.state.rotation)?;
                }
                if let Some(restore) = self.state.restore.as_mut()
                    && restore.key_checked
                    && restore.own_key_n.is_none()
                {
                    restore.own_key_n = Some(n);
                    restore.key_current = Some(false);
                    tx.put(key::RESTORE, restore)?;
                }
            }
            return Ok(RegistrationStep::Continue);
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
        } else if !self.state.device.multi_device && self.restore_asks_about(n) {
            registration.status = RegStatus::Unaccounted;
            RegistrationStep::Continue
        } else if self.state.device.multi_device {
            registration.status = RegStatus::AwaitingSync;
            self.events.push(AppEvent::AwaitingDeviceSync { n });
            if n > highest {
                RegistrationStep::Stop
            } else {
                RegistrationStep::Continue
            }
        } else {
            return Ok(RegistrationStep::Compromise(Alarm::Compromise {
                n,
                distrust_from: Some(at_ms),
            }));
        };
        tx.put(&key::registration(n), &registration)?;
        let unaccounted = registration.status == RegStatus::Unaccounted;
        self.state.registrations.insert(n, registration);
        if unaccounted {
            self.events.push(AppEvent::RestoreQuestion {
                n: self.restore_question(),
            });
        }
        Ok(step)
    }

    /// Delete every retired key whose successor's registration the cursor has passed
    /// (Dispatch spec 3.6). Called after the cursor's commit.
    pub(crate) async fn delete_retired_keys(&mut self) -> Result<(), AppError> {
        let Some(current) = self.current_n() else {
            return Ok(());
        };
        let due: Vec<u64> = self
            .state
            .receive_keys
            .keys()
            .copied()
            .filter(|n| *n != current && self.successor_passed(*n))
            .collect();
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

    /// Whether the cursor has passed the `seq` of the registration of a key after `n`: key
    /// `n` is retired and goes, for good (Dispatch spec 3.6).
    fn successor_passed(&self, n: u64) -> bool {
        let cursor = self.state.cursor.seq;
        let held = self
            .state
            .receive_keys
            .iter()
            .filter_map(|(k, held)| held.reg_seq.map(|seq| (*k, seq)));
        let seen = self
            .state
            .registrations
            .iter()
            .filter_map(|(k, r)| r.seq.map(|seq| (*k, seq)));
        held.chain(seen)
            .filter(|(later, _)| *later > n)
            .map(|(_, seq)| seq)
            .min()
            .is_some_and(|next| cursor >= next)
    }

    /// After a restore, before reading (Dispatch spec 12.4 step 1): read the own current
    /// receive key record; if the restored key isn't it, register a fresh key, `n` one
    /// higher, and ask about a registration since the backup the app can't account for.
    /// `current` is the own receive key record the directory shows, read with the listed
    /// certificate ([`App::take_listed_cert`]).
    ///
    /// When the directory entry verified (`key_read`) and shows no current receive key for a
    /// current app (for example after a scope-removing reduction cut off its receive key),
    /// the app registers a fresh key above the highest registered `n` (using `current.highest_n`
    /// from any `409 conflict`) and records `own_key_n` from that registration so earlier
    /// registrations are asked about rather than treated as a compromise (Dispatch spec 3.6,
    /// 12.4; Dispatch wire 6.2). If the app does not yet hold the listed certificate (awaiting
    /// `cert.put` from the feed) or its `app.put` is still pending, the check stays open until
    /// that renewal lands and registers the fresh key.
    pub(crate) async fn check_key_after_restore(
        &mut self,
        current: Option<ReceiveKeyRecord>,
        key_read: bool,
        has_entry: bool,
    ) -> Result<(), AppError> {
        let Some(restore) = self.state.restore.clone() else {
            return Ok(());
        };
        if restore.key_checked {
            return Ok(());
        }
        // An entry that didn't verify shows no key (`key_read` false): leave the key check
        // pending so it runs again at the first read where the own directory entry verifies
        // (Dispatch spec 3.6 "After a restore", 12.4).
        if !key_read {
            return Ok(());
        }
        if current.is_none() && has_entry {
            let me = self.state.meta.app_id;
            let holds_listed = self.state.own_doc.listed_cert(&me) == Some(self.state.cert.hash());
            if !holds_listed {
                // Directory verified with no current receive key while the app still awaits
                // `cert.put` in the feed for its reduced certificate (Dispatch wire 6.2).
                // Mark `key_checked` so `take_listed_renewal` can adopt `cert.put` once read,
                // while leaving `own_key_n = None` until the post-cutoff key registers so
                // earlier registrations in the feed are asked about rather than treated as a
                // compromise (Dispatch spec 3.6, 12.4).
                let mut tx = self.tx()?;
                if let Some(state) = self.state.restore.as_mut() {
                    state.key_checked = true;
                    state.own_key_n = None;
                    state.key_current = Some(false);
                    tx.put(key::RESTORE, state)?;
                }
                self.commit(tx).await?;
                return Ok(());
            }
            if self.state.pending_record.is_some() {
                self.deliver_pending_record().await?;
                if self.state.pending_record.is_some() {
                    return Ok(());
                }
            }
            let n = match self.current_n() {
                Some(cur)
                    if self
                        .state
                        .receive_keys
                        .get(&cur)
                        .is_some_and(|held| !held.pending.is_empty()) =>
                {
                    cur
                }
                Some(cur) => {
                    let next = cur.checked_add(1).ok_or_else(|| {
                        AppError::InvalidData("receive key numbers ran out".into())
                    })?;
                    self.new_key(next).await?;
                    next
                }
                None => {
                    self.new_key(0).await?;
                    0
                }
            };
            // Persist the deferred post-cutoff restore state and `due_now` before calling
            // `register(n)` so `key_registered` finishes the restore atomically in the
            // registration's own transaction, and a store or network failure during
            // `register(n)` retries via `maybe_rotate` without ever re-entering the generic
            // restore branch with `key_current = Some(true)` (Dispatch spec 3.6, 12.4;
            // Dispatch wire 6.2).
            let mut tx = self.tx()?;
            if let Some(state) = self.state.restore.as_mut() {
                state.key_checked = true;
                state.own_key_n = None;
                state.key_current = Some(false);
                tx.put(key::RESTORE, state)?;
            }
            self.state.rotation.due_now = true;
            tx.put(key::ROTATION, &self.state.rotation)?;
            self.commit(tx).await?;
            if !self.register(n).await? {
                return Err(
                    Refusal::NotNow("another device registered a key meanwhile".into()).into(),
                );
            }
            return Ok(());
        }
        let mut tx = self.tx()?;
        let mut register = None;
        if let Some(record) = current
            && self
                .state
                .receive_keys
                .get(&record.n())
                .is_none_or(|held| held.key.kid != record.kid())
        {
            let n = record.n();
            if !self.state.known_kids.contains_key(&record.kid())
                && !self.state.device.multi_device
                && self.restore_asks_about(n)
            {
                self.ask_about_registration(n, record.kid(), None, &mut tx)?;
            }
            register = Some(
                n.checked_add(1)
                    .ok_or_else(|| AppError::InvalidData("receive key numbers ran out".into()))?,
            );
        }
        // The check closes what the restore asks about at what it saw: up to the key it
        // registers, or, with the restored key current, nothing above the backup's newest
        // (Dispatch spec 12.4). A registration met later is judged as at any time.
        if let Some(state) = self.state.restore.as_mut() {
            state.key_checked = true;
            state.own_key_n = Some(register.unwrap_or(restore.n_floor.saturating_add(1)));
            state.key_current = Some(register.is_none());
            tx.put(key::RESTORE, state)?;
        }
        self.commit(tx).await?;
        self.push_restore_question();
        if let Some(n) = register {
            self.new_key(n).await?;
            if !self.register(n).await? {
                return Err(
                    Refusal::NotNow("another device registered a key meanwhile".into()).into(),
                );
            }
        }
        Ok(())
    }

    /// After a restore, while its checks aren't done: send the registration of the key its
    /// key check registers again, when the call that sent it went unanswered, before the
    /// feed is read (Dispatch spec 12.4 "Receive keys"). Senders seal to that key only once
    /// it is registered, so a feed read before would pass entries they would seal again to
    /// a key the app doesn't hold.
    pub(crate) async fn register_restore_key(&mut self) -> Result<(), AppError> {
        if !self.state.restore_page_owed {
            return Ok(());
        }
        let Some(n) = self
            .state
            .restore
            .as_ref()
            .filter(|restore| restore.key_checked)
            .and_then(|restore| restore.own_key_n)
        else {
            return Ok(());
        };
        if !self
            .state
            .receive_keys
            .get(&n)
            .is_some_and(|held| !held.pending.is_empty())
        {
            return Ok(());
        }
        if !self.register(n).await? {
            return Err(Refusal::NotNow("another device registered a key meanwhile".into()).into());
        }
        Ok(())
    }

    /// After a restore: the registrations since the backup the app can't account for, by
    /// `n` (Dispatch spec 12.4). The user is asked whether the app ran on this device after
    /// the backup; no attempt is made until the answer.
    pub fn restore_question(&self) -> Vec<u64> {
        self.state
            .registrations
            .iter()
            .filter(|(_, r)| r.status == RegStatus::Unaccounted)
            .map(|(n, _)| *n)
            .collect()
    }

    /// The user confirms the app ran on this device after the backup: the registrations
    /// since are its own.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn confirm_restored_registrations(
        &mut self,
        _confirmed: UserConfirmed,
    ) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            let mut tx = self.tx()?;
            for (n, registration) in self.state.registrations.iter_mut() {
                if registration.status == RegStatus::Unaccounted {
                    registration.status = RegStatus::Own;
                    tx.put(&key::registration(*n), registration)?;
                    tx.put(&key::kid(&registration.kid), &KnownKid { n: *n })?;
                    self.state.known_kids.insert(registration.kid, *n);
                }
            }
            self.commit(tx).await
        })
        .await
    }

    /// The user says the registrations since the backup weren't the app's, or can't tell:
    /// a compromise. The app stops, leaves at once and asks the signer to revoke it from
    /// the earliest of them (Dispatch spec 3.6, 12.4).
    ///
    /// # Errors
    ///
    /// [`Refusal::NotNow`] when no question is open; otherwise the alarm.
    pub async fn refuse_restored_registrations(&mut self) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            let Some((n, registration)) = self
                .state
                .registrations
                .iter()
                .find(|(_, r)| r.status == RegStatus::Unaccounted)
                .map(|(n, r)| (*n, r.clone()))
            else {
                return Err(Refusal::NotNow("no restore question is open".into()).into());
            };
            let alarm = Alarm::Compromise {
                n,
                distrust_from: registration.at_ms,
            };
            let error = self.raise(alarm).await;
            self.leave_on_compromise().await;
            Err(error)
        })
        .await
    }

    /// Whether the app runs on several devices sharing its keys (Dispatch spec 3.1).
    ///
    /// Its devices share its cursor at the Dispatch, so another device may move it past stubs
    /// that the Dispatch then drops honestly behind a checkpoint. A multi-device app therefore
    /// takes no rollback evidence from stubs missing between its position and a checkpoint:
    /// not from a verified item under 30 days old, nor from a held head or own write
    /// (Dispatch wire 7.4.4). A device behind such a checkpoint continues from it in reconcile
    /// mode ([`App::reconcile_mode`]); its host reconciles its state with the other devices'
    /// and then calls [`App::end_reconcile`], and until then the app makes no new attempt
    /// for any of its protocols ([`App::may_attempt`]).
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
            receive_keys: self
                .state
                .receive_keys
                .values()
                .map(|held| HeldKeyOut {
                    key: held.key.clone(),
                    record: held.record.clone(),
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

    /// Take what another device of the app shares (Dispatch spec 3.6): its keys and the kids
    /// its devices made. A registration this device waited on that no device made is a
    /// compromise.
    ///
    /// # Errors
    ///
    /// The compromise alarm; a store failure.
    pub async fn take_device_keys(&mut self, keys: DeviceKeys) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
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
            let mut held_keys = Vec::new();
            for shared in keys.receive_keys {
                let n = shared.key.n;
                // A retired key this device deleted once the cursor passed its successor's
                // registration doesn't come back from another device (Dispatch spec 3.6).
                if self.state.receive_keys.contains_key(&n)
                    || held_keys.iter().any(|(m, _)| *m == n)
                    || self.successor_passed(n)
                {
                    continue;
                }
                if ReceiveKeyRecord::verify(&shared.record, &self.state.cert).is_err() {
                    return Err(AppError::InvalidData(
                        "device sync: a receive key record doesn't verify".into(),
                    ));
                }
                let registration = self.state.registrations.get(&n);
                let held = HeldKey {
                    key: shared.key,
                    record: shared.record,
                    reg_seq: registration.and_then(|r| r.seq),
                    reg_time_ms: registration.and_then(|r| r.at_ms),
                    pending: Vec::new(),
                };
                held_keys.push((n, held));
            }
            let known = |kid: &[u8; 8]| {
                self.state.known_kids.contains_key(kid) || kids.iter().any(|(k, _)| k == kid)
            };
            let taken = |n: &u64| held_keys.iter().any(|(m, _)| m == n);
            // One no device made: unaccounted while a restore asks about it, otherwise a
            // compromise (Dispatch spec 3.6, 12.4).
            let unmade: Vec<(u64, Option<u64>)> = self
                .state
                .registrations
                .iter()
                .filter(|(n, r)| r.status == RegStatus::AwaitingSync && !taken(n) && !known(&r.kid))
                .map(|(n, r)| (*n, r.at_ms))
                .collect();
            let asked: Vec<u64> = unmade
                .iter()
                .map(|(n, _)| *n)
                .filter(|n| self.restore_asks_about(*n))
                .collect();
            let unknown = unmade.into_iter().find(|(n, _)| !asked.contains(n));
            let synced: Vec<u64> = self
                .state
                .registrations
                .iter()
                .filter(|(n, r)| r.status == RegStatus::AwaitingSync && !taken(n) && known(&r.kid))
                .map(|(n, _)| *n)
                .collect();
            let device = Device { multi_device: true };
            let rotation_ms = keys.rotation_ms.max(self.state.rotation.last_ms);
            let mut tx = self.tx()?;
            tx.put(key::DEVICE, &device)?;
            for (kid, n) in &kids {
                tx.put(&key::kid(kid), &KnownKid { n: *n })?;
            }
            for (n, held) in &held_keys {
                tx.put(&key::receive_key(*n), held)?;
                if self.state.registrations.contains_key(n) {
                    tx.delete(&key::registration(*n))?;
                }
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
            for n in &asked {
                if let Some(registration) = self.state.registrations.get(n) {
                    let unaccounted = Registration {
                        status: RegStatus::Unaccounted,
                        ..registration.clone()
                    };
                    tx.put(&key::registration(*n), &unaccounted)?;
                }
            }
            self.commit(tx).await?;
            for n in &asked {
                if let Some(registration) = self.state.registrations.get_mut(n) {
                    registration.status = RegStatus::Unaccounted;
                }
            }
            if !asked.is_empty() {
                self.push_restore_question();
            }
            self.state.device = device;
            self.state.known_kids.extend(kids);
            for (n, held) in held_keys {
                self.state.registrations.remove(&n);
                self.state.receive_keys.insert(n, held);
            }
            self.state.rotation.last_ms = rotation_ms;
            for n in synced {
                if let Some(registration) = self.state.registrations.get_mut(&n) {
                    registration.status = RegStatus::Own;
                }
            }
            if let Some((n, at_ms)) = unknown {
                let alarm = Alarm::Compromise {
                    n,
                    distrust_from: at_ms,
                };
                let error = self.raise(alarm).await;
                self.leave_on_compromise().await;
                return Err(error);
            }
            Ok(())
        })
        .await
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

    /// Refuse a call that follows the own identity once nothing can come of it: the app
    /// left, or a compromise makes it leave (Dispatch spec 3.6). An app stopped on any other
    /// alarm passes: what ends the alarm is what the call looks for (Dispatch spec 10.1).
    pub(crate) fn refuse_to_follow(&self) -> Result<(), AppError> {
        if self.state.leave.is_some() || matches!(self.state.alarm, Some(Alarm::Compromise { .. }))
        {
            return self.refuse_when_halted();
        }
        Ok(())
    }

    /// Refuse a call while the app is stopped on an alarm or left. A gone app passes: the
    /// read and the provider follow report it as stopped, without asking the service.
    pub(crate) fn refuse_when_halted(&self) -> Result<(), AppError> {
        if self.state.alarm.is_some() {
            return Err(Refusal::Stopped.into());
        }
        if self.state.leave.is_some() {
            return Err(Refusal::Left.into());
        }
        Ok(())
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
