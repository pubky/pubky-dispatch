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

use pubky_dispatch_core::chain::SignedHead;
use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::ReceiveKey;
use pubky_dispatch_core::ops::{Condition, OpKind};
use pubky_dispatch_core::records::{ReceiveKeyBody, ReceiveKeyRecord};
use pubky_dispatch_core::sig::SignedDoc;

use super::error::Refusal;
use super::events::{AppEvent, Duty};
use super::state::{Device, HeldKey, KnownKid, RegStatus, Registration, Rotation, Tx, key};
use super::{App, AppError, DeviceKeys, HeldKeyOut, Pause};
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
    /// Another copy of the app registered it: the app pauses, in the commit of the page.
    Pause(Pause),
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
                        // The restore's own key is the one registered now: owed until then,
                        // and sent again before the feed is read.
                        if let Some(restore) = self.state.restore.as_mut()
                            && restore.key_open
                        {
                            restore.own_key_n = Some(next_n);
                            tx.put(key::RESTORE, restore)?;
                            self.state.rotation.due_now = true;
                            tx.put(key::ROTATION, &self.state.rotation)?;
                        }
                        self.put_new_key(next_n, &mut tx)?;
                        self.commit(tx).await?;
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

    /// Note in `tx` and memory that the service followed holds the registration of the held
    /// key `n`, with the `seq` and service time of its chain item when known.
    ///
    /// The first registration known of a key the last restore made is the one it still had to
    /// register, once its key check ran: from now on it takes no registration it meets as its
    /// own (Dispatch spec 3.6, 12.4). If that check was deferred (for example after a
    /// scope-removing reduction cut off the app's receive key), `own_key_n` is recorded here.
    /// So is a key above it that a device of the app registered. A key of the backup doesn't
    /// count, nor an answer to its registration, which may be the first answer sent again:
    /// others may have been registered since, which the restore still has to meet.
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
        held.pending.clear();
        held.registered = true;
        tx.put(&key::receive_key(n), held)?;
        if let Some(restore) = self.state.restore.as_mut()
            && restore.key_checked
            && restore.key_open
            && restore
                .own_key_n
                .map_or(n > restore.n_floor, |own| n >= own)
        {
            restore.key_open = false;
            if restore.own_key_n.is_none() {
                restore.own_key_n = Some(n);
                restore.key_current = Some(false);
            }
            tx.put(key::RESTORE, restore)?;
        }
        Ok(())
    }

    /// Key `n` is registered, its rotation done: [`App::note_registered`], committed.
    async fn key_registered(&mut self, n: u64, at: Option<(u64, u64)>) -> Result<(), AppError> {
        let now = self.now();
        let mut tx = self.tx()?;
        self.note_registered(n, at, &mut tx)?;
        self.state.rotation.last_ms = now;
        self.state.rotation.opened_since = false;
        self.state.rotation.due_now = self.restore_key_owed();
        tx.put(key::ROTATION, &self.state.rotation)?;
        tx.put(key::CURSOR, &self.state.cursor)?;
        if let Some(chain) = self.state.chain.as_mut() {
            chain.write(&mut tx)?;
        }
        self.commit(tx).await?;
        self.events.push(AppEvent::Rotated { n });
        Ok(())
    }

    /// Whether a restore's key check ran and the key of its own it then has to register isn't
    /// registered yet: a key of the backup doesn't end what it owes.
    fn restore_key_owed(&self) -> bool {
        self.state
            .restore
            .as_ref()
            .is_some_and(|restore| restore.key_checked && restore.key_open)
    }

    /// A `409 conflict` on a registration (Dispatch wire 6.2): its `current.receive_key` is
    /// the key registered. The own key again is a lost answer; another device's makes this
    /// one discard its key; a key no device made pauses the app (Dispatch spec 3.6).
    pub(super) async fn registration_conflict(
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

    /// [`App::named_receive_key`]; without one, the own entry in the directory (Dispatch wire
    /// 6.2).
    pub(crate) async fn conflict_receive_key(
        &mut self,
        current: &serde_json::Value,
    ) -> Result<ReceiveKeyRecord, AppError> {
        let record = match self.named_receive_key(current) {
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
    /// device sync. A restore whose own key isn't registered pauses on none: whoever made the
    /// key, its key check runs again at the next read and registers above it, unless a device
    /// shared that key meanwhile (Dispatch spec 12.4). Any other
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
        tx.delete(&key::receive_key(n))?;
        self.state.receive_keys.remove(&n);
        let known = self.state.known_kids.contains_key(&record.kid());
        let awaits_sync = !known && self.state.device.multi_device;
        let restore_open = self.restore_key_open();
        if restore_open && let Some(restore) = self.state.restore.as_mut() {
            restore.key_checked = false;
            restore.own_key_n = None;
            restore.key_current = None;
            tx.put(key::RESTORE, restore)?;
        }
        if !known && !awaits_sync {
            if restore_open {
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
        let now = self.now();
        let current = self.current_n();
        if let Some(held) = self.state.receive_keys.get(&n)
            && held.key.kid == record.kid()
        {
            // A registration whose answer was lost shows here: the rotation is done.
            let was_pending = !held.pending.is_empty() || held.reg_seq.is_none();
            self.note_registered(n, Some((seq, at_ms)), tx)?;
            if was_pending && current == Some(n) && n > 0 {
                self.state.rotation.last_ms = now;
                self.state.rotation.opened_since = false;
                self.state.rotation.due_now &= self.restore_key_owed();
                tx.put(key::ROTATION, &self.state.rotation)?;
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
    /// higher, and take a registration since the backup it doesn't know as its own.
    /// `current` is the own receive key record the directory shows, read with the listed
    /// certificate ([`App::take_listed_cert`]).
    ///
    /// When the directory entry verified (`key_read`) and shows no current receive key for
    /// a current app (for example after a scope-removing reduction cut off its receive
    /// key), the app registers a fresh key above the highest registered `n` (using
    /// `current.highest_n` from any `409 conflict`) and records `own_key_n` from that
    /// registration, so earlier registrations are taken as the app's own (Dispatch spec
    /// 3.6, 12.4; Dispatch wire 6.2). If the app does not yet hold the listed certificate
    /// (awaiting `cert.put` from the feed) or its `app.put` is still pending, the check
    /// stays open until that renewal lands and registers the fresh key.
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
                // while leaving `own_key_n = None` until the post-cutoff key registers, so
                // earlier registrations in the feed are taken as the app's own (Dispatch spec
                // 3.6, 12.4).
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
            // registration's own transaction. After a store or network failure during
            // `register(n)`, the next read sends the key again before the feed
            // ([`App::register_restore_key`]), without ever re-entering the generic restore
            // branch with `key_current = Some(true)` (Dispatch spec 3.6, 12.4; Dispatch wire
            // 6.2). A key the backup still had to register isn't the restore's own.
            let mut tx = self.tx()?;
            if let Some(state) = self.state.restore.as_mut() {
                state.key_checked = true;
                state.own_key_n = Some(n).filter(|n| *n > state.n_floor);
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
        // A current key that a device made since the backup, shared before this check, isn't
        // the restored one: the app may lack a key between the two.
        let made_since = self.state.device.multi_device
            && current
                .as_ref()
                .is_some_and(|record| record.n() > restore.n_floor);
        if let Some(record) = current {
            let n = record.n();
            if let Some(held) = self.state.receive_keys.get_mut(&n)
                && held.key.kid == record.kid()
            {
                // Also one whose answer the backup didn't have yet: it isn't sent again.
                held.registered = true;
                held.pending.clear();
                tx.put(&key::receive_key(n), held)?;
            } else {
                if !self.state.known_kids.contains_key(&record.kid())
                    && !self.state.device.multi_device
                {
                    self.take_registration(n, record.kid(), &mut tx)?;
                }
                register =
                    Some(n.checked_add(1).ok_or_else(|| {
                        AppError::InvalidData("receive key numbers ran out".into())
                    })?);
            }
        }
        // The check closes what the restore takes at what it saw: up to the key it
        // registers, or, with the restored key current, up to that one (Dispatch spec 12.4).
        // A registration met later is judged as at any time.
        if let Some(state) = self.state.restore.as_mut() {
            state.key_checked = true;
            state.own_key_n = Some(register.unwrap_or(restore.n_floor.saturating_add(1)));
            state.key_current = Some(register.is_none() && !made_since);
            state.key_open = register.is_some();
            tx.put(key::RESTORE, state)?;
        }
        // In the check's own commit: the check runs once, so the key it registers is kept
        // with it, whatever happens after.
        if let Some(n) = register {
            self.put_new_key(n, &mut tx)?;
        }
        self.commit(tx).await?;
        if let Some(n) = register
            && !self.register(n).await?
        {
            return Err(Refusal::NotNow("another device registered a key meanwhile".into()).into());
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
            for shared in keys.receive_keys {
                let n = shared.key.n;
                // One this device holds already, whose registration only the other one saw.
                if let Some(held) = self.state.receive_keys.get(&n)
                    && held.key.kid == shared.key.kid
                    && !held.registered
                    && shared.registered
                    && same_sequence
                {
                    let mut held = held.clone();
                    held.registered = true;
                    held_keys.push((n, held));
                    continue;
                }
                // A retired key this device deleted once the cursor passed its successor's
                // registration doesn't come back from another device (Dispatch spec 3.6).
                if self.state.receive_keys.contains_key(&n)
                    || held_keys.iter().any(|(m, _)| *m == n)
                    || self.successor_passed(n)
                {
                    continue;
                }
                if !ReceiveKeyRecord::verify(&shared.record, &self.state.cert)
                    .is_ok_and(|record| record.n() == n && record.kid() == shared.key.kid)
                {
                    return Err(AppError::InvalidData(
                        "device sync: a receive key record doesn't verify for its key".into(),
                    ));
                }
                let registration = self.registration_of(n, &shared.key.kid);
                let held = HeldKey {
                    key: shared.key,
                    record: shared.record,
                    reg_seq: registration.and_then(|r| r.seq),
                    reg_time_ms: registration.and_then(|r| r.at_ms),
                    registered: registration.is_some() || (shared.registered && same_sequence),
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
            for (n, held) in &held_keys {
                tx.put(&key::receive_key(*n), held)?;
                if self.registration_of(*n, &held.key.kid).is_some() {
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
            if let Some((n, at_ms)) = told {
                self.keep_duty(&mut tx, Duty::RegisteredElsewhere { n, at_ms })?;
            }
            let pause = match unmade.first() {
                Some((n, r)) => Some(self.put_pause(*n, &r.kid, r.at_ms, &mut tx).await?),
                None => None,
            };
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
