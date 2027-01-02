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
use pubky_dispatch_core::records::{AppCert, ReceiveKeyBody, ReceiveKeyRecord};
use pubky_dispatch_core::sig::SignedDoc;

use super::error::Refusal;
use super::events::{AppEvent, Duty};
use super::pause::{
    PauseCandidate, PauseStage, above_registered, apply_pause, pause_reload_refusal,
    shows_another_copy, stage_pause,
};
use super::records::store::DutyCursor;
use super::renewal::Look;
use super::state::{
    Device, HeldKey, KnownKid, LeaveState, Reader, RegStatus, Registration, RestoreState, Rotation,
    Tx, key,
};
use super::{App, AppError, CallBudget, DeviceKeys, HeldKeyOut, Pause};
use crate::client::Batch;
use crate::client::answers::{EntryPart, OwnDirectory, receive_key_n};
use crate::error::ClientError;

/// Durable receive-key, known-kid, registration, and rotation state grouped out of
/// [`super::AppState`] (Dispatch spec 3.6, 12.4).
#[derive(Clone, Debug, Default)]
pub(crate) struct ReceiveKeyState {
    /// Held receive keys keyed by key number `n` (`rk/<n>`).
    pub(crate) keys: BTreeMap<u64, HeldKey>,
    /// Known key IDs mapped to key number `n` (`kid/<kid>`).
    pub(crate) known_kids: BTreeMap<[u8; 8], u64>,
    /// Observed own registrations keyed by key number `n` (`reg/<n>`).
    pub(crate) registrations: BTreeMap<u64, Registration>,
    /// Receive-key rotation schedule and state (`rot`).
    pub(crate) rotation: Rotation,
}

impl ReceiveKeyState {
    /// Initial receive-key state for a freshly joined app.
    pub(crate) fn for_join(held: HeldKey, now_ms: u64) -> Self {
        let kid = held.key.kid;
        Self {
            keys: BTreeMap::from([(0, held)]),
            known_kids: BTreeMap::from([(kid, 0)]),
            registrations: BTreeMap::new(),
            rotation: Rotation {
                last_ms: now_ms,
                opened_since: false,
                due_now: false,
            },
        }
    }

    /// Load durable receive-key state from `reader`.
    pub(crate) async fn load(reader: &Reader) -> Result<Self, AppError> {
        let mut known_kids = BTreeMap::new();
        for (rest, known) in reader.scan::<KnownKid>("kid/").await? {
            let kid =
                pubky_dispatch_core::enc::unb64_array::<8>(&rest).map_err(|_| super::corrupt())?;
            known_kids.insert(kid, known.n);
        }
        Ok(Self {
            keys: reader.scan_numbered("rk/").await?,
            known_kids,
            registrations: reader.scan_numbered("reg/").await?,
            rotation: reader
                .get(key::ROTATION)
                .await?
                .ok_or_else(super::missing)?,
        })
    }

    /// Stage the restored receive keys, known kids, and rotation metadata into `tx`.
    pub(crate) fn stage_restore(&self, tx: &mut Tx) -> Result<(), AppError> {
        for (n, held) in &self.keys {
            tx.put(&key::receive_key(*n), held)?;
        }
        for (kid, n) in &self.known_kids {
            tx.put(&key::kid(kid), &KnownKid { n: *n })?;
        }
        tx.put(key::ROTATION, &self.rotation)
    }

    /// Reset held receive keys for a new service generation after provider loss, staging the
    /// cleared keys and fresh unregistered key `n` into `tx` and arming reload.
    pub(super) fn stage_reset_for_loss(
        &mut self,
        n: u64,
        fresh: &ReceiveKey,
        record: &SignedDoc,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        tx.arm_reload();
        for (old_n, held) in self.keys.iter_mut() {
            held.reg_seq = None;
            held.reg_time_ms = None;
            held.registered = false;
            held.pending.clear();
            tx.put(&key::receive_key(*old_n), held)?;
        }
        let held = HeldKey {
            key: fresh.clone(),
            record: record.clone(),
            reg_seq: None,
            reg_time_ms: None,
            registered: false,
            pending: Vec::new(),
        };
        tx.put(&key::receive_key(n), &held)?;
        tx.put(&key::kid(&fresh.kid), &KnownKid { n })?;
        self.keys.insert(n, held);
        self.known_kids.insert(fresh.kid, n);
        self.registrations.clear();
        Ok(())
    }

    /// Clear in-memory receive keys after keys are durably destroyed on leave.
    pub(super) fn clear_destroyed_keys(&mut self) {
        self.keys.clear();
    }
}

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

/// Result of applying a verified `receive_key.put` from the own feed locally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OwnRegistrationOutcome {
    /// Feed reading continues.
    Continue,
    /// Another device registered a newer key; stop reading until device sync arrives.
    Stop,
    /// An unknown key above the app's newest registered key requires pausing the app.
    Pause(PauseCandidate),
}

/// Stage a freshly signed [`HeldKey`] and its [`KnownKid`] into `tx` and memory.
pub(super) fn stage_new_key(
    receive: &mut ReceiveKeyState,
    n: u64,
    held: HeldKey,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let kid = held.key.kid;
    tx.put(&key::receive_key(n), &held)?;
    tx.put(&key::kid(&kid), &KnownKid { n })?;
    tx.arm_reload();
    receive.keys.insert(n, held);
    receive.known_kids.insert(kid, n);
    Ok(())
}

/// Release held key `n` in `tx` and memory: keep a registered or possibly-registered key (only
/// clearing its pending batch so it is not re-sent), or delete an unregistered key and its kid.
pub(super) fn let_go_key(
    receive: &mut ReceiveKeyState,
    n: u64,
    may_be_registered: bool,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let Some(held) = receive.keys.get_mut(&n) else {
        return Ok(());
    };
    tx.arm_reload();
    if held.registered || may_be_registered {
        held.pending.clear();
        return tx.put(&key::receive_key(n), held);
    }
    let kid = held.key.kid;
    tx.delete(&key::receive_key(n))?;
    tx.delete(&key::kid(&kid))?;
    receive.keys.remove(&n);
    receive.known_kids.remove(&kid);
    Ok(())
}

/// Mark held key `n` as registered in `tx` and memory, closing an open restore key window and
/// dropping any refused higher unregistered keys when appropriate (Dispatch spec 3.6, 12.4).
pub(super) fn mark_key_registered(
    receive: &mut ReceiveKeyState,
    restore: &mut Option<RestoreState>,
    n: u64,
    at: Option<(u64, u64)>,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let Some(held) = receive.keys.get_mut(&n) else {
        return Ok(());
    };
    tx.arm_reload();
    if let Some((seq, time)) = at {
        held.reg_seq = Some(seq);
        held.reg_time_ms = Some(time);
    }
    let sent = !std::mem::take(&mut held.pending).is_empty();
    let new = !std::mem::replace(&mut held.registered, true);
    tx.put(&key::receive_key(n), held)?;
    if let Some(restore) = restore.as_mut()
        && restore.key_open
        && (sent || (new && n > restore.n_floor))
    {
        restore.key_open = false;
        tx.put(key::RESTORE, restore)?;
        let refused: Vec<u64> = receive
            .keys
            .range(n.saturating_add(1)..)
            .filter(|(_, held)| !held.registered && held.pending.is_empty())
            .map(|(above, _)| *above)
            .collect();
        for above in refused {
            let_go_key(receive, above, false, tx)?;
        }
    }
    Ok(())
}

/// Record that rotation finished at `now_ms` in `tx` and memory.
pub(super) fn mark_rotation_done(
    rotation: &mut Rotation,
    now_ms: u64,
    tx: &mut Tx,
) -> Result<(), AppError> {
    tx.arm_reload();
    *rotation = Rotation {
        last_ms: now_ms,
        opened_since: false,
        due_now: false,
    };
    tx.put(key::ROTATION, rotation)
}

/// Keep registration `n` as the app's own in `tx` and memory without a feed item.
pub(super) fn stage_registration(
    registrations: &mut BTreeMap<u64, Registration>,
    n: u64,
    kid: [u8; 8],
    tx: &mut Tx,
) -> Result<(), AppError> {
    let registration = Registration {
        kid,
        seq: None,
        at_ms: None,
        status: RegStatus::Own,
    };
    tx.put(&key::registration(n), &registration)?;
    tx.arm_reload();
    registrations.insert(n, registration);
    Ok(())
}

/// Keep an unknown registration from a restore/conflict when single-device and kid is unknown.
pub(super) fn stage_unknown_registration(
    receive: &mut ReceiveKeyState,
    multi_device: bool,
    record: &ReceiveKeyRecord,
    tx: &mut Tx,
) -> Result<(), AppError> {
    if receive.known_kids.contains_key(&record.kid()) || multi_device {
        return Ok(());
    }
    stage_registration(&mut receive.registrations, record.n(), record.kid(), tx)
}

/// Pure update derived from another device's [`DeviceKeys`] before touching storage or state.
#[derive(Debug)]
pub(super) struct DeviceKeysPlan {
    device: Device,
    kids: Vec<([u8; 8], u64)>,
    held_keys: Vec<(u64, HeldKey)>,
    remove_registrations: Vec<u64>,
    synced_writes: Vec<(u64, Registration)>,
    told: Option<(u64, Option<u64>)>,
    pause_candidate: Option<PauseCandidate>,
    closed_restore: Option<RestoreState>,
    dropped_refused: Vec<(u64, [u8; 8])>,
    next_rotation: Rotation,
    rotation_changed: bool,
}

impl DeviceKeysPlan {
    /// Apply this committed device-sync update to memory strictly after `commit(tx)` succeeds.
    pub(super) fn apply(
        self,
        device: &mut Device,
        receive: &mut ReceiveKeyState,
        restore: &mut Option<RestoreState>,
    ) {
        *device = self.device;
        if let Some(closed) = self.closed_restore {
            *restore = Some(closed);
        }
        for (above, kid) in self.dropped_refused {
            receive.keys.remove(&above);
            receive.known_kids.remove(&kid);
        }
        receive.known_kids.extend(self.kids);
        for n in self.remove_registrations {
            receive.registrations.remove(&n);
        }
        for (n, held) in self.held_keys {
            receive.known_kids.insert(held.key.kid, n);
            receive.keys.insert(n, held);
        }
        receive.rotation = self.next_rotation;
        for (n, registration) in self.synced_writes {
            receive.registrations.insert(n, registration);
        }
    }
}

/// Outcome of staging a [`DeviceKeysPlan`] into `tx`.
pub(super) enum DeviceKeysStage {
    /// A pause check found an answered leave on disk; caller must request reload and refuse.
    ReloadNeeded,
    /// All writes (and optional pause) are staged in `tx` with zero in-memory mutation.
    Staged(Option<Pause>),
}

/// Validate and prepare a device-sync [`DeviceKeys`] update purely from read-only state without
/// borrowing [`App`] or performing storage I/O (Dispatch spec 3.6, 12.4).
pub(super) fn plan_device_keys(
    receive: &ReceiveKeyState,
    restore: Option<&RestoreState>,
    cert: &AppCert,
    cursor_seq: u64,
    same_sequence: bool,
    restore_page_owed: bool,
    keys: DeviceKeys,
) -> Result<DeviceKeysPlan, AppError> {
    let mut kids = Vec::new();
    for (kid, n) in &keys.known {
        let kid = pubky_dispatch_core::enc::unb64_array::<8>(kid)
            .map_err(|_| AppError::InvalidData("device sync: a kid doesn't read".into()))?;
        if !receive.known_kids.contains_key(&kid) && !kids.iter().any(|(k, _)| *k == kid) {
            kids.push((kid, *n));
        }
    }
    let mut held_keys: Vec<(u64, HeldKey)> = Vec::new();
    let mut acked_local: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    let mut answered = Vec::new();
    let mut retirement = None;
    for shared in keys.receive_keys {
        let n = shared.key.n;
        // One this device holds already, whose registration only the other one saw.
        if let Some(held) = receive.keys.get(&n)
            && held.key.kid == shared.key.kid
            && !held.registered
            && shared.registered
            && same_sequence
        {
            if acked_local.insert(n) {
                // That answers a registration this device still had to send, if it had
                // one: a key it only holds from another device says nothing of its own.
                let mut held = held.clone();
                if !std::mem::take(&mut held.pending).is_empty() {
                    answered.push(n);
                }
                held.registered = true;
                if let Some(existing) = held_keys.iter_mut().find(|(m, _)| *m == n) {
                    existing.1 = held;
                } else {
                    held_keys.push((n, held));
                }
            }
            continue;
        }
        let registration = registration_of(&receive.registrations, n, &shared.key.kid);
        let registered = registration.is_some() || (shared.registered && same_sequence);
        // A number is registered once: a key the service registered takes the place of
        // one held under its number that never was. A retired key this device deleted
        // once the cursor passed its successor's registration doesn't come back from
        // another device (Dispatch spec 3.6).
        let blocked_by_local = receive.keys.contains_key(&n)
            && !(registered && receive.keys.get(&n).is_some_and(|held| !held.registered));
        let blocked_by_staged = acked_local.contains(&n) || held_keys.iter().any(|(m, _)| *m == n);
        if blocked_by_local || blocked_by_staged {
            continue;
        }
        let limit = retirement.get_or_insert_with(|| {
            retired_before(cursor_seq, &receive.keys, &receive.registrations)
        });
        if n < *limit {
            continue;
        }
        if !ReceiveKeyRecord::verify(&shared.record, cert)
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
    let known =
        |kid: &[u8; 8]| receive.known_kids.contains_key(kid) || kids.iter().any(|(k, _)| k == kid);
    let taken = |n: &u64, r: &Registration| {
        held_keys
            .iter()
            .any(|(m, held)| m == n && held.key.kid == r.kid)
    };
    let below = |n: &u64| held_keys.iter().any(|(m, held)| held.registered && m > n);
    // One no device made is the app's own if a restore takes it, and otherwise shows
    // another copy, unless a device registered a key above it since (Dispatch spec
    // 3.6, 12.4).
    let (synced, unmade): (Vec<_>, Vec<_>) = receive
        .registrations
        .iter()
        .filter(|(n, r)| r.status == RegStatus::AwaitingSync && !taken(n, r))
        .map(|(n, r)| (*n, r.clone()))
        .partition(|(n, r)| {
            known(&r.kid) || below(n) || !shows_another_copy(restore, &receive.keys, *n)
        });
    // What is taken only now is told now, unless a restore still reads its feed or
    // the pause tells it.
    let told = synced
        .iter()
        .find(|(_, r)| !known(&r.kid) && !restore_page_owed && unmade.is_empty())
        .map(|(n, r)| (*n, r.at_ms));
    let synced_writes = synced
        .into_iter()
        .map(|(n, reg)| {
            (
                n,
                Registration {
                    status: RegStatus::Own,
                    ..reg
                },
            )
        })
        .collect();
    let pause_candidate = unmade.first().map(|(n, r)| PauseCandidate {
        n: *n,
        kid: r.kid,
        at_ms: r.at_ms,
    });
    let remove_registrations = held_keys
        .iter()
        .filter(|(n, held)| registration_of(&receive.registrations, *n, &held.key.kid).is_some())
        .map(|(n, _)| *n)
        .collect();
    let mut closed_restore = None;
    let mut dropped_refused = Vec::new();
    if let Some(&first_answered) = answered.first()
        && let Some(mut next_restore) = restore.cloned().filter(|r| r.key_open)
    {
        next_restore.key_open = false;
        closed_restore = Some(next_restore);
        dropped_refused = receive
            .keys
            .range(first_answered.saturating_add(1)..)
            .filter(|(_, held)| !held.registered && held.pending.is_empty())
            .map(|(&above, held)| (above, held.key.kid))
            .collect();
    }
    let rotation_ms = keys.rotation_ms.max(receive.rotation.last_ms);
    let rotation_changed = rotation_ms > receive.rotation.last_ms;
    let next_rotation = Rotation {
        last_ms: rotation_ms,
        ..receive.rotation
    };
    Ok(DeviceKeysPlan {
        device: Device { multi_device: true },
        kids,
        held_keys,
        remove_registrations,
        synced_writes,
        told,
        pause_candidate,
        closed_restore,
        dropped_refused,
        next_rotation,
        rotation_changed,
    })
}

/// Stage a [`DeviceKeysPlan`] into `tx` without mutating any in-memory state before commit.
pub(super) async fn stage_device_keys_plan(
    reader: &Reader,
    leave: Option<LeaveState>,
    now_ms: impl FnOnce() -> u64,
    duty: DutyCursor,
    protocol_names: Vec<String>,
    plan: &DeviceKeysPlan,
    tx: &mut Tx,
) -> Result<DeviceKeysStage, AppError> {
    tx.put(key::DEVICE, &plan.device)?;
    for (kid, n) in &plan.kids {
        tx.put(&key::kid(kid), &KnownKid { n: *n })?;
    }
    if plan.rotation_changed {
        tx.put(key::ROTATION, &plan.next_rotation)?;
    }
    for (n, own) in &plan.synced_writes {
        tx.put(&key::registration(*n), own)?;
    }
    if let Some((n, at_ms)) = plan.told {
        tx.stage_duty(
            duty.next,
            duty.epoch,
            protocol_names.clone(),
            Duty::RegisteredElsewhere { n, at_ms },
        )?;
    }
    let pause = match plan.pause_candidate {
        Some(candidate) => {
            match stage_pause(reader, leave, now_ms, duty, protocol_names, candidate, tx).await? {
                PauseStage::ReloadNeeded => return Ok(DeviceKeysStage::ReloadNeeded),
                PauseStage::Staged(pause) => Some(pause),
            }
        }
        None => None,
    };
    if let Some(restore) = &plan.closed_restore {
        tx.put(key::RESTORE, restore)?;
        for (above, kid) in &plan.dropped_refused {
            tx.delete(&key::receive_key(*above))?;
            tx.delete(&key::kid(kid))?;
        }
    }
    for (n, held) in &plan.held_keys {
        tx.put(&key::receive_key(*n), held)?;
        tx.put(&key::kid(&held.key.kid), &KnownKid { n: *n })?;
    }
    for n in &plan.remove_registrations {
        tx.delete(&key::registration(*n))?;
    }
    Ok(DeviceKeysStage::Staged(pause))
}

/// Classify and stage a verified `receive_key.put` from the app's own feed in `tx` and
/// [`ReceiveKeyState`] without borrowing `App`.
pub(super) fn apply_own_registration(
    receive: &mut ReceiveKeyState,
    restore: &mut Option<RestoreState>,
    multi_device: bool,
    now_ms: u64,
    at: (u64, u64),
    record: &ReceiveKeyRecord,
    tx: &mut Tx,
) -> Result<OwnRegistrationOutcome, AppError> {
    let (seq, at_ms) = at;
    let n = record.n();
    let current = receive.keys.keys().next_back().copied();
    if let Some(held) = receive.keys.get(&n)
        && held.key.kid == record.kid()
    {
        // A registration whose answer was lost shows here: the rotation is done.
        let was_pending = !held.pending.is_empty() || held.reg_seq.is_none();
        mark_key_registered(receive, restore, n, Some((seq, at_ms)), tx)?;
        if was_pending && current == Some(n) && n > 0 {
            mark_rotation_done(&mut receive.rotation, now_ms, tx)?;
        }
        return Ok(OwnRegistrationOutcome::Continue);
    }
    // A number is registered once: a key held under it, its registration not answered,
    // never was.
    if receive.keys.get(&n).is_some_and(|held| !held.registered) {
        let_go_key(receive, n, false, tx)?;
    }
    let highest = receive.keys.keys().next_back().copied().unwrap_or(0);
    let known = receive.known_kids.contains_key(&record.kid());
    let mut registration = Registration {
        kid: record.kid(),
        seq: Some(seq),
        at_ms: Some(at_ms),
        status: RegStatus::Own,
    };
    let outcome = if known {
        if n > highest {
            // Made by another device of the app: wait for its key.
            registration.status = RegStatus::AwaitingSync;
            tx.report(AppEvent::AwaitingDeviceSync { n });
            OwnRegistrationOutcome::Stop
        } else {
            OwnRegistrationOutcome::Continue
        }
    } else if multi_device {
        registration.status = RegStatus::AwaitingSync;
        tx.report(AppEvent::AwaitingDeviceSync { n });
        if n > highest {
            OwnRegistrationOutcome::Stop
        } else {
            OwnRegistrationOutcome::Continue
        }
    } else if !shows_another_copy(restore.as_ref(), &receive.keys, n) {
        OwnRegistrationOutcome::Continue
    } else {
        return Ok(OwnRegistrationOutcome::Pause(PauseCandidate {
            n,
            kid: record.kid(),
            at_ms: Some(at_ms),
        }));
    };
    tx.put(&key::registration(n), &registration)?;
    tx.arm_reload();
    receive.registrations.insert(n, registration);
    Ok(outcome)
}

/// The number to register at instead of `held`'s, refused with a `409 conflict` whose
/// `current` is given; `None` when it says none, or one no app reaches
/// ([`UNVERIFIED_N_END`]), or names `held` itself.
fn number_after(
    open: bool,
    receive_keys: &BTreeMap<u64, HeldKey>,
    held: &HeldKey,
    current: &serde_json::Value,
) -> Option<u64> {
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
    let free = receive_keys
        .get(&next)
        .is_none_or(|other| !other.registered);
    (next != held.key.n && free).then_some(next)
}

/// The key a registration's `409 conflict` names in `current.receive_key`, if it verifies
/// with `cert` (Dispatch wire 6.2).
pub(super) fn named_receive_key(
    cert: &AppCert,
    current: &serde_json::Value,
) -> Option<ReceiveKeyRecord> {
    current
        .get("receive_key")
        .and_then(|value| SignedDoc::from_strict_value(value).ok())
        .and_then(|doc| ReceiveKeyRecord::verify(&doc, cert).ok())
}

/// The error returned when a `409 conflict` names no later receive key (Dispatch wire 6.2).
pub(super) fn no_key_named() -> AppError {
    AppError::InvalidData(
        "Dispatch wire 6.2: a registration conflict that names no later receive key".into(),
    )
}

/// The registration `n` this app met and holds no key for yet, if it is of the key `kid`.
fn registration_of<'a>(
    registrations: &'a BTreeMap<u64, Registration>,
    n: u64,
    kid: &[u8; 8],
) -> Option<&'a Registration> {
    registrations
        .get(&n)
        .filter(|registration| registration.kid == *kid)
}

impl App {
    /// The kid of the key with the highest `n` the app holds.
    pub(super) fn current_kid(&self) -> Option<[u8; 8]> {
        let newest = self.state.receive.keys.values().next_back();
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
        let rotation = self.state.receive.rotation;
        if rotation.due_now {
            if self.state.pending_record.is_some() {
                self.deliver_pending_record().await?;
            }
            if self.state.pending_record.is_none() && !self.state.receive.keys.is_empty() {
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
            let Some(current) = self.state.receive.keys.keys().next_back().copied() else {
                return Err(Refusal::NotNow("no receive key held".into()).into());
            };
            if let Some(held) = self.state.receive.keys.get(&current)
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
        let held = self.sign_new_key(n)?;
        let mut tx = self.tx()?;
        stage_new_key(&mut self.state.receive, n, held, &mut tx)?;
        self.commit(tx).await
    }

    /// Generate and sign receive key `n` with its registration batch without mutating state.
    fn sign_new_key(&self, n: u64) -> Result<HeldKey, AppError> {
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
        Ok(HeldKey {
            key,
            record: record.signed().clone(),
            reg_seq: None,
            reg_time_ms: None,
            registered: false,
            pending: batch.body().to_vec(),
        })
    }

    /// Send key `n`'s registration batch until answered, and take the answer.
    ///
    /// A `409 conflict` can say the highest `n` registered: in `current.highest_n`, after a
    /// scope-removing reduction cut off the app's receive key, or, for a restore's own key,
    /// as the `n` of the record it names, also when that record doesn't verify (Dispatch spec
    /// 3.6, 12.4; Dispatch wire 6.2). This device then lets go of `n` ([`let_go_key`]) and
    /// tries once more, one above that number. A wrong number only brings another conflict.
    async fn register(&mut self, mut n: u64) -> Result<bool, AppError> {
        let mut retried = false;
        loop {
            let Some(held) = self.state.receive.keys.get(&n).cloned() else {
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
                    let open = self.restore_key_open();
                    if !retried
                        && let Some(next) =
                            number_after(open, &self.state.receive.keys, &held, &current)
                    {
                        let new_held = self.sign_new_key(next)?;
                        let named = named_receive_key(&self.state.cert, &current);
                        let mut tx = self.tx()?;
                        let state = &mut *self.state;
                        stage_new_key(&mut state.receive, next, new_held, &mut tx)?;
                        // The number may even be this key's own, cut off by a reduction: the
                        // next registration tells (`mark_key_registered`).
                        let_go_key(&mut state.receive, n, true, &mut tx)?;
                        // Only a restore's own key goes above a key named: one made since the
                        // backup, which its feed may not show any more.
                        if let Some(named) = named {
                            stage_unknown_registration(
                                &mut state.receive,
                                state.device.multi_device,
                                &named,
                                &mut tx,
                            )?;
                        }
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

    /// Note in `tx` and memory that the service followed holds the registration of the held
    /// key `n`, with the `seq` and service time of its chain item when known.
    pub(super) fn note_registered(
        &mut self,
        n: u64,
        at: Option<(u64, u64)>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let state = &mut *self.state;
        mark_key_registered(&mut state.receive, &mut state.restore, n, at, tx)
    }

    /// Key `n` is registered, its rotation done: [`mark_key_registered`], committed.
    async fn key_registered(&mut self, n: u64, at: Option<(u64, u64)>) -> Result<(), AppError> {
        let now = self.now();
        let mut tx = self.tx()?;
        let state = &mut *self.state;
        mark_key_registered(&mut state.receive, &mut state.restore, n, at, &mut tx)?;
        mark_rotation_done(&mut state.receive.rotation, now, &mut tx)?;
        tx.put(key::CURSOR, &state.cursor)?;
        if let Some(chain) = state.chain.as_mut() {
            chain.write(&mut tx)?;
        }
        tx.report(AppEvent::Rotated { n });
        self.commit(tx).await
    }

    /// The attempt to register key `n` ends, refused for a later key whose record can't be
    /// read: the key the rotation was to replace is replaced already, and no other try would
    /// tell more. The key stays, since an earlier send may have been applied, its answer
    /// lost. The next rotation, an interval from now, goes above it.
    pub(super) async fn end_registration(&mut self, n: u64) -> Result<(), AppError> {
        let now = self.now();
        let mut tx = self.tx()?;
        let state = &mut *self.state;
        let_go_key(&mut state.receive, n, true, &mut tx)?;
        tx.arm_reload();
        state.receive.rotation.last_ms = now;
        state.receive.rotation.due_now = false;
        tx.put(key::ROTATION, &state.receive.rotation)?;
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
                let_go_key(&mut self.state.receive, n, true, &mut tx)?;
                self.commit(tx).await?;
                return Ok(false);
            }
            EntryPart::Missing => return Err(no_key_named()),
        };
        if record.kid() == held.key.kid {
            self.key_registered(n, None).await?;
            return Ok(true);
        }
        self.registered_elsewhere(n, &record).await?;
        Ok(false)
    }

    /// The key that holds the place of a registration refused with a `409 conflict`:
    /// [`named_receive_key`]; without one, the own entry's in the directory (Dispatch
    /// wire 6.2). One whose record can't be read holds it only if the number the answer or
    /// the entry shows is above the app's newest registered key. Otherwise nothing shows that
    /// a later key is registered, and the refusal names none.
    pub(crate) async fn conflict_receive_key(
        &mut self,
        current: &serde_json::Value,
    ) -> Result<EntryPart<ReceiveKeyRecord>, AppError> {
        if let Some(record) = named_receive_key(&self.state.cert, current) {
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
            .is_some_and(|n| above_registered(&self.state.receive.keys, n));
        Ok(if later {
            EntryPart::Unreadable
        } else {
            EntryPart::Missing
        })
    }

    /// Another key holds the place this device's key `n` was registered for (Dispatch spec
    /// 3.6): this device lets go of its own ([`let_go_key`]), which may have been registered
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
        let_go_key(&mut self.state.receive, n, record.n() > n, &mut tx)?;
        let known = self.state.receive.known_kids.contains_key(&record.kid());
        let awaits_sync = !known && self.state.device.multi_device;
        if !known && !awaits_sync {
            if self.restore_key_open() {
                stage_registration(
                    &mut self.state.receive.registrations,
                    record.n(),
                    record.kid(),
                    &mut tx,
                )?;
                return self.commit(tx).await;
            }
            if shows_another_copy(
                self.state.restore.as_ref(),
                &self.state.receive.keys,
                record.n(),
            ) {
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
        tx.arm_reload();
        self.state
            .receive
            .registrations
            .insert(record.n(), registration);
        if self.state.receive.rotation.due_now {
            self.state.receive.rotation.due_now = false;
            tx.put(key::ROTATION, &self.state.receive.rotation)?;
        }
        tx.report(if awaits_sync {
            AppEvent::AwaitingDeviceSync { n: record.n() }
        } else {
            AppEvent::RotationLost { n: record.n() }
        });
        self.commit(tx).await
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
        let now = self.now();
        let outcome = {
            let state = &mut *self.state;
            apply_own_registration(
                &mut state.receive,
                &mut state.restore,
                state.device.multi_device,
                now,
                (seq, at_ms),
                &record,
                tx,
            )?
        };
        match outcome {
            OwnRegistrationOutcome::Continue => Ok(RegistrationStep::Continue),
            OwnRegistrationOutcome::Stop => Ok(RegistrationStep::Stop),
            OwnRegistrationOutcome::Pause(candidate) => {
                match stage_pause(
                    &self.reader(),
                    self.state.leave,
                    || self.env.clock.now_ms(),
                    self.duty_cursor(),
                    self.protocols.names(),
                    candidate,
                    tx,
                )
                .await?
                {
                    PauseStage::ReloadNeeded => {
                        self.request_reload();
                        Err(pause_reload_refusal())
                    }
                    PauseStage::Staged(pause) => Ok(RegistrationStep::Pause(pause)),
                }
            }
        }
    }

    /// Delete every retired key whose successor's registration the cursor has passed
    /// (Dispatch spec 3.6). Called after the cursor's commit.
    pub(crate) async fn delete_retired_keys(&mut self) -> Result<(), AppError> {
        let held = &self.state.receive.keys;
        if held.len() < 2 {
            return Ok(());
        }
        let limit = retired_before(
            self.state.cursor.seq,
            held,
            &self.state.receive.registrations,
        );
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
            self.state.receive.keys.remove(n);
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
            if let Some(held) = self.state.receive.keys.get(&n)
                && held.key.kid == record.kid()
            {
                // The restore's own key, its answer lost, is registered. Once it is, the
                // current key is that one or a later one, whatever its number. One above the
                // backup's is one a device made since and shared before this read: the app
                // may lack a key between the two.
                held_current = key_open && held.pending.is_empty() && n <= n_floor;
                let state = &mut *self.state;
                mark_key_registered(&mut state.receive, &mut state.restore, n, None, &mut tx)?;
            } else {
                let state = &mut *self.state;
                stage_unknown_registration(
                    &mut state.receive,
                    state.device.multi_device,
                    record,
                    &mut tx,
                )?;
            }
        }
        if let Some(restore) = self.state.restore.as_mut() {
            tx.arm_reload();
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
        if !self.restore_key_open() {
            return Ok(());
        }
        let own = self
            .state
            .receive
            .keys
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
        if !self.register(n).await? {
            return Err(Refusal::NotNow(
                "the number of its receive key was taken meanwhile".into(),
            )
            .into());
        }
        Ok(())
    }

    /// Whether `batch` is the kept registration of the restore's own key.
    pub(super) fn registers_restore_key(&self, batch: &Batch) -> bool {
        let mut held = self.state.receive.keys.values();
        self.restore_key_open() && held.any(|held| held.pending == batch.body())
    }

    /// A receive key number above every one the app knows of (Dispatch spec 3.6).
    pub(super) fn unused_key_n(&self) -> Result<u64, AppError> {
        self.state
            .receive
            .keys
            .keys()
            .chain(self.state.receive.registrations.keys())
            .chain(self.state.receive.known_kids.values())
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
            let device = Device { multi_device };
            let mut tx = self.tx()?;
            tx.put(key::DEVICE, &device)?;
            self.commit(tx).await?;
            self.state.device = device;
            Ok(())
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
                .receive
                .keys
                .values()
                .map(|held| HeldKeyOut {
                    key: held.key.clone(),
                    record: held.record.clone(),
                    registered: held.registered,
                })
                .collect(),
            known: self
                .state
                .receive
                .known_kids
                .iter()
                .map(|(kid, n)| (b64(kid), *n))
                .collect(),
            rotation_ms: self.state.receive.rotation.last_ms,
        }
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
            if self.state.commit.alarm.is_some() {
                return Err(Refusal::Stopped.into());
            }
            if self.answered_leave().is_some() {
                return Err(Refusal::Left.into());
            }
            // Everything is read, checked, and staged without mutating in-memory state;
            // memory takes the update only after the single commit succeeds.
            let same_sequence = self.current_sequence(keys.generation);
            let plan = plan_device_keys(
                &self.state.receive,
                self.state.restore.as_ref(),
                &self.state.cert,
                self.state.cursor.seq,
                same_sequence,
                self.state.feed.restore_page_owed(),
                keys,
            )?;
            let mut tx = self.tx()?;
            let pause = match stage_device_keys_plan(
                &self.reader(),
                self.state.leave,
                || self.env.clock.now_ms(),
                self.duty_cursor(),
                self.protocols.names(),
                &plan,
                &mut tx,
            )
            .await?
            {
                DeviceKeysStage::ReloadNeeded => {
                    self.request_reload();
                    return Err(pause_reload_refusal());
                }
                DeviceKeysStage::Staged(pause) => pause,
            };
            self.commit(tx).await?;
            if let Some(pause) = pause {
                apply_pause(
                    pause,
                    &mut self.state.pause,
                    &mut self.state.leave,
                    &mut self.peer_requests,
                );
            }
            let state = &mut *self.state;
            plan.apply(&mut state.device, &mut state.receive, &mut state.restore);
            Ok(self.refuse_paused()?)
        })
        .await
    }

    /// Refuse a call that would read or write while the app is stopped or gone: `gone`
    /// stops every read (`STATE.md`).
    pub(crate) fn refuse_when_stopped(&self) -> Result<(), AppError> {
        self.refuse_when_halted()?;
        if self.state.provider.is_gone() {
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
        if self.state.commit.alarm.is_some() {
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
        let held = &app.state.receive.keys;
        assert_eq!(retired_before(seq, held, &seen), 1);
        assert_eq!(retired_before(seq + 1, held, &seen), 2);

        // A newer registration is known but its key hasn't arrived on this device.
        app.state.receive.registrations = seen;
        app.state.cursor.seq = seq + 1;
        app.delete_retired_keys().await.unwrap();
        assert_eq!(app.receive_key_numbers(), vec![1]);
    }

    #[test]
    fn test_rotation_apply_own_registration_and_mark_key_registered() {
        use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
        use pubky_dispatch_core::records::{AppCert, AppCertBody};

        let id_key = IdentityKey::from_secret([41; 32]);
        let app_keys = AppKeys::from_secrets([42; 32], [43; 32]);
        let cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();

        let make_rec = |n: u64| {
            let rk = ReceiveKey::generate(n).unwrap();
            let rec =
                ReceiveKeyRecord::sign(&app_keys, &cert, ReceiveKeyBody::new(&cert, &rk)).unwrap();
            (rk, rec)
        };

        // 1. Own pending key n=2 closes `restore.key_open`, drops refused higher unregistered
        // key n=3, and completes rotation when n=2 is the newest held key.
        let (rk2, rec2) = make_rec(2);
        let (rk3, _) = make_rec(3);
        let mut receive = ReceiveKeyState {
            keys: BTreeMap::from([
                (
                    2,
                    HeldKey {
                        key: rk2.clone(),
                        record: rec2.signed().clone(),
                        reg_seq: None,
                        reg_time_ms: None,
                        registered: false,
                        pending: b"batch".to_vec(),
                    },
                ),
                (
                    3,
                    HeldKey {
                        key: rk3.clone(),
                        record: SignedDoc::from_parts(b"rk3", &[3; 64]),
                        reg_seq: None,
                        reg_time_ms: None,
                        registered: false,
                        pending: Vec::new(),
                    },
                ),
            ]),
            known_kids: BTreeMap::from([(rk2.kid, 2), (rk3.kid, 3)]),
            registrations: BTreeMap::new(),
            rotation: Rotation {
                last_ms: 10,
                opened_since: true,
                due_now: true,
            },
        };
        let mut restore = Some(RestoreState {
            n_floor: 1,
            key_checked: true,
            key_open: true,
            key_current: false,
        });
        let mut tx = Tx::new("client/r");

        // Remove n=3 after n=2 closes restore, then check n=2 is registered.
        let out = apply_own_registration(
            &mut receive,
            &mut restore,
            false,
            5_000,
            (40, 4_900),
            &rec2,
            &mut tx,
        )
        .unwrap();
        assert_eq!(out, OwnRegistrationOutcome::Continue);
        assert!(!restore.as_ref().unwrap().key_open);
        assert!(receive.keys.get(&2).unwrap().registered);
        assert!(receive.keys.get(&2).unwrap().pending.is_empty());
        assert!(!receive.keys.contains_key(&3));
        assert!(!receive.known_kids.contains_key(&rk3.kid));

        // 2. Single-device unknown registration above registered n=2 returns Pause(candidate).
        let (rk5, rec5) = make_rec(5);
        let mut tx = Tx::new("client/r");
        let out_pause = apply_own_registration(
            &mut receive,
            &mut restore,
            false,
            6_000,
            (50, 5_900),
            &rec5,
            &mut tx,
        )
        .unwrap();
        assert_eq!(
            out_pause,
            OwnRegistrationOutcome::Pause(PauseCandidate {
                n: 5,
                kid: rk5.kid,
                at_ms: Some(5_900),
            })
        );

        // 3. Multi-device unknown registration above highest records AwaitingSync and returns Stop.
        let mut tx = Tx::new("client/r");
        let out_sync = apply_own_registration(
            &mut receive,
            &mut restore,
            true,
            6_000,
            (50, 5_900),
            &rec5,
            &mut tx,
        )
        .unwrap();
        assert_eq!(out_sync, OwnRegistrationOutcome::Stop);
        assert_eq!(
            receive.registrations.get(&5).unwrap().status,
            RegStatus::AwaitingSync
        );
        let mut next_duty = 0;
        let mut events = crate::app::duty_delivery::EventDelivery::default();
        let epoch = crate::app::state::DutyEpoch {
            epoch: [0; crate::app::events::EPOCH_LEN],
        };
        tx.take_duties().apply(&mut next_duty, epoch, &mut events);
        assert!(
            events
                .pending()
                .contains(&AppEvent::AwaitingDeviceSync { n: 5 })
        );
    }

    #[tokio::test]
    async fn test_let_go_key_and_own_registration_arm_reload_and_report_post_commit_only() {
        use std::sync::Arc;

        use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
        use pubky_dispatch_core::records::AppCertBody;

        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::EPOCH_LEN;
        use crate::app::order::FeedEpoch;
        use crate::app::session::StoreSession;
        use crate::app::state::DutyEpoch;
        use crate::error::StoreError;
        use crate::store::{Fault, FaultStore, MemoryStore, StateStore, StoreHandle};

        let id_key = IdentityKey::from_secret([51; 32]);
        let app_keys = AppKeys::from_secrets([52; 32], [53; 32]);
        let cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let make_rec = |n: u64| {
            let rk = ReceiveKey::generate(n).unwrap();
            let rec =
                ReceiveKeyRecord::sign(&app_keys, &cert, ReceiveKeyBody::new(&cert, &rk)).unwrap();
            (rk, rec)
        };
        let (rk2, rec2) = make_rec(2);
        let (_, rec5) = make_rec(5);

        let backing = Arc::new(MemoryStore::new());
        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            "client/rot-tx".to_owned(),
        );
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [7; EPOCH_LEN],
        };

        // 1. Dropping an uncommitted `tx` after `let_go_key` arms reload.
        let mut receive = ReceiveKeyState {
            keys: BTreeMap::from([(
                2,
                HeldKey {
                    key: rk2.clone(),
                    record: rec2.signed().clone(),
                    reg_seq: None,
                    reg_time_ms: None,
                    registered: false,
                    pending: b"batch".to_vec(),
                },
            )]),
            known_kids: BTreeMap::from([(rk2.kid, 2)]),
            registrations: BTreeMap::new(),
            rotation: Rotation::default(),
        };
        {
            let mut tx = session.tx();
            let_go_key(&mut receive, 2, false, &mut tx).unwrap();
        }
        assert!(session.needs_reload());
        assert!(events.pending().is_empty());

        // 2. Failed save of `apply_own_registration` marks reload and emits zero events.
        session.clear_reloaded();
        let mut receive = ReceiveKeyState {
            keys: BTreeMap::from([(
                2,
                HeldKey {
                    key: rk2.clone(),
                    record: rec2.signed().clone(),
                    reg_seq: Some(10),
                    reg_time_ms: Some(1_000),
                    registered: true,
                    pending: Vec::new(),
                },
            )]),
            known_kids: BTreeMap::from([(rk2.kid, 2)]),
            registrations: BTreeMap::new(),
            rotation: Rotation::default(),
        };
        let mut restore = None;
        let mut tx = session.tx();
        let out = apply_own_registration(
            &mut receive,
            &mut restore,
            true,
            6_000,
            (50, 5_900),
            &rec5,
            &mut tx,
        )
        .unwrap();
        assert_eq!(out, OwnRegistrationOutcome::Stop);
        let err = session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(tx)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
        assert!(session.needs_reload());
        assert!(events.pending().is_empty());
        assert!(
            !session
                .reader()
                .exists(&key::registration(5))
                .await
                .unwrap()
        );

        // 3. Reload and replay persists `reg/5` and delivers AwaitingDeviceSync once.
        session.clear_reloaded();
        receive.registrations.clear();
        let mut tx = session.tx();
        let out = apply_own_registration(
            &mut receive,
            &mut restore,
            true,
            6_000,
            (50, 5_900),
            &rec5,
            &mut tx,
        )
        .unwrap();
        assert_eq!(out, OwnRegistrationOutcome::Stop);
        session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(tx)
            .await
            .unwrap();
        assert!(!session.needs_reload());
        assert!(
            session
                .reader()
                .exists(&key::registration(5))
                .await
                .unwrap()
        );
        assert_eq!(events.pending(), &[AppEvent::AwaitingDeviceSync { n: 5 }]);
    }

    #[tokio::test]
    async fn test_device_keys_plan_stage_failed_commit_and_apply_without_app() {
        use std::sync::Arc;

        use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
        use pubky_dispatch_core::records::AppCertBody;

        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::EPOCH_LEN;
        use crate::app::order::FeedEpoch;
        use crate::app::session::StoreSession;
        use crate::app::state::DutyEpoch;
        use crate::error::StoreError;
        use crate::store::{Fault, FaultStore, MemoryStore, StateStore, StoreHandle};

        let id_key = IdentityKey::from_secret([71; 32]);
        let app_keys = AppKeys::from_secrets([72; 32], [73; 32]);
        let other_keys = AppKeys::from_secrets([74; 32], [75; 32]);
        let cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let other_cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                other_keys.signing_public(),
                other_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let make_rec = |keys: &AppKeys, c: &AppCert, n: u64| {
            let rk = ReceiveKey::generate(n).unwrap();
            let rec = ReceiveKeyRecord::sign(keys, c, ReceiveKeyBody::new(c, &rk)).unwrap();
            (rk, rec)
        };
        let (rk0, rec0) = make_rec(&app_keys, &cert, 0);
        let (rk1, rec1) = make_rec(&app_keys, &cert, 1);
        let (rk2, rec2) = make_rec(&app_keys, &cert, 2);
        let (rk3, rec3) = make_rec(&app_keys, &cert, 3);
        let (rk_bad, rec_bad) = make_rec(&other_keys, &other_cert, 4);

        let mut receive = ReceiveKeyState {
            keys: BTreeMap::from([
                (
                    1,
                    HeldKey {
                        key: rk1.clone(),
                        record: rec1.signed().clone(),
                        reg_seq: Some(10),
                        reg_time_ms: Some(1_000),
                        registered: true,
                        pending: Vec::new(),
                    },
                ),
                (
                    2,
                    HeldKey {
                        key: rk2.clone(),
                        record: rec2.signed().clone(),
                        reg_seq: None,
                        reg_time_ms: None,
                        registered: false,
                        pending: b"pending-2".to_vec(),
                    },
                ),
                (
                    3,
                    HeldKey {
                        key: rk3.clone(),
                        record: rec3.signed().clone(),
                        reg_seq: None,
                        reg_time_ms: None,
                        registered: false,
                        pending: Vec::new(),
                    },
                ),
            ]),
            known_kids: BTreeMap::from([(rk1.kid, 1), (rk2.kid, 2), (rk3.kid, 3)]),
            registrations: BTreeMap::from([(
                4,
                Registration {
                    kid: [0xA4; 8],
                    seq: Some(25),
                    at_ms: Some(2_500),
                    status: RegStatus::AwaitingSync,
                },
            )]),
            rotation: Rotation {
                last_ms: 1_000,
                opened_since: false,
                due_now: false,
            },
        };
        let mut restore = Some(RestoreState {
            n_floor: 5,
            key_checked: true,
            key_open: true,
            key_current: false,
        });
        let mut device = Device::default();

        // 1. Bad signature fails closed without mutating any state.
        let bad = DeviceKeys {
            generation: 1,
            receive_keys: vec![HeldKeyOut {
                key: rk_bad,
                record: rec_bad.signed().clone(),
                registered: true,
            }],
            known: Vec::new(),
            rotation_ms: 2_000,
        };
        assert!(matches!(
            plan_device_keys(&receive, restore.as_ref(), &cert, 15, true, false, bad),
            Err(AppError::InvalidData(_))
        ));

        // 2. Sync update with retired key n=0 (ignored because cursor=15 >= reg_seq=10), answered
        // pending key n=2 (closes restore.key_open and drops higher unregistered n=3), and
        // awaiting registration n=4 below restore floor -> synced + RegisteredElsewhere.
        let sync_keys = DeviceKeys {
            generation: 1,
            receive_keys: vec![
                HeldKeyOut {
                    key: rk0.clone(),
                    record: rec0.signed().clone(),
                    registered: true,
                },
                HeldKeyOut {
                    key: rk2.clone(),
                    record: rec2.signed().clone(),
                    registered: true,
                },
            ],
            known: vec![(b64(&[0xB1; 8]), 9)],
            rotation_ms: 3_000,
        };
        let plan = plan_device_keys(
            &receive,
            restore.as_ref(),
            &cert,
            15,
            true,
            false,
            sync_keys,
        )
        .unwrap();
        assert!(!plan.held_keys.iter().any(|(n, _)| *n == 0));
        assert_eq!(plan.dropped_refused, vec![(3, rk3.kid)]);
        assert_eq!(plan.told, Some((4, Some(2_500))));
        assert!(plan.pause_candidate.is_none());
        assert!(!plan.closed_restore.as_ref().unwrap().key_open);

        // Seed the backing store with the initial receive keys, restore state, and device.
        let ns = "client/dev-sync";
        let seed_backing = || {
            let mut tx = Tx::new(ns);
            receive.stage_restore(&mut tx).unwrap();
            for (n, reg) in &receive.registrations {
                tx.put(&key::registration(*n), reg).unwrap();
            }
            tx.put(key::RESTORE, restore.as_ref().unwrap()).unwrap();
            tx.put(key::DEVICE, &device).unwrap();
            tx
        };
        let backing = Arc::new(MemoryStore::new());
        seed_backing()
            .commit(&StoreHandle::inline(
                Arc::clone(&backing) as Arc<dyn StateStore>
            ))
            .await
            .unwrap();

        // 3. Failed commit (`FailBefore`) arms reload and leaves memory, events, and backing store
        // unchanged.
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
            epoch: [17; EPOCH_LEN],
        };
        let mut fail_tx = session.tx();
        let staged = stage_device_keys_plan(
            &session.reader(),
            None,
            || 4_000,
            DutyCursor::new(next_duty, duty_epoch),
            vec!["sample".into()],
            &plan,
            &mut fail_tx,
        )
        .await
        .unwrap();
        assert!(matches!(staged, DeviceKeysStage::Staged(None)));
        // Zero pre-commit mutation while tx is staged or fails.
        assert!(restore.as_ref().unwrap().key_open);
        assert!(receive.keys.contains_key(&3));
        assert!(!receive.keys[&2].registered);
        assert!(!receive.keys[&2].pending.is_empty());
        let err = session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(fail_tx)
            .await
            .unwrap_err();
        assert_eq!(err, AppError::Store(StoreError::Unavailable));
        assert!(session.needs_reload());
        assert!(events.pending().is_empty());
        assert!(restore.as_ref().unwrap().key_open);
        assert!(receive.keys.contains_key(&3));
        let unchanged = ReceiveKeyState::load(&session.reader()).await.unwrap();
        assert!(!unchanged.keys[&2].registered);
        assert!(unchanged.keys.contains_key(&3));

        // 4. Lost-ack commit (`FailAfter(1)` -> `StoreError::Unknown`) on an independent seeded
        // FaultStore arms reload without mutating memory or delivering events, while persisting
        // all staged writes atomically for a fresh durable reload.
        let lost_backing = Arc::new(MemoryStore::new());
        seed_backing()
            .commit(&StoreHandle::inline(
                Arc::clone(&lost_backing) as Arc<dyn StateStore>
            ))
            .await
            .unwrap();
        let lost_fault = Arc::new(FaultStore::new(
            Arc::clone(&lost_backing) as Arc<dyn StateStore>,
            Fault::FailAfter(1),
        ));
        let mut lost_session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&lost_fault) as Arc<dyn StateStore>),
            ns.to_owned(),
        );
        let mut lost_events = EventDelivery::default();
        let mut lost_next_duty = 1u64;
        let mut lost_tx = lost_session.tx();
        let staged = stage_device_keys_plan(
            &lost_session.reader(),
            None,
            || 4_000,
            DutyCursor::new(lost_next_duty, duty_epoch),
            vec!["sample".into()],
            &plan,
            &mut lost_tx,
        )
        .await
        .unwrap();
        assert!(matches!(staged, DeviceKeysStage::Staged(None)));
        let err = lost_session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut lost_next_duty,
                duty_epoch,
                &mut lost_events,
            )
            .commit(lost_tx)
            .await
            .unwrap_err();
        assert_eq!(err, AppError::Store(StoreError::Unknown));
        assert!(lost_session.needs_reload());
        assert!(lost_events.pending().is_empty());
        assert!(restore.as_ref().unwrap().key_open);
        assert!(receive.keys.contains_key(&3));
        let reloaded = ReceiveKeyState::load(&lost_session.reader()).await.unwrap();
        assert!(reloaded.keys[&2].registered);
        assert!(reloaded.keys[&2].pending.is_empty());
        assert!(!reloaded.keys.contains_key(&3));
        assert!(!reloaded.known_kids.contains_key(&rk3.kid));
        assert_eq!(reloaded.known_kids.get(&[0xB1; 8]), Some(&9));
        assert_eq!(reloaded.rotation.last_ms, 3_000);
        assert_eq!(reloaded.registrations[&4].status, RegStatus::Own);
        assert!(
            lost_session
                .reader()
                .get::<Device>(key::DEVICE)
                .await
                .unwrap()
                .unwrap()
                .multi_device
        );
        assert!(
            !lost_session
                .reader()
                .get::<RestoreState>(key::RESTORE)
                .await
                .unwrap()
                .unwrap()
                .key_open
        );
        assert_eq!(
            lost_session
                .reader()
                .get::<u64>(key::DUTY_NEXT)
                .await
                .unwrap(),
            Some(2)
        );

        // 5. Healthy retry on the untouched `FailBefore` backing store commits once with
        // `next_duty = 1`, updates memory via `apply`, and delivers the staged duty.
        session.clear_reloaded();
        let mut ok_tx = session.tx();
        let staged = stage_device_keys_plan(
            &session.reader(),
            None,
            || 4_000,
            DutyCursor::new(next_duty, duty_epoch),
            vec!["sample".into()],
            &plan,
            &mut ok_tx,
        )
        .await
        .unwrap();
        assert!(matches!(staged, DeviceKeysStage::Staged(None)));
        session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(ok_tx)
            .await
            .unwrap();
        plan.apply(&mut device, &mut receive, &mut restore);
        assert!(device.multi_device);
        assert!(!restore.as_ref().unwrap().key_open);
        assert!(receive.keys[&2].registered);
        assert!(receive.keys[&2].pending.is_empty());
        assert!(!receive.keys.contains_key(&3));
        assert!(!receive.known_kids.contains_key(&rk3.kid));
        assert_eq!(receive.known_kids.get(&[0xB1; 8]), Some(&9));
        assert_eq!(receive.rotation.last_ms, 3_000);
        assert_eq!(receive.registrations[&4].status, RegStatus::Own);
        assert!(matches!(
            events.take_report().as_slice(),
            [AppEvent::RegisteredElsewhere {
                n: 4,
                at_ms: Some(2_500),
                ..
            }]
        ));

        // 5. Unknown AwaitingSync registration above held keys with no restore triggers pause.
        receive.registrations.insert(
            6,
            Registration {
                kid: [0xC6; 8],
                seq: Some(60),
                at_ms: Some(6_000),
                status: RegStatus::AwaitingSync,
            },
        );
        let pause_plan = plan_device_keys(
            &receive,
            None,
            &cert,
            60,
            true,
            false,
            DeviceKeys {
                generation: 1,
                receive_keys: Vec::new(),
                known: Vec::new(),
                rotation_ms: 3_000,
            },
        )
        .unwrap();
        assert_eq!(
            pause_plan.pause_candidate,
            Some(PauseCandidate {
                n: 6,
                kid: [0xC6; 8],
                at_ms: Some(6_000),
            })
        );
        assert!(pause_plan.told.is_none());
        let mut pause_tx = session.tx();
        let pause_staged = stage_device_keys_plan(
            &session.reader(),
            None,
            || 7_000,
            DutyCursor::new(next_duty, duty_epoch),
            vec!["sample".into()],
            &pause_plan,
            &mut pause_tx,
        )
        .await
        .unwrap();
        assert!(matches!(pause_staged, DeviceKeysStage::Staged(Some(_))));
    }

    #[tokio::test]
    async fn test_plan_device_keys_resolves_duplicate_n_with_local_and_registered_precedence() {
        use std::sync::Arc;

        use pubky_dispatch_core::keys::{AppKeys, IdentityKey, ReceiveKey};
        use pubky_dispatch_core::records::{AppCertBody, ReceiveKeyBody};

        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::EPOCH_LEN;
        use crate::app::order::FeedEpoch;
        use crate::app::session::StoreSession;
        use crate::app::state::DutyEpoch;
        use crate::store::{Fault, FaultStore, MemoryStore, StateStore, StoreHandle};

        let id_key = IdentityKey::from_secret([41; 32]);
        let app_keys = AppKeys::from_secrets([42; 32], [43; 32]);
        let cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let make_rec = |n: u64| {
            let rk = ReceiveKey::generate(n).unwrap();
            let rec =
                ReceiveKeyRecord::sign(&app_keys, &cert, ReceiveKeyBody::new(&cert, &rk)).unwrap();
            (rk, rec)
        };
        let (rk2_local, rec2_local) = make_rec(2);
        let (rk2_other, rec2_other) = make_rec(2);
        let (rk3, rec3) = make_rec(3);
        let (rk5_a, rec5_a) = make_rec(5);
        let (rk5_b, rec5_b) = make_rec(5);

        let base_receive = ReceiveKeyState {
            keys: BTreeMap::from([
                (
                    2,
                    HeldKey {
                        key: rk2_local.clone(),
                        record: rec2_local.signed().clone(),
                        reg_seq: None,
                        reg_time_ms: None,
                        registered: false,
                        pending: b"pending-2".to_vec(),
                    },
                ),
                (
                    3,
                    HeldKey {
                        key: rk3.clone(),
                        record: rec3.signed().clone(),
                        reg_seq: None,
                        reg_time_ms: None,
                        registered: false,
                        pending: Vec::new(),
                    },
                ),
            ]),
            known_kids: BTreeMap::from([(rk2_local.kid, 2), (rk3.kid, 3)]),
            registrations: BTreeMap::new(),
            rotation: Rotation::default(),
        };
        let restore = RestoreState {
            n_floor: 4,
            key_checked: true,
            key_open: true,
            key_current: false,
        };

        // 1. Local pending key ack at n=2 beats K_other regardless of input order, closes
        // restore.key_open, drops higher unregistered n=3, and leaves zero stray K_other.
        let k_local_reg = HeldKeyOut {
            key: rk2_local.clone(),
            record: rec2_local.signed().clone(),
            registered: true,
        };
        let k_local_unreg = HeldKeyOut {
            key: rk2_local.clone(),
            record: rec2_local.signed().clone(),
            registered: false,
        };
        let k_other_reg = HeldKeyOut {
            key: rk2_other.clone(),
            record: rec2_other.signed().clone(),
            registered: true,
        };
        for pair in [
            vec![k_local_reg.clone(), k_other_reg.clone()],
            vec![k_other_reg.clone(), k_local_reg.clone()],
        ] {
            let plan = plan_device_keys(
                &base_receive,
                Some(&restore),
                &cert,
                0,
                true,
                false,
                DeviceKeys {
                    generation: 1,
                    receive_keys: pair,
                    known: Vec::new(),
                    rotation_ms: 0,
                },
            )
            .unwrap();
            assert_eq!(plan.held_keys.len(), 1);
            assert_eq!(plan.held_keys[0].0, 2);
            assert_eq!(plan.held_keys[0].1.key.kid, rk2_local.kid);
            assert!(plan.held_keys[0].1.registered);
            assert!(plan.held_keys[0].1.pending.is_empty());
            assert!(!plan.closed_restore.as_ref().unwrap().key_open);
            assert_eq!(plan.dropped_refused, vec![(3, rk3.kid)]);
        }

        // 2. `[K_local reg=false, K_local reg=true]` resolves to the local ack both with and
        // without a matching Registration entry at n=2.
        for with_reg in [false, true] {
            let mut recv = base_receive.clone();
            if with_reg {
                recv.registrations.insert(
                    2,
                    Registration {
                        kid: rk2_local.kid,
                        seq: Some(12),
                        at_ms: Some(1_200),
                        status: RegStatus::AwaitingSync,
                    },
                );
            }
            let plan = plan_device_keys(
                &recv,
                Some(&restore),
                &cert,
                0,
                true,
                false,
                DeviceKeys {
                    generation: 1,
                    receive_keys: vec![k_local_unreg.clone(), k_local_reg.clone()],
                    known: Vec::new(),
                    rotation_ms: 0,
                },
            )
            .unwrap();
            assert_eq!(plan.held_keys.len(), 1);
            assert_eq!(plan.held_keys[0].1.key.kid, rk2_local.kid);
            assert!(plan.held_keys[0].1.registered);
            assert!(plan.held_keys[0].1.pending.is_empty());
            assert!(!plan.closed_restore.as_ref().unwrap().key_open);
            assert_eq!(plan.dropped_refused, vec![(3, rk3.kid)]);
            assert_eq!(
                plan.remove_registrations,
                if with_reg { vec![2] } else { vec![] }
            );
        }

        // 3. `[K_local reg=true, K_local reg=true]` deduplicates cleanly and issues at most one
        // `rk/` put per `n`, passing `FaultStore::fail_duplicate_put_once(b"rk/")`.
        let dup_plan = plan_device_keys(
            &base_receive,
            Some(&restore),
            &cert,
            0,
            true,
            false,
            DeviceKeys {
                generation: 1,
                receive_keys: vec![k_local_reg.clone(), k_local_reg],
                known: Vec::new(),
                rotation_ms: 0,
            },
        )
        .unwrap();
        assert_eq!(dup_plan.held_keys.len(), 1);
        let backing = Arc::new(MemoryStore::new());
        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::None,
        ));
        fault.fail_duplicate_put_once(b"rk/");
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            "client/dup-rk".to_owned(),
        );
        let mut tx = session.tx();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [18; EPOCH_LEN],
        };
        let mut events = EventDelivery::default();
        let staged = stage_device_keys_plan(
            &session.reader(),
            None,
            || 5_000,
            DutyCursor::new(next_duty, duty_epoch),
            vec!["sample".into()],
            &dup_plan,
            &mut tx,
        )
        .await
        .unwrap();
        assert!(matches!(staged, DeviceKeysStage::Staged(None)));
        session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(tx)
            .await
            .unwrap();

        // 4. Non-local n=5: first valid entry wins regardless of registration status.
        let k5_a_unreg = HeldKeyOut {
            key: rk5_a.clone(),
            record: rec5_a.signed().clone(),
            registered: false,
        };
        let k5_a_reg = HeldKeyOut {
            key: rk5_a.clone(),
            record: rec5_a.signed().clone(),
            registered: true,
        };
        let k5_b_reg = HeldKeyOut {
            key: rk5_b.clone(),
            record: rec5_b.signed().clone(),
            registered: true,
        };
        for (pair, expected_kid, expected_reg) in [
            (vec![k5_a_reg.clone(), k5_a_unreg.clone()], rk5_a.kid, true),
            (vec![k5_a_unreg.clone(), k5_a_reg], rk5_a.kid, false),
            (vec![k5_a_unreg, k5_b_reg], rk5_a.kid, false),
        ] {
            let plan = plan_device_keys(
                &base_receive,
                Some(&restore),
                &cert,
                0,
                true,
                false,
                DeviceKeys {
                    generation: 1,
                    receive_keys: pair,
                    known: Vec::new(),
                    rotation_ms: 0,
                },
            )
            .unwrap();
            assert_eq!(plan.held_keys.len(), 1);
            assert_eq!(plan.held_keys[0].0, 5);
            assert_eq!(plan.held_keys[0].1.key.kid, expected_kid);
            assert_eq!(plan.held_keys[0].1.registered, expected_reg);
        }
    }
}
