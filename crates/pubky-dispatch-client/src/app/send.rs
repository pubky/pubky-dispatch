//! Sending (Dispatch spec 7, 8.1, 8.2, 11; Dispatch wire 4.3, 5.1, 7.4.3, 7.4.5).
//!
//! A message is signed once and recorded in the durable outbox (`out/<msg_id>`) before
//! anything is sent, with whether its delivery first writes the reply grant a first message
//! to a counterparty that isn't a kept peer needs when the protocol admits it. The delivery
//! is retried until it completes or a bound ends it, at the flushes of the outbox
//! ([`App::flush_outbox`]), in the counterparty's lane (`lane.rs`). Every step commits before
//! the next one acts on the network:
//!
//! 1. **The reply grant** (`allow.put`, kept under `opq/` until answered, Dispatch spec 7) is
//!    written at the first try, before anything is asked of the counterparty's servers: they may
//!    give no answer, or refuse the app for as long as the counterparty doesn't admit it, and
//!    with the grant the counterparty can write meanwhile. Until the envelope goes, each step
//!    writes it again if it was removed since.
//! 2. **The own `identity.json`** goes to the counterparty's Dispatch before the first append
//!    there (Dispatch spec 6.1), and its directory is read (Dispatch spec 8.1).
//! 3. **Sealing**: the signed plaintext is sealed to every recipient app the directory gives
//!    (Dispatch spec 8.1). Right before the append the envelope is committed with the
//!    `apps_version` it was sealed for, so one that a hold stops earlier is never kept: the next
//!    try seals anew, for the apps the recipient has then, also where the outbox holds one that
//!    was never sent. With the first, `envelope_sent`
//!    and a replay deadline (`SENT_RETENTION_MS` less `CLOCK_TOLERANCE_MS` from the device
//!    clock then, unless the item already carries one from a restore, [`App::queue_stored`],
//!    or a re-send) commit together; a message never yet tried has no replay deadline. Every
//!    retry sends those bytes, so a Dispatch that took it answers the original result while it
//!    still holds the entry (Dispatch wire 7.4.3 step 1): a crash never sends twice. Later
//!    retries check the deadline against the later of device time and verified service time,
//!    and past it give the delivery up as [`AppEvent::DeliveryUnknown`] (or
//!    [`AppEvent::MessageUndelivered`] with `resend: true` for a re-send), because the
//!    recipient may no longer keep the processed pair (Dispatch spec 11).
//! 4. **The append** names the `apps_version`. It is made without the app, except at the own
//!    Dispatch, and its answer is taken by what the app holds then: the acceptance of a
//!    message given up meanwhile changes nothing, and one from an address the counterparty's
//!    `identity.json` names no more counts as no answer. `409 stale_key` has the records
//!    checked and the same signed plaintext sealed again; `409 identity_needed` has the own
//!    `identity.json` delivered and the append retried; `410 moved` has the counterparty's
//!    `identity.json` read again; `503` waits for the next flush, and so does a `429`, or for the
//!    time it names, with all the messages to the recipient.
//!
//! The acceptance is committed as soon as the append is answered, before anything else is done
//! with the answer, so a crash never sends the same bytes again: in that commit the message
//! leaves the outbox for `sent/<msg_id>`, kept 30 days from its first acceptance for re-sends
//! (Dispatch spec 11), which seal the same signed plaintext to the current keys
//! ([`App::resend`]). When an item
//! with no earlier deadline is accepted in the try that first sent it, every earlier append of
//! that try a verified refusal (`401 stale_timestamp`, `409 stale_key`, `409
//! identity_needed`), the pre-send replay deadline is cleared so re-sends run for 30 days from
//! that acceptance; otherwise the deadline stays on `sent/<msg_id>` to bound re-sends.
//!
//! Only a refusal for good marks a message failed: the Retry column of Dispatch spec 6.4 says
//! "No". `403 not_admitted`, `403 not_current`, `403 cert_expired` and the `404` of an identity
//! the service doesn't host stay queued, as admission changes when the counterparty adds a kept
//! peer or an invite, a certificate renewal makes the app current again (Dispatch spec 7,
//! Dispatch wire 3.8), and a lost account comes back, and so does a refusal whose code the client
//! doesn't know (Dispatch wire 7.6), but only for [`UNDELIVERABLE_MS`] from the
//! first such answer: once a try is answered so again past that time, at
//! [`UNDELIVERABLE_TRIES`] tries spread over it, the message is deleted, plaintext and all,
//! and the protocol is told (Dispatch spec 11): [`AppEvent::MessageUndelivered`] when no try
//! of it can have reached the recipient's Dispatch, else [`AppEvent::DeliveryUnknown`]. Whatever the
//! tries, it is deleted so at [`UNDELIVERABLE_MAX_MS`] from that first answer, at the next
//! flush, without another try: plaintext at rest has a firm bound, and a forward jump of
//! the clock shorter than that still deletes nothing. The flushes try it often in its first
//! minutes and seldom after them ([`UNDELIVERABLE_QUICK_MS`]). A failed message
//! is forgotten, plaintext and all, after the retention of sent messages.
//!
//! A try that presented the message's invite code on a request answered `403 not_admitted`
//! (the delivery of the own `identity.json`, the directory read or the append) drops the
//! code, in the commit that counts that answer: later tries present none and rely on
//! ordinary admission, with the same envelope (Dispatch spec 11). A refusal of a request
//! that didn't present it, such as any request of a message to the own identity, and every
//! other answer keep it.

mod delivery;

#[cfg(test)]
pub(crate) use delivery::MAX_DIAGNOSTIC_BYTES;
pub(super) use delivery::{Place, Trying, diagnostic, is_local};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use pubky_dispatch_core::admission::PeerReason;
use pubky_dispatch_core::enc::{serde_b64, serde_b64_vec};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ident::NamingKey;
use pubky_dispatch_core::message::{Message, MessagePlaintext, Sender};
use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::{AppCert, CLOCK_TOLERANCE_MS, DAY_MS, IdentityDoc};
use pubky_dispatch_core::scopes::Permission;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::batch::{
    OpBatch, end_delivery, forget_unapplied, read_kept_batches, read_kept_in_order,
    withhold_kept_reply_grant,
};
use super::directory::{
    Address, lacks_own_version, mark_directory_stale_in, names_unlisted_app, no_reachable_app,
    read_peer_dispatch, read_usable_directory, stage_choose_routes, stage_see_directory_version,
};
use super::error::{Refusal, WontDeliver};
use super::events::{AppEvent, Duty};
use super::identity;
use super::lane::{
    Brought, Came, Lane, Lanes, Step, is_recipient_limited, lane_doc, lane_request,
    limited_recipients, no_answer,
};
use super::peer::{PeerRequests, WorkKind};
use super::protocols::ProtocolSet;
use super::session::CommitWriter;
use super::state::{Meta, Reader, Tx, key};
use super::{App, AppError, LocalWrite, MAX_STEP_LOCAL_BYTES, local_writes_bytes};
use crate::client::answers::AppendAnswer;
use crate::clock::Clock;
use crate::error::{ClientError, StoreError};
use delivery::{
    HostingRefusal, OwnIdentity, Reread, RereadOutcome, Tried, TryOutcome, apply_tried, asked,
    classify_grant_error, code_refused, evaluate_replay_deadline, is_too_old, is_unverified,
    queued_or, resolve_reread, seal, seal_still_valid,
};

/// How long a sent message is kept for re-sends: 30 days from its first acceptance (Dispatch
/// spec 11).
pub const SENT_RETENTION_MS: u64 = 30 * DAY_MS;

/// How long a message answered `403 not_admitted` or `403 not_current` stays queued, from
/// the first such answer: 30 days (Dispatch spec 11).
pub const UNDELIVERABLE_MS: u64 = 30 * DAY_MS;

/// How many tries answered `403 not_admitted` or `403 not_current`, each at least
/// [`UNDELIVERABLE_TRY_SPACING_MS`] after the one counted before, a message needs before it
/// is given up: the 30 days are measured on the app's clock, and spread over separate tries
/// one forward jump of it counts one try, never the whole wait.
pub const UNDELIVERABLE_TRIES: u32 = 5;

/// The least time, app clock, between two tries [`UNDELIVERABLE_TRIES`] counts.
pub const UNDELIVERABLE_TRY_SPACING_MS: u64 = UNDELIVERABLE_MS / 4;

/// The longest a message answered `403 not_admitted` or `403 not_current` stays queued, app
/// clock, from the first such answer, however few tries confirmed [`UNDELIVERABLE_MS`]: 45
/// days. Then it is deleted, plaintext and all, without another try.
pub const UNDELIVERABLE_MAX_MS: u64 = 45 * DAY_MS;

/// How long, app clock, from its first `403 not_admitted` or `403 not_current` answer every
/// flush of the outbox tries a message again: people who add each other do it within
/// minutes. Then it is tried once after each load, and otherwise once
/// [`UNDELIVERABLE_RETRY_MS`] passed since such an answer, or when something suggests another
/// one: a message from the recipient, one that its Dispatch accepted, or a renewal of the
/// own certificate. [`App::flush_message`] always tries it.
pub const UNDELIVERABLE_QUICK_MS: u64 = 5 * 60_000;

/// The least time, app clock, between two tries that the flushes of the outbox make of a
/// message whose [`UNDELIVERABLE_QUICK_MS`] are over.
pub const UNDELIVERABLE_RETRY_MS: u64 = 60 * 60_000;

/// Whether less than `span` passed from `from` to `now`; never for a time still to come.
pub(super) fn is_within(now: u64, from: u64, span: u64) -> bool {
    now.checked_sub(from).is_some_and(|gone| gone < span)
}

const OUT_PREFIX: &str = "out/";
const SENT_PREFIX: &str = "sent/";
const SENT_TIME_PREFIX: &str = "sentt/";
/// A message whose delivery the app gave up, with the time until which
/// [`App::queue_stored`] refuses it (`STATE.md`).
const GIVEN_UP_PREFIX: &str = "outgone/";
/// A counterparty whose messages the app holds ([`App::hold_queued`]).
pub(crate) const HOLD_PREFIX: &str = "outhold/";

fn hold_key(pubky: &[u8; 32]) -> String {
    format!("{HOLD_PREFIX}{}", pubky_dispatch_core::enc::b64(pubky))
}

/// Hold `pubky`'s messages, in `tx` ([`App::hold_queued`]): a restore's commit.
pub(crate) fn put_hold(tx: &mut super::state::Tx, pubky: &[u8; 32]) -> Result<(), AppError> {
    tx.put(&hold_key(pubky), &())
}

/// A message the app holds ([`App::hold_message`]), by `msg_id`.
pub(crate) const MESSAGE_HOLD_PREFIX: &str = "outheld/";

/// A message a restore newly held ([`App::restore_held_messages`]), by `msg_id`, kept apart
/// from [`App::hold_message`].
pub(crate) const RESTORE_HOLD_PREFIX: &str = "outrheld/";

/// Remove sent and queued plaintexts, their retention index and delivery holds on leave.
pub(super) fn clear_on_leave(tx: &mut super::state::Tx) -> Result<(), AppError> {
    tx.delete_prefixes(&[
        OUT_PREFIX,
        SENT_PREFIX,
        SENT_TIME_PREFIX,
        GIVEN_UP_PREFIX,
        HOLD_PREFIX,
        MESSAGE_HOLD_PREFIX,
        RESTORE_HOLD_PREFIX,
    ])
}

fn message_hold_key(msg_id: &str) -> String {
    format!("{MESSAGE_HOLD_PREFIX}{msg_id}")
}

fn restore_hold_key(msg_id: &str) -> String {
    format!("{RESTORE_HOLD_PREFIX}{msg_id}")
}

/// Hold the message `msg_id`, in `tx` ([`App::hold_message`]).
pub(crate) fn put_message_hold(tx: &mut super::state::Tx, msg_id: &str) -> Result<(), AppError> {
    tx.put(&message_hold_key(msg_id), &())
}

/// Lift the host hold of `msg_id`, in `tx` ([`App::release_message`]).
pub(crate) fn end_message_hold(tx: &mut super::state::Tx, msg_id: &str) -> Result<(), AppError> {
    tx.delete(&message_hold_key(msg_id))
}

/// Hold the message `msg_id` at restore, in `tx` ([`App::restore_held_messages`]).
pub(crate) fn put_restore_hold(tx: &mut super::state::Tx, msg_id: &str) -> Result<(), AppError> {
    tx.put(&restore_hold_key(msg_id), &())
}

/// Lift the restore hold of `msg_id`, in `tx` ([`App::release_restore_hold`]).
pub(crate) fn end_restore_hold(tx: &mut super::state::Tx, msg_id: &str) -> Result<(), AppError> {
    tx.delete(&restore_hold_key(msg_id))
}

/// End both the host hold and any restore hold of `msg_id`, in `tx`: in the commit that ends
/// its delivery.
pub(crate) fn end_all_message_holds(
    tx: &mut super::state::Tx,
    msg_id: &str,
) -> Result<(), AppError> {
    end_message_hold(tx, msg_id)?;
    end_restore_hold(tx, msg_id)
}

/// The kind of the message `msg_id` when `reader` owes its delivery at `now`: the outbox
/// holds it, not refused for good, or, absent from the outbox and
/// not kept as sent, one of `kept`, the messages kept batches put there once they settle,
/// is it, its delivery not given up. What [`App::hold_message`] and
/// [`App::withdraw_message`] act on.
async fn owed_kind(
    reader: &super::state::Reader,
    msg_id: &str,
    now: u64,
    kept: &[OutboxItem],
) -> Result<Option<String>, AppError> {
    if let Some(item) = reader.get::<OutboxItem>(&out_key(msg_id)).await? {
        return Ok(item.delivery_pending().then_some(item.kind));
    }
    if !kept_message_owed(reader, msg_id, now).await? {
        return Ok(None);
    }
    Ok(kept
        .iter()
        .find(|item| item.msg_id == msg_id)
        .map(|item| item.kind.clone()))
}

/// The messages held under `prefix` in `reader` whose delivery it owes at `now`, each with its
/// kind, in `msg_id` order. Every commit that ends a delivery ends its holds, so none is left
/// over; one that is isn't listed or carried.
async fn held_under(
    reader: &super::state::Reader,
    prefix: &str,
    now: u64,
) -> Result<Vec<(String, String)>, AppError> {
    let marks = reader.scan::<()>(prefix).await?;
    if marks.is_empty() {
        return Ok(Vec::new());
    }
    let kept = super::batch::kept_queued(reader).await?;
    let mut held = Vec::new();
    for (msg_id, ()) in marks {
        if let Some(kind) = owed_kind(reader, &msg_id, now, &kept).await? {
            held.push((msg_id, kind));
        }
    }
    Ok(held)
}

/// The messages `reader` holds via [`App::hold_message`] whose delivery it owes at `now`,
/// each with its kind, in `msg_id` order.
pub(crate) async fn held_messages_of(
    reader: &super::state::Reader,
    now: u64,
) -> Result<Vec<(String, String)>, AppError> {
    held_under(reader, MESSAGE_HOLD_PREFIX, now).await
}

/// The messages `reader` holds from a restore ([`App::restore_held_messages`]) whose delivery
/// it owes at `now`, each with its kind, in `msg_id` order.
pub(crate) async fn restore_held_messages_of(
    reader: &super::state::Reader,
    now: u64,
) -> Result<Vec<(String, String)>, AppError> {
    held_under(reader, RESTORE_HOLD_PREFIX, now).await
}

/// The delivery state a restore in place leaves as the store holds it (Dispatch spec 12.4):
/// the outbox, the sent copies with their index, and the give-up marks. They say what the
/// world already saw of each message, which no backup can take back, so the restore changes
/// them only where [`restored`] says so.
pub(crate) const KEPT_IN_PLACE: [&str; 4] =
    [OUT_PREFIX, SENT_PREFIX, SENT_TIME_PREFIX, GIVEN_UP_PREFIX];

/// What the store a restore replaces in place holds of one message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LiveCopy {
    /// No outbox record and no mark.
    Nothing,
    /// No outbox record, and its sent copy: accepted.
    Accepted,
    /// No outbox record, and its give-up mark: its protocol was told.
    GivenUp,
    /// An outbox record owed its first delivery.
    FirstSend,
    /// An outbox record owed a re-send of a message accepted before.
    Resend,
    /// An outbox record of a message refused for good: no delivery is owed.
    Failed,
}

/// What a backup carries of one message in its outbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BackupCopy {
    /// Nothing, or only its name among those left out.
    Nothing,
    /// A record owed its first delivery.
    FirstSend,
    /// A record owed a re-send of a message accepted before.
    Resend,
    /// A record of a message refused for good: no delivery is owed.
    Failed,
}

/// What a restore does with one message's outbox record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Restored {
    /// What the store holds of it stands as it is, and nothing of the backup's goes back.
    Stands,
    /// The store's record stands and its delivery is held: the store owes a delivery the
    /// restored protocol state doesn't know.
    StandsHeld,
    /// The store's record goes on, by the earliest replay deadline of both copies and of
    /// the backup's time: both still owed the delivery.
    GoesOn,
    /// The backup's record goes on over the store's, by the earliest replay deadline of
    /// both copies and of the backup's time: both still owed a delivery, and the backup's
    /// record knows the acceptance the store's doesn't.
    BackupGoesOn,
    /// The backup's record goes back, held: only the backup owes the delivery.
    BackupHeld,
    /// The backup's record goes back as it is, owed no delivery, over a first delivery the
    /// store still owed if it holds one: a refusal for good is the later word on the
    /// message, and its first delivery is never owed again.
    Backup,
    /// No delivery is owed, a give-up already told: the store's record goes, and nothing of
    /// the backup's goes back.
    Ended,
}

/// What a restore writes at a message's outbox key ([`Restored::record`]).
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Rewrite {
    /// Nothing: what the store holds there stays.
    Leave,
    /// This record.
    Put(Box<OutboxItem>),
    /// The store's record goes.
    Delete,
}

impl Restored {
    /// Whether the delivery is held for its protocol to decide.
    pub(crate) fn holds(self) -> bool {
        matches!(self, Self::StandsHeld | Self::BackupHeld)
    }

    /// What the restore writes at the message's outbox key, from the store's record
    /// (`newest`), the backup's (`carried`) and the backup's time less the clock tolerance
    /// (`baseline`). A record that goes back or on takes the earliest replay deadline of
    /// every copy and of the backup's time: a restore never moves one later.
    pub(crate) fn record(
        self,
        newest: Option<&OutboxItem>,
        carried: Option<&OutboxItem>,
        baseline: u64,
    ) -> Rewrite {
        // The record that goes back or on, and the other copy, whose deadline bounds it.
        let (record, other) = match self {
            Self::Ended if newest.is_some() => return Rewrite::Delete,
            Self::Stands | Self::StandsHeld | Self::Ended => return Rewrite::Leave,
            Self::GoesOn => (newest, carried),
            Self::BackupGoesOn | Self::BackupHeld | Self::Backup => (carried, newest),
        };
        let Some(record) = record else {
            return Rewrite::Leave;
        };
        let mut item = record.clone();
        item.replay_until(baseline);
        if let Some(other) = other {
            item.replay_no_later_than(other);
        }
        if Some(&item) == newest {
            Rewrite::Leave
        } else {
            Rewrite::Put(Box::new(item))
        }
    }
}

/// The one decision of a restore about a message's outbox record (Dispatch spec 12.4), from
/// what the store it replaces in place holds of it (`live`, [`LiveCopy::Nothing`] for
/// every message of a fresh restore), what the backup carries of it (`backup`), and whether
/// its delivery was told given up (`told`): by a duty event the backup carries, one the
/// store still owes, or the store's give-up mark. The table is in `STATE.md`.
///
/// Four rules decide every cell:
///
/// - a give-up already told is never undone: no cell delivers or holds its message;
/// - a message is delivered on the restore's own word only where both the store and the
///   backup owe a delivery of it;
/// - a delivery only one of them owes is held for its protocol, unless the other holds a
///   later word that ends it: an acceptance, a refusal for good or a give-up of a first
///   delivery, a give-up of a re-send;
/// - nothing owed vanishes: a record either stands, goes on, is held, or is told.
pub(crate) fn restored(live: LiveCopy, backup: BackupCopy, told: bool) -> Restored {
    use BackupCopy as B;
    use LiveCopy as L;
    match (live, backup) {
        // The store ended the delivery, and the backup owes none the store doesn't know.
        (L::GivenUp, B::Nothing | B::FirstSend | B::Resend | B::Failed)
        | (L::Accepted | L::Failed, B::Nothing | B::FirstSend | B::Failed)
        | (L::Nothing, B::Nothing) => Restored::Stands,
        // A refusal for good, over nothing or a first delivery.
        (L::Nothing | L::FirstSend, B::Failed) => Restored::Backup,
        (L::Accepted | L::Failed, B::Resend) if told => Restored::Stands,
        (L::Nothing | L::FirstSend, B::FirstSend | B::Resend)
        | (L::FirstSend, B::Nothing)
        | (L::Resend, B::Nothing | B::FirstSend | B::Resend | B::Failed)
            if told =>
        {
            Restored::Ended
        }
        // Only the backup owes the delivery: a re-send the store never knew included.
        (L::Nothing, B::FirstSend | B::Resend) | (L::Accepted | L::Failed, B::Resend) => {
            Restored::BackupHeld
        }
        // Both owe it.
        (L::FirstSend, B::Resend) => Restored::BackupGoesOn,
        (L::FirstSend, B::FirstSend) | (L::Resend, B::FirstSend | B::Resend) => Restored::GoesOn,
        // Only the store owes it.
        (L::FirstSend, B::Nothing) | (L::Resend, B::Nothing | B::Failed) => Restored::StandsHeld,
    }
}

/// What the store a restore replaces in place holds of its outgoing messages (Dispatch spec
/// 12.4): the outbox records the restored app can take, the messages it had accepted
/// (`sent/`) and those it gave up (`outgone/`, the protocol told, acknowledged or not). A
/// fresh restore holds none of them.
#[derive(Default)]
pub(crate) struct LiveOutbox {
    items: BTreeMap<String, OutboxItem>,
    accepted: BTreeSet<String>,
    given_up: BTreeSet<String>,
    /// The outbox records the restored app doesn't sign for or can't keep
    /// ([`validate_outbox`]): deleted, their protocol told.
    refused: Vec<OutboxItem>,
    /// The keys of that state that don't read, sit under another message's key, or disagree
    /// with the outbox record of their message: deleted, as the restore's wipe took them
    /// before it left this state in place.
    unreadable: Vec<String>,
    /// The give-up marks whose time doesn't read: written again.
    unread_marks: Vec<String>,
}

impl LiveOutbox {
    /// Read what `reader`, the store a restore in place replaces, holds, as the app of
    /// `meta` and `cert` takes it: the restore fails on none of it.
    pub(crate) async fn read(
        reader: &super::state::Reader,
        meta: &super::state::Meta,
        cert: &pubky_dispatch_core::records::AppCert,
    ) -> Result<Self, AppError> {
        let mut live = Self::default();
        for (msg_id, bytes) in reader.scan_raw(OUT_PREFIX).await? {
            match super::state::decode::<OutboxItem>(&bytes) {
                Ok(item) if item.msg_id == msg_id => {
                    if item.is_own(meta, cert) && item.has_valid_deadline() {
                        live.items.insert(msg_id, item);
                    } else {
                        live.unreadable.push(out_key(&msg_id));
                        live.refused.push(item);
                    }
                }
                _ => live.unreadable.push(format!("{OUT_PREFIX}{msg_id}")),
            }
        }
        for (msg_id, bytes) in reader.scan_raw(SENT_PREFIX).await? {
            let agrees = |sent: &SentStored| {
                live.items.get(&msg_id).is_none_or(|item| {
                    DeliveryCopy::of(item)
                        == DeliveryCopy {
                            to: sent.to,
                            kind: sent.kind.clone(),
                            plaintext: sent.plaintext.clone(),
                            origin: sent.origin,
                        }
                })
            };
            match super::state::decode::<SentStored>(&bytes) {
                Ok(sent) if sent.msg_id == msg_id && sent.is_own(meta, cert) && agrees(&sent) => {
                    live.accepted.insert(msg_id);
                }
                _ => live.unreadable.push(format!("{SENT_PREFIX}{msg_id}")),
            }
        }
        for (rest, bytes) in reader.scan_raw(SENT_TIME_PREFIX).await? {
            if super::state::decode::<()>(&bytes).is_err() {
                live.unreadable.push(format!("{SENT_TIME_PREFIX}{rest}"));
            }
        }
        for (msg_id, bytes) in reader.scan_raw(GIVEN_UP_PREFIX).await? {
            // A mark that doesn't read still says the delivery was given up.
            if super::state::decode::<u64>(&bytes).is_err() {
                live.unread_marks.push(msg_id.clone());
            }
            live.given_up.insert(msg_id);
        }
        Ok(live)
    }

    /// Delete in `tx` what the restored app can't take of the state the restore leaves in
    /// place, and write again, from `now`, the give-up marks whose time doesn't read.
    pub(crate) fn repair(&self, tx: &mut super::state::Tx, now: u64) -> Result<(), AppError> {
        for key in &self.unreadable {
            tx.delete(key)?;
        }
        for msg_id in &self.unread_marks {
            note_given_up(tx, msg_id, now)?;
        }
        Ok(())
    }

    /// The outbox records the restored app doesn't sign for or can't keep, which
    /// [`LiveOutbox::repair`] deletes.
    pub(crate) fn refused(&self) -> &[OutboxItem] {
        &self.refused
    }

    /// The store's outbox record of `msg_id`.
    pub(crate) fn item(&self, msg_id: &str) -> Option<&OutboxItem> {
        self.items.get(msg_id)
    }

    /// The store's outbox records, oldest queued first, as a backup takes them.
    pub(crate) fn items(&self) -> Vec<&OutboxItem> {
        let mut items: Vec<&OutboxItem> = self.items.values().collect();
        items.sort_by_key(|item| item.queued_ms);
        items
    }

    /// Whether the store marks the delivery of `msg_id` given up, its protocol told.
    pub(crate) fn gave_up(&self, msg_id: &str) -> bool {
        self.given_up.contains(msg_id)
    }

    /// Whether the store holds anything of `msg_id`: an outbox record or a mark.
    pub(crate) fn knows(&self, msg_id: &str) -> bool {
        self.copy(msg_id) != LiveCopy::Nothing
    }

    /// What the store holds of `msg_id`. Its outbox record is the newest word on the
    /// message where it holds one; without one, its marks are.
    pub(crate) fn copy(&self, msg_id: &str) -> LiveCopy {
        match self.items.get(msg_id) {
            Some(item) if !item.delivery_pending() => LiveCopy::Failed,
            Some(item) if item.resend_queued => LiveCopy::Resend,
            Some(_) => LiveCopy::FirstSend,
            None if self.accepted.contains(msg_id) => LiveCopy::Accepted,
            None if self.given_up.contains(msg_id) => LiveCopy::GivenUp,
            None => LiveCopy::Nothing,
        }
    }
}

/// Delete the outbox record of `msg_id`, in `tx`: a restore's commit.
pub(crate) fn delete_outbox_item(tx: &mut super::state::Tx, msg_id: &str) -> Result<(), AppError> {
    tx.delete(&out_key(msg_id))
}

pub(crate) fn out_key(msg_id: &str) -> String {
    format!("{OUT_PREFIX}{msg_id}")
}

fn sent_key(msg_id: &str) -> String {
    format!("{SENT_PREFIX}{msg_id}")
}

fn sent_time_key(at: u64, msg_id: &str) -> String {
    format!("{SENT_TIME_PREFIX}{}/{msg_id}", key::num(at))
}

fn given_up_key(msg_id: &str) -> String {
    format!("{GIVEN_UP_PREFIX}{msg_id}")
}

/// Whether the app gave up the delivery of `msg_id` and its mark still stands at `now`
/// ([`note_given_up`]). A retained outbox item or sent copy keeps the mark effective until
/// it goes too: neither may recreate an ended delivery (Dispatch spec 11).
pub(crate) async fn given_up(
    reader: &super::state::Reader,
    msg_id: &str,
    now: u64,
) -> Result<bool, AppError> {
    let until: Option<u64> = reader.get(&given_up_key(msg_id)).await?;
    let Some(until) = until else {
        return Ok(false);
    };
    Ok(now <= until
        || reader.exists(&out_key(msg_id)).await?
        || reader.exists(&sent_key(msg_id)).await?)
}

/// Note in `tx` that the delivery of `msg_id` was given up at `now`, in the commit that
/// gives it up and tells the protocol: [`App::queue_stored`] refuses the message from then
/// until [`SENT_RETENTION_MS`] later, and while the outbox or sent copies keep its plaintext.
/// Past that window its replay deadline refuses it anyway, so the protocol is told once.
pub(crate) fn note_given_up(
    tx: &mut super::state::Tx,
    msg_id: &str,
    now: u64,
) -> Result<(), AppError> {
    tx.put(
        &given_up_key(msg_id),
        &now.saturating_add(SENT_RETENTION_MS),
    )
}

/// The retained local origin of an outgoing message (Dispatch spec 11).
///
/// This is independent of prior acceptance, a re-send, and permission to deliver.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryOrigin {
    /// Work queued directly, including an intent retained in an unanswered batch.
    Original,
    /// A copy reconstructed from signed plaintext without a retained original intent.
    Reconstructed,
}

/// The most own records a protocol can request before one append (Dispatch spec 8.2, 11).
pub const MAX_APPEND_RECORDS: usize = 2;

/// The owning protocol's decision for one append of an authenticated message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppendDecision {
    /// Permit this transport attempt. A later attempt checks again.
    Send,
    /// Keep the signed message queued for another try.
    Hold,
    /// Give up this outstanding delivery, preserving uncertainty about earlier attempts.
    Withdraw,
}

/// An authenticated outgoing message and its owning protocol's committed local state.
///
/// The plaintext retains the exact signed JSON bytes. Its hash and origin are the same
/// facts exposed by [`QueuedMessage`] (Dispatch spec 11).
pub struct DeliveryView<'a> {
    message: &'a Message,
    plaintext: &'a MessagePlaintext,
    origin: DeliveryOrigin,
    resend: bool,
    local: super::LocalView<'a>,
    cert: &'a AppCert,
    recovery_from: Option<u64>,
    naming: &'a NamingKey,
    store: crate::store::ReadOnly<'a>,
    ns: &'a str,
    clock: &'a dyn crate::clock::Clock,
}

impl std::fmt::Debug for DeliveryView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeliveryView")
    }
}

impl<'a> DeliveryView<'a> {
    /// The parsed authenticated message.
    pub fn message(&self) -> &Message {
        self.message
    }

    /// The retained signed plaintext, including its original JSON bytes.
    pub fn plaintext(&self) -> &MessagePlaintext {
        self.plaintext
    }

    /// The hash of the original signed JSON (Dispatch wire 5.1).
    pub fn hash(&self) -> [u8; 32] {
        self.plaintext.hash()
    }

    /// The current copy's retained origin, independently of acceptance or a re-send.
    pub fn origin(&self) -> DeliveryOrigin {
        self.origin
    }

    /// Whether this delivery is a re-send of a message this app retained as accepted.
    ///
    /// An unaccepted delivery retry is not a re-send. This is the same retained attempt
    /// fact as [`QueuedMessage::resend`], independently of [`Self::origin`].
    pub fn resend(&self) -> bool {
        self.resend
    }

    /// Only the owning protocol's local state, as committed.
    pub fn local(&self) -> &super::LocalView<'a> {
        &self.local
    }

    /// The app's current certificate, as [`App::cert`] gives it.
    pub fn cert(&self) -> &AppCert {
        self.cert
    }

    /// The lost generation named by the app's current signed identity document
    /// (Dispatch wire 3.3), or `None` when no provider loss is recorded.
    pub fn recovery_from(&self) -> Option<u64> {
        self.recovery_from
    }

    /// `blind(input)` under the app's naming key (Dispatch wire 1.5), as [`App::blind`]
    /// gives it, without exposing the key.
    pub fn blind(&self, input: &[u8]) -> [u8; 32] {
        self.naming.blind(input)
    }

    /// The opaque collection ID for a canonical collection name under the app's naming key
    /// (Dispatch wire 1.5).
    ///
    /// Pass the protocol's canonical name prefixed with its protocol root, as for kinds
    /// (Dispatch spec 1, Dispatch wire 1.5), since the ID depends on the exact UTF-8 bytes.
    pub fn collection_id(&self, name: &str) -> [u8; 32] {
        pubky_dispatch_core::ident::collection_id(&self.local.identity(), self.naming, name)
    }

    /// The record blind for a natural key in `collection` under the app's naming key
    /// (Dispatch wire 1.5).
    pub fn record_blind(&self, collection: &[u8; 32], natural_key: &[u8]) -> [u8; 32] {
        self.naming.record_blind(collection, natural_key)
    }

    /// Derive the physical record key of `target` under the app's naming key
    /// (Dispatch spec 13.3).
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidData`] for a policy whose write scopes aren't sorted and unique.
    pub fn record_key(&self, target: &super::RecordTarget) -> Result<[u8; 32], AppError> {
        target.key_with(&self.local.identity(), self.naming)
    }

    /// The current host wall time in Unix milliseconds, sampled on each call.
    ///
    /// This is the app's [`crate::clock::Clock`], not a verified service time.
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// The current status of a known batch ID in this app, as [`App::kept_batch`] gives it.
    ///
    /// This reads app-wide metadata, without exposing the batch or another protocol's
    /// local state. An absent or expired status is not evidence that nothing was sent.
    /// No request, settlement or pruning is performed.
    ///
    /// # Errors
    ///
    /// A store failure, or a kept batch that doesn't read, as for [`App::kept_batch`].
    pub fn kept_batch(
        &self,
        batch_id: [u8; 16],
    ) -> Result<Option<super::KeptBatchStatus>, AppError> {
        super::kept::read_kept_batch(self.store, self.ns, self.clock, batch_id)
    }
}

/// What releasing a message, or queueing a stored one again, does about the reply grant its
/// delivery would write ([`App::release_message`], [`App::release_restore_hold`],
/// [`App::queue_stored`]): the entry that lets the recipient write back (Dispatch spec 7).
/// There is no default: the protocol chooses each time. The choice lasts as long as
/// the delivery, as a hold does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyGrantOnRelease {
    /// The delivery writes the reply grant if one is owed: the message's protocol says
    /// the message adds one, and the app holds no grant for the recipient that it has
    /// verified, as for a message that was never held. A grant withheld earlier for the
    /// message stays withheld.
    ///
    /// After a restore this can write a grant the user removed: the grants a restore
    /// brings back count as not verified, so the delivery writes the grant again even if
    /// it was removed after the backup was taken. A protocol releasing a message carried
    /// through a restore, or queueing one again after it, passes
    /// [`ReplyGrantOnRelease::Withheld`] unless it has current evidence that the grant is
    /// still wanted.
    IfOwed,
    /// No reply grant: the delivery writes no entry for the recipient, at this try or any
    /// later one, and a grant the recipient already holds is neither renewed nor removed.
    /// For a message whose recipient may no longer be meant to write back, such as one a
    /// restore held (Dispatch spec 12.4): the backup can't say what was removed since. A
    /// copy of the message queued again while a kept batch still holds a withheld one
    /// stays withheld.
    ///
    /// It doesn't reach a grant whose own batch an earlier try of the delivery kept already,
    /// sent or not. That batch names only the recipient, whom another message may owe the
    /// grant too, and it goes as any kept batch.
    Withheld,
}

/// A message whose delivery is owed, including intents in unanswered batches.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct QueuedMessage {
    /// The message's identifier, as the per-message hold and withdrawal calls use it.
    pub msg_id: String,
    /// The recipient identity.
    pub to: [u8; 32],
    /// The authenticated message kind.
    pub kind: String,
    /// The hash of the original signed JSON, as the delivery gate receives it.
    pub hash: [u8; 32],
    /// Its retained local origin, as every protocol delivery gate receives it.
    pub origin: DeliveryOrigin,
    /// A re-send of a message accepted before, independently of its origin.
    pub resend: bool,
    /// The earliest retained batch that will materialize it; none if already in the outbox.
    pub kept_batch: Option<[u8; 16]>,
    /// The per-message host hold is set ([`App::hold_message`]).
    pub held: bool,
    /// The per-message restore hold is set ([`App::restore_held_messages`]).
    pub restore_held: bool,
    /// The recipient-wide hold is set.
    pub counterparty_held: bool,
    /// The owning protocol currently permits this delivery; true for an unowned kind.
    pub may_send: bool,
}

/// A message whose delivery is owed, by what it is addressed as ([`App::owed_messages`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct OwedMessage {
    /// The message's identifier, as the per-message hold and withdrawal calls use it.
    pub msg_id: String,
    /// The recipient identity.
    pub to: [u8; 32],
    /// The authenticated message kind.
    pub kind: String,
}

/// A message the app owes the delivery of, and the earliest retained batch that will
/// materialize it; none if it is in the outbox.
type Owed = (OutboxItem, Option<[u8; 16]>);

impl QueuedMessage {
    /// Whether a host message hold, restore hold, recipient hold or protocol hold prevents
    /// delivery now.
    pub fn waits(&self) -> bool {
        self.held || self.restore_held || self.counterparty_held || !self.may_send
    }
}

struct DeliveryHolds {
    message: bool,
    restore: bool,
    counterparty: bool,
}

impl DeliveryHolds {
    fn any(&self) -> bool {
        self.message || self.restore || self.counterparty
    }
}

/// A message to send. Its `Debug` shows only the kind.
#[derive(Clone)]
pub struct OutgoingMessage {
    /// The recipient identity.
    pub to: [u8; 32],
    /// The kind, `<prefix>.<name>`.
    pub kind: String,
    /// The hashes of the messages it refers to.
    pub refs: Vec<[u8; 32]>,
    /// The body.
    pub body: Map<String, Value>,
    /// Whether the Dispatch pushes it (Dispatch spec 5.1 `notify`).
    pub notify: bool,
    /// An invite code that admits the app at the recipient's Dispatch (Dispatch spec 7).
    /// Tries to another identity present it until its inbox accepts the message, or a
    /// request that presented it is answered `403 not_admitted`: the queued message then
    /// presents it no more, and goes only by ordinary admission (Dispatch spec 11).
    pub invite_code: Option<String>,
}

impl std::fmt::Debug for OutgoingMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OutgoingMessage({})", self.kind)
    }
}

impl OutgoingMessage {
    /// A message of `kind` to `to` with `body`, pushed, without refs or code.
    pub fn new(to: [u8; 32], kind: &str, body: Map<String, Value>) -> Self {
        Self {
            to,
            kind: kind.to_owned(),
            refs: Vec::new(),
            body,
            notify: true,
            invite_code: None,
        }
    }
}

/// A message signed once and not yet queued ([`App::sign_message`]): its signed plaintext
/// and hash are known before anything is kept, so a protocol builds from them the shared
/// record write and claim entries that go with it, in the batch that queues it
/// ([`super::OpBatch::queue`]), or queues it alone ([`App::queue_signed`]). Its `Debug`
/// shows only the kind and `msg_id`.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedMessage {
    to: [u8; 32],
    signing_cert: [u8; 32],
    kind: String,
    msg_id: String,
    plaintext: MessagePlaintext,
    notify: bool,
    invite_code: Option<String>,
    grant_reply: bool,
}

impl std::fmt::Debug for SignedMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SignedMessage({}, {})", self.kind, self.msg_id)
    }
}

impl SignedMessage {
    /// The recipient identity.
    pub fn to(&self) -> [u8; 32] {
        self.to
    }

    /// The kind.
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// The message ID.
    pub fn msg_id(&self) -> &str {
        &self.msg_id
    }

    /// The signed plaintext, as it is sealed and as a record stores it (Dispatch spec 8.2).
    pub fn plaintext(&self) -> &MessagePlaintext {
        &self.plaintext
    }

    /// The message hash (Dispatch wire 4.5), which a message referring to it names.
    pub fn hash(&self) -> [u8; 32] {
        self.plaintext.hash()
    }
}

/// A message the app sent, kept for re-sends. Its `Debug` shows no content.
#[derive(Clone, PartialEq, Eq)]
pub struct SentMessage {
    /// The recipient identity.
    pub to: [u8; 32],
    /// The kind.
    pub kind: String,
    /// The message ID.
    pub msg_id: String,
    /// The signed plaintext, as sent.
    pub plaintext: MessagePlaintext,
    /// When the recipient's inbox first accepted it, the recipient's service time.
    pub accepted_at_ms: u64,
    /// When the recipient's inbox accepted each re-send of it since, ascending, in the same
    /// clock. A re-send request's times select by these as well as the first (Dispatch spec
    /// 11).
    pub resent_at_ms: Vec<u64>,
}

impl SentMessage {
    /// Every acceptance time of the message, ascending: the first, then each accepted
    /// re-send's.
    pub fn accepted_times_ms(&self) -> Vec<u64> {
        let mut times = self.resent_at_ms.clone();
        times.push(self.accepted_at_ms);
        times.sort_unstable();
        times.dedup();
        times
    }
}

impl std::fmt::Debug for SentMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SentMessage({}, {})", self.kind, self.msg_id)
    }
}

/// Where a message is (Dispatch spec 11).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Delivery {
    /// In the outbox, to be tried again.
    Queued {
        /// How many times it was tried. A try that finds the recipient still out of reach may
        /// not count.
        tries: u64,
        /// The last failure, without content: at most 512 bytes of its text, and `None`
        /// when the record didn't fit the store with it.
        last_error: Option<String>,
        /// When a delivery was first refused in a way that may lift ([`UndeliverableReason`]), app
        /// clock: the start of the time the message stays queued so before it is given up
        /// ([`UNDELIVERABLE_MS`], Dispatch spec 11). `None` while no delivery of it was
        /// answered so.
        undeliverable_since_ms: Option<u64>,
        /// Why the last such answer refused it. `None` while no delivery of it was answered so.
        undeliverable_reason: Option<UndeliverableReason>,
    },
    /// The recipient's inbox accepted it: delivery is complete.
    Accepted {
        /// The acceptance time.
        accepted_at_ms: u64,
    },
    /// Refused for good, or never queued: the kept batch that would have queued it was
    /// dropped ([`super::App::kept_batch`]). Answered for [`SENT_RETENTION_MS`] from its
    /// time, then forgotten. A refusal answers only the try it ends: when an earlier try
    /// may have been accepted, the app told [`AppEvent::DeliveryUnknown`] too.
    Failed {
        /// Why, without content: at most 512 bytes of the refusal's text.
        reason: String,
        /// When, app clock: when it was refused, or its batch dropped.
        failed_at_ms: u64,
    },
    /// In a kept batch, not yet in the outbox: it is queued once the batch is applied, and
    /// fails with it if the batch is dropped (Dispatch spec 8.2, [`super::OpBatch::queue`]).
    Kept {
        /// The batch ID it is kept under ([`super::App::kept_batch`]).
        batch_id: [u8; 16],
    },
}

/// Why a delivery stays queued for a bounded time before the message is given up
/// ([`Delivery::Queued`], Dispatch spec 11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum UndeliverableReason {
    /// `403 not_admitted`: the recipient doesn't admit the sender, until it adds a kept peer
    /// or an invite (Dispatch spec 7). A message whose invite code a request presented when
    /// it was answered so presents the code no more: later tries go by ordinary admission
    /// (Dispatch spec 11).
    NotAdmitted,
    /// `403 not_current` or `403 cert_expired`: the sender's own certificate isn't current or
    /// has expired, until a renewal makes it current again (Dispatch wire 3.8). Nothing about
    /// the recipient.
    NotCurrent,
    /// `404` with `hosted: false`: the Dispatch the recipient's newest `identity.json` names
    /// doesn't host it, until it does again or the recipient names another.
    NotHosted,
    /// A refusal, a `4xx`, whose code this client doesn't know, as a later service may give
    /// one (Dispatch wire 7.6): an update of the app may know it. The text of
    /// [`Delivery::Queued`]'s last failure names the code and the status.
    UnknownCode,
}

/// A delivery the outbox owes ([`App::outbox_delivery`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct OutboxDelivery {
    /// The message.
    pub msg_id: String,
    /// Its recipient.
    pub to: [u8; 32],
    /// How many times it was tried: a host that decides on a try later sees here whether
    /// another call made one since. A try that still didn't reach the recipient may not count.
    pub tries: u64,
    /// The host or its protocol holds it back now, so a try would send nothing.
    pub waits: bool,
    /// The recipient's servers gave no answer the message could go by in the last try: they
    /// can't be reached, the app itself was offline, or each read of its directory was out of
    /// date when it came, as one that names a newer `identity.json`.
    pub unreached: bool,
}

/// What a flush of the outbox did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OutboxReport {
    /// The messages the recipient's inbox accepted.
    pub done: Vec<String>,
    /// The messages still queued.
    pub queued: Vec<String>,
    /// The messages refused for good.
    pub failed: Vec<String>,
    /// The messages whose delivery was given up although known not delivered, or only a
    /// re-send of them, each told with [`AppEvent::MessageUndelivered`]: after
    /// [`UNDELIVERABLE_MS`] of refusals that may lift ([`UndeliverableReason`], Dispatch spec 11),
    /// a re-send past its replay deadline, or because a try's writes were too large for the
    /// store ([`StoreError::TooLarge`]).
    pub undelivered: Vec<String>,
    /// The messages whose delivery was given up, or refused for good, while they may have
    /// been delivered, each told with [`AppEvent::DeliveryUnknown`]: a host must not take
    /// them as undelivered.
    pub unknown: Vec<String>,
}

/// An envelope, and where it goes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Sealed {
    envelope: pubky_dispatch_core::envelope::SealedEnvelope,
    apps_version: u64,
    origin: String,
    generation: u64,
}

/// `out/<msg_id>`: a message whose delivery is owed, or that was refused for good.
/// Sensitive: it holds the message and any invite code.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OutboxItem {
    origin: DeliveryOrigin,
    #[serde(with = "serde_b64")]
    to: [u8; 32],
    kind: String,
    msg_id: String,
    #[serde(with = "serde_b64_vec")]
    plaintext: Vec<u8>,
    notify: bool,
    invite_code: Option<String>,
    /// The reply grant is still to be settled: until the envelope goes, each try writes one if it
    /// is owed ([`App::write_owed_grant`]).
    grant_reply: bool,
    /// The envelope a request may have carried, which every retry sends again (Dispatch wire
    /// 7.4.3).
    sealed: Option<Sealed>,
    /// Refused for good: why, without content, and when, app clock. It is forgotten after
    /// the retention of sent messages.
    failed: Option<(String, u64)>,
    last_error: Option<String>,
    /// The tries that ended, weren't held from the start and lacked no service time, but for
    /// those that changed nothing else in this record ([`differs_in_tries_alone`]). A
    /// re-send counts its own from 0.
    tries: u64,
    queued_ms: u64,
    /// The first refusal of a delivery that may lift ([`UndeliverableReason`]), app clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    undeliverable_ms: Option<u64>,
    /// Why the last such answer refused it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    undeliverable_reason: Option<UndeliverableReason>,
    /// The last such answer counted, app clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    undeliverable_last_ms: Option<u64>,
    /// The such answers counted ([`UNDELIVERABLE_TRIES`]).
    undeliverable_tries: u32,
    /// A re-send, queued from `sent/`: the recipient accepted the message before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    resend_queued: bool,
    /// The last time a delivery may go, for a message whose envelope may already have been
    /// sent, one a restore put back, one [`App::queue_stored`] queued, or a re-send: past
    /// it, the recipient may have forgotten the processed pair of an earlier copy (Dispatch
    /// spec 11). Kept through retries, reloads and later backups without moving later,
    /// cleared only when an item with no earlier deadline is accepted in the try that first
    /// sent it with every earlier append a verified refusal (`401 stale_timestamp`, `409
    /// stale_key`, `409 identity_needed`), and otherwise carried into `sent/` so future
    /// re-sends stay bounded by it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replay_until_ms: Option<u64>,
    /// An envelope of it was committed to be sent, so a request carrying it may have
    /// reached the recipient's Dispatch, its answer lost. Committed together with a replay
    /// deadline right before the first transport call, and set from then on, for a give-up
    /// ([`OutboxItem::give_up_duty`]). Always written: a record without it is
    /// refused, never read as never sent.
    envelope_sent: bool,
    /// The recipient's servers gave no answer in the last try.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unreached: bool,
}

impl std::fmt::Debug for OutboxItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OutboxItem({}, {})", self.kind, self.msg_id)
    }
}

impl OutboxItem {
    pub(crate) fn msg_id(&self) -> &str {
        &self.msg_id
    }

    pub(crate) fn kind(&self) -> &str {
        &self.kind
    }

    /// The cached routing fields agree with the plaintext authenticated by this app
    /// (Dispatch wire 5.1). Body rules are not needed to retain an unregistered kind.
    pub(crate) fn is_own(
        &self,
        meta: &super::state::Meta,
        cert: &pubky_dispatch_core::records::AppCert,
    ) -> bool {
        self.signed_message(meta, cert).is_some()
            && self.sealed.as_ref().is_none_or(|sealed| {
                sealed
                    .envelope
                    .matches_plaintext(&self.plaintext)
                    .unwrap_or(false)
            })
    }

    fn signed_message(&self, meta: &super::state::Meta, cert: &AppCert) -> Option<Message> {
        own_message(&self.plaintext, &self.to, meta, cert)
            .filter(|message| message.kind == self.kind && message.msg_id == self.msg_id)
    }

    fn place(&self) -> Place {
        Place {
            resend: self.resend_queued,
            queued_ms: self.queued_ms,
            msg_id: self.msg_id.clone(),
        }
    }

    fn owed_delivery(&self, waits: bool) -> OutboxDelivery {
        OutboxDelivery {
            msg_id: self.msg_id.clone(),
            to: self.to,
            tries: self.tries,
            waits,
            unreached: self.unreached,
        }
    }

    /// Whether the delivery is owed, as it is until the message is refused for good: what a
    /// hold ([`App::hold_message`]) holds.
    pub(crate) fn delivery_pending(&self) -> bool {
        self.failed.is_none()
    }

    /// An attempted item always carries a replay deadline committed before its first
    /// transport append (Dispatch spec 11).
    pub(crate) fn has_valid_deadline(&self) -> bool {
        !self.envelope_sent || self.replay_until_ms.is_some()
    }

    /// Check this row alone. A lane compares the other copies when it takes the message.
    fn check_row(
        &self,
        msg_id: &str,
        meta: &super::state::Meta,
        cert: &AppCert,
    ) -> Result<(), AppError> {
        if msg_id != self.msg_id || !self.is_own(meta, cert) || !self.has_valid_deadline() {
            return Err(store_corrupt());
        }
        Ok(())
    }

    /// A retry may leave the stored row alone only when every other field agrees.
    fn same_except_tries(mut self, retry: &Self) -> bool {
        self.tries = retry.tries;
        self == *retry
    }

    /// Count an answer at `now` that keeps the delivery queued for a bounded time, for
    /// `reason`: the first starts the wait, a later one counts once [`UNDELIVERABLE_TRY_SPACING_MS`]
    /// passed since the last counted. A clock gone back starts the count over, and the wait goes
    /// on from the earliest time it showed. The reason is the last answer's.
    fn count_undeliverable(&mut self, now: u64, reason: UndeliverableReason) {
        self.undeliverable_reason = Some(reason);
        match (self.undeliverable_ms, self.undeliverable_last_ms) {
            (Some(since), last) if now >= since && last.is_none_or(|last| now >= last) => {
                let last = last.unwrap_or(since);
                if now.saturating_sub(last) >= UNDELIVERABLE_TRY_SPACING_MS {
                    self.undeliverable_last_ms = Some(now);
                    self.undeliverable_tries = self.undeliverable_tries.saturating_add(1);
                }
            }
            (since, _) => {
                self.undeliverable_ms = Some(since.map_or(now, |since| since.min(now)));
                self.undeliverable_last_ms = Some(now);
                self.undeliverable_tries = 1;
            }
        }
    }

    fn plaintext(&self) -> Result<MessagePlaintext, AppError> {
        MessagePlaintext::decode(&self.plaintext).map_err(|_| store_corrupt())
    }

    /// The duty event that tells the protocol this delivery is given up (Dispatch spec 11).
    /// Of a message accepted before, only the re-send ends. Another is told undelivered only
    /// when no request carrying it can have reached the recipient's Dispatch: this app
    /// committed no envelope of it to be sent (`envelope_sent` is false) and it carries no
    /// replay deadline (neither from an earlier send attempt, a restore putting it back, nor
    /// [`App::queue_stored`]). Else its delivery is unknown.
    pub(crate) fn give_up_duty(&self) -> Duty {
        let msg_id = self.msg_id.clone();
        if self.resend_queued {
            Duty::MessageUndelivered {
                msg_id,
                resend: true,
            }
        } else if self.envelope_sent || self.replay_until_ms.is_some() {
            Duty::DeliveryUnknown { msg_id }
        } else {
            Duty::MessageUndelivered {
                msg_id,
                resend: false,
            }
        }
    }

    /// The replay deadline a restore gives the item (Dispatch spec 11): the earliest of the
    /// one it carries and `baseline` plus [`SENT_RETENTION_MS`], where `baseline` is when
    /// the backup was taken, less the clock tolerance. A recipient keeps a processed pair
    /// 30 days and the tolerance from when it processed the message, which is at or after
    /// its first acceptance. A re-send carries the deadline from that acceptance, and a
    /// message whose envelope may already have been sent before the backup the one from that
    /// first possible send; one never tried before the backup has its first acceptance at or
    /// after the backup. So a copy delivered by the deadline is one the recipient drops. The
    /// deadline only ever comes earlier.
    pub(crate) fn replay_until(&mut self, baseline: u64) {
        let until = baseline.saturating_add(SENT_RETENTION_MS);
        self.replay_until_ms = Some(self.replay_until_ms.map_or(until, |own| own.min(until)));
    }

    /// Keep the earlier replay deadline of this copy of the message and of `other`, another
    /// copy of it: neither copy's deadline moves later (Dispatch spec 11).
    pub(crate) fn replay_no_later_than(&mut self, other: &Self) {
        self.replay_until_ms = [self.replay_until_ms, other.replay_until_ms]
            .into_iter()
            .flatten()
            .min();
    }

    /// What a backup that carries this record carries of the message.
    pub(crate) fn backup_copy(&self) -> BackupCopy {
        if !self.delivery_pending() {
            BackupCopy::Failed
        } else if self.resend_queued {
            BackupCopy::Resend
        } else {
            BackupCopy::FirstSend
        }
    }

    /// The duty event that tells the protocol its delivery ends when the item is dropped, if
    /// one is pending ([`OutboxItem::give_up_duty`]).
    pub(crate) fn drop_duty(&self) -> Option<Duty> {
        self.delivery_pending().then(|| self.give_up_duty())
    }

    /// The item's replay deadline, if set.
    #[cfg(test)]
    pub(crate) fn replay_until_ms(&self) -> Option<u64> {
        self.replay_until_ms
    }

    /// The invite code the item's tries present, if any.
    #[cfg(test)]
    pub(crate) fn invite_code(&self) -> Option<&str> {
        self.invite_code.as_deref()
    }

    /// End the reply grant the delivery owes without writing it
    /// ([`ReplyGrantOnRelease::Withheld`]); returns whether it was owed. A try only ever narrows
    /// what the item owes, so nothing brings the grant back for this delivery.
    pub(crate) fn withhold_reply_grant(&mut self) -> bool {
        std::mem::take(&mut self.grant_reply)
    }

    /// Whether the delivery notifies the recipient, and whether it owes a reply grant
    /// entry.
    #[cfg(test)]
    pub(crate) fn notify_and_grant_reply(&self) -> (bool, bool) {
        (self.notify, self.grant_reply)
    }

    /// The bytes the item takes in the store.
    fn stored_bytes(&self) -> u64 {
        super::state::encode(self).map_or(u64::MAX, |bytes| {
            u64::try_from(bytes.len()).unwrap_or(u64::MAX)
        })
    }
}

/// The most bytes of outbox records a backup carries, so the restore's one commit fits the
/// store's batch size beside the app's own state: 8 MiB.
pub const MAX_CARRIED_OUTBOX_BYTES: u64 = 8 * 1024 * 1024;

/// The outbox a backup carries (Dispatch spec 11, 12.4).
#[derive(Clone, Debug, Default)]
pub(crate) struct CarriedOutbox {
    /// The records, oldest queued first.
    pub(crate) items: Vec<OutboxItem>,
    /// The messages left out past [`MAX_CARRIED_OUTBOX_BYTES`], and whether each is a
    /// re-send of a message accepted before.
    pub(crate) left_out: Vec<(String, bool)>,
}

/// The queued messages a backup carries (Dispatch spec 11, 12.4): every record in the outbox,
/// as it stands, its signed plaintext and the envelope sealed for its last try included, so
/// a restore delivers each with the same `msg_id` and bytes; a message refused for good is
/// carried too, so the restored app still reports it failed until it is forgotten. Oldest
/// queued first, within [`MAX_CARRIED_OUTBOX_BYTES`]: the rest are named, so the restore
/// tells the protocol it won't deliver them. A message whose give-up the protocol hasn't
/// acknowledged isn't named: the backup carries that duty event, which a restore tells
/// again.
pub(crate) async fn carried_outbox(
    reader: &super::state::Reader,
) -> Result<CarriedOutbox, AppError> {
    let mut carried = CarriedOutbox::default();
    let mut given_up = std::collections::BTreeSet::new();
    for (_, bytes) in reader.scan_raw(key::DUTY_PREFIX).await? {
        if let Ok(kept) = super::state::decode::<super::events::KeptDuty>(&bytes)
            && let Some(msg_id) = kept.duty.given_up()
        {
            given_up.insert(msg_id.to_owned());
        }
    }
    let mut items: Vec<OutboxItem> = reader
        .scan::<OutboxItem>(OUT_PREFIX)
        .await?
        .into_iter()
        .map(|(_, item)| item)
        .collect();
    items.sort_by_key(|item| item.queued_ms);
    let mut bytes = 0u64;
    for item in items {
        let size = item.stored_bytes();
        match bytes.checked_add(size) {
            Some(total) if total <= MAX_CARRIED_OUTBOX_BYTES => {
                bytes = total;
                carried.items.push(item);
            }
            // One given up already is told again as that, not as left out.
            _ if given_up.contains(&item.msg_id) => {}
            _ => carried
                .left_out
                .push((item.msg_id.clone(), item.resend_queued)),
        }
    }
    Ok(carried)
}

/// `sent/<msg_id>`: a sent message, kept 30 days. Sensitive.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SentStored {
    origin: DeliveryOrigin,
    #[serde(with = "serde_b64")]
    to: [u8; 32],
    kind: String,
    msg_id: String,
    #[serde(with = "serde_b64_vec")]
    plaintext: Vec<u8>,
    /// The first acceptance, from which retention runs.
    first_ms: u64,
    /// The acceptances of re-sends.
    resent: Vec<u64>,
    /// The last time a re-send may go, carried from an outbox item whose acceptance here
    /// may be later than its first acceptance anywhere, such as one whose earlier send's
    /// answer was lost or unverified, one a restore put back, or one [`App::queue_stored`]
    /// queued ([`OutboxItem::replay_until`]): the retention of this copy doesn't bound its
    /// re-sends (Dispatch spec 11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replay_until_ms: Option<u64>,
}

impl SentStored {
    fn is_own(
        &self,
        meta: &super::state::Meta,
        cert: &pubky_dispatch_core::records::AppCert,
    ) -> bool {
        own_message(&self.plaintext, &self.to, meta, cert)
            .is_some_and(|message| message.kind == self.kind && message.msg_id == self.msg_id)
    }

    /// What the app tells of a kept message.
    fn into_message(mut self) -> Result<SentMessage, AppError> {
        self.resent.sort_unstable();
        Ok(SentMessage {
            to: self.to,
            kind: self.kind,
            msg_id: self.msg_id,
            plaintext: MessagePlaintext::decode(&self.plaintext).map_err(|_| store_corrupt())?,
            accepted_at_ms: self.first_ms,
            resent_at_ms: self.resent,
        })
    }
}

impl std::fmt::Debug for SentStored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SentStored({}, {})", self.kind, self.msg_id)
    }
}

#[cfg(test)]
impl App {
    /// The outbox record of `msg_id`.
    pub(crate) async fn outbox_record(&self, msg_id: &str) -> Option<OutboxItem> {
        self.reader().get(&out_key(msg_id)).await.ok().flatten()
    }

    /// The replay deadline stored on the `sent/` record of `msg_id`, if any.
    pub(crate) async fn sent_replay_until_ms(&self, msg_id: &str) -> Option<u64> {
        self.reader()
            .get::<SentStored>(&sent_key(msg_id))
            .await
            .ok()
            .flatten()
            .and_then(|sent| sent.replay_until_ms)
    }
}

/// Put a queued message in the outbox, in `tx`.
pub(crate) fn put_outbox_item(
    tx: &mut super::state::Tx,
    item: &OutboxItem,
) -> Result<(), AppError> {
    tx.put(&out_key(&item.msg_id), item)
}

/// Read this app's authenticated common message fields without requiring the original
/// protocol to remain registered (Dispatch wire 5.1).
fn own_message(
    bytes: &[u8],
    to: &[u8; 32],
    meta: &super::state::Meta,
    cert: &pubky_dispatch_core::records::AppCert,
) -> Option<Message> {
    let plaintext = MessagePlaintext::decode(bytes).ok()?;
    if plaintext.sender_app_id() != meta.app_id
        || plaintext.verify_signature(&cert.signing_key(), to).is_err()
    {
        return None;
    }
    // Only the common fields are read from these already-authenticated bytes.
    let message = super::protocols::kept_message(plaintext.json())?;
    (message.to == *to
        && message.from.identity == meta.identity
        && message.from.app_id == meta.app_id)
        .then_some(message)
}

fn store_corrupt() -> AppError {
    AppError::Store(crate::error::StoreError::Corrupt)
}

fn replay_deadline(since_ms: u64) -> u64 {
    since_ms
        .saturating_sub(CLOCK_TOLERANCE_MS)
        .saturating_add(SENT_RETENTION_MS)
}

/// The immutable parts shared by every retained copy of one outgoing message.
#[derive(PartialEq, Eq)]
struct DeliveryCopy {
    to: [u8; 32],
    kind: String,
    plaintext: Vec<u8>,
    origin: DeliveryOrigin,
}

impl DeliveryCopy {
    fn of(item: &OutboxItem) -> Self {
        Self {
            to: item.to,
            kind: item.kind.clone(),
            plaintext: item.plaintext.clone(),
            origin: item.origin,
        }
    }

    fn remember(self, msg_id: String, copies: &mut BTreeMap<String, Self>) -> Result<(), AppError> {
        match copies.entry(msg_id) {
            std::collections::btree_map::Entry::Occupied(entry) if entry.get() != &self => {
                Err(store_corrupt())
            }
            std::collections::btree_map::Entry::Occupied(_) => Ok(()),
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(self);
                Ok(())
            }
        }
    }
}

/// Authenticate a queued copy, `item` under `msg_id`, and require it to agree with those
/// in `copies`.
fn check_queued_copy(
    msg_id: String,
    item: &OutboxItem,
    meta: &super::state::Meta,
    cert: &pubky_dispatch_core::records::AppCert,
    copies: &mut BTreeMap<String, DeliveryCopy>,
) -> Result<(), AppError> {
    item.check_row(&msg_id, meta, cert)?;
    DeliveryCopy::of(item).remember(msg_id, copies)
}

/// [`check_queued_copy`], for a sent copy.
fn check_sent_copy(
    msg_id: String,
    sent: &SentStored,
    meta: &super::state::Meta,
    cert: &pubky_dispatch_core::records::AppCert,
    copies: &mut BTreeMap<String, DeliveryCopy>,
) -> Result<(), AppError> {
    if msg_id != sent.msg_id || !sent.is_own(meta, cert) {
        return Err(store_corrupt());
    }
    DeliveryCopy {
        to: sent.to,
        kind: sent.kind.clone(),
        plaintext: sent.plaintext.clone(),
        origin: sent.origin,
    }
    .remember(msg_id, copies)
}

/// The checked copies of every message in the outbox or queued by a kept batch, without
/// their sent copies.
async fn queued_copies(
    reader: &super::state::Reader,
    meta: &super::state::Meta,
    cert: &pubky_dispatch_core::records::AppCert,
) -> Result<BTreeMap<String, DeliveryCopy>, AppError> {
    let mut copies = BTreeMap::new();
    for (msg_id, item) in reader.scan::<OutboxItem>(OUT_PREFIX).await? {
        check_queued_copy(msg_id, &item, meta, cert, &mut copies)?;
    }
    for item in super::batch::kept_queued(reader).await? {
        check_queued_copy(item.msg_id.clone(), &item, meta, cert, &mut copies)?;
    }
    Ok(copies)
}

/// Authenticate every retained copy and require overlapping copies to agree. Its cost grows
/// with every message sent in the last 30 days, so only a load, a backup and what needs
/// every message do this; other calls check the messages they are about
/// ([`copies_of`], [`check_queued`]).
async fn retained_copies(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
) -> Result<BTreeMap<String, DeliveryCopy>, AppError> {
    let mut copies = queued_copies(reader, meta, cert).await?;
    for (msg_id, sent) in reader.scan::<SentStored>(SENT_PREFIX).await? {
        check_sent_copy(msg_id, &sent, meta, cert, &mut copies)?;
    }
    Ok(copies)
}

pub(crate) async fn validate_outbox(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
) -> Result<(), AppError> {
    retained_copies(reader, meta, cert).await.map(|_| ())
}

/// Authenticate every retained copy of the messages `msg_ids`, looked up by ID, and
/// require those of one message to agree before use. `kept` is what the kept batches
/// queue ([`super::batch::kept_queued`]).
async fn copies_of(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
    msg_ids: &BTreeSet<&str>,
    kept: &[OutboxItem],
) -> Result<BTreeMap<String, DeliveryCopy>, AppError> {
    let mut copies = BTreeMap::new();
    for msg_id in msg_ids {
        if let Some(item) = reader.get::<OutboxItem>(&out_key(msg_id)).await? {
            check_queued_copy((*msg_id).to_owned(), &item, meta, cert, &mut copies)?;
        }
        if let Some(sent) = reader.get::<SentStored>(&sent_key(msg_id)).await? {
            check_sent_copy((*msg_id).to_owned(), &sent, meta, cert, &mut copies)?;
        }
    }
    for item in kept {
        if msg_ids.contains(item.msg_id.as_str()) {
            check_queued_copy(item.msg_id.clone(), item, meta, cert, &mut copies)?;
        }
    }
    Ok(copies)
}

/// [`copies_of`] the messages all kept batches queue, `kept`, for the check alone.
pub(super) async fn check_kept(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
    kept: &[OutboxItem],
) -> Result<(), AppError> {
    let msg_ids = kept.iter().map(|item| item.msg_id.as_str()).collect();
    copies_of(reader, meta, cert, &msg_ids, kept)
        .await
        .map(|_| ())
}

/// Check every message in the outbox or queued by a kept batch, its sent copy
/// included, for a call about all the app still has to send.
async fn check_queued(reader: &Reader, meta: &Meta, cert: &AppCert) -> Result<(), AppError> {
    let copies = queued_copies(reader, meta, cert).await?;
    check_sent_copies(reader, meta, cert, copies).await
}

/// Check the sent copy of each message of `copies` against them.
async fn check_sent_copies(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
    mut copies: BTreeMap<String, DeliveryCopy>,
) -> Result<(), AppError> {
    for msg_id in copies.keys().cloned().collect::<Vec<_>>() {
        if let Some(sent) = reader.get::<SentStored>(&sent_key(&msg_id)).await? {
            check_sent_copy(msg_id, &sent, meta, cert, &mut copies)?;
        }
    }
    Ok(())
}

impl App {
    /// Queued and sent copies may still need their original protocol on a resend (Dispatch spec 11).
    pub(super) async fn has_retained_messages_for(&self, protocol: &str) -> Result<bool, AppError> {
        let copies = retained_copies(&self.reader(), &self.state.meta, &self.state.cert).await?;
        Ok(copies.values().any(|copy| {
            self.protocols
                .of_kind(&copy.kind)
                .is_some_and(|owner| owner.name == protocol)
        }))
    }
}

/// The exact condition under which settlement can materialize a retained queued intent.
pub(crate) async fn kept_message_owed(
    reader: &Reader,
    msg_id: &str,
    now: u64,
) -> Result<bool, AppError> {
    Ok(!reader.exists(&out_key(msg_id)).await?
        && !reader.exists(&sent_key(msg_id)).await?
        && !given_up(reader, msg_id, now).await?)
}

async fn read_outbox(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
    msg_id: &str,
) -> Result<Option<OutboxItem>, AppError> {
    Ok(read_message(reader, meta, cert, msg_id).await?.0)
}

/// The outbox record and the sent copy of `msg_id`, each read once, and both checked with
/// what the kept batches queue ([`read_copies`]).
async fn read_message(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
    msg_id: &str,
) -> Result<(Option<OutboxItem>, Option<SentStored>), AppError> {
    let kept = super::batch::kept_queued(reader).await?;
    read_copies(reader, meta, cert, msg_id, &kept).await
}

/// The outbox record of `msg_id`, checked against its sent copy and those among `kept`,
/// what the kept batches queue. A turn of a lane goes without them: they were checked when
/// the message was queued, and are again before a kept batch is used
/// ([`super::batch::read_kept_batches`]).
async fn read_row(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
    msg_id: &str,
    kept: &[OutboxItem],
) -> Result<Option<OutboxItem>, AppError> {
    Ok(read_copies(reader, meta, cert, msg_id, kept).await?.0)
}

/// The outbox record and the sent copy of `msg_id`, authenticated and required to agree
/// with each other and with those among `kept`.
async fn read_copies(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
    msg_id: &str,
    kept: &[OutboxItem],
) -> Result<(Option<OutboxItem>, Option<SentStored>), AppError> {
    let item = reader.get::<OutboxItem>(&out_key(msg_id)).await?;
    let mut copies = BTreeMap::new();
    if let Some(item) = &item {
        check_queued_copy(msg_id.to_owned(), item, meta, cert, &mut copies)?;
    }
    let sent = reader.get::<SentStored>(&sent_key(msg_id)).await?;
    if let Some(sent) = &sent {
        check_sent_copy(msg_id.to_owned(), sent, meta, cert, &mut copies)?;
    }
    for kept in kept.iter().filter(|kept| kept.msg_id == msg_id) {
        check_queued_copy(msg_id.to_owned(), kept, meta, cert, &mut copies)?;
    }
    Ok((item, sent))
}

async fn read_sent(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
    msg_id: &str,
) -> Result<Option<SentStored>, AppError> {
    Ok(read_message(reader, meta, cert, msg_id).await?.1)
}

/// [`read_message`], for the check alone.
async fn check_message(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
    msg_id: &str,
) -> Result<(), AppError> {
    read_message(reader, meta, cert, msg_id).await.map(drop)
}

/// Give a new outbox record what the copies the app already retains of its message
/// say (`copies`, and `kept`, those of kept batches): its origin, and a reply grant
/// withheld on a kept batch's copy ([`ReplyGrantOnRelease::Withheld`]), which stays
/// withheld whichever path queues the message next.
fn inherit_retained(
    meta: &Meta,
    cert: &AppCert,
    item: &mut OutboxItem,
    copies: &mut BTreeMap<String, DeliveryCopy>,
    kept: &[OutboxItem],
) -> Result<(), AppError> {
    if !item.is_own(meta, cert) {
        return Err(Refusal::Usage("a message this app did not sign".into()).into());
    }
    if let Some(retained) = copies.get(&item.msg_id) {
        item.origin = retained.origin;
    }
    // Only ever narrowed: a copy that owes no grant never gains one here.
    item.grant_reply &= kept
        .iter()
        .filter(|kept| kept.msg_id == item.msg_id)
        .all(|kept| kept.grant_reply);
    DeliveryCopy::of(item).remember(item.msg_id.clone(), copies)
}

/// Build validated outbox items for `messages`, inheriting retained origin and withheld reply
/// grants from existing outbox, sent, and kept-batch copies.
pub(crate) async fn build_outbox_items(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
    clock: &dyn Clock,
    messages: &[SignedMessage],
) -> Result<Vec<OutboxItem>, AppError> {
    if messages.is_empty() {
        return Ok(Vec::new());
    }
    let kept = super::batch::kept_queued(reader).await?;
    let msg_ids = messages.iter().map(SignedMessage::msg_id).collect();
    let mut copies = copies_of(reader, meta, cert, &msg_ids, &kept).await?;
    let mut items = Vec::new();
    for message in messages {
        let mut item = build_outbox_item(meta.app_id, clock.now_ms(), message)?;
        inherit_retained(meta, cert, &mut item, &mut copies, &kept)?;
        items.push(item);
    }
    Ok(items)
}

/// Whether `kind` is a kind of the protocol `protocol`, or of no registered protocol,
/// as a message a restore with another set of protocols brings back: any protocol may
/// then act on it, so its hold can still be released.
fn owns_kind(protocols: &ProtocolSet, protocol: &str, kind: &str) -> bool {
    protocols
        .of_kind(kind)
        .is_none_or(|owner| owner.name == protocol)
}

/// Withhold, in `tx`, the reply grant the delivery of `msg_id` owes: of the queued copy, and
/// of the one a kept batch puts in the outbox once it settles. Whichever the delivery is
/// tried from carries the choice.
async fn withhold_queued_reply_grant(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
    msg_id: &str,
    tx: &mut Tx,
) -> Result<(), AppError> {
    if let Some(mut item) = read_outbox(reader, meta, cert, msg_id).await?
        && item.withhold_reply_grant()
    {
        tx.put(&out_key(msg_id), &item)?;
    }
    withhold_kept_reply_grant(reader, meta, cert, msg_id, tx).await
}

/// The kind of the message `msg_id` when the app owes its delivery, checked to be a
/// message of the protocol `protocol`: what the per-message calls act on.
async fn read_owned_owed(
    reader: &Reader,
    protocols: &ProtocolSet,
    meta: &Meta,
    cert: &AppCert,
    clock: &dyn Clock,
    protocol: &str,
    msg_id: &str,
) -> Result<Option<String>, AppError> {
    if !protocols.contains(protocol) {
        return Err(Refusal::Usage(format!("no protocol `{protocol}` is registered")).into());
    }
    let kept = super::batch::kept_queued(reader).await?;
    copies_of(reader, meta, cert, &BTreeSet::from([msg_id]), &kept).await?;
    let kind = owed_kind(reader, msg_id, clock.now_ms(), &kept).await?;
    match kind {
        Some(kind) if !owns_kind(protocols, protocol, &kind) => Err(Refusal::Usage(format!(
            "`{msg_id}` is a message of no kind of `{protocol}`"
        ))
        .into()),
        kind => Ok(kind),
    }
}

/// The outbox item of a signed message, its delivery owed.
pub(crate) fn build_outbox_item(
    app_id: [u8; 16],
    now: u64,
    message: &SignedMessage,
) -> Result<OutboxItem, AppError> {
    if message.plaintext.sender_app_id() != app_id {
        return Err(Refusal::Usage("a message this app didn't sign".into()).into());
    }
    Ok(OutboxItem {
        origin: DeliveryOrigin::Original,
        to: message.to,
        kind: message.kind.clone(),
        msg_id: message.msg_id.clone(),
        plaintext: message.plaintext.encode(),
        notify: message.notify,
        invite_code: message.invite_code.clone(),
        grant_reply: message.grant_reply,
        sealed: None,
        failed: None,
        last_error: None,
        tries: 0,
        queued_ms: now,
        undeliverable_ms: None,
        undeliverable_reason: None,
        undeliverable_last_ms: None,
        undeliverable_tries: 0,
        resend_queued: false,
        replay_until_ms: None,
        envelope_sent: false,
        unreached: false,
    })
}

/// The outbox item of a message `protocol` just signed, which may still go for the first
/// time ([`App::queue_signed_with`]).
#[allow(clippy::too_many_arguments)]
async fn build_fresh_item(
    reader: &Reader,
    protocols: &ProtocolSet,
    meta: &Meta,
    cert: &AppCert,
    clock: &dyn Clock,
    kept_window_now: impl FnOnce() -> u64,
    protocol: &str,
    message: &SignedMessage,
) -> Result<OutboxItem, AppError> {
    if protocols
        .of_kind(message.kind())
        .is_none_or(|owner| owner.name != protocol)
    {
        return Err(Refusal::Usage("the protocol does not own this message kind".into()).into());
    }
    if message.signing_cert != cert.hash() {
        return Err(Refusal::Usage("the signing certificate is no longer current".into()).into());
    }
    let item = build_outbox_item(meta.app_id, clock.now_ms(), message)?;
    let signed = item
        .signed_message(meta, cert)
        .ok_or_else(|| Refusal::Usage("a message this app did not sign".into()))?;
    let until_ms = replay_deadline(signed.created_at_ms);
    if given_up(reader, &item.msg_id, clock.now_ms()).await? {
        return Err(Refusal::WontDeliver(WontDeliver::GivenUp).into());
    }
    if kept_window_now() > until_ms {
        return Err(Refusal::WontDeliver(WontDeliver::PastReplayWindow { until_ms }).into());
    }
    Ok(item)
}

/// Test-only helper exposing [`build_stored_item`] to sibling unit tests without widening
/// non-test visibility.
#[cfg(test)]
pub(super) fn build_stored_item_for_test(
    protocols: &ProtocolSet,
    meta: &Meta,
    cert: &AppCert,
    now: u64,
    plaintext: &MessagePlaintext,
    notify: bool,
) -> Result<OutboxItem, AppError> {
    build_stored_item(protocols, meta, cert, now, plaintext, notify)
}

/// The outbox item of a message this app signed, read from its signed plaintext
/// ([`App::queue_stored`]).
fn build_stored_item(
    protocols: &ProtocolSet,
    meta: &Meta,
    cert: &AppCert,
    now: u64,
    plaintext: &MessagePlaintext,
    notify: bool,
) -> Result<OutboxItem, AppError> {
    let not_ours = || AppError::from(Refusal::Usage("a message this app didn't sign".into()));
    let me = meta.identity;
    let app_id = meta.app_id;
    if plaintext.sender_app_id() != app_id {
        return Err(not_ours());
    }
    let message = super::protocols::kept_message(plaintext.json())
        .ok_or_else(|| Refusal::Usage("a stored plaintext without valid message fields".into()))?;
    if message.from.identity != me || message.from.app_id != app_id {
        return Err(not_ours());
    }
    // Dispatch wire 5.1 check 4, as the recipient makes it: the key the certificate names,
    // over the recipient identity and the JSON bytes.
    plaintext
        .verify_signature(&cert.signing_key(), &message.to)
        .map_err(|_| not_ours())?;
    let deadline = replay_deadline(message.created_at_ms);
    Ok(OutboxItem {
        origin: DeliveryOrigin::Reconstructed,
        to: message.to,
        grant_reply: message.to != me && protocols.adds_reply(&message, plaintext),
        kind: message.kind,
        msg_id: message.msg_id,
        plaintext: plaintext.encode(),
        notify,
        invite_code: None,
        sealed: None,
        failed: None,
        last_error: None,
        tries: 0,
        queued_ms: now,
        undeliverable_ms: None,
        undeliverable_reason: None,
        undeliverable_last_ms: None,
        undeliverable_tries: 0,
        resend_queued: false,
        replay_until_ms: Some(deadline),
        envelope_sent: false,
        unreached: false,
    })
}

/// Whether the outbox holds the message `msg_id`, or the app keeps it as sent.
pub(crate) async fn knows_message(reader: &Reader, msg_id: &str) -> Result<bool, AppError> {
    Ok(reader.exists(&out_key(msg_id)).await? || reader.exists(&sent_key(msg_id)).await?)
}

/// Build an outbox item to re-send a previously accepted message, keeping its tighter replay
/// deadline (30 days from first acceptance and any existing deadline).
fn resend_outbox_item(sent: &SentStored, now: u64) -> OutboxItem {
    OutboxItem {
        origin: sent.origin,
        to: sent.to,
        kind: sent.kind.clone(),
        msg_id: sent.msg_id.clone(),
        plaintext: sent.plaintext.clone(),
        notify: false,
        invite_code: None,
        grant_reply: false,
        sealed: None,
        failed: None,
        last_error: None,
        tries: 0,
        queued_ms: now,
        undeliverable_ms: None,
        undeliverable_reason: None,
        undeliverable_last_ms: None,
        undeliverable_tries: 0,
        resend_queued: true,
        // Only while the recipient keeps the processed pair: 30 days from the first
        // acceptance, and by the deadline the message came with (Dispatch spec 11).
        replay_until_ms: [
            sent.replay_until_ms,
            Some(sent.first_ms.saturating_add(SENT_RETENTION_MS)),
        ]
        .into_iter()
        .flatten()
        .min(),
        envelope_sent: false,
        unreached: false,
    }
}

/// Refuse a kept message that isn't this app's own of `msg_id`.
fn check_sent(
    meta: &Meta,
    cert: &AppCert,
    msg_id: &str,
    sent: &SentStored,
) -> Result<(), AppError> {
    if msg_id != sent.msg_id || !sent.is_own(meta, cert) {
        return Err(store_corrupt());
    }
    Ok(())
}

/// Read sent messages to `pubky` accepted within `[from_ms, until_ms]`.
async fn read_sent_to(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
    pubky: &[u8; 32],
    from_ms: u64,
    until_ms: u64,
) -> Result<Vec<SentMessage>, AppError> {
    let mut out = Vec::new();
    for (msg_id, sent) in reader.scan::<SentStored>(SENT_PREFIX).await? {
        check_sent(meta, cert, &msg_id, &sent)?;
        let within = std::iter::once(sent.first_ms)
            .chain(sent.resent.iter().copied())
            .any(|at| at >= from_ms && at <= until_ms);
        if sent.to == *pubky && within {
            out.push(sent.into_message()?);
        }
    }
    Ok(out)
}

/// Whether the flushes leave `item` out for now while its refusal rest window runs.
fn item_rests(
    lanes: &Lanes,
    item: &OutboxItem,
    verified_service_ms: u64,
    now: impl Fn() -> u64,
) -> bool {
    let at = now();
    lanes.is_refusal_resting(&item.msg_id, item.undeliverable_ms, at, || {
        is_too_old(item, || now().max(verified_service_ms), &now)
    })
}

/// Note that `item` is to be sent unless it was refused for good or rests. One whose time
/// is over goes first, so nothing its recipient answers to another keeps it from its end.
fn note_owed(
    lanes: &mut Lanes,
    item: &OutboxItem,
    verified_service_ms: u64,
    now: impl Fn() -> u64,
) {
    if !item.delivery_pending() || item_rests(lanes, item, verified_service_ms, &now) {
        return;
    }
    if is_too_old(item, || now().max(verified_service_ms), &now) {
        lanes.send_now(item.to, &item.msg_id, item.unreached, false);
    } else {
        lanes.message_due(item.to, item.place(), item.unreached);
    }
}

/// Whether the row of `item` holds it already but for the number of its tries. A try that
/// finds the recipient still out of reach then writes nothing and isn't counted: there
/// may be many of both.
async fn differs_in_tries_alone(reader: &Reader, item: &OutboxItem) -> Result<bool, AppError> {
    let row: Option<OutboxItem> = reader.get(&out_key(&item.msg_id)).await?;
    Ok(row.is_some_and(|stored| stored.same_except_tries(item)))
}

/// Stage recording the inbox acceptance of `item` at `at` into `tx`: remove its outbox row,
/// end delivery holds and retained batch copies, and create or update `sent/<msg_id>`.
async fn stage_accept_sent(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
    item: &OutboxItem,
    at: u64,
    tx: &mut Tx,
) -> Result<(), AppError> {
    tx.delete(&out_key(&item.msg_id))?;
    // No retained producer can recreate this completed delivery after retention.
    end_delivery(reader, meta, cert, &item.msg_id, tx).await?;
    let sent = match read_sent(reader, meta, cert, &item.msg_id).await? {
        Some(mut sent) => {
            if at != sent.first_ms && !sent.resent.contains(&at) {
                sent.resent.push(at);
            }
            sent.replay_until_ms = [sent.replay_until_ms, item.replay_until_ms]
                .into_iter()
                .flatten()
                .min();
            sent
        }
        None => {
            tx.put(&sent_time_key(at, &item.msg_id), &())?;
            SentStored {
                origin: item.origin,
                to: item.to,
                kind: item.kind.clone(),
                msg_id: item.msg_id.clone(),
                plaintext: item.plaintext.clone(),
                first_ms: at,
                resent: Vec::new(),
                replay_until_ms: item.replay_until_ms,
            }
        }
    };
    tx.put(&sent_key(&item.msg_id), &sent)
}

/// Stage pruning sent messages older than `SENT_RETENTION_MS` and expired give-up marks whose
/// stored copies are both gone.
async fn stage_prune_sent(reader: &Reader, clock: &dyn Clock, tx: &mut Tx) -> Result<(), AppError> {
    let cutoff = clock.now_ms().saturating_sub(SENT_RETENTION_MS);
    for (at, msg_id) in reader.scan_until(SENT_TIME_PREFIX, cutoff).await? {
        tx.delete(&sent_key(&msg_id))?;
        tx.delete(&sent_time_key(at, &msg_id))?;
    }
    let now = clock.now_ms();
    for (msg_id, until) in reader.scan::<u64>(GIVEN_UP_PREFIX).await? {
        // A retained item may still await its turn in a bounded flush. Keep its mark
        // until neither stored copy can produce a re-send, even if this commit removes
        // the sent copy: the next prune can remove the mark.
        if until < now
            && !reader.exists(&out_key(&msg_id)).await?
            && !reader.exists(&sent_key(&msg_id)).await?
        {
            tx.delete(&given_up_key(&msg_id))?;
        }
    }
    Ok(())
}

/// Read the three store-backed delivery holds for `item`.
async fn read_delivery_holds(
    reader: &Reader,
    item: &OutboxItem,
) -> Result<DeliveryHolds, AppError> {
    Ok(DeliveryHolds {
        message: reader.exists(&message_hold_key(&item.msg_id)).await?,
        restore: reader.exists(&restore_hold_key(&item.msg_id)).await?,
        counterparty: reader.exists(&hold_key(&item.to)).await?,
    })
}

/// Outcome of checking whether a queued message is ready to be scheduled for immediate delivery.
enum MessageSendPlan {
    /// Not owed in the outbox or currently held by a host/restore/counterparty hold.
    Skip,
    /// Past its replay or undeliverable bound: caller must give it up now.
    GiveUp(Box<OutboxItem>),
    /// Scheduled onto `Lanes` for its recipient identity.
    Send([u8; 32]),
}

/// Inspect `msg_id` in the outbox, check expiry and host/restore/counterparty holds, and queue
/// it onto `lanes` when ready.
#[allow(clippy::too_many_arguments)]
async fn plan_message_send(
    reader: &Reader,
    lanes: &mut Lanes,
    meta: &Meta,
    cert: &AppCert,
    msg_id: &str,
    at_once: bool,
    kept_window_now: impl FnOnce() -> u64,
    now: impl FnOnce() -> u64,
) -> Result<MessageSendPlan, AppError> {
    let item = read_row(reader, meta, cert, msg_id, &[]).await?;
    let Some(item) = item.filter(OutboxItem::delivery_pending) else {
        return Ok(MessageSendPlan::Skip);
    };
    if is_too_old(&item, kept_window_now, now) {
        return Ok(MessageSendPlan::GiveUp(Box::new(item)));
    }
    // What holds it here is the host's. Its protocol is asked in the turn that would send it
    // (`App::delivery_waits`), as it may wait only for what that turn brings.
    if read_delivery_holds(reader, &item).await?.any() {
        return Ok(MessageSendPlan::Skip);
    }
    lanes.asked_to_send();
    lanes.send_now(item.to, msg_id, item.unreached, at_once);
    Ok(MessageSendPlan::Send(item.to))
}

/// Stage re-queueing `msg_id` from its sent copy into `tx`, returning `false` when its
/// delivery was previously given up (Dispatch spec 11). One still in the outbox leaves `tx`
/// untouched and returns `true`.
async fn stage_prepare_resend(
    reader: &Reader,
    msg_id: &str,
    clock: &dyn Clock,
    tx: &mut Tx,
) -> Result<bool, AppError> {
    if given_up(reader, msg_id, clock.now_ms()).await? {
        return Ok(false);
    }
    if !reader.exists(&out_key(msg_id)).await? {
        let sent: SentStored = reader.get(&sent_key(msg_id)).await?.ok_or_else(|| {
            AppError::Refused(Refusal::Usage("no sent message with this msg_id".into()))
        })?;
        let item = resend_outbox_item(&sent, clock.now_ms());
        tx.put(&out_key(&item.msg_id), &item)?;
    }
    Ok(true)
}

/// Validate `msg_id`, stage its re-send into a single transaction, and commit through `writer`
/// when changes are staged. Returns [`WontDeliver::GivenUp`] without committing if delivery was
/// already given up.
pub(super) async fn commit_prepare_resend(
    meta: &Meta,
    cert: &AppCert,
    clock: &dyn Clock,
    msg_id: &str,
    writer: &mut CommitWriter<'_>,
) -> Result<(), AppError> {
    let reader = writer.reader();
    check_message(&reader, meta, cert, msg_id).await?;
    let mut tx = writer.tx();
    if !stage_prepare_resend(&reader, msg_id, clock, &mut tx).await? {
        return Err(AppError::Refused(Refusal::WontDeliver(
            WontDeliver::GivenUp,
        )));
    }
    if writer.has_commit_work(&tx) {
        writer.commit(tx).await?;
    }
    Ok(())
}

/// Re-queue resting messages previously refused by `peer` after `peer` accepted another
/// message, and clear `peer`'s refusal rest marks.
async fn requeue_refused_by_peer(
    reader: &Reader,
    lanes: &mut Lanes,
    meta: &Meta,
    cert: &AppCert,
    verified_service_ms: u64,
    peer: &[u8; 32],
    now: impl Fn() -> u64,
) -> Result<(), AppError> {
    let msg_ids = lanes.refused_for_peer(peer);
    for msg_id in msg_ids {
        let item = read_row(reader, meta, cert, &msg_id, &[]).await?;
        if let Some(item) = item.filter(|item| {
            item.delivery_pending() && item_rests(lanes, item, verified_service_ms, &now)
        }) {
            lanes.message_due(item.to, item.place(), item.unreached);
        }
    }
    lanes.retry_refused_by(peer);
    Ok(())
}

/// Finalize in-memory `trying` and `item` fields once the recipient's inbox accepts `item`.
fn finalize_accepted_item(trying: &mut Trying, item: &mut OutboxItem) {
    // Every earlier append of this try was refused by a verified answer (such as `401
    // stale_timestamp`, `409 stale_key`, or `409 identity_needed`), and this store holds no
    // earlier send or deadline of the message. So `accept` keeps none in `sent/`, and later
    // re-sends run for `SENT_RETENTION_MS` from `accepted_at` (Dispatch spec 11).
    if !trying.by_deadline() {
        item.replay_until_ms = None;
    }
    trying.unreached = false;
}

/// Validate the fixed-policy record targets requested by `owner` before `judge_append` reads
/// them from the own Dispatch.
fn validate_append_targets(
    owner: &super::protocols::Registered,
    protocols: &ProtocolSet,
    cert: &AppCert,
    targets: &[super::RecordTarget],
) -> bool {
    let members = owner.protocol.collections();
    targets.len() <= MAX_APPEND_RECORDS
        && !targets.iter().enumerate().any(|(i, target)| {
            let collection = &target.collection;
            targets[..i].contains(target)
                || collection.family != super::PolicyFamily::Fixed
                || !cert.holds_scope(&collection.policy.read_scope)
                || protocols
                    .foreign_owner(
                        &owner.name,
                        Some(&collection.name),
                        &collection.policy.read_scope,
                    )
                    .is_some()
                || !members
                    .iter()
                    .any(|m| m.name == collection.name && m.admits(&collection.policy))
        })
}

/// Schedule a reread of `to`'s `identity.json` once per lane when its Dispatch answer puts the
/// address or hosting in doubt.
async fn plan_reread(
    reader: &Reader,
    read_count: u64,
    lane_reread: bool,
    trying: &mut Trying,
    to: &[u8; 32],
    why: String,
    gone: bool,
) -> Result<Tried, AppError> {
    let held = identity::held_copy(reader, to).await?;
    let Some((held, _)) = held.filter(|_| !lane_reread) else {
        return Ok(Tried::Queued(why));
    };
    trying.set_reread(if gone {
        Reread::NotHosted(HostingRefusal {
            document: held.hash(),
            authority: trying.authority(),
            reads: read_count,
            why,
        })
    } else {
        Reread::Address(held.inbox().clone(), held.generation(), why)
    });
    Ok(Tried::GivesBack)
}

/// Classify a failed delivery attempt (invite-code drop on 403, own-Dispatch silence,
/// unreached tracking, lost-answer replay enforcement, and bounded identity rereads).
#[allow(clippy::too_many_arguments)]
async fn handle_try_failure(
    reader: &Reader,
    lanes: &mut Lanes,
    peer_requests: &mut PeerRequests,
    own_identity: [u8; 32],
    lane_reread: bool,
    trying: &mut Trying,
    item: &mut OutboxItem,
    error: AppError,
    now: impl FnOnce() -> u64,
) -> Result<Tried, AppError> {
    let own = item.to == own_identity;
    if code_refused(!own && item.invite_code.is_some(), &error) {
        item.invite_code = None;
    }
    if own {
        lanes.note_own_silent(&error);
    }
    trying.unreached |= no_answer(&error);
    let unverified = is_unverified(&error);
    let (why, gone) = match queued_or(error)? {
        // The app tracks its own document separately. A refusal alone never counts.
        Tried::UnconfirmedNotHosted(why) if !own => (why, true),
        Tried::Queued(why) if !own && unverified => (why, false),
        tried => return Ok(tried),
    };
    if unverified && item.envelope_sent {
        trying.answer_lost();
    }
    if !peer_requests.may_reread(&item.to, now()) {
        return Ok(Tried::Queued(why));
    }
    plan_reread(
        reader,
        peer_requests.read_count(),
        lane_reread,
        trying,
        &item.to,
        why,
        gone,
    )
    .await
}

impl App {
    // ---------------------------------------------------------------------------------
    // Queueing

    /// Sign `message` once, record it in the outbox, then try its delivery once
    /// (module docs). Returns the `msg_id` and where the message is.
    ///
    /// The try is that of [`App::flush_message`]: the call holds the app until it ended.
    /// [`App::queue`] with [`App::flush_message_apart`] doesn't.
    ///
    /// # Errors
    ///
    /// [`Refusal::Stopped`] or [`Refusal::Left`]; [`AppError::InvalidData`] for a message
    /// the core refuses (its kind, its size); a store failure. Failures to deliver aren't
    /// errors: the message stays queued, or is marked failed for good.
    pub async fn send(&mut self, message: OutgoingMessage) -> Result<(String, Delivery), AppError> {
        Box::pin(async move {
            let msg_id = self.queue(message).await?;
            self.send_queued(&msg_id).await?;
            let delivery = self
                .delivery(&msg_id)
                .await?
                .ok_or_else(|| AppError::InvalidData("the message left the outbox".into()))?;
            Ok((msg_id, delivery))
        })
        .await
    }

    /// Sign `message` once and record it in the outbox, sending nothing. Returns its
    /// `msg_id`.
    ///
    /// # Errors
    ///
    /// As [`App::send`].
    pub async fn queue(&mut self, message: OutgoingMessage) -> Result<String, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            let signed = self.sign_message(message)?;
            self.queue_signed(signed).await
        })
        .await
    }

    /// Sign `message` once, keeping nothing and sending nothing: its plaintext and hash are
    /// known before it is queued, with [`App::queue_signed`] or in a batch
    /// ([`super::OpBatch::queue`]). A signed message that is never queued was never sent.
    ///
    /// # Errors
    ///
    /// [`Refusal::Stopped`] or [`Refusal::Left`]; [`AppError::InvalidData`] for a message
    /// the core refuses (its kind, its size) or an invite code that isn't one.
    /// Returns [`Refusal::NotNow`] after a failed or interrupted save until a call such
    /// as [`App::receive`] reloads the stored state.
    pub fn sign_message(&self, message: OutgoingMessage) -> Result<SignedMessage, AppError> {
        self.require_loaded()?;
        self.refuse_when_stopped()?;
        self.refuse_on_observed_rollback()?;
        if let Some(code) = &message.invite_code {
            pubky_dispatch_core::ident::invite_code_hash(code)?;
        }
        let me = self.state.meta.identity;
        let built = Message::new(
            &message.kind,
            Sender {
                identity: me,
                app_id: self.state.meta.app_id,
            },
            message.to,
            self.now(),
            message.refs,
            message.body,
        )?;
        let plaintext = built.sign(&self.state.keys)?;
        Ok(SignedMessage {
            to: message.to,
            signing_cert: self.state.cert.hash(),
            grant_reply: message.to != me && self.protocols.adds_reply(&built, &plaintext),
            kind: message.kind,
            msg_id: built.msg_id,
            plaintext,
            notify: message.notify,
            invite_code: message.invite_code,
        })
    }

    /// Hold every message to `pubky` that isn't delivered yet, such as when the user blocks
    /// that counterparty, until [`App::release_queued`]. Local only: it sends nothing.
    /// [`App::withdraw_queued`] gives the held messages up instead, and
    /// [`App::hold_message`] holds one message alone.
    ///
    /// - **What is held:** no flush or send delivers a message to `pubky`, a first delivery
    ///   or a re-send, nor writes the reply grant a first message to it needs. The
    ///   messages stay queued, untried, and their tries aren't counted. Those a batch kept
    ///   from an earlier call puts in the outbox once it settles are held too.
    /// - **What isn't held:** the own `identity.json` that a flush delivers to the Dispatches
    ///   the app wrote to lately after an app's removal or a closed renewal (Dispatch spec
    ///   12.2 step 5): it tells the counterparty's Dispatch that a removed app's signature no
    ///   longer counts, which protects the user whatever the hold. And the calls the host
    ///   makes itself: [`App::ask_to_connect`], and the directory reads of
    ///   [`App::recipients_for`].
    /// - **The replay deadline keeps running** ([`App::queue_stored`]): a message still held
    ///   past it is given up and the protocol told ([`AppEvent::DeliveryUnknown`]).
    /// - **Where it holds:** in this app's store. Another app or device of the same identity
    ///   has an outbox of its own, and keeps delivering until its host holds there too.
    /// - **A backup carries it**, so an app restored from that backup holds it too. A restore
    ///   keeps the store's holds as well as the backup's, so a release made after the backup
    ///   is undone by a restore in place: the host releases again. A backup taken before the
    ///   hold doesn't carry it: restored on another store, the message isn't held. The client
    ///   delivers nothing during [`App::restore`], [`App::load`] or [`App::receive`], only in
    ///   [`App::flush_outbox`], [`App::flush_message`], [`App::send`] and [`App::resend`], so a
    ///   host that holds again before it calls any of those leaves no window.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for the app's own identity, whose messages go to the identity's
    /// other apps; [`Refusal::Stopped`] or [`Refusal::Left`]; a store failure.
    pub async fn hold_queued(&mut self, pubky: &[u8; 32]) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            if *pubky == self.state.meta.identity {
                return Err(
                    Refusal::Usage("the app's own identity isn't a counterparty".into()).into(),
                );
            }
            let mut tx = self.tx()?;
            tx.put(&hold_key(pubky), &())?;
            self.commit(tx).await
        })
        .await
    }

    /// Lift [`App::hold_queued`] for `pubky`: its messages go again from the next flush.
    /// Releasing a counterparty that isn't held changes nothing.
    ///
    /// # Errors
    ///
    /// [`Refusal::Stopped`] or [`Refusal::Left`]; a store failure.
    pub async fn release_queued(&mut self, pubky: &[u8; 32]) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            let mut tx = self.tx()?;
            tx.delete(&hold_key(pubky))?;
            self.commit(tx).await
        })
        .await
    }

    /// The counterparties whose messages the app holds ([`App::hold_queued`]).
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn held_counterparties(&self) -> Result<Vec<[u8; 32]>, AppError> {
        let held = self.reader().scan_raw(HOLD_PREFIX).await?;
        held.into_iter()
            .map(|(rest, _)| {
                pubky_dispatch_core::enc::unb64_array::<32>(&rest)
                    .map_err(|_| AppError::Store(StoreError::Corrupt))
            })
            .collect()
    }

    /// Hold the message `msg_id` of the protocol `protocol`, queued and not delivered yet,
    /// until [`App::release_message`]: for a protocol that holds some messages to a
    /// counterparty while others to it still go, such as those of one side of a flow. A
    /// protocol holds only its own messages, those of its kinds. Local only: it sends
    /// nothing. [`App::withdraw_message`] gives the message up instead. Returns whether it
    /// holds it: `false`, writing nothing, when the app owes no delivery of `msg_id`, such
    /// as for a message delivered, given up, refused for good or never queued here.
    ///
    /// It holds as [`App::hold_queued`] holds a counterparty's messages, for this message
    /// alone, whichever of the two holds:
    /// - **What is held:** no flush or send delivers it, a first delivery or a re-send, nor
    ///   writes the reply grant it needs. It stays queued, untried, and its tries
    ///   aren't counted. A message a batch kept from an earlier call puts in the outbox once
    ///   it settles is held too, and so is the copy of it [`App::queue_signed`] or
    ///   [`App::queue_stored`] queues meanwhile.
    /// - **What isn't held:** the app's other messages to the same counterparty.
    /// - **The replay deadline keeps running** ([`App::queue_stored`]): a message still held
    ///   past it is given up and the protocol told ([`AppEvent::DeliveryUnknown`]).
    /// - **It lasts as long as the delivery:** it ends with the release, and in the commit
    ///   that ends the delivery, whatever ends it: the message delivered, refused for good,
    ///   given up or withdrawn, the kept batch that would queue it dropped (unless the
    ///   outbox or another kept batch holds it), or a restore whose outbox doesn't owe it.
    ///   Nothing else ends it, and a message queued again after its delivery ended starts
    ///   unheld.
    /// - **Where it holds:** in this app's store: another app or device of the same
    ///   identity has an outbox of its own.
    /// - **A backup carries it** for a message the backup carries in its outbox. A restore
    ///   keeps the store's holds of the messages its outbox owes as well as the backup's, so
    ///   a release made after the backup is undone by a restore in place: the protocol
    ///   releases again. A restore also puts its own separate restore hold on each delivery
    ///   that only one of the backup and the store it replaces still owed and neither already
    ///   held ([`AppEvent::MessagesHeldAtRestore`], [`App::restore_held_messages`],
    ///   [`App::release_restore_hold`]), kept apart from the protocol's own holds. A backup
    ///   taken before the hold doesn't carry it, nor one taken while the message was only
    ///   in a kept batch: the client delivers nothing during
    ///   [`App::restore`], [`App::load`] or [`App::receive`], so a protocol that holds again
    ///   before the host calls [`App::flush_outbox`], [`App::flush_message`], [`App::send`]
    ///   or [`App::resend`] leaves no window.
    /// - **A try in flight:** after a crash during a delivery's try, the message may have
    ///   reached the counterparty's inbox although the outbox still owes it; a hold then
    ///   holds a re-try that the inbox drops as a duplicate.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for a protocol not registered, or a message of another
    /// protocol's kind; [`Refusal::Stopped`] or [`Refusal::Left`]; a store failure.
    pub async fn hold_message(&mut self, protocol: &str, msg_id: &str) -> Result<bool, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            if read_owned_owed(
                &self.reader(),
                &self.protocols,
                &self.state.meta,
                &self.state.cert,
                self.env.clock.as_ref(),
                protocol,
                msg_id,
            )
            .await?
            .is_none()
            {
                return Ok(false);
            }
            let mut tx = self.tx()?;
            put_message_hold(&mut tx, msg_id)?;
            self.commit(tx).await?;
            Ok(true)
        })
        .await
    }

    /// Lift [`App::hold_message`] of the protocol `protocol` for `msg_id`: it goes again
    /// from the next flush, unless a restore hold ([`App::restore_held_messages`]) or a
    /// counterparty hold ([`App::hold_queued`]) still holds it. Releasing a message that
    /// isn't held by [`App::hold_message`] lifts nothing, and never lifts a restore hold.
    ///
    /// `reply_grant` is the protocol's choice for the reply grant the delivery would write
    /// ([`ReplyGrantOnRelease`]): what the recipient may write to this identity can have changed
    /// since the message was queued, as after a restore, and only the protocol can tell.
    /// [`ReplyGrantOnRelease::Withheld`] is written to the queued message in the release's commit,
    /// held or not, and nothing brings the grant back for that delivery.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for a protocol not registered, or a message of another
    /// protocol's kind; [`Refusal::Stopped`] or [`Refusal::Left`]; a store failure.
    pub async fn release_message(
        &mut self,
        protocol: &str,
        msg_id: &str,
        reply_grant: ReplyGrantOnRelease,
    ) -> Result<(), AppError> {
        Box::pin(async move {
            self.release_hold_by(protocol, msg_id, reply_grant, false)
                .await
        })
        .await
    }

    /// Lift the restore hold ([`AppEvent::MessagesHeldAtRestore`],
    /// [`App::restore_held_messages`]) of the protocol `protocol` for `msg_id`: it goes again
    /// from the next flush, unless the protocol's own hold ([`App::hold_message`]) or a
    /// counterparty hold ([`App::hold_queued`]) still holds it. Releasing a message without a
    /// restore hold lifts nothing, and never lifts a hold placed by [`App::hold_message`].
    ///
    /// `reply_grant` is the protocol's choice for the reply grant the delivery would write
    /// ([`ReplyGrantOnRelease`]): what the recipient may write to this identity can have changed
    /// since the backup was taken, and only the protocol can tell.
    /// [`ReplyGrantOnRelease::Withheld`] is written to the queued message in the release's commit,
    /// held or not, and nothing brings the grant back for that delivery.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for a protocol not registered, or a message of another
    /// protocol's kind; [`Refusal::Stopped`] or [`Refusal::Left`]; a store failure.
    pub async fn release_restore_hold(
        &mut self,
        protocol: &str,
        msg_id: &str,
        reply_grant: ReplyGrantOnRelease,
    ) -> Result<(), AppError> {
        Box::pin(async move {
            self.release_hold_by(protocol, msg_id, reply_grant, true)
                .await
        })
        .await
    }

    async fn release_hold_by(
        &mut self,
        protocol: &str,
        msg_id: &str,
        reply_grant: ReplyGrantOnRelease,
        restore: bool,
    ) -> Result<(), AppError> {
        self.ready_local().await?;
        self.refuse_when_stopped()?;
        let reader = self.reader();
        let owed = read_owned_owed(
            &reader,
            &self.protocols,
            &self.state.meta,
            &self.state.cert,
            self.env.clock.as_ref(),
            protocol,
            msg_id,
        )
        .await?;
        let mut tx = self.tx()?;
        if owed.is_some() && reply_grant == ReplyGrantOnRelease::Withheld {
            withhold_queued_reply_grant(
                &reader,
                &self.state.meta,
                &self.state.cert,
                msg_id,
                &mut tx,
            )
            .await?;
        }
        if restore {
            end_restore_hold(&mut tx, msg_id)?;
        } else {
            end_message_hold(&mut tx, msg_id)?;
        }
        self.commit(tx).await
    }

    /// The messages of the protocol `protocol` held by [`App::hold_message`] and still owed a
    /// delivery, in `msg_id` order. Restore holds are listed separately by
    /// [`App::restore_held_messages`].
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for a protocol not registered; a store failure.
    pub async fn held_messages(&self, protocol: &str) -> Result<Vec<String>, AppError> {
        self.check_registered(protocol)?;
        let reader = self.reader();
        check_queued(&reader, &self.state.meta, &self.state.cert).await?;
        Ok(held_messages_of(&reader, self.now())
            .await?
            .into_iter()
            .filter(|(_, kind)| owns_kind(&self.protocols, protocol, kind))
            .map(|(msg_id, _)| msg_id)
            .collect())
    }

    /// The messages of the protocol `protocol` held by a restore
    /// ([`AppEvent::MessagesHeldAtRestore`]) and still owed a delivery, in `msg_id` order.
    /// Kept apart from [`App::held_messages`].
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for a protocol not registered; a store failure.
    pub async fn restore_held_messages(&self, protocol: &str) -> Result<Vec<String>, AppError> {
        self.check_registered(protocol)?;
        let reader = self.reader();
        check_queued(&reader, &self.state.meta, &self.state.cert).await?;
        Ok(restore_held_messages_of(&reader, self.now())
            .await?
            .into_iter()
            .filter(|(_, kind)| owns_kind(&self.protocols, protocol, kind))
            .map(|(msg_id, _)| msg_id)
            .collect())
    }

    /// List every owed delivery of `protocol`, including every retained batch producer
    /// and kinds no registered protocol owns (Dispatch spec 11). Materialized items come
    /// first by queue time and ID, then kept intents by batch order, each message once.
    /// Holds, a protocol refusal to send, and elapsed replay deadlines do not hide work
    /// that has not yet ended. `kept_batch` names its earliest remaining producer.
    ///
    /// This reads local state only: it writes nothing, settles no batch and sends no
    /// request. The protocol decision is the same one dispatch asks. For a local cleanup
    /// based on absence, the host must resolve earlier writes and retain exclusive App
    /// namespace ownership across this read, a fresh [`App::delivery`] and
    /// [`App::protocol_commit`], with no intervening producer or restore call.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for an unregistered protocol; [`Refusal::NotNow`] while a failed
    /// commit requires reload; a store failure or inconsistent retained copies.
    pub async fn queued_messages(&self, protocol: &str) -> Result<Vec<QueuedMessage>, AppError> {
        let reader = self.reader();
        let (owed, copies) = self.owed(protocol).await?;
        check_sent_copies(&reader, &self.state.meta, &self.state.cert, copies).await?;
        let mut result = Vec::with_capacity(owed.len());
        for (item, kept_batch) in owed {
            let holds = read_delivery_holds(&reader, &item).await?;
            let may_send = self.may_send(&item);
            let hash = item.plaintext()?.hash();
            result.push(QueuedMessage {
                msg_id: item.msg_id,
                to: item.to,
                kind: item.kind,
                hash,
                origin: item.origin,
                resend: item.resend_queued,
                kept_batch,
                held: holds.message,
                restore_held: holds.restore,
                counterparty_held: holds.counterparty,
                may_send,
            });
        }
        Ok(result)
    }

    /// The messages [`App::queued_messages`] lists, in the same order, each only as what it is
    /// addressed as: for a caller that looks for the messages to a recipient or of a kind.
    /// The outbox is read as a whole, with every body, but for a message in it neither its holds
    /// nor its sent copy is read, and no protocol is asked, so with many of them this costs far
    /// less. A message that a saved batch holds is still read on its own, as there. The
    /// per-message calls check a message's sent copy before they act on it.
    ///
    /// This reads local state only, as there.
    ///
    /// # Errors
    ///
    /// Those of [`App::queued_messages`], but for a sent copy that doesn't match a message only
    /// the outbox holds, which this doesn't look for.
    pub async fn owed_messages(&self, protocol: &str) -> Result<Vec<OwedMessage>, AppError> {
        let (owed, _) = self.owed(protocol).await?;
        let message = |(item, _): Owed| OwedMessage {
            msg_id: item.msg_id,
            to: item.to,
            kind: item.kind,
        };
        Ok(owed.into_iter().map(message).collect())
    }

    /// What `protocol` owes the delivery of, in the order of [`App::queued_messages`], and the
    /// checked copies of everything queued, without their sent copies.
    async fn owed(
        &self,
        protocol: &str,
    ) -> Result<(Vec<Owed>, BTreeMap<String, DeliveryCopy>), AppError> {
        self.check_registered(protocol)?;
        self.require_loaded()?;
        let (reader, meta, cert) = (self.reader(), &self.state.meta, &self.state.cert);
        let mut copies = BTreeMap::new();
        let mut outbox = reader.scan::<OutboxItem>(OUT_PREFIX).await?;
        for (msg_id, item) in &outbox {
            check_queued_copy(msg_id.clone(), item, meta, cert, &mut copies)?;
        }
        outbox.sort_by(|a, b| (a.1.queued_ms, &a.0).cmp(&(b.1.queued_ms, &b.0)));
        let mut owed: Vec<_> = outbox
            .into_iter()
            .filter(|(_, item)| item.delivery_pending())
            .map(|(_, item)| (item, None))
            .collect();
        let mut listed = BTreeSet::new();
        for (batch_id, pending) in read_kept_in_order(&reader, meta, cert).await? {
            for item in pending.queued {
                check_queued_copy(item.msg_id.clone(), &item, meta, cert, &mut copies)?;
                if kept_message_owed(&reader, &item.msg_id, self.now()).await?
                    && listed.insert(item.msg_id.clone())
                {
                    owed.push((item, Some(batch_id)));
                }
            }
        }
        owed.retain(|(item, _)| owns_kind(&self.protocols, protocol, &item.kind));
        Ok((owed, copies))
    }

    /// Give up every message to `pubky` that isn't delivered yet, held or not: each is deleted
    /// from the outbox, plaintext and all, and the protocol told once
    /// ([`AppEvent::MessageUndelivered`], a duty event, `resend: true` for a re-send of one
    /// accepted before; [`AppEvent::DeliveryUnknown`] for one that may have been delivered,
    /// such as one tried before). So is each message to `pubky` that a batch kept from an
    /// earlier call would put in the outbox once it settles: the batch's other operations
    /// still go, and the message isn't queued. A message given up so is never queued again by
    /// this store: [`App::queue_stored`] refuses it, and a re-send after the counterparty's
    /// provider loss leaves it out. [`App::resend`] refuses it too. Returns the messages given
    /// up: those of the outbox in queue order, then those of kept batches. The retained queued
    /// copies and their delivery index are removed in the same commit, leaving the batch's
    /// other operations and local writes intact. Local only: it sends nothing.
    ///
    /// # Errors
    ///
    /// [`Refusal::Stopped`] or [`Refusal::Left`]; a store failure, after which the messages
    /// given up before it stay given up.
    pub async fn withdraw_queued(&mut self, pubky: &[u8; 32]) -> Result<Vec<String>, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.withdraw_where(|item| item.to == *pubky).await
        })
        .await
    }

    /// Give up the message `msg_id` of the protocol `protocol`, held or not, as
    /// [`App::withdraw_queued`] gives up each message to a counterparty, with the same
    /// exception ([`App::queue_signed`] checks no give-up): its delivery ends, in the outbox
    /// or in what a batch kept from an earlier call puts there once it settles, and the
    /// protocol is told once ([`AppEvent::MessageUndelivered`] or
    /// [`AppEvent::DeliveryUnknown`]); its hold, if any, ends. Returns whether it gave it up:
    /// `false`, changing nothing, when the app owes no delivery of `msg_id`. Local only: it
    /// sends nothing.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for a protocol not registered, or a message of another
    /// protocol's kind; [`Refusal::Stopped`] or [`Refusal::Left`]; a store failure.
    pub async fn withdraw_message(
        &mut self,
        protocol: &str,
        msg_id: &str,
    ) -> Result<bool, AppError> {
        self.withdraw_one(protocol, msg_id, |_| true).await
    }

    /// Give up the message `msg_id` as [`App::withdraw_message`] does, but only one this store
    /// never sent: one whose give-up is told as [`AppEvent::MessageUndelivered`] with
    /// `resend: false`, as this one is (Dispatch spec 11). It is for a message something newer
    /// took the place of. `false`, changing nothing, also for a message being sent, one tried
    /// without an answer, one a restore put back, one queued again from its stored plaintext,
    /// and a re-send: each keeps its delivery.
    ///
    /// Another installation restored from this store's backup can have sent the message
    /// meanwhile, which this one learns only at its next read or registration (Dispatch spec
    /// 3.6). So a newer message must be right for a recipient that has the old one too.
    ///
    /// # Errors
    ///
    /// Those of [`App::withdraw_message`].
    pub async fn withdraw_unsent_message(
        &mut self,
        protocol: &str,
        msg_id: &str,
    ) -> Result<bool, AppError> {
        self.withdraw_one(protocol, msg_id, |item| {
            matches!(
                item.give_up_duty(),
                Duty::MessageUndelivered { resend: false, .. }
            )
        })
        .await
    }

    /// Give up the message `msg_id` of the protocol `protocol` if `takes` says so of its
    /// record, as [`App::withdraw_message`] says.
    async fn withdraw_one(
        &mut self,
        protocol: &str,
        msg_id: &str,
        takes: fn(&OutboxItem) -> bool,
    ) -> Result<bool, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            if read_owned_owed(
                &self.reader(),
                &self.protocols,
                &self.state.meta,
                &self.state.cert,
                self.env.clock.as_ref(),
                protocol,
                msg_id,
            )
            .await?
            .is_none()
            {
                return Ok(false);
            }
            let withdrawn = self
                .withdraw_where(|item| item.msg_id == msg_id && takes(item))
                .await?;
            Ok(!withdrawn.is_empty())
        })
        .await
    }

    /// Give up the delivery of an outbox message, in one commit with its duty event
    /// ([`OutboxItem::give_up_duty`]): a message never accepted is deleted, plaintext and
    /// all; for one accepted before, only the re-send is given up (Dispatch spec 11).
    async fn give_up_outbox(&mut self, item: OutboxItem) -> Result<Duty, AppError> {
        // Boxed where it is made, as `App::try_item` says.
        Box::pin(async move {
            let msg_id = item.msg_id.clone();
            let to = self.owners_of_kind(&item.kind);
            let duty = item.give_up_duty();
            let reader = self.reader();
            let mut tx = self.tx()?;
            tx.delete(&out_key(&msg_id))?;
            end_delivery(
                &reader,
                &self.state.meta,
                &self.state.cert,
                &msg_id,
                &mut tx,
            )
            .await?;
            self.keep_duty_for(&mut tx, to, duty.clone())?;
            self.commit(tx).await?;
            Ok(duty)
        })
        .await
    }

    /// Give up every message `matches` takes whose delivery is owed, as
    /// [`App::withdraw_queued`] says: those of the outbox in queue order, each in a commit of
    /// its own, then those of kept batches.
    async fn withdraw_where(
        &mut self,
        matches: impl Fn(&OutboxItem) -> bool,
    ) -> Result<Vec<String>, AppError> {
        let reader = self.reader();
        check_queued(&reader, &self.state.meta, &self.state.cert).await?;
        let now = self.now();
        let mut items: Vec<OutboxItem> = reader
            .scan::<OutboxItem>(OUT_PREFIX)
            .await?
            .into_iter()
            .map(|(_, item)| item)
            .filter(|item| matches(item) && item.delivery_pending())
            .collect();
        items.sort_by_key(|item| item.queued_ms);
        let mut withdrawn = Vec::new();
        for item in items {
            let msg_id = item.msg_id.clone();
            self.give_up_outbox(item).await?;
            withdrawn.push(msg_id);
        }
        // The messages kept batches would queue once they settle: never in an outbox, so
        // never sent.
        for (_, pending) in read_kept_batches(&reader, &self.state.meta, &self.state.cert).await? {
            for item in pending.queued.iter().filter(|item| matches(item)) {
                let msg_id = item.msg_id.clone();
                if knows_message(&reader, &msg_id).await? || given_up(&reader, &msg_id, now).await?
                {
                    continue;
                }
                let mut tx = self.tx()?;
                end_delivery(
                    &reader,
                    &self.state.meta,
                    &self.state.cert,
                    &msg_id,
                    &mut tx,
                )
                .await?;
                let to = self.owners_of_kind(&item.kind);
                self.keep_duty_for(
                    &mut tx,
                    to,
                    Duty::MessageUndelivered {
                        msg_id: msg_id.clone(),
                        resend: false,
                    },
                )?;
                self.commit(tx).await?;
                withdrawn.push(msg_id);
            }
        }
        Ok(withdrawn)
    }

    /// Record a message signed by [`App::sign_message`] in the outbox, sending nothing.
    /// Returns its `msg_id`. A message already in the outbox, or sent, is left as it is.
    ///
    /// It is for a message just signed. It checks neither a give-up nor the message's age,
    /// so a host doesn't queue a kept [`SignedMessage`] again once its delivery was given up
    /// ([`AppEvent::MessageUndelivered`], [`AppEvent::DeliveryUnknown`]), or 30 days after
    /// it was signed: past that a
    /// recipient that processed it may have forgotten the pair, and would process it as new
    /// (Dispatch spec 11). A message signed before is queued again with [`App::queue_stored`],
    /// which refuses those.
    ///
    /// # Errors
    ///
    /// [`Refusal::Stopped`] or [`Refusal::Left`]; [`Refusal::Usage`] for a message another
    /// app signed; a store failure.
    pub async fn queue_signed(&mut self, message: SignedMessage) -> Result<String, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            let reader = self.reader();
            let mut item = build_outbox_item(self.state.meta.app_id, self.now(), &message)?;
            let kept = super::batch::kept_queued(&reader).await?;
            let mut copies = copies_of(
                &reader,
                &self.state.meta,
                &self.state.cert,
                &BTreeSet::from([item.msg_id.as_str()]),
                &kept,
            )
            .await?;
            inherit_retained(
                &self.state.meta,
                &self.state.cert,
                &mut item,
                &mut copies,
                &kept,
            )?;
            if knows_message(&reader, &item.msg_id).await? {
                return Ok(item.msg_id);
            }
            let mut tx = self.tx()?;
            put_outbox_item(&mut tx, &item)?;
            self.commit(tx).await?;
            Ok(item.msg_id)
        })
        .await
    }

    /// Queue a freshly signed original with its owning protocol's local writes in one
    /// store commit, without sending it (Dispatch spec 8.2, 11). On success the original
    /// outbox item and the writes are durable together. Use the original live decision
    /// to enqueue. If the commit outcome is unknown, reopen the store and check the
    /// protocol state and [`App::delivery`] before retrying. An older backup can lack
    /// evidence of a later delivery. For delivery conditional on a service operation,
    /// use [`OpBatch::queue`] and [`OpBatch::locals`].
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for a kind outside the registered protocol, a foreign signature,
    /// a changed signing certificate, an already retained ID (including an ended batch),
    /// or local writes exceeding [`MAX_STEP_LOCAL_BYTES`]. A given-up or expired original returns
    /// [`Refusal::WontDeliver`]. A refusal leaves the protocol writes untouched.
    /// Stopped apps and store failures propagate as for [`App::queue_signed`].
    pub async fn queue_signed_with(
        &mut self,
        protocol: &str,
        message: SignedMessage,
        local: &[LocalWrite],
    ) -> Result<String, AppError> {
        let msg_id = message.msg_id.clone();
        self.queue_all_signed_with(protocol, vec![message], local)
            .await?;
        Ok(msg_id)
    }

    /// Queue several freshly signed originals with their owning protocol's local writes in one
    /// store commit, each as [`App::queue_signed_with`] queues one. All of them are queued, or
    /// none and nothing is written: also when the outbox or the commit has no room for all.
    ///
    /// # Errors
    ///
    /// Those of [`App::queue_signed_with`] for any of them; [`Refusal::Usage`] for a message
    /// given twice, or for none.
    pub async fn queue_all_signed_with(
        &mut self,
        protocol: &str,
        messages: Vec<SignedMessage>,
        local: &[LocalWrite],
    ) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            let ids: BTreeSet<&str> = messages.iter().map(|one| one.msg_id.as_str()).collect();
            if ids.is_empty() || ids.len() < messages.len() {
                return Err(Refusal::Usage("no message, or one given twice".into()).into());
            }
            if local_writes_bytes(local) > MAX_STEP_LOCAL_BYTES {
                return Err(Refusal::Usage(
                    "the local queue writes exceed their byte bound".into(),
                )
                .into());
            }
            let reader = self.reader();
            let kept = super::batch::kept_queued(&reader).await?;
            let copies =
                copies_of(&reader, &self.state.meta, &self.state.cert, &ids, &kept).await?;
            let mut tx = self.tx()?;
            for message in &messages {
                let item = build_fresh_item(
                    &reader,
                    &self.protocols,
                    &self.state.meta,
                    &self.state.cert,
                    self.env.clock.as_ref(),
                    || self.kept_window_now(),
                    protocol,
                    message,
                )
                .await?;
                if copies.contains_key(&item.msg_id)
                    || self.batch_for_message(&item.msg_id).await?.is_some()
                {
                    return Err(Refusal::Usage("the message ID is already retained".into()).into());
                }
                put_outbox_item(&mut tx, &item)?;
            }
            tx.local(&super::protocols::qualify(protocol, local.iter().cloned()))?;
            self.commit(tx).await
        })
        .await
    }

    /// Queue again a message this app signed itself, from its stored signed plaintext, with
    /// the same bytes and so the same `msg_id`, sending nothing (Dispatch spec 11 "Queued
    /// again by its signer"). Returns its `msg_id`.
    ///
    /// It is for a message no outbox holds although the protocol's records show it sent. A
    /// batch that queues a message ([`super::OpBatch::queue`]) puts it in the outbox only
    /// with the batch's answer, and a backup doesn't carry a batch kept unanswered. So
    /// after a restore from a backup taken while such a batch was kept, if the batch was
    /// applied, the record it wrote stores the message while neither the outbox nor the
    /// sent messages hold it. The protocol queues it again from that record.
    ///
    /// The plaintext must be signed with this app's key, the one its certificate names, with
    /// the App ID and `from` of this app and identity; the recipient, the kind and the
    /// `msg_id` are the message's. It is queued as [`App::queue_signed`] queues one. The copy
    /// carries no invite code: a first message that needed one is for the host to send again
    /// with one.
    ///
    /// `reply_grant` is the protocol's choice for the reply grant the message's signed content
    /// calls for ([`ReplyGrantOnRelease`]). [`ReplyGrantOnRelease::Withheld`] is in the commit
    /// that queues the message, so no later step of its delivery writes the grant; a grant
    /// kept in a batch of its own before the call still goes.
    ///
    /// `notify` says whether the Dispatch pushes the copy, as [`OutgoingMessage::notify`] did
    /// for the message: its signed plaintext doesn't tell.
    ///
    /// The call queues the message once however often it is made, while the outbox holds
    /// it or the app keeps it as sent; it then returns the `msg_id` and changes nothing, but
    /// for a reply grant still owed, which [`ReplyGrantOnRelease::Withheld`] withholds.
    /// After that it is refused with [`Refusal::WontDeliver`], and queues nothing and raises
    /// no event:
    ///
    /// - [`WontDeliver::PastReplayWindow`]: past [`SENT_RETENTION_MS`] from the message's
    ///   `created_at`, less the clock tolerance, by the later of the device clock and a
    ///   service time the app verified. A recipient that processed the message drops a copy
    ///   as a duplicate only while it keeps the pair, so a copy, and any re-send of it, goes
    ///   only until then; one queued in time and still undelivered then is given up, and
    ///   [`AppEvent::DeliveryUnknown`] tells the protocol, once: an earlier copy may have
    ///   been delivered.
    /// - [`WontDeliver::GivenUp`]: the app gave its delivery up already, and told the
    ///   protocol then.
    /// - [`WontDeliver::TooLarge`]: its outbox record is over the store's sizes.
    ///
    /// So for one message, within one store, the call never leads to a second give-up event,
    /// nor to [`AppEvent::MessageUndelivered`] with `resend: false`. A backup carries neither the sent messages nor the give-up
    /// marks, so a restored app may queue again a message given up or accepted before the
    /// backup: within its window it goes again. A recipient that processed a copy accepted
    /// before the backup drops it as a duplicate; a message given up before the backup goes
    /// as a first delivery.
    ///
    /// # Errors
    ///
    /// [`Refusal::Stopped`] or [`Refusal::Left`]; [`Refusal::WontDeliver`] as above;
    /// [`Refusal::Usage`] for a plaintext that doesn't read as a message, or that this app
    /// didn't sign; a store failure.
    pub async fn queue_stored(
        &mut self,
        plaintext: &MessagePlaintext,
        reply_grant: ReplyGrantOnRelease,
        notify: bool,
    ) -> Result<String, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            let reader = self.reader();
            let mut item = build_stored_item(
                &self.protocols,
                &self.state.meta,
                &self.state.cert,
                self.now(),
                plaintext,
                notify,
            )?;
            let kept = super::batch::kept_queued(&reader).await?;
            let mut copies = copies_of(
                &reader,
                &self.state.meta,
                &self.state.cert,
                &BTreeSet::from([item.msg_id.as_str()]),
                &kept,
            )
            .await?;
            inherit_retained(
                &self.state.meta,
                &self.state.cert,
                &mut item,
                &mut copies,
                &kept,
            )?;
            let withheld = reply_grant == ReplyGrantOnRelease::Withheld;
            let mut tx = self.tx()?;
            if withheld {
                item.withhold_reply_grant();
                withhold_queued_reply_grant(
                    &reader,
                    &self.state.meta,
                    &self.state.cert,
                    &item.msg_id,
                    &mut tx,
                )
                .await?;
            }
            if knows_message(&reader, &item.msg_id).await? {
                if withheld {
                    self.commit(tx).await?;
                }
                return Ok(item.msg_id);
            }
            let refused = |why| Err(AppError::Refused(Refusal::WontDeliver(why)));
            if given_up(&reader, &item.msg_id, self.now()).await? {
                return refused(WontDeliver::GivenUp);
            }
            if let Some(until_ms) = item.replay_until_ms
                && self.kept_window_now() > until_ms
            {
                return refused(WontDeliver::PastReplayWindow { until_ms });
            }
            let written = async {
                put_outbox_item(&mut tx, &item)?;
                self.commit(tx).await
            }
            .await;
            match written {
                Err(AppError::Store(StoreError::TooLarge { .. })) => {
                    self.reload_now().await?;
                    refused(WontDeliver::TooLarge)
                }
                committed => committed.map(|()| item.msg_id),
            }
        })
        .await
    }

    /// Try the delivery of the queued message `msg_id` once, as [`App::flush_outbox`] does for
    /// every message, and return where it is; `None` for one the app doesn't keep. The call ends
    /// with this message: whatever else is due to the same recipient, such as the messages it
    /// refused before it accepted this one, goes once the host sends apart from the app
    /// ([`super::drive_peers`]) or with the next flush. The call holds the app until the recipient's
    /// servers answered, or gave no answer in the time the host allows them, so a host that
    /// uses the app for anything else meanwhile calls [`App::flush_message_apart`]. A message
    /// to a recipient the host is already sending to apart from the app goes with that, and is
    /// still queued when the call returns. The call takes two turns of the recipient at most: an
    /// answer that puts the `identity.json` held in doubt ends the first, and the second reads it
    /// again and tries the message once more. It stays queued if that gives such an answer too.
    ///
    /// A try whose reply grant is owed sends kept batches first, as a write does
    /// ([`super::KEPT_RESENDS_PER_WRITE`]), and the entry is written only once no batch is kept;
    /// otherwise the call sends no kept batch beyond those each write of the try sends first. A
    /// read, a write or [`App::flush_outbox`] sends the rest.
    ///
    /// # Errors
    ///
    /// As [`App::flush_outbox`].
    pub async fn flush_message(&mut self, msg_id: &str) -> Result<Option<Delivery>, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.send_queued(msg_id).await?;
            self.delivery(msg_id).await
        })
        .await
    }

    /// [`App::flush_message`] that asks nobody anything: it notes that `msg_id` is to be sent,
    /// and [`super::drive_peers`] sends it once the recipient's turn comes
    /// ([`App::work_due`]). It goes before all others due to the same recipient, but for one
    /// being sent already. A message the host holds isn't noted. One its protocol holds back is:
    /// the protocol is asked again right before the message would go. One past its replay
    /// deadline is given up right away. Nothing happens for a message whose delivery the outbox
    /// doesn't owe.
    ///
    /// For what the user does with one person, and waits for, there is
    /// [`App::flush_message_at_once`].
    ///
    /// # Errors
    ///
    /// [`Refusal::Stopped`] or [`Refusal::Left`]; a store failure.
    pub async fn flush_message_apart(&mut self, msg_id: &str) -> Result<(), AppError> {
        self.flush_message_as(msg_id, false).await
    }

    /// [`App::flush_message_apart`] for what the user does with one person: the recipient is
    /// listed at once, however many others are being asked, and gives way to nobody. Each such
    /// recipient is one more request at the same time, so a host never uses it for what the app
    /// does by itself, which may be hundreds of messages.
    ///
    /// # Errors
    ///
    /// As [`App::flush_message_apart`].
    pub async fn flush_message_at_once(&mut self, msg_id: &str) -> Result<(), AppError> {
        self.flush_message_as(msg_id, true).await
    }

    /// [`App::flush_message_apart`] for a message that the last [`App::peer_step`] left queued as
    /// its protocol held it back ([`super::Protocol::may_send`]), and that may go now: it goes
    /// again before the others due to the same recipient, those of earlier calls included, but for
    /// one being sent already. It goes at once if it was to ([`App::flush_message_at_once`]). Of
    /// several, the one noted last goes first.
    ///
    /// # Errors
    ///
    /// As [`App::flush_message_apart`].
    pub async fn flush_message_first(&mut self, msg_id: &str) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            let at_once = self.lanes.went_at_once(msg_id);
            if let Some(to) = self.note_message(msg_id, at_once).await? {
                self.lanes.put_first(&to, msg_id);
            }
            Ok(())
        })
        .await
    }

    async fn flush_message_as(&mut self, msg_id: &str, at_once: bool) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.note_message(msg_id, at_once).await.map(drop)
        })
        .await
    }

    /// Send the queued message `msg_id` while the app waits.
    async fn send_queued(&mut self, msg_id: &str) -> Result<(), AppError> {
        match self.note_message(msg_id, true).await? {
            // Boxed where it is made, as `App::try_item` says.
            Some(to) => Box::pin(self.drive_message(to, msg_id)).await,
            None => Ok(()),
        }
    }

    /// Note that `msg_id` is to be sent now. Returns its recipient, `None` when it isn't tried:
    /// the outbox owes no delivery of it, it is held, or it is too old, which ends it here.
    async fn note_message(
        &mut self,
        msg_id: &str,
        at_once: bool,
    ) -> Result<Option<[u8; 32]>, AppError> {
        let reader = self.reader();
        let verified_service_ms = self.state.commit.highest_service_ms();
        match plan_message_send(
            &reader,
            &mut self.lanes,
            &self.state.meta,
            &self.state.cert,
            msg_id,
            at_once,
            || self.env.clock.now_ms().max(verified_service_ms),
            || self.env.clock.now_ms(),
        )
        .await?
        {
            MessageSendPlan::Skip => Ok(None),
            MessageSendPlan::GiveUp(item) => {
                self.give_up_outbox(*item).await?;
                Ok(None)
            }
            MessageSendPlan::Send(to) => Ok(Some(to)),
        }
    }

    async fn prepare_resend_commit(&mut self, msg_id: &str) -> Result<(), AppError> {
        let state = &mut *self.state;
        let epoch = state.feed_epoch();
        let mut writer = self
            .session
            .writer(state.commit.meta(epoch), &mut self.events, None);
        commit_prepare_resend(
            &state.meta,
            &state.cert,
            self.env.clock.as_ref(),
            msg_id,
            &mut writer,
        )
        .await
    }

    /// Send again a message sent in the last 30 days: the same signed plaintext, and so the
    /// same `msg_id`, sealed to the recipient's current keys (Dispatch spec 11). It adds no
    /// reply grant. A re-send goes only within 30 days of the message's first acceptance, and
    /// by its replay deadline when it has one; past it the re-send is given up
    /// ([`AppEvent::MessageUndelivered`] with `resend: true`), and the call still returns the
    /// earlier acceptance ([`Delivery::Accepted`]). The try is that of
    /// [`App::flush_message`].
    ///
    /// # Errors
    ///
    /// [`Refusal::WontDeliver`] with [`WontDeliver::GivenUp`] for a delivery the app gave
    /// up; [`Refusal::Usage`] for a message the app doesn't keep; as [`App::send`].
    pub async fn resend(&mut self, msg_id: &str) -> Result<Delivery, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.prepare_resend_commit(msg_id).await?;
            self.send_queued(msg_id).await?;
            self.delivery(msg_id)
                .await?
                .ok_or_else(|| AppError::InvalidData("the message left the outbox".into()))
        })
        .await
    }

    /// Queue a message sent in the last 30 days to be sent again, without a try: the next
    /// [`App::flush_outbox`] or [`App::flush_message`] makes it, or the read that ends a wait
    /// the recipient's Dispatch asked for, by the rules of [`App::resend`]. A message still waiting
    /// for its first acceptance stays as it is.
    ///
    /// # Errors
    ///
    /// Those of [`App::resend`] before its try.
    pub async fn queue_again(&mut self, msg_id: &str) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.prepare_resend_commit(msg_id).await
        })
        .await
    }

    /// Send again what `pubky`'s old Dispatch accepted since `since_ms` (app clock of the
    /// previous check), after a provider loss (Dispatch spec 8.1), but no message whose
    /// delivery the app gave up while its give-up mark stands. Every sent copy, and every
    /// other copy of the messages to send again, is checked before the first is queued.
    pub(crate) async fn resend_since(
        &mut self,
        pubky: &[u8; 32],
        since_ms: u64,
    ) -> Result<(), AppError> {
        let reader = self.reader();
        let mut again = Vec::new();
        for (msg_id, sent) in reader.scan::<SentStored>(SENT_PREFIX).await? {
            check_sent(&self.state.meta, &self.state.cert, &msg_id, &sent)?;
            let last = sent
                .resent
                .iter()
                .copied()
                .max()
                .unwrap_or(sent.first_ms)
                .max(sent.first_ms);
            if sent.to == *pubky && last >= since_ms {
                again.push(msg_id);
            }
        }
        if again.is_empty() {
            return Ok(());
        }
        let kept = super::batch::kept_queued(&reader).await?;
        copies_of(
            &reader,
            &self.state.meta,
            &self.state.cert,
            &again.iter().map(String::as_str).collect(),
            &kept,
        )
        .await?;
        let mut queued = 0u64;
        for msg_id in &again {
            let mut tx = self.tx()?;
            if stage_prepare_resend(&reader, msg_id, self.env.clock.as_ref(), &mut tx).await? {
                if self.has_commit_work(&tx) {
                    self.commit(tx).await?;
                }
                queued = queued.saturating_add(1);
                let place = Place {
                    resend: true,
                    queued_ms: self.now(),
                    msg_id: msg_id.clone(),
                };
                self.lanes.message_due(*pubky, place, false);
            }
        }
        if queued > 0 {
            self.events.push(AppEvent::ResendAfterLoss {
                identity: *pubky,
                messages: queued,
            });
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------------
    // State

    /// Where the message `msg_id` is: in the outbox, sent, or in a kept batch that queues it
    /// ([`Delivery::Kept`], and [`Delivery::Failed`] once that batch is dropped); `None` for
    /// one the app doesn't keep. `None` never says the message was never sent: one
    /// accepted or ended longer than [`SENT_RETENTION_MS`] ago, or queued before a
    /// restore, isn't known here. The protocol reads its shared state then.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn delivery(&self, msg_id: &str) -> Result<Option<Delivery>, AppError> {
        let (item, sent) =
            read_message(&self.reader(), &self.state.meta, &self.state.cert, msg_id).await?;
        if let Some(item) = item {
            return Ok(Some(match item.failed {
                Some((reason, failed_at_ms)) => Delivery::Failed {
                    reason,
                    failed_at_ms,
                },
                None => Delivery::Queued {
                    tries: item.tries,
                    last_error: item.last_error,
                    undeliverable_since_ms: item.undeliverable_ms,
                    undeliverable_reason: item.undeliverable_reason,
                },
            }));
        }
        if let Some(sent) = sent {
            return Ok(Some(Delivery::Accepted {
                accepted_at_ms: sent.first_ms,
            }));
        }
        self.kept_delivery(msg_id).await
    }

    /// The signed plaintext and acceptance times kept for `msg_id` (Dispatch spec 11),
    /// or `None` if no sent copy is kept. [`App::delivery`] gives the current status:
    /// while a re-send is queued, this still gives the earlier acceptances.
    ///
    /// # Errors
    ///
    /// A store failure, or a kept message that doesn't read.
    pub async fn sent_message(&self, msg_id: &str) -> Result<Option<SentMessage>, AppError> {
        let Some(sent) = self.reader().get::<SentStored>(&sent_key(msg_id)).await? else {
            return Ok(None);
        };
        check_sent(&self.state.meta, &self.state.cert, msg_id, &sent)?;
        sent.into_message().map(Some)
    }

    /// The messages sent to `pubky` that its inbox accepted within `[from_ms, until_ms]`,
    /// first acceptances and re-sends, for the protocol's answer to a re-send request
    /// (Dispatch spec 11). Each carries every acceptance time the app kept
    /// ([`SentMessage::accepted_times_ms`]).
    ///
    /// # Errors
    ///
    /// A store failure, or a kept message that doesn't read.
    pub async fn sent_to(
        &self,
        pubky: &[u8; 32],
        from_ms: u64,
        until_ms: u64,
    ) -> Result<Vec<SentMessage>, AppError> {
        read_sent_to(
            &self.reader(),
            &self.state.meta,
            &self.state.cert,
            pubky,
            from_ms,
            until_ms,
        )
        .await
    }

    // ---------------------------------------------------------------------------------
    // Flushing

    /// Try the deliveries of the queued messages once each (Dispatch spec 11: on start, on
    /// returning to the foreground, when the network comes back), with the deliveries of the
    /// own `identity.json` owed, and forget sent messages past their retention, and the ends
    /// of kept batches past theirs ([`super::App::kept_batch`]).
    ///
    /// Every recipient is sent to at the same time, up to [`super::PEERS_ASKED_AT_ONCE`] of them
    /// ([`App::work_due`]), and the messages to one go in the order they were queued. The call
    /// holds the app until the last of them ended, so for as long as the slowest of their servers
    /// takes. Nobody gives way to others meanwhile: with more recipients than places, the last
    /// ones wait until requests of the first ended. A host that uses the app for anything else
    /// meanwhile calls [`App::flush_outbox_apart`]. What it is already sending apart from the app
    /// goes with that, and is still queued when the call returns.
    ///
    /// - A try first writes the reply grant the message owes. Then it reads the recipient's
    ///   `identity.json` from its Homeserver, unless the copy held is at most 10 minutes old,
    ///   delivers the own one if the recipient's Dispatch lacks it, reads the directory and
    ///   appends the envelope. Before the reply grant, and before the append, it reads the
    ///   service time for the message's replay deadline, if it has one. Each request has its own
    ///   deadline ([`crate::transport::HttpConfig`]), and is made again at most once after a
    ///   verified timestamp correction. Before all that the app checks whether the delivery is
    ///   held.
    /// - A server that gives no answer to a request every message to its account needs isn't
    ///   asked for it again in the call.
    /// - A held message ([`App::hold_queued`]) makes no request for its delivery, nor does one
    ///   the recipient's Dispatch refused as not admitted or not current more than a few
    ///   minutes ago, which most flushes leave out ([`UNDELIVERABLE_QUICK_MS`]).
    /// - The first batch kept from an earlier call is sent again before the messages. A message
    ///   whose reply grant is owed goes once no batch is kept, in a later flush, sooner when a
    ///   read or another write sends them. A batch past its answer window gets its end
    ///   ([`super::App::kept_batch`]). One that keeps failing holds the others behind it until
    ///   its answer window ends, by design: no write overtakes another. A reply grant entry is
    ///   written only once no batch is kept ahead of it, and the holds are read after the kept
    ///   batch its write sends: a settlement that holds the message holds its entry too.
    ///
    /// After a restore nothing goes to anyone until the app knows that the certificate it presents
    /// is the one listed (Dispatch spec 12.4 "Certificate"): from its first [`App::receive`], or
    /// from an [`App::refresh_identity`] that confirms it. Until then the messages stay queued,
    /// untried, and [`Delivery::Queued`] says so.
    ///
    /// A message whose try failed stays queued for the host's next flush, on the triggers of
    /// Dispatch spec 11: on start, on returning to the foreground, when the network comes back,
    /// or on a timer of the host's own. A send or a read doesn't flush what is queued for
    /// others. After `429 rate_limited` the messages to that counterparty, and the own
    /// `identity.json` still owed there, wait for the `retry_after` of the answer: until the first
    /// flush or [`App::receive`] after that time none is tried but those a call sends at once. That
    /// read notes all the outbox owes the counterparty.
    ///
    /// # Errors
    ///
    /// A store failure, an alarm, or [`crate::error::TransportError::GaveWay`] for a call that
    /// ended a request to the own Dispatch ([`App::reads_give_way_to`]). A message that can't be
    /// delivered now stays queued.
    pub async fn flush_outbox(&mut self) -> Result<OutboxReport, AppError> {
        Box::pin(async move {
            let told = self.events.pending().len();
            let msg_ids = self.note_outbox().await?;
            self.drive_held(WorkKind::Lane).await?;
            self.outbox_report(msg_ids, told).await
        })
        .await
    }

    /// [`App::flush_outbox`] that asks no counterparty anything: it notes what is to be sent,
    /// and [`super::drive_peers`] sends it while the app is free for its other calls. So
    /// nobody whose server is slow, silent or gone holds up a message to anyone else, or any
    /// other call. What became of a message is an event, and [`App::delivery`] tells where it
    /// is.
    ///
    /// # Errors
    ///
    /// Those of [`App::flush_outbox`].
    pub async fn flush_outbox_apart(&mut self) -> Result<(), AppError> {
        Box::pin(async move { self.note_outbox().await.map(drop) }).await
    }

    /// Note that everything the outbox owes is to be sent, and what else a flush does. Returns
    /// the messages the outbox holds.
    async fn note_outbox(&mut self) -> Result<Vec<String>, AppError> {
        self.ready_local().await?;
        self.refuse_when_stopped()?;
        self.lanes.asked_to_send();
        // Kept batches go first, as before any write: a message whose reply grant is in one,
        // or that one would queue, goes with this flush, and one past its answer window gets
        // its end.
        if !read_kept_batches(&self.reader(), &self.state.meta, &self.state.cert)
            .await?
            .is_empty()
        {
            let resumed = self.resume_kept(super::batch::KEPT_RESENDS_PER_WRITE, None);
            match resumed.await {
                Err(error) if is_local(&error) => return Err(error),
                Err(error) => self.lanes.note_own_silent(&error),
                Ok(_) => {}
            }
        }
        // The one read of the outbox: each lane reads the record of a message again, with its
        // other copies, once it is its turn.
        let reader = self.reader();
        let mut items = Vec::new();
        for (msg_id, item) in reader.scan::<OutboxItem>(OUT_PREFIX).await? {
            item.check_row(&msg_id, &self.state.meta, &self.state.cert)?;
            items.push(item);
        }
        items.sort_by_cached_key(OutboxItem::place);
        let now = self.now();
        let limited = limited_recipients(&reader, &self.lanes, now).await?;
        self.note_owed_identities(|to| !limited.contains(to))
            .await?;
        let cutoff = now.saturating_sub(SENT_RETENTION_MS);
        let verified_service_ms = self.state.commit.highest_service_ms();
        let mut msg_ids = Vec::new();
        for item in items {
            match &item.failed {
                // Forgotten, plaintext and all, after the retention of sent messages.
                Some((_, failed_ms)) if *failed_ms <= cutoff => {
                    let mut tx = self.tx()?;
                    tx.delete(&out_key(&item.msg_id))?;
                    self.commit(tx).await?;
                    continue;
                }
                // One that waits is due only once its time is over.
                Some(_) | None
                    if limited.contains(&item.to)
                        && !is_too_old(&item, || self.kept_window_now(), || self.now()) => {}
                Some(_) | None => note_owed(&mut self.lanes, &item, verified_service_ms, || {
                    self.env.clock.now_ms()
                }),
            }
            msg_ids.push(item.msg_id);
        }
        // Not before all that waited is noted: a failure until here leaves it to the next read.
        self.lanes.end_waits(now);
        let mut tx = self.tx()?;
        stage_prune_sent(&reader, self.env.clock.as_ref(), &mut tx).await?;
        if self.has_commit_work(&tx) {
            self.commit(tx).await?;
        }
        let mut tx = self.tx()?;
        super::kept::stage_prune_kept_ends(&reader, self.now(), &mut tx).await?;
        if self.has_commit_work(&tx) {
            self.commit(tx).await?;
        }
        Ok(msg_ids)
    }

    /// At a read, for each recipient whose wait is over: note that everything the outbox owes them
    /// is to be sent, and the own `identity.json` if their Dispatch is owed it, as a flush does.
    pub(super) async fn note_waited(&mut self) -> Result<(), AppError> {
        let now = self.now();
        let over = self.lanes.waits_over(now);
        if over.is_empty() {
            return Ok(());
        }
        let items = self.reader().scan::<OutboxItem>(OUT_PREFIX).await?;
        self.note_owed_identities(|to| over.contains(to)).await?;
        self.lanes.end_waits(now);
        self.lanes.asked_to_send();
        let verified_service_ms = self.state.commit.highest_service_ms();
        for (_, item) in items {
            if over.contains(&item.to) {
                note_owed(&mut self.lanes, &item, verified_service_ms, || {
                    self.env.clock.now_ms()
                });
            }
        }
        Ok(())
    }

    /// What became of `msg_ids`, which the outbox held when the app had told its first `told`
    /// events.
    async fn outbox_report(
        &self,
        msg_ids: Vec<String>,
        told: usize,
    ) -> Result<OutboxReport, AppError> {
        let mut report = OutboxReport::default();
        for id in msg_ids {
            let ended = self
                .events
                .pending()
                .iter()
                .skip(told)
                .find_map(|event| match event {
                    AppEvent::MessageUndelivered { msg_id, .. } if *msg_id == id => Some(false),
                    AppEvent::DeliveryUnknown { msg_id, .. } if *msg_id == id => Some(true),
                    _ => None,
                });
            let list = match ended {
                Some(false) => &mut report.undelivered,
                Some(true) => &mut report.unknown,
                None => match self.delivery(&id).await? {
                    Some(Delivery::Failed { .. }) => &mut report.failed,
                    Some(Delivery::Queued { .. }) => &mut report.queued,
                    _ => &mut report.done,
                },
            };
            list.push(id);
        }
        Ok(report)
    }

    /// The delivery of the message `msg_id` that the outbox owes; `None` once it was accepted
    /// or ended, and for one the outbox doesn't hold.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn outbox_delivery(&self, msg_id: &str) -> Result<Option<OutboxDelivery>, AppError> {
        let Some(item) =
            read_outbox(&self.reader(), &self.state.meta, &self.state.cert, msg_id).await?
        else {
            return Ok(None);
        };
        if !item.delivery_pending() {
            return Ok(None);
        }
        let waits = self.delivery_waits(&item).await?;
        Ok(Some(item.owed_delivery(waits)))
    }

    /// Go on with `trying`, the try of the first message due in `lane`, until it asks for
    /// something or ended.
    ///
    /// A try whose own writes are over the store's sizes ([`StoreError::TooLarge`]), the
    /// message's outbox record or its sent copy, would be refused the same way at every
    /// flush: the delivery is given up for good ([`App::give_up_outbox`]), and the lane goes
    /// on. Only the message's own bytes decide that: a failure's text is cut where it is
    /// taken ([`diagnostic`]) and left out of a record that doesn't fit with it
    /// ([`App::save_item`]). A counterparty's directory too large to cache isn't one of its
    /// writes: it is read again at each send instead (`directory.rs`).
    pub(super) async fn flush_item(
        &mut self,
        lane: &mut Lane,
        trying: &mut Trying,
    ) -> Result<Step, AppError> {
        loop {
            match self.try_item(lane, trying).await {
                Ok(Step::Again) => {}
                Err(AppError::Store(StoreError::TooLarge { .. })) => {
                    // The refused commit may have left memory ahead of the store: read it again
                    // before going on.
                    self.reload_now().await?;
                    if let Some(item) = read_outbox(
                        &self.reader(),
                        &self.state.meta,
                        &self.state.cert,
                        &trying.msg_id,
                    )
                    .await?
                    {
                        self.give_up_outbox(item).await?;
                    }
                    return Ok(Step::Over);
                }
                step => return step,
            }
        }
    }

    /// One step of a message's try, by what the outbox holds of it now. A new hold stops what
    /// remains of the try, and a reply grant already written stays.
    async fn try_item(&mut self, lane: &mut Lane, trying: &mut Trying) -> Result<Step, AppError> {
        // Boxed where it is made. A debug build reserves stack, in every caller, for the whole
        // future at each await of it; boxed here, the caller holds a pointer. A send on a
        // small stack needs it (`test_send_runs_on_a_small_stack`).
        Box::pin(async move {
            let failed = lane.failed.take();
            let appended = lane.appended.take();
            let corrected = lane.corrected.take();
            trying.set_authority(self.authority());
            let reader = self.reader();
            let item = read_row(
                &reader,
                &self.state.meta,
                &self.state.cert,
                &trying.msg_id,
                &[],
            )
            .await?;
            let Some(mut item) = item.filter(OutboxItem::delivery_pending) else {
                return Ok(Step::Over);
            };
            let refused = match appended {
                // Accepted is accepted, whatever came to hold the message or end its time meanwhile.
                Some(Ok(answer)) => {
                    finalize_accepted_item(trying, &mut item);
                    self.accept(&item, &answer).await?;
                    return Ok(Step::Over);
                }
                Some(Err(error)) => Some(error),
                None => None,
            };
            // A delivery to a counterparty the host holds, of a message it holds, or one its
            // protocol holds back, isn't tried, a first one or a re-send ([`App::hold_queued`],
            // [`App::hold_message`], [`super::Protocol::may_send`]). Its replay deadline and the
            // firm bound of an undeliverable one still run. Nothing else goes on with the app until
            // the turn ends, so the try asks again only after a request it made itself to the own
            // Dispatch whose answer can change that: a batch, the records the protocol judges by, an
            // append, or any that brought another own document ([`App::before_append`]).
            let held = self.delivery_waits(&item).await?;
            if is_too_old(&item, || self.kept_window_now(), || self.now()) {
                self.give_up_outbox(item).await?;
                return Ok(Step::Over);
            }
            // Nor does a try begin while the recipient's Dispatch has the messages wait.
            if !trying.is_begun()
                && (held
                    || is_recipient_limited(&reader, &self.lanes, &item.to, Some(&item.msg_id))
                        .await?)
            {
                return Ok(Step::Over);
            }
            // Without an answer to its look at its own entry the app asks nobody: the message
            // stays queued, untried. What the recipient answered before counts all the same.
            let answered = failed.is_some() || refused.is_some();
            if !held
                && !answered
                && let Err(why) = self.may_ask_others().await?
            {
                if item.last_error.as_ref() != Some(&why) {
                    item.last_error = Some(why);
                    self.save_item(&item).await?;
                }
                return Ok(Step::Over);
            }
            trying.begin(item.replay_until_ms.is_some());
            let tried = match (failed, refused, corrected) {
                (Some(error), ..) => {
                    handle_try_failure(
                        &reader,
                        &mut self.lanes,
                        &mut self.peer_requests,
                        self.state.meta.identity,
                        lane.reread,
                        trying,
                        &mut item,
                        error,
                        || self.env.clock.now_ms(),
                    )
                    .await?
                }
                (_, Some(error), _) => self.append_failed(lane, trying, &mut item, error).await?,
                _ if held => Tried::Held,
                // Nothing more is asked of a silent Dispatch, so the lane needs no turn for the rest,
                // nor for what a document read again shows.
                _ if lane.silent.is_none()
                    && !trying.rereads()
                    && self.lane_turn_is_over(&lane.mark) =>
                {
                    return Ok(Step::GivesWay);
                }
                (.., Some(corrected)) => {
                    if corrected.appends
                        && let Some(stopped) = self.before_append(trying, &item).await?
                    {
                        stopped
                    } else {
                        Tried::Ask(corrected.request)
                    }
                }
                _ => self.deliver(lane, trying, &mut item).await?,
            };
            let tried = match tried {
                Tried::Ask(_) | Tried::Again | Tried::GivesBack if held => Tried::Held,
                tried => tried,
            };
            match apply_tried(&mut item, trying.unreached, tried, || self.now()) {
                TryOutcome::Step(step) => return Ok(step),
                TryOutcome::Accept(answer) => {
                    finalize_accepted_item(trying, &mut item);
                    self.accept(&item, &answer).await?;
                    return Ok(Step::Over);
                }
                TryOutcome::GiveUp => {
                    self.give_up_outbox(item).await?;
                }
                TryOutcome::KeepRefused => self.keep_refused(&item).await?,
                TryOutcome::Save {
                    check_tries_only,
                    note_refused,
                } => {
                    if !(check_tries_only && differs_in_tries_alone(&reader, &item).await?) {
                        self.save_item(&item).await?;
                    }
                    if note_refused {
                        let now = self.now();
                        self.lanes.note_refused(&item.msg_id, item.to, now);
                    }
                }
            }
            Ok(Step::Over)
        })
        .await
    }

    /// Keep `item`, just refused for good: its delivery ends, and its hold with it.
    async fn keep_refused(&mut self, item: &OutboxItem) -> Result<(), AppError> {
        let reader = self.reader();
        let mut tx = self.tx()?;
        tx.put(&out_key(&item.msg_id), item)?;
        end_delivery(
            &reader,
            &self.state.meta,
            &self.state.cert,
            &item.msg_id,
            &mut tx,
        )
        .await?;
        // The refusal answers only this try: an earlier one may have been accepted with its
        // answer lost, and then the protocol is told so.
        let duty = item.give_up_duty();
        if matches!(duty, Duty::DeliveryUnknown { .. }) {
            let to = self.owners_of_kind(&item.kind);
            self.keep_duty_for(&mut tx, to, duty)?;
        }
        self.commit(tx).await
    }

    /// Write the outbox record `item` after a try. A record the store refuses for its size
    /// with the last failure's text is written without it: the text never decides whether
    /// the message stays queued. One still refused doesn't fit by the message's own bytes,
    /// and the refusal is the caller's ([`App::flush_item`]).
    async fn save_item(&mut self, item: &OutboxItem) -> Result<(), AppError> {
        // Boxed where it is made, as `App::try_item` says.
        Box::pin(async move {
            let mut tx = self.tx()?;
            let saved = match tx.put(&out_key(&item.msg_id), item) {
                Ok(()) => self.commit(tx).await,
                Err(error) => Err(error),
            };
            match saved {
                Err(AppError::Store(StoreError::TooLarge { .. })) if item.last_error.is_some() => {
                    // The refused commit may have left memory ahead of the store.
                    self.reload_now().await?;
                    let mut bare = item.clone();
                    bare.last_error = None;
                    let mut tx = self.tx()?;
                    tx.put(&out_key(&bare.msg_id), &bare)?;
                    self.commit(tx).await
                }
                saved => saved,
            }
        })
        .await
    }

    /// The counterparty's inbox accepted the message: its acceptance is committed at once,
    /// with the message out of the outbox, its sent copy kept for re-sends and what the answer
    /// shows of the counterparty's Dispatch, before anything else is done (Dispatch spec 11).
    /// Then what the answer asks for: the directory read again, the own `identity.json`
    /// delivered.
    async fn accept(&mut self, item: &OutboxItem, answer: &AppendAnswer) -> Result<(), AppError> {
        // Boxed where it is made, as `App::try_item` says.
        Box::pin(async move {
            let at = answer.accepted_at;
            let reader = self.reader();
            let mut tx = self.tx()?;
            stage_accept_sent(
                &reader,
                &self.state.meta,
                &self.state.cert,
                item,
                at,
                &mut tx,
            )
            .await?;
            let own = item.to == self.state.meta.identity;
            if !own {
                let mut peer = read_peer_dispatch(&reader, &item.to).await?;
                peer.last_sent_ms = Some(self.now());
                peer.known_version = answer.known_version;
                super::directory::put_peer(&mut tx, &item.to, &peer)?;
            }
            tx.report(AppEvent::MessageAccepted {
                msg_id: item.msg_id.clone(),
                accepted_at_ms: at,
            });
            self.commit(tx).await?;
            let verified_service_ms = self.state.commit.highest_service_ms();
            requeue_refused_by_peer(
                &reader,
                &mut self.lanes,
                &self.state.meta,
                &self.state.cert,
                verified_service_ms,
                &item.to,
                || self.env.clock.now_ms(),
            )
            .await?;
            if !own {
                let mut tx = self.tx()?;
                if stage_see_directory_version(
                    &reader,
                    &mut self.peer_requests,
                    &item.to,
                    answer.directory_version,
                    &mut tx,
                )
                .await?
                {
                    self.commit(tx).await?;
                }
                // Delivered again whenever the Dispatch shows an older version (Dispatch spec 6.1),
                // once the messages to it went; a failure leaves it to the next send.
                if lacks_own_version(&reader, &item.to, self.state.own_doc.version()).await? {
                    self.lanes.identity_due(item.to);
                }
            }
            Ok(())
        })
        .await
    }

    // ---------------------------------------------------------------------------------
    // The delivery

    /// Whether the reply grant for `pubky` is still to be written: the app knows it
    /// holds none and no kept peer (Dispatch spec 7), and its certificate has `reply.add`. A row
    /// a restore brought back that nothing verified since doesn't count (Dispatch spec 12.4).
    pub(super) async fn reply_grant_owed(&self, pubky: &[u8; 32]) -> Result<bool, AppError> {
        if !self.state.cert.has_permission(Permission::ReplyAdd) {
            return Ok(false);
        }
        Ok(!self.knows(pubky).await?)
    }

    /// The reply grant for `pubky`, unless it isn't owed ([`App::reply_grant_owed`]). It is
    /// written only with no batch kept from an earlier call ahead of it: otherwise the call
    /// fails with [`Refusal::NotNow`] and the item is tried again once they are answered.
    /// A kept batch's settlement may close the delivery's holds, so the entry is never kept
    /// behind one, decided before that settlement ([`App::write_owed_grant`] sends one kept
    /// batch first and reads the holds after it). Nor is it kept when it certainly wasn't
    /// applied: the next try decides it anew, by the holds then.
    async fn grant_reply_if_owed(&mut self, pubky: &[u8; 32]) -> Result<(), AppError> {
        if !self.reply_grant_owed(pubky).await? {
            return Ok(());
        }
        if !read_kept_batches(&self.reader(), &self.state.meta, &self.state.cert)
            .await?
            .is_empty()
        {
            return Err(Refusal::NotNow(
                "the reply grant waits for the batches kept ahead of it".into(),
            )
            .into());
        }
        let grant = OpBatch::new().op(OpKind::AllowPut {
            pubky: *pubky,
            reason: PeerReason::Reply,
        });
        match self.submit_batch(grant).await {
            Ok(_) => Ok(()),
            Err(error) => Err(forget_unapplied(error, &mut self.commit_writer()).await?),
        }
    }

    /// The next step of a delivery (module docs), by what the app holds now: first the reply
    /// grant, then what it needs of the recipient's servers, one request at a time, then the seal
    /// and the append.
    async fn deliver(
        &mut self,
        lane: &mut Lane,
        trying: &mut Trying,
        item: &mut OutboxItem,
    ) -> Result<Tried, AppError> {
        // Boxed where it is made, as `App::try_item` says.
        Box::pin(async move {
            if let Some(stopped) = self.write_owed_grant(item, trying.by_deadline()).await? {
                return Ok(stopped);
            }
            let to = item.to;
            let own = to == self.state.meta.identity;
            if own && let Some(why) = self.lanes.own_silent() {
                return Ok(Tried::Queued(why.to_owned()));
            }
            if let Some(why) = &lane.silent {
                trying.unreached = true;
                return Ok(Tried::Queued(why.clone()));
            }
            // A fresh copy that another read brought meanwhile stands for the one the lane couldn't
            // read.
            let read = self.lanes.just_read(&to, self.now());
            let brought_none = matches!(read, Some(Brought::Nothing | Brought::Cut));
            trying.unreached = brought_none && self.read_is_due(&to).await?;
            let is_in_doubt = trying.rereads() && read.is_none();
            let doc = match lane_doc(
                &self.reader(),
                &self.lanes,
                self.state.meta.identity,
                &self.state.own_doc,
                self.now(),
                &to,
            )
            .await
            {
                Ok(Some(doc)) if !is_in_doubt => doc,
                Ok(_) => return Ok(self.ask_lane_doc(lane).map_or(Tried::GivesWay, Tried::Ask)),
                Err(error) => return queued_or(error),
            };
            if let Some(reread) = trying.take_reread() {
                let (record_reread, outcome) = resolve_reread(reread, &doc, self.authority(), read);
                if record_reread {
                    let now = self.now();
                    self.peer_requests.note_peer_reread(to, now);
                }
                match outcome {
                    RereadOutcome::Continue => {}
                    RereadOutcome::TakeStaleKey(current) => {
                        self.take_stale_key(&to, &doc, &current).await?;
                    }
                    RereadOutcome::ReadAgain(refusal) => {
                        trying.set_reread(Reread::NotHosted(refusal));
                        return Ok(self.ask_lane_doc(lane).map_or(Tried::GivesWay, Tried::Ask));
                    }
                    RereadOutcome::Stop(tried) => return Ok(tried),
                }
            }
            // A recipient that continually changes its document waits for the next flush.
            if trying.needs_directory_reread(&self.peer_requests, &doc)
                && std::mem::replace(&mut lane.reread, true)
            {
                let why = "Dispatch spec 8.1: each read of the recipient's directory was out of \
                           date when it came";
                lane.silent = Some(why.to_owned());
                trying.unreached = true;
                return Ok(Tried::Queued(why.to_owned()));
            }
            // What an earlier address was given says nothing about this one, nor does the delivery of
            // an earlier own document: the certificate presented now may only be in the newer one.
            trying.note_target((Address::of(&doc), self.state.own_doc.version()));
            if !own && !self.lane_fits_at(lane, &doc.inbox().url) {
                return Ok(Tried::GivesBack);
            }
            if let Some(sealed) = &item.sealed
                && !seal_still_valid(sealed, item.envelope_sent, &doc)
            {
                item.sealed = None;
            }
            // Each request to the recipient's Dispatch presents the message's invite code: the
            // delivery of the own `identity.json`, the directory read and the append. To the own
            // identity none does (Dispatch wire 7.4.3, 7.4.5, 7.4.10).
            let invite = item.invite_code.clone().filter(|_| !own);
            let hands_over = match trying.own_identity() {
                _ if own => false,
                OwnIdentity::IfOlder => self.owes_identity(&to).await?,
                OwnIdentity::Needed => true,
                OwnIdentity::Delivered | OwnIdentity::DeliveredAgain => false,
            };
            if hands_over {
                return asked(self.ask_hand_over(&to, &doc, invite));
            }
            let mut routed = None;
            if item.sealed.is_none() {
                // Read by its signed common fields, as every kept copy is ([`own_message`]): the
                // body rules judged it when it was queued, and a changed rule never stops it.
                let plaintext = item.plaintext()?;
                let message =
                    super::protocols::kept_message(plaintext.json()).ok_or_else(store_corrupt)?;
                if own {
                    match self.routes(&to, &message, None).await {
                        Ok(found) => routed = Some(found),
                        Err(error) => {
                            self.lanes.note_own_silent(&error);
                            return queued_or(error);
                        }
                    }
                } else {
                    // A cached directory that leaves no app is read again once before the
                    // recipient counts as unreachable (Dispatch spec 8.1).
                    let read = trying.held_directory();
                    let cached = match read {
                        Some(_) => None,
                        None => read_usable_directory(&self.reader(), &to, &doc).await?,
                    };
                    if let Some(directory) = read.or(cached.as_ref()) {
                        let reader = self.reader();
                        let now = self.now();
                        let mut tx = self.tx()?;
                        let routes = Box::pin(stage_choose_routes(
                            &reader,
                            &self.state.meta,
                            &self.protocols,
                            &to,
                            &doc,
                            directory,
                            &message,
                            now,
                            &mut self.events,
                            &mut tx,
                        ))
                        .await?;
                        self.commit(tx).await?;
                        if !routes.is_empty() {
                            routed = Some((routes, directory.apps_version));
                        } else if read.is_some() {
                            return queued_or(no_reachable_app());
                        }
                    }
                    if routed.is_none() {
                        return asked(self.ask_directory(&to, &doc, invite));
                    }
                }
            }
            if let Some(stopped) = self.judge_deadline(item, trying.by_deadline()).await? {
                return Ok(stopped);
            }
            // The append that uses up the code is never given up for others.
            if !own && item.invite_code.is_some() && !self.lane_may_stay(lane) {
                return Ok(Tried::GivesBack);
            }
            trying.clear_directory();
            let sealed = match routed {
                Some((routes, apps_version)) => match seal(item, &doc, &routes, apps_version) {
                    Ok(sealed) => Some(sealed),
                    Err(error) => return queued_or(error),
                },
                None => None,
            };
            self.append(lane, trying, item, &doc, sealed).await
        })
        .await
    }

    /// Whether the replay deadline of `item` still lets it go, by a service time read for it if
    /// none was verified lately. Returns what stops the try.
    async fn judge_deadline(
        &mut self,
        item: &OutboxItem,
        by_deadline: bool,
    ) -> Result<Option<Tried>, AppError> {
        // A delivery with a replay deadline, one whose envelope may already have been sent,
        // one a restore put back, one `queue_stored` queued, or a re-send, goes only by it,
        // judged at the later of the device clock and a service time verified lately
        // (Dispatch spec 11). Without one, delivery waits rather than trusting the device clock
        // alone (Dispatch spec 10.1).
        let Some(deadline) = item.replay_until_ms.filter(|_| by_deadline) else {
            return Ok(None);
        };
        if !self.is_fresh(self.time_fresh_at.as_ref())
            && let Some(why) = self.lanes.own_silent()
        {
            return Ok(Some(Tried::Untimed(why.to_owned())));
        }
        let sampled = self.fresh_service_time().await;
        if matches!(&sampled, Err(error) if is_local(error)) {
            return sampled.map(|()| None);
        }
        // A refusal shows a time too.
        if self.kept_window_now() > deadline {
            return Ok(Some(Tried::Withdraw));
        }
        if let Err(error) = sampled {
            self.lanes.note_own_silent(&error);
            return Ok(Some(Tried::Untimed(diagnostic(&error))));
        }
        Ok(None)
    }

    /// Write the reply grant a delivery owes, if it owes one. It asks nothing of the recipient's
    /// servers, so the grant depends on no answer of theirs (Dispatch spec 7). Each step asks
    /// anew whether one is owed until the envelope goes, as the grant the app holds may be
    /// removed while the recipient can't be reached. Returns what stops the try.
    async fn write_owed_grant(
        &mut self,
        item: &OutboxItem,
        by_deadline: bool,
    ) -> Result<Option<Tried>, AppError> {
        if !item.grant_reply || item.resend_queued {
            return Ok(None);
        }
        // A backup or a kept batch may carry an outstanding entry. Only this message's
        // signed content can authorize it, even on the first try after a restore.
        let plaintext = item.plaintext()?;
        let message = super::protocols::kept_message(plaintext.json()).ok_or_else(store_corrupt)?;
        if message.to == self.state.meta.identity
            || !self.protocols.adds_reply(&message, &plaintext)
            || !self.reply_grant_owed(&item.to).await?
        {
            return Ok(None);
        }
        // Nothing is sent to an identity seen equivocating, so nothing is granted for it
        // either (Dispatch spec 4.3). The try only looks for a newer document of theirs.
        if self.has_equivocated(&item.to).await? {
            return Ok(None);
        }
        if let Some(stopped) = self.judge_deadline(item, by_deadline).await? {
            return Ok(Some(stopped));
        }
        if let Some(why) = self.lanes.own_silent() {
            return Ok(Some(Tried::Queued(why.to_owned())));
        }
        // The reply grant is a write, and a write first sends batches kept from earlier
        // calls, whose settlement may commit local policy the holds read. So those go
        // first and the holds are read again after them: the entry goes by this one
        // decision, with nothing kept settled after it.
        let mut granted = Ok(());
        if !read_kept_batches(&self.reader(), &self.state.meta, &self.state.cert)
            .await?
            .is_empty()
        {
            let resumed = self.resume_kept(super::batch::KEPT_RESENDS_PER_WRITE, None);
            granted = match resumed.await {
                Err(error) if is_local(&error) => return Err(error),
                resumed => resumed.map(drop),
            };
            if self.delivery_waits(item).await? {
                return Ok(Some(Tried::Held));
            }
        }
        if granted.is_ok() {
            granted = self.grant_reply_if_owed(&item.to).await;
        }
        match granted {
            Ok(()) => Ok(self.delivery_waits(item).await?.then_some(Tried::Held)),
            Err(error) if is_local(&error) => Err(error),
            Err(error) => {
                self.lanes.note_own_silent(&error);
                Ok(Some(classify_grant_error(&error)))
            }
        }
    }

    /// Append the envelope `sealed` now, or without one the envelope sent before, unless a hold or the
    /// replay deadline stops it. Boxed where it is made, as `App::try_item` says.
    async fn append(
        &mut self,
        lane: &mut Lane,
        trying: &mut Trying,
        item: &mut OutboxItem,
        doc: &IdentityDoc,
        sealed: Option<Sealed>,
    ) -> Result<Tried, AppError> {
        Box::pin(async move {
            if let Some(stopped) = self.before_append(trying, item).await? {
                return Ok(stopped);
            }
            // Commit the envelope, possible delivery and its replay deadline (anchored at this
            // first possible send unless the item already carries one) immediately before the
            // transport call, so a crash or lost answer can neither be reported as definite
            // non-delivery nor outlive the duplicate window (Dispatch spec 11). An envelope that
            // was stopped before this goes nowhere: the recipient may have removed an app since.
            let new = sealed.is_some();
            let sent = || item.sealed.clone().filter(|_| item.envelope_sent);
            let Some(sealed) = sealed.or_else(sent) else {
                return Ok(Tried::Queued("not sealed".into()));
            };
            if new {
                if item.replay_until_ms.is_none() {
                    item.replay_until_ms = Some(replay_deadline(self.now()));
                }
                item.envelope_sent = true;
                item.sealed = Some(sealed.clone());
                item.grant_reply = false;
                self.save_item(item).await?;
            }
            // Persisting the possible send may also have used the remaining window.
            if trying.by_deadline()
                && let Some(stopped) = self.replay_deadline_decision(item, None)
            {
                return Ok(stopped);
            }
            let (envelope, apps_version) =
                (sealed.envelope.as_bytes().to_vec(), sealed.apps_version);
            if item.to != self.state.meta.identity {
                let client = Arc::new(self.peer_client(&item.to, doc)?);
                let (asks, invite) = (Arc::clone(&client), item.invite_code.clone());
                let start = async move {
                    let invite = invite.as_deref();
                    asks.start_append(envelope, apps_version, invite).await
                };
                let finish = async move |started| {
                    let result = match started {
                        Ok(call) => client.finish_append(call).await,
                        Err(error) => Err(error),
                    };
                    Came::Appended(result.map_err(Into::into))
                };
                let redeems = item.invite_code.is_some();
                return Ok(Tried::Ask(lane_request(
                    self.env.transport.as_ref(),
                    self.authority(),
                    Address::of(doc),
                    true,
                    redeems,
                    start,
                    finish,
                )));
            }
            // The own Dispatch is asked with the app, as for every other write.
            let started = self.client.start_append(envelope, apps_version, None).await;
            let result = match self.take(started).await {
                Ok(call) => {
                    if call.needs_retry() {
                        // Keep the first authenticated response before another decision;
                        // a withheld timestamp retry is not a failed or accepted delivery.
                        self.keep_observations().await?;
                        if self.delivery_waits(item).await? {
                            return Ok(Tried::Held);
                        }
                        if let Some(stopped) = self.before_append(trying, item).await? {
                            return Ok(stopped);
                        }
                    }
                    let answer = self.client.finish_append(call).await;
                    self.take(answer).await
                }
                Err(error) => Err(error),
            };
            match result {
                Ok(answer) => Ok(Tried::Accepted(answer)),
                Err(error) => self.append_failed(lane, trying, item, error).await,
            }
        })
        .await
    }

    /// The append was refused, or its answer lost.
    async fn append_failed(
        &mut self,
        lane: &mut Lane,
        trying: &mut Trying,
        item: &mut OutboxItem,
        error: AppError,
    ) -> Result<Tried, AppError> {
        let own = item.to == self.state.meta.identity;
        if matches!(
            &error,
            AppError::Dispatch(ClientError::Dispatch {
                code: ErrorCode::StaleKey,
                ..
            })
        ) {
            // The refusal is final for these bytes (Dispatch wire 7.6).
            item.sealed = None;
            if trying.at_reseal_cap() {
                // What this try learnt gave no seal the service takes, so the next one starts
                // with a read of the directory. One commit for both: an app that ends here
                // never seals again from the same copy.
                let reader = self.reader();
                let mut tx = self.tx()?;
                tx.put(&out_key(&item.msg_id), &*item)?;
                mark_directory_stale_in(&reader, &mut self.peer_requests, &mut tx, &item.to)
                    .await?;
                self.commit(tx).await?;
            } else {
                self.save_item(item).await?;
            }
        }
        match error {
            AppError::Dispatch(ClientError::Dispatch {
                code: ErrorCode::StaleKey,
                current,
                ..
            }) if trying.can_reseal() => {
                trying.note_reseal();
                let doc = match identity::held_copy(&self.reader(), &item.to).await? {
                    Some((doc, _)) if !own => doc,
                    _ => self.state.own_doc.clone(),
                };
                if !own && !lane.reread && names_unlisted_app(&item.to, &doc, &current) {
                    trying.set_reread(Reread::NewApp(current));
                    return Ok(Tried::GivesBack);
                }
                self.take_stale_key(&item.to, &doc, &current).await?;
                Ok(Tried::Again)
            }
            AppError::Dispatch(ClientError::Dispatch {
                code: ErrorCode::IdentityNeeded,
                ..
            }) if !own && trying.request_own_identity_if_allowed() => Ok(Tried::Again),
            AppError::Dispatch(ClientError::Dispatch {
                code: ErrorCode::Moved,
                ..
            }) => {
                self.mark_directory_stale(&item.to).await?;
                // Sent at the new service once the recipient's identity.json names it
                // (Dispatch spec 11). The app follows its own by itself.
                let why = "moved".to_owned();
                if own {
                    return Ok(Tried::Queued(why));
                }
                plan_reread(
                    &self.reader(),
                    self.peer_requests.read_count(),
                    lane.reread,
                    trying,
                    &item.to,
                    why,
                    false,
                )
                .await
            }
            error => {
                handle_try_failure(
                    &self.reader(),
                    &mut self.lanes,
                    &mut self.peer_requests,
                    self.state.meta.identity,
                    lane.reread,
                    trying,
                    item,
                    error,
                    || self.env.clock.now_ms(),
                )
                .await
            }
        }
    }

    /// Whether the delivery of an outbox message waits: the host holds its counterparty
    /// ([`App::hold_queued`]) or the message itself ([`App::hold_message`]), or its protocol
    /// holds it back ([`super::Protocol::may_send`]). Every try of a delivery asks this at each
    /// turn of the recipient's lane ([`App::try_item`]), so none passes any of the holds.
    async fn delivery_waits(&self, item: &OutboxItem) -> Result<bool, AppError> {
        if item.to == self.state.meta.identity && self.recovery_required().is_some() {
            return Ok(true);
        }
        // The protocol is asked last, only about a message nothing else holds.
        Ok(read_delivery_holds(&self.reader(), item).await?.any() || !self.may_send(item))
    }

    /// Whether the protocol of an outbox message's kind lets it go out now
    /// ([`super::Protocol::may_send`]). A message whose kind no protocol owns goes to its
    /// try; unreadable plaintext or unavailable protocol evidence keeps the delivery held.
    fn may_send(&self, item: &OutboxItem) -> bool {
        // Retained-copy validation binds this routing kind to the authenticated JSON.
        // An absent owner supplies no body rules and imposes no protocol hold.
        let Some(owner) = self.protocols.of_kind(&item.kind) else {
            return true;
        };
        self.with_delivery(item, owner, |delivery| {
            owner.protocol.may_send(delivery).unwrap_or(false)
        })
        .unwrap_or(false)
    }

    fn with_delivery<T>(
        &self,
        item: &OutboxItem,
        owner: &super::protocols::Registered,
        use_view: impl FnOnce(&DeliveryView<'_>) -> T,
    ) -> Option<T> {
        let plaintext = item.plaintext().ok()?;
        // Retained copies use the authenticated common fields even when the owner's body
        // rules have changed since the message was signed.
        let message = super::protocols::kept_message(plaintext.json())?;
        let local = super::LocalView::new(
            self.state.meta.identity,
            self.state.meta.app_id,
            self.session.read_only(),
            self.session.ns(),
            &owner.name,
        );
        let delivery = DeliveryView {
            message: &message,
            plaintext: &plaintext,
            origin: item.origin,
            resend: item.resend_queued,
            local,
            cert: &self.state.cert,
            recovery_from: self.state.own_doc.body().recovery_from,
            naming: &self.state.naming,
            store: self.session.read_only(),
            ns: self.session.ns(),
            clock: self.env.clock.as_ref(),
        };
        Some(use_view(&delivery))
    }

    fn replay_deadline_decision(
        &self,
        item: &OutboxItem,
        decision: Option<Tried>,
    ) -> Option<Tried> {
        evaluate_replay_deadline(
            item.replay_until_ms,
            || self.kept_window_now(),
            || {
                self.time_fresh_at.as_ref().and_then(|sample| {
                    let elapsed = self.clock.elapsed(&sample.local)?;
                    Some(
                        sample
                            .service_ms
                            .saturating_add(elapsed)
                            .max(sample.local.at_ms.saturating_add(elapsed)),
                    )
                })
            },
            decision,
        )
    }

    /// Check every append after preparation, including a signed timestamp retry and a protocol
    /// that requests no records: by its protocol, by what the app acts by, and by its replay
    /// deadline (Dispatch spec 11).
    async fn before_append(
        &mut self,
        trying: &mut Trying,
        item: &OutboxItem,
    ) -> Result<Option<Tried>, AppError> {
        let decision = self.judge_append(item).await?;
        // A request of the step to the own Dispatch, for its own entry, a time, its apps or the
        // records, may have brought another own document. Whether the message goes, and where, is
        // decided anew by that one.
        if trying.authority() != self.authority() {
            return Ok(Some(Tried::Again));
        }
        if trying.by_deadline() {
            Ok(self.replay_deadline_decision(item, decision))
        } else {
            Ok(decision)
        }
    }

    /// What the protocol of `item` says of the append by the records it names, read now
    /// ([`super::Protocol::append_records`]). Read only this message owner's registered
    /// policies and keep their observations in this attempt. A retry, including the signed
    /// timestamp retry, starts here anew.
    async fn judge_append(&mut self, item: &OutboxItem) -> Result<Option<Tried>, AppError> {
        let Some(owner) = self.protocols.of_kind(&item.kind).cloned() else {
            return Ok(None);
        };
        let Some(Ok(targets)) =
            self.with_delivery(item, &owner, |d| owner.protocol.append_records(d))
        else {
            return Ok(Some(Tried::Held));
        };
        if targets.is_empty() {
            return Ok(None);
        }
        if !validate_append_targets(&owner, &self.protocols, &self.state.cert, &targets) {
            return Ok(Some(Tried::Held));
        }
        if let Some(why) = self.lanes.own_silent() {
            return Ok(Some(Tried::Queued(why.to_owned())));
        }
        let mut records = Vec::with_capacity(targets.len());
        for target in targets {
            let (read, _, failed) = Box::pin(self.read_record_failing(&target)).await?;
            if let Some(error) = &failed {
                self.lanes.note_own_silent(error);
            }
            records.push((target, read));
        }
        if self.delivery_waits(item).await? {
            return Ok(Some(Tried::Held));
        }
        Ok(
            match self.with_delivery(item, &owner, |d| owner.protocol.judge_append(d, &records)) {
                Some(Ok(AppendDecision::Send)) => None,
                Some(Ok(AppendDecision::Withdraw)) => Some(Tried::Withdraw),
                _ => Some(Tried::Held),
            },
        )
    }

    /// What the app acts by: the hashes of its own `identity.json` and of its certificate.
    pub(super) fn authority(&self) -> [[u8; 32]; 2] {
        [self.state.own_doc.hash(), self.state.cert.hash()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_send_outgoing_debug_shows_only_the_kind() {
        let mut body = Map::new();
        body.insert("text".into(), Value::String("secret".into()));
        let message = OutgoingMessage::new([1; 32], "sample.note", body);
        assert_eq!(format!("{message:?}"), "OutgoingMessage(sample.note)");
    }

    /// A re-send of a message accepted at 1000, with an envelope sealed for it.
    fn resend_item() -> OutboxItem {
        OutboxItem {
            origin: DeliveryOrigin::Original,
            to: [1; 32],
            kind: "sample.note".into(),
            msg_id: "m1".into(),
            plaintext: Vec::new(),
            notify: false,
            invite_code: None,
            grant_reply: false,
            sealed: Some(Sealed {
                envelope: pubky_dispatch_core::envelope::seal_retained(
                    &[1; 32],
                    &[pubky_dispatch_core::envelope::Recipient::new(
                        pubky_dispatch_core::keys::ReceiveKey::generate(0)
                            .unwrap()
                            .public,
                    )],
                    &[],
                    false,
                )
                .unwrap(),
                apps_version: 1,
                origin: "https://bob.example".into(),
                generation: 1,
            }),
            failed: None,
            last_error: None,
            tries: 1,
            queued_ms: 500,
            undeliverable_ms: None,
            undeliverable_reason: None,
            undeliverable_last_ms: None,
            undeliverable_tries: 0,
            resend_queued: true,
            replay_until_ms: Some(1_000 + SENT_RETENTION_MS),
            envelope_sent: true,
            unreached: false,
        }
    }

    #[test]
    fn test_outbox_retry_ignores_only_tries_in_the_stored_row() {
        use crate::app::state::{decode, encode};

        let mut retry = resend_item();
        retry.unreached = true;
        let bytes = encode(&retry).unwrap();
        let stored = || decode::<OutboxItem>(&bytes).unwrap();
        assert!(stored().same_except_tries(&retry));
        retry.tries += 1;
        assert!(stored().same_except_tries(&retry));

        let changes: [fn(&mut OutboxItem); 7] = [
            |item| item.plaintext.push(1),
            |item| item.sealed.as_mut().unwrap().generation += 1,
            |item| item.last_error = Some("unavailable".into()),
            |item| item.unreached = false,
            |item| item.resend_queued = false,
            |item| item.undeliverable_reason = Some(UndeliverableReason::NotHosted),
            |item| item.replay_until_ms = None,
        ];
        for change in changes {
            let mut changed = retry.clone();
            change(&mut changed);
            assert!(!stored().same_except_tries(&changed));
        }
    }

    /// A message never accepted, tried once.
    fn first_item() -> OutboxItem {
        OutboxItem {
            resend_queued: false,
            ..resend_item()
        }
    }

    /// `item`, refused for good.
    fn refused(item: OutboxItem) -> OutboxItem {
        OutboxItem {
            failed: Some(("bad_request".into(), 1)),
            ..item
        }
    }

    /// Set back, the clock starts the count of the refusals over, and never moves the end of
    /// the wait: the earliest first refusal it showed stands.
    #[test]
    fn test_outbox_refusals_with_the_clock_set_back_keep_the_first_time() {
        let mut item = first_item();
        let mut refuse = |now| {
            item.count_undeliverable(now, UndeliverableReason::NotHosted);
            (item.undeliverable_ms, item.undeliverable_tries)
        };
        let start = 100 * DAY_MS;
        assert_eq!(refuse(start), (Some(start), 1));
        assert_eq!(refuse(start + 20 * DAY_MS), (Some(start), 2));
        assert_eq!(refuse(start + 20 * DAY_MS - 60_000), (Some(start), 1));
        assert_eq!(refuse(start - DAY_MS), (Some(start - DAY_MS), 1));
    }

    /// Every row of the restore's table (`STATE.md`, "A restore decides on each message"):
    /// what the store holds of the message down, what the backup carries of it across.
    #[test]
    fn test_outbox_restored_decides_every_row_of_the_table() {
        use BackupCopy as B;
        use LiveCopy as L;
        use Restored::{Backup, BackupGoesOn, BackupHeld, Ended, GoesOn, Stands, StandsHeld};
        let backups = [B::Nothing, B::FirstSend, B::Resend, B::Failed];
        let table = [
            (L::Nothing, [Stands, BackupHeld, BackupHeld, Backup]),
            (L::Accepted, [Stands, Stands, BackupHeld, Stands]),
            (L::GivenUp, [Stands; 4]),
            (L::FirstSend, [StandsHeld, GoesOn, BackupGoesOn, Backup]),
            (L::Resend, [StandsHeld, GoesOn, GoesOn, StandsHeld]),
            (L::Failed, [Stands, Stands, BackupHeld, Stands]),
        ];
        // The same, where the delivery was told given up: none is owed, and what the store
        // ended or the backup carries refused for good stands.
        let told = [
            (L::Nothing, [Stands, Ended, Ended, Backup]),
            (L::Accepted, [Stands; 4]),
            (L::GivenUp, [Stands; 4]),
            (L::FirstSend, [Ended, Ended, Ended, Backup]),
            (L::Resend, [Ended; 4]),
            (L::Failed, [Stands; 4]),
        ];
        for (rows, is_told) in [(table, false), (told, true)] {
            for (live, outcomes) in rows {
                for (backup, outcome) in backups.into_iter().zip(outcomes) {
                    assert_eq!(
                        restored(live, backup, is_told),
                        outcome,
                        "{live:?}, {backup:?}, told: {is_told}"
                    );
                }
            }
        }
    }

    /// An outbox record of each shape a store or a backup holds: owed its first delivery,
    /// owed a re-send, and either refused for good.
    fn shapes() -> [OutboxItem; 4] {
        [
            first_item(),
            resend_item(),
            refused(first_item()),
            refused(resend_item()),
        ]
    }

    /// The rules of a restore hold in every cell of its table, checked on the record each
    /// cell leaves and not on the table: for every shape of the store's record or mark,
    /// every shape of the backup's record, told or not, and either copy's deadline the
    /// earlier.
    #[test]
    fn test_outbox_restored_keeps_its_rules_in_every_cell() {
        const BASELINE: u64 = 1_000_000;
        // What the store holds: a record, or only a mark.
        let mut stores: Vec<(LiveCopy, Option<OutboxItem>)> = vec![
            (LiveCopy::Nothing, None),
            (LiveCopy::Accepted, None),
            (LiveCopy::GivenUp, None),
        ];
        for item in shapes() {
            let store = LiveOutbox {
                items: [(item.msg_id.clone(), item.clone())].into_iter().collect(),
                ..LiveOutbox::default()
            };
            stores.push((store.copy(&item.msg_id), Some(item)));
        }
        let mut backups: Vec<Option<OutboxItem>> = vec![None];
        backups.extend(shapes().into_iter().map(Some));
        let pending =
            |item: &Option<OutboxItem>| item.as_ref().is_some_and(|i| i.delivery_pending());
        // A copy that says the recipient accepted the message before.
        let accepted = |item: &Option<OutboxItem>| item.as_ref().is_some_and(|i| i.resend_queued);
        let failed = |item: &Option<OutboxItem>| item.as_ref().is_some_and(|i| i.failed.is_some());
        let mut cells = BTreeSet::new();
        for (live, newest) in &stores {
            for carried in &backups {
                for told in [false, true] {
                    for (store_until, backup_until) in
                        [(Some(300), Some(500)), (Some(500), Some(300)), (None, None)]
                    {
                        // Each copy with its own deadline and its own count of tries, so
                        // the record a cell leaves says which copy it came from.
                        let newest = newest.clone().map(|mut item| {
                            item.replay_until_ms = store_until.map(|ms| BASELINE + ms);
                            item.tries = 7;
                            item
                        });
                        let carried = carried.clone().map(|mut item| {
                            item.replay_until_ms = backup_until.map(|ms| BASELINE + ms);
                            item.tries = 3;
                            item
                        });
                        let backup = carried
                            .as_ref()
                            .map_or(BackupCopy::Nothing, OutboxItem::backup_copy);
                        let decision = restored(*live, backup, told);
                        let cell = format!("{live:?}, {backup:?}, told: {told}: {decision:?}");
                        cells.insert((format!("{live:?}"), format!("{backup:?}"), told));
                        let result =
                            match decision.record(newest.as_ref(), carried.as_ref(), BASELINE) {
                                Rewrite::Leave => newest.clone(),
                                Rewrite::Put(item) => Some(*item),
                                Rewrite::Delete => None,
                            };
                        let (live_owes, backup_owes, owes) =
                            (pending(&newest), pending(&carried), pending(&result));
                        let held = owes && decision.holds();
                        // A give-up already told is never undone: no delivery is owed,
                        // held or not.
                        assert!(!told || !owes, "told, and owed again: {cell}");
                        // Delivered on the restore's own word only where both owe it.
                        assert!(
                            !owes || held || (live_owes && backup_owes),
                            "delivered where one side doesn't owe it: {cell}"
                        );
                        // A delivery the store owes doesn't vanish: it stays owed, unless it
                        // was told given up, or the backup knows a first delivery refused for good.
                        if live_owes && !told {
                            let refused_since = !accepted(&newest) && failed(&carried);
                            assert!(
                                owes || refused_since,
                                "the store's delivery is lost: {cell}"
                            );
                            // Then the backup's record is the one that stays.
                            let tries = |item: &Option<OutboxItem>| item.as_ref().map(|i| i.tries);
                            assert!(
                                !refused_since || tries(&result) == tries(&carried),
                                "{cell}"
                            );
                        }
                        // Nor does one the backup owes: it stays owed, unless it was told
                        // given up, the store gave it up, or the store knows a first
                        // delivery ended.
                        if backup_owes && !told {
                            let ended_since = !accepted(&carried)
                                && matches!(live, LiveCopy::Accepted | LiveCopy::Failed);
                            assert!(
                                owes || *live == LiveCopy::GivenUp || ended_since,
                                "the backup's delivery is lost: {cell}"
                            );
                        }
                        // The store's record goes only where the delivery was told given up,
                        // and never one that says it was refused for good.
                        if result.is_none() && newest.is_some() {
                            assert!(told && !failed(&newest), "{cell}");
                        }
                        // A restore never moves a replay deadline later: the record it
                        // leaves owed goes by the earliest deadline of every copy owed a
                        // delivery, and of the backup's time for one the backup brings.
                        if let Some(result) = result.as_ref().filter(|_| owes) {
                            let until = result.replay_until_ms;
                            let no_later = |bound: u64| until.is_some_and(|until| until <= bound);
                            for copy in [&newest, &carried].into_iter().flatten() {
                                if let Some(bound) =
                                    copy.replay_until_ms.filter(|_| copy.delivery_pending())
                                {
                                    assert!(no_later(bound), "{cell}");
                                }
                            }
                            if backup_owes {
                                assert!(no_later(BASELINE + SENT_RETENTION_MS), "{cell}");
                            }
                            // The store's record is the one that stays, but where the
                            // backup's knows an acceptance the store's doesn't.
                            let from = match (&newest, &carried) {
                                (Some(newest), Some(carried))
                                    if !newest.resend_queued && carried.resend_queued =>
                                {
                                    carried
                                }
                                (Some(newest), _) if newest.delivery_pending() => newest,
                                (_, Some(carried)) => carried,
                                (Some(newest), None) => newest,
                                (None, None) => unreachable!("a record from no copy"),
                            };
                            assert_eq!(result.tries, from.tries, "{cell}");
                        }
                    }
                }
            }
        }
        assert_eq!(cells.len(), 48, "every cell of the table");
    }

    /// A record is read as the copy the table takes it for, in the store and in a backup.
    #[test]
    fn test_outbox_copy_of_a_record_is_its_place_in_the_table() {
        let cases = [
            (first_item(), LiveCopy::FirstSend, BackupCopy::FirstSend),
            (resend_item(), LiveCopy::Resend, BackupCopy::Resend),
            (refused(first_item()), LiveCopy::Failed, BackupCopy::Failed),
            (refused(resend_item()), LiveCopy::Failed, BackupCopy::Failed),
        ];
        for (item, live, backup) in cases {
            assert_eq!(item.backup_copy(), backup);
            let store = LiveOutbox {
                items: [(item.msg_id.clone(), item)].into_iter().collect(),
                // Its marks don't speak over its record.
                accepted: ["m1".to_owned()].into_iter().collect(),
                given_up: ["m1".to_owned()].into_iter().collect(),
                ..LiveOutbox::default()
            };
            assert_eq!(store.copy("m1"), live);
        }
        let marks = |accepted: bool, given_up: bool| LiveOutbox {
            accepted: accepted.then(|| "m1".to_owned()).into_iter().collect(),
            given_up: given_up.then(|| "m1".to_owned()).into_iter().collect(),
            ..LiveOutbox::default()
        };
        assert_eq!(marks(false, false).copy("m1"), LiveCopy::Nothing);
        assert_eq!(marks(true, false).copy("m1"), LiveCopy::Accepted);
        assert_eq!(marks(false, true).copy("m1"), LiveCopy::GivenUp);
        assert_eq!(marks(true, true).copy("m1"), LiveCopy::Accepted);
    }

    #[test]
    fn test_outbox_drop_duty_tells_only_a_pending_delivery() {
        // A re-send pending: it ends.
        assert!(matches!(
            resend_item().drop_duty(),
            Some(Duty::MessageUndelivered { resend: true, .. })
        ));
        // Never accepted: the first delivery ends.
        assert!(matches!(
            first_item().drop_duty(),
            Some(Duty::DeliveryUnknown { .. })
        ));
        // Nothing owed: nothing told.
        assert!(refused(first_item()).drop_duty().is_none());
        assert!(refused(resend_item()).drop_duty().is_none());
    }

    #[test]
    fn test_outbox_replay_no_later_than_keeps_the_earlier_deadline() {
        let with = |deadline| {
            let mut item = first_item();
            item.replay_until_ms = deadline;
            item
        };
        for (own, other, kept) in [
            (Some(9_000), Some(5_000), Some(5_000)),
            (Some(5_000), Some(9_000), Some(5_000)),
            (None, Some(5_000), Some(5_000)),
            (Some(5_000), None, Some(5_000)),
            (None, None, None),
        ] {
            let mut item = with(own);
            item.replay_no_later_than(&with(other));
            assert_eq!(item.replay_until_ms, kept, "{own:?} and {other:?}");
        }
    }

    #[test]
    fn test_outbox_give_up_is_unknown_unless_no_request_can_have_carried_it() {
        // A message never accepted here, never sealed, and held by no other store.
        let unsent = || {
            let mut item = first_item();
            item.sealed = None;
            item.envelope_sent = false;
            item.replay_until_ms = None;
            item
        };
        let restored = || {
            let mut item = unsent();
            item.replay_until(5_000);
            item
        };
        let mut sent = unsent();
        sent.envelope_sent = true;
        let mut stored_copy = unsent();
        stored_copy.origin = DeliveryOrigin::Reconstructed;
        stored_copy.replay_until_ms = Some(9_000);
        let mut resend_of_restored = restored();
        resend_of_restored.resend_queued = true;
        // `Some(resend)` for `MessageUndelivered`, `None` for `DeliveryUnknown`.
        let cases = [
            ("every try refused before sending", unsent(), Some(false)),
            ("a 403 or withdrawal after a sent try", sent, None),
            ("put back by a restore", restored(), None),
            ("a queue_stored copy", stored_copy, None),
            (
                "a re-send of a restored copy",
                resend_of_restored,
                Some(true),
            ),
        ];
        for (case, item, expected) in cases {
            let told = match item.give_up_duty() {
                Duty::MessageUndelivered { resend, .. } => Some(resend),
                Duty::DeliveryUnknown { .. } => None,
                other => panic!("{case}: {other:?}"),
            };
            assert_eq!(told, expected, "{case}");
        }
    }

    #[test]
    fn test_outbox_replay_deadline_only_comes_earlier() {
        let mut item = resend_item();
        // The first acceptance's window comes before the backup's.
        item.replay_until(5_000);
        assert_eq!(item.replay_until_ms, Some(1_000 + SENT_RETENTION_MS));
        // An earlier baseline brings it forward, and a later one doesn't move it on.
        item.replay_until(100);
        assert_eq!(item.replay_until_ms, Some(100 + SENT_RETENTION_MS));
        item.replay_until(9_000);
        assert_eq!(item.replay_until_ms, Some(100 + SENT_RETENTION_MS));
        // One without a deadline takes the baseline's.
        item.replay_until_ms = None;
        item.replay_until(9_000);
        assert_eq!(item.replay_until_ms, Some(9_000 + SENT_RETENTION_MS));
    }

    #[test]
    fn test_outbox_has_valid_deadline() {
        for mut item in shapes() {
            assert!(item.has_valid_deadline());
            item.replay_until_ms = None;
            assert!(!item.has_valid_deadline());
            item.envelope_sent = false;
            assert!(item.has_valid_deadline());
        }
    }

    /// A failure's text is kept up to its bound, cut at a character boundary.
    #[test]
    fn test_outbox_diagnostic_is_cut_at_a_character_boundary() {
        assert_eq!(diagnostic(&"refused"), "refused");
        let exact = "x".repeat(MAX_DIAGNOSTIC_BYTES);
        assert_eq!(diagnostic(&exact), exact);
        // A two-byte character across the bound goes whole.
        let across = format!("{}\u{e9}tail", "x".repeat(MAX_DIAGNOSTIC_BYTES - 1));
        let cut = diagnostic(&across);
        assert_eq!(cut.len(), MAX_DIAGNOSTIC_BYTES - 1);
        assert!(across.starts_with(&cut));
    }

    fn send_store() -> (Reader, crate::store::StoreHandle) {
        let store = crate::store::StoreHandle::inline(Arc::new(crate::store::MemoryStore::new()));
        (Reader::new("client/send-test", store.clone()), store)
    }

    fn signed_fixture() -> (
        pubky_dispatch_core::keys::IdentityKey,
        pubky_dispatch_core::keys::AppKeys,
        AppCert,
        Meta,
        ProtocolSet,
    ) {
        use crate::testing::{AppSpec, ProtocolSpec, TestProtocol, issue_cert};
        use pubky_dispatch_core::keys::{AppKeys, IdentityKey};

        let id = IdentityKey::from_secret([91; 32]);
        let app = AppKeys::from_secrets([92; 32], [93; 32]);
        let cert = issue_cert(&id, &app, &AppSpec::new(&["notes"]), 1_000).unwrap();
        let meta = Meta {
            identity: id.public(),
            app_id: app.app_id_bytes(),
            origin: "https://own.example".into(),
            service_key: [94; 32],
            generation: 1,
        };
        let protocols = ProtocolSet::from(Arc::new(TestProtocol::new(ProtocolSpec {
            name: "notes".into(),
            accepts: vec!["notes.msg".into()],
            ..ProtocolSpec::default()
        })));
        (id, app, cert, meta, protocols)
    }

    fn make_signed_message(
        meta: &Meta,
        app: &pubky_dispatch_core::keys::AppKeys,
        cert: &AppCert,
        to: [u8; 32],
        created_at_ms: u64,
        grant_reply: bool,
    ) -> SignedMessage {
        let msg = Message::new(
            "notes.msg",
            Sender {
                identity: meta.identity,
                app_id: meta.app_id,
            },
            to,
            created_at_ms,
            Vec::new(),
            Map::new(),
        )
        .unwrap();
        let plaintext = msg.sign(app).unwrap();
        SignedMessage {
            to,
            signing_cert: cert.hash(),
            kind: msg.kind,
            msg_id: msg.msg_id,
            plaintext,
            notify: false,
            invite_code: None,
            grant_reply,
        }
    }

    #[tokio::test]
    async fn test_outbox_copies_validation_holds_and_corruption_without_app() {
        let (reader, store) = send_store();
        let (_, app, cert, meta, _) = signed_fixture();
        let to = [95; 32];
        let signed = make_signed_message(&meta, &app, &cert, to, 10_000, true);
        let item = build_outbox_item(meta.app_id, 10_000, &signed).unwrap();

        let mut tx = Tx::new("client/send-test");
        put_outbox_item(&mut tx, &item).unwrap();
        put_message_hold(&mut tx, &item.msg_id).unwrap();
        put_hold(&mut tx, &to).unwrap();
        tx.commit(&store).await.unwrap();

        assert!(knows_message(&reader, &item.msg_id).await.unwrap());
        let (out, sent) = read_message(&reader, &meta, &cert, &item.msg_id)
            .await
            .unwrap();
        assert_eq!(out.as_ref().unwrap().msg_id, item.msg_id);
        assert!(sent.is_none());

        let holds = read_delivery_holds(&reader, &item).await.unwrap();
        assert!(holds.message && holds.counterparty && !holds.restore);

        // differs_in_tries_alone ignores tries only.
        let mut tried = item.clone();
        tried.tries = 3;
        assert!(differs_in_tries_alone(&reader, &tried).await.unwrap());
        tried.last_error = Some("err".into());
        assert!(!differs_in_tries_alone(&reader, &tried).await.unwrap());

        // Corrupt outbox row stored under a mismatched key fails as StoreError::Corrupt.
        let mut tx = Tx::new("client/send-test");
        tx.put(&out_key("wrong-id"), &item).unwrap();
        tx.commit(&store).await.unwrap();
        assert!(matches!(
            read_outbox(&reader, &meta, &cert, "wrong-id").await,
            Err(AppError::Store(StoreError::Corrupt))
        ));
    }

    #[tokio::test]
    async fn test_stage_accept_sent_tightens_replay_and_clears_batch_copies_and_holds() {
        let (reader, store) = send_store();
        let (_, app, cert, meta, _) = signed_fixture();
        let to = [96; 32];
        let signed = make_signed_message(&meta, &app, &cert, to, 10_000, true);
        let mut item = build_outbox_item(meta.app_id, 10_000, &signed).unwrap();
        item.replay_until_ms = Some(50_000);

        let batch_id = [5; 16];
        let pending = super::super::batch::PendingBatch {
            queued: vec![item.clone()],
            queued_n: 1,
            ..super::super::batch::PendingBatch::default()
        };

        let mut tx = Tx::new("client/send-test");
        put_outbox_item(&mut tx, &item).unwrap();
        put_message_hold(&mut tx, &item.msg_id).unwrap();
        put_restore_hold(&mut tx, &item.msg_id).unwrap();
        super::super::batch::put_kept(&mut tx, &batch_id, &pending).unwrap();
        tx.commit(&store).await.unwrap();

        // Withhold reply grant updates both outbox and kept batch copies.
        let mut tx = Tx::new("client/send-test");
        withhold_queued_reply_grant(&reader, &meta, &cert, &item.msg_id, &mut tx)
            .await
            .unwrap();
        tx.commit(&store).await.unwrap();
        assert!(
            !read_outbox(&reader, &meta, &cert, &item.msg_id)
                .await
                .unwrap()
                .unwrap()
                .grant_reply
        );
        let kept = super::super::batch::read_kept_batches(&reader, &meta, &cert)
            .await
            .unwrap();
        assert!(!kept[0].1.queued[0].grant_reply);

        // First acceptance removes outbox row, clears holds & kept-batch copy, and stores sent/.
        let mut tx = Tx::new("client/send-test");
        stage_accept_sent(&reader, &meta, &cert, &item, 12_000, &mut tx)
            .await
            .unwrap();
        tx.commit(&store).await.unwrap();
        assert!(
            read_outbox(&reader, &meta, &cert, &item.msg_id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(!read_delivery_holds(&reader, &item).await.unwrap().any());
        let kept = super::super::batch::read_kept_batches(&reader, &meta, &cert)
            .await
            .unwrap();
        assert!(kept[0].1.queued.is_empty());

        let sent = read_sent(&reader, &meta, &cert, &item.msg_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sent.first_ms, 12_000);
        assert_eq!(sent.replay_until_ms, Some(50_000));
        assert!(sent.resent.is_empty());

        // Re-send acceptance appends to `resent` and tightens `replay_until_ms`.
        let mut resend = resend_outbox_item(&sent, 15_000);
        assert!(resend.resend_queued && !resend.grant_reply);
        resend.replay_until_ms = Some(40_000);
        let mut tx = Tx::new("client/send-test");
        stage_accept_sent(&reader, &meta, &cert, &resend, 16_000, &mut tx)
            .await
            .unwrap();
        tx.commit(&store).await.unwrap();

        let sent_after = read_sent(&reader, &meta, &cert, &item.msg_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sent_after.resent, vec![16_000]);
        assert_eq!(sent_after.replay_until_ms, Some(40_000));

        let listed = read_sent_to(&reader, &meta, &cert, &to, 15_000, 17_000)
            .await
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].accepted_times_ms(), vec![12_000, 16_000]);
    }

    #[tokio::test]
    async fn test_stage_prune_sent_and_build_stored_item_enforce_retention_and_ownership() {
        use pubky_dispatch_core::keys::AppKeys;

        let (reader, store) = send_store();
        let (_, app, cert, meta, protocols) = signed_fixture();
        let to = [97; 32];
        let signed = make_signed_message(&meta, &app, &cert, to, 1_000, false);

        // build_stored_item accepts own signed plaintext and rejects foreign app_id / signature.
        let reconstructed =
            build_stored_item(&protocols, &meta, &cert, 2_000, &signed.plaintext, true).unwrap();
        assert_eq!(reconstructed.origin, DeliveryOrigin::Reconstructed);
        assert_eq!(reconstructed.replay_until_ms, Some(replay_deadline(1_000)));

        let other_app = AppKeys::from_secrets([98; 32], [99; 32]);
        let other_msg = Message::new(
            "notes.msg",
            Sender {
                identity: meta.identity,
                app_id: other_app.app_id_bytes(),
            },
            to,
            1_000,
            Vec::new(),
            Map::new(),
        )
        .unwrap()
        .sign(&other_app)
        .unwrap();
        assert!(matches!(
            build_stored_item(&protocols, &meta, &cert, 2_000, &other_msg, false),
            Err(AppError::Refused(Refusal::Usage(_)))
        ));

        // stage_prune_sent prunes expired sent rows, keeps give-up mark while copy exists, then drops it.
        let sent_old = SentStored {
            origin: DeliveryOrigin::Original,
            to,
            kind: "notes.msg".into(),
            msg_id: signed.msg_id.clone(),
            plaintext: signed.plaintext.encode(),
            first_ms: 1_000,
            resent: Vec::new(),
            replay_until_ms: None,
        };
        let mut tx = Tx::new("client/send-test");
        tx.put(&sent_key(&signed.msg_id), &sent_old).unwrap();
        tx.put(&sent_time_key(1_000, &signed.msg_id), &()).unwrap();
        note_given_up(&mut tx, &signed.msg_id, 1_000).unwrap();
        tx.commit(&store).await.unwrap();

        let after_retention = crate::clock::TestClock::new(1_000 + SENT_RETENTION_MS + 1);
        // First prune deletes sent/ + sentt/ but keeps outgone/ because sent/ still existed on read.
        let mut tx = Tx::new("client/send-test");
        stage_prune_sent(&reader, &after_retention, &mut tx)
            .await
            .unwrap();
        tx.commit(&store).await.unwrap();
        assert!(!reader.exists(&sent_key(&signed.msg_id)).await.unwrap());
        assert!(reader.exists(&given_up_key(&signed.msg_id)).await.unwrap());

        // Second prune deletes the expired outgone/ mark now that neither out/ nor sent/ exists.
        let mut tx = Tx::new("client/send-test");
        stage_prune_sent(&reader, &after_retention, &mut tx)
            .await
            .unwrap();
        tx.commit(&store).await.unwrap();
        assert!(!reader.exists(&given_up_key(&signed.msg_id)).await.unwrap());
    }

    #[tokio::test]
    async fn test_stage_prepare_resend_plan_message_send_and_requeue_refused_without_app() {
        let (reader, store) = send_store();
        let (_, app, cert, meta, _) = signed_fixture();
        let to = [98; 32];
        let signed = make_signed_message(&meta, &app, &cert, to, 1_000, false);
        let clock_5 = crate::clock::TestClock::new(5_000);
        let clock_6 = crate::clock::TestClock::new(6_000);

        // stage_prepare_resend refuses missing sent message with Usage.
        let mut tx = Tx::new("client/send-test");
        assert!(matches!(
            stage_prepare_resend(&reader, &signed.msg_id, &clock_5, &mut tx).await,
            Err(AppError::Refused(Refusal::Usage(_)))
        ));

        // Seed a sent row, stage resend, then verify a second call while queued is a no-op.
        let sent = SentStored {
            origin: DeliveryOrigin::Original,
            to,
            kind: "notes.msg".into(),
            msg_id: signed.msg_id.clone(),
            plaintext: signed.plaintext.encode(),
            first_ms: 2_000,
            resent: Vec::new(),
            replay_until_ms: Some(100_000),
        };
        let mut tx = Tx::new("client/send-test");
        tx.put(&sent_key(&signed.msg_id), &sent).unwrap();
        tx.commit(&store).await.unwrap();

        let mut tx = Tx::new("client/send-test");
        assert!(
            stage_prepare_resend(&reader, &signed.msg_id, &clock_5, &mut tx)
                .await
                .unwrap()
        );
        assert!(!tx.is_empty());
        tx.commit(&store).await.unwrap();
        let mut tx = Tx::new("client/send-test");
        assert!(
            stage_prepare_resend(&reader, &signed.msg_id, &clock_6, &mut tx)
                .await
                .unwrap()
        );
        assert!(tx.is_empty());

        // plan_message_send skips held items, gives up expired items, and queues ready items.
        let mut lanes = Lanes::default();
        let mut tx = Tx::new("client/send-test");
        put_message_hold(&mut tx, &signed.msg_id).unwrap();
        tx.commit(&store).await.unwrap();
        assert!(matches!(
            plan_message_send(
                &reader,
                &mut lanes,
                &meta,
                &cert,
                &signed.msg_id,
                true,
                || 10_000,
                || 10_000,
            )
            .await
            .unwrap(),
            MessageSendPlan::Skip
        ));
        assert!(matches!(
            plan_message_send(
                &reader,
                &mut lanes,
                &meta,
                &cert,
                &signed.msg_id,
                true,
                || 100_001,
                || 100_001,
            )
            .await
            .unwrap(),
            MessageSendPlan::GiveUp(_)
        ));
        let mut tx = Tx::new("client/send-test");
        end_message_hold(&mut tx, &signed.msg_id).unwrap();
        tx.commit(&store).await.unwrap();
        assert!(matches!(
            plan_message_send(
                &reader,
                &mut lanes,
                &meta,
                &cert,
                &signed.msg_id,
                true,
                || 10_000,
                || 10_000,
            )
            .await
            .unwrap(),
            MessageSendPlan::Send(peer) if peer == to
        ));
        assert!(lanes.has_queued_message(&signed.msg_id));

        // requeue_refused_by_peer re-queues resting refused items and clears refusal rest marks.
        let mut resting = read_outbox(&reader, &meta, &cert, &signed.msg_id)
            .await
            .unwrap()
            .unwrap();
        let rest_now = 1_000 + UNDELIVERABLE_QUICK_MS + 1;
        resting.undeliverable_ms = Some(1_000);
        resting.replay_until_ms = Some(rest_now + 60_000);
        let mut tx = Tx::new("client/send-test");
        put_outbox_item(&mut tx, &resting).unwrap();
        tx.commit(&store).await.unwrap();

        let mut lanes = Lanes::default();
        lanes.note_refused(&signed.msg_id, to, rest_now - 1);
        requeue_refused_by_peer(&reader, &mut lanes, &meta, &cert, rest_now, &to, || {
            rest_now
        })
        .await
        .unwrap();
        assert!(lanes.has_queued_message(&signed.msg_id));
        assert!(lanes.refused_for_peer(&to).is_empty());

        // Given-up mark makes stage_prepare_resend return Ok(false).
        let mut tx = Tx::new("client/send-test");
        note_given_up(&mut tx, &signed.msg_id, 5_000).unwrap();
        tx.commit(&store).await.unwrap();
        let mut tx = Tx::new("client/send-test");
        assert!(
            !stage_prepare_resend(&reader, &signed.msg_id, &clock_6, &mut tx)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_handle_try_failure_and_finalize_accepted_item_enforce_invite_drop_and_deadline() {
        let (reader, _store) = send_store();
        let (_, app, cert, meta, _) = signed_fixture();
        let peer = [99; 32];
        let mut signed = make_signed_message(&meta, &app, &cert, peer, 1_000, false);
        signed.invite_code = Some("secret-invite".into());
        let mut item = build_outbox_item(meta.app_id, 1_000, &signed).unwrap();
        item.replay_until_ms = Some(50_000);
        let mut lanes = Lanes::default();
        let mut peer_requests = PeerRequests::default();
        let mut trying = Trying::of(&item.msg_id);
        trying.begin(false);

        // 403 not_admitted drops the invite code on a peer message.
        let not_admitted = AppError::Dispatch(ClientError::Dispatch {
            status: 403,
            code: ErrorCode::NotAdmitted,
            message: "not admitted".into(),
            current: serde_json::Value::Null,
            known_version: None,
            retry_after: None,
            head_present: false,
        });
        let _ = handle_try_failure(
            &reader,
            &mut lanes,
            &mut peer_requests,
            meta.identity,
            false,
            &mut trying,
            &mut item,
            not_admitted,
            || 2_000,
        )
        .await
        .unwrap();
        assert!(item.invite_code.is_none());

        // Timeout marks trying.unreached and, for own identity, records own_silent.
        let timeout: AppError = crate::error::TransportError::Timeout.into();
        item.to = meta.identity;
        let _ = handle_try_failure(
            &reader,
            &mut lanes,
            &mut peer_requests,
            meta.identity,
            false,
            &mut trying,
            &mut item,
            timeout,
            || 2_000,
        )
        .await
        .unwrap();
        assert!(trying.unreached);
        assert!(lanes.own_silent().is_some());

        // finalize_accepted_item clears replay deadline for an unforced first send and resets unreached.
        finalize_accepted_item(&mut trying, &mut item);
        assert!(item.replay_until_ms.is_none());
        assert!(!trying.unreached);

        // Once by_deadline() is enforced, finalize_accepted_item preserves replay_until_ms.
        let mut enforced = Trying::of(&item.msg_id);
        enforced.begin(true);
        item.replay_until_ms = Some(40_000);
        finalize_accepted_item(&mut enforced, &mut item);
        assert_eq!(item.replay_until_ms, Some(40_000));
    }

    #[tokio::test]
    async fn test_commit_prepare_resend_without_app() {
        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::EPOCH_LEN;
        use crate::app::order::FeedEpoch;
        use crate::app::session::StoreSession;
        use crate::app::state::DutyEpoch;
        use crate::store::{Fault, FaultStore, MemoryStore, StateStore, StoreHandle};

        let ns = "client/send-commit-resend";
        let (_, app, cert, meta, _) = signed_fixture();
        let to = [97; 32];
        let signed = make_signed_message(&meta, &app, &cert, to, 1_000, false);
        let clock = crate::clock::TestClock::new(5_000);
        let sent = SentStored {
            origin: DeliveryOrigin::Original,
            to,
            kind: "notes.msg".into(),
            msg_id: signed.msg_id.clone(),
            plaintext: signed.plaintext.encode(),
            first_ms: 2_000,
            resent: Vec::new(),
            replay_until_ms: Some(100_000),
        };
        let duty_epoch = DutyEpoch {
            epoch: [17; EPOCH_LEN],
        };
        let mut next_duty = 1u64;
        let mut events = EventDelivery::default();

        // 1. Given-up delivery returns WontDeliver::GivenUp with zero store commits.
        let backing_given_up = Arc::new(MemoryStore::new());
        let seed_given_up =
            StoreHandle::inline(Arc::clone(&backing_given_up) as Arc<dyn StateStore>);
        let mut seed_tx = Tx::new(ns);
        seed_tx.put(&sent_key(&signed.msg_id), &sent).unwrap();
        note_given_up(&mut seed_tx, &signed.msg_id, 4_000).unwrap();
        seed_tx.commit(&seed_given_up).await.unwrap();

        let fault_given_up = Arc::new(FaultStore::new(
            Arc::clone(&backing_given_up) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault_given_up) as Arc<dyn StateStore>),
            ns.to_owned(),
        );
        let mut writer = session.test_writer(
            FeedEpoch::new(1, None),
            &mut next_duty,
            duty_epoch,
            &mut events,
        );
        let err = commit_prepare_resend(&meta, &cert, &clock, &signed.msg_id, &mut writer)
            .await
            .unwrap_err();
        assert_eq!(
            err,
            AppError::Refused(Refusal::WontDeliver(WontDeliver::GivenUp))
        );
        assert!(!session.needs_reload());
        assert!(
            !session
                .reader_ref()
                .exists(&out_key(&signed.msg_id))
                .await
                .unwrap()
        );

        // 2. Failed commit arms reload and suppresses outbox write; retry after reload succeeds.
        let backing = Arc::new(MemoryStore::new());
        let seed_handle = StoreHandle::inline(Arc::clone(&backing) as Arc<dyn StateStore>);
        let mut seed_tx = Tx::new(ns);
        seed_tx.put(&sent_key(&signed.msg_id), &sent).unwrap();
        seed_tx.commit(&seed_handle).await.unwrap();

        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            ns.to_owned(),
        );
        let mut writer = session.test_writer(
            FeedEpoch::new(1, None),
            &mut next_duty,
            duty_epoch,
            &mut events,
        );
        let err = commit_prepare_resend(&meta, &cert, &clock, &signed.msg_id, &mut writer)
            .await
            .unwrap_err();
        assert_eq!(err, AppError::Store(StoreError::Unavailable));
        assert!(session.needs_reload());
        assert!(
            !session
                .reader_ref()
                .exists(&out_key(&signed.msg_id))
                .await
                .unwrap()
        );

        session.clear_reloaded();
        let mut writer = session.test_writer(
            FeedEpoch::new(1, None),
            &mut next_duty,
            duty_epoch,
            &mut events,
        );
        commit_prepare_resend(&meta, &cert, &clock, &signed.msg_id, &mut writer)
            .await
            .unwrap();
        assert!(!session.needs_reload());
        assert!(
            session
                .reader_ref()
                .exists(&out_key(&signed.msg_id))
                .await
                .unwrap()
        );

        // 3. Idempotent call while already queued produces an empty tx and zero store commits.
        let fail_if_committed = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        session.set_store(StoreHandle::inline(
            Arc::clone(&fail_if_committed) as Arc<dyn StateStore>
        ));
        let mut writer = session.test_writer(
            FeedEpoch::new(1, None),
            &mut next_duty,
            duty_epoch,
            &mut events,
        );
        commit_prepare_resend(&meta, &cert, &clock, &signed.msg_id, &mut writer)
            .await
            .unwrap();
        assert!(!session.needs_reload());
    }
}
