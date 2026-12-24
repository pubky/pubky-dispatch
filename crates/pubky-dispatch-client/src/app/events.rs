//! What the app tells its host: [`AppEvent`]s, collected in each call's report. Alarms
//! (Dispatch spec 3.6, 4.3, 10.1) are also kept in the store until they end
//! ([`super::Alarm`]).
//!
//! Events carry facts, never wording, and never message content: a host words them.
//!
//! # Duty events
//!
//! Where the spec has the app tell its protocol something, the event is a duty event
//! ([`AppEvent::is_duty`]): a received message's effect refused for good, too large for one
//! batch, or of unknown fate, and its entry stored locally for good (Dispatch spec 8.2, 12.5
//! "Kept batches"); a kept batch dropped at a provider change and each `attempt` in it
//! (Dispatch spec 12.5 "Kept batches", 12.6 step 5); a kept batch refused for good, with its
//! local writes and outbox messages (Dispatch spec 6.4); a message deleted from the outbox
//! undelivered (Dispatch spec 11), or the record write a sent message named given up; a
//! shared record a view first shows divergent after a provider loss (Dispatch spec 12.6); a
//! renewed certificate the app's protocols can't run with, not taken (Dispatch spec 3.2); the
//! account taken as erased (Dispatch spec 12.7); a recovery notice raised or cleared (Dispatch
//! spec 12.6); an alarm ended (Dispatch spec 10.1); what a restore in place left behind; the messages a restore holds for their
//! protocol to release or withdraw (Dispatch spec 12.4); and restored lists not yet verified,
//! or left out of a backup, at a restore and at a provider loss (Dispatch spec 7, 12.4,
//! 12.6). Each carries a stable [`EventId`] and is kept in the
//! store (`duty/<id>`) in the same commit as the change it reports, so no crash separates
//! the two. It is reported once that commit is done, or, for a commit whose answer can't
//! tell whether it was applied, by the reload after it; again by every [`super::App::load`],
//! and listed by [`super::App::unacknowledged_events`], until the host acknowledges it with
//! [`super::App::ack_events`]: delivery is at least once. A host and its protocol must
//! therefore tolerate a duty event seen twice, and act on it only once they have kept what
//! it says, then acknowledge it.
//!
//! A protocol that needs to inspect durable observations before acting can call
//! [`super::App::pending_duty_events`]. It returns the kept duties by ascending ID after
//! any automatic reload owed by a failed commit. It leaves report delivery and
//! acknowledgement eligibility unchanged. The host still receives each duty through a
//! call's report, [`super::App::take_events`] or [`super::App::unacknowledged_events`],
//! keeps what it says, and acknowledges only after handling every duty through that ID.
//! Unlike inspection, `unacknowledged_events` hands over the kept duties and removes them
//! from the next report. Neither operation acknowledges them or adds a stored queue.
//!
//! Every other event is informational: kept in memory only, and shown once.
//!
//! Nothing in the app bounds the stored duty events: only the host's acknowledgements
//! remove them, apart from an [`AppEvent::AccountGone`] the account's return no longer
//! makes true ([`AppEvent::AccountBack`]). Each is written once, for one entry stored for
//! good, one kept batch or `attempt` dropped, one outbox message given up, or one record
//! whose views turned divergent ([`AppEvent::RecordDivergent`]: each time a held record's
//! views go from not divergent to divergent, which the Dispatch's views drive), so they grow
//! with those facts, and without limit for a host that never acknowledges. The app sets no cap, since a cap would
//! have to lose a duty event or stop the work that makes them: reading the feed, which never
//! stalls (Dispatch spec 8.2), giving up an undeliverable message (Dispatch spec 11), or
//! following a provider change (Dispatch spec 12.5, 12.6). A host acknowledges each duty
//! event once it has handed it to its protocol and the protocol has kept what it says.

use serde::{Deserialize, Serialize};

use pubky_dispatch_core::enc::serde_b64;

use super::error::Alarm;
use super::feed::OwedCall;
use super::protocol::{DenyListChange, EntryReceipt, MissedEntries, ResendNeeded, StoreFailure};
use super::recovery::ProviderLoss;

/// The stable ID of a duty event ([`AppEvent::is_duty`]): the store's epoch, and a counter.
///
/// The epoch is random, chosen once when the app's store starts empty: at the first
/// [`super::App::join`], and at a [`super::App::restore`] onto a store that holds none. A
/// restore in place keeps it. Within one store every kept event has the same epoch and the
/// counter only goes up, in the order the events were kept; a store started on another
/// device, or after a wipe, has another epoch, so its IDs never equal one from before.
///
/// IDs compare only within one store: [`EventId::cmp_same_store`] orders two of the same
/// epoch and gives `None` otherwise. There is no total order across stores. A host keeps an
/// ID as [`EventId::to_bytes`] or its string form ([`std::fmt::Display`], parsed with
/// [`std::str::FromStr`]), both stable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EventId {
    epoch: [u8; EPOCH_LEN],
    counter: u64,
}

/// The length of a store's event epoch, in bytes.
pub(crate) const EPOCH_LEN: usize = 16;

/// The length of [`EventId::to_bytes`].
pub const EVENT_ID_LEN: usize = EPOCH_LEN + 8;

impl EventId {
    pub(crate) fn new(epoch: [u8; EPOCH_LEN], counter: u64) -> Self {
        Self { epoch, counter }
    }

    pub(crate) fn epoch(&self) -> [u8; EPOCH_LEN] {
        self.epoch
    }

    /// The counter: the event's place among its store's duty events.
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Whether `other` comes from the same store.
    pub fn same_store(&self, other: &Self) -> bool {
        self.epoch == other.epoch
    }

    /// The order of two IDs of the same store, by counter; `None` for IDs of different
    /// stores, which have no order.
    pub fn cmp_same_store(&self, other: &Self) -> Option<std::cmp::Ordering> {
        self.same_store(other)
            .then(|| self.counter.cmp(&other.counter))
    }

    /// The ID's stable bytes: the epoch, then the counter, big-endian.
    pub fn to_bytes(&self) -> [u8; EVENT_ID_LEN] {
        let mut bytes = [0u8; EVENT_ID_LEN];
        let (epoch, counter) = bytes.split_at_mut(EPOCH_LEN);
        epoch.copy_from_slice(&self.epoch);
        counter.copy_from_slice(&self.counter.to_be_bytes());
        bytes
    }

    /// An ID from [`EventId::to_bytes`].
    ///
    /// # Errors
    ///
    /// [`EventIdError`] for bytes of another length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EventIdError> {
        if bytes.len() != EVENT_ID_LEN {
            return Err(EventIdError);
        }
        let (epoch, counter) = bytes.split_at(EPOCH_LEN);
        Ok(Self {
            epoch: epoch.try_into().map_err(|_| EventIdError)?,
            counter: u64::from_be_bytes(counter.try_into().map_err(|_| EventIdError)?),
        })
    }
}

mod event_id {
    use super::{EVENT_ID_LEN, EventId};

    pub(super) fn serialize<S: serde::Serializer>(
        id: &EventId,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        pubky_dispatch_core::enc::serde_b64::serialize(&id.to_bytes(), serializer)
    }

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<EventId, D::Error> {
        let bytes: [u8; EVENT_ID_LEN] =
            pubky_dispatch_core::enc::serde_b64::deserialize(deserializer)?;
        EventId::from_bytes(&bytes).map_err(serde::de::Error::custom)
    }
}

/// The string form: the epoch in lowercase hex, a `-`, then the counter in decimal.
impl std::fmt::Display for EventId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.epoch {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "-{}", self.counter)
    }
}

impl std::str::FromStr for EventId {
    type Err = EventIdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (hex, counter) = text.split_once('-').ok_or(EventIdError)?;
        if hex.len() != EPOCH_LEN * 2 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(EventIdError);
        }
        let mut epoch = [0u8; EPOCH_LEN];
        for (index, byte) in epoch.iter_mut().enumerate() {
            let at = index.saturating_mul(2);
            let pair = hex.get(at..at.saturating_add(2)).ok_or(EventIdError)?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| EventIdError)?;
        }
        if counter.is_empty() || !counter.bytes().all(|b| b.is_ascii_digit()) {
            return Err(EventIdError);
        }
        let counter = counter.parse().map_err(|_| EventIdError)?;
        Ok(Self { epoch, counter })
    }
}

/// Bytes or a string that aren't an [`EventId`]'s stable form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not an event ID")]
pub struct EventIdError;

/// A duty event kept and not acknowledged yet, as [`super::App::pending_duty_events`]
/// inspects it, with the protocols it is for, so a host that gates one protocol on a
/// pending duty tells whose it is without taking it from the reports.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PendingDuty {
    /// The duty event.
    pub event: AppEvent,
    /// The protocols it is for that haven't acknowledged it yet, in the order they had when
    /// the duty was kept.
    pub owners: Vec<String>,
}

/// One thing that happened, for the host to show or act on.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppEvent {
    /// This installation's service requires recovery (Dispatch spec 12.6).
    RecoveryRequired {
        /// The durable host event.
        id: EventId,
        /// The verified notice.
        notice: super::RecoveryNotice,
    },
    /// The app followed a later generation, or a later request received a verified
    /// success with a head at the generation held by a temporary notice.
    RecoveryNoticeCleared {
        /// The durable host event.
        id: EventId,
        /// The generation whose recovery notice cleared.
        generation: u64,
    },
    /// An alarm stopped the app.
    Alarm(Alarm),
    /// The alarm that stopped the app ended: the app follows a later generation, which its
    /// newest `identity.json` names (Dispatch spec 10.1). Told to every protocol, in the
    /// commit that ends it, so one that paused for the alarm goes on.
    #[non_exhaustive]
    AlarmEnded {
        /// The durable host event.
        id: EventId,
        /// The alarm that ended.
        alarm: Alarm,
        /// The generation the app follows now.
        generation: u64,
    },
    /// A message passed every check and its effect was committed with the cursor move.
    MessageReceived {
        /// The original verified feed observation for this delivery (Dispatch wire 7.5).
        receipt: EntryReceipt,
        /// The entry's `seq`.
        seq: u64,
        /// The message kind.
        kind: String,
        /// The message ID.
        msg_id: String,
        /// The sender identity.
        sender: [u8; 32],
    },
    /// A message failed a recipient check and was dropped (Dispatch wire 5.1).
    MessageDropped {
        /// The entry's `seq`.
        seq: u64,
        /// The check of Dispatch wire 5.1 that failed, 1 to 10.
        check: u8,
        /// The rule, without content.
        reason: String,
    },
    /// The same (sender, `msg_id`) again; `conflicting` when its bytes differ, which is
    /// shown as a conflict (Dispatch spec 11).
    Duplicate {
        /// The entry's `seq`.
        seq: u64,
        /// Whether the bytes differ from the message processed before.
        conflicting: bool,
    },
    /// An entry whose sender can't be checked yet is held; later entries go on (Dispatch
    /// spec 8.2).
    Held {
        /// The entry's `seq`.
        seq: u64,
    },
    /// A receive callback needs protocol data before it can process this input.
    ProtocolDeferred {
        /// The entry's original feed position.
        seq: u64,
        /// Its local ID if this attempt was made from stored custody.
        stored_id: Option<u64>,
        /// The registered protocol that owns the message kind.
        protocol: String,
        /// The protocol's content-free reason for waiting on this attempt.
        reason: &'static str,
    },
    /// The protocol's receive step at an entry couldn't finish, because its store or the
    /// host failed ([`super::Outcome::Retry`]), on `reads` reads in a row: raised from the
    /// [`super::RETRY_EVENT_READS`]th on, on each such read, whether the entry is held on
    /// the feed or, after the bounded wait, stored locally ([`ParkReason::StoreUnavailable`]).
    /// The entry stays unprocessed until a read processes it; the host repairs or frees its
    /// store.
    StoreFailing {
        /// The entry's `seq`, the one it was read at for an entry stored locally.
        seq: u64,
        /// The entry's local ID when it is stored locally.
        stored_id: Option<u64>,
        /// The reads in a row that ended in a retry at the entry, this one included.
        reads: u32,
        /// When the first of them was, device time in Unix milliseconds.
        since_ms: u64,
        /// The store's failure on this read.
        failure: StoreFailure,
    },
    /// A layered backup was refused ([`super::App::backup_layered`]), so the host knows it
    /// has no current backup.
    BackupRefused {
        /// Why.
        reason: BackupRefusal,
    },
    /// An entry was stored locally and the cursor moved past it (Dispatch spec 8.2), for
    /// `reason`. A duty event when the entry isn't tried again
    /// ([`ParkReason::tried_again`]): then nothing but the protocol brings it back.
    #[non_exhaustive]
    Parked {
        /// The duty event's ID; `None` for an entry that later reads try again.
        id: Option<EventId>,
        /// The `seq` the entry was read at.
        seq: u64,
        /// The entry's local ID while it is stored ([`super::App`] keys stored entries by
        /// it): it never changes, across provider changes too.
        stored_id: u64,
        /// Why.
        reason: ParkReason,
    },
    /// A received message's effect was refused for good, has more operations than one
    /// batch takes with the cursor move, or is too large for the app's store to keep or
    /// commit ([`ParkReason::EffectTooLarge`]): its entry was stored locally and passed
    /// ([`AppEvent::Parked`]), and the effect isn't sent again (Dispatch spec 8.2). The
    /// protocol may build it again in another form. A duty event.
    #[non_exhaustive]
    EffectRefused {
        /// The duty event's ID.
        id: EventId,
        /// The `seq` the entry was read at.
        seq: u64,
        /// The entry's local ID while it is stored ([`super::App`] keys stored entries by
        /// it): it never changes, across provider changes too.
        stored_id: u64,

        /// The sender identity.
        sender: [u8; 32],
        /// The message ID.
        msg_id: String,
        /// The message kind.
        kind: String,
        /// The error code of the refusal; `None` for an effect the app refused itself, over
        /// one batch or carrying an operation the app layer builds ([`ParkReason`] says
        /// which).
        code: Option<String>,
    },
    /// A received message's effect was kept unanswered across a provider change for longer
    /// than a resend's answer can tell whether it was applied (Dispatch spec 12.5 "Kept
    /// batches"): its entry was stored locally and passed ([`AppEvent::Parked`]), and the
    /// effect isn't sent or built again. It may have been applied: the protocol decides
    /// from the current state of what the effect writes, and treats each `attempt` the
    /// effect carried as of unknown fate (Dispatch spec 12.5 "Kept batches", 12.6 step 5). A
    /// duty event.
    #[non_exhaustive]
    EffectUncertain {
        /// The duty event's ID.
        id: EventId,
        /// The `seq` the entry was read at.
        seq: u64,
        /// The entry's local ID while it is stored ([`super::App`] keys stored entries by
        /// it): it never changes, across provider changes too.
        stored_id: u64,

        /// The sender identity.
        sender: [u8; 32],
        /// The message ID.
        msg_id: String,
        /// The message kind.
        kind: String,
        /// The effect's own `attempt`s: whether each was applied can't be known.
        attempts: Vec<ClaimAttempt>,
    },
    /// An entry the host released ([`super::App::release_parked`]) was a duplicate when it
    /// ran: the message was processed in the meantime, such as from a re-send that arrived
    /// first, so the released entry went without its effect. A duty event, so the host
    /// that released it learns how it ended.
    #[non_exhaustive]
    ReleasedDuplicate {
        /// The duty event's ID.
        id: EventId,
        /// The `seq` the entry was read at.
        seq: u64,
        /// The entry's local ID while it was stored.
        stored_id: u64,
        /// The sender identity.
        sender: [u8; 32],
        /// The message ID.
        msg_id: String,
        /// Whether the bytes differ from the message processed before.
        conflicting: bool,
    },
    /// An entry stored because its sender's standing couldn't be checked
    /// ([`ParkReason::Unverifiable`]), a scope key ([`ParkReason::AwaitingKey`]) or protocol
    /// admission ([`ParkReason::AwaitingAdmission`]) was dropped without being processed:
    /// past the shared bounds Dispatch spec 8.2 sets ([`super::MAX_UNVERIFIED_AGE_MS`],
    /// [`super::MAX_UNVERIFIED_PER_SENDER`], [`super::MAX_UNVERIFIED_TOTAL`]), or failing a
    /// recipient check when tried again ([`DropReason::Rules`]). For a bound, the protocol
    /// may ask the sender to send it again while the sender still keeps it (Dispatch spec
    /// 11); a copy sent again would fail the same recipient check. A duty event, kept in
    /// the commit that deletes the entry. Later versions may add members: a pattern on it
    /// ends in `..`.
    #[non_exhaustive]
    StoredEntryDropped {
        /// The duty event's ID.
        id: EventId,
        /// The entry's local ID while it was stored.
        stored_id: u64,
        /// The `seq` the entry was read at, in `generation`.
        seq: u64,
        /// The generation it was read at.
        generation: u64,
        /// The sender identity, the one its certificate names.
        sender: [u8; 32],
        /// When its inbox accepted it, service time in Unix milliseconds: the time a
        /// re-send request asks from.
        accepted_at_ms: u64,
        /// Which bound it was past, or which recipient check it failed.
        reason: DropReason,
        /// What the input waited for when it was selected.
        waiting: WaitingReason,
        /// The identity established for this signed input. Losing this copy says nothing
        /// about another copy, a processed pair or an effect still kept for the message.
        message: StoredMessageIdentity,
        /// Whether the sender's standing was checked before this input was stored.
        sender_verified: bool,
        /// The original verified response observation, not a portable signed proof.
        receipt: EntryReceipt,
        /// The immutable identity of this notice across restore. `id` names its current
        /// delivery; this identity names the same obligation when delivery IDs change.
        notice_id: EventId,
    },
    /// An entry stored locally was processed.
    Unparked {
        /// The `seq` the entry was read at.
        seq: u64,
        /// The entry's local ID while it is stored ([`super::App`] keys stored entries by
        /// it): it never changes, across provider changes too.
        stored_id: u64,
    },
    /// An entry wrapped to a key the app doesn't hold was passed with the cursor (Dispatch
    /// spec 8.2, 12.4); the protocol was asked to request a re-send when allowed.
    Unopenable {
        /// The entry's `seq`.
        seq: u64,
        /// Whether a re-send was asked; never for a time before the cursor's, less the
        /// clock tolerance, and not when the protocol's call failed: it is owed then, and
        /// asked by a later read ([`super::App::owed_protocol_calls`]).
        resend_asked: bool,
    },
    /// An entry left unread by a departed own app (Dispatch spec 8.2).
    Unreadable {
        /// The item's `seq`.
        seq: u64,
        /// Whether a re-send was asked: only for an entry accepted at or before a departure
        /// the app verified in its chain, and not when the protocol's call failed: it is
        /// owed then, and asked by a later read.
        resend_asked: bool,
    },
    /// A read stopped before handing anything, because a call the protocol must take first
    /// failed again (an owed re-send, missed-entries or deny list call, a deny list change
    /// whose writer couldn't be looked up yet, or a deny list gap): raised from the
    /// [`super::RETRY_EVENT_READS`]th such read in a row on, on each, the read where it
    /// first failed included. Nothing after it is handed until the protocol takes it; the
    /// host repairs or frees the protocol's store, or its connection.
    OwedCallHeld {
        /// The reads in a row that stopped there, this one included.
        reads: u32,
    },
    /// A deny list operation the feed showed that isn't the identity's own (Dispatch wire
    /// 6.2): signed by no app holding `lists.manage`, by a removed app after its
    /// `distrust_from`, or of another identity. Neither applied to the copy of the lists
    /// nor handed to the protocol. A faulty or hostile service showed it.
    DenyListChangeRefused {
        /// The generation of the feed item.
        generation: u64,
        /// Its `seq`.
        seq: u64,
        /// The rule it broke.
        reason: String,
    },
    /// A feed page reported the cursor the service holds ahead of the furthest position
    /// the app committed or sent, for an app whose devices don't share its cursor (Dispatch
    /// spec 8.3): an instance of the app passed entries its state doesn't hold. Its state
    /// went back underneath it, or a copy of the app holding its keys reads before it, or
    /// the service misreports the cursor. The host asks its user whether the app's state was
    /// restored; it is the service's word only, so the app leaves on it only if the user
    /// decides so. Told once for each higher report while the app runs.
    HeldCursorAhead {
        /// The `seq` the service reports.
        held: u64,
        /// The `seq` of the furthest position the app committed or sent.
        position: u64,
    },
    /// Entries the service deleted while the app was lagging (Dispatch spec 8.2).
    Missed {
        /// The item's `seq`.
        seq: u64,
        /// How many.
        entries: u64,
    },
    /// A new receive key was registered (Dispatch spec 3.6).
    Rotated {
        /// Its `n`.
        n: u64,
    },
    /// Another device of the app registered first; this device discarded its key.
    RotationLost {
        /// The other device's key's `n`.
        n: u64,
    },
    /// Retired receive keys were deleted once the cursor passed their successors'
    /// registrations.
    KeysDeleted {
        /// How many.
        count: u64,
    },
    /// The app reads no further until device sync brings the key of a registration its
    /// other device made (Dispatch spec 3.6).
    AwaitingDeviceSync {
        /// The registration's `n`.
        n: u64,
    },
    /// Another copy of the app registered a receive key (Dispatch spec 3.6). The app
    /// can't tell the user's other device from someone else holding a copy of its state, so
    /// the host tells the user that another device uses this app, and that they can remove
    /// the app in their signer if that wasn't them. It asks nothing.
    ///
    /// Told once when it pauses this copy ([`super::App::pause`]), and once after a restore
    /// that found registrations made after its backup, which goes on.
    RegisteredElsewhere {
        /// The event's ID, acknowledged with [`super::App::ack_events`].
        id: EventId,
        /// The key's `n`: after a restore, that of the first one.
        n: u64,
        /// The service time the registration was accepted at, from which the user can have
        /// the signer distrust the app; `None` when the app didn't read its feed item.
        at_ms: Option<u64>,
    },
    /// Entries stored locally wait for scope keys the app doesn't hold yet
    /// ([`ParkReason::AwaitingKey`], Dispatch spec 3.5, 8.2): the data epochs they wait for,
    /// in order, and how many entries wait. Raised in the report of every read while any
    /// waits; informational, since the entries are kept and each later read tells it again.
    /// Each is processed once a key bundle brings its key, or dropped past the bounds
    /// ([`AppEvent::StoredEntryDropped`]).
    AwaitingKeys {
        /// The data epochs waited for, each once, lowest first.
        epochs: Vec<u64>,
        /// How many entries wait.
        entries: u64,
    },
    /// The records held `Unreadable` that a scope key taken opens couldn't be reopened now,
    /// such as for a store that refused a commit (Dispatch spec 3.5): the reopening stays owed
    /// and is made again at the next read, and the read went on. Informational: what is
    /// owed is in the store, so the next read that fails again tells it again.
    ReopeningOwed {
        /// Why, without content.
        error: String,
    },
    /// The app holds every scope key through this data epoch (Dispatch spec 3.5).
    KeysThrough {
        /// The epoch.
        epoch: u64,
    },
    /// A key bundle part was skipped (Dispatch wire 3.5 "Reading").
    BundlePartSkipped {
        /// The range it names.
        range: (u64, u64),
        /// Why, without content.
        reason: String,
        /// Whether the user is alerted: another naming key than the identity's.
        alert: bool,
    },
    /// The app asked the signer for a full key bundle (Dispatch spec 3.5).
    FullBundleRequested,
    /// A newer own `identity.json` was taken.
    IdentityUpdated {
        /// Its version.
        version: u64,
    },
    /// The newest own `identity.json` names another generation: the provider changed.
    /// Following it is the provider-change flow's. Queued once while the host hasn't taken
    /// it, as [`AppEvent::Removed`].
    ProviderChanged {
        /// The new generation.
        generation: u64,
    },
    /// A renewed certificate was seen in the feed; it is taken once the own
    /// `identity.json` lists it (Dispatch spec 3.2).
    RenewalSeen,
    /// The app saved its renewed certificate and app record. Record delivery may still be pending.
    CertificateTaken {
        /// The new certificate's `issued_at`.
        issued_at: u64,
    },
    /// The record the app signed with a renewed certificate it took has no member of
    /// `protocol` (Dispatch spec 3.2 step 3): the member its protocol gave for the certificate
    /// broke the JSON rules or came with an ask that can't be signed, its ask without a
    /// member can't be signed any more, or the protocol isn't
    /// registered here and the certificate lacks a scope or permission of the one before.
    /// Its protocol, where it runs, writes it again ([`super::App::set_protocol_member`]).
    #[non_exhaustive]
    MemberDropped {
        /// The renewed certificate's `issued_at`.
        issued_at: u64,
        /// The protocol's name.
        protocol: String,
    },
    /// The app took a record of its own that another device signed, and `protocol`'s
    /// member in it is new, changed or gone from the record it held (Dispatch spec 3.2 step 3,
    /// 4.2): the protocol writes it again if it still wants it
    /// ([`super::App::set_protocol_member`]). The ask of a member gone goes with it. A
    /// duty event, for that protocol.
    #[non_exhaustive]
    MemberChanged {
        /// The duty event's ID.
        id: EventId,
        /// The protocol's name.
        protocol: String,
    },
    /// Unsigned edits of the app's record that an earlier run kept, as when its read of
    /// service time failed, or that a backup carried, were held aside at this load or
    /// restore: an edit is signed only by the run that made it, since the intent behind it
    /// may be gone, and it isn't forgotten either, since it may be a withdrawal (Dispatch
    /// spec 4.2). Each protocol named reads its edit ([`super::App::held_record_edit`]),
    /// submits it again with the ordinary setter if it still wants it, and clears it
    /// ([`super::App::clear_held_record_edit`]); with `accepts_changed`, the host reads
    /// [`super::App::held_accepts`], calls [`super::App::update_accepts`] and clears it. A
    /// load tells what it newly holds; a restore tells all it holds, once. A duty event,
    /// for the protocols named, and for every protocol when `accepts_changed`.
    #[non_exhaustive]
    RecordEditsHeld {
        /// The duty event's ID.
        id: EventId,
        /// The protocols whose member edit or renewal is held aside.
        protocols: Vec<String>,
        /// Whether a change of the record's accepted kinds is held aside.
        accepts_changed: bool,
    },
    /// After a restore or a load, a read couldn't take the record the Dispatch holds for the
    /// app as the base the next record builds on (Dispatch spec 4.2): `cause` says why.
    /// Information, which asks nothing of the user. Until a read takes one, every change of
    /// the app's record and [`super::App::publish_record`] are
    /// refused with [`super::Refusal::NotNow`], no record is sent, a registration at a
    /// service the app follows included, and no renewal is taken but over a record under a
    /// later certificate with the app's keys; each read looks again. With
    /// [`RecordBaseCause::EntryUnverified`] the app goes on by itself once a second read
    /// finds the entry so too. A duty event, for every protocol, told again when the cause
    /// changes, and at a load while the record is still held back and this event is
    /// acknowledged.
    #[non_exhaustive]
    RecordBaseUnread {
        /// The duty event's ID.
        id: EventId,
        /// Why the record wasn't taken.
        cause: RecordBaseCause,
    },
    /// A renewed certificate the app's protocols can't run with wasn't taken: the app
    /// keeps presenting the one it holds, which still loads, and the certificate refused
    /// is never taken (Dispatch spec 3.2 step 3). The signer renews again with a certificate
    /// they run with, or the host registers the protocol it names at a restore. While the
    /// own `identity.json` lists the one refused, the Dispatch refuses a record under the one
    /// presented, so a change of the record is refused with [`super::Refusal::NotNow`] and
    /// a change kept from before waits, until the app takes a certificate it runs with. A
    /// duty event, for every protocol: raised once per certificate refused.
    #[non_exhaustive]
    CertificateRefused {
        /// The duty event's ID.
        id: EventId,
        /// The refused certificate's `issued_at`.
        issued_at: u64,
        /// Why it was refused.
        refusal: CertificateRefusal,
    },
    /// The Dispatch holds the app's record and its Homeserver write failed: it stays owed,
    /// and goes again at the next read or with the next change (Dispatch spec 4.2). Or the
    /// delete of an immediate leave failed: the app left all the same, and the record stays
    /// on the Homeserver until the signer's clean-up deletes it (Dispatch spec 12.2 step 4,
    /// 12.3).
    RecordPublishFailed {
        /// Why the write failed.
        error: String,
    },
    /// Two different records of this app share one `updated_at` (Dispatch spec 4.2 "Two
    /// records at one time are a conflict"): the client acted on neither and kept its
    /// earlier accepted record. A record with a strictly later `updated_at` ends the
    /// conflict.
    #[non_exhaustive]
    OwnRecordConflict {
        /// The `updated_at` timestamp shared by the two differing records, in milliseconds.
        updated_at: u64,
    },
    /// A listing of the collections is owed and waits for a scope key the app lacks at the
    /// current data epoch: the read ended before the feed, handing nothing over, and the
    /// app asks for its full key bundle again at a bounded interval (Dispatch spec 3.5, 8.2).
    /// The read after the key arrives lists, then reads the feed. Also when the listing of
    /// one protocol waits so while another can go on: that protocol is handed nothing
    /// meanwhile, and the read reads the feed for the others.
    ListingWaitsForKey,
    /// The own app was revoked or recorded as departed: it is no longer current. Queued
    /// once while the host hasn't taken it, however many steps of a call find it.
    Removed,
    /// Continuity since the verified position couldn't be verified: the app continued
    /// from the checkpoint and is in reconcile mode, which each
    /// protocol's own reconciliation ends ([`super::App::end_reconcile_for`], Dispatch spec
    /// 8.3). Information, which asks nothing of the user.
    ContinuityUnverified {
        /// The last `seq` the app had verified.
        verified_seq: u64,
        /// The checkpoint's `seq`.
        checkpoint_seq: u64,
    },
    /// The account is frozen for a move: writes wait for the next service (Dispatch spec
    /// 12.5).
    Moved,
    /// A stamped clock difference or the verified service time's lead over the device
    /// clock exceeds the tolerance: automatic attempts pause (Dispatch spec 10.1).
    ClockSkew {
        /// The difference or known forward lower bound, in milliseconds.
        skew_ms: u64,
    },
    /// A sender identity's `identity.json` was seen with two bodies at one version; the app
    /// takes nothing more from that identity until resolved (Dispatch spec 4.3).
    PeerEquivocation {
        /// The identity.
        identity: [u8; 32],
        /// The version.
        version: u64,
    },
    /// The app left its identity, or a leave found it out of it already (Dispatch spec 12.3).
    /// It comes once, when that is kept, and never with a leave that ends on the device alone
    /// ([`super::LeaveReport::EndedHere`]).
    Left,
    /// The app deleted its keys after leaving.
    KeysDestroyed,
    /// The app uploaded its newest head and evidence to the next service of a move, or to
    /// the service of a recovery (Dispatch spec 12.5 step 3, 12.6 step 3).
    EvidenceUploaded {
        /// The heads the service counted.
        heads: u64,
        /// The proofs the service kept or checked.
        proofs: u64,
    },
    /// The service refused the app's evidence: an import conflict the signer resolves, or
    /// another refusal (Dispatch wire 7.4.14). The app goes on without it.
    EvidenceRefused {
        /// The error code of the refusal.
        code: String,
    },
    /// After a provider loss, `over` of the app's deny entries don't fit the new service's
    /// deny list, which merged nothing of the upload, or are more than any list holds, which
    /// the app found before sending (Dispatch wire 7.4.14 "Lists"). The recovery stays at its
    /// list step: the host asks the user which peers to unblock ([`super::App::undeny`]),
    /// shown with [`super::App::recovery_deny_entries`], and the next
    /// [`super::App::follow_provider`] sends the list again. Raised at each refused attempt,
    /// beside [`super::Refusal::DenyListFull`].
    RecoveryDenyListFull {
        /// The generation being recovered.
        generation: u64,
        /// How many of the app's new deny entries don't fit.
        over: u64,
    },
    /// The account's freeze was cancelled: the app stays at its service (Dispatch spec 12.5
    /// "Abort").
    MoveCancelled,
    /// The app follows the service of this generation now, after a cooperative move or a
    /// key change in place (Dispatch spec 12.5).
    ProviderFollowed {
        /// The generation followed.
        generation: u64,
    },
    /// The next service shows an older receive key of the app as current: a rollback of its
    /// registrations, which the app registers again (Dispatch spec 12.5 step 4).
    ReceiveKeyRolledBack {
        /// The `n` the service shows.
        shown: u64,
        /// The `n` of the app's current key.
        current: u64,
    },
    /// The next service's admission lists differ from the app's copy (Dispatch spec 12.5 step
    /// 4). The host logs the counts and asks the user nothing.
    ListsDiffer {
        /// Kept peers and deny entries added back.
        added: u64,
        /// Kept peers at the service whose addition the app never observed. They stay in place.
        unverified_kept_peers: u64,
        /// Invite codes withdrawn.
        withdrawn_codes: u64,
    },
    /// The identity declared the loss of a generation: the app recovers at the new service
    /// and stays in reconcile mode until its reconciliation ends it (Dispatch spec 12.6).
    ProviderLost {
        /// The generation lost.
        lost_generation: u64,
        /// The generation recovered at.
        generation: u64,
    },
    /// Kept peers or reply grants the app holds from a backup that nothing has verified
    /// since, or lists a backup left out (Dispatch spec 7, 12.4): the restored rows don't
    /// admit, and a send writes its reply grant again, until a list read or a verified change
    /// to that peer confirms them. Raised at the restore, with how many it brought back and
    /// what the backup left out: an app without `lists.read` then holds no copy of what was
    /// left out, and contributes none of it at a later loss. Raised again, with `contributed`,
    /// at a provider loss whose upload contributes such kept peers, and when a list upload a
    /// restore resumed finishes, with how many it carried (Dispatch spec 12.6). A peer the
    /// user removed after the backup is kept again at the new service until the user removes
    /// it. The host logs the counts and asks the user nothing.
    ListsUnverified {
        /// The durable host event.
        id: EventId,
        /// The kept peers not yet verified.
        kept: u64,
        /// The reply grants not yet verified.
        replies: u64,
        /// Whether a provider loss's upload contributed the `kept` peers.
        contributed: bool,
        /// What the restored backup left out of its lists; [`ListsLeftOut::Nothing`] at a
        /// loss.
        left_out: ListsLeftOut,
    },
    /// The app finished its steps of a recovery: registered, uploaded, restored admission
    /// and asked for re-sends (Dispatch spec 12.6 steps 1 to 4).
    ProviderRecovered {
        /// The generation recovered at.
        generation: u64,
    },
    /// A move or a provider loss the app was following toward `generation` was given up:
    /// the newest own `identity.json` names the later generation `newer`, which the app
    /// follows instead (Dispatch spec 12.5 "Abort", 12.6).
    ProviderChangeSuperseded {
        /// The generation the change being followed went to.
        generation: u64,
        /// The generation the newest own `identity.json` names.
        newer: u64,
    },
    /// A batch of operations kept before a provider change, its answer lost, is in the
    /// old service's chain: it was applied, and what it settles is committed (Dispatch spec
    /// 13.5), with its end ([`super::App::kept_batch`]).
    KeptBatchApplied {
        /// The batch ID it was kept under.
        batch_id: [u8; 16],
    },
    /// A kept batch the old service didn't apply was signed again for the generation the
    /// app follows now, its bytes under a new batch ID, and is sent there with the next
    /// write (Dispatch spec 12.5 step 2, 13.5). It is still kept, and known, under the batch
    /// ID it was first kept under: this event tells nothing [`super::App::kept_batch`]
    /// doesn't, so a crash that loses it loses no fact.
    KeptBatchSignedAgain {
        /// The batch ID it is kept under, which doesn't change.
        batch_id: [u8; 16],
        /// The batch ID its signed bytes carry now, on the wire (Dispatch wire 6.4).
        wire_batch_id: [u8; 16],
    },
    /// A read sends the batches kept from earlier calls before it reads the feed, and one
    /// couldn't be sent now: the network failed, the Dispatch answered `429`, `503` or `410
    /// moved` (a frozen account takes no write and still serves its feed), or the answer
    /// didn't verify; or a `429` earlier asked the app to wait, and its `retry_after` hasn't
    /// passed, so nothing was sent; or the Dispatch refused it with a code this client doesn't
    /// know (Dispatch wire 7.6). The read went on to the feed; the batches stay kept, the
    /// same bytes, and go again first at the next read or write (Dispatch wire 6.4 step 5). A
    /// refusal about the caller, such as `403 cert_expired`, comes when the request is
    /// authenticated, so the feed's read is refused too, and the read fails with that error
    /// instead. Only the report of the read that met it carries this event: a read that
    /// fails drops it.
    KeptBatchesWaiting {
        /// How many batches are kept now.
        kept: u64,
        /// The Dispatch's error code, also one this client doesn't know; `None` for the network
        /// or an answer that didn't verify.
        code: Option<String>,
    },
    /// A kept batch wasn't carried to the new service: one holding an `attempt` after a
    /// provider loss, since no automatic attempt is made on an obligation from before the
    /// loss (Dispatch spec 12.6 step 5), or one kept longer than a resend's answer can tell
    /// whether it was applied (Dispatch spec 12.5 "Kept batches"). Or a kept batch never sent
    /// that holds an `attempt`, while the app may not attempt, as in reconcile mode (Dispatch
    /// spec 12.4): never applied, it goes unsent. Each attempt in it follows as
    /// [`AppEvent::AttemptDropped`]. The protocol decides what to write instead. A duty
    /// event, in the commit that drops the batch and writes its end
    /// ([`super::App::kept_batch`]).
    #[non_exhaustive]
    KeptBatchDropped {
        /// The duty event's ID.
        id: EventId,
        /// The batch ID it was kept under, whatever ID its bytes carried once signed again.
        batch_id: [u8; 16],
    },
    /// An `attempt` in a kept batch that was dropped ([`AppEvent::KeptBatchDropped`]): it
    /// is never signed again, and whether it was applied can't be known, so its obligation
    /// is uncertain (Dispatch spec 12.5 "Kept batches", 12.6 step 5). The protocol treats it
    /// so; the claim shows no such attempt for one that was never sent. A duty event.
    #[non_exhaustive]
    AttemptDropped {
        /// The duty event's ID.
        id: EventId,
        /// The claim key.
        claim_key: [u8; 32],
        /// The attempt.
        attempt_id: [u8; 16],
    },
    /// A restore left behind kept duty events and owed protocol calls whose values didn't
    /// read, the store's at a restore in place, the backup's at every restore, and those
    /// owed to no protocol it registers: what they said is lost, and the protocol learns
    /// only how many (`STATE.md`, "What the app owes its protocol"). So with the changes of
    /// the app's record a restore in place couldn't keep: unsigned edits that didn't read
    /// or belong to no protocol it registers ([`super::App::held_record_edit`]), and the
    /// store's own record or expiry policies when they don't read. A duty event.
    #[non_exhaustive]
    RestoreLeftBehind {
        /// The duty event's ID.
        id: EventId,
        /// The duty events left behind.
        duty_events: u64,
        /// The owed protocol calls left behind.
        owed_calls: u64,
        /// The changes of the app's record left behind: each unsigned edit, a change of
        /// the accepted kinds counting once, the store's own record and its expiry policies,
        /// each once, when they don't read, a newer record of the store left for want of its
        /// policies, and the store's refusal mark (`cert/refused`) when it doesn't read: the
        /// backup's mark stands, and a read that meets the refused renewal again refuses it
        /// and tells it ([`AppEvent::CertificateRefused`]).
        record_edits: u64,
    },
    /// With no `identity.json` published and no later generation known, the app marks its
    /// account erased on a verified not-hosted answer to its request, without waiting.
    /// An unverified `404` with the same absence must recur over the wait (Dispatch spec 12.7,
    /// [`super::AppError::NotAnsweringAsAccount`]). A duty event, kept in the
    /// commit that marks the app gone: the app reads nothing more, and the protocol learns
    /// its account is gone, at least once, whenever the host next takes its events. Once
    /// the account is seen alive again ([`AppEvent::AccountBack`]), an `AccountGone` not yet
    /// acknowledged no longer holds: it goes in that commit, and no later load delivers it.
    #[non_exhaustive]
    AccountGone {
        /// The duty event's ID.
        id: EventId,
    },
    /// An account taken as erased was seen alive again: the identity publishes an
    /// `identity.json` listing the app (Dispatch spec 12.7). The app reads on, and the
    /// [`AppEvent::AccountGone`] events the host hasn't acknowledged are no longer kept. Its
    /// push registration, which the service dropped, is set again with
    /// [`super::App::reregister_push`].
    AccountBack,
    /// The app's push registration is set (Dispatch spec 9 steps 1 to 3).
    PushRegistered {
        /// The handles the service keeps.
        handles: u64,
    },
    /// The app's push registration was removed on this device ([`super::App::unregister_push`]),
    /// went with the service it was made at, or ended because the app stopped being current;
    /// the app registers again at its current service when push is wanted.
    PushRemoved,
    /// The recipient's inbox accepted a message: its delivery is complete (Dispatch spec 11).
    MessageAccepted {
        /// The message ID.
        msg_id: String,
        /// The acceptance time, the recipient's service time.
        accepted_at_ms: u64,
    },
    /// The app gave up delivery of a message, or of a re-send of it, knowing the outcome
    /// (Dispatch spec 11). With `resend: false` no request carrying it can have reached the
    /// recipient's Dispatch, from this app or from a copy of its store. It was given up after
    /// `403 not_admitted` or `403 not_current` refusals ([`super::UNDELIVERABLE_MS`]), for
    /// writes over the store's sizes ([`crate::error::StoreError::TooLarge`]), or withdrawn
    /// ([`super::App::withdraw_message`]); a re-send also past its replay deadline. A
    /// message never accepted is deleted from the outbox, plaintext and all. With `resend: true` only a re-send of a
    /// message accepted before was given up, and that acceptance stands. With
    /// `resend: false` the recipient never had it: a protocol may send a replacement. A
    /// give-up the app can't tell from a delivery is [`AppEvent::DeliveryUnknown`] instead.
    /// Once a delivery is given up, `queue_stored` refuses the message
    /// ([`super::WontDeliver::GivenUp`]), so a protocol hears of it once. A duty event.
    #[non_exhaustive]
    MessageUndelivered {
        /// The duty event's ID.
        id: EventId,
        /// The message ID.
        msg_id: String,
        /// Whether this app had the message accepted before, and only a re-send of it was
        /// given up.
        resend: bool,
    },
    /// The app gave up delivery of a message that may have been delivered, or it was refused
    /// for good after a try that may have been accepted (Dispatch spec 11): it no longer
    /// tries it, and can't know the recipient doesn't have it. Either a
    /// request carrying it may have reached the recipient's Dispatch, its answer lost, or a
    /// copy of this app's store may have delivered it: a message a restore put back or a
    /// backup left out, one [`super::App::queue_stored`] queued, or one whose acceptance a
    /// restore in place dropped ([`super::App::backup`]). It comes in place of
    /// [`AppEvent::MessageUndelivered`] whenever the app knows of no acceptance yet can't
    /// rule one out. A protocol must not read it as "not delivered": a replacement may be
    /// a second delivery that the recipient acts on too. It settles the outcome another
    /// way, if it can: a reply or a receipt the counterparty sends, the shared records and
    /// claims the message would change, or asking the counterparty. The app tells nothing
    /// more of this message.
    /// The app keeps no record of each try's answer: once it committed an envelope of the
    /// message to be sent, a give-up says this, even when every try was answered with a
    /// refusal and the recipient never took it.
    /// The message left the outbox, plaintext and all, unless it is kept as refused for
    /// good, and `queue_stored` refuses it ([`super::WontDeliver::GivenUp`]). A flush lists
    /// it in [`super::OutboxReport::unknown`], never in `undelivered`. A backup carries the
    /// event until it is acknowledged, so a restore tells it again. A duty event.
    #[non_exhaustive]
    DeliveryUnknown {
        /// The duty event's ID.
        id: EventId,
        /// The message ID.
        msg_id: String,
    },
    /// A restore newly holds messages of this protocol that it can't tell are still wanted
    /// (Dispatch spec 12.4): `msg_ids`, in `msg_id` order, each a delivery that only one of
    /// the backup and the store a restore in place replaced still owed. Restore holds are kept
    /// apart from the protocol's own message holds ([`super::App::hold_message`]): a message
    /// the protocol held itself when the backup was taken, or that the store already held,
    /// stays held as it was and isn't named here. [`super::App::restore_held_messages`] lists
    /// every restore hold still active, and [`super::App::held_messages`] lists the protocol's
    /// own holds. A protocol does its own first read of the shared state the messages would
    /// change, and for each restore-held message either lifts its restore hold
    /// ([`super::App::release_restore_hold`]) or withdraws it
    /// ([`super::App::withdraw_message`]). A release tells nothing more; a withdrawal tells
    /// its give-up as any withdrawal does, [`AppEvent::DeliveryUnknown`] for a message the
    /// device the backup came from may have delivered. One left held goes past its replay
    /// deadline and is given up the same way; one never tried has no deadline and stays
    /// held. The app never delivers one on its own.
    ///
    /// A duty event, in the restore's commit: each restore raises at most one per protocol.
    /// A backup carries one not acknowledged, as it does every duty event, so a restore of
    /// such a backup tells that one again beside its own. Acknowledging it releases
    /// nothing: the holds stay until the protocol answers each, so it acknowledges once it
    /// has kept its own note of the messages left.
    #[non_exhaustive]
    MessagesHeldAtRestore {
        /// The duty event's ID.
        id: EventId,
        /// The `msg_id`s of the protocol's messages the restore newly held, in `msg_id` order.
        msg_ids: Vec<String>,
    },
    /// The shared record write a sent message named ([`super::RecordJob`]) was given up:
    /// still not made [`super::SENT_RETENTION_MS`] after the message's first acceptance,
    /// such as for a held value whose key never came. The app no longer builds it, so the
    /// record doesn't reflect the message unless the batch a try left kept still applies:
    /// `batch_id` names it, and [`super::App::kept_batch`] tells what became of it. The
    /// outbox no longer keeps the message, plaintext and all, once nothing else of it is
    /// owed. A duty event, in the commit that gives the write up.
    #[non_exhaustive]
    RecordJobDropped {
        /// The duty event's ID.
        id: EventId,
        /// The message ID.
        msg_id: String,
        /// The batch the job's latest try left kept, if one did.
        batch_id: Option<[u8; 16]>,
    },
    /// The shared record write a sent message named ([`super::RecordJob`]) was stopped: the
    /// app took a delete of the record that the job wasn't queued against, and the job
    /// never writes over a delete its protocol hasn't seen (Dispatch spec 10.3). The delete is
    /// identified by (`generation`, `version`, `item_hash`), even after the service forgets it.
    /// The stopping try wrote nothing. If the outbox kept a batch ID for an earlier try
    /// whose fate is unknown, `batch_id` names it and [`super::App::kept_batch`] shows
    /// its retained status. A restored outbox may predate an earlier applied write. The
    /// collection's protocol reads the record and decides again. The duty also goes to the
    /// message kind's owner. The commit that stops the job keeps the duty until each
    /// distinct owner acknowledges it.
    #[non_exhaustive]
    RecordJobStopped {
        /// The duty event's ID.
        id: EventId,
        /// The message ID.
        msg_id: String,
        /// The record key.
        key: [u8; 32],
        /// The delete's generation.
        generation: u64,
        /// The delete's version.
        version: u64,
        /// The item hash of the signed delete operation (Dispatch wire 6.3).
        item_hash: [u8; 32],
        /// The batch an earlier try left kept that may have applied, if one did.
        batch_id: Option<[u8; 16]>,
    },
    /// The replacement of a deleted record is waiting. Its protocol can retry on the
    /// next read or the host can release it. A duty kept once for this delete.
    #[non_exhaustive]
    PutBackWaits {
        /// The duty event's ID.
        id: EventId,
        /// The record key.
        key: [u8; 32],
        /// The generation of the signed delete.
        generation: u64,
        /// The version of the signed delete.
        version: u64,
        /// The item hash of the signed delete.
        item_hash: [u8; 32],
    },
    /// The replacement of a deleted record was permanently refused, or its wait ended: the
    /// app lost the write scope (`permission_missing`), left (`left`), the generation was
    /// declared lost (`provider_loss`), or the app followed a move or a key change in place
    /// past the delete's generation (`generation_changed`) (Dispatch spec 10.3). Its protocol
    /// reads the record and decides how to recover, such as by writing it again under the
    /// current generation. A duty kept with the release of the feed position. After a
    /// backup is restored in place, the end of one delete may be told again: act on it once
    /// per key, generation, version and item hash, but read every `batch_id` a report names,
    /// since a repeat may name a replacement the first didn't.
    #[non_exhaustive]
    PutBackRefused {
        /// The duty event's ID.
        id: EventId,
        /// The record key.
        key: [u8; 32],
        /// The generation of the signed delete.
        generation: u64,
        /// The version of the signed delete.
        version: u64,
        /// The item hash of the signed delete.
        item_hash: [u8; 32],
        /// Why the replacement could not be written.
        reason: String,
        /// The replacement the app had already sent, if it had: whether it was applied may
        /// not be known yet. [`super::App::kept_batch`] tells what became of it: after a
        /// move or a key change in place, within the window in which its answer decides,
        /// it is kept and sent again unchanged, its answer settling it; otherwise it was
        /// dropped, its outcome unknown.
        batch_id: Option<[u8; 16]>,
    },
    /// The local writes the protocol answered `call` with were over
    /// [`super::MAX_STEP_LOCAL_BYTES`]: they weren't committed, and the call isn't made
    /// again, since the same answer would come. The read went on. The protocol acts on what
    /// the call said from its own state, such as asking for the re-send with writes that
    /// fit. A duty event.
    #[non_exhaustive]
    LocalWritesRefused {
        /// The duty event's ID.
        id: EventId,
        /// The call whose writes were refused.
        call: RefusedCall,
    },
    /// An app of a counterparty has no receive key record that passes the checks, so a
    /// message went to its other apps (Dispatch spec 8.1).
    UnreachableApp {
        /// The counterparty.
        identity: [u8; 32],
        /// The app.
        app_id: [u8; 16],
    },
    /// After a provider loss of a counterparty, the messages its old Dispatch accepted since
    /// the previous check were queued again for its new one (Dispatch spec 8.1), but none
    /// whose delivery the app gave up ([`AppEvent::MessageUndelivered`],
    /// [`AppEvent::DeliveryUnknown`]).
    ResendAfterLoss {
        /// The counterparty.
        identity: [u8; 32],
        /// How many messages.
        messages: u64,
    },
    /// The app took a newer write of a shared record (Dispatch spec 10.3).
    RecordChanged {
        /// The record key.
        key: [u8; 32],
    },
    /// The Dispatch's current write of a shared record the app holds is one it didn't take
    /// on the service's word only, a missing date or the certificate the service chose: it
    /// names nobody, the record keeps what the app trusts and reads as
    /// [`super::SharedRecord::not_taken`], and the app's next write builds on that write's
    /// version (Dispatch spec 8.2). Told when the app follows a newer such write; a read
    /// whose commit fails tells it again at its retry.
    WriteNotTaken {
        /// The record key.
        key: [u8; 32],
    },
    /// The Dispatch showed, as a shared record's current write, an older one than the app
    /// holds, or one not shown newer, by an answer current past the held write (Dispatch spec
    /// 10.3): the app keeps the write it holds. `write.authenticated` `false`, or a held
    /// version that is the service's word only, says this is the service's claim of the
    /// record now; two authenticated versions are a rollback instead. Told at each read,
    /// listing or feed write that shows it, so the host may hear it again.
    #[non_exhaustive]
    RecordShownOlder {
        /// The record key.
        key: [u8; 32],
        /// The write shown.
        write: super::ShownWrite,
    },
    /// A shared record write failed a check, or went back on what the app had seen: it is
    /// ignored and shown with the app that signed it (Dispatch spec 8.2, 10.3).
    WriteFlagged {
        /// The record key.
        key: [u8; 32],
        /// The app the write names.
        writer: [u8; 16],
        /// The rule, without content.
        reason: String,
    },
    /// The protocol's mark of what the app has seen in a record after a write
    /// ([`super::Protocol::record_seen`]) was over [`super::MAX_SEEN_MARK_BYTES`], so the
    /// record's writes can't be checked against what the app has seen from that write on
    /// (Dispatch spec 8.2). For another app's write the record keeps the mark it held, so
    /// what was seen before is still checked; for an own write the mark held goes. A duty
    /// event, of the class of [`AppEvent::WriteFlagged`]. There is one per such write, not
    /// per record: a writer that keeps the mark over the bound raises one at each write.
    #[non_exhaustive]
    RecordUncheckable {
        /// The duty event's ID.
        id: EventId,
        /// The record key.
        key: [u8; 32],
        /// The app the write names.
        writer: [u8; 16],
        /// The write's generation and `seq`.
        version: pubky_dispatch_core::ops::RecordVersion,
        /// The size of the mark that wasn't kept.
        mark_bytes: u64,
    },
    /// A restore's seen marks were incomplete (Dispatch spec 12.4 "Seen marks"): some didn't fit
    /// the backup and were left out, one couldn't be read when the backup was taken and was
    /// skipped, or some didn't fit the restore's own commit. Raised once, at that restore,
    /// for each registered protocol, to that protocol alone; not kept. From then on a record
    /// without a mark is checked as new.
    SeenMarksIncomplete {
        /// The protocol.
        protocol: String,
    },
    /// Uploads after a provider loss conflict with the current write of a record the app
    /// holds (Dispatch spec 12.6): raised once per change, when a view first shows it so, not
    /// again while it stays so, short of a restore (below). A duty event, kept in the commit that writes the flag
    /// ([`super::SharedRecord::divergent`]): delivered until acknowledged, also after a crash
    /// before the host took the report, and after the flag was cleared since, by a newer
    /// write in the same read or a later one. The flag says whether the record is divergent
    /// now; the event, that it was. A restore, in place or from a backup, replaces the marks:
    /// the listing it owes reads the records again, and a view that still shows a record
    /// divergent raises the event again, with a new ID. Every restore also tells the
    /// unacknowledged ones again (Dispatch spec 12.4), so one divergence may come with two IDs.
    ///
    /// Delivery is at least once, and one divergence may carry two IDs: a protocol goes by
    /// the record key and the record's current flag, not by the event ID. The event has no
    /// order against the informational events of the same commit, such as the
    /// [`AppEvent::RecordChanged`] of a newer write that already cleared the flag: read
    /// [`super::SharedRecord::divergent`] for the record's state now.
    #[non_exhaustive]
    RecordDivergent {
        /// The duty event's ID.
        id: EventId,
        /// The record key.
        key: [u8; 32],
    },
    /// The app kept a newer view or proof of a claim (Dispatch spec 10.2): from an entry's
    /// proof, its own or one in the feed, or from reading the claim again after its feed
    /// showed an operation's stub (Dispatch wire 7.5). Once per change: an entry met again
    /// that changes nothing raises none.
    ClaimChanged {
        /// The claim key.
        claim_key: [u8; 32],
    },
    /// The deadline a claim pinned differs from the one the app computes for its
    /// obligation: an early pin, or "none" beside a deadline (Dispatch wire 6.8). Raised when
    /// a read finds the claim gone once the service may have deleted it, and not again at the
    /// next such reads until the app holds a newer view of the claim; and when the app then
    /// sets another deadline ([`super::App::set_obligation_deadline`]) that the pin differs
    /// from.
    ClaimPinDiffers {
        /// The claim key.
        claim_key: [u8; 32],
    },
    /// A batch kept from an earlier call was sent again and refused for good: it was not
    /// applied, and the app no longer keeps it, nor the local writes and outbox messages it
    /// carried (Dispatch spec 6.4, Dispatch wire 6.4). A duty event, in the commit that drops
    /// the batch and writes its end ([`super::App::kept_batch`]).
    #[non_exhaustive]
    BatchRefused {
        /// The duty event's ID.
        id: EventId,
        /// The batch ID it was kept under, whatever ID its bytes carried once signed again.
        batch_id: [u8; 16],
        /// The error code of the refusal.
        code: String,
    },
    /// An attempt sent again from a kept batch was applied, but its proof doesn't show the
    /// app's own open attempt: the app wrote it `failed`, and the protocol doesn't carry it
    /// out (Dispatch wire 6.5 "Binding").
    AttemptNotHeld {
        /// The claim key.
        claim_key: [u8; 32],
        /// The attempt.
        attempt_id: [u8; 16],
    },
}

impl AppEvent {
    /// The ID of a duty event, which the store keeps until acknowledged; `None` for an
    /// informational event (module docs, "Duty events").
    pub fn id(&self) -> Option<EventId> {
        match self {
            Self::Parked { id, .. } => *id,
            Self::RecoveryRequired { id, .. }
            | Self::RecoveryNoticeCleared { id, .. }
            | Self::AlarmEnded { id, .. }
            | Self::EffectRefused { id, .. }
            | Self::EffectUncertain { id, .. }
            | Self::ReleasedDuplicate { id, .. }
            | Self::StoredEntryDropped { id, .. }
            | Self::KeptBatchDropped { id, .. }
            | Self::BatchRefused { id, .. }
            | Self::RestoreLeftBehind { id, .. }
            | Self::AttemptDropped { id, .. }
            | Self::MessageUndelivered { id, .. }
            | Self::DeliveryUnknown { id, .. }
            | Self::MessagesHeldAtRestore { id, .. }
            | Self::RegisteredElsewhere { id, .. }
            | Self::RecordJobDropped { id, .. }
            | Self::PutBackWaits { id, .. }
            | Self::PutBackRefused { id, .. }
            | Self::RecordJobStopped { id, .. }
            | Self::RecordUncheckable { id, .. }
            | Self::RecordDivergent { id, .. }
            | Self::LocalWritesRefused { id, .. }
            | Self::CertificateRefused { id, .. }
            | Self::MemberChanged { id, .. }
            | Self::RecordEditsHeld { id, .. }
            | Self::RecordBaseUnread { id, .. }
            | Self::ListsUnverified { id, .. }
            | Self::AccountGone { id } => Some(*id),
            _ => None,
        }
    }

    /// Whether this is a duty event: one the spec has the app tell its protocol, kept in
    /// the store and delivered until acknowledged (module docs, "Duty events").
    pub fn is_duty(&self) -> bool {
        self.id().is_some()
    }
}

/// A protocol call whose local writes were over the bound
/// ([`AppEvent::LocalWritesRefused`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefusedCall {
    /// [`super::Protocol::resend_needed`], about the feed item at `seq`.
    ResendNeeded {
        /// The feed item's `seq`.
        seq: u64,
        /// What the call asked.
        needed: ResendNeeded,
    },
    /// [`super::Protocol::missed`].
    Missed(MissedEntries),
    /// [`super::Protocol::deny_list_changed`].
    DenyListChanged(DenyListChange),
    /// [`super::Protocol::deny_list_gap`], about the gap after this position; the copy of
    /// the lists was taken without its writes.
    DenyListGap {
        /// The generation of the last position the history is known complete through.
        generation: u64,
        /// That position's `seq`.
        seq: u64,
    },
    /// [`super::Protocol::provider_lost`], its [`super::LossActions::local`], at this loss;
    /// the loss went on without them.
    ProviderLost(ProviderLoss),
}

/// Why a read after a restore or a load didn't take the record the Dispatch holds for the
/// app as the base the next record builds on ([`AppEvent::RecordBaseUnread`], Dispatch spec 4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RecordBaseCause {
    /// The app's entry in the Dispatch's directory doesn't verify, its record or its receive
    /// key record (Dispatch spec 8.1). The app reads it again at the end of that read's feed.
    /// If it still doesn't verify, the app goes on without it: it signs the record it holds
    /// again, later, and registers a fresh receive key in place of a key record that doesn't
    /// verify, each part by itself (Dispatch spec 4.2, 12.4). It does so once, until a read shows an entry that
    /// verifies. An address that a newer build of the app withdrew in a record this one
    /// can't read can come back with it.
    EntryUnverified,
    /// The record is under a renewal of the certificate the app presents, with its keys,
    /// that the protocols refuse, judged at each read ([`AppEvent::CertificateRefused`]): a
    /// record under the one presented can't replace it. A renewal they run with, taken at a
    /// read, builds its record over that one, which settles it: the signer issues one, or
    /// the host registers the protocol the refusal names. One they accept at a later read
    /// is taken there when listed, and otherwise reads as [`Self::OtherCertificate`].
    CertificateRefused,
    /// The record is under a certificate that is neither the one the app presents, nor an
    /// earlier one of it, nor a renewal of it the protocols refuse: a service at fault, one
    /// whose answer is older than its own record, or a renewal listed no more. Each read
    /// looks again; under a later certificate with the app's keys, a renewal the app takes
    /// is built over it.
    OtherCertificate,
}

/// Why a renewed certificate wasn't taken ([`AppEvent::CertificateRefused`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CertificateRefusal {
    /// It holds a scope of this root, which no registered protocol owns: an app with it
    /// would never load with its protocols (Dispatch wire 3.1 "Scope roots").
    UnownedRoot(String),
    /// The registered protocol `protocol` refused it
    /// ([`super::Protocol::check_own_certificate`]).
    Protocol {
        /// The protocol's name.
        protocol: String,
        /// Its reason, without content.
        reason: String,
    },
}

/// A [`RefusedCall`] as a duty event keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum KeptRefusal {
    Owed {
        seq: u64,
        call: OwedCall,
    },
    Loss {
        lost_generation: u64,
        generation: u64,
        declared_at_ms: u64,
        accepted_from_ms: u64,
        uncertain_until_ms: u64,
        unverified: u64,
    },
    DenyGap {
        generation: u64,
        seq: u64,
    },
}

impl KeptRefusal {
    fn call(self) -> RefusedCall {
        match self {
            Self::Owed { seq, call } => call.refused(seq),
            Self::Loss {
                lost_generation,
                generation,
                declared_at_ms,
                accepted_from_ms,
                uncertain_until_ms,
                unverified,
            } => RefusedCall::ProviderLost(ProviderLoss {
                lost_generation,
                generation,
                declared_at_ms,
                accepted_from_ms,
                uncertain_until_ms,
                unverified,
            }),
            Self::DenyGap { generation, seq } => RefusedCall::DenyListGap { generation, seq },
        }
    }
}

/// An `attempt` on a claim (Dispatch wire 6.8), named by its claim key and attempt ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClaimAttempt {
    /// The claim key.
    #[serde(with = "serde_b64")]
    pub claim_key: [u8; 32],
    /// The attempt.
    #[serde(with = "serde_b64")]
    pub attempt_id: [u8; 16],
}

/// `duty/<id>`: a duty event as the store keeps it, its ID in its key, with the names of
/// the protocols it is for that haven't acknowledged it yet ([`super::App::ack_events_for`]).
/// Every writer names them; the event goes once the last of them acknowledges it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KeptDuty {
    /// The protocols it is for, in registration order, each once.
    pub(crate) to: Vec<String>,
    /// The event.
    pub(crate) duty: Duty,
}

impl KeptDuty {
    pub(crate) fn check_owners(
        &self,
        protocols: &super::ProtocolSet,
    ) -> Result<(), super::AppError> {
        let mut seen = std::collections::BTreeSet::new();
        if self.to.is_empty()
            || self
                .to
                .iter()
                .any(|name| !protocols.contains(name) || !seen.insert(name))
        {
            return Err(super::corrupt());
        }
        Ok(())
    }
}

/// What a backup left out of its lists because they didn't fit beside the rest (Dispatch
/// spec 7): it drops its kept peers and reply grants first, and its deny entries only if
/// those don't fit either.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ListsLeftOut {
    /// The backup carried its lists whole.
    #[default]
    Nothing,
    /// The backup carried its deny entries alone.
    KeptAndReplies,
    /// The backup carried no lists.
    Everything,
}

/// A duty event, as [`KeptDuty`] keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Duty {
    ListsUnverified {
        kept: u64,
        replies: u64,
        contributed: bool,
        left_out: ListsLeftOut,
    },
    RecoveryRequired {
        notice: super::RecoveryNotice,
    },
    RecoveryNoticeCleared {
        generation: u64,
    },
    AlarmEnded {
        alarm: Alarm,
        generation: u64,
    },
    Parked {
        seq: u64,
        stored_id: u64,
        reason: ParkReason,
    },
    EffectRefused {
        seq: u64,
        stored_id: u64,
        #[serde(with = "serde_b64")]
        sender: [u8; 32],
        msg_id: String,
        kind: String,
        code: Option<String>,
    },
    EffectUncertain {
        seq: u64,
        stored_id: u64,
        #[serde(with = "serde_b64")]
        sender: [u8; 32],
        msg_id: String,
        kind: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attempts: Vec<ClaimAttempt>,
    },
    ReleasedDuplicate {
        seq: u64,
        stored_id: u64,
        #[serde(with = "serde_b64")]
        sender: [u8; 32],
        msg_id: String,
        conflicting: bool,
    },
    StoredEntryDropped {
        stored_id: u64,
        seq: u64,
        generation: u64,
        #[serde(with = "serde_b64")]
        sender: [u8; 32],
        accepted_at_ms: u64,
        reason: DropReason,
        waiting: WaitingReason,
        message: Box<StoredMessageIdentity>,
        sender_verified: bool,
        receipt: EntryReceipt,
        #[serde(with = "event_id")]
        notice_id: EventId,
    },
    KeptBatchDropped {
        #[serde(with = "serde_b64")]
        batch_id: [u8; 16],
    },
    BatchRefused {
        #[serde(with = "serde_b64")]
        batch_id: [u8; 16],
        code: String,
    },
    AttemptDropped {
        #[serde(with = "serde_b64")]
        claim_key: [u8; 32],
        #[serde(with = "serde_b64")]
        attempt_id: [u8; 16],
    },
    MessageUndelivered {
        msg_id: String,
        resend: bool,
    },
    DeliveryUnknown {
        msg_id: String,
    },
    RegisteredElsewhere {
        n: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at_ms: Option<u64>,
    },
    MessagesHeldAtRestore {
        /// The protocol told, so no two protocols' events read alike.
        protocol: String,
        /// The `msg_id`s of the protocol's messages the restore newly held, in `msg_id` order.
        msg_ids: Vec<String>,
    },
    RecordJobDropped {
        msg_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        batch_id: Option<String>,
    },
    PutBackWaits {
        #[serde(with = "serde_b64")]
        key: [u8; 32],
        delete: super::records::DeleteBase,
    },
    PutBackRefused {
        #[serde(with = "serde_b64")]
        key: [u8; 32],
        delete: super::records::DeleteBase,
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        batch_id: Option<String>,
    },
    RecordJobStopped {
        msg_id: String,
        #[serde(with = "serde_b64")]
        key: [u8; 32],
        generation: u64,
        version: u64,
        #[serde(with = "serde_b64")]
        item_hash: [u8; 32],
        #[serde(default, skip_serializing_if = "Option::is_none")]
        batch_id: Option<String>,
    },
    LocalWritesRefused {
        call: KeptRefusal,
    },
    RecordUncheckable {
        #[serde(with = "serde_b64")]
        key: [u8; 32],
        #[serde(with = "serde_b64")]
        writer: [u8; 16],
        generation: u64,
        version: u64,
        mark_bytes: u64,
    },
    RestoreLeftBehind {
        duty_events: u64,
        owed_calls: u64,
        record_edits: u64,
    },
    AccountGone,
    RecordDivergent {
        #[serde(with = "serde_b64")]
        key: [u8; 32],
    },
    CertificateRefused {
        issued_at: u64,
        refusal: CertificateRefusal,
    },
    MemberChanged {
        protocol: String,
    },
    RecordEditsHeld {
        protocols: Vec<String>,
        accepts_changed: bool,
    },
    RecordBaseUnread {
        cause: RecordBaseCause,
    },
}

impl Duty {
    /// Whether a backup carries the event in [`super::AppBackup`]'s duties, for a restore to
    /// tell again (Dispatch spec 12.4 "Notices owed to the protocol"). Every duty event is
    /// carried but these:
    /// - [`Self::RecoveryRequired`] and [`Self::RecoveryNoticeCleared`] report the
    ///   installation's standing at its service, which the restored app holds afresh and
    ///   learns again from the service's signed notice at its first request (Dispatch spec
    ///   6.5). Carried without that standing, a notice would never be followed by its
    ///   clearing.
    /// - [`Self::AccountGone`] goes with the app's mark of an erased account, which a backup
    ///   doesn't carry: the restored app's first not-hosted answer marks it gone and tells it
    ///   again (Dispatch spec 12.7). Carried without the mark, it would tell a live account
    ///   erased, and the account seen alive again would never retire it.
    /// - [`Self::LocalWritesRefused`] for a deny list gap: every restore by an app holding
    ///   `lists.read` tells a gap at the restored cursor, with the full list (Dispatch spec
    ///   12.4 "Deny list"), which covers it.
    /// - [`Self::StoredEntryDropped`] travels with the custody it reports, in the backup's
    ///   waiting entries (`unverified::WaitingOut`), not here.
    /// - [`Self::RecordEditsHeld`]: every restore tells all the edits it holds aside
    ///   itself, the backup's and, in place, the store's, so neither a backup nor a
    ///   restore in place keeps an earlier telling beside it.
    /// - [`Self::RecordBaseUnread`]: every restore reads the record the Dispatch holds anew,
    ///   and tells what it finds itself.
    pub(super) fn backup_carries(&self) -> bool {
        !matches!(
            self,
            Self::RecoveryRequired { .. }
                | Self::RecoveryNoticeCleared { .. }
                | Self::AccountGone
                | Self::LocalWritesRefused {
                    call: KeptRefusal::DenyGap { .. }
                }
                | Self::StoredEntryDropped { .. }
                | Self::RecordEditsHeld { .. }
                | Self::RecordBaseUnread { .. }
        )
    }

    /// The message whose delivery the event gives up, if it gives one up.
    pub(crate) fn given_up(&self) -> Option<&str> {
        match self {
            Self::MessageUndelivered { msg_id, .. } | Self::DeliveryUnknown { msg_id } => {
                Some(msg_id)
            }
            _ => None,
        }
    }

    /// The local ID of the entry stored locally the event names, if it names one.
    pub(crate) fn stored_id(&self) -> Option<u64> {
        match self {
            Self::Parked { stored_id, .. }
            | Self::EffectRefused { stored_id, .. }
            | Self::EffectUncertain { stored_id, .. }
            | Self::ReleasedDuplicate { stored_id, .. }
            | Self::StoredEntryDropped { stored_id, .. } => Some(*stored_id),
            _ => None,
        }
    }

    /// The event reported for it, with its ID.
    pub(crate) fn event(self, id: EventId) -> AppEvent {
        match self {
            Self::ListsUnverified {
                kept,
                replies,
                contributed,
                left_out,
            } => AppEvent::ListsUnverified {
                id,
                kept,
                replies,
                contributed,
                left_out,
            },
            Self::RecoveryRequired { notice } => AppEvent::RecoveryRequired { id, notice },
            Self::RecoveryNoticeCleared { generation } => {
                AppEvent::RecoveryNoticeCleared { id, generation }
            }
            Self::AlarmEnded { alarm, generation } => AppEvent::AlarmEnded {
                id,
                alarm,
                generation,
            },
            Self::Parked {
                seq,
                stored_id,
                reason,
            } => AppEvent::Parked {
                id: Some(id),
                seq,
                stored_id,
                reason,
            },
            Self::EffectRefused {
                seq,
                stored_id,
                sender,
                msg_id,
                kind,
                code,
            } => AppEvent::EffectRefused {
                id,
                seq,
                stored_id,
                sender,
                msg_id,
                kind,
                code,
            },
            Self::EffectUncertain {
                seq,
                stored_id,
                sender,
                msg_id,
                kind,
                attempts,
            } => AppEvent::EffectUncertain {
                id,
                seq,
                stored_id,
                sender,
                msg_id,
                kind,
                attempts,
            },
            Self::ReleasedDuplicate {
                seq,
                stored_id,
                sender,
                msg_id,
                conflicting,
            } => AppEvent::ReleasedDuplicate {
                id,
                seq,
                stored_id,
                sender,
                msg_id,
                conflicting,
            },
            Self::StoredEntryDropped {
                stored_id,
                seq,
                generation,
                sender,
                accepted_at_ms,
                reason,
                waiting,
                message,
                sender_verified,
                receipt,
                notice_id,
            } => AppEvent::StoredEntryDropped {
                id,
                stored_id,
                seq,
                generation,
                sender,
                accepted_at_ms,
                reason,
                waiting,
                message: *message,
                sender_verified,
                receipt,
                notice_id,
            },
            Self::KeptBatchDropped { batch_id } => AppEvent::KeptBatchDropped { id, batch_id },
            Self::BatchRefused { batch_id, code } => AppEvent::BatchRefused { id, batch_id, code },
            Self::AttemptDropped {
                claim_key,
                attempt_id,
            } => AppEvent::AttemptDropped {
                id,
                claim_key,
                attempt_id,
            },
            Self::MessageUndelivered { msg_id, resend } => {
                AppEvent::MessageUndelivered { id, msg_id, resend }
            }
            Self::DeliveryUnknown { msg_id } => AppEvent::DeliveryUnknown { id, msg_id },
            Self::RegisteredElsewhere { n, at_ms } => {
                AppEvent::RegisteredElsewhere { id, n, at_ms }
            }
            Self::MessagesHeldAtRestore { msg_ids, .. } => {
                AppEvent::MessagesHeldAtRestore { id, msg_ids }
            }
            Self::RecordJobDropped { msg_id, batch_id } => AppEvent::RecordJobDropped {
                id,
                msg_id,
                batch_id: batch_id
                    .and_then(|id| pubky_dispatch_core::enc::unb64_array::<16>(&id).ok()),
            },
            Self::PutBackWaits { key, delete } => AppEvent::PutBackWaits {
                id,
                key,
                generation: delete.version.generation,
                version: delete.version.version,
                item_hash: delete.item_hash,
            },
            Self::PutBackRefused {
                key,
                delete,
                reason,
                batch_id,
            } => AppEvent::PutBackRefused {
                id,
                batch_id: batch_id
                    .and_then(|id| pubky_dispatch_core::enc::unb64_array::<16>(&id).ok()),
                key,
                generation: delete.version.generation,
                version: delete.version.version,
                item_hash: delete.item_hash,
                reason,
            },
            Self::RecordJobStopped {
                msg_id,
                key,
                generation,
                version,
                item_hash,
                batch_id,
            } => AppEvent::RecordJobStopped {
                id,
                msg_id,
                key,
                generation,
                version,
                item_hash,
                batch_id: batch_id
                    .and_then(|id| pubky_dispatch_core::enc::unb64_array::<16>(&id).ok()),
            },
            Self::LocalWritesRefused { call } => AppEvent::LocalWritesRefused {
                id,
                call: call.call(),
            },
            Self::RecordUncheckable {
                key,
                writer,
                generation,
                version,
                mark_bytes,
            } => AppEvent::RecordUncheckable {
                id,
                key,
                writer,
                version: pubky_dispatch_core::ops::RecordVersion::new(generation, version),
                mark_bytes,
            },
            Self::RecordDivergent { key } => AppEvent::RecordDivergent { id, key },
            Self::RestoreLeftBehind {
                duty_events,
                owed_calls,
                record_edits,
            } => AppEvent::RestoreLeftBehind {
                id,
                duty_events,
                owed_calls,
                record_edits,
            },
            Self::AccountGone => AppEvent::AccountGone { id },
            Self::CertificateRefused { issued_at, refusal } => AppEvent::CertificateRefused {
                id,
                issued_at,
                refusal,
            },
            Self::MemberChanged { protocol } => AppEvent::MemberChanged { id, protocol },
            Self::RecordEditsHeld {
                protocols,
                accepts_changed,
            } => AppEvent::RecordEditsHeld {
                id,
                protocols,
                accepts_changed,
            },
            Self::RecordBaseUnread { cause } => AppEvent::RecordBaseUnread { id, cause },
        }
    }
}

/// Why a backup was refused ([`AppEvent::BackupRefused`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BackupRefusal {
    /// The restore's one commit wouldn't fit the store's value or batch size: the layer, or
    /// the entries stored locally and the processed pairs it carries, are too large for now.
    TooLarge,
    /// The restore's one commit wouldn't fit beside the duty events the protocols haven't
    /// acknowledged, which the backup carries ([`super::Refusal::DutiesTooLarge`]): the host
    /// acknowledges the duty events its protocols have acted on, then takes the backup again.
    DutiesTooLarge {
        /// The duty events the backup would carry.
        duty_events: u64,
    },
}

/// Why an entry waiting for sender standing, a key or admission left custody without
/// being processed (Dispatch spec 8.2, [`AppEvent::StoredEntryDropped`]): one of the shared
/// bounds it was past, or a recipient check it failed when tried again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum DropReason {
    /// It was kept longer than [`super::MAX_UNVERIFIED_AGE_MS`] from its acceptance,
    /// judged on the highest service time the app verified.
    Age,
    /// Its sender identity held more than [`super::MAX_UNVERIFIED_PER_SENDER`] such
    /// entries, and it was that sender's accepted earliest.
    PerSender,
    /// The total passed [`super::MAX_UNVERIFIED_TOTAL`] across all bounded reasons.
    /// This entry was accepted earliest from the sender identity that held the most.
    Total,
    /// Tried again, it failed recipient check `check` (Dispatch wire 5.1) under the rules
    /// current then, such as a body its protocol's opaque members no longer allow.
    Rules {
        /// The check that failed, 2 to 8.
        check: u8,
    },
}

/// What a locally retained input waits for (Dispatch spec 8.2). All three reasons share
/// the same custody bounds and selection order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum WaitingReason {
    /// Its sender's standing could not be checked.
    Sender,
    /// Its receive step needs a scope key.
    Key {
        /// The epoch whose key is needed.
        data_epoch: u64,
    },
    /// Its protocol has not admitted this input under its ordinary retained-state rule.
    Admission,
}

/// The established identity of a signed input whose payload was dropped. These fields
/// identify the lost copy; without its bytes they cannot reverify its signature.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredMessageIdentity {
    /// The signing app's ID.
    #[serde(with = "serde_b64")]
    pub app_id: [u8; 16],
    /// The signed message ID.
    pub msg_id: String,
    /// The signed message kind.
    pub kind: String,
    /// The signed plaintext's hash.
    #[serde(with = "serde_b64")]
    pub hash: [u8; 32],
    /// The verified certificate's hash.
    #[serde(with = "serde_b64")]
    pub certificate_hash: [u8; 32],
}

/// Why an entry was stored locally (Dispatch spec 8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum ParkReason {
    /// Its sender couldn't be checked within the bounded wait. It is tried again at every
    /// read, within the bounds Dispatch spec 8.2 sets: past them it is dropped
    /// ([`AppEvent::StoredEntryDropped`]).
    Unverifiable,
    /// Its protocol has not admitted this input. It is tried again by the next scheduled
    /// stored-input pass and shares the sender/key waiting bounds (Dispatch spec 8.2).
    AwaitingAdmission,
    /// Its shared record write hit a per-kind limit, the storage quota or the value size.
    Quota,
    /// Its effect's batch was refused for good (Dispatch spec 6.4): it is kept, not applied,
    /// and not tried again.
    Refused,
    /// Its effect has more operations than one batch takes with the cursor move (Dispatch
    /// wire 6.4): it is kept, not applied, and not tried again.
    TooManyOperations,
    /// Its effect is too large for the app to keep before it sends it, or to commit with
    /// its outcome: the kept effect over the store's value size
    /// ([`crate::store::MAX_VALUE_BYTES`]), or its local writes over what one commit takes
    /// ([`crate::store::MAX_BATCH_BYTES`]) (Dispatch spec 8.2). The same effect is refused
    /// again however often it is built: it is kept, not applied, and not tried again
    /// ([`AppEvent::EffectRefused`]).
    EffectTooLarge,
    /// Its receive step asked for more reads from the Dispatch than one entry gets
    /// ([`super::MAX_CLAIM_READS`]), or again for what it was given: it is kept, not
    /// applied, and not tried again.
    TooManyReads,
    /// Its effect carries an operation the app layer builds itself (`app.put`,
    /// `receive_key.put`, `key_bundle.put`, `cert.put`), which a protocol may not write: it
    /// is kept, not applied, and not tried again ([`AppEvent::EffectRefused`]).
    LifecycleOperation,
    /// Its receive step was retried for want of the store ([`super::Outcome::Retry`],
    /// [`super::StoreFailure::unavailable`]) for longer than the bounded wait: it is tried
    /// again at every read.
    StoreUnavailable,
    /// The store failed for its receive step in a way that retrying can't mend
    /// ([`super::StoreFailure::of_entry`]), such as a corrupt value: it is tried again at
    /// every read, in case the host repaired it.
    StoreRejected,
    /// The protocol needs data before it can apply the input. Retry from local storage
    /// within the protocol's own lifetime for this message (Dispatch spec 8.2).
    ProtocolDeferred,
    /// Its effect was kept unanswered longer than a resend's answer can tell whether it was
    /// applied (Dispatch spec 12.5 "Kept batches"): it is kept, and not tried again
    /// ([`AppEvent::EffectUncertain`]).
    Uncertain,
    /// It was stored as [`ParkReason::Uncertain`], and the host released it
    /// ([`super::App::release_parked`]): its processed pair is gone, and a later read tries
    /// it again as a fresh receive, with [`super::ReceivedMessage::released`] set. A run
    /// whose effect is uncertain again is stored as [`ParkReason::Uncertain`] again.
    Released,
    /// Its receive step needs a scope key of `data_epoch` that the app doesn't hold yet
    /// (Dispatch spec 3.5, 8.2): the step answered [`super::Outcome::AwaitKey`], or applied an
    /// effect with a write the context couldn't seal for want of the current data epoch's
    /// key, after the key bundle was fetched once. It is stored at once, with no bounded
    /// wait and no [`AppEvent::StoreFailing`]. It is tried again once the app holds every
    /// key of `data_epoch` its certificate is given and a key came since its step last ran,
    /// and not before, so an entry whose key never comes, or one its certificate is never
    /// given, costs a read no request and no step. It is bounded together with the entries
    /// stored as [`ParkReason::Unverifiable`] or [`ParkReason::AwaitingAdmission`], and dropped past the bounds
    /// ([`AppEvent::StoredEntryDropped`]).
    AwaitingKey {
        /// The data epoch whose key the step waits for.
        data_epoch: u64,
    },
}

impl ParkReason {
    /// Whether an entry stored for this reason is processed again by a later read: one
    /// whose sender couldn't be checked, whose write hit a quota, whose receive step the
    /// store kept from finishing, that waits for admission or a scope key (once the key is held), or that
    /// the protocol deferred or the host released. Other entries stay stored until the
    /// protocol or the host acts on them ([`super::App::forget_parked`]).
    pub fn tried_again(self) -> bool {
        matches!(
            self,
            Self::Unverifiable
                | Self::AwaitingAdmission
                | Self::Quota
                | Self::StoreUnavailable
                | Self::StoreRejected
                | Self::ProtocolDeferred
                | Self::Released
                | Self::AwaitingKey { .. }
        )
    }

    /// Whether entries stored for this reason count against the bounds of Dispatch spec 8.2
    /// (`unverified.rs`): sender standing, scope keys and protocol admission together.
    pub(crate) fn bounded(self) -> bool {
        self.waiting().is_some()
    }

    pub(crate) fn waiting(self) -> Option<WaitingReason> {
        match self {
            Self::Unverifiable => Some(WaitingReason::Sender),
            Self::AwaitingKey { data_epoch } => Some(WaitingReason::Key { data_epoch }),
            Self::AwaitingAdmission => Some(WaitingReason::Admission),
            _ => None,
        }
    }

    /// The data epoch an entry stored for this reason waits for, if it waits for a key.
    pub(crate) fn awaited_epoch(self) -> Option<u64> {
        match self {
            Self::AwaitingKey { data_epoch } => Some(data_epoch),
            _ => None,
        }
    }
}
