//! Reading the feed (Dispatch spec 8.2, 8.3, 11; Dispatch wire 5.1, 7.4.4, 7.5).
//!
//! Each read follows the feed from the cursor to its end, page by page, the first page a
//! long-poll when asked. Every page is checked against the chain view, and against the first
//! observations the app keeps of entries earlier pages showed, before anything on it is used:
//! a page that contradicts either is a rollback (Dispatch spec 10.1). Then, in order:
//!
//! - **Entries** are opened with the held receive key their kid names and checked with the
//!   core's recipient checks 1 to 9; the protocol does check 10 and returns the effect. A
//!   message with operations is applied by one batch that carries the cursor move, signed and
//!   kept before it is sent; the processed pair, the protocol's local writes and the cursor
//!   are committed with the answer. A message without operations, a dropped one and a
//!   duplicate only move the cursor, deferred.
//! - **Dedupe** is by (sender identity, `msg_id`) with the message hash, kept for 30 days
//!   plus the clock tolerance; the same pair with other bytes is shown as a conflict. The
//!   pairs processed in the current read count before they are committed, so the same pair
//!   twice on one page is applied once.
//! - **An entry whose sender can't be checked** is held: later items go on, the cursor stays
//!   before it, and the entries processed past it are remembered. A read makes no request to
//!   a sender's Homeserver: it judges by the copy held while that is under 10 minutes old,
//!   and otherwise notes the sender, for the host to have asked without the app (`peer.rs`).
//!   A copy that doesn't list an entry's certificate drops it only if its request began after
//!   the entry was first held; until then the entry is held too. After the bounded wait it
//!   is stored locally and passed. An entry whose write hits a quota is stored and passed
//!   too, and applied once there is room. So is an entry whose effect the Dispatch refuses for
//!   good, or that has more operations than one batch takes, which isn't tried again: a
//!   permanent refusal never stalls the feed. Pages are read from a position that moves on
//!   to each page's `scanned_through`, while the cursor stays before the held entry.
//! - **An entry whose receive step the protocol's store or the host kept from finishing**
//!   ([`Outcome::Retry`]) commits nothing of the step. While the store is unavailable it is
//!   held the same way, for the same bounded wait, and comes again at each read; from the
//!   [`RETRY_EVENT_READS`]th read in a row the app raises [`AppEvent::StoreFailing`]. After
//!   the wait, or at once when the store fails for that entry, it is stored and passed, and
//!   tried again at every read: never dropped.
//! - **An entry whose receive step waits for a scope key** the app doesn't hold yet
//!   ([`Outcome::AwaitKey`], or an effect with a write the context couldn't seal for want of
//!   the current data epoch's key) is stored and passed at once, after at most one fetch of
//!   the key bundle, which asks for a full bundle if a key is still missing. It is tried
//!   again once the app holds its epoch's keys, in the read whose fetch brought them, after
//!   any listing owed, or at a later read; until then it costs a read nothing. It is bounded
//!   with the entries whose sender couldn't be checked (Dispatch spec 3.5, 8.2).
//! - **An entry no held key opens** is passed; the protocol is asked to request a re-send,
//!   never for a time before the cursor's less the clock tolerance. So is an entry a departed
//!   own app left unread, accepted at or before a departure the app verified in its chain;
//!   and entries missed while lagging. A call the protocol answers with an error is kept with
//!   the item's pass and made again by later reads.
//! - **Chain items** must match their stubs. The app takes its own `identity.json`
//!   deliveries, its own receive key registrations, key bundle parts (fetched before the
//!   cursor passes them), renewed certificates, and the departures of other own apps.
//!
//! Before the feed, a read sends the batches kept from earlier calls again
//! ([`App::submit_batch`]), so a lost answer is settled by the next read too.
//!
//! A read keeps to per-call budgets: the kept batches it sends again, the pages of an owed
//! listing, the entries stored locally it tries again and the records and claims it reads
//! again. What a budget leaves goes at the next read, in the same order. The report says
//! when that is now for the kept batches and the listing ([`ReceiveReport::more`]); the
//! entries stored locally and the records and claims read again go on at the next read,
//! which a quiet feed brings within [`super::UPKEEP_READ_MS`]. A read stops between feed
//! pages at its page or time limit. When [`ReceiveReport::more`] is set, call receive again.
//! A host that waits for the feed between reads
//! does so with a handle that doesn't hold the app ([`App::feed_wait`]), paced with
//! [`super::WaitPace`].
//!
//! Cursor moves that apply nothing are deferred, for at most a few seconds while the app
//! runs, and go with the next batch or alone ([`App::flush_cursor`]).

mod custody;
mod owed;
mod schedule;
mod state;

pub(crate) use custody::DutyTarget;
use custody::{
    ApplyAction, EffectSendMode, EffectSubmitErrorAction, FeedCustody, OutcomeStep, SentFollowUp,
};
pub(crate) use owed::{Owed, OwedCall, owed_after, owed_calls_in, owed_place, stage_deny_gap};
use schedule::{
    AfterFeed, AfterPage, BeforeItem, FeedAt, FeedEnd, PageEnd, PageProgress, ReadListing,
};
use state::PageObservationError;
pub(crate) use state::{FIRST_STORED_ID, FeedRuntime, FeedState, RestoreFeedParts, WaitingSenders};

use super::list_settlement::{ListKey, ListPlacement};
use std::collections::{BTreeSet, HashMap};
use std::ops::ControlFlow;
use std::pin::pin;
use std::sync::Arc;

use futures_util::future::{Either, FutureExt, maybe_done, select};
use pubky_dispatch_core::chain::{
    ChainEnvelope, ItemType, ServiceTransition, SignedHead, Verifier,
};
use pubky_dispatch_core::envelope::parse_header;
use pubky_dispatch_core::message::{Message, MessagePlaintext};
use pubky_dispatch_core::ops::{OpKind, Position, SignedOp};
use pubky_dispatch_core::receive::{
    OpenedEntry, Received, Refusal as CheckRefusal, SenderIdentity, check_opened,
};
use pubky_dispatch_core::records::{CLOCK_TOLERANCE_MS, IdentityDoc};
use pubky_dispatch_core::recovery::UploadChanges;
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;

use super::batch::PendingBatch;
use super::chain::{ChainView, PageCheck};
use super::claims::ObligationDeadline;
use super::context::{ClaimFetch, ReceiveContext};
use super::duty_delivery::EventDelivery;
use super::error::{Alarm, Refusal};
use super::events::{AppEvent, DropReason, KeptRefusal, ParkReason};
use super::identity::{IdentityUpdate, OwnCopies};
use super::list_settlement::{after_list_observations, apply_list_change};
use super::order::{FeedEpoch, Handover};
use super::peer::{KeptPage, StoredTurn};
use super::protocol::{
    DenyListChange, Effect, EntryReceipt, FeedPosition, LocalWrite, MAX_CLAIM_READS,
    MAX_REGRESSION_REASON_BYTES, MAX_SEEN_MARK_BYTES, MAX_STEP_LOCAL_BYTES, MissedEntries, Need,
    Outcome, PARKED_RETRIES_PER_READ, ReceivedMessage, ResendNeeded, ResendReason,
};
use super::protocols::Rules;
use super::provider::{Looked, TakeOver};
use super::records::{Collection, LISTING_PAGES_PER_READ, ListedBefore, Listing, pending_name_key};
use super::renewal::Look;
use super::rotation::RegistrationStep;
use super::state::{
    Cursor, KeptEntry, PROTOCOL_PREFIX, ParkedRound, PendingEffect, Processed, Reader, Tx, encode,
    key,
};
use super::{App, AppError, HeldCursor, PROCESSED_RETENTION_MS, WaitingCalls};
use crate::client::Batch;
use crate::client::answers::{ChainItem, EntryItem, FeedItem, FeedPage, FeedQuery};
use crate::store::{MAX_BATCH_BYTES, MAX_VALUE_BYTES};

/// The most feed pages one read asks for ([`App::receive`]), those it looks through for a
/// renewed certificate included: a read that needs more stops between pages, says so
/// ([`ReceiveReport::more`]), and the next read goes on from where it got.
pub const FEED_PAGES_PER_READ: u32 = 4;

const FEED_AT: &str = "feed_at";
/// `dgap`: a gap in the deny list's history not told to every protocol yet, the position it
/// is complete through, and the protocols still owed it ([`App::note_deny_gap`]).
pub(crate) const DENY_GAP: &str = "dgap";

/// A deny list gap as `dgap` keeps it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct OwedGap {
    pub(crate) generation: u64,
    pub(crate) seq: u64,
    /// The protocols it is owed to, in registration order: all of them stay while one
    /// fails it, so each is told it again with the list the copy is taken from.
    pub(crate) to: Vec<String>,
}

/// What one read did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReceiveReport {
    pub(crate) coverage: Option<Arc<ReadCoverage>>,
    /// Everything that happened, in order.
    pub events: Vec<AppEvent>,
    /// The position processed to.
    pub cursor: Position,
    /// The read stopped before the end of the feed: a key another device made that this
    /// one lacks, the app's removal, a provider change, or a call the protocol must take
    /// first that it failed (an owed call or a deny list gap, [`super::AppEvent::OwedCallHeld`]
    /// after a few reads). A wait taken after it is [`super::Woken::ReadLater`] at once,
    /// until a read gets further.
    pub stopped: bool,
    /// The read stopped on one of its per-call budgets with more to do now, all of it
    /// left for the next read, nothing lost or reordered: kept batches beyond
    /// [`KEPT_RESENDS_PER_READ`](super::KEPT_RESENDS_PER_READ), an owed listing of the
    /// collections beyond [`LISTING_PAGES_PER_READ`] pages, a second `missed` item, whose
    /// listing the next read makes, feed pages beyond [`FEED_PAGES_PER_READ`], claims or
    /// records to read again beyond [`CLAIM_REREADS_PER_READ`](super::CLAIM_REREADS_PER_READ)
    /// or [`RECORD_REREADS_PER_READ`](super::RECORD_REREADS_PER_READ), the listing a provider
    /// loss owes once its steps are done (Dispatch spec 12.6 step 4), or any of these left
    /// once the time budget was spent ([`super::AppConfig::call_budget_ms`]). So does a read
    /// that asked for no new page ([`ReceiveReport::page_kept`]), one that found the renewed
    /// certificate its owed listing waited for, which the next read makes under it, and one that
    /// left anything because a call waited ([`App::receive_until_called`]). Entries stored
    /// locally that a read didn't retry otherwise don't set it: they are retried at the next
    /// read whenever it comes. The host reads again without waiting.
    ///
    /// While it is set, messages may still wait at the Dispatch that no read has shown yet. A
    /// protocol that mustn't act before it knows them all waits for a read that sets neither
    /// this nor `stopped`.
    pub more: bool,
    /// What the cursor the service holds said beside the furthest position the app
    /// committed or sent, the worst of the read's pages (Dispatch spec 8.3); `None` when the
    /// read read no page.
    pub held_cursor: Option<super::HeldCursor>,
    /// How many senders have an entry waiting for their `identity.json`, which the host has
    /// asked for with [`super::drive_peers`], or [`App::work_due`] and [`App::peer_step`]: to
    /// be asked, or being asked. Until then their entries are held ([`AppEvent::Held`]), and
    /// all others go on. Nothing of them is lost or dropped before the bounds of Dispatch
    /// spec 8.2, also when nobody asks.
    pub senders_awaited: usize,
    /// The read asked for no new page: it judged again the one the read before it got, once a
    /// sender's `identity.json` came, or went on with the rest of one that read stopped inside.
    /// It shows nothing the feed got since, and no newer service time. [`App::receive`] then
    /// says `more`. A call of [`App::receive_and_look_up`] that got the page itself isn't one,
    /// though its second read judged that page again.
    pub page_kept: bool,
}

impl ReceiveReport {
    /// The report of two reads made by one call, this one after `first`, whose events this one
    /// has already. All else is as this read left it, but for what is told of every page.
    pub(super) fn after(mut self, first: &Self) -> Self {
        self.held_cursor = match (first.held_cursor, self.held_cursor) {
            (Some(first), Some(second)) => Some(first.worse(second)),
            (first, second) => second.or(first),
        };
        // The page this read judged again is the one the first got, in the same call.
        self.page_kept &= first.page_kept;
        self
    }

    fn paused(cursor: Position, held_cursor: Option<HeldCursor>) -> Self {
        Self {
            cursor,
            stopped: true,
            held_cursor,
            ..Self::default()
        }
    }

    fn begins_again(cursor: Position) -> Self {
        Self {
            more: true,
            cursor,
            ..Self::default()
        }
    }

    fn not_current(cursor: Position, stop: Option<AppEvent>, events: &mut EventDelivery) -> Self {
        if let Some(stop) = stop {
            events.push_once(stop);
        }
        Self {
            cursor,
            stopped: true,
            ..Self::default()
        }
    }
}

/// The earliest acceptance time the app asks a re-send for: its cursor's less the clock
/// tolerance (Dispatch spec 8.2).
pub(super) fn resend_floor(cursor: &Cursor) -> u64 {
    cursor.time_ms.saturating_sub(CLOCK_TOLERANCE_MS)
}

/// The authenticated final page of one completed receive on this app instance.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ReadCoverage {
    pub(crate) identity: [u8; 32],
    pub(crate) cert: [u8; 32],
    pub(crate) through: Position,
    pub(crate) head: SignedHead,
}

/// How far an item lets the cursor go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// Processed: the cursor may pass it.
    Pass,
    /// Not processed now: the cursor stays before it; later items go on.
    Hold,
    /// Read no further.
    Stop,
}

/// How many times an effect is built for one entry in one read: once, and once more after a
/// `409 conflict`; then the entry waits for the next read.
const EFFECT_TRIES: usize = 2;

/// What became of the reads a receive step asked for.
enum Needs {
    /// Read: the step is called again.
    Read,
    /// A read failed for now: the entry waits for the next read of the feed.
    Wait,
    /// Nothing new, or past the bound: the entry is stored and passed.
    TooMany,
}

/// Side-effect metadata borrowed while staging and submitting an effect batch.
struct EffectWrites<'a> {
    records: &'a [([u8; 32], Collection)],
    deadlines: &'a [([u8; 32], ObligationDeadline)],
    forget: &'a [String],
}

/// What became of an effect's batch.
enum Sent {
    Applied,
    Conflict(serde_json::Value),
    StaleEpoch,
    Quota,
    /// Refused for good, with the error code: the entry is stored and passed.
    Refused(String),
    /// Too large for the app to keep before it sends it: nothing was kept or sent, and the
    /// entry is stored and passed.
    TooLarge,
    /// Sent again and refused before the service looked at its batch ID, past the window in
    /// which a resend tells: its entry is stored and passed as uncertain.
    Uncertain,
}

/// Whether a call that failed with `error` may pass later unchanged: a transport failure,
/// or an answer that asks to try again later (`503 unavailable`, `staged`, `429
/// rate_limited`, `quota_exceeded`, or an unknown code whose status says so; Dispatch spec
/// 6.4, Dispatch wire 7.6). A wait on such a failure holds the
/// read; any other failure is the read's error.
fn may_pass_unchanged(error: &AppError) -> bool {
    match error {
        _ if error.failed_on_the_way() => true,
        AppError::Dispatch(answer) => matches!(
            answer.retry(),
            Some(
                pubky_dispatch_core::http::Retry::Yes
                    | pubky_dispatch_core::http::Retry::AfterRetryAfter
                    | pubky_dispatch_core::http::Retry::WhenLimitFrees
            )
        ),
        _ => false,
    }
}

/// What checking a deny list operation came to ([`App::check_deny_op`]).
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum DenyCheck {
    /// The identity's own: applied and handed.
    Genuine,
    /// Not the identity's own, for this reason: refused, with an event.
    NotGenuine(&'static str),
    /// Its writer's certificate couldn't be looked up yet: owed, checked again later.
    NotYet,
    /// The directory answered without its writer, as for one revoked since: a gap.
    Unverifiable,
}

/// The selected local ID and whether bounded custody retained its payload.
struct Custody {
    id: u64,
    retained: bool,
}

/// An entry as the feed carries it, or as the app stored it.
struct Entry {
    receipt: EntryReceipt,
    /// The `seq` it was read at, in `generation`.
    seq: u64,
    generation: u64,
    /// Its local ID when it is stored locally ([`ParkedEntry`]).
    stored: Option<u64>,
    sender: [u8; 32],
    cert: SignedDoc,
    accepted_at_ms: u64,
}

impl Entry {
    fn to_received_message(
        &self,
        received: &Received,
        parked: bool,
        released: bool,
    ) -> ReceivedMessage {
        ReceivedMessage {
            receipt: self.receipt,
            seq: self.seq,
            generation: self.generation,
            sender: self.sender,
            accepted_at_ms: self.accepted_at_ms,
            message: received.message.clone(),
            plaintext: received.plaintext.clone(),
            cert: received.cert.clone(),
            standing: received.standing,
            parked,
            released,
            conflict: None,
        }
    }
}

/// One pass at a service, including the owed calls before its first page.
#[derive(Default)]
struct FeedAttempt {
    admission_declined: BTreeSet<u64>,
    /// Did the directory answer the first lookup of an unknown deny-list writer?
    deny_directory_answer: Option<bool>,
    held_cursor: Option<HeldCursor>,
}

impl FeedAttempt {
    /// A provider retry shares the admission limit, but the previous service's
    /// directory answer and cursor observations say nothing about this one.
    fn retry(self) -> Self {
        Self {
            admission_declined: self.admission_declined,
            ..Self::default()
        }
    }

    fn note_cursor(&mut self, verdict: HeldCursor) {
        self.held_cursor = Some(
            self.held_cursor
                .map_or(verdict, |earlier| earlier.worse(verdict)),
        );
    }
}

/// The read in progress: the writes since the last commit and where the cursor is held.
struct Read {
    tx: Tx,
    /// The cursor the service held for this app when it gave the page being handled.
    held_cursor: Option<u64>,
    admission_declined: BTreeSet<u64>,
    /// The lowest `seq` held in this read (held entries, or entries retried next read).
    blocked: Option<u64>,
    copies: OwnCopies,
    /// The (sender, `msg_id`) pairs processed in this read and not yet committed, with
    /// their message hashes (Dispatch spec 11).
    pairs: HashMap<([u8; 32], String), [u8; 32]>,
    /// A `missed` item owed a listing of the collections: no later item of the read is
    /// processed before it (Dispatch wire 7.4.4).
    list_first: bool,
    /// A deny list change of this page a protocol didn't take, or a deny list gap it
    /// noted: the page stops after its item, so nothing later is handed to any protocol
    /// before it (Dispatch spec 8.3).
    held_after: bool,
    /// The protocols that didn't take the item being handled: each stays right before it
    /// (`order` module).
    left: std::collections::BTreeSet<String>,
    /// The protocols that wait only for the listing the item just handled owes: each is
    /// still handed a `missed` item that follows it, which owes the same listing (Dispatch
    /// wire 7.4.4).
    run: std::collections::BTreeSet<String>,
    /// Whether this page settled or changed the restore's check of the held cursor.
    restore_checked: bool,
    /// This page reached the end of the feed with the restore's checks to finish (`rpage`),
    /// taken once the page's commit is done.
    restore_paged: bool,
    /// The pause a registration of this page sets, in the page's commit, taken once it is
    /// done (Dispatch spec 3.6).
    pause: Option<super::Pause>,
}

/// Per-protocol feed-order snapshot passed into [`Read::stage_owe_item_listing`].
struct ListingProtocolState {
    name: String,
    passed_item: bool,
    in_step: bool,
}

/// Outcome of checking whether the active page transaction has room for more writes.
enum RoomCommit {
    TooLarge,
    Fits,
    CommitFirst(Box<Tx>),
}

impl Read {
    fn new(tx: Tx, blocked: Option<u64>) -> Self {
        Self {
            tx,
            held_cursor: None,
            admission_declined: BTreeSet::new(),
            blocked,
            copies: OwnCopies::default(),
            pairs: HashMap::new(),
            list_first: false,
            held_after: false,
            left: std::collections::BTreeSet::new(),
            run: std::collections::BTreeSet::new(),
            restore_checked: false,
            restore_paged: false,
            pause: None,
        }
    }

    /// Swap out `self.tx` for a fresh empty transaction preserving reload and dirty-page tracking.
    fn take_tx(&mut self, ns: &str, reload: &Arc<std::sync::atomic::AtomicBool>) -> Tx {
        let mut next = Tx::new_with_reload(ns, Arc::clone(reload));
        if let Some(counter) = self.tx.page_tracker_counter() {
            next.attach_page_tracker(counter);
        }
        std::mem::replace(&mut self.tx, next)
    }

    /// Stage the current cursor and protocol order into `self.tx` (when it carries durable
    /// writes) and swap in a fresh empty page transaction (preserving reload and dirty-page
    /// tracking), returning `None` when `self.tx` has neither durable writes nor staged reports.
    fn checkpoint(
        &mut self,
        ns: &str,
        reload: &Arc<std::sync::atomic::AtomicBool>,
        cursor: &Cursor,
        order: &mut super::order::ProtocolOrder,
    ) -> Result<Option<Tx>, AppError> {
        if !self.tx.has_effects() {
            return Ok(None);
        }
        if !self.tx.is_empty() {
            self.tx.put(key::CURSOR, cursor)?;
            order.stage(&mut self.tx)?;
        }
        Ok(Some(self.take_tx(ns, reload)))
    }

    /// Check whether `bytes` plus reserve fit in `self.tx`, preparing a checkpoint transaction
    /// when existing writes must commit first.
    fn prepare_room(
        &mut self,
        bytes: u64,
        ns: &str,
        reload: &Arc<std::sync::atomic::AtomicBool>,
        cursor: &Cursor,
        order: &mut super::order::ProtocolOrder,
    ) -> Result<RoomCommit, AppError> {
        let needed = bytes.saturating_add(ENTRY_RESERVE_BYTES);
        if needed > MAX_BATCH_BYTES {
            return Ok(RoomCommit::TooLarge);
        }
        if self.tx.size().saturating_add(needed) > MAX_BATCH_BYTES && !self.tx.is_empty() {
            return match self.checkpoint(ns, reload, cursor, order)? {
                Some(tx) => Ok(RoomCommit::CommitFirst(Box::new(tx))),
                None => Ok(RoomCommit::Fits),
            };
        }
        Ok(RoomCommit::Fits)
    }

    /// Stage `list_due` for a feed item or held-cursor gap that owes a collection listing,
    /// updating `self.run`, `self.left`, and `self.list_first` without `&App` (Dispatch wire
    /// 7.4.4, Dispatch spec 8.3).
    async fn stage_owe_item_listing(
        &mut self,
        reader: &Reader,
        at: (u64, u64),
        upload: Option<FeedPosition>,
        combine_upload: impl FnOnce(FeedPosition, FeedPosition) -> Result<FeedPosition, AppError>,
        protocols: impl IntoIterator<Item = ListingProtocolState>,
    ) -> Result<(), AppError> {
        let mut due = super::records::list_due_in(reader, &self.tx).await?;
        if let Some(upload) = upload {
            due.upload = Some(match due.upload {
                Some(held) => combine_upload(upload, held)?,
                None => upload,
            });
        }
        let failed = self.left.clone();
        let mut owed_now = false;
        for protocol in protocols {
            let name = protocol.name;
            if protocol.passed_item {
                if upload.is_some() {
                    if due.at(&name).is_none() {
                        due.to.push((name, None));
                    }
                    owed_now = true;
                }
                continue;
            }
            owed_now = true;
            let in_step = protocol.in_step;
            match due.at(&name) {
                Some(None) => {}
                Some(Some(_)) if !in_step => {}
                Some(Some(_)) | None => {
                    due.to.retain(|(named, _)| *named != name);
                    due.to.push((name.clone(), Some(at)));
                }
            }
            if in_step {
                if failed.contains(&name) {
                    self.run.remove(&name);
                } else {
                    self.run.insert(name.clone());
                }
                self.left.insert(name);
            }
        }
        if owed_now {
            super::records::put_list_due(&mut self.tx, &due)?;
            self.list_first = true;
        }
        Ok(())
    }
}

/// Output carried from preflight and maintenance into the subsequent steps of a read pass.
struct PreflightState {
    kept_left: bool,
    published: bool,
    listing: Listing,
    listing_pages: u32,
    attempted_put_backs: BTreeSet<super::deletion::Id>,
}

/// The least time, device clock, between two reads of one identity's `identity.json` that
/// a failed check makes: of a sender's, a failed check 7 against a fresh copy (Dispatch wire
/// 5.1 check 7), of a recipient's, an answer of its Dispatch that doesn't verify with the
/// key the held copy names (Dispatch spec 4.3), and of the own, a newer version of it that a
/// counterparty's Dispatch names and the last read didn't find. Within it, an entry that came after the
/// sender's document was asked for and fails the check is held, not dropped, and the first
/// read of the feed after it has the document asked for again; a message to the recipient
/// stays queued.
pub const SENDER_REREAD_MS: u64 = 60_000;

/// One read's retry order, fixed before asking for any sender documents.
/// Only ordinary retries advance the saved round (Dispatch spec 8.2).
struct ParkedRetries {
    waiting: Vec<u64>,
    first: Vec<u64>,
    regular: Vec<(u64, u64)>,
}

impl ParkedRetries {
    fn new(mut due: Vec<(u64, u64)>, turn: impl Fn(u64) -> StoredTurn) -> Self {
        let mut waiting = Vec::new();
        let mut first = Vec::new();
        due.retain(|&(id, _)| {
            match turn(id) {
                StoredTurn::Round | StoredTurn::Again => return true,
                StoredTurn::First if first.len() < PARKED_RETRIES_PER_READ => first.push(id),
                StoredTurn::First => {}
                StoredTurn::Waits => waiting.push(id),
            }
            false
        });
        Self {
            waiting,
            first,
            regular: due,
        }
    }

    /// A shorter budget takes the same prefix. Recompute its position from the
    /// original round, even if a retry has since removed or replaced an entry.
    fn turn(&self, before: ParkedRound, limit: usize) -> (Vec<u64>, ParkedRound) {
        if self.regular.is_empty() || self.first.len() >= limit {
            return (self.first.iter().copied().take(limit).collect(), before);
        }
        let (ordinary, after) = before.turn(&self.regular, limit - self.first.len());
        if self.first.is_empty() {
            return (ordinary, after);
        }
        let ids = self.first.iter().copied().chain(ordinary).collect();
        (ids, after)
    }
}

impl App {
    /// Read the feed to its end and process it (Dispatch spec 8.2, 8.3), then delete the
    /// retired receive keys the cursor passed, rotate if due, and send a deferred cursor
    /// move that is due. `wait` long-polls the first page, at most 25 seconds, and holds
    /// the app meanwhile: a host that goes on calling it waits with [`App::feed_wait`]
    /// instead and reads with no wait. Before the feed, the batches kept from earlier calls
    /// are sent again, at most [`KEPT_RESENDS_PER_READ`](super::KEPT_RESENDS_PER_READ);
    /// one that still can't be sent stays kept and is reported in this read's report
    /// ([`AppEvent::KeptBatchesWaiting`]), and the read goes on. A read that stops on a
    /// budget says so ([`ReceiveReport::more`]).
    ///
    /// Dropping the future leaves earlier commits in place. The next
    /// state-changing call reloads the store before using the cursor.
    ///
    /// **Worst case.** A read reads at most [`FEED_PAGES_PER_READ`] pages, and stops between
    /// two items, never inside a batch's items; the next read goes on from where it got
    /// (`feed_at`). The time budget ([`super::AppConfig::call_budget_ms`], 20 s by default)
    /// bounds the steps that loop: the kept batches, the listing, the stored entries, the
    /// deletions and the records to put back, the feed and the rereads. Once it is spent each
    /// of them starts no further unit after its first, a kept batch, a listing page, a stored
    /// entry, a deletion, a record, a page or a reread, which it makes whatever the time with
    /// the requests that unit needs (a kept batch's time sample, its send again after
    /// `409 stale_generation`, and its attempts' checks, the claim reads and, for a proof of
    /// another state, the `failed` write; a stored entry's own requests, as a feed item's), so
    /// no step waits for ever behind a slow one. It doesn't bound the whole read:
    /// - an item processed after it still makes its own requests, such as its effect's batch;
    /// - the read's other steps take no budget and make their requests whatever the time,
    ///   among them the admission lists' refresh, the kept effect, the owed record
    ///   delivery, the owed calls, the scope keys and key bundle parts, the records'
    ///   reopening, the entries' writers, the own record's publication, the receive key
    ///   rotation and the cursor move;
    /// - a move or provider change met during the read is followed, which the budget doesn't
    ///   bound either, and the read then goes on once more under the same budget.
    ///
    /// So a read ends after its budget, the first unit of each looping step and the
    /// requests of the item it stopped on and of those other steps, each request within its
    /// timeout. Once the budget is spent, the rest of a page already downloaded is kept in
    /// memory, past the items processed, and the next read goes on with it if nothing else
    /// changed (Dispatch wire 7.4.4), else downloads it again. Either way the feed counts as read
    /// to its end only by a page the service gives after that.
    ///
    /// **Senders.** A read asks the own Dispatch and the own Homeserver only, never another
    /// person's server. An entry whose sender the app holds no fresh `identity.json` of is
    /// held, and later entries go on. The host then has the sender asked while the app is free
    /// ([`ReceiveReport::senders_awaited`]), the wait for the feed ends once the answer is
    /// taken ([`super::Woken::Ready`]), and the next read judges the entry. For a host that
    /// asks nobody it stays held, and after the bounded wait stored locally: such a host calls
    /// [`App::receive_and_look_up`] instead.
    ///
    /// **Order.** The kept batches go before the feed, oldest first, and no later write
    /// through [`App::submit_batch`], [`App::write_claim`], the record writes or the
    /// admission writes overtakes them. The read's own writes aren't kept
    /// batches: the effects of the messages it processes, its cursor moves and a rotation
    /// go as the read makes them, also when it left kept batches unsent, on its budget or
    /// because their resend failed. So a read's own write may reach the Dispatch before a
    /// host's write kept from an earlier call.
    ///
    /// **A service that doesn't answer.** While calls to the own service get no answer, a read
    /// has the Homeserver asked for the own `identity.json` at the same time, at most every
    /// [`super::DOC_CACHE_MS`], whether it answers or not. If the read fails and that document
    /// names a later generation, the app follows it and the read goes on there: the account
    /// started again elsewhere (Dispatch spec 12.6).
    ///
    /// # Errors
    ///
    /// [`Refusal::Stopped`], [`Refusal::Left`] or [`Refusal::Paused`] for a stopped, departed
    /// or paused app (the read that pauses it returns a report, stopped); an alarm the read
    /// raised; [`AppError::NotAnsweringAsAccount`] while the account may be erased
    /// (Dispatch spec 12.7); a kept batch whose record doesn't read
    /// ([`crate::error::StoreError::Corrupt`]), at every read until the store is repaired or
    /// restored; a failed call or commit, after which nothing past the last commit counts
    /// and the next read resumes from the store.
    pub async fn receive(&mut self, wait: Option<u32>) -> Result<ReceiveReport, AppError> {
        let mut report = self.read_feed(wait, None).await?;
        report.more |= report.page_kept;
        Ok(report)
    }

    /// [`App::receive`], which may leave `more` unset for a page kept
    /// ([`ReceiveReport::page_kept`]). It ends early while one of `calls` waits
    /// ([`App::receive_until_called`]).
    pub(super) async fn read_feed(
        &mut self,
        wait: Option<u32>,
        calls: Option<&WaitingCalls>,
    ) -> Result<ReceiveReport, AppError> {
        let mut report = self.read_into_queue(wait, calls).await?;
        report.events = self.take_events();
        Ok(report)
    }

    /// Leave events queued until the host can receive the whole report.
    pub(super) async fn read_into_queue(
        &mut self,
        wait: Option<u32>,
        calls: Option<&WaitingCalls>,
    ) -> Result<ReceiveReport, AppError> {
        Box::pin(async move {
            // Both attempts share the limit. Dropping the read ends it too.
            struct Reading<'a>(&'a mut App);
            impl Drop for Reading<'_> {
                fn drop(&mut self) {
                    self.0.feed.end_read();
                }
            }

            let last_read = self.feed.take_last_collection_read();
            self.ready_local().await?;
            let guard = self.guard_step();
            self.peer_requests.read_begins(last_read);
            let paused = self.state.pause.is_some();
            // Local age selection runs even when an alarm forbids intake or callbacks.
            self.bound_unverified().await?;
            let mut budget = self.begin_budget();
            budget.calls = calls.cloned();
            let mut attempt = FeedAttempt::default();
            self.feed.begin_read();
            let reading = Reading(self);
            let app = &mut *reading.0;
            let (result, looked) = app.receive_and_look(wait, &budget, &mut attempt).await;
            // A move, a provider change, a revocation or an erasure met during the read is
            // followed (`provider.rs`), and the read goes on once at the service followed.
            let result = match app.take_over(result, looked).await {
                TakeOver::Done(result) => result,
                TakeOver::ReadAgain => {
                    attempt = attempt.retry();
                    app.receive_once(None, &budget, &mut attempt).await
                }
            };
            drop(reading);
            let result = guard.finish(result);
            self.forget_unawaited();
            let mut report = match result {
                // A write of this read found the app left behind: the read stopped there,
                // and the report and the memory show what the store holds.
                Err(error)
                    if !paused && matches!(error.unkept(), AppError::Refused(Refusal::Paused)) =>
                {
                    self.ready_local().await?;
                    ReceiveReport::paused(self.cursor(), attempt.held_cursor.take())
                }
                result => result?,
            };
            if let Some(notice) = self.state.feed.awaiting_keys_notice() {
                self.events.push(notice);
            }
            // A read that stopped stops at the same place until something no wait on the
            // feed shows changes ([`super::Woken::ReadLater`]).
            self.feed.finish_read(self.now(), report.stopped);
            let cursor = self.state.cursor;
            let told: Vec<_> = self
                .protocols
                .iter()
                .map(|registered| {
                    let (generation, seq) =
                        self.order.positions().at(Some(&registered.name), &cursor);
                    FeedPosition { generation, seq }
                })
                .collect();
            let state = &self.state;
            self.history_index
                .forget_told_absences(&told, |a, b| state.received_order(a, b));
            report.senders_awaited = self.senders_awaited();
            Ok(report)
        })
        .await
    }

    /// [`App::receive_once`], and beside it, when due ([`App::own_look_due`]), a look for the
    /// own `identity.json` at the Homeserver. What that came to is returned only if the read
    /// failed without the service's answer. The two go at the same time, so a device without
    /// network waits for one time-out, not for two. A call that waits ends a look still under way.
    /// So does a read the app ended itself ([`App::reads_give_way_to`]): what the look had found by
    /// then counts. One without an answer yet counts as tried, as any other does.
    async fn receive_and_look(
        &mut self,
        wait: Option<u32>,
        budget: &super::CallBudget,
        attempt: &mut FeedAttempt,
    ) -> (Result<ReceiveReport, AppError>, Option<Looked>) {
        if !self.own_look_due() {
            let result = self.receive_once(wait, budget, attempt).await;
            return (result, None);
        }
        let mut look = Box::pin(maybe_done(self.read_own_doc()));
        let read = Box::pin(self.receive_once(wait, budget, attempt));
        let result = match select(read, look.as_mut()).await {
            Either::Left((result, _)) => result,
            Either::Right(((), read)) => read.await,
        };
        let unanswered = |error: &AppError| {
            matches!(
                error.unkept(),
                AppError::Transport(_) | AppError::Dispatch(_)
            )
        };
        if !(self.state.health.unanswered() && result.as_ref().is_err_and(unanswered)) {
            return (result, None);
        }
        if result.as_ref().is_err_and(AppError::gave_way) {
            if look.as_mut().now_or_never().is_none() {
                return (result, None);
            }
        } else {
            match &budget.calls {
                Some(calls) => {
                    select(look.as_mut(), pin!(calls.called())).await;
                }
                None => look.as_mut().await,
            }
        }
        let looked = match look.as_mut().take_output() {
            Some(Ok(Some(doc))) => Looked::Found(Box::new(doc)),
            Some(Ok(None)) => Looked::Nothing,
            Some(Err(_)) | None => Looked::NoAnswer,
        };
        (result, Some(looked))
    }

    /// A failed read discards wait observations made on that pass. The next read asks
    /// the protocol and checks the pending batches again.
    async fn receive_once(
        &mut self,
        wait: Option<u32>,
        budget: &super::CallBudget,
        attempt: &mut FeedAttempt,
    ) -> Result<ReceiveReport, AppError> {
        let raised = self.events.pending().len();
        let result = self.receive_inner(wait, budget, attempt).await;
        if result.is_err() {
            self.events.read_failed(raised);
        }
        result
    }

    /// Narrow duty-staging target carrying only protocol registry and duty metadata.
    pub(super) fn duty_target(&self) -> DutyTarget<'_> {
        DutyTarget::new(
            &self.protocols,
            self.state.commit.next_duty,
            self.state.commit.duty_epoch,
        )
    }

    /// Scoped disjoint-borrow feed custody owner (compile-time isolated from client, store,
    /// outbox, holds, keys, certificates, cursor, chain, provider, and histories).
    fn feed_custody(&mut self) -> FeedCustody<'_> {
        let keys_held = self.keys_held();
        let state = &mut *self.state;
        FeedCustody {
            feed: &mut state.feed,
            events: &mut self.events,
            duty: DutyTarget::new(
                &self.protocols,
                state.commit.next_duty,
                state.commit.duty_epoch,
            ),
            clock: self.env.clock.as_ref(),
            ns: self.session.ns(),
            keys_held,
            park_after_ms: self.config.park_after_ms,
        }
    }

    /// Disjoint split borrow for effect settlement / uncertain-effect commits needing mutable
    /// `cursor` and `chain` alongside [`FeedCustody`].
    fn feed_custody_for_effect(
        &mut self,
    ) -> (FeedCustody<'_>, &mut Cursor, Option<&mut ChainView>, u64) {
        let put_back_limit = self.state.holds.min_cursor_floor(self.state.cursor, None);
        let keys_held = self.keys_held();
        let state = &mut *self.state;
        let custody = FeedCustody {
            feed: &mut state.feed,
            events: &mut self.events,
            duty: DutyTarget::new(
                &self.protocols,
                state.commit.next_duty,
                state.commit.duty_epoch,
            ),
            clock: self.env.clock.as_ref(),
            ns: self.session.ns(),
            keys_held,
            park_after_ms: self.config.park_after_ms,
        };
        (
            custody,
            &mut state.cursor,
            state.chain.as_mut(),
            put_back_limit,
        )
    }

    /// Stage `list_due` for a feed item or held-cursor gap at `seq`.
    async fn owe_item_listing(
        &self,
        seq: u64,
        check_passed: bool,
        upload: Option<FeedPosition>,
        read: &mut Read,
    ) -> Result<(), AppError> {
        let at = (self.state.cursor.generation, seq);
        let at_order = check_passed.then(|| self.feed_order(at.0, at.1));
        let states: Vec<ListingProtocolState> = self
            .protocols
            .names()
            .into_iter()
            .map(|name| {
                let passed_item = at_order.is_some_and(|target| {
                    let (told_gen, told) = self.told(&name);
                    self.feed_order(told_gen, told) >= target
                });
                ListingProtocolState {
                    passed_item,
                    in_step: self.may_tell(&name) || read.run.contains(&name),
                    name,
                }
            })
            .collect();
        let reader = self.reader();
        let doc_gen = self.state.own_doc.generation();
        let recovery_from = self.state.own_doc.body().recovery_from;
        read.stage_owe_item_listing(
            &reader,
            at,
            upload,
            |a, b| super::uploaded::latest_upload(doc_gen, recovery_from, a, b),
            states,
        )
        .await
    }

    fn receive_inner<'a>(
        &'a mut self,
        wait: Option<u32>,
        budget: &'a super::CallBudget,
        attempt: &'a mut FeedAttempt,
    ) -> crate::transport::BoxFuture<'a, Result<ReceiveReport, AppError>> {
        // A read's large steps are boxed one by one, so that no poll frame holds the state
        // of the step under it. In a debug build, the paths
        // `test_receive_runs_on_a_one_mebibyte_stack` runs fit in a 1 MiB thread.
        Box::pin(async move {
            let mut preflight = match Box::pin(self.preflight_and_maintenance(budget)).await? {
                ControlFlow::Continue(preflight) => preflight,
                ControlFlow::Break(report) => return Ok(report),
            };
            let (end, page_kept, due_at_start) = match Box::pin(self.pre_walk_obligations(
                preflight.listing,
                preflight.listing_pages,
                wait,
                budget,
                attempt,
            ))
            .await?
            {
                ControlFlow::Break(end) => (end, false, Vec::new()),
                ControlFlow::Continue((listing_turn, progress, wait, due_at_start)) => {
                    let (end, page_kept) = Box::pin(self.walk_feed_pages(
                        listing_turn,
                        progress,
                        wait,
                        budget,
                        attempt,
                    ))
                    .await?;
                    (end, page_kept, due_at_start)
                }
            };
            let mut report = match Box::pin(self.post_walk_upkeep(
                &end,
                page_kept,
                &mut preflight,
                &due_at_start,
                budget,
                attempt,
            ))
            .await?
            {
                ControlFlow::Continue(report) => report,
                ControlFlow::Break(report) => return Ok(report),
            };
            report.cursor = self.cursor();
            report.held_cursor = attempt.held_cursor.take();
            let allow_loss_list_step = self.feed.finalize_read(
                &end,
                (&self.state.meta, self.state.cert.hash()),
                self.state.holds.has_pending() || self.state.feed.has_follow_up_work(),
                &mut report,
            );
            // Not while the read stops only to be taken again, with more of the feed to read: an
            // unread page may hold a removal the upload must leave out. A read a protocol holds,
            // at a deny gap or a key wait, still runs it, since only the protocol's answer ends
            // that (Dispatch spec 12.6 step 3).
            if allow_loss_list_step && self.list_step_after_read().await? && !report.stopped {
                // The listing is owed again, so this read covers no collection.
                report.more = true;
                report.coverage = None;
                self.feed.clear_last_collection_read();
            }
            // Also for what a spent time budget leaves unsaid, such as the entries stored locally:
            // the host reads on once the calls that waited are done.
            report.more |= budget.gave_way();
            Ok(report)
        })
    }

    /// Start the pass, follow provider changes/join/renewals, flush pending work,
    /// settle protocol order, run the initial collection listing, and retry deletions/put-backs.
    async fn preflight_and_maintenance(
        &mut self,
        budget: &super::CallBudget,
    ) -> Result<ControlFlow<ReceiveReport, PreflightState>, AppError> {
        // Start this pass: bump the read count, clear short-read state and reset the next
        // wait to the cursor until this pass establishes one ([`App::feed_wait`]).
        self.feed.begin_pass();
        self.refuse_to_follow()?;
        // Retained obligations constrain every callback and shared view used below.
        // Refuse a corrupt owner set before any upkeep can change those views.
        owed::owed_calls_in(&self.reader(), &self.protocols).await?;
        // A provider loss's list step waits for this read's feed: a removal the feed shows is
        // left out of the upload before it goes (Dispatch spec 12.6 step 3).
        if let Some(report) = self.follow_provider_change().await? {
            return Ok(ControlFlow::Break(report));
        }
        // Only now, at the generation followed: a later one ends the registration kept at
        // join, which its own service may never answer (Dispatch spec 12.5 step 4), and a
        // stopped app sends its service nothing (Dispatch spec 10.1).
        self.finish_join().await?;
        if let Some(stop) = self.not_current_here() {
            self.events.push_once(stop);
            return Ok(ControlFlow::Break(self.stopped_report()));
        }
        // After a restore the first read reads the record the Dispatch holds, with the
        // restore's key check, and each read reads it again while it was left unread
        // (`App::settle_base`). After a load, a read resolves the base the next record
        // builds on only when it has work on that record (`App::own_record_work_due`):
        // otherwise its feed takes other devices' records in order, and the first
        // operation on the record reads it (`App::read_base_after_load`).
        if self.read_base_before_feed() {
            // An entry that doesn't verify is read again at this read's end
            // (`App::go_on_from_held_record`).
            if let super::renewal::Listed::NotCurrentHere = self.take_listed_cert().await? {
                // A newer own document the directory brought: the next read follows it.
                let stop = self.not_current_here();
                return Ok(ControlFlow::Break(ReceiveReport::not_current(
                    self.cursor(),
                    stop,
                    &mut self.events,
                )));
            }
            // That was this read's look for a listed renewal: none again just after.
            if super::renewal::other_listed_cert(
                &self.state.own_doc,
                &self.state.meta.app_id,
                &self.state.cert,
            )
            .is_some()
            {
                self.renewal_looked_ms = Some(self.now());
            }
        }
        // The look for the certificate that key needs has more of the feed to go through.
        if !self.register_restore_key(budget).await? {
            return Ok(ControlFlow::Break(ReceiveReport::begins_again(
                self.cursor(),
            )));
        }
        // A renewed certificate is taken before the kept effect goes again: the effect may
        // wait on it, refused for the expired one (`403 cert_expired`). So is one another
        // device took, which the feed showed only as a stub.
        self.adopt_renewal(None).await?;
        if matches!(
            self.take_renewal_listed_elsewhere().await?,
            Some(super::renewal::Listed::NotCurrentHere)
        ) {
            let stop = self.not_current_here();
            return Ok(ControlFlow::Break(ReceiveReport::not_current(
                self.cursor(),
                stop,
                &mut self.events,
            )));
        }
        // A copy of the lists not known to be complete owes the protocol a deny list gap,
        // which this read tells after the owed calls and before any entry, the ones stored
        // locally included, is handed over, the copy taken from the same answer.
        {
            let highest = self.highest_service_time();
            let state = &mut *self.state;
            let epoch = state.feed_epoch();
            let mut writer = self
                .session
                .writer(state.commit.meta(epoch), &mut self.events, None);
            super::admission::refresh_lists_if_owed(
                &state.cert,
                state.cursor,
                &self.protocols,
                highest,
                &mut writer,
            )
            .await?;
        }
        self.resume_pending_effect().await?;
        // The batches kept from earlier calls go before the feed, and before anything the
        // read writes itself, so a lost answer is settled by this read (Dispatch wire 6.4
        // step 5).
        let (waiting, kept_left) = self.resume_batches_before_feed(Some(budget)).await?;
        if let Some(waiting) = waiting {
            self.events.push(waiting);
        }
        self.note_waited().await?;
        // The record's delivery goes before the feed. A record the Dispatch accepts here is
        // published here too: accepting the `app.put` shows the app current, as the feed
        // would (Dispatch spec 4.2, `own_record.rs`). That is the read's one publication: a
        // write that failed here isn't tried again after the feed.
        let published = self.deliver_pending_record().await?;
        if published {
            self.publish_owed(false, true).await?;
        }
        if self.ensure_scope_keys().await? {
            self.reopen_if_due().await?;
        }
        {
            let cutoff = self.now().saturating_sub(PROCESSED_RETENTION_MS);
            let mut tx = self.tx()?;
            custody::stage_prune_processed(&self.reader(), cutoff, &mut tx).await?;
            if self.has_commit_work(&tx) {
                self.commit(tx).await?;
            }
        }
        {
            let (feed, protocols, mut writer) = self.feed_commit_writer();
            super::parked::retell_restored(feed, protocols, &mut writer).await?;
        }
        // The bounds on entries stored unverified go before any is tried again (Dispatch
        // spec 8.2).
        self.bound_unverified().await?;
        // Each protocol's position, by what is kept for it (`order` module): right before
        // the first call or listing kept for it, at the cursor or further otherwise.
        self.order.end_walk();
        let kept = self.kept_things().await?;
        self.order.settle_told(
            self.state.feed_epoch(),
            self.state.cursor,
            &self.protocols,
            &kept,
        );
        let (listing, listing_pages) = match self.list_before_feed(budget).await? {
            ControlFlow::Continue(listed) => listed,
            ControlFlow::Break(report) => return Ok(ControlFlow::Break(report)),
        };
        self.note_listing_due().await?;
        // The reopening a key taken owes, a failure's from before included, before anything
        // is handed over that may read the records it opens; only an alarm it raises fails
        // the read.
        self.reopen_if_due().await?;
        self.retry_deletions(budget).await?;
        let mut attempted_put_backs = BTreeSet::new();
        if self
            .state
            .restore_cursor
            .is_none_or(|check| check.verdict.is_some())
            && !self.state.device.multi_device
        {
            self.retry_put_backs(&mut attempted_put_backs, budget)
                .await?;
        }
        Ok(ControlFlow::Continue(PreflightState {
            kept_left,
            published,
            listing,
            listing_pages,
            attempted_put_backs,
        }))
    }

    /// Gate on the initial listing, retry owed calls and deny-list gaps, retry due
    /// locally stored entries, and initialize [`PageProgress`] and [`ReadListing`] for the walk.
    async fn pre_walk_obligations(
        &mut self,
        listing: Listing,
        pages: u32,
        wait: Option<u32>,
        budget: &super::CallBudget,
        attempt: &mut FeedAttempt,
    ) -> Result<ControlFlow<FeedEnd, (ReadListing, PageProgress, Option<u32>, Vec<u64>)>, AppError>
    {
        let (start, tell_key_wait) = ReadListing::start(listing, pages);
        if start.is_break() {
            self.feed.reset_owed_held();
        }
        if tell_key_wait {
            // Keep the full-bundle request live while a listing waits for a key,
            // even if another protocol can proceed (Dispatch spec 3.5).
            self.ask_again_while_a_listing_waits().await?;
            self.events.push(AppEvent::ListingWaitsForKey);
        }
        let listing_turn = match start {
            ControlFlow::Break(end) => return Ok(ControlFlow::Break(end)),
            ControlFlow::Continue(turn) => turn,
        };
        // A failed protocol holds just its own calls. A deny change or gap
        // can hold the whole feed (Dispatch spec 8.3).
        let retry = self.retry_owed(&mut attempt.deny_directory_answer).await?;
        let owed_held = retry.blocks_feed || self.tell_deny_gap_if_owed().await?;
        if let Some(event) = self.feed.record_owed_outcome(owed_held, retry.failed_any) {
            self.events.push(event);
        }
        if owed_held {
            return Ok(ControlFlow::Break(FeedEnd::Stopped));
        }
        // The entries due before the retries begin. A fetch later in the read
        // can bring keys for other entries, tried again at its end.
        // None while a reopening is owed: the retries here skip them then.
        let due_at_start = if !self.reader().exists(super::records::REOPEN_DUE).await? {
            let gaps = self.key_gaps();
            let keys_held = self.keys_held();
            self.state
                .feed
                .awaiting_due(|epoch| gaps.covers(epoch), keys_held)
        } else {
            Vec::new()
        };
        let resumed: Option<FeedAt> = self.reader().get(FEED_AT).await?;
        if resumed.is_none() {
            self.peer_requests.walk_begins();
        }
        self.retry_parked(Some(budget), &mut attempt.admission_declined)
            .await?;
        let wait = wait.map(|seconds| {
            super::wait::long_poll_seconds(
                self.state.cursor.deferred_since_ms,
                self.config.defer_ms(),
                self.now(),
                seconds,
            )
            .0
        });
        let blocked = self
            .state
            .holds
            .min_cursor_floor(self.state.cursor, None)
            .checked_add(1);
        let from = PageProgress::initial_from(
            self.cursor(),
            blocked,
            self.state.feed.all_held_seen(),
            self.order
                .furthest_told(self.state.feed_epoch(), self.state.cursor, &self.protocols),
        );
        let mut progress = PageProgress::resume(from, blocked, resumed, retry.ahead);
        // Only a protocol that can move brings the walk back (Dispatch spec 8.3).
        let kept = self.kept_things().await?;
        let start = self.order.begin_walk(
            self.state.feed_epoch(),
            self.state.cursor,
            &self.protocols,
            progress.after,
            &kept,
        );
        progress.rewind(start);
        Ok(ControlFlow::Continue((
            listing_turn,
            progress,
            wait,
            due_at_start,
        )))
    }

    /// Walk feed pages until reaching the end, stopping, or exhausting the budget.
    async fn walk_feed_pages(
        &mut self,
        mut listing_turn: ReadListing,
        mut progress: PageProgress,
        mut wait: Option<u32>,
        budget: &super::CallBudget,
        attempt: &mut FeedAttempt,
    ) -> Result<(FeedEnd, bool), AppError> {
        let mut walked = false;
        let mut page_kept = false;
        loop {
            // Past the read's pages or its time, the next read goes on from here.
            if !self.may_read_page(budget) {
                let mut tx = self.tx()?;
                progress.stage_feed_at(self.state.cursor.generation, &mut self.order, &mut tx)?;
                self.commit(tx).await?;
                return Ok((FeedEnd::More, page_kept));
            }
            let after = progress.after;
            let first = !walked && after == self.state.cursor.seq;
            let kept = if !walked {
                self.take_page(after).await?
            } else {
                None
            };
            walked = true;
            let generation = self.state.cursor.generation;
            let (page, source, mut checked) = match kept {
                Some(KeptPage {
                    page, source, rest, ..
                }) => {
                    page_kept = true;
                    wait = None;
                    (page, source, rest)
                }
                None => {
                    page_kept = false;
                    let mut source = self.page_source();
                    let query = FeedQuery {
                        after: Some(Position {
                            generation,
                            seq: after,
                        }),
                        limit: Some(self.config.page()),
                        wait: wait.take(),
                    };
                    let result = self.client.feed(query).await;
                    let page = self.take(result).await?;
                    source.time = self.time_fresh_at.clone();
                    if let Some(reads) = &self.client.own_reads {
                        reads.read_through(page.scanned_through, &page.head);
                    }
                    (page, source, None)
                }
            };
            let scanned = Position {
                generation,
                seq: page.scanned_through,
            };
            let listed = listing_turn.take_for_page();
            let ended = self
                .process_page(&page, &mut checked, listed, &mut progress, budget, attempt)
                .await?;
            let cut = matches!(ended, Some(PageEnd::Budget(_)));
            let fresh_head = (!page_kept).then_some(page.head);
            let (end, keep_rest, keep_page) =
                match progress.after_page(ended, scanned, self.state.cursor.seq, fresh_head) {
                    AfterPage::Next => continue,
                    // List only after the page commits (Dispatch wire 7.4.4).
                    AfterPage::List { before_any_item } => {
                        let listed = self
                            .list_at_gap(&mut listing_turn, budget, before_any_item)
                            .await?;
                        match FeedEnd::at_gap(listed, || self.any_in_step()) {
                            ControlFlow::Continue(()) => continue,
                            ControlFlow::Break(end) => (end, false, false),
                        }
                    }
                    AfterPage::End(end) => (end, cut, !page_kept && first),
                };
            match &end {
                FeedEnd::More => {
                    let mut tx = self.tx()?;
                    progress.stage_feed_at(
                        self.state.cursor.generation,
                        &mut self.order,
                        &mut tx,
                    )?;
                    self.commit(tx).await?;
                    if keep_rest && let Some(checked) = checked {
                        self.keep_rest(page, source, checked, progress.after);
                    }
                }
                FeedEnd::Reached { .. } => {
                    self.peer_requests.walk_ends();
                    if !page_kept && self.reader().exists(FEED_AT).await? {
                        let mut tx = self.tx()?;
                        tx.delete(FEED_AT)?;
                        self.commit(tx).await?;
                    }
                    if keep_page {
                        self.keep_page(page, source);
                    }
                }
                FeedEnd::Stopped
                | FeedEnd::Incomplete
                | FeedEnd::WaitsForKey
                | FeedEnd::ListingUnfinished
                | FeedEnd::ListingWaitsForKey => {}
            }
            return Ok((end, page_kept));
        }
    }

    /// End the walk, recover held own records, tell owed member changes, and run
    /// post-feed upkeep (put-backs, reopenings, awaited retries, rereads, key retirement,
    /// rotation, and deferred cursor flush).
    async fn post_walk_upkeep(
        &mut self,
        end: &FeedEnd,
        page_kept: bool,
        preflight: &mut PreflightState,
        due_at_start: &[u64],
        budget: &super::CallBudget,
        attempt: &mut FeedAttempt,
    ) -> Result<ControlFlow<ReceiveReport, ReceiveReport>, AppError> {
        // The walk is over: what isn't in feed order reaches only a protocol told through
        // everything the reads covered (`order` module).
        self.order.end_walk();
        let mut report = end.report(page_kept, preflight.kept_left);
        // A registration of the feed paused the app: the read ends there (Dispatch spec 3.6).
        if self.state.pause.is_some() {
            return Ok(ControlFlow::Break(ReceiveReport::paused(
                self.cursor(),
                attempt.held_cursor.take(),
            )));
        }
        // An own entry that didn't verify is read a second time once the feed's end is
        // reached, and gone on over; the record signed for it goes now, and is published
        // below (Dispatch spec 4.2, 12.4).
        if end.should_recover_held_record(report.page_kept, self.state.commit.alarm.is_some()) {
            if Box::pin(self.go_on_from_held_record()).await? {
                self.deliver_pending_record().await?;
            } else {
                if let Some(stop) = self.not_current_here() {
                    self.events.push_once(stop);
                }
                report.stopped = true;
            }
        }
        // A member change the read after a load took whose item the walk didn't meet, once
        // the feed's end is reached.
        if !report.more && !report.stopped && !report.page_kept {
            self.tell_owed_member_changes().await?;
        }
        if self.state.commit.alarm.is_none() {
            self.retry_put_backs(&mut preflight.attempted_put_backs, budget)
                .await?;
            // What a fetch between pages owes, such as at a `missed` item's listing, before
            // the entries a key brought are tried again.
            self.reopen_if_due().await?;
            let mut unconf_stopped = false;
            match end.upkeep(&report, preflight.published) {
                AfterFeed::Done => {}
                AfterFeed::PublishWithoutFeed => {
                    self.publish_owed(false, false).await?;
                }
                AfterFeed::Reread { publish } => {
                    // Nothing is handed over while a listing or reopening is owed
                    // (Dispatch spec 8.2).
                    let reader = self.reader();
                    if !reader.exists(super::records::LIST_DUE).await?
                        && !reader.exists(super::records::REOPEN_DUE).await?
                    {
                        let gaps = self.key_gaps();
                        let keys_held = self.keys_held();
                        let ids = self.state.feed.newly_due_awaited(
                            |epoch| gaps.covers(epoch),
                            keys_held,
                            due_at_start,
                            &attempt.admission_declined,
                            PARKED_RETRIES_PER_READ,
                        );
                        self.retry_stored(ids, Some(budget), &mut attempt.admission_declined)
                            .await?;
                    }
                    let claims_left = self.reread_claims(Some(budget)).await?;
                    let records_left = self.reread_records(Some(budget)).await?;
                    report.more |= claims_left || records_left;
                    if matches!(end, FeedEnd::Reached { .. })
                        && !report.more
                        && !report.stopped
                        && !report.page_kept
                        && self.state.commit.alarm.is_none()
                        && self.state.pause.is_none()
                        && self.state.leave.is_none()
                        && self.not_current_here().is_none()
                    {
                        let (unconf_more, stopped) =
                            Box::pin(self.reread_unconfirmed(budget)).await?;
                        report.more |= unconf_more;
                        if stopped {
                            if let Some(stop) = self.not_current_here() {
                                self.events.push_once(stop);
                            }
                            report.stopped = true;
                            unconf_stopped = true;
                        }
                    }
                    if !unconf_stopped {
                        {
                            let mut tx = self.tx()?;
                            let owed = super::writer_certs::collect_owed_entry_writers(
                                &self.records(),
                                self.kept_renewal(),
                                &mut tx,
                            )
                            .await?;
                            if !owed.is_empty() {
                                let result = self.client.directory(None).await;
                                match self.take(result).await {
                                    Ok(directory) => {
                                        super::writer_certs::apply_fetched_entry_writers(
                                            self.state.meta.identity,
                                            &self.state.own_doc,
                                            owed,
                                            &directory,
                                            &mut tx,
                                        )?
                                    }
                                    Err(error) if error.refused_or_failed() => {}
                                    Err(error) => return Err(error),
                                }
                            }
                            if self.has_commit_work(&tx) {
                                self.commit(tx).await?;
                            }
                        }
                        if publish {
                            self.publish_owed(false, true).await?;
                        }
                    }
                }
            }
            if !unconf_stopped && self.state.commit.alarm.is_none() {
                self.delete_retired_keys().await?;
                self.forget_chain_behind_cursor().await?;
                self.maybe_rotate(end.feed_left()).await?;
                if let Some(since) = self.state.cursor.deferred_since_ms
                    && self.now() >= since.saturating_add(self.config.defer_ms())
                {
                    self.send_cursor().await?;
                }
            }
        }
        Ok(ControlFlow::Continue(report))
    }

    /// The listing, with its unspent pages for the walk, or the report of a read that ends
    /// before its feed: the app is no longer current, or the next read begins again.
    async fn list_before_feed(
        &mut self,
        budget: &super::CallBudget,
    ) -> Result<ControlFlow<ReceiveReport, (Listing, u32)>, AppError> {
        // The listing precedes even the calls and entries already stored. A later gap
        // draws on the same page budget (Dispatch spec 8.2, wire 7.4.4).
        let mut pages = LISTING_PAGES_PER_READ;
        let mut listing = self
            .list_collections_if_due(&mut pages, Some(budget))
            .await?;
        if listing == Listing::WaitsForKey || listing.one_waits() {
            // A prerequisite can hold the feed even while another protocol's listing is
            // ready. Fetch the key parts once here, then try the listing again: acquiring
            // its key never depends on handing over an item past that prerequisite.
            let unknown_parts = self.fetch_key_parts().await?;
            listing = self
                .list_collections_if_due(&mut pages, Some(budget))
                .await?;
            // The key may be in parts made for a renewal the feed shows only after what waits
            // for this listing. Once it is taken, the read begins again: what comes before the
            // listing depends on the certificate too, such as the deny list gap owed when it
            // adds `lists.read` (Dispatch spec 8.3).
            if listing == Listing::WaitsForKey || listing.one_waits() {
                match Box::pin(self.take_listed_cert_to_list(unknown_parts, budget)).await? {
                    Look::NotThere => {}
                    Look::Taken | Look::More => {
                        return Ok(ControlFlow::Break(ReceiveReport::begins_again(
                            self.cursor(),
                        )));
                    }
                    Look::NotCurrent => {
                        let stop = self.not_current_here();
                        return Ok(ControlFlow::Break(ReceiveReport::not_current(
                            self.cursor(),
                            stop,
                            &mut self.events,
                        )));
                    }
                }
            }
        }
        // The feed waits for the listing, and the listing for the app's own record, which
        // doesn't verify: that is gone on over here, since no read would reach the feed's end
        // (Dispatch spec 4.2). The listing goes on with the record accepted.
        if matches!(
            listing,
            Listing::Unfinished {
                record_unread: true
            }
        ) {
            if !Box::pin(self.go_on_from_held_record()).await? {
                let stop = self.not_current_here();
                return Ok(ControlFlow::Break(ReceiveReport::not_current(
                    self.cursor(),
                    stop,
                    &mut self.events,
                )));
            }
            if self.deliver_pending_record().await? {
                listing = self
                    .list_collections_if_due(&mut pages, Some(budget))
                    .await?;
            }
        }
        Ok(ControlFlow::Continue((listing, pages)))
    }

    /// None means this read has already listed. Unlike the initial listing we retry
    /// after fetching keys only if every protocol needs them (Dispatch spec 8.2).
    async fn list_at_gap(
        &mut self,
        turn: &mut ReadListing,
        budget: &super::CallBudget,
        before_any_item: bool,
    ) -> Result<Option<Listing>, AppError> {
        let Some(pages) = turn.pages() else {
            return Ok(None);
        };
        let mut listing = self.list_collections_if_due(pages, Some(budget)).await?;
        if listing == Listing::WaitsForKey {
            self.fetch_key_parts().await?;
            listing = self.list_collections_if_due(pages, Some(budget)).await?;
        }
        self.note_listing_due().await?;
        if turn.finish(listing, before_any_item) {
            self.ask_again_while_a_listing_waits().await?;
            self.events.push(AppEvent::ListingWaitsForKey);
        }
        Ok(Some(listing))
    }

    /// Check a page read after `after` against the chain, with `verify`, and what earlier pages
    /// showed, before anything of it is used: a page of the walk ([`ChainView::feed_page`]) or
    /// of a look ahead of it ([`ChainView::look_page`]).
    pub(super) async fn check_page<T>(
        &mut self,
        page: &FeedPage,
        after: u64,
        verify: impl FnOnce(&mut ChainView, bool) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let multi = self.state.device.multi_device;
        let Some(chain) = self.state.chain.as_mut() else {
            return Err(Refusal::NotNow("the app isn't registered".into()).into());
        };
        let checked = match verify(chain, multi) {
            Ok(checked) => checked,
            Err(AppError::Alarm(alarm)) => return Err(self.raise(alarm).await),
            Err(error) => return Err(error),
        };
        // Two signed pages that contradict each other at a `seq` tell two histories: a
        // rollback or fork. Nothing of the page is kept but its service time, as of every
        // verified answer: the cursor and the observation stay as they were, the chain view
        // is read again from the store at the next call, and the alarm stops the app until
        // the user resolves it (Dispatch spec 10.1, wire 7.4.4).
        match self.state.feed.check_page_observations(
            &self.state.own_doc,
            self.state.cursor,
            page,
            after,
        ) {
            Ok(()) => Ok(checked),
            Err(PageObservationError::Rollback(seq)) => Err(self
                .raise(Alarm::Rollback {
                    reason: format!(
                        "Dispatch wire 7.4.4: a page contradicts the entry an earlier page showed at seq {seq}"
                    ),
                })
                .await),
            Err(PageObservationError::StalledPage) => Err(AppError::InvalidData(
                "Dispatch wire 7.4.4: a page that doesn't move past the position asked".into(),
            )),
        }
    }

    /// Check a chain item against its stub.
    pub(super) async fn check_chain_item(
        &mut self,
        item: &ChainItem,
        envelope: &ChainEnvelope,
    ) -> Result<(), AppError> {
        let bytes = item.item.doc_bytes()?;
        if let Err(error) = Verifier::check_item(envelope, item.item_type, &bytes) {
            return Err(self
                .raise(Alarm::Rollback {
                    reason: error.to_string(),
                })
                .await);
        }
        Ok(())
    }

    /// Process a page after any preceding listing. A freeze, unresolved gap or pause
    /// returns `None`. A walk stopped before an item reports `PageEnd::StoppedBefore`.
    ///
    /// `checks` is what the checks of the whole page found when it came, for the rest of a page
    /// an earlier read stopped inside: they aren't made again, since the app's own writes may
    /// have moved the head past the page's since. For any other page it is `None`, and set here.
    fn process_page<'a>(
        &'a mut self,
        page: &'a FeedPage,
        checks: &'a mut Option<PageCheck>,
        listed: Option<ListedBefore>,
        progress: &'a mut PageProgress,
        budget: &'a super::CallBudget,
        attempt: &'a mut FeedAttempt,
    ) -> crate::transport::BoxFuture<'a, Result<Option<PageEnd>, AppError>> {
        // Boxed, as `receive_inner` says.
        Box::pin(async move {
            let start = progress.after;
            let kept = checks.take();
            let checked = self
                .check_page(page, start, |chain, multi| match kept {
                    Some(checked) => Ok(checked),
                    None => chain.feed_page(page, start, multi),
                })
                .await?;
            // Held entries lie after the cursor, so each read meets each again before any later
            // item, and blocks the cursor there if it is still held; later pages of the read
            // carry the block on.
            let page_open = self.enter_page()?;
            let mut read = Read::new(self.page_tx()?, progress.blocked);
            self.keep_list_placements(&checked, &mut read.tx).await?;
            if let Some(chain) = self.state.chain.as_mut() {
                chain.write(&mut read.tx)?;
            }
            if let Some((verified_seq, checkpoint_seq)) = checked.gap {
                read.tx.delete(key::RECONCILED)?;
                read.tx.report(AppEvent::ContinuityUnverified {
                    verified_seq,
                    checkpoint_seq,
                });
            }
            // Items behind a checkpoint never come: a listing is owed, made before any item of
            // the page unless a listing made earlier in this read already covers the checkpoint.
            let relist = schedule::needs_checkpoint_relist(
                self.state.feed_epoch(),
                self.state.cursor.generation,
                checked.gap,
                listed,
            );
            let gap_noted_deny = match checked.gap {
                Some(gap) => self.note_chain_gap(gap, relist, &mut read.tx).await?,
                None => false,
            };
            if gap_noted_deny {
                drop(page_open);
                self.end_page(read).await?;
                self.note_listing_due().await?;
                self.feed.note_read_short();
                return Ok(None);
            }
            if let Some(freeze) = page.freeze.as_ref() {
                drop(page_open);
                self.end_page(read).await?;
                self.feed.note_read_short();
                self.note_freeze(freeze).await?;
                return Ok(None);
            }
            if relist {
                progress.blocked = read.blocked;
                drop(page_open);
                self.end_page(read).await?;
                self.note_listing_due().await?;
                return Ok(Some(PageEnd::ListFirst(start)));
            }
            // The cursor the service holds, before anything of the page is processed, and not
            // a frozen service's (Dispatch spec 8.3, 12.4).
            let compared = self.compare_page_held_cursor(page.cursor).await?;
            attempt.note_cursor(compared.verdict);
            read.held_cursor = Some(page.cursor);
            self.commit_passed_put_backs(page.cursor).await?;
            let mut initial_end = PageEnd::Read { more: page.more };
            if let Some(check) = compared.restore {
                self.settle_restore_cursor(check, &mut read).await?;
            }
            if let Some(gap) = compared.gap {
                initial_end = self
                    .apply_held_cursor_gap(
                        page.server_time_ms,
                        start,
                        gap,
                        listed.is_some(),
                        initial_end,
                        &mut read,
                    )
                    .await?;
            }
            let end = if matches!(initial_end, PageEnd::StoppedBefore(_)) {
                initial_end
            } else {
                self.process_page_items(
                    page,
                    &checked,
                    initial_end,
                    progress,
                    budget,
                    attempt,
                    &mut read,
                )
                .await?
            };
            let epoch = self.state.feed_epoch();
            let first_taken = self.first_taken();
            let state = &mut *self.state;
            let duty = state.commit.duty_target(&self.protocols);
            let end = state.feed.finish_page_progress(
                progress,
                end,
                page.scanned_through,
                epoch,
                &mut state.cursor,
                &state.holds,
                &self.protocols,
                &mut self.order,
                first_taken,
                duty,
                &mut read,
            )?;
            let (deferred_epoch_rose, deferred_renewal_due) = self.feed.take_page_follow_up();
            let epoch_rose = read.copies.epoch_rose || deferred_epoch_rose;
            progress.blocked = read.blocked;
            drop(page_open);
            self.end_page(read).await?;
            if self.state.pause.is_some() {
                return Ok(None);
            }
            if deferred_renewal_due && self.alarm().is_none() {
                self.adopt_renewal(None).await?;
            }
            if epoch_rose && self.alarm().is_none() {
                self.fetch_key_parts().await?;
            }
            // A key a fetch took on the page opens what the page's committed writes hold
            // `Unreadable` (Dispatch spec 3.5).
            self.reopen_if_due().await?;
            *checks = Some(checked);
            Ok(Some(end))
        })
    }

    /// Commit clearing put-back holds whose cursor wait or protection the service's reported
    /// cursor has passed before processing page items (Dispatch spec 8.2, 12.4).
    async fn commit_passed_put_backs(&mut self, reported_cursor: u64) -> Result<(), AppError> {
        if self.state.restore_cursor.is_none() && !self.state.device.multi_device {
            return Ok(());
        }
        for key in super::put_back::passed_put_back_ids(
            &self.state.holds,
            self.state.meta.generation,
            reported_cursor,
        ) {
            let Some(prepared) = super::put_back::prepare_passed_hold(
                &self.records(),
                &self.state.holds,
                &key,
                reported_cursor,
            )?
            else {
                continue;
            };
            let mut tx = self.tx()?;
            prepared.stage(&mut self.state.holds, &mut tx)?;
            self.commit(tx).await?;
        }
        Ok(())
    }

    /// Commit a settled or updated restore held-cursor check before any item of the page is
    /// handled (Dispatch spec 12.4 "The held cursor" condition 1).
    async fn settle_restore_cursor(
        &mut self,
        check: super::held_cursor::RestoreCursor,
        read: &mut Read,
    ) -> Result<(), AppError> {
        let state = &mut *self.state;
        state
            .feed
            .stage_restore_cursor_check(&mut state.cursor, check, &mut read.tx)?;
        self.commit_read(read).await?;
        self.state.restore_cursor = Some(check);
        read.restore_checked = true;
        Ok(())
    }

    /// Hand an unreported held-cursor gap ahead as a `missed` item at the page's start and
    /// owe a listing before any item of the page unless this read already listed (Dispatch
    /// spec 8.3 "Ahead", 12.4 condition 4).
    async fn apply_held_cursor_gap(
        &mut self,
        server_time_ms: u64,
        start: u64,
        (held, position): (u64, u64),
        already_listed: bool,
        initial_end: PageEnd,
        read: &mut Read,
    ) -> Result<PageEnd, AppError> {
        let call = OwedCall::from(MissedEntries {
            read_at_ms: server_time_ms,
            seq: held,
            entries: 0,
            accepted_from_ms: resend_floor(&self.state.cursor),
            accepted_until_ms: u64::MAX,
        });
        self.commit_read(read).await?;
        super::held_cursor::stage_gap_handed(&self.state.own_doc, held, &mut read.tx)?;
        if !already_listed {
            self.owe_item_listing(position, false, None, read).await?;
        }
        self.hand_call(position, call, read).await?;
        // A protocol that didn't take the gap's call stays before it; when none is left
        // in step, nothing of the page is handed before it.
        self.order.step_told(
            self.state.feed_epoch(),
            self.state.cursor,
            &self.state.holds,
            &self.protocols,
            start,
            (&read.left, &read.run),
        );
        read.left.clear();
        Ok(if !self.any_in_step() && read.run.is_empty() {
            PageEnd::StoppedBefore(start.saturating_add(1))
        } else if already_listed {
            initial_end
        } else {
            PageEnd::ListFirst(start)
        })
    }

    /// Walk the items of one verified feed page, handling kept-ahead obligations, item
    /// dispatch, cursor advancement, and post-item stopping.
    #[allow(clippy::too_many_arguments)]
    async fn process_page_items(
        &mut self,
        page: &FeedPage,
        checked: &PageCheck,
        mut end: PageEnd,
        progress: &mut PageProgress,
        budget: &super::CallBudget,
        attempt: &mut FeedAttempt,
        read: &mut Read,
    ) -> Result<PageEnd, AppError> {
        let start = progress.after;
        let mut processed: Option<(u64, Option<[u8; 16]>)> = None;
        // A stub names no object: once the page shows the stub of an operation, the claims
        // the app follows are read again at the end of the read (Dispatch wire 7.5), noted in
        // the commit that passes it.
        let mut stub_noted = !self.state.cert.has_permission(Permission::ClaimsRead);
        let viewed_deletes: HashMap<_, _> = self
            .state
            .holds
            .put_backs()
            .filter(|hold| !hold.protects)
            .map(|hold| (hold.observation.seq, hold.observation.id()))
            .collect();
        for item in &page.items {
            let seq = item.seq();
            if seq <= start {
                continue;
            }
            let envelope = checked.envelopes.get(&seq).copied();
            let batch_id = envelope.and_then(|e| e.batch).map(|b| b.id);
            if let ControlFlow::Break(stop) = end.before_batch_item(
                matches!(item, FeedItem::Missed { .. }),
                processed,
                batch_id,
                || self.spent(budget),
            ) {
                end = stop;
                break;
            }
            let epoch = self.state.feed_epoch();
            let cursor = self.state.cursor;
            let holds = &self.state.holds;
            let protocols = &self.protocols;
            let kept_call = match progress.before_item(
                seq,
                &mut self.order,
                |order, k, names| {
                    order.step_told(epoch, cursor, holds, protocols, k, (&names, &read.run));
                },
                |order| order.any_in_step(epoch, cursor, holds, protocols) || !read.run.is_empty(),
            ) {
                BeforeItem::Continue {
                    left,
                    kept_call,
                    held_after,
                } => {
                    read.held_after |= held_after;
                    read.left.extend(left);
                    kept_call
                }
                BeforeItem::Stop(stop_at) => {
                    end = PageEnd::StoppedBefore(stop_at);
                    break;
                }
            };
            // Room for one more item, whatever it writes: the read's writes so far are
            // committed first once they pass the high-water mark (`ITEM_ROOM_BYTES`).
            self.make_room(read, ITEM_ROOM_BYTES).await?;
            if let Some(envelope) = envelope {
                self.state.holds.stamp_page_time(
                    envelope.generation,
                    seq,
                    envelope.item_hash,
                    page.server_time_ms,
                    &mut read.tx,
                )?;
            }
            let step = match item {
                FeedItem::Entry(entry) => {
                    let clock = &self.env.clock;
                    let (receipt, newly_met) = self.state.feed.stage_observe_entry(
                        entry,
                        page.service_key,
                        page.server_time_ms,
                        || clock.now_ms(),
                        &mut read.tx,
                    )?;
                    if newly_met {
                        self.peer_requests.entry_met(entry.seq);
                    }
                    if kept_call || self.state.feed.seen().contains(&seq) {
                        Step::Pass
                    } else {
                        self.handle_entry(entry, receipt, read).await?
                    }
                }
                FeedItem::Unreadable { .. }
                | FeedItem::Missed { .. }
                | FeedItem::Chain(_)
                | FeedItem::Stub { .. }
                    if kept_call =>
                {
                    Step::Pass
                }
                FeedItem::Unreadable {
                    seq,
                    sender,
                    accepted_at,
                    ..
                } => {
                    self.handle_unreadable_item(*seq, *sender, *accepted_at, read)
                        .await?
                }
                FeedItem::Missed {
                    seq,
                    entries,
                    accepted_from,
                    accepted_until,
                } => {
                    self.handle_missed(
                        *seq,
                        *entries,
                        accepted_from.zip(*accepted_until),
                        page.server_time_ms,
                        read,
                    )
                    .await?
                }
                FeedItem::Chain(chain_item) => {
                    let Some(envelope) = envelope else {
                        continue;
                    };
                    self.handle_chain(
                        chain_item,
                        &envelope,
                        page.server_time_ms,
                        read,
                        &mut attempt.deny_directory_answer,
                    )
                    .await?
                }
                FeedItem::Stub { .. } => match envelope {
                    Some(envelope) => {
                        self.handle_stub_item(
                            seq,
                            page,
                            envelope,
                            &viewed_deletes,
                            &mut stub_noted,
                            &mut read.tx,
                        )
                        .await?
                    }
                    None => Step::Pass,
                },
            };
            if let Some(envelope) = envelope {
                read.left.extend(
                    self.state
                        .holds
                        .deletions()
                        .filter(|d| {
                            d.generation == envelope.generation
                                && d.seq == envelope.seq
                                && d.delete.item_hash == envelope.item_hash
                        })
                        .map(|d| d.owner.clone()),
                );
            }
            attempt
                .admission_declined
                .append(&mut read.admission_declined);
            let put_back_limit = self.state.holds.min_cursor_floor(self.state.cursor, None);
            let state = &mut *self.state;
            if let Some(stop_end) =
                state
                    .feed
                    .apply_item_step(&mut state.cursor, item, step, put_back_limit, read)?
            {
                end = stop_end;
                break;
            }
            processed = Some((seq, batch_id));
            if self.state.commit.alarm.is_some() {
                end = PageEnd::StoppedBefore(seq);
                break;
            }
            // Each protocol that took the item, or had nothing in it, moves to it; one that
            // didn't stays right before it (`order` module).
            self.order.step_told(
                self.state.feed_epoch(),
                self.state.cursor,
                &self.state.holds,
                &self.protocols,
                seq,
                (&read.left, &read.run),
            );
            read.left.clear();
            if read.held_after || (!self.any_in_step() && read.run.is_empty()) {
                end = PageEnd::StoppedBefore(seq.saturating_add(1));
                break;
            }
            if read.list_first {
                end = PageEnd::ListFirst(seq);
            }
        }
        Ok(end)
    }

    /// Process an unreadable feed item: ask for a re-send when a departed own app covers its
    /// acceptance time above the resend floor, and report [`AppEvent::Unreadable`].
    async fn handle_unreadable_item(
        &mut self,
        seq: u64,
        sender: [u8; 32],
        accepted_at: u64,
        read: &mut Read,
    ) -> Result<Step, AppError> {
        let departed_covers = self
            .state
            .feed
            .departed_covers(&self.state.meta.app_id, accepted_at);
        let needed = (departed_covers
            && sender != self.state.meta.identity
            && accepted_at >= resend_floor(&self.state.cursor))
        .then_some(ResendNeeded {
            sender,
            accepted_from_ms: accepted_at,
            accepted_until_ms: accepted_at,
            reason: ResendReason::Unreadable,
        });
        let resend_asked = self.ask_resend_if(seq, needed, read).await?;
        self.events.push(AppEvent::Unreadable { seq, resend_asked });
        Ok(Step::Pass)
    }

    /// Process a chain stub item: note claim reread, track op stub, settle viewed put-back
    /// deletes, and date retained deletions from the stub.
    async fn handle_stub_item(
        &mut self,
        seq: u64,
        page: &FeedPage,
        envelope: ChainEnvelope,
        viewed_deletes: &HashMap<u64, super::deletion::Id>,
        stub_noted: &mut bool,
        tx: &mut Tx,
    ) -> Result<Step, AppError> {
        if !*stub_noted && envelope.item_type == ItemType::Op {
            tx.put(super::claims::STUB_SEEN, &())?;
            *stub_noted = true;
        }
        let mut step = Step::Pass;
        if envelope.item_type == ItemType::Op {
            let FeedPage { head, .. } = page;
            let (known, recovery_from) = (
                self.state.own_doc.generation(),
                self.state.own_doc.body().recovery_from,
            );
            self.state.history.note_stub(
                FeedPosition {
                    generation: envelope.generation,
                    seq,
                },
                FeedPosition {
                    generation: head.generation,
                    seq: head.seq,
                },
                |a, b| super::order::FeedOrder::order(known, recovery_from, a, b),
            );
        }
        if let Some(key) = viewed_deletes.get(&seq)
            && let Some(hold) = self.state.holds.put_back(key)
            && hold.observation.generation == envelope.generation
            && hold.observation.delete.item_hash == envelope.item_hash
        {
            if self.may_tell_of(Some(&hold.observation.owner)) {
                let stub_time = (envelope.item_type == ItemType::Op
                    && hold.observation.is_original_op_stub(
                        envelope.generation,
                        seq,
                        envelope.item_hash,
                    )?)
                .then_some(envelope.server_time);
                self.saw_put_back_write(
                    &key.0,
                    Some(key),
                    pubky_dispatch_core::shared::ApplicationRef {
                        generation: envelope.generation,
                        seq,
                        item_hash: envelope.item_hash,
                    },
                    None,
                    Some((page.server_time_ms, stub_time)),
                    tx,
                )
                .await?;
            } else {
                step = Step::Hold;
            }
        }
        if step == Step::Pass && envelope.item_type == ItemType::Op {
            self.date_retained_deletions_from_stub(
                super::records::StubDate {
                    generation: envelope.generation,
                    seq,
                    item_hash: envelope.item_hash,
                    server_time: envelope.server_time,
                    page_time_ms: page.server_time_ms,
                },
                tx,
            )
            .await?;
        }
        Ok(step)
    }

    /// Commit the page: the cursor, deferred when it moved past what the service holds,
    /// and the entries processed past a held one that the cursor has now passed.
    async fn end_page(&mut self, mut read: Read) -> Result<(), AppError> {
        let now_ms = self.now();
        let restore_settled = self
            .state
            .restore_cursor
            .is_some_and(|check| check.verdict.is_some());
        let state = &mut *self.state;
        let commit = state.feed.stage_end_page(
            state.cursor,
            state.chain.as_mut(),
            &mut self.order,
            now_ms,
            restore_settled,
            &mut read,
        )?;
        self.commit_with_scopes(read.tx).await?;
        let state = &mut *self.state;
        commit.apply(&mut state.feed, &mut state.cursor);
        let cursor = state.cursor;
        let (known, recovery_from) = (
            state.own_doc.generation(),
            state.own_doc.body().recovery_from,
        );
        let order = &self.order;
        let told = self.protocols.iter().map(|registered| {
            let (generation, seq) = order.positions().at(Some(&registered.name), &cursor);
            FeedPosition { generation, seq }
        });
        state.history.end_stubs(told, |a, b| {
            super::order::FeedOrder::order(known, recovery_from, a, b)
        });
        if let Some(pause) = read.pause {
            super::pause::apply_pause(
                pause,
                &mut self.state.pause,
                &mut self.state.leave,
                &mut self.peer_requests,
            );
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------------
    // Entries

    fn handle_entry<'a>(
        &'a mut self,
        item: &'a EntryItem,
        receipt: EntryReceipt,
        read: &'a mut Read,
    ) -> crate::transport::BoxFuture<'a, Result<Step, AppError>> {
        // Boxed, as `receive_inner` says.
        Box::pin(async move {
            let entry = Entry {
                receipt,
                seq: item.seq,
                generation: self.state.cursor.generation,
                stored: None,
                sender: item.sender,
                cert: item.cert.clone(),
                accepted_at_ms: item.accepted_at,
            };
            let header = match parse_header(&item.envelope) {
                Ok(header) => header,
                Err(error) => {
                    self.events.push(AppEvent::MessageDropped {
                        seq: entry.seq,
                        check: 1,
                        reason: error.to_string(),
                    });
                    return Ok(Step::Pass);
                }
            };
            let current = self.state.receive.keys.keys().next_back().copied();
            let opener = header.kids().find_map(|kid| {
                self.state
                    .receive
                    .keys
                    .values()
                    .find(|held| held.key.kid == kid)
                    .map(|held| (held.key.n, held.key.secret()))
            });
            let Some((n, secret)) = opener else {
                let needed = (entry.accepted_at_ms >= resend_floor(&self.state.cursor)
                    && entry.sender != self.state.meta.identity)
                    .then_some(ResendNeeded {
                        sender: entry.sender,
                        accepted_from_ms: entry.accepted_at_ms,
                        accepted_until_ms: entry.accepted_at_ms,
                        reason: ResendReason::Unopenable,
                    });
                let resend_asked = self.ask_resend_if(entry.seq, needed, read).await?;
                self.events.push(AppEvent::Unopenable {
                    seq: entry.seq,
                    resend_asked,
                });
                return Ok(Step::Pass);
            };
            let plaintext =
                match MessagePlaintext::open(&item.envelope, &self.state.meta.identity, &secret) {
                    Ok(plaintext) => plaintext,
                    Err(error) => {
                        self.events.push(AppEvent::MessageDropped {
                            seq: entry.seq,
                            check: 1,
                            reason: error.to_string(),
                        });
                        return Ok(Step::Pass);
                    }
                };
            if Some(n) == current && !self.state.receive.rotation.opened_since {
                self.state.receive.rotation.opened_since = true;
                read.tx.arm_reload();
                read.tx.put(key::ROTATION, &self.state.receive.rotation)?;
            }
            self.check_and_apply(&entry, plaintext, false, read).await
        })
    }

    /// Checks 2 to 9, then the protocol's check 10 and effect.
    fn check_and_apply<'a>(
        &'a mut self,
        entry: &'a Entry,
        plaintext: MessagePlaintext,
        parked: bool,
        read: &'a mut Read,
    ) -> crate::transport::BoxFuture<'a, Result<Step, AppError>> {
        // Boxed, as `receive_inner` says.
        Box::pin(async move {
            // Nothing is done with an entry of a protocol that isn't told through everything
            // before it: no check, no store, no drop. From the feed it is held, the cursor
            // staying before it, while the read goes on for the other protocols; stored locally
            // it waits for a read its protocol is level with (Dispatch spec 8.3, `order` module).
            // A kind no registered protocol owns fails check 8 below, and tells none.
            if let Some(owner) = super::protocols::kind_of_json(plaintext.json())
                .and_then(|kind| self.protocols.of_kind(&kind))
                .map(|registered| registered.name.clone())
                && !self.may_tell(&owner)
            {
                read.left.insert(owner);
                return Ok(Step::Hold);
            }
            let doc = super::peek::fresh_sender_doc_in(
                &self.reader(),
                &self.state.meta.identity,
                &self.state.own_doc,
                self.env.clock.as_ref(),
                &entry.sender,
            )
            .await?;
            // Only the opaque members of the kind's own protocol apply to its body.
            let opaque = self.protocols.opaque_of_json(plaintext.json());
            let opened = OpenedEntry {
                sender: entry.sender,
                cert: &entry.cert,
                accepted_at_ms: entry.accepted_at_ms,
            };
            let rules = Rules::new(&self.protocols, &self.state.cert, &opaque);
            let mut checked = check_opened(
                plaintext.clone(),
                &opened,
                &self.state.meta.identity,
                doc.as_ref()
                    .map_or(SenderIdentity::Unavailable, SenderIdentity::Held),
                &rules,
                &|_, _| None,
            );
            // Check 7 judges the standing in the sender's newest `identity.json` (Dispatch wire 5.1):
            // a copy asked for before the entry was first held may be older than a renewal or a new
            // app, so it drops nothing.
            if matches!(&checked, Err(CheckRefusal::Dropped { check: 7, .. }))
                && entry.sender != self.state.meta.identity
                && !self.peer_requests.sender_answered_since_met(
                    &entry.sender,
                    entry.stored,
                    entry.seq,
                )
            {
                checked = Err(CheckRefusal::SenderUnverifiable);
            }
            let received = match checked {
                Ok(received) => received,
                Err(CheckRefusal::Dropped { check, reason }) => {
                    // A stored input in custody leaves it as every custody drop does, with its
                    // durable notice in the same commit (Dispatch spec 8.2); any other goes as an
                    // input read from the feed does.
                    match entry
                        .stored
                        .filter(|id| super::unverified::in_custody(&self.state.feed, *id))
                    {
                        Some(id) => {
                            let state = &mut *self.state;
                            let ctx = super::unverified::WaitingContext {
                                own_identity: &state.meta.identity,
                                ns: self.session.ns(),
                                duty: DutyTarget::new(
                                    &self.protocols,
                                    state.commit.next_duty,
                                    state.commit.duty_epoch,
                                ),
                            };
                            super::unverified::stage_drop_waiting(
                                &mut state.feed,
                                ctx,
                                id,
                                DropReason::Rules { check },
                                &mut read.tx,
                            )?;
                        }
                        None => self.state.feed.stage_unpark(entry.stored, &mut read.tx)?,
                    }
                    self.events.push(AppEvent::MessageDropped {
                        seq: entry.seq,
                        check,
                        reason,
                    });
                    return Ok(Step::Pass);
                }
                Err(CheckRefusal::Duplicate { conflicting }) => {
                    self.events.push(AppEvent::Duplicate {
                        seq: entry.seq,
                        conflicting,
                    });
                    return Ok(Step::Pass);
                }
                Err(CheckRefusal::SenderUnverifiable) => {
                    // Checks 1 to 6 passed. A held pair already rules out an effect, even
                    // while the sender's standing cannot be checked (Dispatch wire 5.1).
                    let rules = Rules::new(&self.protocols, &self.state.cert, &opaque);
                    let message = Message::parse(plaintext.json(), &rules.opaque)?;
                    let reader = self.reader();
                    if let Some(hash) = custody::processed_hash(
                        &reader,
                        &read.pairs,
                        &entry.sender,
                        &message.msg_id,
                    )
                    .await?
                    {
                        if hash == plaintext.hash()
                            || entry
                                .stored
                                .is_some_and(|id| self.state.feed.is_released(id))
                        {
                            self.feed_custody().duplicate(
                                entry,
                                &message.msg_id,
                                hash != plaintext.hash(),
                                &mut read.tx,
                            )?;
                            return Ok(Step::Pass);
                        }
                        self.state.feed.stage_unpark(entry.stored, &mut read.tx)?;
                        self.events.push(AppEvent::MessageDropped {
                            seq: entry.seq,
                            check: 9,
                            reason:
                                "the pair is processed; the copy's sender standing is unchecked"
                                    .into(),
                        });
                        return Ok(Step::Pass);
                    }
                    let unlisted = doc.as_ref().map(IdentityDoc::version);
                    self.await_sender(&entry.sender, unlisted).await?;
                    if let Some(id) = entry.stored {
                        self.peer_requests.mark_stored_waiting(id);
                        return Ok(Step::Hold);
                    }
                    if self.state.feed.feed_wait_elapsed(
                        entry.seq,
                        self.now(),
                        self.config.park_after_ms,
                    ) {
                        let custody = self
                            .park_waiting(
                                entry,
                                &plaintext,
                                ParkReason::Unverifiable,
                                None,
                                &[],
                                read,
                            )
                            .await?;
                        if custody.retained {
                            self.peer_requests.park_entry_waiting(entry.seq, custody.id);
                        }
                        return Ok(Step::Pass);
                    }
                    self.events.push(AppEvent::Held { seq: entry.seq });
                    return Ok(Step::Hold);
                }
            };
            // Check 9, with the pairs processed in this read and not committed yet, then the
            // app's own record of processed messages.
            let reader = self.reader();
            if let Some(hash) = custody::processed_hash(
                &reader,
                &read.pairs,
                &entry.sender,
                &received.message.msg_id,
            )
            .await?
            {
                self.feed_custody().duplicate(
                    entry,
                    &received.message.msg_id,
                    hash != received.hash(),
                    &mut read.tx,
                )?;
                return Ok(Step::Pass);
            }
            self.apply(entry, received, parked, read).await
        })
    }

    /// The protocol's check 10, then its effect, at most twice after a conflict: the records
    /// and claims the effect wrote are read again before the second try (Dispatch spec 8.2,
    /// 10.3).
    fn apply<'a>(
        &'a mut self,
        entry: &'a Entry,
        received: Received,
        parked: bool,
        read: &'a mut Read,
    ) -> crate::transport::BoxFuture<'a, Result<Step, AppError>> {
        // Boxed, as `receive_inner` says.
        Box::pin(async move {
            let retirement_bytes = self.state.feed.retirement_bytes(
                self.session.ns(),
                self.duty_target(),
                &entry.sender,
                &received.message.msg_id,
                entry.stored,
                read.tx.next_duty(self.state.commit.next_duty),
            )?;
            let released = entry
                .stored
                .is_some_and(|id| self.state.feed.is_released(id));
            let mut message = entry.to_received_message(&received, parked, released);
            // The kind's protocol judges the body and builds the effect; a kind no registered
            // protocol owns failed check 8 already.
            let Some(owner) = self.protocols.of_kind(&message.message.kind).cloned() else {
                return self.feed_custody().drop_processed(
                    entry,
                    &received,
                    8,
                    super::protocols::NO_OWNER.into(),
                    read,
                );
            };
            let mut body_drop = owner.protocol.check_body(&message).err();
            let mut tries = 0usize;
            // The claims read from the Dispatch at the step's request, for this entry.
            let mut fetched: Vec<([u8; 32], ClaimFetch)> = Vec::new();
            loop {
                let action = if let Some(reason) = body_drop.take() {
                    ApplyAction::DropMessage { reason }
                } else {
                    let (outcome, writes) = {
                        let store = self.session.owned_read_only();
                        let may_attempt = self.may_attempt(false).is_ok();
                        let mut cx = ReceiveContext::new(
                            self.context_state(),
                            &self.protocols,
                            &owner.name,
                            store.as_read_only(),
                            self.session.ns(),
                            may_attempt,
                            &fetched,
                            read.tx.pending_local(),
                            read.tx.pending_writes(),
                        )
                        .on_page(read.held_cursor)
                        .told(self.order.positions());
                        (owner.protocol.receive(&message, &mut cx), cx.into_writes())
                    };
                    let has_foreign_op = if let Outcome::Apply(effect) = &outcome {
                        let records = self.records();
                        writes.ops.iter().chain(&effect.ops).any(|(_, kind)| {
                            matches!(kind, OpKind::RecordPut(put) if records.foreign_put(&owner.name, put).is_some())
                        })
                    } else {
                        false
                    };
                    let step_ctx = OutcomeStep {
                        owner_name: &owner.name,
                        parked,
                        has_foreign_op,
                        current_data_epoch: self.state.own_doc.data_epoch(),
                        retirement_bytes,
                    };
                    self.feed_custody().resolve_outcome(
                        entry,
                        &received,
                        outcome,
                        writes,
                        step_ctx,
                        &mut read.tx,
                    )?
                };
                match action {
                    ApplyAction::Done(step) => return Ok(step),
                    ApplyAction::DropMessage { reason } => {
                        if !self.make_room(read, retirement_bytes).await? {
                            break;
                        }
                        return self
                            .feed_custody()
                            .drop_processed(entry, &received, 10, reason, read);
                    }
                    ApplyAction::NeedClaims(needs) => {
                        self.commit_read(read).await?;
                        match self.read_needs(&needs, &mut fetched).await? {
                            Needs::Read => continue,
                            Needs::Wait => return Ok(Step::Hold),
                            Needs::TooMany => {
                                self.feed_custody().park(
                                    entry,
                                    &received.plaintext,
                                    ParkReason::TooManyReads,
                                    &mut read.tx,
                                )?;
                                return Ok(Step::Pass);
                            }
                        }
                    }
                    ApplyAction::AwaitAdmission { local } => {
                        let custody = self
                            .park_waiting(
                                entry,
                                &received.plaintext,
                                ParkReason::AwaitingAdmission,
                                None,
                                &local,
                                read,
                            )
                            .await?;
                        read.admission_declined.insert(custody.id);
                        return Ok(Step::Pass);
                    }
                    ApplyAction::AwaitKey { data_epoch } => {
                        if let Some(step) =
                            self.await_key(entry, &received, data_epoch, read).await?
                        {
                            return Ok(step);
                        }
                    }
                    ApplyAction::TooLarge => break,
                    ApplyAction::CommitLocal {
                        local,
                        forget,
                        consume,
                        outcome_bytes,
                    } => {
                        if !self.make_room(read, outcome_bytes).await? {
                            break;
                        }
                        self.feed_custody()
                            .local_effect(entry, &received, &local, &forget, consume, read)?;
                        if !consume {
                            self.lanes.retry_refused_by(&entry.sender);
                        }
                        return Ok(Step::Pass);
                    }
                    ApplyAction::SendEffect(plan) => {
                        if !self.make_room(read, plan.outcome_bytes).await? {
                            break;
                        }
                        let sent = self
                            .send_effect(
                                entry,
                                &received,
                                plan.effect,
                                EffectWrites {
                                    records: &plan.records,
                                    deadlines: &plan.deadlines,
                                    forget: &plan.forget,
                                },
                                parked,
                                read,
                            )
                            .await?;
                        match self.feed_custody().resolve_sent(
                            entry,
                            &received,
                            sent,
                            tries,
                            EFFECT_TRIES,
                            read,
                        )? {
                            SentFollowUp::Done(step) => return Ok(step),
                            SentFollowUp::RetryConflict {
                                next_tries,
                                current,
                            } => {
                                tries = next_tries;
                                message.conflict = Some(current);
                                for (key, collection) in &plan.records {
                                    self.fetch_record(key, collection, None).await?;
                                }
                                for claim_key in &plan.claims {
                                    let lookup = self.read_claim_with_evidence(claim_key).await?;
                                    if let Some((_, fetch)) =
                                        fetched.iter_mut().find(|(k, _)| k == claim_key)
                                    {
                                        *fetch = lookup.into_fetch();
                                    }
                                }
                            }
                            SentFollowUp::FetchKeysAndHold => {
                                self.fetch_key_parts().await?;
                                return Ok(Step::Hold);
                            }
                            SentFollowUp::TooLarge => break,
                        }
                    }
                }
            }
            // Dispatch spec 8.2: an effect too large for the store is stored and passed.
            self.make_room(read, PARK_ROOM_BYTES).await?;
            self.feed_custody().park_and_refuse(
                entry,
                &received,
                ParkReason::EffectTooLarge,
                None,
                &mut read.tx,
            )?;
            Ok(Step::Pass)
        })
    }

    /// The reads a receive step asked for ([`Outcome::Need`]), added to `fetched`: each
    /// claim read and checked as [`App::read_claim`] reads it, its view kept in that call's
    /// own commit, which records no cursor move. At most [`MAX_CLAIM_READS`] claims for one
    /// entry, and each once.
    async fn read_needs(
        &mut self,
        needs: &[Need],
        fetched: &mut Vec<([u8; 32], ClaimFetch)>,
    ) -> Result<Needs, AppError> {
        let Some(new) = custody::plan_claim_needs(needs, fetched, MAX_CLAIM_READS) else {
            return Ok(Needs::TooMany);
        };
        for claim_key in new {
            let fetch = match self.read_claim_with_evidence(&claim_key).await {
                Ok(lookup) => lookup.into_fetch(),
                Err(error) => match custody::classify_claim_need_error(error) {
                    custody::ClaimNeedError::Refused(code) => ClaimFetch::Refused(code),
                    custody::ClaimNeedError::Wait => return Ok(Needs::Wait),
                    custody::ClaimNeedError::Propagate(error) => return Err(error),
                },
            };
            fetched.push((claim_key, fetch));
        }
        Ok(Needs::Read)
    }

    /// A receive step that waits for a scope key of `data_epoch` (Dispatch spec 3.5, 8.2).
    /// When a key the certificate is given is missing at that epoch, up to the current one,
    /// and no full bundle is asked for yet, the key bundle is fetched: the fetch asks for a
    /// full bundle if a key is still missing, so a key that never comes costs that one
    /// request, and later entries fetch nothing while it is asked for. `None` when the fetch
    /// brought the epoch's keys: the step runs again. After a fetch no other can come for
    /// the entry, since either the epoch's keys are held or a full bundle is asked for
    /// ([`App::key_may_come_by_fetch`]), so the step runs at most twice.
    /// Otherwise the entry is stored locally and passed at once, with no bounded wait
    /// ([`ParkReason::AwaitingKey`]); one stored already for the same epoch stays as it
    /// is. Nothing of the step is committed.
    async fn await_key(
        &mut self,
        entry: &Entry,
        received: &Received,
        data_epoch: u64,
        read: &mut Read,
    ) -> Result<Option<Step>, AppError> {
        if self.key_may_come_by_fetch(data_epoch) {
            if entry.stored.is_none() {
                self.commit_read(read).await?;
            }
            self.fetch_key_parts().await?;
            if self.holds_epoch_keys(data_epoch) {
                return Ok(None);
            }
        }
        let reason = ParkReason::AwaitingKey { data_epoch };
        // The keys its step ran with, so it is due again only once they change. While a
        // reopening is owed, which a key this page or this step's fetch took leaves until
        // the page's end, the record the step read may be one it opens: no count then, and
        // the entry, held while the reopening is owed, is due once it is done.
        let keys_at = if self.reader().exists(super::records::REOPEN_DUE).await? {
            None
        } else {
            Some(self.keys_held())
        };
        let custody = self
            .park_waiting(entry, &received.plaintext, reason, keys_at, &[], read)
            .await?;
        Ok(Some(if entry.stored.is_some() && custody.retained {
            Step::Hold
        } else {
            Step::Pass
        }))
    }

    /// Sign the effect's batch with the cursor move, keep it with what the answer commits,
    /// then send it (Dispatch spec 8.2: the effect and the cursor in one batch).
    fn send_effect<'a>(
        &'a mut self,
        entry: &'a Entry,
        received: &'a Received,
        effect: Effect,
        writes: EffectWrites<'a>,
        parked: bool,
        read: &'a mut Read,
    ) -> crate::transport::BoxFuture<'a, Result<Sent, AppError>> {
        // Boxed, as `receive_inner` says.
        Box::pin(async move {
            let (past_held, cursor_to) = custody::plan_cursor_to(parked, entry.seq, read.blocked);
            // Kept at a service time verified in this call ([`App::kept_stamp`]): the feed read
            // brought one; a retry of an entry stored locally may come before it, and reads
            // one, so an effect is never kept while the service can't be reached.
            self.fresh_service_time().await?;
            // Before the effect is kept, which says it may have been sent.
            if self.own_key_unchecked() {
                self.commit_read(read).await?;
            }
            self.check_own_key().await?;
            let batch = self.sign_ops(effect.ops, cursor_to)?;
            let pending = PendingEffect {
                body: batch.body().to_vec(),
                seq: entry.seq,
                sender: entry.sender,
                msg_id: received.message.msg_id.clone(),
                hash: received.hash(),
                accepted_at_ms: entry.accepted_at_ms,
                kind: received.message.kind.clone(),
                local: effect.local,
                cursor_to,
                past_held,
                generation: entry.generation,
                stored: entry.stored,
                deadlines: writes
                    .deadlines
                    .iter()
                    .map(|(claim_key, deadline)| {
                        (pubky_dispatch_core::enc::b64(claim_key), *deadline)
                    })
                    .collect(),
                kept_ms: self.kept_stamp(),
                forget: writes.forget.to_vec(),
                entry: KeptEntry {
                    receipt: entry.receipt,
                    cert: entry.cert.clone(),
                    plaintext: received.plaintext.encode(),
                },
            };
            // The collection name of a record the effect creates outside the protocol's
            // collections, until its write is answered: the Dispatch knows only its ID.
            for (key, collection) in writes.records {
                let records = self.records();
                if !records.collection_of_name(collection)
                    && records.held_for(key, None).await?.is_none()
                {
                    read.tx.put(&pending_name_key(key), &collection.name)?;
                }
            }
            // A kept effect over the store's value size can't be kept, so it isn't sent: the
            // same effect is refused again however often it is built (Dispatch spec 8.2).
            let kept = u64::try_from(encode(&pending)?.len()).unwrap_or(u64::MAX);
            if kept > MAX_VALUE_BYTES
                || !self
                    .make_room(
                        read,
                        kept.saturating_add(write_size(self.session.ns(), key::PENDING_EFFECT, 0)),
                    )
                    .await?
            {
                return Ok(Sent::TooLarge);
            }
            // Commit the read so far with the saved batch before sending it.
            let mut tx = read.take_tx(self.session.ns(), self.session.step_reload_flag());
            self.state
                .feed
                .stage_pending_effect(pending.clone(), &self.state.cursor, &mut tx)?;
            self.commit_with_scopes(tx).await?;
            self.run_effect(pending, &batch, EffectSendMode::FirstSend)
                .await
        })
    }

    /// Send a kept effect and commit its outcome: what its operations settle (a record
    /// write cached at the version its proof gives, a claim entry's proof and view kept),
    /// the processed pair, the protocol's local writes and the cursor. An own `attempt` in
    /// it then gets the checks of its proof (Dispatch wire 6.5 "Binding").
    fn run_effect<'a>(
        &'a mut self,
        pending: PendingEffect,
        batch: &'a Batch,
        mode: EffectSendMode,
    ) -> crate::transport::BoxFuture<'a, Result<Sent, AppError>> {
        // Boxed, as `receive_inner` says.
        Box::pin(async move {
            let submitted = match self.submit(batch).await {
                Ok(submitted) => submitted,
                Err(error) => {
                    return match custody::classify_effect_submit_error(error, mode, || {
                        self.answer_decides(Some(pending.kept_ms))
                    }) {
                        EffectSubmitErrorAction::CommitWithoutProofs => {
                            self.commit_effect(&pending, batch, &[], None).await?;
                            Ok(Sent::Applied)
                        }
                        EffectSubmitErrorAction::Uncertain => {
                            self.effect_uncertain(&pending).await?;
                            Ok(Sent::Uncertain)
                        }
                        EffectSubmitErrorAction::KeepAndReturnErr(error) => Err(error),
                        EffectSubmitErrorAction::DropAndReturn(sent) => {
                            let mut tx = self.tx()?;
                            self.state.feed.stage_drop_pending_effect(&mut tx)?;
                            self.commit(tx).await?;
                            Ok(sent)
                        }
                        EffectSubmitErrorAction::DropAndReturnErr(error) => {
                            let mut tx = self.tx()?;
                            self.state.feed.stage_drop_pending_effect(&mut tx)?;
                            self.commit(tx).await?;
                            Err(error)
                        }
                    };
                }
            };
            self.commit_effect(&pending, batch, &submitted.proofs, None)
                .await?;
            if mode != EffectSendMode::ResendEarlier {
                self.feed.note_effect_writes(batch, &submitted.proofs);
                self.check_attempts_of(batch, &submitted).await?;
            }
            Ok(Sent::Applied)
        })
    }

    /// The outcome of an applied effect, with the proofs its answer carried, if any: what
    /// its operations settle, the processed pair, the protocol's local writes and the
    /// cursor, in one commit, which also reports the message received.
    pub(super) async fn commit_effect(
        &mut self,
        pending: &PendingEffect,
        batch: &Batch,
        proofs: &[pubky_dispatch_core::chain::TransitionProof],
        historical: Option<&super::list_settlement::OldListWrites>,
    ) -> Result<(), AppError> {
        let now_ms = self.now();
        let mut tx = self.tx()?;
        let settles = PendingBatch {
            deadlines: pending.deadlines.clone(),
            ..PendingBatch::default()
        };
        let reader = self.reader();
        let epoch = FeedEpoch::from_doc(&self.state.own_doc);
        let lists_manage = self.state.cert.has_permission(Permission::ListsManage);
        for (index, op) in batch.ops().iter().enumerate() {
            if let Some(plan) = historical
                && let Some(write) = plan.get(op, index)
            {
                super::batch::settle_old_op(&reader, epoch, lists_manage, op, write, &mut tx)
                    .await?;
            } else {
                self.settle_op(op, proofs.get(index), &settles, &mut tx)
                    .await?;
            }
        }
        let (mut custody, cursor, chain, put_back_limit) = self.feed_custody_for_effect();
        custody.commit_effect_tail(cursor, chain, pending, put_back_limit, now_ms, &mut tx)?;
        self.lanes.retry_refused_by(&pending.sender);
        self.commit_with_scopes(tx).await
    }

    /// A kept effect answered `409 stale_generation` past the window in which that answer
    /// means it was never applied (Dispatch spec 12.5 "Kept batches"): the service may have
    /// forgotten a batch it applied, so the effect goes and is never built again. Its entry
    /// is stored and passed, and the protocol told, in the commit that drops it
    /// ([`FeedCustody::effect_uncertain`]).
    async fn effect_uncertain(&mut self, pending: &PendingEffect) -> Result<(), AppError> {
        let mut tx = self.tx()?;
        let (mut custody, cursor, _, put_back_limit) = self.feed_custody_for_effect();
        custody.effect_uncertain(cursor, pending, put_back_limit, &mut tx)?;
        self.commit(tx).await
    }

    /// A kept effect from before a crash or a lost answer: sent again, the same bytes.
    async fn resume_pending_effect(&mut self) -> Result<(), AppError> {
        let Some(pending) = self.state.feed.pending_effect().cloned() else {
            return Ok(());
        };
        let batch = Batch::from_body(pending.body.clone())?;
        // Past the window no answer tells whether it was applied, at any generation: a
        // retry after the service dropped its proofs gets `409 conflict`, and a forgotten
        // ID takes the same bytes as new. It isn't sent again; its entry is stored as
        // uncertain (Dispatch wire 6.4 step 5, Dispatch spec 12.5 "Kept batches"). Past it by
        // the clocks at hand is past it; only a "still inside" needs a fresh service time.
        if !self.answer_decides(Some(pending.kept_ms)) {
            return self.effect_uncertain(&pending).await;
        }
        self.fresh_service_time().await?;
        if !self.answer_decides(Some(pending.kept_ms)) {
            return self.effect_uncertain(&pending).await;
        }
        let mode =
            if super::batch_generation(&batch).is_some_and(|g| g < self.state.meta.generation) {
                EffectSendMode::ResendEarlier
            } else {
                EffectSendMode::ResendCurrent
            };
        match self.run_effect(pending, &batch, mode).await? {
            Sent::Applied => {}
            // The entry is read again from the cursor, which didn't pass it, or from the
            // local store, and its effect built again.
            Sent::Conflict(_)
            | Sent::StaleEpoch
            | Sent::Quota
            | Sent::Refused(_)
            | Sent::Uncertain
            // Only a first send that can't be kept is too large; a kept effect was kept.
            | Sent::TooLarge => {}
        }
        Ok(())
    }

    /// Select bounds including the new input. Commit the selection and any designated
    /// owner-local writes together before passing the cursor (Dispatch spec 8.2).
    async fn park_waiting(
        &mut self,
        entry: &Entry,
        plaintext: &MessagePlaintext,
        reason: ParkReason,
        keys_at: Option<u64>,
        local: &[LocalWrite],
        read: &mut Read,
    ) -> Result<Custody, AppError> {
        let ctx = super::unverified::WaitingContext {
            own_identity: &self.state.meta.identity,
            ns: self.session.ns(),
            duty: self.duty_target(),
        };
        let (id, change) = super::unverified::prepare_waiting_change(
            &self.state.feed,
            ctx,
            read.tx.next_duty(self.state.commit.next_duty),
            super::unverified::WaitingEntryInput {
                stored: entry.stored,
                receipt: entry.receipt,
                seq: entry.seq,
                generation: entry.generation,
                sender: entry.sender,
                cert: &entry.cert,
                accepted_at_ms: entry.accepted_at_ms,
                plaintext,
                reason,
                keys_at,
                local,
            },
            self.highest_service_time(),
        )?;
        let retained = change.retained(id);
        if !self.make_room(read, change.size()).await? {
            return Err(crate::store::BatchError::BatchTooLarge {
                size: change.size().saturating_add(ENTRY_RESERVE_BYTES),
                cap: MAX_BATCH_BYTES,
            }
            .into());
        }
        change.stage_into(&mut self.state.feed, &mut read.tx)?;
        Ok(Custody { id, retained })
    }

    /// Room in the read's commit for `bytes` more, with what processing an entry adds: when
    /// the read's writes so far and `bytes` would be over the store's batch size, the read's
    /// writes are committed first, with the cursor, as before a kept effect. `false` when
    /// `bytes` alone wouldn't fit one commit.
    async fn make_room(&mut self, read: &mut Read, bytes: u64) -> Result<bool, AppError> {
        match read.prepare_room(
            bytes,
            self.session.ns(),
            self.session.step_reload_flag(),
            &self.state.cursor,
            &mut self.order,
        )? {
            RoomCommit::TooLarge => Ok(false),
            RoomCommit::Fits => Ok(true),
            RoomCommit::CommitFirst(tx) => {
                self.commit_with_scopes(*tx).await?;
                Ok(true)
            }
        }
    }

    /// Commit the read's completed work before starting a separately retained notice.
    async fn commit_read(&mut self, read: &mut Read) -> Result<(), AppError> {
        let tx = match read.checkpoint(
            self.session.ns(),
            self.session.step_reload_flag(),
            &self.state.cursor,
            &mut self.order,
        )? {
            Some(tx) => tx,
            None if self.session.has_dirty_observations() => self.tx()?,
            None => return Ok(()),
        };
        self.commit_with_scopes(tx).await
    }

    /// Entries stored locally, checked and applied again now (Dispatch spec 8.2); the cursor is
    /// past them. One that waits for a scope key is due only once the app holds every key of
    /// its epoch the certificate is given ([`App::holds_epoch_keys`]): until then it costs
    /// a read nothing.
    ///
    /// At most [`PARKED_RETRIES_PER_READ`] each read, starting where the last read stopped
    /// and going round, so none waits for ever behind others the store keeps failing. An entry
    /// whose sender's document the app waits for isn't tried until it comes, and then before
    /// the others ([`StoredTurn`]).
    ///
    /// Past the call's time budget it stops once it has tried one, and the round moves on
    /// only past the entries it reached: the next read starts at the first one it left. So
    /// with the budget spent at every read, each read still tries one entry, and every
    /// entry due is tried within two rounds of one read per entry. No `more` is said for
    /// them: an entry the store keeps failing comes again at every read, so the host's next
    /// read, not one at once, tries it.
    async fn retry_parked(
        &mut self,
        budget: Option<&super::CallBudget>,
        admission_declined: &mut BTreeSet<u64>,
    ) -> Result<(), AppError> {
        let gaps = self.key_gaps();
        let keys_held = self.keys_held();
        // An entry that waits for a key may read the records a reopening still owes: it
        // waits for that too, its count of keys untouched, so it is due once it is done.
        let reopen_owed = self.reader().exists(super::records::REOPEN_DUE).await?;
        // The parked map yields unique local IDs in ascending order.
        let due = self
            .state
            .feed
            .due_parked(|epoch| gaps.covers(epoch), keys_held, reopen_owed);
        self.peer_requests
            .keep_stored(|id| due.binary_search_by_key(&id, |&(due, _)| due).is_ok());
        let retries = ParkedRetries::new(due, |id| self.peer_requests.turn_of(id));
        self.await_stored_senders(&retries.waiting).await?;
        if retries.first.is_empty() && retries.regular.is_empty() {
            return Ok(());
        }
        let before = self.state.feed.parked_round();
        let (ids, round) = retries.turn(before, PARKED_RETRIES_PER_READ);
        // Committed before the retries, so an entry whose retry fails the read doesn't
        // hold the round at it.
        {
            let mut tx = self.tx()?;
            if self.state.feed.stage_parked_round(round, &mut tx)? {
                self.commit(tx).await?;
            }
        }
        let given = ids.len();
        let reached = self.retry_stored(ids, budget, admission_declined).await?;
        self.peer_requests.stored_tried();
        if reached < given {
            let next_round = retries.turn(before, reached).1;
            let mut tx = self.tx()?;
            if self.state.feed.stage_parked_round(next_round, &mut tx)? {
                self.commit(tx).await?;
            }
        }
        Ok(())
    }

    /// The entries stored locally at `ids`, each checked and applied again in a commit of
    /// its own. Past the call's time budget, once one is tried, it stops: the rest go at a
    /// later read. Returns how many of `ids` it reached, in order, those it passed over
    /// included.
    async fn retry_stored(
        &mut self,
        ids: Vec<u64>,
        budget: Option<&super::CallBudget>,
        admission_declined: &mut BTreeSet<u64>,
    ) -> Result<usize, AppError> {
        let given = ids.len();
        for (index, id) in ids.into_iter().enumerate() {
            if index > 0 && budget.is_some_and(|budget| self.spent(budget)) {
                return Ok(index);
            }
            let Some((entry, plaintext)) = self
                .state
                .feed
                .prepare_stored_retry(&mut self.peer_requests, id)?
            else {
                continue;
            };
            let seq = entry.seq;
            let mut read = Read::new(self.tx()?, None);
            let step = self
                .check_and_apply(&entry, plaintext, true, &mut read)
                .await?;
            admission_declined.append(&mut read.admission_declined);
            self.commit(read.tx).await?;
            self.peer_requests.try_ended(id);
            self.reopen_if_due().await?;
            if step == Step::Pass && !self.state.feed.parked().contains_key(&id) {
                self.events.push(AppEvent::Unparked { seq, stored_id: id });
            }
        }
        Ok(given)
    }

    // ---------------------------------------------------------------------------------
    // Entries the app can't read

    /// Hand a re-send to the protocol once per item when eligible; returns whether it was
    /// asked now.
    async fn ask_resend_if(
        &mut self,
        seq: u64,
        needed: Option<ResendNeeded>,
        read: &mut Read,
    ) -> Result<bool, AppError> {
        let Some(needed) = needed else {
            return Ok(false);
        };
        if self.state.feed.asked().contains(&seq) {
            return Ok(false);
        }
        self.commit_read(read).await?;
        // A protocol not asked yet is owed the call, and asked by a later read.
        self.hand_call(seq, OwedCall::from(&needed), read).await
    }

    /// Hand a call about the feed item at `seq` to every protocol, in registration order,
    /// each answer committed under that protocol's prefix with its remaining owners and
    /// progress. The intent is kept first, with the item's other obligations; successful
    /// callbacks never have to share one bounded transaction (Dispatch spec 8.3). A protocol
    /// that fails it, or that isn't told through everything before the item
    /// ([`App::may_tell`]), has the call kept for it (Dispatch spec 8.3). Whether every
    /// protocol took it now.
    async fn hand_call(
        &mut self,
        seq: u64,
        call: OwedCall,
        read: &mut Read,
    ) -> Result<bool, AppError> {
        let protocols: Vec<super::protocols::Registered> = self.protocols.iter().cloned().collect();
        let mut owed_to = self.protocols.names();
        let generation = self.state.cursor.generation;
        let at = call.stored_at(generation, seq);
        read.tx.put(
            &at,
            &Owed {
                to: owed_to.clone(),
                call: call.clone(),
            },
        )?;
        if call.held_gap(seq).is_none() {
            self.state.feed.stage_asked(
                seq,
                matches!(call, OwedCall::Missed { .. }),
                &mut read.tx,
            )?;
        }
        self.commit_read(read).await?;
        let reader = self.reader();
        for registered in protocols {
            // In step with the item, or waiting only for the listing the `missed` item
            // before it owes, which this one owes too.
            if !self.may_tell(&registered.name) && !read.run.contains(&registered.name) {
                continue;
            }
            let mut tx = self.tx()?;
            let epoch = self.state.feed_epoch();
            let cursor = self.state.cursor;
            let lists_manage = self.state.cert.has_permission(Permission::ListsManage);
            let duty = self.state.commit.duty_target(&self.protocols);
            // A listing at this item still holds the position, even when its notice took.
            let update_told = !read.left.contains(&registered.name);
            let staged = owed::stage_owed_owner(
                owed::OwedDelivery {
                    place: owed::OwedPosition {
                        reader: &reader,
                        epoch,
                        cursor,
                        at: &at,
                        position: (generation, seq),
                    },
                    duty,
                    lists_manage,
                    call: &call,
                },
                (&registered.name, registered.protocol.as_ref()),
                &mut owed_to,
                &mut self.order,
                update_told,
                None,
                &mut tx,
            )
            .await?;
            if !staged {
                continue;
            }
            self.commit(tx).await?;
        }
        if owed_to.is_empty() {
            return Ok(true);
        }
        for name in &owed_to {
            read.run.remove(name);
        }
        owed::stage_owe(
            &mut self.feed,
            &mut self.order,
            self.state.cursor.generation,
            seq,
            owed_to,
            call,
            read,
        )?;
        Ok(false)
    }

    /// Note a gap in the chain, the last item verified before it at `verified_seq`, in `tx`:
    /// the items the Dispatch dropped never come (Dispatch spec 8.3). With `list`, every
    /// protocol is owed a listing of its collections, for the record writes among them. It is
    /// owed outside the feed, so it comes before anything else handed and takes no protocol
    /// back to a position before it. A page from before the checkpoint at `checkpoint_seq`
    /// counts for nothing in it: it may lack those writes too. The deny list changes among them are a gap in that
    /// list's history, after what the protocols were told: a page a read stopped in can have
    /// verified more. Whether that gap was noted now ([`App::note_deny_gap`]).
    pub(crate) async fn note_chain_gap(
        &self,
        (verified_seq, checkpoint_seq): (u64, u64),
        list: bool,
        tx: &mut Tx,
    ) -> Result<bool, AppError> {
        if list {
            let checkpoint = FeedPosition {
                generation: self.state.cursor.generation,
                seq: checkpoint_seq,
            };
            let owed = super::records::list_due_in(&self.reader(), tx).await?;
            let upload = match owed.upload {
                Some(earlier) => super::uploaded::latest_upload(
                    self.state.own_doc.generation(),
                    self.state.own_doc.body().recovery_from,
                    checkpoint,
                    earlier,
                )?,
                None => checkpoint,
            };
            let names = self.protocols.names();
            let due = super::records::ListDue {
                to: names.into_iter().map(|name| (name, None)).collect(),
                upload: Some(upload),
            };
            super::records::put_list_due(tx, &due)?;
        }
        let seq = verified_seq.min(self.order.furthest_told(
            self.state.feed_epoch(),
            self.state.cursor,
            &self.protocols,
        ));
        self.note_deny_gap(self.state.cursor.generation, seq, tx)
            .await
    }

    /// Note a gap in the deny list's history after `generation` and `seq`, in `tx`, for an
    /// app holding `lists.read`: every protocol is told of it, with the lists read after it,
    /// before anything later ([`super::Protocol::deny_list_gap`]). The earliest gap owed is kept.
    /// Every gap noted is told to every protocol, also at a position a gap was told at
    /// before and to a protocol that took a gap still owed to another: that gap's list may
    /// predate what this one covers, and a gap told again only sets the same state.
    /// Whether one was noted now.
    pub(crate) async fn note_deny_gap(
        &self,
        generation: u64,
        seq: u64,
        tx: &mut Tx,
    ) -> Result<bool, AppError> {
        owed::stage_deny_gap(
            &self.reader(),
            &self.protocols,
            self.state.cert.has_permission(Permission::ListsRead),
            generation,
            seq,
            tx,
        )
        .await
    }

    /// A deny list gap owed, told now, after the owed calls and before anything later
    /// (Dispatch spec 8.3).
    ///
    /// The gap of the app's own list read is told from that read's answer while it stands
    /// ([`super::admission::take_own_lists`]): no request is made, and the copy, taken from the
    /// same answer, stays complete.
    ///
    /// For every other gap the lists are read (`GET /allow`), however long the copy of the
    /// lists waits after one too large for a commit, and the gap is told with the deny list
    /// they give, in a commit of its own. The copy of the lists is then replaced
    /// from the same answer, best effort. Completing the gap deletes `lc/lists_at` in the
    /// same commit: only the replacement can mark the new baseline complete. A failed
    /// replacement leaves it unknown, so the next read owes a gap again unless a whole
    /// copy was too large ([`super::admission::refresh_lists_if_owed`]). A read that fails or is
    /// refused
    /// leaves the gap owed and the read held; only an answer that verifies but can't be
    /// read, or refuses with a code this client doesn't know, tells the gap without the
    /// list (`list_read` false). Such a
    /// protocol is told `list_read` false at each read for as long as the answer can't be
    /// read, and the list once it can.
    /// Whether a gap is still owed.
    async fn tell_deny_gap_if_owed(&mut self) -> Result<bool, AppError> {
        if !self.state.cert.has_permission(Permission::ListsRead) {
            return Ok(false);
        }
        let Some(owed) = self.reader().get::<OwedGap>(DENY_GAP).await? else {
            return Ok(false);
        };
        // Every current gap is owed to every registered protocol, including after a
        // partial pass. Validate the complete set before any callback (Dispatch spec 8.3).
        owed::validate_deny_gap_owners(&owed, &self.protocols)?;
        // A gap goes to every protocol after everything at or before it: while a call or a
        // listing from there is kept for one, the gap waits, and the read holds for every
        // protocol, as for a deny list change one of them can't take yet. A protocol told
        // less, with nothing kept, isn't waited for: only the feed would take it further, and
        // that is read once the gap is told (Dispatch spec 8.3).
        let through = self.feed_order(owed.generation, owed.seq);
        if !owed.to.iter().all(|name| {
            self.order.ready_at(
                self.state.feed_epoch(),
                self.state.cursor,
                &self.state.holds,
                name,
                through,
                Handover::Gap,
            )
        }) {
            return Ok(true);
        }
        let (generation, seq) = (owed.generation, owed.seq);
        let reader = self.reader();
        let own = super::admission::take_own_lists(
            &mut self.own_lists,
            self.state.chain.as_ref(),
            self.state.cursor.generation,
            &reader,
        )
        .await?;
        let from_own = own.is_some();
        let list = if from_own {
            None
        } else {
            let result = self.client.observed_allow().await;
            match self.take(result).await {
                Ok(list) => Some(list),
                Err(error) => match owed::classify_deny_gap_fetch_error(error) {
                    owed::DenyGapFetchError::WithoutList => None,
                    owed::DenyGapFetchError::RetryLater => {
                        self.feed.note_read_short();
                        return Ok(true);
                    }
                    owed::DenyGapFetchError::Propagate(error) => return Err(error),
                },
            }
        };
        // While a provider loss's list upload is still owed, the new service's list doesn't
        // yet hold this app's own deny entries, which the read sends after its feed: the gap
        // tells them too, the list as the upload makes it. An entry is never told late, only
        // perhaps early, which narrows (Dispatch spec 8.3, 12.6 step 2).
        let extra = if self
            .loss_record()
            .await?
            .is_some_and(|loss| loss.step <= super::recovery::RecoveryStep::Lists)
        {
            Some(super::recovery::lists::read_contributed_denies(&self.reader()).await?)
        } else {
            None
        };
        let gap = owed::build_deny_list_gap(
            generation,
            seq,
            own,
            list.as_ref().map(|obs| obs.list.deny.as_slice()),
            extra,
        );
        // Each protocol owed the gap commits its own response. One that fails keeps the
        // gap owed to every one of them, and the read holds.
        let mut tx = self.tx()?;
        let mut failed_any = false;
        for name in owed.to.iter().cloned() {
            // The original gap stays owed to all until a complete pass takes one answer.
            // Commit the preceding callback (or pending dirty service-time observation) before
            // invoking another protocol callback.
            if self.has_commit_work(&tx) {
                self.commit(tx).await?;
                tx = self.tx()?;
            }
            let Some(protocol) = self.protocols.get(&name).cloned() else {
                return Err(AppError::Store(crate::error::StoreError::Corrupt));
            };
            let Ok(writes) = protocol.deny_list_gap(&gap) else {
                failed_any = true;
                continue;
            };
            self.duty_target().stage_protocol_writes_or_refuse(
                name,
                writes,
                || KeptRefusal::DenyGap { generation, seq },
                &mut tx,
            )?;
        }
        let still_owed = owed::stage_deny_gap_outcome(
            generation,
            seq,
            owed.to,
            failed_any,
            from_own,
            list.is_some(),
            &mut tx,
        )?;
        self.commit(tx).await?;
        if still_owed || from_own {
            return Ok(still_owed);
        }
        // The copy from the same answer, best effort: one too large for a commit keeps its
        // mark, and the read goes on, the gap told.
        if let Some(list) = list {
            let app_id = self.state.meta.app_id;
            let mut writer = self.commit_writer();
            match super::admission::commit_take_lists(app_id, &list, &mut writer).await {
                Ok(()) | Err(AppError::Store(crate::error::StoreError::TooLarge { .. })) => {}
                Err(error @ (AppError::Alarm(_) | AppError::Store(_))) => return Err(error),
                Err(_) => {}
            }
        }
        Ok(false)
    }

    /// What a deny list operation is, checked as Dispatch wire 6.2 has it: the identity's
    /// own, signed by an app of the identity whose certificate holds `lists.manage`, and
    /// not after that app's `distrust_from` (Dispatch spec 12.2). Wire 6.2 gives the signer
    /// no deny list operation. The body alone is the service's word.
    ///
    /// A writer whose certificate the app doesn't hold has the own directory read for it,
    /// once a read. A read that fails leaves the operation unverified for now; one that
    /// answers without the writer leaves it unverifiable, as for a writer revoked since.
    async fn check_deny_op(
        &mut self,
        doc: &SignedDoc,
        body: &pubky_dispatch_core::ops::OpBody,
        at_ms: u64,
        tx: &Tx,
        directory_answer: &mut Option<bool>,
    ) -> Result<DenyCheck, AppError> {
        let identity = self.state.meta.identity;
        let writer = match owed::check_deny_op_header(body, identity) {
            Ok(writer) => writer,
            Err(reason) => return Ok(DenyCheck::NotGenuine(reason)),
        };
        let mut certs = super::writer_certs::writer_certs_held_cached(
            &self.reader(),
            &self.state.meta,
            &self.state.cert,
            self.kept_renewal(),
            &self.state.checked,
            &writer,
            &mut super::writer_certs::WriterCertCache::default(),
        )
        .await?;
        certs.extend(super::records::store::pending_certs(
            identity,
            &self.state.checked,
            tx,
            &writer,
        ));
        if certs.is_empty() {
            let answered = match *directory_answer {
                Some(answered) => answered,
                None => {
                    // Only what may pass later unchanged leaves the change to be checked
                    // again; anything else is the read's error, so a revocation, a key
                    // change, an erasure or a move is followed (`App::take_over`).
                    let answered = match self.refresh_own_apps().await {
                        Ok(()) => true,
                        Err(error)
                            if may_pass_unchanged(&error)
                                && !self.must_propagate_refresh_error(&error) =>
                        {
                            false
                        }
                        Err(error) => return Err(error),
                    };
                    *directory_answer = Some(answered);
                    answered
                }
            };
            certs = super::writer_certs::writer_certs_held_cached(
                &self.reader(),
                &self.state.meta,
                &self.state.cert,
                self.kept_renewal(),
                &self.state.checked,
                &writer,
                &mut super::writer_certs::WriterCertCache::default(),
            )
            .await?;
            if certs.is_empty() {
                return Ok(if answered {
                    DenyCheck::Unverifiable
                } else {
                    DenyCheck::NotYet
                });
            }
        }
        Ok(owed::verify_deny_op_certs(
            doc,
            writer,
            identity,
            at_ms,
            &certs,
            &self.state.own_doc,
        ))
    }

    /// A deny list operation the feed shows in full, at `seq`: checked, then applied to the
    /// copy of the lists and handed to the protocol, refused with an event, owed for a
    /// later check, or noted as a gap in the deny list's history (Dispatch spec 8.3).
    async fn take_deny_op(
        &mut self,
        doc: &SignedDoc,
        body: &pubky_dispatch_core::ops::OpBody,
        change: DenyListChange,
        read: &mut Read,
        directory_answer: &mut Option<bool>,
    ) -> Result<(), AppError> {
        // A change past a held entry, handed at an earlier read: the cursor stays before
        // the entry, so the feed shows it again (Dispatch spec 8.2).
        if self.state.feed.seen().contains(&change.seq) {
            return Ok(());
        }
        match self
            .check_deny_op(doc, body, change.at_ms, &read.tx, directory_answer)
            .await?
        {
            DenyCheck::Genuine => {
                if !self.state.cert.has_permission(Permission::ListsRead) {
                    apply_list_change(
                        &self.reader(),
                        FeedEpoch::from_doc(&self.state.own_doc),
                        self.state.cert.has_permission(Permission::ListsManage),
                        ListKey::Deny(&change.pubky),
                        change.added,
                        ListPlacement::At(FeedPosition {
                            generation: change.generation,
                            seq: change.seq,
                        }),
                        &mut read.tx,
                    )
                    .await?;
                } else {
                    self.commit_read(read).await?;
                    self.hand_call(change.seq, OwedCall::from(&change), read)
                        .await?;
                }
            }
            DenyCheck::NotGenuine(reason) => {
                self.events.push(AppEvent::DenyListChangeRefused {
                    generation: change.generation,
                    seq: change.seq,
                    reason: reason.into(),
                });
            }
            DenyCheck::NotYet => {
                let call = OwedCall::DenyUnverified {
                    generation: change.generation,
                    seq: change.seq,
                    pubky: change.pubky,
                    added: change.added,
                    at_ms: change.at_ms,
                    op: doc.clone(),
                };
                let to = self.protocols.names();
                owed::stage_owe(
                    &mut self.feed,
                    &mut self.order,
                    self.state.cursor.generation,
                    change.seq,
                    to,
                    call,
                    read,
                )?;
                self.feed.note_read_short();
            }
            DenyCheck::Unverifiable => {
                if self
                    .note_deny_gap(
                        change.generation,
                        change.seq.saturating_sub(1),
                        &mut read.tx,
                    )
                    .await?
                {
                    read.held_after = true;
                    self.feed.note_read_short();
                }
            }
        }
        if read.blocked.is_some_and(|b| b < change.seq) {
            self.state.feed.stage_mark_seen(change.seq, &mut read.tx)?;
        }
        Ok(())
    }

    /// Compare two positions of the feed, such as those of two received entries
    /// ([`ReceivedMessage::position`]), in feed order (Dispatch spec 8.3): the order in
    /// which the app reads the items and hands its protocols the calls it owes them. A
    /// protocol orders what it keeps by it, never by the `(generation, seq)` pair, which
    /// puts an entry read before a move after one read since. `None` where the app can't
    /// tell: the protocol then holds whatever depends on the order.
    ///
    /// The order is the app's, as its newest own `identity.json` tells it:
    /// - **One generation:** by `seq`.
    /// - **Within the current sequence** the positions compare by `seq` alone, whatever
    ///   generation names them: a cooperative move and a key change in place continue it.
    /// - **A sequence a provider loss ended** comes before the current one, and before a
    ///   generation past the newest own `identity.json`.
    /// - **Otherwise**, two generations of which the app doesn't know whether a loss
    ///   separates them: of lost sequences (the newest `identity.json` names only the newest
    ///   loss, and a lost sequence may have spanned a move), or past the newest own
    ///   `identity.json` the app follows, as a restore in place may carry. Where their
    ///   generations and their `seq`s order them the same way, that is the order, either way;
    ///   where they disagree, `None`.
    ///
    /// An order given before a provider loss may be unknown after it, since positions of the
    /// sequence it ended no longer compare by `seq` alone: a protocol that keeps an order it
    /// took compares again after a loss ([`super::Protocol::provider_lost`]).
    pub fn received_order(&self, a: FeedPosition, b: FeedPosition) -> Option<std::cmp::Ordering> {
        self.state.received_order(a, b)
    }

    /// A `missed` item, with its first and last acceptance times when both parse.
    async fn handle_missed(
        &mut self,
        seq: u64,
        entries: u64,
        accepted: Option<(u64, u64)>,
        read_at_ms: u64,
        read: &mut Read,
    ) -> Result<Step, AppError> {
        if self.state.feed.asked().contains(&seq) {
            return Ok(Step::Pass);
        }
        let Some((from, until)) = accepted else {
            // The service writes the item: one whose times don't parse asks for no re-send,
            // but still owes the listing (Dispatch spec 8.2, wire 7.4.4).
            self.state.feed.stage_asked(seq, false, &mut read.tx)?;
            self.owe_item_listing(seq, true, None, read).await?;
            return Ok(Step::Pass);
        };
        self.commit_read(read).await?;
        let accepted_from_ms = from.max(resend_floor(&self.state.cursor));
        let call = OwedCall::from(MissedEntries {
            read_at_ms,
            seq,
            entries,
            accepted_from_ms,
            accepted_until_ms: until.max(accepted_from_ms),
        });
        self.owe_item_listing(seq, true, None, read).await?;
        self.hand_call(seq, call, read).await?;
        self.events.push(AppEvent::Missed { seq, entries });
        Ok(Step::Pass)
    }

    // ---------------------------------------------------------------------------------
    // Chain items

    async fn handle_chain(
        &mut self,
        item: &ChainItem,
        envelope: &ChainEnvelope,
        page_time_ms: u64,
        read: &mut Read,
        directory_answer: &mut Option<bool>,
    ) -> Result<Step, AppError> {
        self.check_chain_item(item, envelope).await?;
        let identity = self.state.meta.identity;
        let me = self.state.meta.app_id;
        match item.item_type {
            ItemType::Identity => {
                let Ok(doc) = IdentityDoc::verify(&item.item, &identity) else {
                    return Ok(Step::Pass);
                };
                let follow_up = self
                    .stage_own_identity(
                        doc,
                        Some((envelope.generation, item.seq)),
                        &mut read.tx,
                        &mut read.copies,
                    )
                    .await?;
                if let super::identity::RenewalAction::Adopt(at) = follow_up.renewal {
                    self.commit_read(read).await?;
                    self.adopt_renewal(at).await?;
                }
                Ok(match follow_up.update {
                    IdentityUpdate::Stop => Step::Stop,
                    IdentityUpdate::Unchanged | IdentityUpdate::Current => Step::Pass,
                })
            }
            ItemType::Op => {
                let Ok(op) = SignedOp::peek(&item.item) else {
                    return Ok(Step::Pass);
                };
                let body = op.body();
                if let OpKind::DenyPut { pubky } | OpKind::DenyDelete { pubky } = &body.kind {
                    // The copy is shared: no protocol may see this change while another
                    // still has an earlier message to take (Dispatch spec 8.3).
                    if !self.may_tell_of(None) {
                        return Ok(Step::Stop);
                    }
                    let change = DenyListChange {
                        generation: envelope.generation,
                        seq: item.seq,
                        pubky: *pubky,
                        added: matches!(body.kind, OpKind::DenyPut { .. }),
                        at_ms: envelope.server_time,
                    };
                    // A change whose kept call every protocol took before the cursor got
                    // here: the copy of the lists took it with the call.
                    if self.state.feed.asked().contains(&item.seq) {
                        return Ok(Step::Pass);
                    }
                    let body = body.clone();
                    self.take_deny_op(&item.item, &body, change, read, directory_answer)
                        .await?;
                    return Ok(Step::Pass);
                }
                self.note_list_op(
                    body,
                    FeedPosition {
                        generation: envelope.generation,
                        seq: item.seq,
                    },
                    &mut read.tx,
                )
                .await?;
                match &body.kind {
                    OpKind::ReceiveKeyPut { record } if body.app_id == Some(me) => {
                        match self
                            .own_registration(item.seq, envelope.server_time, record, &mut read.tx)
                            .await?
                        {
                            RegistrationStep::Continue => Ok(Step::Pass),
                            RegistrationStep::Stop => Ok(Step::Stop),
                            RegistrationStep::Pause(pause) => {
                                read.pause = Some(pause);
                                Ok(Step::Stop)
                            }
                        }
                    }
                    OpKind::KeyBundlePut(put)
                        if put.target_app_id == me && body.app_id.is_none() =>
                    {
                        // Fetched before the cursor passes the part (Dispatch spec 3.5). A
                        // part stored after the full-bundle request answers it.
                        // The fetch may ask for a full bundle, a write.
                        if self.own_key_unchecked() {
                            self.commit_read(read).await?;
                        }
                        super::keys::note_part_stored(&mut self.state.bundle, envelope.server_time);
                        self.fetch_key_parts().await?;
                        Ok(Step::Pass)
                    }
                    OpKind::CertPut {
                        target_app_id,
                        cert,
                    } if *target_app_id == me && body.app_id.is_none() => {
                        let state = &mut *self.state;
                        super::renewal::KeptRenewal::note_from_feed(
                            &mut state.renewal,
                            &state.meta.identity,
                            &state.cert,
                            cert,
                            (envelope.generation, item.seq),
                            &mut read.tx,
                        )?;
                        Ok(Step::Pass)
                    }
                    // A record write is judged and marked for the protocol of its collection:
                    // one that protocol isn't told through everything before is held, as
                    // its entries are, the cursor staying before it (Dispatch spec 8.3,
                    // `App::may_tell`).
                    OpKind::RecordPut(_)
                    | OpKind::Claim(_)
                    | OpKind::AppPut { .. }
                    | OpKind::AllowPut { .. }
                    | OpKind::AllowDelete { .. }
                    | OpKind::DenyPut { .. }
                    | OpKind::DenyDelete { .. } => {
                        let waits = self
                            .feed_shared_item(
                                &op,
                                item.proof.as_ref(),
                                envelope,
                                page_time_ms,
                                &mut read.tx,
                            )
                            .await?;
                        if waits
                            && let OpKind::RecordPut(put) = &body.kind
                            && let Some(hold) = self.state.holds.put_backs_at_key(&put.key).next()
                        {
                            read.left.insert(hold.observation.owner.clone());
                        }
                        Ok(if waits { Step::Hold } else { Step::Pass })
                    }
                    _ => Ok(Step::Pass),
                }
            }
            ItemType::Service => {
                // Transitions of an earlier generation came with a move, signed by the
                // service of their generation.
                let kept = read.copies.kept_keys.get(&envelope.generation).copied();
                let service_key = match kept {
                    Some(key) => Some(key),
                    None => self.service_key_of(envelope.generation).await?,
                };
                let Some(service_key) = service_key else {
                    return Ok(Step::Pass);
                };
                let Ok(transition) = ServiceTransition::verify(&item.item, &service_key, &identity)
                else {
                    return Ok(Step::Pass);
                };
                match transition {
                    ServiceTransition::ReplyAdd {
                        pubky,
                        code_hash,
                        at,
                    } => {
                        use pubky_dispatch_core::admission::{ReplyGrant, ReplyOrigin};
                        let grant = ReplyGrant {
                            origin: ReplyOrigin::Invite(code_hash),
                            at,
                            last_used: None,
                        };
                        apply_list_change(
                            &self.reader(),
                            FeedEpoch::from_doc(&self.state.own_doc),
                            self.state.cert.has_permission(Permission::ListsManage),
                            ListKey::Reply(&pubky, Some(grant)),
                            true,
                            ListPlacement::At(FeedPosition {
                                generation: envelope.generation,
                                seq: item.seq,
                            }),
                            &mut read.tx,
                        )
                        .await?;
                        Ok(Step::Pass)
                    }
                    ServiceTransition::Leave { app_id, at }
                    | ServiceTransition::Revoke { app_id, at } => {
                        if app_id == me {
                            self.events.push_once(AppEvent::Removed);
                            self.feed.note_read_short();
                            return Ok(Step::Stop);
                        }
                        self.state.feed.stage_departed(app_id, at, &mut read.tx)?;
                        Ok(Step::Pass)
                    }
                    // What an upload merged here has no chain item of its own: the claims
                    // and records it lists are read again at the end of the read (Dispatch
                    // wire 7.4.14). Changes that don't read mark nothing.
                    ServiceTransition::Upload { changes, .. } => {
                        let at = FeedPosition {
                            generation: envelope.generation,
                            seq: item.seq,
                        };
                        let parsed = UploadChanges::from_value(&changes).ok();
                        let full = self
                            .reader()
                            .get_in_tx(super::admission::LIST_POSITION, &read.tx)
                            .await?;
                        let epoch = FeedEpoch::from_doc(&self.state.own_doc);
                        let gap_due = parsed.as_ref().is_none_or(|c| c.lists)
                            && !self.state.feed.seen().contains(&item.seq)
                            && self.state.cert.has_permission(Permission::ListsRead)
                            && after_list_observations(epoch, Some(at), full, None).unwrap_or(true);
                        // The gap is shared, as a deny list change is: none is noted while a
                        // protocol still has an earlier item to take (Dispatch spec 8.3).
                        if gap_due && !self.may_tell_of(None) {
                            return Ok(Step::Stop);
                        }
                        if gap_due
                            && self
                                .note_deny_gap(
                                    envelope.generation,
                                    item.seq.saturating_sub(1),
                                    &mut read.tx,
                                )
                                .await?
                        {
                            read.held_after = true;
                            self.feed.note_read_short();
                            if read.blocked.is_some_and(|b| b < item.seq) {
                                self.state.feed.stage_mark_seen(item.seq, &mut read.tx)?;
                            }
                        }
                        if let Some(changes) = parsed {
                            let records = changes
                                .records
                                .iter()
                                .chain(changes.divergent.difference(&changes.records))
                                .copied()
                                .collect();
                            let claims = changes
                                .claims
                                .iter()
                                .chain(&changes.divergent_claims)
                                .copied()
                                .collect();
                            let lists = super::uploaded::mark_uploaded(
                                &self.reader(),
                                &self.state.cert,
                                super::order::FeedEpoch::from_doc(&self.state.own_doc),
                                super::uploaded::RecordReread {
                                    marked_ms: self.now(),
                                    upload: at,
                                },
                                records,
                                claims,
                                &mut read.tx,
                            )
                            .await?;
                            // One past the record marks owes a listing: made before any
                            // later entry is handed over, as a `missed` item's is.
                            if let Some(minimum) = lists {
                                self.owe_item_listing(item.seq, true, Some(minimum), read)
                                    .await?;
                            }
                        }
                        Ok(Step::Pass)
                    }
                    // A frozen account's pages carry the freeze, which `process_page` takes
                    // before any item; a freeze transition on another page is history: a
                    // move followed, read again at the next service, or a cancelled one.
                    _ => Ok(Step::Pass),
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------
    // Cursor moves and housekeeping

    /// Send a deferred cursor move now, alone: before the app stops reading, for example
    /// when it goes to the background (Dispatch spec 8.2).
    ///
    /// # Errors
    ///
    /// A failed call or commit.
    pub async fn flush_cursor(&mut self) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.send_cursor().await
        })
        .await
    }

    async fn send_cursor(&mut self) -> Result<(), AppError> {
        let cursor = self.state.cursor;
        if cursor.seq <= cursor.at_service {
            if cursor.deferred_since_ms.is_some() {
                self.state.cursor.deferred_since_ms = None;
                let mut tx = self.tx()?;
                tx.put(key::CURSOR, &self.state.cursor)?;
                self.commit(tx).await?;
            }
            return Ok(());
        }
        if self.key_parts_owed() {
            return Ok(());
        }
        let batch = Batch::cursor_only(Position {
            generation: cursor.generation,
            seq: cursor.seq,
        });
        self.submit(&batch).await?;
        let mut tx = self.tx()?;
        tx.put(key::CURSOR, &self.state.cursor)?;
        if let Some(chain) = self.state.chain.as_mut() {
            chain.write(&mut tx)?;
        }
        self.commit(tx).await
    }
}

/// The processed pair and its time index.
pub(crate) fn processed_writes(
    tx: &mut Tx,
    sender: &[u8; 32],
    msg_id: &str,
    kind: &str,
    hash: [u8; 32],
    now: u64,
) -> Result<(), AppError> {
    tx.put(
        &key::processed(sender, msg_id),
        &Processed {
            kind: kind.to_owned(),
            hash,
            at_ms: now,
        },
    )?;
    tx.put(&key::processed_at(now, sender, msg_id), &())?;
    Ok(())
}

/// What processing one entry writes beside its effect's own writes, at most: its processed
/// pair, the cursor, a parked or retry record removed, and the chain view's small fields.
const ENTRY_RESERVE_BYTES: u64 = 256 * 1024;

/// What storing an entry locally writes, at most: its plaintext (the 64 KiB envelope, 87
/// KiB in base64), the sender's certificate (under 33 KiB) and its duty events.
const PARK_ROOM_BYTES: u64 = 256 * 1024;

/// The room a read keeps for its next feed item: the read's writes are committed early
/// before an item once more would leave less, so the page's commit always fits the 32 MiB
/// batch size (high-water mark: 32 - 12 = 20 MiB). One item writes at most:
/// - a kept effect, under 10.9 MiB (`MAX_STEP_LOCAL_BYTES`), which goes in a commit of its
///   own at once (`send_effect`);
/// - an effect without operations, its local writes at most 4 MiB as stored
///   (`MAX_STEP_LOCAL_BYTES`), with its processed pair;
/// - a call's local writes ([`super::protocol::Protocol::resend_needed`], [`super::protocol::Protocol::missed`],
///   [`super::protocol::Protocol::deny_list_changed`]), at most 4 MiB, or a duty event refusing them;
/// - an entry stored locally ([`PARK_ROOM_BYTES`]) and its duty events;
/// - a chain item's cached record write, its operation and proof and opened value, under
///   1.2 MiB.
///
/// The largest is under 11 MiB; [`ENTRY_RESERVE_BYTES`] and a margin make 12 MiB.
/// Other stored copies are measured separately by [`FeedState::retirement_bytes`].
pub(crate) const ITEM_ROOM_BYTES: u64 = 12 * 1024 * 1024;

/// What an applied effect's outcome caches of one record write, at most: its operation
/// (`MAX_OP_BYTES`, 512 KiB) and opened value (256 KiB), both in base64, and its proof.
pub(crate) const CACHED_RECORD_BYTES: u64 = 1_258_291; // 1.2 MiB

/// What a record's mark takes as stored, at most: [`MAX_SEEN_MARK_BYTES`] in base64
/// (349,528 bytes), its key, namespace and encoding (256 bytes).
pub(crate) const KEPT_MARK_BYTES: u64 = (MAX_SEEN_MARK_BYTES as u64).div_ceil(3) * 4 + 256;

// An applied effect's outcome is committed on its own: its local writes, at most
// `MAX_STEP_LOCAL_BYTES` as stored, at most 7 cached record writes with their marks, and
// what processing its entry writes always fit one commit, so an applied effect can't fail
// to commit its outcome for its size.
const _: () = assert!(
    (MAX_STEP_LOCAL_BYTES as u64)
        + 7 * (CACHED_RECORD_BYTES + KEPT_MARK_BYTES)
        + ENTRY_RESERVE_BYTES
        <= MAX_BATCH_BYTES
);
/// The `POST /ops` body cap (Dispatch wire 7.1), what a kept effect's batch takes at most.
const OPS_BODY_BYTES: u64 = 4 * 1024 * 1024;

/// A kept effect at its largest (`pending/effect`, `MAX_STEP_LOCAL_BYTES`): its batch and
/// its local writes in base64, its plaintext in base64 (the 64 KiB envelope), the
/// certificate (33 KiB), the receipt and other fields (under 9 KiB).
const KEPT_EFFECT_BYTES: u64 =
    (OPS_BODY_BYTES + MAX_STEP_LOCAL_BYTES as u64).div_ceil(3) * 4 + 87_382 + (42 << 10);

// What one feed item writes, at most, fits [`ITEM_ROOM_BYTES`]:
// - a kept effect, which also fits one value;
const _: () = assert!(KEPT_EFFECT_BYTES <= MAX_VALUE_BYTES);
const _: () = assert!(KEPT_EFFECT_BYTES + ENTRY_RESERVE_BYTES <= ITEM_ROOM_BYTES);
// - an effect without operations, or a call's local writes, with a duty event or an entry
//   stored locally;
const _: () = assert!(
    (MAX_STEP_LOCAL_BYTES as u64) + PARK_ROOM_BYTES + ENTRY_RESERVE_BYTES <= ITEM_ROOM_BYTES
);
// - a chain item's cached record write, mark, possible replacement and flagged write's rule.
const _: () = assert!(
    CACHED_RECORD_BYTES
        + KEPT_MARK_BYTES
        + super::deletion::ROOM
        + (MAX_REGRESSION_REASON_BYTES as u64)
        + ENTRY_RESERVE_BYTES
        <= ITEM_ROOM_BYTES
);
// So one more item always fits beside the read's writes kept to the high-water mark,
// including commit-time `SERVICE_TIME` metadata.
const _: () = assert!(ITEM_ROOM_BYTES + ENTRY_RESERVE_BYTES < MAX_BATCH_BYTES);
const _: () = assert!(super::state::SERVICE_TIME_VALUE_RESERVE_BYTES + 256 < ENTRY_RESERVE_BYTES);

/// The bytes a write of `value_len` value bytes at `key` counts against a batch in `ns`.
fn write_size(ns: &str, key: &str, value_len: u64) -> u64 {
    let len = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    len(ns.len())
        .saturating_add(len(key.len()))
        .saturating_add(value_len)
}

/// The bytes the protocol's local writes count against a batch in `ns`, under its prefix.
fn local_size(ns: &str, local: &[LocalWrite]) -> u64 {
    let prefix = u64::try_from(PROTOCOL_PREFIX.len()).unwrap_or(u64::MAX);
    let len = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    local.iter().fold(0u64, |total, write| {
        let (key, value) = match write {
            LocalWrite::Put { key, value } => (key.len(), value.len()),
            LocalWrite::Delete { key } => (key.len(), 0),
            LocalWrite::DeletePrefix { prefix } => (prefix.len(), 0),
        };
        total
            .saturating_add(len(ns.len()))
            .saturating_add(prefix)
            .saturating_add(len(key))
            .saturating_add(len(value))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::StoreFailure;
    use crate::app::tests::World;
    use crate::testing::Fault;
    use pubky_dispatch_core::records::DAY_MS;

    #[tokio::test]
    async fn test_read_stage_owe_item_listing_and_resend_floor_without_app() {
        use crate::app::records::{LIST_DUE, ListDue};
        use crate::store::{MemoryStore, StateStore, StoreHandle};

        let cursor = Cursor {
            time_ms: CLOCK_TOLERANCE_MS + 1_000,
            ..Cursor::default()
        };
        assert_eq!(resend_floor(&cursor), 1_000);
        assert_eq!(resend_floor(&Cursor::default()), 0);

        let ns = "client/detached-read-listing";
        let memory = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&memory) as Arc<dyn StateStore>);
        let reader = Reader::new(ns, handle.clone());
        {
            let mut seed = Tx::new(ns);
            seed.put(
                LIST_DUE,
                &ListDue {
                    to: vec![("alpha".into(), None), ("beta".into(), Some((2, 5)))],
                    upload: Some(FeedPosition {
                        generation: 2,
                        seq: 4,
                    }),
                },
            )
            .unwrap();
            seed.commit(&handle).await.unwrap();
        }

        let mut read = Read::new(Tx::new(ns), None);
        read.left.insert("gamma".into());
        read.run.insert("gamma".into());
        read.stage_owe_item_listing(
            &reader,
            (2, 10),
            Some(FeedPosition {
                generation: 2,
                seq: 10,
            }),
            |a, b| Ok(if a.seq >= b.seq { a } else { b }),
            vec![
                ListingProtocolState {
                    name: "alpha".into(),
                    passed_item: false,
                    in_step: true,
                },
                ListingProtocolState {
                    name: "beta".into(),
                    passed_item: false,
                    in_step: false,
                },
                ListingProtocolState {
                    name: "gamma".into(),
                    passed_item: false,
                    in_step: true,
                },
                ListingProtocolState {
                    name: "delta".into(),
                    passed_item: true,
                    in_step: true,
                },
                ListingProtocolState {
                    name: "epsilon".into(),
                    passed_item: false,
                    in_step: true,
                },
            ],
        )
        .await
        .unwrap();
        assert!(read.list_first);
        assert!(!read.run.contains("gamma"));
        assert!(read.run.contains("alpha"));
        assert!(read.run.contains("epsilon"));
        assert!(read.left.contains("alpha"));
        assert!(read.left.contains("epsilon"));
        assert!(!read.left.contains("beta"));

        read.tx.commit(&handle).await.unwrap();
        let due: ListDue = reader.get(LIST_DUE).await.unwrap().unwrap();
        assert_eq!(
            due.upload,
            Some(FeedPosition {
                generation: 2,
                seq: 10,
            })
        );
        assert_eq!(due.at("alpha"), Some(None));
        assert_eq!(due.at("beta"), Some(Some((2, 5))));
        assert_eq!(due.at("gamma"), Some(Some((2, 10))));
        assert_eq!(due.at("epsilon"), Some(Some((2, 10))));
        assert_eq!(due.at("delta"), Some(None));
    }

    #[test]
    fn test_read_checkpoint_and_prepare_room_preserve_tracking_without_app() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let reload = Arc::new(AtomicBool::new(false));
        let dirty = Arc::new(AtomicUsize::new(0));
        let mut tx = Tx::new_with_reload("client/checkpoint-test", Arc::clone(&reload));
        tx.attach_page_tracker(Arc::clone(&dirty));
        let mut read = Read::new(tx, None);
        let cursor = super::super::state::Cursor {
            generation: 2,
            seq: 9,
            ..super::super::state::Cursor::default()
        };
        let mut order = super::super::order::ProtocolOrder::default();

        // Empty transaction produces no checkpoint commit and reports Fits for small writes.
        assert!(
            read.checkpoint("client/checkpoint-test", &reload, &cursor, &mut order)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            read.prepare_room(1024, "client/checkpoint-test", &reload, &cursor, &mut order)
                .unwrap(),
            RoomCommit::Fits
        ));
        assert!(matches!(
            read.prepare_room(
                MAX_BATCH_BYTES,
                "client/checkpoint-test",
                &reload,
                &cursor,
                &mut order,
            )
            .unwrap(),
            RoomCommit::TooLarge
        ));
        assert_eq!(dirty.load(Ordering::Acquire), 0);

        // Staging a write increments dirty tracker; small writes still fit while a write
        // exceeding batch cap yields CommitFirst and installs a clean replacement with tracker.
        read.tx.put("sample", &1_u64).unwrap();
        assert_eq!(dirty.load(Ordering::Acquire), 1);
        assert!(matches!(
            read.prepare_room(1024, "client/checkpoint-test", &reload, &cursor, &mut order)
                .unwrap(),
            RoomCommit::Fits
        ));
        let flushed = match read
            .prepare_room(
                MAX_BATCH_BYTES - ENTRY_RESERVE_BYTES,
                "client/checkpoint-test",
                &reload,
                &cursor,
                &mut order,
            )
            .unwrap()
        {
            RoomCommit::CommitFirst(tx) => *tx,
            RoomCommit::Fits | RoomCommit::TooLarge => {
                panic!("dirty read exceeding batch cap must yield CommitFirst")
            }
        };
        assert!(read.tx.is_empty());
        assert!(flushed.is_page_tx());
        assert!(flushed.touches_cursor_or_told());
        assert!(read.tx.is_page_tx());
        drop(flushed);
        assert_eq!(dirty.load(Ordering::Acquire), 0);
        read.tx.put("next", &2_u64).unwrap();
        assert_eq!(dirty.load(Ordering::Acquire), 1);
        drop(read);
        assert_eq!(dirty.load(Ordering::Acquire), 0);
    }

    #[test]
    fn test_parked_retries_resume_after_only_the_ordinary_entries_reached() {
        let before = ParkedRound { next: 4, number: 2 };
        let retries = ParkedRetries::new(
            vec![(1, 1), (2, 1), (3, 1), (4, 1), (5, 2), (6, 1), (7, 1)],
            |id| match id {
                2 | 6 => StoredTurn::First,
                3 => StoredTurn::Waits,
                4 => StoredTurn::Again,
                _ => StoredTurn::Round,
            },
        );
        assert_eq!(retries.waiting, [3]);
        // The fresh answers go first, then the current round ends and wraps.
        let expected = [2, 6, 4, 7, 1, 5];
        for (limit, after) in [
            (0, before),
            (1, before),
            (2, before),
            (3, ParkedRound { next: 5, number: 2 }),
            (4, ParkedRound { next: 8, number: 2 }),
            (5, ParkedRound { next: 2, number: 3 }),
            (6, ParkedRound { next: 6, number: 3 }),
        ] {
            let (ids, round) = retries.turn(before, limit);
            assert_eq!(ids, expected[..limit]);
            assert_eq!(round, after);
        }
    }

    #[test]
    fn test_parked_retries_fresh_answers_alone_never_advance_the_round() {
        let before = ParkedRound { next: 8, number: 3 };
        let cap = PARKED_RETRIES_PER_READ as u64;
        let due = (1..=cap + 4).map(|id| (id, 1)).collect();
        let retries = ParkedRetries::new(due, |_| StoredTurn::First);
        let (ids, round) = retries.turn(before, PARKED_RETRIES_PER_READ);
        assert_eq!(ids, (1..=cap).collect::<Vec<_>>());
        assert_eq!(round, before);
        let one = ParkedRetries::new(vec![(1, 1)], |_| StoredTurn::First);
        assert_eq!(one.turn(before, PARKED_RETRIES_PER_READ), (vec![1], before));
    }

    #[test]
    fn test_provider_retry_keeps_declines_but_starts_with_fresh_service_observations() {
        let mut attempt = FeedAttempt {
            admission_declined: BTreeSet::from([7, 9]),
            deny_directory_answer: Some(false),
            ..FeedAttempt::default()
        };
        attempt.note_cursor(HeldCursor::Unknown);
        attempt.note_cursor(HeldCursor::Clean);
        assert_eq!(attempt.held_cursor, Some(HeldCursor::Unknown));

        let mut retry = attempt.retry();
        assert_eq!(retry.admission_declined, BTreeSet::from([7, 9]));
        assert_eq!(retry.deny_directory_answer, None);
        assert_eq!(retry.held_cursor, None);
        retry.note_cursor(HeldCursor::Clean);
        assert_eq!(retry.held_cursor, Some(HeldCursor::Clean));
    }

    /// The stub still binds the item when the app skips its contents (Dispatch spec
    /// 13.6, Dispatch wire 6.3).
    #[tokio::test]
    async fn test_feed_skips_unknown_operations_conditions_and_transitions() {
        use crate::app::tests::{START, app_keys};
        use pubky_dispatch_core::chain::item_hash;
        use pubky_dispatch_core::ident::Policy;
        use pubky_dispatch_core::labels::sig;
        use pubky_dispatch_core::ops::{BatchRef, OpBody};
        use serde_json::{Value, json};

        let world = World::new();
        let mut app = world.join("reader").await;
        let identity = world.alice.public();
        let keys = app_keys("reader");
        let batch = BatchRef {
            id: [1; 16],
            count: 1,
        };
        let collection = Collection::new("sample.items", Policy::new("sample-a", &["sample-a"]));
        let seal_ctx = crate::app::records::SealCtx {
            identity: app.state.meta.identity,
            generation: app.state.meta.generation,
            data_epoch: app.state.own_doc.data_epoch(),
            cert: &app.state.cert,
            scope_keys: &app.state.scope_keys,
        };
        let (put, _) = crate::app::records::record_put(
            seal_ctx,
            &app.state.naming,
            app.state.own_doc.body().recovery_from,
            &collection,
            [2; 32],
            Some(b"{}"),
            None,
        )
        .unwrap();
        let body = OpBody {
            identity,
            app_id: Some(app.app_id()),
            generation: 1,
            batch,
            conditions: vec![],
            kind: OpKind::RecordPut(put),
        };
        let mut write: Value = serde_json::from_slice(&body.to_json().unwrap()).unwrap();
        let mut operation = write.clone();
        operation["op"] = json!("later.put");
        write["conditions"] = json!([{"later": {}}]);
        let sign = |v: &Value| keys.sign_doc(sig::OP, &[&identity], serde_json::to_vec(v).unwrap());
        let mut transition = ServiceTransition::Leave {
            app_id: app.app_id(),
            at: START,
        }
        .to_value();
        transition["type"] = json!("later");
        let service = SignedDoc::sign_bytes(
            &world.dispatch.lock().service,
            sig::SERVICE_OP,
            &[&identity],
            serde_json::to_vec(&transition).unwrap(),
        );
        let tip = world.dispatch.lock().tip;
        let seq = tip.seq + 1;
        for (item_type, item, batch) in [
            (ItemType::Op, sign(&operation), Some(batch)),
            (ItemType::Op, sign(&write), Some(batch)),
            (ItemType::Service, service, None),
        ] {
            let hash = item_hash(item_type, &item.doc_bytes().unwrap());
            let (stub, _) = tip.append(seq, START, item_type, hash, batch).unwrap();
            let envelope = stub.open().unwrap();
            let item = ChainItem {
                seq,
                stub,
                item_type,
                item,
                proof: None,
            };
            let mut read = Read::new(Tx::new(app.session.ns()), None);
            if item_type == ItemType::Op {
                assert!(SignedOp::peek(&item.item).is_err());
            }
            let step = app
                .handle_chain(&item, &envelope, START, &mut read, &mut None)
                .await;
            assert_eq!(step.unwrap(), Step::Pass);
            assert!(read.tx.is_empty());
        }
    }

    #[tokio::test]
    async fn test_processed_copy_reservation_covers_release_before_settlement() {
        let world = World::new();
        let mut app = world.join("wallet").await;
        let (seq, message) = world.note(app.app_id(), "uncertain");
        world
            .dispatch
            .fail_next(Fault::LoseAnswer { path: "ops".into() });
        assert!(app.receive(None).await.is_err());
        world.clock.advance_ms(31 * DAY_MS);
        world.dispatch.lock().batches.clear();
        app.receive(None).await.unwrap();
        let id = app.stored_id_at(seq).unwrap();
        let entry = app
            .parked_entries()
            .await
            .unwrap()
            .into_iter()
            .find(|entry| entry.stored_id == id)
            .unwrap();
        assert_eq!(entry.reason, ParkReason::Uncertain);
        let reserved = app
            .state
            .feed
            .retirement_bytes(
                app.session.ns(),
                app.duty_target(),
                &world.bob.public(),
                &message.msg_id,
                None,
                app.state.commit.next_duty,
            )
            .unwrap();
        app.release_parked(id, &entry.hash).await.unwrap();
        let mut tx = app.tx().unwrap();
        app.feed_custody()
            .retire_processed(
                &world.bob.public(),
                &message.msg_id,
                entry.hash,
                None,
                &mut tx,
            )
            .unwrap();
        assert!(
            reserved >= tx.size(),
            "reserved {reserved}, completion {}",
            tx.size()
        );
        assert!(
            tx.size() > 0,
            "retirement includes the release-ended notice and deletions"
        );
    }

    struct OwnerEffect(crate::testing::TestProtocol);

    impl super::super::Protocol for OwnerEffect {
        fn name(&self) -> String {
            self.0.name()
        }
        fn has_keys(&self, scope: &str) -> bool {
            self.0.has_keys(scope)
        }
        fn sent_between_own_apps(&self, kind: &str) -> bool {
            self.0.sent_between_own_apps(kind)
        }
        fn check_scopes(
            &self,
            message: &pubky_dispatch_core::message::Message,
            sender: &pubky_dispatch_core::records::AppCert,
            own: &pubky_dispatch_core::records::AppCert,
        ) -> Result<(), String> {
            self.0.check_scopes(message, sender, own)
        }
        fn accepts(&self, cert: &pubky_dispatch_core::records::AppCert) -> Vec<String> {
            self.0.accepts(cert)
        }
        fn check_body(&self, message: &ReceivedMessage) -> Result<(), String> {
            self.0.check_body(message)
        }
        fn missed(
            &self,
            missed: &super::super::MissedEntries,
        ) -> Result<Vec<LocalWrite>, StoreFailure> {
            self.0.missed(missed)
        }
        fn resend_needed(
            &self,
            needed: &super::super::ResendNeeded,
        ) -> Result<Vec<LocalWrite>, StoreFailure> {
            self.0.resend_needed(needed)
        }
        fn receive(&self, message: &ReceivedMessage, _: &mut ReceiveContext<'_>) -> Outcome {
            Outcome::Apply(Effect {
                ops: vec![(
                    Vec::new(),
                    pubky_dispatch_core::ops::OpKind::AllowPut {
                        pubky: message.sender,
                        reason: pubky_dispatch_core::admission::PeerReason::Reply,
                    },
                )],
                local: Vec::new(),
            })
        }
    }

    #[tokio::test]
    async fn test_processed_copy_reservation_keeps_long_owner_and_refuses_roster_change() {
        use crate::app::{Protocol, ProtocolSet};
        use crate::store::StateStore;
        use crate::testing::{ProtocolSpec, TestProtocol};
        use std::sync::Arc;
        let world = World::new();
        let name = "a".repeat(32);
        let kind = format!("{name}.item");
        let owner = Arc::new(OwnerEffect(TestProtocol::new(ProtocolSpec {
            name: name.clone(),
            accepts: vec![kind.clone()],
            ..ProtocolSpec::default()
        })));
        let request = world.approve(&crate::app::tests::app_keys("wallet"), &[&name]);
        let mut app = App::join(world.env(), owner.clone(), World::config(), request)
            .await
            .unwrap();
        let (seq, message) = world
            .dispatch
            .send(
                &world.bob,
                &world.bob_keys,
                &world.bob_cert,
                &kind,
                serde_json::json!({}),
                &[app.app_id()],
            )
            .unwrap();
        world
            .dispatch
            .fail_next(Fault::LoseAnswer { path: "ops".into() });
        assert!(app.receive_known(None).await.is_err());
        world.clock.advance_ms(31 * DAY_MS);
        world.dispatch.lock().batches.clear();
        app.receive_known(None).await.unwrap();
        let id = app.stored_id_at(seq).unwrap();
        let entry = app
            .parked_entries()
            .await
            .unwrap()
            .into_iter()
            .find(|entry| entry.stored_id == id)
            .unwrap();
        assert_eq!(entry.reason, ParkReason::Uncertain);
        let reserved = app
            .state
            .feed
            .retirement_bytes(
                app.session.ns(),
                app.duty_target(),
                &world.bob.public(),
                &message.msg_id,
                None,
                app.state.commit.next_duty,
            )
            .unwrap();
        let me = app.app_id();
        drop(app);
        let other = Arc::new(TestProtocol::new(ProtocolSpec {
            name: "another".into(),
            ..ProtocolSpec::default()
        }));
        let protocols = ProtocolSet::new(vec![owner.clone() as Arc<dyn Protocol>, other]).unwrap();
        let before = world
            .store
            .scan(&crate::store::client_namespace(&me), b"", None, u32::MAX)
            .unwrap();
        assert!(
            matches!(
                App::load(world.env(), protocols, World::config(), me).await,
                Err(AppError::Refused(Refusal::Usage(_)))
            ),
            "load cannot grow an unresolved outcome by adding recipients"
        );
        assert_eq!(
            world
                .store
                .scan(&crate::store::client_namespace(&me), b"", None, u32::MAX)
                .unwrap(),
            before
        );
        let mut app = App::load(world.env(), owner, World::config(), me)
            .await
            .unwrap();
        app.release_parked(id, &entry.hash).await.unwrap();
        let mut tx = app.tx().unwrap();
        app.feed_custody()
            .retire_processed(
                &world.bob.public(),
                &message.msg_id,
                entry.hash,
                None,
                &mut tx,
            )
            .unwrap();
        assert!(
            reserved >= tx.size(),
            "the original reservation covers the encoded owner and later release"
        );
        app.commit(tx).await.unwrap();
        let events = app.unacknowledged_events().await.unwrap();
        let id = events
            .iter()
            .find_map(|event| match event {
                AppEvent::ReleasedDuplicate { id, .. } => Some(*id),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            app.event_owners(id).unwrap(),
            [name],
            "new registration cannot enlarge the retained input's owner set"
        );
    }

    #[tokio::test]
    async fn test_read_checkpoint_flushes_report_only_tx_without_staging_cursor_or_order() {
        use crate::app::events::EPOCH_LEN;
        use crate::app::order::ProtocolOrder;
        use crate::app::records::ShownWrite;
        use crate::app::session::StoreSession;
        use crate::app::state::DutyEpoch;
        use crate::store::{Fault, FaultStore, MemoryStore, StateStore, StoreHandle};

        let ns = "client/read-checkpoint";
        let backing = Arc::new(MemoryStore::new());
        let store = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::None,
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&store) as Arc<dyn StateStore>),
            ns.to_owned(),
        );
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [16; EPOCH_LEN],
        };
        let cursor = Cursor {
            generation: 1,
            seq: 5,
            ..Cursor::default()
        };
        let mut order = ProtocolOrder::default();
        let mut read = Read::new(session.page_tx(), None);

        // Truly empty tx yields None.
        assert!(
            read.checkpoint(ns, session.step_reload_flag(), &cursor, &mut order)
                .unwrap()
                .is_none()
        );

        // Report-only tx checkpoints without staging CURSOR or order, delivering in order before
        // subsequent events with zero store commits.
        let write = ShownWrite {
            version: pubky_dispatch_core::ops::RecordVersion::new(1, 5),
            authenticated: true,
            item_hash: [51; 32],
            writer: [52; 16],
        };
        read.tx.report(AppEvent::RecordShownOlder {
            key: [50; 32],
            write,
        });
        let flushed = read
            .checkpoint(ns, session.step_reload_flag(), &cursor, &mut order)
            .unwrap()
            .expect("report-only tx must checkpoint");
        assert!(flushed.is_empty());
        assert!(flushed.has_effects());
        assert!(flushed.pending_writes().is_empty());
        assert!(read.tx.is_empty());
        assert!(!read.tx.has_effects());

        session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(flushed)
            .await
            .unwrap();
        assert_eq!(store.commits(), 0);
        events.push(AppEvent::RenewalSeen);
        assert_eq!(
            events.take_report(),
            vec![
                AppEvent::RecordShownOlder {
                    key: [50; 32],
                    write
                },
                AppEvent::RenewalSeen,
            ]
        );

        // Once writes are staged, checkpoint stages CURSOR normally.
        read.tx.put("custom/row", &1u64).unwrap();
        let with_writes = read
            .checkpoint(ns, session.step_reload_flag(), &cursor, &mut order)
            .unwrap()
            .expect("dirty tx must checkpoint");
        assert!(with_writes.pending_state(key::CURSOR) == Some(true));
        session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(with_writes)
            .await
            .unwrap();
        assert_eq!(store.commits(), 1);
    }
}
