//! The app layer: one app of an identity, run on top of the Dispatch.
//!
//! An [`App`] holds the app's keys, certificate and record, its own `identity.json`, its
//! receive keys, its scope keys and naming key, its view of the chain and its cursor, and
//! follows its feed. Every durable change lives in the host's [`crate::store::StateStore`]
//! under the namespace `client/<app_id>`, one record per key (`STATE.md` lists them), and
//! every change that goes with a network effect is committed in one write batch at the
//! moment the spec's crash rules give it:
//!
//! - a signed artifact (a registration, a record, an effect's batch) is committed before it
//!   is first sent, and resent byte for byte until answered (Dispatch wire 2.1 "Sign once");
//! - the cursor moves only with, or after, the effects it covers (Dispatch spec 8.2, 11);
//! - a retired receive key is deleted only once the cursor has passed the next key's
//!   registration (Dispatch spec 3.6).
//!
//! The protocol the app is built with ([`Protocol`]) gives the kind rules and the effects of
//! received messages; the Dispatch gives them no meaning (Dispatch spec 1). Its receive step
//! builds a message's record writes and claim entries through a [`ReceiveContext`], into the
//! batch that moves the cursor (Dispatch spec 8.2); its other writes go in batches of its own
//! ([`OpBatch`]), with its local writes and the messages it signed before queueing them
//! ([`App::sign_message`]), or alone ([`App::protocol_commit`]).
//!
//! Async is used only at the network edge: the Dispatch, through the base client, the store,
//! through [`StoreHandle`], and the Homeserver, through [`HomeserverReader`] and, for an
//! app that publishes its record, [`HomeserverWriter`].
//!
//! Restoring from a backup is in `restore.rs`. Moves, provider loss and recovery, revocation
//! and erasure as an app sees them, and push with its peek, are in `provider.rs`,
//! `recovery.rs`, `push.rs` and `peek.rs`.
//!
//! Sending with the outbox and directories, admission, shared records and claims, batches
//! with conditions, and the receive context are in `send.rs`, `directory.rs`,
//! `admission.rs`, `records.rs`, `claims.rs`, `batch.rs` and `context.rs`. `STATE.md` lists
//! the store keys each part keeps.
//!
//! Every call that reaches the network returns a boxed future at its boundary, so a caller's
//! stack holds only a pointer to the call's state, debug builds included.

mod chain;
mod checked;
mod deletion;
mod display;
mod error;
mod events;
mod feed;
mod forget;
mod health;
mod held_cursor;
mod history;
mod identity;
mod kept;
mod keys;
mod lane;
mod next_body;
mod order;
mod own_record;
mod parked;
mod pause;
mod peek;
mod peer;
mod protocol;
mod protocols;
mod provider;
mod push;
mod put_back;
mod record_members;
mod recovery;
mod renewal;
mod restore;
mod retirement;
mod rotation;
mod seen_marks;
mod state;
mod turns;
mod unverified;
mod uploaded;
mod wait;
mod writer_certs;

mod admission;
mod batch;
mod calls;
mod claims;
mod context;
mod directory;
mod list_settlement;
mod records;
mod send;

#[cfg(test)]
mod tests;

pub use calls::{ReadsGiveWay, WaitingCall, WaitingCalls};
pub use chain::{HELD_MARKS, STUBS_KEPT_FOR_MS};
pub use display::{DisplayRead, DisplayReceipt};
pub use error::{Alarm, AppError, KeptAhead, Refusal, WontDeliver};
pub use events::{
    AppEvent, BackupRefusal, CertificateRefusal, ClaimAttempt, DropReason, EVENT_ID_LEN, EventId,
    EventIdError, ListsLeftOut, ParkReason, PendingDuty, RecordBaseCause, RefusedCall,
    StoredMessageIdentity, WaitingReason,
};
pub use feed::{FEED_PAGES_PER_READ, ReceiveReport, SENDER_REREAD_MS};
pub use health::{ProviderHealth, RecoveryNotice};
pub use held_cursor::HeldCursor;
pub use history::{
    FileFill, FiledCopy, Finished, Found, History, HistoryAnswer, HistoryHomeserver, HistoryRun,
    HistoryTask, LookUp, LookUpRead, Movable, Moved, ToJudge, Wanted,
};
pub use identity::{DOC_CACHE_MS, HomeserverReader, IdentityRefresh, REVALIDATION_MS};
pub use kept::{KeptBatch, KeptBatchDrop, KeptBatchStatus};
pub use own_record::{HomeserverWriter, PUBLISHED_CHECK_MS, Publication, RecordExpiry};
pub use parked::{ParkedMessage, ParkedSummary};
pub use pause::Pause;
pub use peek::{PEEK_PAGES, PeekReport, Peeked};
pub use peer::{
    FileRead, PeerAnswer, PeerAsk, PeerTurn, PeerWork, StepAnswer, StepAsk, drive_peers,
};
pub use protocol::{
    AdmissionCustody, DeferCustody, DenyListChange, DenyListGap, Effect, EntryReceipt,
    FeedPosition, LOCAL_WRITE_OVERHEAD_BYTES, LocalWrite, MAX_CLAIM_READS, MAX_LOSS_REPLY_PEERS,
    MAX_REGRESSION_REASON_BYTES, MAX_SEEN_MARK_BYTES, MAX_STEP_LOCAL_BYTES, MissedEntries, Need,
    OpaqueRule, Outcome, PARKED_RETRIES_PER_READ, Protocol, ProtocolLayer, PutBack,
    PutBackSuccessor, RETRY_EVENT_READS, ReceivedMessage, RecordDeletion, RecordMarkContext,
    RecordObservation, RecordRepair, RecordSuccessor, ResendNeeded, ResendReason, StoreFailure,
    WriteBase, decode_local_state, encode_local_state, local_writes_bytes,
};
pub use protocols::ProtocolSet;
pub use provider::{KEPT_BATCH_ANSWER_MS, KEPT_BATCH_MARGIN_MS, ProviderStatus};
pub use push::{
    ApnsEnv, HttpPushRelay, MAX_DEVICE_TOKEN_BYTES, MAX_HANDLE_BYTES, MAX_HANDLES,
    MAX_RELAY_RESPONSE_BYTES, PushHandles, PushPlatform, PushRegistration, PushRelay,
    PushRelayError,
};
pub use record_members::{HeldRecordEdit, ProtocolRecord};
pub use recovery::inventory::{
    LossCheckpoint, LossInventoryDetails, LossUpload, LossUploadOutcome, OmittedClaimEntry,
};
pub use recovery::lists::RecoveryDenyEntry;
pub use recovery::{
    Evidence, LOSS_WINDOW_MS, LossActions, ProviderLoss, RecoveryInfo, RecoveryStep,
};
pub use state::{PROTOCOL_PREFIX, SCHEMA_VERSION};
pub use turns::PEERS_ASKED_AT_ONCE;
#[cfg(feature = "http")]
pub(crate) use turns::TURN_MS;
pub use unverified::{
    MAX_UNVERIFIED_AGE_MS, MAX_UNVERIFIED_PER_SENDER, MAX_UNVERIFIED_TOTAL,
    UNVERIFIED_DROPS_PER_COMMIT,
};
pub use uploaded::{MAX_RECORD_MARKS, RECORD_REREADS_PER_READ};
pub use wait::{
    FeedWait, MAX_PAUSE_MS, MAX_WAIT_SECONDS, MIN_PAUSE_MS, UPKEEP_READ_MS, WaitPace, Woken,
};

pub use admission::{INVITE_CODE_BYTES, InviteCode, LISTS_TOO_LARGE_RETRY_MS, SenderDisposition};
pub use batch::{
    KEPT_RESENDS_PER_READ, KEPT_RESENDS_PER_WRITE, KeptBatchesLeft, MAX_KEPT_BATCHES_BYTES,
    OpBatch, server_time_in,
};
pub use claims::{
    CLAIM_REREADS_PER_READ, ClaimDoubt, ClaimEntryRead, ClaimEvidence, ClaimLookup, ClaimOp,
    ClaimRead, ClaimWritten, ObligationDeadline, claim_conflict,
};
pub use context::{ClaimFetch, LocalView, ReceiveContext, RestoreContext};
pub use directory::{
    DispatchAnswer, DispatchCopy, HomeserverCopy, IdentityLookup, Initiator, MayAct,
    PEER_DELIVERY_MS, PeerIdentity,
};
pub use records::{
    Collection, CollectionListed, CurrentCollection, FlaggedWrite, KeptOp, KeptReason,
    LISTING_PAGES_PER_READ, LossRecordApplication, PolicyFamily, RecordApplication, RecordContent,
    RecordRead, RecordTarget, SharedEvidence, SharedRecord, ShownWrite, Unopened,
};
pub use send::{
    AppendDecision, Delivery, DeliveryOrigin, DeliveryView, MAX_APPEND_RECORDS,
    MAX_CARRIED_OUTBOX_BYTES, OutboxDelivery, OutboxReport, OutgoingMessage, QueuedMessage,
    ReplyGrantOnRelease, SENT_RETENTION_MS, SentMessage, SignedMessage, UNDELIVERABLE_MAX_MS,
    UNDELIVERABLE_MS, UNDELIVERABLE_QUICK_MS, UNDELIVERABLE_RETRY_MS, UNDELIVERABLE_TRIES,
    UNDELIVERABLE_TRY_SPACING_MS, UndeliverableReason,
};

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use pubky_dispatch_core::chain::{SignedHead, TransitionProof};
use pubky_dispatch_core::enc::zbase32_encode;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ident::NamingKey;
use pubky_dispatch_core::keys::{AppKeys, ReceiveKey, ScopeKey, ScopeKeys};
use pubky_dispatch_core::ops::{Condition, OpKind, Position};
use pubky_dispatch_core::records::{
    AppCert, AppRequest, Approval, CLOCK_TOLERANCE_MS, DAY_MS, IdentityDoc, KeyBundle,
    ReceiveKeyBody, ReceiveKeyRecord,
};
use pubky_dispatch_core::sig::SignedDoc;
use serde::{Deserialize, Serialize};

use self::chain::ChainView;
#[cfg(test)]
use self::restore::restore_build_error;
use self::restore::{LayerCheck, Restorable, on_empty_store};
use self::state::{
    BundleState, CachedDoc, Cursor, Device, HeldEntry, HeldKey, JoinStep, KnownKid, LeaveState,
    Meta, ParkedEntry, PendingEffect, PendingRecord, Processed, Reader, Registration,
    RestorePending, RestoreState, RetryEntry, Rotation, ServiceTime, Tx, UnreadEntry, key,
};
use crate::client::{Batch, Credentials, DispatchClient, Submitted};
use crate::clock::{AppClock, Clock, ClockSample};
use crate::error::{ClientError, StoreError};
use crate::store::{StoreHandle, client_namespace};
use crate::transport::Transport;

/// How many entries of the protocol's local state one store scan reads.
const PROTOCOL_SCAN_PAGE: u32 = 256;

/// The default receive key rotation interval: a day (Dispatch spec 3.6).
pub const DEFAULT_ROTATION_MS: u64 = DAY_MS;

/// The shortest rotation interval: an hour (Dispatch spec 3.6).
pub const MIN_ROTATION_MS: u64 = 3_600_000;

/// The default bounded wait for a sender that can't be checked, after which the entry is
/// stored locally and the cursor moves past it: 24 hours (Dispatch spec 8.2, the app's
/// choice).
pub const DEFAULT_PARK_AFTER_MS: u64 = DAY_MS;

/// The default time a cursor-only move waits for the app's next batch (Dispatch spec 8.2).
pub const DEFAULT_CURSOR_DEFER_MS: u64 = 2_000;

/// The longest a cursor-only move may be deferred while the app runs (Dispatch spec 8.2).
pub const MAX_CURSOR_DEFER_MS: u64 = 10_000;

/// How long processed (sender, `msg_id`) pairs are kept: 30 days plus the clock tolerance
/// (Dispatch spec 11).
pub const PROCESSED_RETENTION_MS: u64 = 30 * DAY_MS + CLOCK_TOLERANCE_MS;

/// How long a two-step leave waits after the app's removal is published before it deletes
/// its keys: the readers' 10-minute cache (Dispatch spec 12.3).
pub const LEAVE_CACHE_MS: u64 = 10 * 60_000;

/// A service time this far ahead of the device clock is shown to the user (Dispatch spec
/// 10.1).
pub const SERVICE_TIME_AHEAD_MS: u64 = DAY_MS;

/// The integrator's choices for one app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppConfig {
    /// The receive key rotation interval, at least [`MIN_ROTATION_MS`].
    pub rotation_interval_ms: u64,
    /// The bounded wait before an entry whose sender can't be checked is stored locally.
    pub park_after_ms: u64,
    /// How long a cursor-only move waits for the next batch, at most
    /// [`MAX_CURSOR_DEFER_MS`].
    pub cursor_defer_ms: u64,
    /// Items per feed page, 1 to 500.
    pub page_size: u32,
    /// Whether the app publishes its record on the Homeserver, as an app whose protocol
    /// needs public data does (Dispatch spec 4.2); such an app leaves in two steps (Dispatch spec
    /// 12.3). It needs [`AppEnv::homeserver_writer`].
    pub publishes_record: bool,
    /// The time budget of each bounded call, in milliseconds by the app's clock: 20 s by
    /// default. Once it has passed since the call began:
    /// - [`App::receive`]'s looping steps start no further request, each after its first,
    ///   and the read says [`ReceiveReport::more`], what is left kept for the next read;
    /// - [`App::update_record`] tries no further write;
    /// - [`App::list_collection`] and [`App::list_collections`] ask for no further page
    ///   after their first, and [`App::peek`] reads no further page.
    ///
    /// Each in-flight HTTP send has its own timeout. [`App::submit_batch`] bounds its
    /// work by the calls it makes, and so does a call that sends messages
    /// ([`App::flush_outbox`]). A signed timestamp correction can add an HTTP send within a
    /// call.
    pub call_budget_ms: u64,
}

/// [`AppConfig::call_budget_ms`] by default.
pub const DEFAULT_CALL_BUDGET_MS: u64 = 20_000;

/// The time budget of one bounded call ([`AppConfig::call_budget_ms`]): when it began, by
/// the app's clock. Passed down to the loops of the call, so a call made inside another
/// keeps its own and a dropped call leaves nothing behind.
#[derive(Debug)]
pub(crate) struct CallBudget {
    began_ms: u64,
    budget_ms: u64,
    /// The calls one of which spends the budget by waiting: of a read alone
    /// ([`App::receive_until_called`]).
    calls: Option<WaitingCalls>,
    /// Whether one did, so that something was left for it.
    gave_way: AtomicBool,
}

impl CallBudget {
    /// Whether the call has spent its budget at `now_ms`: it starts no further request. Asked
    /// only with something left to do.
    pub(crate) fn spent(&self, now_ms: u64) -> bool {
        if self.calls.as_ref().is_some_and(WaitingCalls::any) {
            self.gave_way.store(true, Ordering::Relaxed);
            return true;
        }
        now_ms.saturating_sub(self.began_ms) >= self.budget_ms
    }

    /// Whether the call left something because another one waited.
    pub(crate) fn gave_way(&self) -> bool {
        self.gave_way.load(Ordering::Relaxed)
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            rotation_interval_ms: DEFAULT_ROTATION_MS,
            park_after_ms: DEFAULT_PARK_AFTER_MS,
            cursor_defer_ms: DEFAULT_CURSOR_DEFER_MS,
            page_size: 100,
            publishes_record: false,
            call_budget_ms: DEFAULT_CALL_BUDGET_MS,
        }
    }
}

impl AppConfig {
    fn rotation_ms(&self) -> u64 {
        self.rotation_interval_ms.max(MIN_ROTATION_MS)
    }

    fn defer_ms(&self) -> u64 {
        self.cursor_defer_ms.min(MAX_CURSOR_DEFER_MS)
    }

    fn page(&self) -> u32 {
        self.page_size.clamp(1, 500)
    }
}

/// What an app runs on: the host's store, the transport to its Dispatch, the clock, the
/// Homeserver reader and, for an app that publishes its record, the Homeserver writer.
#[derive(Clone)]
pub struct AppEnv {
    /// The host's store. Protocol callbacks read it directly on the app's async task
    /// ([`crate::store::StateStore`], "Where the calls run").
    pub store: StoreHandle,
    /// The transport to the Dispatch.
    pub transport: Arc<dyn Transport>,
    /// The app's clock.
    pub clock: Arc<dyn Clock>,
    /// Reads of Homeservers.
    pub homeserver: Arc<dyn HomeserverReader>,
    /// Writes to the own identity's Homeserver, for an app that publishes its record
    /// ([`AppConfig::publishes_record`]); `None` for one that doesn't.
    pub homeserver_writer: Option<Arc<dyn HomeserverWriter>>,
}

impl AppEnv {
    fn observe_clock(&mut self) -> Arc<AppClock> {
        let clock = Arc::new(AppClock::new(Arc::clone(&self.clock)));
        self.clock = Arc::clone(&clock) as Arc<dyn Clock>;
        clock
    }
}

impl std::fmt::Debug for AppEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AppEnv({:?})", self.store)
    }
}

/// A new app's approval, as it joins (Dispatch spec 12.1).
#[derive(Clone)]
pub struct JoinRequest {
    /// The identity that approved the app.
    pub identity: [u8; 32],
    /// The app's keys, the ones its request named.
    pub keys: AppKeys,
    /// The app request it sent.
    pub request: AppRequest,
    /// The approval's JSON bytes, from the companion claim whose signature the caller
    /// verified (Dispatch wire 3.10).
    pub approval: Vec<u8>,
}

impl std::fmt::Debug for JoinRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "JoinRequest({:?})", self.keys)
    }
}

/// A token the host makes only after it showed the user what the call does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserConfirmed(());

impl UserConfirmed {
    /// The user confirmed.
    pub fn new() -> Self {
        Self(())
    }
}

impl Default for UserConfirmed {
    fn default() -> Self {
        Self::new()
    }
}

/// How the app leaves (Dispatch spec 12.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaveMode {
    /// Call `leave`, and delete the keys only once the signer published the app as
    /// removed and readers' caches passed: for an app whose record readers act on.
    TwoStep,
    /// Call `leave` and delete the keys at once, for example on uninstall. The user was
    /// warned that what readers do with the app's record may still reach it.
    Immediate(UserConfirmed),
}

/// Where a leave stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaveReport {
    /// The app left; the signer hasn't published it as removed yet.
    AwaitingRemoval,
    /// Published as removed; the keys go at this app-clock time.
    Removed {
        /// When.
        delete_keys_at_ms: u64,
    },
    /// The app left, and its keys are deleted: nobody goes on under its App ID.
    Done,
    /// The keys on this device are deleted, and the app itself isn't known to have left: the
    /// own `identity.json` may go on listing it until the user removes it in the signer, and
    /// another copy of the app may go on under the App ID. So it ends, while the app is still
    /// listed, for a paused one ([`App::pause`]), for one restored that hasn't registered its
    /// own receive key yet, and for one whose leave the service refused or, holding no account
    /// of the identity, couldn't take (Dispatch spec 12.3).
    EndedHere,
}

/// The keys a device of the app shares with the app's other devices through the app's own
/// device sync (Dispatch spec 3.1, 3.6). Sensitive: its `Debug` shows no key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeys {
    /// The generation the sharing device follows, whose service `registered` speaks of.
    generation: u64,
    receive_keys: Vec<HeldKeyOut>,
    known: Vec<(String, u64)>,
    rotation_ms: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HeldKeyOut {
    key: ReceiveKey,
    record: SignedDoc,
    /// Whether the service the sharing device follows registered it, as far as it knows.
    registered: bool,
}

impl std::fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DeviceKeys({} keys)", self.receive_keys.len())
    }
}

/// An app's backup (Dispatch spec 12.4), as the app's own backup scheme stores it, encrypted
/// under a key the app or its user holds. It holds the signing key, so whoever opens it can act
/// as the app until the app is revoked: the app keeps the key that opens it apart from it
/// (Dispatch spec 12.4). Its `Debug` shows no key.
#[derive(Clone, Serialize, Deserialize)]
pub struct AppBackup {
    #[serde(deserialize_with = "AppBackup::read_version")]
    v: u32,
    meta: Meta,
    keys: AppKeys,
    cert: SignedDoc,
    /// A replaced certificate with `claims.write`, for historical claim evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cert_evidence: Option<SignedDoc>,
    /// The record the app presents, which may be one the Dispatch hasn't accepted yet.
    record: SignedDoc,
    /// The newest record the Dispatch accepted from the app (`record/accepted`), apart from
    /// `record`: a restore publishes only accepted bytes, deferring repair while a newer
    /// local record choice is unresolved (Dispatch spec 4.2). Absent from
    /// a backup of an app the Dispatch accepted no record from that it knows of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accepted: Option<SignedDoc>,
    naming: NamingKey,
    naming_part: Option<KeyBundle>,
    scope_keys: Vec<ScopeKey>,
    own_doc: SignedDoc,
    receive_keys: Vec<HeldKey>,
    known: Vec<(String, u64)>,
    rotation: Rotation,
    device: Device,
    cursor: Cursor,
    chain: state::ChainRecord,
    chain_at: Vec<(u64, String)>,
    chain_batches: Vec<(String, u64)>,
    departed: Vec<(String, u64)>,
    bundle: BundleState,
    /// The local ID the next entry stored locally takes (`parkid`), so a restore gives out
    /// none the app gave out before the backup, whether or not the backup carries its entry.
    stored_next: u64,
    /// Unprocessed custody and its owed drop notices, independent of a protocol layer.
    waiting: unverified::WaitingOut,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    deletions: Vec<deletion::Observation>,
    put_backs: Vec<put_back::RecordHold>,
    record_settlements: Vec<batch::PendingBatch>,
    peers: admission::observations::SavedPeers,
    loss_lists: Option<recovery::lists::SavedLists>,
    loss_answers: Option<recovery::answers::SavedAnswers>,
    finished_list_upload: Option<u64>,
    /// Every duty event the protocols hadn't acknowledged, with the protocols each is for,
    /// but those [`events::Duty::backup_carries`] leaves out: a restore tells each again, to
    /// the protocols it registers (Dispatch spec 12.4 "Notices owed to the protocol").
    duties: Vec<events::KeptDuty>,
    /// How many duty events the backup's store held that didn't read: a restore tells
    /// the protocols how many are lost ([`AppEvent::RestoreLeftBehind`]).
    duties_left_behind: u64,
    /// The hash of the renewed certificate the app refused (`cert/refused`), `None` when
    /// it refused none: a restore keeps it with the carried [`AppEvent::CertificateRefused`],
    /// so the same certificate is refused without telling it twice.
    cert_refused: Option<String>,
    /// When the backup was taken, the app's clock: a restore reinstalls the messages whose
    /// delivery is owed only within [`SENT_RETENTION_MS`] of it.
    taken_ms: u64,
    /// The highest service time the app had verified when the backup was taken, the base of
    /// the outbox's replay deadline in place of `taken_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    taken_service_ms: Option<u64>,
    /// The outbox (`out/`), oldest first, within its byte budget (`send::carried_outbox`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    outbox: Vec<send::OutboxItem>,
    /// The messages of the outbox left out past the budget, and whether each is a re-send.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    outbox_left_out: Vec<(String, bool)>,
    /// The counterparties whose messages the app holds ([`App::hold_queued`]), in base64:
    /// a restore holds them too, so it delivers none of their messages.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    held_counterparties: Vec<String>,
    /// The messages of `outbox` the app holds ([`App::hold_message`]), by `msg_id`: a
    /// restore holds them too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    held_messages: Vec<String>,
    /// The messages of `outbox` held by an earlier restore ([`App::restore_held_messages`]),
    /// by `msg_id`, kept apart from [`Self::held_messages`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    restore_held_messages: Vec<String>,
    /// Each protocol's expiry policy (`rexp`), retained on restore: fixed deadlines stay
    /// fixed and lifetimes resolve from each new signed timestamp. The earliest resolved
    /// finite policy is the record's expiry. Empty while no protocol asked for one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    record_expiries: Vec<(String, own_record::RecordExpiry)>,
    /// Unsigned member edits, paired with their owners' expiry choices above: every
    /// restore holds them aside, and signs none.
    record_members: Vec<(String, Option<serde_json::Map<String, serde_json::Value>>)>,
    #[serde(
        default,
        skip_serializing_if = "record_members::RecordChanges::is_empty"
    )]
    record_changes: record_members::RecordChanges,
    /// The protocols' layers of a layered backup ([`App::backup_layered`]), one per
    /// protocol, in registration order; absent from a plain backup's bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    layers: Vec<LayerOut>,
    /// What the app's feed held beyond its cursor when a layered backup was taken; absent
    /// from a plain backup's bytes, present in every layered one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    beyond_cursor: Option<BeyondCursor>,
    /// The re-send and missed-entries calls owed when the backup was taken (`owed/`), each
    /// by its key after the prefix, with its value as stored, the protocols it is owed to
    /// among it. Most are at or behind the backup's cursor, which the restored feed never
    /// shows again; one may be ahead of it, carried ahead by an earlier restore in place,
    /// and waits for the feed to reach its item. A deny list call is left out: every
    /// restore tells every protocol a deny list gap at the restored cursor, whose full list
    /// covers it.
    owed: Vec<(String, serde_json::Value)>,
    /// The seen mark of every record the app holds one for (`hw/`), as the store holds it,
    /// but those that didn't fit the restore's one commit and those a protocol left out
    /// ([`Protocol::leave_out_of_backup`]): every restore installs them in place of the store's
    /// own (Dispatch spec 8.2, 12.4 "Seen marks").
    seen_marks: Vec<seen_marks::CarriedMark>,
    /// Whether the backup's marks are incomplete: some didn't fit and were left out, or one
    /// couldn't be read when the backup was taken and was skipped. The restore tells each
    /// protocol so once ([`AppEvent::SeenMarksIncomplete`]), as it does when the marks don't
    /// all fit its own commit.
    seen_marks_incomplete: bool,
}

/// A [`ProtocolLayer`] as a backup's bytes carry it: the protocol's name and its data in
/// base64.
#[derive(Clone, Serialize, Deserialize)]
struct LayerOut {
    name: String,
    data: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    deletions: Vec<deletion::Receipt>,
}

/// What the app's feed holds beyond its cursor at the moment of a layered backup: the
/// entries processed past a held one, the entries stored locally, and the processed pairs
/// (Dispatch spec 11). The protocols' layers reflect those entries, so a restore that brought
/// them back without these would hand the entries to the protocols again.
#[derive(Clone, Serialize, Deserialize)]
struct BeyondCursor {
    /// The registered protocols whose layers and feed progress were taken together.
    protocols: Vec<String>,
    /// Missed items already handed beyond the committed cursor.
    missed: Vec<u64>,
    /// The sequence and highest held cursor already handed to these layers.
    held_gap: Option<(u64, u64)>,
    seen: Vec<u64>,
    parked: Vec<(u64, ParkedEntry)>,
    /// Each pair's key after `proc/`, and its record.
    processed: Vec<(String, Processed)>,
}

impl std::fmt::Debug for AppBackup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AppBackup({})", zbase32_encode(&self.meta.app_id))
    }
}

impl AppBackup {
    /// The backup's bytes.
    ///
    /// # Errors
    ///
    /// [`AppError::Store`] if it can't be written.
    pub fn to_bytes(&self) -> Result<Vec<u8>, AppError> {
        serde_json::to_vec(self)
            .map_err(|_| AppError::Store(StoreError::Other("the backup can't be written".into())))
    }

    /// The hash of the backup's bytes, which names it in the store it is restored into
    /// (`rfrom`).
    fn hash(&self) -> Result<[u8; 32], AppError> {
        Ok(pubky_dispatch_core::enc::hash(&self.to_bytes()?))
    }

    fn require_version(v: u32) -> Result<u32, &'static str> {
        if v == SCHEMA_VERSION {
            Ok(v)
        } else {
            Err("the backup is of another schema version")
        }
    }

    fn read_version<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
        Self::require_version(u32::deserialize(d)?).map_err(serde::de::Error::custom)
    }

    /// Read a backup's bytes. A layered backup is told by its `layers` and `beyond_cursor`
    /// members, under the same version as a plain one.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidData`] if they don't read as a backup, or their version isn't
    /// [`SCHEMA_VERSION`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AppError> {
        #[derive(Deserialize)]
        struct Version {
            v: u32,
        }
        let version: Version = serde_json::from_slice(bytes)
            .map_err(|_| AppError::InvalidData("the backup doesn't read".into()))?;
        Self::require_version(version.v).map_err(|why| AppError::InvalidData(why.into()))?;
        serde_json::from_slice(bytes)
            .map_err(|_| AppError::InvalidData("the backup doesn't read".into()))
    }

    /// Leave out the marks `left` that didn't fit the restore's one commit, the backup then
    /// incomplete (Dispatch spec 12.4 "Seen marks").
    fn leave_out_marks(&mut self, left: &[[u8; 32]]) {
        if !left.is_empty() {
            let left: std::collections::BTreeSet<&[u8; 32]> = left.iter().collect();
            self.seen_marks.retain(|mark| !left.contains(&mark.key()));
            self.seen_marks_incomplete = true;
        }
    }

    /// The protocols' layers the backup holds, one per protocol, in the order they were
    /// registered when it was taken; none for a plain backup.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidData`] if a layer's data doesn't read, or two layers name one
    /// protocol.
    pub fn layers(&self) -> Result<Vec<ProtocolLayer>, AppError> {
        let mut out: Vec<ProtocolLayer> = Vec::with_capacity(self.layers.len());
        for layer in &self.layers {
            if out.iter().any(|held| held.protocol == layer.name) {
                return Err(AppError::InvalidData(
                    "the backup: two layers name one protocol".into(),
                ));
            }
            out.push(ProtocolLayer {
                protocol: layer.name.clone(),
                data: pubky_dispatch_core::enc::unb64(&layer.data).map_err(|_| {
                    AppError::InvalidData("the backup: a protocol layer doesn't read".into())
                })?,
            });
        }
        Ok(out)
    }
}

/// What made a backup too large for its restore's one commit.
enum TooLargeFor {
    /// Its duty events not acknowledged, this many: it fits without them.
    Duties(u64),
    /// The rest of it, with the store's size refusal.
    Rest(AppError),
}

impl TooLargeFor {
    fn reason(&self) -> BackupRefusal {
        match self {
            Self::Duties(duty_events) => BackupRefusal::DutiesTooLarge {
                duty_events: *duty_events,
            },
            Self::Rest(_) => BackupRefusal::TooLarge,
        }
    }

    fn into_error(self) -> AppError {
        match self {
            Self::Duties(duty_events) => Refusal::DutiesTooLarge { duty_events }.into(),
            Self::Rest(error) => error,
        }
    }
}

/// The latest time a clock can say. A backup's check builds its restore with it, so the
/// times any restoring device writes take no more digits than the check's (Dispatch spec 12.4).
struct LatestClock;

impl Clock for LatestClock {
    fn now_ms(&self) -> u64 {
        u64::MAX
    }
}

/// `env` as a backup's check builds a restore: over an empty store, as on a new device, and
/// with [`LatestClock`].
fn for_a_check(env: &AppEnv) -> AppEnv {
    let mut check = on_empty_store(env);
    check.clock = Arc::new(LatestClock);
    check
}

/// A backup's check builds onto an empty store, which carries nothing of an earlier
/// installation: a refusal that says it does fails the check closed.
fn carried_by_a_check() -> AppError {
    AppError::InvalidData("the backup's check carried an earlier installation's state".into())
}

/// The app's state in memory, as the store holds it.
#[derive(Clone, Debug)]
pub(crate) struct AppState {
    pub(crate) meta: Meta,
    pub(crate) keys: AppKeys,
    pub(crate) cert: AppCert,
    pub(crate) renewal: Option<renewal::KeptRenewal<AppCert>>,
    pub(crate) record: SignedDoc,
    pub(crate) naming: NamingKey,
    naming_part: KeyBundle,
    pub(crate) scope_keys: ScopeKeys,
    pub(crate) bundle: BundleState,
    pub(crate) own_doc: IdentityDoc,
    pub(crate) receive_keys: BTreeMap<u64, HeldKey>,
    pub(crate) known_kids: BTreeMap<[u8; 8], u64>,
    pub(crate) registrations: BTreeMap<u64, Registration>,
    pub(crate) rotation: Rotation,
    pub(crate) device: Device,
    pub(crate) cursor: Cursor,
    pub(crate) chain: Option<ChainView>,
    pub(crate) held: BTreeMap<u64, HeldEntry>,
    deletions: deletion::Observations,
    deletion_receipts: deletion::Receipts,
    /// The certificates and stored writes whose signatures verified. In memory only.
    checked: checked::CheckedWrites,
    /// The indexes of histories opened from the store. In memory only.
    open_indexes: history::OpenIndexes,
    /// The indexes the Homeserver answered for and didn't give. In memory only.
    withheld_indexes: history::WithheldIndexes,
    /// The copies that a history file doesn't account for. In memory only.
    compared_copies: history::ComparedCopies,
    /// Where the app may lack a write that the feed showed only as a stub. In memory only.
    stubs: history::Stubs,
    put_backs: put_back::Holds,
    pub(crate) retries: BTreeMap<u64, RetryEntry>,
    /// The counts of the store's retries at entries stored locally, by local ID.
    pub(crate) stored_retries: BTreeMap<u64, RetryEntry>,
    /// The local ID the next entry stored locally takes (`parkid`): it only goes up.
    pub(crate) next_stored_id: u64,
    /// Where the retries of stored entries stand in their round (`parkn`), so a bounded
    /// number each read reaches every one in turn.
    pub(crate) parked_round: state::ParkedRound,
    pub(crate) seen: BTreeSet<u64>,
    pub(crate) asked: BTreeSet<u64>,
    pub(crate) parked: BTreeMap<u64, ParkedEntry>,
    pub(crate) departed: BTreeMap<[u8; 16], u64>,
    pub(crate) join: JoinStep,
    pub(crate) pending_effect: Option<PendingEffect>,
    pub(crate) pending_record: Option<PendingRecord>,
    /// The record the Dispatch holds and the Homeserver is still owed (`pending/publish`).
    pub(crate) pending_publish: Option<SignedDoc>,
    /// The newest record the Dispatch accepted from the app (`record/accepted`), the one a
    /// publication writes.
    pub(crate) accepted: Option<SignedDoc>,
    pub(crate) alarm: Option<Alarm>,
    /// The pause of a copy left behind (`pause` module, Dispatch spec 3.6).
    pub(crate) pause: Option<Pause>,
    pub(crate) restore: Option<RestoreState>,
    /// After a restore, why a read didn't take the record the Dispatch holds as the base
    /// (`rbase`, [`RecordBaseCause`]); `None` once one did, or after no restore. Kept apart
    /// from `restore`, which reconciliation's end removes: no record is built on an unread
    /// base after it either.
    pub(crate) base_unread: Option<RecordBaseCause>,
    /// The renewed certificate the app refused (`cert/refused`), as stored: kept here so the
    /// gates where a record is signed or sent read it. One that doesn't read names nothing.
    pub(crate) cert_refused: Option<String>,
    /// The app's entry at the Dispatch that didn't verify, until one that does is read
    /// (`rentry`, [`UnreadEntry`]).
    pub(crate) unread_entry: Option<UnreadEntry>,
    /// The last restore's check of the cursor the service holds (`hcur`).
    pub(crate) restore_cursor: Option<held_cursor::RestoreCursor>,
    /// After a restore, no read reached the end of the feed yet with the restore's own key
    /// registered (`rpage`): a registration it takes as the app's, or a continuity gap from
    /// the backup's position, may still be ahead (Dispatch spec 8.3, 12.4 step 2.4).
    pub(crate) restore_page_owed: bool,
    pub(crate) leave: Option<LeaveState>,
    pub(crate) service_time: Option<ServiceTime>,
    /// The app isn't current any more, or its account is gone: every read stops.
    pub(crate) gone: Option<provider::GoneRecord>,
    pub(crate) health: health::ServiceHealth,
    display_read: Option<DisplayRead>,
    /// The ID the next duty event takes (`dutyn`).
    pub(crate) next_duty: u64,
    /// The store's event epoch (`dutye`).
    pub(crate) duty_epoch: state::DutyEpoch,
    /// The wait before the account counts as erased, while it runs.
    pub(crate) erasing: Option<provider::ErasingRecord>,
}

#[derive(Clone)]
struct ServiceTimeSample {
    /// The key of the service whose time it is.
    key: [u8; 32],
    local: ClockSample,
    service_ms: u64,
}

/// Permission and notification changes saved with a renewed certificate.
#[derive(Debug, Default)]
struct RenewalChanges {
    removed: Vec<deletion::Id>,
    receipts: deletion::Receipts,
    cursor: Cursor,
    next_duty: u64,
    duty_owners: BTreeMap<u64, Vec<String>>,
}

/// Held while a step changes the app's memory ahead of the store. Dropped before the step
/// ended well, by an error or because the host dropped the call, it has the next call read
/// the store again ([`App::reload`]).
struct ReloadGuard(Option<Arc<AtomicBool>>);

impl ReloadGuard {
    fn done(mut self) {
        self.0 = None;
    }

    fn finish<T>(self, app: &mut App, result: Result<T, AppError>) -> Result<T, AppError> {
        app.reload |= result.is_err();
        self.done();
        result
    }
}

impl Drop for ReloadGuard {
    fn drop(&mut self) {
        if let Some(flag) = &self.0 {
            flag.store(true, Ordering::Relaxed);
        }
    }
}

/// One app of an identity, on top of the Dispatch.
pub struct App {
    env: AppEnv,
    clock: Arc<AppClock>,
    protocols: ProtocolSet,
    config: AppConfig,
    ns: String,
    /// On the heap: every caller that holds the app by value has its size on the stack.
    state: Box<AppState>,
    client: DispatchClient,
    /// The next state-changing call must reload from the store.
    reload: bool,
    /// A [`ReloadGuard`] was dropped: a reload is owed, as with `reload`.
    interrupted: Arc<AtomicBool>,
    /// Whether this run resolved the base its next record builds on after a load (Dispatch
    /// spec 4.2, "The base after a load"; `STATE.md`, "The base after a load"): false after
    /// a load until an answer whose entry verifies, or has none, is taken, or the app went on
    /// over one that doesn't ([`App::base_after_load_taken`]).
    /// A join holds the newest record, and a restore has its own first read.
    base_read: bool,
    /// Whether a renewal was taken since the base was last judged, in memory: a base left
    /// unread was judged from the certificate before it, and the next read judges it again.
    renewed_since_base: bool,
    /// Whether the app looked at its own directory entry since it was loaded, as it does
    /// before its first write or backup ([`App::check_own_key`]). A join and a restore
    /// register a key of their own, and need no look.
    own_key_checked: bool,
    /// The restore that made this app went on with the store as it was
    /// ([`App::already_restored`]). In memory only.
    already_restored: bool,
    /// A failed or interrupted save may have left memory and the store out of sync.
    save_needs_reload: bool,
    /// The service time record changed and goes with the next commit.
    service_time_dirty: bool,
    /// The held alarm still needs a confirmed durable commit.
    alarm_dirty: bool,
    /// A verified health change awaiting its durable state and duty commit.
    pending_health: Option<health::ServiceHealth>,
    /// Device-clock interval for reporting a sustained outage (Dispatch spec 12.6).
    unreachable_after_ms: u64,
    /// The last Homeserver read that confirmed the own `identity.json`; kept in memory only.
    identity_confirmed: Option<identity::Confirmed>,
    /// When a read of the own `identity.json` from the Homeserver was last tried, answered or
    /// not ([`App::own_look_due`]). In memory only.
    own_doc_tried: Option<crate::clock::ClockSample>,
    /// The listed certificates the own directory answered a read for, to judge a record
    /// write: each is read for once while the app runs. Kept in memory only.
    directory_asked: Vec<[u8; 32]>,
    /// When such a read last failed, device clock: none again for [`SENDER_REREAD_MS`],
    /// then a later write's judging reads again. Cleared by a read that answers. In memory
    /// only.
    directory_failed_ms: Option<u64>,
    events: Vec<AppEvent>,
    /// Whether an owed call holds the read, as the last retry of `owed/` left it, and set as
    /// calls are owed. In memory only.
    owed_known: Option<bool>,
    /// How far each protocol has been told, (generation, `seq`), as `told/<name>` keeps it
    /// and as the read under way moved it (`order` module): a protocol is told nothing past
    /// the item right after its position ([`App::may_tell`]).
    told: order::Positions,
    /// The positions as the store holds them, so a commit writes only those that moved.
    told_kept: order::Positions,
    /// Whether the positions were read from the store since the last reload.
    told_loaded: bool,
    /// Where the walk of the read under way stands, inside a page ([`App::may_tell`]). In
    /// memory only.
    walk: Option<order::Walk>,
    /// The collection prerequisites (`list_due`), as the read's last listing step left
    /// them: each protocol waits at its listing's position, including sequence zero
    /// ([`App::may_tell`]). In memory only.
    listing_due: records::ListDue,
    /// Calls still owed to each protocol, derived from the retained queue and updated as
    /// the read keeps a call. They remain prerequisites even at zero (`order` module).
    pending_calls: Vec<order::Kept>,
    /// How many reads in a row stopped at an owed call or deny list gap the protocol didn't
    /// take ([`AppEvent::OwedCallHeld`]). In memory only.
    owed_held_reads: u32,
    /// The calls and listings kept past the cursor, by their item's `seq` in the cursor's
    /// sequence, which a move or a key change in place continues under the next generation,
    /// each with the protocols it names, as a restore in place carries a call: the feed
    /// passes such an item without handing it, the kept form being that item's notice, and
    /// the protocols it names stay before it, so each takes it in feed order, once, when a
    /// read's start finds the cursor there. It may be any distance ahead. Set at each read's
    /// start. In memory only.
    kept_ahead: std::collections::BTreeMap<u64, order::KeptAhead>,
    /// The read (by [`App::receive`]'s count) the own directory was read in for a deny list
    /// change's writer, and whether it answered: once a read. In memory only.
    deny_directory_read: Option<(u64, bool)>,
    /// The highest duty event counter queued in `events` since the app was made: a kept one
    /// above it is queued after a reload (`events` module, "Duty events").
    duty_queued: u64,
    /// The highest duty event counter handed to the host since the app was made: no
    /// acknowledgement removes one above it.
    duty_handed: u64,
    /// The protocols each duty event reported or listed by this app value is for, by its
    /// counter, until they acknowledge it ([`App::event_owners`]). In memory only.
    duty_owners: BTreeMap<u64, Vec<String>>,
    /// The verified service time and its device-clock sample in this call
    /// ([`App::fresh_service_time`]). Never restored from a backup or reopened store.
    time_fresh_at: Option<ServiceTimeSample>,
    /// The run of the histories' background work under way ([`App::next_history_task`]), while
    /// the host has it. In memory only: a run that ended anywhere loses nothing.
    history_run: std::sync::Weak<()>,
    /// What reads ahead of the feed didn't find. In memory only.
    absences: history::Absences,
    /// The histories somebody waits for. In memory only.
    wanted_histories: history::WantedHistories,
    /// The read scopes of the records held, for finding the histories. In memory only.
    sub_scopes: history::SubScopes,
    /// The indexes this app joined that no history record names yet, in memory only.
    joined_roots: history::JoinedRoots,
    /// When a kept batch was last answered with a `retry_after` to wait out, the end of that
    /// wait, both device clock, and the answer's code: no read sends the kept batches again in
    /// between (`App::resume_batches_before_feed`). Kept in memory only: a restart sends
    /// them at its first read.
    kept_wait: Option<(u64, u64, String)>,
    /// The end of the wait the answer to a recovery upload asked, device clock: no upload of a
    /// provider loss's steps goes before it. In memory only.
    loss_upload_wait: Option<u64>,
    /// When an answer of each recipient's Dispatch that didn't verify last had its
    /// `identity.json` read again (`send.rs`, [`SENDER_REREAD_MS`]), device clock; for the own
    /// identity, when a newer version that a counterparty's Dispatch named wasn't found. Kept in
    /// memory only: it bounds the reads, and a restart may read once more.
    peer_rereads: HashMap<[u8; 32], u64>,
    /// The messages whose last try was refused as not admitted or not current, each with its
    /// recipient and the time, app clock, for as long as the flushes may leave it out
    /// ([`UNDELIVERABLE_RETRY_MS`]). Kept in memory only: an app just loaded tries each once.
    refused: HashMap<String, ([u8; 32], u64)>,
    /// What is to be sent, and the lanes it goes in (`lane.rs`). In memory only.
    lanes: lane::Lanes,
    /// Who is being asked, and since when (`turns.rs`). In memory only.
    places: turns::Places,
    /// The identities whose `identity.json` the public call under way couldn't read from their
    /// Homeservers, which it asks no second time ([`App::begin_reads`]).
    failed_reads: directory::FailedReads,
    /// The requests to other people's servers, and who waits for one (`peer.rs`). In memory
    /// only.
    /// On the heap: every caller that holds the app by value has its size on the stack.
    peer_requests: Box<peer::PeerRequests>,
    /// How many reads ([`App::receive`]) this app began since it was loaded.
    reads_begun: u64,
    /// The worst held-cursor verdict of the read under way's pages ([`HeldCursor::worse`]),
    /// taken into its report. In memory only.
    held_cursor_read: Option<HeldCursor>,
    last_collection_read: Option<Arc<feed::ReadCoverage>>,
    /// The answer of the app's own list read ([`App::allow_list`]) whose gap no read has told
    /// yet ([`App::take_own_lists`]). In memory only: an app loaded again reads the lists
    /// for the gap.
    own_lists: Option<admission::OwnLists>,
    /// Which local certificate a checked own directory establishes at one signed service head.
    record_page_reader: Option<records::PageReader>,
    /// The sequence and highest held cursor reported ahead with
    /// [`AppEvent::HeldCursorAhead`], so a report isn't told again at every page; cleared by
    /// a page that isn't ahead. In memory only.
    held_ahead_told: Option<(u64, u64)>,
    /// The read under way made a listing before handing any item, or before any of the page
    /// it reads next: it covers a gap ahead that page shows (`feed.rs`). In memory only.
    listed_before_items: bool,
    /// Whether a protocol's listing waits for a scope key while the read under way goes on
    /// for the others, as its listing step left it. In memory only.
    listing_waits: bool,
    /// Whether the read under way made its listing for every protocol. In memory only.
    listed_every: bool,
    /// The lowest position a page of that listing was read at, in this read or an earlier
    /// one, 0 if the app held a record as it began, `None` when it asked for no page
    /// (`records::ListProgress`). In memory only.
    listed_since: Option<(u64, u64)>,
    /// Whether the last listing step found no own app record in the directory that verifies,
    /// but one that doesn't (`records/page_reader.rs`). In memory only.
    listing_record_unread: bool,
    /// How many times an owed reopening failed in the read under way ([`App::receive`]):
    /// after [`records::REOPEN_TRIES_PER_READ`], it is left for the next read. In memory
    /// only.
    reopen_failures: u32,
    /// The earliest list position kept ahead of the cursor, once known; `Some(None)` when
    /// none is kept. A commit that only advances the cursor scans the kept positions once the
    /// cursor reaches it (Dispatch spec 7, 8.3).
    retained_floor: Option<Option<FeedPosition>>,
    /// Set while a read follows a provider change: a loss's list step then waits until the
    /// read's feed is read (`App::list_step_after_read`).
    defer_list_step: bool,
    /// Set by a read that stops short of its feed for what the next read ends, not a
    /// protocol: a deny gap's list read or a deny change's check that failed for now, a gap
    /// in the feed's history, a deny change that can't be checked or an upload that added to
    /// the lists, each told at the next read, a freeze, or the app's own removal. Its list step waits for a read that reads on.
    read_short: bool,
    /// The device-clock time and signature of the accepted record last confirmed published.
    published_check: Option<(u64, String)>,
    /// When this app last asked for its full key bundle, device clock (`keys.rs`,
    /// [`keys::KEY_REQUEST_RETRY_MS`]). In memory only.
    bundle_asked_ms: Option<u64>,
    /// When a read last looked in the directory for a renewal the own `identity.json` lists
    /// and the app holds no `cert.put` for, without finding it, device clock
    /// ([`App::take_renewal_listed_elsewhere`]). In memory only.
    renewal_looked_ms: Option<u64>,
    /// Where a wait for the feed starts, as the last read left it ([`App::feed_wait`]). In
    /// memory only: a restart waits from the cursor.
    next_wait: wait::NextWait,
    /// The device time the last read that succeeded ended, in memory only: a quiet wait
    /// past [`UPKEEP_READ_MS`] after it is a read ([`App::feed_wait`]).
    read_done_ms: Option<u64>,
}

/// What [`App::from_parts`] makes an app from.
struct AppParts {
    env: AppEnv,
    clock: Arc<AppClock>,
    protocols: ProtocolSet,
    config: AppConfig,
    ns: String,
    state: Box<AppState>,
    client: DispatchClient,
}

/// Which call makes an app value.
enum MadeBy {
    Join,
    Load,
    Restore,
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "App({})", zbase32_encode(&self.state.meta.app_id))
    }
}

fn corrupt() -> AppError {
    AppError::Store(StoreError::Corrupt)
}

/// The ID of a store's first duty event.
const FIRST_DUTY: u64 = 1;

/// The entry a kept effect belongs to, as a backup holds it: stored as
/// [`ParkReason::Uncertain`], under its local ID if it was stored before (its flags kept),
/// else under `reserved`, the ID the live store reserved for it, built from what the kept
/// effect keeps of it.
fn uncertain_copy(
    state: &AppState,
    pending: &PendingEffect,
    reserved: Option<u64>,
) -> Result<(u64, ParkedEntry), AppError> {
    // An entry stored locally under a kept effect is kept until the effect settles
    // (`STATE.md`, `parked/`), and an entry read from the feed has its ID reserved: either
    // missing is a corrupt store.
    if let Some(id) = pending.stored {
        let stored = state.parked.get(&id).ok_or_else(missing)?;
        return Ok((
            id,
            ParkedEntry {
                reason: ParkReason::Uncertain,
                ..stored.clone()
            },
        ));
    }
    Ok((
        reserved.ok_or_else(missing)?,
        ParkedEntry {
            receipt: pending.entry.receipt,
            seq: pending.seq,
            generation: pending.generation,
            sender: pending.sender,
            cert: pending.entry.cert.clone(),
            accepted_at_ms: pending.accepted_at_ms,
            plaintext: pending.entry.plaintext.clone(),
            reason: ParkReason::Uncertain,
            round: state.parked_round.number,
            released: false,
            keys_at: None,
        },
    ))
}

fn missing() -> AppError {
    AppError::Store(StoreError::Corrupt)
}

/// Refuse a set of protocols that isn't the one the app was set up with (`protos`): one
/// that lacks a protocol the app runs would leave that protocol's state, owed calls and
/// duty events unattended, and one with another protocol would start it without a join.
fn check_protocol_names(stored: &[String], protocols: &ProtocolSet) -> Result<(), AppError> {
    if let Some(name) = stored.iter().find(|name| !protocols.contains(name)) {
        return Err(Refusal::Usage(format!(
            "the app runs the protocol `{name}`, which the set doesn't register"
        ))
        .into());
    }
    if let Some(name) = protocols.names().into_iter().find(|n| !stored.contains(n)) {
        return Err(Refusal::Usage(format!(
            "the set registers the protocol `{name}`, which the app wasn't set up with: a \
             restore adds it"
        ))
        .into());
    }
    Ok(())
}

impl App {
    // ---------------------------------------------------------------------------------
    // Joining, loading and restoring (Dispatch spec 12.1, 12.4)

    /// The app over `parts`, with everything it keeps in memory only as a run starts it.
    /// Nothing is read, written or sent.
    fn from_parts(made_by: MadeBy, parts: AppParts) -> App {
        let AppParts {
            env,
            clock,
            protocols,
            config,
            ns,
            state,
            client,
        } = parts;
        // Only a loaded app has the base of its next record and its own directory entry
        // still to look at (`App::base_read`, `App::own_key_checked`).
        let loaded = matches!(made_by, MadeBy::Load);
        App {
            env,
            clock,
            protocols,
            config,
            ns,
            state,
            client,
            reload: false,
            interrupted: Arc::default(),
            base_read: !loaded,
            renewed_since_base: false,
            own_key_checked: !loaded,
            already_restored: false,
            save_needs_reload: false,
            service_time_dirty: false,
            alarm_dirty: false,
            pending_health: None,
            unreachable_after_ms: health::DEFAULT_UNREACHABLE_MS,
            identity_confirmed: None,
            own_doc_tried: None,
            directory_asked: Vec::new(),
            directory_failed_ms: None,
            events: Vec::new(),
            owed_known: None,
            told: order::Positions::new(),
            told_kept: order::Positions::new(),
            told_loaded: false,
            walk: None,
            listing_due: records::ListDue::default(),
            pending_calls: Vec::new(),
            owed_held_reads: 0,
            kept_ahead: std::collections::BTreeMap::new(),
            deny_directory_read: None,
            duty_queued: 0,
            duty_handed: 0,
            duty_owners: BTreeMap::new(),
            time_fresh_at: None,
            history_run: std::sync::Weak::new(),
            absences: history::Absences::default(),
            wanted_histories: history::WantedHistories::default(),
            sub_scopes: history::SubScopes::default(),
            joined_roots: history::JoinedRoots::default(),
            kept_wait: None,
            loss_upload_wait: None,
            published_check: None,
            bundle_asked_ms: None,
            renewal_looked_ms: None,
            next_wait: wait::NextWait::Cursor,
            read_done_ms: None,
            peer_rereads: HashMap::new(),
            refused: HashMap::new(),
            lanes: lane::Lanes::default(),
            places: turns::Places::default(),
            failed_reads: directory::FailedReads::default(),
            peer_requests: Box::default(),
            reads_begun: 0,
            held_cursor_read: None,
            last_collection_read: None,
            own_lists: None,
            record_page_reader: None,
            held_ahead_told: None,
            listed_before_items: false,
            listing_waits: false,
            listed_every: false,
            listed_since: None,
            listing_record_unread: false,
            reopen_failures: 0,
            retained_floor: None,
            defer_list_step: false,
            read_short: false,
        }
    }

    /// Join from an approval (Dispatch spec 12.1): read the approval by the app's checks
    /// (Dispatch wire 3.10), keep the keys, scope keys, naming key and certificate, then
    /// deliver the app record and register the first receive key in one batch. The batch
    /// is committed before it is first sent, so a crash resends the same bytes ([`App::load`]
    /// then [`App::receive`] finish it).
    ///
    /// Reading the current shared records before following the feed (Dispatch spec 12.1 step
    /// 3) is the records layer's; this follows the feed from the registration.
    ///
    /// # Errors
    ///
    /// [`Refusal::Approval`] for an approval that fails a check, or an error from the store
    /// or registration. If the initial commit returns [`StoreError::Unknown`], use
    /// [`App::load`] to learn whether it kept the app. After that commit, load the app and
    /// call [`App::receive`] to resume any unfinished registration.
    pub async fn join(
        mut env: AppEnv,
        protocols: impl Into<ProtocolSet>,
        config: AppConfig,
        request: JoinRequest,
    ) -> Result<App, AppError> {
        Box::pin(async move {
            let clock = env.observe_clock();
            let protocols: ProtocolSet = protocols.into();
            protocols.validate()?;
            own_record::check_publisher(&env, &config)?;
            let read = |has_keys: &dyn Fn(&str) -> bool| {
                Approval::read(
                    &request.approval,
                    &request.request,
                    &request.identity,
                    &request.keys.bundle_secret(),
                    has_keys,
                )
            };
            let approved = match read(&|scope| protocols.has_keys(scope)) {
                Ok(approved) => approved,
                Err(error) => {
                    // An approval whose bundle holds keys of a root no registered protocol
                    // owns reads once those roots are taken as keyed: the set lacks a
                    // protocol, and the refusal names its root.
                    if let Ok(approved) = read(&|scope| {
                        protocols.has_keys(scope) || protocols.of_scope(scope).is_none()
                    }) {
                        protocols.check_cert(&approved.cert)?;
                    }
                    return Err(Refusal::Approval(error.to_string()).into());
                }
            };
            // Approval::read verified every part, including its certificate and epoch range.
            let naming_part = keys::approval_naming_part(&request.approval)?;
            let keys = request.keys;
            let cert = approved.cert;
            // Every scope of the certificate is a registered protocol's, and each protocol
            // runs with it, before anything is written.
            protocols.check_cert(&cert)?;
            protocols.check_own_certificate(&cert)?;
            let doc = approved.identity;
            let now = env.clock.now_ms();
            let inbox = doc.inbox().clone();
            let meta = Meta {
                identity: request.identity,
                app_id: cert.app_id(),
                origin: inbox.url.clone(),
                service_key: inbox.service_key,
                generation: doc.generation(),
            };
            let ns = client_namespace(&meta.app_id);
            let reader = Reader {
                ns: ns.clone(),
                store: env.store.clone(),
            };
            if reader.exists(key::META).await? {
                return Err(Refusal::Usage("the app joined already; load it".into()).into());
            }
            let first = ReceiveKey::generate(0)?;
            let key_record =
                ReceiveKeyRecord::sign(&keys, &cert, ReceiveKeyBody::new(&cert, &first))?;
            let record = next_body::CertBody::first(&cert, protocols.accepts(&cert))
                .sign(&keys, now, None)?;
            let mut client = Self::client_for(&env, &meta, &keys, &cert)?;
            client.follow_own_reads(meta.generation, None, None);
            let batch = client.sign_batch(
                meta.generation,
                vec![
                    (
                        Vec::<Condition>::new(),
                        OpKind::AppPut {
                            record: record.signed().clone(),
                        },
                    ),
                    (
                        Vec::new(),
                        OpKind::ReceiveKeyPut {
                            record: key_record.signed().clone(),
                        },
                    ),
                ],
                None,
            )?;
            let held = HeldKey {
                key: first.clone(),
                record: key_record.signed().clone(),
                reg_seq: None,
                reg_time_ms: None,
                registered: false,
                pending: Vec::new(),
            };
            let state = Box::new(AppState {
                meta: meta.clone(),
                keys: keys.clone(),
                cert: cert.clone(),
                renewal: None,
                record: record.signed().clone(),
                naming: approved.naming_key.clone(),
                naming_part: naming_part.clone(),
                scope_keys: approved.keys.clone(),
                bundle: BundleState::default(),
                own_doc: doc.clone(),
                receive_keys: BTreeMap::from([(0, held.clone())]),
                known_kids: BTreeMap::from([(first.kid, 0)]),
                registrations: BTreeMap::new(),
                rotation: Rotation {
                    last_ms: now,
                    opened_since: false,
                    due_now: false,
                },
                device: Device::default(),
                cursor: Cursor {
                    generation: meta.generation,
                    ..Cursor::default()
                },
                chain: None,
                held: BTreeMap::new(),
                deletions: BTreeMap::new(),
                deletion_receipts: BTreeMap::new(),
                checked: checked::CheckedWrites::default(),
                open_indexes: history::OpenIndexes::default(),
                withheld_indexes: history::WithheldIndexes::default(),
                compared_copies: history::ComparedCopies::default(),
                stubs: history::Stubs::default(),
                put_backs: BTreeMap::new(),
                retries: BTreeMap::new(),
                stored_retries: BTreeMap::new(),
                next_stored_id: FIRST_STORED_ID,
                parked_round: state::ParkedRound::default(),
                seen: BTreeSet::new(),
                asked: BTreeSet::new(),
                parked: BTreeMap::new(),
                departed: BTreeMap::new(),
                join: JoinStep::Registering {
                    body: batch.body().to_vec(),
                },
                pending_effect: None,
                pending_record: None,
                pending_publish: None,
                accepted: None,
                alarm: None,
                pause: None,
                restore: None,
                base_unread: None,
                cert_refused: None,
                unread_entry: None,
                restore_cursor: None,
                restore_page_owed: false,
                leave: None,
                service_time: None,
                health: health::ServiceHealth::default(),
                display_read: None,
                gone: None,
                next_duty: FIRST_DUTY,
                duty_epoch: state::DutyEpoch::random()?,
                erasing: None,
            });
            let mut app = App::from_parts(
                MadeBy::Join,
                AppParts {
                    env,
                    clock,
                    protocols,
                    config,
                    ns,
                    state,
                    client,
                },
            );
            app.update_keys_through();
            app.events.clear();
            let mut tx = Tx::new(&app.ns);
            tx.put(key::META, &meta)?;
            tx.put(key::PROTOCOLS, &app.protocols.names())?;
            tx.put(key::KEYS, &keys)?;
            tx.put(key::CERT, cert.signed())?;
            tx.put(key::RECORD, record.signed())?;
            tx.put(key::NAMING, &approved.naming_key)?;
            tx.put(key::NAMING_PART, &naming_part)?;
            for scope_key in &approved.keys.keys {
                tx.put(
                    &key::scope(scope_key.data_epoch, &scope_key.scope),
                    scope_key,
                )?;
            }
            tx.put(key::BUNDLE, &app.state.bundle)?;
            let taken = identity::take_copy(&app.reader(), &mut tx, &doc, None).await?;
            if taken.is_err() {
                return Err(AppError::InvalidData(
                    "Dispatch spec 4.3: the approval's identity.json equivocates".into(),
                ));
            }
            tx.put(&key::receive_key(0), &held)?;
            tx.put(&key::kid(&first.kid), &KnownKid { n: 0 })?;
            tx.put(key::ROTATION, &app.state.rotation)?;
            tx.put(key::DEVICE, &app.state.device)?;
            tx.put(key::CURSOR, &app.state.cursor)?;
            tx.put(key::JOIN, &app.state.join)?;
            records::owe_first_listing(&mut tx, &app.protocols)?;
            tx.put(key::DUTY_EPOCH, &app.state.duty_epoch)?;
            tx.commit(&app.env.store).await?;
            app.finish_join().await?;
            Ok(app)
        })
        .await
    }

    /// Send the registration batch kept at join until it is answered, then follow the feed
    /// from the registration (Dispatch spec 8.3, 12.1 step 2).
    async fn finish_join(&mut self) -> Result<(), AppError> {
        let JoinStep::Registering { body } = &self.state.join else {
            return Ok(());
        };
        let batch = Batch::from_body(body.clone())?;
        let submitted = self.submit(&batch).await?;
        let [_, key_proof] = submitted.proofs.as_slice() else {
            return Err(AppError::InvalidData(
                "Dispatch wire 6.5: the registration's answer carries no proof per operation"
                    .into(),
            ));
        };
        if let Some(held) = self.state.receive_keys.get_mut(&0) {
            held.reg_seq = Some(key_proof.envelope().seq);
            held.reg_time_ms = Some(key_proof.envelope().server_time);
            held.registered = true;
            held.pending.clear();
        }
        self.state.join = JoinStep::Done;
        let mut tx = self.tx()?;
        self.start_feed(submitted.proofs.first(), submitted.head, &mut tx)?;
        if let Some(held) = self.state.receive_keys.get(&0) {
            tx.put(&key::receive_key(0), held)?;
        }
        tx.put(key::JOIN, &self.state.join)?;
        // The Dispatch holds the record now: an app that publishes owes it to the Homeserver
        // (Dispatch spec 12.1 step 2).
        let record = renewal::delivered_record(&batch)?;
        self.note_accepted(&record, &mut tx)?;
        self.commit(tx).await?;
        self.took_accepted(record);
        self.publish_owed(false, true).await?;
        Ok(())
    }

    /// Start the chain view and the cursor of an app that has neither, at the generation
    /// followed, with `head`, the newest its service showed it. `first` is the first proof
    /// of the registration that put the app's first key there: nothing before that batch is
    /// the app's, so both start just before it (Dispatch spec 8.3). Without one, a service
    /// before took a registration whose answer never came: both start with the sequence, so
    /// everything up to `head` is read and checked (Dispatch spec 12.5 step 4).
    fn start_feed(
        &mut self,
        first: Option<&TransitionProof>,
        head: SignedHead,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let generation = self.state.meta.generation;
        let (mut view, seq) = match first.map(TransitionProof::envelope) {
            Some(first) => {
                let before = first.seq.checked_sub(1).ok_or_else(|| {
                    AppError::InvalidData("Dispatch wire 6.6: a registration at seq 0".into())
                })?;
                let view = ChainView::anchored(first.generation, before, first.prev_chain_hash);
                (view, before)
            }
            None => {
                let from = self.state.own_doc.body().recovery_from;
                let mut view = ChainView::sequence_start(generation, from);
                // No cursor of the app kept the stubs before its registration: until a page
                // is read, as after a restore, a checkpoint without them is no rollback.
                view.restore = Some(RestorePending::Read);
                (view, 0)
            }
        };
        let proofs = first.map_or(&[][..], std::slice::from_ref);
        view.observe_answer(head, proofs, self.client.last_server_time())?;
        view.write_all(tx)?;
        self.state.chain = Some(view);
        self.state.cursor = Cursor {
            generation,
            seq,
            at_service: seq,
            deferred_since_ms: None,
            time_ms: 0,
            sent: 0,
        };
        tx.put(key::CURSOR, &self.state.cursor)
    }

    /// Load an app from the store alone: nothing is sent. Work left by a crash (a
    /// registration, an effect, a record delivery) resumes at the next network call.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotJoined`] when the store holds no such app, [`Refusal::Left`] once it
    /// deleted its keys, and [`AppError::Store`] for a store failure or a corrupt record.
    pub async fn load(
        mut env: AppEnv,
        protocols: impl Into<ProtocolSet>,
        config: AppConfig,
        app_id: [u8; 16],
    ) -> Result<App, AppError> {
        Box::pin(async move {
            let clock = env.observe_clock();
            let protocols: ProtocolSet = protocols.into();
            protocols.validate()?;
            own_record::check_publisher(&env, &config)?;
            let ns = client_namespace(&app_id);
            let reader = Reader {
                ns: ns.clone(),
                store: env.store.clone(),
            };
            let state = Self::read_state(&reader).await?;
            // The protocols the app was set up with are all registered, and nothing else:
            // a protocol joins an app only at a join or a restore. Refused before anything
            // is written.
            let names: Vec<String> = reader.get(key::PROTOCOLS).await?.ok_or_else(missing)?;
            check_protocol_names(&names, &protocols)?;
            protocols.check_cert(&state.cert)?;
            protocols.check_own_certificate(&state.cert)?;
            let mut client = Self::client_for(&env, &state.meta, &state.keys, &state.cert)?;
            client.follow_own_reads(state.meta.generation, state.health.notice, None);
            display::restore(&client, &state)?;
            let mut app = App::from_parts(
                MadeBy::Load,
                AppParts {
                    env,
                    clock,
                    protocols,
                    config,
                    ns,
                    state,
                    client,
                },
            );
            app.validate_waiting_state()?;
            // Duty events not acknowledged before are delivered again (`events` module).
            let kept = app.kept_duties_noted().await?;
            // Only an event of the cause held now counts: one of an earlier cause tells
            // nothing of this one.
            app.queue_duties(kept);
            app.check_stored_deletions().await?;
            // What an earlier run kept unsigned is that run's: held aside, and told.
            app.hold_earlier_record_edits().await?;
            app.retell_base_unread().await?;
            app.owe_new_collections().await?;
            app.await_waiting_senders().await?;
            Ok(app)
        })
        .await
    }

    /// Verify retained record operations after a storage failure (Dispatch wire 6.2).
    fn check_saved_records(&self) -> Result<(), AppError> {
        for observed in self.state.deletions.values() {
            observed.check(
                &self.protocols,
                &self.state.meta.identity,
                &self.state.naming,
            )?;
        }

        for hold in self.state.put_backs.values() {
            hold.check(
                &self.protocols,
                &self.state.meta.identity,
                &self.state.naming,
                &self.state.cert,
            )?;
        }
        Ok(())
    }

    async fn read_state(reader: &Reader) -> Result<Box<AppState>, AppError> {
        let meta: Meta = reader
            .get(key::META)
            .await?
            .ok_or(AppError::Refused(Refusal::NotJoined))?;
        let leave: Option<LeaveState> = reader.get(key::LEAVE).await?;
        if leave.is_some_and(|l| l.keys_deleted_ms.is_some()) {
            return Err(Refusal::Left.into());
        }
        let keys: AppKeys = reader.get(key::KEYS).await?.ok_or_else(missing)?;
        let cert_doc: SignedDoc = reader.get(key::CERT).await?.ok_or_else(missing)?;
        let cert = AppCert::verify(&cert_doc, &meta.identity).map_err(|_| corrupt())?;
        send::validate_outbox(reader, &meta, &cert).await?;
        let renewal = match reader
            .get::<renewal::KeptRenewal<SignedDoc>>(key::CERT_RENEWAL)
            .await?
        {
            None => None,
            Some(kept) => Some(renewal::KeptRenewal {
                cert: AppCert::verify(&kept.cert, &meta.identity).map_err(|_| corrupt())?,
                at: kept.at,
            }),
        };
        let mut scope_keys = ScopeKeys::default();
        for (_, scope_key) in reader.scan::<ScopeKey>("scope/").await? {
            scope_keys.keys.push(scope_key);
        }
        let (own_doc, _) = identity::held_copy(reader, &meta.identity)
            .await?
            .ok_or_else(missing)?;
        let chain = ChainView::load(reader).await?;
        let stubs = history::Stubs::at_start(chain.as_ref());
        let mut known_kids = BTreeMap::new();
        for (rest, known) in reader.scan::<KnownKid>("kid/").await? {
            let kid = pubky_dispatch_core::enc::unb64_array::<8>(&rest).map_err(|_| corrupt())?;
            known_kids.insert(kid, known.n);
        }
        let mut departed = BTreeMap::new();
        for (rest, at) in reader.scan::<u64>("departed/").await? {
            let app = pubky_dispatch_core::enc::app_id_decode(&rest).map_err(|_| corrupt())?;
            departed.insert(app, at);
        }
        let parked: BTreeMap<u64, ParkedEntry> = reader.scan_numbered("parked/").await?;
        let next_stored_id = next_stored_id(reader.get::<u64>(key::STORED_NEXT).await?, &parked);
        let health = health::ServiceHealth::read(reader, meta.generation).await?;
        let display_read = display::load(reader, &meta, health.display_id).await?;
        let base_unread: Option<RecordBaseCause> = reader.get(key::RECORD_BASE).await?;
        Ok(Box::new(AppState {
            keys,
            cert,
            renewal,
            record: reader.get(key::RECORD).await?.ok_or_else(missing)?,
            naming: reader.get(key::NAMING).await?.ok_or_else(missing)?,
            naming_part: reader.get(key::NAMING_PART).await?.ok_or_else(corrupt)?,
            scope_keys,
            bundle: reader.get(key::BUNDLE).await?.ok_or_else(missing)?,
            own_doc,
            receive_keys: reader.scan_numbered("rk/").await?,
            known_kids,
            registrations: reader.scan_numbered("reg/").await?,
            rotation: reader.get(key::ROTATION).await?.ok_or_else(missing)?,
            device: reader.get(key::DEVICE).await?.ok_or_else(missing)?,
            cursor: reader.get(key::CURSOR).await?.ok_or_else(missing)?,
            chain,
            held: reader.scan_numbered("held/").await?,
            deletions: deletion::load(reader).await?,
            deletion_receipts: deletion::load_receipts(reader).await?,
            checked: checked::CheckedWrites::default(),
            open_indexes: history::OpenIndexes::default(),
            withheld_indexes: history::WithheldIndexes::default(),
            compared_copies: history::ComparedCopies::default(),
            stubs,
            put_backs: put_back::load(reader).await?,
            retries: reader.scan_numbered("retry/").await?,
            stored_retries: reader.scan_numbered("sretry/").await?,
            next_stored_id,
            parked_round: reader.get(key::PARKED_NEXT).await?.unwrap_or_default(),
            seen: reader.scan_numbers("seen/").await?,
            asked: reader.scan_numbers("asked/").await?,
            parked,
            departed,
            join: reader.get(key::JOIN).await?.ok_or_else(missing)?,
            pending_effect: reader.get(key::PENDING_EFFECT).await?,
            pending_record: reader.get(key::PENDING_RECORD).await?,
            pending_publish: reader.get(key::PENDING_PUBLISH).await?,
            accepted: reader.get(key::ACCEPTED_RECORD).await?,
            alarm: reader.get(key::ALARM).await?,
            pause: reader.get(key::PAUSE).await?,
            restore: reader.get(key::RESTORE).await?,
            base_unread,
            cert_refused: match reader.get_raw(key::CERT_REFUSED.as_bytes()).await? {
                Some(bytes) => state::decode(&bytes).ok(),
                None => None,
            },
            unread_entry: reader.get(key::UNREAD_ENTRY).await?,
            restore_cursor: reader.get(key::RESTORE_CURSOR).await?,
            restore_page_owed: reader.exists(key::RESTORE_PAGE).await?,
            leave,
            service_time: reader.get(key::SERVICE_TIME).await?,
            gone: reader.get(provider::keys::GONE).await?,
            health,
            display_read,
            next_duty: Self::next_duty(reader).await?,
            duty_epoch: reader.get(key::DUTY_EPOCH).await?.ok_or_else(missing)?,
            erasing: reader.get(provider::keys::ERASING).await?,
            meta,
        }))
    }

    /// The app's backup (Dispatch spec 12.4): its keys, certificate and record, scope keys
    /// and naming key, its receive keys and the kids it knows, its cursor and chain view,
    /// its outbox, and the re-send and missed-entries calls it owes its protocol
    /// ([`AppBackup`]). The app should take one at every rotation, replacing the previous
    /// one (Dispatch spec 3.6).
    ///
    /// During provider-loss recovery it keeps the answers committed after the list step,
    /// the protocols that still owe an answer and any pending batch of reply grants.
    /// Use [`App::backup_layered`] to keep the protocols' local writes with their answers.
    ///
    /// The backup takes outbox items oldest first within [`MAX_CARRIED_OUTBOX_BYTES`]
    /// (8 MiB), including messages refused for good. Restore reports each omitted message
    /// ID, as [`AppEvent::DeliveryUnknown`] since the source device may still deliver it,
    /// or [`AppEvent::MessageUndelivered`] with `resend: true` for a re-send of a message it
    /// had accepted. Each carried item keeps its signed
    /// plaintext and any sealed envelope. If the original device delivered it after the
    /// backup, the restored app may send the same `msg_id` and plaintext again. The recipient's
    /// Dispatch answers a retry of the same envelope with its first answer while it holds the
    /// entry (Dispatch wire 7.4.3 step 1), and the recipient's apps drop a second copy by its
    /// processed pair, kept at least 30 days from the first acceptance plus the clock
    /// tolerance (Dispatch spec 11). Restore sets a replay deadline on each owed delivery.
    /// A flush that reaches it past that deadline gives it up: the source device may have
    /// delivered it, so a first delivery is told [`AppEvent::DeliveryUnknown`].
    ///
    /// A backup is only ever of committed state. After a failed commit the app's memory may
    /// be ahead of its store, such as a cursor past an entry whose processed pair and local
    /// writes weren't written, until its next call reads the store again: until then this
    /// refuses, since a backup of that memory would restore past an entry never processed.
    ///
    /// After a load it first reads the app's own directory entry, once, as the first write
    /// does: a copy of the app left behind must not replace the backup of the copy that took
    /// over (Dispatch spec 3.6).
    ///
    /// # Errors
    ///
    /// [`Refusal::Left`] when there is nothing to back up; [`Refusal::Paused`] for a
    /// paused app; that read's failure; [`Refusal::NotNow`] after a failed commit, until
    /// the app's next call reads its store again; a store failure reading the outbox;
    /// [`Refusal::DutiesTooLarge`] when the duty events not acknowledged don't fit the
    /// restore's one commit on a new device, and the store's size refusal
    /// ([`AppError::Store`]) when the rest of it doesn't.
    pub async fn backup(&mut self) -> Result<AppBackup, AppError> {
        self.require_loaded()?;
        // An interrupted feed page may have advanced the cursor in memory before its save. A
        // backup holds no protocol's position, so one that doesn't read stops no backup, once
        // the state itself is read again.
        if self.needs_reload()
            && let Err(error) = Box::pin(self.ready_local()).await
            && self.needs_reload()
        {
            return Err(error);
        }
        if self.state.leave.is_some() {
            return Err(Refusal::Left.into());
        }
        self.check_own_key().await?;
        let mut backup = self.backup_of(&self.state, self.highest_service_time())?;
        let reader = self.reader();
        send::validate_outbox(&reader, &self.state.meta, &self.state.cert).await?;
        self.carry_outbox(&reader, &self.state, &mut backup).await?;
        // The restore is built, not committed, as for a layered backup: one that can never
        // be installed is refused now.
        // A protocol may refuse to restore without its layer, its host restoring from a
        // layered backup: the sizes are checked with no layer writes then.
        loop {
            let restorable = Self::restore_commit(
                for_a_check(&self.env),
                self.protocols.clone(),
                self.config.clone(),
                &backup,
                LayerCheck::SizesOnly,
            )
            .await?;
            match restorable {
                // Lists too large to carry never refuse the backup: it carries the deny entries
                // alone, and then none, and the restored app reads them first (Dispatch spec 7).
                Restorable::TooLarge(_) if !backup.peers.is_empty() => {
                    backup.peers = backup.peers.smaller();
                }
                Restorable::TooLarge(error) => {
                    return Err(self
                        .too_large_for(&backup, LayerCheck::SizesOnly, error)
                        .await?
                        .into_error());
                }
                Restorable::Ready(_, _, marks) => {
                    // The marks that didn't fit the commit the check built are left out: the
                    // rest of the backup takes no room from them (Dispatch spec 12.4).
                    backup.leave_out_marks(&marks.left);
                    return Ok(backup);
                }
                Restorable::CarriedTooLarge { .. } => return Err(carried_by_a_check()),
                Restorable::NeedsNamingPart { .. } => return Err(Refusal::BackupNamingKey.into()),
            }
        }
    }

    /// Why a backup too large for its restore's one commit is refused: its duty events not
    /// acknowledged, when it fits without them ([`Refusal::DutiesTooLarge`]), else `error`
    /// itself, the store's size refusal.
    async fn too_large_for(
        &self,
        backup: &AppBackup,
        check: LayerCheck,
        error: AppError,
    ) -> Result<TooLargeFor, AppError> {
        if backup.duties.is_empty() {
            return Ok(TooLargeFor::Rest(error));
        }
        let mut without = backup.clone();
        without.duties.clear();
        let restorable = Self::restore_commit(
            for_a_check(&self.env),
            self.protocols.clone(),
            self.config.clone(),
            &without,
            check,
        )
        .await?;
        Ok(match restorable {
            Restorable::Ready(..) => {
                TooLargeFor::Duties(u64::try_from(backup.duties.len()).unwrap_or(u64::MAX))
            }
            Restorable::TooLarge(_)
            | Restorable::CarriedTooLarge { .. }
            | Restorable::NeedsNamingPart { .. } => TooLargeFor::Rest(error),
        })
    }

    /// The backup of `state`, taken now, recording `taken_service_ms` as the highest verified
    /// service time at backup (Dispatch spec 8.2, 11).
    fn backup_of(
        &self,
        state: &AppState,
        taken_service_ms: Option<u64>,
    ) -> Result<AppBackup, AppError> {
        if state.leave.is_some() {
            return Err(Refusal::Left.into());
        }
        let chain = state
            .chain
            .as_ref()
            .ok_or_else(|| AppError::Refused(Refusal::NotNow("the app isn't registered".into())))?;
        let (record, at, batches) = chain.export();
        Ok(AppBackup {
            v: SCHEMA_VERSION,
            meta: state.meta.clone(),
            keys: state.keys.clone(),
            cert: state.cert.signed().clone(),
            cert_evidence: None,
            record: state.record.clone(),
            accepted: state.accepted.clone(),
            naming: state.naming.clone(),
            naming_part: Some(state.naming_part.clone()),
            scope_keys: state.scope_keys.keys.clone(),
            own_doc: state.own_doc.signed().clone(),
            receive_keys: state.receive_keys.values().cloned().collect(),
            known: state
                .known_kids
                .iter()
                .map(|(kid, n)| (pubky_dispatch_core::enc::b64(kid), *n))
                .collect(),
            rotation: state.rotation,
            device: state.device,
            cursor: state.cursor,
            chain: record,
            chain_at: at
                .into_iter()
                .map(|(seq, hash)| (seq, pubky_dispatch_core::enc::b64(&hash)))
                .collect(),
            chain_batches: batches
                .into_iter()
                .map(|(id, t)| (pubky_dispatch_core::enc::b64(&id), t))
                .collect(),
            departed: state
                .departed
                .iter()
                .map(|(app, at)| (zbase32_encode(app), *at))
                .collect(),
            bundle: state.bundle.clone(),
            stored_next: state.next_stored_id,
            waiting: unverified::WaitingOut::of(state),
            deletions: state.deletions.values().cloned().collect(),
            put_backs: state.put_backs.values().cloned().collect(),
            record_settlements: Vec::new(),
            peers: admission::observations::SavedPeers::default(),
            loss_lists: None,
            loss_answers: None,
            finished_list_upload: None,
            duties: Vec::new(),
            duties_left_behind: 0,
            cert_refused: None,
            taken_ms: self.now(),
            taken_service_ms,
            outbox: Vec::new(),
            outbox_left_out: Vec::new(),
            held_counterparties: Vec::new(),
            held_messages: Vec::new(),
            restore_held_messages: Vec::new(),
            record_expiries: Vec::new(),
            record_members: Vec::new(),
            record_changes: Default::default(),
            layers: Vec::new(),
            beyond_cursor: None,
            owed: Vec::new(),
            seen_marks: Vec::new(),
            seen_marks_incomplete: false,
        })
    }

    /// Put the outbox in `backup`, as `reader` holds it (Dispatch spec 11), so a restore
    /// delivers what was queued before the backup with the same `msg_id` and bytes.
    /// The expiries the protocols asked of the record go with it.
    /// The caller must validate the outbox on this reader first, as `read_state`
    /// already does for a layered backup, with no writes in between.
    async fn carry_outbox(
        &self,
        reader: &Reader,
        state: &AppState,
        backup: &mut AppBackup,
    ) -> Result<(), AppError> {
        backup.waiting.notices = unverified::waiting_notices(reader).await?;
        backup.record_settlements = put_back::settlements(reader).await?;
        backup.peers = admission::observations::SavedPeers::collect(
            state,
            reader,
            FeedPosition {
                generation: backup.cursor.generation,
                seq: backup.cursor.seq,
            },
        )
        .await?;
        backup.loss_lists = recovery::lists::SavedLists::read(reader).await?;
        backup.loss_answers = reader
            .get(recovery::keys::LOSS)
            .await?
            .and_then(recovery::answers::SavedAnswers::capture);
        backup.finished_list_upload = reader.get(recovery::lists::FINISHED).await?;
        // Every duty event goes, but those that report the installation's own standing: a
        // duty can't be rebuilt from the service, so none is left out for room; a backup
        // they don't fit is refused, naming them (`Refusal::DutiesTooLarge`). One that
        // doesn't read is counted, as a restore in place counts it; an unreadable drop
        // notice refused the backup above, with the custody it reports.
        for (_, value) in reader.scan_raw(key::DUTY_PREFIX).await? {
            match state::decode::<events::KeptDuty>(&value) {
                Ok(kept) if kept.duty.backup_carries() => backup.duties.push(kept),
                Ok(_) => {}
                Err(_) => backup.duties_left_behind = backup.duties_left_behind.saturating_add(1),
            }
        }
        backup.cert_refused = self.state.cert_refused.clone();
        backup.cert_evidence = reader.get(writer_certs::REPLACED_CERT).await?;
        let carried = send::carried_outbox(reader).await?;
        backup.held_messages = send::held_messages_of(reader, self.now())
            .await?
            .into_iter()
            .map(|(msg_id, _)| msg_id)
            .filter(|msg_id| carried.items.iter().any(|item| item.msg_id() == msg_id))
            .collect();
        backup.restore_held_messages = send::restore_held_messages_of(reader, self.now())
            .await?
            .into_iter()
            .map(|(msg_id, _)| msg_id)
            .filter(|msg_id| carried.items.iter().any(|item| item.msg_id() == msg_id))
            .collect();
        backup.outbox = carried.items;
        backup.outbox_left_out = carried.left_out;
        backup.held_counterparties = reader
            .scan_raw(send::HOLD_PREFIX)
            .await?
            .into_iter()
            .map(|(rest, _)| rest)
            .collect();
        let (edits, expiries) = self.carried_record_edits().await?;
        backup.record_expiries = expiries.into_iter().collect();
        backup.record_members = edits.members.into_iter().collect();
        backup.record_changes = edits.changes;
        // The owed re-send and missed-entries calls, as stored, each with its owners. One
        // that doesn't read as a call fails every read of this store already; it isn't a
        // call to carry.
        backup.owed = reader
            .scan_raw(key::OWED_PREFIX)
            .await?
            .into_iter()
            .filter_map(|(rest, bytes)| {
                let owed = state::decode::<feed::Owed>(&bytes).ok()?;
                let carried = matches!(
                    owed.call,
                    feed::OwedCall::Resend { .. } | feed::OwedCall::Missed { .. }
                );
                let value = state::decode::<serde_json::Value>(&bytes).ok()?;
                carried.then_some((rest, value))
            })
            .collect();
        // The marks, which the backup's check leaves out of where they don't fit.
        (backup.seen_marks, backup.seen_marks_incomplete) =
            seen_marks::carry(reader, &BTreeSet::new()).await?;
        Ok(())
    }

    /// The app's backup with one layer per protocol (Dispatch spec 12.4), the layers taken
    /// by the app itself, so they are always of the same moment as the rest. In this one
    /// call, which holds the app exclusively so no other call writes its store meanwhile,
    /// the app reads from its store: its committed state (never memory that a failed commit
    /// left ahead of the store), each protocol's whole local state, which its
    /// [`Protocol::backup_layer`] turns into its layer's bytes under its
    /// [`Protocol::name`], and what the feed holds beyond the cursor that the layers may
    /// reflect: the entries processed past a held one, the entries stored locally, and
    /// the processed pairs, so a restore hands none of those messages to the protocol
    /// again. It carries the outbox of the same moment, as [`App::backup`] does.
    /// [`App::restore`] installs it all in one commit.
    ///
    /// The restore of the backup is built, without writing anything, before it is
    /// returned: [`Protocol::restore_layer`] checks the layer, and the one commit that would
    /// install it must fit the store's sizes ([`crate::store::MAX_VALUE_BYTES`] for each
    /// value, [`crate::store::MAX_BATCH_BYTES`], 32 MiB, for the whole).
    ///
    /// That commit holds, beside the app's own state and the layer, every entry stored
    /// locally and every processed pair the app keeps (for 30 days plus the clock
    /// tolerance). While they add up to more than the batch size, every layered backup is
    /// refused, with [`AppEvent::BackupRefused`] for the host, until they drain: entries
    /// stored locally as they are processed, processed pairs as they age out. It applies the
    /// shared sender/key/admission bounds first, as a read does (Dispatch spec 8.2), even
    /// while an alarm stops intake. Pending and independently uncertain inputs stay
    /// protected. The backup carries retained waiting payloads and their owed drop
    /// notices. It needs a writable store, and drops remain committed if the backup is
    /// then refused; local bookkeeping never clears the alarm.
    ///
    /// After a load it first reads the app's own directory entry, once, as the first write
    /// does (Dispatch spec 3.6). It makes no other network call.
    ///
    /// A kept effect isn't settled first, and a restore never
    /// carries one: the backup holds the effect's entry as what it is once the effect is
    /// gone, one whose effect's fate is unknown, stored as [`ParkReason::Uncertain`] (its
    /// flags, such as a release, kept) with the processed pair of its message, an entry read
    /// from the feed included. The restored app's bounds never drop it and its host may
    /// release it. Its read passes the feed entry, whose `seq` the backup's `seen` holds,
    /// with no event and no second application; the processed pair still catches a re-send
    /// of the message at a new `seq` within 30 days.
    /// The live store keeps the kept effect, which the app's next read settles. An entry
    /// read from the feed takes a local ID the live store reserves for it first, by moving
    /// its stored-entry counter on (`parkid`), on a halted app too: the backup's counter is
    /// one past it, and the live store never gives that ID to another entry, which a restore
    /// in place would install the copy over. The counter is the one write of its own; its
    /// commit also keeps a service time verified earlier and not yet committed, as every
    /// commit does. Neither changes anything a read or the protocol sees.
    ///
    /// The restored app tells its protocol of the copy as stored `Uncertain`
    /// ([`AppEvent::Parked`]), but not which of the kept batch's attempts are uncertain, as
    /// [`AppEvent::EffectUncertain`] would: the restore's reconcile mode covers that, since
    /// the protocol makes no new attempt until it has reconciled from the claims.
    ///
    /// # Errors
    ///
    /// [`Refusal::Left`] or [`Refusal::NotNow`] when there is nothing to back up;
    /// [`Refusal::Paused`] for a paused app; that read's failure; a store failure; as
    /// [`App::restore`] for a backup it would refuse, such as a layer the protocol refuses
    /// ([`AppError::InvalidData`]) or one over the store's sizes ([`AppError::Store`], with
    /// [`AppEvent::BackupRefused`]); [`Refusal::DutiesTooLarge`], with that event, when the
    /// duty events not acknowledged are what doesn't fit.
    pub async fn backup_layered(&mut self) -> Result<AppBackup, AppError> {
        Box::pin(async move {
            // Local waiting bounds precede backup, including while an alarm stops intake
            // (Dispatch spec 8.2). The common commit preserves the alarm.
            self.ready_local().await?;
            self.check_own_key().await?;
            self.layered_backup_of_store().await
        })
        .await
    }

    /// [`App::backup_layered`] of what the store holds, whatever another copy of the app did
    /// since.
    async fn layered_backup_of_store(&mut self) -> Result<AppBackup, AppError> {
        Box::pin(async move {
            self.bound_unverified().await?;
            // The local ID the copy of a kept effect's feed entry takes is reserved in the
            // live store first, for a halted app too (its commit also keeps a service
            // time not yet committed), which changes
            // nothing a read or the protocol sees. Without it, the next entry the
            // live store stored would take the same ID, and a restore in place would install
            // the copy under an ID its carried duty events give another message.
            let reserved = if self
                .state
                .pending_effect
                .as_ref()
                .is_some_and(|pending| pending.stored.is_none())
            {
                let mut tx = self.tx()?;
                let id = self.new_stored_id(&mut tx)?;
                self.commit(tx).await?;
                Some(id)
            } else {
                None
            };
            let reader = self.reader();
            let state = Self::read_state(&reader).await?;
            // Carry the live verified high-water time rather than the stored snapshot's older
            // `service_time`, matching the waiting bounds enforced above.
            let mut backup = self.backup_of(&state, self.highest_service_time())?;
            self.carry_outbox(&reader, &state, &mut backup).await?;
            let mut processed = reader.scan::<Processed>("proc/").await?;
            let waiting_ids: BTreeSet<u64> =
                backup.waiting.entries.iter().map(|(id, _)| *id).collect();
            let mut parked: BTreeMap<_, _> = state
                .parked
                .iter()
                .filter(|(id, _)| !waiting_ids.contains(id))
                .map(|(id, entry)| (*id, entry.clone()))
                .collect();
            let mut seen = state.seen.clone();
            if let Some(pending) = &state.pending_effect {
                // A restore never carries a kept effect, so the backup holds its entry as
                // what it is once the effect is gone: one whose effect's fate is unknown,
                // stored as `Uncertain` with the processed pair of its message, as the app
                // itself stores it when it can't tell (`feed.rs`, `park_uncertain`). The
                // bounds never drop it and the host may release it. A read passes its feed
                // entry (its `seq` is put in `seen` below), with no event and no second
                // application; the processed pair still catches a re-send at a new `seq`
                // within 30 days. The live store isn't touched.
                let (id, entry) = uncertain_copy(&state, pending, reserved)?;
                parked.insert(id, entry);
                // Its feed `seq` is passed, as the app passes it when it stores an entry: the
                // processed pair ages out after 30 days, and a restore from an older backup
                // must still never hand the entry over again unless the host releases the
                // stored copy. An entry stored before was passed when it was stored.
                if pending.stored.is_none() {
                    seen.insert(pending.seq);
                }
                let pair = key::processed(&pending.sender, &pending.msg_id);
                let rest = pair.strip_prefix("proc/").unwrap_or(&pair).to_owned();
                processed.retain(|(held, _)| *held != rest);
                processed.push((
                    rest,
                    Processed {
                        kind: pending.kind.clone(),
                        hash: pending.hash,
                        at_ms: self.now(),
                    },
                ));
            }
            // One layer per protocol, each over its own local state, read in this call.
            let mut left_out = BTreeSet::new();
            for registered in self.protocols.iter() {
                let mut local = self.protocol_scan(&registered.name, b"").await?;
                let marks = backup.seen_marks.iter();
                let marks: Vec<_> = marks.map(|held| (held.key(), held.mark())).collect();
                let blind = |input: &[u8]| self.blind(input);
                let out = registered.protocol.leave_out_of_backup(
                    &state.cert,
                    &mut local,
                    &marks,
                    &blind,
                );
                backup.seen_marks.retain(|held| !out.contains(&held.key()));
                left_out.extend(out);
                let data = registered.protocol.backup_layer(local).map_err(|why| {
                    AppError::InvalidData(format!(
                        "the backup layer of `{}`: {why}",
                        registered.name
                    ))
                })?;
                backup.layers.push(LayerOut {
                    name: registered.name.clone(),
                    data: pubky_dispatch_core::enc::b64(&data),
                    deletions: state
                        .deletion_receipts
                        .values()
                        .filter(|r| r.owner == registered.name)
                        .cloned()
                        .collect(),
                });
            }
            // The marks the protocols left out made room for others that didn't fit beside them
            // (Dispatch spec 12.4). No protocol is asked about these: one too many does no harm.
            if backup.seen_marks_incomplete && !left_out.is_empty() {
                // Only one selection is held at a time.
                backup.seen_marks.clear();
                (backup.seen_marks, backup.seen_marks_incomplete) =
                    seen_marks::carry(&reader, &left_out).await?;
            }
            backup.beyond_cursor = Some(BeyondCursor {
                protocols: self.protocols.names(),
                missed: reader
                    .scan::<bool>("asked/")
                    .await?
                    .into_iter()
                    .filter(|(_, missed)| *missed)
                    .map(|(rest, _)| state::parse_num(&rest))
                    .collect::<Result<_, _>>()?,
                held_gap: reader.get(held_cursor::GAP_HANDED).await?,
                seen: seen.into_iter().collect(),
                parked: parked.into_iter().collect(),
                processed,
            });
            // The restore is built, not committed, so a layer the protocol refuses, or one
            // over the store's sizes, is refused now rather than at a restore that can
            // never succeed. What this store would carry beside it at a restore in place
            // doesn't refuse the backup, which fits on its own: that restore is refused
            // until the host acknowledges, or restores onto an empty store.
            loop {
                let restorable = Self::restore_commit(
                    for_a_check(&self.env),
                    self.protocols.clone(),
                    self.config.clone(),
                    &backup,
                    LayerCheck::Full,
                )
                .await?;
                match restorable {
                    // As for a plain backup, lists too large to carry are left out.
                    Restorable::TooLarge(_) if !backup.peers.is_empty() => {
                        backup.peers = backup.peers.smaller();
                    }
                    Restorable::TooLarge(error) => {
                        let refused = self.too_large_for(&backup, LayerCheck::Full, error).await?;
                        self.events.push(AppEvent::BackupRefused {
                            reason: refused.reason(),
                        });
                        return Err(refused.into_error());
                    }
                    Restorable::Ready(_, _, marks) => {
                        // The marks that didn't fit the commit the check built are left out: the
                        // rest of the backup takes no room from them (Dispatch spec 12.4).
                        backup.leave_out_marks(&marks.left);
                        return Ok(backup);
                    }
                    Restorable::CarriedTooLarge { .. } => return Err(carried_by_a_check()),
                    Restorable::NeedsNamingPart { .. } => {
                        return Err(Refusal::BackupNamingKey.into());
                    }
                }
            }
        })
        .await
    }

    /// Every record of the state, after a full delete of the namespace in the same commit.
    async fn write_all(&mut self, tx: &mut Tx) -> Result<(), AppError> {
        let s = &mut self.state;
        tx.put(key::META, &s.meta)?;
        s.health.write(tx)?;
        if let Some(read) = &s.display_read {
            tx.put(display::PENDING, read)?;
        }
        tx.put(key::KEYS, &s.keys)?;
        tx.put(key::CERT, s.cert.signed())?;
        tx.put(key::RECORD, &s.record)?;
        if let Some(accepted) = &s.accepted {
            tx.put(key::ACCEPTED_RECORD, accepted)?;
        }
        tx.put(key::NAMING, &s.naming)?;
        tx.put(key::NAMING_PART, &s.naming_part)?;
        for scope_key in &s.scope_keys.keys {
            tx.put(
                &key::scope(scope_key.data_epoch, &scope_key.scope),
                scope_key,
            )?;
        }
        tx.put(key::BUNDLE, &s.bundle)?;
        let doc = s.own_doc.clone();
        tx.put(
            &key::ident_doc(&s.meta.identity),
            &CachedDoc {
                doc: doc.signed().clone(),
                reads: Default::default(),
            },
        )?;
        tx.put(
            &key::ident_floor(&s.meta.identity),
            &state::Floor {
                version: doc.version(),
                generation: doc.generation(),
            },
        )?;
        tx.put(
            &key::ident_body(&s.meta.identity, doc.version()),
            &pubky_dispatch_core::enc::b64(&doc.body_hash()),
        )?;
        for (n, held) in &s.receive_keys {
            tx.put(&key::receive_key(*n), held)?;
        }
        for (kid, n) in &s.known_kids {
            tx.put(&key::kid(kid), &KnownKid { n: *n })?;
        }
        tx.put(key::ROTATION, &s.rotation)?;
        tx.put(key::DEVICE, &s.device)?;
        tx.put(key::CURSOR, &s.cursor)?;
        for (app, at) in &s.departed {
            tx.put(&key::departed(app), at)?;
        }
        for seq in &s.asked {
            tx.put(&key::asked(*seq), &true)?;
        }
        for seq in &s.seen {
            tx.put(&key::seen(*seq), &())?;
        }
        for (id, parked) in &s.parked {
            tx.put(&key::parked(*id), parked)?;
        }
        for observed in s.deletions.values() {
            tx.put(&observed.store_key(), observed)?;
        }
        for receipt in s.deletion_receipts.values() {
            tx.put(&receipt.store_key(), receipt)?;
        }
        for hold in s.put_backs.values() {
            tx.put(&hold.store_key(), hold)?;
        }
        for (seq, held) in &s.held {
            tx.put(&key::held(*seq), held)?;
        }
        for (seq, retry) in &s.retries {
            tx.put(&key::retry(*seq), retry)?;
        }
        for (id, retry) in &s.stored_retries {
            tx.put(&key::stored_retry(*id), retry)?;
        }
        tx.put(key::PARKED_NEXT, &s.parked_round)?;
        tx.put(key::STORED_NEXT, &s.next_stored_id)?;
        tx.put(key::JOIN, &s.join)?;
        if let Some(check) = &s.restore_cursor {
            tx.put(key::RESTORE_CURSOR, check)?;
        }
        if s.restore_page_owed {
            tx.put(key::RESTORE_PAGE, &true)?;
        }
        if let Some(restore) = &s.restore {
            tx.put(key::RESTORE, restore)?;
        }
        if let Some(chain) = s.chain.as_mut() {
            chain.write_all(tx)?;
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------------
    // Accessors

    /// The App ID.
    pub fn app_id(&self) -> [u8; 16] {
        self.state.meta.app_id
    }

    /// The identity.
    pub fn identity(&self) -> [u8; 32] {
        self.state.meta.identity
    }

    /// The certificate the app presents.
    pub fn cert(&self) -> &AppCert {
        &self.state.cert
    }

    /// The app's signed record, as the service holds it or is being delivered.
    pub fn record(&self) -> &SignedDoc {
        &self.state.record
    }

    /// The newest own `identity.json` held.
    pub fn own_identity(&self) -> &IdentityDoc {
        &self.state.own_doc
    }

    /// The data epoch of the newest own `identity.json`.
    pub fn data_epoch(&self) -> u64 {
        self.state.own_doc.data_epoch()
    }

    /// The scope key of `scope` at `data_epoch`, a sub-scope's derived from its parent's
    /// (Dispatch spec 3.5). Sensitive.
    pub fn scope_key(&self, data_epoch: u64, scope: &str) -> Option<[u8; 32]> {
        self.state.scope_keys.get(data_epoch, scope)
    }

    /// The naming key (Dispatch spec 3.5). Sensitive.
    pub fn naming_key(&self) -> &NamingKey {
        &self.state.naming
    }

    /// `blind(input)` under the identity's naming key: `derive("pubky-dispatch/v1/name",
    /// naming_key, input)` (Dispatch wire 1.5). Every app of the identity gets the same output
    /// for the same input, so a protocol derives from it the keys its apps share, such as
    /// its claim keys (Dispatch spec 10.2, 13.3), without holding the naming key itself.
    pub fn blind(&self, input: &[u8]) -> [u8; 32] {
        self.state.naming.blind(input)
    }

    /// The newest data epoch through which the app holds every scope key.
    pub fn keys_through(&self) -> u64 {
        self.state.bundle.keys_through
    }

    /// The position the app has processed to.
    pub fn cursor(&self) -> Position {
        Position {
            generation: self.state.cursor.generation,
            seq: self.state.cursor.seq,
        }
    }

    /// The cursor the service holds, as the app last confirmed it.
    pub fn service_cursor(&self) -> Position {
        Position {
            generation: self.state.cursor.generation,
            seq: self.state.cursor.at_service,
        }
    }

    /// The `n` of each receive key the app holds.
    pub fn receive_key_numbers(&self) -> Vec<u64> {
        self.state.receive_keys.keys().copied().collect()
    }

    /// The alarm that stopped the app, if any: the one status that says the app is stopped,
    /// and why. `None` again once it ended ([`Alarm`]).
    pub fn alarm(&self) -> Option<&Alarm> {
        self.state.alarm.as_ref()
    }

    /// Whether the app is in reconcile mode: after a restore or a provider loss, or with
    /// continuity unverified (Dispatch spec 8.3, 12.4, 12.6). The protocol makes no new
    /// attempts until its reconciliation ends it: each protocol ends it with
    /// [`App::end_reconcile_for`].
    pub fn reconcile_mode(&self) -> bool {
        self.state.restore.is_some() || self.chain_gap()
    }

    /// Whether the [`App::restore`] that made this app found its backup already restored into
    /// the store and went on with the store as it was (Dispatch spec 12.4): nothing was
    /// restored now and no [`Protocol::restore_layer`] was called. A protocol that does more
    /// of its own once a restore returns does here what it does after [`App::load`] instead.
    /// `false` after every other constructor.
    pub fn already_restored(&self) -> bool {
        self.already_restored
    }

    /// Whether the app's verified chain currently has a continuity gap (Dispatch spec 8.3).
    pub fn chain_gap(&self) -> bool {
        self.state.chain.as_ref().is_some_and(|c| c.gap.is_some())
    }

    /// Whether the app may make an attempt now (Dispatch spec 3.6, 10.1, 12.4): no alarm, not
    /// left, not paused, not in reconcile mode, and, for an automatic attempt,
    /// the device clock within the clock tolerance of the service's.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] that holds the attempt back.
    pub fn may_attempt(&self, automatic: bool) -> Result<(), Refusal> {
        if self.state.alarm.is_some() {
            return Err(Refusal::Stopped);
        }
        if self.state.leave.is_some() {
            return Err(Refusal::Left);
        }
        self.refuse_paused()?;
        self.may_write_own()?;
        if self.reconcile_mode() {
            return Err(Refusal::NotNow("reconcile mode".into()));
        }
        if automatic
            && self
                .clock_skew_ms()
                .is_some_and(|skew| skew > CLOCK_TOLERANCE_MS)
        {
            return Err(Refusal::NotNow(
                "the device clock and the service's differ by more than the tolerance".into(),
            ));
        }
        Ok(())
    }

    /// The greater of the last sampled clock difference and the verified service time's
    /// lead over the device clock (Dispatch spec 10.1). Without a stamped sample, this is
    /// only a lower bound; `None` before any comparable answer.
    pub fn clock_skew_ms(&self) -> Option<u64> {
        let time = self.state.service_time?;
        let ahead = time.highest_ms.saturating_sub(self.now());
        Some(
            time.offset_ms
                .map_or(ahead, |offset| offset.unsigned_abs().max(ahead)),
        )
    }

    /// The protocol `protocol` finished its reconciliation (Dispatch spec 12.4 step 2.4):
    /// the protocol's call says its steps ran, and ending the mode needs no answer from the
    /// user. Reconcile mode is the app's, so it ends once
    /// every registered protocol has ended it; until then the app stays in it, and the
    /// protocols that ended it are kept across loads. Whether the mode ended. Outside
    /// reconcile mode nothing is kept, and it returns `true`. Unverified continuity
    /// ([`App::chain_gap`]) ends with the mode, whatever caused it: a restore, history the
    /// service dropped while the app was away, or devices that share a cursor (Dispatch spec
    /// 8.3).
    ///
    /// After a restore it waits for the restore's own checks: the restore's receive key is
    /// registered, which closes the registrations it takes as its own, and after it a read
    /// has reached the end of the feed, a page with nothing more to follow processed to its
    /// end. By then
    /// every one of those registrations was met, as they all lie before that
    /// end, and the chain decided the continuity from the backup's position, which it defers
    /// only while more follows, so a gap from there shows. Each runs at a [`App::receive`];
    /// a call before them is refused for now, nothing kept, and the protocol calls again
    /// after a later read.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for a protocol not registered; [`Refusal::Paused`] for a paused
    /// app; [`Refusal::NotNow`] while the restore's checks aren't done, or while a provider
    /// loss is followed and the app's evidence isn't uploaded yet (Dispatch spec 12.6 step
    /// 3), each of which a later read ends; a store failure.
    pub async fn end_reconcile_for(&mut self, protocol: &str) -> Result<bool, AppError> {
        Box::pin(async move {
            self.check_registered(protocol)?;
            self.ready_local().await?;
            self.refuse_paused()?;
            if !self.reconcile_mode() {
                return Ok(true);
            }
            self.refuse_before_upload().await?;
            if !self.restore_checked() {
                return Err(Refusal::NotNow("the restore's checks aren't done".into()).into());
            }
            let mut ended: Vec<String> = self
                .reader()
                .get(key::RECONCILED)
                .await?
                .unwrap_or_default();
            if !ended.iter().any(|name| name == protocol) {
                ended.push(protocol.to_owned());
            }
            if self
                .protocols
                .names()
                .iter()
                .all(|name| ended.contains(name))
            {
                self.close_reconcile().await?;
                return Ok(true);
            }
            let mut tx = self.tx()?;
            tx.put(key::RECONCILED, &ended)?;
            self.commit(tx).await?;
            Ok(false)
        })
        .await
    }

    /// Whether the last restore's own checks are done, so its reconcile mode may end
    /// (Dispatch spec 8.3, 12.4): it registered a receive key of its own, and a read
    /// since reached the end of the feed (`rpage` gone), so every registration since the
    /// backup was met and the continuity from the backup's position decided. True without a
    /// restore, as after a provider loss alone, whose own steps hold the mode until its
    /// upload.
    fn restore_checked(&self) -> bool {
        !self.restore_key_open() && !self.state.restore_page_owed
    }

    /// Ends reconcile mode for every protocol at once, and the unverified continuity with
    /// it. A restore is over with it, its checks being done: it judges no registration any
    /// more, every one it takes having been met.
    async fn close_reconcile(&mut self) -> Result<(), AppError> {
        let mut tx = self.tx()?;
        tx.delete(key::RESTORE)?;
        tx.delete(key::RESTORE_CURSOR)?;
        tx.delete(key::RECONCILED)?;
        let mut chain = self
            .state
            .chain
            .as_ref()
            .filter(|c| c.gap.is_some())
            .cloned();
        if let Some(chain) = chain.as_mut() {
            chain.gap = None;
            chain.write(&mut tx)?;
        }
        // Memory follows the store only once the commit is done.
        self.commit(tx).await?;
        self.state.restore = None;
        self.state.restore_cursor = None;
        if chain.is_some() {
            self.state.chain = chain;
        }
        Ok(())
    }

    /// Take the events collected since the last call. Duty events among them stay kept
    /// until [`App::ack_events`] acknowledges them (`events` module, "Duty events").
    pub fn take_events(&mut self) -> Vec<AppEvent> {
        let events = std::mem::take(&mut self.events);
        for id in events.iter().filter_map(AppEvent::id) {
            self.duty_handed = self.duty_handed.max(id.counter());
        }
        events
    }

    /// Queue `event`, a stop the host acts on (`Removed`, `ProviderChanged`), unless it is
    /// already queued and not yet taken: several steps of one call may find the same stop,
    /// and the host is told once.
    pub(crate) fn push_once(&mut self, event: AppEvent) {
        if !self.events.contains(&event) {
            self.events.push(event);
        }
    }

    /// Queue duty events for the host, in order, and keep how far they go.
    fn queue_duties(&mut self, duties: Vec<AppEvent>) {
        for id in duties.iter().filter_map(AppEvent::id) {
            self.duty_queued = self.duty_queued.max(id.counter());
        }
        self.events.extend(duties);
    }

    /// After a reload: the kept duty events no call queued, such as those of a commit that
    /// answered [`StoreError::Unknown`] and was applied, queued now.
    async fn queue_unreported_duties(&mut self) -> Result<(), AppError> {
        let queued = self.duty_queued;
        let kept: Vec<AppEvent> = self
            .kept_duties_noted()
            .await?
            .into_iter()
            .filter(|event| event.id().is_some_and(|id| id.counter() > queued))
            .collect();
        self.queue_duties(kept);
        Ok(())
    }

    /// How many protocol calls the protocol answered with an error and the app still owes
    /// it ([`Protocol::resend_needed`], [`Protocol::missed`], [`Protocol::deny_list_changed`],
    /// with the deny list changes owed behind one): each read makes them again,
    /// so a count that stays up shows a protocol that keeps failing.
    ///
    /// # Errors
    ///
    /// A failed store read.
    pub async fn owed_protocol_calls(&self) -> Result<u64, AppError> {
        let owed = self.reader().scan_raw(key::OWED_PREFIX).await?;
        Ok(u64::try_from(owed.len()).unwrap_or(u64::MAX))
    }

    /// Inspect the duty events kept and not acknowledged yet, by ascending ID, each with
    /// the protocols it is for that haven't acknowledged it ([`PendingDuty::owners`]).
    ///
    /// After a failed commit, this first reloads the durable state and queues any duty
    /// events still owed to the host, just as the next app call would. Inspection does
    /// not hand events to the host, remove events from the next report or make their IDs
    /// eligible for [`App::ack_events`]. Repeated inspections return the same events
    /// until the kept duties change.
    ///
    /// A protocol can use this snapshot before acting on current state without consuming
    /// the host's reports. The host still takes a call's report, [`App::take_events`] or
    /// [`App::unacknowledged_events`], acts on every duty through an ID, and acknowledges
    /// that ID only after its protocol has kept what those duties say. Inspection adds
    /// no stored queue and imposes no retention limit (the `events` module, "Duty events").
    ///
    /// # Errors
    ///
    /// A failed store read or reload. An error hands no events to the host.
    pub async fn pending_duty_events(&mut self) -> Result<Vec<PendingDuty>, AppError> {
        self.ready_local().await?;
        self.kept_duties_owned().await
    }

    /// The duty events kept and not acknowledged yet, by ascending ID: what a host that
    /// lost its copy of the reports still has to act on. Nothing but [`App::ack_events`]
    /// shortens this list (`events` module, "Duty events"). Listing them hands them to the
    /// host, as [`App::take_events`] does, so an acknowledgement up to the last of them
    /// removes them all. Use [`App::pending_duty_events`] to inspect without handing them
    /// over or changing the next report.
    ///
    /// # Errors
    ///
    /// A failed store read.
    pub async fn unacknowledged_events(&mut self) -> Result<Vec<AppEvent>, AppError> {
        // A reload owed first, so what it queues is listed here, once.
        self.ready_local().await?;
        let kept = self.kept_duties_noted().await?;
        for id in kept.iter().filter_map(AppEvent::id) {
            self.duty_handed = self.duty_handed.max(id.counter());
        }
        // Handed over here, so not again by the next report.
        let handed = self.duty_handed;
        self.events
            .retain(|event| event.id().is_none_or(|id| id.counter() > handed));
        Ok(kept)
    }

    /// The duty events kept for `protocol` and not acknowledged by it yet, by ascending
    /// ID ([`App::ack_events_for`]). Listing them hands every kept duty event to the host,
    /// as [`App::unacknowledged_events`] does, so a host that lists by protocol lists for
    /// each of its protocols.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for a protocol not registered; a failed store read.
    pub async fn unacknowledged_events_for(
        &mut self,
        protocol: &str,
    ) -> Result<Vec<AppEvent>, AppError> {
        self.check_registered(protocol)?;
        let all = self.unacknowledged_events().await?;
        Ok(all
            .into_iter()
            .filter(|event| self.event_is_for(event, protocol))
            .collect())
    }

    /// Whether `event` is for `protocol`: an informational event is for every protocol, but
    /// [`AppEvent::SeenMarksIncomplete`], for the one it names, and a duty event for those it
    /// names ([`App::event_owners`]).
    pub fn event_is_for(&self, event: &AppEvent, protocol: &str) -> bool {
        match event.id() {
            // Marks incomplete are told to the protocol the event names alone.
            None => match event {
                AppEvent::SeenMarksIncomplete { protocol: named } => named == protocol,
                _ => true,
            },
            Some(id) => self
                .event_owners(id)
                .is_some_and(|to| to.iter().any(|name| name == protocol)),
        }
    }

    /// The protocols a duty event this app value reported or listed is for and that
    /// haven't acknowledged it yet; `None` for an ID it doesn't know.
    pub fn event_owners(&self, id: EventId) -> Option<&[String]> {
        if id.epoch() != self.state.duty_epoch.epoch {
            return None;
        }
        self.duty_owners.get(&id.counter()).map(Vec::as_slice)
    }

    /// The duty events kept, by ascending ID, without handing them to the host.
    ///
    /// # Errors
    ///
    /// [`StoreError::Corrupt`] for one for no protocol, or for one that isn't registered
    /// ([`App::kept_duty_owned`]).
    pub(crate) async fn kept_duties(&self) -> Result<Vec<AppEvent>, AppError> {
        Ok(self
            .kept_duties_owned()
            .await?
            .into_iter()
            .map(|pending| pending.event)
            .collect())
    }

    /// The duty events kept, by ascending ID, each with the protocols it is for, without
    /// handing them to the host or noting their owners for [`App::event_owners`].
    ///
    /// # Errors
    ///
    /// As [`App::kept_duties`].
    async fn kept_duties_owned(&self) -> Result<Vec<PendingDuty>, AppError> {
        let kept = self
            .reader()
            .scan_numbered::<events::KeptDuty>(key::DUTY_PREFIX)
            .await?;
        kept.into_iter()
            .map(|(n, kept)| {
                self.kept_duty_owned(&kept)?;
                Ok(PendingDuty {
                    event: kept
                        .duty
                        .event(EventId::new(self.state.duty_epoch.epoch, n)),
                    owners: kept.to,
                })
            })
            .collect()
    }

    /// Every writer names a duty event's protocols, each registered, as the load checks the
    /// set: an event for none, or for a protocol not registered, which no acknowledgement
    /// could ever remove, is a corrupt store (fail closed), as an owed call or a deny list
    /// gap of either is. A restore in place is the way out: it carries such an event only
    /// for the registered protocols it names, and leaves one for none of them behind,
    /// counted.
    fn kept_duty_owned(&self, kept: &events::KeptDuty) -> Result<(), AppError> {
        if matches!(kept.duty, events::Duty::StoredEntryDropped { .. }) {
            unverified::notice_id(&kept.duty)?;
        }
        kept.check_owners(&self.protocols)
    }

    /// The duty events kept, as [`App::kept_duties`] lists them, their owners noted for
    /// [`App::event_owners`].
    pub(crate) async fn kept_duties_noted(&mut self) -> Result<Vec<AppEvent>, AppError> {
        let kept = self
            .reader()
            .scan_numbered::<events::KeptDuty>(key::DUTY_PREFIX)
            .await?;
        let mut out = Vec::with_capacity(kept.len());
        for kept in kept.values() {
            self.kept_duty_owned(kept)?;
        }
        for (n, kept) in kept {
            self.duty_owners.insert(n, kept.to);
            out.push(
                kept.duty
                    .event(EventId::new(self.state.duty_epoch.epoch, n)),
            );
        }
        Ok(out)
    }

    /// Acknowledge every duty event up to and including `up_to`: the host and its protocol
    /// kept what they say, and the store no longer keeps them, so no later
    /// [`App::load`] delivers them again. IDs rise in the order the events are reported,
    /// so a host acknowledges after acting on every duty event it took up to that ID. An
    /// ID no event has yet acknowledges only those before it. IDs compare only within one
    /// store ([`EventId::cmp_same_store`]). Only events this app value handed to the host,
    /// by [`App::take_events`], [`App::unacknowledged_events`] or a call's report, are
    /// removed. Inspection with [`App::pending_duty_events`] is not delivery: one kept but not yet taken,
    /// such as one queued after a reload, stays until it is taken and acknowledged.
    ///
    /// It acknowledges for every protocol at once: each event goes for all the protocols
    /// it is for, whichever of them acted on it. A host that hands its protocols their
    /// events apart acknowledges each protocol's with [`App::ack_events_for`] instead.
    ///
    /// The host must call this once it has handed the events to its protocol and the
    /// protocol has kept what they say: nothing else removes a kept duty event, so a host
    /// that never acknowledges keeps them all, without limit (`events` module, "Duty
    /// events").
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for an ID of another store, such as one from before a restore on
    /// another device. On a refusal or read error the duties stay as they were. If the
    /// commit returns [`StoreError::Unknown`], it may already have acknowledged every
    /// handed duty through `up_to`. Read [`App::pending_duty_events`] to see what is
    /// still owed before retrying. Other commit errors leave the duties unchanged.
    pub async fn ack_events(&mut self, up_to: EventId) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.check_event_store(up_to, "nothing acknowledged")?;
            // Only what the host was handed: a kept event it never took stays.
            let through = up_to.counter().min(self.duty_handed);
            let kept = self.reader().scan_numbers(key::DUTY_PREFIX).await?;
            let mut tx = self.tx()?;
            for n in kept.range(..=through) {
                tx.delete(&key::duty(*n))?;
            }
            self.commit(tx).await?;
            self.duty_owners.retain(|n, _| *n > through);
            Ok(())
        })
        .await
    }

    /// Acknowledge, for the protocol `protocol` alone, every duty event up to and including
    /// `up_to` that is for it: as [`App::ack_events`], but each event stays kept for the
    /// other protocols it is for until each of them acknowledges it, across loads. An event
    /// that isn't for `protocol` is left as it is.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for an unregistered protocol or an ID of another store. The
    /// store errors are those of [`App::ack_events`]. After [`StoreError::Unknown`],
    /// read [`App::pending_duty_events`] and its [`PendingDuty::owners`] to see which
    /// duties are still owed to this protocol. Other owners keep their duties.
    pub async fn ack_events_for(&mut self, protocol: &str, up_to: EventId) -> Result<(), AppError> {
        Box::pin(async move {
            self.check_registered(protocol)?;
            self.ready_local().await?;
            if up_to.epoch() != self.state.duty_epoch.epoch {
                return Err(Refusal::Usage(
                    "an event ID of another store: nothing acknowledged".into(),
                )
                .into());
            }
            let through = up_to.counter().min(self.duty_handed);
            let kept = self
                .reader()
                .scan_numbered::<events::KeptDuty>(key::DUTY_PREFIX)
                .await?;
            let mut tx = self.tx()?;
            let mut left = Vec::new();
            for (n, mut kept) in kept.into_iter().filter(|(n, _)| *n <= through) {
                let before = kept.to.len();
                kept.to.retain(|name| name != protocol);
                if kept.to.len() == before {
                    continue;
                }
                if kept.to.is_empty() {
                    tx.delete(&key::duty(n))?;
                } else {
                    tx.put(&key::duty(n), &kept)?;
                }
                left.push((n, kept.to));
            }
            self.commit(tx).await?;
            for (n, to) in left {
                if to.is_empty() {
                    self.duty_owners.remove(&n);
                } else {
                    self.duty_owners.insert(n, to);
                }
            }
            Ok(())
        })
        .await
    }

    /// Acknowledge exactly one delivered, still-owed event with bounded protocol-local
    /// writes in the same commit (Dispatch spec 8.2, 11). No other event is acknowledged.
    ///
    /// After an unknown commit outcome, reload durable local handling state before acting
    /// again. An absent event always refuses; absence alone is not proof it was handled.
    /// A handler can keep its own idempotence marker with these writes, keyed by the
    /// notice's stable identity when delivery IDs may change across restore.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for an absent, foreign or undelivered ID or oversized local writes;
    /// [`Refusal::Left`] for nonempty local writes after the keys were deleted; a store error.
    /// On refusal neither the acknowledgment nor the local writes is applied.
    pub async fn ack_event_with(
        &mut self,
        protocol: &str,
        id: EventId,
        local: &[LocalWrite],
    ) -> Result<(), AppError> {
        self.ready_local().await?;
        self.check_registered(protocol)?;
        self.check_event_store(id, "nothing acknowledged")?;
        let at = key::duty(id.counter());
        let mut kept: events::KeptDuty = self.reader().get(&at).await?.ok_or_else(|| {
            AppError::from(Refusal::Usage(
                "the event is absent or was not delivered".into(),
            ))
        })?;
        self.kept_duty_owned(&kept)?;
        if id.counter() > self.duty_handed || !kept.to.iter().any(|name| name == protocol) {
            return Err(Refusal::Usage("the event is absent or was not delivered".into()).into());
        }
        if local_writes_bytes(local) > MAX_STEP_LOCAL_BYTES {
            return Err(
                Refusal::Usage("the local acknowledgment exceeds its byte bound".into()).into(),
            );
        }
        if !local.is_empty()
            && self
                .state
                .leave
                .is_some_and(|leave| leave.keys_deleted_ms.is_some())
        {
            return Err(Refusal::Left.into());
        }
        let mut tx = self.tx()?;
        tx.local(&protocols::qualify(protocol, local.to_vec()))?;
        kept.to.retain(|name| name != protocol);
        if kept.to.is_empty() {
            tx.delete(&at)?;
        } else {
            tx.put(&at, &kept)?;
        }
        self.commit(tx).await?;
        if kept.to.is_empty() {
            self.duty_owners.remove(&id.counter());
        } else {
            self.duty_owners.insert(id.counter(), kept.to);
        }
        Ok(())
    }

    /// [`Refusal::Usage`] for an ID of another store, saying `what` the call then left
    /// undone.
    fn check_event_store(&self, id: EventId, what: &str) -> Result<(), AppError> {
        if id.epoch() != self.state.duty_epoch.epoch {
            return Err(Refusal::Usage(format!("an event ID of another store: {what}")).into());
        }
        Ok(())
    }

    /// Keep a duty event in `tx`, under the next ID: written in the commit of the change it
    /// reports, and reported once that commit is done (`events` module, "Duty events").
    pub(crate) fn keep_duty(&mut self, tx: &mut Tx, duty: events::Duty) -> Result<(), AppError> {
        let to = self.duty_to(&duty);
        self.keep_duty_for(tx, to, duty)
    }

    /// Keep a duty event for the protocols `to`, as [`App::keep_duty`] does. One raised in
    /// a read is kept inside a step the order rule admitted for those protocols, or is about
    /// an entry stored at or before their positions (`order` module).
    pub(crate) fn keep_duty_for(
        &mut self,
        tx: &mut Tx,
        to: Vec<String>,
        duty: events::Duty,
    ) -> Result<(), AppError> {
        let n = tx
            .renewal
            .as_ref()
            .map_or(self.state.next_duty, |r| r.next_duty);
        let next = n.checked_add(1).ok_or_else(corrupt)?;
        // A message's holds end in the commit that tells it undelivered: its delivery is no
        // longer owed (`App::hold_message`, `App::restore_held_messages`).
        if let Some(msg_id) = duty.given_up() {
            send::end_all_message_holds(tx, msg_id)?;
            // The ended delivery is never queued again through the sent-message cache (Dispatch spec 11).
            send::note_given_up(tx, msg_id, self.now())?;
        }
        let kept = events::KeptDuty { to, duty };
        tx.put(&key::duty(n), &kept)?;
        tx.put(key::DUTY_NEXT, &next)?;
        if let Some(renewal) = &mut tx.renewal {
            renewal.next_duty = next;
            renewal.duty_owners.insert(n, kept.to);
        } else {
            self.state.next_duty = next;
            self.duty_owners.insert(n, kept.to);
        }
        tx.report(
            kept.duty
                .event(EventId::new(self.state.duty_epoch.epoch, n)),
        );
        Ok(())
    }

    /// The protocols a kept batch's duty events are for: its protocol, or every protocol
    /// for a batch of the host's own.
    pub(crate) fn batch_owners(&self, pending: &batch::PendingBatch) -> Vec<String> {
        match &pending.protocol {
            Some(name) => vec![name.clone()],
            None => self.protocols.names(),
        }
    }

    /// The protocols a duty event about an item of `kind` is for: the kind's owner, or
    /// every protocol when none owns it.
    pub(crate) fn owners_of_kind(&self, kind: &str) -> Vec<String> {
        match self.protocols.of_kind(kind) {
            Some(owner) => vec![owner.name.clone()],
            None => self.protocols.names(),
        }
    }

    /// The protocols a duty event about a record of the collection `name` is for: the
    /// collection's owner, or every protocol when none owns it.
    pub(crate) fn owners_of_collection(&self, name: &str) -> Vec<String> {
        match self.protocols.of_collection(name) {
            Some(owner) => vec![owner.name.clone()],
            None => self.protocols.names(),
        }
    }

    /// The protocols a duty event is for: the protocol of the kind it names, or of the
    /// message of the entry stored locally it names; every protocol otherwise.
    fn duty_to(&self, duty: &events::Duty) -> Vec<String> {
        let kind = match duty {
            events::Duty::StoredEntryDropped { message, .. } => Some(message.kind.clone()),
            events::Duty::EffectRefused { kind, .. }
            | events::Duty::EffectUncertain { kind, .. } => Some(kind.clone()),
            _ => duty
                .stored_id()
                .and_then(|id| self.state.parked.get(&id))
                .and_then(|stored| protocols::kind_of_plaintext(&stored.plaintext)),
        };
        match kind
            .as_deref()
            .and_then(|kind| self.protocols.of_kind(kind))
        {
            Some(owner) => vec![owner.name.clone()],
            None => self.protocols.names(),
        }
    }

    /// The ID the next duty event takes: past the counter and every kept event.
    async fn next_duty(reader: &Reader) -> Result<u64, AppError> {
        let counter: u64 = reader.get(key::DUTY_NEXT).await?.unwrap_or(FIRST_DUTY);
        let kept = reader.scan_numbers(key::DUTY_PREFIX).await?;
        let past_kept = match kept.last() {
            Some(last) => last.checked_add(1).ok_or_else(corrupt)?,
            None => FIRST_DUTY,
        };
        Ok(counter.max(past_kept))
    }

    /// The highest service time the app verified, Unix milliseconds (Dispatch spec 10.1): a
    /// protocol checks its deadlines against it rather than the device clock. `None` before
    /// any verified answer.
    pub fn highest_service_time(&self) -> Option<u64> {
        self.state.service_time.map(|time| time.highest_ms)
    }

    /// [`Refusal::Usage`] for a name no protocol of the app is registered under.
    pub(crate) fn check_registered(&self, protocol: &str) -> Result<(), AppError> {
        if self.protocols.contains(protocol) {
            Ok(())
        } else {
            Err(Refusal::Usage(format!("no protocol `{protocol}` is registered")).into())
        }
    }

    /// A value of the local state of the protocol `protocol`, under its key space.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for a protocol not registered; a store failure.
    pub async fn protocol_get(
        &self,
        protocol: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, AppError> {
        self.check_registered(protocol)?;
        self.reader()
            .get_raw(&[PROTOCOL_PREFIX, &protocols::qualified_key(protocol, key)].concat())
            .await
    }

    /// Every value of the local state of the protocol `protocol` whose key starts with
    /// `prefix`, with its key in the protocol's key space, in key order.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for a protocol not registered; a store failure.
    pub async fn protocol_scan(
        &self,
        protocol: &str,
        prefix: &[u8],
    ) -> Result<Vec<crate::store::KeyValue>, AppError> {
        self.check_registered(protocol)?;
        let own = [PROTOCOL_PREFIX, &protocols::qualified_key(protocol, b"")].concat();
        let full = [own.as_slice(), prefix].concat();
        let mut out = Vec::new();
        let mut after: Option<Vec<u8>> = None;
        loop {
            let page = self
                .env
                .store
                .scan(&self.ns, &full, after.as_deref(), PROTOCOL_SCAN_PAGE)
                .await?;
            let more = page.len() >= usize::try_from(PROTOCOL_SCAN_PAGE).unwrap_or(usize::MAX);
            for (key, value) in page {
                if let Some(rest) = key.get(own.len()..) {
                    out.push((rest.to_vec(), value));
                }
                after = Some(key);
            }
            if !more {
                return Ok(out);
            }
        }
    }

    /// Commit writes of the local state of the protocol `protocol` on their own, in one
    /// store commit, under that protocol's prefix.
    /// Writes that go with a batch's outcome go in the batch instead
    /// ([`OpBatch::local`]), and those of a received message's effect with it
    /// ([`Effect::local`], [`ReceiveContext::local`]).
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for a protocol not registered, [`Refusal::Left`] once the app
    /// deleted its keys, or a store error. If the commit returns [`StoreError::Unknown`],
    /// it applied all the writes or none. Read the durable protocol state before retrying.
    /// Any other commit error leaves these writes unapplied. The app reloads its state
    /// before its next mutation after a failed commit.
    pub async fn protocol_commit(
        &mut self,
        protocol: &str,
        writes: &[LocalWrite],
    ) -> Result<(), AppError> {
        Box::pin(async move {
            self.check_registered(protocol)?;
            self.ready_local().await?;
            if self
                .state
                .leave
                .is_some_and(|l| l.keys_deleted_ms.is_some())
            {
                return Err(Refusal::Left.into());
            }
            let mut tx = self.tx()?;
            tx.local(&protocols::qualify(protocol, writes.iter().cloned()))?;
            self.commit(tx).await
        })
        .await
    }

    /// The protocols the app runs.
    pub fn protocols(&self) -> &ProtocolSet {
        &self.protocols
    }

    // ---------------------------------------------------------------------------------
    // Leaving (Dispatch spec 12.3)

    /// Leave the identity (Dispatch spec 12.3): `leave` at the service, then the keys go: at
    /// once for [`LeaveMode::Immediate`], or once the signer published the app as removed
    /// and readers' caches passed for [`LeaveMode::TwoStep`] ([`App::finish_leave`]).
    /// An app that publishes its record deletes it from the Homeserver first, and publishes
    /// nothing from the commit that starts the leave on, across a restart too (Dispatch spec
    /// 12.3).
    ///
    /// A leave always ends on this device, and [`LeaveReport`] says whether the app itself
    /// left. It didn't, and only the keys on this device are deleted
    /// ([`LeaveReport::EndedHere`]):
    ///
    /// - for a paused app ([`App::pause`]) with [`LeaveMode::Immediate`], since the copy that
    ///   took over goes on under its App ID, and for one restored that hasn't registered its
    ///   own receive key yet, with either mode, since it took nothing over from the copy in
    ///   use: neither the service nor the Homeserver is told;
    /// - with either mode, where the service refuses the leave of an app that
    ///   `identity.json` still lists, as with an expired certificate;
    /// - with either mode, where the service holds no account of the identity, as after an
    ///   erasure (Dispatch spec 12.7).
    ///
    /// An app that the own `identity.json` it holds lists no more has left already, paused or
    /// restored too: neither is told, and each mode goes on as after a leave the service took.
    ///
    /// # Errors
    ///
    /// A failed call; the leave is tried again by the next call to `leave`.
    /// [`Refusal::Paused`] when this call finds that another copy took over, and for
    /// [`LeaveMode::TwoStep`] on a paused app that is still listed.
    pub async fn leave(&mut self, mode: LeaveMode) -> Result<LeaveReport, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            if self
                .state
                .leave
                .is_some_and(|l| l.keys_deleted_ms.is_some())
            {
                return Ok(self.ended_leave());
            }
            let two_step = matches!(mode, LeaveMode::TwoStep);
            if self.answered_leave().is_none() && !self.leave_identity(two_step).await? {
                // No wait for a removal, which may never come.
                self.release_put_backs_on_leave().await?;
            } else if two_step {
                return self.finish_leave().await;
            }
            self.destroy_keys().await?;
            Ok(self.ended_leave())
        })
        .await
    }

    /// Take the app out of the identity, or find it out already, and keep that it left.
    /// Returns `false` where the leave ends on this device alone.
    async fn leave_identity(&mut self, two_step: bool) -> Result<bool, AppError> {
        // Listed no more, the app was revoked, departed or dropped (Dispatch wire 7.2): nobody
        // goes on under the App ID, whatever copy this is, and there is nothing to tell the
        // service.
        if !Self::own_unlisted_in(&self.state.own_doc, &self.state.meta.app_id) {
            if self.restore_key_open() || (self.state.pause.is_some() && !two_step) {
                return Ok(false);
            }
            // The App ID is the other copy's too: one left behind doesn't leave with it
            // (Dispatch spec 3.6). Nothing takes a leave back, so it looks each time, however
            // recently the app did.
            self.uncheck_own_key();
            let left = match self.check_own_key().await {
                Ok(_) => self.leave_at_service(two_step).await,
                Err(error) => Err(error),
            };
            match left {
                Ok(true) => {}
                Ok(false) => return Ok(false),
                // Nobody to tell: the App ID ends with the account, or goes on with one the
                // identity has again (Dispatch spec 12.7).
                Err(error) if self.holds_no_account(&error) => return Ok(false),
                Err(error) => return Err(error),
            }
        }
        self.release_put_backs_on_leave().await?;
        let now = self.now();
        let mut tx = self.tx()?;
        let leave = self.state.leave.get_or_insert_with(LeaveState::default);
        leave.left_at_ms = Some(now);
        tx.put(key::LEAVE, leave)?;
        self.commit(tx).await?;
        self.events.push(AppEvent::Left);
        Ok(true)
    }

    /// Whether a leave failed with `error` for want of an account: the service says with its
    /// key that it doesn't host the identity, or the app knows the account erased, after which
    /// the service may answer nothing it can check (Dispatch spec 12.7).
    fn holds_no_account(&self, error: &AppError) -> bool {
        let erased = self
            .state
            .gone
            .is_some_and(|gone| gone.reason == provider::GoneReason::Erased);
        match error.unkept() {
            AppError::Dispatch(answer) => erased || answer.is_not_hosted(),
            AppError::Transport(_) => erased,
            _ => false,
        }
    }

    /// How a leave whose keys are deleted ended.
    fn ended_leave(&self) -> LeaveReport {
        match self.answered_leave() {
            Some(_) => LeaveReport::Done,
            None => LeaveReport::EndedHere,
        }
    }

    /// The second step of a two-step leave: once the own `identity.json` on the Homeserver
    /// lists the app in `removed`, or no more at all, as after the signer purged it from there,
    /// wait [`LEAVE_CACHE_MS`] from when that was first seen, then delete the keys.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotNow`] if the app hasn't left; a failed read.
    pub async fn finish_leave(&mut self) -> Result<LeaveReport, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            let Some(leave) = self.state.leave else {
                return Err(Refusal::NotNow("the app hasn't left".into()).into());
            };
            if leave.keys_deleted_ms.is_some() {
                return Ok(self.ended_leave());
            }
            if leave.left_at_ms.is_none() {
                return Err(Refusal::NotNow("the leave hasn't reached the service".into()).into());
            }
            let now = self.now();
            let seen = match leave.removed_seen_ms {
                Some(seen) => seen,
                None => {
                    let identity = self.state.meta.identity;
                    let doc =
                        identity::read_homeserver(self.env.homeserver.as_ref(), &identity, None)
                            .await?;
                    let me = &self.state.meta.app_id;
                    // An older copy may be from before the app was listed.
                    let removed = doc.as_ref().is_some_and(|d| {
                        d.lists_removed(me)
                            || (d.version() >= self.state.own_doc.version()
                                && Self::own_unlisted_in(d, me))
                    });
                    if !removed {
                        return Ok(LeaveReport::AwaitingRemoval);
                    }
                    let mut tx = self.tx()?;
                    let leave = self.state.leave.get_or_insert_with(LeaveState::default);
                    leave.removed_seen_ms = Some(now);
                    tx.put(key::LEAVE, leave)?;
                    self.commit(tx).await?;
                    now
                }
            };
            let at = seen.saturating_add(LEAVE_CACHE_MS);
            if now < at {
                return Ok(LeaveReport::Removed {
                    delete_keys_at_ms: at,
                });
            }
            self.destroy_keys().await?;
            Ok(self.ended_leave())
        })
        .await
    }

    /// `leave` at the service, once: the intent is committed first, so a crash calls it
    /// again. Returns whether the app left. The service refuses an app that isn't current
    /// (`403 not_current`) or whose certificate has expired (`403 cert_expired`), which must
    /// not keep the user from leaving on this device (Dispatch spec 12.3): the app has left
    /// then only if it is out of the identity already ([`App::out_already`]). Otherwise the
    /// leave stays unanswered in the store.
    async fn leave_at_service(&mut self, two_step: bool) -> Result<bool, AppError> {
        if self.state.leave.is_none() {
            let mut tx = self.tx()?;
            let leave = LeaveState::default();
            tx.put(key::LEAVE, &leave)?;
            self.state.leave = Some(leave);
            self.commit(tx).await?;
        }
        // A publishing app deletes its Homeserver record first (Dispatch spec 12.3); the leave
        // committed above stops every publication from here on. Only a two-step leave waits
        // for the delete: an immediate leave goes on without it, the failure reported, and
        // the signer's clean-up deletes the record (Dispatch spec 12.2 step 4). This call's
        // mode decides, so an immediate leave asked for after a two-step one whose delete
        // failed goes on too.
        match self.unpublish_to_leave().await {
            Ok(()) => {}
            Err(AppError::Transport(error)) if !two_step => {
                self.events.push(AppEvent::RecordPublishFailed {
                    error: error.to_string(),
                });
            }
            Err(error) => return Err(error),
        }
        let result = self.client.leave().await;
        match self.take(result).await {
            Ok(answer) => match self.note_answer_head(answer.head, &answer.proofs) {
                Ok(()) => Ok(true),
                Err(alarm) => Err(self.raise(alarm).await),
            },
            Err(error) => match error.code() {
                Some(code @ (ErrorCode::NotCurrent | ErrorCode::CertExpired)) => {
                    self.out_already(code).await
                }
                _ => Err(error),
            },
        }
    }

    /// Whether the app is out of the identity already, once the service refused its leave
    /// with `code`: the newest `identity.json` lists it no more, or explains `403 not_current`
    /// as [`NotCurrent::Out`](provider::NotCurrent::Out), as after a leave whose answer was
    /// lost. That one doesn't count while the app still owes the service a record, which the
    /// refusal may be for. After any other refusal, or without the newest document, the App ID
    /// may stay in use.
    async fn out_already(&mut self, code: ErrorCode) -> Result<bool, AppError> {
        // Before the next call replaces it.
        let refused_at = self.client.refused_at();
        let Some(doc) = self.newest_own_doc(refused_at.is_some()).await? else {
            return Ok(false);
        };
        let headed = refused_at == Some(doc.generation());
        Ok(Self::own_unlisted_in(&doc, &self.state.meta.app_id)
            || (code == ErrorCode::NotCurrent
                && self.state.pending_record.is_none()
                && self.read_not_current(&doc, headed) == provider::NotCurrent::Out))
    }

    /// Delete the keys, in the sense of Dispatch spec 3.1: every record that holds one, and
    /// the parked plaintexts. The store deletes them for real.
    async fn destroy_keys(&mut self) -> Result<(), AppError> {
        let now = self.now();
        let mut tx = Tx::new(&self.ns);
        tx.delete(key::KEYS)?;
        tx.delete(key::NAMING)?;
        tx.delete(key::NAMING_PART)?;
        tx.delete_prefixes(&["rk/", "scope/", "parked/", "held/", "pending/", "p/"])?;
        order::clear_on_leave(&mut tx)?;
        deletion::clear_on_leave(&mut tx)?;
        tx.delete_prefix(put_back::RELEASED_PREFIX)?;
        records::clear_on_leave(&mut tx)?;
        recovery::inventory::clear_on_leave(&mut tx)?;
        recovery::lists::clear_on_leave(&mut tx)?;
        send::clear_on_leave(&mut tx)?;
        admission::clear_on_leave(&mut tx)?;
        kept::clear_on_leave(&mut tx)?;
        history::clear_on_leave(&mut tx)?;
        let mut leave = self.state.leave.unwrap_or_default();
        leave.keys_deleted_ms = Some(now);
        tx.put(key::LEAVE, &leave)?;
        self.commit(tx).await?;
        self.state.leave = Some(leave);
        self.state.receive_keys.clear();
        self.state.scope_keys = ScopeKeys::default();
        self.state.parked.clear();
        self.state.held.clear();
        self.forget_unawaited();
        self.state.deletions.clear();
        self.state.deletion_receipts.clear();
        self.state.checked = checked::CheckedWrites::default();
        self.state.open_indexes.clear();
        self.state.withheld_indexes = history::WithheldIndexes::default();
        self.state.compared_copies = history::ComparedCopies::default();
        self.state.stubs = history::Stubs::default();
        self.absences = history::Absences::default();
        self.wanted_histories = history::WantedHistories::default();
        self.sub_scopes = history::SubScopes::default();
        self.joined_roots = history::JoinedRoots::default();
        self.events.push(AppEvent::KeysDestroyed);
        Ok(())
    }

    // ---------------------------------------------------------------------------------
    // Internals

    fn client_for(
        env: &AppEnv,
        meta: &Meta,
        keys: &AppKeys,
        cert: &AppCert,
    ) -> Result<DispatchClient, AppError> {
        Ok(DispatchClient::new(
            &meta.origin,
            meta.identity,
            Credentials::App {
                identity: meta.identity,
                keys: keys.clone(),
                cert: cert.clone(),
            },
            Some(meta.service_key),
            Arc::clone(&env.transport),
            Arc::clone(&env.clock),
        )?)
    }

    fn own_read_client(&self) -> Result<DispatchClient, AppError> {
        self.own_read_client_for(&self.state.cert)
    }

    fn own_read_client_for(&self, cert: &AppCert) -> Result<DispatchClient, AppError> {
        let mut client = Self::client_for(&self.env, &self.state.meta, &self.state.keys, cert)?;
        client.follow_own_reads(
            self.state.meta.generation,
            self.state.health.notice,
            Some(&self.client),
        );
        Ok(client)
    }

    /// The app's device clock. A host checking an action against the app's own
    /// identity uses this clock so both observe the same backwards adjustments.
    pub fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.env.clock)
    }

    /// The reader this app uses for Homeserver files.
    pub fn homeserver_reader(&self) -> Arc<dyn HomeserverReader> {
        Arc::clone(&self.env.homeserver)
    }

    /// Whether this app is configured to publish its record on its Homeserver.
    pub fn publishes_record(&self) -> bool {
        self.config.publishes_record
    }

    pub(crate) fn now(&self) -> u64 {
        self.env.clock.now_ms()
    }

    pub(crate) fn reader(&self) -> Reader {
        Reader {
            ns: self.ns.clone(),
            store: self.env.store.clone(),
        }
    }

    /// A transaction, carrying the service time record when it changed.
    pub(crate) fn tx(&mut self) -> Result<Tx, AppError> {
        let mut tx = Tx::new(&self.ns);
        if self.service_time_dirty
            && let Some(time) = &self.state.service_time
        {
            tx.put(key::SERVICE_TIME, time)?;
        }
        Ok(tx)
    }

    /// Commit; after a failure the app reads its state again before going on.
    pub(crate) async fn commit(&mut self, mut tx: Tx) -> Result<(), AppError> {
        // Dropping the future can lose the store's answer. A successful save resolves
        // only this transaction, even when it runs during a reload.
        let reload = std::mem::replace(&mut self.reload, true);
        let save_needs_reload = std::mem::replace(&mut self.save_needs_reload, true);
        let duties = tx.take_reports();
        let renewal = tx.renewal.take();
        // One of a write that fails does no harm there.
        self.sub_scopes.note(std::mem::take(&mut tx.sub_scopes));
        // Box the list checks and store write so a nested receive step can save on a small stack.
        let result = Box::pin(async {
            if let Err(error) = self.retain_list_positions(&mut tx).await {
                self.retained_floor = None;
                return Err(error);
            }
            // An alarm may be raised after this transaction was built. Carry its exact
            // evidence in every commit until one confirms it durable (Dispatch spec 10.1).
            if self.alarm_dirty
                && let Some(alarm) = &self.state.alarm
            {
                tx.put(key::ALARM, alarm)?;
            }
            tx.commit(&self.env.store).await
        })
        .await;
        match result {
            Ok(()) => {
                self.reload = reload;
                self.save_needs_reload = save_needs_reload;
                self.service_time_dirty = false;
                self.alarm_dirty = false;
                if let Some(changes) = renewal {
                    self.state.cursor = changes.cursor;
                    self.state.next_duty = changes.next_duty;
                    self.duty_owners.extend(changes.duty_owners);
                    self.state.deletion_receipts.extend(changes.receipts);
                    for key in changes.removed {
                        self.state.put_backs.remove(&key);
                    }
                }
                self.queue_duties(duties);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// The time budget of a call that begins now ([`AppConfig::call_budget_ms`]).
    pub(crate) fn begin_budget(&self) -> CallBudget {
        CallBudget {
            began_ms: self.now(),
            budget_ms: self.config.call_budget_ms,
            calls: None,
            gave_way: AtomicBool::new(false),
        }
    }

    /// Whether `budget` is spent now.
    pub(crate) fn spent(&self, budget: &CallBudget) -> bool {
        budget.spent(self.now())
    }

    /// Take before the first await or fallible call of a step that changes memory first.
    fn guard_step(&self) -> ReloadGuard {
        ReloadGuard(Some(Arc::clone(&self.interrupted)))
    }

    /// Whether the state in memory may be ahead of the store.
    fn needs_reload(&self) -> bool {
        self.reload || self.interrupted.load(Ordering::Relaxed)
    }

    /// Refuse reads after a failed or interrupted save until the app reloads from the store.
    fn require_loaded(&self) -> Result<(), AppError> {
        if self.save_needs_reload {
            return Err(Refusal::NotNow(
                "call receive to reload local state after a failed or interrupted save".into(),
            )
            .into());
        }
        Ok(())
    }

    /// [`App::ready_local`] where the state in memory, or a protocol's position in it, isn't
    /// what the store holds: a reload can fail after the state, before the positions.
    async fn reload_if_needed(&mut self) -> Result<(), AppError> {
        if self.needs_reload() || !self.told_loaded {
            Box::pin(self.ready_local()).await?;
        }
        Ok(())
    }

    /// Reload after a failed or interrupted step before using local state.
    async fn ready_local(&mut self) -> Result<(), AppError> {
        // Each call takes a service time of its own before it judges a kept batch's age.
        self.time_fresh_at = None;
        if self.needs_reload() {
            self.told_loaded = false;
            // Keep verified time and a pending alarm before replacing memory with the
            // stored state. A failed retry leaves both held and stops this call.
            self.keep_observations().await?;
            self.state = Self::read_state(&self.reader()).await?;
            self.own_lists = None;
            self.validate_waiting_state()?;
            self.check_saved_records()?;
            let mut client = self.own_read_client()?;
            client.keep_reads_giving_way(&self.client);
            self.client = client;
            display::restore(&self.client, &self.state)?;
            self.service_time_dirty = false;
            // The reload is done only once the kept duty events it may owe the host are
            // queued: a replay that fails is made again by the next call.
            self.queue_unreported_duties().await?;
            self.reload = false;
            self.interrupted.store(false, Ordering::Relaxed);
            self.save_needs_reload = false;
        }
        self.keep_read_decisions().await?;
        self.client
            .hold_own_writes(self.recovery_required().map(|n| n.generation));
        if !self.told_loaded {
            self.load_told().await?;
        }
        Ok(())
    }

    /// Raise the rollback alarm for the protocol `protocol` on its evidence
    /// ([`Alarm::ProtocolRollback`], Dispatch spec 10.1): for a protocol that finds, in what
    /// the service signed for its own data, that the service went back on it or contradicts
    /// itself, such as a shared record write that breaks a rule only the service's state
    /// could break. The app keeps the alarm and stops, as for one it found itself: every
    /// later call is refused, for every protocol of the app, not only the one that raised
    /// it, until the user resolves it, by moving to another provider or declaring a provider
    /// loss. It ends as any other does ([`Alarm`]), told to every protocol
    /// ([`AppEvent::AlarmEnded`]). So a protocol raises it only on evidence signed by the
    /// service followed now, at its generation, never on a doubt of its own: what an earlier
    /// generation's service signed is resolved.
    ///
    /// `reason` names the rule broken, without content: it is kept and shown, cut to
    /// [`MAX_REGRESSION_REASON_BYTES`], 256 bytes, at a character boundary. Returns the
    /// alarm the app holds: this one, kept and told ([`AppEvent::Alarm`], naming
    /// `protocol`) in the commit that raises it, or the alarm it held already, which stays
    /// as it was. A protocol that finds the evidence in a receive step answers it so the
    /// read doesn't pass the entry, and the host raises it after the read returns.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for a protocol not registered, [`Refusal::Left`] for an app that
    /// left, or a store error. After a failed commit, raise the alarm again. The app reloads
    /// its state and returns an alarm the store already kept.
    pub async fn raise_rollback(
        &mut self,
        protocol: &str,
        reason: impl Into<String>,
    ) -> Result<Alarm, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.check_registered(protocol)?;
            if self.state.leave.is_some() {
                return Err(Refusal::Left.into());
            }
            if let Some(held) = &self.state.alarm {
                return Ok(held.clone());
            }
            let alarm = Alarm::ProtocolRollback {
                protocol: protocol.to_owned(),
                reason: records::cut_reason(reason.into()),
            };
            self.peer_requests.forget_page();
            let mut tx = self.tx()?;
            tx.put(key::ALARM, &alarm)?;
            self.commit(tx).await?;
            self.state.alarm = Some(alarm.clone());
            self.events.push(AppEvent::Alarm(alarm.clone()));
            Ok(alarm)
        })
        .await
    }

    /// Raise an alarm: keep it, stop, and return it as the error. The first one is kept.
    pub(crate) async fn raise(&mut self, alarm: Alarm) -> AppError {
        self.peer_requests.forget_page();
        if self.state.alarm.is_none() {
            self.state.alarm = Some(alarm.clone());
            self.alarm_dirty = true;
            self.events.push(AppEvent::Alarm(alarm.clone()));
            if let Ok(tx) = self.tx() {
                // Keep the pending evidence after any failure, including an unknown
                // outcome; a later commit retries it before any reload can discard it.
                let _ = self.commit(tx).await;
            }
        }
        AppError::Alarm(alarm)
    }

    /// Take a call's result: note the service time of a checked answer, raise an alarm for
    /// a time that went back, and a rollback for an answer that contradicts itself (Dispatch
    /// spec 10.1).
    pub(crate) async fn take<T>(&mut self, result: Result<T, ClientError>) -> Result<T, AppError> {
        if Box::pin(self.observe_own_answer()).await?.is_some() {
            return Err(Self::later_generation_answer());
        }
        self.take_answer(result, true).await
    }

    fn later_generation_answer() -> AppError {
        Refusal::NotNow("the service answered for a later generation".into()).into()
    }

    /// [`App::take`] for an answer that binds no request of the app's, the public read's
    /// (Dispatch wire 7.1 "Identical requests"): it may be an earlier answer sent again, so it
    /// shows nothing about the account now, and starts no erasure wait over.
    pub(crate) async fn take_unbound<T>(
        &mut self,
        result: Result<T, ClientError>,
    ) -> Result<T, AppError> {
        self.take_answer(result, false).await
    }

    async fn take_answer<T>(
        &mut self,
        result: Result<T, ClientError>,
        bound: bool,
    ) -> Result<T, AppError> {
        if let Some(alarm) = self.note_service_time() {
            return Err(self.raise(alarm).await);
        }
        // An answer verified with the pinned key, an error answer included, to a request the
        // app signed: the account is there, and the erasure wait starts over (Dispatch spec
        // 12.7).
        if bound
            && matches!(
                result,
                Ok(_) | Err(ClientError::Dispatch { .. } | ClientError::UnknownCode { .. })
            )
        {
            self.clear_erasing().await?;
        }
        if result.is_err() {
            self.keep_observations().await?;
        }
        match result {
            Ok(value) => Ok(value),
            Err(ClientError::Chain(error)) => Err(self
                .raise(Alarm::Rollback {
                    reason: error.to_string(),
                })
                .await),
            Err(error) => Err(error.into()),
        }
    }

    /// Keep comparison and alarm evidence even when no other state needs a commit.
    async fn keep_observations(&mut self) -> Result<(), AppError> {
        if self.service_time_dirty || self.alarm_dirty {
            let tx = self.tx()?;
            self.commit(tx).await?;
        }
        Ok(())
    }

    /// Keep every comparable answer, independently of the latest stamped clock sample
    /// (Dispatch spec 10.1). The first backward answer of an internal retry also counts.
    fn note_service_time(&mut self) -> Option<Alarm> {
        let compared = self.client.compared_times()?;
        let key = self.state.meta.service_key;
        let held = self.state.service_time.filter(|held| held.key == key);
        let backwards = held
            .filter(|held| compared.first < held.highest_ms)
            .map(|held| (held.highest_ms, compared.first))
            .or(compared.backwards);
        let alarm =
            backwards.map(|(highest, signed)| Alarm::ServiceTimeBackwards { highest, signed });
        let highest_ms = held.map_or(compared.highest, |held| {
            held.highest_ms.max(compared.highest)
        });
        // A headless refusal supplies a lower bound, never a clock-offset sample: on an
        // idle account its last committed time may be days old (Dispatch wire 7.1).
        let stamped = self
            .client
            .latest_compared_time()
            .and(self.client.latest_server_time());
        let offset_ms = match stamped {
            Some(time) => {
                let local = self.clock.sample();
                let now = local.at_ms;
                self.time_fresh_at = Some(ServiceTimeSample {
                    key,
                    local,
                    service_ms: time,
                });
                Some(
                    i64::try_from(time)
                        .unwrap_or(i64::MAX)
                        .saturating_sub(i64::try_from(now).unwrap_or(i64::MAX)),
                )
            }
            None => held.and_then(|held| held.offset_ms),
        };
        let record = ServiceTime {
            key,
            highest_ms,
            offset_ms,
        };
        if self.state.service_time != Some(record) {
            self.state.service_time = Some(record);
            self.service_time_dirty = true;
        }
        // The same bound governs automatic attempts and their warning. A headless answer
        // can prove the service ahead without measuring an offset (Dispatch spec 10.1).
        self.warn_clock_skew();
        alarm
    }

    fn warn_clock_skew(&mut self) {
        if let Some(skew_ms) = self.clock_skew_ms()
            && skew_ms > CLOCK_TOLERANCE_MS
        {
            let event = AppEvent::ClockSkew { skew_ms };
            if !self.events.contains(&event) {
                self.events.push(event);
            }
        }
    }

    /// `POST /ops` with a batch whose body the caller committed: the answer's head goes to
    /// the chain view, and a signed answer that contradicts itself is a rollback. Nothing
    /// but a provider loss's registration, or a key change's re-registration after it, goes
    /// before the loss's upload (Dispatch spec 12.6 step 3). A kept batch signed for an earlier generation has its proofs checked with
    /// that generation's key (Dispatch wire 6.4 step 6).
    pub(crate) async fn submit(&mut self, batch: &Batch) -> Result<Submitted, AppError> {
        let bounded = self.bound_service_cursor(batch, None)?;
        self.check_own_key().await?;
        self.submit_body(bounded.as_ref().unwrap_or(batch), None)
            .await
    }

    /// Submit these exact bytes, including the selected service cursor. The caller looked at
    /// the app's own entry first ([`App::check_own_key`]), before it noted anything as sent.
    async fn submit_body(
        &mut self,
        batch: &Batch,
        first: Option<&crate::transport::FirstSend>,
    ) -> Result<Submitted, AppError> {
        self.refuse_before_upload_of(Some(batch)).await?;
        if batch
            .ops()
            .iter()
            .any(|op| matches!(op.body().kind, OpKind::AppPut { .. }))
        {
            self.record_send_gate()?;
        }
        self.note_cursor_sent(batch).await?;
        let generation = batch_generation(batch);
        let earlier_key = match generation.filter(|g| *g < self.state.meta.generation) {
            Some(earlier) => self.service_key_of(earlier).await?,
            None => None,
        };
        let result = match earlier_key.or_else(|| self.client.pinned_key()) {
            Some(key) => self.client.submit_before(batch, &key, first).await,
            None => Err(ClientError::Unpinned.into()),
        };
        let (result, error_head) = match result {
            Ok(submitted) => (Ok(submitted), None),
            Err(failure) => (Err(failure.error), failure.head),
        };
        let result = self.take(result).await;
        if let Err(AppError::Dispatch(ClientError::Dispatch {
            status: 409,
            code: pubky_dispatch_core::http::ErrorCode::Conflict,
            current,
            ..
        })) = &result
        {
            Box::pin(self.note_record_conflict(batch, current, error_head.as_deref())).await?;
        }
        let submitted = result?;
        if let Err(alarm) = self.note_answer_head(submitted.head, &submitted.proofs) {
            return Err(self.raise(alarm).await);
        }
        if let Some(position) = batch.cursor()
            && position.generation == self.state.cursor.generation
        {
            self.state.cursor.at_service = self.state.cursor.at_service.max(position.seq);
            if self.state.cursor.at_service >= self.state.cursor.seq {
                self.state.cursor.deferred_since_ms = None;
            }
            if let Some(chain) = self.state.chain.as_mut()
                && chain.restore == Some(RestorePending::Cursor)
            {
                chain.restore = Some(RestorePending::Read);
            }
        }
        Ok(submitted)
    }

    /// The head and proof stubs of a write answer: checked against the chain, and held as
    /// evidence until the feed reaches them (Dispatch wire 7.4.4).
    fn note_answer_head(
        &mut self,
        head: pubky_dispatch_core::chain::SignedHead,
        proofs: &[TransitionProof],
    ) -> Result<(), Alarm> {
        let time = self.client.last_server_time();
        let Some(chain) = self.state.chain.as_mut() else {
            return Ok(());
        };
        chain
            .observe_answer(head, proofs, time)
            .map_err(|error| match error {
                AppError::Alarm(alarm) => alarm,
                other => Alarm::Rollback {
                    reason: other.to_string(),
                },
            })
    }

    /// The batch's operations, signed for the generation the app follows, with the
    /// deferred cursor move when there is room for it (Dispatch spec 8.2) and no key bundle
    /// part to read before it ([`App::key_parts_owed`]).
    pub(crate) fn sign_ops(
        &self,
        ops: Vec<(Vec<Condition>, OpKind)>,
        cursor_to: Option<u64>,
    ) -> Result<Batch, AppError> {
        let cursor = cursor_to
            .filter(|seq| *seq > self.state.cursor.at_service && !self.key_parts_owed())
            .map(|seq| seq.min(self.put_back_limit(None)))
            .map(|seq| Position {
                generation: self.state.cursor.generation,
                seq,
            });
        Ok(self
            .client
            .sign_batch(self.state.meta.generation, ops, cursor)?)
    }

    /// The certificate changed: requests present the new one from now on.
    pub(crate) fn rebuild_client(&mut self) -> Result<(), AppError> {
        // A time an answer of the client before brought may be of another service: the
        // next stamp or window reads one from this client's service.
        self.time_fresh_at = None;
        let client = self.own_read_client()?;
        self.install_client(client);
        Ok(())
    }

    fn install_client(&mut self, mut client: DispatchClient) {
        client.keep_reads_giving_way(&self.client);
        self.client = client;
        self.client
            .hold_own_writes(self.recovery_required().map(|n| n.generation));
    }
}

/// The generation a batch's signed operations name; `None` for a cursor-only batch.
pub(crate) fn batch_generation(batch: &Batch) -> Option<u64> {
    batch.ops().first().map(|op| op.body().generation)
}

/// The local ID the first entry stored locally takes.
const FIRST_STORED_ID: u64 = 1;

/// The local ID the next entry stored locally takes: the one kept, and in any case past
/// every one taken, so none is used twice.
fn next_stored_id(kept: Option<u64>, parked: &BTreeMap<u64, ParkedEntry>) -> u64 {
    let past = parked
        .keys()
        .next_back()
        .map_or(FIRST_STORED_ID, |id| id.saturating_add(1));
    kept.unwrap_or(FIRST_STORED_ID).max(past)
}
