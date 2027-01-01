//! The scripted Dispatch: one account, its chain, feed and directory, answering with answers
//! signed by the account's service key, built from the core's types. Batches go through the
//! core's rules (`batch`); `FAKES.md` lists what it leaves out.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use ed25519_dalek::SigningKey;
use pubky_dispatch_core::chain::{
    ChainEnvelope, ChainTip, ItemType, ProofBody, ProofState, ServiceTransition, SignedHead, Stub,
    TransitionProof, ZERO_HASH, item_hash,
};
use pubky_dispatch_core::enc::{app_id_decode, b64, pubky_id, unb64_array, zbase32_encode};
use pubky_dispatch_core::envelope::Recipient;
use pubky_dispatch_core::http::{ErrorCode, ResponseParts, frozen_refuses, header, sign_response};
use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
use pubky_dispatch_core::message::{Message, MessagePlaintext, Sender};
use pubky_dispatch_core::ops::{
    BATCH_PROOFS_MS, BatchRecord, BatchRef, Condition, KeyBundlePut, OpKind, OpsRequest, Position,
    SignedOp, random_batch_id, sign_batch,
};
use pubky_dispatch_core::records::{AccountActivation, AppCert, Freeze, IdentityDoc};
use pubky_dispatch_core::recovery::{UploadBody, UploadChanges, UploadContext, check_upload};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;
use pubky_dispatch_core::signing::Signs;
use pubky_dispatch_core::time::rfc3339;
use serde_json::{Map, Value, json};

use super::ScriptError;
use crate::client::SentRequest;
use crate::clock::{Clock, TestClock};
use crate::error::TransportError;
use crate::transport::{BoxFuture, Header, MockTransport, Request, Response, Transport};

mod account;
mod batch;
mod erasure;
mod inbox;
mod marks;
pub use erasure::ErasureOutcome;
mod retention;
mod shared;
mod signer;

pub use shared::HeldRecord;

/// The time a scripted `missed` item writes as text that doesn't parse.
const UNPARSABLE_TIME: u64 = u64::MAX;

/// The origin the scripted Dispatch of an account is reached at, unless a test routes
/// another one to it.
pub const DISPATCH_ORIGIN: &str = "https://dispatch.example";

/// A status and a JSON body.
pub(crate) type Answer = (u16, Value);

/// One item of the account's sequence.
#[derive(Clone, Debug)]
pub(crate) enum Item {
    Entry {
        seq: u64,
        sender: [u8; 32],
        cert: SignedDoc,
        accepted_at: u64,
        envelope: Vec<u8>,
        targets: Vec<[u8; 16]>,
        /// The hash of the invite code this delivery redeemed (Dispatch wire 7.5).
        invite_code_hash: Option<[u8; 32]>,
    },
    Chain {
        seq: u64,
        stub: Stub,
        item_type: ItemType,
        item: SignedDoc,
        proof: Option<SignedDoc>,
        /// Who may read it in full; every other app gets its stub (Dispatch wire 7.5).
        readers: Readers,
    },
    Unreadable {
        seq: u64,
        /// The ID of the entry it stands for; one of its own for an item a test scripted.
        entry_id: String,
        sender: [u8; 32],
        accepted_at: u64,
        /// A test scripted it ([`ScriptedDispatch::push_unreadable`]): it is kept whatever
        /// the cursors.
        scripted: bool,
    },
    Missed {
        seq: u64,
        /// The lagging app it is for, which alone is shown it; `None` for an item a test
        /// scripted ([`ScriptedDispatch::push_missed`]), shown to every app and kept
        /// whatever the cursors.
        app: Option<[u8; 16]>,
        entries: u64,
        from: u64,
        until: u64,
    },
}

impl Item {
    fn seq(&self) -> u64 {
        match self {
            Item::Entry { seq, .. }
            | Item::Chain { seq, .. }
            | Item::Unreadable { seq, .. }
            | Item::Missed { seq, .. } => *seq,
        }
    }

    fn batch(&self) -> Option<[u8; 16]> {
        match self {
            Item::Chain { stub, .. } => stub.open().ok()?.batch.map(|b| b.id),
            _ => None,
        }
    }
}

/// A push registration the Dispatch holds for an app (Dispatch wire 8.1).
#[derive(Clone, Debug)]
pub(crate) struct PushReg {
    pub(crate) relay_url: String,
    pub(crate) key: SigningKey,
    pub(crate) handles: Vec<String>,
}

/// What the Dispatch holds for one app of the account.
#[derive(Clone, Debug, Default)]
pub struct DispatchApp {
    /// The app record it registered (signed).
    pub record: Option<SignedDoc>,
    /// When the Dispatch took that record (`record_at`, Dispatch wire 7.4.12).
    pub record_at: Option<u64>,
    /// The certificate of that record, verified.
    pub cert: Option<AppCert>,
    /// The renewed certificate a `cert.put` stored, verified.
    pub renewed: Option<AppCert>,
    /// The current receive key record (signed).
    pub receive_key: Option<SignedDoc>,
    /// What `GET /directory` shows in place of that record, for a test of an entry that
    /// doesn't verify.
    pub shown_key: Option<SignedDoc>,
    /// The same in place of the app's record.
    pub shown_record: Option<SignedDoc>,
    /// The current receive key's number `n`.
    pub receive_n: Option<u64>,
    /// The highest receive-key `n` retired by a scope-removing reduction (Dispatch wire 3.8,
    /// 7.6).
    pub receive_key_cutoff_n: Option<u64>,
    /// The cursor's `seq`.
    pub cursor: u64,
    /// Whether the app is marked lagging: its unread entries passed its share of the inbox
    /// quota, and entries no longer wait for it (Dispatch wire 7.4.4).
    pub lagging: bool,
    /// Whether the app left or was revoked.
    pub departed: bool,
    /// When the signer revoked it (`revoked_at`, Dispatch wire 7.4.12).
    pub revoked_at: Option<u64>,
    /// When it left (`departed_at`), and the newest document's data epoch then, which its
    /// rotation goes above (`awaiting_rotation`, Dispatch wire 7.4.12).
    pub departed_at: Option<(u64, u64)>,
    /// When the app asked for its full key bundle, until a bundle part answers it.
    pub full_requested: Option<u64>,
    /// The `seq` of the part that completed its last full-bundle request: the request stays
    /// in force for dropping parts until its cursor has passed it (Dispatch wire 6.2).
    pub full_completed: Option<u64>,
    /// When the Dispatch last took a request of the app's (`last_seen`, Dispatch wire 7.4.12).
    pub last_seen: Option<u64>,
    /// Whether a delivered `identity.json` listed the departed app in `removed` at a higher
    /// data epoch than at its departure: its rotation is done for good (`awaiting_rotation`,
    /// Dispatch wire 7.4.12).
    pub rotated: bool,
    /// Whether the Dispatch purged what it held of the removed app, down to its App ID, its
    /// revocation or departure time and its kids (Dispatch wire 9.1).
    pub purged: bool,
}

/// The byte budget of a feed page's items and of a list page's views: 8 MiB (Dispatch wire
/// 9.2 `max_page_bytes`).
pub const MAX_PAGE_BYTES: usize = 8 * 1024 * 1024;

/// How the scripted Dispatch keeps its chain, by the service's rule (Dispatch wire 7.4.4, 9.1,
/// 9.2): it signs a checkpoint once `checkpoint_behind` chain items may go, and drops the
/// stubs behind it that every current app's cursor has passed or that are `cursor_hold_ms`
/// old, oldest first, never inside a batch, at most `per_request` of them at one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retention {
    /// Chain items that may go before a checkpoint is signed (`checkpoint_behind`).
    pub checkpoint_behind: u64,
    /// How long an app's cursor holds a stub back (`cursor_hold_ms`).
    pub cursor_hold_ms: u64,
    /// Sign each checkpoint at the newest chain item (`checkpoint_at_head`).
    pub at_head: bool,
    /// The most stubs looked at and dropped at one request (`retention_per_request`).
    pub per_request: usize,
}

impl Default for Retention {
    /// The service's defaults: 1,000 items, 30 days, at the newest item that may go, 1,000 a
    /// request.
    fn default() -> Self {
        Self {
            checkpoint_behind: 1_000,
            cursor_hold_ms: 30 * 24 * 60 * 60 * 1000,
            at_head: false,
            per_request: 1_000,
        }
    }
}

/// A fault the Dispatch applies to the next request whose path contains `path`.
#[derive(Clone, Debug)]
pub enum Fault {
    /// Answer this error without applying anything.
    Error {
        /// A part of the request's path and query.
        path: String,
        /// The error code answered.
        code: ErrorCode,
        /// The answer's `current`.
        current: Value,
    },
    /// Answer an error whose code Dispatch wire 7.6 doesn't list, as a later service may,
    /// without applying anything.
    UnknownCode {
        /// A part of the request's path and query.
        path: String,
        /// The status answered.
        status: u16,
        /// The code answered.
        code: String,
        /// The answer's `retry_after`, in seconds.
        retry_after: Option<u64>,
    },
    /// Apply the request, then lose the answer: the caller sees a timeout.
    LoseAnswer {
        /// A part of the request's path and query.
        path: String,
    },
    /// Take the request, apply nothing and never answer, once `after` matching requests
    /// went through: the caller sees a timeout, and can't tell that the request wasn't
    /// applied.
    Unanswered {
        /// A part of the request's path and query.
        path: String,
        /// How many matching requests go through first.
        after: usize,
    },
    /// [`Fault::LoseAnswer`], once `after` matching requests went through.
    LoseAnswerAfter {
        /// A part of the request's path and query.
        path: String,
        /// How many matching requests go through first.
        after: usize,
    },
    /// Fail to connect, applying nothing, once `after` matching requests went through; the
    /// request's body is kept.
    Unreachable {
        /// A part of the request's path and query.
        path: String,
        /// How many matching requests go through first.
        after: usize,
    },
    /// Apply an own app's or the signer's request, then sign an answer that leaves out the
    /// top-level `member`, as a faulty service would.
    LeaveOut {
        /// A part of the request's path and query.
        path: String,
        /// The member left out.
        member: String,
    },
    /// [`Fault::LeaveOut`], with the top-level `member` replaced by `value` instead, such as
    /// `GET /apps`' `identity` by a copy that doesn't verify.
    Replace {
        /// A part of the request's path and query.
        path: String,
        /// The member replaced.
        member: String,
        /// What the answer carries instead.
        value: Value,
    },
    /// Apply an own app's or the signer's request, then sign the answer with the key
    /// `secret` makes instead of the account's, with no head, as a hostile or faulty
    /// service would. An enrollment, a staged account's refusal, the answers of Dispatch wire
    /// 7.3 step 2 and a `401 stale_timestamp` are answered as without it, and use it up.
    SignWith {
        /// A part of the request's path and query.
        path: String,
        /// The secret of the key that signs the answer.
        secret: [u8; 32],
    },
    /// [`Fault::Error`], the answer signed with the key `secret` makes instead of the
    /// account's, with no head.
    ErrorSignedWith {
        /// A part of the request's path and query.
        path: String,
        /// The error code answered.
        code: ErrorCode,
        /// The secret of the key that signs the answer.
        secret: [u8; 32],
    },
    /// The answer `code`, given before the Dispatch read the body: signed with the account's
    /// key over the empty body field, with no head, as a service whose one key signs every
    /// answer gives a `413 too_large`, a `429 rate_limited` or a `404 not_found` (Dispatch wire
    /// 7.1).
    BeforeTheBody {
        /// A part of the request's path and query.
        path: String,
        /// The error code answered.
        code: ErrorCode,
    },
    /// Apply an own app's request, then sign its answer with the chain's head at `at`, its
    /// newest tip at or before that `seq`, as an answer overtaken on its way would carry
    /// it, or with another chain hash there when `forked`, as a forked chain's; or, with
    /// `at` `None`, with no head, as a faulty service would.
    Head {
        /// A part of the request's path and query.
        path: String,
        /// The `seq` the head is at; `None` for no head.
        at: Option<u64>,
        /// Whether the head's chain hash is another than the chain's at its `seq`.
        forked: bool,
    },
}

pub(crate) struct Inner {
    pub(crate) identity: IdentityKey,
    pub(crate) service: SigningKey,
    pub(crate) clock: Arc<TestClock>,
    pub(crate) tip: ChainTip,
    pub(crate) seq: u64,
    /// The account's count of changed state, as the service's (Dispatch wire 7.3, "The
    /// state"): one more at each `seq` given out and at each other state change modelled
    /// here (FAKES.md).
    pub(crate) state_version: u64,
    /// The tag of the count's last move, 0 for the zero tag: a number no other move here
    /// took, as the service's random one (Dispatch wire 7.3, "The state").
    pub(crate) state_tag: u64,
    /// The tags given out, which no restore takes back.
    pub(crate) tags_made: u64,
    /// Tags retained at and after the count covered by the mark.
    pub(crate) state_history: BTreeMap<u64, (u64, Option<[u8; 32]>)>,
    creation_origin: Option<[u8; 32]>,
    /// The count and its tag as each `seq` was given out, for a restore to that `seq`.
    pub(crate) versions: Vec<(u64, u64, u64)>,
    pub(crate) items: Vec<Item>,
    pub(crate) tips: Vec<ChainTip>,
    pub(crate) doc: Option<IdentityDoc>,
    pub(crate) apps: BTreeMap<[u8; 16], DispatchApp>,
    /// The key bundle parts stored for each app, with the `seq` of each.
    pub(crate) bundles: BTreeMap<[u8; 16], Vec<(KeyBundlePut, u64)>>,
    /// Every kid an app of the account registered (Dispatch spec 3.6), with the app it
    /// belongs to.
    pub(crate) kids: BTreeMap<[u8; 8], ([u8; 16], u64)>,
    /// The batch records by batch ID (Dispatch wire 6.4 step 5).
    pub(crate) batches: HashMap<[u8; 16], BatchRecord>,
    pub(crate) checkpoint: Option<SignedHead>,
    /// Stubs at or below this `seq` are gone (dropped behind a checkpoint).
    pub(crate) dropped_through: u64,
    /// How the chain is kept, as the service keeps it; `None` keeps every stub, with only
    /// the checkpoints a test scripts (Dispatch wire 7.4.4, 9.1).
    pub(crate) retention: Option<Retention>,
    pub(crate) faults: VecDeque<Fault>,
    /// The next batch skips the operations' shape check, as a faulty Dispatch would.
    pub(crate) skip_shape_once: bool,
    /// It shows its directory to an app that isn't current too, against Dispatch wire 7.2: the
    /// app then meets the document that removes it there.
    pub(crate) directory_to_removed: bool,
    /// It serves its feed to an app that isn't current too: the page then carries the removal.
    pub(crate) feed_to_removed: bool,
    next_erasure_outcome: Option<ErasureOutcome>,
    /// Every operation applied, in order, for counting effects.
    pub(crate) applied: Vec<SignedOp>,
    /// How many record writes the batches sent here held, applied or not.
    record_writes_sent: usize,
    /// The signed freeze while the account is frozen (Dispatch spec 12.5).
    pub(crate) frozen: Option<SignedDoc>,
    /// A staged account: everything but uploads answers `503 staged`.
    pub(crate) staged: bool,
    /// Whether a retained safety baseline requires an authorized recovery start.
    pub(crate) activation: AccountActivation,
    /// The generation a recovery started from, at a recovering account.
    pub(crate) recovery_from: Option<u64>,
    /// The generation an imported sequence continues from, after a cooperative move.
    pub(crate) continued_from: Option<u64>,
    /// The first generation of the sequence a move or key change in place continued, as the
    /// service's `accounts.sequence_from`: a cursor may name any generation from it to the
    /// current one (Dispatch wire 6.2).
    pub(crate) sequence_from: Option<u64>,
    /// A staged account holding a cooperative move's import, not a key change in place: it
    /// refuses an erasure while the move can be aborted (Dispatch wire 7.3, 7.4.16).
    pub(crate) holds_import: bool,
    /// When the recovery was declared: its recovery record's time (Dispatch spec 12.6 step 1).
    pub(crate) recovery_declared_at: Option<u64>,
    /// The service keys of the earlier generations whose proofs an import carried, by
    /// generation (Dispatch wire 3.3 "Service keys"); a proof of another generation is this
    /// Dispatch's own.
    pub(crate) proof_keys: BTreeMap<u64, [u8; 32]>,
    /// An app's first receive key record may carry any `n` (after a provider loss).
    pub(crate) any_first_n: bool,
    /// The recovery uploads taken: the body, and whether it came with `Dispatch-Cert`.
    pub(crate) uploads: Vec<(Value, bool)>,
    /// The push registrations by app.
    pub(crate) push: BTreeMap<[u8; 16], PushReg>,
    /// Push keys minted, for fresh seeds.
    pub(crate) minted: u64,
    /// The answer to `GET /allow`, when scripted.
    pub(crate) allow: Option<Value>,
    /// Shared records, claims, invite codes and connect requests.
    pub(crate) shared: shared::Shared,
    /// Feed reads answered so far.
    pub(crate) feed_reads: u64,
    /// Keep the entries every reader they wait for has passed
    /// ([`ScriptedDispatch::keep_passed_entries`]).
    keep_passed: bool,
    /// The feed reads the Dispatch holds and hasn't woken since they last looked (Dispatch wire
    /// 7.4.4 `wait`), each with its waker: woken when the account's sequence grows, at the
    /// next request, at an erasure, and when a test says the clock moved.
    held: Vec<(u64, Waker)>,
    /// The number given to the last held read.
    held_ids: u64,
    /// The request being answered is a held read, seen when it arrived: it isn't seen again
    /// (Dispatch wire 7.4.12 `last_seen`).
    seen_at_arrival: bool,
    /// Feed reads answered before every later one is `503 unavailable`: a bound for tests
    /// of reads that must end.
    pub(crate) feed_limit: Option<u64>,
    /// The byte budget of a feed page's items and a list page's views, [`MAX_PAGE_BYTES`]
    /// unless a test lowers it (Dispatch wire 7.4.4, 7.4.9).
    pub(crate) max_page_bytes: usize,
    /// The most items or batches a feed page scans, shown to the reader or not, unless
    /// `None`: a lower bound gives pages of items the reader isn't shown, with `more`
    /// (Dispatch wire 7.4.4).
    pub(crate) max_page_scan: Option<usize>,
    /// The positions a feed page covers at most, 1,000 as at the service, dropped ones
    /// included (Dispatch wire 7.4.4).
    pub(crate) positions_per_page: u64,
    /// The bodies of the requests an `Unreachable` fault failed.
    pub(crate) unreached: Vec<Vec<u8>>,
    /// The peer copies of other identities' `identity.json` (Dispatch wire 7.4.5).
    pub(crate) peers: HashMap<[u8; 32], IdentityDoc>,
    /// The answers to appends, by sender and envelope, for retries by content.
    pub(crate) appended: HashMap<([u8; 32], Vec<u8>), Value>,
    /// The `apps_version`: it moves when an app becomes reachable or stops being so.
    pub(crate) apps_version: u64,
    /// The `apps_version` at which each reachable app became reachable.
    pub(crate) reachable_since: BTreeMap<[u8; 16], u64>,
    /// Every sender is admitted, whatever the lists say.
    pub(crate) open_admission: bool,
    /// Admission is staged after a provider loss (Dispatch spec 12.6 step 2): a sender it can't
    /// otherwise admit gets `503 staged`.
    pub(crate) admission_staged: bool,
    /// `POST /recovery/upload` calls per app per hour after a provider loss, and the most
    /// kept peers and deny entries an upload adds up to (Dispatch wire 9.2): the wire's defaults
    /// unless a test sets them.
    pub(crate) uploads_per_app_per_hour: u32,
    /// The per-kind limits and the storage quota of a batch's operations (Dispatch wire 9.3).
    pub(crate) ops_limits: pubky_dispatch_core::ops::Limits,
    /// The uploads each app made in the hour of the Dispatch's clock: the hour and the count.
    upload_counts: BTreeMap<[u8; 16], (u64, u32)>,
    /// The `directory_version`: it moves whenever the directory changes.
    pub(crate) directory_version: u64,
    /// The origin the Dispatch serves at, which an enrollment names (Dispatch wire 3.7).
    pub(crate) origin: String,
    /// The account's enrollment: its limits, and the answer to each enrollment taken, by
    /// enrollment hash. `None` for an account that doesn't exist until it is enrolled.
    pub(crate) enrolled: Option<signer::Enrolled>,
    /// The enrollment held aside while a test serves this account as missing.
    withheld_enrollment: Option<signer::Enrolled>,
    /// The App IDs the enrollment that made the account named, kept for good (Dispatch wire
    /// 3.7).
    pub(crate) kept_app_ids: Vec<[u8; 16]>,
    /// The service time of the enrollment that named `kept_app_ids`, their `revoked_at` in
    /// `GET /apps` (Dispatch wire 7.4.12).
    pub(crate) kept_at: u64,
    /// What `GET /apps` shows as an app's `listed_cert` in place of the certificate held
    /// ([`ScriptedDispatch::show_listed_cert`]).
    pub(crate) shown_listed_certs: BTreeMap<[u8; 16], Value>,
    /// The transition proof of the newest `identity.json` delivery, which a retry gets again
    /// (Dispatch wire 7.4.2).
    pub(crate) delivery_proof: Option<SignedDoc>,
    /// The limits an enrollment announces.
    pub(crate) enroll_limits: pubky_dispatch_core::records::Limits,
    /// The data epoch of the first delivered `identity.json` that listed each app.
    pub(crate) listed_at_epoch: BTreeMap<[u8; 16], u64>,
    /// The identity's service time, the last the Dispatch stamped: a request refused before
    /// the account's lock, such as a `401 stale_timestamp`, answers with it and doesn't
    /// move it (Dispatch wire 7.1).
    pub(crate) stamped_ms: u64,
    /// The stored signer hand-over (Dispatch wire 7.4.17): its target and the `PUT` body.
    pub(crate) handover: Option<([u8; 16], Value)>,
    /// The App IDs that enrollments answered at a serving account since its generation
    /// began named: they join the App IDs to refuse at the next generation's start (Dispatch
    /// wire 3.7).
    pub(crate) held_app_ids: Vec<[u8; 16]>,
    /// While set, the Dispatch answers every request with the `404` of an identity it doesn't
    /// host signed with another key than its own, keeping the account and its mark: the
    /// `404` an app can't check, an intermediary's or the service's under a key it changed
    /// to (Dispatch wire 7.4.16, spec 12.5), for tests of an erasure the app can't confirm.
    pub(crate) not_hosted_unpinned: bool,
    /// While set, a `429 rate_limited` given before the body was read ([`Fault::BeforeTheBody`])
    /// names no `retry_after`.
    pub(crate) unread_names_no_wait: bool,
    /// The identity's mark, its retirements and its erasure's record, apart from the
    /// account's state (Dispatch wire 7.3, "Accounts and marks").
    pub(crate) marks: marks::MarkStore,
    /// When the account was created.
    pub(crate) created_at_ms: u64,
}

impl Inner {
    fn fresh(
        identity: IdentityKey,
        service: SigningKey,
        clock: Arc<TestClock>,
        tip: ChainTip,
    ) -> Self {
        let stamped_ms = clock.now_ms();
        Self {
            stamped_ms,
            identity,
            service,
            clock,
            tip,
            seq: tip.seq,
            state_version: 0,
            state_tag: 0,
            tags_made: 0,
            state_history: BTreeMap::new(),
            creation_origin: None,
            versions: Vec::new(),
            items: Vec::new(),
            tips: vec![tip],
            doc: None,
            apps: BTreeMap::new(),
            bundles: BTreeMap::new(),
            kids: BTreeMap::new(),
            batches: HashMap::new(),
            checkpoint: None,
            dropped_through: 0,
            retention: Some(Retention::default()),
            faults: VecDeque::new(),
            skip_shape_once: false,
            directory_to_removed: false,
            feed_to_removed: false,
            next_erasure_outcome: None,
            applied: Vec::new(),
            record_writes_sent: 0,
            frozen: None,
            staged: false,
            activation: AccountActivation::Ordinary,
            recovery_from: None,
            continued_from: None,
            sequence_from: None,
            holds_import: false,
            recovery_declared_at: None,
            proof_keys: BTreeMap::new(),
            any_first_n: false,
            uploads: Vec::new(),
            push: BTreeMap::new(),
            minted: 0,
            allow: None,
            shared: shared::Shared::default(),
            feed_reads: 0,
            keep_passed: false,
            held: Vec::new(),
            held_ids: 0,
            seen_at_arrival: false,
            feed_limit: None,
            max_page_bytes: MAX_PAGE_BYTES,
            max_page_scan: None,
            positions_per_page: 1_000,
            unreached: Vec::new(),
            peers: HashMap::new(),
            appended: HashMap::new(),
            apps_version: 0,
            reachable_since: BTreeMap::new(),
            open_admission: false,
            admission_staged: false,
            uploads_per_app_per_hour: 60,
            ops_limits: pubky_dispatch_core::ops::Limits::default(),
            upload_counts: BTreeMap::new(),
            directory_version: 0,
            origin: DISPATCH_ORIGIN.to_owned(),
            enrolled: Some(signer::Enrolled::default()),
            withheld_enrollment: None,
            kept_app_ids: Vec::new(),
            kept_at: 0,
            shown_listed_certs: BTreeMap::new(),
            delivery_proof: None,
            enroll_limits: pubky_dispatch_core::records::Limits::default(),
            listed_at_epoch: BTreeMap::new(),
            handover: None,
            held_app_ids: Vec::new(),
            not_hosted_unpinned: false,
            unread_names_no_wait: false,
            marks: marks::MarkStore::default(),
            created_at_ms: stamped_ms,
        }
    }
}

/// The scripted Dispatch of one account.
///
/// It answers the app layer's calls as the Dispatch would (Dispatch wire 7.4), signing every
/// answer, head and transition proof with the account's service key, and lets a test add
/// what other parties do: entries from senders, the signer's operations and documents,
/// freezes, revocations and faults.
pub struct ScriptedDispatch {
    inner: Mutex<Inner>,
}

/// The longest a feed read may ask to be held, in seconds (Dispatch wire 7.4.4).
const MAX_FEED_WAIT_S: u64 = 25;

/// A feed read's `wait`, if it is an integer in its range.
fn feed_wait(text: &str) -> Option<u64> {
    decimal(text).filter(|seconds| *seconds <= MAX_FEED_WAIT_S)
}

/// The scripted Dispatch as a transport: it answers at once, but for a feed read it holds.
struct Holding(Arc<ScriptedDispatch>);

impl Transport for Holding {
    fn sleep(&self, _: u64) -> BoxFuture<'static, ()> {
        Box::pin(std::future::pending())
    }

    fn send_before<'a>(
        &'a self,
        request: Request,
        first: &'a crate::transport::FirstSend,
    ) -> BoxFuture<'a, Result<Response, TransportError>> {
        Box::pin(async move {
            first.check()?;
            self.0.handle(&request)
        })
    }

    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        Box::pin(async move {
            let Some(held) = (match self.0.waiting_read(&request) {
                Ok(held) => held,
                Err(answer) => return Ok(answer),
            }) else {
                // A request answered while reads are held lets the reads it woke answer
                // first, as the service's woken reads go out while the request's own answer
                // is still on its way (Dispatch wire 7.4.4).
                let woke = self.0.held_reads() > 0;
                let answer = self.0.handle(&request);
                if woke {
                    YieldOnce(false).await;
                }
                return answer;
            };
            held.await;
            // Answered as the account stands now: a reader revoked or departed while its
            // read was held is refused, an account erased meanwhile is one the Dispatch
            // doesn't host, and one whose generation changed in place answers at the new
            // generation, as at the service (Dispatch wire 7.4.4, 7.4.16).
            self.0.answer(&request, true)
        })
    }
}

/// Pending once, waking itself, then ready: lets the tasks already woken run first.
struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            return Poll::Ready(());
        }
        self.0 = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// A feed read the Dispatch holds, admitted when it arrived: ready once the feed has
/// something to show its app, its wait has passed, the account is gone, or its generation
/// changed in place. A departure of its app shows it the departure's chain item, so it is ready then
/// too. The Dispatch's lock is held only while it looks, never across the wait.
struct Held<'a> {
    dispatch: &'a ScriptedDispatch,
    /// Its number among the reads the Dispatch held.
    id: u64,
    /// The account's generation when the read arrived.
    generation: u64,
    app: [u8; 16],
    /// The certificate the app was current with when the read arrived.
    cert: AppCert,
    after: u64,
    until_ms: u64,
}

impl Future for Held<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut inner = self.dispatch.lock();
        if inner.now() >= self.until_ms
            || !inner.hosts()
            || inner.tip.generation != self.generation
            || inner.shows_after(self.app, &self.cert, self.after)
        {
            return Poll::Ready(());
        }
        // One waker a read, the newest.
        let (id, waker) = (self.id, cx.waker().clone());
        match inner.held.iter_mut().find(|(held, _)| *held == id) {
            Some(held) => held.1 = waker,
            None => inner.held.push((id, waker)),
        }
        Poll::Pending
    }
}

impl Drop for Held<'_> {
    /// A read that is answered, or that its caller gave up, is held no more.
    fn drop(&mut self) {
        let id = self.id;
        self.dispatch.lock().held.retain(|(held, _)| *held != id);
    }
}

impl std::fmt::Debug for ScriptedDispatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.lock();
        write!(
            f,
            "ScriptedDispatch(generation {}, seq {})",
            inner.tip.generation, inner.seq
        )
    }
}

/// An error answer (Dispatch wire 7.1, 7.6). `current` goes only where there is one: a writer
/// omits an absent member rather than writing `null` (Dispatch wire, Conventions, "Absent and
/// null"), so `Value::Null` stands for none.
pub(crate) fn bad(code: ErrorCode, message: &str, current: Value) -> Answer {
    let mut body = json!({ "code": code.as_str(), "message": message });
    if !current.is_null() {
        body["current"] = current;
    }
    // A `429` says when to try again, as the service's does: the next minute's window
    // (Dispatch wire 7.6).
    if code == ErrorCode::RateLimited {
        body["retry_after"] = json!(SCRIPTED_RETRY_AFTER_S);
    }
    (code.status(), body)
}

/// The body of an error whose code Dispatch wire 7.6 doesn't list.
pub(crate) fn unknown_code(code: &str, retry_after: Option<u64>) -> Value {
    let mut body = json!({ "code": code, "message": "scripted" });
    if let Some(seconds) = retry_after {
        body["retry_after"] = json!(seconds);
    }
    body
}

/// `name=value` pairs joined by `&`, names and values percent-decoded; `None` for a bad
/// escape, bytes that aren't UTF-8, or a name given twice, which the service answers `400`
/// before the endpoint reads its parameters (`crates/pubky-dispatch/src/http/route.rs`,
/// `parse_query`; Dispatch wire 7.1).
pub(crate) fn parse_query(query: &str) -> Option<BTreeMap<String, String>> {
    let decode = |text: &str| {
        let bytes = text.as_bytes();
        let mut decoded = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while let Some(&byte) = bytes.get(index) {
            if byte == b'%' {
                let hex = std::str::from_utf8(bytes.get(index + 1..index + 3)?).ok()?;
                decoded.push(u8::from_str_radix(hex, 16).ok()?);
                index += 3;
            } else {
                decoded.push(byte);
                index += 1;
            }
        }
        String::from_utf8(decoded).ok()
    };
    let mut parsed = BTreeMap::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if parsed.insert(decode(name)?, decode(value)?).is_some() {
            return None;
        }
    }
    Some(parsed)
}

/// A decimal integer as the service reads a query's numbers: digits only, at most 16
/// (`crates/pubky-dispatch/src/service/feed.rs`, `FeedQuery::parse`).
pub(crate) fn decimal(text: &str) -> Option<u64> {
    (!text.is_empty() && text.len() <= 16 && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// The `retry_after` of the scripted Dispatch's `429 rate_limited`, in seconds.
pub(crate) const SCRIPTED_RETRY_AFTER_S: u64 = 60;

/// Who may read a chain item in full (Dispatch wire 7.5, "Who may read a chain item in
/// full"); every other own app gets its stub. Taken when the item is appended; whether the
/// item's document is still the current one is judged when a page is read, from the
/// Dispatch's state then, as the service does: a superseded document shows as a stub to
/// every app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Readers {
    /// Every own app: `identity.json` deliveries, `receive_key.put`, and service
    /// transitions other than `reply.add`.
    Every,
    /// Apps holding this Dispatch permission: `lists.read` for `allow.*`, `deny.*` and the
    /// service's `reply.add`.
    Permission(Permission),
    /// Apps with `lists.read` or `reply.add`: `invite_code.*`.
    ListsOrReplies,
    /// Apps with `claims.read`, while the entry belongs to the claim held at this key and
    /// that claim isn't a tombstone: a compacted or deleted claim's entries show as stubs
    /// to every app (Dispatch wire 6.8 "Tombstones").
    Claim(Vec<u8>),
    /// Apps holding the read scope of the record at this key, while the item is its
    /// current write: a `record.put`.
    Record([u8; 32]),
    /// The target app only, while the part is stored: a `key_bundle.put`.
    Bundle([u8; 16]),
    /// Every own app, while the writing app holds this record: an `app.put`. One without
    /// a writing app shows as a stub.
    AppRecord(Option<[u8; 16]>, SignedDoc),
    /// Every own app, while the target holds this renewed certificate, neither replaced nor
    /// carried by its record: a `cert.put`.
    RenewedCert([u8; 16], SignedDoc),
}

impl Readers {
    /// The readers of an operation of `kind` written by `app_id` (`None` for the signer).
    pub(crate) fn of_op(kind: &OpKind, app_id: Option<&[u8; 16]>) -> Self {
        match kind {
            OpKind::Claim(fields) => Self::Claim(fields.claim_key.clone()),
            OpKind::RecordPut(put) => Self::Record(put.key),
            OpKind::AllowPut { .. }
            | OpKind::AllowDelete { .. }
            | OpKind::DenyPut { .. }
            | OpKind::DenyDelete { .. } => Self::Permission(Permission::ListsRead),
            OpKind::InviteCodePut(_) | OpKind::InviteCodeDelete { .. } => Self::ListsOrReplies,
            OpKind::AppPut { record } => Self::AppRecord(app_id.copied(), record.clone()),
            OpKind::ReceiveKeyPut { .. } => Self::Every,
            OpKind::KeyBundlePut(put) => Self::Bundle(put.target_app_id),
            OpKind::CertPut {
                target_app_id,
                cert,
            } => Self::RenewedCert(*target_app_id, cert.clone()),
        }
    }
}

fn missing(what: &str) -> ScriptError {
    ScriptError::Missing(what.to_owned())
}

fn clone_key(key: &IdentityKey) -> IdentityKey {
    IdentityKey::from_secret(key.secret_bytes())
}

impl ScriptedDispatch {
    /// The Dispatch of `identity`'s account, its service key from `service_secret`, at
    /// generation 1 with an empty sequence.
    pub fn new(
        identity: &IdentityKey,
        service_secret: [u8; 32],
        clock: Arc<TestClock>,
    ) -> Arc<Self> {
        Self::with_generation(identity, service_secret, clock, 1)
    }

    /// A Dispatch whose sequence and chain start at `generation`.
    pub fn with_generation(
        identity: &IdentityKey,
        service_secret: [u8; 32],
        clock: Arc<TestClock>,
        generation: u64,
    ) -> Arc<Self> {
        let tip = ChainTip {
            generation,
            seq: 0,
            chain_hash: ZERO_HASH,
        };
        let mut inner = Inner::fresh(
            clone_key(identity),
            SigningKey::from_bytes(&service_secret),
            clock,
            tip,
        );
        // An account serving at its state, its mark there (Dispatch wire 7.3).
        inner.mark_at_state();
        Arc::new(Self {
            inner: Mutex::new(inner),
        })
    }

    /// A service recovering the account after the loss of `recovery_from`: a new sequence and
    /// chain at `generation`, starting with the recovery record (Dispatch spec 12.6 step 1).
    ///
    /// # Errors
    ///
    /// When the recovery record doesn't sign.
    pub fn recovering(
        identity: &IdentityKey,
        service_secret: [u8; 32],
        clock: Arc<TestClock>,
        generation: u64,
        recovery_from: u64,
    ) -> Result<Arc<Self>, ScriptError> {
        let dispatch = Self::with_generation(identity, service_secret, clock, generation);
        {
            let mut inner = dispatch.lock();
            inner.recovery_from = Some(recovery_from);
            inner.any_first_n = true;
            let at = inner.now();
            inner.recovery_declared_at = Some(at);
            inner.service_transition(ServiceTransition::Recovery { recovery_from, at })?;
        }
        Ok(dispatch)
    }

    /// The next service of a cooperative move, staged, with this account imported: the same
    /// sequence, chain, apps, cursors and shared state, under its own service key (Dispatch
    /// spec 12.5 step 3), at the origin the freeze names, or this Dispatch's own when it isn't
    /// frozen. It serves once it is delivered an `identity.json` naming that origin and its
    /// key.
    pub fn import_into(&self, service_secret: [u8; 32]) -> Arc<Self> {
        self.continue_into(service_secret, false, None)
    }

    /// [`ScriptedDispatch::import_into`] at `origin`, whatever the freeze names: for a move
    /// a test scripts without a freeze.
    pub fn import_into_at(&self, service_secret: [u8; 32], origin: &str) -> Arc<Self> {
        self.continue_into(service_secret, false, Some(origin))
    }

    /// The same account under a new service key at the next generation, a key change in
    /// place, at this Dispatch's origin: as [`ScriptedDispatch::import_into`], but the batch
    /// records keep their proofs,
    /// so a batch sent again unchanged gets its original proofs, signed with the earlier
    /// generation's key (Dispatch wire 6.4 step 6).
    pub fn change_key_into(&self, service_secret: [u8; 32]) -> Arc<Self> {
        self.continue_into(service_secret, true, None)
    }

    fn continue_into(
        &self,
        service_secret: [u8; 32],
        keep_proofs: bool,
        origin: Option<&str>,
    ) -> Arc<Self> {
        let inner = self.lock();
        let mut next = Inner::fresh(
            clone_key(&inner.identity),
            SigningKey::from_bytes(&service_secret),
            Arc::clone(&inner.clock),
            inner.tip,
        );
        next.seq = inner.seq;
        next.continued_from = Some(inner.tip.generation);
        next.sequence_from = Some(inner.sequence_from.unwrap_or(inner.tip.generation));
        next.holds_import = !keep_proofs;
        // The proofs this Dispatch signed travel with the records and claims, checked with its
        // key for its generation (Dispatch wire 3.3).
        next.proof_keys = inner.proof_keys.clone();
        next.proof_keys
            .entry(inner.tip.generation)
            .or_insert_with(|| inner.service.verifying_key().to_bytes());
        next.items = inner.items.clone();
        next.tips = inner.tips.clone();
        next.doc = inner.doc.clone();
        next.apps = inner.apps.clone();
        next.bundles = inner.bundles.clone();
        next.listed_at_epoch = inner.listed_at_epoch.clone();
        next.kids = inner.kids.clone();
        // An export carries batch records without their proofs (Dispatch wire 10.1); a key
        // change in place keeps them.
        next.batches = inner
            .batches
            .iter()
            .map(|(id, record)| {
                let mut record = record.clone();
                if !keep_proofs {
                    record.proofs = None;
                }
                (*id, record)
            })
            .collect();
        next.dropped_through = inner.dropped_through;
        // A key change in place continues the sequence, and a recovery it began with goes on
        // (Dispatch wire 7.4.14); a move's next service holds none. The checkpoint every page
        // carries is signed again with the new key, at its own generation, so an app behind
        // it still verifies the kept stubs (Dispatch spec 12.5; wire 7.4.4, 10.5).
        if keep_proofs {
            next.checkpoint = inner.checkpoint.map(|kept| {
                let at = ChainTip {
                    generation: kept.generation,
                    seq: kept.seq,
                    chain_hash: kept.chain_hash,
                };
                SignedHead::sign(&next.service, &next.identity.public(), &at)
            });
            next.recovery_from = inner.recovery_from;
            next.recovery_declared_at = inner.recovery_declared_at;
            next.any_first_n = inner.any_first_n;
            next.admission_staged = inner.admission_staged;
        }
        next.staged = true;
        next.shared = inner.shared.clone();
        next.peers = inner.peers.clone();
        next.apps_version = inner.apps_version;
        next.reachable_since = inner.reachable_since.clone();
        next.open_admission = inner.open_admission;
        next.directory_version = inner.directory_version;
        // A key change in place serves where this Dispatch does; the next service of a move
        // serves where the freeze names it (Dispatch spec 12.5).
        next.origin = match origin {
            Some(origin) => origin.to_owned(),
            None => inner
                .frozen
                .as_ref()
                .and_then(|signed| Freeze::verify(signed, &inner.identity.public()).ok())
                .map_or_else(|| inner.origin.clone(), |freeze| freeze.next().url.clone()),
        };
        // The import is activated: the mark is at its head, under this Dispatch's key (Dispatch
        // wire 7.3, Table 3).
        next.mark_at_state();
        Arc::new(Self {
            inner: Mutex::new(next),
        })
    }

    /// The signer's freeze (Dispatch wire 7.4.13): the `freeze` transition, then every write
    /// is `410 moved`.
    ///
    /// # Errors
    ///
    /// When the transition doesn't sign.
    pub fn freeze(&self, freeze: &Freeze) -> Result<(), ScriptError> {
        let mut inner = self.lock();
        let at = inner.now();
        inner.service_transition(ServiceTransition::Freeze {
            freeze_hash: freeze.hash(),
            next_generation: freeze.body().next_generation,
            inbox: freeze.next().clone(),
            at,
        })?;
        inner.frozen = Some(freeze.signed().clone());
        Ok(())
    }

    /// The signer's unfreeze at the old service (Dispatch wire 7.4.13).
    ///
    /// # Errors
    ///
    /// When the transition doesn't sign.
    pub fn unfreeze(&self, freeze: &Freeze) -> Result<(), ScriptError> {
        let mut inner = self.lock();
        let at = inner.now();
        inner.service_transition(ServiceTransition::Unfreeze {
            freeze_hash: freeze.hash(),
            at,
        })?;
        inner.frozen = None;
        Ok(())
    }

    /// The bodies of the requests a [`Fault::Unreachable`] stopped, in order.
    pub fn unreached_bodies(&self) -> Vec<Vec<u8>> {
        self.lock().unreached.clone()
    }

    /// Script an attempt `app` owns on the claim `claim_key`, open, as its `attempt` entry
    /// would leave it, but with no entry or proof held and without the permission check the
    /// service makes (`claims.write`): for what `GET /apps` lists of an app's open attempts
    /// (Dispatch wire 7.4.12, 6.8).
    ///
    /// # Errors
    ///
    /// [`ScriptError::Refused`], as the service refuses the entry (`409 conflict`), when the
    /// claim has an open attempt or is SETTLED.
    pub fn open_attempt(
        &self,
        claim_key: [u8; 32],
        attempt_id: [u8; 16],
        app: [u8; 16],
    ) -> Result<(), ScriptError> {
        let mut inner = self.lock();
        let now = inner.now();
        let claim = inner.shared.claims.entry(claim_key).or_default();
        if claim.settled || claim.current.is_some() {
            return Err(ScriptError::Refused {
                status: 409,
                body: json!({ "code": "conflict" }),
            });
        }
        claim.attempts.push(pubky_dispatch_core::claims::Attempt {
            attempt_id,
            owner: app,
            outcome: pubky_dispatch_core::claims::Outcome::Open,
            opened_at: now,
            orphan_after: 86_400,
            possibly_duplicate: false,
            duplicate: false,
            resolved_by: None,
            from_upload: false,
        });
        claim.current = Some(claim.attempts.len() - 1);
        Ok(())
    }

    /// Script the attempt `attempt_id` on `claim_key` resolved as `failed` by the app `by`,
    /// as its `failed` entry would leave it, without the permission and writer checks the
    /// service makes (Dispatch wire 6.8).
    pub fn fail_attempt(&self, claim_key: [u8; 32], attempt_id: [u8; 16], by: [u8; 16]) {
        let mut inner = self.lock();
        let before = inner.shared.claims.clone();
        if let Some(claim) = inner.shared.claims.get_mut(&claim_key) {
            for attempt in &mut claim.attempts {
                if attempt.attempt_id == attempt_id {
                    attempt.outcome = pubky_dispatch_core::claims::Outcome::Failed;
                    attempt.resolved_by = Some(by);
                }
            }
            claim.current = None;
        }
        // Its owner's last open attempt resolved, a removed app may be purged (Dispatch wire
        // 9.1), as at the service's outcome.
        inner.purge_released(&before);
    }

    /// A faulty service that lost the account's `identity.json`: it holds none from now on.
    pub fn lose_identity(&self) {
        self.lock().doc = None;
    }

    /// The signer revokes `app` (Dispatch spec 12.2 step 1).
    ///
    /// # Errors
    ///
    /// When the transition doesn't sign.
    pub fn revoke(&self, app: [u8; 16]) -> Result<(), ScriptError> {
        self.lock().revoke(app)?;
        Ok(())
    }

    /// `app` leaves, as its `POST /apps/{app_id}/leave` does (Dispatch wire 7.4.12).
    ///
    /// # Errors
    ///
    /// When the transition doesn't sign.
    pub fn leave(&self, app: [u8; 16]) -> Result<(), ScriptError> {
        self.lock().leave(app)?;
        Ok(())
    }

    /// A faulty service set back to an earlier copy of its database that holds `doc`: it
    /// knows only the apps `doc` lists or removes, and nothing it kept for any other.
    pub fn set_back_to(&self, doc: &IdentityDoc) {
        let mut inner = self.lock();
        let known = |app: &[u8; 16]| {
            doc.listed_cert(app).is_some() || doc.body().removed.iter().any(|r| r.app_id == *app)
        };
        inner.apps.retain(|app, _| known(app));
        inner.kept_app_ids.retain(|app| known(app));
        inner.doc = Some(doc.clone());
    }

    /// A faulty service: `app` stays revoked or departed, but `GET /apps` shows no time for it.
    pub fn forget_removal_time(&self, app: [u8; 16]) {
        let mut inner = self.lock();
        let held = inner.apps.entry(app).or_default();
        held.revoked_at = None;
        held.departed_at = None;
    }

    /// A faulty service: from now on `GET /apps` shows `value` as `app`'s `listed_cert`
    /// (Dispatch wire 7.4.12), whatever certificate it holds; `null` withholds it.
    pub fn show_listed_cert(&self, app: [u8; 16], value: Value) {
        self.lock().shown_listed_certs.insert(app, value);
    }

    /// A faulty service, such as one set back to an earlier copy of its database: it no
    /// longer knows that `app` was revoked or departed, nor that its enrollment kept it for
    /// good, and serves it again.
    pub fn forget_removal(&self, app: [u8; 16]) {
        let mut inner = self.lock();
        inner.kept_app_ids.retain(|kept| *kept != app);
        let held = inner.apps.entry(app).or_default();
        held.departed = false;
        held.revoked_at = None;
        held.departed_at = None;
    }

    /// `app` asks for its full key bundle, as its `POST /apps/{app_id}/keys` does (Dispatch
    /// wire 7.4.11).
    pub fn request_full_bundle(&self, app: [u8; 16]) {
        let mut inner = self.lock();
        let now = inner.now();
        inner
            .apps
            .entry(app)
            .or_default()
            .full_requested
            .get_or_insert(now);
    }

    /// The account's identity.
    pub fn identity(&self) -> [u8; 32] {
        self.lock().identity.public()
    }

    /// The public key of the service key that signs every answer.
    pub fn service_key(&self) -> [u8; 32] {
        self.lock().service.verifying_key().to_bytes()
    }

    /// The recovery uploads taken: each body, and whether it came with `Dispatch-Cert`.
    pub fn uploads(&self) -> Vec<(Value, bool)> {
        self.lock().uploads.clone()
    }

    /// The push registration of `app`: its relay, push key and handles.
    pub fn push_of(&self, app: &[u8; 16]) -> Option<(String, [u8; 32], Vec<String>)> {
        self.lock().push.get(app).map(|reg| {
            (
                reg.relay_url.clone(),
                reg.key.verifying_key().to_bytes(),
                reg.handles.clone(),
            )
        })
    }

    /// Another device of `app` rotates its push key: a new key for the same relay.
    #[cfg(test)]
    pub(crate) fn rotate_push_behind(&self, app: &[u8; 16]) {
        let mut inner = self.lock();
        let key = inner.mint();
        if let Some(reg) = inner.push.get_mut(app) {
            reg.key = key;
            reg.handles.clear();
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A transport that answers every request from this Dispatch at once, and records the
    /// requests. It holds no read: a feed read with `wait` is answered as one without. For a
    /// Dispatch that holds one, see [`ScriptedDispatch::holding_transport`].
    pub fn transport(self: &Arc<Self>) -> Arc<MockTransport> {
        let dispatch = Arc::clone(self);
        Arc::new(MockTransport::with_handler(move |request| {
            dispatch.handle(request)
        }))
    }

    /// A transport that answers every request from this Dispatch, and holds a feed read with
    /// `wait` that has nothing to show, as the service holds it (Dispatch wire 7.4.4): until
    /// the account's sequence grows, or until the wait has passed by the Dispatch's clock,
    /// which a held read notices at the next request to the Dispatch or at
    /// [`ScriptedDispatch::release_held_reads`].
    pub fn holding_transport(self: &Arc<Self>) -> Arc<dyn Transport> {
        Arc::new(Holding(Arc::clone(self)))
    }

    /// Let the held feed reads look again: one whose wait has passed by the clock is
    /// answered. For a test that moved the clock and sends nothing else to the Dispatch.
    pub fn release_held_reads(&self) {
        self.lock().wake_held();
    }

    /// How many feed reads the Dispatch holds now that it hasn't woken since they last
    /// looked.
    pub fn held_reads(&self) -> usize {
        self.lock().held.len()
    }

    /// The wait of `request`, if it is a feed read with `wait` that a current own app sent:
    /// the app and its certificate, the `seq` it reads after, and when its wait ends by the
    /// Dispatch's clock.
    fn waiting_read(&self, request: &Request) -> Result<Option<Held<'_>>, Response> {
        let mut inner = self.lock();
        if let Some(answer) = inner.preflight_refusal(request) {
            return Err(answer);
        }
        Ok(self.waiting_read_under_lock(&mut inner, request))
    }

    fn waiting_read_under_lock(&self, inner: &mut Inner, request: &Request) -> Option<Held<'_>> {
        if request.method != "GET" {
            return None;
        }
        let (path, query) = request.path_and_query.split_once('?')?;
        if !path.ends_with("/feed") {
            return None;
        }
        let app = request
            .header(header::APP)
            .and_then(|text| app_id_decode(text).ok())?;
        // A query the feed refuses is answered at once.
        let params = parse_query(query)?;
        let after = match params.get("after") {
            Some(value) => Position::parse(value).ok()?.seq,
            None => 0,
        };
        // As the feed reads `limit` (`Inner::feed`): one it refuses, `limit=0` with `wait`
        // among them, is answered at once.
        let limit = params
            .get("limit")
            .map_or(Some(100), |value| decimal(value));
        if !limit.is_some_and(|limit| (1..=500).contains(&limit)) {
            return None;
        }
        let wait_s = feed_wait(params.get("wait")?).filter(|seconds| *seconds > 0)?;
        // The read is admitted as it arrives, as the service admits it under its lock: an
        // account that doesn't serve it (gone, staged, or frozen for a write) or an app that
        // isn't current is answered at once, and the app is seen now, not when its read is
        // answered.
        if inner
            .gate(&request.method, &request.path_and_query)
            .is_some()
        {
            return None;
        }
        let cert = inner.own_call(&app).ok()?;
        inner.seen_at_arrival = false;
        inner.seen(request);
        // The read ends its app's lagging mark as it arrives, before any wait (Dispatch wire
        // 7.4.4).
        if let Some(held) = inner.apps.get_mut(&app) {
            held.lagging = false;
        }
        let until_ms = inner.now().saturating_add(wait_s.saturating_mul(1000));
        inner.held_ids += 1;
        let id = inner.held_ids;
        let generation = inner.tip.generation;
        Some(Held {
            dispatch: self,
            id,
            generation,
            app,
            cert,
            after,
            until_ms,
        })
    }

    /// Keep the chain by `retention`, or, with `None`, keep every stub and sign no checkpoint
    /// but those a test scripts. By the service's defaults until set.
    pub fn set_retention(&self, retention: Option<Retention>) {
        self.lock().retention = retention;
    }

    /// The latest checkpoint the Dispatch signed, if any, and the `seq` it dropped stubs
    /// through (Dispatch wire 7.4.4).
    pub fn retained(&self) -> (Option<SignedHead>, u64) {
        let inner = self.lock();
        (inner.checkpoint, inner.dropped_through)
    }

    /// Apply `fault` to the next request it matches; faults apply in the order added.
    pub fn fail_next(&self, fault: Fault) {
        self.lock().faults.push_back(fault);
    }

    /// Answer one request, as the transport does.
    ///
    /// # Errors
    ///
    /// A scripted fault's connection failure or lost answer, or [`TransportError::Other`]
    /// when the Dispatch can't build its answer.
    pub fn handle(&self, request: &Request) -> Result<Response, TransportError> {
        self.answer(request, false)
    }

    /// [`ScriptedDispatch::handle`]; `held` for a feed read the Dispatch held, whose app was
    /// seen when the read arrived and isn't seen again.
    fn answer(&self, request: &Request, held: bool) -> Result<Response, TransportError> {
        let mut inner = self.lock();
        if let Some(refused) = inner.preflight_refusal(request) {
            return Ok(refused);
        }
        inner.creation_origin = inner.opening_origin();
        let answer = Self::answer_unsettled(&mut inner, request, held);
        // What the request committed is durable at once here, and the mark moves to it
        // before the answer goes out, lost or not (Dispatch wire 7.3 step 10).
        inner.settle_mark();
        answer
    }

    /// [`ScriptedDispatch::answer`], the mark not yet moved.
    fn answer_unsettled(
        inner: &mut Inner,
        request: &Request,
        held: bool,
    ) -> Result<Response, TransportError> {
        inner.seen_at_arrival = held;
        // A held read whose wait has passed is answered now at the latest.
        inner.wake_held();
        let path = request.path_and_query.clone();
        let mut lose = false;
        let mut leave_out = None;
        let mut replace = None;
        let mut sign_with = None;
        let mut head_at = None;
        let matching = inner.faults.iter().position(|fault| match fault {
            Fault::Error { path: p, .. }
            | Fault::UnknownCode { path: p, .. }
            | Fault::LoseAnswer { path: p }
            | Fault::Unanswered { path: p, .. }
            | Fault::LoseAnswerAfter { path: p, .. }
            | Fault::Unreachable { path: p, .. }
            | Fault::LeaveOut { path: p, .. }
            | Fault::Replace { path: p, .. }
            | Fault::SignWith { path: p, .. }
            | Fault::ErrorSignedWith { path: p, .. }
            | Fault::BeforeTheBody { path: p, .. }
            | Fault::Head { path: p, .. } => path.contains(p.as_str()),
        });
        let passes = matching.is_some_and(|index| match inner.faults.get_mut(index) {
            Some(
                Fault::Unreachable { after, .. }
                | Fault::Unanswered { after, .. }
                | Fault::LoseAnswerAfter { after, .. },
            ) if *after > 0 => {
                *after -= 1;
                true
            }
            _ => false,
        });
        if let Some(index) = matching.filter(|_| !passes) {
            match inner.faults.remove(index) {
                Some(Fault::Error { code, current, .. }) => {
                    let (status, body) = bad(code, "scripted", current);
                    // Past authentication, the service saw the app (Dispatch wire 7.4.12).
                    if status != 401 {
                        inner.seen(request);
                    }
                    // A `401` is answered before the request verifies, so before the lock: it
                    // commits nothing, so it carries the last time stamped, and no head
                    // (Dispatch wire 7.1).
                    if status == 401 {
                        let at = inner.stamped_ms;
                        return Ok(inner.respond_at(&inner.service, request, status, &body, at));
                    }
                    return Ok(inner.respond(request, status, &body));
                }
                Some(Fault::UnknownCode {
                    status,
                    code,
                    retry_after,
                    ..
                }) => {
                    inner.seen(request);
                    let body = unknown_code(&code, retry_after);
                    return Ok(inner.respond(request, status, &body));
                }
                Some(Fault::LoseAnswer { .. } | Fault::LoseAnswerAfter { .. }) => lose = true,
                Some(Fault::LeaveOut { member, .. }) => leave_out = Some(member),
                Some(Fault::Replace { member, value, .. }) => replace = Some((member, value)),
                Some(Fault::SignWith { secret, .. }) => sign_with = Some(secret),
                Some(Fault::Head { at, forked, .. }) => head_at = Some((at, forked)),
                Some(Fault::ErrorSignedWith { code, secret, .. }) => {
                    let (status, body) = bad(code, "scripted", Value::Null);
                    // As for `Fault::Error`: past authentication, the app was seen.
                    if status != 401 {
                        inner.seen(request);
                    }
                    let key = SigningKey::from_bytes(&secret);
                    return Ok(inner.respond_with(&key, request, status, &body));
                }
                Some(Fault::BeforeTheBody { code, .. }) => {
                    let (status, mut body) = bad(code, "scripted", Value::Null);
                    if inner.unread_names_no_wait
                        && let Some(body) = body.as_object_mut()
                    {
                        body.remove("retry_after");
                    }
                    let at = inner.now();
                    return Ok(inner.respond_bound(
                        &inner.service,
                        request,
                        status,
                        &body,
                        at,
                        None,
                        false,
                    ));
                }
                Some(Fault::Unreachable { .. }) => {
                    inner.unreached.push(request.body.clone());
                    return Err(TransportError::Connect("scripted".into()));
                }
                Some(Fault::Unanswered { .. }) => return Err(TransportError::Timeout),
                None => {}
            }
        }
        let enrollment = request.method == "POST" && path == "/v1/enroll";
        // Discovery reads before erasure reconciliation, stamping and sweeps. It cannot
        // turn an unknown outcome into absence (Dispatch account binding 2).
        if request.method == "GET"
            && path
                .split('?')
                .next()
                .is_some_and(|p| p.ends_with("/account"))
        {
            let (status, mut body) = inner
                .account_observation(request)
                .map_err(|error| TransportError::Other(format!("scripted Dispatch: {error}")))?;
            if let (Some((member, value)), Some(object)) = (replace, body.as_object_mut()) {
                object.insert(member, value);
            }
            if lose {
                return Err(TransportError::Timeout);
            }
            return Ok(inner.respond_at(&inner.service, request, status, &body, inner.now()));
        }
        let enrollment = if enrollment {
            match inner.check_enrollment(request) {
                Ok(enrollment) => Some(enrollment),
                Err((status, body)) => {
                    return Ok(inner.respond_at(
                        &inner.service,
                        request,
                        status,
                        &body,
                        inner.now(),
                    ));
                }
            }
        } else {
            None
        };
        // Step 2: the account and its mark judged together, whose notice, `404` or `503`
        // replaces every later answer (Dispatch wire 7.3, Tables 1 and 2).
        if let Some(answer) = inner.step_two(request) {
            if lose {
                return Err(TransportError::Timeout);
            }
            return Ok(answer);
        }
        if let Some(enrollment) = enrollment {
            let (status, body) = inner
                .enroll(&enrollment)
                .map_err(|error| TransportError::Other(format!("scripted Dispatch: {error}")))?;
            if lose {
                return Err(TransportError::Timeout);
            }
            // A receipt retry does not stamp; new creation and application did so above.
            let at = if inner.hosts() {
                inner.stamped_ms
            } else {
                inner.now()
            };
            return Ok(inner.respond_at(&inner.service, request, status, &body, at));
        }
        inner.minute_sweep();
        let finish = |inner: &Inner, (status, mut body): Answer| {
            if lose {
                return Err(TransportError::Timeout);
            }
            if let (Some(member), Some(object)) = (leave_out, body.as_object_mut()) {
                object.remove(&member);
            }
            if let (Some((member, value)), Some(object)) = (replace, body.as_object_mut()) {
                object.insert(member, value);
            }
            if let Some(secret) = sign_with {
                let key = SigningKey::from_bytes(&secret);
                return Ok(inner.respond_with(&key, request, status, &body));
            }
            if let Some((at, forked)) = head_at {
                let head = at.map(|seq| {
                    let mut tip = inner
                        .tips
                        .iter()
                        .rev()
                        .find(|tip| tip.seq <= seq)
                        .copied()
                        .unwrap_or(inner.tip);
                    if forked {
                        tip.chain_hash = [0x55; 32];
                    }
                    SignedHead::sign(&inner.service, &inner.identity.public(), &tip).to_header()
                });
                return Ok(inner.respond_signed(
                    &inner.service,
                    request,
                    status,
                    &body,
                    inner.now(),
                    head.as_deref(),
                ));
            }
            Ok(inner.respond(request, status, &body))
        };
        // Public identity reads decide nothing by a caller header, including its time,
        // app and identity. Account notices still precede the route (Dispatch wire 7.1,
        // 7.3 step 2, 7.4.15).
        if pubky_dispatch_core::http::is_public_read(&request.method, &path) {
            let answer = inner
                .gate(&request.method, &path)
                .unwrap_or_else(|| inner.identity_answer());
            let mut response = finish(inner, answer)?;
            if response.status == 200 {
                response.headers.push(Header::new(
                    "cache-control",
                    &pubky_dispatch_core::http::public_read_cache_control(),
                ));
            }
            return Ok(response);
        }
        let stamped_before = inner.stamped_ms;
        if let Some(answer) = inner.stale_timestamp(request) {
            return Ok(answer);
        }
        let caller = request
            .header(header::APP)
            .and_then(|text| app_id_decode(text).ok());
        let rest = path.splitn(4, '/').nth(3).unwrap_or_default().to_owned();
        let account = inner.identity.public();
        // An own app the Dispatch holds no record for, at any call but a batch that carries
        // its `app.put` (or doesn't parse, which the batch's checks refuse first): no key
        // verifies the request, so authentication refuses it, whatever the route and before
        // the account's lock, the staged and frozen answers included, as the service does:
        // `403 not_current`, no head, the last time stamped, since it commits nothing, and
        // the app not seen (Dispatch wire 7.1 "`Dispatch-Head` on refusals", 7.2 "An own app's
        // first call", 7.3 steps 5 to 8).
        if let Some(app) = caller
            && inner.hosts()
            && inbox::Sender::foreign(request, &account).is_none()
            && !(request.method == "POST" && rest == "ops" && carries_app_put(&request.body, &app))
            && inner
                .apps
                .get(&app)
                .is_none_or(|held| held.record.is_none())
        {
            inner.stamped_ms = stamped_before;
            if lose {
                return Err(TransportError::Timeout);
            }
            let (status, body) = bad(
                ErrorCode::NotCurrent,
                "7.2: an own app's first call carries its app.put",
                json!(null),
            );
            return Ok(inner.respond_at(&inner.service, request, status, &body, stamped_before));
        }
        if let Some((status, body)) = inner.gate(&request.method, &path) {
            // A staged account's refusal comes after authentication: the app was seen.
            inner.seen(request);
            return Ok(inner.respond(request, status, &body));
        }
        if let Some(sender) = inbox::Sender::foreign(request, &account) {
            // An app of another identity: the routes a sender calls (Dispatch wire 7.2).
            let (status, body) = inner
                .route_foreign(request, &sender, &rest)
                .map_err(|error| TransportError::Other(format!("scripted Dispatch: {error}")))?;
            if lose {
                return Err(TransportError::Timeout);
            }
            return Ok(inner.respond(request, status, &body));
        }
        // The account's sweeps, at each request of its own apps and its signer, before the
        // request is handled, as the service sweeps at step 4 (Dispatch wire 7.3, 9.1).
        inner.sweep_chain();
        inner.sweep_batch_proofs();
        let answer = match inner.route_shared(request, caller, &rest) {
            Some(answer) => Ok(answer),
            None => inner.route(request, caller, &rest),
        };
        // An own app's request: its last-seen time, also for the request that registered it.
        inner.seen(request);
        let (status, body) =
            answer.map_err(|error| TransportError::Other(format!("scripted Dispatch: {error}")))?;
        if status == 503 && path.ends_with("/erase") && inner.marks.attempt.is_some() {
            inner.stamped_ms = stamped_before;
            if lose {
                return Err(TransportError::Timeout);
            }
            return Ok(inner.respond_at(&inner.service, request, status, &body, stamped_before));
        }
        finish(inner, (status, body))
    }

    /// Deliver an own `identity.json` (the signer's `PUT /identity`): an `identity` chain
    /// item. A document naming this Dispatch's origin and service key makes a staged Dispatch
    /// serve.
    ///
    /// # Errors
    ///
    /// When the document's bytes don't read or its proof doesn't sign.
    pub fn deliver_identity(&self, doc: &IdentityDoc) -> Result<(), ScriptError> {
        self.lock().chain_identity(doc).map(|_| ())
    }

    /// An entry from `from`'s app `keys` (certificate `cert`): a message of `kind` with
    /// `body`, signed and sealed to the `to` apps' current receive keys. Returns its `seq`
    /// and the message.
    ///
    /// # Errors
    ///
    /// When the message doesn't build or seal, or a target has no receive key.
    pub fn send(
        &self,
        from: &IdentityKey,
        keys: &AppKeys,
        cert: &AppCert,
        kind: &str,
        body: Value,
        to: &[[u8; 16]],
    ) -> Result<(u64, Message), ScriptError> {
        let (account, now) = {
            let inner = self.lock();
            (inner.identity.public(), inner.clock.now_ms())
        };
        let body: Map<String, Value> = body.as_object().cloned().unwrap_or_default();
        let message = Message::new(
            kind,
            Sender::of_app(from.public(), keys),
            account,
            now,
            vec![],
            body,
        )?;
        let plaintext = message.sign(keys)?;
        let seq = self.send_plaintext(from.public(), cert, &plaintext, to)?;
        Ok((seq, message))
    }

    /// An entry carrying a signed plaintext, sealed again to the `to` apps' current keys (a
    /// re-send keeps the bytes). Returns its `seq`.
    ///
    /// # Errors
    ///
    /// When a target has no receive key, or the envelope doesn't seal.
    pub fn send_plaintext(
        &self,
        sender: [u8; 32],
        cert: &AppCert,
        plaintext: &MessagePlaintext,
        to: &[[u8; 16]],
    ) -> Result<u64, ScriptError> {
        let account = self.identity();
        let recipients = {
            let inner = self.lock();
            to.iter()
                .map(|app| {
                    let record = inner
                        .apps
                        .get(app)
                        .and_then(|held| held.receive_key.as_ref())
                        .ok_or_else(|| missing("a target app without a receive key"))?;
                    let value: Value = record.peek()?;
                    let public = value["x25519"]
                        .as_str()
                        .ok_or_else(|| missing("a receive key record without x25519"))?;
                    Ok(Recipient::new(unb64_array::<32>(public)?))
                })
                .collect::<Result<Vec<_>, ScriptError>>()?
        };
        let envelope = plaintext.seal(&account, &recipients, false)?;
        Ok(self.send_envelope(sender, cert, envelope, to))
    }

    /// An entry carrying `envelope` as it is, for the `to` apps, acknowledged to its sender at
    /// once: the mark covers it (Dispatch wire 7.3, "Moving it"). Returns its `seq`.
    pub fn send_envelope(
        &self,
        sender: [u8; 32],
        cert: &AppCert,
        envelope: Vec<u8>,
        to: &[[u8; 16]],
    ) -> u64 {
        let mut inner = self.lock();
        // As an append: the lagging marks are judged before it and with it in (Dispatch wire
        // 7.4.4).
        inner.judge_lagging();
        let seq = inner.next_seq();
        let accepted_at = inner.clock.now_ms();
        inner.items.push(Item::Entry {
            seq,
            sender,
            cert: cert.signed().clone(),
            accepted_at,
            envelope,
            targets: to.to_vec(),
            invite_code_hash: None,
        });
        inner.judge_lagging();
        inner.settle_mark();
        seq
    }

    /// An `unreadable` item: an entry a departed own app left unread (Dispatch wire 7.4.4).
    /// Returns its `seq`.
    pub fn push_unreadable(&self, sender: [u8; 32], accepted_at: u64) -> u64 {
        let mut inner = self.lock();
        let seq = inner.next_seq();
        let entry_id = inner.entry_id(seq);
        inner.items.push(Item::Unreadable {
            seq,
            entry_id,
            sender,
            accepted_at,
            scripted: true,
        });
        seq
    }

    /// Keep the entries every reader they wait for has passed, where the Dispatch deletes
    /// them as the service does (Dispatch wire 9.1): the state of an inbox whose entries
    /// another target still holds, for a test that reads an entry again from an earlier
    /// cursor, as after a restore.
    pub fn keep_passed_entries(&self) {
        self.lock().keep_passed = true;
    }

    /// Move the cursor the Dispatch holds for `app` forward to `seq`, as another instance of
    /// the app moving it would, by a move's rules (Dispatch spec 8.3, wire 6.2).
    pub fn set_held_cursor(&self, app: &[u8; 16], seq: u64) {
        self.lock().move_held_cursor(*app, seq);
    }

    /// Set the inbox quota (Dispatch wire 9.2 `quota_bytes`), which an enrollment announces
    /// and the current apps share: an app whose unread entries pass its share is marked
    /// lagging (Dispatch wire 7.4.4). The Dispatch refuses no append for it.
    pub fn set_inbox_quota(&self, quota_bytes: u64) {
        self.lock().enroll_limits.quota_bytes = quota_bytes;
    }

    /// Set the per-kind limits and the storage quota of a batch's operations (Dispatch wire
    /// 9.2, 9.3), the core's defaults unless set. What the account holds past a lowered limit
    /// stays.
    pub fn set_ops_limits(&self, limits: pubky_dispatch_core::ops::Limits) {
        self.lock().ops_limits = limits;
    }

    /// Set `uploads_per_app_per_hour` (Dispatch wire 9.2): the recovery uploads the Dispatch
    /// takes from each app in an hour of its clock.
    pub fn set_uploads_per_app_per_hour(&self, uploads: u32) {
        self.lock().uploads_per_app_per_hour = uploads;
    }

    /// Apply the next batch without the operations' shape check (Dispatch wire 6.4 step 9), as a
    /// faulty Dispatch would: it signs its proofs of what it should have refused, such as a
    /// delete at a permanent policy (Dispatch spec 10.3.1). For tests of what apps make of it.
    pub fn skip_next_shape_check(&self) {
        self.lock().skip_shape_once = true;
    }

    /// Drop the record at `key` from the Dispatch's state, its divergent uploads with it, as a
    /// faulty Dispatch that lost it would: reads answer `404` and listings leave it out. For
    /// tests of what an app makes of a record gone (Dispatch spec 10.3.1 "Absence").
    ///
    /// # Errors
    ///
    /// [`ScriptError::Missing`] for a key the Dispatch holds no record at.
    pub fn drop_record(&self, key: &[u8; 32]) -> Result<(), ScriptError> {
        let mut inner = self.lock();
        inner.shared.divergent.remove(key);
        match inner.shared.records.remove(key) {
            Some(_) => Ok(()),
            None => Err(ScriptError::Missing("no record at the key".into())),
        }
    }

    /// Make record `key`, one the Dispatch holds, divergent, as a recovery upload with a
    /// conflicting write of it does (Dispatch spec 12.6, wire 7.4.14), without the provider
    /// loss and the signed upload: the
    /// Dispatch keeps `doc_hash` among the record's divergent uploads, so every view of the
    /// record shows it `divergent` until a newer write, and chains an `upload` transition by
    /// `by` that lists the key as divergent and merges nothing, so an app that holds the
    /// record reads it again at its next read and raises
    /// [`crate::app::AppEvent::RecordDivergent`]. For a protocol's tests of what it does with
    /// a divergent record.
    ///
    /// # Errors
    ///
    /// [`ScriptError::Missing`] for a key the Dispatch holds no record at: a service keeps no
    /// divergent uploads for a key it lacks, and fills it instead. Otherwise as
    /// [`ScriptedDispatch::signer_op`].
    pub fn make_divergent(
        &self,
        by: [u8; 16],
        key: [u8; 32],
        doc_hash: [u8; 32],
    ) -> Result<(), ScriptError> {
        let mut inner = self.lock();
        if !inner.shared.records.contains_key(&key) {
            return Err(ScriptError::Missing("no record at the key".into()));
        }
        let kept = inner.shared.divergent.entry(key).or_default();
        if !kept.iter().any(|r| r.hash() == doc_hash) {
            kept.push(doc_hash.into());
        }
        let changes = UploadChanges {
            divergent: std::collections::BTreeSet::from([key]),
            ..UploadChanges::default()
        };
        let at = inner.now();
        inner.service_transition(ServiceTransition::Upload {
            by,
            changes: changes.to_value(),
            proofs: 0,
            at,
        })?;
        Ok(())
    }

    /// A `missed` item whose times don't parse, as a faulty service may write one (Dispatch
    /// wire 7.4.4). Returns its `seq`.
    pub fn push_missed_unparsable(&self, entries: u64) -> u64 {
        self.push_missed(entries, UNPARSABLE_TIME, UNPARSABLE_TIME)
    }

    /// A `missed` item whose first acceptance time is `from` and whose last doesn't parse,
    /// as a faulty service may write one (Dispatch wire 7.4.4). Returns its `seq`.
    pub fn push_missed_until_unparsable(&self, entries: u64, from: u64) -> u64 {
        self.push_missed(entries, from, UNPARSABLE_TIME)
    }

    /// A `missed` item: `entries` entries accepted from `from` until `until` were deleted
    /// while the app lagged (Dispatch wire 7.4.4). Returns its `seq`.
    pub fn push_missed(&self, entries: u64, from: u64, until: u64) -> u64 {
        let mut inner = self.lock();
        let seq = inner.next_seq();
        inner.items.push(Item::Missed {
            seq,
            app: None,
            entries,
            from,
            until,
        });
        seq
    }

    /// The entry at `seq` is lost: a `missed` item says so at a `seq` of its own. Returns
    /// that.
    pub fn lose_entry(&self, seq: u64) -> u64 {
        self.lock().items.retain(|item| item.seq() != seq);
        let now = self.lock().clock.now_ms();
        self.push_missed(1, now, now)
    }

    /// An operation of the signer (identity key, `app_id` null), in a batch of its own,
    /// applied as a submitted batch is. Returns the `seq` after it.
    ///
    /// # Errors
    ///
    /// [`ScriptError::Refused`] with the Dispatch's error answer, or a batch or proof that
    /// doesn't sign.
    pub fn signer_op(&self, kind: OpKind) -> Result<u64, ScriptError> {
        self.signer_batch(vec![kind])
    }

    /// Operations of the signer in one batch, applied as a submitted batch is, all or none,
    /// such as a renewal's `cert.put` and the first `key_bundle.put` of its full bundle
    /// (Dispatch wire 3.8 step 1). Returns the `seq` after them.
    ///
    /// # Errors
    ///
    /// As [`ScriptedDispatch::signer_op`].
    pub fn signer_batch(&self, kinds: Vec<OpKind>) -> Result<u64, ScriptError> {
        let key = clone_key(&self.lock().identity);
        self.inject(&key, None, kinds)
    }

    /// An operation an app with `keys` signs, in a batch of its own, applied as a submitted
    /// batch is: for another device of an own app, or a copy of its key. The app must be
    /// current at the Dispatch, as [`super::TestSigner::register_app`] makes one. Returns the
    /// `seq` after it.
    ///
    /// # Errors
    ///
    /// As [`ScriptedDispatch::signer_op`].
    pub fn app_op(&self, keys: &AppKeys, kind: OpKind) -> Result<u64, ScriptError> {
        self.app_op_if(keys, Vec::new(), kind)
    }

    /// [`ScriptedDispatch::app_op`] with `conditions`, such as the ones
    /// [`crate::app::App::record_op`] gives a record write.
    ///
    /// # Errors
    ///
    /// As [`ScriptedDispatch::signer_op`].
    pub fn app_op_if(
        &self,
        keys: &AppKeys,
        conditions: Vec<Condition>,
        kind: OpKind,
    ) -> Result<u64, ScriptError> {
        self.inject_entries(keys, Some(keys.app_id_bytes()), vec![(conditions, kind)])
    }

    /// The app `keys` signs a batch of `kinds` at the generation followed: its signed
    /// operations, for [`ScriptedDispatch::send_batch`].
    ///
    /// # Errors
    ///
    /// When the batch doesn't sign.
    #[cfg(test)]
    pub(crate) fn app_batch(
        &self,
        keys: &AppKeys,
        kinds: Vec<OpKind>,
    ) -> Result<Vec<SignedDoc>, ScriptError> {
        let inner = self.lock();
        let ops = sign_batch(
            keys,
            &inner.identity.public(),
            Some(keys.app_id_bytes()),
            inner.tip.generation,
            random_batch_id()?,
            kinds.into_iter().map(|kind| (vec![], kind)).collect(),
        )?;
        Ok(ops.iter().map(|op| op.signed().clone()).collect())
    }

    /// App `app` sends the batch `signed`, the first time or again, as an app whose answer was
    /// lost does: the answer's status and body. The account's sweeps run first, as before any
    /// own app's request (Dispatch wire 6.4 steps 5 and 6, 9.1).
    ///
    /// # Errors
    ///
    /// When the script fails, such as a proof that doesn't sign.
    #[cfg(test)]
    pub(crate) fn send_batch(
        &self,
        app: [u8; 16],
        signed: &[SignedDoc],
    ) -> Result<Answer, ScriptError> {
        let mut inner = self.lock();
        inner.sweep_chain();
        inner.sweep_batch_proofs();
        let answer = inner.submit(Some(app), signed, None)?;
        inner.settle_mark();
        Ok(answer)
    }

    /// App `app` sends a batch that only moves its cursor to `position` (Dispatch wire 6.2):
    /// the answer's status and body.
    ///
    /// # Errors
    ///
    /// When the script fails.
    #[cfg(test)]
    pub(crate) fn send_cursor(
        &self,
        app: [u8; 16],
        position: Position,
    ) -> Result<Answer, ScriptError> {
        let mut inner = self.lock();
        let answer = inner.submit(Some(app), &[], Some(position))?;
        inner.settle_mark();
        Ok(answer)
    }

    fn inject(
        &self,
        writer: &impl Signs,
        app_id: Option<[u8; 16]>,
        kinds: Vec<OpKind>,
    ) -> Result<u64, ScriptError> {
        let entries = kinds.into_iter().map(|kind| (vec![], kind)).collect();
        self.inject_entries(writer, app_id, entries)
    }

    fn inject_entries(
        &self,
        writer: &impl Signs,
        app_id: Option<[u8; 16]>,
        entries: Vec<(Vec<Condition>, OpKind)>,
    ) -> Result<u64, ScriptError> {
        let mut inner = self.lock();
        let account = inner.identity.public();
        let path = format!("/v1/{}/ops", pubky_id(&account));
        let ops = sign_batch(
            writer,
            &account,
            app_id,
            inner.tip.generation,
            random_batch_id()?,
            entries,
        )?;
        let signed: Vec<SignedDoc> = ops.iter().map(|op| op.signed().clone()).collect();
        let (status, body) = match inner.gate("POST", &path) {
            Some(answer) => answer,
            None => inner.submit(app_id, &signed, None)?,
        };
        if status != 200 {
            return Err(ScriptError::Refused { status, body });
        }
        inner.settle_mark();
        Ok(inner.seq)
    }

    /// Recover the account in place, as a signer that enrolled here again does by
    /// delivering `doc`, the next generation naming this Dispatch's key with `recovery_from`,
    /// on `prev`: through the Dispatch's own `PUT /identity` (Dispatch spec 12.6 step 1, wire
    /// 3.3). For tests of what a recovery in place does to the apps.
    ///
    /// # Errors
    ///
    /// The Dispatch's refusal of the delivery.
    #[cfg(test)]
    pub(crate) fn recover_in_place(
        &self,
        doc: &IdentityDoc,
        prev: [u8; 32],
    ) -> Result<(), ScriptError> {
        let mut inner = self.lock();
        let delivery = pubky_dispatch_core::http::IdentityDelivery {
            identity: doc.signed().clone(),
            prev: Some(prev),
        }
        .to_json();
        let (status, body) = inner.put_identity(&delivery)?;
        if status != 200 {
            return Err(ScriptError::Refused { status, body });
        }
        Ok(())
    }

    /// Chain an `upload` transition by `by` listing `changes` as written, merging nothing,
    /// as after an upload whose merge the test made itself (Dispatch wire 7.4.14). For tests
    /// of what an app does with the transition.
    ///
    /// # Errors
    ///
    /// As [`ScriptedDispatch::signer_op`].
    #[cfg(test)]
    pub(crate) fn chain_upload(&self, by: [u8; 16], changes: Value) -> Result<(), ScriptError> {
        let mut inner = self.lock();
        let at = inner.now();
        inner.service_transition(ServiceTransition::Upload {
            by,
            changes,
            proofs: 0,
            at,
        })?;
        Ok(())
    }

    /// Move `app`'s cursor to `seq`, in a batch of its own, as a submitted `cursor.set` does
    /// (Dispatch wire 6.2). For tests of what a cursor move changes.
    ///
    /// # Errors
    ///
    /// As [`ScriptedDispatch::signer_op`].
    #[cfg(test)]
    pub(crate) fn move_cursor(&self, app: [u8; 16], seq: u64) -> Result<(), ScriptError> {
        let mut inner = self.lock();
        let generation = inner.tip.generation;
        let (status, body) = inner.submit(Some(app), &[], Some(Position { generation, seq }))?;
        if status != 200 {
            return Err(ScriptError::Refused { status, body });
        }
        Ok(())
    }

    /// `app`'s `keys_through` as `GET /apps` shows it (Dispatch wire 7.4.12). For tests.
    #[cfg(test)]
    pub(crate) fn keys_through_of(&self, app: &[u8; 16]) -> Option<u64> {
        self.lock().keys_through(app)
    }

    /// The feed items `app` is shown, in order, read page by page through the feed route
    /// itself (Dispatch wire 3.8, 7.4.4, 7.5), so a test judges what the route shows, with the
    /// certificate the route checks the app against; the read isn't counted against a
    /// scripted feed limit. Empty for an app the route refuses. For tests of what the fake
    /// shows each app.
    #[cfg(test)]
    pub(crate) fn shown(&self, app: [u8; 16]) -> Vec<Value> {
        let mut inner = self.lock();
        let reads = inner.feed_reads;
        let mut items = Vec::new();
        let mut query = String::new();
        loop {
            let (status, page) = inner.feed(Some(app), &query);
            if status != 200 {
                break;
            }
            if let Some(shown) = page["items"].as_array() {
                items.extend(shown.iter().cloned());
            }
            match (page["more"].as_bool(), page["next"].as_str()) {
                (Some(true), Some(next)) => query = format!("after={next}"),
                _ => break,
            }
        }
        inner.feed_reads = reads;
        items
    }

    /// Chain an operation without checking it, as a faulty service does, and store a key
    /// bundle part or a renewed certificate it carries, so the feed shows that item in full
    /// to its readers; nothing else is applied, so an unchecked `record.put`, `claim` or
    /// `app.put` has no current document and shows as a stub to every app. For tests of what
    /// an app does with an item a compliant Dispatch refuses.
    #[cfg(test)]
    pub(crate) fn chain_unchecked(
        &self,
        writer: &impl Signs,
        app_id: Option<[u8; 16]>,
        kind: OpKind,
    ) -> Result<u64, ScriptError> {
        let mut inner = self.lock();
        let account = inner.identity.public();
        let generation = inner.tip.generation;
        let ops = sign_batch(
            writer,
            &account,
            app_id,
            generation,
            random_batch_id()?,
            vec![(vec![], kind)],
        )?;
        for op in &ops {
            let body = op.body();
            if let OpKind::KeyBundlePut(put) = &body.kind {
                let seq = inner.seq + 1;
                let parts = inner.bundles.entry(put.target_app_id).or_default();
                parts.push((put.clone(), seq));
            }
            if let OpKind::CertPut {
                target_app_id,
                cert,
            } = &body.kind
            {
                let renewed = AppCert::verify(cert, &account)?;
                inner.apps.entry(*target_app_id).or_default().renewed = Some(renewed);
            }
            let object = body
                .kind
                .proof_object(body.app_id.as_ref())
                .ok_or_else(|| missing("an operation without a proof object"))?;
            inner.chain_item(
                ItemType::Op,
                op.signed().clone(),
                op.item_hash()?,
                Some(body.batch),
                &object,
                &ProofState::Deny { denied: false },
                Readers::of_op(&body.kind, body.app_id.as_ref()),
            )?;
        }
        Ok(inner.seq)
    }

    /// Roll the chain back to `seq`, the mark with it, as a faulty service that signs behind
    /// the heads it gave out: everything after it is gone, and the tip is as it was. For
    /// tests of what an app catches itself; [`ScriptedDispatch::restore_to`] keeps the mark.
    #[cfg(test)]
    pub(crate) fn roll_back_to(&self, seq: u64) {
        self.restore_to(seq);
        let mut inner = self.lock();
        let (tip, state_version, state_tag) = (inner.tip, inner.state_version, inner.state_tag);
        if let marks::MarkSlot::At(mark) = &mut inner.marks.slot {
            mark.generation = tip.generation;
            mark.seq = tip.seq;
            mark.chain_hash = tip.chain_hash;
            mark.state_version = state_version;
            mark.state_tag = state_tag;
        }
    }

    /// Every operation applied, in order.
    pub fn applied(&self) -> Vec<SignedOp> {
        self.lock().applied.clone()
    }

    /// How many record writes the batches sent to this Dispatch held, applied or not.
    #[cfg(test)]
    pub(crate) fn record_writes_sent(&self) -> usize {
        self.lock().record_writes_sent
    }

    /// What the Dispatch holds for `app`; empty for an app it never saw.
    pub fn app(&self, app: &[u8; 16]) -> DispatchApp {
        self.lock().apps.get(app).cloned().unwrap_or_default()
    }

    /// The chain tip's `seq`.
    pub fn tip_seq(&self) -> u64 {
        self.lock().tip.seq
    }

    /// The last `seq` of the account's sequence.
    pub fn seq(&self) -> u64 {
        self.lock().seq
    }

    /// Whether admission is staged after a provider loss (Dispatch spec 12.6 step 2).
    pub fn admission_staged(&self) -> bool {
        self.lock().admission_staged
    }

    /// The generation the Dispatch's account serves.
    pub fn generation(&self) -> u64 {
        self.lock().tip.generation
    }

    /// The newest own `identity.json` delivered.
    pub fn identity_doc(&self) -> Option<IdentityDoc> {
        self.lock().doc.clone()
    }
}

impl Inner {
    /// An own app's request passed authentication: its last-seen time (Dispatch wire 7.4.12).
    /// The scripted Dispatch takes an app with a record, not revoked, departed or kept, as
    /// authenticated; the service sees no other.
    fn seen(&mut self, request: &Request) {
        if self.seen_at_arrival
            || pubky_dispatch_core::http::is_public_read(&request.method, &request.path_and_query)
        {
            return;
        }
        let Some(app) = request
            .header(header::APP)
            .and_then(|text| app_id_decode(text).ok())
        else {
            return;
        };
        let now = self.now();
        let kept = self.kept_app_ids.contains(&app);
        if let Some(held) = self.apps.get_mut(&app)
            && held.record.is_some()
            && !held.departed
            && !kept
        {
            held.last_seen = Some(now);
        }
    }

    fn now(&self) -> u64 {
        self.clock.now_ms()
    }

    /// The batch proofs' sweep (Dispatch wire 6.4 step 5, 9.1): the proofs of every batch past
    /// `BATCH_PROOFS_MS` go, from the stored record, so a retry is answered `409 conflict` and
    /// the kept proofs no longer name their generation. The record stays.
    fn sweep_batch_proofs(&mut self) {
        let now = self.now();
        for record in self.batches.values_mut() {
            if record.proofs_expired(now, BATCH_PROOFS_MS) {
                record.proofs = None;
            }
        }
    }

    /// The retention sweep (Dispatch wire 7.4.4, 9.1): a checkpoint signed once enough chain
    /// items may go, and the stubs behind it dropped, oldest first. A stub may go once it is
    /// `cursor_hold_ms` old, or every current app (`current_app_ids`) has moved its cursor
    /// past it; a registered app that hasn't moved its cursor yet holds every stub, as at
    /// the service, which keeps no registration `seq`, and one not registered holds none.
    /// It never cuts inside a batch. Nothing goes while the account is frozen, staged or erased.
    fn sweep_chain(&mut self) {
        let Some(retention) = self.retention else {
            return;
        };
        if self.frozen.is_some() || self.staged || !self.hosts() {
            return;
        }
        if self.doc.is_none() {
            return;
        }
        let now = self.now();
        // The current apps, as the inbox's retention counts them (`current_app_ids`).
        let holders: Vec<(u64, Option<u64>)> = self
            .current_app_ids()
            .iter()
            .filter_map(|app| self.apps.get(app))
            .map(|app| (app.cursor, app.record_at))
            .collect();
        let holds = |seq: u64, at: u64| {
            at.saturating_add(retention.cursor_hold_ms) > now
                && holders
                    .iter()
                    .any(|(cursor, joined)| *cursor < seq && (*cursor > 0 || joined.is_some()))
        };
        // The newest chain item that may go and ends a batch, or is of none; the head never
        // goes. The items that may go past the latest checkpoint are counted whether or not
        // their batch ends in the look, as at the service.
        let checkpointed = self.checkpoint.as_ref().map_or(0, |c| c.seq);
        let mut cut: Option<ChainTip> = None;
        let mut may_go = 0u64;
        let mut left_in_batch = 0;
        let mut looked = 0;
        for item in &self.items {
            let Item::Chain { seq, stub, .. } = item else {
                continue;
            };
            if *seq <= self.dropped_through {
                continue;
            }
            looked += 1;
            if looked > retention.per_request || *seq >= self.tip.seq {
                break;
            }
            let Ok(envelope) = ChainEnvelope::parse(&stub.envelope) else {
                break;
            };
            if holds(*seq, envelope.server_time) {
                break;
            }
            if *seq > checkpointed {
                may_go += 1;
            }
            let ends = match envelope.batch {
                Some(batch) => {
                    if left_in_batch == 0 {
                        left_in_batch = batch.count;
                    }
                    left_in_batch = left_in_batch.saturating_sub(1);
                    left_in_batch == 0
                }
                None => true,
            };
            if ends {
                cut = Some(ChainTip {
                    generation: envelope.generation,
                    seq: *seq,
                    chain_hash: stub.chain_hash,
                });
            }
        }
        if retention.at_head {
            let added = self
                .items
                .iter()
                .filter(|item| matches!(item, Item::Chain { seq, .. } if *seq > checkpointed))
                .count();
            if u64::try_from(added).unwrap_or(u64::MAX) >= retention.checkpoint_behind {
                self.checkpoint = Some(SignedHead::sign(
                    &self.service,
                    &self.identity.public(),
                    &self.tip,
                ));
            }
        } else if let Some(cut) =
            cut.filter(|cut| may_go >= retention.checkpoint_behind && cut.seq > checkpointed)
        {
            self.checkpoint = Some(SignedHead::sign(
                &self.service,
                &self.identity.public(),
                &cut,
            ));
        }
        // Behind the latest checkpoint, what the rule lets go.
        let through = cut
            .map_or(0, |c| c.seq)
            .min(self.checkpoint.as_ref().map_or(0, |c| c.seq));
        self.dropped_through = self.dropped_through.max(through);
    }

    /// `app` departed: it stops being reachable (Dispatch wire 7.4.10).
    fn unreachable(&mut self, app: &[u8; 16]) {
        self.directory_version += 1;
        if self.reachable_since.remove(app).is_some() {
            self.apps_version += 1;
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.count_change();
        self.versions
            .push((self.seq, self.state_version, self.state_tag));
        // The account changes: the held reads look again.
        self.wake_held();
        self.seq
    }

    /// Count a change of the account's state, with a fresh tag (Dispatch wire 7.3, "The
    /// state").
    pub(super) fn count_change(&mut self) {
        self.state_version = self.state_version.saturating_add(1);
        self.tags_made = self.tags_made.saturating_add(1);
        self.state_tag = self.tags_made;
        if let marks::MarkSlot::At(mark) = &self.marks.slot {
            self.state_history
                .retain(|version, _| *version >= mark.state_version);
        }
        self.state_history
            .insert(self.state_version, (self.state_tag, self.creation_origin));
    }

    /// Wake every held feed read, to look again.
    fn wake_held(&mut self) {
        for (_, waker) in self.held.drain(..) {
            waker.wake();
        }
    }

    /// Whether the feed has an item past `after` to show own app `app`, whole or as a stub:
    /// a read with `wait` is held while it has none (Dispatch wire 7.4.4).
    fn shows_after(&self, app: [u8; 16], cert: &AppCert, after: u64) -> bool {
        self.items
            .iter()
            .filter(|item| item.seq() > after)
            .any(|item| self.show(item, app, Some(cert)).is_some())
    }

    fn head(&self) -> SignedHead {
        SignedHead::sign(&self.service, &self.identity.public(), &self.tip)
    }

    /// An answer under the Dispatch's one key. One to an own app or the signer carries the head
    /// in `Dispatch-Head`, refusals included, once the request verified: never on a `401`,
    /// answered before that, nor to an enrollment or an erasure (Dispatch wire 7.1).
    fn respond(&self, request: &Request, status: u16, body: &Value) -> Response {
        let own =
            request.header(header::IDENTITY) == Some(pubky_id(&self.identity.public()).as_str());
        let path = request.path_and_query.as_str();
        let head = (own
            && status != 401
            && !path.ends_with("/enroll")
            && !path.ends_with("/erase")
            && !pubky_dispatch_core::http::is_public_read(&request.method, path))
        .then(|| self.head().to_header());
        self.respond_signed(
            &self.service,
            request,
            status,
            body,
            self.now(),
            head.as_deref(),
        )
    }

    /// A `Dispatch-Timestamp` more than 5 minutes from the time base, at an account the Dispatch
    /// holds, is `401 stale_timestamp` (Dispatch wire 7.1, 7.6): `current.server_time` is the
    /// time base, for the retry's timestamp, and `Dispatch-Server-Time` the last time stamped,
    /// since the refusal, answered before the account's lock, commits nothing (Dispatch wire
    /// 7.1 Timestamp). A request that passes stamps the time. A missing or unparsable
    /// timestamp isn't checked.
    fn stale_timestamp(&mut self, request: &Request) -> Option<Response> {
        if !self.hosts() {
            return None;
        }
        let now = self.now();
        let stale = request
            .header(header::TIMESTAMP)
            .and_then(|text| pubky_dispatch_core::time::parse_rfc3339(text).ok())
            .is_some_and(|at| at.abs_diff(now) > pubky_dispatch_core::records::CLOCK_TOLERANCE_MS);
        if !stale {
            self.stamped_ms = self.stamped_ms.max(now);
            return None;
        }
        let (status, body) = bad(
            ErrorCode::StaleTimestamp,
            "Dispatch wire 7.1: the timestamp is more than 5 minutes from the service's time",
            json!({ "server_time": rfc3339(now) }),
        );
        Some(self.respond_at(&self.service, request, status, &body, self.stamped_ms))
    }

    fn respond_with(
        &self,
        key: &SigningKey,
        request: &Request,
        status: u16,
        body: &Value,
    ) -> Response {
        self.respond_at(key, request, status, body, self.now())
    }

    /// An answer whose `Dispatch-Server-Time` is `at`.
    fn respond_at(
        &self,
        key: &SigningKey,
        request: &Request,
        status: u16,
        body: &Value,
        at: u64,
    ) -> Response {
        self.respond_signed(key, request, status, body, at, None)
    }

    /// An answer whose `Dispatch-Server-Time` is `at`, carrying `head` as its `Dispatch-Head`;
    /// the response signature covers `request` as received, its body read whole, the server
    /// time, the head field and the body (Dispatch wire 7.1).
    fn respond_signed(
        &self,
        key: &SigningKey,
        request: &Request,
        status: u16,
        body: &Value,
        at: u64,
        head: Option<&str>,
    ) -> Response {
        self.respond_bound(key, request, status, body, at, head, true)
    }

    /// Shared refusal before ordinary dispatch or held-read arrival effects (Dispatch
    /// account binding 1, wire 7.3).
    fn preflight_refusal(&self, request: &Request) -> Option<Response> {
        self.refused_as_received(request)
            .or_else(|| self.ordinary_binding_refusal(request))
    }

    /// The refusals the service gives a request as it arrives, before anything else, signed
    /// with the service key and without a head, as the service signs them: a body over its
    /// call's cap, `413 too_large` over the empty body field, since the body isn't read; a
    /// signed request header sent more than once, or present with a value empty or not
    /// printable ASCII, `400 bad_request`, but at the public read, which uses none (Dispatch
    /// wire 7.1 "Each header once, as text").
    fn refused_as_received(&self, request: &Request) -> Option<Response> {
        let at = self.now();
        if let Some(cap) =
            pubky_dispatch_core::http::body_cap(&request.method, &request.path_and_query)
            && request.body.len() > cap
        {
            let (status, body) = bad(
                ErrorCode::TooLarge,
                "Dispatch wire 7.1: the body is over its call's cap",
                Value::Null,
            );
            return Some(self.respond_bound(
                &self.service,
                request,
                status,
                &body,
                at,
                None,
                false,
            ));
        }
        let received = pubky_dispatch_core::http::ReceivedHeaders::of(
            request
                .headers
                .iter()
                .map(|header| (header.name.as_str(), header.value.as_bytes())),
        );
        if let Some(reason) = received.broken_rule()
            && !pubky_dispatch_core::http::is_public_read(&request.method, &request.path_and_query)
        {
            let (status, body) = bad(
                ErrorCode::BadRequest,
                &format!("Dispatch wire {reason}"),
                Value::Null,
            );
            return Some(self.respond_bound(&self.service, request, status, &body, at, None, true));
        }
        None
    }

    /// [`Inner::respond_signed`], the body field the body's hash where `body_read`, else
    /// empty, for an answer given before the body is read (Dispatch wire 7.1).
    #[allow(clippy::too_many_arguments)]
    fn respond_bound(
        &self,
        key: &SigningKey,
        request: &Request,
        status: u16,
        body: &Value,
        at: u64,
        head: Option<&str>,
        body_read: bool,
    ) -> Response {
        let bytes = body.to_string().into_bytes();
        let server_time = rfc3339(at);
        let sent = SentRequest::of(request);
        let signature = sign_response(
            key,
            &ResponseParts {
                status,
                request: sent.received(body_read),
                server_time: &server_time,
                head,
                body: &bytes,
            },
        );
        let mut headers = vec![
            Header::new(header::SERVICE_SIGNATURE, &b64(&signature)),
            Header::new(header::SERVER_TIME, &server_time),
        ];
        if let Some(head) = head {
            headers.push(Header::new(header::HEAD, head));
        }
        // A `429` repeats its body's `retry_after` in `Retry-After` (Dispatch wire 7.1, 7.6).
        if let Some(seconds) = body
            .get("retry_after")
            .and_then(Value::as_u64)
            .filter(|_| status == 429)
        {
            headers.push(Header::new(header::RETRY_AFTER, &seconds.to_string()));
        }
        Response {
            status,
            headers,
            body: bytes,
        }
    }

    /// Append one chain item and its proof.
    #[allow(clippy::too_many_arguments)]
    fn chain_item(
        &mut self,
        item_type: ItemType,
        item: SignedDoc,
        hash: [u8; 32],
        batch: Option<BatchRef>,
        object: &str,
        state: &ProofState,
        readers: Readers,
    ) -> Result<SignedDoc, ScriptError> {
        let seq = self.next_seq();
        let now = self.now();
        let (stub, tip) = self.tip.append(seq, now, item_type, hash, batch)?;
        self.tip = tip;
        self.tips.push(tip);
        let proof = TransitionProof::sign(
            &self.service,
            &self.identity.public(),
            ProofBody::new(stub.clone(), object.to_owned(), state),
        )?;
        self.items.push(Item::Chain {
            seq,
            stub,
            item_type,
            item,
            proof: Some(proof.signed().clone()),
            readers,
        });
        Ok(proof.signed().clone())
    }

    /// Revoke `app` (Dispatch spec 12.2 step 1): its proof, or `None` for an app revoked or
    /// departed already.
    pub(crate) fn revoke(&mut self, app: [u8; 16]) -> Result<Option<SignedDoc>, ScriptError> {
        if self.apps.get(&app).is_some_and(|a| a.departed) {
            return Ok(None);
        }
        let at = self.now();
        let was = self.current_app_ids();
        let held = self.apps.entry(app).or_default();
        held.departed = true;
        held.revoked_at = Some(at);
        self.unreachable(&app);
        let proof = self.service_transition(ServiceTransition::Revoke { app_id: app, at })?;
        // After its chain item (Dispatch wire 7.4.4).
        self.after_departure(was);
        // An app the newest document lists in neither list goes at once (Dispatch wire 9.1).
        self.purge_removed(Some(&[app]));
        Ok(Some(proof))
    }

    /// `app` leaves (Dispatch spec 12.3): the `leave` transition's proof, or `None` for an app
    /// revoked or departed already.
    pub(crate) fn leave(&mut self, app: [u8; 16]) -> Result<Option<SignedDoc>, ScriptError> {
        if self.apps.get(&app).is_some_and(|a| a.departed) {
            return Ok(None);
        }
        let at = self.now();
        let epoch = self.doc.as_ref().map_or(0, IdentityDoc::data_epoch);
        let was = self.current_app_ids();
        let held = self.apps.entry(app).or_default();
        held.departed = true;
        held.departed_at = Some((at, epoch));
        self.unreachable(&app);
        let proof = self.service_transition(ServiceTransition::Leave { app_id: app, at })?;
        // After its chain item (Dispatch wire 7.4.4).
        self.after_departure(was);
        Ok(Some(proof))
    }

    fn service_transition(
        &mut self,
        transition: ServiceTransition,
    ) -> Result<SignedDoc, ScriptError> {
        let signed = transition.sign(&self.service, &self.identity.public())?;
        let hash = item_hash(ItemType::Service, &signed.doc_bytes()?);
        let object = transition.proof_object().unwrap_or_default();
        let state = ProofState::Service(transition.to_value());
        let readers = match transition {
            ServiceTransition::ReplyAdd { .. } => Readers::Permission(Permission::ListsRead),
            ServiceTransition::Revoke { .. }
            | ServiceTransition::Leave { .. }
            | ServiceTransition::Freeze { .. }
            | ServiceTransition::Unfreeze { .. }
            | ServiceTransition::Recovery { .. }
            | ServiceTransition::Admission { .. }
            | ServiceTransition::Upload { .. } => Readers::Every,
        };
        self.chain_item(
            ItemType::Service,
            signed,
            hash,
            None,
            &object,
            &state,
            readers,
        )
    }

    /// The answer an account gives every call `method` `path` makes, before routing: an
    /// erased account's `404`, a staged account's `503 staged` (but for uploads, the
    /// delivery that makes it serve and the erasure), and a
    /// frozen account's `410 moved` for writes.
    fn gate(&self, method: &str, path: &str) -> Option<Answer> {
        if !self.hosts() {
            return Some(marks::not_hosted());
        }
        let upload = method == "POST" && path.contains("recovery/upload");
        // A staged account takes the delivery that makes it serve (Dispatch wire 7.3 step 7).
        let delivery = method == "PUT" && path.ends_with("/identity");
        // And the erasure, which a staged account holding an import refuses (7.4.16).
        let erasure = method == "POST" && path.ends_with("/erase");
        if self.staged && !upload && !delivery && !erasure {
            return Some(bad(ErrorCode::Staged, "staged", json!(null)));
        }
        if let Some(freeze) = &self.frozen
            && frozen_refuses(method, path)
        {
            return Some(bad(ErrorCode::Moved, "moved", json!({ "freeze": freeze })));
        }
        None
    }

    fn route(
        &mut self,
        request: &Request,
        caller: Option<[u8; 16]>,
        rest: &str,
    ) -> Result<Answer, ScriptError> {
        let (route, query) = rest.split_once('?').unwrap_or((rest, ""));
        let Some(app) = caller else {
            return Ok(match (request.method.as_str(), route) {
                ("PUT", "identity") => self.put_identity(&request.body)?,
                ("GET", "apps") => self.apps_answer(),
                ("PUT", "handover") => self.put_handover(&request.body),
                ("GET", "handover") => self.handover_answer(None),
                ("POST", "erase") => self.erase_answer(request),
                ("POST", r) if r.starts_with("apps/") && r.ends_with("/revoke") => {
                    self.revoke_answer(r)?
                }
                ("GET", "directory") => self.directory(),
                ("GET", "identity") => self.identity_answer(),
                ("POST", "recovery/upload") => self.upload(request, None)?,
                ("POST", "recovery/admission") => self.recovery_admission(&request.body)?,
                ("POST", "ops") => self.ops(None, &request.body)?,
                ("GET", "allow") => self.allow_answer(),
                ("GET", "feed") => self.feed(None, query),
                ("PUT", "push") => self.put_push(None, &request.body),
                _ => bad(ErrorCode::NotFound, "no route", json!(null)),
            });
        };
        let me = zbase32_encode(&app);
        let own_keys = format!("apps/{me}/keys");
        let own_leave = format!("apps/{me}/leave");
        Ok(match (request.method.as_str(), route) {
            ("GET", "handover") => self.handover_answer(Some(app)),
            ("POST", "erase") => bad(
                ErrorCode::PermissionMissing,
                "the erasure is the signer's",
                json!(null),
            ),
            ("POST", "ops") => self.ops(caller, &request.body)?,
            ("POST", "inbox") => self.append(request, None, query)?,
            ("GET", "feed") => self.feed(caller, query),
            // For a current app only, as any call of an own app (Dispatch wire 7.2).
            ("GET", "directory") => match self.own_call(&app) {
                Err(refusal) if !self.directory_to_removed => batch::refused(&refusal),
                _ => self.directory(),
            },
            ("GET", "identity") => self.identity_answer(),
            ("POST", "recovery/upload") => self.upload(request, caller)?,
            ("GET", "allow") => self.allow_answer(),
            ("PUT", "push") => self.put_push(caller, &request.body),
            // Only a current app reads its parts or asks for a full bundle; the service
            // answers any other `403 not_current` (Dispatch wire 7.2), and keeps nothing for it.
            (_, r) if r == own_keys && !self.app_current_by(&self.apps, &app, false) => {
                bad(ErrorCode::NotCurrent, "not current", json!(null))
            }
            ("GET", r) if r == own_keys => {
                let parts = self.bundles.get(&app).cloned().unwrap_or_default();
                if parts.is_empty() {
                    return Ok(bad(ErrorCode::NotFound, "none", json!(null)));
                }
                let bundles: Vec<Value> = parts
                    .iter()
                    .map(|(part, seq)| {
                        json!({ "bundle": part.bundle, "seq": seq,
                                "first_epoch": part.first_epoch, "last_epoch": part.last_epoch })
                    })
                    .collect();
                (200, json!({ "bundles": bundles }))
            }
            ("POST", r) if r == own_keys => {
                let now = self.now();
                let Some(held) = self.apps.get_mut(&app) else {
                    return Ok(bad(ErrorCode::NotCurrent, "not current", json!(null)));
                };
                let at = *held.full_requested.get_or_insert(now);
                (200, json!({ "requested": rfc3339(at) }))
            }
            // The leave is the app's latest request past authentication (Dispatch wire 7.4.12
            // `last_seen`), seen before it departs the app.
            ("POST", r) if r == own_leave => {
                // For a current app with an unexpired certificate only, as any call of an own
                // app (Dispatch wire 7.2).
                if let Err(refusal) = self.own_call(&app) {
                    return Ok(batch::refused(&refusal));
                }
                self.seen(request);
                match self.leave(app)? {
                    Some(proof) => (
                        200,
                        json!({ "proofs": [proof], "head": self.head().to_value() }),
                    ),
                    None => bad(ErrorCode::NotCurrent, "departed", json!(null)),
                }
            }
            _ => bad(ErrorCode::NotFound, "no route", json!(null)),
        })
    }

    fn identity_answer(&self) -> Answer {
        let mut answer = json!({ "identity": self.doc.as_ref().map(|d| d.signed().clone()) });
        if let Some(freeze) = &self.frozen {
            answer["freeze"] = json!(freeze);
        }
        (200, answer)
    }

    fn allow_answer(&self) -> Answer {
        (
            200,
            self.allow.clone().unwrap_or_else(|| {
                json!({ "peers": [], "deny": [], "flagged": [],
                        "invite_codes": [] })
            }),
        )
    }

    /// `POST /ops` (Dispatch wire 6.4): the body read, then the batch handler.
    fn ops(&mut self, caller: Option<[u8; 16]>, body: &[u8]) -> Result<Answer, ScriptError> {
        let request = match OpsRequest::parse(body) {
            Ok(request) => request,
            Err(refusal) => return Ok(batch::refused(&refusal)),
        };
        let signed: Vec<SignedDoc> = request.signed().cloned().collect();
        self.record_writes_sent += signed
            .iter()
            .filter_map(|doc| SignedOp::peek(doc).ok())
            .filter(|op| matches!(op.body().kind, OpKind::RecordPut(_)))
            .count();
        self.submit(caller, &signed, request.cursor())
    }

    fn feed(&mut self, caller: Option<[u8; 16]>, query: &str) -> Answer {
        let Some(app) = caller else {
            return bad(ErrorCode::PermissionMissing, "own apps only", json!(null));
        };
        // Visibility is judged with the certificate the app is checked against: a stored
        // renewed one once the newest `identity.json` lists it (Dispatch wire 3.8, 7.5).
        let cert = match self.own_call(&app) {
            Ok(cert) => cert,
            Err(refusal) => match self.checked_cert(&app) {
                Some(cert) if self.feed_to_removed => cert,
                _ => return batch::refused(&refusal),
            },
        };
        if self
            .feed_limit
            .is_some_and(|limit| self.feed_reads >= limit)
        {
            return bad(ErrorCode::Unavailable, "feed read limit", json!(null));
        }
        self.feed_reads += 1;
        // The query as the service reads it (`crates/pubky-dispatch/src/service/feed.rs`,
        // `FeedQuery::parse`): decoded, `after` a position, `limit` 0 to 500 (100 by
        // default) and `wait` at most 25, each digits only, `wait` above 0 refused with
        // `limit=0`. The read was held before it came
        // here, if it had nothing to show.
        let Some(params) = parse_query(query) else {
            return bad(
                ErrorCode::BadRequest,
                "the query doesn't decode",
                json!(null),
            );
        };
        let after = match params.get("after").map(|value| Position::parse(value)) {
            None => 0,
            Some(Ok(position)) => position.seq,
            Some(Err(_)) => return bad(ErrorCode::BadRequest, "after", json!(null)),
        };
        let limit = match params.get("limit").map(|value| decimal(value)) {
            None => 100usize,
            Some(Some(value @ 0..=500)) => usize::try_from(value).unwrap_or(500),
            Some(_) => return bad(ErrorCode::BadRequest, "limit", json!(null)),
        };
        let wait = match params.get("wait").map(|value| feed_wait(value)) {
            None => 0,
            Some(Some(wait)) => wait,
            Some(None) => return bad(ErrorCode::BadRequest, "wait", json!(null)),
        };
        if limit == 0 && wait > 0 {
            return bad(ErrorCode::BadRequest, "wait", json!(null));
        }
        let mut items = Vec::new();
        let mut last = after;
        let mut truncated = false;
        let mut bytes = 0usize;
        // A batch's items go together: a page never ends inside one (Dispatch wire 7.4.4).
        let mut groups: Vec<Vec<&Item>> = Vec::new();
        for item in self.items.iter().filter(|item| item.seq() > after) {
            match groups.last_mut() {
                Some(group)
                    if item.batch().is_some()
                        && group.last().and_then(|held| held.batch()) == item.batch() =>
                {
                    group.push(item);
                }
                _ => groups.push(vec![item]),
            }
        }
        // A page with no items covers no position: it ends where it starts, `more` when
        // anything follows (Dispatch wire 7.4.4).
        if limit == 0 {
            groups.clear();
            truncated = after < self.seq;
        }
        let window = after.saturating_add(self.positions_per_page);
        for (scanned, group) in groups.into_iter().enumerate() {
            if group.first().is_some_and(|item| item.seq() > window) {
                break;
            }
            if items.len() >= limit || self.max_page_scan.is_some_and(|max| scanned >= max) {
                truncated = true;
                break;
            }
            let shown: Vec<Value> = group
                .iter()
                .filter_map(|item| self.show(item, app, Some(&cert)))
                .collect();
            let size: usize = shown.iter().map(|value| value.to_string().len()).sum();
            // The byte budget ends a page before a group that would pass it, but the page's
            // first item or batch is shown whatever its size.
            if !items.is_empty() && bytes.saturating_add(size) > self.max_page_bytes {
                truncated = true;
                break;
            }
            bytes = bytes.saturating_add(size);
            if let Some(item) = group.last() {
                last = item.seq();
            }
            items.extend(shown);
        }
        if !truncated && limit > 0 {
            last = last.max(self.seq.min(window));
            truncated = last < self.seq;
        }
        // The `seq` of the reader's own cursor, 0 before its first move, as the service
        // reports it (Dispatch spec 8.3, wire 7.4.4).
        let cursor = self.apps.get(&app).map_or(0, |held| held.cursor);
        let mut page = json!({
            "items": items,
            "next": format!("{}:{last}", self.tip.generation),
            "scanned_through": last,
            "more": truncated,
            "cursor": cursor,
            "head": self.head().to_value(),
        });
        if let Some(checkpoint) = &self.checkpoint {
            page["checkpoint"] = checkpoint.to_value();
        }
        if let Some(freeze) = &self.frozen {
            page["freeze"] = json!(freeze);
        }
        // The reader's feed read ends its lagging mark, unless it reads no entry (Dispatch wire
        // 7.4.4).
        if limit > 0
            && let Some(held) = self.apps.get_mut(&app)
        {
            held.lagging = false;
        }
        (200, page)
    }

    /// Whether own app `app`, checked against `cert`, reads chain item `seq` in full: it is
    /// among the item's `readers`, and the item's document is still the current one (Dispatch
    /// wire 7.5).
    fn reads_in_full(
        &self,
        readers: &Readers,
        seq: u64,
        app: [u8; 16],
        cert: Option<&AppCert>,
    ) -> bool {
        let holds = |permission| cert.is_some_and(|c| c.has_permission(permission));
        match readers {
            Readers::Every => true,
            Readers::Permission(permission) => holds(*permission),
            Readers::ListsOrReplies => holds(Permission::ListsRead) || holds(Permission::ReplyAdd),
            Readers::Claim(key) => {
                holds(Permission::ClaimsRead)
                    && <[u8; 32]>::try_from(key.as_slice())
                        .is_ok_and(|key| self.shared.claim_entry_current(&key, seq))
            }
            Readers::Record(key) => self.shared.records.get(key).is_some_and(|held| {
                held.seq == seq
                    && cert.is_some_and(|c| c.holds_scope(&held.state.policy.read_scope))
            }),
            Readers::Bundle(target) => {
                *target == app
                    && self
                        .bundles
                        .get(target)
                        .is_some_and(|parts| parts.iter().any(|(_, at)| *at == seq))
            }
            Readers::AppRecord(writer, record) => writer.is_some_and(|writer| {
                self.apps
                    .get(&writer)
                    .is_some_and(|held| held.record.as_ref() == Some(record))
            }),
            Readers::RenewedCert(target, renewed) => self
                .apps
                .get(target)
                .and_then(|held| held.renewed.as_ref())
                .is_some_and(|held| held.signed() == renewed),
        }
    }

    /// An entry ID for the item at `seq`: with the first generation of the sequence it stands
    /// through a move and a key change in place, and no other sequence repeats it.
    fn entry_id(&self, seq: u64) -> String {
        let first = self.sequence_from.unwrap_or(self.tip.generation);
        b64(&((u128::from(first) << 64) | u128::from(seq)).to_be_bytes())
    }

    /// How `item` shows to own app `app`, checked against `cert` (Dispatch wire 7.5); `None`
    /// for an item it isn't shown at all.
    fn show(&self, item: &Item, app: [u8; 16], cert: Option<&AppCert>) -> Option<Value> {
        Some(match item {
            Item::Entry {
                seq,
                sender,
                cert,
                accepted_at,
                envelope,
                targets,
                invite_code_hash,
            } => {
                if !targets.contains(&app) {
                    return None;
                }
                json!({ "type": "entry", "seq": seq,
                        "entry_id": self.entry_id(*seq), "sender": pubky_id(sender),
                        "cert": cert, "accepted_at": rfc3339(*accepted_at),
                        "invite_code_hash": invite_code_hash.as_ref().map(|hash| b64(hash)),
                        "envelope": b64(envelope) })
            }
            Item::Chain {
                seq,
                stub,
                item_type,
                item,
                proof,
                readers,
            } => {
                if *seq <= self.dropped_through {
                    return None;
                }
                if !self.reads_in_full(readers, *seq, app, cert) {
                    return Some(json!({ "type": "stub", "seq": seq, "stub": stub.to_value() }));
                }
                let mut value = json!({ "type": "chain", "seq": seq, "stub": stub.to_value(),
                                        "item_type": item_type.as_str(), "item": item });
                if let Some(proof) = proof
                    && *item_type == ItemType::Op
                {
                    value["proof"] = json!(proof);
                }
                value
            }
            Item::Unreadable {
                seq,
                entry_id,
                sender,
                accepted_at,
                ..
            } => json!({ "type": "unreadable", "seq": seq, "entry_id": entry_id,
                         "sender": pubky_id(sender), "accepted_at": rfc3339(*accepted_at) }),
            Item::Missed {
                seq,
                app: of,
                entries,
                from,
                until,
            } => {
                // The lagging app it was made for alone is shown it (Dispatch wire 7.5).
                if of.is_some_and(|of| of != app) {
                    return None;
                }
                // A scripted item whose times don't parse ([`ScriptedDispatch::push_missed_unparsable`]).
                let time = |at: u64| {
                    if at == UNPARSABLE_TIME {
                        json!("not a time")
                    } else {
                        json!(rfc3339(at))
                    }
                };
                json!({ "type": "missed", "seq": seq, "entries": entries,
                        "accepted_from": time(*from), "accepted_until": time(*until) })
            }
        })
    }

    fn mint(&mut self) -> SigningKey {
        self.minted += 1;
        let seed = format!("push/{}/{}", self.minted, b64(&self.service.to_bytes()));
        SigningKey::from_bytes(blake3::hash(seed.as_bytes()).as_bytes())
    }

    /// `POST /recovery/upload` (Dispatch wire 7.4.14): kept, and answered as the account
    /// stands: staged, recovering, or serving after a move.
    fn upload(
        &mut self,
        request: &Request,
        caller: Option<[u8; 16]>,
    ) -> Result<Answer, ScriptError> {
        // In the service's order: the caller's own checks, then the stage, then the body
        // (Dispatch wire 7.2, 7.4.14). A staged service takes an app's evidence before the app
        // registers there (Dispatch spec 12.5 step 3).
        let Some(app) = caller else {
            return Ok(bad(
                ErrorCode::PermissionMissing,
                "an own app uploads",
                json!(null),
            ));
        };
        // An upload from an app the Dispatch holds a record for takes its slot of the hour
        // here, before the caller's own checks and the stage, as the service takes it once
        // the request verifies: one answered `403 not_current` or `404` counts too (Dispatch
        // wire 7.4.14, 9.4). The `429` itself comes last in the answer order.
        let limited = match self.apps.get(&app) {
            Some(held) if held.cert.is_some() => self.take_upload_slot(app),
            _ => None,
        };
        let cert = if self.staged {
            None
        } else {
            match self.own_call(&app) {
                Ok(cert) => Some(cert),
                Err(refusal) => return Ok(batch::refused(&refusal)),
            }
        };
        // Neither after a provider loss nor in a move (Dispatch wire 7.4.14 "Which stage").
        if !self.staged && self.recovery_from.is_none() && self.continued_from.is_none() {
            return Ok(bad(
                ErrorCode::NotFound,
                "neither after a provider loss nor in a move",
                json!(null),
            ));
        }
        let read = serde_json::from_slice::<Value>(&request.body);
        let with_cert = request.header(header::CERT).is_some();
        // After a provider loss the upload's slot is taken before its body is read, so one
        // that doesn't read counts too (Dispatch wire 7.4.14, 9.4).
        if let (false, Some(recovery_from), Some(cert)) = (self.staged, self.recovery_from, cert) {
            if let Ok(body) = read {
                self.uploads.push((body, with_cert));
            }
            return self.loss_upload(&request.body, app, &cert, recovery_from, limited);
        }
        let Ok(body) = read else {
            return Ok(bad(ErrorCode::BadRequest, "upload", json!(null)));
        };
        let count = |name: &str| body[name].as_array().map_or(0, Vec::len) as u64;
        let (heads, proofs) = (count("heads"), count("proofs"));
        self.uploads.push((body.clone(), with_cert));
        if self.staged {
            return Ok((200, json!({ "heads": heads, "proofs": proofs })));
        }
        let changes = json!({ "records": [], "divergent": [], "claims": [],
                              "divergent_claims": [], "unverified": 0, "distrusted": 0,
                              "refused": 0, "heads": heads,
                              "lists": body.get("lists").is_some() });
        Ok((
            200,
            json!({ "heads": heads, "proofs": proofs, "merged": changes,
                    "head": self.head().to_value() }),
        ))
    }

    /// Take `app`'s slot of `uploads_per_app_per_hour` in the hour of the Dispatch's clock
    /// (Dispatch wire 9.4): `None` when it got one, else the seconds to the next hour. An
    /// upload past the limit takes none.
    fn take_upload_slot(&mut self, app: [u8; 16]) -> Option<u64> {
        let (now, hour_ms) = (self.now(), 3_600_000);
        let hour = now / hour_ms;
        let count = self.upload_counts.entry(app).or_insert((hour, 0));
        if count.0 < hour {
            *count = (hour, 0);
        }
        if count.1 >= self.uploads_per_app_per_hour {
            let next = count.0.saturating_add(1).saturating_mul(hour_ms);
            return Some(next.saturating_sub(now).div_ceil(1000).max(1));
        }
        count.1 += 1;
        None
    }

    /// Whether `app` has taken a slot of `uploads_per_app_per_hour`, in any hour.
    #[cfg(test)]
    pub(crate) fn upload_counts_of(&self, app: &[u8; 16]) -> bool {
        self.upload_counts.contains_key(app)
    }

    /// An upload after the loss of generation `recovery_from` (Dispatch wire 7.4.14), checked
    /// by the core and merged as the service merges it, ending staged admission for
    /// kept peers from an app holding `lists.manage`: one `upload` transition, and `{ result,
    /// proof, head }`.
    fn loss_upload(
        &mut self,
        body: &[u8],
        app: [u8; 16],
        cert: &AppCert,
        recovery_from: u64,
        limited: Option<u64>,
    ) -> Result<Answer, ScriptError> {
        // The refusals in the wire's order: the body, the caller's permission, the rate limit,
        // the deny list's room.
        let upload = match UploadBody::parse(body).and_then(|upload| {
            upload.check_permissions(cert)?;
            Ok(upload)
        }) {
            Ok(upload) => upload,
            Err(refusal) => return Ok(batch::refused(&refusal)),
        };
        if let Some(retry_after) = limited {
            let mut limited = bad(ErrorCode::RateLimited, "recovery uploads", json!(null));
            limited.1["retry_after"] = json!(retry_after);
            return Ok(limited);
        }
        if let Err(refusal) = self.shared.deny_room(upload.lists.as_ref()) {
            return Ok(batch::refused(&refusal));
        }
        let now = self.now();
        let removed = self
            .doc
            .as_ref()
            .map_or(&[][..], |doc| doc.body().removed.as_slice());
        let renewed = self
            .doc
            .as_ref()
            .map_or(&[][..], |doc| doc.body().renewed.as_slice());
        let identity = self.identity.public();
        let cx = UploadContext {
            identity: &identity,
            recovery_from,
            removed,
            renewed,
        };
        let mut checked = check_upload(&upload, &cx);
        let mut changes = UploadChanges {
            unverified: checked.unverified,
            distrusted: checked.distrusted,
            heads: checked.heads,
            ..UploadChanges::default()
        };
        self.shared
            .review_record_uploads(&mut checked, &upload, &cx, &mut changes)?;
        // The transition's `seq`, the next: a record taken from the upload is at it.
        let seq = self.seq + 1;
        let claims_before = self.shared.claims.clone();
        self.shared.merge_upload(
            &checked,
            upload.lists.as_ref(),
            &self.ops_limits,
            pubky_dispatch_core::ops::Position {
                generation: self.tip.generation,
                seq,
            },
            now,
            &mut changes,
        )?;
        self.purge_released(&claims_before);
        if upload.ends_staged_admission(cert) {
            self.admission_staged = false;
        }
        let proof = self.service_transition(ServiceTransition::Upload {
            by: app,
            changes: changes.to_value(),
            proofs: checked.proofs,
            at: now,
        })?;
        Ok((
            200,
            json!({ "result": changes.to_value(), "proof": proof,
                    "head": self.head().to_value() }),
        ))
    }

    /// `PUT /push` (Dispatch wire 8.1), as the service answers it: the body through the core's
    /// checks (`400`), the caller an own app (`403 permission_missing` for the signer) that
    /// is current (`403 not_current`), then 8.1's cases. The relay's host isn't resolved.
    fn put_push(&mut self, caller: Option<[u8; 16]>, body: &[u8]) -> Answer {
        let Some(app) = caller else {
            return bad(
                ErrorCode::PermissionMissing,
                "only the account's own apps make this call",
                json!(null),
            );
        };
        if !self.app_current_by(&self.apps, &app, false) {
            return bad(ErrorCode::NotCurrent, "not current", json!(null));
        }
        let body = match pubky_dispatch_core::http::parse_push_body(body) {
            Ok(body) => body,
            Err(error) => return bad(ErrorCode::BadRequest, &error.to_string(), json!(null)),
        };
        let current = self
            .push
            .get(&app)
            .map(|reg| reg.key.verifying_key().to_bytes());
        let conflict = |current: Option<[u8; 32]>| {
            bad(
                ErrorCode::Conflict,
                "push",
                json!({ "push_key": current.map(|k| b64(&k)) }),
            )
        };
        // An entry sends at most 8 webhooks toward one relay host (8.2): the handles the
        // other apps hold at this one count against them.
        let host = |url: &str| {
            pubky_dispatch_core::net::check_url(url, &pubky_dispatch_core::net::UrlUse::Relay)
                .ok()
                .map(|checked| checked.host)
        };
        let at_host = host(&body.relay_url);
        let held_there: usize = self
            .push
            .iter()
            .filter(|(id, other)| {
                **id != app && at_host.is_some() && host(&other.relay_url) == at_host
            })
            .map(|(_, other)| {
                other
                    .handles
                    .iter()
                    .collect::<std::collections::HashSet<_>>()
                    .len()
            })
            .sum();
        let answer = |reg: &PushReg| {
            (
                200,
                json!({ "relay_url": reg.relay_url, "handles": reg.handles.len(),
                        "push_key": b64(&reg.key.verifying_key().to_bytes()) }),
            )
        };
        match body.push_key {
            None => match (self.push.get(&app).cloned(), body.replaces) {
                (Some(reg), None) if reg.relay_url == body.relay_url => answer(&reg),
                (None, None) => self.new_push(app, body.relay_url, &answer),
                (Some(_), Some(named)) if Some(named) == current => {
                    self.new_push(app, body.relay_url, &answer)
                }
                _ => conflict(current),
            },
            Some(named) => match self.push.get_mut(&app) {
                Some(reg) if Some(named) == current && reg.relay_url == body.relay_url => {
                    let listed = body
                        .handles
                        .iter()
                        .collect::<std::collections::HashSet<_>>();
                    if held_there + listed.len() > 8 {
                        return bad(
                            ErrorCode::BadRequest,
                            "more than 8 handles at one relay host across the account's apps",
                            json!(null),
                        );
                    }
                    reg.handles = body.handles;
                    let reg = reg.clone();
                    answer(&reg)
                }
                _ => conflict(current),
            },
        }
    }

    /// A new registration of `app` at `relay_url`, with a newly minted push key, replacing
    /// any it held (Dispatch wire 8.1).
    fn new_push(
        &mut self,
        app: [u8; 16],
        relay_url: String,
        answer: &dyn Fn(&PushReg) -> Answer,
    ) -> Answer {
        let reg = PushReg {
            relay_url,
            key: self.mint(),
            handles: Vec::new(),
        };
        let out = answer(&reg);
        self.push.insert(app, reg);
        self.count_change();
        out
    }

    /// `GET /directory` (Dispatch wire 7.4.10): the current apps holding a record, in the
    /// order the newest `identity.json` lists them, as the service lists them. Current, not
    /// served: an app whose certificate has expired stays (Dispatch spec 3.4).
    fn directory(&self) -> Answer {
        let listed = self.doc.iter().flat_map(|doc| &doc.body().apps);
        let apps: Vec<Value> = listed
            .filter(|entry| {
                !self.kept_app_ids.contains(&entry.app_id)
                    && self.app_current_by(&self.apps, &entry.app_id, false)
            })
            .filter_map(|entry| {
                let app = self.apps.get(&entry.app_id)?;
                Some(json!({ "app_id": zbase32_encode(&entry.app_id),
                             "record": app.shown_record.as_ref().or(app.record.as_ref())?,
                             "receive_key": app.shown_key.as_ref().or(app.receive_key.as_ref()) }))
            })
            .collect();
        (
            200,
            json!({ "identity": self.doc.as_ref().map(|d| d.signed().clone()),
                    "apps": apps, "directory_version": self.directory_version,
                    "apps_version": self.apps_version }),
        )
    }
}

/// Whether a `POST /ops` body can be an own app's first call (Dispatch wire 7.2): it doesn't
/// parse, which the batch's own checks refuse first (Dispatch wire 6.4 step 2), or an
/// `app.put` of the batch names `app`, as the service looks for it.
fn carries_app_put(body: &[u8], app: &[u8; 16]) -> bool {
    let Ok(parsed) = OpsRequest::parse(body) else {
        return true;
    };
    parsed
        .signed()
        .filter_map(|doc| SignedOp::peek(doc).ok())
        .any(|op| matches!((&op.body().kind, op.body().app_id), (OpKind::AppPut { .. }, Some(id)) if &id == app))
}

#[cfg(test)]
mod tests {
    use pubky_dispatch_core::records::{FreezeBody, Inbox};

    use super::*;
    use crate::testing::{
        AppSpec, ProtocolSpec, START_MS, Seeds, TestHomeserver, TestIdentity, TestSigner,
    };

    #[test]
    fn test_scripted_dispatch_frozen_account_refuses_request_full_bundle() {
        // Dispatch wire 7.3 step 8: a frozen account answers `POST /v1/{id}/apps/{app_id}/keys`
        // with `410 moved` carrying the freeze, while `GET /v1/{id}/apps/{app_id}/keys` goes on.
        let seeds = Seeds::default();
        let signer = TestSigner::new(
            TestIdentity::new(&seeds, "alice"),
            Arc::new(TestClock::new(START_MS)),
            Arc::new(TestHomeserver::new()),
            ProtocolSpec::default(),
        );
        let keys = signer.identity().app_keys("phone");
        signer
            .register_app(&keys, &AppSpec::new(&["notes"]))
            .unwrap();
        let next_key = SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
        let freeze = Freeze::sign(
            signer.identity().key(),
            FreezeBody {
                identity: signer.identity().public(),
                inbox: Inbox::new("https://next.example", next_key),
                next_generation: 2,
                issued_at: START_MS,
                nonce: [2; 16],
            },
        )
        .unwrap();
        signer.dispatch().freeze(&freeze).unwrap();

        let app = zbase32_encode(&keys.app_id_bytes());
        let path = format!("/v1/{}/apps/{app}/keys", signer.identity().key().id());
        let request = |method: &str| Request {
            method: method.into(),
            origin: DISPATCH_ORIGIN.into(),
            path_and_query: path.clone(),
            headers: vec![Header::new(header::APP, &app)],
            body: Vec::new(),
            timeout: crate::transport::TimeoutClass::Bulk,
        };

        let answer = signer.dispatch().handle(&request("POST")).unwrap();
        assert_eq!(answer.status, 410);
        let body: Value = serde_json::from_slice(&answer.body).unwrap();
        assert_eq!(body["code"], "moved");
        assert_eq!(body["current"]["freeze"], json!(freeze.signed()));
        assert!(
            signer
                .dispatch()
                .app(&keys.app_id_bytes())
                .full_requested
                .is_none()
        );

        // Reads still pass the freeze gate (no parts stored yet: `404 not_found`).
        let read = signer.dispatch().handle(&request("GET")).unwrap();
        assert_eq!(read.status, 404);
        let read_body: Value = serde_json::from_slice(&read.body).unwrap();
        assert_eq!(read_body["code"], "not_found");
    }
}
