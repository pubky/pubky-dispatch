//! Shared records (Dispatch spec 8.2, 8.3, 10.3; Dispatch wire 6.2 `record.put`, 7.4.9).
//!
//! A shared record is a protocol's: its collections and their fixed policies come from
//! [`super::Protocol::collections`], or from the caller as a [`Collection`]. The app keeps,
//! per record key, the write it took (`rec/<key>`), the protocol's mark of what it has seen
//! there (`hw/<key>`), and the writes it refused (`flag/<key>/<write>`).
//!
//! - **Keys** derive from the opaque collection ID, the natural key blinded for that
//!   collection, and the signed policy hash (Dispatch wire 1.5).
//! - **Writes** name the installed version the app last observed, including a delete.
//!   A write over a recovery upload also names its exact application. A create uses
//!   `{0, 0}` when the Dispatch holds nothing at the key. Every write carries its blind. The value is
//!   sealed under the read scope's key at the current data epoch, with a sub-scope's key
//!   derived from its parent's (Dispatch spec 3.5, 13.4). A delete is the sealed empty plaintext.
//! - **Every write the app reads** (from the feed, a read, a list page or after its own
//!   write) passes the checks of Dispatch wire 6.2 "Accepting a write" before it is taken: the
//!   writer's certificate and signature, the proof or stub that dates it and gives its
//!   version, the collection's fixed policy and the key's derivation, the writer's standing
//!   at the write's time, the scopes the write needs, and the sealed value opening. Signed
//!   evidence of misbehaviour is a rollback (Dispatch spec 10.1). A failure that is only
//!   the service's word, and any failure of the app's own write but a value that doesn't
//!   open, leaves the write ignored, naming no app. Of those, a write refused for the
//!   certificate the service shows or a missing date, at a plausible version, is followed,
//!   so the next write builds on it; the others (a write served for another record, a
//!   signature that doesn't verify, a version missing or not plausible, an own write)
//!   aren't. Any other failure leaves the write ignored and shown with the app it names
//!   (Dispatch spec 8.2), once for each write, at most eight for a record, and followed.
//! - **A write replaces the one held** only if it is newer by the core's rule
//!   ([`WriteVersion::replaces`]), and only if the protocol finds it doesn't go back on what
//!   the app has seen there ([`super::Protocol::record_regression`]). A write refused that
//!   way is flagged, its content not acted on, but its version followed, so the app's next
//!   write builds on it and puts back the content it trusts (Dispatch spec 8.2).
//! - **Listing** runs at join, after a restore, after a `missed` item, and after a certificate
//!   taken that reads a collection the one before didn't (Dispatch spec 8.2, 8.3).

mod collection;
mod evidence;
mod grants;
mod inventory;
mod page_reader;
use evidence::{DeleteState, FollowedWrite, Historical, Placement, SignedDelete, position};
use grants::{HistoryDelete, StandingDecision, judge_standing};
pub(super) use page_reader::PageReader;
pub(super) mod previous;

use std::collections::BTreeSet;

pub(crate) use collection::CollectionPolicies;
pub use collection::{Collection, PolicyFamily, RecordTarget};
pub use inventory::CurrentCollection;
pub(super) use inventory::uncertain_write;

use pubky_dispatch_core::chain::{ChainEnvelope, SignedHead, TransitionProof};
use pubky_dispatch_core::enc::{b64, serde_b64, serde_text, unb64_array};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ident::{NamingKey, Policy};
use pubky_dispatch_core::ops::{
    Condition, IdInputs, OpKind, RecordPut, RecordVersion, SignedOp, check_permanent,
};
use pubky_dispatch_core::records::{AppCert, AppRecord, IdentityDoc, Standing};
use pubky_dispatch_core::scopes::parent;
use pubky_dispatch_core::sealed::{RecordValue, SealedValue};
use pubky_dispatch_core::shared::{ApplicationRef, WriteVersion, date_write};
use pubky_dispatch_core::sig::SignedDoc;
use serde::{Deserialize, Serialize};

use super::at_once::PageAsked;
use super::batch::OpBatch;
use super::checked::CheckedWrites;
use super::error::{Alarm, Refusal};
use super::events::{AppEvent, Duty};
use super::order::{Handover, Kept};
use super::protocol::{MAX_REGRESSION_REASON_BYTES, MAX_SEEN_MARK_BYTES, WriteBase};
use super::put_back::Publication;
use super::state::{ChainRecord, Tx, key};
use super::{App, AppError, FeedPosition, FiledCopy, IdentityRefresh, ProtocolSet};
use crate::client::answers::{self, SharedRecordView};
use crate::client::read::Obj;
use crate::client::{Batch, CallError, DispatchClient};
use crate::error::ClientError;

const RECORD_PREFIX: &str = "rec/";
/// `recc/<collection ID>/<key>`: the index of the records the app holds, by collection
/// ([`App::put_held`]), so reading one collection reads no other's records. Its value
/// ([`HeldRow`]) says enough of the record to pass it over without opening it.
const COLLECTION_PREFIX: &str = "recc/";
/// `rcare/<collection ID>/<key>`: a record the app holds that needs care
/// ([`App::records_needing_care`]), and `rcare/<collection ID>`: how many of the collection
/// do, absent for none, so that is known without searching for them.
const CARE_PREFIX: &str = "rcare/";
pub(crate) const SEEN_PREFIX: &str = "hw/";
const NAME_PREFIX: &str = "recname/";
const FLAG_PREFIX: &str = "flag/";
const UNCONFIRMED_PREFIX: &str = "unconf/";

fn unconfirmed_key(key: &[u8; 32]) -> String {
    format!("{UNCONFIRMED_PREFIX}{}", b64(key))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct UnconfirmedWrite {
    item_hash: [u8; 32],
    at_version: u64,
}

/// The most flagged writes kept for one record ([`App::flagged_writes`]).
const FLAGGED_WRITES_PER_RECORD: usize = 8;
const CERT_PREFIX: &str = "ocert/";
/// Set while the app owes a listing of its collections: at join, after a `missed` item.
pub(crate) const LIST_DUE: &str = "list_due";
/// Set in the commit that takes a scope key, while the records held `Unreadable` are owed
/// a reopening ([`App::reopen_unreadable`]): cleared in the commit of a reopening that
/// finished, so a store that fails between the two loses nothing.
pub(crate) const REOPEN_DUE: &str = "reopen";
/// The most times one read makes an owed reopening that fails ([`App::reopen_if_due`]):
/// the first failure and one more try, such as after the page whose commit failed. The
/// next read tries again.
pub(crate) const REOPEN_TRIES_PER_READ: u32 = 2;

/// How far an owed listing got ([`ListProgress`]), while it is owed.
const LIST_AT: &str = "list_at";

/// `listc/<collection id>`: how far a call of [`App::list_collection`] that its budget
/// stopped got in that collection ([`CollectionListed::more`]).
const LISTC_PREFIX: &str = "listc/";

fn listc_key(id: &[u8; 32]) -> String {
    format!("{LISTC_PREFIX}{}", b64(id))
}

/// `list_due`: the listings of collections the app owes, one per protocol named: of that
/// protocol's readable collections, owed by the feed item at (generation, `seq`), or, for
/// `None`, outside the feed (a join, a restore, a certificate taken, a load that finds new
/// collections). One owed outside the feed is made before a read hands anything; one a feed
/// item owes is made once its protocol is told through everything before that item, and that
/// protocol is told nothing after the item meanwhile (`order` module). Each protocol once:
/// the earliest position stands, and outside the feed comes before any.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ListDue {
    pub(crate) to: Vec<(String, Option<(u64, u64)>)>,
    /// A page settling a listing must cover this position, even when a protocol's earlier
    /// handover remains outstanding: that of an `upload` transition, or of the checkpoint
    /// after a gap in the chain, whichever is later.
    #[serde(deserialize_with = "Option::deserialize")]
    pub(crate) upload: Option<FeedPosition>,
}

impl ListDue {
    /// The listings at feed positions, before calls at the same position.
    pub(crate) fn kept(&self) -> Vec<Kept> {
        self.to
            .iter()
            .filter_map(|(name, at)| {
                at.map(|(generation, seq)| Kept {
                    generation,
                    seq,
                    names: vec![name.clone()],
                    call: false,
                    held_gap: None,
                    deny: false,
                })
            })
            .collect()
    }

    /// Where the listing owed to protocol `name` is owed, if one is: `Some(None)` outside
    /// the feed.
    pub(crate) fn at(&self, name: &str) -> Option<Option<(u64, u64)>> {
        self.to
            .iter()
            .find(|(owed, _)| owed == name)
            .map(|(_, at)| *at)
    }

    /// Owe protocol `name` a listing at the feed item `place`, or outside the feed for `None`.
    /// One owed outside the feed already stands, and so does one from an item before `place`.
    pub(crate) fn owe(&mut self, name: String, place: Option<(u64, u64)>) {
        match (self.at(&name), place) {
            (Some(None), _) | (Some(Some(_)), Some(_)) => {}
            _ => {
                self.to.retain(|(named, _)| *named != name);
                self.to.push((name, place));
            }
        }
    }
}

/// The listings owed as `tx` leaves them, or as the store holds them.
pub(crate) async fn list_due_in(
    reader: &super::state::Reader,
    tx: &Tx,
) -> Result<ListDue, AppError> {
    Ok(match tx.pending_get::<ListDue>(LIST_DUE)? {
        Some(due) => due.unwrap_or_default(),
        None => reader.get::<ListDue>(LIST_DUE).await?.unwrap_or_default(),
    })
}

/// Owe each protocol of `names` a listing of its collections from their beginning, in
/// `tx`, outside the feed: `list_due` names them and `list_at` is deleted. Every new
/// obligation starts the listing over, so a collection a listing under way already listed
/// to its end is listed again: it may read members it didn't, such as after a renewal that
/// widens the certificate (Dispatch spec 8.2, 8.3).
pub(crate) fn owe_listing(tx: &mut Tx, names: &[String]) -> Result<(), AppError> {
    let due = ListDue {
        to: names.iter().map(|name| (name.clone(), None)).collect(),
        upload: None,
    };
    put_list_due(tx, &due)
}

/// [`owe_listing`] of every collection of `protocols`, as an app new to all of them does.
pub(crate) fn owe_first_listing(tx: &mut Tx, protocols: &ProtocolSet) -> Result<(), AppError> {
    owe_listing(tx, &protocols.names())?;
    tx.put(key::COLLECTIONS, &protocols.collection_policies()?)
}

/// Keep the listings owed as `due` names them, in `tx`, each from its beginning
/// ([`owe_listing`]).
pub(crate) fn put_list_due(tx: &mut Tx, due: &ListDue) -> Result<(), AppError> {
    tx.put(LIST_DUE, due)?;
    tx.delete(LIST_AT)?;
    Ok(())
}

/// The most listing pages one read of the feed asks for while it makes an owed listing
/// ([`App::receive`]): a listing that needs more goes on at the next read from the page
/// it reached, and the read stops before any entry meanwhile (Dispatch spec 8.2, wire
/// 7.4.4).
pub const LISTING_PAGES_PER_READ: u32 = 8;

/// What one call of [`App::list_collection`] took.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CollectionListed {
    /// How many records the Dispatch listed in this call.
    pub records: u64,
    /// The listing has more work. A page or time limit resumes from the last key.
    /// A change in the certificate that can read the collection requires a fresh
    /// range under the new grant. Keep the listing pending until it finishes.
    pub more: bool,
}

/// The most records one listing page asks for (Dispatch wire 7.4.9).
pub(super) const LIST_PAGE: u32 = 1000;

/// Of how many collections a listing asks for the next page at the same time
/// ([`App::list_each`]): as many as a service takes of one app (Dispatch wire 7.4.9). Their
/// answers are in memory together, each at most the service's `max_page_bytes` (wire 9.2).
const COLLECTIONS_LISTED_AT_ONCE: usize = pubky_dispatch_core::http::LIST_READS_AT_ONCE;

/// What taking one listed record writes, at most: its cached write (its operation, 512 KiB,
/// and opened value, 256 KiB, in base64, with its proof: 1.2 MiB), its mark as stored
/// ([`MAX_SEEN_MARK_BYTES`] in base64), a flagged write's rule, and its duty events.
/// The reserved room covers either a deletion or the readable value's local observation.
const LISTED_RECORD_ROOM_BYTES: u64 = super::feed::CACHED_RECORD_BYTES
    + super::feed::KEPT_MARK_BYTES
    + super::deletion::ROOM
    + (64 << 10);

// One listed record always fits a commit of its own.
const _: () = assert!(LISTED_RECORD_ROOM_BYTES < crate::store::MAX_BATCH_BYTES);

/// How many times a write is built again after a conflict before the call gives up.
const UPDATE_TRIES: usize = 4;

/// What became of an owed listing of the collections at a read
/// ([`App::list_collections_if_due`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Listing {
    /// None is owed, or none of those owed can be made now.
    NotDue {
        /// A protocol's listing waits for a scope key.
        waiting: bool,
    },
    /// Made to its end.
    Listed {
        /// Another protocol's listing waits for a scope key.
        waiting: bool,
        /// Set when it was made for every protocol.
        every: Option<ListedBefore>,
    },
    /// Owed, and waiting for a scope key the certificate lacks.
    WaitsForKey,
    /// Begun or carried on, and stopped: on the read's page budget, before an upload a page
    /// doesn't cover, or for the reader certificate the service holds. The next read goes on.
    Unfinished {
        /// It stopped for the reader certificate, and the app's own record in the directory
        /// doesn't verify (`records/page_reader.rs`).
        record_unread: bool,
    },
}

impl Listing {
    /// Whether a protocol's listing waits for a scope key while the read goes on for the
    /// others.
    pub(crate) fn one_waits(self) -> bool {
        matches!(
            self,
            Self::NotDue { waiting: true } | Self::Listed { waiting: true, .. }
        )
    }
}

/// A listing a read made for every protocol before it hands any item, or any of the page it
/// reads next: it covers a gap ahead that page shows (`feed.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ListedBefore {
    /// The lowest position, (generation, `seq`), a page of it was read at, in this read or
    /// an earlier one ([`ListProgress::since`]). `None` when it asked for no page: it then
    /// covers nothing before a checkpoint.
    pub(crate) since: Option<(u64, u64)>,
}

/// How one collection's listing ended: listed to its end, or stopped
/// ([`Listing::Unfinished`]), with the records listed either way.
enum Listed {
    Done(u64),
    Paused { records: u64, record_unread: bool },
}

/// `list_at`: how far an owed listing got, kept with each page it takes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ListProgress {
    /// The authority under which the preceding ranges were visible.
    #[serde(with = "serde_b64")]
    cert: [u8; 32],
    generation: u64,
    /// The collections listed to their end, by [`listing_scope`] in base64url.
    done: Vec<String>,
    /// The collection being listed, by the same, and the last key of its last page taken.
    at: Option<(String, String)>,
    /// The lowest `seq` any page taken was read at, `None` before the first: the listing
    /// misses nothing written up to there. 0 for one that began while the app held a record:
    /// it only leaves out one deleted since, and tells nothing of the delete.
    #[serde(deserialize_with = "Option::deserialize")]
    since: Option<u64>,
}

impl ListProgress {
    fn for_reader(saved: Option<Self>, cert: [u8; 32], generation: u64, holds: bool) -> Self {
        saved
            .filter(|progress| progress.cert == cert && progress.generation == generation)
            .unwrap_or(Self {
                cert,
                generation,
                done: Vec::new(),
                at: None,
                since: holds.then_some(0),
            })
    }

    /// Where the listing of `scope` ([`listing_scope`]) goes on: after the last key of its
    /// last page taken, or from its beginning.
    fn after(&self, scope: &[u8; 32]) -> Result<Option<[u8; 32]>, AppError> {
        match &self.at {
            Some((at, key)) if *at == b64(scope) => unb64_array::<32>(key)
                .map(Some)
                .map_err(|_| AppError::Store(crate::error::StoreError::Corrupt)),
            _ => Ok(None),
        }
    }

    /// A page of `scope` ([`listing_scope`]), read at `seq`, was taken; `next` is where the
    /// listing goes on, `None` at the collection's end.
    fn reached(&mut self, scope: &[u8; 32], next: Option<&[u8; 32]>, seq: u64) {
        self.since = Some(self.since.map_or(seq, |since| since.min(seq)));
        let scope = b64(scope);
        match next {
            Some(next) => self.at = Some((scope, b64(next))),
            None => {
                self.at = None;
                if !self.done.contains(&scope) {
                    self.done.push(scope);
                }
            }
        }
    }
}

/// A record view, its checked observation, and whether it covers the pending uploads.
pub(super) struct ObservedView {
    pub(super) view: SharedRecordView,
    pub(super) at: CurrentAt,
    pub(super) covers_uploads: bool,
    /// This GET repeated the active service's already observed signed chain tip.
    at_known_tip: bool,
}

/// A key read or conflict can establish that even a tombstone is absent.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum MissingFrom<'a> {
    Key,
    LiveListing(&'a str),
}

/// Local cursor identity for the set of policies this pass can admit: a cursor of a pass
/// under other policies cannot establish coverage of these.
fn listing_scope(
    id: &[u8; 32],
    collection: &Collection,
    members: Option<&[Collection]>,
) -> Result<[u8; 32], AppError> {
    let members = members.unwrap_or_else(|| std::slice::from_ref(collection));
    let policies = members
        .iter()
        .filter(|member| member.name == collection.name)
        .map(Collection::policies)
        .collect::<Result<BTreeSet<_>, _>>()?;
    let mut bytes = id.to_vec();
    for policies in policies {
        bytes.push(policies.family as u8);
        bytes.extend_from_slice(&policies.policy);
    }
    Ok(pubky_dispatch_core::enc::hash(&bytes))
}

/// The Dispatch's answer to a read of one record key ([`App::record_answer`]).
pub(super) enum RecordAnswer {
    /// The record's view, with what it is current at.
    View(Box<ObservedView>),
    /// A hosted `404` covering the observations at this key, with the position of its signed
    /// head, checked as a view's is.
    Absent(FeedPosition),
    /// The answer does not cover the applicable record or upload observation.
    Inconclusive,
    /// `404` with `current: { "hosted": false }`: the Dispatch doesn't host the identity
    /// (Dispatch wire 7.3 step 2). That says nothing of the record: the service reads as
    /// unreachable (Dispatch spec 10.3.1 "Absence", 12.7 step 5).
    NotHosted(Box<ClientError>),
}

/// What one read of a record made beside others is asked with ([`App::read_at_once`],
/// [`App::read_record_claim_and_identity`]).
pub(super) struct RecordAsked {
    pub(super) key: [u8; 32],
    /// The uploads its answer has to cover ([`App::record_uploads`]).
    pub(super) uploads: [Option<FeedPosition>; 2],
    pub(super) client: DispatchClient,
}

/// A key read current at the generation the app follows: the record's installed version,
/// its application and the position of the answer's signed head (Dispatch wire 6.7, 7.4.9).
type CurrentRead = (RecordVersion, ApplicationRef, FeedPosition);

/// What a read of one record key came to ([`App::fetch_record`]).
#[derive(Debug)]
pub(crate) enum Fetched {
    /// The Dispatch's view, and what reading its write came to.
    Read(WriteRead),
    /// `404` at an account the Dispatch hosts: it holds no record at the key, as of the
    /// answer's signed head.
    Absent(FeedPosition),
    /// The signed `404` saying the Dispatch doesn't host the identity: the service reads as
    /// unreachable, and the record isn't absent (Dispatch spec 10.3.1 "Absence", 12.7 step 5).
    NotHosted(Box<ClientError>),
}

pub(crate) fn record_key_of(key: &[u8; 32]) -> String {
    format!("{RECORD_PREFIX}{}", b64(key))
}

/// Where the index holds the record keys of the collection `id`, each in base64.
pub(super) fn collection_prefix(id: &[u8; 32]) -> String {
    format!("{COLLECTION_PREFIX}{}/", b64(id))
}

/// Where the number of the records needing care of the collection `id` is kept, and, after
/// a `/`, each one's key in base64.
fn care_key(id: &[u8; 32]) -> String {
    format!("{CARE_PREFIX}{}", b64(id))
}

pub(crate) fn seen_key(key: &[u8; 32]) -> String {
    format!("{SEEN_PREFIX}{}", b64(key))
}

/// Where a record's flagged writes are kept.
fn flag_prefix(key: &[u8; 32]) -> String {
    format!("{FLAG_PREFIX}{}/", b64(key))
}

/// A flagged write, by its item hash.
fn flag_key(key: &[u8; 32], write: &[u8; 32]) -> String {
    format!("{}{}", flag_prefix(key), b64(write))
}

/// A refused write as shown: its record key, the version shown, and its item hash.
struct Shown {
    key: [u8; 32],
    version: RecordVersion,
    write: [u8; 32],
}

/// The application of the write `item_hash` applied at `version` by a batch (Dispatch wire
/// 6.3): its chain position is its version. A view gives the application of a write taken
/// from a recovery upload instead.
fn applied_at(version: RecordVersion, item_hash: [u8; 32]) -> ApplicationRef {
    ApplicationRef {
        generation: version.generation,
        seq: version.version,
        item_hash,
    }
}

fn cert_key(app_id: &[u8; 16], cert_hash: &[u8; 32]) -> String {
    format!(
        "{CERT_PREFIX}{}/{}",
        pubky_dispatch_core::enc::zbase32_encode(app_id),
        b64(cert_hash)
    )
}

/// What a record holds, as the app reads it. Its `Debug` shows only the size.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "StoredContent", into = "StoredContent")]
pub enum RecordContent {
    /// The value's JSON bytes.
    Value(Vec<u8>),
    /// A delete: the sealed empty plaintext (Dispatch wire 6.2).
    Deleted,
    /// The value isn't open, for now or for good ([`Unopened`]).
    Unreadable(Unopened),
}

/// Why a record's value isn't open (Dispatch spec 3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unopened {
    /// Not open for now: sealed at a data epoch whose key for its scope the app doesn't
    /// hold. The value opens once that key is fetched. An app is given the keys of every
    /// data epoch from 1 to the current one for each scope it holds, its approval's bundle
    /// and later parts included, but the key may still never come: a value sealed at an
    /// epoch the app gets no key for, such as one past the current epoch or under a scope
    /// its certificate no longer holds, or under a sub-scope it can't derive the key of,
    /// stays so. The app can't tell those apart from a key on its way.
    KeyNotHeld {
        /// The data epoch the value is sealed at.
        data_epoch: u64,
    },
    /// For good: the key is held and the value doesn't open with it. The write was
    /// flagged ([`super::AppEvent::WriteFlagged`]) and isn't tried again.
    DoesNotOpen,
    /// Not trusted: a check refused the first write the app read of the record,
    /// but its signature and placement establish a next-write base. It is held for its
    /// version only, flagged
    /// ([`super::AppEvent::WriteFlagged`]): its next write builds on it (Dispatch spec 8.2).
    Refused,
    /// Not taken yet: the first write the app read of the record failed only its writer's
    /// standing while `identity.json` could not be read from the Homeserver, so no writer
    /// was named. It is held for its version only until `identity.json` is read and the
    /// record is judged again (Dispatch spec 8.2, 10.3).
    Unconfirmed,
}

/// [`RecordContent`] as the store holds it: a value not open for now is kept as
/// `Unreadable`, its data epoch read from the kept operation.
#[derive(Serialize, Deserialize)]
enum StoredContent {
    Value(#[serde(with = "serde_text")] Vec<u8>),
    Deleted,
    Unreadable,
    DoesNotOpen,
    Refused,
    Unconfirmed,
}

impl From<StoredContent> for RecordContent {
    fn from(stored: StoredContent) -> Self {
        match stored {
            StoredContent::Value(bytes) => Self::Value(bytes),
            StoredContent::Deleted => Self::Deleted,
            StoredContent::Unreadable => Self::Unreadable(Unopened::KeyNotHeld { data_epoch: 0 }),
            StoredContent::DoesNotOpen => Self::Unreadable(Unopened::DoesNotOpen),
            StoredContent::Refused => Self::Unreadable(Unopened::Refused),
            StoredContent::Unconfirmed => Self::Unreadable(Unopened::Unconfirmed),
        }
    }
}

impl From<RecordContent> for StoredContent {
    fn from(content: RecordContent) -> Self {
        match content {
            RecordContent::Value(bytes) => Self::Value(bytes),
            RecordContent::Deleted => Self::Deleted,
            RecordContent::Unreadable(Unopened::KeyNotHeld { .. }) => Self::Unreadable,
            RecordContent::Unreadable(Unopened::DoesNotOpen) => Self::DoesNotOpen,
            RecordContent::Unreadable(Unopened::Refused) => Self::Refused,
            RecordContent::Unreadable(Unopened::Unconfirmed) => Self::Unconfirmed,
        }
    }
}

impl std::fmt::Debug for RecordContent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Value(bytes) => write!(f, "Value({} bytes)", bytes.len()),
            Self::Deleted => f.write_str("Deleted"),
            Self::Unreadable(why) => write!(f, "Unreadable({why:?})"),
        }
    }
}

impl RecordContent {
    /// The value's JSON bytes, if the record holds a readable value.
    pub fn value(&self) -> Option<&[u8]> {
        match self {
            Self::Value(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// Newest generation in which this permanent record was seen live
    /// (Dispatch spec 10.3.1). A delete keeps the last such observation.
    fn live_in(&self, policy: &Policy, held: Option<u64>, generation: u64) -> Option<u64> {
        if policy.permanent.is_none() || *self == RecordContent::Deleted {
            return held;
        }
        Some(held.map_or(generation, |prior| prior.max(generation)))
    }

    /// Whether the value isn't open for now only: its key isn't held yet.
    fn waits_for_key(&self) -> bool {
        matches!(self, Self::Unreadable(Unopened::KeyNotHeld { .. }))
    }
}

/// The retained write and the service application the app builds on for a record in a
/// recovery inventory (Dispatch wire 6.3, 7.4.14). They can differ after a refused write.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LossRecordApplication {
    /// The opaque record key.
    #[serde(with = "serde_b64")]
    pub key: [u8; 32],
    /// The signed operation the app holds and its application.
    #[serde(with = "revision_serde")]
    pub held: ApplicationRef,
    /// The application the app last followed at this key.
    #[serde(with = "revision_serde")]
    pub followed: ApplicationRef,
    /// The version the app last followed.
    #[serde(with = "version_serde")]
    pub version: RecordVersion,
    /// Whether that write was a delete.
    pub deleted: bool,
    /// Whether a later read found that delete forgotten.
    pub gone: bool,
}

/// A shared record as the app holds it: the newest write it accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedRecord {
    /// The record key.
    pub key: [u8; 32],
    /// The collection name.
    pub collection: String,
    /// The policy.
    pub policy: Policy,
    /// The version of the write held.
    pub version: RecordVersion,
    /// Whether a proof or a verified stub gave the version; otherwise it is the service's
    /// word, known only to be after the version the write was built on (Dispatch spec 10.3).
    pub authenticated: bool,
    /// The writer.
    pub writer: [u8; 16],
    /// The write's service time, when a proof or a verified stub dates it.
    pub written_at_ms: Option<u64>,
    /// The content.
    pub content: RecordContent,
    /// A write by a removed app that nothing dates: no automatic attempt relies on it
    /// (Dispatch spec 12.2 step 3). So is a delete of a record that belongs to a history, taken
    /// without a copy though its writer's standing doesn't show it in force (Dispatch spec 8.2).
    pub doubtful: bool,
    /// The Dispatch's current write is one the app refused: the content is what the app
    /// trusts, and its next write builds on the refused write's version (Dispatch spec 8.2).
    pub flagged: bool,
    /// The Dispatch's current write is one the app didn't take on the service's word only, a
    /// missing date or the certificate the service chose: it names nobody and isn't
    /// flagged, the content is what the app trusts, and its next write builds on that
    /// write's version (Dispatch spec 8.2). So is a delete of a record that belongs to a
    /// history, until the app holds what shows it to be one: the key that opens it, and a
    /// certificate of its writer that counts for it and grants it. One by an app removed since,
    /// distrusted from before it, stays so. A protocol that pauses
    /// a record over a write it can't trust sees the pause here; it lasts until a write the app
    /// takes replaces it.
    pub not_taken: bool,
    /// The write that [`Self::not_taken`] tells of may have deleted the record, one that belongs
    /// to a history: it is a delete, or has the size of one and is sealed under a key the app
    /// doesn't hold yet, and the certificate the app judged it with grants it (Dispatch spec
    /// 8.2).
    pub may_be_deleted: bool,
    /// The Dispatch holds no such record now, and [`Self::content`] is the app's last copy: the
    /// record belongs to a history ([`super::Protocol::history_of`]), so its delete, or its
    /// absence from an answer that covers what the app has seen of it, leaves the copy until
    /// a history file shows everything in it (Dispatch spec 8.2). Nobody is named. A later
    /// write may lie between the copy and the delete that this app never saw. The next
    /// write builds on the delete, or creates the record where the service forgot that.
    pub deleted: bool,
    /// [`Self::deleted`] by a delete made of [`Self::version`]: no write lies between the copy and
    /// that delete. After a provider loss two uploads can share a version, as for
    /// [`Self::different_write_at_held_version`].
    pub deleted_as_held: bool,
    /// The next write builds on a different signed operation at [`Self::version`] than the
    /// one that supplied [`Self::content`]. Two uploads after a provider loss can share a
    /// record version (Dispatch spec 8.2, 12.6).
    pub different_write_at_held_version: bool,
    /// The latest view the app read shows uploads after a provider loss that conflict with
    /// the current write, kept at the Dispatch until a writer writes a newer version there
    /// (Dispatch spec 12.6 step 3). The content is still the current write's, taken by the
    /// usual checks; what to do about the conflict is the protocol's.
    pub divergent: bool,
}

/// The current record and its application from one checked key read (Dispatch wire 6.3,
/// 7.4.9), together with the evidence the app retained for that signed write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordApplication {
    /// The accepted contents and the version the app established for their signed write.
    pub record: SharedRecord,
    /// The record version reported by the current service. After a recovery upload
    /// this can differ from the version established by the original write's proof.
    pub installed_version: RecordVersion,
    /// The exact application of the write at the current service, including its item hash.
    pub application: ApplicationRef,
    /// The signed write, its writer certificate and its original proof when held.
    pub evidence: KeptOp,
}

/// A signed operation the app keeps as evidence: a `record.put` or a claim entry, its
/// writer's certificate, and its transition proof when held. Its `Debug` shows no content.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptOp {
    /// The signed operation, with its sealed value.
    pub op: SignedDoc,
    /// The writer's certificate.
    pub cert: SignedDoc,
    /// The transition proof of its write, if held.
    pub proof: Option<SignedDoc>,
}

impl std::fmt::Debug for KeptOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeptOp(proof: {})", self.proof.is_some())
    }
}

/// What the app keeps of the shared state, as evidence for the uploads of a move or a
/// recovery (Dispatch spec 12.5 step 3, 12.6 step 3): each operation goes as one kept
/// operation, each proof as one kept proof. Its `Debug` shows only counts.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SharedEvidence {
    /// The record writes held and the claim entries kept.
    pub ops: Vec<KeptOp>,
    /// The SETTLED and tombstone proofs kept.
    pub proofs: Vec<SignedDoc>,
    /// The claim entries kept without a certificate of their writer that verifies them, so
    /// left out of `ops`: an upload carries each entry with its writer's certificate
    /// (Dispatch wire 7.4.14).
    pub claim_entries_left_out: u64,
}

impl std::fmt::Debug for SharedEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SharedEvidence({} ops, {} proofs)",
            self.ops.len(),
            self.proofs.len()
        )
    }
}

/// A write the app refused (Dispatch spec 8.2): shown with the app it names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlaggedWrite {
    /// The record key.
    #[serde(with = "serde_b64")]
    pub key: [u8; 32],
    /// The write's version as shown.
    #[serde(with = "version_serde")]
    pub version: RecordVersion,
    /// The app that signed it.
    #[serde(with = "serde_b64")]
    pub writer: [u8; 16],
    /// The rule it broke, without content.
    pub reason: String,
}

mod version_serde {
    use pubky_dispatch_core::ops::RecordVersion;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(crate) fn serialize<S: Serializer>(v: &RecordVersion, s: S) -> Result<S::Ok, S::Error> {
        (v.generation, v.version).serialize(s)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<RecordVersion, D::Error> {
        let (generation, version) = <(u64, u64)>::deserialize(d)?;
        Ok(RecordVersion::new(generation, version))
    }
}

/// An application kept as (generation, `seq`, item hash).
mod revision_serde {
    use pubky_dispatch_core::enc::{b64, unb64_array};
    use pubky_dispatch_core::shared::ApplicationRef;
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

    pub(crate) fn serialize<S: Serializer>(r: &ApplicationRef, s: S) -> Result<S::Ok, S::Error> {
        (r.generation, r.seq, b64(&r.item_hash)).serialize(s)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<ApplicationRef, D::Error> {
        let (generation, seq, hash) = <(u64, u64, String)>::deserialize(d)?;
        Ok(ApplicationRef {
            generation,
            seq,
            item_hash: unb64_array(&hash).map_err(D::Error::custom)?,
        })
    }
}

/// A signed document as the store holds it: its body as the text it is ([`serde_text`]), not
/// as the base64url that carries it.
mod stored_doc {
    use pubky_dispatch_core::enc::{b64, serde_text};
    use pubky_dispatch_core::sig::SignedDoc;
    use serde::{Deserialize, Deserializer, Serialize, Serializer, ser};

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Stored {
        #[serde(with = "serde_text")]
        body: Vec<u8>,
        sig: String,
    }

    pub(super) fn serialize<S: Serializer>(doc: &SignedDoc, s: S) -> Result<S::Ok, S::Error> {
        let body = doc.body_bytes().map_err(ser::Error::custom)?;
        let sig = doc.sig.clone();
        Stored { body, sig }.serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<SignedDoc, D::Error> {
        let Stored { body, sig } = Stored::deserialize(d)?;
        // The one base64url of these bytes, so the document is the one that was stored.
        Ok(SignedDoc {
            body: b64(&body),
            sig,
        })
    }
}

/// `rec/<key>`: the write the app took for a record. Sensitive: it holds the opened value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub(crate) struct HeldRecord {
    #[serde(with = "serde_b64")]
    pub(super) blinded_key: [u8; 32],
    pub(super) collection: String,
    pub(super) policy: Policy,
    #[serde(with = "stored_doc")]
    op: SignedDoc,
    cert: SignedDoc,
    proof: Option<SignedDoc>,
    #[serde(with = "version_serde")]
    version: RecordVersion,
    authenticated: bool,
    #[serde(with = "version_serde")]
    expected: RecordVersion,
    written_at_ms: Option<u64>,
    #[serde(with = "serde_b64")]
    writer: [u8; 16],
    #[serde(with = "serde_b64")]
    item_hash: [u8; 32],
    content: RecordContent,
    doubtful: bool,
    /// The held write's application at the service (Dispatch wire 6.3): at its version for a
    /// write a batch applied, the upload's position for one taken from a recovery upload.
    #[serde(with = "revision_serde")]
    applied: ApplicationRef,
    /// The current write the app builds on alongside the content it trusts.
    follow: Option<FollowedWrite>,
    /// The version number installed by the upload of the selected write, held or followed.
    /// Its original proof can establish a different version in the same generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    upload_version: Option<u64>,
    /// The feed or answer position that selected this key's current application.
    observed: FeedPosition,
    /// A covering key answer found the selected application absent (Dispatch spec 10.3),
    /// so the next write creates the record. A newer write taken or followed clears it.
    gone: bool,
    /// At a permanent policy, the newest generation the app saw the record live in (Dispatch
    /// spec 10.3.1 "Absence"); `None` for an ordinary policy, or one never seen live.
    live_in: Option<u64>,
}

impl std::fmt::Debug for HeldRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HeldRecord({}, {:?})", self.collection, self.content)
    }
}

/// `recc/<collection ID>/<key>`: what the index of a collection says of a record the app holds.
/// It only chooses which records to open: what is done with one goes by the record itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct HeldRow {
    /// Whether the app holds a copy of the record, or a write that may be a delete and waits for
    /// its key, not its delete ([`HeldRecord::live`]). So a listing page checks only omissions
    /// that can mean something ([`App::note_unlisted`]).
    pub(super) live: bool,
    #[serde(with = "version_serde")]
    pub(super) version: RecordVersion,
    pub(super) written_at_ms: Option<u64>,
    pub(super) read_scope: String,
    /// The length of its value, 0 for one that isn't open.
    pub(super) value_len: usize,
}

/// A delete a record's next write builds on ([`HeldRecord::delete_base`]): its version, and
/// the item hash of its operation, which tells apart two deletes at one version after a
/// provider loss, as two uploads can share a version (Dispatch spec 12.6 step 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DeleteBase {
    #[serde(with = "version_serde")]
    pub(crate) version: RecordVersion,
    #[serde(with = "serde_b64")]
    pub(crate) item_hash: [u8; 32],
}

impl HeldRecord {
    /// Whether the record as held needs care ([`App::records_needing_care`]), whatever its
    /// view shows: its value isn't open, no proof or verified stub gives its version, its next
    /// write builds on another write than the one held, or it is a copy kept over a delete.
    fn needs_care(&self, protocols: &super::ProtocolSet) -> bool {
        matches!(self.content, RecordContent::Unreadable(_))
            || !self.authenticated
            || self.follow.is_some()
            || self.kept_over_delete(protocols)
    }

    /// Whether the record is held as a delete, without a copy, in a collection with a history. What
    /// the app keeps of it goes once a history file accounts for it (Dispatch spec 10.4).
    fn waits_for_file(&self, protocols: &super::ProtocolSet) -> bool {
        !self.live() && protocols.has_history(&self.collection, &self.policy)
    }

    /// Whether the write held isn't known to be a delete, as the index of its collection says.
    /// It can still be one the app can't open yet ([`HeldRecord::holds_copy`]).
    fn live(&self) -> bool {
        self.content != RecordContent::Deleted
    }

    /// Whether the app holds a copy of the record, which a delete leaves it where the record
    /// belongs to a history. A write that may be a delete itself, as its key isn't held yet, or
    /// one not taken because `identity.json` was unreadable is no copy (Dispatch spec 8.2).
    fn holds_copy(&self) -> bool {
        self.live()
            && self.content != RecordContent::Unreadable(Unopened::Unconfirmed)
            && !(self.content.waits_for_key() && has_delete_size(&self.op))
    }

    /// Whether the held record may have an `unconf/<key>` mark awaiting an `identity.json` read.
    fn may_have_unconfirmed(&self) -> bool {
        self.content == RecordContent::Unreadable(Unopened::Unconfirmed)
            || self.follow.as_ref().is_some_and(|f| !f.named)
    }

    fn row(&self) -> HeldRow {
        HeldRow {
            live: self.live(),
            version: self.version,
            written_at_ms: self.written_at_ms,
            read_scope: self.policy.read_scope.clone(),
            value_len: self.content.value().unwrap_or_default().len(),
        }
    }

    fn check_index(&self, collection: &str, row: &HeldRow) -> Result<(), AppError> {
        if self.collection != collection || self.row() != *row {
            return Err(store_corrupt());
        }
        Ok(())
    }

    /// Bind the cached address and the store key to the signed write before using it
    /// (Dispatch wire 6.2, 7.4.9). A protocol can only read its registered collections.
    pub(super) fn registered(
        held: Option<Self>,
        key: &[u8; 32],
        identity: &[u8; 32],
        naming: &NamingKey,
        protocols: &super::ProtocolSet,
        natural: Option<&[u8]>,
        checked: &CheckedWrites,
    ) -> Result<Option<Self>, AppError> {
        let Some(held) = held else { return Ok(None) };
        let Some(collection) = protocols
            .collections()
            .into_iter()
            .find(|c| c.name == held.collection && c.admits(&held.policy))
        else {
            return Ok(None);
        };
        let op = held.signed_write(identity, checked)?;
        let OpKind::RecordPut(put) = &op.body().kind else {
            return Err(store_corrupt());
        };
        held.check_put(put, key, &collection, identity, naming, natural)?;
        held.check_delete(key, &collection, identity, naming, natural, checked)?;
        Ok(Some(held))
    }

    /// Bind the delete stored with the write followed to this record and to that write, as the
    /// held write is bound: it goes out in uploads and is opened later (Dispatch spec 8.2).
    pub(super) fn check_delete(
        &self,
        key: &[u8; 32],
        collection: &Collection,
        identity: &[u8; 32],
        naming: &NamingKey,
        natural: Option<&[u8]>,
        checked: &CheckedWrites,
    ) -> Result<(), AppError> {
        let Some(follow) = &self.follow else {
            return Ok(());
        };
        let Some(SignedDelete { op, cert, .. }) = &follow.delete else {
            return Ok(());
        };
        let (_, op) = checked.stored_write(op, cert, &follow.applied.item_hash, identity)?;
        let OpKind::RecordPut(put) = &op.body().kind else {
            return Err(store_corrupt());
        };
        if !follow.deleted || !put.value_sealed.looks_like_delete() {
            return Err(store_corrupt());
        }
        self.check_put(put, key, collection, identity, naming, natural)
    }

    /// Verify the cached writer, certificate and item hash (Dispatch wire 6.2).
    pub(super) fn signed_write(
        &self,
        identity: &[u8; 32],
        checked: &CheckedWrites,
    ) -> Result<SignedOp, AppError> {
        let (writer, op) = checked.stored_write(&self.op, &self.cert, &self.item_hash, identity)?;
        if writer != self.writer {
            return Err(store_corrupt());
        }
        Ok(op)
    }

    pub(super) fn check_put(
        &self,
        put: &RecordPut,
        key: &[u8; 32],
        collection: &Collection,
        identity: &[u8; 32],
        naming: &NamingKey,
        natural: Option<&[u8]>,
    ) -> Result<(), AppError> {
        if put.key != *key
            || put.policy != self.policy
            || put.id_inputs.blinded_key != self.blinded_key
            || check_record_address(put, collection, identity, naming, natural).is_some()
        {
            return Err(store_corrupt());
        }
        Ok(())
    }

    /// The accepted view still selects the exact content and application the app
    /// trusts. A refused, followed or forgotten write retains its own disposition.
    fn matches_accepted_view(&self, accepted: &Accepted) -> bool {
        !self.gone
            && self.follow.is_none()
            && self.op == accepted.op
            && self.applied == accepted.write.applied
            && self.content == accepted.content
            && !matches!(
                self.content,
                RecordContent::Unreadable(Unopened::Refused | Unopened::Unconfirmed)
            )
            && self.doubtful == accepted.doubtful
    }

    /// The write the next one builds on: the Dispatch's current write, also when the app
    /// refused it or held an older one at its version: its version, its application and
    /// whether it is a delete.
    fn base_write(&self) -> (RecordVersion, ApplicationRef, bool) {
        match &self.follow {
            Some(f) => (f.version.version, f.applied, f.deleted),
            _ => (
                self.version,
                self.applied,
                self.content == RecordContent::Deleted,
            ),
        }
    }

    /// Which write the next one goes over ([`HeldRecord::base_write`]).
    pub(super) fn base_application(&self) -> ApplicationRef {
        self.base_write().1
    }

    /// Where the app saw the record as it holds it.
    pub(super) fn observed(&self) -> FeedPosition {
        self.observed
    }

    /// Where the app saw that the Dispatch holds the record no more: its delete, one the app can't
    /// open yet included, or an answer without it. `None` while it holds the record as far as the
    /// app knows.
    pub(super) fn gone_at(&self) -> Option<FeedPosition> {
        let deleted = match &self.follow {
            Some(followed) => followed.deleted,
            None => !self.holds_copy(),
        };
        (self.gone || deleted).then_some(self.observed)
    }

    /// What the current write of a record at the Dispatch goes over: the write whose version it
    /// names, a delete perhaps, as the Dispatch takes none in between. The write itself where it
    /// creates the record or came in a recovery upload, and where it goes over one that did, whose
    /// version is from before the loss of generation `lost`: when that came isn't known.
    pub(super) fn written_over(&self, lost: Option<u64>) -> FeedPosition {
        let (write, applied) = match &self.follow {
            Some(followed) => (followed.version, followed.applied),
            None => (self.write_version(), self.applied),
        };
        let over = write.expected_version;
        let uploaded = applied != applied_at(write.version, applied.item_hash);
        let over_upload =
            lost.is_some_and(|lost| over.generation <= lost && lost < applied.generation);
        let (generation, seq) = if uploaded || over_upload || over == RecordVersion::NONE {
            (applied.generation, applied.seq)
        } else {
            (over.generation, over.version)
        };
        FeedPosition { generation, seq }
    }

    /// Reconcile the next write's base with a covering observation (Dispatch spec 10.3).
    /// The held operation, its content and the protocol's seen mark stay separate.
    fn reconcile_base(&mut self, at: FeedPosition, current: Option<(FollowedWrite, Option<u64>)>) {
        self.observed = at;
        self.gone = current.is_none();
        if let Some((write, installed)) = current {
            self.follow = Some(write);
            self.upload_version = installed;
        } else {
            // Keep the delete identity used by an update already in progress.
            self.upload_version = None;
        }
    }

    fn matches_application(
        &self,
        revision: ApplicationRef,
        deleted: bool,
        write_generation: u64,
        lost: Option<u64>,
    ) -> bool {
        if deleted != (self.content == RecordContent::Deleted)
            || revision.item_hash != self.item_hash
        {
            return false;
        }
        // The writer can see an upload of our original write before we read it.
        revision == self.applied
            || (self.follow.is_none()
                && !self.gone
                && self.upload_version.is_none()
                && self.applied == applied_at(self.version, self.item_hash)
                && self.version.generation < revision.generation
                && revision.generation <= write_generation
                && lost.is_some_and(|lost| self.version.generation <= lost))
    }

    /// The delete the next write builds on, held or followed, also once the service forgot
    /// it; `None` when that write isn't a delete.
    pub(crate) fn delete_base(&self) -> Option<DeleteBase> {
        let (version, applied, deleted) = self.base_write();
        deleted.then_some(DeleteBase {
            version,
            item_hash: applied.item_hash,
        })
    }

    /// The selected write's version and any condition naming its application.
    /// A covering key absence leaves an absent base. An upload or a write last seen
    /// at a lost service needs its exact application because uploads can share a version.
    fn version_and_condition(
        &self,
        key: &[u8; 32],
        lost: Option<u64>,
    ) -> (RecordVersion, Option<Condition>) {
        if self.gone {
            return (RecordVersion::NONE, None);
        }
        let (version, applied, deleted) = self.base_write();
        let uploaded = applied != applied_at(version, applied.item_hash);
        let named = (uploaded || lost.is_some_and(|lost| applied.generation <= lost)).then_some(
            Condition::RecordCurrent {
                key: *key,
                revision: applied,
                deleted,
            },
        );
        (version, named)
    }

    /// The installed version and application the next write signs.
    pub(crate) fn base(
        &self,
        key: &[u8; 32],
        state: &super::AppState,
    ) -> (RecordVersion, Option<Condition>) {
        let (version, named) = self.version_and_condition(key, state.own_doc.body().recovery_from);
        let installed = named
            .as_ref()
            .and_then(|_| self.installed_version(Some(state)));
        (installed.unwrap_or(version), named)
    }

    /// The condition a write depending on record `key` carries (Dispatch wire 6.3): the
    /// `record_current` of [`HeldRecord::base`] when it names one, else a `record_version`
    /// on its version.
    pub(crate) fn condition(&self, key: &[u8; 32], lost: Option<u64>) -> Condition {
        let (version, named) = self.version_and_condition(key, lost);
        named.unwrap_or(Condition::RecordVersion { key: *key, version })
    }

    fn write_version(&self) -> WriteVersion {
        WriteVersion {
            version: self.version,
            authenticated: self.authenticated,
            expected_version: self.expected,
        }
    }

    /// Whether the app keeps this copy though the Dispatch shows the record deleted, or holds
    /// nothing at its key (Dispatch spec 8.2).
    fn kept_over_delete(&self, protocols: &super::ProtocolSet) -> bool {
        let taken = |delete: &SignedDelete| delete.state == DeleteState::Taken;
        let deleted = self.gone || self.followed_delete().is_some_and(taken);
        deleted && self.holds_copy() && protocols.has_history(&self.collection, &self.policy)
    }

    /// The delete the app keeps its copy over, or one its certificate grants and that the app
    /// can't take yet.
    fn followed_delete(&self) -> Option<&SignedDelete> {
        let follow = self.follow.as_ref().filter(|f| !f.named && self.live())?;
        follow.delete.as_ref()
    }

    /// The version of the delete the app keeps its copy over, where the service proved it.
    fn proved_delete(&self) -> Option<RecordVersion> {
        let delete = self.followed_delete()?;
        let follow = self.follow.as_ref()?;
        let proved = delete.state == DeleteState::Taken && follow.version.authenticated;
        proved.then_some(follow.version.version)
    }

    /// Whether the app can't tell yet what the record is, for want of a key: its copy isn't
    /// open, or the write in the copy's place may be a delete (Dispatch spec 3.5, 8.2).
    fn waits_for_key(&self, protocols: &super::ProtocolSet) -> bool {
        if self.gone && !self.kept_over_delete(protocols) {
            return false;
        }
        let unopened = |delete: &SignedDelete| delete.state == DeleteState::Unopened;
        self.content.waits_for_key() || (!self.gone && self.followed_delete().is_some_and(unopened))
    }

    /// Whether the record belongs to a history and may be deleted as far as the app knows, with
    /// a copy or without.
    fn deleted_in_history(&self, protocols: &super::ProtocolSet) -> bool {
        (self.gone || self.followed_delete().is_some() || !self.holds_copy())
            && protocols.has_history(&self.collection, &self.policy)
    }

    /// What the app uploads of the record for a move or a recovery (Dispatch spec 8.2, 12.6
    /// step 3): the write it holds, or the delete it follows in its place, also one it can't
    /// take: the copy would make the record live again. `None` for a copy whose delete it never
    /// read.
    fn into_evidence(self, protocols: &super::ProtocolSet) -> Option<KeptOp> {
        if let Some(SignedDelete { op, cert, .. }) = self.followed_delete().cloned() {
            let proof = self.follow.and_then(|f| f.proof);
            return Some(KeptOp { op, cert, proof });
        }
        (!self.kept_over_delete(protocols)).then_some(KeptOp {
            op: self.op,
            cert: self.cert,
            proof: self.proof,
        })
    }

    /// The proof kept of `op`, the write held or the delete the app keeps its copy over.
    pub(super) fn proof_of(&self, op: &SignedDoc) -> Option<SignedDoc> {
        if self.op == *op {
            return self.proof.clone();
        }
        self.followed_delete().filter(|d| d.op == *op)?;
        self.follow.as_ref()?.proof.clone()
    }

    pub(crate) fn shared(
        &self,
        key: &[u8; 32],
        divergent: bool,
        protocols: &super::ProtocolSet,
    ) -> SharedRecord {
        let (base_version, base_application, _) = self.base_write();
        let deleted = self.kept_over_delete(protocols);
        let not_taken = !deleted && self.follow.as_ref().is_some_and(|f| !f.named);
        let follow = self.follow.as_ref().filter(|f| f.delete.is_some());
        let of_this = follow.is_some_and(|f| f.version.expected_version == self.version);
        SharedRecord {
            key: *key,
            collection: self.collection.clone(),
            policy: self.policy.clone(),
            version: self.version,
            authenticated: self.authenticated,
            writer: self.writer,
            written_at_ms: self.written_at_ms,
            content: match self.content {
                // The data epoch from the kept operation, which a value stored before it was
                // kept doesn't carry.
                RecordContent::Unreadable(Unopened::KeyNotHeld { .. }) => {
                    RecordContent::Unreadable(Unopened::KeyNotHeld {
                        data_epoch: sealed_epoch(&self.op).unwrap_or(0),
                    })
                }
                ref content => content.clone(),
            },
            doubtful: self.doubtful,
            flagged: self.follow.as_ref().is_some_and(|f| f.named)
                || self.content == RecordContent::Unreadable(Unopened::Refused),
            not_taken,
            may_be_deleted: not_taken && self.followed_delete().is_some(),
            deleted,
            deleted_as_held: deleted && !self.gone && of_this,
            different_write_at_held_version: !self.gone
                && base_version == self.version
                && base_application.item_hash != self.item_hash,
            divergent,
        }
    }
}

/// The data epoch a kept `record.put` seals its value at.
fn sealed_epoch(op: &SignedDoc) -> Option<u64> {
    match &SignedOp::peek(op).ok()?.body().kind {
        OpKind::RecordPut(put) => Some(put.value_sealed.data_epoch),
        _ => None,
    }
}

/// Whether a kept `record.put` has the size of a delete.
fn has_delete_size(op: &SignedDoc) -> bool {
    SignedOp::peek(op).is_ok_and(|op| {
        matches!(&op.body().kind, OpKind::RecordPut(put) if put.value_sealed.looks_like_delete())
    })
}

/// What the app reads a write from (Dispatch wire 6.2 "Accepting a write" step 1).
#[derive(Clone, Copy)]
pub(crate) struct Evidence<'a> {
    pub(crate) op: &'a SignedDoc,
    pub(crate) cert: Option<&'a SignedDoc>,
    pub(crate) proof: Option<&'a SignedDoc>,
    /// The write's verified chain stub, from the feed.
    pub(crate) stub: Option<&'a ChainEnvelope>,
    /// The record view's version: the service's word.
    pub(crate) view_version: Option<RecordVersion>,
    /// The write's application, from a record view's `revision` or the record held: the
    /// service's word.
    pub(crate) view_revision: Option<ApplicationRef>,
    /// What the answer showing the write is current at.
    pub(crate) current_at: CurrentAt,
    observation: ObservationSource,
}

impl<'a> Evidence<'a> {
    /// A reread can show a different write under the same key. Only the same
    /// signed operation can keep its earlier proof or feed stub (Dispatch wire 6.2).
    fn from_view(view: &'a SharedRecordView, at: CurrentAt, prior: Option<&Self>) -> Self {
        let same = prior.filter(|e| *e.op == view.op);
        Self {
            op: &view.op,
            cert: Some(&view.cert),
            proof: view.proof.as_ref().or_else(|| same.and_then(|e| e.proof)),
            stub: same.and_then(|e| e.stub),
            view_version: Some(RecordVersion::new(view.generation, view.version)),
            view_revision: Some(view.revision),
            current_at: at,
            observation: at.observation(view.divergent),
        }
    }

    /// Whether it is this app's own write, settled by the answer to its batch.
    fn settles_own(&self) -> bool {
        self.stub.is_none() && matches!(self.observation, ObservationSource::Applied)
    }
}

/// What an answer showing a write is current at (Dispatch spec 10.3): what an older write
/// than the one held means comes from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CurrentAt {
    /// A feed item or an own application proof, as of the write's version.
    Itself,
    /// Previously held content reopened with a newly available key.
    Local,
    /// A key read or conflict at its signed head (Dispatch wire 7.4.9, 7.6).
    Answer(RecordVersion),
    /// A collection page at its snapshot position.
    Listing(RecordVersion),
    /// The view predates a known recovery upload for the key or its collection.
    BeforeUpload(RecordVersion),
    /// A direct GET at the already known signed tip, with its checked view's divergence.
    KeyAtKnownTip(RecordVersion, bool),
}

impl CurrentAt {
    fn observation(self, divergent: bool) -> ObservationSource {
        let at = match self {
            Self::Answer(v) | Self::Listing(v) | Self::KeyAtKnownTip(v, _) => {
                Some(position(v.generation, v.version))
            }
            _ => None,
        };
        ObservationSource::View { at, divergent }
    }

    /// What a record view read now with `head` is current at: `seq` in the head's
    /// generation, the head's own `seq` when `seq` is `None`; never another generation's.
    fn of(head: &SignedHead, seq: Option<u64>) -> Self {
        match seq {
            Some(seq) => Self::Listing(RecordVersion::new(head.generation, seq)),
            None => Self::Answer(RecordVersion::new(head.generation, head.seq)),
        }
    }

    fn with_upload_coverage(self, covers_uploads: bool) -> Self {
        match self {
            Self::Answer(at) | Self::Listing(at) | Self::KeyAtKnownTip(at, _)
                if !covers_uploads =>
            {
                Self::BeforeUpload(at)
            }
            at => at,
        }
    }

    /// Whether a record view read now shows the write: the Dispatch's current write.
    fn viewed(self) -> bool {
        matches!(
            self,
            Self::Answer(_) | Self::Listing(_) | Self::BeforeUpload(_) | Self::KeyAtKnownTip(..)
        )
    }
}

/// How a write shown compares with the write held ([`compare_with_held`], Dispatch spec 10.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    /// Newer: it replaces the write held ([`WriteVersion::replaces`]), or nothing is held.
    Newer,
    /// The same write, by its item hash.
    Equal,
    /// Older, or not shown newer, by an answer current past the write held.
    Older(ShownWrite),
    /// Older, by an answer current at the version given, before the write held: overtaken.
    Overtaken(ShownWrite, RecordVersion),
}

/// The one comparison of a write shown with the write held, for every path that reads one
/// (Dispatch spec 10.1, 10.3): the same write by its item hash; newer by
/// [`WriteVersion::replaces`]; otherwise older. An older write is a rollback, `Err` with the
/// rule, when both versions are authenticated and the answer is current at or past the
/// held version, which also makes another write at the held version one. It was
/// overtaken when the answer is current before the held write: before its version, or,
/// for one held with the service's word only, at or before the version it was built on.
fn compare_with_held(
    shown: &WriteVersion,
    (item_hash, writer): ([u8; 32], [u8; 16]),
    held: &WriteVersion,
    held_hash: [u8; 32],
    at: CurrentAt,
) -> Result<Order, String> {
    if held_hash == item_hash {
        return Ok(Order::Equal);
    }
    if shown.replaces(held) {
        return Ok(Order::Newer);
    }
    let write = ShownWrite {
        version: shown.version,
        authenticated: shown.authenticated,
        item_hash,
        writer,
    };
    let current_at = match at {
        CurrentAt::Local => return Ok(Order::Overtaken(write, shown.version)),
        CurrentAt::Itself => shown.version,
        CurrentAt::Answer(version)
        | CurrentAt::Listing(version)
        | CurrentAt::BeforeUpload(version)
        | CurrentAt::KeyAtKnownTip(version, _) => version,
    };
    let before_held = if held.authenticated {
        current_at < held.version
    } else {
        current_at <= held.expected_version
    };
    if before_held {
        return Ok(Order::Overtaken(write, current_at));
    }
    if shown.authenticated && held.authenticated {
        return Err(
            "Dispatch spec 10.1, 10.3: an answer current at or past the record write held \
             shows an older one, or another at its version, both versions authenticated"
                .into(),
        );
    }
    Ok(Order::Older(write))
}

/// Whether this certificate can be used to judge the write (Dispatch wire 6.2 step 4).
/// Without a verified date a removed writer's write can only be held as doubtful.
fn counts_at(standing: Standing, time: Option<u64>) -> bool {
    match time {
        Some(at) => standing.counts_for_write_at(at),
        None => standing.current_now() || matches!(standing, Standing::Removed { .. }),
    }
}

/// Whether `cert` was in force at a write at `time`, by the newest own `identity.json`:
/// its standing counts then, and it hadn't expired (Dispatch wire 6.2 "Accepting a write"
/// step 4).
pub(super) fn in_force(doc: &IdentityDoc, cert: &AppCert, time: Option<u64>) -> bool {
    counts_at(doc.standing(&cert.app_id(), &cert.hash()), time)
        && time.is_none_or(|t| !cert.expired_at(t))
}

/// For a policy with separate roles the selected scope must already have been granted
/// at the authenticated time of the signed operation (Dispatch wire 6.2, step 5).
pub(super) fn holds_write_role(cert: &AppCert, put: &RecordPut, time: Option<u64>) -> bool {
    (!put.policy.has_operation_scopes() || time.is_none_or(|t| cert.valid_at(t)))
        && put.allows_writer(cert)
}

/// The writer's certificates whose key verifies a write's operation (Dispatch wire 6.2
/// "Accepting a write" step 1), with the operation they verify.
struct WriterCerts {
    /// The record view's `cert`: the certificate the service checked the write against
    /// (Dispatch wire 7.4.9).
    view: Option<AppCert>,
    /// The ones the app knows: its own, its pending renewal, and those kept from the
    /// directory and the feed.
    known: Vec<AppCert>,
    /// The operation, verified.
    op: SignedOp,
}

/// The signed operation and the date established before looking for a grant
/// (Dispatch wire 6.2). These stay fixed when the identity or directory changes.
struct WriterCheck<'a> {
    writer: [u8; 16],
    put: &'a RecordPut,
    time: Option<u64>,
    own: bool,
}

#[derive(PartialEq, Eq)]
enum WriteGrant {
    Granted,
    /// No held certificate counts, but one the identity names might.
    Unheld,
    Denied,
}

impl WriterCheck<'_> {
    fn uniform_own(&self) -> bool {
        self.own && !self.put.policy.has_operation_scopes()
    }

    fn select(&self, certs: &WriterCerts, doc: &IdentityDoc) -> Option<(AppCert, Standing)> {
        let cert = certs.write_cert(doc, &self.writer, self.time, self.put, self.own)?;
        let standing = doc.standing(&self.writer, &cert.hash());
        Some((cert, standing))
    }

    fn grant(&self, certs: &WriterCerts, doc: &IdentityDoc, cert: &AppCert) -> WriteGrant {
        if in_force(doc, cert, self.time) && holds_write_role(cert, self.put, self.time) {
            WriteGrant::Granted
        } else if !self.uniform_own() && certs.unheld_in_force(doc, &self.writer, self.time) {
            WriteGrant::Unheld
        } else {
            WriteGrant::Denied
        }
    }
}

struct WriteDate<'a> {
    time: Option<u64>,
    proven: Option<RecordVersion>,
    proof: Option<&'a SignedDoc>,
}

/// Scoped context for one re-read of a specific unconfirmed write.
/// `confirmed` is `Some(true)` / `Some(false)` when this turn already confirmed or
/// paced the own-identity lookup for that item, or `None` when `resolve_writer`
/// should perform its normal identity check.
#[derive(Clone, Copy)]
struct UnconfirmedIdentity {
    item_hash: [u8; 32],
    confirmed: Option<bool>,
}

/// The local address a read is meant to return (Dispatch wire 6.2 step 3).
#[derive(Clone, Copy)]
pub(super) struct ExpectedRecord<'a> {
    key: &'a [u8; 32],
    collection: &'a Collection,
    natural_key: Option<&'a [u8]>,
    unconfirmed_identity: Option<UnconfirmedIdentity>,
}

impl<'a> ExpectedRecord<'a> {
    pub(super) fn at(key: &'a [u8; 32], collection: &'a Collection) -> Self {
        Self {
            key,
            collection,
            natural_key: None,
            unconfirmed_identity: None,
        }
    }
}

/// A write that passed the checks.
pub(super) struct Accepted {
    blinded_key: [u8; 32],
    key: [u8; 32],
    collection: Collection,
    op: SignedDoc,
    cert: AppCert,
    write: FollowedWrite,
    placement: Placement,
    time: Option<u64>,
    writer: [u8; 16],
    /// The verified head or listing position at which a view showed this write.
    current_at: CurrentAt,
    observation: ObservationSource,
    /// The observation reaches every upload due for this key and collection.
    covers_uploads: bool,
    content: RecordContent,
    doubtful: bool,
}

impl Accepted {
    pub(super) fn revision(&self) -> ApplicationRef {
        self.write.applied
    }

    /// The verified write as a new local record, before retaining an earlier base
    /// or following a refused write (Dispatch spec 8.2, 10.3).
    fn into_held(self, observed: FeedPosition, live_in: Option<u64>) -> HeldRecord {
        HeldRecord {
            blinded_key: self.blinded_key,
            collection: self.collection.name,
            policy: self.collection.policy,
            op: self.op,
            cert: self.cert.signed().clone(),
            proof: self.write.proof,
            version: self.write.version.version,
            authenticated: self.write.version.authenticated,
            expected: self.write.version.expected_version,
            written_at_ms: self.time,
            writer: self.writer,
            item_hash: self.write.applied.item_hash,
            content: self.content,
            doubtful: self.doubtful,
            applied: self.write.applied,
            follow: None,
            upload_version: self.placement.upload_version,
            observed,
            gone: false,
            live_in,
        }
    }

    /// With no earlier content the app keeps a refused write for its version only.
    /// A repair builds on that write even after a reload (Dispatch spec 8.2, 10.3).
    fn into_first_refusal(mut self, observed: FeedPosition) -> HeldRecord {
        self.content = RecordContent::Unreadable(Unopened::Refused);
        let follow = self.write.clone();
        let mut record = self.into_held(observed, None);
        record.follow = Some(follow);
        record
    }

    fn current_for_publication(&self) -> bool {
        self.write.version.authenticated
            && self.placement.at.is_some()
            && self.placement.historical.is_none()
            && matches!(self.placement.base, Order::Newer | Order::Equal)
            && matches!(self.placement.content, Order::Newer | Order::Equal)
    }

    pub(super) fn confirm_deletion(&self, observed: &mut super::deletion::Observation) -> bool {
        if !self.write.version.authenticated || self.doubtful {
            return false;
        }
        let dated = self.time.is_some_and(|time| observed.date(time));
        let changed = dated
            || !observed.authenticated
            || (observed.proof.is_none() && self.write.proof.is_some());
        observed.authenticated = true;
        if observed.proof.is_none() {
            observed.proof.clone_from(&self.write.proof);
        }
        changed
    }

    pub(super) fn value(&self) -> Option<&[u8]> {
        self.content.value()
    }

    pub(super) fn check_publication(
        &self,
        app: &App,
        deletion: &super::deletion::Observation,
        repair: Option<&super::RecordRepair>,
        tx: &Tx,
    ) -> Result<Option<super::PutBackSuccessor>, AppError> {
        let Some(value) = self.content.value() else {
            return Ok(None);
        };
        let version = self.write.version.version;
        if !self.covers_uploads
            || self.doubtful
            || !self.write.version.authenticated
            || self.write.applied.generation != deletion.generation
            || version != RecordVersion::new(self.write.applied.generation, self.write.applied.seq)
        {
            return Ok(None);
        }
        let op = SignedOp::peek(&self.op).map_err(|_| super::corrupt())?;
        let OpKind::RecordPut(put) = &op.body().kind else {
            return Err(super::corrupt());
        };
        if put.policy != deletion.put()?.policy || op.body().generation != deletion.generation {
            return Ok(None);
        }
        let successor = super::RecordSuccessor {
            repair: repair.filter(|r| r.deletion == deletion.revision()),
            value,
            version,
            revision: self.write.applied,
            writer: self.writer,
            expected_version: put.expected_version,
            conditions: &op.body().conditions,
            policy: &put.policy,
        };
        let signed = SignedOp::peek(&deletion.operation).map_err(|_| super::corrupt())?;
        app.with_deletion(deletion, &signed, tx, |owner, original, cx| {
            owner
                .record_put_back_successor(original, &successor, cx)
                .map(Some)
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FailedCheck {
    Shape,
    Grant,
    Opening,
}

/// Why a write wasn't taken.
enum Refused {
    /// Signed evidence of misbehaviour: a rollback.
    Misbehaviour(String),
    /// The signed item identifies the writer responsible for this failed check. A value
    /// that fails to open with its key held also identifies an own writer.
    Invalid {
        writer: [u8; 16],
        item: [u8; 32],
        reason: String,
        check: FailedCheck,
        checked: Option<RefusedVersion>,
    },
    /// Not a write the app takes: another collection, or a writer it can't find.
    Ignored,
    /// A write at the key read, its version plausible, that the app doesn't take on the
    /// service's word only: a missing date, or the certificate the service chose. It names
    /// nobody, but its version is followed, so the app's next write builds on it and puts
    /// back what it trusts, as over a flagged write (Dispatch spec 8.2). `version` is the one
    /// step 6 checked: a proof's when one gives it, else the view's. So is what may be a delete
    /// of a record that belongs to a history, while the app lacks the key that opens it.
    Unnamed(RefusedVersion),
    /// A delete of a record that belongs to a history: the app keeps its copy, names nobody
    /// and follows the delete's version (Dispatch spec 8.2).
    KeptCopy(RefusedVersion),
    /// A write without a record view, that no certificate the app holds authorizes, while
    /// the newest own `identity.json` names a certificate of the writer in force at its
    /// time that the app doesn't hold: the record's view decides (Dispatch wire 6.2
    /// "Accepting a write" step 1). It names the member of the collection.
    Unheld(Collection),
    /// Refusal whose writer's standing could not be confirmed from the Homeserver.
    Unconfirmed {
        item_hash: [u8; 32],
        checked: Option<RefusedVersion>,
    },
}

enum RefusedVersion {
    First(Box<HeldRecord>),
    Follow(Box<(FollowedWrite, Placement)>),
}

impl RefusedVersion {
    fn follow((mut write, placement): (FollowedWrite, Placement), named: bool) -> Self {
        write.named = named;
        Self::Follow(Box::new((write, placement)))
    }

    fn version(&self) -> WriteVersion {
        match self {
            Self::First(held) => held.write_version(),
            Self::Follow(checked) => checked.0.version,
        }
    }
}

impl Refused {
    fn invalid(
        writer: [u8; 16],
        item: [u8; 32],
        reason: &str,
        check: FailedCheck,
        checked: Option<RefusedVersion>,
    ) -> Self {
        Self::Invalid {
            writer,
            item,
            reason: reason.to_owned(),
            check,
            checked,
        }
    }
}

/// What reading a write came to ([`App::judge_write`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WriteRead {
    /// Taken: newer than the write held.
    Taken,
    /// The very write the app held.
    Equal,
    /// Older than the write held, or not shown newer ([`KeptReason::Older`]).
    Older(ShownWrite),
    /// Older than the write held, by an answer current before it: overtaken
    /// ([`KeptReason::Overtaken`]).
    Overtaken(ShownWrite, RecordVersion),
    /// The observation cannot be placed in this key's history.
    Unordered,
    /// The view holds no write of its key: nothing is judged, and a read owed for the key
    /// stays owed. A failed check of what the service sent ([`KeptReason::Refused`]).
    NoWrite,
    /// Refused: a failed check, a regression the protocol found, or a write the app doesn't
    /// take.
    Refused,
    /// A delete over which the app keeps its copy ([`SharedRecord::deleted`]).
    KeptCopy,
    /// Not judged: the protocol of its collection isn't told through everything before
    /// the write yet ([`App::may_tell`]); nothing was written for it.
    Waits,
}

impl WriteRead {
    /// Whether the answer that showed the write says anything of the record now: one
    /// overtaken by the write held or waiting for its owner cannot establish the current
    /// view (Dispatch spec 10.3).
    pub(super) fn says_of_now(self) -> bool {
        !matches!(
            self,
            Self::Overtaken(..) | Self::Unordered | Self::NoWrite | Self::Waits
        )
    }
}

/// What the source of a readable write establishes at this application.
#[derive(Clone, Copy)]
enum ObservationSource {
    View {
        at: Option<FeedPosition>,
        divergent: bool,
    },
    Applied,
    Reopened,
}

impl ObservationSource {
    fn divergent(self, current: bool, previous: bool, newer: bool) -> bool {
        match self {
            Self::View { divergent, .. } if current => divergent,
            Self::Applied if newer && current => false,
            _ => previous,
        }
    }

    /// What the judged write says of divergent uploads (Dispatch wire 7.4.14).
    /// A view read for a missing writer certificate replaces the feed observation.
    /// Even when it supplies a newer write, a view before an upload cannot clear it.
    fn upload_divergence(self, read: WriteRead) -> Divergence {
        match self {
            Self::View {
                at: Some(_),
                divergent,
            } if read.says_of_now() => Divergence::FromView(divergent),
            Self::Applied if read == WriteRead::Taken => Divergence::CheckUploads,
            _ => Divergence::Keep,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Divergence {
    Keep,
    FromView(bool),
    /// A newer feed write clears only the uploads it covers.
    CheckUploads,
}

/// What a read of one record came to ([`App::read_record_fresh`], Dispatch wire 7.4.9).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordRead {
    /// Read now: the Dispatch's current write is the one the app holds.
    Fresh(SharedRecord),
    /// Nothing read now replaced what the app holds: the earlier copy it keeps, if any.
    Kept {
        /// The copy the app keeps.
        record: Option<SharedRecord>,
        /// Why nothing read now replaced it.
        reason: KeptReason,
    },
}

/// Why a read of a record kept the earlier copy ([`RecordRead::Kept`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeptReason {
    /// The current service holds no record at the key, or forgot it. Its signed hosted
    /// `404` covers the app's observations at the key, within its current read scope. Or it
    /// shows the delete of a record over which the app keeps its copy
    /// ([`SharedRecord::deleted`]).
    NotFound,
    /// The Dispatch's write was refused: a failed check, or one that goes back on what the
    /// app has seen ([`super::AppEvent::WriteFlagged`]).
    Refused,
    /// The Dispatch shows another write than the one the app holds that isn't newer by the
    /// rule of Dispatch spec 10.3, by an answer current past the write held: older, or built
    /// on an earlier version than the one held. Both versions authenticated would be a
    /// rollback instead (an alarm, Dispatch spec 10.1), so `write.authenticated` `false`, or a
    /// held version that is the service's word only ([`SharedRecord::authenticated`]), says
    /// this is the service's claim of the record now, as for a record taken from a recovery
    /// upload. The event [`super::AppEvent::RecordShownOlder`] tells it too.
    Older(ShownWrite),
    /// The Dispatch shows an older write than the one the app holds, by an answer current at
    /// `current_at`, before the write held: overtaken by it, it says nothing of the record
    /// now (Dispatch spec 10.3).
    #[non_exhaustive]
    Overtaken {
        /// The write shown.
        write: ShownWrite,
        /// What the answer is current at: a read's head, a list page's `seq`.
        current_at: RecordVersion,
    },
    /// The answer says nothing of the record now (Dispatch spec 10.3): it can't be placed
    /// against what the app has seen at the key, as one from before it, one that doesn't
    /// cover an upload of the app's, or one of another service generation; or its protocol
    /// isn't told through everything before it yet. Read again after the next
    /// [`super::App::receive`]. So is a `404` to an app whose certificate lacks the record's
    /// read scope, which stays so until the certificate holds it (Dispatch spec 10.3.1).
    ///
    /// A write such an answer shows is still checked: one that fails can be flagged or
    /// followed on the copy the app keeps ([`SharedRecord::flagged`],
    /// [`SharedRecord::not_taken`]), though it isn't shown as the record's current write.
    Inconclusive,
    /// The Dispatch refused the read with an answer the same request won't change, such as
    /// `403 permission_missing` or `400` (the Retry column of Dispatch spec 6.4 saying "No"):
    /// reading again won't help as things stand.
    DispatchRefused {
        /// The error code.
        code: ErrorCode,
    },
    /// The Dispatch couldn't be read for now: the network, a `5xx` or a `429`, an answer
    /// that didn't verify or whose code this client doesn't know (Dispatch wire 7.6), or the
    /// signed `404` saying it doesn't host the identity, which says nothing of the record (Dispatch spec 10.3.1 "Absence", 12.7 step 5); the error,
    /// without content.
    Unreachable(String),
}

/// A write the Dispatch showed that the app didn't take for being older than the one it
/// holds ([`KeptReason::Older`], [`KeptReason::Overtaken`]). It passed the checks of Dispatch
/// spec 10.3, so its writer signed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ShownWrite {
    /// Its version: from a transition proof or a verified stub when `authenticated`, else the
    /// record view's.
    pub version: RecordVersion,
    /// Whether a transition proof naming the write, or its verified chain stub, gives
    /// `version` (Dispatch spec 10.3).
    pub authenticated: bool,
    /// Its item hash, which its writer signed.
    pub item_hash: [u8; 32],
    /// The app that signed it.
    pub writer: [u8; 16],
}

/// A feed read can date a deletion. A retry concerns one particular deletion.
/// A proof settling our submission need not wait for a foreign observation.
#[derive(Clone, Copy)]
enum WriteSource<'a> {
    Read { page_time_ms: Option<u64> },
    Retry(&'a super::deletion::Id),
    OwnProof,
}

impl WriteSource<'_> {
    /// A retry for another deletion checks only that duty. The feed or the
    /// matching retry takes the repair with its owner's decision (Dispatch spec 8.2).
    fn waits_for_delete(
        self,
        original: Option<&super::deletion::Id>,
        decision: &Publication,
    ) -> bool {
        let pending = matches!(decision, Publication::PendingObservation);
        match self {
            Self::OwnProof => false,
            Self::Read { .. } => pending,
            Self::Retry(due) => pending || original.is_some_and(|id| id != due),
        }
    }
}

struct WriteOutcome {
    taken: Taken,
    /// Only the retry that selected a replacement may send it after commit.
    selected: bool,
}

/// What [`App::take_write`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Taken {
    /// The collection owner still has to take an earlier deletion.
    Waits,
    /// A newer write, now held.
    New,
    /// The write held.
    Equal,
    /// The write held, unopened before, now opened: no newer write. No path from the feed
    /// reaches it today: a key that arrives reopens the record through `reopen_unreadable`
    /// before the feed meets the write again. It stays so that `New` keeps meaning newer.
    Reopened,
    /// Older than the write held ([`Order::Older`]).
    Older(ShownWrite),
    /// Older, by an answer current before the write held ([`Order::Overtaken`]).
    Historical(Historical),
    /// The current write remains refused by the protocol's regression check.
    Flagged,
}

impl App {
    // ---------------------------------------------------------------------------------
    // Keys and local reads

    /// The opaque collection ID for a canonical collection name under the app's naming key
    /// (Dispatch wire 1.5).
    ///
    /// Pass the protocol's canonical name prefixed with its protocol root, as for kinds
    /// (Dispatch spec 1, Dispatch wire 1.5), since the ID depends on the exact UTF-8 bytes.
    pub fn collection_id(&self, name: &str) -> [u8; 32] {
        pubky_dispatch_core::ident::collection_id(
            &self.state.meta.identity,
            &self.state.naming,
            name,
        )
    }

    /// The record key of `target`, from the naming key and the collection's policy (Dispatch
    /// spec 13.3).
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidData`] for a policy whose write scopes aren't sorted and unique.
    pub fn record_key(&self, target: &RecordTarget) -> Result<[u8; 32], AppError> {
        target.key_with(&self.state.meta.identity, &self.state.naming)
    }

    pub(crate) async fn held_record(&self, key: &[u8; 32]) -> Result<Option<HeldRecord>, AppError> {
        self.held_for(key, None).await
    }

    async fn held_for(
        &self,
        key: &[u8; 32],
        natural: Option<&[u8]>,
    ) -> Result<Option<HeldRecord>, AppError> {
        self.check_held(key, self.reader().get(&record_key_of(key)).await?, natural)
    }

    fn check_held(
        &self,
        key: &[u8; 32],
        held: Option<HeldRecord>,
        natural: Option<&[u8]>,
    ) -> Result<Option<HeldRecord>, AppError> {
        HeldRecord::registered(
            held,
            key,
            &self.state.meta.identity,
            &self.state.naming,
            &self.protocols,
            natural,
            &self.state.checked,
        )
    }

    /// Write `held` as the record the app holds at `key`, with its row in the index of its
    /// collection (`recc/`): the only place a record is written, so the two never differ.
    /// One that needs care, or waits for a history file, is listed so in the same commit
    /// ([`App::records_listed_for_care`]); it leaves that list only once its collection's
    /// protocol observed it ([`App::observe_readable_record`]), or a file accounts for it.
    pub(super) async fn put_held(
        &self,
        tx: &mut Tx,
        key: &[u8; 32],
        held: &HeldRecord,
    ) -> Result<(), AppError> {
        tx.put(&record_key_of(key), held)?;
        let index = collection_prefix(&self.collection_id(&held.collection));
        tx.put(&format!("{index}{}", b64(key)), &held.row())?;
        let scope = &held.policy.read_scope;
        if parent(scope).is_some() {
            tx.sub_scopes.push((held.collection.clone(), scope.clone()));
        }
        if held.needs_care(&self.protocols) || held.waits_for_file(&self.protocols) {
            self.set_care(key, &held.collection, true, tx).await?;
        }
        Ok(())
    }

    /// List record `key` of `collection` among those needing care, or take it off, with
    /// their number, `tx`'s writes included.
    pub(super) async fn set_care(
        &self,
        key: &[u8; 32],
        collection: &str,
        needed: bool,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let list = care_key(&self.collection_id(collection));
        let row = format!("{list}/{}", b64(key));
        let listed = match tx.pending_state(&row) {
            Some(listed) => listed,
            None => self.reader().exists(&row).await?,
        };
        if listed == needed {
            return Ok(());
        }
        let count = self.read_in::<u64>(&list, tx).await?.unwrap_or(0);
        let count = if needed {
            tx.put(&row, &())?;
            count.checked_add(1)
        } else {
            tx.delete(&row)?;
            count.checked_sub(1)
        }
        .ok_or_else(store_corrupt)?;
        if count == 0 {
            tx.delete(&list)
        } else {
            tx.put(&list, &count)
        }
    }

    pub(super) async fn held_in(
        &self,
        key: &[u8; 32],
        tx: &Tx,
    ) -> Result<Option<HeldRecord>, AppError> {
        self.check_held(key, self.read_in(&record_key_of(key), tx).await?, None)
    }

    /// What `tx` leaves at `key` once it commits: its own write there, else the store's
    /// value. Every judging of a write reads through the transaction it writes in, so two
    /// writes of one record in one commit, such as two views of one key on a list page, are
    /// each judged against what the other left.
    pub(super) async fn read_in<T: serde::de::DeserializeOwned>(
        &self,
        key: &str,
        tx: &Tx,
    ) -> Result<Option<T>, AppError> {
        match tx.pending_get::<T>(key)? {
            Some(pending) => Ok(pending),
            None => self.reader().get(key).await,
        }
    }

    /// The collection of the record the app holds at `key`, as its write named it.
    pub(crate) async fn held_collection(
        &self,
        key: &[u8; 32],
    ) -> Result<Option<Collection>, AppError> {
        Ok(self
            .held_record(key)
            .await?
            .map(|held| Collection::new(&held.collection, held.policy)))
    }

    /// The record the app holds at `key`, without reading the Dispatch.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn shared_record(&self, key: &[u8; 32]) -> Result<Option<SharedRecord>, AppError> {
        self.shared_record_for(key, None).await
    }

    async fn shared_record_for(
        &self,
        key: &[u8; 32],
        natural: Option<&[u8]>,
    ) -> Result<Option<SharedRecord>, AppError> {
        let Some(held) = self.held_for(key, natural).await? else {
            return Ok(None);
        };
        Ok(Some(held.shared(
            key,
            self.is_divergent(key).await?,
            &self.protocols,
        )))
    }

    /// Every record the app holds of `collection`, without reading the Dispatch.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn records_of(&self, collection: &str) -> Result<Vec<SharedRecord>, AppError> {
        let reader = self.reader();
        let rows = self.held_rows(collection).await?;
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for (key, row) in rows {
            let held = reader
                .get::<HeldRecord>(&record_key_of(&key))
                .await?
                .ok_or_else(store_corrupt)?;
            held.check_index(collection, &row)?;
            if let Some(held) = self.check_held(&key, Some(held), None)? {
                out.push(held.shared(&key, false, &self.protocols));
            }
        }
        self.read_divergence(&mut out).await?;
        Ok(out)
    }

    /// What the index says of each record the app holds of `collection`: none is opened for it.
    pub(super) async fn held_rows(
        &self,
        collection: &str,
    ) -> Result<Vec<([u8; 32], HeldRow)>, AppError> {
        let index = collection_prefix(&self.collection_id(collection));
        let rows = self.reader().scan(&index).await?.into_iter();
        rows.map(|(rest, row)| Ok((unb64_array(&rest).map_err(|_| store_corrupt())?, row)))
            .collect()
    }

    /// The read scopes of the records the app holds of `collection`, as the device has them.
    pub(super) async fn read_scopes_of(
        &self,
        collection: &str,
    ) -> Result<BTreeSet<String>, AppError> {
        let rows = self.held_rows(collection).await?.into_iter();
        Ok(rows.map(|(_, row)| row.read_scope).collect())
    }

    /// The records the app holds of `collection` that need care: those the protocol can't go
    /// by from what [`super::Protocol::observe_record`] was given alone. A record is listed
    /// in the commit that takes it, or a view of it,
    ///
    /// - when its value isn't open ([`RecordContent::Unreadable`]);
    /// - when only the service's word gives its version ([`SharedRecord::authenticated`]);
    /// - when its next write builds on another write than the one held
    ///   ([`SharedRecord::flagged`], [`SharedRecord::not_taken`],
    ///   [`SharedRecord::different_write_at_held_version`]);
    /// - when it is a copy kept over a delete ([`SharedRecord::deleted`]);
    /// - when its latest view shows divergent uploads ([`SharedRecord::divergent`]).
    ///
    /// It leaves the list in the commit that observes it with none of these left, or, for a
    /// deleted one, that takes the delete so. So every other record held with a value was
    /// observed as it is held, and one listed can have none of these left: its flags say.
    /// A collection's list is complete once the collection is listed ([`App::listing_owed`]),
    /// as [`App::records_of`] is, whose other records this doesn't read, nor the Dispatch.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn records_needing_care(
        &self,
        collection: &str,
    ) -> Result<Vec<SharedRecord>, AppError> {
        let mut records = self.records_listed_for_care(collection).await?;
        records.retain(|(record, only_waits)| record.divergent || !only_waits);
        Ok(records.into_iter().map(|(record, _)| record).collect())
    }

    /// The records of `collection` that need care ([`App::records_needing_care`]), and those that
    /// wait for a history file, each with whether it only does that.
    pub(super) async fn records_listed_for_care(
        &self,
        collection: &str,
    ) -> Result<Vec<(SharedRecord, bool)>, AppError> {
        let reader = self.reader();
        let list = care_key(&self.collection_id(collection));
        let Some(count) = reader.get::<u64>(&list).await? else {
            return Ok(Vec::new());
        };
        let rows = reader.scan::<()>(&format!("{list}/")).await?;
        if count == 0 || u64::try_from(rows.len()).ok() != Some(count) {
            return Err(store_corrupt());
        }
        let mut out = Vec::with_capacity(rows.len());
        let mut only_waits = Vec::with_capacity(rows.len());
        for (rest, ()) in rows {
            let key = unb64_array::<32>(&rest).map_err(|_| store_corrupt())?;
            let held = reader
                .get::<HeldRecord>(&record_key_of(&key))
                .await?
                .filter(|held| held.collection == collection)
                .ok_or_else(store_corrupt)?;
            if let Some(held) = self.check_held(&key, Some(held), None)? {
                let (needs_care, waits) = (
                    held.needs_care(&self.protocols),
                    held.waits_for_file(&self.protocols),
                );
                only_waits.push(waits && !needs_care);
                out.push(held.shared(&key, false, &self.protocols));
            }
        }
        self.read_divergence(&mut out).await?;
        Ok(out.into_iter().zip(only_waits).collect())
    }

    // Set `divergent` of each of `records`, as `is_divergent` tells it: one read for one
    // record, one scan of the marks for several. The app holds few marks, if any.
    async fn read_divergence(&self, records: &mut [SharedRecord]) -> Result<(), AppError> {
        match records {
            [] => {}
            [record] => record.divergent = self.is_divergent(&record.key).await?,
            _ => {
                let mut marks = std::collections::HashSet::new();
                self.reader()
                    .scan_bytes_each(super::uploaded::DIVERGENT_PREFIX, |key, _| {
                        marks.insert(key);
                    })
                    .await?;
                for record in records {
                    record.divergent = marks.contains(b64(&record.key).as_bytes());
                }
            }
        }
        Ok(())
    }

    /// The writes the app refused (Dispatch spec 8.2), by record key. Each write is kept once,
    /// at the version it was last shown at, and at most eight for each record, the one shown
    /// at the lowest version going first.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn flagged_writes(&self) -> Result<Vec<FlaggedWrite>, AppError> {
        Ok(self
            .reader()
            .scan::<FlaggedWrite>(FLAG_PREFIX)
            .await?
            .into_iter()
            .map(|(_, flagged)| flagged)
            .collect())
    }

    /// The write the app holds of the record at `key`, or the delete it keeps a copy over, with
    /// the certificate and proof it was checked with: the operation of [`App::shared_evidence`]
    /// for one record, without reading the others.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn kept_record_op(&self, key: &[u8; 32]) -> Result<Option<KeptOp>, AppError> {
        let held = self.held_record(key).await?;
        Ok(held.and_then(|held| held.into_evidence(&self.protocols)))
    }

    /// The evidence the app keeps of the shared state: the record write it holds for each
    /// record, or the delete it keeps a copy over, with the certificate and proof it was checked
    /// with, the claim entries it keeps, and the SETTLED and tombstone proofs, for the uploads
    /// of a move or a recovery (Dispatch spec 6.3, 12.5 step 3, 12.6 step 3).
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn shared_evidence(&self) -> Result<SharedEvidence, AppError> {
        self.shared_evidence_with_details(false, false, None).await
    }

    pub(super) async fn shared_evidence_with_details(
        &self,
        collect_records: bool,
        collect_omissions: bool,
        mut details: Option<&mut super::LossInventoryDetails>,
    ) -> Result<SharedEvidence, AppError> {
        let mut ops = Vec::new();
        for (suffix, held) in self.reader().scan::<HeldRecord>(RECORD_PREFIX).await? {
            let key = unb64_array(&suffix).map_err(|_| store_corrupt())?;
            let Some(held) = self.check_held(&key, Some(held), None)? else {
                continue;
            };
            if collect_records && let Some(details) = details.as_deref_mut() {
                let (version, followed, deleted) = held.base_write();
                details.records.push(LossRecordApplication {
                    key,
                    held: held.applied,
                    followed,
                    version,
                    deleted,
                    gone: held.gone,
                });
            }
            ops.extend(held.into_evidence(&self.protocols));
        }
        let (claim_ops, proofs, claim_entries_left_out) = self
            .claim_evidence_items(if collect_omissions { details } else { None })
            .await?;
        ops.extend(claim_ops);
        Ok(SharedEvidence {
            ops,
            proofs,
            claim_entries_left_out,
        })
    }

    /// The protocol's mark of what the app has seen in record `key`, its high water.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn record_seen(&self, key: &[u8; 32]) -> Result<Option<Vec<u8>>, AppError> {
        Ok(self
            .reader()
            .get::<SeenMark>(&seen_key(key))
            .await?
            .map(|mark| mark.mark))
    }

    /// Apply the collection owner's changes at the same verified boundary as its
    /// native mark, including a later covering view of the delete (Dispatch spec 8.2).
    fn end_record_lifetime(
        &self,
        key: [u8; 32],
        collection: &Collection,
        version: RecordVersion,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        self.tell_record_owner(key, collection, tx, |protocol, record, context| {
            protocol.record_lifetime_ended(record, version, context)
        })?;
        tx.delete(&seen_key(&key))
    }

    /// As [`App::let_all_go`], for a record of which the app has nothing but its mark, if that, and
    /// which this commit keeps as `filed`.
    pub(super) fn let_seen_go(
        &self,
        collection: &Collection,
        filed: FiledCopy,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        tx.delete(&seen_key(&filed.key))?;
        self.tell_let_go(filed.key, collection, &[filed], tx)
    }

    fn tell_let_go(
        &self,
        key: [u8; 32],
        collection: &Collection,
        filed: &[FiledCopy],
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        self.tell_record_owner(key, collection, tx, |protocol, record, context| {
            protocol.record_let_go(record, filed, context)
        })
    }

    /// `tell` the protocol of `collection` something of the record at `key`, and add its writes to
    /// the commit.
    fn tell_record_owner(
        &self,
        key: [u8; 32],
        collection: &Collection,
        tx: &mut Tx,
        tell: impl FnOnce(
            &dyn super::Protocol,
            &super::RecordMarkContext<'_>,
            &super::ReceiveContext<'_>,
        ) -> Result<Vec<super::LocalWrite>, super::StoreFailure>,
    ) -> Result<(), AppError> {
        let owner = self
            .protocols
            .of_collection(&collection.name)
            .ok_or_else(store_corrupt)?;
        let record = super::RecordMarkContext {
            key,
            collection,
            identity: self.state.meta.identity,
            naming: &self.state.naming,
        };
        let context = super::ReceiveContext::new(
            &self.state,
            &self.protocols,
            &owner.name,
            self.env.store.store().as_ref(),
            &self.ns,
            false,
            &[],
            tx.pending_local(),
            tx.pending_writes(),
        );
        let local = tell(owner.protocol.as_ref(), &record, &context).map_err(AppError::Protocol)?;
        let bytes = super::local_writes_bytes(&local);
        if bytes > super::MAX_STEP_LOCAL_BYTES {
            return Err(crate::error::StoreError::TooLarge {
                size: u64::try_from(bytes).unwrap_or(u64::MAX),
                cap: super::MAX_STEP_LOCAL_BYTES as u64,
            }
            .into());
        }
        tx.local(&super::protocols::qualify(&owner.name, local))
    }

    /// Let what the app keeps of these deleted records go, once a history file accounts for each:
    /// from now on the app is as one that joined after they moved, and has what the file holds
    /// (Dispatch spec 10.4). Nothing else may, since the protocol is told so
    /// ([`super::Protocol::record_let_go`]). It all goes in one commit, with what the protocol
    /// writes for each. Where only all of it together is more than a commit takes, each record goes
    /// in one of its own.
    pub(super) async fn let_all_go(&mut self, copies: &[SharedRecord]) -> Result<(), AppError> {
        match self.let_go_together(copies).await {
            Err(AppError::Store(crate::error::StoreError::TooLarge { cap, .. }))
                if cap == crate::store::MAX_BATCH_BYTES => {}
            done => return done,
        }
        // Where the commit itself was refused, the app owes a reload, which no later commit makes.
        self.reload_if_needed().await?;
        for copy in copies {
            self.let_go_together(std::slice::from_ref(copy)).await?;
        }
        Ok(())
    }

    async fn let_go_together(&mut self, copies: &[SharedRecord]) -> Result<(), AppError> {
        if copies.is_empty() {
            return Ok(());
        }
        let mut tx = self.tx()?;
        for copy in copies {
            self.let_copy_go(copy, &mut tx).await?;
        }
        self.commit(tx).await
    }

    async fn let_copy_go(&self, copy: &SharedRecord, tx: &mut Tx) -> Result<(), AppError> {
        let key = copy.key;
        let collection = Collection::new(&copy.collection, copy.policy.clone());
        let held = self.held_record(&key).await?;
        let filed = self.filed_record(&copy.collection, &key).await?;
        // The protocol hears of the end of a lifetime as at any other delete: of a collection that
        // has them, by the delete that ended it, if the service proved one.
        let deleted = held.as_ref().and_then(HeldRecord::proved_delete);
        let owner = self.protocols.of_collection(&copy.collection);
        let has_lifetimes =
            owner.is_some_and(|owner| owner.protocol.mark_ends_at_delete(&copy.collection));
        match deleted.filter(|_| has_lifetimes) {
            Some(version) => self.end_record_lifetime(key, &collection, version, tx)?,
            None => tx.delete(&seen_key(&key))?,
        }
        self.tell_let_go(key, &collection, &filed, tx)?;
        self.set_care(&key, &copy.collection, false, tx).await?;
        // Without its row, only this says that a listing before showed a record that is gone.
        if let Some(gone) = held.and_then(|held| held.gone_at()) {
            let id = collection.id(&self.identity(), &self.state.naming);
            let absent = inventory::Member::Absent;
            self.observe_member(&id, &key, gone, absent, tx).await?;
        }
        let index = collection_prefix(&self.collection_id(&copy.collection));
        tx.delete(&format!("{index}{}", b64(&key)))?;
        tx.delete(&record_key_of(&key))?;
        tx.delete_prefix(&flag_prefix(&key))
    }

    // ---------------------------------------------------------------------------------
    // Reads from the Dispatch

    /// Read `target` from the Dispatch (`GET /records/{key}`, Dispatch wire 7.4.9), take the
    /// write if it passes the checks and is newer, and return what the app holds then. A key
    /// the Dispatch doesn't know, or forgot, leaves what the app holds.
    ///
    /// # Errors
    ///
    /// A rollback for signed evidence of misbehaviour; a failed call or commit.
    pub async fn read_record(
        &mut self,
        target: &RecordTarget,
    ) -> Result<Option<SharedRecord>, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            let key = self.record_key(target)?;
            self.fetch_record(&key, &target.collection, Some(&target.natural_key))
                .await?;
            self.shared_record_for(&key, Some(&target.natural_key))
                .await
        })
        .await
    }

    /// Read the record at `key` from the Dispatch and take its write; what came of it.
    pub(crate) async fn fetch_record(
        &mut self,
        key: &[u8; 32],
        collection: &Collection,
        natural_key: Option<&[u8]>,
    ) -> Result<Fetched, AppError> {
        Ok(
            Box::pin(self.fetch_record_application(key, collection, natural_key))
                .await?
                .0,
        )
    }

    pub(super) async fn fetch_record_application(
        &mut self,
        key: &[u8; 32],
        collection: &Collection,
        natural_key: Option<&[u8]>,
    ) -> Result<(Fetched, Option<CurrentRead>), AppError> {
        self.fetch_record_with(key, collection, natural_key, None)
            .await
    }

    async fn fetch_record_with(
        &mut self,
        key: &[u8; 32],
        collection: &Collection,
        natural_key: Option<&[u8]>,
        unconfirmed_identity: Option<UnconfirmedIdentity>,
    ) -> Result<(Fetched, Option<CurrentRead>), AppError> {
        let uploads = self.record_uploads(key, collection).await?;
        let answer = Box::pin(self.record_answer(key, uploads)).await?;
        Box::pin(self.take_fetched(key, collection, natural_key, unconfirmed_identity, answer))
            .await
    }

    /// Take the write that `answer` shows, for [`App::fetch_record_application`].
    async fn take_fetched(
        &mut self,
        key: &[u8; 32],
        collection: &Collection,
        natural_key: Option<&[u8]>,
        unconfirmed_identity: Option<UnconfirmedIdentity>,
        answer: RecordAnswer,
    ) -> Result<(Fetched, Option<CurrentRead>), AppError> {
        let record = match answer {
            RecordAnswer::View(record) => record,
            RecordAnswer::Absent(head)
                if self.state.cert.holds_scope(&collection.policy.read_scope) =>
            {
                self.note_absence(*key, head);
                return Ok((Fetched::Absent(head), None));
            }
            RecordAnswer::Absent(_) | RecordAnswer::Inconclusive => {
                return Ok((Fetched::Read(WriteRead::Unordered), None));
            }
            // It doesn't host the identity: that says nothing of the record, and the
            // service reads as unreachable (Dispatch spec 10.3.1 "Absence", 12.7 step 5).
            RecordAnswer::NotHosted(error) => return Ok((Fetched::NotHosted(error), None)),
        };
        let mut tx = self.tx()?;
        let expect = Some(ExpectedRecord {
            key,
            collection,
            natural_key,
            unconfirmed_identity,
        });
        let at = match record.at {
            CurrentAt::Answer(v)
                if record.at_known_tip && record.covers_uploads && record.view.key == *key =>
            {
                CurrentAt::KeyAtKnownTip(v, record.view.divergent)
            }
            at => at,
        };
        let read = self
            .take_view(&record.view, at, expect, record.covers_uploads, &mut tx)
            .await?;
        self.commit(tx).await?;
        // A view can still supply historical write evidence after a provider change.
        // Only the service generation the app follows can report this key as fresh now.
        // The answer's head is current at its own `seq` ([`CurrentAt::of`]).
        let head = match record.at {
            CurrentAt::Answer(v) if v.generation == self.state.meta.generation => {
                Some(position(v.generation, v.version))
            }
            _ => None,
        };
        let Some(head) = head.filter(|_| record.covers_uploads) else {
            return Ok((Fetched::Read(WriteRead::Unordered), None));
        };
        let version = RecordVersion::new(record.view.generation, record.view.version);
        Ok((
            Fetched::Read(read),
            Some((version, record.view.revision, head)),
        ))
    }

    /// [`App::read_record`], telling a copy read now from an earlier one the app keeps
    /// (Dispatch wire 7.4.9): [`RecordRead::Fresh`] when the Dispatch's current write is what the
    /// app holds after the read, taken now or the very write it held; otherwise
    /// [`RecordRead::Kept`], with the copy the app keeps, if any, and why nothing read now
    /// replaced it: a `404`, a write refused, an older write than the one held, shown by an
    /// answer current past it or overtaken by it, an answer that says nothing of the record
    /// now, a read the Dispatch refused for good, or a Dispatch it couldn't read for now. A kept copy isn't evidence of the Dispatch's state now.
    ///
    /// # Errors
    ///
    /// A rollback for signed evidence of misbehaviour, an alarm, a refusal of the app's
    /// rules, or a failed commit. A failed call isn't one: it reads as
    /// [`KeptReason::DispatchRefused`] or [`KeptReason::Unreachable`]. A call the app ended itself
    /// is ([`App::reads_give_way_to`]): [`crate::error::TransportError::GaveWay`].
    pub async fn read_record_fresh(
        &mut self,
        target: &RecordTarget,
    ) -> Result<RecordRead, AppError> {
        Ok(self.read_record_failing(target).await?.0)
    }

    /// [`Self::read_record_fresh`], with the position of the signed head the answer was
    /// verified at (Dispatch wire 6.7, 7.4.9): its `generation` and `seq`. It is given with
    /// [`RecordRead::Fresh`], and with [`RecordRead::Kept`] for [`KeptReason::NotFound`]: the
    /// Dispatch held no record at the key as of that head, whether or not the app keeps a
    /// copy. An app compares the positions of two reads with [`Self::received_order`]
    /// (Dispatch spec 8.3) to tell whether one reflects an earlier state than the other, and
    /// reads again. `None` with every other [`KeptReason`]: no answer read now confirmed the
    /// copy or the record's absence, so no head dates it.
    ///
    /// # Errors
    ///
    /// As [`Self::read_record_fresh`].
    pub async fn read_record_fresh_with_head(
        &mut self,
        target: &RecordTarget,
    ) -> Result<(RecordRead, Option<FeedPosition>), AppError> {
        let (read, head, _) = self.read_record_failing(target).await?;
        Ok((read, head))
    }

    /// [`Self::read_record_fresh_with_head`], with the error behind a
    /// [`KeptReason::Unreachable`], if the request itself failed.
    pub(super) async fn read_record_failing(
        &mut self,
        target: &RecordTarget,
    ) -> Result<(RecordRead, Option<FeedPosition>, Option<AppError>), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            let key = self.record_key(target)?;
            let fetched = Box::pin(self.fetch_record_application(
                &key,
                &target.collection,
                Some(&target.natural_key),
            ))
            .await;
            self.record_read(target, &key, fetched).await
        })
        .await
    }

    /// What the read of `target`, the record at `key`, came to, once `fetched` is taken
    /// ([`Self::read_record_failing`]).
    async fn record_read(
        &self,
        target: &RecordTarget,
        key: &[u8; 32],
        fetched: Result<(Fetched, Option<CurrentRead>), AppError>,
    ) -> Result<(RecordRead, Option<FeedPosition>, Option<AppError>), AppError> {
        Box::pin(async move {
            let (mut absent_at, mut failed) = (None, None);
            let reason = match fetched {
                Ok((Fetched::Read(WriteRead::Taken | WriteRead::Equal), Some((_, _, head)))) => {
                    if let Some(record) = self
                        .shared_record_for(key, Some(&target.natural_key))
                        .await?
                    {
                        return Ok((RecordRead::Fresh(record), Some(head), None));
                    }
                    KeptReason::Refused
                }
                Ok((Fetched::Read(WriteRead::KeptCopy), read)) => {
                    absent_at = read.map(|(_, _, head)| head);
                    match absent_at {
                        Some(_) => KeptReason::NotFound,
                        None => KeptReason::Inconclusive,
                    }
                }
                Ok((Fetched::Read(WriteRead::Older(write)), _)) => KeptReason::Older(write),
                Ok((Fetched::Read(WriteRead::Overtaken(write, current_at)), _)) => {
                    KeptReason::Overtaken { write, current_at }
                }
                Ok((Fetched::Read(WriteRead::Waits | WriteRead::Unordered), _)) => {
                    KeptReason::Inconclusive
                }
                Ok((
                    Fetched::Read(
                        WriteRead::Refused
                        | WriteRead::NoWrite
                        | WriteRead::Taken
                        | WriteRead::Equal,
                    ),
                    _,
                )) => KeptReason::Refused,
                Ok((Fetched::Absent(head), _)) => {
                    absent_at = Some(head);
                    KeptReason::NotFound
                }
                // A Dispatch that doesn't host the identity says nothing of the record: it
                // reads as unreachable (Dispatch spec 10.3.1 "Absence", 12.7 step 5).
                Ok((Fetched::NotHosted(error), _)) => {
                    KeptReason::Unreachable(AppError::Dispatch(*error).to_string())
                }
                Err(AppError::Dispatch(ClientError::Dispatch { code, .. }))
                    if code.retry() == pubky_dispatch_core::http::Retry::No =>
                {
                    KeptReason::DispatchRefused { code }
                }
                Err(error) if error.refused_or_failed() => {
                    let why = error.to_string();
                    failed = Some(error);
                    KeptReason::Unreachable(why)
                }
                Err(error) => return Err(error),
            };
            let record = self
                .shared_record_for(key, Some(&target.natural_key))
                .await?;
            Ok((RecordRead::Kept { record, reason }, absent_at, failed))
        })
        .await
    }

    /// [`Self::read_record_fresh_with_head`] from the answer that `asked` got beside other
    /// reads ([`Self::read_at_once`], [`Self::read_record_claim_and_identity`]).
    pub(super) async fn take_record_beside(
        &mut self,
        target: &RecordTarget,
        asked: &RecordAsked,
        answer: Result<answers::RecordAnswer, CallError>,
    ) -> Result<(RecordRead, Option<FeedPosition>), AppError> {
        self.next_answer_of(&asked.client).await?;
        let key = &asked.key;
        let fetched = match self.take_record_answer(key, asked.uploads, answer).await {
            Ok(answer) => {
                self.take_fetched(
                    key,
                    &target.collection,
                    Some(&target.natural_key),
                    None,
                    answer,
                )
                .await
            }
            Err(error) => Err(error),
        };
        let (read, head, _) = self.record_read(target, key, fetched).await?;
        Ok((read, head))
    }

    /// Read the service's current record, its installed version and its exact application
    /// alongside the retained signed write (Dispatch wire 6.2, 6.3, 7.4.9). A missing or noncurrent
    /// read returns no evidence. A divergent or doubtful record keeps its ordinary flags.
    ///
    /// # Errors
    ///
    /// As [`Self::read_record_fresh`].
    pub async fn read_record_application(
        &mut self,
        target: &RecordTarget,
    ) -> Result<Option<RecordApplication>, AppError> {
        self.ready_local().await?;
        self.refuse_when_stopped()?;
        let key = self.record_key(target)?;
        let (
            Fetched::Read(WriteRead::Taken | WriteRead::Equal),
            Some((installed_version, application, _)),
        ) = Box::pin(self.fetch_record_application(
            &key,
            &target.collection,
            Some(&target.natural_key),
        ))
        .await?
        else {
            return Ok(None);
        };
        let Some(held) = self.held_for(&key, Some(&target.natural_key)).await? else {
            return Ok(None);
        };
        if held.gone || held.follow.is_some() || held.applied != application {
            return Ok(None);
        }
        let record = held.shared(&key, self.is_divergent(&key).await?, &self.protocols);
        Ok(Some(RecordApplication {
            record,
            installed_version,
            application,
            evidence: KeptOp {
                op: held.op,
                cert: held.cert,
                proof: held.proof,
            },
        }))
    }

    /// The Dispatch's view of record `key` (`GET /records/{key}`, Dispatch wire 7.4.9), with what
    /// it is current at: the answer's head, of the generation it names; `None`
    /// for a key it doesn't know, or forgot, at an account it hosts, which is absence
    /// (Dispatch spec 10.3.1 "Absence", [`App::note_absent`]).
    ///
    /// # Errors
    ///
    /// The signed `404` saying the Dispatch doesn't host the identity, as the failed call it
    /// is: the service reads as unreachable, and the record isn't absent (Dispatch spec
    /// 10.3.1 "Absence", 12.7 step 5). The rollback alarm for a permanent record the app
    /// holds live that reads absent; a failed call.
    pub(super) async fn record_view(
        &mut self,
        key: &[u8; 32],
        collection: &Collection,
    ) -> Result<Option<Box<ObservedView>>, AppError> {
        let uploads = self.record_uploads(key, collection).await?;
        match Box::pin(self.record_answer(key, uploads)).await? {
            RecordAnswer::View(record) => Ok(Some(record)),
            RecordAnswer::Absent(_) | RecordAnswer::Inconclusive => Ok(None),
            RecordAnswer::NotHosted(error) => Err(AppError::Dispatch(*error)),
        }
    }

    fn upload_for_collection(
        &self,
        collection: &str,
        due: Option<ListDue>,
    ) -> Option<FeedPosition> {
        let due = due?;
        let owner = self.protocols.of_collection(collection)?;
        due.upload.filter(|_| due.at(&owner.name).is_some())
    }

    async fn listing_upload(&self, collection: &str) -> Result<Option<FeedPosition>, AppError> {
        Ok(self.upload_for_collection(collection, self.reader().get::<ListDue>(LIST_DUE).await?))
    }

    pub(super) async fn record_uploads(
        &self,
        key: &[u8; 32],
        collection: &Collection,
    ) -> Result<[Option<FeedPosition>; 2], AppError> {
        Ok([
            self.record_upload(key).await?,
            self.listing_upload(&collection.name).await?,
        ])
    }

    fn covers_upload(&self, at: FeedPosition, upload: FeedPosition) -> bool {
        at.generation == self.state.meta.generation && self.covers(at, upload)
    }

    fn covers_uploads(&self, at: FeedPosition, uploads: [Option<FeedPosition>; 2]) -> bool {
        uploads
            .into_iter()
            .flatten()
            .all(|upload| self.covers_upload(at, upload))
    }

    /// A covering key GET can have an earlier chain head than a collection snapshot
    /// that already showed the same application and divergence (Dispatch wire 7.4.9).
    pub(super) async fn upload_view_already_held(
        &self,
        view: &SharedRecordView,
        upload: FeedPosition,
        tx: &Tx,
    ) -> Result<bool, AppError> {
        let Some(held) = self.held_in(&view.key, tx).await? else {
            return Ok(false);
        };
        Ok(self.covers_upload(held.observed, upload)
            && held.op == view.op
            && held.applied == view.revision
            && held.base_write().1 == view.revision
            && self.is_divergent(&view.key).await? == view.divergent)
    }

    /// Read a held delete's current signed operation without delivering it ahead of the
    /// feed. Only a verified later application can overtake the held replacement.
    pub(super) async fn current_put_back_write(
        &mut self,
        deletion: &super::deletion::Observation,
    ) -> Result<Option<Accepted>, AppError> {
        let collection = Collection::new(&deletion.collection, deletion.put()?.policy);
        let Some(observed) = self.record_view(&deletion.key, &collection).await? else {
            return Ok(None);
        };
        if !observed.covers_uploads {
            return Ok(None);
        }
        let ObservedView { view, at, .. } = *observed;
        let evidence = Evidence::from_view(&view, at, None);
        let tx = self.tx()?;
        match self
            .accept_write(
                &evidence,
                Some(ExpectedRecord::at(&deletion.key, &collection)),
                &tx,
            )
            .await?
            .0
        {
            Ok(accepted) if accepted.current_for_publication() => {
                let at = self.feed_order(
                    accepted.write.applied.generation,
                    accepted.write.applied.seq,
                );
                let original = self.feed_order(deletion.generation, deletion.seq);
                if at > original && accepted.write.applied.item_hash != deletion.delete.item_hash
                    || at == original
                        && accepted.write.applied.item_hash == deletion.delete.item_hash
                        && accepted.write.version.version == deletion.delete.version
                {
                    return Ok(Some(accepted));
                }
            }
            Err(Refused::Misbehaviour(reason)) => {
                return Err(self.raise(Alarm::Rollback { reason }).await);
            }
            _ => {}
        }
        Err(Refusal::NotNow(
            "the current record does not establish this delete or its successor".into(),
        )
        .into())
    }

    /// The Dispatch's answer to `GET /records/{key}` (Dispatch wire 7.4.9), telling a key it
    /// doesn't hold from an identity it doesn't host.
    pub(super) async fn record_answer(
        &mut self,
        key: &[u8; 32],
        uploads: [Option<FeedPosition>; 2],
    ) -> Result<RecordAnswer, AppError> {
        let answer = self.client.record_with_head(key).await;
        self.take_record_answer(key, uploads, answer).await
    }

    /// Take `answer`, the Dispatch's to `GET /records/{key}` ([`App::record_answer`]). It has to
    /// cover `uploads`, those the app knew of when it asked.
    async fn take_record_answer(
        &mut self,
        key: &[u8; 32],
        uploads: [Option<FeedPosition>; 2],
        answer: Result<answers::RecordAnswer, CallError>,
    ) -> Result<RecordAnswer, AppError> {
        let (result, head) = match answer {
            Ok(answer) => (Ok(answer), None),
            Err(failure) => (Err(failure.error), failure.head),
        };
        let (view, head) = match self.take(result).await {
            Ok(answer) => (Some(answer.view), answer.head),
            Err(AppError::Dispatch(error)) if error.is_not_hosted() => {
                return Ok(RecordAnswer::NotHosted(Box::new(error)));
            }
            Err(error) if error.code() == Some(ErrorCode::NotFound) => {
                let head = head.ok_or_else(|| {
                    ClientError::InvalidResponse(
                        "Dispatch wire 7.1: a hosted record absence carries a head".into(),
                    )
                })?;
                (None, *head)
            }
            Err(error) => return Err(error),
        };
        let at = self.current_at(head, None).await?;
        let at_known_tip = self.keep_record_tip(head).await?;
        // An upload has no record.put of its own. Only an observation covering that
        // transition can judge what the upload changed, even at a previously unknown key.
        let covers_uploads = self.covers_uploads(position(head.generation, head.seq), uploads);
        if let Some(view) = view {
            return Ok(RecordAnswer::View(Box::new(ObservedView {
                view,
                at,
                covers_uploads,
                at_known_tip,
            })));
        }
        if !covers_uploads {
            return Ok(RecordAnswer::Inconclusive);
        }
        let mut tx = self.tx()?;
        let current = self.note_absent(key, at, MissingFrom::Key, &mut tx).await?;
        if current
            && at_known_tip
            && let Some(collection) = self.held_collection(key).await?
        {
            self.observe_member(
                &collection.id(&self.identity(), &self.state.naming),
                key,
                position(head.generation, head.seq),
                inventory::Member::Absent,
                &mut tx,
            )
            .await?;
        }
        if !tx.is_empty() {
            self.commit(tx).await?;
        }
        Ok(if current {
            RecordAnswer::Absent(position(head.generation, head.seq))
        } else {
            RecordAnswer::Inconclusive
        })
    }

    /// Keep the observed head before a key read takes effect: the newest one, and one before
    /// it that the stubs haven't reached, so that a fork it shows is still found after a
    /// restart (Dispatch wire 6.7). A listing can learn the newest in memory before a local
    /// read interrupts its first commit. Only a tip already saved by an earlier observation
    /// can confirm an inbox-only advance.
    async fn keep_record_tip(&mut self, head: SignedHead) -> Result<bool, AppError> {
        let Some(chain) = &self.state.chain else {
            return Ok(false);
        };
        let Some(tip) = chain.newest else {
            return Ok(false);
        };
        if head.generation != self.state.meta.generation || tip.generation != head.generation {
            return Ok(false);
        }
        let saved = self.reader().get::<ChainRecord>(key::CHAIN).await?;
        if let Some(saved) = saved {
            if saved.last_seq > tip.seq {
                return Ok(false);
            }
            let kept =
                head.seq <= chain.verified_seq() || saved.pending_heads.contains(&head.to_value());
            if let Some(value) = saved.newest.filter(|_| kept) {
                let prior = SignedHead::from_value(&value)
                    .map_err(|_| AppError::Store(crate::error::StoreError::Corrupt))?;
                if prior == tip {
                    return Ok(head == tip && chain.verified_seq() <= head.seq);
                }
                if prior.generation > tip.generation
                    || (prior.generation == tip.generation && prior.seq >= tip.seq)
                {
                    return Ok(false);
                }
            }
        }
        let mut tx = self.tx()?;
        if let Some(chain) = self.state.chain.as_mut() {
            chain.write(&mut tx)?;
            self.commit(tx).await?;
        }
        Ok(false)
    }

    /// Compare a refused batch's record evidence at the head of that reply (Dispatch wire
    /// 6.3, 7.6). A later read has its own head, even if it returns the same write.
    pub(super) async fn note_record_conflict(
        &mut self,
        batch: &Batch,
        current: &serde_json::Value,
        head: Option<&SignedHead>,
    ) -> Result<(), AppError> {
        let Some(head) = head else {
            if RecordConflict::read(current, batch)?.is_some() {
                return Err(ClientError::InvalidResponse(
                    "Dispatch wire 7.1: a record conflict for an own app carries no Dispatch-Head"
                        .into(),
                )
                .into());
            }
            return Ok(());
        };
        let at = self.current_at(*head, None).await?;
        let mut tx = self.tx()?;
        match RecordConflict::read(current, batch)? {
            Some(RecordConflict::View(view)) => {
                if let Ok(op) = SignedOp::peek(&view.op)
                    && let OpKind::RecordPut(put) = &op.body().kind
                    && put.key == view.key
                    && let Some(collection) = self.collection_for_write(put, &tx).await?
                {
                    let uploads = self.record_uploads(&view.key, &collection).await?;
                    let covers = self.covers_uploads(position(head.generation, head.seq), uploads);
                    self.take_view(
                        &view,
                        at,
                        Some(ExpectedRecord::at(&view.key, &collection)),
                        covers,
                        &mut tx,
                    )
                    .await?;
                }
            }
            Some(RecordConflict::Absent(key)) => {
                self.note_absent(&key, at, MissingFrom::Key, &mut tx)
                    .await?;
            }
            // The service's position identifies neither the operation nor its writer. A
            // caller that needs the value reads it through the ordinary record endpoint.
            Some(RecordConflict::Position) | None => {}
        }
        if let Some(chain) = self.state.chain.as_mut() {
            chain.write(&mut tx)?;
        }
        if !tx.is_empty() {
            self.commit(tx).await?;
        }
        Ok(())
    }

    /// What a record view read now with `head` is current at ([`CurrentAt::of`]), the head
    /// first checked against the verified chain, as every head of an own answer is (Dispatch
    /// spec 10.1): one that contradicts it is the Dispatch's rollback, raised here. A head of
    /// another generation than the one the app follows isn't compared with its chain.
    async fn current_at(
        &mut self,
        head: SignedHead,
        seq: Option<u64>,
    ) -> Result<CurrentAt, AppError> {
        let answered = self.client.last_server_time();
        self.check_head(head, answered).await?;
        Ok(CurrentAt::of(&head, seq))
    }

    /// Hold the head of an own answer, stamped `answered`, against the verified chain, as
    /// [`App::current_at`] says.
    pub(super) async fn check_head(
        &mut self,
        head: SignedHead,
        answered: Option<u64>,
    ) -> Result<(), AppError> {
        if head.generation == self.state.meta.generation
            && let Err(alarm) = self.note_head_at(head, &[], answered)
        {
            return Err(self.raise(alarm).await);
        }
        Ok(())
    }

    /// List `collection`'s current records at the Dispatch, page by page (Dispatch wire
    /// 7.4.9), and take each write that passes the checks and is newer. Only policies
    /// admitted by this supplied collection are taken; [`App::list_collections`] lists
    /// the union of all registered readable policy members of each collection.
    ///
    /// The call is bounded: it asks for at most [`LISTING_PAGES_PER_READ`] pages and, once
    /// it asked for one, none past the call's time budget
    /// ([`super::AppConfig::call_budget_ms`]). One that stops before the collection's end
    /// says [`CollectionListed::more`], and each page's commit records how far it got
    /// (`listc/`), so the next call goes on from there, after a restart too. The call that
    /// reaches the end forgets that, and the next one starts at the beginning. Records
    /// written between two calls come on the feed. Each distinct account head can require
    /// an own-directory read to establish the reader's scope. When its certificate
    /// changes, a bounded feed read can obtain the renewal before the listing resumes.
    ///
    /// # Errors
    ///
    /// A rollback for signed evidence of misbehaviour; a failed call or commit.
    pub async fn list_collection(
        &mut self,
        collection: &Collection,
    ) -> Result<CollectionListed, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            let budget = self.begin_budget();
            let id = collection.id(&self.state.meta.identity, &self.state.naming);
            let key = listc_key(&id);
            let mut progress: ListProgress = ListProgress::for_reader(
                self.reader().get(&key).await?,
                self.state.cert.hash(),
                self.state.meta.generation,
                false,
            );
            let after = progress.after(&listing_scope(&id, collection, None)?)?;
            let mut pages = LISTING_PAGES_PER_READ;
            let listed = self
                .list_from(
                    collection,
                    None,
                    after,
                    &mut pages,
                    (&mut progress, &key),
                    Some(&budget),
                    None,
                )
                .await?;
            Ok(match listed {
                Listed::Paused { records, .. } => CollectionListed {
                    records,
                    more: true,
                },
                Listed::Done(records) => {
                    let mut tx = self.tx()?;
                    tx.delete(&key)?;
                    self.commit(tx).await?;
                    CollectionListed {
                        records,
                        more: false,
                    }
                }
            })
        })
        .await
    }

    /// List `collection` from after the key `after`, at most `pages` pages, each counted
    /// off as it is asked for. With `progress`, each page's commit records how far the
    /// listing got under its store key, so the listing goes on from there at the next call.
    /// `asked` is its first page, where that was asked for beside those of other collections
    /// and counted then ([`App::list_each`]).
    #[allow(clippy::too_many_arguments)]
    async fn list_from(
        &mut self,
        collection: &Collection,
        members: Option<&[Collection]>,
        mut after: Option<[u8; 32]>,
        pages: &mut u32,
        (progress, progress_key): (&mut ListProgress, &str),
        budget: Option<&super::CallBudget>,
        mut asked: Option<PageAsked>,
    ) -> Result<Listed, AppError> {
        let id = collection.id(&self.state.meta.identity, &self.state.naming);
        let upload = self.listing_upload(&collection.name).await?;
        let scope = listing_scope(&id, collection, members)?;
        let mut listed = 0u64;
        loop {
            let result = match asked.take().filter(|asked| !asked.was_one_too_many()) {
                Some(asked) => {
                    self.next_answer_of(&asked.client).await?;
                    asked.answer
                }
                // Also one the service didn't take beside the others, which is one page more.
                None => {
                    if !self.may_ask_listing_page(*pages, budget) {
                        return Ok(Listed::Paused {
                            records: listed,
                            record_unread: false,
                        });
                    }
                    *pages -= 1;
                    self.client
                        .records(&id, after.as_ref(), Some(LIST_PAGE))
                        .await
                }
            };
            let page = self.take(result).await?;
            self.peer_requests.forget_rest();
            // A page is current at its `seq`, in the generation of the head it came with,
            // never another's (Dispatch spec 10.3).
            let at = self.current_at(page.head, Some(page.seq)).await?;
            // Inbox entries can advance the snapshot past the last chain item. Both
            // positions in this generation must have reached the applicable upload.
            let upload_at = position(page.head.generation, page.seq.min(page.head.seq));
            if upload.is_some_and(|upload| !self.covers_upload(upload_at, upload)) {
                return Ok(Listed::Paused {
                    records: listed,
                    record_unread: false,
                });
            }
            let mut tx = self.tx()?;
            // A page's last inbox position can exceed its signed chain tip. Keep
            // that tip before any selected record can survive a split page or reload.
            if page.head.generation == self.state.meta.generation
                && let Some(chain) = self.state.chain.as_mut()
            {
                chain.write(&mut tx)?;
            }
            let mut listed_members = Vec::new();
            for view in &page.records {
                // A page holds up to 1,000 views, each cached with its mark: the views taken
                // so far are committed first once one more might not fit.
                if tx.size().saturating_add(LISTED_RECORD_ROOM_BYTES)
                    > crate::store::MAX_BATCH_BYTES
                {
                    let full = std::mem::replace(&mut tx, self.tx()?);
                    self.commit(full).await?;
                }
                // An automatic listing has one cursor per collection ID, and judges
                // each record against any registered readable member of that collection.
                // An explicit listing keeps the caller's supplied policy (Dispatch spec 3.3).
                let member = members
                    .and_then(|members| {
                        let op = SignedOp::peek(&view.op).ok()?;
                        let OpKind::RecordPut(put) = &op.body().kind else {
                            return None;
                        };
                        members.iter().find(|member| {
                            member.name == collection.name && member.admits(&put.policy)
                        })
                    })
                    .unwrap_or(collection);
                let mark = self.record_upload(&view.key).await?;
                let covers = mark.is_none_or(|upload| self.covers_upload(upload_at, upload));
                if members.is_some() {
                    let read = self
                        .judge_view(
                            view,
                            at,
                            Some(ExpectedRecord::at(&view.key, member)),
                            covers,
                            &mut tx,
                        )
                        .await?;
                    let listed = inventory::ListedMember::new(view, &id, read, covers);
                    // Of one it didn't take the app keeps nothing else by the record's key.
                    if covers && listed.member == inventory::Member::Uncertain {
                        self.observe_member(&id, &view.key, upload_at, listed.member, &mut tx)
                            .await?;
                    }
                    listed_members.push(listed);
                } else {
                    self.take_view(
                        view,
                        at,
                        Some(ExpectedRecord::at(&view.key, member)),
                        covers,
                        &mut tx,
                    )
                    .await?;
                }
                listed = listed.saturating_add(1);
            }
            // Records are listed by the base64url text of their keys, compared as ASCII
            // (Dispatch wire 7.4.9): a `next` that doesn't move past the key asked after ends
            // the listing, so a service that names keys back and forth can't keep the app
            // reading.
            let next = page
                .next
                .filter(|next| after.is_none_or(|after| b64(next) > b64(&after)));
            // A page contains only the keys the service's current reader may see.
            // The app can still hold a wider certificate while the renewal is in its feed.
            if let Some(directory) = self
                .unconfirmed_page_reader(Some(page.head), progress, None)
                .await?
            {
                if !tx.is_empty() {
                    self.commit(tx).await?;
                }
                let record_unread = Box::pin(self.follow_page_reader(directory, budget)).await?;
                return Ok(Listed::Paused {
                    records: listed,
                    record_unread,
                });
            }
            let shown: Vec<[u8; 32]> = page.records.iter().map(|view| view.key).collect();
            Box::pin(self.note_unlisted(
                &collection.name,
                (after.as_ref(), next.as_ref()),
                &shown,
                at,
                upload_at,
                &mut tx,
            ))
            .await?;
            // Keep the continuation and the covered inventory with the page's records.
            // Only a page too large for one batch leaves earlier records to be read again.
            let mut checkpoint = Tx::new(&self.ns);
            if members.is_some() {
                self.keep_inventory_page(
                    collection,
                    after,
                    &page,
                    listed_members,
                    &mut checkpoint,
                )?;
            }
            // How far the page covers the feed: no further than the head signed with it, and
            // nowhere for one of another generation.
            let read_at = if page.head.generation == progress.generation {
                upload_at.seq
            } else {
                0
            };
            progress.reached(&scope, next.as_ref(), read_at);
            checkpoint.put(progress_key, progress)?;
            self.append_listing_writes(&mut tx, checkpoint).await?;
            if !tx.is_empty() {
                self.commit(tx).await?;
            }
            self.note_listing(&collection.name, position(page.head.generation, page.seq));
            match next {
                Some(next) => after = Some(next),
                None => return Ok(Listed::Done(listed)),
            }
        }
    }

    /// Whether a listing with `pages` left may ask for one more. Past a read's time budget,
    /// once it asked for one page, it pauses as on its page budget.
    fn may_ask_listing_page(&self, pages: u32, budget: Option<&super::CallBudget>) -> bool {
        let spent =
            budget.is_some_and(|budget| pages < LISTING_PAGES_PER_READ && self.spent(budget));
        pages > 0 && !spent
    }

    /// List each of `collections` that `progress` doesn't have as listed to its end, in their
    /// order, each from where it got. Returns the pause of one that couldn't end, `None` once
    /// all of them have.
    ///
    /// The first pages of up to [`COLLECTIONS_LISTED_AT_ONCE`] of them are asked for at the same
    /// time, since none needs another's answer, and each is counted off `pages`. Each is taken
    /// when its collection's turn comes, through every check of a page asked for alone, on the
    /// state the pages before it left. Where one pauses or fails, those asked for after it
    /// aren't taken: `progress` doesn't have them, so the next listing asks for them again. Nor are
    /// they once the read's time budget is spent, as while a call waits for the app: that call
    /// waits for one page.
    ///
    /// Two are never asked for beside others: the next page of a collection that got part of its
    /// way, which may have many more, and a history's beside a collection that isn't one, since
    /// the histories are read last (Dispatch spec 10.4).
    ///
    /// A page the service refused as one too many beside the others is asked for again alone
    /// (Dispatch wire 7.4.9). And pages asked for together share the connection, where each has
    /// one timeout for its whole answer: over a slow one large pages could all reach it at every
    /// try, where one alone wouldn't. So once either happened, or together they took as long as a
    /// whole read may, the app lists one collection at a time while it runs.
    async fn list_each(
        &mut self,
        collections: &[Collection],
        pages: &mut u32,
        progress: &mut ListProgress,
        budget: Option<&super::CallBudget>,
    ) -> Result<Option<Listed>, AppError> {
        let mut left = Vec::new();
        let mut scopes = BTreeSet::new();
        for collection in collections {
            let id = collection.id(&self.state.meta.identity, &self.state.naming);
            let scope = listing_scope(&id, collection, Some(collections))?;
            // Members of one collection share a listing, which is made once.
            if !progress.done.contains(&b64(&scope)) && scopes.insert(scope) {
                left.push((collection, (id, progress.after(&scope)?)));
            }
        }
        let histories = self.protocols.history_collections();
        let is_history = |collection: &Collection| histories.contains(&collection.name);
        let mut left = left.as_slice();
        while let Some((first, _)) = left.first() {
            let mut count = 1;
            if !self.lists_one_by_one {
                let room = usize::try_from(*pages).unwrap_or(usize::MAX);
                let group = left.iter().take(COLLECTIONS_LISTED_AT_ONCE.min(room));
                count = group
                    .take_while(|(next, (_, after))| {
                        after.is_none() && is_history(next) == is_history(first)
                    })
                    .count()
                    .max(1);
            }
            if count > 1 && budget.is_some_and(|budget| self.spent(budget)) {
                count = 1;
            }
            // One alone is asked for in its turn, and so is the pause where none may be.
            let (now, later) = left.split_at(count);
            let mut asked = Vec::new();
            if count > 1 {
                let targets: Vec<_> = now.iter().map(|(_, target)| *target).collect();
                *pages = pages.saturating_sub(u32::try_from(count).unwrap_or(u32::MAX));
                asked = self.ask_pages_at_once(&targets).await?;
            }
            let mut asked = asked.into_iter();
            for (place, (collection, (_, after))) in now.iter().enumerate() {
                if place > 0 && budget.is_some_and(|budget| self.spent(budget)) {
                    return Ok(Some(Listed::Paused {
                        records: 0,
                        record_unread: false,
                    }));
                }
                let listed = self
                    .list_from(
                        collection,
                        Some(collections),
                        *after,
                        pages,
                        (&mut *progress, LIST_AT),
                        budget,
                        asked.next(),
                    )
                    .await?;
                if matches!(listed, Listed::Paused { .. }) {
                    return Ok(Some(listed));
                }
            }
            left = later;
        }
        Ok(None)
    }

    /// How far the listing of the collections got (`list_at`), or a new one, which notes
    /// whether the app holds a record as it begins ([`ListProgress::since`]).
    async fn owed_listing_progress(&self) -> Result<ListProgress, AppError> {
        let reader = self.reader();
        let saved = reader.get(LIST_AT).await?;
        let held = reader.scan::<HeldRow>(COLLECTION_PREFIX).await?;
        Ok(ListProgress::for_reader(
            saved,
            self.state.cert.hash(),
            self.state.meta.generation,
            held.into_iter().any(|(_, row)| row.live),
        ))
    }

    /// Whether a listing of the collections is owed (`list_due`): from joining or a restore,
    /// a certificate taken that reads a collection the one before didn't, a load whose
    /// protocols register a collection, or policies of one, that they didn't before, a
    /// `missed` item, a gap in the chain before a checkpoint, an `upload` transition past
    /// [`super::MAX_RECORD_MARKS`], or a provider loss once the app's own steps of it are
    /// done, until a listing has run (Dispatch spec 8.2, 8.3, 10.3, 12.1 step 3, 12.6). While it is true, the app's copy of the shared
    /// records may lack records the Dispatch holds: a record's absence from the copy decides
    /// nothing. Read-only; the app makes the listing itself, at its next read.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn listing_owed(&self) -> Result<bool, AppError> {
        self.reader().exists(LIST_DUE).await
    }

    /// List every collection of the protocol whose read scope the app's certificate holds
    /// (Dispatch spec 8.3, 12.1 step 3). Returns whether more is left. Call again when
    /// the time budget or [`LISTING_PAGES_PER_READ`] was reached, or the service's reader
    /// certificate still needs to be established. When the local certificate reads
    /// none of the registered collections, the own directory checks that grant before
    /// the listing can finish.
    ///
    /// The listing goes on from where the last one that stopped got, as an owed listing
    /// does (`list_at`), skipping the collections it listed to their end. The call that
    /// lists the last one to its end settles an owed listing ([`App::listing_owed`]), and
    /// the next call starts at the beginning. Records written between two calls come on the
    /// feed. The same directory and renewal checks apply as for [`App::list_collection`].
    ///
    /// # Errors
    ///
    /// As [`App::list_collection`].
    pub async fn list_collections(&mut self) -> Result<bool, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            let budget = self.begin_budget();
            let mut pages = LISTING_PAGES_PER_READ;
            Ok(!self.list_from_list_at(&mut pages, Some(&budget)).await?)
        })
        .await
    }

    /// List the collections when a listing is owed: after joining, a restore, a `missed`
    /// item, a gap in the chain before a checkpoint, and a certificate taken that reads a
    /// collection the one before didn't (Dispatch spec 8.2, 8.3).
    ///
    /// A listing waits while the certificate lacks the key, at the current data epoch, of
    /// a read scope of a collection it lists, such as after a renewal that adds one: listed
    /// before its key arrives, a record would be held `Unreadable` until the key opened it
    /// ([`App::reopen_unreadable`]). `list_due` stays, so the read after the key arrives
    /// lists.
    ///
    /// The listing asks for at most `pages` pages, counted off as they go. One that needs
    /// more is [`Listing::Unfinished`]: each page's commit records how far it got, and the
    /// next call goes on from there, the collections listed to their end skipped. Records
    /// written meanwhile come on the feed past the item that owed the listing, which no
    /// read processes before the listing ends (Dispatch spec 8.2).
    pub(crate) fn list_collections_if_due<'a>(
        &'a mut self,
        pages: &'a mut u32,
        budget: Option<&'a super::CallBudget>,
    ) -> crate::transport::BoxFuture<'a, Result<Listing, AppError>> {
        // Boxed, as `App::receive_inner` says.
        Box::pin(self.list_collections_if_due_body(pages, budget))
    }

    async fn list_collections_if_due_body(
        &mut self,
        pages: &mut u32,
        budget: Option<&super::CallBudget>,
    ) -> Result<Listing, AppError> {
        let Some(due) = self.reader().get::<ListDue>(LIST_DUE).await? else {
            return Ok(Listing::NotDue { waiting: false });
        };
        // Every writer names registered protocols: a listing owed to another could never
        // be made, and would stay owed for ever.
        if due
            .to
            .iter()
            .any(|(name, _)| !self.protocols.contains(name))
        {
            return Err(AppError::Store(crate::error::StoreError::Corrupt));
        }
        // The protocols whose listing is made now, in registration order: one owed outside
        // the feed, or one told through everything before the item that owes it.
        let ready: Vec<(String, Option<(u64, u64)>)> = self
            .protocols
            .names()
            .into_iter()
            .filter_map(|name| due.at(&name).map(|at| (name, at)))
            .filter(|(name, at)| match at {
                None => true,
                Some((generation, seq)) => self.order.ready_at(
                    &self.state,
                    name,
                    self.feed_order(*generation, *seq),
                    Handover::Listing,
                ),
            })
            .collect();
        if ready.is_empty() {
            return Ok(Listing::NotDue { waiting: false });
        }
        // A listing waits for a scope key, protocol by protocol.
        let mut waiting: Vec<(String, Option<(u64, u64)>)> = Vec::new();
        let mut listing: Vec<String> = Vec::new();
        for (name, at) in ready {
            if self.listing_lacks_keys(&self.readable_collections(&name)) {
                waiting.push((name, at));
            } else {
                listing.push(name);
            }
        }
        // Nothing can be listed, and no protocol goes on meanwhile: the read waits for the
        // key, as with one protocol.
        let all_wait = self
            .protocols
            .iter()
            .all(|registered| waiting.iter().any(|(name, _)| *name == registered.name));
        if all_wait {
            return Ok(Listing::WaitsForKey);
        }
        let mut progress = self.owed_listing_progress().await?;
        let before = *pages;
        for name in &listing {
            let collections = self.readable_collections(name);
            if let Some(Listed::Paused { record_unread, .. }) = self
                .list_each(&collections, pages, &mut progress, budget)
                .await?
            {
                return Ok(Listing::Unfinished { record_unread });
            }
        }
        // A grant can acquire its first readable collection while the app is
        // offline. Settling that owner still requires the service's current reader.
        if *pages == before
            && listing.iter().any(|name| {
                self.protocols
                    .get(name)
                    .is_some_and(|p| !p.collections().is_empty())
            })
            && let Some(record_unread) = self
                .follow_reader_without_a_page(&progress, due.upload, budget)
                .await?
        {
            return Ok(Listing::Unfinished { record_unread });
        }
        // Settled for those listed, in one commit with their positions: each is told
        // through the item that owed its listing, unless a call about that item is still
        // kept for it, and may be told what comes after.
        let calls = self.kept_calls().await?;
        let mut tx = self.tx()?;
        let mut left = ListDue {
            upload: due.upload,
            ..ListDue::default()
        };
        for (name, at) in &due.to {
            if !listing.contains(name) {
                left.to.push((name.clone(), *at));
            }
        }
        // One owed outside the feed that waits for a key while the read goes on for the
        // others takes its protocol's own position as its place, or that of a deny list gap
        // owed before it, which waits for the listing: that protocol stays there, told nothing
        // further, until the listing is made. The gap a provider loss leaves lies in the
        // sequence it ended, and waits for no listing of this one, unless it took in one the
        // chain of this sequence left since, which does (Dispatch spec 8.3).
        let gap = self
            .reader()
            .get::<super::feed::OwedGap>(super::feed::DENY_GAP)
            .await?
            .map(|gap| (gap.generation, gap.seq));
        let chain_gap = self
            .state
            .chain
            .as_ref()
            .is_some_and(|chain| chain.unlinked_through > 0);
        for (name, at) in &waiting {
            if at.is_none() {
                let told = self.told(name);
                let order = self.feed_order(told.0, told.1);
                let place = gap
                    .filter(|gap| {
                        let gap = self.feed_order(gap.0, gap.1);
                        (gap.same_class(order) || chain_gap) && gap < order
                    })
                    .or(Some(told));
                for owed in &mut left.to {
                    if owed.0 == *name {
                        owed.1 = place;
                    }
                }
            }
        }
        let waiting = !waiting.is_empty();
        if left == due {
            return Ok(Listing::NotDue { waiting });
        }
        if left.to.is_empty() {
            tx.delete(LIST_DUE)?;
        } else {
            tx.put(LIST_DUE, &left)?;
        }
        tx.delete(LIST_AT)?;
        for name in &listing {
            if let Some(Some((generation, seq))) = due.at(name) {
                let called = calls.iter().any(|kept| {
                    kept.names.contains(name)
                        && self.feed_order(kept.generation, kept.seq)
                            == self.feed_order(generation, seq)
                });
                if !called {
                    self.order.told_through(&self.state, name, generation, seq);
                }
            }
        }
        self.order.stage(&mut tx)?;
        self.commit(tx).await?;
        if listing.is_empty() {
            return Ok(Listing::NotDue { waiting });
        }
        let every = (listing.len() == self.protocols.names().len()).then(|| ListedBefore {
            since: progress.since.map(|seq| (progress.generation, seq)),
        });
        Ok(Listing::Listed { waiting, every })
    }

    /// Keep each outstanding listing and its position after a read's listing step:
    /// it is a prerequisite even at sequence zero ([`App::may_tell`]).
    pub(crate) async fn note_listing_due(&mut self) -> Result<(), AppError> {
        let due: ListDue = self.reader().get(LIST_DUE).await?.unwrap_or_default();
        self.order.set_listings(due);
        Ok(())
    }

    /// The collections of protocol `name` the app's certificate reads, in the order to list
    /// them.
    fn readable_collections(&self, name: &str) -> Vec<Collection> {
        let collections = self
            .protocols
            .get(name)
            .map(|protocol| protocol.collections())
            .unwrap_or_default();
        self.to_list(collections)
    }

    /// Those of `collections` the app's certificate reads, the history records last: one listed
    /// before the records of its history could be from before a move that took a record out of
    /// their listing (Dispatch spec 10.4).
    fn to_list(&self, collections: Vec<Collection>) -> Vec<Collection> {
        let histories = self.protocols.history_collections();
        let mut readable: Vec<_> = collections
            .into_iter()
            .filter(|c| c.readable_by(&self.state.cert))
            .collect();
        readable.sort_by_key(|c| histories.contains(&c.name));
        readable
    }

    /// The calls kept for protocols (`owed/`), in feed order, each with the protocols it
    /// names ([`Kept`]).
    pub(crate) async fn kept_calls(&self) -> Result<Vec<Kept>, AppError> {
        let owed = self.owed_calls().await?;
        let mut kept = owed
            .into_iter()
            .map(|(rest, owed)| {
                let (generation, seq) = super::feed::owed_place(&rest)?;
                Ok(Kept {
                    generation,
                    seq,
                    deny: owed.call.is_deny(),
                    held_gap: owed.call.held_gap(seq),
                    names: owed.to,
                    call: true,
                })
            })
            .collect::<Result<Vec<_>, AppError>>()?;
        kept.sort_by_key(|kept| self.feed_order(kept.generation, kept.seq));
        Ok(kept)
    }

    /// Everything kept for protocols at a feed position, in feed order: the calls
    /// (`owed/`) and the listings feed items owe (`list_due`), a listing before a call at
    /// the same item ([`Kept`]).
    pub(crate) async fn kept_things(&self) -> Result<Vec<Kept>, AppError> {
        let mut kept = self
            .reader()
            .get::<ListDue>(LIST_DUE)
            .await?
            .unwrap_or_default()
            .kept();
        kept.extend(self.kept_calls().await?);
        kept.extend(self.deletion_positions());
        kept.sort_by_key(|kept| self.feed_order(kept.generation, kept.seq));
        Ok(kept)
    }

    /// List every readable collection from where `list_at` got, at most `pages` pages,
    /// recording how far each page got, as the host asks ([`App::list_collections`]).
    /// Returns whether the listing reached its end, which settles every listing owed.
    async fn list_from_list_at(
        &mut self,
        pages: &mut u32,
        budget: Option<&super::CallBudget>,
    ) -> Result<bool, AppError> {
        let mut progress = self.owed_listing_progress().await?;
        let registered = self.protocols.collections();
        let has_collections = !registered.is_empty();
        let collections = self.to_list(registered);
        let before = *pages;
        if self
            .list_each(&collections, pages, &mut progress, budget)
            .await?
            .is_some()
        {
            return Ok(false);
        }
        if has_collections && *pages == before {
            let due = self.reader().get::<ListDue>(LIST_DUE).await?;
            if self
                .follow_reader_without_a_page(&progress, due.and_then(|due| due.upload), budget)
                .await?
                .is_some()
            {
                return Ok(false);
            }
        }
        let mut tx = self.tx()?;
        tx.delete(LIST_DUE)?;
        tx.delete(LIST_AT)?;
        self.commit(tx).await?;
        Ok(true)
    }

    /// Owe a listing to each protocol with a collection, or policies of one, that it didn't
    /// register when the app last ran, as after an update of the app: the app passed the writes
    /// under them in the feed as those of a collection it doesn't know (Dispatch spec 10.3).
    pub(super) async fn owe_new_collections(&mut self) -> Result<(), AppError> {
        let reader = self.reader();
        let before: BTreeSet<CollectionPolicies> =
            reader.get(key::COLLECTIONS).await?.unwrap_or_default();
        let registered = self.protocols.collection_policies()?;
        if registered == before {
            return Ok(());
        }
        let mut tx = self.tx()?;
        let mut due = list_due_in(&reader, &tx).await?;
        let new: BTreeSet<&str> = registered
            .difference(&before)
            .filter_map(|gained| self.protocols.of_collection(&gained.name))
            .map(|owner| owner.name.as_str())
            .collect();
        if !new.is_empty() {
            for name in new {
                due.owe(name.to_owned(), None);
            }
            put_list_due(&mut tx, &due)?;
        }
        tx.put(key::COLLECTIONS, &registered)?;
        self.commit(tx).await
    }

    /// Whether a readable collection member lacks its current scope key (Dispatch spec 3.5).
    fn listing_lacks_keys(&self, collections: &[Collection]) -> bool {
        let epoch = self.state.own_doc.data_epoch();
        collections.iter().any(|collection| {
            collection.any_read_scope(&self.state.cert, |scope| {
                self.protocols.has_keys(scope) && self.state.scope_keys.get(epoch, scope).is_none()
            })
        })
    }

    /// Open again, once a fetch took a scope key, the records held `Unreadable` whose value
    /// is sealed under a key the app now holds (Dispatch spec 3.5): their kept write goes
    /// through the checks again and is taken as opened ([`App::take_write`]). So does what may
    /// be the delete of a copy the app keeps (Dispatch spec 8.2). A data-epoch rotation
    /// and a listing before the keys came both leave such records. A value that
    /// still doesn't open with its key held is flagged and stays `Unreadable`; it is tried
    /// only at a fetch that takes a key, and when the write is read again, never at every
    /// read.
    ///
    /// The commit that takes the key keeps the reopening owed ([`REOPEN_DUE`]). The
    /// reopened records are committed as `list_collection` commits a listing, a commit
    /// whenever one more record might not fit, and only the last clears the mark: a failure
    /// at any of them leaves it owed, the records committed before it opened, and the next
    /// reading of the store goes on from there ([`App::reopen_if_due`]).
    pub(crate) async fn reopen_unreadable(&mut self) -> Result<(), AppError> {
        let held = self.reader().scan::<HeldRecord>(RECORD_PREFIX).await?;
        let mut tx = self.tx()?;
        // A record of a protocol that is behind the read stays as it is, and the reopening
        // stays owed: it is opened once that protocol is with the read (`order` module).
        let mut left = false;
        for (suffix, record) in held {
            let key = unb64_array(&suffix).map_err(|_| store_corrupt())?;
            let Some(record) = self.check_held(&key, Some(record), None)? else {
                continue;
            };
            let own = record.content.waits_for_key().then(|| {
                let applied = (record.version, record.applied);
                (&record.op, &record.cert, record.proof.as_ref(), applied)
            });
            let delete = record
                .followed_delete()
                .filter(|delete| delete.state == DeleteState::Unopened);
            let delete = delete.zip(record.follow.as_ref()).map(|(delete, follow)| {
                let applied = (follow.version.version, follow.applied);
                (&delete.op, &delete.cert, follow.proof.as_ref(), applied)
            });
            if own.is_none() && delete.is_none() {
                continue;
            }
            let protocol = self
                .protocols
                .of_collection(&record.collection)
                .map(|registered| registered.name.clone());
            if !self.may_tell_of(protocol.as_deref()) {
                left = true;
                continue;
            }
            let collection = Collection::new(&record.collection, record.policy.clone());
            for (op, cert, proof, (version, revision)) in own.into_iter().chain(delete) {
                let Ok(peeked) = SignedOp::peek(op) else {
                    continue;
                };
                let OpKind::RecordPut(put) = &peeked.body().kind else {
                    continue;
                };
                let sealed = &put.value_sealed;
                let scope_keys = &self.state.scope_keys;
                if scope_keys.get(sealed.data_epoch, &sealed.scope).is_none() {
                    continue;
                }
                if tx.size().saturating_add(LISTED_RECORD_ROOM_BYTES)
                    > crate::store::MAX_BATCH_BYTES
                {
                    let full = std::mem::replace(&mut tx, self.tx()?);
                    self.commit(full).await?;
                }
                let evidence = Evidence {
                    op,
                    cert: Some(cert),
                    proof,
                    stub: None,
                    view_version: Some(version),
                    view_revision: Some(revision),
                    current_at: CurrentAt::Local,
                    observation: ObservationSource::Reopened,
                };
                let expect = Some(ExpectedRecord::at(&put.key, &collection));
                // Reopening local content makes no new observation of uploads.
                let (read, _) = self
                    .judge_write(&evidence, expect, put.key, None, &mut tx)
                    .await?;
                if read == WriteRead::KeptCopy {
                    let member = inventory::Member::Absent;
                    self.observe_member(&put.collection, &key, record.observed, member, &mut tx)
                        .await?;
                }
            }
        }
        if !left && self.reader().exists(REOPEN_DUE).await? {
            tx.delete(REOPEN_DUE)?;
        }
        if !tx.is_empty() {
            self.commit(tx).await?;
        }
        Ok(())
    }

    /// The reopening a commit that took a scope key left owed, made now
    /// ([`App::reopen_unreadable`]), never while a page's writes are open. It owes nothing
    /// to the read: a reopening that fails keeps the mark, is reported
    /// ([`AppEvent::ReopeningOwed`]) and is made again at the next read, and the read goes
    /// on, from the store as committed when a commit failed. One read tries it at most
    /// [`REOPEN_TRIES_PER_READ`] times once it fails.
    ///
    /// # Errors
    ///
    /// A store that can't be read, and an alarm the reopening raised, or any failure once
    /// one is raised: the app is stopped, and the read ends there, so nothing is handed
    /// over or sent after the alarm.
    pub(crate) fn reopen_if_due(
        &mut self,
    ) -> crate::transport::BoxFuture<'_, Result<(), AppError>> {
        // Boxed, as `App::receive_inner` says.
        Box::pin(self.reopen_if_due_body())
    }

    async fn reopen_if_due_body(&mut self) -> Result<(), AppError> {
        if self.feed.page_open()
            || self.feed.reopen_exhausted()
            || !self.reader().exists(REOPEN_DUE).await?
        {
            return Ok(());
        }
        if let Err(error) = self.reopen_unreadable().await {
            if matches!(error, AppError::Alarm(_)) || self.state.alarm.is_some() || error.gave_way()
            {
                return Err(error);
            }
            self.feed.note_reopen_failure();
            self.events.push(AppEvent::ReopeningOwed {
                error: error.to_string(),
            });
            self.ready_local().await?;
        }
        Ok(())
    }

    /// Take a record view, from a read, a list page, after a conflict or after an upload,
    /// current at `at`; then hold what it says of divergent uploads, once the write is
    /// judged.
    pub(super) async fn take_view(
        &mut self,
        view: &SharedRecordView,
        mut at: CurrentAt,
        expect: Option<ExpectedRecord<'_>>,
        covers_uploads: bool,
        tx: &mut Tx,
    ) -> Result<WriteRead, AppError> {
        // When re-reading an unconfirmed write by key, a view at the known signed
        // chain tip in `held.observed`'s generation with `held.observed.seq` past
        // the tip can differ from `held.observed` only by inbox entries (which do
        // not advance `Dispatch-Head.seq`, Dispatch wire 7.4.9). Treating it as
        // observed at `held.observed` lets the normal acceptance, observation, and
        // collection-membership path settle and clear the unconfirmed mark.
        if let CurrentAt::KeyAtKnownTip(tip, divergent) = at
            && let Some(target) = expect
            && let Some(expected) = target.unconfirmed_identity
            && covers_uploads
            && view.key == *target.key
            && SignedOp::peek(&view.op).is_ok_and(|op| {
                matches!(&op.body().kind, OpKind::RecordPut(put) if put.key == *target.key)
                    && op.item_hash().is_ok_and(|hash| hash == expected.item_hash)
            })
            && let Some(held) = self.held_in(target.key, tx).await?
            && held.observed.generation == tip.generation
            && held.observed.seq > tip.version
        {
            at = CurrentAt::KeyAtKnownTip(
                RecordVersion::new(held.observed.generation, held.observed.seq),
                divergent,
            );
        }
        let read = self
            .judge_view(view, at, expect, covers_uploads, tx)
            .await?;
        let version = match at {
            // A signed answer, listing snapshot or key view at the known tip shows membership.
            CurrentAt::Answer(v) | CurrentAt::Listing(v) | CurrentAt::KeyAtKnownTip(v, _) => v,
            // An individual write, local reopening or view before a known upload
            // cannot update membership.
            CurrentAt::Itself | CurrentAt::Local | CurrentAt::BeforeUpload(_) => return Ok(read),
        };
        let (key, id) = expect.map_or((view.key, view.collection), |target| {
            (
                *target.key,
                target.collection.id(&self.identity(), &self.state.naming),
            )
        });
        if self
            .protocols
            .collections()
            .iter()
            .any(|c| c.id(&self.identity(), &self.state.naming) == id)
        {
            let member =
                inventory::ListedMember::new(view, &id, read, covers_uploads && key == view.key);
            self.observe_member(
                &id,
                &key,
                position(version.generation, version.version),
                member.member,
                tx,
            )
            .await?;
        }
        Ok(read)
    }

    async fn judge_view(
        &mut self,
        view: &SharedRecordView,
        at: CurrentAt,
        expect: Option<ExpectedRecord<'_>>,
        covers_uploads: bool,
        tx: &mut Tx,
    ) -> Result<WriteRead, AppError> {
        let key = expect.map_or(view.key, |target| *target.key);
        if !SignedOp::peek(&view.op)
            .is_ok_and(|op| matches!(&op.body().kind, OpKind::RecordPut(put) if put.key == key))
        {
            return Ok(WriteRead::NoWrite);
        }
        let at = at.with_upload_coverage(covers_uploads && key == view.key);
        let evidence = Evidence::from_view(view, at, None);
        let (read, divergence) =
            Box::pin(self.judge_write(&evidence, expect, key, None, tx)).await?;
        if let Divergence::FromView(divergent) = divergence {
            self.note_view_divergence(&key, divergent, tx).await?;
        }
        Ok(read)
    }

    /// A `record.put` chain item from the feed, its stub verified (Dispatch spec 8.3): taken
    /// if newer than what the app holds, at its place in feed order: one the protocol of
    /// its collection isn't told through everything before is [`WriteRead::Waits`], and the
    /// read holds it.
    pub(crate) async fn feed_record_write(
        &mut self,
        op: &SignedOp,
        proof: Option<&SignedDoc>,
        envelope: &ChainEnvelope,
        page_time_ms: u64,
        tx: &mut Tx,
    ) -> Result<WriteRead, AppError> {
        let OpKind::RecordPut(put) = &op.body().kind else {
            return Ok(WriteRead::Refused);
        };
        // The feed stub binds the operation for routing. Acceptance still checks
        // the writer's signature, including on a reread (Dispatch wire 6.2).
        let evidence = Evidence {
            op: op.signed(),
            cert: None,
            proof,
            stub: Some(envelope),
            view_version: None,
            view_revision: None,
            current_at: CurrentAt::Itself,
            observation: ObservationSource::Applied,
        };
        let key = put.key;
        let (read, divergence) =
            Box::pin(self.judge_write(&evidence, None, key, Some(page_time_ms), tx)).await?;
        if read == WriteRead::Waits {
            return Ok(read);
        }
        self.observe_collection_write(put, envelope, read, tx)
            .await?;
        match divergence {
            Divergence::Keep => {}
            Divergence::FromView(divergent) => {
                self.note_view_divergence(&key, divergent, tx).await?;
            }
            Divergence::CheckUploads => {
                if let Some(collection) = self.collection_for_write(put, tx).await? {
                    let uploads = self.record_uploads(&key, &collection).await?;
                    if self.covers_uploads(position(envelope.generation, envelope.seq), uploads) {
                        self.note_divergent(&key, false, tx).await?;
                    }
                }
            }
        }
        Ok(read)
    }

    /// Check a write and take it, flag it or raise the rollback it proves. Return what
    /// it establishes about divergent uploads for the caller to record in the same transaction.
    ///
    /// A write the feed shows is judged at its item, for the protocol of its
    /// collection: one that protocol isn't told through everything before
    /// ([`App::may_tell`]) is [`WriteRead::Waits`], before anything is read or written for
    /// it, so no check, mark, flag, divergence or event reaches a protocol past an item it
    /// hasn't taken (Dispatch spec 8.3). The record's protocol is the record's as the app
    /// holds or names it, else that of the collection the write names; one of neither
    /// can't be placed, and waits until every protocol may be told. A view from a listing,
    /// a read again or a reopening is judged for a protocol its caller found may be told.
    async fn judge_write(
        &mut self,
        evidence: &Evidence<'_>,
        expect: Option<ExpectedRecord<'_>>,
        shown_key: [u8; 32],
        page_time_ms: Option<u64>,
        tx: &mut Tx,
    ) -> Result<(WriteRead, Divergence), AppError> {
        if page_time_ms.is_some() {
            let protocol = self
                .write_protocol(evidence, expect, &shown_key, tx)
                .await?;
            if !self.may_tell_of(protocol.as_deref()) {
                return Ok((WriteRead::Waits, Divergence::Keep));
            }
        }
        // Boxed: the checks hold a deep future, which a receive on a small stack can't.
        let mut evidence = *evidence;
        let (mut outcome, mut may_have_unconfirmed) =
            Box::pin(self.accept_write(&evidence, expect, tx)).await?;
        // A write the app holds no certificate in force at its time for: the record's view,
        // whose cert is the one the service checked the write against, decides (Dispatch
        // wire 6.2 "Accepting a write" step 1, 7.4.9).
        let current_view;
        if let Err(Refused::Unheld(collection)) = outcome {
            let Some(observed) = self.record_view(&shown_key, &collection).await? else {
                return Ok((WriteRead::Refused, Divergence::Keep));
            };
            let at = observed.at.with_upload_coverage(observed.covers_uploads);
            current_view = observed.view;
            if current_view.key != shown_key
                || !SignedOp::peek(&current_view.op).is_ok_and(
                    |op| matches!(&op.body().kind, OpKind::RecordPut(put) if put.key == shown_key),
                )
            {
                return Ok((WriteRead::Refused, Divergence::Keep));
            }
            evidence = Evidence::from_view(&current_view, at, Some(&evidence));
            (outcome, may_have_unconfirmed) = Box::pin(self.accept_write(
                &evidence,
                Some(ExpectedRecord {
                    key: &shown_key,
                    collection: &collection,
                    natural_key: expect.and_then(|target| target.natural_key),
                    unconfirmed_identity: expect.and_then(|target| target.unconfirmed_identity),
                }),
                tx,
            ))
            .await?;
        }
        let mut read = WriteRead::Refused;
        let mut renewed_unconfirmed = false;
        let mut clears_unconfirmed = false;
        let mut settled_item = None;
        let mut evaluated_item = None;
        let refused = match outcome {
            Ok(accepted) => {
                let key = accepted.key;
                let item_hash = accepted.write.applied.item_hash;
                evaluated_item = Some(item_hash);
                let source = WriteSource::Read {
                    page_time_ms: page_time_ms.filter(|_| evidence.stub.is_some()),
                };
                let taken = Box::pin(self.take_write(accepted, source, tx)).await?.taken;
                read = match taken {
                    Taken::Waits => WriteRead::Waits,
                    Taken::New => WriteRead::Taken,
                    Taken::Equal | Taken::Reopened => WriteRead::Equal,
                    Taken::Older(write) => {
                        self.events.push(AppEvent::RecordShownOlder { key, write });
                        WriteRead::Older(write)
                    }
                    Taken::Historical(h) => h.read(),
                    Taken::Flagged => WriteRead::Refused,
                };
                if matches!(read, WriteRead::Older(_)) {
                    // The writer's standing is known now: this write needs no other look.
                    settled_item = Some(item_hash);
                } else if read.says_of_now() {
                    clears_unconfirmed = true;
                } else if matches!(taken, Taken::Historical(_))
                    && may_have_unconfirmed
                    && self
                        .held_in(&key, tx)
                        .await?
                        .is_some_and(|h| h.item_hash == item_hash && !h.may_have_unconfirmed())
                {
                    settled_item = Some(item_hash);
                }
                None
            }
            Err(Refused::Misbehaviour(reason)) => {
                return Err(self.raise(Alarm::Rollback { reason }).await);
            }
            Err(Refused::Invalid {
                writer,
                item,
                reason,
                check,
                checked,
            }) => {
                if check == FailedCheck::Opening
                    && let Some(mut held) = self.held_in(&shown_key, tx).await?
                    && held.op == *evidence.op
                    && held.content.waits_for_key()
                {
                    held.content = RecordContent::Unreadable(Unopened::DoesNotOpen);
                    self.put_held(tx, &shown_key, &held).await?;
                }
                if check == FailedCheck::Grant {
                    self.retire_refused_grant(&shown_key, checked.as_ref(), tx)
                        .await?;
                }
                if writer != self.state.meta.app_id || check == FailedCheck::Opening {
                    let version = checked
                        .as_ref()
                        .map(RefusedVersion::version)
                        .filter(|v| v.authenticated)
                        .map(|v| v.version)
                        .or(evidence.view_version)
                        .or_else(|| checked.as_ref().map(|c| c.version().version))
                        .unwrap_or(RecordVersion::NONE);
                    self.flag_write(
                        Shown {
                            key: shown_key,
                            version,
                            write: item,
                        },
                        writer,
                        reason,
                        tx,
                    )
                    .await?;
                }
                settled_item = Some(item);
                evaluated_item = Some(item);
                checked
            }
            Err(Refused::Unnamed(checked)) => Some(checked),
            Err(Refused::KeptCopy(checked)) => {
                read = WriteRead::KeptCopy;
                Some(checked)
            }
            Err(Refused::Ignored | Refused::Unheld(_)) => None,
            Err(Refused::Unconfirmed { item_hash, checked }) => {
                renewed_unconfirmed = true;
                tx.put(
                    &unconfirmed_key(&shown_key),
                    &UnconfirmedWrite {
                        item_hash,
                        at_version: self.state.own_doc.version(),
                    },
                )?;
                checked
            }
        };
        match refused {
            Some(RefusedVersion::First(first)) => {
                evaluated_item = Some(first.item_hash);
                if !renewed_unconfirmed {
                    clears_unconfirmed = true;
                }
                self.put_held(tx, &shown_key, &first).await?;
            }
            Some(RefusedVersion::Follow(checked)) => {
                let (write, placement) = *checked;
                evaluated_item = Some(write.applied.item_hash);
                if !renewed_unconfirmed {
                    if placement.historical.is_none()
                        && matches!(placement.base, Order::Newer | Order::Equal)
                    {
                        clears_unconfirmed = true;
                    } else if settled_item.is_none() {
                        settled_item = Some(write.applied.item_hash);
                    }
                }
                self.follow_write(&shown_key, write, placement, tx).await?;
                if let Some(h) = placement.historical {
                    read = h.read();
                }
            }
            None => {}
        }
        if may_have_unconfirmed
            && !renewed_unconfirmed
            && (clears_unconfirmed || settled_item.is_some())
            && !matches!(
                evidence.current_at,
                CurrentAt::BeforeUpload(_) | CurrentAt::Local
            )
        {
            let unconf = unconfirmed_key(&shown_key);
            if let Some(mark) = self.read_in::<UnconfirmedWrite>(&unconf, tx).await? {
                let mark_is_other_followed = Some(mark.item_hash) != evaluated_item
                    && self.held_in(&shown_key, tx).await?.is_some_and(|h| {
                        !h.gone
                            && h.follow
                                .as_ref()
                                .is_some_and(|f| !f.named && f.applied.item_hash == mark.item_hash)
                    });
                if !mark_is_other_followed
                    && (clears_unconfirmed || settled_item == Some(mark.item_hash))
                {
                    tx.delete(&unconf)?;
                }
            }
        }
        Ok((read, evidence.observation.upload_divergence(read)))
    }

    /// Withdraw only the matching content when its authenticated date disqualifies
    /// the writer's grant, or when an unconfirmed first write is now refused
    /// (Dispatch spec 10.3). Keep the application's next-write base.
    async fn retire_refused_grant(
        &self,
        key: &[u8; 32],
        checked: Option<&RefusedVersion>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        if let Some(RefusedVersion::Follow(followed)) = checked
            && let Some(mut held) = self.held_in(key, tx).await?
            && held.item_hash == followed.0.applied.item_hash
            && (followed.0.written_at_ms.is_some()
                || held.content == RecordContent::Unreadable(Unopened::Unconfirmed))
        {
            held.content = RecordContent::Unreadable(Unopened::Refused);
            if let Some(time) = followed.0.written_at_ms {
                held.written_at_ms = Some(time);
            }
            if held.follow.is_none() {
                let mut write = followed.0.clone();
                write.applied = held.applied;
                held.follow = Some(write);
            }
            self.put_held(tx, key, &held).await?;
        }
        Ok(())
    }

    /// Record the reason for refusing a write whose signature identifies its writer.
    ///
    /// A write is kept once, by its item hash, which its writer signed, at the version it was
    /// last shown at: the same write shown again, at any version, replaces its entry. A
    /// record keeps at most [`FLAGGED_WRITES_PER_RECORD`], the one shown at the lowest
    /// version going first, so a service showing writes never grows them without bound.
    async fn flag_write(
        &mut self,
        shown: Shown,
        writer: [u8; 16],
        reason: String,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let Shown {
            key,
            version,
            write,
        } = shown;
        let key = &key;
        let reason = cut_reason(reason);
        let flagged = FlaggedWrite {
            key: *key,
            version,
            writer,
            reason: reason.clone(),
        };
        let entry = flag_key(key, &write);
        let prefix = flag_prefix(key);
        let mut present: Vec<(String, Option<RecordVersion>)> = self
            .reader()
            .scan::<FlaggedWrite>(&prefix)
            .await?
            .into_iter()
            .map(|(rest, kept)| (format!("{prefix}{rest}"), Some(kept.version)))
            .filter(|(at, _)| tx.pending_state(at) != Some(false))
            .collect();
        for rest in tx.pending_put_keys(&prefix) {
            let at = format!("{prefix}{rest}");
            match present.iter_mut().find(|(held, _)| *held == at) {
                // Put again in this transaction: not dropped below.
                Some(held) => held.1 = None,
                None => present.push((at, None)),
            }
        }
        if !present.iter().any(|(at, _)| *at == entry) {
            let over = (present.len() + 1).saturating_sub(FLAGGED_WRITES_PER_RECORD);
            let mut stored: Vec<(String, RecordVersion)> = present
                .into_iter()
                .filter_map(|(at, version)| Some((at, version?)))
                .collect();
            stored.sort_by_key(|(_, version)| *version);
            for (at, _) in stored.iter().take(over) {
                tx.delete(at)?;
            }
        }
        tx.put(&entry, &flagged)?;
        self.events.push(AppEvent::WriteFlagged {
            key: *key,
            writer,
            reason,
        });
        Ok(())
    }

    /// Keep the verified time with work already owed for this delete, including a
    /// proof received behind the view that first delivered it (Dispatch spec 10.3).
    fn date_deletion(
        &mut self,
        key: &[u8; 32],
        write: &FollowedWrite,
        cert: Option<&AppCert>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let Some(time) = write.written_at_ms.filter(|_| write.deleted) else {
            return Ok(());
        };
        let upgrade = |d: &mut super::deletion::Observation| {
            if d.key != *key || d.delete.item_hash != write.applied.item_hash {
                return false;
            }
            d.date(time);
            if let Some(cert) = cert {
                d.cert = cert.signed().clone();
                d.authenticated |=
                    write.version.authenticated && d.delete.version == write.version.version;
            }
            if let Some(proof) = &write.proof {
                d.proof = Some(proof.clone());
            }
            true
        };
        for observed in self.state.deletions.values_mut() {
            if upgrade(observed) {
                tx.put(&observed.store_key(), observed)?;
            }
        }
        for hold in self.state.put_backs.values_mut() {
            if upgrade(&mut hold.observation) {
                tx.put(&hold.store_key(), hold)?;
            }
        }
        Ok(())
    }

    /// Follow a refused write's version when it is the Dispatch's current one for a record the
    /// app holds, so the next write builds on it (Dispatch spec 8.2); `named` when the refusal
    /// names the app that signed it.
    async fn follow_write(
        &mut self,
        key: &[u8; 32],
        mut write: FollowedWrite,
        placement: Placement,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let time = write.written_at_ms;
        self.date_deletion(key, &write, None, tx)?;
        let Some(mut held) = self.held_in(key, tx).await? else {
            return Ok(());
        };
        let current = placement.at.filter(|_| placement.historical.is_none());
        let was_deleted = held.kept_over_delete(&self.protocols);
        let taken = write
            .delete
            .as_ref()
            .is_some_and(|delete| delete.state == DeleteState::Taken);
        let mut changed = false;
        if write.applied.item_hash == held.item_hash {
            write.retain(held.write_version(), held.proof.as_ref());
        }
        if let Some(mut followed) = held
            .follow
            .take_if(|f| f.applied.item_hash == write.applied.item_hash)
        {
            followed.retain(write.version, write.proof.as_ref());
            followed.written_at_ms = time.or(followed.written_at_ms);
            // A delete that passes every check names nobody, whatever it lacked before. Shown
            // with less later, it stays taken. Once the write is named, any kept delete is dead.
            followed.named = write.named || (followed.named && !taken);
            if followed.named {
                followed.delete = None;
            } else {
                let before = followed.delete.as_ref().map(|delete| delete.state);
                if write.delete.as_ref().map(|delete| delete.state) >= before {
                    followed.delete = write.delete.take();
                }
            }
            if current.is_some() {
                followed.applied = write.applied;
            }
            write = followed;
        } else if current.is_some() && placement.selects_base && placement.base != Order::Equal {
            changed = taken;
            if !write.named && !taken {
                self.events.push(AppEvent::WriteNotTaken { key: *key });
            }
        } else {
            return Ok(());
        }
        if let Some(at) = current {
            held.reconcile_base(at, Some((write, placement.upload_version)));
        } else {
            held.follow = Some(write);
        }
        // The same operation's stronger evidence belongs to its held metadata too.
        // Following another write never changes the content's version or proof.
        if let Some(f) = held
            .follow
            .as_ref()
            .filter(|f| f.applied.item_hash == held.item_hash)
        {
            held.version = f.version.version;
            held.authenticated = f.version.authenticated;
            held.proof = f.proof.clone();
            held.written_at_ms = time.or(held.written_at_ms);
        }
        if changed || held.kept_over_delete(&self.protocols) != was_deleted {
            self.events.push(AppEvent::RecordChanged { key: *key });
        }
        self.put_held(tx, key, &held).await?;
        Ok(())
    }

    // ---------------------------------------------------------------------------------
    // The checks of Dispatch wire 6.2 "Accepting a write"

    /// `tx` is the transaction at hand, whose certificates kept but not committed yet
    /// count as known. Also reports whether the held record before this write may carry an
    /// `unconf/<key>` mark, so ordinary reads incur no extra store lookups.
    async fn accept_write(
        &mut self,
        evidence: &Evidence<'_>,
        expect: Option<ExpectedRecord<'_>>,
        tx: &Tx,
    ) -> Result<(Result<Accepted, Refused>, bool), AppError> {
        let identity = self.state.meta.identity;
        let Ok(peeked) = SignedOp::peek(evidence.op) else {
            return Ok((Err(Refused::Ignored), false));
        };
        let body = peeked.body().clone();
        let OpKind::RecordPut(put) = &body.kind else {
            return Ok((Err(Refused::Ignored), false));
        };
        let Some(writer) = body.app_id else {
            return Ok((Err(Refused::Ignored), false));
        };
        // Nothing before the signature check below names the writer: the body isn't verified
        // yet, so a faulty or hostile service could name any app in it. What fails before
        // it is ignored, as a write the app doesn't take.
        //
        // Step 3: the collection of the protocol. A write for another record key than the
        // one read is one the service served in its place: its writer wrote it for its own
        // key, so it isn't the writer's failure.
        let collection = match expect {
            Some(target) => {
                if put.key != *target.key
                    || self
                        .protocols
                        .of_collection(&target.collection.name)
                        .is_none()
                {
                    return Ok((Err(Refused::Ignored), false));
                }
                target.collection.clone()
            }
            None => match self.collection_of(put) {
                Some(collection) => collection,
                None => return Ok((Err(Refused::Ignored), false)),
            },
        };
        // Step 1: the writer's certificates and the signature, which binds the identity and
        // the writer's App ID too.
        let Some(mut certs) = self.writer_certs(evidence, &writer, tx).await? else {
            // A feed write by a writer the newest own `identity.json` names, a removed one
            // included, whose certificate neither the app nor its directory holds: the
            // directory lists only current apps, and its read may fail. The record's view
            // decides (Dispatch wire 6.2 "Accepting a write" step 1).
            let doc = &self.state.own_doc;
            if evidence.cert.is_none()
                && (doc.listed_cert(&writer).is_some() || doc.lists_removed(&writer))
            {
                return Ok((
                    Err(Refused::Unheld(Collection::new(
                        &collection.name,
                        put.policy.clone(),
                    ))),
                    false,
                ));
            }
            return Ok((Err(Refused::Ignored), false));
        };
        // The writer signed it, and the signature binds the identity (`SignedOp::verify`
        // refuses a body naming another): a failed check from here on names an app that made
        // the write, by the write's item hash, which its writer signed.
        //
        // One signed with this app's own key is the app's own write, under whichever of its
        // certificates it was made. A uniform policy can use its original local scope check;
        // an operation-specific scope requires evidence of the role for this operation.
        // A check it fails otherwise leaves it ignored, naming no app: a flag would name the
        // app itself.
        let own = writer == self.state.meta.app_id
            && SignedOp::verify(
                evidence.op,
                &self.state.keys.signing_public(),
                &identity,
                Some(&writer),
            )
            .is_ok();
        let item_hash = certs.op.item_hash()?;
        // A view's revision names this signed operation, even when a recovery upload
        // changed its position (Dispatch wire 6.3). A mismatch invalidates the response,
        // including the divergence state it reports. It says nothing about the writer.
        if evidence
            .view_revision
            .is_some_and(|revision| revision.item_hash != item_hash)
        {
            return Err(ClientError::InvalidResponse(
                "Dispatch wire 6.3: the record revision names a different operation".into(),
            )
            .into());
        }
        // Date this operation independently of the reason for refusing its content. Only a
        // plausible write version can change what a later conditional write builds on.
        let date = match self.date(evidence, &certs.op, item_hash) {
            Ok(dated) => dated,
            Err(reason) => return Ok((Err(Refused::Misbehaviour(reason)), false)),
        };
        let held = self.held_in(&put.key, tx).await?;
        let may_have_unconfirmed = held.as_ref().is_some_and(HeldRecord::may_have_unconfirmed);
        let mut time = date.time;
        let proven = date.proven;
        let checked = if let Some(mut write) =
            FollowedWrite::from_evidence(evidence, &date, put, body.generation, item_hash)
        {
            if let Some(held) = &held {
                write.retain_held(item_hash, held, &certs.op, &self.state.own_doc);
                time = write.written_at_ms;
            }
            let placement = match self.place_write(&write, writer, evidence, held.as_ref()) {
                Ok(placement) => placement,
                Err(reason) => return Ok((Err(Refused::Misbehaviour(reason)), false)),
            };
            Some((write, placement))
        } else {
            None
        };
        let address_error = check_record_address(
            put,
            &collection,
            &identity,
            &self.state.naming,
            expect.and_then(|target| target.natural_key),
        );
        if let Some(reason) = address_error.or_else(|| {
            (!self.collection_of_name(&Collection::new(&collection.name, put.policy.clone())))
                .then_some(
                    "Dispatch wire 6.2 step 3: the protocol does not register this collection and policy",
                )
        }) {
            return Ok((
                Err(if own {
                    Refused::Ignored
                } else {
                    Refused::invalid(
                        writer,
                        item_hash,
                        reason,
                        FailedCheck::Shape,
                        checked.map(|checked| RefusedVersion::follow(checked, true)),
                    )
                }),
                may_have_unconfirmed,
            ));
        }
        if let Err(refused) = check_permanent(put, body.generation) {
            return Ok((
                Err(match proven {
                    Some(_) => Refused::Misbehaviour(refused.reason),
                    None => Refused::Ignored,
                }),
                may_have_unconfirmed,
            ));
        }
        // A proved new create means the service let the held live record go
        // (Dispatch spec 10.3.1). The writer's grant cannot excuse that application.
        if let Some((write, placement)) = &checked
            && write.version.authenticated
            && put.expected_version.is_none()
            && placement.content == Order::Newer
            && placement.historical.is_none()
            && let Some(held) = &held
            && held.content != RecordContent::Deleted
            && absence_is_rollback(
                &held.policy,
                held.live_in,
                self.state.meta.generation,
                self.state.own_doc.body().recovery_from,
            )
        {
            return Ok((
                Err(Refused::Misbehaviour(
                    "Dispatch spec 10.3.1: a create over a permanent record seen live".into(),
                )),
                may_have_unconfirmed,
            ));
        }
        let collection = Collection::new(&collection.name, put.policy.clone());
        let is_delete = put.value_sealed.looks_like_delete();
        let has_history = self.protocols.has_history(&collection.name, &put.policy);
        let check = WriterCheck {
            writer,
            put,
            time,
            own,
        };
        let expected_confirmed = expect
            .and_then(|target| target.unconfirmed_identity)
            .filter(|expected| expected.item_hash == item_hash)
            .and_then(|expected| expected.confirmed);
        let Some((cert, standing, grant, confirmed)) = self
            .resolve_writer(&check, &mut certs, evidence, expected_confirmed, tx)
            .await?
        else {
            return Ok((Err(Refused::Ignored), may_have_unconfirmed));
        };
        let held_unconfirmed = held
            .as_ref()
            .is_some_and(|h| h.content == RecordContent::Unreadable(Unopened::Unconfirmed));
        let uniform_own = check.uniform_own();
        if grant == WriteGrant::Unheld && evidence.cert.is_none() && time.is_some() {
            return Ok((Err(Refused::Unheld(collection)), may_have_unconfirmed));
        }
        // The write followed without naming its writer. In a collection with a history that
        // keeps the delete itself: the app uploads it in its copy's place (Dispatch spec 8.2).
        let content = self.open_value(put);
        let read = match content {
            Some(RecordContent::Deleted) => Some(DeleteState::Taken),
            Some(RecordContent::Unreadable(_)) if is_delete => Some(DeleteState::Unopened),
            _ => None,
        };
        let delete_forbidden =
            is_delete && !has_history && self.protocols.delete_forbidden(&collection.name);
        // On a delete-forbidden collection, or one whose records belong to a history, a proved
        // delete by a writer whose certificates in force do not grant the scopes the policy
        // requires of a delete (when the reader holds all such certificates) is service
        // misbehaviour (Dispatch spec 10.3).
        // Keep a removed writer's legitimate pre-removal delete (which may fail standing only
        // due to a backdated `distrust_from`) and a newer certificate not yet in the held
        // `identity.json` out of this alarm.
        let listed = self.state.own_doc.listed_cert(&writer);
        let listed = listed.and_then(|listed| certs.known.iter().find(|k| k.hash() == listed));
        if (delete_forbidden || (is_delete && has_history))
            && grant == WriteGrant::Denied
            && proven.is_some()
            && !uniform_own
            && !certs.excuses_delete(&self.state.own_doc, &writer, put, time, listed)
        {
            return Ok((
                Err(Refused::Misbehaviour(
                    "Dispatch spec 10.3: proved delete without the required scopes".into(),
                )),
                may_have_unconfirmed,
            ));
        }
        // Only its writer's standing speaks against this delete of a record that belongs to a
        // history (Dispatch spec 8.2). An app with a copy keeps it and names nobody. One without
        // takes the delete if it opened it and `identity.json` still names the certificate or its
        // removed app. It stays doubtful, so nothing final follows: the next write builds on it.
        let has_role = holds_write_role(&cert, put, time);
        let expired = time.is_some_and(|t| cert.expired_at(t));
        let granted = has_history && has_role && !expired;
        let has_copy = held.as_ref().is_some_and(HeldRecord::holds_copy);
        let history_delete = match read {
            Some(_) if granted && has_copy => HistoryDelete::KeepCopy {
                newer_than_listed: listed
                    .is_some_and(|listed| cert.issued_at() > listed.issued_at()),
            },
            Some(DeleteState::Taken) if granted => HistoryDelete::Take,
            _ => HistoryDelete::None,
        };
        // Only the signed record at this collection's key and policy can establish a
        // first next-write base. A refusal keeps its checked version and signed
        // evidence, never its value or a seen mark (Dispatch spec 8.2, 10.3).
        let refused_version = |(mut write, placement): (FollowedWrite, Placement),
                               why: Unopened,
                               doubtful,
                               named: bool| {
            let replaces_unconfirmed = held_unconfirmed
                && (held.as_ref().is_some_and(|h| {
                    h.follow
                        .as_ref()
                        .is_none_or(|f| f.applied.item_hash == item_hash)
                }) || (placement.selects_base && placement.base == Order::Newer));
            let Some(observed) = placement.at.filter(|_| {
                placement.historical.is_none() && (held.is_none() || replaces_unconfirmed)
            }) else {
                return RefusedVersion::follow(
                    (write, placement),
                    named && (!own || why == Unopened::DoesNotOpen),
                );
            };
            write.named = named;
            RefusedVersion::First(Box::new(HeldRecord {
                blinded_key: put.id_inputs.blinded_key,
                collection: collection.name.clone(),
                policy: put.policy.clone(),
                op: evidence.op.clone(),
                cert: cert.signed().clone(),
                proof: write.proof.clone(),
                version: write.version.version,
                authenticated: write.version.authenticated,
                expected: write.version.expected_version,
                written_at_ms: time,
                writer,
                item_hash,
                content: RecordContent::Unreadable(why),
                doubtful,
                applied: write.applied,
                follow: Some(write),
                upload_version: placement.upload_version,
                observed,
                gone: false,
                live_in: None,
            }))
        };
        let followed = |mut checked: (FollowedWrite, Placement), delete: Option<DeleteState>| {
            checked.0.delete = delete.map(|state| SignedDelete {
                op: evidence.op.clone(),
                cert: cert.signed().clone(),
                state,
            });
            RefusedVersion::follow(checked, false)
        };
        let decision = judge_standing(
            standing,
            time,
            own && (uniform_own || time.is_none()),
            history_delete,
        )
        .check_role(uniform_own, expired, has_role);
        // Step 6: an implausible version can never establish the next-write base.
        // It does not excuse an earlier failure of the writer's standing or scopes.
        let decision = match decision {
            // The service obeyed Dispatch spec 10.3 (or the delete is unproved). Refuse
            // the delete under the protocol's rule without raising a rollback alarm.
            StandingDecision::Accept | StandingDecision::Doubtful
                if checked.is_some() && delete_forbidden =>
            {
                StandingDecision::Invalid(
                    "Dispatch spec 10.3: protocol forbids deleting records in this collection",
                )
            }
            other => other,
        };
        // Only the writer's standing speaks against this write, and the `identity.json` held isn't
        // confirmed: a later read looks again and judges it then (Dispatch spec 10.3).
        if !confirmed
            && grant != WriteGrant::Unheld
            && !delete_forbidden
            && !own
            && standing == Standing::None
            && self.state.cert.holds_scope(&put.policy.read_scope)
        {
            // The delete of a record held from a history stays beside the copy (Dispatch spec 8.2).
            let delete = grants::unnamed_delete(read, has_history, has_role).filter(|_| has_copy);
            let already_marked = may_have_unconfirmed
                && self
                    .read_in::<UnconfirmedWrite>(&unconfirmed_key(&put.key), tx)
                    .await?
                    .is_some_and(|u| u.item_hash == item_hash);
            let waits = already_marked
                || checked.as_ref().is_some_and(|(w, p)| {
                    p.at.is_some()
                        && p.historical.is_none()
                        && (held.is_none()
                            || held.as_ref().is_some_and(|h| {
                                h.follow
                                    .as_ref()
                                    .is_some_and(|f| f.applied.item_hash == w.applied.item_hash)
                            })
                            || (p.selects_base && p.base != Order::Equal))
                });
            let first = !already_marked && (held.is_none() || held_unconfirmed);
            let refused = if waits {
                Refused::Unconfirmed {
                    item_hash,
                    checked: checked.map(|write| {
                        if first {
                            refused_version(write, Unopened::Unconfirmed, false, false)
                        } else {
                            followed(write, delete)
                        }
                    }),
                }
            } else {
                checked.map_or(Refused::Ignored, |write| {
                    Refused::Unnamed(followed(write, delete))
                })
            };
            return Ok((Err(refused), may_have_unconfirmed));
        }
        let doubtful = match decision {
            StandingDecision::Accept => false,
            StandingDecision::Doubtful => true,
            StandingDecision::Invalid(reason) if grant != WriteGrant::Unheld => {
                let retires_provisional =
                    time.is_some() && held.as_ref().is_some_and(|h| h.item_hash == item_hash);
                if own && !retires_provisional {
                    return Ok((Err(Refused::Ignored), may_have_unconfirmed));
                }
                return Ok((
                    Err(Refused::invalid(
                        writer,
                        item_hash,
                        reason,
                        FailedCheck::Grant,
                        checked.map(|write| refused_version(write, Unopened::Refused, false, true)),
                    )),
                    may_have_unconfirmed,
                ));
            }
            StandingDecision::Unnamed | StandingDecision::Invalid(_) => {
                let delete = grants::unnamed_delete(read, has_history, has_role);
                return Ok((
                    Err(checked.map_or(Refused::Ignored, |write| {
                        Refused::Unnamed(followed(write, delete))
                    })),
                    may_have_unconfirmed,
                ));
            }
        };
        let Some(checked) = checked else {
            return Ok((Err(Refused::Ignored), may_have_unconfirmed));
        };
        // Step 7: the content.
        let Some(content) = content else {
            return Ok((
                Err(Refused::invalid(
                    writer,
                    item_hash,
                    "Dispatch wire 6.2 step 7: the value doesn't open",
                    FailedCheck::Opening,
                    Some(refused_version(
                        checked,
                        Unopened::DoesNotOpen,
                        doubtful,
                        true,
                    )),
                )),
                may_have_unconfirmed,
            ));
        };
        // The delete of a record that belongs to a history leaves the app its copy, which goes
        // once a history file shows everything in it. An own delete the app settles was made
        // on such a file (Dispatch spec 8.2, 10.4). Without its key the app can't tell a delete
        // from a value that doesn't open. The copy stays either way.
        if is_delete && has_history && !evidence.settles_own() && has_copy {
            let followed = followed(checked, read);
            return Ok((
                Err(if content == RecordContent::Deleted {
                    Refused::KeptCopy(followed)
                } else {
                    Refused::Unnamed(followed)
                }),
                may_have_unconfirmed,
            ));
        }
        let (write, placement) = checked;
        // A signed successor can be learned at an earlier position, but only an
        // observation covering the upload can release its deletion's service cursor
        // (Dispatch spec 10.3, Dispatch wire 7.4.14).
        let covers_uploads = match evidence.observation {
            ObservationSource::View { at, .. } => at.is_some(),
            ObservationSource::Applied
                if super::put_back::at_key(&self.state.put_backs, &put.key)
                    .next()
                    .is_some() =>
            {
                self.record_source_current(
                    &put.key,
                    &collection.name,
                    evidence.observation,
                    write.applied,
                    position(write.applied.generation, write.applied.seq),
                    tx,
                )
                .await?
            }
            _ => false,
        };
        Ok((
            Ok(Accepted {
                blinded_key: put.id_inputs.blinded_key,
                key: put.key,
                collection,
                op: evidence.op.clone(),
                cert,
                write,
                placement,
                time,
                writer,
                current_at: evidence.current_at,
                observation: evidence.observation,
                covers_uploads,
                content,
                doubtful,
            }),
            may_have_unconfirmed,
        ))
    }

    /// The value of `put`, opened with its scope key and its padding removed, or that the app
    /// doesn't hold that key. `None` where it doesn't open (Dispatch wire 6.2 step 7).
    fn open_value(&self, put: &RecordPut) -> Option<RecordContent> {
        let sealed = &put.value_sealed;
        let keys = &self.state.scope_keys;
        if keys.get(sealed.data_epoch, &sealed.scope).is_none() {
            let data_epoch = sealed.data_epoch;
            return Some(RecordContent::Unreadable(Unopened::KeyNotHeld {
                data_epoch,
            }));
        }
        match sealed.open_with(keys, &self.state.meta.identity, &put.key) {
            Ok(RecordValue::Delete) => Some(RecordContent::Deleted),
            Ok(RecordValue::Json(json)) => Some(RecordContent::Value(json)),
            Err(_) => None,
        }
    }

    /// Resolve the writer before judging the write (Dispatch wire 6.2 steps 1, 4 and 5).
    /// A newer identity can change which certificate counts. A view names only the
    /// service's choice, so the directory may still supply a missing grant.
    async fn resolve_writer(
        &mut self,
        check: &WriterCheck<'_>,
        certs: &mut WriterCerts,
        evidence: &Evidence<'_>,
        expected_confirmed: Option<bool>,
        tx: &Tx,
    ) -> Result<Option<(AppCert, Standing, WriteGrant, bool)>, AppError> {
        let Some((mut cert, mut standing)) = check.select(certs, &self.state.own_doc) else {
            return Ok(None);
        };
        let mut confirmed = standing != Standing::None;
        if !check.uniform_own() && standing == Standing::None {
            if let Some(turn_confirmed) = expected_confirmed {
                confirmed = turn_confirmed;
            } else {
                let refreshed = Box::pin(self.refresh_identity()).await;
                if let Err(error) = &refreshed
                    && self.must_propagate_refresh_error(error)
                {
                    return Err(error.clone());
                }
                confirmed = matches!(
                    refreshed,
                    Ok(IdentityRefresh::Current { .. }
                        | IdentityRefresh::Newer { .. }
                        | IdentityRefresh::ClockMovedBack { .. })
                );
                if matches!(
                    refreshed,
                    Ok(IdentityRefresh::Newer { .. }
                        | IdentityRefresh::ClockMovedBack { newer: true })
                ) && let Some(again) = check.select(certs, &self.state.own_doc)
                {
                    (cert, standing) = again;
                }
            }
        }

        // Ask once per listed certificate that the directory answered for. A failed
        // read is paced, and one that gave way leaves the next lookup free to run.
        let grant = check.grant(certs, &self.state.own_doc, &cert);
        let now = self.now();
        let paced = self
            .directory_failed_ms
            .is_some_and(|at| at <= now && now - at < super::SENDER_REREAD_MS);
        if grant == WriteGrant::Unheld
            && evidence.cert.is_some()
            && !paced
            && let Some(listed) = self.state.own_doc.listed_cert(&check.writer)
            && !certs.known.iter().any(|cert| cert.hash() == listed)
            && !self.directory_asked.contains(&listed)
            && self.reads_directory().await?
        {
            self.directory_asked.push(listed);
            if let Some(again) = self.writer_certs(evidence, &check.writer, tx).await?
                && let Some((cert, standing)) = check.select(&again, &self.state.own_doc)
            {
                *certs = again;
                let grant = check.grant(certs, &self.state.own_doc, &cert);
                return Ok(Some((cert, standing, grant, confirmed)));
            }
        }
        Ok(Some((cert, standing, grant, confirmed)))
    }

    /// The writer's certificates whose key verifies the operation: the record view's, and
    /// those the app knows, its own and the ones kept from the directory and the feed,
    /// those `tx` keeps included; the own directory is read again once for a writer the app
    /// doesn't know.
    async fn writer_certs(
        &mut self,
        evidence: &Evidence<'_>,
        writer: &[u8; 16],
        tx: &Tx,
    ) -> Result<Option<WriterCerts>, AppError> {
        let identity = self.state.meta.identity;
        let verify = |cert: AppCert| -> Option<(AppCert, SignedOp)> {
            if cert.app_id() != *writer {
                return None;
            }
            SignedOp::verify(evidence.op, &cert.signing_key(), &identity, Some(writer))
                .ok()
                .map(|op| (cert, op))
        };
        let view = evidence
            .cert
            .and_then(|signed| self.state.checked.cert(signed, &identity).ok())
            .and_then(verify);
        let mut candidates: Vec<AppCert> = vec![self.state.cert.clone()];
        candidates.extend(self.kept_renewal().cloned());
        candidates.extend(self.kept_certs(writer).await?);
        candidates.extend(self.pending_certs(tx, writer));
        let mut known: Vec<(AppCert, SignedOp)> =
            candidates.into_iter().filter_map(verify).collect();
        if view.is_none() && known.is_empty() {
            if !self.reads_directory().await? {
                return Ok(None);
            }
            known = self
                .kept_certs(writer)
                .await?
                .into_iter()
                .filter_map(verify)
                .collect();
        }
        let Some(op) = view.as_ref().or(known.first()).map(|(_, op)| op.clone()) else {
            return Ok(None);
        };
        Ok(Some(WriterCerts {
            view: view.map(|(cert, _)| cert),
            known: known.into_iter().map(|(cert, _)| cert).collect(),
            op,
        }))
    }

    /// Errors a mid-step identity or directory refresh must never hide: a read that gave way,
    /// any failure leaving local state needing reload, a store failure, or a raised alarm.
    pub(super) fn must_propagate_refresh_error(&self, error: &AppError) -> bool {
        error.gave_way()
            || self.needs_reload()
            || matches!(error.unkept(), AppError::Store(_) | AppError::Alarm(_))
    }

    /// Read the own directory for the certificate of a write's writer, and note whether it
    /// answered: a write that isn't taken without an answer may be with the next one.
    ///
    /// # Errors
    ///
    /// A read the app ended itself, an alarm, a store failure, or a failure leaving local
    /// state needing reload.
    async fn reads_directory(&mut self) -> Result<bool, AppError> {
        let read = self.refresh_own_apps().await;
        if let Err(error) = &read
            && self.must_propagate_refresh_error(error)
        {
            return read.map(|()| false);
        }
        let answered = read.is_ok();
        self.directory_failed_ms = (!answered).then(|| self.now());
        Ok(answered)
    }

    /// The certificates of `app_id` that `tx` keeps, not committed yet: those of the writes
    /// taken earlier in the same read, so one view read serves a page's writes under one
    /// certificate. Each is read once, however often `tx` keeps it.
    pub(crate) fn pending_certs(&self, tx: &Tx, app_id: &[u8; 16]) -> Vec<AppCert> {
        let prefix = format!(
            "{CERT_PREFIX}{}/",
            pubky_dispatch_core::enc::zbase32_encode(app_id)
        );
        let identity = self.state.meta.identity;
        let mut seen: Vec<&[u8]> = Vec::new();
        let mut certs = Vec::new();
        for write in tx.pending_writes() {
            if let crate::store::Write::Put { key, value, .. } = write
                && key.starts_with(prefix.as_bytes())
                && !seen.contains(&key.as_slice())
            {
                seen.push(key);
                if let Ok(signed) = super::state::decode::<SignedDoc>(value)
                    && let Ok(cert) = self.state.checked.cert(&signed, &identity)
                {
                    certs.push(cert);
                }
            }
        }
        certs
    }

    async fn kept_certs(&self, app_id: &[u8; 16]) -> Result<Vec<AppCert>, AppError> {
        self.certs_under(&format!(
            "{CERT_PREFIX}{}/",
            pubky_dispatch_core::enc::zbase32_encode(app_id)
        ))
        .await
    }

    /// The certificates of every own app whose records the app checked.
    pub(super) async fn own_certs(&self) -> Result<Vec<AppCert>, AppError> {
        self.certs_under(CERT_PREFIX).await
    }

    async fn certs_under(&self, prefix: &str) -> Result<Vec<AppCert>, AppError> {
        let identity = self.state.meta.identity;
        Ok(self
            .reader()
            .scan::<SignedDoc>(prefix)
            .await?
            .into_iter()
            .filter_map(|(_, signed)| self.state.checked.cert(&signed, &identity).ok())
            .collect())
    }

    /// Keep an own app's certificate, from its record in the feed or the directory, for
    /// checking its writes.
    pub(crate) fn keep_cert(&self, cert: &AppCert, tx: &mut Tx) -> Result<(), AppError> {
        tx.put(&cert_key(&cert.app_id(), &cert.hash()), cert.signed())
    }

    /// An `app.put` of another own app in the feed: its certificate is kept.
    pub(crate) fn feed_app_record(&self, record: &SignedDoc, tx: &mut Tx) -> Result<(), AppError> {
        if let Ok(record) = AppRecord::verify(record, &self.state.meta.identity) {
            self.keep_cert(record.cert(), tx)?;
        }
        Ok(())
    }

    /// Read the own directory and keep the certificates of the identity's apps.
    pub(crate) async fn refresh_own_apps(&mut self) -> Result<(), AppError> {
        let result = self.client.directory(None).await;
        let directory = self.take(result).await?;
        let mut tx = self.tx()?;
        for app in &directory.apps {
            self.keep_cert(app.record.cert(), &mut tx)?;
        }
        self.commit(tx).await?;
        if directory.identity.version() > self.state.own_doc.version() {
            self.take_own_copy(directory.identity).await?;
        }
        Ok(())
    }

    /// Step 2: the write's time, and its version when a verified stub or a proof of the
    /// current key gives it. Only an independently checked transition proof is portable.
    fn date<'a>(
        &self,
        evidence: &Evidence<'a>,
        op: &SignedOp,
        item_hash: [u8; 32],
    ) -> Result<WriteDate<'a>, String> {
        let dated = evidence
            .proof
            .map(|proof| self.date_proof(proof, op))
            .transpose()?
            .flatten();
        let mut date = WriteDate {
            time: dated.map(|d| d.time),
            proven: dated.and_then(|d| d.version),
            proof: evidence.proof.filter(|_| dated.is_some()),
        };
        if let Some(env) = evidence.stub {
            if env.item_hash != item_hash {
                return Err("Dispatch wire 6.6: a feed item doesn't match its stub".into());
            }
            let version = RecordVersion::new(env.generation, env.seq);
            date.proof = date.proof.filter(|p| evidence::proof_at(p, version));
            date.proven = Some(version);
            date.time = Some(env.server_time);
        }
        Ok(date)
    }

    fn date_proof(
        &self,
        proof: &SignedDoc,
        op: &SignedOp,
    ) -> Result<Option<pubky_dispatch_core::shared::Dated>, String> {
        let identity = self.state.meta.identity;
        let current_key = self.state.own_doc.inbox().service_key;
        // Checked with the current key only for a proof of the newest own `identity.json`'s
        // generation: after a provider loss at the same service a lost generation's proofs
        // verify with that key too, and date nothing (Dispatch wire 3.3, 6.2 step 2).
        if let Ok(checked) = TransitionProof::verify(proof, &current_key, &identity)
            && checked.envelope().generation == self.state.own_doc.generation()
        {
            let env = checked.envelope();
            if let Some(chain) = self.state.chain.as_ref()
                && env.generation == self.state.meta.generation
                && let Some(hash) = chain.hash_at(env.seq)
                && hash != checked.body().chain.chain_hash
            {
                return Err(
                    "Dispatch wire 6.2 step 2: a proof contradicts the verified chain".into(),
                );
            }
            return date_write(proof, op, &self.state.own_doc)
                .map(Some)
                .map_err(|e| e.to_string());
        }
        // A listed earlier key can date this operation without authenticating its position.
        Ok(date_write(proof, op, &self.state.own_doc).ok())
    }

    // ---------------------------------------------------------------------------------
    // Taking a write

    /// A repair may refer to an earlier complete value only when this reader can verify
    /// the two exact record applications in its own collection (Dispatch spec 8.2).
    fn record_repair(
        &self,
        candidate: &Accepted,
        held: Option<&HeldRecord>,
        tx: &Tx,
    ) -> Result<Option<super::RecordRepair>, AppError> {
        let key = candidate.key;
        let generation = self.state.meta.generation;
        let Some(held) = held.filter(|h| {
            h.authenticated
                && !h.doubtful
                && !h.gone
                && h.follow
                    .as_ref()
                    .is_none_or(|followed| followed.applied == candidate.write.applied)
                && h.content.value().is_some()
                && h.applied == applied_at(h.version, h.item_hash)
                && h.version.generation == generation
                && h.policy == candidate.collection.policy
        }) else {
            return Ok(None);
        };
        if super::put_back::at_key(&self.state.put_backs, &key)
            .next()
            .is_none()
            || !candidate.write.version.authenticated
            || candidate.doubtful
            || candidate.content.value().is_none()
            || candidate.write.version.expected_version != held.version
            || candidate.write.applied
                != applied_at(
                    candidate.write.version.version,
                    candidate.write.applied.item_hash,
                )
            || candidate.write.applied.generation != generation
            || candidate.write.applied.seq <= held.applied.seq
            || !self.state.cert.holds_scope(&held.policy.read_scope)
        {
            return Ok(None);
        }
        let proposed = SignedOp::peek(&candidate.op).map_err(|_| store_corrupt())?;
        if proposed.body().generation != generation
            || !proposed
                .body()
                .conditions
                .contains(&Condition::RecordCurrent {
                    key,
                    revision: held.applied,
                    deleted: false,
                })
        {
            return Ok(None);
        }
        let identity = &self.state.meta.identity;
        let previous = held.signed_write(identity, &self.state.checked)?;
        let OpKind::RecordPut(put) = &previous.body().kind else {
            return Err(store_corrupt());
        };
        if held
            .check_put(
                put,
                &key,
                &candidate.collection,
                identity,
                &self.state.naming,
                None,
            )
            .is_err()
            || previous.body().generation != generation
        {
            return Ok(None);
        }
        let Some(deletion) = previous.body().conditions.iter().find_map(|c| match c {
            Condition::RecordCurrent {
                key: k,
                revision,
                deleted: true,
            } if *k == key
                && revision.generation == generation
                && put.expected_version == RecordVersion::new(generation, revision.seq) =>
            {
                Some(*revision)
            }
            _ => None,
        }) else {
            return Ok(None);
        };
        let id = (key, put.expected_version, deletion.item_hash);
        let Some(hold) = self
            .state
            .put_backs
            .get(&id)
            .filter(|h| !h.observing && h.observation.revision() == deletion)
        else {
            return Ok(None);
        };
        let original = SignedOp::peek(&hold.observation.operation).map_err(|_| store_corrupt())?;
        self.with_deletion(&hold.observation, &original, tx, |_, d, _| {
            let Some(prior) = d.exact_value.filter(|_| {
                d.original_in_current_generation
                    && d.exact_version_authenticated
                    && d.base.expected_version.generation == generation
                    && d.policy == Some(&held.policy)
            }) else {
                return Ok(None);
            };
            let Ok(RecordValue::Json(value)) =
                put.value_sealed
                    .open_with(&self.state.scope_keys, identity, &key)
            else {
                return Ok(None);
            };
            Ok(
                (held.content.value() == Some(&value)).then(|| super::RecordRepair {
                    key,
                    deletion,
                    policy: held.policy.clone(),
                    prior_value: prior.to_vec(),
                    held_value: value,
                }),
            )
        })
    }

    pub(super) async fn take_publication_candidate(
        &mut self,
        write: Accepted,
        due: &super::deletion::Id,
        tx: &mut Tx,
    ) -> Result<bool, AppError> {
        if !self
            .protocols
            .of_collection(&write.collection.name)
            .is_some_and(|owner| self.may_tell(&owner.name))
        {
            return Ok(false);
        }
        let (key, shown) = (write.key, write.observation);
        let outcome = self.take_write(write, WriteSource::Retry(due), tx).await?;
        // The view covers the key's uploads ([`App::current_put_back_write`]).
        if let ObservationSource::View { divergent, .. } = shown
            && !matches!(outcome.taken, Taken::Waits | Taken::Historical(_))
        {
            self.note_view_divergence(&key, divergent, tx).await?;
        }
        Ok(outcome.selected)
    }

    /// Take an accepted write if it is newer than the one held and the protocol finds it
    /// goes back on nothing the app has seen.
    ///
    /// The same write again, by its item hash, changes nothing but a version a proof now
    /// authenticates and, shown by a record view as the current write, the application the
    /// next write names, unless the app holds it `Unreadable` and now opens it: a value never
    /// opened was never seen, so it is taken as a write is, its version evidence the better
    /// of the two, and the protocol checks and marks it (Dispatch spec 3.5, 8.2).
    async fn take_write(
        &mut self,
        mut accepted: Accepted,
        source: WriteSource<'_>,
        tx: &mut Tx,
    ) -> Result<WriteOutcome, AppError> {
        let guard = self.guard_step();
        let result = Box::pin(async {
            let waits = WriteOutcome { taken: Taken::Waits, selected: false };
            let settling_own = matches!(source, WriteSource::OwnProof);
            let (page_time_ms, due) = match source {
                WriteSource::Read { page_time_ms } => (page_time_ms, None),
                WriteSource::Retry(id) => (None, Some(id)),
                WriteSource::OwnProof => (None, None),
            };
            let key = accepted.key;
            self.date_deletion(&key, &accepted.write, Some(&accepted.cert), tx)?;
            // The application proof settles an own submission even while a foreign
            // observation is owed. Foreign handovers still follow the owner's feed order.
            let owner = self.protocols.of_collection(&accepted.collection.name);
            let at = self.feed_order(accepted.write.applied.generation, accepted.write.applied.seq);
            if !settling_own && self.state.owed_deletions().any(|d| {
                (d.key == key || owner.is_some_and(|owner| owner.name == d.owner))
                    && self.feed_order(d.generation, d.seq) < at
            }) {
                return Ok(waits);
            }
            self.keep_cert(&accepted.cert, tx)?;
            let held = self.held_in(&key, tx).await?;
            let seen: Option<SeenMark> = self.read_in(&seen_key(&key), tx).await?;
            let prior_mark = seen.as_ref().map(|mark| mark.mark.as_slice());
            let qualified = accepted.content.value().and_then(|value| {
                let input = super::RecordMarkContext {
                    key,
                    collection: &accepted.collection,
                    identity: self.state.meta.identity,
                    naming: &self.state.naming,
                };
                owner?.protocol.qualify_record_mark(&input, prior_mark, value)
            });
            let proved_followed = held.as_ref()
                .filter(|h| accepted.time.is_some() && !h.gone)
                .and_then(|h| h.follow.as_ref())
                .filter(|f| !f.named && f.applied.item_hash == accepted.write.applied.item_hash);
            let reopened = proved_followed.is_some() || held.as_ref().is_some_and(|held| {
                held.item_hash == accepted.write.applied.item_hash
                    && (held.content == RecordContent::Unreadable(Unopened::Unconfirmed)
                        || ((held.content.waits_for_key()
                            || (held.content == RecordContent::Unreadable(Unopened::Refused)
                                && (qualified.is_some()
                                    || held.follow.as_ref().is_some_and(|f| !f.named))))
                            && !matches!(accepted.content, RecordContent::Unreadable(_))))
            });
            let placement = accepted.placement;
            let current = placement.at.filter(|_| placement.historical.is_none());
            let observed = current.or_else(|| held.as_ref().map(|h| h.observed))
                .ok_or_else(store_corrupt)?;
            let selects_base = current.is_some() && placement.selects_base;
            let lifetime_mark = accepted.collection.policy.permanent.is_none() && owner.is_some_and(|owner|
                owner.protocol.mark_ends_at_delete(&accepted.collection.name));
            let needs_current = qualified.is_some() || (lifetime_mark && accepted.content == RecordContent::Deleted);
            let qualifiable = if needs_current && placement.historical.is_none() && accepted.write.version.authenticated && !accepted.doubtful {
                let observation = accepted.observation;
                let covers = self.record_source_current(&key, &accepted.collection.name, observation, accepted.write.applied, observed, tx).await?;
                let previous = match tx.pending_state(&super::uploaded::divergent_key(&key)) {
                    Some(held) => held,
                    None => self.is_divergent(&key).await?,
                };
                covers && !observation.divergent(covers, previous, placement.content == Order::Newer && !reopened)
            } else {
                false
            };
            let (selected, repair) = if accepted.current_for_publication()
                && qualified.as_ref().is_none_or(|result| qualifiable
                    && result.as_ref().is_ok_and(|mark| mark.len() <= MAX_SEEN_MARK_BYTES))
            {
                let evidence = self.record_repair(&accepted, held.as_ref(), tx)?;
                let original = evidence.as_ref().map(|r| {
                    let version = RecordVersion::new(r.deletion.generation, r.deletion.seq);
                    (key, version, r.deletion.item_hash)
                });
                let decision = self
                    .saw_put_back_write(
                        &key,
                        due.or(original.as_ref()),
                        accepted.write.applied,
                        Some((&accepted, evidence.as_ref())),
                        page_time_ms.map(|time| (time, None)),
                        tx,
                    )
                    .await?;
                if source.waits_for_delete(original.as_ref(), &decision) {
                    return Ok(waits);
                }
                match decision {
                    Publication::Selected => (due.is_some(), None),
                    Publication::Covered(deletion) => (false, evidence.filter(|r| r.deletion == deletion)),
                    Publication::PendingObservation | Publication::Observed => (false, None),
                }
            } else {
                (false, None)
            };
            let outcome = |taken| WriteOutcome { taken, selected };
            let ends_mark = lifetime_mark && selects_base && qualifiable && accepted.content == RecordContent::Deleted;
            if selects_base && let Some(at) = current {
                self.retire_deletion_receipts(key, Some((accepted.write.applied.item_hash, RecordVersion::new(at.generation, at.seq))), tx)?;
            }
            // A historical read may supply the operation for a held record. A
            // collection that qualifies its mark still needs a covering read.
            if reopened && qualified.is_some() && let Some(h) = placement.historical {
                self.follow_write(&key, accepted.write, placement, tx).await?;
                return Ok(outcome(Taken::Historical(h)));
            }
            if let Some(held) = held.as_ref().filter(|_| !reopened) {
                if placement.content == Order::Equal {
                    // A page may have ended at an inbox entry after its latest
                    // chain operation (Dispatch wire 7.4.9). A matching key GET at
                    // that exact signed tip confirms the content without moving
                    // the stronger feed observation back.
                    let confirms = if let CurrentAt::KeyAtKnownTip(tip, divergent) = accepted.current_at
                        && matches!(placement.historical, Some(Historical::Overtaken(..)))
                        && held.observed.generation == tip.generation
                        && held.observed.seq > tip.version
                        && self.state.cert.holds_scope(&held.policy.read_scope)
                        && held.matches_accepted_view(&accepted)
                    {
                        self.is_divergent(&key).await? == divergent
                    } else {
                        false
                    };
                    let mut upgraded = held.clone();
                    upgraded.retain_equal_evidence(&accepted, confirms);
                    if selects_base {
                        upgraded.select_equal_write(
                            accepted.write,
                            observed,
                            placement.upload_version,
                            self.state.meta.generation,
                        );
                    }
                    // A fresh proof may be the first evidence that a held delete was current.
                    if ends_mark && upgraded.content == RecordContent::Deleted && upgraded.follow.is_none() {
                        self.end_record_lifetime(key, &accepted.collection, upgraded.version, tx)?;
                    }
                    if upgraded != *held {
                        self.put_held(tx, &key, &upgraded).await?;
                    }
                    if held.kept_over_delete(&self.protocols) && !upgraded.kept_over_delete(&self.protocols) {
                        self.events.push(AppEvent::RecordChanged { key });
                    }
                    if let Some(h) = placement.historical && !confirms {
                        return Ok(outcome(Taken::Historical(h)));
                    }
                    self.observe_readable_record(&key, &upgraded, Some(held), accepted.observation, false, tx).await?;
                    return Ok(outcome(if matches!(
                        upgraded.content,
                        RecordContent::Unreadable(
                            Unopened::Refused | Unopened::Unconfirmed | Unopened::DoesNotOpen
                        )
                    ) {
                        Taken::Flagged
                    } else {
                        Taken::Equal
                    }));
                }
                if let Some(h) = placement.historical {
                    // Even an overtaken view can carry a matching proof for a followed item.
                    self.follow_write(&key, accepted.write, placement, tx).await?;
                    return Ok(outcome(Taken::Historical(h)));
                }
                if let Order::Older(write) = placement.content {
                    if selects_base && accepted.current_at.viewed() {
                        self.follow_write(&key, accepted.write, placement, tx).await?;
                    }
                    return Ok(outcome(Taken::Older(write)));
                }
            }
            let new_value = accepted.content.value();
            // What the write builds on, and whether the app holds it (Dispatch spec 8.2, 10.3).
            let expected_version = accepted.write.version.expected_version;
            // The write was verified before it got here, so its operation reads; its conditions
            // are the ones it signed (Dispatch wire 6.3).
            let conditions = SignedOp::peek(&accepted.op)
                .map(|op| op.body().conditions.clone())
                .unwrap_or_default();
            let lost = self.state.own_doc.body().recovery_from;
            let generation = accepted.write.version.version.generation;
            let mut current_conditions = conditions.iter()
                .filter(|c| matches!(c, Condition::RecordCurrent { key: k, .. } if *k == key));
            let named_current = current_conditions.next();
            let same_current = current_conditions.all(|c| Some(c) == named_current);
            let names_held_application = |h: &HeldRecord| {
                same_current && named_current.is_none_or(|c| matches!(c, Condition::RecordCurrent {
                    revision, deleted, .. } if h.matches_application(*revision, *deleted, generation, lost)))
            };
            let exact_predecessor = held.as_ref().is_some_and(|h| {
                let (installed, needed) = h.base(&key, &self.state);
                installed == expected_version && h.follow.is_none() && !h.gone
                    && (needed.is_none() || named_current.is_some())
                    && names_held_application(h)
            });
            let base = WriteBase {
                repair: None,
                expected_version,
                held: match &held {
                    // A create applies only where the service holds nothing: over a delete
                    // this app holds, it follows the service forgetting that delete (Dispatch wire
                    // 6.2), so it builds on the absence the delete left.
                    Some(held) if expected_version.is_none() => {
                        held.content == RecordContent::Deleted
                    }
                    Some(held) if held.applied.generation > held.version.generation => exact_predecessor,
                    Some(held) => held.version == expected_version && names_held_application(held),
                    None => expected_version.is_none(),
                },
                conditions,
                written_at_ms: accepted.time,
            };
            // A write by this app is its own, also when the feed or a view shows it before its
            // answer, or another device of the app made it: one app is one principal (Dispatch
            // spec 3.1). An owner can qualify its mark against this key on either
            // device. The ordinary regression report names only another app.
            let own = settling_own || accepted.writer == self.state.meta.app_id;
            // A delete the app holds no copy under: its record belongs to a history, so the
            // delete goes back on nothing and nothing waits for a repair (Dispatch spec 8.2).
            let moved = accepted.content == RecordContent::Deleted
                && self.protocols.has_history(&accepted.collection.name, &accepted.collection.policy);
            // Every write of another app the app would take is checked, the first of a
            // record included, against nothing seen yet (Dispatch spec 8.2).
            let (marked_value, regression, name_writer) = match qualified {
                Some(_) if !qualifiable => (None, Some("record evidence is not current and qualified".to_owned()), false),
                Some(Ok(mark)) if mark.len() > MAX_SEEN_MARK_BYTES => (None, Some("the qualified record mark exceeds the client limit".to_owned()), false),
                Some(Ok(mark)) => (Some(mark), None, false),
                Some(Err(reason)) => (None, Some(reason), !own),
                None => (None, (!own && !moved).then(|| self.protocols.record_regression(
                    &accepted.collection.name, prior_mark, new_value, WriteBase { repair, ..base.clone() },
                )).flatten(), true),
            };
            if !own && !moved && accepted.content == RecordContent::Deleted
                && let Some(owner) = self.protocols.of_collection(&accepted.collection.name) {
                let predecessor = held.as_ref().filter(|h| h.authenticated
                    && h.policy == accepted.collection.policy && h.content.value().is_some())
                    .map(|h| super::deletion::Predecessor {
                        source: KeptOp { op: h.op.clone(), cert: h.cert.clone(), proof: h.proof.clone() },
                        dated_at_expected: !h.doubtful && h.version == expected_version,
                        written_at_ms: h.written_at_ms,
                        exact: exact_predecessor,
                    });
                let hold = super::deletion::Observation {
                    key, owner: owner.name.clone(), collection: accepted.collection.name.clone(),
                    delete: DeleteBase { version: accepted.write.version.version, item_hash: accepted.write.applied.item_hash },
                    operation: accepted.op.clone(), cert: accepted.cert.signed().clone(),
                    authenticated: accepted.write.version.authenticated && !accepted.doubtful, proof: accepted.write.proof.clone(),
                    generation: accepted.write.applied.generation, seq: accepted.write.applied.seq,
                    page_time_ms,
                    seen: seen.clone(), held: base.held, written_at_ms: base.written_at_ms, time_proved: base.written_at_ms.is_some(), predecessor,
                };
                let already_observed = held.as_ref().is_some_and(|h|
                    h.content == RecordContent::Deleted && h.item_hash == hold.delete.item_hash);
                if !already_observed && !self.state.deletions.contains_key(&hold.id())
                    && !self.state.deletion_receipts.contains_key(&hold.id()) && !self.state.put_backs.contains_key(&hold.id()) {
                    self.take_put_back_observation(self.deletion_hold(hold), tx)?;
                }
            }
            if let Some(reason) = regression {
                let shown = Shown {
                    key,
                    version: accepted.write.version.version,
                    write: accepted.write.applied.item_hash,
                };
                accepted.write.named = name_writer;
                let writer = accepted.writer;
                let replaces_unconfirmed = held.as_ref().is_some_and(|h| {
                    h.content == RecordContent::Unreadable(Unopened::Unconfirmed)
                        && (h.follow.as_ref().is_none_or(|f| {
                            f.applied.item_hash == accepted.write.applied.item_hash
                        }) || (selects_base && placement.base == Order::Newer))
                });
                if held.is_none() || replaces_unconfirmed {
                    let refused = accepted.into_first_refusal(observed);
                    self.put_held(tx, &key, &refused).await?;
                } else {
                    self.follow_write(&key, accepted.write, placement, tx).await?;
                }
                if name_writer {
                    self.flag_write(shown, writer, reason, tx).await?;
                } else {
                    self.events.push(AppEvent::RecordChanged { key });
                }
                return Ok(outcome(Taken::Flagged));
            }
            // What the app saw of a record stays seen after its own delete (Dispatch spec 8.2):
            // the mark it holds stays, so a write that brings the record back without it is
            // checked against it. So does an own write this device can't read yet, such as
            // another device's at a data epoch whose key it hasn't fetched: the mark is set from
            // its value when the key comes and the record reopens (`reopen_unreadable`), which
            // takes it here again. Any other own write marks from the value it wrote.
            let keeps_mark = (own && (accepted.content == RecordContent::Deleted || accepted.content.waits_for_key()))
                || (lifetime_mark && new_value.is_none());
            let marked = if marked_value.is_some() {
                marked_value
            } else if keeps_mark {
                None
            } else {
                self.protocols.record_seen(
                    &accepted.collection.name,
                    if own {
                        None
                    } else {
                        seen.as_ref().map(|m| m.mark.as_slice())
                    },
                    new_value,
                )
            };
            match marked {
                // A mark over its bound isn't kept, and nothing of it is silent: another app's
                // write leaves the mark held, so what was seen before is still checked; an own
                // write's never leaves a mark that doesn't describe it. Either way the protocol
                // is told, in this change's commit, that the record can't be checked from here.
                Some(mark) if mark.len() > MAX_SEEN_MARK_BYTES => {
                    if own {
                        tx.delete(&seen_key(&key))?;
                    }
                    let to = self.owners_of_collection(&accepted.collection.name);
                    self.keep_duty_for(
                        tx,
                        to,
                        Duty::RecordUncheckable {
                            key,
                            writer: accepted.writer,
                            generation: accepted.write.version.version.generation,
                            version: accepted.write.version.version.version,
                            mark_bytes: u64::try_from(mark.len()).unwrap_or(u64::MAX),
                        },
                    )?;
                }
                Some(mark) => tx.put(&seen_key(&key), &SeenMark { mark })?,
                None if ends_mark => self.end_record_lifetime(key, &accepted.collection, accepted.write.version.version, tx)?,
                None if own && !keeps_mark => tx.delete(&seen_key(&key))?,
                None => {}
            }
            let live_in = accepted.content.live_in(
                &accepted.collection.policy,
                held.as_ref().and_then(|held| held.live_in),
                self.state.meta.generation,
            );
            let observation = accepted.observation;
            let mut record = accepted.into_held(observed, live_in);
            if let Some(previous) = held.as_ref().filter(|_| !selects_base) {
                // Reopening content does not select a new application. When the
                // followed write is now proved, it becomes the content itself.
                record.upload_version = previous.upload_version;
                record.observed = previous.observed;
                record.gone = previous.gone;
                if let Some(followed) = proved_followed {
                    record.applied = followed.applied;
                } else {
                    if reopened {
                        record.applied = previous.applied;
                    }
                    if previous.content != RecordContent::Unreadable(Unopened::Unconfirmed)
                        || previous
                            .follow
                            .as_ref()
                            .is_some_and(|f| f.applied.item_hash != record.item_hash)
                    {
                        record.follow = previous.follow.clone();
                    }
                }
            }
            if placement.historical.is_none() {
                self.observe_readable_record(&key, &record, held.as_ref(), observation, !reopened, tx).await?;
            }
            self.put_held(tx, &key, &record).await?;
            self.events.push(AppEvent::RecordChanged { key });
            Ok(outcome(if let Some(h) = placement.historical {
                Taken::Historical(h)
            } else if reopened {
                Taken::Reopened
            } else {
                Taken::New
            }))
        })
        .await;
        guard.finish(result)
    }

    async fn record_source_current(
        &self,
        key: &[u8; 32],
        collection: &str,
        source: ObservationSource,
        applied: ApplicationRef,
        observed: FeedPosition,
        tx: &Tx,
    ) -> Result<bool, AppError> {
        let at = match source {
            ObservationSource::View { at, .. } => at,
            ObservationSource::Applied => Some(position(applied.generation, applied.seq)),
            ObservationSource::Reopened => Some(observed),
        };
        let current = if let Some(at) = at.filter(|at| at.generation == self.state.meta.generation)
        {
            // A prior item in this transaction may have raised the minimum for this
            // collection or key since the service read began.
            let listing = self.read_in::<ListDue>(LIST_DUE, tx).await?;
            self.covers_uploads(
                at,
                [
                    self.record_upload_in(key, tx).await?,
                    self.upload_for_collection(collection, listing),
                ],
            )
        } else {
            false
        };
        Ok(current)
    }

    /// Commit what the collection owner learned with the accepted record. A protocol
    /// can derive its physical target through the context and carry its own qualified
    /// observations across a selected backup (Dispatch spec 8.2, 12.4). A record that needs
    /// no care now leaves the list of those that do ([`App::records_needing_care`]).
    async fn observe_readable_record(
        &self,
        key: &[u8; 32],
        record: &HeldRecord,
        previous: Option<&HeldRecord>,
        source: ObservationSource,
        newer: bool,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        if !record.authenticated || matches!(record.content, RecordContent::Unreadable(_)) {
            return Ok(());
        }
        let Some(owner) = self.protocols.of_collection(&record.collection) else {
            return Ok(());
        };
        let prior_divergence = match tx.pending_state(&super::uploaded::divergent_key(key)) {
            Some(held) => held,
            None => self.is_divergent(key).await?,
        };
        let current = self
            .record_source_current(
                key,
                &record.collection,
                source,
                record.applied,
                record.observed,
                tx,
            )
            .await?;
        let divergent = source.divergent(current, prior_divergence, newer);
        // A delete makes no call: it has no value to observe.
        if record.content.value().is_some() {
            let accepted = record.shared(key, divergent, &self.protocols);
            let before = previous.map(|held| held.shared(key, prior_divergence, &self.protocols));
            let input = super::RecordObservation {
                record: &accepted,
                previous: before.as_ref(),
                operation: &record.op,
                application: record.applied,
                current,
            };
            let context = super::ReceiveContext::new(
                &self.state,
                &self.protocols,
                &owner.name,
                self.env.store.store().as_ref(),
                &self.ns,
                false,
                &[],
                tx.pending_local(),
                tx.pending_writes(),
            );
            let local = owner
                .protocol
                .observe_record(&input, &context)
                .map_err(AppError::Protocol)?;
            let bytes = super::local_writes_bytes(&local);
            if bytes > super::MAX_STEP_LOCAL_BYTES {
                return Err(crate::error::StoreError::TooLarge {
                    size: u64::try_from(bytes).unwrap_or(u64::MAX),
                    cap: super::MAX_STEP_LOCAL_BYTES as u64,
                }
                .into());
            }
            tx.local(&super::protocols::qualify(&owner.name, local))?;
        }
        // The only place a record leaves the list of those needing care: here its protocol
        // was given the value as held. A write that proves or opens it elsewhere keeps the
        // record listed until it comes through here ([`App::records_needing_care`]).
        if !divergent
            && !record.needs_care(&self.protocols)
            && !record.waits_for_file(&self.protocols)
        {
            self.set_care(key, &record.collection, false, tx).await?;
        }
        Ok(())
    }

    /// The collection as held, registered, or named when building an own write.
    async fn collection_for_write(
        &self,
        put: &RecordPut,
        tx: &Tx,
    ) -> Result<Option<Collection>, AppError> {
        if let Some(held) = self.held_in(&put.key, tx).await? {
            return Ok(Some(Collection::new(&held.collection, held.policy)));
        }
        if let Some(collection) = self.collection_of(put) {
            return Ok(Some(collection));
        }
        Ok(self
            .reader()
            .get::<String>(&pending_name_key(&put.key))
            .await?
            .map(|name| Collection::new(&name, put.policy.clone())))
    }

    /// Whether an answer at `at` that leaves out the record `held` says anything of it: it isn't
    /// older than what the app knows of the record, and the certificate has the record's read
    /// scope. The service leaves out what the app may not read (Dispatch wire 7.4.9).
    fn covers_record_base(&self, held: &HeldRecord, at: FeedPosition) -> bool {
        let (_, selected, _) = held.base_write();
        at.generation == self.state.meta.generation
            && self.state.cert.holds_scope(&held.policy.read_scope)
            && self.covers(at, held.observed)
            && self.covers(at, position(held.applied.generation, held.applied.seq))
            && self.covers(at, position(selected.generation, selected.seq))
    }

    /// Apply a signed absence according to what the request could return. A listing
    /// covers live records. Only a key answer also covers a retained deletion
    /// (Dispatch spec 10.3.1 "Absence", Dispatch wire 7.4.9).
    ///
    /// # Errors
    ///
    /// The alarm; a store failure.
    pub(super) async fn note_absent(
        &mut self,
        key: &[u8; 32],
        current: CurrentAt,
        from: MissingFrom<'_>,
        tx: &mut Tx,
    ) -> Result<bool, AppError> {
        let v = match current {
            // A signed key absence or omission from a listing covers its position.
            CurrentAt::Answer(v) | CurrentAt::Listing(v) => v,
            // A key view at the known tip shows a present record. Neither an individual
            // write, local reopening nor a view before a known upload establishes absence.
            CurrentAt::KeyAtKnownTip(..)
            | CurrentAt::Itself
            | CurrentAt::Local
            | CurrentAt::BeforeUpload(_) => return Ok(false),
        };
        let at = position(v.generation, v.version);
        if self
            .record_upload(key)
            .await?
            .is_some_and(|upload| !self.covers_upload(at, upload))
        {
            return Ok(false);
        }
        let held: Option<HeldRecord> = self.read_in(&record_key_of(key), tx).await?;
        if let MissingFrom::LiveListing(collection) = from
            && !held
                .as_ref()
                .is_some_and(|held| held.collection == collection && held.live())
        {
            return Err(store_corrupt());
        }
        let held = self.check_held(key, held, None)?;
        if let Some(held) = &held
            && self
                .listing_upload(&held.collection)
                .await?
                .is_some_and(|upload| !self.covers_upload(at, upload))
        {
            return Ok(false);
        }
        // A protected delete must still exist throughout its protected interval,
        // including before a later observation of the same key (Dispatch spec 10.3).
        let can_report_absence = v.generation == self.state.meta.generation
            && (matches!(from, MissingFrom::LiveListing(_))
                || self.put_back_absence_is_current(key, at).await?);
        let current =
            can_report_absence && held.as_ref().is_none_or(|h| self.covers_record_base(h, at));
        let may_have_unconfirmed = held.as_ref().is_some_and(HeldRecord::may_have_unconfirmed);
        if let Some(mut held) = held.filter(|_| current) {
            self.check_absent(&held, at.generation).await?;
            // Of a copy kept already this says nothing new: a listing leaves a deleted record
            // out whether the service still has the delete or not, and the app may know the
            // version that its next write goes over.
            let moved = held.holds_copy()
                && self.protocols.has_history(&held.collection, &held.policy)
                && !held.kept_over_delete(&self.protocols);
            if (from == MissingFrom::Key || moved) && (!held.gone || held.observed != at) {
                if moved {
                    self.events.push(AppEvent::RecordChanged { key: *key });
                }
                held.reconcile_base(at, None);
                self.put_held(tx, key, &held).await?;
            }
        }
        if from == MissingFrom::Key {
            if current && may_have_unconfirmed {
                let unconf = unconfirmed_key(key);
                if self
                    .read_in::<UnconfirmedWrite>(&unconf, tx)
                    .await?
                    .is_some()
                {
                    tx.delete(&unconf)?;
                }
            }
            self.retire_absent_receipts(*key, at, tx)?;
        }
        Ok(current)
    }

    async fn check_absent(&mut self, held: &HeldRecord, generation: u64) -> Result<(), AppError> {
        // The Dispatch shows only records whose read scope the caller's certificate covers:
        // one the app no longer reads, after a renewal that dropped its scope, is left out
        // of a listing as any record it can't read is (Dispatch wire 7.4.9).
        if held.content != RecordContent::Deleted
            && self.state.cert.holds_scope(&held.policy.read_scope)
            && absence_is_rollback(
                &held.policy,
                held.live_in.filter(|seen| *seen <= generation),
                generation,
                self.state
                    .own_doc
                    .body()
                    .recovery_from
                    .filter(|lost| *lost < generation),
            )
        {
            let reason = "Dispatch spec 10.3.1: a permanent record seen live reads absent".into();
            return Err(Box::pin(self.raise(Alarm::Rollback { reason })).await);
        }
        Ok(())
    }

    /// [`App::note_absent`] for each record of `collection` the app holds whose key a
    /// listing page covered, after `after` and through `last` (to the end for `None`), and
    /// that the page didn't list.
    ///
    /// Check the collection's records the index (`recc/`) says the app holds a copy of. Deleted
    /// keys are absent from these pages (Dispatch wire 7.4.9), and nothing comes of a record
    /// that is neither permanent nor of a history: its delete comes in the feed, or, where that
    /// may never bring it, the record is marked for reading again by its key
    /// ([`App::mark_unlisted`]).
    async fn note_unlisted(
        &mut self,
        collection: &str,
        (after, last): (Option<&[u8; 32]>, Option<&[u8; 32]>),
        listed: &[[u8; 32]],
        at: CurrentAt,
        upload_at: FeedPosition,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let (after, last) = (after.map(|k| b64(k)), last.map(|k| b64(k)));
        let index = collection_prefix(&self.collection_id(collection));
        let rows = self
            .reader()
            .scan_after::<HeldRow>(&index, after.as_deref(), last.as_deref())
            .await?;
        let generation = self.state.meta.generation;
        let chain = self.state.chain.as_ref();
        let unlinked = position(generation, chain.map_or(0, |chain| chain.unlinked_through));
        for (rest, row) in rows {
            if !row.live {
                continue;
            }
            let key = unb64_array::<32>(&rest).map_err(|_| store_corrupt())?;
            if listed.contains(&key) {
                continue;
            }
            // In the page's own transaction: a copy kept here is counted among the records
            // that need care, on the count the one before it left.
            if tx.size().saturating_add(LISTED_RECORD_ROOM_BYTES) > crate::store::MAX_BATCH_BYTES {
                let full = std::mem::replace(tx, self.tx()?);
                self.commit(full).await?;
            }
            if unlinked.seq != 0 && self.may_miss_delete(&key, unlinked).await? {
                self.mark_unlisted(&key, unlinked, tx).await?;
            } else if self
                .record_upload(&key)
                .await?
                .is_none_or(|upload| self.covers_upload(upload_at, upload))
            {
                let from = MissingFrom::LiveListing(collection);
                Box::pin(self.note_absent(&key, at, from, tx)).await?;
            }
        }
        Ok(())
    }

    /// Whether the app has to read the record at `key`, which a listing left out, to learn of
    /// its delete: it holds the record live from before `unlinked`, the checkpoint of a gap in
    /// the chain, and the feed may never bring that delete (Dispatch spec 8.3).
    ///
    /// Not a permanent record the app saw live, whose absence is a rollback, nor one that belongs
    /// to a history. That one keeps its copy ([`App::note_absent`]), and its delete would add
    /// nothing: a write the app never saw may lie between the copy and the delete, but the
    /// delete doesn't show that write. The feed leaves out a write that another one replaced
    /// without a gap too. So the copy is never taken for the record's last value: what the
    /// history file has is (Dispatch spec 8.2, 10.4).
    async fn may_miss_delete(
        &self,
        key: &[u8; 32],
        unlinked: FeedPosition,
    ) -> Result<bool, AppError> {
        Ok(self.held_record(key).await?.is_some_and(|held| {
            held.live()
                && !held.gone
                && held.live_in.is_none()
                && !self.protocols.has_history(&held.collection, &held.policy)
                && self.state.cert.holds_scope(&held.policy.read_scope)
                && self.covers(unlinked, held.observed)
        }))
    }

    /// Flush earlier records only when adding the next listing writes would exceed a batch.
    async fn append_listing_writes(&mut self, tx: &mut Tx, writes: Tx) -> Result<(), AppError> {
        if tx.size().saturating_add(writes.size()) > crate::store::MAX_BATCH_BYTES {
            let full = std::mem::replace(tx, self.tx()?);
            self.commit(full).await?;
        }
        tx.append(writes)
    }

    /// A pending observation may finish after the app settled an own write or read
    /// the deletion as gone. Keep the owner's evidence while retiring the acknowledgement.
    pub(super) async fn retire_completed_deletion(
        &mut self,
        key: [u8; 32],
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        if let Some(held) = self.held_record(&key).await? {
            if held.gone {
                self.retire_deletion_receipts(key, None, tx)?;
            } else if held.authenticated {
                self.retire_deletion_receipts(key, Some((held.item_hash, held.version)), tx)?;
            }
        }
        Ok(())
    }

    /// An own `record.put` the Dispatch answered: taken at the version its proof gives.
    pub(crate) async fn cache_own_write(
        &mut self,
        op: &SignedOp,
        proof: &TransitionProof,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let OpKind::RecordPut(put) = &op.body().kind else {
            return Ok(());
        };
        let Some(collection) = self.collection_for_write(put, tx).await? else {
            return Ok(());
        };
        tx.delete(&pending_name_key(&put.key))?;
        let signed = proof.signed().clone();
        let own_cert = self.state.cert.signed().clone();
        let evidence = Evidence {
            op: op.signed(),
            cert: Some(&own_cert),
            proof: Some(&signed),
            stub: None,
            view_version: None,
            view_revision: None,
            current_at: CurrentAt::Itself,
            observation: ObservationSource::Applied,
        };
        let key = put.key;
        let (accepted, may_have_unconfirmed) =
            Box::pin(self.accept_write(&evidence, Some(ExpectedRecord::at(&key, &collection)), tx))
                .await?;
        let observed = match accepted {
            Ok(accepted) => {
                // The app's own write at this service clears the record's divergent
                // uploads there (Dispatch wire 7.4.14).
                let outcome =
                    Box::pin(self.take_write(accepted, WriteSource::OwnProof, tx)).await?;
                if outcome.taken == Taken::New {
                    self.note_divergent(&key, false, tx).await?;
                    if may_have_unconfirmed {
                        let unconf = unconfirmed_key(&key);
                        if self
                            .read_in::<UnconfirmedWrite>(&unconf, tx)
                            .await?
                            .is_some()
                        {
                            tx.delete(&unconf)?;
                        }
                    }
                }
                WriteRead::Taken
            }
            Err(Refused::Misbehaviour(reason)) => {
                return Err(self.raise(Alarm::Rollback { reason }).await);
            }
            Err(Refused::Invalid {
                check: FailedCheck::Grant,
                checked,
                ..
            }) => {
                self.retire_refused_grant(&key, checked.as_ref(), tx)
                    .await?;
                WriteRead::Refused
            }
            Err(
                Refused::Invalid {
                    check: FailedCheck::Shape | FailedCheck::Opening,
                    ..
                }
                | Refused::Ignored
                | Refused::Unnamed(_)
                | Refused::KeptCopy(_)
                | Refused::Unheld(_)
                | Refused::Unconfirmed { .. },
            ) => WriteRead::Refused,
        };
        self.observe_collection_write(put, proof.envelope(), observed, tx)
            .await?;
        Ok(())
    }

    // ---------------------------------------------------------------------------------
    // Writes

    /// Build a `record.put` for [`OpBatch::entry`] at `target` with `conditions`. It names
    /// the installed version the app last observed, including a delete, and the exact
    /// application for a recovery upload. For an unknown key or a forgotten delete, it
    /// creates the record with `{0, 0}`. Every write carries the record blind. The app seals `value` under the
    /// read scope's key at the current data epoch (Dispatch spec 3.5, 10.3, 13.4).
    /// `None` writes a delete.
    ///
    /// An explicit write builds on the version held whatever its value: it overwrites a
    /// value held unopened only for now, its key not held yet
    /// (`RecordContent::Unreadable(Unopened::KeyNotHeld)`), without reading it. The caller
    /// sees that in the held record's `content` ([`App::shared_record`]) and decides;
    /// [`App::update_record`], which builds on the value, refuses it instead.
    ///
    /// # Errors
    ///
    /// [`Refusal::Stopped`] or [`Refusal::Left`] for a stopped or departed app;
    /// [`Refusal::Usage`] when the certificate lacks authority for this record operation, for a value
    /// that isn't strict JSON (Dispatch wire 6.2), before anything is fetched, marked, signed
    /// or sent, or, for a write that isn't a delete, when the protocol's mark of the value
    /// ([`super::Protocol::record_seen`]) is over [`super::MAX_SEEN_MARK_BYTES`]: a delete
    /// makes no mark, and is never refused for one; [`Refusal::NotNow`] while the app lacks
    /// the read scope's key at the current data epoch (it fetches its key bundle first); a
    /// store failure.
    pub async fn record_op(
        &mut self,
        target: &RecordTarget,
        value: Option<&[u8]>,
        conditions: Vec<Condition>,
    ) -> Result<(Vec<Condition>, OpKind), AppError> {
        self.reload_if_needed().await?;
        let key = self.record_key(target)?;
        let member = &target.collection;
        let blind = self.state.naming.record_blind(
            &member.id(&self.identity(), &self.state.naming),
            &target.natural_key,
        );
        self.record_entry(&key, member, Some(blind), value, conditions, false)
            .await
    }

    /// Build an update or delete from a held record's signed address (Dispatch wire 6.2).
    /// A listing can supply the record even when its natural key is unknown.
    ///
    /// # Errors
    ///
    /// As [`App::record_op`], or [`Refusal::Usage`] if the app holds no such record.
    pub async fn held_record_op(
        &mut self,
        key: &[u8; 32],
        value: Option<&[u8]>,
        conditions: Vec<Condition>,
    ) -> Result<(Vec<Condition>, OpKind), AppError> {
        self.reload_if_needed().await?;
        let member = self.collection_held(key).await?;
        self.record_entry(key, &member, None, value, conditions, false)
            .await
    }

    /// The delete of a held record whose value is in a history file, for a batch of
    /// [`OpBatch::moving_records`].
    pub(super) async fn moved_record_op(
        &mut self,
        key: &[u8; 32],
        conditions: Vec<Condition>,
    ) -> Result<(Vec<Condition>, OpKind), AppError> {
        self.reload_if_needed().await?;
        let member = self.collection_held(key).await?;
        self.record_entry(key, &member, None, None, conditions, true)
            .await
    }

    async fn collection_held(&self, key: &[u8; 32]) -> Result<Collection, AppError> {
        let collection = self.held_collection(key).await?;
        Ok(collection
            .ok_or_else(|| Refusal::Usage("the app holds no record at this key".into()))?)
    }

    /// `moved` for the delete of a record whose value is in a history file.
    async fn record_entry(
        &mut self,
        key: &[u8; 32],
        collection: &Collection,
        natural_blind: Option<[u8; 32]>,
        value: Option<&[u8]>,
        conditions: Vec<Condition>,
        moved: bool,
    ) -> Result<(Vec<Condition>, OpKind), AppError> {
        self.refuse_when_stopped()?;
        self.may_write_own()?;
        if value.is_none() && !moved {
            self.protocols.check_delete(collection)?;
        }
        refuse_non_json(value)?;
        let epoch = self.state.own_doc.data_epoch();
        if self
            .state
            .scope_keys
            .get(epoch, &collection.policy.read_scope)
            .is_none()
        {
            self.ensure_scope_keys().await?;
        }
        if let Some(value) = value {
            let seen = self.record_seen(key).await?;
            refuse_unmarkable(
                &self.protocols,
                &self.state,
                *key,
                collection,
                value,
                seen.as_deref(),
            )?;
        }
        let held = self.held_record(key).await?;
        let blind = write_blind(held.as_ref(), natural_blind)?;
        let (put, named) = record_put(&self.state, collection, blind, value, held.as_ref())?;
        Ok((with_named(conditions, named), OpKind::RecordPut(put)))
    }

    /// Write `value` at `target` with `conditions` against the installed version the app
    /// last observed (Dispatch spec 10.3). On `409 conflict` the app reads the record before
    /// returning the error, so the caller can rebuild its write on what the Dispatch holds. On
    /// `409 stale_epoch` it takes the newer `identity.json` and its key bundle and writes
    /// once more. Like [`App::record_op`], it overwrites a value held unopened only for now
    /// (`Unopened::KeyNotHeld`): the caller reads the held record's `content` first and
    /// decides.
    ///
    /// # Errors
    ///
    /// As [`App::record_op`] and [`App::submit_batch`]. [`Refusal::Usage`] for a collection
    /// or policy the protocol does not register.
    pub async fn put_record(
        &mut self,
        target: &RecordTarget,
        value: &[u8],
        conditions: Vec<Condition>,
    ) -> Result<SharedRecord, AppError> {
        Box::pin(async move {
            self.write_record(target, Some(value), conditions, false)
                .await
        })
        .await
    }

    /// Delete the record at `target`: a write whose sealed value is empty (Dispatch spec
    /// 10.3). Like [`App::put_record`], it deletes a value held unopened only for now
    /// (`Unopened::KeyNotHeld`): the caller reads the held record's `content` first and
    /// decides.
    ///
    /// # Errors
    ///
    /// As [`App::put_record`].
    pub async fn delete_record(
        &mut self,
        target: &RecordTarget,
        conditions: Vec<Condition>,
    ) -> Result<SharedRecord, AppError> {
        Box::pin(async move { self.write_record(target, None, conditions, false).await }).await
    }

    /// `again` for a further try within one [`App::update_record`] ([`App::submit_checked`]).
    async fn write_record(
        &mut self,
        target: &RecordTarget,
        value: Option<&[u8]>,
        conditions: Vec<Condition>,
        again: bool,
    ) -> Result<SharedRecord, AppError> {
        let fresh = self.time_fresh_at.take();
        self.ready_local().await?;
        if again {
            self.time_fresh_at = fresh;
        }
        let key = self.record_key(target)?;
        if !self.collection_of_name(&target.collection) {
            return Err(Refusal::Usage(
                "the protocol does not register this collection and policy".into(),
            )
            .into());
        }
        let entry = self.record_op(target, value, conditions).await?;
        // `409 stale_epoch` is followed inside `submit_batch`: the write is sealed again at
        // the new data epoch and sent once more.
        match self
            .submit_checked(OpBatch::new().entry(entry), again)
            .await
        {
            Ok(_) => self
                .shared_record_for(&key, Some(&target.natural_key))
                .await?
                .ok_or_else(|| AppError::InvalidData("the record written isn't held".into())),
            Err(error) if error.code() == Some(ErrorCode::Conflict) => {
                self.fetch_record(&key, &target.collection, Some(&target.natural_key))
                    .await?;
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    /// Build a record's next value from what the app holds and write it, building it again
    /// on what the Dispatch holds after each `409 conflict` (Dispatch spec 10.3): `change` gets
    /// the current value (`None` for none, deleted, or one that won't open) and returns the
    /// new one, or `None` when nothing changes. Returns the record written, or `None` when
    /// `change` changed nothing.
    ///
    /// A value the app holds unopened for want of its key (`KeyNotHeld`) isn't handed over
    /// as `None`, which would have `change` overwrite what it can't see: the write waits
    /// for the key (Dispatch spec 3.5, 8.2).
    ///
    /// The call never writes over a delete `change` wasn't asked on: when a try finds the
    /// record built on another delete than the one the call started from, or a delete where
    /// it started from a value or from nothing, it returns the `409 conflict` it last met
    /// instead of calling `change` with `None`, and the caller decides again from what the
    /// app now holds (Dispatch spec 10.3). So it does when a try finds that the app now keeps
    /// its copy over a delete ([`SharedRecord::deleted`]); called on such a copy, it hands
    /// `change` the copy and writes the record again over the delete. Where the app only knows
    /// that the record is gone, as from a listing, and the Dispatch still has a delete, the call
    /// returns the `409 conflict` that shows it: that delete may be of a later write the app
    /// never saw.
    ///
    /// The app makes at most four update tries. Each further try must begin within
    /// [`super::AppConfig::call_budget_ms`] (20 s by default). Across these tries the
    /// app can read the service time once and resubmit the kept batches that go before one write
    /// ([`super::KEPT_RESENDS_PER_WRITE`]). Each try can submit its own batch and read the held
    /// record after a conflict. Record writes and reads use the bulk timeout because they can
    /// return a full record view.
    /// Each HTTP send has its own deadline. A timestamp correction or the recovery
    /// cases described by [`App::submit_batch`] can add sends.
    ///
    /// # Errors
    ///
    /// As [`App::put_record`]; [`Refusal::NotNow`] while the held value waits for its key;
    /// `409 conflict` when the record kept changing, or when the budget ran out first.
    pub async fn update_record(
        &mut self,
        target: &RecordTarget,
        conditions: Vec<Condition>,
        mut change: impl FnMut(Option<&[u8]>) -> Option<Vec<u8>> + Send,
    ) -> Result<Option<SharedRecord>, AppError> {
        Box::pin(async move {
            self.reload_if_needed().await?;
            let key = self.record_key(target)?;
            let budget = self.begin_budget();
            let mut last = None;
            // The delete the record's next write built on at the first try, if any, and whether
            // the app kept its copy over a delete then.
            let mut base = None;
            for attempt in 0..UPDATE_TRIES {
                // A further try only within the call's time budget: past it the call returns
                // the conflict it last met.
                if attempt > 0 && self.spent(&budget) {
                    break;
                }
                let held = self.held_for(&key, Some(&target.natural_key)).await?;
                let now = held.as_ref().and_then(HeldRecord::delete_base);
                let kept = held
                    .as_ref()
                    .is_some_and(|h| h.kept_over_delete(&self.protocols));
                let from = *base.get_or_insert((now, kept));
                if (now.is_some() && from.0 != now) || (kept && !from.1) {
                    return Err(last.unwrap_or_else(|| {
                        AppError::Dispatch(ClientError::Usage(
                            "the record was deleted since the call began".into(),
                        ))
                    }));
                }
                if held
                    .as_ref()
                    .is_some_and(|h| h.waits_for_key(&self.protocols))
                {
                    return Err(Refusal::NotNow(
                        "Dispatch spec 3.5: the record's value is sealed under a key the app \
                         doesn't hold yet"
                            .into(),
                    )
                    .into());
                }
                let value = held.as_ref().and_then(|r| r.content.value());
                let Some(next) = change(value) else {
                    return Ok(None);
                };
                match self
                    .write_record(target, Some(&next), conditions.clone(), attempt > 0)
                    .await
                {
                    Ok(record) => return Ok(Some(record)),
                    Err(error) if error.code() == Some(ErrorCode::Conflict) => last = Some(error),
                    Err(error) => return Err(error),
                }
            }
            Err(last.unwrap_or_else(|| {
                AppError::Dispatch(ClientError::Usage("the record kept changing".into()))
            }))
        })
        .await
    }

    /// A chain item of the shared state in the feed: a record write, a claim entry, a list
    /// change, or another own app's record, whose certificate is kept for its writes.
    /// Returns whether the item waits: a record write whose protocol isn't told through
    /// everything before it ([`WriteRead::Waits`]), which the read holds.
    pub(crate) async fn feed_shared_item(
        &mut self,
        op: &SignedOp,
        proof: Option<&SignedDoc>,
        envelope: &ChainEnvelope,
        page_time_ms: u64,
        tx: &mut Tx,
    ) -> Result<bool, AppError> {
        match &op.body().kind {
            OpKind::RecordPut(_) => Ok(self
                .feed_record_write(op, proof, envelope, page_time_ms, tx)
                .await?
                == WriteRead::Waits),
            OpKind::Claim(_) => self
                .feed_claim_entry(op, proof, envelope, tx)
                .await
                .map(|()| false),
            OpKind::AppPut { record } => {
                self.feed_app_record(record, tx)?;
                let held = record == &self.state.record;
                // The verified feed can establish delivery lost before a backup.
                // A matching Homeserver copy alone does not establish acceptance.
                if held && self.record_is_newer_than_accepted()? {
                    let accepted = self.note_accepted(record.clone(), tx)?;
                    accepted.apply(&mut self.state);
                    self.published_check = None;
                }
                // The read after a load took it out of order: its member changes are told
                // here, at its feed item, whether the app holds it or signed a record over it
                // since.
                if Box::pin(self.tell_owed_member_changes_at(record, tx)).await? {
                    return Ok(true);
                }
                if held {
                    Ok(false)
                } else {
                    Box::pin(self.take_own_later(record, tx)).await
                }
            }
            _ => Ok(false),
        }
    }

    /// The protocol a write is judged for ([`App::judge_write`]): the collection's asked
    /// for, else the record's as the app holds it or names it pending, else that of the
    /// protocol's collection the write names; `None` when none of them is a registered
    /// protocol's.
    async fn write_protocol(
        &self,
        evidence: &Evidence<'_>,
        expect: Option<ExpectedRecord<'_>>,
        shown_key: &[u8; 32],
        tx: &Tx,
    ) -> Result<Option<String>, AppError> {
        if let Some(ExpectedRecord { collection, .. }) = expect {
            return Ok(self
                .protocols
                .of_collection(&collection.name)
                .map(|registered| registered.name.clone()));
        }
        if let Some(name) = self.record_protocol_in(shown_key, tx).await? {
            return Ok(Some(name));
        }
        let named = SignedOp::peek(evidence.op)
            .ok()
            .and_then(|op| match &op.body().kind {
                OpKind::RecordPut(put) => self.collection_of(put),
                _ => None,
            });
        Ok(named.and_then(|collection| {
            self.protocols
                .of_collection(&collection.name)
                .map(|registered| registered.name.clone())
        }))
    }

    /// [`App::record_protocol`], `tx`'s writes included: a record taken in `tx` is placed by
    /// the collection it is taken in.
    pub(crate) async fn record_protocol_in(
        &self,
        key: &[u8; 32],
        tx: &Tx,
    ) -> Result<Option<String>, AppError> {
        let collection = self.held_in(key, tx).await?.map(|held| held.collection);
        let collection = match collection {
            Some(name) => Some(name),
            None => match tx.pending_get::<String>(&pending_name_key(key))? {
                Some(name) => name,
                None => self.reader().get::<String>(&pending_name_key(key)).await?,
            },
        };
        Ok(collection.and_then(|name| {
            self.protocols
                .of_collection(&name)
                .map(|registered| registered.name.clone())
        }))
    }

    /// The protocol whose collection holds the record at `key`, as far as the app knows: the
    /// collection of the record it holds, or the one it noted for a record it creates;
    /// `None` when it knows neither, or no registered protocol owns the collection.
    pub(crate) async fn record_protocol(&self, key: &[u8; 32]) -> Result<Option<String>, AppError> {
        let collection = match self.held_record(key).await? {
            Some(held) => Some(held.collection),
            None => self.reader().get::<String>(&pending_name_key(key)).await?,
        };
        Ok(collection.and_then(|name| {
            self.protocols
                .of_collection(&name)
                .map(|registered| registered.name.clone())
        }))
    }
    /// Re-read keys whose first refusal stayed unnamed while the Homeserver was silent,
    /// once the feed reached its end and `identity.json` is newer or confirmed on this turn.
    pub(super) async fn reread_unconfirmed(
        &mut self,
        budget: &super::CallBudget,
    ) -> Result<(bool, bool), AppError> {
        let rows = self
            .reader()
            .scan::<UnconfirmedWrite>(UNCONFIRMED_PREFIX)
            .await?;
        if rows.is_empty() {
            return Ok((false, false));
        }
        let start_version = self.state.own_doc.version();
        let version = start_version;
        let paced = self.own_doc_paced();
        let already_confirmed = paced && self.last_try_confirmed();
        // Waiting on a quiet feed can spend the whole time of every read, so this look doesn't
        // depend on it.
        let can_refresh = !already_confirmed && !paced && !budget.gives_way();
        let can_confirm = already_confirmed || can_refresh;
        let (newer, same): (Vec<_>, Vec<_>) = rows
            .into_iter()
            .partition(|(_, mark)| version > mark.at_version);
        if newer.is_empty() && !can_confirm {
            return Ok((false, false));
        }
        let limit = super::uploaded::RECORD_REREADS_PER_READ;
        let (mut stale, mut ready) = (Vec::new(), Vec::new());
        let newer_count = newer.len();
        let candidates = newer
            .into_iter()
            .chain(if can_confirm { same } else { Vec::new() });
        let mut scan_stopped = false;
        let mut newer_left = false;
        for (seen, (rest, mark)) in candidates.enumerate() {
            if !ready.is_empty() && self.spent(budget) {
                scan_stopped = true;
                newer_left = seen < newer_count;
                break;
            }
            let key = unb64_array::<32>(&rest).map_err(|_| store_corrupt())?;
            let Some(h) = self.held_record(&key).await?.filter(|h| {
                !h.gone
                    && h.follow
                        .as_ref()
                        .is_some_and(|f| !f.named && f.applied.item_hash == mark.item_hash)
                    && self.state.cert.holds_scope(&h.policy.read_scope)
            }) else {
                stale.push(key);
                continue;
            };
            let Some(proto) = self.protocols.of_collection(&h.collection) else {
                stale.push(key);
                continue;
            };
            if self.may_tell_of(Some(&proto.name)) {
                ready.push((key, Collection::new(&h.collection, h.policy), mark));
                if ready.len() > limit {
                    break;
                }
            }
        }
        let mut deleted_any = false;
        if !stale.is_empty() {
            let mut tx = self.tx()?;
            for key in stale {
                tx.delete(&unconfirmed_key(&key))?;
            }
            self.commit(tx).await?;
            deleted_any = true;
        }
        if ready.is_empty() {
            return Ok((false, false));
        }
        let needs_look = !already_confirmed
            && ready
                .iter()
                .take(limit)
                .any(|(_, _, mark)| version <= mark.at_version);
        let refreshed = if needs_look && can_refresh {
            match Box::pin(self.refresh_identity()).await {
                Ok(res) => Some(res),
                Err(error) if self.must_propagate_refresh_error(&error) => return Err(error),
                Err(_) => None,
            }
        } else {
            None
        };
        if self.not_current_here().is_some() || self.state.alarm.is_some() {
            return Ok((false, true));
        }
        let confirmed = already_confirmed
            || matches!(
                refreshed,
                Some(
                    IdentityRefresh::Current { .. }
                        | IdentityRefresh::Newer { .. }
                        | IdentityRefresh::ClockMovedBack { .. }
                )
            );
        let version = self.state.own_doc.version();
        let ready_len = ready.len();
        let mut due: Vec<_> = ready
            .into_iter()
            .filter(|(_, _, mark)| confirmed || version > mark.at_version)
            .collect();
        if due.is_empty() {
            return Ok((false, false));
        }
        let deferred_same = !needs_look
            && !confirmed
            && can_confirm
            && (ready_len > due.len() || (scan_stopped && !newer_left));
        let mut left = (scan_stopped && (confirmed || newer_left)) || due.len() > limit;
        due.truncate(limit);
        let mut aborted = false;
        let mut fetched = 0usize;
        for (index, (key, collection, mark)) in due.iter().enumerate() {
            if index > 0 && self.spent(budget) {
                left = true;
                break;
            }
            fetched += 1;
            let paced_now = self.own_doc_paced();
            let turn_confirmed = confirmed || (paced_now && self.last_try_confirmed());
            let expected = Some(UnconfirmedIdentity {
                item_hash: mark.item_hash,
                confirmed: (turn_confirmed || paced_now).then_some(turn_confirmed),
            });
            match Box::pin(self.fetch_record_with(key, collection, None, expected)).await {
                Ok((Fetched::Read(_) | Fetched::Absent(_), _)) => {}
                Ok((Fetched::NotHosted(_), _)) => {
                    aborted = true;
                    left = false;
                    break;
                }
                Err(error) if error.code() == Some(ErrorCode::PermissionMissing) => {
                    let mut tx = self.tx()?;
                    tx.delete(&unconfirmed_key(key))?;
                    self.commit(tx).await?;
                    deleted_any = true;
                }
                Err(error) if error.refused_or_failed() => {
                    aborted = true;
                    left = false;
                    break;
                }
                Err(error) => return Err(error),
            }
            if self.not_current_here().is_some() || self.state.alarm.is_some() {
                return Ok((false, true));
            }
        }
        if !aborted && deferred_same && (!self.own_doc_paced() || self.last_try_confirmed()) {
            left = true;
        }
        if left {
            let newly_confirmed =
                !already_confirmed && self.own_doc_paced() && self.last_try_confirmed();
            let mut progressed =
                deleted_any || newly_confirmed || self.state.own_doc.version() > start_version;
            if !progressed {
                for (key, _, mark) in &due[..fetched] {
                    let current = self
                        .reader()
                        .get::<UnconfirmedWrite>(&unconfirmed_key(key))
                        .await?;
                    if current != Some(*mark) {
                        progressed = true;
                        break;
                    }
                }
            }
            if !progressed {
                left = false;
            }
        }
        Ok((left, false))
    }
}

/// Refuse a write by protocol `name` at a target that is another registered protocol's:
/// in a collection that protocol gives, or sealed under a scope whose root it owns. A
/// receive step and a protocol's batch write only that protocol's own records, so no step
/// of one protocol changes what another is told (Dispatch spec 3.3, 8.3).
pub(crate) fn refuse_foreign_collection(
    protocols: &super::ProtocolSet,
    name: &str,
    collection: &Collection,
) -> Result<(), AppError> {
    match protocols.foreign_owner(name, Some(&collection.name), &collection.policy.read_scope) {
        Some(owner) => Err(Refusal::Usage(format!(
            "Dispatch spec 3.3: `{}` is a record of protocol `{owner}`, not of `{name}`",
            collection.name
        ))
        .into()),
        None => Ok(()),
    }
}

/// Refuse a record value that isn't strict JSON, an empty one included; `None`, a delete,
/// passes. A record's value is strict JSON, and only the empty plaintext, a delete, isn't
/// (Dispatch wire 6.2 "Accepting a write", 1.1). The Dispatch can't tell: the value is sealed
/// to the read scope's key, so it takes and chains any value, and a reader, the writer
/// included, finds one that isn't JSON doesn't open. So it is refused before it is signed
/// or sent.
pub(crate) fn refuse_non_json(value: Option<&[u8]>) -> Result<(), AppError> {
    if let Some(json) = value
        && pubky_dispatch_core::json::check_json(json).is_err()
    {
        return Err(Refusal::Usage(
            "Dispatch wire 6.2: a record's value is strict JSON (an empty one is a delete)".into(),
        )
        .into());
    }
    Ok(())
}

/// Check a local value against its collection's target and mark before signing it.
/// The protocol must be able to retain the resulting mark within the client limit.
pub(crate) fn refuse_unmarkable(
    protocol: &super::ProtocolSet,
    state: &super::AppState,
    key: [u8; 32],
    collection: &Collection,
    value: &[u8],
    seen: Option<&[u8]>,
) -> Result<(), AppError> {
    // A write of the app's own begins its mark anew ([`super::Protocol::record_seen`]).
    record_mark(protocol, state, key, collection, value, (seen, None)).map(|_| ())
}

/// The protocol's mark of the record at `key` once the app has seen `value` there, `None` where
/// it keeps none. It goes on from the marks given: the first for a collection that qualifies its
/// marks, the second for any other.
///
/// # Errors
///
/// [`Refusal::Usage`] for a value the protocol refuses at this key or after that mark, and for a
/// mark over the client limit.
pub(super) fn record_mark(
    protocol: &super::ProtocolSet,
    state: &super::AppState,
    key: [u8; 32],
    collection: &Collection,
    value: &[u8],
    (qualified_from, ordinary_from): (Option<&[u8]>, Option<&[u8]>),
) -> Result<Option<Vec<u8>>, AppError> {
    let input = super::RecordMarkContext {
        key,
        collection,
        identity: state.meta.identity,
        naming: &state.naming,
    };
    let qualified = protocol.of_collection(&collection.name).and_then(|owner| {
        owner
            .protocol
            .qualify_record_mark(&input, qualified_from, value)
    });
    let mark = match qualified {
        Some(result) => Some(result.map_err(Refusal::Usage)?),
        None => protocol.record_seen(&collection.name, ordinary_from, Some(value)),
    };
    match mark {
        Some(mark) if mark.len() > MAX_SEEN_MARK_BYTES => Err(Refusal::Usage(format!(
            "the protocol's mark of this write takes {} bytes, over {MAX_SEEN_MARK_BYTES}",
            mark.len()
        ))
        .into()),
        mark => Ok(mark),
    }
}

/// The `record.put` of `value` at `target` (`None` a delete), built on `held`, the write the
/// app holds there ([`HeldRecord::base`]): on its version, a delete's included, or a create
/// (`{0, 0}`) for a record it holds nothing of or whose delete the service
/// forgot, sealed under the read scope's key at the current data epoch (Dispatch spec 3.5,
/// 10.3, 13.4). With it, the `record_current` the write must carry when its base names one.
///
/// # Errors
///
/// [`Refusal::Usage`] when the certificate lacks authority for this record operation, or for a value
/// that isn't strict JSON, an empty one included, before anything is sealed;
/// [`Refusal::NotNow`] while the app lacks the read scope's key at the current data epoch.
pub(crate) fn record_put(
    state: &super::AppState,
    member: &Collection,
    blinded_key: [u8; 32],
    value: Option<&[u8]>,
    held: Option<&HeldRecord>,
) -> Result<(RecordPut, Option<Condition>), AppError> {
    let policy = &member.policy;
    let collection = member.id(&state.meta.identity, &state.naming);
    let key = pubky_dispatch_core::ident::record_key_from_blinded(
        &collection,
        &blinded_key,
        &policy.hash()?,
    );
    let (base, named) = held.map_or((RecordVersion::NONE, None), |held| held.base(&key, state));
    let sealed = seal_record(state, policy, base, &key, value)?;
    let put = RecordPut {
        key,
        collection,
        policy: policy.clone(),
        expected_version: base,
        value_sealed: sealed,
        id_inputs: IdInputs { blinded_key },
    };
    Ok((put, named))
}

/// Use the held write's blind, checking it against a known natural key (Dispatch wire 6.2).
pub(super) fn write_blind(
    held: Option<&HeldRecord>,
    natural: Option<[u8; 32]>,
) -> Result<[u8; 32], AppError> {
    match held {
        Some(record) if natural.is_none_or(|blind| blind == record.blinded_key) => {
            Ok(record.blinded_key)
        }
        Some(_) => Err(store_corrupt()),
        None => natural
            .ok_or_else(|| Refusal::Usage("the app holds no record at this key".into()).into()),
    }
}

/// Seal a write to an existing key, whose natural key need not be known to the reader.
pub(super) fn seal_record(
    state: &super::AppState,
    policy: &Policy,
    base: RecordVersion,
    key: &[u8; 32],
    value: Option<&[u8]>,
) -> Result<SealedValue, AppError> {
    refuse_non_json(value)?;
    pubky_dispatch_core::ops::check_record_version(
        policy,
        base,
        value.is_none(),
        state.meta.generation,
    )
    .map_err(|refused| Refusal::Usage(refused.reason))?;
    if !policy.allows_write(base, value.is_none(), &state.cert) {
        return Err(Refusal::Usage(
            "Dispatch spec 10.3: the certificate lacks the scope required for the record write"
                .into(),
        )
        .into());
    }
    let identity = state.meta.identity;
    let epoch = state.own_doc.data_epoch();
    let scope_key = state
        .scope_keys
        .get(epoch, &policy.read_scope)
        .ok_or_else(|| {
            AppError::Refused(Refusal::NotNow(
                "Dispatch spec 3.5: no key of the read scope at the current data epoch yet".into(),
            ))
        })?;
    Ok(SealedValue::seal(
        &scope_key,
        &identity,
        epoch,
        &policy.read_scope,
        key,
        value.unwrap_or_default(),
    )?)
}

/// The record material a failed write or condition may return (Dispatch wire 6.3, 7.6).
enum RecordConflict {
    View(Box<SharedRecordView>),
    Position,
    Absent([u8; 32]),
}

impl RecordConflict {
    fn read(current: &serde_json::Value, batch: &Batch) -> Result<Option<Self>, ClientError> {
        let what = "Dispatch wire 6.3: the current record of a write conflict";
        let unbound = || {
            ClientError::InvalidResponse(
                "Dispatch wire 6.3: the conflict does not match a submitted write or condition"
                    .into(),
            )
        };
        let conditions = || batch.ops().iter().flat_map(|op| &op.body().conditions);
        let record = current.get("record");
        let position = current.get("record_version");
        let view = current.get("record_view");
        let read_position = |shown| -> Result<_, ClientError> {
            let o = Obj::of(shown, what)?;
            Ok((
                o.b64n::<32>("key")?,
                RecordVersion::new(o.u64("generation")?, o.u64("version")?),
            ))
        };
        let read_view = |value| SharedRecordView::read(Obj::of(value, what)?);
        let record =
            match (record, position, view) {
                (None, None, None) => return Ok(None),
                // An app.put refusal also names "record": the signed app registration.
                (Some(_), None, None)
                    if batch
                        .ops()
                        .iter()
                        .any(|op| matches!(op.body().kind, OpKind::AppPut { .. })) =>
                {
                    return Ok(None);
                }
                (Some(shown), None, Some(view)) => {
                    let (key, version) = read_position(shown)?;
                    if !batch.ops().iter().any(
                        |op| matches!(&op.body().kind, OpKind::RecordPut(put) if put.key == key),
                    ) {
                        return Err(unbound());
                    }
                    if version.is_none() && view.is_null() {
                        Self::Absent(key)
                    } else {
                        let view = read_view(view)?;
                        if version.version == 0
                            || view.key != key
                            || version != RecordVersion::new(view.generation, view.version)
                        {
                            return Err(unbound());
                        }
                        Self::View(Box::new(view))
                    }
                }
                (None, None, Some(view)) => {
                    let view = read_view(view)?;
                    if !conditions().any(
                        |c| matches!(c, Condition::RecordCurrent { key, .. } if *key == view.key),
                    ) {
                        return Err(unbound());
                    }
                    Self::View(Box::new(view))
                }
                (None, Some(shown), None) => {
                    let (key, version) = read_position(shown)?;
                    if !conditions().any(|c| match c {
                        Condition::RecordVersion { key: asked, .. } => *asked == key,
                        Condition::RecordCurrent { key: asked, .. } => {
                            version.is_none() && *asked == key
                        }
                        _ => false,
                    }) || (version.version == 0 && !version.is_none())
                    {
                        return Err(unbound());
                    }
                    if version.is_none() {
                        Self::Absent(key)
                    } else {
                        Self::Position
                    }
                }
                _ => return Err(unbound()),
            };
        Ok(Some(record))
    }
}

/// The condition on record `key` a write depending on it carries
/// ([`super::App::record_condition`]), from `held`, the write the app holds there, and
/// `lost`, the own `identity.json`'s `recovery_from`.
pub(crate) fn record_condition(
    key: &[u8; 32],
    held: Option<&HeldRecord>,
    lost: Option<u64>,
) -> Condition {
    held.map_or(
        Condition::RecordVersion {
            key: *key,
            version: RecordVersion::NONE,
        },
        |held| held.condition(key, lost),
    )
}

/// `conditions` with `named`, the `record_current` a write's base names
/// ([`HeldRecord::base`]), unless the caller gave that very condition.
pub(crate) fn with_named(
    mut conditions: Vec<Condition>,
    named: Option<Condition>,
) -> Vec<Condition> {
    if let Some(named) = named
        && !conditions.contains(&named)
    {
        conditions.push(named);
    }
    conditions
}

/// Remove the held records, their indexes, any unfinished listing and what the protocols
/// registered (Dispatch spec 12.3).
pub(super) fn clear_on_leave(tx: &mut Tx) -> Result<(), AppError> {
    tx.delete(key::COLLECTIONS)?;
    tx.delete(page_reader::READER_RENEWAL)?;
    inventory::clear_on_leave(tx)?;
    tx.delete_prefixes(&[
        RECORD_PREFIX,
        COLLECTION_PREFIX,
        CARE_PREFIX,
        SEEN_PREFIX,
        NAME_PREFIX,
        UNCONFIRMED_PREFIX,
        LISTC_PREFIX,
    ])
}

pub(crate) fn pending_name_key(key: &[u8; 32]) -> String {
    format!("{NAME_PREFIX}{}", b64(key))
}

/// `hw/<key>`: the protocol's mark of what the app has seen in a record.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SeenMark {
    #[serde(with = "serde_text")]
    pub(crate) mark: Vec<u8>,
}

/// Whether a signed answer that shows a permanent record's key absent is a rollback (Dispatch
/// spec 10.3.1 "Absence"), for a record the app holds live at `policy`, last seen live in
/// generation `live_in`, while the app follows `generation` and its newest own
/// `identity.json` names `recovery_from`: not for an ordinary policy or one never seen live,
/// nor when the provider lost the record since (`recovery_from` at or past `live_in`), nor
/// once the account is past the generation the policy names.
pub(crate) fn absence_is_rollback(
    policy: &Policy,
    live_in: Option<u64>,
    generation: u64,
    recovery_from: Option<u64>,
) -> bool {
    let (Some(permanent), Some(seen)) = (policy.permanent, live_in) else {
        return false;
    };
    let lost_since = recovery_from.is_some_and(|lost| lost >= seen);
    let passed = permanent.generation.is_some_and(|named| generation > named);
    !lost_since && !passed
}

/// Step 3's checks that need no state: the policy is one the collection fixes (its fixed
/// policy, or a member of its family), the collection ID is the name's, the sealed value's
/// scope is the read scope, and the signed address verifies (Dispatch wire 1.5, 6.2).
pub(super) fn check_record_address(
    put: &RecordPut,
    collection: &Collection,
    identity: &[u8; 32],
    naming: &NamingKey,
    natural_key: Option<&[u8]>,
) -> Option<&'static str> {
    if !collection.admits(&put.policy) || put.collection != collection.id(identity, naming) {
        return Some("Dispatch wire 6.2 step 3: not the collection's fixed policy");
    }
    if put.value_sealed.scope != put.policy.read_scope {
        return Some("Dispatch wire 6.2 step 3: the sealed value's scope isn't the read scope");
    }
    if natural_key.is_some_and(|natural| {
        naming.record_blind(&put.collection, natural) != put.id_inputs.blinded_key
    }) {
        return Some("Dispatch wire 6.2 step 3: the blind differs from the natural key's");
    }
    if put.check_address().is_err() {
        return Some("Dispatch wire 6.2 step 3: the key doesn't derive from its id_inputs");
    }
    None
}

pub(super) fn store_corrupt() -> AppError {
    AppError::Store(crate::error::StoreError::Corrupt)
}

/// A protocol's rule, cut to [`MAX_REGRESSION_REASON_BYTES`] at a character boundary.
pub(crate) fn cut_reason(mut reason: String) -> String {
    if reason.len() > MAX_REGRESSION_REASON_BYTES {
        let mut end = MAX_REGRESSION_REASON_BYTES;
        while !reason.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        reason.truncate(end);
    }
    reason
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_records_repair_waits_for_the_matching_delete_but_never_holds_an_own_proof() {
        let key = [1; 32];
        let version = RecordVersion::new(2, 10);
        let due = (key, version, [2; 32]);
        let retry = WriteSource::Retry(&due);
        let read = WriteSource::Read { page_time_ms: None };
        let other = (key, version, [3; 32]);
        for original in [None, Some(&due), Some(&other)] {
            let pending = &Publication::PendingObservation;
            assert!(retry.waits_for_delete(original, pending));
            assert!(read.waits_for_delete(original, pending));
            assert!(!WriteSource::OwnProof.waits_for_delete(original, pending));
        }
        assert!(!retry.waits_for_delete(None, &Publication::Selected));
        assert!(!retry.waits_for_delete(Some(&due), &Publication::Selected));
        assert!(retry.waits_for_delete(Some(&other), &Publication::Selected));
        assert!(!read.waits_for_delete(Some(&other), &Publication::Selected));
    }

    #[test]
    fn test_records_upload_divergence_follows_the_observation_that_judged_the_write() {
        use Divergence::{CheckUploads, FromView, Keep};
        use WriteRead::{
            Equal, KeptCopy, NoWrite, Older, Overtaken, Refused, Taken, Unordered, Waits,
        };

        let version = RecordVersion::new(2, 10);
        let shown = ShownWrite {
            version,
            authenticated: true,
            item_hash: [1; 32],
            writer: [2; 16],
        };
        let current = [Taken, Equal, Older(shown), Refused, KeptCopy];
        let inconclusive = [Overtaken(shown, version), Unordered, NoWrite, Waits];
        for read in current.into_iter().chain(inconclusive) {
            let feed = if read == Taken { CheckUploads } else { Keep };
            assert_eq!(ObservationSource::Applied.upload_divergence(read), feed);
            assert_eq!(ObservationSource::Reopened.upload_divergence(read), Keep);
            for divergent in [false, true] {
                let expected = if current.contains(&read) {
                    FromView(divergent)
                } else {
                    Keep
                };
                for at in [
                    CurrentAt::Answer(version),
                    CurrentAt::Listing(version),
                    CurrentAt::KeyAtKnownTip(version, divergent),
                ] {
                    let before = at.with_upload_coverage(false).observation(divergent);
                    assert_eq!(before.upload_divergence(read), Keep);
                    assert_eq!(at.observation(divergent).upload_divergence(read), expected);
                }
            }
        }
    }

    #[test]
    fn test_records_reread_uses_evidence_only_for_the_same_signed_operation() {
        let op = SignedDoc::from_parts(b"operation", &[1; 64]);
        let proof = SignedDoc::from_parts(b"proof", &[2; 64]);
        let stub = ChainEnvelope {
            chain_version: 1,
            generation: 1,
            seq: 2,
            prev_chain_hash: [3; 32],
            server_time: 1,
            item_type: pubky_dispatch_core::chain::ItemType::Op,
            item_hash: [4; 32],
            batch: None,
        };
        let version = RecordVersion::new(stub.generation, stub.seq);
        let at = CurrentAt::Answer(version);
        let prior = Evidence {
            op: &op,
            cert: None,
            proof: Some(&proof),
            stub: Some(&stub),
            view_version: None,
            view_revision: None,
            current_at: CurrentAt::Itself,
            observation: ObservationSource::Applied,
        };
        let mut view = SharedRecordView {
            key: [5; 32],
            collection: [6; 32],
            read_scope: "scope-a".into(),
            write_scopes: vec!["scope-a".into()],
            generation: stub.generation,
            version: stub.seq,
            seq: stub.seq,
            revision: applied_at(version, stub.item_hash),
            deleted: false,
            writer: [7; 16],
            op: op.clone(),
            divergent: false,
            proof: None,
            cert: SignedDoc::from_parts(b"certificate", &[8; 64]),
        };
        let same = Evidence::from_view(&view, at, Some(&prior));
        assert_eq!(same.proof, Some(&proof));
        assert_eq!(same.stub, Some(&stub));

        view.proof = Some(SignedDoc::from_parts(b"current proof", &[9; 64]));
        let current = Evidence::from_view(&view, at, Some(&prior));
        assert_eq!(current.proof, view.proof.as_ref());
        assert_eq!(current.stub, Some(&stub));

        view.proof = None;
        view.op = SignedDoc::from_parts(b"operation", &[10; 64]);
        let other = Evidence::from_view(&view, at, Some(&prior));
        assert!(other.proof.is_none());
        assert!(other.stub.is_none());
    }

    /// A record view is current in the generation of the head its answer carries, at the
    /// page's `seq` for a list page (Dispatch spec 10.3).
    #[test]
    fn test_records_current_at_is_the_heads_generation() {
        let head = SignedHead {
            chain_version: 1,
            generation: 2,
            seq: 40,
            chain_hash: [0; 32],
            sig: [0; 64],
        };
        assert_eq!(
            CurrentAt::of(&head, Some(3)),
            CurrentAt::Listing(RecordVersion::new(2, 3))
        );
        assert_eq!(
            CurrentAt::of(&head, None),
            CurrentAt::Answer(RecordVersion::new(2, 40))
        );
    }

    /// One comparison for every path that shows a write (Dispatch spec 10.1, 10.3): the same
    /// write by its item hash, a newer one, an older one by an answer current past the held
    /// write, an overtaken one, and the rollback, two authenticated
    /// versions by an answer current at or past the held one.
    #[test]
    fn test_records_compare_with_held_by_what_the_answer_is_current_at() {
        let v = RecordVersion::new;
        let write = |version, authenticated, expected| WriteVersion {
            version,
            authenticated,
            expected_version: expected,
        };
        let held = write(v(1, 10), true, v(1, 5));
        let held_unproven = write(v(1, 10), false, v(1, 9));
        let older = write(v(1, 8), true, v(1, 3));
        let older_unproven = write(v(1, 8), false, v(1, 3));
        let at_held = write(v(1, 10), true, v(1, 5));
        let shown = |w: WriteVersion| ShownWrite {
            version: w.version,
            authenticated: w.authenticated,
            item_hash: [2; 32],
            writer: [3; 16],
        };
        let rollback = Err(String::new());
        let cases = [
            (older, held, [1; 32], CurrentAt::Itself, Ok(Order::Equal)),
            (
                write(v(1, 12), true, v(1, 10)),
                held,
                [2; 32],
                CurrentAt::Answer(v(1, 12)),
                Ok(Order::Newer),
            ),
            (
                older,
                held,
                [2; 32],
                CurrentAt::Answer(v(1, 20)),
                rollback.clone(),
            ),
            (
                older,
                held,
                [2; 32],
                CurrentAt::Answer(v(1, 10)),
                rollback.clone(),
            ),
            (at_held, held, [2; 32], CurrentAt::Itself, rollback.clone()),
            (
                older,
                held,
                [2; 32],
                CurrentAt::Answer(v(1, 9)),
                Ok(Order::Overtaken(shown(older), v(1, 9))),
            ),
            (
                older,
                held,
                [2; 32],
                CurrentAt::Itself,
                Ok(Order::Overtaken(shown(older), v(1, 8))),
            ),
            (
                older_unproven,
                held,
                [2; 32],
                CurrentAt::Answer(v(1, 20)),
                Ok(Order::Older(shown(older_unproven))),
            ),
            (
                older,
                held_unproven,
                [2; 32],
                CurrentAt::Answer(v(1, 10)),
                Ok(Order::Older(shown(older))),
            ),
            (
                older,
                held_unproven,
                [2; 32],
                CurrentAt::Answer(v(1, 9)),
                Ok(Order::Overtaken(shown(older), v(1, 9))),
            ),
        ];
        for (i, (shown_write, held, hash, at, wanted)) in cases.into_iter().enumerate() {
            let got = compare_with_held(&shown_write, (hash, [3; 16]), &held, [1; 32], at)
                .map_err(|_| String::new());
            assert_eq!(got, wanted, "case {i}");
        }
    }

    #[test]
    fn test_permanent_sub_scope_policy_keeps_the_member() {
        let base = Policy::new("scope-a", &["scope-a"]);
        let kept = Collection::with_sub_scopes("sample.kept", base.clone().permanent(Some(3)));
        let policy = kept.sub_scope_policy("s1").unwrap();
        assert_eq!(policy.read_scope, "scope-a:s1");
        assert_eq!(policy.permanent, base.clone().permanent(Some(3)).permanent);
        assert!(kept.admits(&policy));
        let ordinary = Collection::with_sub_scopes("sample.items", base);
        assert_eq!(ordinary.sub_scope_policy("s1").unwrap().permanent, None);
    }

    #[test]
    fn test_permanent_absence_by_generation() {
        let ordinary = Policy::new("scope-a", &["scope-a"]);
        let none = ordinary.clone().permanent(None);
        let named = ordinary.clone().permanent(Some(2));
        // (policy, live in, generation followed, recovery_from, rollback)
        let cases = [
            (&ordinary, Some(1), 1, None, false),
            (&none, None, 1, None, false),
            (&none, Some(1), 1, None, true),
            // A move carries every record: absent after it is a rollback too.
            (&none, Some(1), 2, None, true),
            // Lost with the provider, and an upload may bring it back.
            (&none, Some(1), 2, Some(1), false),
            (&none, Some(2), 3, Some(2), false),
            // Seen live after the loss: the new Dispatch lost it.
            (&none, Some(2), 2, Some(1), true),
            (&named, Some(2), 2, None, true),
            (&named, Some(2), 3, None, false),
        ];
        for (policy, live_in, generation, recovery_from, rollback) in cases {
            assert_eq!(
                absence_is_rollback(policy, live_in, generation, recovery_from),
                rollback,
                "{policy:?} {live_in:?} {generation} {recovery_from:?}"
            );
        }
    }

    fn collection() -> Collection {
        Collection::new("sample.items", Policy::new("scope-a", &["scope-a"]))
    }

    #[test]
    fn test_records_shape_refuses_another_policy() {
        let identity = [1; 32];
        let other = Collection::new("sample.items", Policy::new("scope-b", &["scope-b"]));
        let naming = NamingKey::from_bytes([9; 32]);
        let collection_id = other.id(&identity, &naming);
        let blinded_key = naming.record_blind(&collection_id, b"item");
        let key = naming
            .record_key(&collection_id, b"item", &other.policy)
            .unwrap();
        let put = RecordPut {
            key,
            collection: collection_id,
            policy: other.policy.clone(),
            expected_version: RecordVersion::new(1, 4),
            value_sealed: SealedValue::seal(&[3; 32], &identity, 1, "scope-b", &key, b"{}")
                .unwrap(),
            id_inputs: IdInputs { blinded_key },
        };
        assert!(
            check_record_address(&put, &collection(), &identity, &naming, Some(b"item")).is_some()
        );
        assert!(check_record_address(&put, &other, &identity, &naming, Some(b"item")).is_none());
    }

    #[test]
    fn test_records_shape_checks_a_creates_key_derivation() {
        let identity = [1; 32];
        let c = collection();
        let hash = c.policy.hash().unwrap();
        let blinded = [7; 32];
        let naming = NamingKey::from_bytes([9; 32]);
        let collection = c.id(&identity, &naming);
        let key = pubky_dispatch_core::ident::record_key_from_blinded(&collection, &blinded, &hash);
        let mut put = RecordPut {
            key,
            collection,
            policy: c.policy.clone(),
            expected_version: RecordVersion::NONE,
            value_sealed: SealedValue::seal(&[3; 32], &identity, 1, "scope-a", &key, b"{}")
                .unwrap(),
            id_inputs: IdInputs {
                blinded_key: blinded,
            },
        };
        assert!(check_record_address(&put, &c, &identity, &naming, None).is_none());
        let other = Collection::new("sample.other", c.policy.clone());
        assert!(check_record_address(&put, &other, &identity, &naming, None).is_some());
        // The signed key is consistent with its supplied blind, but the protocol knows
        // the natural key and derives a different blind.
        assert!(check_record_address(&put, &c, &identity, &naming, Some(b"item")).is_some());
        put.id_inputs.blinded_key = [8; 32];
        assert!(check_record_address(&put, &c, &identity, &naming, None).is_some());
    }

    #[test]
    fn test_records_content_debug_shows_no_value() {
        let content = RecordContent::Value(b"secret".to_vec());
        assert_eq!(format!("{content:?}"), "Value(6 bytes)");
        let target = RecordTarget::new(collection(), b"secret-natural");
        assert!(!format!("{target:?}").contains("secret"));
    }
}
