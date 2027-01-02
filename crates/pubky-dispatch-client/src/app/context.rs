//! What a protocol's receive step can do: [`ReceiveContext`] (Dispatch spec 8.2, 10.2, 10.3);
//! and what its other callbacks can read: [`LocalView`].
//!
//! An app that processes a message with a lasting effect writes the effect to its shared
//! record and advances its cursor in one batch (Dispatch spec 8.2). The context gives the
//! protocol, while it handles one message, what it needs to build that batch: the record
//! keys from the naming key, the writes the app holds and their versions, the claim views it
//! keeps, and the protocol's own local state. The writes the protocol adds go into the
//! effect's batch with the cursor move:
//!
//! - a `record.put` is sealed by the app under the policy's read scope at the current data
//!   epoch and names the last observed installed version as `expected_version` (Dispatch spec 10.3, 13.4).
//! - a claim entry goes as the protocol built it, with the deadline the app keeps for it
//!   (Dispatch wire 6.8);
//! - local writes commit with the outcome, as [`super::Effect::local`] does.
//!
//! The batch is signed and kept before it is sent, and its outcome committed with the
//! processed pair and the cursor, as every effect is (`STATE.md`). On `409 conflict` the
//! app reads the records and claims the context wrote again before it hands the message
//! over once more, so the next effect builds on what the Dispatch holds.
//!
//! The protocol's callbacks are synchronous, so the context reads the host's store
//! synchronously, on the calling thread. What only the Dispatch holds, such as a claim the app
//! keeps no view of, the step asks for with [`super::Outcome::Need`]: the app reads it,
//! keeps what it checked, and calls the step again with the answer in the context
//! ([`ReceiveContext::dispatch_claim`]), at most [`super::MAX_CLAIM_READS`] claims per entry.
//!
//! The step can also ask what the app knows of a sender's standing in the own identity's
//! lists ([`ReceiveContext::sender_disposition`]): whether the user blocked it or the
//! service flagged it, and how fresh that is.
//!
//! The protocol's other callbacks get a [`LocalView`]: the identity, the App ID and the
//! protocol's local state, read-only. Its restore step gets a [`RestoreContext`]: the
//! identity, the App ID and `blind` under the naming key of the backup being restored,
//! before anything is written.

use pubky_dispatch_core::claims::{ClaimView, EntryKind};
use pubky_dispatch_core::ident::{NamingKey, Policy};
use pubky_dispatch_core::keys::ScopeKeys;
use pubky_dispatch_core::ops::{Condition, MAX_BATCH_ENTRIES, OpKind};
use pubky_dispatch_core::records::{AppCert, IdentityDoc};

use super::admission::{LISTS_AT, SenderDisposition, deny_key, flag_key};
use super::checked::CheckedWrites;
use super::claims::{ClaimOp, ClaimRead, KeptClaim, ObligationDeadline, claim_key_of};
use super::error::Refusal;
use super::feed::FeedState;
use super::history::{Absences, HistoryCache};
use super::order::{FeedEpoch, Positions, Told, told_key};
use super::protocol::{LocalWrite, MAX_STEP_LOCAL_BYTES, local_writes_bytes};
use super::protocols::{ProtocolSet, qualified_key, unqualify};
use super::records::store::RecordStore;
use super::records::{
    Collection, HeldRecord, RecordTarget, SealCtx, SeenMark, SharedRecord, record_key_of,
    record_put, seen_key,
};
use super::state::{Cursor, Meta, PROTOCOL_PREFIX, Reader, ServiceTime, decode, key};
use super::{AppError, FeedPosition};
use crate::store::{KeyValue, ReadOnly, Write};

/// Narrow read-only state view shared by [`ReceiveContext`] and [`RecordView`], excluding
/// private signing keys, holds, receive-key rotation, record delivery, alarms, and provider state.
#[derive(Clone, Copy)]
pub(super) struct ContextState<'a> {
    pub(super) meta: &'a Meta,
    pub(super) cert: &'a AppCert,
    pub(super) own_doc: &'a IdentityDoc,
    pub(super) naming: &'a NamingKey,
    pub(super) scope_keys: &'a ScopeKeys,
    pub(super) checked: &'a CheckedWrites,
    pub(super) cursor: &'a Cursor,
    pub(super) service_time: Option<&'a ServiceTime>,
    pub(super) feed: &'a FeedState,
    pub(super) history: &'a HistoryCache,
    pub(super) restore_active: bool,
    pub(super) chain_gap: bool,
    pub(super) keys_deleted: bool,
}

impl<'a> ContextState<'a> {
    pub(super) fn feed_epoch(self) -> FeedEpoch {
        FeedEpoch::from_doc(self.own_doc)
    }

    pub(super) fn received_order(
        self,
        a: FeedPosition,
        b: FeedPosition,
    ) -> Option<std::cmp::Ordering> {
        self.feed_epoch().received_order(a, b)
    }

    pub(in crate::app) fn record_store(
        &self,
        reader: &'a Reader,
        protocols: &'a ProtocolSet,
    ) -> RecordStore<'a> {
        RecordStore::new(
            reader,
            self.meta,
            self.own_doc,
            self.naming,
            self.cert,
            self.checked,
            protocols,
        )
    }

    fn seal_ctx(self) -> SealCtx<'a> {
        SealCtx {
            identity: self.meta.identity,
            generation: self.meta.generation,
            data_epoch: self.own_doc.data_epoch(),
            cert: self.cert,
            scope_keys: self.scope_keys,
        }
    }
}

/// The most entries one store scan returns; scans page through larger sets.
const SCAN_PAGE: u32 = 256;

/// The writes a receive step adds, taken by the app once the protocol returns.
#[derive(Debug, Default)]
pub(crate) struct ContextWrites {
    /// The operations, in the order added.
    pub(crate) ops: Vec<(Vec<Condition>, OpKind)>,
    /// The protocol's local writes.
    pub(crate) local: Vec<LocalWrite>,
    /// The records written, with their collections, to read again after a conflict.
    pub(crate) records: Vec<([u8; 32], Collection)>,
    /// The claims written, to read again after a conflict.
    pub(crate) claims: Vec<[u8; 32]>,
    /// The deadlines the app computes itself for the claims written (Dispatch wire 6.8).
    pub(crate) deadlines: Vec<([u8; 32], ObligationDeadline)>,
    /// A write couldn't be built now, such as for want of a scope key: the entry waits.
    pub(crate) not_now: Option<String>,
    /// A local write was refused for taking the step past [`MAX_STEP_LOCAL_BYTES`]: the
    /// effect is too large, whatever the step returns with it.
    pub(crate) over_local_bound: bool,
    /// The keys of the processed pairs the step forgets ([`ReceiveContext::forget_processed`]),
    /// each once. They count against [`MAX_STEP_LOCAL_BYTES`] with the local writes.
    pub(crate) forget: std::collections::BTreeSet<String>,
}

/// A claim the app read from the Dispatch for a receive step ([`super::Need::Claim`]).
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum ClaimFetch {
    /// The Dispatch's answer, checked as [`super::App::read_claim`] checks it (Dispatch wire
    /// 7.4.8); the app keeps its view.
    Read(ClaimRead),
    /// The Dispatch returned `404` after the claim's deletion time, or after a provider loss
    /// since the app last saw the claim, while this app still keeps evidence of it (Dispatch
    /// spec 6.3, 10.2, 12.6; Dispatch wire 6.8), whose view may still show an attempt
    /// unresolved, as for [`super::ClaimLookup::DeletedAfterFinish`].
    DeletedAfterFinish(Box<super::ClaimEvidence>),
    /// The Dispatch holds nothing for the key (`404`) and this app keeps no evidence of it.
    Absent,
    /// The Dispatch refused the read for good, such as `403 permission_missing` for an app
    /// without `claims.read` (Dispatch spec 10.2), or with a `4xx` whose code this client
    /// doesn't know (Dispatch wire 7.6): the error code. A code the protocol doesn't know says
    /// nothing of the claim.
    Refused(String),
}

/// What a protocol's receive step can read and add to the effect's batch
/// ([`super::Protocol::receive`]). Reads come from the app's store, and from the
/// Dispatch through [`super::Outcome::Need`]; writes go into the batch that carries the cursor
/// move, at most 7 operations beside it (Dispatch wire 6.4).
pub struct ReceiveContext<'a> {
    state: ContextState<'a>,
    protocols: &'a ProtocolSet,
    /// The protocol whose receive step it serves.
    name: &'a str,
    store: ReadOnly<'a>,
    ns: &'a str,
    may_attempt: bool,
    fetched: &'a [([u8; 32], ClaimFetch)],
    /// The local writes of the entries processed before this one in the same read, not yet
    /// committed, qualified ([`super::protocols::qualify`]): every protocol's.
    pending: &'a [LocalWrite],
    /// Every write of the same read not yet committed, such as a deny list change the feed
    /// showed before this entry.
    pending_app: &'a [Write],
    /// See [`ReceiveContext::held_cursor`].
    held_cursor: Option<u64>,
    /// How far each protocol has been told in the read under way. `None` outside a read's receive
    /// step, where the store says it ([`RecordView::told_of`]).
    told: Option<&'a Positions>,
    writes: ContextWrites,
}

impl std::fmt::Debug for ReceiveContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ReceiveContext({} operations)", self.writes.ops.len())
    }
}

fn store_error(error: crate::error::StoreError) -> AppError {
    AppError::Store(error)
}

fn local_get(
    store: ReadOnly<'_>,
    ns: &str,
    name: &str,
    key: &[u8],
) -> Result<Option<Vec<u8>>, AppError> {
    store
        .get(ns, &[PROTOCOL_PREFIX, &qualified_key(name, key)].concat())
        .map_err(store_error)
}

/// A key's value after `pending`, local writes not yet committed: `Some(value)` when one of
/// them sets or removes it, `None` when none touches it.
fn pending_get(pending: &[LocalWrite], key: &[u8]) -> Option<Option<Vec<u8>>> {
    pending.iter().rev().find_map(|write| match write {
        LocalWrite::Put { key: k, value } if k.as_slice() == key => Some(Some(value.clone())),
        LocalWrite::Delete { key: k } if k.as_slice() == key => Some(None),
        LocalWrite::DeletePrefix { prefix } if key.starts_with(prefix) => Some(None),
        _ => None,
    })
}

/// An app key's value after `pending`, the read's writes not yet committed: as
/// [`pending_get`], for the app's own keys in `ns`.
fn pending_app_get(pending: &[Write], ns: &str, key: &[u8]) -> Option<Option<Vec<u8>>> {
    pending.iter().rev().find_map(|write| match write {
        Write::Put {
            ns: n,
            key: k,
            value,
        } if n == ns && k.as_slice() == key => Some(Some(value.clone())),
        Write::Delete { ns: n, key: k } if n == ns && k.as_slice() == key => Some(None),
        Write::DeletePrefix { ns: n, prefix } if n == ns && key.starts_with(prefix) => Some(None),
        _ => None,
    })
}

/// Read a committed app row, ignoring any writes in the current step.
pub(super) fn read_committed<T: serde::de::DeserializeOwned>(
    store: ReadOnly<'_>,
    ns: &str,
    key: &str,
) -> Result<Option<T>, AppError> {
    store
        .get(ns, key.as_bytes())
        .map_err(store_error)?
        .map(|bytes| decode(&bytes))
        .transpose()
}

/// Read the newest pending write for the app key, falling back to the store.
fn read_with_pending(
    store: ReadOnly<'_>,
    ns: &str,
    pending: &[Write],
    key: &str,
) -> Result<Option<Vec<u8>>, AppError> {
    let key = key.as_bytes();
    match pending_app_get(pending, ns, key) {
        Some(value) => Ok(value),
        None => store.get(ns, key).map_err(store_error),
    }
}

/// The values under `prefix` that `committed` holds, with `pending` applied in order.
fn pending_scan(committed: Vec<KeyValue>, pending: &[LocalWrite], prefix: &[u8]) -> Vec<KeyValue> {
    if pending.is_empty() {
        return committed;
    }
    let mut values: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = committed.into_iter().collect();
    for write in pending {
        match write {
            LocalWrite::Put { key, value } if key.starts_with(prefix) => {
                values.insert(key.clone(), value.clone());
            }
            LocalWrite::Put { .. } => {}
            LocalWrite::Delete { key } => {
                values.remove(key);
            }
            LocalWrite::DeletePrefix { prefix } => values.retain(|k, _| !k.starts_with(prefix)),
        }
    }
    values.into_iter().collect()
}

fn local_scan(
    store: ReadOnly<'_>,
    ns: &str,
    name: &str,
    prefix: &[u8],
) -> Result<Vec<KeyValue>, AppError> {
    let own = [PROTOCOL_PREFIX, &qualified_key(name, b"")].concat();
    scan(store, ns, &[own.as_slice(), prefix].concat(), own.len())
}

/// Every committed key under `prefix`, without its first `cut` bytes, with its value.
pub(super) fn scan(
    store: ReadOnly<'_>,
    ns: &str,
    prefix: &[u8],
    cut: usize,
) -> Result<Vec<KeyValue>, AppError> {
    let mut out = Vec::new();
    scan_each(store, ns, prefix, |key, value| {
        if let Some(rest) = key.get(cut..) {
            out.push((rest.to_vec(), value));
        }
    })?;
    Ok(out)
}

/// Give `each` every committed key under `prefix` with its value, one page of the store in
/// memory at a time.
pub(super) fn scan_each(
    store: ReadOnly<'_>,
    ns: &str,
    prefix: &[u8],
    mut each: impl FnMut(&[u8], Vec<u8>),
) -> Result<(), AppError> {
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = store
            .scan(ns, prefix, after.as_deref(), SCAN_PAGE)
            .map_err(store_error)?;
        let more = page.len() >= usize::try_from(SCAN_PAGE).unwrap_or(usize::MAX);
        for (key, value) in page {
            each(&key, value);
            after = Some(key);
        }
        if !more {
            return Ok(());
        }
    }
}

/// What the protocol's callbacks other than the receive step can read: the app's identity
/// and App ID, and the protocol's own local state as committed ([`super::Protocol`],
/// "Callbacks and the store"). It reads the host's store synchronously, on the calling
/// thread, and writes nothing.
pub struct LocalView<'a> {
    identity: [u8; 32],
    app_id: [u8; 16],
    store: ReadOnly<'a>,
    ns: &'a str,
    /// The protocol whose state it reads.
    name: &'a str,
}

impl std::fmt::Debug for LocalView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalView")
    }
}

impl<'a> LocalView<'a> {
    pub(crate) fn new(
        identity: [u8; 32],
        app_id: [u8; 16],
        store: ReadOnly<'a>,
        ns: &'a str,
        name: &'a str,
    ) -> Self {
        Self {
            identity,
            app_id,
            store,
            ns,
            name,
        }
    }

    /// The identity.
    pub fn identity(&self) -> [u8; 32] {
        self.identity
    }

    /// The App ID.
    pub fn app_id(&self) -> [u8; 16] {
        self.app_id
    }

    /// A value of the protocol's own local state, as committed.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn local_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, AppError> {
        local_get(self.store, self.ns, self.name, key)
    }

    /// Every value of the protocol's local state whose key starts with `prefix`, with its
    /// key in the protocol's key space, in key order, as committed.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn local_scan(&self, prefix: &[u8]) -> Result<Vec<KeyValue>, AppError> {
        local_scan(self.store, self.ns, self.name, prefix)
    }
}

/// What a protocol's restore step can read ([`super::Protocol::restore_layer`]): the
/// identity, the App ID, the certificate and the naming key of the backup being restored,
/// which the restored app goes on with, before anything is written.
///
/// With the certificate the protocol checks what the restored app may do by its own rules,
/// such as scopes or permissions it requires beyond the Dispatch's, and refuses a backup it
/// wouldn't run with, before the restore commits ([`RestoreContext::cert`]).
///
/// With the naming key the protocol checks its layer against the identity before the
/// restore commits, such as that each claim key or record key it keeps is the one its
/// inputs derive to under the naming key (Dispatch wire 1.5, Dispatch spec 13.3). A layer it
/// refuses refuses the restore, and nothing of either layer is written. The naming key
/// itself stays with the app: the protocol derives through [`RestoreContext::blind`].
///
/// The app authenticates the naming key before calling the protocol (Dispatch spec 12.4).
#[derive(Debug)]
#[non_exhaustive]
pub struct RestoreContext<'a> {
    identity: [u8; 32],
    app_id: [u8; 16],
    naming: &'a NamingKey,
    cert: &'a AppCert,
    pub(super) previous: Option<PreviousInstallation<'a>>,
}

#[derive(Debug)]
pub(super) struct PreviousInstallation<'a> {
    pub(super) local: LocalView<'a>,
    pub(super) protocols: &'a ProtocolSet,
}

impl<'a> RestoreContext<'a> {
    pub(crate) fn new(
        identity: [u8; 32],
        app_id: [u8; 16],
        naming: &'a NamingKey,
        cert: &'a AppCert,
    ) -> Self {
        Self {
            identity,
            app_id,
            naming,
            cert,
            previous: None,
        }
    }

    /// Values under this protocol's own prefix in the installation being replaced.
    /// An empty destination and a backup being checked on its own return no values.
    /// The owner can retain evidence it verifies alongside the selected layer.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn previous_local_scan(&self, prefix: &[u8]) -> Result<Vec<KeyValue>, AppError> {
        match &self.previous {
            Some(previous) => previous.local.local_scan(prefix),
            None => Ok(Vec::new()),
        }
    }

    /// Read the installation's held records of this protocol's registered collection,
    /// in store key order. Each value opens under both certificates' read permissions.
    /// A recovery upload can have a signed readable value with an unproved version.
    /// The records retain the version trust and flags the installation held.
    ///
    /// A fresh destination and a backup being checked on its own yield no records.
    /// Only local data is read. A store or integrity error ends the iterator.
    pub fn previous_records_of<'s>(
        &'s self,
        collection: &'s str,
    ) -> impl Iterator<Item = Result<SharedRecord, AppError>> + 's {
        self.previous.iter().flat_map(move |previous| {
            let local = &previous.local;
            let members = previous
                .protocols
                .get(local.name)
                .into_iter()
                .flat_map(|protocol| protocol.collections())
                .filter(|c| {
                    c.name == collection
                        && c.readable_by(self.cert)
                        && previous
                            .protocols
                            .of_scope(&c.policy.read_scope)
                            .is_some_and(|owner| owner.name == local.name)
                })
                .collect();
            super::records::previous::records(
                local.store,
                local.ns,
                self.cert,
                self.naming,
                (local.name, previous.protocols),
                members,
            )
        })
    }

    /// The certificate the restore installs: the backup's own, which the app has checked
    /// is signed by the identity and names this App ID and the backup's signing key. It
    /// isn't checked against the identity's current `identity.json` here, nor for expiry:
    /// after the restore, before it sends anything, the app takes the certificate its
    /// `identity.json` lists if the backup's was renewed since (Dispatch spec 12.4).
    pub fn cert(&self) -> &'a AppCert {
        self.cert
    }

    /// The identity.
    pub fn identity(&self) -> [u8; 32] {
        self.identity
    }

    /// The App ID.
    pub fn app_id(&self) -> [u8; 16] {
        self.app_id
    }

    /// The collection ID for a canonical name under the authenticated naming key (Dispatch wire 1.5).
    ///
    /// Pass the protocol's canonical name prefixed with its protocol root, as for kinds
    /// (Dispatch spec 1, Dispatch wire 1.5), since the ID depends on the exact UTF-8 bytes.
    pub fn collection_id(&self, name: &str) -> [u8; 32] {
        pubky_dispatch_core::ident::collection_id(&self.identity, self.naming, name)
    }

    /// The record blind for a natural key in this collection (Dispatch wire 1.5).
    pub fn record_blind(&self, collection: &[u8; 32], natural_key: &[u8]) -> [u8; 32] {
        self.naming.record_blind(collection, natural_key)
    }

    /// Derive the physical record key of `target` under the authenticated naming key
    /// (Dispatch spec 13.3).
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidData`] for a policy whose write scopes aren't sorted and unique.
    pub fn record_key(&self, target: &RecordTarget) -> Result<[u8; 32], AppError> {
        target.key_with(&self.identity, self.naming)
    }

    /// `blind(input)` under the backup's naming key (Dispatch wire 1.5), as
    /// [`super::App::blind`] and [`ReceiveContext::blind`] give it once restored: what a
    /// protocol derives its shared keys from, such as its claim keys (Dispatch spec 10.2,
    /// 13.3).
    pub fn blind(&self, input: &[u8]) -> [u8; 32] {
        self.naming.blind(input)
    }
}

/// The records visible to a history lookup (Dispatch spec 8.3, 10.4).
pub(super) struct RecordView<'a> {
    pub(super) state: ContextState<'a>,
    pub(super) protocols: &'a ProtocolSet,
    store: ReadOnly<'a>,
    ns: &'a str,
    source: Source<'a>,
}

enum Source<'a> {
    /// A lookup outside a step sees committed positions and reads ahead of the feed.
    Committed(&'a Absences),
    /// A callback sees earlier writes in its batch. Only a feed step also has
    /// working protocol positions. Neither uses absences from reads ahead.
    Step {
        pending: &'a [Write],
        told: Option<&'a Positions>,
    },
}

impl<'a> RecordView<'a> {
    pub(super) fn for_history(
        state: ContextState<'a>,
        protocols: &'a ProtocolSet,
        store: ReadOnly<'a>,
        ns: &'a str,
        absences: &'a Absences,
    ) -> Self {
        Self {
            state,
            protocols,
            store,
            ns,
            source: Source::Committed(absences),
        }
    }

    fn absences(&self) -> Option<&Absences> {
        match self.source {
            Source::Committed(absences) => Some(absences),
            Source::Step { .. } => None,
        }
    }

    /// A committed row, even when a callback has a pending write to it.
    pub(super) fn committed<T: serde::de::DeserializeOwned>(
        &self,
        key: &str,
    ) -> Result<Option<T>, AppError> {
        read_committed(self.store, self.ns, key)
    }

    fn app_get(&self, key: &str) -> Result<Option<Vec<u8>>, AppError> {
        match self.source {
            Source::Committed(_) => self.store.get(self.ns, key.as_bytes()).map_err(store_error),
            Source::Step { pending, .. } => read_with_pending(self.store, self.ns, pending, key),
        }
    }

    // A preceding record in this read may already have updated its value, mark and
    // application. Build the message's effect from the same state it can inspect.
    pub(super) fn record_data<T: serde::de::DeserializeOwned>(
        &self,
        key: &str,
    ) -> Result<Option<T>, AppError> {
        self.app_get(key)?.map(|bytes| decode(&bytes)).transpose()
    }

    pub(super) fn held(
        &self,
        key: &[u8; 32],
        natural: Option<&[u8]>,
    ) -> Result<Option<HeldRecord>, AppError> {
        HeldRecord::registered(
            self.record_data(&record_key_of(key))?,
            key,
            &self.state.meta.identity,
            self.state.naming,
            self.protocols,
            natural,
            self.state.checked,
        )
    }

    pub(super) fn collection_id(&self, name: &str) -> [u8; 32] {
        pubky_dispatch_core::ident::collection_id(
            &self.state.meta.identity,
            self.state.naming,
            name,
        )
    }

    pub(super) fn record(&self, target: &RecordTarget) -> Result<Option<SharedRecord>, AppError> {
        let key = target.key_with(&self.state.meta.identity, self.state.naming)?;
        self.record_with(&key, Some(&target.natural_key))
    }

    fn record_with(
        &self,
        key: &[u8; 32],
        natural: Option<&[u8]>,
    ) -> Result<Option<SharedRecord>, AppError> {
        let Some(held) = self.held(key, natural)? else {
            return Ok(None);
        };
        let divergent = self
            .app_get(&super::uploaded::divergent_key(key))?
            .is_some();
        Ok(Some(held.shared(key, divergent, self.protocols)))
    }

    pub(super) fn record_seen(&self, key: &[u8; 32]) -> Result<Option<Vec<u8>>, AppError> {
        Ok(self
            .record_data::<SeenMark>(&seen_key(key))?
            .map(|mark| mark.mark))
    }

    /// Where a read ahead of the feed found that the Dispatch has no record at `key` of
    /// `collection`, of which the app holds nothing.
    pub(super) fn found_absent(&self, collection: &str, key: &[u8; 32]) -> Option<FeedPosition> {
        self.absences().and_then(|absences| {
            absences.of(collection, key, |a, b| self.state.received_order(a, b))
        })
    }

    /// Where a read of `key` alone found that, as [`Self::found_absent`].
    pub(super) fn key_found_absent(&self, key: &[u8; 32]) -> Option<FeedPosition> {
        self.absences().and_then(|absences| absences.of_key(key))
    }

    /// How far the protocol that gives `collection` has been told of the feed: every write of
    /// its records up to there is in what this context reads. Outside a receive step only the
    /// committed position says it: the one in memory is ahead of the records in the store after
    /// a read that failed, and isn't there yet after a restart.
    pub(super) fn told_of(&self, collection: &str) -> Result<FeedPosition, AppError> {
        let owner = self.protocols.of_collection(collection);
        let (generation, seq) = if let Source::Step {
            told: Some(told), ..
        } = self.source
        {
            told.at(owner.map(|owner| owner.name.as_str()), self.state.cursor)
        } else {
            let told = match owner {
                Some(owner) => self.committed::<Told>(&told_key(&owner.name))?,
                None => None,
            };
            match told {
                Some(told) => (told.generation, told.seq),
                None => self
                    .committed::<Cursor>(key::CURSOR)?
                    .map_or((0, 0), |cursor| (cursor.generation, cursor.seq)),
            }
        };
        Ok(FeedPosition { generation, seq })
    }

    /// Read-only view scoped strictly to `hist/` and `histp/` keys in this app namespace.
    pub(super) fn history_index_reader(&self) -> super::history::HistoryIndexReader<'_> {
        super::history::HistoryIndexReader::new(self.store, self.ns)
    }

    /// The app's committed keys under `prefix`, the rest of each after it, with their values.
    pub(super) fn committed_under(&self, prefix: &str) -> Result<Vec<KeyValue>, AppError> {
        scan(self.store, self.ns, prefix.as_bytes(), prefix.len())
    }
}

impl<'a> ReceiveContext<'a> {
    // Each argument is a borrow or a flag the context reads on its own; a struct of them
    // would only be built here.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        state: ContextState<'a>,
        protocols: &'a ProtocolSet,
        name: &'a str,
        store: ReadOnly<'a>,
        ns: &'a str,
        may_attempt: bool,
        fetched: &'a [([u8; 32], ClaimFetch)],
        pending: &'a [LocalWrite],
        pending_app: &'a [Write],
    ) -> Self {
        Self {
            state,
            protocols,
            name,
            store,
            ns,
            may_attempt,
            fetched,
            pending,
            pending_app,
            held_cursor: None,
            told: None,
            writes: ContextWrites::default(),
        }
    }

    /// This context with how far each protocol has been told ([`super::App::told`]).
    pub(super) fn told(mut self, told: &'a Positions) -> Self {
        self.told = Some(told);
        self
    }

    /// This context for a message on a page the service gave with this app's cursor at
    /// `held_cursor`; `None` for one the app has stored, which is read with no page.
    pub(super) fn on_page(mut self, held_cursor: Option<u64>) -> Self {
        self.held_cursor = held_cursor;
        self
    }

    pub(crate) fn into_writes(self) -> ContextWrites {
        self.writes
    }

    // ---------------------------------------------------------------------------------
    // The app

    /// The identity.
    pub fn identity(&self) -> [u8; 32] {
        self.state.meta.identity
    }

    /// The App ID.
    pub fn app_id(&self) -> [u8; 16] {
        self.state.meta.app_id
    }

    /// The certificate the app presents.
    pub fn cert(&self) -> &AppCert {
        self.state.cert
    }

    /// The data epoch of the newest own `identity.json`, the one writes are sealed at.
    pub fn data_epoch(&self) -> u64 {
        self.state.own_doc.data_epoch()
    }

    /// Whether the app holds the key of `scope` at `data_epoch`, a sub-scope's derived
    /// from its parent's (Dispatch spec 3.5). With [`ReceiveContext::data_epoch`], a step
    /// checks before it writes a record sealed under `scope`, and answers
    /// [`super::Outcome::AwaitKey`] without the key, so the entry waits for it stored
    /// locally.
    pub fn holds_scope_key(&self, scope: &str, data_epoch: u64) -> bool {
        self.state.scope_keys.get(data_epoch, scope).is_some()
    }

    /// The highest service time the app verified, Unix milliseconds (Dispatch spec 10.1);
    /// `None` before any verified answer.
    pub fn highest_service_time(&self) -> Option<u64> {
        self.state.service_time.map(|time| time.highest_ms)
    }

    /// The `seq` of this app's cursor at the service when it gave the page the message is on
    /// (Dispatch spec 8.3), `None` for a message the app handles from its own store. No
    /// install of this app has moved past a message with a greater `seq`: this is the first
    /// time the app acts on it, and the service still keeps every delete made since (Dispatch
    /// spec 10.3). After a restore from an older backup, a message at or before it may have
    /// been acted on already.
    pub fn held_cursor(&self) -> Option<u64> {
        self.held_cursor
    }

    /// The generation of the service the app follows now, as [`super::App::cursor`]: the one
    /// that answered what this step fetched ([`ReceiveContext::dispatch_claim`]). An entry
    /// parked before a provider loss keeps the generation of its own position, which is the
    /// lost service's (Dispatch spec 12.6).
    pub fn generation(&self) -> u64 {
        self.state.cursor.generation
    }

    /// Whether the app is in reconcile mode: after a restore, or with continuity unverified
    /// (Dispatch spec 8.3, 12.4), as [`super::App::reconcile_mode`].
    pub fn reconcile_mode(&self) -> bool {
        self.state.restore_active || self.chain_gap()
    }

    /// Whether the app's verified chain currently has a continuity gap (Dispatch spec 8.3), as
    /// [`super::App::chain_gap`].
    pub fn chain_gap(&self) -> bool {
        self.state.chain_gap
    }

    /// Compare two feed positions in feed order, `None` where the app can't tell, as
    /// [`super::App::received_order`] does.
    pub fn received_order(
        &self,
        a: super::FeedPosition,
        b: super::FeedPosition,
    ) -> Option<std::cmp::Ordering> {
        self.state.received_order(a, b)
    }

    /// `blind(input)` under the identity's naming key (Dispatch wire 1.5), as
    /// [`super::App::blind`]: what a protocol derives its shared keys from, such as the claim
    /// key of an obligation a message names (Dispatch spec 10.2, 13.3). The naming key itself
    /// stays with the app.
    pub fn blind(&self, input: &[u8]) -> [u8; 32] {
        self.state.naming.blind(input)
    }

    // ---------------------------------------------------------------------------------
    // Reads

    fn get<T: serde::de::DeserializeOwned>(&self, key: &str) -> Result<Option<T>, AppError> {
        read_committed(self.store, self.ns, key)
    }

    fn records(&self) -> RecordView<'a> {
        RecordView {
            state: self.state,
            protocols: self.protocols,
            store: self.store,
            ns: self.ns,
            source: Source::Step {
                pending: self.pending_app,
                told: self.told,
            },
        }
    }

    /// The opaque collection ID for a canonical collection name under the app's naming key
    /// (Dispatch wire 1.5).
    ///
    /// Pass the protocol's canonical name prefixed with its protocol root, as for kinds
    /// (Dispatch spec 1, Dispatch wire 1.5), since the ID depends on the exact UTF-8 bytes.
    pub fn collection_id(&self, name: &str) -> [u8; 32] {
        self.records().collection_id(name)
    }

    /// The record key of `target`, from the naming key and the collection's policy (Dispatch
    /// spec 13.3).
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidData`] for a policy whose write scopes aren't sorted and unique.
    pub fn record_key(&self, target: &RecordTarget) -> Result<[u8; 32], AppError> {
        target.key_with(&self.state.meta.identity, self.state.naming)
    }

    /// The record the app holds at `target`: the newest write it accepted, its version and
    /// content.
    ///
    /// # Errors
    ///
    /// A store failure, or a policy that doesn't hash.
    pub fn record(&self, target: &RecordTarget) -> Result<Option<SharedRecord>, AppError> {
        self.records().record(target)
    }

    /// The newest accepted record the app holds at `key`, also for another protocol's
    /// collection. It may be newer than this message: listings and explicit reads show
    /// current records (Dispatch spec 8.3). It does not prove that another protocol handled
    /// it. Use [`ReceiveContext::record_condition`] for a write depending on its version.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn record_at(&self, key: &[u8; 32]) -> Result<Option<SharedRecord>, AppError> {
        self.records().record_with(key, None)
    }

    /// Where the record at `key` of `collection` under `policy` is, for a collection with a
    /// history, as [`super::App::moved`]: a step that finds no record asks it before it takes
    /// the record for one never written (Dispatch spec 10.4).
    ///
    /// # Errors
    ///
    /// As [`super::App::moved`].
    pub fn moved(
        &self,
        collection: &str,
        policy: &Policy,
        key: &[u8; 32],
        dated_ms: u64,
    ) -> Result<super::Moved, AppError> {
        super::history::judge(&self.records(), collection, policy, key, dated_ms)
    }

    /// The protocol's mark of what the app has seen in record `key`, its high water.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn record_seen(&self, key: &[u8; 32]) -> Result<Option<Vec<u8>>, AppError> {
        self.records().record_seen(key)
    }

    /// The condition on record `key` a write depending on it carries, as
    /// [`super::App::record_condition`] gives it.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn record_condition(&self, key: &[u8; 32]) -> Result<Condition, AppError> {
        let held = self.records().held(key, None)?;
        Ok(super::records::record_condition(
            key,
            held.as_ref(),
            self.state.own_doc.body().recovery_from,
        ))
    }

    /// The newest view the app keeps of the claim `claim_key` (Dispatch wire 6.8), including
    /// later feed items and explicit reads. It is not a snapshot at this message's
    /// position; use its expected step or [`ReceiveContext::claim_condition`] for writes
    /// depending on it (Dispatch spec 8.3).
    ///
    /// # Errors
    ///
    /// A store failure, or a kept view that doesn't read.
    pub fn claim_view(&self, claim_key: &[u8; 32]) -> Result<Option<ClaimView>, AppError> {
        self.get::<KeptClaim>(&claim_key_of(claim_key))?
            .map(|kept| kept.view())
            .transpose()
    }

    /// A `claim_step` condition on the step of the claim view the app keeps, 0 when it keeps
    /// none (Dispatch wire 6.3).
    ///
    /// # Errors
    ///
    /// As [`ReceiveContext::claim_view`].
    pub fn claim_condition(&self, claim_key: &[u8; 32]) -> Result<Condition, AppError> {
        let step = self.claim_view(claim_key)?.map_or(0, |view| view.step);
        Ok(Condition::ClaimStep {
            claim_key: *claim_key,
            step,
        })
    }

    /// What the app read from the Dispatch for this step at its request
    /// ([`super::Need::Claim`]): `None` for a claim the step hasn't asked for (Dispatch wire
    /// 7.4.8).
    pub fn dispatch_claim(&self, claim_key: &[u8; 32]) -> Option<&ClaimFetch> {
        self.fetched
            .iter()
            .find(|(key, _)| key == claim_key)
            .map(|(_, fetch)| fetch)
    }

    /// What the app knows of `pubky`'s standing in the own identity's lists: on the app's copy of the deny list, among the flagged senders of its last
    /// [`super::App::allow_list`], and when that was ([`SenderDisposition`]). It reads the
    /// copy as committed, with the changes the feed showed earlier in the same read, which
    /// aren't committed yet.
    /// Feed deny changes wait for every protocol's preceding items. Flags and an explicit
    /// list refresh or gap are current observations, which may be later than this message
    /// (Dispatch spec 8.3); a retry of an entry stored locally also sees the current copy.
    ///
    /// A protocol that keeps only a count of messages from a blocked or flagged sender
    /// (Dispatch spec 7 "Spam") asks for the message's sender. Both values are only as fresh
    /// as the app's copy of the lists: an app with `lists.read` refreshes it with
    /// [`super::App::allow_list`] when [`SenderDisposition::lists_as_of_ms`] is `None` or
    /// older than it accepts.
    ///
    /// # Errors
    ///
    /// A store failure, or a kept time that doesn't read.
    pub fn sender_disposition(&self, pubky: &[u8; 32]) -> Result<SenderDisposition, AppError> {
        let lists_as_of_ms = match self.app_get(LISTS_AT)? {
            None => None,
            Some(bytes) => Some(decode::<u64>(&bytes)?),
        };
        Ok(SenderDisposition {
            blocked: self.app_get(&deny_key(pubky))?.is_some(),
            flagged: self.app_get(&flag_key(pubky))?.is_some(),
            lists_as_of_ms,
        })
    }

    /// An app key's stored value, with the read's writes not yet committed.
    fn app_get(&self, key: &str) -> Result<Option<Vec<u8>>, AppError> {
        read_with_pending(self.store, self.ns, self.pending_app, key)
    }

    /// A value of the protocol's own local state before this message: as committed, with
    /// the local writes of the messages processed before it in the same read of the feed,
    /// which aren't committed yet. A step that ended in [`super::Outcome::Drop`],
    /// [`super::Outcome::Need`] or [`super::Outcome::Retry`] wrote nothing, so this shows
    /// none of its writes, nor of this step's own [`ReceiveContext::local`].
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn local_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, AppError> {
        match pending_get(self.pending, &qualified_key(self.name, key)) {
            Some(value) => Ok(value),
            None => local_get(self.store, self.ns, self.name, key),
        }
    }

    /// Every value of the protocol's local state whose key starts with `prefix`, with its
    /// key in the protocol's key space, in key order, before this message, as
    /// [`ReceiveContext::local_get`] reads it.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn local_scan(&self, prefix: &[u8]) -> Result<Vec<KeyValue>, AppError> {
        let committed = local_scan(self.store, self.ns, self.name, prefix)?;
        Ok(pending_scan(
            committed,
            &unqualify(self.name, self.pending),
            prefix,
        ))
    }

    // ---------------------------------------------------------------------------------
    // Writes

    /// How many operations the effect's batch holds so far.
    pub fn len(&self) -> usize {
        self.writes.ops.len()
    }

    /// Whether the effect's batch holds no operation yet.
    pub fn is_empty(&self) -> bool {
        self.writes.ops.is_empty()
    }

    fn room(&self) -> Result<(), AppError> {
        if self.writes.ops.len() >= MAX_BATCH_ENTRIES.saturating_sub(1) {
            return Err(Refusal::Usage(
                "Dispatch wire 6.4: an effect holds at most 7 operations beside the cursor".into(),
            )
            .into());
        }
        Ok(())
    }

    /// Write `value` at `target` in the effect's batch with `conditions`. The write names
    /// the last observed installed version or creates the record. The app seals it under
    /// the read scope's key at the current data epoch (Dispatch spec 10.3). Returns the record key.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] when the target is another registered protocol's, in a collection
    /// it gives or under a scope whose root it owns (Dispatch spec 3.3), the certificate lacks
    /// a scope the write needs, the record is written already in this batch (Dispatch wire
    /// 6.2), the batch is full, or the protocol's mark of the value is over
    /// [`super::MAX_SEEN_MARK_BYTES`];
    /// [`Refusal::NotNow`] while the app lacks the read scope's key at the current data
    /// epoch ([`ReceiveContext::holds_scope_key`]): an effect the step applies anyway isn't
    /// sent; the entry waits for the key as for [`super::Outcome::AwaitKey`] at the current
    /// data epoch, stored locally and passed ([`super::ParkReason::AwaitingKey`]); a store
    /// failure.
    ///
    /// A write refused with [`Refusal::Usage`], its mark over the bound included, isn't
    /// added: a protocol that carries on returns an effect that applies without it. That is
    /// unlike [`ReceiveContext::local`] past [`MAX_STEP_LOCAL_BYTES`], whose effect is
    /// stored locally instead of applied.
    pub fn put_record(
        &mut self,
        target: &RecordTarget,
        value: &[u8],
        conditions: Vec<Condition>,
    ) -> Result<[u8; 32], AppError> {
        self.write_record(target, Some(value), conditions)
    }

    /// Delete the record at `target` in the effect's batch: a write whose sealed value is
    /// empty (Dispatch spec 10.3). Returns the record key.
    ///
    /// # Errors
    ///
    /// As [`ReceiveContext::put_record`].
    pub fn delete_record(
        &mut self,
        target: &RecordTarget,
        conditions: Vec<Condition>,
    ) -> Result<[u8; 32], AppError> {
        self.write_record(target, None, conditions)
    }

    /// Add an update or delete to the effect using a held record's key (Dispatch wire 6.2).
    /// The operation uses the signed blind from the held write. Pass `None` for a delete.
    ///
    /// # Errors
    ///
    /// As [`ReceiveContext::put_record`], or [`Refusal::Usage`] when no record is held at the key.
    pub fn write_held_record(
        &mut self,
        key: &[u8; 32],
        value: Option<&[u8]>,
        conditions: Vec<Condition>,
    ) -> Result<[u8; 32], AppError> {
        let held = self
            .records()
            .held(key, None)?
            .ok_or_else(|| Refusal::Usage("the app holds no record at this key".into()))?;
        let member = Collection::new(&held.collection, held.policy.clone());
        self.append_record(
            *key,
            &member,
            held.blinded_key,
            Some(&held),
            value,
            conditions,
        )
    }

    fn write_record(
        &mut self,
        target: &RecordTarget,
        value: Option<&[u8]>,
        conditions: Vec<Condition>,
    ) -> Result<[u8; 32], AppError> {
        let key = self.record_key(target)?;
        let member = &target.collection;
        let held = self.records().held(&key, Some(&target.natural_key))?;
        let natural = self.state.naming.record_blind(
            &member.id(&self.state.meta.identity, self.state.naming),
            &target.natural_key,
        );
        let blind = super::records::write_blind(held.as_ref(), Some(natural))?;
        self.append_record(key, member, blind, held.as_ref(), value, conditions)
    }

    /// A refused write adds nothing to the effect (Dispatch wire 6.2).
    fn append_record(
        &mut self,
        key: [u8; 32],
        member: &Collection,
        blind: [u8; 32],
        held: Option<&HeldRecord>,
        value: Option<&[u8]>,
        conditions: Vec<Condition>,
    ) -> Result<[u8; 32], AppError> {
        self.room()?;
        super::records::refuse_foreign_collection(self.protocols, self.name, member)?;
        if value.is_none() {
            self.protocols.check_delete(member)?;
        }
        super::records::refuse_non_json(value)?;
        if let Some(value) = value {
            let seen = self.record_seen(&key)?;
            super::records::refuse_unmarkable(
                self.protocols,
                self.state.meta.identity,
                self.state.naming,
                key,
                member,
                value,
                seen.as_deref(),
            )?;
        }
        if self.writes.records.iter().any(|(k, _)| *k == key) {
            return Err(
                Refusal::Usage("Dispatch wire 6.2: one write per record per batch".into()).into(),
            );
        }
        let (put, named) = match record_put(
            self.state.seal_ctx(),
            self.state.naming,
            self.state.own_doc.body().recovery_from,
            member,
            blind,
            value,
            held,
        ) {
            Ok(built) => built,
            Err(AppError::Refused(Refusal::NotNow(why))) => {
                self.writes.not_now = Some(why.clone());
                return Err(Refusal::NotNow(why).into());
            }
            Err(error) => return Err(error),
        };
        let conditions = super::records::with_named(conditions, named);
        self.writes.ops.push((conditions, OpKind::RecordPut(put)));
        self.writes.records.push((key, member.clone()));
        Ok(key)
    }

    /// Add a claim entry to the effect's batch, with `conditions`, and the deadline the app
    /// computes itself for the obligation (Dispatch wire 6.8). An `attempt` passes the checks
    /// of [`super::App::may_attempt`] first, and its proof is checked once the batch is
    /// applied (Dispatch wire 6.5 "Binding").
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] when the batch is full; [`Refusal::NotNow`] for an `attempt`
    /// while the app may not attempt.
    pub fn claim(
        &mut self,
        op: ClaimOp,
        conditions: Vec<Condition>,
        deadline: ObligationDeadline,
    ) -> Result<(), AppError> {
        self.room()?;
        if matches!(op.entry().kind, EntryKind::Attempt { .. }) && !self.may_attempt {
            return Err(
                Refusal::NotNow("Dispatch spec 12.4: the app makes no attempt now".into()).into(),
            );
        }
        let claim_key = op.entry().claim_key;
        self.writes.ops.push((conditions, op.kind()));
        if !self.writes.claims.contains(&claim_key) {
            self.writes.claims.push(claim_key);
        }
        self.writes.deadlines.retain(|(k, _)| *k != claim_key);
        self.writes.deadlines.push((claim_key, deadline));
        Ok(())
    }

    /// Add another operation to the effect's batch, as the protocol built it.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] when the batch is full, for a `record.put` or a claim entry,
    /// which go through [`ReceiveContext::put_record`] and [`ReceiveContext::claim`], or for
    /// `app.put`, `receive_key.put`, `key_bundle.put` or `cert.put`, which the app layer
    /// builds itself.
    pub fn op(&mut self, conditions: Vec<Condition>, kind: OpKind) -> Result<(), AppError> {
        self.room()?;
        super::batch::refuse_lifecycle_ops(std::iter::once(&kind))?;
        if matches!(kind, OpKind::RecordPut(_) | OpKind::Claim(_)) {
            return Err(Refusal::Usage(
                "a record write or claim entry goes through put_record or claim".into(),
            )
            .into());
        }
        self.writes.ops.push((conditions, kind));
        Ok(())
    }

    /// A write of the protocol's own local state, committed with the outcome.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] when the write would take this step's local writes past
    /// [`MAX_STEP_LOCAL_BYTES`] ([`local_writes_bytes`]): the write isn't added, and an
    /// effect the step then applies is stored and passed as too large
    /// ([`super::ParkReason::EffectTooLarge`]), never applied without it.
    pub fn local(&mut self, write: LocalWrite) -> Result<(), AppError> {
        let after = self
            .step_local_bytes()
            .saturating_add(local_writes_bytes(std::slice::from_ref(&write)));
        if after > MAX_STEP_LOCAL_BYTES {
            self.writes.over_local_bound = true;
            return Err(Refusal::Usage(format!(
                "a receive step writes at most {MAX_STEP_LOCAL_BYTES} bytes of local state"
            ))
            .into());
        }
        self.writes.local.push(write);
        Ok(())
    }

    /// Forget the processed pair of `msg_id` from `sender`, with the outcome: deleted in the
    /// step's commit, with its local writes, with [`super::Outcome::Apply`] or
    /// [`super::Outcome::Consume`], as they are. For a protocol that gives up what an earlier message brought, so that a
    /// re-sent copy of it is delivered again from the next read on (`forget.rs`); the
    /// protocol must then not apply that copy twice itself, since the message's sender can
    /// replay it at will, every copy delivered (Dispatch spec 11). Returns whether a pair is held:
    /// one that isn't, another sender's or an unknown `msg_id`, is a no-op, and so is the
    /// message of this step, whose pair is not yet held. Ordinary stored inputs without a
    /// pair stay stored and permit local writes; pending or uncertain effects still refuse.
    ///
    /// The keys a forget deletes count against [`MAX_STEP_LOCAL_BYTES`] with the step's
    /// local writes, each as a delete of its key would ([`local_writes_bytes`]).
    ///
    /// # Errors
    ///
    /// [`Refusal::NotNow`] while the message's effect is kept to be sent, or an entry stored
    /// locally holds its pair or an uncertain effect; [`Refusal::Usage`] when another
    /// registered protocol owns the message kind, or when the forget would take the step past
    /// [`MAX_STEP_LOCAL_BYTES`], as for [`ReceiveContext::local`]: nothing is added, and an
    /// effect the step then applies is stored and passed as too large; a store failure.
    pub fn forget_processed(&mut self, sender: [u8; 32], msg_id: &str) -> Result<bool, AppError> {
        let processed = self
            .app_get(&super::state::key::processed(&sender, msg_id))?
            .map(|bytes| super::state::decode::<super::state::Processed>(&bytes))
            .transpose()?;
        super::forget::check_owner(self.protocols, self.name, processed.as_ref())?;
        let Some(keys) = super::forget::held_pair(self.state.feed, &sender, msg_id, processed)?
        else {
            return Ok(false);
        };
        let new: Vec<String> = keys
            .into_iter()
            .filter(|key| !self.writes.forget.contains(key))
            .collect();
        let after = self
            .step_local_bytes()
            .saturating_add(super::forget::forget_bytes(&new));
        if after > MAX_STEP_LOCAL_BYTES {
            self.writes.over_local_bound = true;
            return Err(Refusal::Usage(format!(
                "a receive step writes at most {MAX_STEP_LOCAL_BYTES} bytes of local state"
            ))
            .into());
        }
        self.writes.forget.extend(new);
        Ok(true)
    }

    /// What this step's local writes and forgets count against [`MAX_STEP_LOCAL_BYTES`].
    fn step_local_bytes(&self) -> usize {
        local_writes_bytes(&self.writes.local)
            .saturating_add(super::forget::forget_bytes(&self.writes.forget))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::state::Tx;
    use crate::app::tests::World;

    #[tokio::test]
    async fn test_history_reads_keep_pending_writes_and_read_ahead_apart() {
        let world = World::new();
        let mut app = world.join("reader").await;
        // An unregistered collection follows the cursor. A failed read can leave
        // the position in memory ahead of the one on disk.
        let collection = "other.items";
        let saved = app.history_view().told_of(collection).unwrap();
        app.state.cursor.seq = saved.seq + 1;
        let working = FeedPosition {
            generation: app.state.cursor.generation,
            seq: app.state.cursor.seq,
        };
        let key = [7; 32];
        let state = &app.state;
        app.history_index
            .note_absence(key, working, |a, b| state.received_order(a, b));
        let mut tx = Tx::new(app.session.ns());
        tx.put(key::CURSOR, &app.state.cursor).unwrap();
        // An undecodable pending claim must not shadow a committed claim read.
        tx.put(&claim_key_of(&key), &false).unwrap();
        tx.put(&deny_key(&key), &true).unwrap();
        let step = ReceiveContext::new(
            app.context_state(),
            &app.protocols,
            "sample",
            app.session.read_only(),
            app.session.ns(),
            false,
            &[],
            tx.pending_local(),
            tx.pending_writes(),
        );

        let history = app.history_view();
        assert_eq!(history.key_found_absent(&key), Some(working));
        assert_eq!(history.told_of(collection).unwrap(), saved);
        assert!(step.claim_view(&key).unwrap().is_none());
        assert!(step.sender_disposition(&key).unwrap().blocked);
        let callback = step.records();
        assert_eq!(callback.key_found_absent(&key), None);
        assert_eq!(
            callback.record_data::<Cursor>(key::CURSOR).unwrap(),
            Some(app.state.cursor)
        );
        assert_eq!(callback.told_of(collection).unwrap(), saved);
        let feed = step.told(app.order.positions()).records();
        assert_eq!(feed.found_absent(collection, &key), None);
        assert_eq!(feed.told_of(collection).unwrap(), working);
    }
}
