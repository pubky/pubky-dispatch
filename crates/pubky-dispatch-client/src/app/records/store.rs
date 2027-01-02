//! Narrow read-only record store handle and certificate/care storage helpers
//! (Dispatch wire 6.2; Dispatch spec 8.2, 10.3).
//!
//! [`RecordStore`] bundles the read-only identity, naming, certificate, verification-cache,
//! protocol-registry, and store-reader handles needed by local record queries and index
//! maintenance without touching protocol callbacks, write acceptance state machines,
//! `DispatchClient`, or raw `StoreHandle`.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashSet};

use pubky_dispatch_core::enc::{b64, unb64_array, zbase32_encode};
use pubky_dispatch_core::ident::{NamingKey, collection_id};
use pubky_dispatch_core::keys::ScopeKeys;
use pubky_dispatch_core::ops::{OpKind, RecordPut, SignedOp};
use pubky_dispatch_core::records::{AppCert, AppRecord, IdentityDoc};
use pubky_dispatch_core::scopes::parent;
use pubky_dispatch_core::shared::ApplicationRef;
use pubky_dispatch_core::sig::SignedDoc;

use super::{
    CERT_PREFIX, COLLECTION_PREFIX, Collection, Evidence, ExpectedRecord, HeldRecord, HeldRow,
    LIST_AT, LIST_DUE, ListDue, ListProgress, ObservationSource, SharedRecord, care_key, cert_key,
    collection_prefix, pending_name_key, record_key_of, store_corrupt,
};
use crate::app::checked::CheckedWrites;
use crate::app::order::FeedOrder;
use crate::app::protocols::ProtocolSet;
use crate::app::state::{DutyEpoch, Meta, Reader, Tx};
use crate::app::uploaded;
use crate::app::{AppError, FeedPosition};
use crate::client::answers::SharedRecordView;

/// Duty counter and epoch needed by narrow local transitions that stage a duty in `tx`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DutyCursor {
    pub(crate) next: u64,
    pub(crate) epoch: DutyEpoch,
}

impl DutyCursor {
    pub(crate) const fn new(next: u64, epoch: DutyEpoch) -> Self {
        Self { next, epoch }
    }
}

/// Narrow read-only record store handle supplying identity, naming, certificate,
/// verification-cache, protocol-registry, and read-only storage access.
pub(crate) struct RecordStore<'a> {
    pub(crate) reader: &'a Reader,
    pub(crate) meta: &'a Meta,
    pub(crate) own_doc: &'a IdentityDoc,
    pub(crate) naming: &'a NamingKey,
    pub(crate) cert: &'a AppCert,
    pub(crate) checked: &'a CheckedWrites,
    pub(crate) protocols: &'a ProtocolSet,
}

impl<'a> RecordStore<'a> {
    /// Assemble a narrow read-only record store view from disjoint state fields.
    pub(crate) fn new(
        reader: &'a Reader,
        meta: &'a Meta,
        own_doc: &'a IdentityDoc,
        naming: &'a NamingKey,
        cert: &'a AppCert,
        checked: &'a CheckedWrites,
        protocols: &'a ProtocolSet,
    ) -> Self {
        Self {
            reader,
            meta,
            own_doc,
            naming,
            cert,
            checked,
            protocols,
        }
    }

    /// Opaque collection ID for `name` under this identity and naming key.
    pub(crate) fn collection_id(&self, name: &str) -> [u8; 32] {
        collection_id(&self.meta.identity, self.naming, name)
    }

    /// Total delivery order of `(generation, seq)` under this identity's document.
    pub(crate) fn feed_order(&self, generation: u64, seq: u64) -> FeedOrder {
        FeedOrder::new(
            self.own_doc.generation(),
            self.own_doc.body().recovery_from,
            generation,
            seq,
        )
    }

    /// Verified order between two received positions, when comparable.
    pub(crate) fn received_order(&self, a: FeedPosition, b: FeedPosition) -> Option<Ordering> {
        self.feed_order(a.generation, a.seq)
            .received_order(self.feed_order(b.generation, b.seq))
    }

    /// Whether `at` covers `earlier` in received order.
    pub(crate) fn covers(&self, at: FeedPosition, earlier: FeedPosition) -> bool {
        FeedOrder::covers(
            self.own_doc.generation(),
            self.own_doc.body().recovery_from,
            at,
            earlier,
        )
    }

    /// Whether `at` in the current generation covers `upload`.
    pub(crate) fn covers_upload(&self, at: FeedPosition, upload: FeedPosition) -> bool {
        at.generation == self.meta.generation && self.covers(at, upload)
    }

    /// Whether `at` covers every optional upload position in `uploads`.
    pub(crate) fn covers_uploads(
        &self,
        at: FeedPosition,
        uploads: [Option<FeedPosition>; 2],
    ) -> bool {
        uploads
            .into_iter()
            .flatten()
            .all(|upload| self.covers_upload(at, upload))
    }

    /// Whether an answer at `at` covers `held`'s observation and selected base within the read
    /// scope of `self.cert` (Dispatch wire 7.4.9).
    pub(crate) fn covers_record_base(&self, held: &HeldRecord, at: FeedPosition) -> bool {
        let (_, selected, _) = held.base_write();
        at.generation == self.meta.generation
            && self.cert.holds_scope(&held.policy.read_scope)
            && self.covers(at, held.observed)
            && self.covers(
                at,
                FeedPosition {
                    generation: held.applied.generation,
                    seq: held.applied.seq,
                },
            )
            && self.covers(
                at,
                FeedPosition {
                    generation: selected.generation,
                    seq: selected.seq,
                },
            )
    }

    /// Registered collection matching `put`'s collection ID and policy.
    pub(crate) fn collection_of(&self, put: &RecordPut) -> Option<Collection> {
        self.protocols
            .collections()
            .into_iter()
            .find(|c| {
                c.id(&self.meta.identity, self.naming) == put.collection && c.admits(&put.policy)
            })
            .map(|c| Collection::new(&c.name, put.policy.clone()))
    }

    /// The registered protocol other than `name` that the record `put` writes belongs to.
    pub(crate) fn foreign_put(&self, name: &str, put: &RecordPut) -> Option<String> {
        let collection = self
            .protocols
            .collections()
            .into_iter()
            .find(|c| c.id(&self.meta.identity, self.naming) == put.collection)
            .map(|c| c.name);
        self.protocols
            .foreign_owner(name, collection.as_deref(), &put.policy.read_scope)
            .map(str::to_owned)
    }

    /// Whether `collection` and its policy are registered by any protocol.
    pub(crate) fn collection_of_name(&self, collection: &Collection) -> bool {
        self.protocols
            .collections()
            .iter()
            .any(|c| c.name == collection.name && c.admits(&collection.policy))
    }

    /// Upload minimum owed for `collection`'s owner in `listing`, if any.
    pub(crate) fn upload_for_collection(
        &self,
        collection: &str,
        due: Option<ListDue>,
    ) -> Option<FeedPosition> {
        let due = due?;
        let owner = self.protocols.of_collection(collection)?;
        due.upload.filter(|_| due.at(&owner.name).is_some())
    }

    /// Validate a loaded [`HeldRecord`] against registered protocols and naming key.
    pub(crate) fn check_held(
        &self,
        key: &[u8; 32],
        held: Option<HeldRecord>,
        natural: Option<&[u8]>,
    ) -> Result<Option<HeldRecord>, AppError> {
        HeldRecord::registered(
            held,
            key,
            &self.meta.identity,
            self.naming,
            self.protocols,
            natural,
            self.checked,
        )
    }

    /// Load and validate the held record at `key`, optionally checking `natural`.
    pub(crate) async fn held_for(
        &self,
        key: &[u8; 32],
        natural: Option<&[u8]>,
    ) -> Result<Option<HeldRecord>, AppError> {
        self.check_held(key, self.reader.get(&record_key_of(key)).await?, natural)
    }

    /// Load and validate the held record at `key` through `tx`'s staged overlay.
    pub(crate) async fn held_in(
        &self,
        key: &[u8; 32],
        tx: &Tx,
    ) -> Result<Option<HeldRecord>, AppError> {
        self.check_held(
            key,
            self.reader.get_in_tx(&record_key_of(key), tx).await?,
            None,
        )
    }

    /// The collection of the record held at `key`, as its write named it.
    pub(crate) async fn held_collection(
        &self,
        key: &[u8; 32],
    ) -> Result<Option<Collection>, AppError> {
        Ok(self
            .held_for(key, None)
            .await?
            .map(|held| Collection::new(&held.collection, held.policy)))
    }

    /// Index rows of every record held in `collection`.
    pub(in crate::app) async fn held_rows(
        &self,
        collection: &str,
    ) -> Result<Vec<([u8; 32], HeldRow)>, AppError> {
        let index = collection_prefix(&self.collection_id(collection));
        let rows = self.reader.scan(&index).await?.into_iter();
        rows.map(|(rest, row)| Ok((unb64_array(&rest).map_err(|_| store_corrupt())?, row)))
            .collect()
    }

    /// Read scopes of all records held in `collection`.
    pub(crate) async fn read_scopes_of(
        &self,
        collection: &str,
    ) -> Result<BTreeSet<String>, AppError> {
        let rows = self.held_rows(collection).await?.into_iter();
        Ok(rows.map(|(_, row)| row.read_scope).collect())
    }

    /// Stage `held` as the record at `key` together with its collection index row (`recc/`),
    /// sub-scope tracking, and care-list entry when needed.
    pub(crate) async fn put_held(
        &self,
        tx: &mut Tx,
        key: &[u8; 32],
        held: &HeldRecord,
    ) -> Result<(), AppError> {
        tx.put(&record_key_of(key), held)?;
        let collection_id = self.collection_id(&held.collection);
        let index = collection_prefix(&collection_id);
        tx.put(&format!("{index}{}", b64(key)), &held.row())?;
        let scope = &held.policy.read_scope;
        if parent(scope).is_some() {
            tx.sub_scopes.push((held.collection.clone(), scope.clone()));
        }
        if held.needs_care(self.protocols) || held.waits_for_file(self.protocols) {
            set_care(self.reader, &collection_id, key, true, tx).await?;
        }
        Ok(())
    }

    /// Read every held record of `collection` from storage without reading the Dispatch.
    pub(crate) async fn records_of(&self, collection: &str) -> Result<Vec<SharedRecord>, AppError> {
        let rows = self.held_rows(collection).await?;
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for (key, row) in rows {
            let held = self
                .reader
                .get::<HeldRecord>(&record_key_of(&key))
                .await?
                .ok_or_else(store_corrupt)?;
            held.check_index(collection, &row)?;
            if let Some(held) = self.check_held(&key, Some(held), None)? {
                out.push(held.shared(&key, false, self.protocols));
            }
        }
        read_divergence(self.reader, &mut out).await?;
        Ok(out)
    }

    /// Read records of `collection` listed for care (and those waiting for a history file), paired
    /// with whether each only waits for a file.
    pub(crate) async fn records_listed_for_care(
        &self,
        collection: &str,
    ) -> Result<Vec<(SharedRecord, bool)>, AppError> {
        let list = care_key(&self.collection_id(collection));
        let Some(count) = self.reader.get::<u64>(&list).await? else {
            return Ok(Vec::new());
        };
        let rows = self.reader.scan::<()>(&format!("{list}/")).await?;
        if count == 0 || u64::try_from(rows.len()).ok() != Some(count) {
            return Err(store_corrupt());
        }
        let mut out = Vec::with_capacity(rows.len());
        let mut only_waits = Vec::with_capacity(rows.len());
        for (rest, ()) in rows {
            let key = unb64_array::<32>(&rest).map_err(|_| store_corrupt())?;
            let held = self
                .reader
                .get::<HeldRecord>(&record_key_of(&key))
                .await?
                .filter(|held| held.collection == collection)
                .ok_or_else(store_corrupt)?;
            if let Some(held) = self.check_held(&key, Some(held), None)? {
                let (needs_care, waits) = (
                    held.needs_care(self.protocols),
                    held.waits_for_file(self.protocols),
                );
                only_waits.push(waits && !needs_care);
                out.push(held.shared(&key, false, self.protocols));
            }
        }
        read_divergence(self.reader, &mut out).await?;
        Ok(out.into_iter().zip(only_waits).collect())
    }

    /// Upload minimum owed for `collection`'s listing, if any.
    pub(crate) async fn listing_upload(
        &self,
        collection: &str,
    ) -> Result<Option<FeedPosition>, AppError> {
        Ok(self.upload_for_collection(collection, self.reader.get(LIST_DUE).await?))
    }

    /// Per-key and per-collection upload minimums for `(key, collection)`.
    pub(crate) async fn record_uploads(
        &self,
        key: &[u8; 32],
        collection: &Collection,
    ) -> Result<[Option<FeedPosition>; 2], AppError> {
        Ok([
            uploaded::record_upload(self.reader, key).await?,
            self.listing_upload(&collection.name).await?,
        ])
    }

    /// Whether `source` at `(applied, observed)` covers all upload minimums owed for
    /// `(key, collection)` through `tx`'s staged overlay.
    pub(super) async fn record_source_current(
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
            ObservationSource::Applied => Some(FeedPosition {
                generation: applied.generation,
                seq: applied.seq,
            }),
            ObservationSource::Reopened => Some(observed),
        };
        let current = if let Some(at) = at.filter(|at| at.generation == self.meta.generation) {
            let listing = self.reader.get_in_tx::<ListDue>(LIST_DUE, tx).await?;
            self.covers_uploads(
                at,
                [
                    uploaded::record_upload_in(self.reader, key, tx).await?,
                    self.upload_for_collection(collection, listing),
                ],
            )
        } else {
            false
        };
        Ok(current)
    }

    /// Whether the local held record already matches `view` with coverage past `upload`.
    pub(crate) async fn upload_view_already_held(
        &self,
        view: &SharedRecordView,
        upload: FeedPosition,
        tx: &Tx,
    ) -> Result<bool, AppError> {
        let Some(held) = self.held_in(&view.key, tx).await? else {
            return Ok(false);
        };
        let divergent = uploaded::is_divergent(self.reader, &view.key).await?;
        Ok(self.covers_upload(held.observed, upload)
            && held.op == view.op
            && held.applied == view.revision
            && held.base_write().1 == view.revision
            && divergent == view.divergent)
    }

    /// Collection of `put` as held, registered, or named while building an own write.
    pub(crate) async fn collection_for_write(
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
            .reader
            .get::<String>(&pending_name_key(&put.key))
            .await?
            .map(|name| Collection::new(&name, put.policy.clone())))
    }

    /// Protocol owning the record at `key`, checking held state and pending name through `tx`.
    pub(crate) async fn record_protocol_in(
        &self,
        key: &[u8; 32],
        tx: &Tx,
    ) -> Result<Option<String>, AppError> {
        let collection = match self.held_in(key, tx).await? {
            Some(held) => Some(held.collection),
            None => {
                self.reader
                    .get_in_tx::<String>(&pending_name_key(key), tx)
                    .await?
            }
        };
        Ok(collection.and_then(|name| {
            self.protocols
                .of_collection(&name)
                .map(|owner| owner.name.clone())
        }))
    }

    /// Protocol owning the committed record at `key`, if known.
    pub(crate) async fn record_protocol(&self, key: &[u8; 32]) -> Result<Option<String>, AppError> {
        if let Some(held) = self.held_for(key, None).await? {
            return Ok(self
                .protocols
                .of_collection(&held.collection)
                .map(|owner| owner.name.clone()));
        }
        let name = self.reader.get::<String>(&pending_name_key(key)).await?;
        Ok(name.and_then(|name| {
            self.protocols
                .of_collection(&name)
                .map(|owner| owner.name.clone())
        }))
    }

    /// Protocol owning the collection targeted by `evidence` / `expect` / `shown_key`.
    pub(super) async fn write_protocol(
        &self,
        evidence: &Evidence<'_>,
        expect: Option<ExpectedRecord<'_>>,
        shown_key: &[u8; 32],
        tx: &Tx,
    ) -> Result<Option<String>, AppError> {
        if let Some(target) = expect {
            return Ok(self
                .protocols
                .of_collection(&target.collection.name)
                .map(|owner| owner.name.clone()));
        }
        if let Some(name) = self.record_protocol_in(shown_key, tx).await? {
            return Ok(Some(name));
        }
        let named = SignedOp::peek(evidence.op).ok().and_then(|op| {
            if let OpKind::RecordPut(put) = &op.body().kind {
                self.collection_of(put)
            } else {
                None
            }
        });
        Ok(named.and_then(|collection| {
            self.protocols
                .of_collection(&collection.name)
                .map(|owner| owner.name.clone())
        }))
    }

    /// Read the held record at `key` with its divergence flag without reading the Dispatch.
    pub(super) async fn shared_record_for(
        &self,
        key: &[u8; 32],
        natural: Option<&[u8]>,
    ) -> Result<Option<SharedRecord>, AppError> {
        let Some(held) = self.held_for(key, natural).await? else {
            return Ok(None);
        };
        Ok(Some(held.shared(
            key,
            uploaded::is_divergent(self.reader, key).await?,
            self.protocols,
        )))
    }

    /// How far the listing of the collections got (`list_at`), or a fresh progress tracker.
    pub(super) async fn owed_listing_progress(&self) -> Result<ListProgress, AppError> {
        let saved = self.reader.get(LIST_AT).await?;
        let held = self.reader.scan::<HeldRow>(COLLECTION_PREFIX).await?;
        Ok(ListProgress::for_reader(
            saved,
            self.cert.hash(),
            self.meta.generation,
            held.into_iter().any(|(_, row)| row.live),
        ))
    }

    /// The collections of protocol `name` this certificate reads, ordered for listing.
    pub(super) fn readable_collections(&self, name: &str) -> Vec<Collection> {
        let collections = self
            .protocols
            .get(name)
            .map(|protocol| protocol.collections())
            .unwrap_or_default();
        self.to_list(collections)
    }

    /// Readable subset of `collections`, with history records last (Dispatch spec 10.4).
    pub(super) fn to_list(&self, collections: Vec<Collection>) -> Vec<Collection> {
        let histories = self.protocols.history_collections();
        let mut readable: Vec<_> = collections
            .into_iter()
            .filter(|c| c.readable_by(self.cert))
            .collect();
        readable.sort_by_key(|c| histories.contains(&c.name));
        readable
    }

    /// Whether a readable collection member lacks its current scope key (Dispatch spec 3.5).
    pub(super) fn listing_lacks_keys(
        &self,
        scope_keys: &ScopeKeys,
        collections: &[Collection],
    ) -> bool {
        let epoch = self.own_doc.data_epoch();
        collections.iter().any(|collection| {
            collection.any_read_scope(self.cert, |scope| {
                self.protocols.has_keys(scope) && scope_keys.get(epoch, scope).is_none()
            })
        })
    }

    /// Whether a live record left out of a listing may have missed its delete behind `unlinked`
    /// (Dispatch spec 8.3).
    pub(super) async fn may_miss_delete(
        &self,
        key: &[u8; 32],
        unlinked: FeedPosition,
    ) -> Result<bool, AppError> {
        Ok(self.held_for(key, None).await?.is_some_and(|held| {
            held.live()
                && !held.gone
                && held.live_in.is_none()
                && !self.protocols.has_history(&held.collection, &held.policy)
                && self.cert.holds_scope(&held.policy.read_scope)
                && self.covers(unlinked, held.observed)
        }))
    }
}

/// The protocol owning `collection`, or all registered protocols when unnamed.
pub(crate) fn owners_of_collection(protocols: &ProtocolSet, collection: &str) -> Vec<String> {
    match protocols.of_collection(collection) {
        Some(owner) => vec![owner.name.clone()],
        None => protocols.names(),
    }
}

/// List record `key` of `collection_id` among those needing care, or take it off, maintaining
/// the care count across `tx`'s staged overlay.
pub(crate) async fn set_care(
    reader: &Reader,
    collection_id: &[u8; 32],
    key: &[u8; 32],
    needed: bool,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let list = care_key(collection_id);
    let row = format!("{list}/{}", b64(key));
    let listed = match tx.pending_state(&row) {
        Some(listed) => listed,
        None => reader.exists(&row).await?,
    };
    if listed == needed {
        return Ok(());
    }
    let count = reader.get_in_tx::<u64>(&list, tx).await?.unwrap_or(0);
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

/// Populate `divergent` on each record in `records` (one lookup for a single record, one scan
/// for multiple).
pub(crate) async fn read_divergence(
    reader: &Reader,
    records: &mut [SharedRecord],
) -> Result<(), AppError> {
    match records {
        [] => {}
        [record] => record.divergent = uploaded::is_divergent(reader, &record.key).await?,
        [_, _, ..] => {
            let mut marks = HashSet::new();
            reader
                .scan_bytes_each(uploaded::DIVERGENT_PREFIX, |key, _| {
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

/// Stage an own app's certificate for future write verification.
pub(crate) fn keep_cert(cert: &AppCert, tx: &mut Tx) -> Result<(), AppError> {
    tx.put(&cert_key(&cert.app_id(), &cert.hash()), cert.signed())
}

/// Stage the verified certificate from an `app.put` feed record.
pub(crate) fn feed_app_record(
    identity: &[u8; 32],
    record: &SignedDoc,
    tx: &mut Tx,
) -> Result<(), AppError> {
    if let Ok(record) = AppRecord::verify(record, identity) {
        keep_cert(record.cert(), tx)?;
    }
    Ok(())
}

/// Certificates of `app_id` staged in `tx` before commit (deduplicated by store key).
pub(crate) fn pending_certs(
    identity: [u8; 32],
    checked: &CheckedWrites,
    tx: &Tx,
    app_id: &[u8; 16],
) -> Vec<AppCert> {
    let prefix = format!("{CERT_PREFIX}{}/", zbase32_encode(app_id));
    let mut seen: Vec<&[u8]> = Vec::new();
    let mut certs = Vec::new();
    for write in tx.pending_writes() {
        if let crate::store::Write::Put { key, value, .. } = write
            && key.starts_with(prefix.as_bytes())
            && !seen.contains(&key.as_slice())
        {
            seen.push(key);
            if let Ok(signed) = crate::app::state::decode::<SignedDoc>(value)
                && let Ok(cert) = checked.cert(&signed, &identity)
            {
                certs.push(cert);
            }
        }
    }
    certs
}

/// Stored verified certificates for `app_id`.
pub(crate) async fn kept_certs(
    reader: &Reader,
    identity: [u8; 32],
    checked: &CheckedWrites,
    app_id: &[u8; 16],
) -> Result<Vec<AppCert>, AppError> {
    certs_under(
        reader,
        identity,
        checked,
        &format!("{CERT_PREFIX}{}/", zbase32_encode(app_id)),
    )
    .await
}

/// Stored verified certificates under `prefix`.
pub(crate) async fn certs_under(
    reader: &Reader,
    identity: [u8; 32],
    checked: &CheckedWrites,
    prefix: &str,
) -> Result<Vec<AppCert>, AppError> {
    Ok(reader
        .scan::<SignedDoc>(prefix)
        .await?
        .into_iter()
        .filter_map(|(_, signed)| checked.cert(&signed, &identity).ok())
        .collect())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pubky_dispatch_core::ident::Policy;
    use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
    use pubky_dispatch_core::ops::RecordVersion;
    use pubky_dispatch_core::records::{AppCertBody, AppRecordBody};

    use super::*;
    use crate::app::records::RecordContent;
    use crate::store::{MemoryStore, StoreHandle};

    #[tokio::test]
    async fn test_cert_store_pending_dedup_kept_scan_and_read_divergence_without_app() {
        let id_key = IdentityKey::from_secret([41; 32]);
        let other_id = IdentityKey::from_secret([42; 32]);
        let app_keys = AppKeys::from_secrets([43; 32], [44; 32]);
        let other_app = AppKeys::from_secrets([45; 32], [46; 32]);
        let cert_1 = AppCert::issue(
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
        let cert_2 = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                200,
                20_000,
            ),
        )
        .unwrap();
        let wrong_id_cert = AppCert::issue(
            &other_id,
            AppCertBody::new(
                other_id.public(),
                other_app.signing_public(),
                other_app.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let app_rec =
            AppRecord::sign(&app_keys, AppRecordBody::new(&cert_2, Vec::new(), 200)).unwrap();
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/store-test", store.clone());
        let checked = CheckedWrites::default();

        // Pending cert extraction deduplicates repeated puts, ignores corrupt blobs and
        // certificates signed by another identity, and picks up verified `feed_app_record` certs.
        let mut tx = Tx::new("client/store-test");
        keep_cert(&cert_1, &mut tx).unwrap();
        keep_cert(&cert_1, &mut tx).unwrap();
        feed_app_record(&id_key.public(), app_rec.signed(), &mut tx).unwrap();
        tx.put(
            &format!("{CERT_PREFIX}{}/bad", zbase32_encode(&cert_1.app_id())),
            &"not-a-signed-doc",
        )
        .unwrap();
        tx.put(
            &cert_key(&cert_1.app_id(), &wrong_id_cert.hash()),
            wrong_id_cert.signed(),
        )
        .unwrap();

        let pending = pending_certs(id_key.public(), &checked, &tx, &cert_1.app_id());
        let mut pending_hashes: Vec<_> = pending.iter().map(AppCert::hash).collect();
        pending_hashes.sort();
        let mut expected = [cert_1.hash(), cert_2.hash()];
        expected.sort();
        assert_eq!(pending_hashes, expected);

        tx.commit(&store).await.unwrap();
        // Committed `kept_certs` skips the wrong-identity cert; corrupt key stays separate so
        // store scan under the valid prefix returns both verified certs.
        let mut tx_clean = Tx::new("client/store-test");
        tx_clean
            .delete(&format!(
                "{CERT_PREFIX}{}/bad",
                zbase32_encode(&cert_1.app_id())
            ))
            .unwrap();
        tx_clean.commit(&store).await.unwrap();

        let kept = kept_certs(&reader, id_key.public(), &checked, &cert_1.app_id())
            .await
            .unwrap();
        let mut kept_hashes: Vec<_> = kept.iter().map(AppCert::hash).collect();
        kept_hashes.sort();
        assert_eq!(kept_hashes, expected);

        // `read_divergence` handles empty, single-record lookup, and multi-record scan paths.
        let k1 = [1u8; 32];
        let k2 = [2u8; 32];
        let mut tx_div = Tx::new("client/store-test");
        tx_div.put(&uploaded::divergent_key(&k2), &()).unwrap();
        tx_div.commit(&store).await.unwrap();

        let sample = |key: [u8; 32]| SharedRecord {
            key,
            collection: "sample".into(),
            policy: Policy::new("sample", &["sample"]),
            version: RecordVersion::new(1, 1),
            authenticated: true,
            writer: cert_1.app_id(),
            written_at_ms: Some(100),
            content: RecordContent::Value(br#"{}"#.to_vec()),
            doubtful: false,
            flagged: false,
            not_taken: false,
            may_be_deleted: false,
            deleted: false,
            deleted_as_held: false,
            different_write_at_held_version: false,
            divergent: false,
        };
        read_divergence(&reader, &mut []).await.unwrap();

        let mut single = [sample(k2)];
        read_divergence(&reader, &mut single).await.unwrap();
        assert!(single[0].divergent);

        let mut both = [sample(k1), sample(k2)];
        read_divergence(&reader, &mut both).await.unwrap();
        assert!(!both[0].divergent);
        assert!(both[1].divergent);
    }
}
