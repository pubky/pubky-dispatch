//! Current collection membership across a bounded listing and subsequent writes
//! (Dispatch spec 8.2, 8.3, 10.3; Dispatch wire 7.4.9).

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::ops::Bound::{Excluded, Included, Unbounded};

use pubky_dispatch_core::ops::Position;

use super::store::RecordStore;
use super::*;
use crate::app::chain::ChainView;
use crate::app::context::RecordView;
use crate::app::feed::ReadCoverage;
use crate::app::state::Cursor;
use crate::client::answers::RecordPage;

const PAGES_PREFIX: &str = "clpage/";
const WRITES_PREFIX: &str = "clwrite/";

/// Note what the app saw of the record at `key` at `at`, unless it saw something of it later in
/// the feed. After a move or a service key change the feed goes on with items of the earlier
/// generation, so `at` needn't be of the one the app follows: who reads the note says which
/// positions count.
pub(super) async fn observe_member(
    records: &RecordStore<'_>,
    id: &[u8; 32],
    key: &[u8; 32],
    at: FeedPosition,
    member: Member,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let path = format!("{WRITES_PREFIX}{}/{}", b64(id), b64(key));
    if let Some(old) = records.reader.get_in_tx::<Observation>(&path, tx).await?
        && (records.received_order(old.at, at) == Some(Ordering::Greater)
            || (old.at == at && old.member == member))
    {
        return Ok(());
    }
    tx.put(&path, &Observation { at, member })
}

pub(super) fn clear_on_leave(tx: &mut Tx) -> Result<(), AppError> {
    tx.delete_prefixes(&[PAGES_PREFIX, WRITES_PREFIX])
}

/// The readable records of one collection after a completed feed read, including
/// subsequent local writes. A decision requiring every value must wait while any
/// key in `uncertain_keys` remains unresolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrentCollection {
    /// The account whose records were read.
    pub identity: [u8; 32],
    /// The final feed position covered by the read.
    pub through: Position,
    /// The verified chain head returned with that feed page.
    pub head: SignedHead,
    /// Current, readable live values in the requested policy.
    pub live: Vec<SharedRecord>,
    /// Current members whose contents or ordering could not be verified.
    pub uncertain_keys: Vec<[u8; 32]>,
}

/// Outcome of reading a collection's stored inventory pages and write observations.
pub(super) enum InventoryRead {
    /// Complete baseline assembled from inventory pages and subsequent writes.
    Ready(Box<CurrentCollection>),
    /// Baseline is not yet ready (owner behind, listing due, or unread uploads pending).
    NotReady,
    /// Baseline page missing or stale; schedule a bounded listing for the owning protocol.
    NeedsListing(String),
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Member {
    Shown(#[serde(with = "revision_serde")] ApplicationRef),
    Uncertain,
    Absent,
}

#[derive(Serialize, Deserialize)]
pub(super) struct ListedMember {
    #[serde(with = "serde_b64")]
    key: [u8; 32],
    pub(super) member: Member,
}

impl Member {
    /// What reading the write `shown` says of its record. A delete the app keeps its copy over
    /// takes the record out of the collection.
    fn read(shown: ApplicationRef, read: WriteRead) -> Self {
        match read {
            WriteRead::Taken | WriteRead::Equal => Self::Shown(shown),
            WriteRead::KeptCopy => Self::Absent,
            _ => Self::Uncertain,
        }
    }
}

impl ListedMember {
    pub(super) fn new(
        view: &SharedRecordView,
        id: &[u8; 32],
        read: WriteRead,
        covers: bool,
    ) -> Self {
        let member = if covers && view.collection == *id {
            Member::read(view.revision, read)
        } else {
            Member::Uncertain
        };
        Self {
            key: view.key,
            member,
        }
    }
}

/// A listing says what is present, including absence, over just its key range.
/// Each range has its own position since writes can occur between pages.
#[derive(Serialize, Deserialize)]
struct InventoryPage {
    #[serde(with = "serde_b64")]
    cert: [u8; 32],
    at: FeedPosition,
    next: Option<String>,
    members: Vec<ListedMember>,
    complete: bool,
}

#[derive(Serialize, Deserialize)]
struct Observation {
    at: FeedPosition,
    member: Member,
}

/// Where a write of the record at `key` of `collection` was that the app didn't take, `None` where
/// it took the last one it saw.
pub(in crate::app) fn uncertain_write(
    cx: &RecordView<'_>,
    collection: &str,
    key: &[u8; 32],
) -> Result<Option<FeedPosition>, AppError> {
    let id = cx.collection_id(collection);
    let last =
        cx.record_data::<Observation>(&format!("{WRITES_PREFIX}{}/{}", b64(&id), b64(key)))?;
    let uncertain = last.filter(|last| last.member == Member::Uncertain);
    Ok(uncertain.map(|last| last.at))
}

/// Stage one verified inventory page snapshot for `collection` in `tx`.
#[allow(clippy::too_many_arguments)]
pub(super) fn keep_inventory_page(
    records: &RecordStore<'_>,
    told: impl Fn(&str) -> (u64, u64),
    cursor: Cursor,
    chain: Option<&ChainView>,
    collection: &Collection,
    after: Option<[u8; 32]>,
    page: &RecordPage,
    members: Vec<ListedMember>,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let prefix = format!(
        "{PAGES_PREFIX}{}/",
        b64(&collection.id(&records.meta.identity, records.naming))
    );
    let after = after.as_ref().map(|key| b64(key)).unwrap_or_default();
    if after.is_empty() {
        tx.delete_prefix(&prefix)?;
    }
    let next = page.next.as_ref().map(|key| b64(key));
    let mut previous = after.clone();
    let ordered = members.iter().all(|entry| {
        let key = b64(&entry.key);
        let advances = key > previous;
        previous = key;
        advances
    }) && next
        .as_ref()
        .is_none_or(|next| !members.is_empty() && *next == previous);
    // An old listing can supply historical writes. Its omissions cannot fill a
    // gap that extends past its snapshot or past the chain head it came with.
    let covers_owner = records
        .protocols
        .of_collection(&collection.name)
        .is_some_and(|owner| {
            let (generation, seq) = told(&owner.name);
            generation == page.head.generation && seq <= page.seq
        });
    let current = page.head.generation == cursor.generation
        && page.seq >= cursor.seq.max(page.head.seq)
        && chain.is_some_and(|chain| {
            chain.newest == Some(page.head) && chain.verified_seq() <= page.head.seq
        });
    tx.put(
        &format!("{prefix}{after}"),
        &InventoryPage {
            cert: records.cert.hash(),
            at: position(page.head.generation, page.seq),
            next,
            members,
            complete: ordered && covers_owner && current,
        },
    )
}

/// Record a feed write's observed collection membership in `tx` when `put.collection` belongs
/// to a registered collection.
pub(super) async fn observe_collection_write(
    records: &RecordStore<'_>,
    put: &RecordPut,
    envelope: &ChainEnvelope,
    read: WriteRead,
    tx: &mut Tx,
) -> Result<(), AppError> {
    if !records
        .protocols
        .collections()
        .iter()
        .any(|c| c.id(&records.meta.identity, records.naming) == put.collection)
    {
        return Ok(());
    }
    let at = position(envelope.generation, envelope.seq);
    let shown = ApplicationRef {
        generation: at.generation,
        seq: at.seq,
        item_hash: envelope.item_hash,
    };
    observe_member(
        records,
        &put.collection,
        &put.key,
        at,
        Member::read(shown, read),
        tx,
    )
    .await
}

/// Read the stored inventory pages and write observations of `collection` as of `coverage`.
pub(super) async fn read_current_collection(
    records: &RecordStore<'_>,
    coverage: &ReadCoverage,
    owner: &str,
    told: (u64, u64),
    collection: &Collection,
) -> Result<InventoryRead, AppError> {
    let (generation, seq) = told;
    if generation != coverage.through.generation
        || seq < coverage.through.seq
        || records
            .reader
            .get::<ListDue>(LIST_DUE)
            .await?
            .is_some_and(|due| due.at(owner).is_some())
        || super::super::uploaded::collection_reread_pending(records, collection).await?
    {
        return Ok(InventoryRead::NotReady);
    }
    let id = b64(&collection.id(&coverage.identity, records.naming));
    let changes: BTreeMap<_, _> = records
        .reader
        .scan::<Observation>(&format!("{WRITES_PREFIX}{id}/"))
        .await?
        .into_iter()
        .collect();
    let mut live = Vec::new();
    let mut uncertain_keys = Vec::new();
    let mut after = String::new();
    loop {
        let page = records
            .reader
            .get::<InventoryPage>(&format!("{PAGES_PREFIX}{id}/{after}"))
            .await?;
        let Some(page) = page.filter(|page| {
            page.complete && page.cert == coverage.cert && page.at.generation == generation
        }) else {
            return Ok(InventoryRead::NeedsListing(owner.to_owned()));
        };
        if page.at.seq > coverage.through.seq {
            return Ok(InventoryRead::NotReady);
        }
        if page.next.as_ref().is_some_and(|next| next <= &after) {
            return Err(store_corrupt());
        }
        let mut members: BTreeMap<_, _> = page
            .members
            .into_iter()
            .map(|m| (b64(&m.key), m.member))
            .collect();
        let end = page.next.as_ref().map_or(Unbounded, Included);
        for (key, change) in changes.range::<String, _>((Excluded(&after), end)) {
            // The listing is of the generation followed, so it has every write of an earlier one.
            // At its own position only what settles the record says more.
            let later = change.at.seq > page.at.seq
                || (change.at.seq == page.at.seq && change.member != Member::Uncertain);
            if change.at.generation == generation && later {
                members.insert(key.clone(), change.member);
            }
        }
        for (key, member) in members {
            let key = unb64_array(&key).map_err(|_| store_corrupt())?;
            if member == Member::Absent {
                continue;
            }
            if let Member::Shown(revision) = member
                && let Some(held) = records.held_for(&key, None).await?
                && held.collection == collection.name
                && held.applied == revision
                && held.base_write().1 == revision
            {
                let divergent = super::super::uploaded::is_divergent(records.reader, &key).await?;
                let record = held.shared(&key, divergent, records.protocols);
                // The app found it gone after this write, and keeps the copy only.
                if record.deleted {
                    continue;
                }
                if record.authenticated
                    && !record.doubtful
                    && !record.flagged
                    && !record.not_taken
                    && !record.different_write_at_held_version
                    && !record.divergent
                {
                    if !collection.admits(&record.policy)
                        || !records.cert.holds_scope(&record.policy.read_scope)
                    {
                        continue;
                    }
                    match record.content {
                        RecordContent::Deleted => continue,
                        RecordContent::Value(_) => {
                            live.push(record);
                            continue;
                        }
                        RecordContent::Unreadable(_) => {}
                    }
                }
            }
            uncertain_keys.push(key);
        }
        match page.next {
            Some(next) => after = next,
            None => break,
        }
    }
    Ok(InventoryRead::Ready(Box::new(CurrentCollection {
        identity: coverage.identity,
        through: coverage.through,
        head: coverage.head,
        live,
        uncertain_keys,
    })))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pubky_dispatch_core::ident::Policy;
    use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
    use pubky_dispatch_core::message::Message;
    use pubky_dispatch_core::ops::{BatchRef, IdInputs, OpBody, RecordPut};
    use pubky_dispatch_core::records::{
        AppCertBody, IdentityBody, IdentityDoc, IdentityPolicy, Inbox, ListedApp,
    };
    use pubky_dispatch_core::sealed::SealedValue;

    use super::*;
    use crate::app::checked::CheckedWrites;
    use crate::app::protocol::{
        LocalWrite, MissedEntries, Protocol, ReceivedMessage, ResendNeeded, StoreFailure,
    };
    use crate::app::state::{Meta, Reader};
    use crate::store::{MemoryStore, StoreHandle};

    struct InvProto(Collection);
    impl Protocol for InvProto {
        fn name(&self) -> String {
            "sample".into()
        }
        fn has_keys(&self, _: &str) -> bool {
            true
        }
        fn sent_between_own_apps(&self, _: &str) -> bool {
            false
        }
        fn check_scopes(&self, _: &Message, _: &AppCert, _: &AppCert) -> Result<(), String> {
            Ok(())
        }
        fn accepts(&self, _: &AppCert) -> Vec<String> {
            Vec::new()
        }
        fn check_body(&self, _: &ReceivedMessage) -> Result<(), String> {
            Ok(())
        }
        fn resend_needed(&self, _: &ResendNeeded) -> Result<Vec<LocalWrite>, StoreFailure> {
            Ok(Vec::new())
        }
        fn missed(&self, _: &MissedEntries) -> Result<Vec<LocalWrite>, StoreFailure> {
            Ok(Vec::new())
        }
        fn collections(&self) -> Vec<Collection> {
            vec![self.0.clone()]
        }
    }

    #[tokio::test]
    async fn test_inventory_read_current_collection_merges_writes_and_flags_missing_page() {
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let id_key = IdentityKey::from_secret([81; 32]);
        let app_keys = AppKeys::from_secrets([82; 32], [83; 32]);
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
        let mut body = IdentityBody::first(
            id_key.public(),
            [0; 16],
            Inbox::new("https://dispatch.example", [9; 32]),
            IdentityPolicy::default(),
        );
        body.apps.push(ListedApp {
            app_id: cert.app_id(),
            cert: cert.hash(),
        });
        let doc = IdentityDoc::sign(&id_key, body).unwrap();
        let naming = id_key.naming_key();
        let collection = Collection::new("sample", Policy::new("sample", &["sample"]));
        let protocols = ProtocolSet::new(vec![Arc::new(InvProto(collection.clone()))]).unwrap();
        let checked = CheckedWrites::default();
        let meta = Meta {
            identity: id_key.public(),
            app_id: cert.app_id(),
            origin: "https://dispatch.example".into(),
            service_key: [9; 32],
            generation: 1,
        };
        let reader = Reader::new("client/inv", store.clone());
        let records = RecordStore::new(&reader, &meta, &doc, &naming, &cert, &checked, &protocols);
        let head = SignedHead {
            chain_version: 1,
            generation: 1,
            seq: 5,
            chain_hash: [1; 32],
            sig: [2; 64],
        };
        let coverage = ReadCoverage {
            identity: id_key.public(),
            cert: cert.hash(),
            through: Position {
                generation: 1,
                seq: 6,
            },
            head,
        };

        // 1. Missing baseline page requests a new listing for `sample`.
        assert!(matches!(
            read_current_collection(&records, &coverage, "sample", (1, 6), &collection)
                .await
                .unwrap(),
            InventoryRead::NeedsListing(owner) if owner == "sample"
        ));

        // 2. Store a complete page at seq 5 with empty members, then observe a live record at seq 6.
        let coll_id = collection.id(&id_key.public(), &naming);
        let blind = naming.record_blind(&coll_id, b"k1");
        let rec_key = naming
            .record_key(&coll_id, b"k1", &collection.policy)
            .unwrap();
        let scope_key = id_key.scope_key(1, "sample");
        let sealed = SealedValue::seal(
            &scope_key,
            &id_key.public(),
            1,
            "sample",
            &rec_key,
            br#"{"ok":1}"#,
        )
        .unwrap();
        let put = RecordPut {
            key: rec_key,
            collection: coll_id,
            policy: collection.policy.clone(),
            expected_version: RecordVersion::NONE,
            value_sealed: sealed,
            id_inputs: IdInputs { blinded_key: blind },
        };
        let op = SignedOp::sign(
            &app_keys,
            OpBody {
                identity: id_key.public(),
                app_id: Some(app_keys.app_id_bytes()),
                generation: 1,
                batch: BatchRef {
                    id: [4; 16],
                    count: 1,
                },
                conditions: Vec::new(),
                kind: OpKind::RecordPut(put.clone()),
            },
        )
        .unwrap();
        let hash = op.item_hash().unwrap();
        let rev = ApplicationRef {
            generation: 1,
            seq: 6,
            item_hash: hash,
        };
        let held = HeldRecord {
            blinded_key: blind,
            collection: "sample".into(),
            policy: collection.policy.clone(),
            op: op.signed().clone(),
            cert: cert.signed().clone(),
            proof: None,
            version: RecordVersion::new(1, 6),
            authenticated: true,
            expected: RecordVersion::NONE,
            written_at_ms: Some(500),
            writer: cert.app_id(),
            item_hash: hash,
            content: RecordContent::Value(br#"{"ok":1}"#.to_vec()),
            doubtful: false,
            applied: rev,
            follow: None,
            upload_version: None,
            observed: position(1, 6),
            gone: false,
            live_in: None,
        };
        let mut tx = Tx::new("client/inv");
        tx.put(
            &format!("{PAGES_PREFIX}{}/", b64(&coll_id)),
            &InventoryPage {
                cert: cert.hash(),
                at: position(1, 5),
                next: None,
                members: Vec::new(),
                complete: true,
            },
        )
        .unwrap();
        records.put_held(&mut tx, &rec_key, &held).await.unwrap();
        observe_member(
            &records,
            &coll_id,
            &rec_key,
            position(1, 6),
            Member::Shown(rev),
            &mut tx,
        )
        .await
        .unwrap();
        // Uncertain member at a second key appears in `uncertain_keys`.
        let unknown_key = [77; 32];
        observe_member(
            &records,
            &coll_id,
            &unknown_key,
            position(1, 6),
            Member::Uncertain,
            &mut tx,
        )
        .await
        .unwrap();
        tx.commit(&store).await.unwrap();

        let InventoryRead::Ready(cur) =
            read_current_collection(&records, &coverage, "sample", (1, 6), &collection)
                .await
                .unwrap()
        else {
            panic!("expected Ready");
        };
        assert_eq!(cur.live.len(), 1);
        assert_eq!(cur.live[0].key, rec_key);
        assert_eq!(cur.uncertain_keys, vec![unknown_key]);
    }
}
