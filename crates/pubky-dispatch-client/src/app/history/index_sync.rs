//! Detached history index synchronization: opening sealed roots and pages, tracking missing or
//! unreadable parts, promoting complete roots while pruning superseded pages, and streaming
//! strictly scoped `hist/` and `histp/` commits.
//!
//! This module has no dependency on `App`, `AppState`, or `StoreHandle`. Read queries go
//! through [`HistoryIndexReader`] (scoped to `hist/` and `histp/` in one namespace) and produce
//! closed [`IndexWrite`] values; persistence commits those writes through [`CommitWriter`],
//! keeping session reload, observation piggybacking, duty rebinding, and sub-scope forwarding
//! in one place.

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::history::{IndexPage, IndexRoot, ListedFile, StoredKind, unite};
use pubky_dispatch_core::keys::ScopeKeys;

use super::super::AppError;
use super::super::records::store_corrupt;
use super::super::session::CommitWriter;
use super::Place;
use super::files::{Opened, open_stored};
use super::index::{HistoryIndexReader, IndexRow, KeptRoot, OpenIndexes, apply_index_write};
use super::run::{At, FileContents, Step, Unread, unread};

/// Closed set of durable writes that history index synchronization prepares.
#[derive(Clone, PartialEq, Eq)]
pub(super) enum IndexWrite {
    /// Store `hist/<history_key>` with the serialized [`IndexRow`].
    PutIndex {
        history_key: [u8; 32],
        row: IndexRow,
    },
    /// Store `histp/<history_key>/<page>` with canonical index-page JSON.
    PutPage {
        history_key: [u8; 32],
        page: [u8; 32],
        json: String,
    },
    /// Delete a superseded `histp/<history_key>/<page>` row.
    DeletePage {
        history_key: [u8; 32],
        page: [u8; 32],
    },
}

impl std::fmt::Debug for IndexWrite {
    // Index contents stay out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PutIndex { history_key, row } => write!(
                f,
                "PutIndex({}, root={}, lost={:?})",
                b64(history_key),
                row.root.is_some(),
                row.lost_before
            ),
            Self::PutPage {
                history_key,
                page,
                json,
            } => write!(
                f,
                "PutPage({}, {}, {}B)",
                b64(history_key),
                b64(page),
                json.len()
            ),
            Self::DeletePage { history_key, page } => {
                write!(f, "DeletePage({}, {})", b64(history_key), b64(page))
            }
        }
    }
}

/// Result of evaluating one [`plan_read_index`] step.
pub(super) enum ReadIndexPlan {
    /// No store write is needed; proceed with this runner step.
    Step(Step),
    /// A non-moving read hit a missing root or page after re-listing; withhold reading runs.
    WithholdReading,
    /// Promote the completed root and delete superseded pages in one atomic commit, then repeat.
    CommitRoot(Vec<IndexWrite>),
}

/// Result of opening fetched index roots or pages via [`plan_take_index_files`].
///
/// Pages remain unserialized until [`persist_take_index`] commits them one at a time, matching
/// the prior peak memory and commit/cancellation order.
pub(super) struct TakeIndexPlan {
    pub(super) unread: Unread,
    pub(super) lost_before: Option<IndexWrite>,
    pub(super) pages: Vec<([u8; 32], IndexPage)>,
}

/// Prepare the `hist/<K>` write recording that the Homeserver had no root after the loss of
/// generation `lost`.
pub(super) fn plan_keep_no_root(
    reader: HistoryIndexReader<'_>,
    place: &Place,
    lost: u64,
) -> Result<IndexWrite, AppError> {
    let row = IndexRow {
        none_after: Some(lost),
        ..reader.index_row(place)?
    };
    Ok(IndexWrite::PutIndex {
        history_key: place.key,
        row,
    })
}

/// Prepare the atomic root-promotion batch: delete superseded pages whose files and keys are
/// completely covered by `root`, then update `hist/<K>` with `root` and monotonic `lost_before`.
pub(super) fn plan_keep_root(
    reader: HistoryIndexReader<'_>,
    place: &Place,
    name: [u8; 32],
    root: &IndexRoot,
) -> Result<Vec<IndexWrite>, AppError> {
    let kept = reader.pages(place)?;
    let own = root.pages().iter().filter_map(|page| kept.get(page));
    let named = unite(own.flat_map(IndexPage::files));
    let named: BTreeMap<_, _> = named.iter().map(|file| (file.name, file)).collect();
    let is_named = |file: &ListedFile| {
        let named = named.get(&file.name);
        named.is_some_and(|named| named.has_keys_of(file))
    };
    let json = String::from_utf8(root.to_json()?).map_err(|_| store_corrupt())?;
    let mut writes = Vec::new();
    for (page, content) in &kept {
        if !root.pages().contains(page) && content.files().iter().all(is_named) {
            writes.push(IndexWrite::DeletePage {
                history_key: place.key,
                page: *page,
            });
        }
    }
    let row = reader.index_row(place)?;
    let next = IndexRow {
        root: Some(KeptRoot { name, json }),
        lost_before: row.lost_before.max(root.lost_before()),
        none_after: None,
    };
    writes.push(IndexWrite::PutIndex {
        history_key: place.key,
        row: next,
    });
    Ok(writes)
}

/// Decide the next step to read `root` and its missing pages for `place`, or promote `root` once
/// every page is held locally.
pub(super) fn plan_read_index(
    reader: HistoryIndexReader<'_>,
    place: &Place,
    root: [u8; 32],
    moving: bool,
    at: &mut At,
) -> Result<ReadIndexPlan, AppError> {
    let kept = reader.page_names(place)?;
    let have = |page: &[u8; 32]| kept.contains(page);
    let roots = BTreeSet::from([root]);
    if let Some(work) = unread(&roots, at, have) {
        return Ok(ReadIndexPlan::Step(Step::Task(work)));
    }
    if let Some(step) = at.without(&at.gone_of(&roots), moving) {
        return Ok(if matches!(step, Step::Done) && !moving {
            ReadIndexPlan::WithholdReading
        } else {
            ReadIndexPlan::Step(step)
        });
    }
    let Some(opened) = at.roots.get(&root).filter(|_| at.lost.parts.is_empty()) else {
        return Ok(ReadIndexPlan::Step(Step::Again));
    };
    Ok(ReadIndexPlan::CommitRoot(plan_keep_root(
        reader, place, root, opened,
    )?))
}

/// Open fetched root or page bytes, update `at`, and prepare the optional `lost_before` write
/// plus unserialized pages for streaming persistence via [`persist_take_index`].
pub(super) fn plan_take_index_files(
    identity: &[u8; 32],
    scope_keys: &ScopeKeys,
    reader: HistoryIndexReader<'_>,
    place: &Place,
    kind: StoredKind,
    files: FileContents,
    at: &mut At,
) -> Result<TakeIndexPlan, AppError> {
    let mut unread = Unread::default();
    let mut pages = Vec::new();
    let mut lost_before = None;
    for (name, bytes) in files {
        let bytes = bytes.as_deref();
        let taken = match kind {
            StoredKind::Root => {
                let root = open_stored(
                    place,
                    identity,
                    scope_keys,
                    kind,
                    &name,
                    bytes,
                    IndexRoot::read,
                );
                root.map(|root| {
                    lost_before = lost_before.max(root.lost_before());
                    at.roots.insert(name, root);
                })
            }
            StoredKind::Page | StoredKind::File => {
                let page = open_stored(
                    place,
                    identity,
                    scope_keys,
                    kind,
                    &name,
                    bytes,
                    IndexPage::read,
                );
                page.map(|page| pages.push((name, page)))
            }
        };
        match taken {
            Opened::File(()) => {}
            Opened::Closed(why) => unread.closed = unread.closed.or(Some(why)),
            Opened::Gone => unread.gone.push(name),
        }
    }
    at.seen.extend(pages.iter().map(|(name, _)| *name));
    let row = reader.index_row(place)?;
    let lost_before = (lost_before > row.lost_before).then_some(IndexWrite::PutIndex {
        history_key: place.key,
        row: IndexRow {
            lost_before,
            none_after: None,
            ..row
        },
    });
    Ok(TakeIndexPlan {
        unread,
        lost_before,
        pages,
    })
}

/// Commit one non-empty write batch, invalidating the cached open index for `history_key`
/// immediately before committing.
pub(super) async fn persist_write(
    writer: &mut CommitWriter<'_>,
    open_indexes: &OpenIndexes,
    history_key: &[u8; 32],
    writes: &[IndexWrite],
) -> Result<(), AppError> {
    if writes.is_empty() {
        return Ok(());
    }
    open_indexes.close(history_key);
    let mut tx = writer.tx();
    for write in writes {
        apply_index_write(&mut tx, write)?;
    }
    writer.commit(tx).await
}

/// Stream page persistence one page at a time: serialize one page, invalidate `open_indexes`,
/// and commit before serializing the next page.
pub(super) async fn persist_pages(
    writer: &mut CommitWriter<'_>,
    open_indexes: &OpenIndexes,
    place: &Place,
    pages: Vec<([u8; 32], IndexPage)>,
) -> Result<(), AppError> {
    for (page, content) in pages {
        let json = String::from_utf8(content.to_json()?).map_err(|_| store_corrupt())?;
        let write = IndexWrite::PutPage {
            history_key: place.key,
            page,
            json,
        };
        persist_write(writer, open_indexes, &place.key, &[write]).await?;
    }
    Ok(())
}

/// Persist the optional `lost_before` update and then stream each opened page in order.
pub(super) async fn persist_take_index(
    writer: &mut CommitWriter<'_>,
    open_indexes: &OpenIndexes,
    place: &Place,
    plan: TakeIndexPlan,
) -> Result<Unread, AppError> {
    if let Some(write) = plan.lost_before {
        persist_write(writer, open_indexes, &place.key, &[write]).await?;
    }
    persist_pages(writer, open_indexes, place, plan.pages).await?;
    Ok(plan.unread)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pubky_dispatch_core::history::{
        Index, IndexPage, IndexRoot, ListedFile, Stored, StoredKind,
    };
    use pubky_dispatch_core::ident::Policy;
    use pubky_dispatch_core::keys::{ScopeKey, ScopeKeys};

    use super::*;
    use crate::app::RecordTarget;
    use crate::app::duty_delivery::EventDelivery;
    use crate::app::events::EPOCH_LEN;
    use crate::app::history::files::Closed;
    use crate::app::history::index::{KeptIndex, Wants, index_key, page_key, page_prefix_of};
    use crate::app::history::run::{Reads, Work};
    use crate::app::order::FeedEpoch;
    use crate::app::records::Collection;
    use crate::app::session::StoreSession;
    use crate::app::state::{DutyEpoch, encode};
    use crate::error::StoreError;
    use crate::store::{
        Fault, FaultStore, MemoryStore, ReadOnly, StateStore, StoreHandle, WriteBatch,
    };

    const TEST_NS: &str = "client/detached-index-sync";

    struct CommitRig {
        session: StoreSession,
        events: EventDelivery,
        next_duty: u64,
        duty_epoch: DutyEpoch,
    }

    impl CommitRig {
        fn new(handle: StoreHandle) -> Self {
            Self {
                session: StoreSession::new(handle, TEST_NS.to_owned()),
                events: EventDelivery::default(),
                next_duty: 1,
                duty_epoch: DutyEpoch {
                    epoch: [3; EPOCH_LEN],
                },
            }
        }

        fn writer(&mut self) -> CommitWriter<'_> {
            self.session.test_writer(
                FeedEpoch::new(1, None),
                &mut self.next_duty,
                self.duty_epoch,
                &mut self.events,
            )
        }
    }

    struct Fixture {
        store: Arc<MemoryStore>,
        place: Place,
        keys: ScopeKeys,
        identity: [u8; 32],
        open_indexes: OpenIndexes,
        at: At,
    }

    impl Fixture {
        fn new() -> Self {
            let policy = Policy::new("tasks", &["tasks"]).permanent(None);
            let place = Place {
                target: RecordTarget::new(Collection::new("tasks.history", policy), b"hist"),
                key: [0x11; 32],
                folder: "hist/".to_owned(),
            };
            Self {
                store: Arc::new(MemoryStore::new()),
                place,
                keys: Self::keys_for(1),
                identity: [0x33; 32],
                open_indexes: OpenIndexes::default(),
                at: At::default(),
            }
        }

        fn keys_for(epoch: u64) -> ScopeKeys {
            ScopeKeys {
                keys: vec![ScopeKey {
                    data_epoch: epoch,
                    scope: "tasks".to_owned(),
                    key: [0x22; 32],
                }],
            }
        }

        fn reader(&self) -> HistoryIndexReader<'_> {
            HistoryIndexReader::new(ReadOnly::new(self.store.as_ref()), TEST_NS)
        }

        fn rig(&self) -> CommitRig {
            CommitRig::new(StoreHandle::inline(
                Arc::clone(&self.store) as Arc<dyn StateStore>
            ))
        }

        fn fault_rig(&self, fault: Fault) -> (CommitRig, Arc<FaultStore>) {
            let fault_store = Arc::new(FaultStore::new(
                Arc::clone(&self.store) as Arc<dyn StateStore>,
                fault,
            ));
            let rig = CommitRig::new(StoreHandle::inline(
                Arc::clone(&fault_store) as Arc<dyn StateStore>
            ));
            (rig, fault_store)
        }

        fn seal_page(&self, files: &[ListedFile]) -> (Stored, IndexPage) {
            let update = Index::with_files(None, files, None).unwrap().unwrap();
            let page = update.pages.into_iter().next().unwrap();
            let stored = self
                .place
                .binding(&self.identity)
                .seal(StoredKind::Page, &self.keys, 1, &page.to_json().unwrap())
                .unwrap();
            (stored, page)
        }

        fn seal_root(
            &self,
            keys: &ScopeKeys,
            epoch: u64,
            pages: Vec<[u8; 32]>,
            lost_before: Option<u64>,
        ) -> (Stored, IndexRoot) {
            let root = IndexRoot::new(pages).unwrap().with_lost_before(lost_before);
            let stored = self
                .place
                .binding(&self.identity)
                .seal(StoredKind::Root, keys, epoch, &root.to_json().unwrap())
                .unwrap();
            (stored, root)
        }

        fn plan_read(&mut self, root: [u8; 32], moving: bool) -> Result<ReadIndexPlan, AppError> {
            let reader = HistoryIndexReader::new(ReadOnly::new(self.store.as_ref()), TEST_NS);
            plan_read_index(reader, &self.place, root, moving, &mut self.at)
        }

        fn plan_take(
            &mut self,
            kind: StoredKind,
            files: FileContents,
        ) -> Result<TakeIndexPlan, AppError> {
            let reader = HistoryIndexReader::new(ReadOnly::new(self.store.as_ref()), TEST_NS);
            plan_take_index_files(
                &self.identity,
                &self.keys,
                reader,
                &self.place,
                kind,
                files,
                &mut self.at,
            )
        }

        async fn ingest(
            &mut self,
            kind: StoredKind,
            files: FileContents,
        ) -> Result<Unread, AppError> {
            let plan = self.plan_take(kind, files)?;
            let mut rig = self.rig();
            let mut writer = rig.writer();
            persist_take_index(&mut writer, &self.open_indexes, &self.place, plan).await
        }
    }

    #[tokio::test]
    async fn test_index_sync_reads_pages_promotes_root_and_prunes_superseded_pages() {
        let mut fx = Fixture::new();
        let file_1 = ListedFile::new([0xF1; 32], [&[0xA1; 32]]).unwrap();
        let file_2 = ListedFile::new([0xF2; 32], [&[0xB2; 32]]).unwrap();
        let file_extra = ListedFile::new([0xF3; 32], [&[0xC3; 32]]).unwrap();

        let (p0, p0_page) = fx.seal_page(std::slice::from_ref(&file_1));
        let (r1, r1_root) = fx.seal_root(&fx.keys, 1, vec![p0.name], None);

        // Seed cached open index to verify commits invalidate it.
        fx.open_indexes.insert(
            fx.place.key,
            Arc::new(KeptIndex::open(
                r1.name,
                &Index::new(r1_root, vec![p0_page]).unwrap(),
                &[],
                None,
            )),
        );

        assert!(matches!(
            fx.plan_read(r1.name, false).unwrap(),
            ReadIndexPlan::Step(Step::Task(Work::Read(Reads::Roots, ref names)))
                if names == &[r1.name]
        ));
        let unread_r1 = fx
            .ingest(StoredKind::Root, vec![(r1.name, Some(r1.bytes))])
            .await
            .unwrap();
        assert!(unread_r1.gone.is_empty() && unread_r1.closed.is_none());

        assert!(matches!(
            fx.plan_read(r1.name, false).unwrap(),
            ReadIndexPlan::Step(Step::Task(Work::Read(Reads::Pages, ref names)))
                if names == &[p0.name]
        ));
        fx.ingest(StoredKind::Page, vec![(p0.name, Some(p0.bytes))])
            .await
            .unwrap();
        assert!(fx.open_indexes.get(&fx.place.key, &r1.name).is_none());
        // Verify production key encoding on raw store.
        assert!(
            fx.store
                .get(TEST_NS, page_key(&fx.place.key, &p0.name).as_bytes())
                .unwrap()
                .is_some()
        );
        assert_eq!(
            fx.reader().page_names(&fx.place).unwrap(),
            BTreeSet::from([p0.name])
        );

        let ReadIndexPlan::CommitRoot(writes) = fx.plan_read(r1.name, false).unwrap() else {
            panic!("expected CommitRoot for r1");
        };
        let mut rig = fx.rig();
        {
            let mut writer = rig.writer();
            persist_write(&mut writer, &fx.open_indexes, &fx.place.key, &writes)
                .await
                .unwrap();
        }
        assert!(
            fx.store
                .get(TEST_NS, index_key(&fx.place.key).as_bytes())
                .unwrap()
                .is_some()
        );
        assert_eq!(
            fx.reader()
                .index_row(&fx.place)
                .unwrap()
                .root
                .map(|r| r.name),
            Some(r1.name)
        );

        // Promote r2 covering file_1 + file_2 alongside uncovered p_extra: p0 is pruned, p_extra stays.
        let (p_extra, _) = fx.seal_page(&[file_extra]);
        let (p1, _) = fx.seal_page(&[file_1, file_2]);
        let (r2, _) = fx.seal_root(&fx.keys, 1, vec![p1.name], Some(500));
        fx.ingest(
            StoredKind::Page,
            vec![
                (p_extra.name, Some(p_extra.bytes)),
                (p1.name, Some(p1.bytes)),
            ],
        )
        .await
        .unwrap();
        fx.ingest(StoredKind::Root, vec![(r2.name, Some(r2.bytes))])
            .await
            .unwrap();

        let ReadIndexPlan::CommitRoot(writes) = fx.plan_read(r2.name, false).unwrap() else {
            panic!("expected CommitRoot for r2");
        };
        assert!(writes.contains(&IndexWrite::DeletePage {
            history_key: fx.place.key,
            page: p0.name,
        }));
        assert!(!writes.contains(&IndexWrite::DeletePage {
            history_key: fx.place.key,
            page: p_extra.name,
        }));
        {
            let mut writer = rig.writer();
            persist_write(&mut writer, &fx.open_indexes, &fx.place.key, &writes)
                .await
                .unwrap();
        }

        assert_eq!(
            fx.reader().page_names(&fx.place).unwrap(),
            BTreeSet::from([p1.name, p_extra.name])
        );
        let row2 = fx.reader().index_row(&fx.place).unwrap();
        assert_eq!(row2.root.map(|r| r.name), Some(r2.name));
        assert_eq!(row2.lost_before, Some(500));
    }

    #[test]
    fn test_index_sync_missing_root_relists_once_then_withholds_or_marks_lost() {
        let mut fx = Fixture::new();
        let missing = [0x99; 32];
        fx.at.asked = Some(Wants::Index(missing));
        fx.at.listed.insert(StoredKind::Root, BTreeSet::new());
        fx.at.gone.insert(missing);

        assert!(matches!(
            fx.plan_read(missing, false).unwrap(),
            ReadIndexPlan::Step(Step::Again)
        ));

        fx.at.gone.insert(missing);
        assert!(matches!(
            fx.plan_read(missing, false).unwrap(),
            ReadIndexPlan::WithholdReading
        ));

        // Moving run marks the still-missing root lost instead of withholding.
        let mut moving = Fixture::new();
        moving.at.asked = Some(Wants::Index(missing));
        moving.at.listed.insert(StoredKind::Root, BTreeSet::new());
        moving.at.gone.insert(missing);
        assert!(matches!(
            moving.plan_read(missing, true).unwrap(),
            ReadIndexPlan::Step(Step::Again)
        ));
        moving.at.gone.insert(missing);
        assert!(matches!(
            moving.plan_read(missing, true).unwrap(),
            ReadIndexPlan::Step(Step::Again)
        ));
        assert!(moving.at.lost.parts.contains(&missing));
    }

    #[tokio::test]
    async fn test_index_sync_closed_key_and_corrupt_bytes_preserve_monotonic_lost_before() {
        let mut fx = Fixture::new();
        let future_keys = Fixture::keys_for(9);
        let (closed, _) = fx.seal_root(&future_keys, 9, vec![[0x01; 32]], None);
        let (r_high, _) = fx.seal_root(&fx.keys, 1, vec![[0x02; 32]], Some(1_000));
        let (r_low, _) = fx.seal_root(&fx.keys, 1, vec![[0x03; 32]], Some(500));
        let bad = [0xEE; 32];

        let unread = fx
            .ingest(
                StoredKind::Root,
                vec![
                    (closed.name, Some(closed.bytes)),
                    (bad, Some(b"not-a-sealed-root".to_vec())),
                    (r_high.name, Some(r_high.bytes)),
                ],
            )
            .await
            .unwrap();
        assert_eq!(unread.closed, Some(Closed::Key(9)));
        assert_eq!(unread.gone, vec![bad]);
        assert_eq!(
            fx.reader().index_row(&fx.place).unwrap().lost_before,
            Some(1_000)
        );

        // Older `lost_before` never regresses the persisted watermark and emits no write.
        let plan_low = fx
            .plan_take(StoredKind::Root, vec![(r_low.name, Some(r_low.bytes))])
            .unwrap();
        assert!(plan_low.lost_before.is_none());
        assert_eq!(
            fx.reader().index_row(&fx.place).unwrap().lost_before,
            Some(1_000)
        );
    }

    #[tokio::test]
    async fn test_index_sync_failed_commit_cancellation_restart_and_replay_converge() {
        let mut fx = Fixture::new();
        let (p1, _) = fx.seal_page(&[ListedFile::new([0xD1; 32], [&[0x10; 32]]).unwrap()]);
        let (p2, _) = fx.seal_page(&[ListedFile::new([0xD2; 32], [&[0x20; 32]]).unwrap()]);
        let (root, _) = fx.seal_root(&fx.keys, 1, vec![p1.name, p2.name], Some(2_000));

        // Streaming failure on commit #2 (page 2 of 2): page 1 stays durable, page 2 is absent,
        // and StoreSession marks `save_needs_reload`.
        let (mut failing, fault_store) = fx.fault_rig(Fault::FailBefore(2));
        let plan = fx
            .plan_take(
                StoredKind::Page,
                vec![
                    (p1.name, Some(p1.bytes.clone())),
                    (p2.name, Some(p2.bytes.clone())),
                ],
            )
            .unwrap();
        assert_eq!(plan.pages.len(), 2);
        let err = {
            let mut writer = failing.writer();
            match persist_take_index(&mut writer, &fx.open_indexes, &fx.place, plan).await {
                Err(err) => err,
                Ok(_) => panic!("expected commit error on page 2"),
            }
        };
        assert_eq!(err, AppError::Store(StoreError::Unavailable));
        assert_eq!(fault_store.commits(), 2);
        assert!(failing.session.save_needs_reload());
        assert_eq!(
            fx.reader().page_names(&fx.place).unwrap(),
            BTreeSet::from([p1.name])
        );

        // Fresh runner state (restart): asks only for missing p2 after ingesting root.
        let mut restarted = Fixture::new();
        restarted.store = Arc::clone(&fx.store);
        restarted
            .ingest(
                StoredKind::Root,
                vec![(root.name, Some(root.bytes.clone()))],
            )
            .await
            .unwrap();
        assert!(matches!(
            restarted.plan_read(root.name, false).unwrap(),
            ReadIndexPlan::Step(Step::Task(Work::Read(Reads::Pages, ref names)))
                if names == &[p2.name]
        ));

        restarted
            .ingest(StoredKind::Page, vec![(p2.name, Some(p2.bytes))])
            .await
            .unwrap();
        let ReadIndexPlan::CommitRoot(writes) = restarted.plan_read(root.name, false).unwrap()
        else {
            panic!("expected CommitRoot once both pages exist");
        };

        let mut working = restarted.rig();
        {
            let mut writer = working.writer();
            persist_write(
                &mut writer,
                &restarted.open_indexes,
                &restarted.place.key,
                &writes,
            )
            .await
            .unwrap();
        }
        let committed = restarted.reader().index_row(&restarted.place).unwrap();
        assert_eq!(committed.root.as_ref().map(|r| r.name), Some(root.name));
        assert_eq!(committed.lost_before, Some(2_000));

        // Replay against persisted state is idempotent.
        let mut replay = Fixture::new();
        replay.store = Arc::clone(&fx.store);
        let replay_plan = replay
            .plan_take(StoredKind::Root, vec![(root.name, Some(root.bytes))])
            .unwrap();
        assert!(replay_plan.lost_before.is_none());
        let ReadIndexPlan::CommitRoot(rw) = replay.plan_read(root.name, false).unwrap() else {
            panic!("expected idempotent CommitRoot on replay");
        };
        {
            let mut writer = working.writer();
            persist_write(&mut writer, &replay.open_indexes, &replay.place.key, &rw)
                .await
                .unwrap();
        }
        assert_eq!(replay.reader().index_row(&replay.place).unwrap(), committed);
        assert_eq!(
            replay.reader().page_names(&replay.place).unwrap(),
            BTreeSet::from([p1.name, p2.name])
        );
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_index_sync_commit_cancellation_mid_await_arms_reload_and_retries() {
        use std::sync::Mutex;

        use crate::store::{AcquireOutcome, CommitOutcome, KeyValue, StoreOwner};

        struct GatedBeforeStore {
            inner: Arc<MemoryStore>,
            entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
            release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        }

        impl StateStore for GatedBeforeStore {
            fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
                self.inner.get(ns, key)
            }

            fn scan(
                &self,
                ns: &str,
                prefix: &[u8],
                after: Option<&[u8]>,
                limit: u32,
            ) -> Result<Vec<KeyValue>, StoreError> {
                self.inner.scan(ns, prefix, after, limit)
            }

            fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
                if let Some(tx) = self.entered.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release.lock().unwrap().take() {
                    let _ = rx.recv();
                    return Err(StoreError::Unavailable);
                }
                self.inner.commit(batch)
            }

            fn acquire(&self, ns: &str, owner: StoreOwner) -> Result<AcquireOutcome, StoreError> {
                self.inner.acquire(ns, owner)
            }

            fn commit_if(
                &self,
                ns: &str,
                owner: StoreOwner,
                batch: WriteBatch,
            ) -> Result<CommitOutcome, StoreError> {
                self.inner.commit_if(ns, owner, batch)
            }
        }

        let mut fx = Fixture::new();
        let file_1 = ListedFile::new([0xD1; 32], [&[0x11; 32]]).unwrap();
        let (p1, _) = fx.seal_page(&[file_1]);
        let (root, _) = fx.seal_root(&fx.keys, 1, vec![p1.name], Some(2_000));
        fx.ingest(StoredKind::Root, vec![(root.name, Some(root.bytes))])
            .await
            .unwrap();
        fx.ingest(StoredKind::Page, vec![(p1.name, Some(p1.bytes))])
            .await
            .unwrap();
        let ReadIndexPlan::CommitRoot(writes) = fx.plan_read(root.name, false).unwrap() else {
            panic!("expected CommitRoot once page exists");
        };

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let gated = Arc::new(GatedBeforeStore {
            inner: Arc::clone(&fx.store),
            entered: Mutex::new(Some(entered_tx)),
            release: Mutex::new(Some(release_rx)),
        });
        let mut cancelling = CommitRig::new(StoreHandle::blocking(
            Arc::clone(&gated) as Arc<dyn StateStore>
        ));
        {
            let mut writer = cancelling.writer();
            let fut = persist_write(&mut writer, &fx.open_indexes, &fx.place.key, &writes);
            tokio::pin!(fut);
            tokio::select! {
                biased;
                _ = entered_rx => {}
                res = &mut fut => panic!("commit finished before gate opened: {res:?}"),
            }
        }
        let _ = release_tx.send(());
        assert!(cancelling.session.save_needs_reload());
        assert!(fx.reader().index_row(&fx.place).unwrap().root.is_none());

        let mut working = fx.rig();
        {
            let mut writer = working.writer();
            persist_write(&mut writer, &fx.open_indexes, &fx.place.key, &writes)
                .await
                .unwrap();
        }
        let committed = fx.reader().index_row(&fx.place).unwrap();
        assert_eq!(committed.root.as_ref().map(|r| r.name), Some(root.name));
        assert_eq!(committed.lost_before, Some(2_000));
    }

    #[test]
    fn test_index_sync_corrupted_store_rows_fail_closed() {
        let mut fx = Fixture::new();
        let mut bad_index = WriteBatch::new();
        bad_index
            .put(
                TEST_NS,
                index_key(&fx.place.key).into_bytes(),
                b"{corrupt".to_vec(),
            )
            .unwrap();
        fx.store.commit(bad_index).unwrap();
        assert_eq!(
            fx.reader().index_row(&fx.place),
            Err(AppError::Store(StoreError::Corrupt))
        );

        let mut bad_page = WriteBatch::new();
        bad_page
            .put(
                TEST_NS,
                format!("{}!!!not-b64!!!", page_prefix_of(&fx.place.key)).into_bytes(),
                encode(&"{}".to_owned()).unwrap(),
            )
            .unwrap();
        fx.store.commit(bad_page).unwrap();
        assert_eq!(
            fx.plan_read([0x55; 32], false).err(),
            Some(AppError::Store(StoreError::Corrupt))
        );
    }
}
