//! What the device keeps of a history's index, and what it says of a record.
//!
//! The device keeps every index page it opened, one row each, and the root whose pages it has
//! in full. The files a record is in are looked for in all of them: a later root without a file
//! an earlier one named never takes that file away, and this app names it again at its next write.

use std::cmp::Ordering;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pubky_dispatch_core::Error;
use pubky_dispatch_core::enc::{b64, serde_b64, unb64_array};
use pubky_dispatch_core::history::{
    HistoryPointer, Index, IndexPage, IndexRoot, KEY_PREFIX_LEN, ListedFile, key_prefix, unite,
};
use pubky_dispatch_core::ident::Policy;
use pubky_dispatch_core::shared::ApplicationRef;
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};

use super::super::context::RecordView;
use super::super::records::{LIST_DUE, ListDue, store_corrupt, uncertain_write};
use super::super::state::{Tx, decode};
use super::super::uploaded::record_reread_key;
use super::super::{App, AppError, AppState, FeedPosition, RecordContent, SharedRecord, Unopened};
use super::filed::{FILE_PREFIX, VALUE_PREFIX};
use super::files::Unusable;
use super::moving::NOTE_PREFIX;
use super::{Moved, Place};

/// `hist/<K>`: the root of the history whose record is `K`, and after which loss there was none.
pub(super) const INDEX_PREFIX: &str = "hist/";
/// `histp/<K>/<page>`: an index page the app opened, by its name.
pub(super) const PAGE_PREFIX: &str = "histp/";

/// What a restore in place leaves of every history: what the device has opened of the index and of
/// the history files, and what it wrote for a move. No backup knows of any of it.
pub(in crate::app) const KEPT_IN_PLACE: [&str; 5] = [
    INDEX_PREFIX,
    PAGE_PREFIX,
    NOTE_PREFIX,
    VALUE_PREFIX,
    FILE_PREFIX,
];

/// Remove what the app keeps of every history (Dispatch spec 12.3).
pub(in crate::app) fn clear_on_leave(tx: &mut Tx) -> Result<(), AppError> {
    tx.delete_prefixes(&KEPT_IN_PLACE)
}

/// `hist/<K>`.
#[derive(Clone, Default, Serialize, Deserialize)]
struct IndexRow {
    /// The newest root whose every page the app keeps.
    root: Option<KeptRoot>,
    /// The latest [`IndexRoot::lost_before`] of the roots the app read. A root without it doesn't
    /// take it back: its app didn't know.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lost_before: Option<u64>,
    /// The generation lost with a provider, after which the app found no root at the Homeserver:
    /// with no history record either, nothing had moved before the loss. Only for an app that
    /// knows nothing of an index ([`knows_an_index`]).
    none_after: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
struct KeptRoot {
    #[serde(with = "serde_b64")]
    name: [u8; 32],
    json: String,
}

impl KeptRoot {
    fn read(&self) -> Result<IndexRoot, AppError> {
        IndexRoot::read(self.json.as_bytes()).map_err(|_| store_corrupt())
    }
}

/// What the app can say of a history now.
pub(super) enum Standing {
    /// There is no history record, so nothing moved.
    None,
    /// The app has left and holds no key any more.
    Left,
    /// The history record can't be gone by now: it can't be read, or may be older than what the
    /// app knows of the records.
    Unreadable,
    /// The Dispatch showed a write of the history record here that the app didn't take, and that
    /// left nothing to go by: only another read of the record says what it is.
    Unknown(FeedPosition),
    /// The app can't go by the history record alone, and the files of every root have to be joined
    /// first: the Dispatch was lost since it was written, or there is none since the loss, or none
    /// though the device has read an index; or it is divergent, doubtful, has a refused write over
    /// it, or a value no app reads.
    Unjoined {
        /// The Dispatch's write of the history record, `None` where there is none.
        over: Option<ApplicationRef>,
        /// The generation lost with a provider.
        lost: Option<u64>,
    },
    /// The history record names this root, whose pages the device hasn't in full.
    Behind([u8; 32]),
    /// The device has the current index.
    Whole(Arc<KeptIndex>),
}

/// What the app has to read to say where the records of a history are, at the Homeserver but for
/// the history record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Wants {
    /// The history record itself, from the Dispatch ([`Standing::Unknown`]).
    Record(FeedPosition),
    /// This root and its pages.
    Index([u8; 32]),
    /// Every root, while the history record is this write and after this loss
    /// ([`Standing::Unjoined`]).
    Every {
        over: Option<ApplicationRef>,
        lost: Option<u64>,
    },
}

impl Standing {
    /// `None` where nothing at the Homeserver helps, or nothing is missing.
    pub(super) fn wants(&self) -> Option<Wants> {
        match *self {
            Self::Unknown(at) => Some(Wants::Record(at)),
            Self::Behind(root) => Some(Wants::Index(root)),
            Self::Unjoined { over, lost } => Some(Wants::Every { over, lost }),
            Self::None | Self::Left | Self::Unreadable | Self::Whole(_) => None,
        }
    }
}

/// The first bytes of the keys that files list, by the names of the files.
pub(super) type FileKeys = BTreeMap<[u8; 32], Vec<[u8; KEY_PREFIX_LEN]>>;

/// A current index as the device has it.
pub(super) struct KeptIndex {
    /// The name of its root.
    pub(super) name: [u8; 32],
    /// The root, with the latest [`IndexRow::lost_before`].
    pub(super) root: IndexRoot,
    /// The names of the index's files, then of those of earlier roots that it doesn't name.
    files: Vec<[u8; 32]>,
    /// How many of `files` are the index's own.
    own: usize,
    /// Which file lists which record, in this order: finding a record doesn't go through all of
    /// them.
    keys: Vec<ListedKey>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct ListedKey {
    /// The first bytes of the record's key.
    prefix: [u8; KEY_PREFIX_LEN],
    /// The place of the file in [`KeptIndex::files`].
    file: usize,
    /// Whether only an earlier root lists the record there.
    earlier: bool,
}

impl KeptIndex {
    /// `index`, the one of the root `name`, with the other files the device knows of.
    fn open(
        name: [u8; 32],
        index: &Index,
        others: &[ListedFile],
        lost_before: Option<u64>,
    ) -> Self {
        let mut files = Vec::new();
        let mut places = BTreeMap::new();
        let mut keys = Vec::new();
        let mut take = |listed: &ListedFile, earlier| {
            let file = *places.entry(listed.name).or_insert_with(|| {
                files.push(listed.name);
                files.len() - 1
            });
            keys.extend(listed.keys().iter().map(|prefix| ListedKey {
                prefix: *prefix,
                file,
                earlier,
            }));
            file + 1
        };
        let own = index.files().map(|file| take(file, false)).max();
        for file in others {
            take(file, true);
        }
        keys.sort_unstable();
        keys.dedup_by_key(|key| (key.prefix, key.file));
        Self {
            name,
            root: index.root().clone().with_lost_before(lost_before),
            files,
            own: own.unwrap_or_default(),
            keys,
        }
    }

    /// Whether the index the history record names has the history file.
    pub(super) fn has_file(&self, file: &[u8; 32]) -> bool {
        self.files.iter().take(self.own).any(|own| own == file)
    }

    /// The first bytes of the keys that each of `files` lists, but for a file it doesn't know. It
    /// goes through all keys, unless there is none of these files.
    pub(super) fn keys_in<T>(&self, files: &BTreeMap<[u8; 32], T>) -> FileKeys {
        let mut keys = FileKeys::new();
        if files.is_empty() {
            return keys;
        }
        for listed in &self.keys {
            if let Some(file) = self.files.get(listed.file)
                && files.contains_key(file)
            {
                keys.entry(*file).or_default().push(listed.prefix);
            }
        }
        keys
    }

    /// Whether the index the history record names lists the record at `key` in `file`.
    pub(super) fn lists(&self, file: &[u8; 32], key: &[u8; 32]) -> bool {
        self.listed_in(*key).any(|name| name == *file)
    }

    /// The files the index the history record names lists the record at `key` in, where every app
    /// finds it.
    pub(super) fn listed_in(&self, key: [u8; 32]) -> impl Iterator<Item = [u8; 32]> {
        self.listed(key_prefix(&key))
            .filter(|listed| !listed.earlier)
            .filter_map(move |listed| self.files.get(listed.file).copied())
    }

    /// The names of the files that may hold the record at `key`, the index's own first.
    pub(super) fn files_of(&self, key: &[u8; 32]) -> Vec<[u8; 32]> {
        let files = self
            .listed(key_prefix(key))
            .filter_map(|listed| self.files.get(listed.file));
        files.copied().collect()
    }

    /// The names of the index's files, the one it took last first, then of the others.
    pub(super) fn latest_first(&self) -> impl Iterator<Item = &[u8; 32]> {
        let own = self.files.iter().take(self.own).rev();
        own.chain(self.files.iter().skip(self.own))
    }

    /// The first bytes of the keys that a file other than `files` lists.
    pub(super) fn listed_beside(
        &self,
        files: &BTreeSet<[u8; 32]>,
    ) -> BTreeSet<[u8; KEY_PREFIX_LEN]> {
        let named = |at: usize| self.files.get(at).is_some_and(|file| files.contains(file));
        let others = self.keys.iter().filter(|listed| !named(listed.file));
        others.map(|listed| listed.prefix).collect()
    }

    fn listed(&self, prefix: [u8; KEY_PREFIX_LEN]) -> impl Iterator<Item = &ListedKey> {
        let first = self.keys.partition_point(|listed| listed.prefix < prefix);
        let listed = self.keys.iter().skip(first);
        listed.take_while(move |listed| listed.prefix == prefix)
    }
}

/// The newest index the device has whole ([`last_index`]) of each history that was asked about, by
/// its history record's key, in memory only: opening one reads every page the device keeps of it,
/// which grow with what has moved. The store's rows decide: an index is dropped before each commit
/// that changes them. The history record may name a newer one by then.
#[derive(Clone, Default)]
pub(in crate::app) struct OpenIndexes(Arc<Mutex<BTreeMap<[u8; 32], Arc<KeptIndex>>>>);

impl OpenIndexes {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<[u8; 32], Arc<KeptIndex>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The open index of the history `key`, when its root is `root`.
    fn get(&self, key: &[u8; 32], root: &[u8; 32]) -> Option<Arc<KeptIndex>> {
        let open = self.lock();
        open.get(key).filter(|index| index.name == *root).cloned()
    }

    fn close(&self, key: &[u8; 32]) {
        self.lock().remove(key);
    }

    /// Close every index, as [`clear_on_leave`] removes their rows.
    pub(in crate::app) fn clear(&self) {
        self.lock().clear();
    }
}

/// What the Homeserver answered for and didn't give this app, by the history record's key. In
/// memory only, so a restart asks again.
#[derive(Clone, Debug, Default)]
pub(in crate::app) struct WithheldIndexes {
    /// The histories whose index it didn't give.
    indexes: BTreeMap<[u8; 32], Withheld>,
    /// The histories in whose folder it refused the app something. The app writes and removes
    /// nothing there while that lasts.
    refused: BTreeMap<[u8; 32], Unusable>,
    /// The files the app noted and can't read yet, by their names instead. It writes no other for
    /// their history while that lasts.
    closed_notes: BTreeMap<[u8; 32], Unusable>,
    /// The history files it didn't give, by their names.
    pub(super) files: BTreeMap<[u8; 32], Unusable>,
}

/// An answer without the index. Background work doesn't ask the same again: nothing else would
/// come of it.
#[derive(Clone, Debug)]
struct Withheld {
    /// What was asked for.
    wants: Wants,
    /// Why nothing came of it: `closed` is `None` also where a root or a page is lost there, or
    /// where this app can't join the roots.
    answer: Unusable,
    rests: Rests,
}

/// Which runs have nothing to do for a history after an answer without its index, until something
/// else is wanted or the answer lasts no more ([`Unusable::lasts`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Rests {
    /// Those that move no record. One that does goes on without the part of the index that is
    /// lost.
    Reading,
    /// All but one whose records fill a history file: nothing is left of the index, and that file
    /// begins another one.
    UntilAFile,
    /// All.
    All,
}

impl WithheldIndexes {
    /// The answer to what `place` wants now, while it is one.
    fn get(&self, state: &AppState, place: &Place, wants: &Wants) -> Option<&Withheld> {
        let withheld = self.indexes.get(&place.key);
        withheld.filter(|held| held.wants == *wants && held.answer.lasts(state, place))
    }
}

/// What a run asks for at a history: what is `missing` to say where its records are, or, where
/// that is nothing as there is no history record, every root, before the first records move.
fn asked_for(state: &AppState, missing: Option<&Wants>) -> Wants {
    missing.cloned().unwrap_or_else(|| Wants::Every {
        over: None,
        lost: state.own_doc.body().recovery_from,
    })
}

impl std::fmt::Debug for OpenIndexes {
    // An index says which records there are, which stays out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OpenIndexes({})", self.lock().len())
    }
}

/// The value the app holds of the history record `record`, `None` where it doesn't read. The app
/// may not be able to go by it ([`is_trusted`]).
pub(super) fn pointer(record: &SharedRecord) -> Option<HistoryPointer> {
    HistoryPointer::read(record.content.value()?).ok()
}

/// Whether what the app holds of the history record is the Dispatch's one current write of it,
/// and nothing puts it in doubt.
pub(super) fn is_trusted(record: &SharedRecord) -> bool {
    !(record.doubtful
        || record.flagged
        || record.not_taken
        || record.deleted
        || record.divergent
        || record.different_write_at_held_version)
}

/// Whether the value of the history record is one that only another app reads, or this one later:
/// of a later version, or sealed under a key it hasn't yet.
fn is_closed(record: &SharedRecord) -> bool {
    match &record.content {
        RecordContent::Value(value) => {
            matches!(HistoryPointer::read(value), Err(Error::LaterVersion(_)))
        }
        RecordContent::Unreadable(unopened) => matches!(unopened, Unopened::KeyNotHeld { .. }),
        RecordContent::Deleted => false,
    }
}

/// The pages the device keeps of the history `K`.
fn pages(cx: &RecordView<'_>, place: &Place) -> Result<BTreeMap<[u8; 32], IndexPage>, AppError> {
    let mut pages = BTreeMap::new();
    for (rest, value) in cx.committed_under(&page_prefix(place))? {
        pages.insert(row_name(&rest)?, read_page(&value)?);
    }
    Ok(pages)
}

/// The page in a row's `value`.
fn read_page(value: &[u8]) -> Result<IndexPage, AppError> {
    let page: String = decode(value)?;
    IndexPage::read(page.as_bytes()).map_err(|_| store_corrupt())
}

/// Whether `value` reads as the row `hist/<K>` it is under.
pub(super) fn is_index_row(_: &str, value: &[u8]) -> bool {
    decode::<IndexRow>(value).is_ok_and(|row| row.root.is_none_or(|root| root.read().is_ok()))
}

/// Whether `value` reads as the row `histp/<K>/<page>` it is under, `rest` being its key after the
/// prefix.
pub(super) fn is_page_row(rest: &str, value: &[u8]) -> bool {
    row_names(rest).is_some() && read_page(value).is_ok()
}

/// The names alone of the pages the device keeps of the history `K`: reading what is in them
/// takes longer the more has moved.
fn page_names(cx: &RecordView<'_>, place: &Place) -> Result<BTreeSet<[u8; 32]>, AppError> {
    let names = cx.committed_keys_under(&page_prefix(place))?;
    names.iter().map(|rest| row_name(rest)).collect()
}

/// The two names a row is under, by the rest of its key after the prefix, and nothing else.
pub(super) fn row_names(rest: &str) -> Option<([u8; 32], [u8; 32])> {
    let (first, second) = rest.split_once('/')?;
    unb64_array(first).ok().zip(unb64_array(second).ok())
}

/// The name a row is under, by the rest of its key after the prefix.
pub(super) fn row_name(rest: &[u8]) -> Result<[u8; 32], AppError> {
    let name = std::str::from_utf8(rest).ok();
    let name = name.and_then(|name| unb64_array(name).ok());
    name.ok_or_else(store_corrupt)
}

fn page_prefix(place: &Place) -> String {
    format!("{PAGE_PREFIX}{}/", b64(&place.key))
}

fn index_row(cx: &RecordView<'_>, place: &Place) -> Result<IndexRow, AppError> {
    let row = cx.committed(&format!("{INDEX_PREFIX}{}", b64(&place.key)))?;
    Ok(row.unwrap_or_default())
}

/// Whether the device has something of an index of `place`: then records have moved, whatever
/// the Dispatch and the Homeserver have.
fn knows_an_index(cx: &RecordView<'_>, place: &Place) -> Result<bool, AppError> {
    let row = index_row(cx, place)?;
    Ok(row.root.is_some() || row.lost_before.is_some() || !page_names(cx, place)?.is_empty())
}

/// Up to where the app knows the history record of `place`: the feed brought every write of it up
/// to there ([`Stubs`](super::Stubs)), or a read showed it there. `None` while the app owes a
/// listing or another read of it: then it may be older than anything else the app knows, and so may
/// its absence be.
fn known_through(cx: &RecordView<'_>, place: &Place) -> Result<Option<FeedPosition>, AppError> {
    let collection = &place.target.collection.name;
    let owner = cx.protocols.of_collection(collection);
    let listing = cx
        .record_data::<ListDue>(LIST_DUE)?
        .is_some_and(|due| owner.is_none_or(|owner| due.at(&owner.name).is_some()));
    let reread = cx.record_data::<IgnoredAny>(&record_reread_key(&place.key))?;
    if listing || reread.is_some() {
        return Ok(None);
    }
    let state = cx.state;
    let told = state
        .history
        .stubs
        .complete_through(state, cx.told_of(collection)?);
    let shown = match cx.held(&place.key, None)? {
        Some(held) => Some(held.observed()),
        None => cx.key_found_absent(&place.key),
    };
    let later = shown.filter(|at| cx.state.received_order(told, *at) == Some(Ordering::Less));
    Ok(Some(later.unwrap_or(told)))
}

/// What the app can say of `place` now, from the device alone (Dispatch spec 10.4), with how far
/// it knows the history record ([`known_through`]).
pub(super) fn standing(
    cx: &RecordView<'_>,
    place: &Place,
) -> Result<(Standing, Option<FeedPosition>), AppError> {
    let leave = cx.state.leave.as_ref();
    if leave.is_some_and(|leave| leave.keys_deleted_ms.is_some()) {
        return Ok((Standing::Left, None));
    }
    let known = known_through(cx, place)?;
    let standing = match known {
        Some(_) => current_standing(cx, place)?,
        None => Standing::Unreadable,
    };
    Ok((standing, known))
}

/// [`standing`], by a history record that isn't older than what else the app knows.
fn current_standing(cx: &RecordView<'_>, place: &Place) -> Result<Standing, AppError> {
    if !cx.state.cert.holds_scope(place.read_scope()) {
        return Ok(Standing::Unreadable);
    }
    let lost = cx.state.own_doc.body().recovery_from;
    let unknown =
        unknown_write(cx, place)?.filter(|at| lost.is_none_or(|lost| at.generation > lost));
    if let Some(at) = unknown {
        return Ok(Standing::Unknown(at));
    }
    let Some(record) = cx.record(&place.target)? else {
        let unsure = lost.is_some() && index_row(cx, place)?.none_after != lost;
        return Ok(if unsure || knows_an_index(cx, place)? {
            Standing::Unjoined { over: None, lost }
        } else {
            Standing::None
        });
    };
    if is_closed(&record) {
        return Ok(Standing::Unreadable);
    }
    let settled = is_trusted(&record) && lost.is_none_or(|lost| record.version.generation > lost);
    let Some(pointer) = pointer(&record).filter(|_| settled) else {
        let held = cx.held(&place.key, None)?;
        let over = held.map(|held| held.base_application());
        return Ok(Standing::Unjoined { over, lost });
    };
    let name = pointer.index;
    if let Some(open) = cx.state.history.open_indexes.get(&place.key, &name) {
        return Ok(Standing::Whole(open));
    }
    let last = index_row(cx, place)?.root;
    if last.is_none_or(|root| root.name != name) {
        return Ok(Standing::Behind(name));
    }
    Ok(last_index(cx, place)?.map_or(Standing::Behind(name), Standing::Whole))
}

/// The newest index of `place` whose every page the device keeps, which may not be the current one.
pub(super) fn last_index(
    cx: &RecordView<'_>,
    place: &Place,
) -> Result<Option<Arc<KeptIndex>>, AppError> {
    let row = index_row(cx, place)?;
    let Some(root) = row.root else {
        return Ok(None);
    };
    let indexes = &cx.state.history.open_indexes;
    if let Some(open) = indexes.get(&place.key, &root.name) {
        return Ok(Some(open));
    }
    let (name, root) = (root.name, root.read()?);
    let mut kept = pages(cx, place)?;
    let named: Option<Vec<IndexPage>> = root.pages().iter().map(|name| kept.remove(name)).collect();
    let Some(named) = named else {
        return Ok(None);
    };
    let index = Index::new(root, named).map_err(|_| store_corrupt())?;
    let others: Vec<_> = kept
        .into_values()
        .flat_map(|page| page.files().to_vec())
        .collect();
    let open = Arc::new(KeptIndex::open(name, &index, &others, row.lost_before));
    indexes.lock().insert(place.key, Arc::clone(&open));
    Ok(Some(open))
}

/// Where the app saw a write of the history record that it didn't take, later than what it holds of
/// the record, if anything. A write of which it kept more is in what it holds.
fn unknown_write(cx: &RecordView<'_>, place: &Place) -> Result<Option<FeedPosition>, AppError> {
    let Some(at) = uncertain_write(cx, &place.target.collection.name, &place.key)? else {
        return Ok(None);
    };
    let held = cx.held(&place.key, None)?;
    let is_earlier = held.is_some_and(|held| {
        let order = cx.state.received_order(at, held.observed());
        matches!(order, Some(Ordering::Less | Ordering::Equal))
    });
    Ok((!is_earlier).then_some(at))
}

/// Whether the history record as the app knows it, up to `known` ([`known_through`]), says of the
/// record at `key` of `collection` whether it moved, and where to. A record that moves is deleted
/// after the history record names its file, so the app knows of every move once `known` is as late
/// as the last place in the feed where the Dispatch may not have had the record. No place is later
/// than all of these:
/// - what the feed told, as a stub there may be a delete;
/// - for a record that isn't at the Dispatch, where the app saw that last: in what it holds of it,
///   or by a read or a listing ahead of the feed that didn't find it;
/// - for one that is, the write that its current one goes over.
pub(super) fn covers(
    cx: &RecordView<'_>,
    known: Option<FeedPosition>,
    collection: &str,
    key: &[u8; 32],
) -> Result<bool, AppError> {
    let away = match cx.held(key, None)? {
        Some(held) if held.gone_at().is_none() => {
            let lost = cx.state.own_doc.body().recovery_from;
            [Some(held.written_over(lost)), None]
        }
        held => [
            held.map(|held| held.observed()),
            cx.found_absent(collection, key),
        ],
    };
    let told = cx.told_of(collection)?;
    Ok(known.is_some_and(|known| {
        away.into_iter().flatten().chain([told]).all(|at| {
            let order = cx.state.received_order(at, known);
            matches!(order, Some(Ordering::Less | Ordering::Equal))
        })
    }))
}

/// What the index on the device says of a record.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Judged {
    pub(super) moved: Moved,
    /// Whether a part of the index that was lost may have listed it.
    pub(super) lost: bool,
}

/// [`App::moved`], from what `cx` shows.
pub(in crate::app) fn judge(
    cx: &RecordView<'_>,
    collection: &str,
    policy: &Policy,
    key: &[u8; 32],
    dated_ms: u64,
) -> Result<Moved, AppError> {
    let place = Place::of(cx.protocols, cx.state, collection, policy)?;
    let mut judge = Judge::new(cx);
    Ok(judge
        .judge(place.as_ref(), collection, key, dated_ms)?
        .moved)
}

/// Says of records what the index on the device does, going by each history's record once.
pub(super) struct Judge<'a> {
    cx: &'a RecordView<'a>,
    histories: BTreeMap<[u8; 32], (Standing, Option<FeedPosition>)>,
}

impl<'a> Judge<'a> {
    pub(super) fn new(cx: &'a RecordView<'a>) -> Self {
        Self {
            cx,
            histories: BTreeMap::new(),
        }
    }

    /// Whether another read of the history record of `place` is all that is missing to say
    /// where the record at `key` of `collection` is.
    pub(super) fn needs_the_record(
        &mut self,
        place: &Place,
        collection: &str,
        key: &[u8; 32],
    ) -> Result<bool, AppError> {
        let (standing, known) = self.history(place)?;
        let known = *known;
        let telling = matches!(
            standing,
            Standing::None | Standing::Behind(_) | Standing::Whole(_)
        );
        let is_unknown = matches!(standing, Standing::Unknown(_));
        Ok(is_unknown || telling && known.is_some() && !covers(self.cx, known, collection, key)?)
    }

    /// The history of `place` as the app knows it, looked at once.
    fn history(&mut self, place: &Place) -> Result<&(Standing, Option<FeedPosition>), AppError> {
        Ok(match self.histories.entry(place.key) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(new) => new.insert(standing(self.cx, place)?),
        })
    }

    /// What the index of `place`, the record's history, says of the record at `key` of
    /// `collection`.
    pub(super) fn judge(
        &mut self,
        place: Option<&Place>,
        collection: &str,
        key: &[u8; 32],
        dated_ms: u64,
    ) -> Result<Judged, AppError> {
        let mut lost = false;
        let Some(place) = place else {
            let moved = Moved::NoHistory;
            return Ok(Judged { moved, lost });
        };
        let state = self.cx.state;
        let known = self.history(place)?.1;
        let is_known = covers(self.cx, known, collection, key)?;
        let (standing, _) = self.history(place)?;
        let moved = match standing {
            Standing::Left => Moved::CantTell { later: false },
            _ if !is_known => Moved::CantTell { later: true },
            Standing::None => Moved::NoHistory,
            Standing::Unreadable | Standing::Unknown(_) => Moved::CantTell { later: true },
            Standing::Unjoined { .. } | Standing::Behind(_) => {
                let wants = standing.wants();
                let withheld = wants
                    .as_ref()
                    .and_then(|wants| state.history.withheld_indexes.get(state, place, wants));
                Moved::CantTell {
                    later: withheld.is_none_or(|withheld| withheld.answer.closed.is_some()),
                }
            }
            Standing::Whole(index) => {
                lost = index.root.may_have_listed(dated_ms);
                match index.files_of(key) {
                    files if !files.is_empty() => Moved::Listed(files),
                    _ if lost => Moved::CantTell { later: false },
                    _ => Moved::NotListed,
                }
            }
        };
        Ok(Judged { moved, lost })
    }
}

impl App {
    /// Where the record at `key` of `collection` under `policy` is, for a collection with a
    /// history ([`super::super::Protocol::history_of`]): one the Dispatch holds no more may be in
    /// a history file (Dispatch spec 10.4). It asks nobody: the app keeps the index, which
    /// [`App::next_history_task`] reads. For a collection without a history it is
    /// [`Moved::NoHistory`].
    ///
    /// `dated_ms` is the time the protocol gives the record, in Unix milliseconds, 0 where it
    /// knows none. It counts only once a part of the index was lost at the Homeserver: one dated
    /// before that may have been listed there.
    ///
    /// As a record's absence, the answer is as of what the app has read of the Dispatch.
    ///
    /// [`Moved::CantTell`], with whether asking again can help, while:
    /// - the app can't go by the history record: its key isn't there yet, its value is of a later
    ///   version, or [`SharedRecord`] has a doubt about it;
    /// - the history record the app holds may be older than what it knows of the record: it owes a
    ///   listing of its collections or another read of the history record, or a read or listing
    ///   ahead of the feed showed that the record isn't at the Dispatch ([`App::look_up`]), or that
    ///   it is there again, or the feed showed a write only as a stub, and the app hasn't read on to
    ///   the one in its place;
    /// - the app didn't take a write of the history record that it could check once it has more,
    ///   such as the certificate of the app that made it;
    /// - the app hasn't read the current index, as one whose certificate has no access to the
    ///   history folder never does;
    /// - the provider was lost and the index not written since, so another one may list more
    ///   files; or there is no history record since the loss, and the app hasn't found that the
    ///   Homeserver has none of its files; or there is none though the device has read an index,
    ///   as a restore may leave it;
    /// - the index doesn't list the record, and a part of it was lost at the Homeserver after
    ///   `dated_ms`;
    /// - the app has left.
    ///
    /// # Errors
    ///
    /// A store failure, [`super::super::Refusal::NotNow`] after a failed save until the next
    /// [`App::receive`], or [`super::super::Refusal::Usage`] for a history the protocol can't
    /// have.
    pub async fn moved(
        &self,
        collection: &str,
        policy: &Policy,
        key: &[u8; 32],
        dated_ms: u64,
    ) -> Result<Moved, AppError> {
        self.require_loaded()?;
        judge(&self.history_view(), collection, policy, key, dated_ms)
    }

    /// Note that nothing came of what was `asked` for `place` ([`Standing::wants`]), and which runs
    /// have nothing to do then. The history record may want something else by now, and the app may
    /// have another certificate than it asked under, of which this says nothing.
    pub(super) fn note_withheld(
        &mut self,
        place: &Place,
        asked: Option<&Wants>,
        answer: Unusable,
        rests: Rests,
    ) {
        let withheld = Withheld {
            wants: asked_for(&self.state, asked),
            answer,
            rests,
        };
        let indexes = &mut self.state.history.withheld_indexes.indexes;
        indexes.insert(place.key, withheld);
        self.histories.wanted.answered(place);
    }

    /// The runs that have nothing to do at `place`, where asking for what it wants would bring the
    /// answer it had again.
    pub(super) fn withheld(&self, place: &Place, wants: Option<&Wants>) -> Option<Rests> {
        let wants = asked_for(&self.state, wants);
        let withheld = &self.state.history.withheld_indexes;
        let held = withheld.get(&self.state, place, &wants)?;
        Some(held.rests)
    }

    /// Note that the Homeserver refused the app something in the folder of `place`.
    pub(super) fn note_refused_folder(&mut self, place: &Place, answer: Unusable) {
        let refused = &mut self.state.history.withheld_indexes.refused;
        refused.insert(place.key, answer);
    }

    /// Whether the Homeserver would refuse the app again what moving records of `place` needs.
    pub(super) fn is_refused_folder(&self, place: &Place) -> bool {
        let refused = self.state.history.withheld_indexes.refused.get(&place.key);
        refused.is_some_and(|answer| answer.lasts(&self.state, place))
    }

    /// Note that the app can't read `file`, which it noted, yet.
    pub(super) fn note_closed(&mut self, file: [u8; 32], answer: Unusable) {
        let closed = &mut self.state.history.withheld_indexes.closed_notes;
        closed.insert(file, answer);
    }

    /// Whether the app still can't read `file`, which it noted for `place`.
    pub(super) fn is_note_closed(&self, place: &Place, file: &[u8; 32]) -> bool {
        let closed = self.state.history.withheld_indexes.closed_notes.get(file);
        closed.is_some_and(|answer| answer.lasts(&self.state, place))
    }

    /// Note that the app has what says where the records of `place` are.
    pub(super) fn note_given(&mut self, place: &Place) {
        self.state
            .history
            .withheld_indexes
            .indexes
            .remove(&place.key);
        self.histories.wanted.remove(place);
    }

    /// The app's committed state, to read a history from, with what it read ahead of the feed.
    pub(in crate::app) fn history_view(&self) -> RecordView<'_> {
        RecordView::for_history(
            &self.state,
            &self.protocols,
            self.env.store.store().as_ref(),
            &self.ns,
            &self.histories.absences,
        )
    }

    /// The newest root whose every page the device has, with its name.
    pub(super) fn kept_root(
        &self,
        place: &Place,
    ) -> Result<Option<([u8; 32], IndexRoot)>, AppError> {
        let Some(root) = index_row(&self.history_view(), place)?.root else {
            return Ok(None);
        };
        Ok(Some((root.name, root.read()?)))
    }

    /// The names of `place`'s pages the device keeps.
    pub(super) fn kept_page_names(&self, place: &Place) -> Result<BTreeSet<[u8; 32]>, AppError> {
        page_names(&self.history_view(), place)
    }

    /// `place`'s pages the device keeps, by name.
    pub(super) fn kept_pages(
        &self,
        place: &Place,
    ) -> Result<BTreeMap<[u8; 32], IndexPage>, AppError> {
        pages(&self.history_view(), place)
    }

    /// Keep what a root the app opened says of a lost part of the index, also where the app never
    /// gets all of that root's pages: a later root may leave it out.
    pub(super) async fn keep_lost_before(
        &mut self,
        place: &Place,
        lost_before: Option<u64>,
    ) -> Result<(), AppError> {
        let row = index_row(&self.history_view(), place)?;
        if lost_before <= row.lost_before {
            return Ok(());
        }
        let mut tx = self.tx()?;
        let row = IndexRow {
            lost_before,
            none_after: None,
            ..row
        };
        tx.put(&format!("{INDEX_PREFIX}{}", b64(&place.key)), &row)?;
        self.state.history.open_indexes.close(&place.key);
        self.commit(tx).await
    }

    /// Up to when a lost part of an index of `place` may have listed a record, as far as the
    /// device knows.
    pub(super) fn kept_lost_before(&self, place: &Place) -> Result<Option<u64>, AppError> {
        Ok(index_row(&self.history_view(), place)?.lost_before)
    }

    /// Keep index pages the app opened, by name.
    pub(super) async fn keep_pages(
        &mut self,
        place: &Place,
        pages: Vec<([u8; 32], IndexPage)>,
    ) -> Result<(), AppError> {
        for (name, page) in pages {
            let page = String::from_utf8(page.to_json()?).map_err(|_| store_corrupt())?;
            let mut tx = self.tx()?;
            tx.put(&format!("{}{}", page_prefix(place), b64(&name)), &page)?;
            self.state.history.open_indexes.close(&place.key);
            self.commit(tx).await?;
        }
        Ok(())
    }

    /// Note that the device has every page of `root`, and drop the pages it takes the place of:
    /// those whose files `root` names all, with all their keys.
    pub(super) async fn keep_root(
        &mut self,
        place: &Place,
        name: [u8; 32],
        root: &IndexRoot,
    ) -> Result<(), AppError> {
        let kept = self.kept_pages(place)?;
        let own = root.pages().iter().filter_map(|page| kept.get(page));
        let named = unite(own.flat_map(IndexPage::files));
        let named: BTreeMap<_, _> = named.iter().map(|file| (file.name, file)).collect();
        let is_named = |file: &ListedFile| {
            let named = named.get(&file.name);
            named.is_some_and(|named| named.has_keys_of(file))
        };
        let json = String::from_utf8(root.to_json()?).map_err(|_| store_corrupt())?;
        let mut tx = self.tx()?;
        for (page, content) in &kept {
            if !root.pages().contains(page) && content.files().iter().all(is_named) {
                tx.delete(&format!("{}{}", page_prefix(place), b64(page)))?;
            }
        }
        let row = index_row(&self.history_view(), place)?;
        let row = IndexRow {
            root: Some(KeptRoot { name, json }),
            lost_before: row.lost_before.max(root.lost_before()),
            none_after: None,
        };
        tx.put(&format!("{INDEX_PREFIX}{}", b64(&place.key)), &row)?;
        self.state.history.open_indexes.close(&place.key);
        self.commit(tx).await
    }

    /// Whether the device has every page of `root` ([`App::keep_root`]).
    pub(super) fn keeps_root(&self, place: &Place, root: &[u8; 32]) -> Result<bool, AppError> {
        let row = index_row(&self.history_view(), place)?;
        Ok(row.root.is_some_and(|kept| kept.name == *root))
    }

    /// Whether the device has something of an index of `place`.
    pub(super) fn knows_an_index(&self, place: &Place) -> Result<bool, AppError> {
        knows_an_index(&self.history_view(), place)
    }

    /// Note that the Homeserver has no root of `place` after the loss of generation `lost`, and
    /// the device nothing of one ([`App::knows_an_index`]).
    pub(super) async fn keep_no_root(&mut self, place: &Place, lost: u64) -> Result<(), AppError> {
        let row = IndexRow {
            none_after: Some(lost),
            ..index_row(&self.history_view(), place)?
        };
        let mut tx = self.tx()?;
        tx.put(&format!("{INDEX_PREFIX}{}", b64(&place.key)), &row)?;
        self.commit(tx).await
    }
}

#[cfg(test)]
mod tests {
    use super::{Index, KeptIndex, ListedFile};

    #[test]
    fn test_history_current_files_exclude_earlier_listings_even_of_a_current_file() {
        let key = [1; 32];
        let other = [2; 32];
        let first = ListedFile::new([4; 32], [&key, &key]).unwrap();
        let second = ListedFile::new([3; 32], [&key]).unwrap();
        let update = Index::with_files(None, [&first, &second], None)
            .unwrap()
            .unwrap();
        let index = Index::new(update.root(&[[5; 32]]).unwrap(), update.pages).unwrap();
        // The earlier root listed another key in the first file, and the same key in a third.
        let earlier = [
            ListedFile::new(first.name, [&key, &other]).unwrap(),
            ListedFile::new([6; 32], [&key]).unwrap(),
        ];
        let kept = KeptIndex::open([7; 32], &index, &earlier, None);
        assert_eq!(
            kept.listed_in(key).collect::<Vec<_>>(),
            [first.name, second.name]
        );
        assert!(!kept.lists(&first.name, &other));
        assert!(!kept.lists(&[6; 32], &key));
        // Lookup still finds those files. They cannot justify dropping a retained copy.
        assert_eq!(kept.files_of(&other), [first.name]);
        assert_eq!(kept.files_of(&key), [first.name, second.name, [6; 32]]);
    }
}
