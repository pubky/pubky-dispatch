//! What the device keeps of a history's index, and what it says of a record.
//!
//! The device keeps every index page it opened, one row each, and the root whose pages it has
//! in full. The files a record is in are looked for in all of them: a later root without a file
//! an earlier one named never takes that file away, and this app names it again at its next write.

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::enc::{b64, serde_b64, unb64_array};
use pubky_dispatch_core::history::{
    HistoryPointer, Index, IndexPage, IndexRoot, ListedFile, key_prefix,
};
use pubky_dispatch_core::ident::Policy;
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};

use super::super::records::LIST_DUE;
use super::super::state::{Tx, decode};
use super::super::{App, AppError, ReceiveContext, SharedRecord};
use super::{Moved, Place, store_corrupt};

/// `hist/<K>`: the root of the history whose record is `K`, and after which loss there was none.
const INDEX_PREFIX: &str = "hist/";
/// `histp/<K>/<page>`: an index page the app opened, by its name.
const PAGE_PREFIX: &str = "histp/";

/// Remove what the app keeps of every index (Dispatch spec 12.3).
pub(in crate::app) fn clear_on_leave(tx: &mut Tx) -> Result<(), AppError> {
    tx.delete_prefixes(&[INDEX_PREFIX, PAGE_PREFIX])
}

/// `hist/<K>`.
#[derive(Clone, Default, Serialize, Deserialize)]
struct IndexRow {
    /// The newest root whose every page the app keeps.
    root: Option<KeptRoot>,
    /// The generation lost with a provider, after which the app found no root at the Homeserver:
    /// with no history record either, nothing had moved before the loss.
    none_after: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
struct KeptRoot {
    #[serde(with = "serde_b64")]
    name: [u8; 32],
    json: String,
}

/// What the app can say of a history now.
pub(super) enum Standing {
    /// There is no history record, so nothing moved.
    None,
    /// The history record can't be gone by now.
    Unreadable,
    /// The app can't go by the history record alone, and the files of every root have to be joined
    /// first: the Dispatch was lost since it was written, or there is none since the loss; or it
    /// is divergent, doubtful or has a refused write over it.
    Unjoined,
    /// The history record names this root, whose pages the device hasn't in full.
    Behind([u8; 32]),
    /// The device has the current index.
    Whole(Box<KeptIndex>),
}

/// A current index as the device has it.
pub(super) struct KeptIndex {
    /// The root it names, with its pages.
    pub(super) index: Index,
    /// The files of earlier roots that this one doesn't name.
    pub(super) others: Vec<ListedFile>,
}

impl KeptIndex {
    /// The names of the files that may hold the record at `key`, the index's own first.
    pub(super) fn files_of(&self, key: &[u8; 32]) -> Vec<[u8; 32]> {
        let prefix = key_prefix(key);
        let mut names = BTreeSet::new();
        self.index
            .files()
            .chain(&self.others)
            .filter(|file| file.keys().contains(&prefix) && names.insert(file.name))
            .map(|file| file.name)
            .collect()
    }
}

/// The value of the history record `record`, `None` where the app can't go by it: it doesn't
/// read, or the app refused or didn't take the Dispatch's current write of it.
pub(super) fn pointer(record: &SharedRecord) -> Option<HistoryPointer> {
    if record.doubtful || record.flagged || record.not_taken || record.deleted {
        return None;
    }
    HistoryPointer::read(record.content.value()?).ok()
}

/// The pages the device keeps of the history `K`.
fn pages(
    cx: &ReceiveContext<'_>,
    place: &Place,
) -> Result<BTreeMap<[u8; 32], IndexPage>, AppError> {
    let mut pages = BTreeMap::new();
    for (rest, value) in cx.committed_under(&page_prefix(place))? {
        let name = std::str::from_utf8(&rest)
            .ok()
            .and_then(|rest| unb64_array(rest).ok())
            .ok_or_else(store_corrupt)?;
        pages.insert(name, decode(&value)?);
    }
    Ok(pages)
}

fn page_prefix(place: &Place) -> String {
    format!("{PAGE_PREFIX}{}/", b64(&place.key))
}

fn index_row(cx: &ReceiveContext<'_>, place: &Place) -> Result<IndexRow, AppError> {
    let row = cx.committed(&format!("{INDEX_PREFIX}{}", b64(&place.key)))?;
    Ok(row.unwrap_or_default())
}

/// What the app can say of `place` now, from the device alone (Dispatch spec 10.4).
pub(super) fn standing(cx: &ReceiveContext<'_>, place: &Place) -> Result<Standing, AppError> {
    if !cx.cert().holds_scope(place.read_scope()) {
        return Ok(Standing::Unreadable);
    }
    let lost = cx.state().own_doc.body().recovery_from;
    let row = index_row(cx, place)?;
    let Some(record) = cx.record(&place.target)? else {
        if cx.committed::<IgnoredAny>(LIST_DUE)?.is_some() {
            return Ok(Standing::Unreadable);
        }
        return Ok(if lost.is_some() && row.none_after != lost {
            Standing::Unjoined
        } else {
            Standing::None
        });
    };
    let value = record.content.value();
    if value.is_none_or(|value| HistoryPointer::read(value).is_err()) {
        return Ok(Standing::Unreadable);
    }
    let settled = !record.divergent && !record.different_write_at_held_version;
    let Some(pointer) = pointer(&record)
        .filter(|_| settled && lost.is_none_or(|lost| record.version.generation > lost))
    else {
        return Ok(Standing::Unjoined);
    };
    let behind = Standing::Behind(pointer.index);
    let Some(root) = row.root.filter(|root| root.name == pointer.index) else {
        return Ok(behind);
    };
    let root = IndexRoot::read(root.json.as_bytes()).map_err(|_| store_corrupt())?;
    let mut kept = pages(cx, place)?;
    let named: Option<Vec<IndexPage>> = root.pages().iter().map(|name| kept.remove(name)).collect();
    let Some(named) = named else {
        return Ok(behind);
    };
    let index = Index::new(root, named).map_err(|_| store_corrupt())?;
    let names: BTreeSet<_> = index.files().map(|file| file.name).collect();
    let others = kept
        .into_values()
        .flat_map(|page| page.files().to_vec())
        .filter(|file| !names.contains(&file.name))
        .collect();
    Ok(Standing::Whole(Box::new(KeptIndex { index, others })))
}

/// What the index on the device says of a record.
#[derive(Clone)]
pub(super) struct Judged {
    pub(super) moved: Moved,
    /// Whether a part of the index that was lost may have listed it.
    pub(super) lost: bool,
}

/// [`App::moved`], from what `cx` shows.
pub(in crate::app) fn judge(
    cx: &ReceiveContext<'_>,
    collection: &str,
    policy: &Policy,
    key: &[u8; 32],
    dated_ms: u64,
) -> Result<Moved, AppError> {
    Ok(judge_index(cx, collection, policy, key, dated_ms)?.moved)
}

pub(super) fn judge_index(
    cx: &ReceiveContext<'_>,
    collection: &str,
    policy: &Policy,
    key: &[u8; 32],
    dated_ms: u64,
) -> Result<Judged, AppError> {
    let mut lost = false;
    let moved = match Place::of(cx.protocols(), cx.state(), collection, policy)? {
        None => Moved::NoHistory,
        Some(place) => match standing(cx, &place)? {
            Standing::None => Moved::NoHistory,
            Standing::Unreadable | Standing::Unjoined | Standing::Behind(_) => Moved::CantTell,
            Standing::Whole(index) => {
                lost = index.index.root().may_have_listed(dated_ms);
                match index.files_of(key) {
                    files if !files.is_empty() => Moved::Listed(files),
                    _ if lost => Moved::CantTell,
                    _ => Moved::NotListed,
                }
            }
        },
    };
    Ok(Judged { moved, lost })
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
    /// As a record's absence, the answer is as of what the app has read of the Dispatch: check
    /// first that the app has read on to its head.
    ///
    /// [`Moved::CantTell`] while:
    /// - the app can't go by the history record: its key isn't there yet, its value is of a later
    ///   version, or [`SharedRecord`] has a doubt about it;
    /// - the app hasn't read the current index, as one whose certificate has no access to the
    ///   history folder never does;
    /// - the provider was lost and the index not written since, so another one may list more
    ///   files; or there is no history record since the loss, and the app hasn't found that the
    ///   Homeserver has none of its files;
    /// - the index doesn't list the record, and a part of it was lost at the Homeserver after
    ///   `dated_ms`.
    ///
    /// # Errors
    ///
    /// A store failure, or [`super::super::Refusal::Usage`] for a history the protocol can't have.
    pub async fn moved(
        &self,
        collection: &str,
        policy: &Policy,
        key: &[u8; 32],
        dated_ms: u64,
    ) -> Result<Moved, AppError> {
        judge(&self.history_view(), collection, policy, key, dated_ms)
    }

    /// The app's committed state, to read a history from.
    pub(super) fn history_view(&self) -> ReceiveContext<'_> {
        ReceiveContext::new(
            &self.state,
            &self.protocols,
            "",
            self.env.store.store().as_ref(),
            &self.ns,
            false,
            &[],
            &[],
            &[],
        )
    }

    /// The names of `place`'s pages the device keeps.
    pub(super) fn kept_pages(
        &self,
        place: &Place,
    ) -> Result<BTreeMap<[u8; 32], IndexPage>, AppError> {
        pages(&self.history_view(), place)
    }

    /// Keep index pages the app opened, by name.
    pub(super) async fn keep_pages(
        &mut self,
        place: &Place,
        pages: Vec<([u8; 32], IndexPage)>,
    ) -> Result<(), AppError> {
        for (name, page) in pages {
            let mut tx = self.tx()?;
            tx.put(&format!("{}{}", page_prefix(place), b64(&name)), &page)?;
            self.commit(tx).await?;
        }
        Ok(())
    }

    /// Note that the device has every page of `root`, and drop the pages it takes the place of:
    /// those whose files `root` names all.
    pub(super) async fn keep_root(
        &mut self,
        place: &Place,
        name: [u8; 32],
        root: &IndexRoot,
    ) -> Result<(), AppError> {
        let kept = self.kept_pages(place)?;
        let named: BTreeSet<_> = root
            .pages()
            .iter()
            .filter_map(|page| kept.get(page))
            .flat_map(|page| page.files().iter().map(|file| file.name))
            .collect();
        let json = String::from_utf8(root.to_json()?).map_err(|_| store_corrupt())?;
        let mut tx = self.tx()?;
        for (page, content) in &kept {
            if !root.pages().contains(page)
                && content.files().iter().all(|f| named.contains(&f.name))
            {
                tx.delete(&format!("{}{}", page_prefix(place), b64(page)))?;
            }
        }
        let row = IndexRow {
            root: Some(KeptRoot { name, json }),
            ..index_row(&self.history_view(), place)?
        };
        tx.put(&format!("{INDEX_PREFIX}{}", b64(&place.key)), &row)?;
        self.commit(tx).await
    }

    /// Note that the Homeserver has no root of `place` after the loss of generation `lost`.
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
