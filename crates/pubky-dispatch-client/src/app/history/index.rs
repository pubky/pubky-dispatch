//! What the device keeps of a history's index.
//!
//! The device keeps every index page it opened, one row each, and the root whose pages it has
//! in full. A later root without a file an earlier one named never takes that file away.

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::enc::{b64, serde_b64, unb64_array};
use pubky_dispatch_core::history::{HistoryPointer, IndexPage, IndexRoot};
use serde::{Deserialize, Serialize};

use super::super::records::store_corrupt;
use super::super::state::{Tx, decode};
use super::super::{App, AppError, ReceiveContext, SharedRecord};
use super::Place;

/// `hist/<K>`: the root of the history whose record is `K`.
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
}

#[derive(Clone, Serialize, Deserialize)]
struct KeptRoot {
    #[serde(with = "serde_b64")]
    name: [u8; 32],
    json: String,
}

/// The value the app holds of the history record `record`, `None` where it doesn't read. The app
/// may not be able to go by it ([`is_trusted`]).
fn pointer(record: &SharedRecord) -> Option<HistoryPointer> {
    HistoryPointer::read(record.content.value()?).ok()
}

/// Whether what the app holds of the history record is the Dispatch's one current write of it,
/// and nothing puts it in doubt.
fn is_trusted(record: &SharedRecord) -> bool {
    !(record.doubtful
        || record.flagged
        || record.not_taken
        || record.deleted
        || record.divergent
        || record.different_write_at_held_version)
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
        let page: String = decode(&value)?;
        let page = IndexPage::read(page.as_bytes()).map_err(|_| store_corrupt())?;
        pages.insert(name, page);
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

/// The root the history record of `place` names, where the device hasn't all of its index. `None`
/// too where there is no such record, or none the app can go by: one it can't read, one in doubt,
/// or one from before a provider loss.
pub(super) fn root_to_read(
    cx: &ReceiveContext<'_>,
    place: &Place,
) -> Result<Option<[u8; 32]>, AppError> {
    let leave = cx.state().leave.as_ref();
    if leave.is_some_and(|leave| leave.keys_deleted_ms.is_some())
        || !cx.cert().holds_scope(place.read_scope())
    {
        return Ok(None);
    }
    let lost = cx.state().own_doc.body().recovery_from;
    let record = cx.record(&place.target)?.filter(|record| {
        is_trusted(record) && lost.is_none_or(|lost| record.version.generation > lost)
    });
    let Some(pointer) = record.as_ref().and_then(pointer) else {
        return Ok(None);
    };
    let kept = index_row(cx, place)?.root;
    Ok(Some(pointer.index).filter(|name| kept.is_none_or(|root| root.name != *name)))
}

impl App {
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
            let page = String::from_utf8(page.to_json()?).map_err(|_| store_corrupt())?;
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
        };
        tx.put(&format!("{INDEX_PREFIX}{}", b64(&place.key)), &row)?;
        self.commit(tx).await
    }
}
