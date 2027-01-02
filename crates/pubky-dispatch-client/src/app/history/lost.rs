//! A part of a history's index that the Homeserver lost (Dispatch spec 10.4 "A lost part").
//!
//! An app that moves records lists again what it can find of the files a lost root or page named:
//! from the pages on the device, from the other pages in the folder, and from the history files
//! that no page lists. The new root says up to when a file that is gone too may have had a record.

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::history::{
    HistoryFile, Index, IndexPage, IndexRoot, ListedFile, StoredKind,
};

use super::super::AppError;
use super::Place;
use super::files::{Closed, Opened};
use super::index::HistoryIndexReader;
use super::run::{At, FilesFor, Reads, Work, read_missing};

/// What a run knows of an index the Homeserver lost a part of.
#[derive(Default)]
pub(super) struct Lost {
    /// The roots and pages that are lost.
    pub(super) parts: BTreeSet<[u8; 32]>,
    /// The history files read that no page lists, each with its index entry, `None` for one that
    /// doesn't open.
    unlisted: BTreeMap<[u8; 32], Option<ListedFile>>,
    /// Why the app can't read one of those that are there. It then leaves the index to an app that
    /// can, or to a later run.
    pub(super) closed: Option<Closed>,
    /// The time of the loss, where nothing is left that an index could name.
    pub(super) everything: Option<u64>,
}

impl Lost {
    /// The index entries of the history files found.
    pub(super) fn files(&self) -> Vec<ListedFile> {
        self.unlisted.values().flatten().cloned().collect()
    }

    /// Take the history files that no page lists. One that isn't a history file stays where it is.
    pub(super) fn take_unlisted(&mut self, files: BTreeMap<[u8; 32], Opened<HistoryFile>>) {
        for (name, file) in files {
            let listed = match file {
                Opened::File(file) => file.listed(name).ok(),
                Opened::Closed(why) => {
                    self.closed = self.closed.or(Some(why));
                    None
                }
                Opened::Gone => None,
            };
            self.unlisted.insert(name, listed);
        }
    }

    /// The index of `root` without the pages that are lost or that `kept` doesn't have, `None`
    /// when no page remains.
    pub(super) fn remaining(
        &self,
        root: &IndexRoot,
        kept: &BTreeMap<[u8; 32], IndexPage>,
    ) -> Result<Option<Index>, AppError> {
        let mut names = Vec::new();
        let mut pages = Vec::new();
        for name in root.pages() {
            if let Some(page) = kept.get(name)
                && !self.parts.contains(name)
            {
                names.push(*name);
                pages.push(page.clone());
            }
        }
        if names.is_empty() {
            return Ok(None);
        }
        Ok(Some(Index::new(root.with_pages(names)?, pages)?))
    }
}

/// The next thing to read to find the files a lost part named, `None` once all is read: every page
/// in the folder that isn't in `kept`, then every history file that no page lists.
pub(super) fn find_unlisted(kept: &BTreeMap<[u8; 32], IndexPage>, at: &At) -> Option<Work> {
    let Some(pages) = at.listed.get(&StoredKind::Page) else {
        return Some(Work::List(StoredKind::Page));
    };
    let missing = pages.iter().filter(|page| !kept.contains_key(*page));
    if let Some(work) = read_missing(Reads::Pages, missing, at) {
        return Some(work);
    }
    let Some(files) = at.listed.get(&StoredKind::File) else {
        return Some(Work::List(StoredKind::File));
    };
    let listed = kept.values().flat_map(IndexPage::files);
    let known: BTreeSet<_> = listed
        .map(|file| &file.name)
        .chain(at.lost.unlisted.keys())
        .collect();
    let missing = files.iter().filter(|file| !known.contains(file));
    read_missing(Reads::Files(FilesFor::Unlisted), missing, at)
}

/// Note that the roots and pages `gone` aren't at the Homeserver. One the device has is lost
/// there and nowhere else, so the run goes on with it.
pub(super) fn miss(
    reader: HistoryIndexReader<'_>,
    place: &Place,
    gone: Vec<[u8; 32]>,
    at: &mut At,
) -> Result<(), AppError> {
    let kept = reader.page_names(place)?;
    let root = reader.kept_root(place)?;
    for name in gone {
        if let Some((_, root)) = root.as_ref().filter(|(held, _)| *held == name) {
            at.roots.insert(name, root.clone());
            at.lost.parts.insert(name);
        } else if kept.contains(&name) {
            at.lost.parts.insert(name);
        } else {
            at.gone.insert(name);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pubky_dispatch_core::ident::Policy;

    use super::*;
    use crate::app::history::index::{IndexRow, KeptRoot, index_key, page_key};
    use crate::app::records::{Collection, RecordTarget};
    use crate::app::state::encode;
    use crate::store::{MemoryStore, StateStore, StoreHandle, WriteBatch};

    #[test]
    fn test_lost_miss_classifies_kept_root_kept_pages_and_missing_names_via_index_reader() {
        let ns = "client/detached-lost-miss";
        let policy = Policy::new("sample-a", &["sample-a"]).permanent(None);
        let place = Place {
            target: RecordTarget::new(Collection::new("sample.history", policy), b"h"),
            key: [0x33; 32],
            folder: "/priv/sample/history/".into(),
        };
        let page_name = [0x44; 32];
        let root_name = [0x55; 32];
        let unknown_name = [0x66; 32];
        let file = ListedFile::new([0x77; 32], [&[0x88; 32]]).unwrap();
        let update = Index::with_files(None, [&file], None).unwrap().unwrap();
        let root = update.root(&[page_name]).unwrap();
        let page = update.pages[0].clone();

        let store = Arc::new(MemoryStore::new());
        let mut batch = WriteBatch::new();
        let row = IndexRow {
            root: Some(KeptRoot {
                name: root_name,
                json: String::from_utf8(root.to_json().unwrap()).unwrap(),
            }),
            lost_before: None,
            none_after: None,
        };
        batch
            .put(
                ns,
                index_key(&place.key).into_bytes(),
                encode(&row).unwrap(),
            )
            .unwrap();
        let page_json = String::from_utf8(page.to_json().unwrap()).unwrap();
        batch
            .put(
                ns,
                page_key(&place.key, &page_name).into_bytes(),
                encode(&page_json).unwrap(),
            )
            .unwrap();
        store.commit(batch).unwrap();

        let handle = StoreHandle::inline(store);
        let reader = HistoryIndexReader::new(handle.read_only(), ns);
        let mut at = At::default();
        miss(
            reader,
            &place,
            vec![root_name, page_name, unknown_name],
            &mut at,
        )
        .unwrap();

        assert_eq!(at.roots.get(&root_name), Some(&root));
        assert_eq!(at.lost.parts, BTreeSet::from([root_name, page_name]));
        assert_eq!(at.gone, BTreeSet::from([unknown_name]));
    }
}
