//! The index of a history: which file holds which record, in pages the root names (Dispatch
//! wire 3.14).

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use super::{read_versioned, write_json};
use crate::enc::{b64, serde_b64, unb64, unb64_array};
use crate::error::{Result, invalid};
use crate::sealed::MAX_JSON_LEN;
use crate::time::{parse_rfc3339, rfc3339};

/// The bytes of a record's key that a page keeps. Two of a million keys share them with a
/// chance of about 1 in 10^17, and the file has the whole key, so a match by chance costs one
/// read and decides nothing.
pub const KEY_PREFIX_LEN: usize = 12;

/// The first 12 bytes of a record's key, which stand for it in an index page (Dispatch wire
/// 3.14).
pub fn key_prefix(key: &[u8; 32]) -> [u8; KEY_PREFIX_LEN] {
    crate::enc::prefix(key)
}

/// One file in an index page: its name, and the first 12 bytes of each of its records' keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedFile {
    /// The file's name.
    #[serde(with = "serde_b64")]
    pub name: [u8; 32],
    #[serde(with = "prefixes")]
    keys: Vec<[u8; KEY_PREFIX_LEN]>,
    #[serde(flatten)]
    other: Map<String, Value>,
}

impl ListedFile {
    /// The entry of the file `name`, which holds the records at `keys`, in this order.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] without a key: no page with such an entry reads.
    pub fn new<'a>(name: [u8; 32], keys: impl IntoIterator<Item = &'a [u8; 32]>) -> Result<Self> {
        let keys: Vec<_> = keys.into_iter().map(key_prefix).collect();
        if keys.is_empty() {
            return invalid("Dispatch wire 3.14: a listed file holds a record");
        }
        Ok(Self {
            name,
            keys,
            other: Map::new(),
        })
    }

    /// The first 12 bytes of the key of each record in the file, in its order.
    pub fn keys(&self) -> &[[u8; KEY_PREFIX_LEN]] {
        &self.keys
    }
}

/// Key prefixes as one base64url text of all of them in a row.
mod prefixes {
    use super::{Deserialize, Deserializer, KEY_PREFIX_LEN, Serializer, b64, unb64};

    pub(super) fn serialize<S: Serializer>(
        keys: &[[u8; KEY_PREFIX_LEN]],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&b64(keys.as_flattened()))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<[u8; KEY_PREFIX_LEN]>, D::Error> {
        let bytes = unb64(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)?;
        let (keys, rest) = bytes.as_chunks::<KEY_PREFIX_LEN>();
        if keys.is_empty() || !rest.is_empty() {
            return Err(serde::de::Error::custom(
                "Dispatch wire 3.14: a file's keys are 12 bytes each, one at least",
            ));
        }
        Ok(keys.to_vec())
    }
}

/// An index page (Dispatch wire 3.14): `{"v":1,"files":[{"name":"...","keys":"..."}, ...]}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexPage {
    v: u64,
    files: Vec<ListedFile>,
    #[serde(flatten)]
    other: Map<String, Value>,
}

impl Default for IndexPage {
    fn default() -> Self {
        Self {
            v: 1,
            files: Vec::new(),
            other: Map::new(),
        }
    }
}

impl IndexPage {
    /// The files the page names, in the order they were added.
    pub fn files(&self) -> &[ListedFile] {
        &self.files
    }

    /// The page's JSON.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] for a page without a file or with one twice.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        self.check()?;
        write_json(self)
    }

    /// Read an opened page ([`super::Binding::open`]).
    ///
    /// # Errors
    ///
    /// [`crate::Error::LaterVersion`] for a later `v`; [`crate::Error::Invalid`] for JSON that
    /// isn't a page's, one without a file or with one twice.
    pub fn read(json: &[u8]) -> Result<Self> {
        let page: Self = read_versioned(json)?;
        page.check()?;
        Ok(page)
    }

    /// Add `file`. `false`, with nothing added, when the page has no room for it: its JSON would
    /// pass the 262,140 bytes of a sealed value (Dispatch wire 6.2).
    fn add(&mut self, file: &ListedFile) -> Result<bool> {
        self.files.push(file.clone());
        let fits = write_json(self)?.len() <= MAX_JSON_LEN;
        if !fits {
            self.files.pop();
        }
        Ok(fits)
    }

    fn check(&self) -> Result<()> {
        if self.files.is_empty() {
            return invalid("Dispatch wire 3.14: a page names a file");
        }
        let names: BTreeSet<_> = self.files.iter().map(|file| file.name).collect();
        if names.len() != self.files.len() {
            return invalid("Dispatch wire 3.14: a page names a file once");
        }
        Ok(())
    }
}

/// An index root (Dispatch wire 3.14): `{"v":1,"pages":["...", ...]}`, with a `lost_before` once
/// a part of the index was lost.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexRoot {
    pages: Vec<[u8; 32]>,
    lost_before: Option<u64>,
    other: Map<String, Value>,
}

#[derive(Serialize, Deserialize)]
struct RootWire {
    v: u64,
    pages: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lost_before: Option<String>,
    #[serde(flatten)]
    other: Map<String, Value>,
}

impl IndexRoot {
    /// The root that names `pages`.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] for a root without a page or with one twice.
    pub fn new(pages: Vec<[u8; 32]>) -> Result<Self> {
        if pages.is_empty() {
            return invalid("Dispatch wire 3.14: a root names a page");
        }
        if pages.iter().collect::<BTreeSet<_>>().len() != pages.len() {
            return invalid("Dispatch wire 3.14: a root names a page once");
        }
        Ok(Self {
            pages,
            lost_before: None,
            other: Map::new(),
        })
    }

    /// This root naming `pages` instead, with its [`IndexRoot::lost_before`] and the members this
    /// version doesn't know.
    ///
    /// # Errors
    ///
    /// As [`IndexRoot::new`].
    pub fn with_pages(&self, pages: Vec<[u8; 32]>) -> Result<Self> {
        Ok(Self {
            lost_before: self.lost_before,
            other: self.other.clone(),
            ..Self::new(pages)?
        })
    }

    /// This root with the later of its own [`IndexRoot::lost_before`] and `lost_before`.
    #[must_use]
    pub fn with_lost_before(self, lost_before: Option<u64>) -> Self {
        Self {
            lost_before: self.lost_before.max(lost_before),
            ..self
        }
    }

    /// The time in Unix milliseconds up to which a lost part of the index may have listed a
    /// record, `None` while none was lost (Dispatch wire 3.14).
    pub fn lost_before(&self) -> Option<u64> {
        self.lost_before
    }

    /// Whether a lost part of the index may have listed a record of `dated_ms`, the time its
    /// protocol gives it: then it can't be told where the index doesn't list the record (Dispatch
    /// wire 3.14 "A key no file lists").
    pub fn may_have_listed(&self, dated_ms: u64) -> bool {
        self.lost_before.is_some_and(|before| before > dated_ms)
    }

    /// The pages' names, the one that takes new files last.
    pub fn pages(&self) -> &[[u8; 32]] {
        &self.pages
    }

    /// The root's JSON.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] for more pages than a sealed value has room for.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        let json = write_json(&RootWire {
            v: 1,
            pages: self.pages.iter().map(|name| b64(name)).collect(),
            lost_before: self.lost_before.map(rfc3339),
            other: self.other.clone(),
        })?;
        if json.len() > MAX_JSON_LEN {
            return invalid("Dispatch wire 3.14: the index has no room for another page");
        }
        Ok(json)
    }

    /// Read an opened root ([`super::Binding::open`]).
    ///
    /// # Errors
    ///
    /// [`crate::Error::LaterVersion`] for a later `v`; [`crate::Error::Invalid`] for JSON that
    /// isn't a root's, and as [`IndexRoot::new`].
    pub fn read(json: &[u8]) -> Result<Self> {
        let RootWire {
            pages,
            lost_before,
            other,
            ..
        } = read_versioned(json)?;
        let pages = pages
            .iter()
            .map(|name| unb64_array(name))
            .collect::<Result<_>>()?;
        Ok(Self {
            lost_before: lost_before.as_deref().map(parse_rfc3339).transpose()?,
            other,
            ..Self::new(pages)?
        })
    }
}

/// A whole index: a root and every page it names.
///
/// Nothing in it says which of two files is newer. A record that came back to the Dispatch and
/// moved again is in both, and a reader opens both (Dispatch spec 10.4). So two indexes are joined
/// by naming the files of both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Index {
    root: IndexRoot,
    pages: Vec<IndexPage>,
}

/// What a writer stores to add files to an index ([`Index::with_files`]): first the pages, then
/// the root that names them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexUpdate {
    before: Option<IndexRoot>,
    lost_before: Option<u64>,
    /// The pages of the root before that stay as they are stored, in its order.
    pub kept: Vec<[u8; 32]>,
    /// The pages to store.
    pub pages: Vec<IndexPage>,
}

impl IndexUpdate {
    /// The new root, once [`IndexUpdate::pages`] are stored under `names`, in their order: the
    /// pages that stay as they are, then these.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] when there isn't one name for each page, and as
    /// [`IndexRoot::new`].
    pub fn root(&self, names: &[[u8; 32]]) -> Result<IndexRoot> {
        if names.len() != self.pages.len() {
            return invalid("Dispatch wire 3.14: a root names every page of its index");
        }
        let pages = [self.kept.as_slice(), names].concat();
        let root = match &self.before {
            Some(before) => before.with_pages(pages),
            None => IndexRoot::new(pages),
        };
        Ok(root?.with_lost_before(self.lost_before))
    }

    /// Refuse an update whose root has no room for its pages. Every name takes the same space, so
    /// this is known before a page is stored.
    fn check_room(&self) -> Result<()> {
        let new = vec![[0; 32]; self.pages.len()];
        let before = self.before.as_ref();
        let (lost_before, other) = before
            .map(|root| (root.lost_before, root.other.clone()))
            .unwrap_or_default();
        let root = IndexRoot {
            pages: [self.kept.as_slice(), &new].concat(),
            lost_before: lost_before.max(self.lost_before),
            other,
        };
        root.to_json().map(drop)
    }
}

impl Index {
    /// The index of `root`, whose pages are `pages`, in its order.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] when their number differs, and for a page without a file or with
    /// one twice.
    pub fn new(root: IndexRoot, pages: Vec<IndexPage>) -> Result<Self> {
        if root.pages.len() != pages.len() {
            return invalid("Dispatch wire 3.14: an index is its root and every page it names");
        }
        for page in &pages {
            page.check()?;
        }
        Ok(Self { root, pages })
    }

    /// The index's root.
    pub fn root(&self) -> &IndexRoot {
        &self.root
    }

    /// The pages, in the root's order.
    pub fn pages(&self) -> &[IndexPage] {
        &self.pages
    }

    /// The files it names, in its order.
    pub fn files(&self) -> impl Iterator<Item = &ListedFile> {
        self.pages.iter().flat_map(|page| &page.files)
    }

    /// The files that list the record at `key`, in its order. Another key can have the same first
    /// 12 bytes, so a file may turn out not to have the record.
    pub fn files_of(&self, key: &[u8; 32]) -> impl Iterator<Item = &ListedFile> {
        let prefix = key_prefix(key);
        self.files().filter(move |file| file.keys.contains(&prefix))
    }

    /// The index of `index`'s files and `files`, `None` for no index yet: `index`'s last page
    /// takes them while they fit, then new pages do. Every other page stays as it is stored. Its
    /// root has the later of `index`'s [`IndexRoot::lost_before`] and `lost_before`. `None` when
    /// `index` has all of this already.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] for a file whose entry alone fits no page, and for more pages than
    /// the root has room for.
    pub fn with_files<'a>(
        index: Option<&Self>,
        files: impl IntoIterator<Item = &'a ListedFile>,
        lost_before: Option<u64>,
    ) -> Result<Option<IndexUpdate>> {
        let mut named: BTreeSet<_> = index
            .into_iter()
            .flat_map(|index| index.files().map(|file| file.name))
            .collect();
        let mut kept = index.map_or_else(Vec::new, |index| index.root.pages.clone());
        // The page being filled, and its name while it is as stored.
        let mut stored = kept.pop();
        let mut page = index
            .and_then(|index| index.pages.last().cloned())
            .unwrap_or_default();
        let mut pages = Vec::new();
        for file in files {
            if !named.insert(file.name) {
                continue;
            }
            if !page.add(file)? {
                match stored {
                    Some(name) => kept.push(name),
                    None => pages.push(page),
                }
                page = IndexPage::default();
                if !page.add(file)? {
                    return invalid(
                        "Dispatch wire 3.14: a file names more records than a page holds",
                    );
                }
            }
            stored = None;
        }
        match stored {
            Some(name) if index.is_some_and(|index| index.root.lost_before < lost_before) => {
                kept.push(name);
            }
            None if !page.files.is_empty() => pages.push(page),
            _ => return Ok(None),
        }
        let update = IndexUpdate {
            before: index.map(|index| index.root.clone()),
            lost_before,
            kept,
            pages,
        };
        update.check_room()?;
        Ok(Some(update))
    }
}
