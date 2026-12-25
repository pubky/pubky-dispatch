//! The index of a history: which file holds which record, in pages the root names (Dispatch
//! wire 3.14).

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use super::document;
use super::text::{Members, Others, bytes32, elements, string, take_others, with_others};
use crate::enc::{Obj, array, b64, string_array, unb64};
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedFile {
    /// The file's name.
    pub name: [u8; 32],
    keys: Vec<[u8; KEY_PREFIX_LEN]>,
    other: Others,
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
            other: Others::new(),
        })
    }

    fn read(json: &str) -> Result<Self> {
        let mut members = Members::of(json)?;
        let name = bytes32(members.take("name")?)?;
        let bytes = unb64(&string(members.take("keys")?)?)?;
        let (keys, rest) = bytes.as_chunks::<KEY_PREFIX_LEN>();
        if keys.is_empty() || !rest.is_empty() {
            return invalid("Dispatch wire 3.14: a file's keys are 12 bytes each, one at least");
        }
        Ok(Self {
            name,
            keys: keys.to_vec(),
            other: members.others(),
        })
    }

    fn json(&self) -> Vec<u8> {
        let mut known = Obj::new();
        known
            .str("name", &b64(&self.name))
            .str("keys", &b64(self.keys.as_flattened()));
        with_others(known, &self.other)
    }

    /// The first 12 bytes of the key of each record in the file, in its order.
    pub fn keys(&self) -> &[[u8; KEY_PREFIX_LEN]] {
        &self.keys
    }

    /// Whether it lists every key that `other`, an entry of the same file, does.
    pub fn has_keys_of(&self, other: &Self) -> bool {
        self.keys == other.keys || other.keys.iter().all(|key| self.keys.contains(key))
    }

    /// Take what `other`, an entry of the same file, has besides: keys, and members this version
    /// doesn't know. A file's records are in the order of their keys.
    fn take(&mut self, other: &Self) {
        take_others(&mut self.other, &other.other);
        if !self.has_keys_of(other) {
            self.keys.extend(&other.keys);
            self.keys.sort_unstable();
            self.keys.dedup();
        }
    }
}

/// These entries with each file once, where it first is, with the keys of all its entries. A
/// file's name is the hash of its bytes, so entries that differ are a writer's fault. A key that
/// one of them lists counts all the same.
pub fn unite<'a>(files: impl IntoIterator<Item = &'a ListedFile>) -> Vec<ListedFile> {
    let mut united: Vec<ListedFile> = Vec::new();
    let mut places = BTreeMap::new();
    for file in files {
        match places.entry(file.name) {
            Entry::Vacant(place) => {
                place.insert(united.len());
                united.push(file.clone());
            }
            Entry::Occupied(place) => {
                if let Some(known) = united.get_mut(*place.get()) {
                    known.take(file);
                }
            }
        }
    }
    united
}

/// The entries of an index, by the file's name.
type Named = BTreeMap<[u8; 32], ListedFile>;

fn by_name<'a>(files: impl IntoIterator<Item = &'a ListedFile>) -> Named {
    let files = unite(files).into_iter();
    files.map(|file| (file.name, file)).collect()
}

/// `file` with the keys alone that its entry in `named` leaves out, `None` where that has them all.
fn not_named(named: &Named, mut file: ListedFile) -> Option<ListedFile> {
    if let Some(known) = named.get(&file.name) {
        if known.has_keys_of(&file) {
            return None;
        }
        file.keys.retain(|key| !known.keys.contains(key));
    }
    Some(file)
}

/// An index page (Dispatch wire 3.14): `{"v":1,"files":[{"name":"...","keys":"..."}, ...]}`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexPage {
    files: Vec<ListedFile>,
    other: Others,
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
        Ok(self.json())
    }

    fn json(&self) -> Vec<u8> {
        let files: Vec<_> = self.files.iter().map(ListedFile::json).collect();
        let mut known = document();
        known.raw("files", &array(&files));
        with_others(known, &self.other)
    }

    /// Read an opened page ([`super::Binding::open`]).
    ///
    /// # Errors
    ///
    /// [`crate::Error::LaterVersion`] for a later `v`; [`crate::Error::Invalid`] for JSON that
    /// isn't a page's, one without a file or with one twice.
    pub fn read(json: &[u8]) -> Result<Self> {
        let mut members = Members::of_document(json)?;
        let page = Self {
            files: elements(members.take("files")?)?
                .into_iter()
                .map(ListedFile::read)
                .collect::<Result<_>>()?,
            other: members.others(),
        };
        page.check()?;
        Ok(page)
    }

    /// Add `file`, or its keys where the page names it. `false`, with nothing added, when the page
    /// has no room for it: its JSON would pass the 262,140 bytes of a sealed value (Dispatch wire
    /// 6.2).
    fn add(&mut self, file: &ListedFile) -> Result<bool> {
        let known = self.files.iter_mut().find(|known| known.name == file.name);
        let before = known.as_deref().cloned();
        match known {
            Some(known) => known.take(file),
            None => self.files.push(file.clone()),
        }
        if self.json().len() <= MAX_JSON_LEN {
            return Ok(true);
        }
        let known = self.files.iter_mut().find(|known| known.name == file.name);
        match known.zip(before) {
            Some((known, before)) => *known = before,
            None => _ = self.files.pop(),
        }
        Ok(false)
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
    other: Others,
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
            other: Others::new(),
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
        let pages: Vec<_> = self.pages.iter().map(|name| b64(name)).collect();
        let mut known = document();
        known.raw("pages", &string_array(&pages));
        if let Some(lost_before) = self.lost_before {
            known.str("lost_before", &rfc3339(lost_before));
        }
        let json = with_others(known, &self.other);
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
        let mut members = Members::of_document(json)?;
        let pages = elements(members.take("pages")?)?
            .into_iter()
            .map(bytes32)
            .collect::<Result<_>>()?;
        let lost_before = match members.take_if_there("lost_before") {
            None | Some("null") => None,
            Some(time) => Some(parse_rfc3339(&string(time)?)?),
        };
        Ok(Self {
            lost_before,
            other: members.others(),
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

/// What a writer stores to add files to an index ([`Index::with_files`]) or to join several
/// ([`Index::joined`]): first the pages, then the root that names them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexUpdate {
    /// The new root but for its pages: here it has none.
    root: IndexRoot,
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
        self.root.with_pages([self.kept.as_slice(), names].concat())
    }

    /// Refuse an update whose root has no room for its pages. Every name takes the same space, so
    /// this is known before a page is stored.
    fn check_room(&self) -> Result<()> {
        let new = vec![[0; 32]; self.pages.len()];
        let root = IndexRoot {
            pages: [self.kept.as_slice(), &new].concat(),
            ..self.root.clone()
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
    /// takes them while they fit, then new pages do. Every other page stays as it is stored, so a
    /// key that its entry of a file leaves out comes in one more entry of that file. Its root has
    /// the later of `index`'s [`IndexRoot::lost_before`] and `lost_before`. `None` when `index` has
    /// all of this already.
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
        let other = index.map_or_else(Others::new, |index| index.root.other.clone());
        Self::update(index, Vec::new(), files, lost_before, other)
    }

    /// The index of the files of all `pages`, as [`Index::with_files`] makes it from `index`, for
    /// several indexes of one history whose roots are `roots`.
    ///
    /// It keeps the members this version doesn't know (Dispatch wire 3.14): the root has those of
    /// all the roots, and a page with some stays a page of its own, with the files that no other
    /// lists. Where two of them give one member different values, `index` counts, then the first.
    /// `None` when `index` has all of this already.
    ///
    /// # Errors
    ///
    /// As [`Index::with_files`].
    pub fn joined<'a>(
        index: Option<&Self>,
        roots: impl IntoIterator<Item = &'a IndexRoot>,
        pages: impl IntoIterator<Item = &'a IndexPage>,
        lost_before: Option<u64>,
    ) -> Result<Option<IndexUpdate>> {
        let mut other = index.map_or_else(Others::new, |index| index.root.other.clone());
        for root in roots {
            take_others(&mut other, &root.other);
        }
        let mut pages: Vec<_> = pages.into_iter().collect();
        // The smaller first: a page and the one that took its place with one more file both keep
        // some, and so their members.
        pages.sort_by_key(|page| page.files.len());
        let mut named = by_name(index.into_iter().flat_map(Self::files));
        let mut own = Vec::new();
        for page in pages.iter().filter(|page| !page.other.is_empty()) {
            let files = page.files.iter().cloned();
            let files: Vec<_> = files.filter_map(|file| not_named(&named, file)).collect();
            if files.is_empty() {
                continue;
            }
            for file in &files {
                match named.entry(file.name) {
                    Entry::Vacant(place) => _ = place.insert(file.clone()),
                    Entry::Occupied(mut known) => known.get_mut().take(file),
                }
            }
            let other = page.other.clone();
            own.push(IndexPage { files, other });
        }
        let files = pages.iter().flat_map(|page| &page.files);
        Self::update(index, own, files, lost_before, other)
    }

    /// `index` with `pages`, which list no key of a file that it does, and `files`, under a root
    /// with the members `other` that this version doesn't know.
    fn update<'a>(
        index: Option<&Self>,
        mut pages: Vec<IndexPage>,
        files: impl IntoIterator<Item = &'a ListedFile>,
        lost_before: Option<u64>,
        other: Others,
    ) -> Result<Option<IndexUpdate>> {
        let before = index.into_iter().flat_map(Self::files);
        let named = by_name(before.chain(pages.iter().flat_map(|page| &page.files)));
        let mut kept = index.map_or_else(Vec::new, |index| index.root.pages.clone());
        // The page being filled, and its name while it is as stored.
        let mut stored = kept.pop();
        let mut page = index
            .and_then(|index| index.pages.last().cloned())
            .unwrap_or_default();
        for file in unite(files) {
            let Some(file) = not_named(&named, file) else {
                continue;
            };
            if !page.add(&file)? {
                match stored {
                    Some(name) => kept.push(name),
                    None => pages.push(page),
                }
                page = IndexPage::default();
                if !page.add(&file)? {
                    return invalid(
                        "Dispatch wire 3.14: a file names more records than a page holds",
                    );
                }
            }
            stored = None;
        }
        match stored {
            Some(name) => kept.push(name),
            None if !page.files.is_empty() => pages.push(page),
            None => {}
        }
        let before = index.map(|index| &index.root);
        let root = IndexRoot {
            pages: Vec::new(),
            lost_before: before.and_then(|root| root.lost_before).max(lost_before),
            other,
        };
        let is_there = before.is_none_or(|before| {
            before.lost_before == root.lost_before && before.other == root.other
        });
        if pages.is_empty() && is_there {
            return Ok(None);
        }
        let update = IndexUpdate { root, kept, pages };
        update.check_room()?;
        Ok(Some(update))
    }
}
