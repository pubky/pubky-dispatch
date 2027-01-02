//! What the device keeps of the history files it opened (Dispatch spec 8.2, 10.4): the value each
//! has of a record, so that a protocol can show what moved without the Homeserver.
//!
//! The rows of a file are written in one commit, and before the app gives up anything it holds of
//! a record in it, its own delete of one that it moves included. So nothing that moved is ever
//! missing from the device meanwhile. A file never changes, and neither do its rows.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::enc::{b64, serde_b64, unb64_array};
use pubky_dispatch_core::history::{
    HistoryFile, KEY_PREFIX_LEN, Sealing, Stored, StoredKind, key_prefix,
};
use pubky_dispatch_core::ident::{NamingKey, Policy, collection_id};
use pubky_dispatch_core::ops::RecordVersion;
use serde::{Deserialize, Serialize};

use super::super::context::RecordView;
use super::super::records::{Collection, PolicyFamily, store_corrupt};
use super::super::state::{Reader, decode};
use super::super::{App, AppError, ProtocolSet};
use super::Place;
use super::copies::{collections_of, is_all_seen};
use super::files::{FileAccess, Opened, Unusable, open_stored};
use super::index::{
    FileKeys, KeptIndex, Standing, covers, last_index, row_name, row_names, standing,
};
use super::join::SealContext;
use super::look_up::Wanted;
use super::run::{FilesFor, Reads, Work};

/// `histr/<collection ID>/<key>/<file>`: what this history file has of the record at this key.
pub(super) const VALUE_PREFIX: &str = "histr/";
/// `histf/<K>/<file>`: how much the device has of what this file has ([`FileRow`]).
pub(super) const FILE_PREFIX: &str = "histf/";

/// `histr/<collection ID>/<key>/<file>`.
#[derive(Serialize, Deserialize)]
struct ValueRow {
    /// The key of the history record.
    #[serde(with = "serde_b64")]
    history: [u8; 32],
    /// The read scope of that history.
    scope: String,
    /// The value's JSON.
    value: String,
}

/// `histf/<K>/<file>`, of a file that the device has rows of.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub(in crate::app) struct FileRow {
    /// Whether it has those of each record. It may lack some after a restore in place that had to
    /// delete a damaged one.
    whole: bool,
    /// With the rows, what makes the file's bytes again, should the Homeserver lose it.
    sealing: Sealing,
}

/// What a history file has of a record, as the device keeps it ([`App::filed_records`]).
#[derive(Clone, PartialEq, Eq)]
pub struct FiledCopy {
    /// The record's key.
    pub key: [u8; 32],
    /// The policy that the record's collection has at the read scope of the history. The file
    /// doesn't say which one the record had.
    pub policy: Policy,
    /// The name of the history file.
    pub file: [u8; 32],
    /// The JSON the record had at the Dispatch, byte for byte. Nobody has checked it since the app
    /// that moved it: check it as one of a live record, that it belongs at the key included.
    pub value: Vec<u8>,
}

impl std::fmt::Debug for FiledCopy {
    // A value is record content, which stays out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FiledCopy({}, {})", b64(&self.key), self.value.len())
    }
}

/// Where the rows of the collection `id` are.
fn values_prefix(id: &[u8; 32]) -> String {
    format!("{VALUE_PREFIX}{}/", b64(id))
}

fn value_key(id: &[u8; 32], key: &[u8; 32], file: &[u8; 32]) -> String {
    format!("{}{}/{}", values_prefix(id), b64(key), b64(file))
}

fn files_prefix(place: &Place) -> String {
    format!("{FILE_PREFIX}{}/", b64(&place.key))
}

fn file_key(place: &Place, file: &[u8; 32]) -> String {
    format!("{}{}", files_prefix(place), b64(file))
}

/// Whether `value` reads as the row `histr/<collection ID>/<key>/<file>` it is under, `rest` being
/// its key after the prefix.
pub(super) fn is_value_row(rest: &str, value: &[u8]) -> bool {
    let (id, names) = rest.split_once('/').unwrap_or_default();
    let is_named = unb64_array::<32>(id).is_ok() && row_names(names).is_some();
    is_named && decode::<ValueRow>(value).is_ok()
}

/// Whether `value` reads as the row `histf/<K>/<file>` it is under, `rest` being its key after the
/// prefix.
pub(super) fn is_file_row(rest: &str, value: &[u8]) -> bool {
    file_row(rest, value).is_some()
}

/// That row of a file of which the device may lack some rows, `None` where it doesn't read.
pub(super) fn file_row(rest: &str, value: &[u8]) -> Option<FileRow> {
    row_names(rest)?;
    let row = decode::<FileRow>(value).ok()?;
    Some(FileRow {
        whole: false,
        ..row
    })
}

/// What the device has of the record at `key` of the collection `id` in the history file `file` of
/// `place`, `None` where it has no such row: it may not have opened that file.
pub(super) fn kept_value(
    cx: &RecordView<'_>,
    place: &Place,
    id: &[u8; 32],
    key: &[u8; 32],
    file: &[u8; 32],
) -> Result<Option<Vec<u8>>, AppError> {
    let row = cx.committed::<ValueRow>(&value_key(id, key, file))?;
    let row = row.filter(|row| row.history == place.key);
    Ok(row.map(|row| row.value.into_bytes()))
}

/// The files of `place` that the device has rows of, by their names.
pub(super) fn file_rows(
    cx: &RecordView<'_>,
    place: &Place,
) -> Result<BTreeMap<[u8; 32], FileRow>, AppError> {
    let rows = cx.committed_under(&files_prefix(place))?.into_iter();
    rows.map(|(rest, value)| Ok((row_name(&rest)?, decode(&value)?)))
        .collect()
}

/// The names of the files of `place` that the device has all of.
pub(super) fn kept_files(
    cx: &RecordView<'_>,
    place: &Place,
) -> Result<BTreeSet<[u8; 32]>, AppError> {
    let rows = file_rows(cx, place)?.into_iter();
    let whole = rows.filter_map(|(name, row)| row.whole.then_some(name));
    Ok(whole.collect())
}

impl App {
    /// The values that history files have of the records of `collection`, from the device alone: of
    /// each record that moved, one for each file that has it, as one that came back and moved again
    /// is in several. A record can be at the Dispatch too.
    ///
    /// They are there to show what moved. Whether a record is at the Dispatch, or whether one was
    /// ever written, is for [`App::shared_record`] and [`App::moved`] to say.
    /// [`App::filed_left`] says whether the device lacks any. Both answer after a failed save too: a
    /// list doesn't go away for it.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn filed_records(&self, collection: &str) -> Result<Vec<FiledCopy>, AppError> {
        filed_under_in(
            &self.reader(),
            &self.protocols,
            &self.state.meta.identity,
            &self.state.naming,
            collection,
            "",
        )
        .await
    }

    /// As [`App::filed_records`], for the record at `key` alone.
    ///
    /// # Errors
    ///
    /// As [`App::filed_records`].
    pub async fn filed_record(
        &self,
        collection: &str,
        key: &[u8; 32],
    ) -> Result<Vec<FiledCopy>, AppError> {
        filed_under_in(
            &self.reader(),
            &self.protocols,
            &self.state.meta.identity,
            &self.state.naming,
            collection,
            &b64(key),
        )
        .await
    }

    /// How many records the device may lack in [`App::filed_records`]: those the index lists in a
    /// file the device has nothing of, but for the ones whose keys are in `here`, of which the
    /// caller has a value, as from [`App::records_of`] and [`App::filed_records`]. A run of
    /// [`HistoryRun::moving`] reads those files. The index doesn't say which collection a record is
    /// of, so those of the others with the same history count too. It covers what the app knows
    /// from its last complete read of the feed: a record that another app wrote and moved since
    /// counts after the next one.
    ///
    /// Until the device has read the current index, the last one it had counts, with the records it
    /// knows only as deleted: it keeps a copy of any other that moved since. After a provider loss
    /// or an older restore it may not know of all of them. It is one at least where the device has
    /// had no index, as a new one or after the first move, and where the app can't go by the
    /// history record.
    ///
    /// [`HistoryRun::moving`]: super::HistoryRun::moving
    ///
    /// # Errors
    ///
    /// A store failure, or [`super::super::Refusal::Usage`] for a history the protocol can't have.
    pub async fn filed_left(
        &self,
        collection: &str,
        here: &BTreeSet<[u8; 32]>,
    ) -> Result<usize, AppError> {
        let here: BTreeSet<_> = here.iter().map(key_prefix).collect();
        let mut left = 0_usize;
        for place in self.histories_of(collection).await? {
            let (standing, _) = standing(&self.history_view(), &place)?;
            let mut deleted = Vec::new();
            let last = match standing {
                Standing::None | Standing::Left => continue,
                Standing::Whole(index) => Some(index),
                Standing::Behind(_) => {
                    deleted = self.only_deleted(&place).await?;
                    last_index(&self.history_view(), &place)?
                }
                _ => None,
            };
            let missing = match last {
                Some(index) => {
                    let kept = kept_files(&self.history_view(), &place)?;
                    let mut lacking = index.listed_beside(&kept);
                    lacking.extend(deleted.iter().map(key_prefix));
                    lacking.difference(&here).count()
                }
                None => 1,
            };
            left = left.saturating_add(missing);
        }
        Ok(left)
    }

    /// The keys of those of `wanted` that the device has everything of that history files hold: what
    /// [`App::filed_records`] doesn't show of such a record hadn't happened to it when it moved
    /// last. A record that no file lists is never one of them.
    ///
    /// None is among them until the device has read the current index, since the one before can
    /// lack a file of a record that came back and moved again. Nor is one after a provider loss
    /// until the indexes are joined, where the app can't go by the history record, where a lost
    /// part of the index may have listed the record too, by [`Wanted::dated_ms`], or after a failed
    /// save until the next [`App::receive`].
    ///
    /// # Errors
    ///
    /// A store failure, or [`super::super::Refusal::Usage`] for a history the protocol can't have.
    pub async fn filed_in_full(&self, wanted: &[Wanted]) -> Result<BTreeSet<[u8; 32]>, AppError> {
        if self.session.save_needs_reload() {
            return Ok(BTreeSet::new());
        }
        let view = self.history_view();
        let mut histories = BTreeMap::new();
        let mut whole = BTreeSet::new();
        for one in wanted {
            let Some(place) = self.place_of(&one.collection, &one.policy)? else {
                continue;
            };
            let history = match histories.entry(place.key) {
                Entry::Occupied(known) => known.into_mut(),
                Entry::Vacant(new) => new.insert(match standing(&view, &place)? {
                    (Standing::Whole(index), known) => Some((index, known)),
                    (
                        Standing::None
                        | Standing::Left
                        | Standing::Unreadable
                        | Standing::Unknown(_)
                        | Standing::Unjoined { .. }
                        | Standing::Behind(_),
                        _,
                    ) => None,
                }),
            };
            let Some((index, known)) = history else {
                continue;
            };
            let files = index.files_of(&one.key);
            let id = view.collection_id(&one.collection);
            let mut has_all = !files.is_empty();
            for file in &files {
                has_all = has_all && kept_value(&view, &place, &id, &one.key, file)?.is_some();
            }
            if has_all
                && !index.root.may_have_listed(one.dated_ms)
                && covers(&view, *known, &one.collection, &one.key)?
            {
                whole.insert(one.key);
            }
        }
        Ok(whole)
    }

    /// The histories of the records of `collection` that this app reads: of a family, those of the
    /// sub-scopes that a certificate of an own app or a history record names.
    async fn histories_of(&self, collection: &str) -> Result<Vec<Place>, AppError> {
        let named = self.protocols.collections().into_iter();
        let named: Vec<_> = named.filter(|member| member.name == collection).collect();
        let mut scopes = BTreeSet::new();
        if named.iter().any(|c| c.family == PolicyFamily::SubScopes) {
            scopes = self.own_scopes().await?;
            for histories in self.protocols.history_collections() {
                scopes.extend(self.records().read_scopes_of(&histories).await?);
            }
        }
        let mut places = BTreeMap::new();
        for collection in named {
            let members = scopes.iter().filter_map(|scope| collection.at_scope(scope));
            for member in members.chain([collection.clone()]) {
                if let Some(place) = self.place_of(&member.name, &member.policy)?
                    && self.state.cert.holds_scope(place.read_scope())
                {
                    places.insert(place.key, place);
                }
            }
        }
        Ok(places.into_values().collect())
    }

    /// Open the history file `name`, read under `certificate`, and keep what it has of each record,
    /// before the app gives up anything for it.
    pub(super) async fn take_file(
        &mut self,
        place: &Place,
        certificate: [u8; 32],
        name: &[u8; 32],
        bytes: Option<&[u8]>,
    ) -> Result<Opened<HistoryFile>, AppError> {
        let opened = open_stored(
            place,
            &self.state.meta.identity,
            &self.state.scope_keys,
            StoredKind::File,
            name,
            bytes,
            HistoryFile::read,
        );
        let closed = match &opened {
            Opened::File(file) => {
                let sealing = Sealing::of(bytes.unwrap_or_default())?;
                self.keep_file(place, name, file, sealing).await?;
                return Ok(opened);
            }
            Opened::Closed(why) => Some(*why),
            Opened::Gone => None,
        };
        let withheld = &mut self.state.history.withheld_indexes.files;
        withheld.insert(*name, Unusable::new(certificate, closed));
        Ok(opened)
    }

    /// Keep what the history file `name` of `place` has of each record, once. The same commit lets
    /// go what the app has seen of those it holds nothing of, as after a restore from a backup that
    /// is older than the move, where the index lists the file and that accounts for it.
    pub(super) async fn keep_file(
        &mut self,
        place: &Place,
        name: &[u8; 32],
        file: &HistoryFile,
        sealing: Sealing,
    ) -> Result<(), AppError> {
        let done = file_key(place, name);
        let row: Option<FileRow> = self.reader().get(&done).await?;
        if row.is_some_and(|row| row.whole) {
            return Ok(());
        }
        let mut tx = self.tx()?;
        let view = self.history_view();
        let (standing, known) = standing(&view, place)?;
        let (identity, naming) = (&self.state.meta.identity, &self.state.naming);
        let mut members = BTreeMap::new();
        for record in file.records() {
            let (key, collection) = (record.key, record.collection.as_str());
            let value = std::str::from_utf8(record.value()).map_err(|_| store_corrupt())?;
            let row = ValueRow {
                history: place.key,
                scope: place.read_scope().to_owned(),
                value: value.to_owned(),
            };
            let (id, member) = members.entry(collection).or_insert_with(|| {
                let member = member_of(
                    &self.protocols,
                    identity,
                    naming,
                    collection,
                    place.read_scope(),
                    &place.key,
                );
                (view.collection_id(collection), member)
            });
            tx.put(&value_key(id, &key, name), &row)?;
            if let Some(member) = member
                && matches!(&standing, Standing::Whole(index) if index.lists(name, &key))
                && view.held(&key, None)?.is_none()
                && covers(&view, known, collection, &key)?
                && is_all_seen(&view, member, &key, record.value())?
            {
                let filed = FiledCopy {
                    key,
                    policy: member.policy.clone(),
                    file: *name,
                    value: record.value().to_vec(),
                };
                super::super::records::writer::let_seen_go(
                    &self.record_callback_view(),
                    member,
                    filed,
                    &mut tx,
                )?;
            }
        }
        let row = FileRow {
            whole: true,
            sealing,
        };
        tx.put(&done, &row)?;
        self.commit(tx).await
    }
}

/// The registered collection `name` as its records at the read scope `scope` are, where they
/// belong to the history whose record is at `history`.
fn member_of(
    protocols: &ProtocolSet,
    identity: &[u8; 32],
    naming: &NamingKey,
    name: &str,
    scope: &str,
    history: &[u8; 32],
) -> Option<Collection> {
    let named = protocols.collections().into_iter();
    let named = named.filter(|collection| collection.name == name);
    let mut members = named.filter_map(|collection| collection.at_scope(scope));
    members.find(|member| {
        let place = Place::of(protocols, identity, naming, &member.name, &member.policy);
        matches!(place, Ok(Some(place)) if place.key == *history)
    })
}

/// [`App::filed_records`] whose keys begin with `head`, in base64url, read via [`Reader`] without
/// borrowing [`App`].
async fn filed_under_in(
    reader: &Reader,
    protocols: &ProtocolSet,
    identity: &[u8; 32],
    naming: &NamingKey,
    collection: &str,
    head: &str,
) -> Result<Vec<FiledCopy>, AppError> {
    let id = collection_id(identity, naming, collection);
    let prefix = values_prefix(&id) + head;
    let rows: Vec<(_, ValueRow)> = reader.scan(&prefix).await?;
    let mut members = BTreeMap::new();
    let mut copies = Vec::new();
    for (rest, row) in rows {
        let names = row_names(&format!("{head}{rest}"));
        let (key, file) = names.ok_or_else(store_corrupt)?;
        let member = match members.entry((row.history, row.scope)) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(new) => {
                let (history, scope) = new.key();
                let member = member_of(protocols, identity, naming, collection, scope, history);
                new.insert(member)
            }
        };
        // A file can name any collection, also one whose records this history never has.
        if let Some(member) = member {
            copies.push(FiledCopy {
                key,
                policy: member.policy.clone(),
                file,
                value: row.value.into_bytes(),
            });
        }
    }
    Ok(copies)
}

/// Choose the latest file of `index` not in `kept` and not still withheld under `access`.
pub(super) fn next_file_from(
    kept: &BTreeSet<[u8; 32]>,
    withheld: &BTreeMap<[u8; 32], Unusable>,
    access: &FileAccess<'_>,
    index: &KeptIndex,
) -> Option<Work> {
    let next = index.latest_first().find(|file| {
        let answer = withheld.get(*file);
        !kept.contains(*file) && !answer.is_some_and(|a| access.still_unusable(a))
    });
    next.map(|file| Work::Read(Reads::Files(FilesFor::Listed), vec![*file]))
}

/// Filter locally kept file rows to those absent from `there` and not refused as too large under
/// `access`, returning the key prefixes that `index` lists in each.
pub(super) fn missing_files_from(
    mut missing: BTreeMap<[u8; 32], FileRow>,
    too_large: &BTreeMap<([u8; 32], RecordVersion), Unusable>,
    access: &FileAccess<'_>,
    index: &KeptIndex,
    there: &BTreeSet<[u8; 32]>,
) -> FileKeys {
    missing.retain(|name, _| {
        let refused = too_large.get(&(*name, RecordVersion::NONE));
        !there.contains(name) && !refused.is_some_and(|r| access.still_unusable(r))
    });
    index.keys_in(&missing)
}

/// The missing file `name`, whose keys begin with `keys`, as it was at the Homeserver, byte for
/// byte, from the device's rows of it. `None` where they don't give the same bytes: the device
/// lacks a row or its key, or an app of a later version wrote it, or it has a record of a
/// collection that this app doesn't know.
pub(super) async fn file_again_in(
    reader: &Reader,
    protocols: &ProtocolSet,
    naming: &NamingKey,
    seal: &SealContext<'_>,
    place: &Place,
    name: &[u8; 32],
    keys: &[[u8; KEY_PREFIX_LEN]],
) -> Result<Option<Stored>, AppError> {
    let row: Option<FileRow> = reader.get(&file_key(place, name)).await?;
    let mut file = HistoryFile::default();
    for collection in collections_of(protocols, seal.identity, naming, place) {
        for prefix in keys {
            let copies = filed_under_in(
                reader,
                protocols,
                seal.identity,
                naming,
                &collection,
                &b64(prefix),
            )
            .await?;
            for copy in copies.iter().filter(|copy| copy.file == *name) {
                file.add(&collection, copy.key, &copy.value)?;
            }
        }
    }
    let Some(FileRow { sealing, .. }) = row.filter(|_| !file.records().is_empty()) else {
        return Ok(None);
    };
    let (binding, json) = (place.binding(seal.identity), file.to_json()?);
    Ok(binding.seal_again(StoredKind::File, seal.scope_keys, name, &sealing, &json)?)
}

#[cfg(test)]
mod tests {
    use pubky_dispatch_core::history::{Binding, Index, ListedFile};
    use pubky_dispatch_core::keys::{ScopeKey, ScopeKeys};

    use super::super::files::Closed;
    use super::*;

    fn test_keys(epochs: &[u64]) -> ScopeKeys {
        ScopeKeys {
            keys: epochs
                .iter()
                .map(|&data_epoch| ScopeKey {
                    data_epoch,
                    scope: "sample-a".into(),
                    key: [0x22; 32],
                })
                .collect(),
        }
    }

    fn test_sealing(keys: &ScopeKeys) -> Sealing {
        let binding = Binding {
            identity: &[0x11; 32],
            record_key: &[0x33; 32],
            read_scope: "sample-a",
        };
        let stored = binding.seal(StoredKind::File, keys, 1, b"{}").unwrap();
        Sealing::of(&stored.bytes).unwrap()
    }

    #[test]
    fn test_next_file_and_missing_files_honor_order_withheld_keys_and_too_large_refusals() {
        let k1 = [0xA1; 32];
        let k2 = [0xB2; 32];
        let f1 = ListedFile::new([1; 32], [&k1]).unwrap();
        let f2 = ListedFile::new([2; 32], [&k2]).unwrap();
        let update = Index::with_files(None, [&f1, &f2], None).unwrap().unwrap();
        let index = Index::new(update.root(&[[9; 32]]).unwrap(), update.pages).unwrap();
        let kept_index = KeptIndex::open([8; 32], &index, &[], None);

        let keys_e1 = test_keys(&[1]);
        let keys_e2 = test_keys(&[1, 2]);
        let cert1 = [0xC1; 32];
        let cert2 = [0xC2; 32];
        let access_e1 = FileAccess {
            certificate: cert1,
            keys: &keys_e1,
            scope: "sample-a",
        };

        // `next_file_from` picks latest file first (`f2`), skips already-kept `f2`, respects
        // withheld missing-key refusals, and retries once the key arrives.
        let mut kept = BTreeSet::new();
        let mut withheld = BTreeMap::new();
        assert!(matches!(
            next_file_from(&kept, &withheld, &access_e1, &kept_index),
            Some(Work::Read(Reads::Files(FilesFor::Listed), ref names)) if names == &[f2.name]
        ));
        kept.insert(f2.name);
        withheld.insert(f1.name, Unusable::new(cert1, Some(Closed::Key(2))));
        assert!(next_file_from(&kept, &withheld, &access_e1, &kept_index).is_none());
        let access_e2 = FileAccess {
            keys: &keys_e2,
            ..access_e1
        };
        assert!(matches!(
            next_file_from(&kept, &withheld, &access_e2, &kept_index),
            Some(Work::Read(Reads::Files(FilesFor::Listed), ref names)) if names == &[f1.name]
        ));

        // `missing_files_from` filters out files present on Homeserver and too-large refusals
        // until the certificate renews.
        let sealing = test_sealing(&keys_e1);
        let rows = BTreeMap::from([
            (
                f1.name,
                FileRow {
                    whole: true,
                    sealing,
                },
            ),
            (
                f2.name,
                FileRow {
                    whole: false,
                    sealing,
                },
            ),
        ]);
        let there = BTreeSet::from([f2.name]);
        let mut too_large = BTreeMap::new();
        too_large.insert((f1.name, RecordVersion::NONE), Unusable::new(cert1, None));
        assert!(
            missing_files_from(rows.clone(), &too_large, &access_e1, &kept_index, &there)
                .is_empty()
        );
        let renewed = FileAccess {
            certificate: cert2,
            ..access_e1
        };
        let missing = missing_files_from(rows, &too_large, &renewed, &kept_index, &there);
        assert_eq!(missing.get(&f1.name), Some(&vec![key_prefix(&k1)]));
        assert!(!missing.contains_key(&f2.name));
    }
}
