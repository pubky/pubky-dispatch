//! Joining the indexes of a history after a provider loss (Dispatch spec 10.4).

use std::collections::BTreeMap;

use pubky_dispatch_core::Error;
use pubky_dispatch_core::history::{
    HistoryPointer, Index, IndexPage, IndexRoot, IndexUpdate, Stored, StoredKind,
};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ops::{OpKind, RecordVersion, SignedOp};
use pubky_dispatch_core::sealed::RecordValue;
use pubky_dispatch_core::shared::ApplicationRef;

use super::super::records::RecordAnswer;
use super::super::{App, AppError, Refusal};
use super::files::{Closed, Opened, READS_AT_ONCE, current, read_all};
use super::index::pointer;
use super::run::{At, HistoryBase, Outcome, Step, Work};
use super::{HistoryHomeserver, Place};
use crate::error::TransportError;

/// The last root this app wrote to join the others of a history, by the history record's key, with
/// the write of the history record that it was to replace. In memory only: after a restart the app
/// joins them again.
#[derive(Clone, Debug, Default)]
pub(in crate::app) struct JoinedRoots(BTreeMap<[u8; 32], (Option<ApplicationRef>, [u8; 32])>);

impl JoinedRoots {
    pub(super) fn note(&mut self, place: &Place, base: &HistoryBase, root: [u8; 32]) {
        let over = base.as_ref().map(|(_, over)| *over);
        self.0.insert(place.key, (over, root));
    }

    /// The root this app wrote for a history record over `base`.
    fn get(&self, place: &Place, base: &HistoryBase) -> Option<[u8; 32]> {
        let over = base.as_ref().map(|(_, over)| *over);
        let joined = self.0.get(&place.key).filter(|joined| joined.0 == over);
        joined.map(|(_, root)| *root)
    }
}

/// An index this app writes, sealed: its new pages, then its root.
pub(super) struct NewIndex {
    /// What the app held of the history record when it made the index.
    pub(super) base: HistoryBase,
    pub(super) pages: Vec<(Stored, IndexPage)>,
    pub(super) root: (Stored, IndexRoot),
}

pub(super) async fn list(
    homeserver: &dyn HistoryHomeserver,
    identity: [u8; 32],
    place: &Place,
) -> Result<Outcome, TransportError> {
    let names = homeserver
        .list(identity, StoredKind::Root.folder(&place.folder))
        .await;
    // Asked before a refusal counts, too: another Homeserver's says nothing.
    current(homeserver, identity).await?;
    Ok(Outcome::Listed(names?))
}

/// Write the pages, then the root that names them, and read everything back: only what the
/// identity's current Homeserver gives back is written.
pub(super) async fn write(
    homeserver: &dyn HistoryHomeserver,
    identity: [u8; 32],
    place: &Place,
    new: Box<NewIndex>,
) -> Result<Outcome, TransportError> {
    let files: Vec<(String, &Stored)> = new
        .pages
        .iter()
        .map(|(page, _)| (StoredKind::Page.path(&place.folder, &page.name), page))
        .chain([(
            StoredKind::Root.path(&place.folder, &new.root.0.name),
            &new.root.0,
        )])
        .collect();
    let written = async {
        for (path, file) in &files {
            homeserver
                .put(identity, path.clone(), file.bytes.clone())
                .await?;
        }
        for part in files.chunks(READS_AT_ONCE) {
            let paths = part.iter().map(|(path, _)| path.clone()).collect();
            let back = read_all(homeserver, identity, paths).await;
            for ((_, file), back) in part.iter().zip(back) {
                if back?.as_ref() != Some(&file.bytes) {
                    return Err(TransportError::Other(
                        "the Homeserver gives back other bytes than were written".into(),
                    ));
                }
            }
        }
        Ok(())
    }
    .await;
    // As for a listing.
    current(homeserver, identity).await?;
    written?;
    Ok(Outcome::Written(new))
}

impl App {
    /// After a provider loss, name the files of every root the Homeserver has in one index: an
    /// app may have written one that the history record, brought back by another app's upload,
    /// doesn't name. Any of them that can't be read leaves the history as it is, or its files
    /// would read as if they had never been written. So does a key the app has yet to get: without
    /// the one of the current data epoch it can write neither an index nor the history record.
    pub(super) async fn join_indexes(
        &mut self,
        place: &Place,
        at: &mut At,
    ) -> Result<Step, AppError> {
        let epoch = self.state.own_doc.data_epoch();
        let keys = &self.state.scope_keys;
        if keys.get(epoch, place.read_scope()).is_none() {
            return Ok(Step::Done);
        }
        let over = self.history_base(place).await?;
        // An app that may not write the history record leaves the joining to one that may, if the
        // identity has one. Without a history record it looks for a root first.
        let policy = &place.target.collection.policy;
        let held = self.held_record(&place.key).await?;
        let version = held.map_or(RecordVersion::NONE, |held| {
            held.base(&place.key, &self.state).0
        });
        let may_write = policy.allows_write(version, false, &self.state.cert);
        if over.is_some() && !may_write {
            self.note_withheld(place, at.asked.as_ref(), self.unusable(None));
            return Ok(Step::Done);
        }
        // Nothing is asked for or uploaded for a history record that can't be written now.
        if may_write && !self.may_write_now().await? {
            return Ok(Step::Done);
        }
        // This app writes over the history record, so the roots it names count however far the
        // app goes by it: no listing may show them.
        let mut named = Vec::new();
        // The one that the Dispatch's current write names.
        let mut current = None;
        if let Some((record, write)) = &over {
            let refuses = record.flagged || record.not_taken;
            current = pointer(record).map(|pointer| pointer.index);
            // The app of a write that this one refuses has removed the root that write replaced.
            // With all its pages on the device it isn't needed.
            if let Some(root) = current
                && !(refuses && self.keeps_root(place, &root)?)
            {
                named.push(root);
            }
            if refuses {
                match self.refused_root(place, *write, at).await? {
                    Opened::File(refused) => {
                        named.extend(refused);
                        current = refused;
                    }
                    Opened::Closed(why) => {
                        self.note_withheld(place, at.asked.as_ref(), self.unusable(Some(why)));
                        return Ok(Step::Done);
                    }
                    Opened::Gone => return Ok(Step::Done),
                }
            }
        }
        let Some(listed) = &at.listed else {
            return Ok(Step::Task(Work::List));
        };
        let mut roots = listed.clone();
        roots.extend(named);
        if roots.is_empty()
            && over.is_none()
            && !self.knows_an_index(place)?
            && let Some(lost) = self.state.own_doc.body().recovery_from
        {
            self.keep_no_root(place, lost).await?;
            return Ok(Step::Again);
        }
        // The app has no root to write another from, though it can't go by the history record or
        // has read an index before, or it may not write one.
        if roots.is_empty() || !may_write {
            self.note_withheld(place, at.asked.as_ref(), self.unusable(None));
            return Ok(Step::Done);
        }
        if let Some(work) = self.unread(place, &roots, at)? {
            return Ok(Step::Task(work));
        }
        // The device keeps the pages of all of them, each once, so they name every file there is.
        let kept = self.kept_pages(place)?;
        let mut lost_before = self.kept_lost_before(place)?;
        for name in &roots {
            let Some(root) = at.roots.get(name) else {
                return Ok(Step::Done);
            };
            if !root.pages().iter().all(|page| kept.contains_key(page)) {
                return Ok(Step::Done);
            }
            lost_before = lost_before.max(root.lost_before());
        }
        // An app that wrote a root and then found another history record than the one to replace
        // removes that root, with its pages. So the joined index has pages and a root of its own,
        // apart from two roots that nobody removes before this app's write of the history record:
        // the one this app wrote for the same write, and the one that write replaces.
        let stays = |name: [u8; 32]| {
            let root = at.roots.get(&name).filter(|_| roots.contains(&name))?;
            let pages = root.pages().iter().filter_map(|page| kept.get(page));
            let index = Index::new(root.clone(), pages.cloned().collect());
            Some(index.map(|index| (name, index)))
        };
        let own = self.joined_roots.get(place, &over);
        let own = own.and_then(&stays).transpose()?;
        let current = current.and_then(&stays).transpose()?;
        // The current one first: of a member that two give different values, its value counts.
        let first = || current.iter().map(|(_, index)| index);
        let all: Vec<_> = first()
            .map(Index::root)
            .chain(roots.iter().filter_map(|name| at.roots.get(name)))
            .collect();
        let files: Vec<_> = first()
            .flat_map(Index::files)
            .chain(kept.values().flat_map(IndexPage::files))
            .collect();
        for (name, index) in own.iter().chain(&current) {
            if index.has_all(&all, &files, lost_before) {
                let root = index.root();
                let step = self.name_index(place, over, *name, root).await?;
                // As after the write of a new index.
                at.list_anew();
                return Ok(step);
            }
        }
        let Ok(update) = Index::joined(&all, &files, lost_before) else {
            self.note_withheld(place, at.asked.as_ref(), self.unusable(None));
            return Ok(Step::Done);
        };
        let new = self.seal_index(place, over, &update)?;
        Ok(Step::Task(Work::Write(Box::new(new))))
    }

    /// Whether the history record could be written now, as far as the app itself knows. It
    /// couldn't after a provider loss until the app's evidence is uploaded, behind a batch kept
    /// from an earlier call, or while the app holds back its own writes.
    async fn may_write_now(&self) -> Result<bool, AppError> {
        if self.may_write_own().is_err() || self.kept_ahead().await?.is_some() {
            return Ok(false);
        }
        match self.refuse_before_upload().await {
            Err(AppError::Refused(_)) => Ok(false),
            answered => answered.map(|()| true),
        }
    }

    /// The root that `current` names, the Dispatch's write of the history record that this app
    /// doesn't take: `File(None)` where its value says none. Nothing goes over one the app can't
    /// read ([`Opened::Closed`]), nor over one the Dispatch doesn't show now as this very write
    /// ([`Opened::Gone`]): a later run asks again.
    async fn refused_root(
        &mut self,
        place: &Place,
        current: ApplicationRef,
        at: &mut At,
    ) -> Result<Opened<Option<[u8; 32]>>, AppError> {
        if let Some((_, root)) = at.refused.filter(|(write, _)| *write == current) {
            return Ok(Opened::File(root));
        }
        let collection = &place.target.collection;
        let uploads = self.record_uploads(&place.key, collection).await?;
        let RecordAnswer::View(answer) = self.record_answer(&place.key, uploads).await? else {
            return Ok(Opened::Gone);
        };
        let shown = &answer.view;
        let is_current =
            answer.covers_uploads && shown.key == place.key && shown.revision == current;
        let Some(op) = SignedOp::peek(&shown.op).ok().filter(|_| is_current) else {
            return Ok(Opened::Gone);
        };
        let OpKind::RecordPut(put) = &op.body().kind else {
            return Ok(Opened::Gone);
        };
        if put.key != place.key || op.item_hash()? != current.item_hash {
            return Ok(Opened::Gone);
        }
        let (sealed, keys) = (&put.value_sealed, &self.state.scope_keys);
        let mut root = None;
        // A value sealed for another scope isn't the history record's.
        if sealed.scope == place.read_scope() {
            if keys.get(sealed.data_epoch, &sealed.scope).is_none() {
                return Ok(Opened::Closed(Closed::Key(sealed.data_epoch)));
            }
            let value = sealed.open_with(keys, &self.state.meta.identity, &place.key);
            if let Ok(RecordValue::Json(json)) = value {
                root = match HistoryPointer::read(&json) {
                    Ok(pointer) => Some(pointer.index),
                    Err(Error::LaterVersion(_)) => return Ok(Opened::Closed(Closed::Version)),
                    Err(_) => None,
                };
            }
        }
        at.refused = Some((current, root));
        Ok(Opened::File(root))
    }

    /// The index of `update`, sealed, for a history record written over `base`.
    fn seal_index(
        &self,
        place: &Place,
        base: HistoryBase,
        update: &IndexUpdate,
    ) -> Result<NewIndex, AppError> {
        let mut pages = Vec::with_capacity(update.pages.len());
        for page in &update.pages {
            let stored = self.seal_history(place, StoredKind::Page, &page.to_json()?)?;
            pages.push((stored, page.clone()));
        }
        let names: Vec<_> = pages.iter().map(|(stored, _)| stored.name).collect();
        let root = update.root(&names)?;
        let stored = self.seal_history(place, StoredKind::Root, &root.to_json()?)?;
        Ok(NewIndex {
            base,
            pages,
            root: (stored, root),
        })
    }

    fn seal_history(
        &self,
        place: &Place,
        kind: StoredKind,
        json: &[u8],
    ) -> Result<Stored, AppError> {
        Ok(place.binding(&self.state.meta.identity).seal(
            kind,
            &self.state.scope_keys,
            self.state.own_doc.data_epoch(),
            json,
        )?)
    }

    /// Write the history record so that it names `root`, whose files are all at the Homeserver
    /// and whose pages the device keeps. Where the app holds the record otherwise than as `base`,
    /// or another app wrote it meanwhile, nothing changes, and the run goes on from there: that
    /// write's index may name files that this one doesn't.
    pub(super) async fn name_index(
        &mut self,
        place: &Place,
        base: HistoryBase,
        name: [u8; 32],
        root: &IndexRoot,
    ) -> Result<Step, AppError> {
        if self.history_base(place).await? != base {
            return Ok(Step::Again);
        }
        let value = match base.as_ref().and_then(|(record, _)| pointer(record)) {
            Some(pointer) => pointer.with_index(name),
            None => HistoryPointer::new(name),
        };
        match self
            .put_record(&place.target, &value.to_json()?, Vec::new())
            .await
        {
            Ok(_) => {
                self.keep_root(place, name, root).await?;
                // A write that the app then doesn't hold isn't made again in this run.
                self.changed_since(place, &base).await
            }
            // The refused write read the record again already.
            Err(error) if error.code() == Some(ErrorCode::Conflict) => {
                self.changed_since(place, &base).await
            }
            // Such as for a key that a change of the data epoch leaves the app without: a later
            // run goes on, and this one with the other histories.
            Err(AppError::Refused(Refusal::NotNow(_))) => Ok(Step::Done),
            Err(error) => Err(error),
        }
    }
}
