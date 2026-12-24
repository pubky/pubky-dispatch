//! Joining the indexes of a history after a provider loss (Dispatch spec 10.4).

use pubky_dispatch_core::Error;
use pubky_dispatch_core::history::{
    HistoryPointer, Index, IndexPage, IndexRoot, ListedFile, Stored, StoredKind,
};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ops::{OpKind, RecordVersion, SignedOp};
use pubky_dispatch_core::sealed::RecordValue;
use pubky_dispatch_core::shared::ApplicationRef;

use super::super::records::RecordAnswer;
use super::super::{App, AppError};
use super::files::{READS_AT_ONCE, current, read_all};
use super::index::pointer;
use super::run::{At, HistoryBase, Outcome, Step, Work};
use super::{HistoryHomeserver, Place};
use crate::error::TransportError;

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
    /// would read as if they had never been written.
    pub(super) async fn join_indexes(
        &mut self,
        place: &Place,
        at: &mut At,
    ) -> Result<Step, AppError> {
        let Some(listed) = &at.listed else {
            return Ok(Step::Task(Work::List));
        };
        // This app writes over the history record, so the roots it names count however far the
        // app goes by it: no listing may show them.
        let mut roots = listed.clone();
        let over = self.history_base(place).await?;
        if let Some((record, current)) = &over {
            roots.extend(pointer(record).map(|pointer| pointer.index));
            if record.flagged || record.not_taken {
                let Some(refused) = self.refused_root(place, *current, at).await? else {
                    return Ok(Step::Done);
                };
                roots.extend(refused);
            }
        }
        if roots.is_empty() {
            if over.is_none()
                && let Some(lost) = self.state.own_doc.body().recovery_from
            {
                self.keep_no_root(place, lost).await?;
                return Ok(Step::Again);
            }
            // The app can't go by the history record, and there is no root to write another from.
            self.note_withheld(place, None);
            return Ok(Step::Done);
        }
        // An app that may not write the history record leaves the joining to one that may, if the
        // identity has one.
        let policy = &place.target.collection.policy;
        let version = over
            .as_ref()
            .map_or(RecordVersion::NONE, |(record, _)| record.version);
        if !policy.allows_write(version, false, &self.state.cert) {
            self.note_withheld(place, None);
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
        let Some((first, root)) = roots.first().and_then(|name| at.roots.get_key_value(name))
        else {
            return Ok(Step::Done);
        };
        let pages = root.pages().iter().filter_map(|page| kept.get(page));
        let base = Index::new(root.clone(), pages.cloned().collect())?;
        let files = kept.values().flat_map(IndexPage::files);
        match self.new_index(place, over.clone(), Some(&base), files, lost_before)? {
            Some(new) => Ok(Step::Task(Work::Write(Box::new(new)))),
            None => self.name_index(place, over, *first, root).await,
        }
    }

    /// The root that `current` names, the Dispatch's write of the history record that this app
    /// doesn't take: `Some(None)` where its value says none. `None` where the app can't read it
    /// now, or not at all, for its later version or a key the app lacks: nothing goes over it.
    async fn refused_root(
        &mut self,
        place: &Place,
        current: ApplicationRef,
        at: &mut At,
    ) -> Result<Option<Option<[u8; 32]>>, AppError> {
        if let Some((_, root)) = at.refused.filter(|(write, _)| *write == current) {
            return Ok(Some(root));
        }
        let RecordAnswer::View(answer) = self.record_answer(&place.key, [None, None]).await? else {
            return Ok(None);
        };
        let mut root = None;
        if let Ok(op) = SignedOp::peek(&answer.view.op)
            && let OpKind::RecordPut(put) = &op.body().kind
        {
            let (sealed, keys) = (&put.value_sealed, &self.state.scope_keys);
            if keys.get(sealed.data_epoch, &sealed.scope).is_none() {
                return Ok(None);
            }
            let value = sealed.open_with(keys, &self.state.meta.identity, &place.key);
            if let Ok(RecordValue::Json(json)) = value {
                root = match HistoryPointer::read(&json) {
                    Ok(pointer) => Some(pointer.index),
                    Err(Error::LaterVersion(_)) => return Ok(None),
                    Err(_) => None,
                };
            }
        }
        at.refused = Some((current, root));
        Ok(Some(root))
    }

    /// The index of `index` and `files`, sealed, for a history record written over `base`. `None`
    /// when `index` names them all and has `lost_before` ([`Index::with_files`]).
    fn new_index<'a>(
        &self,
        place: &Place,
        base: HistoryBase,
        index: Option<&Index>,
        files: impl IntoIterator<Item = &'a ListedFile>,
        lost_before: Option<u64>,
    ) -> Result<Option<NewIndex>, AppError> {
        let Some(update) = Index::with_files(index, files, lost_before)? else {
            return Ok(None);
        };
        let mut pages = Vec::with_capacity(update.pages.len());
        for page in &update.pages {
            let stored = self.seal_history(place, StoredKind::Page, &page.to_json()?)?;
            pages.push((stored, page.clone()));
        }
        let names: Vec<_> = pages.iter().map(|(stored, _)| stored.name).collect();
        let root = update.root(&names)?;
        let stored = self.seal_history(place, StoredKind::Root, &root.to_json()?)?;
        Ok(Some(NewIndex {
            base,
            pages,
            root: (stored, root),
        }))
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
                Ok(Step::Again)
            }
            // The refused write read the record again already.
            Err(error) if error.code() == Some(ErrorCode::Conflict) => {
                self.changed_since(place, &base).await
            }
            Err(error) => Err(error),
        }
    }
}
