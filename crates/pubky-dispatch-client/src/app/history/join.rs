//! Writing the index of a history, and joining the indexes there are after a provider loss
//! (Dispatch spec 10.4).

use std::collections::BTreeMap;

use pubky_dispatch_core::Error;
use pubky_dispatch_core::history::{
    HistoryPointer, Index, IndexPage, IndexRoot, IndexUpdate, ListedFile, Stored, StoredKind,
};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ops::{OpKind, SignedOp};
use pubky_dispatch_core::sealed::RecordValue;
use pubky_dispatch_core::shared::ApplicationRef;

use super::super::records::RecordAnswer;
use super::super::{App, AppError, Refusal};
use super::files::{Closed, Opened, READS_AT_ONCE, current, read_all};
use super::index::{Rests, Standing, Wants, pointer, standing};
use super::lost::find_unlisted;
use super::run::{At, HistoryBase, Outcome, Reads, Step, Work, read_missing, unread};
use super::{HistoryHomeserver, Place};
use crate::error::TransportError;

/// The last root this app wrote to join the others of a history, by the history record's key, with
/// the write of the history record that it was to replace. In memory only: after a restart the app
/// joins them again.
#[derive(Clone, Debug, Default)]
pub(super) struct JoinedRoots(BTreeMap<[u8; 32], (Option<ApplicationRef>, [u8; 32])>);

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

/// An index this app writes, sealed: the history file it adds, if it isn't there yet, its new
/// pages, then its root.
pub(super) struct NewIndex {
    /// What the app held of the history record when it made the index.
    pub(super) base: HistoryBase,
    pub(super) file: Option<Stored>,
    pub(super) pages: Vec<(Stored, IndexPage)>,
    pub(super) root: (Stored, IndexRoot),
}

impl NewIndex {
    /// Its files in the order they are written: the history file, the pages, then the root that
    /// names them.
    pub(super) fn files(&self) -> Vec<(StoredKind, &Stored)> {
        let file = self.file.iter().map(|file| (StoredKind::File, file));
        let pages = self.pages.iter().map(|(page, _)| (StoredKind::Page, page));
        file.chain(pages)
            .chain([(StoredKind::Root, &self.root.0)])
            .collect()
    }
}

/// What it takes to have an index at the Homeserver ([`App::plan_index`]).
pub(super) enum Plan {
    /// Read these of its pages first: the Homeserver may have lost one.
    Read(Work),
    /// Write this.
    Write(Box<NewIndex>),
    /// It is there.
    Same,
}

pub(super) async fn list(
    homeserver: &dyn HistoryHomeserver,
    identity: [u8; 32],
    place: &Place,
    kind: StoredKind,
) -> Result<Outcome, TransportError> {
    let names = homeserver.list(identity, kind.folder(&place.folder)).await;
    // Asked before a refusal counts, too: another Homeserver's says nothing.
    current(homeserver, identity).await?;
    Ok(Outcome::Listed(kind, names?))
}

pub(super) async fn remove(
    homeserver: &dyn HistoryHomeserver,
    identity: [u8; 32],
    paths: Vec<String>,
) -> Result<Outcome, TransportError> {
    current(homeserver, identity).await?;
    for path in &paths {
        homeserver.delete(identity, path.clone()).await?;
    }
    Ok(Outcome::Removed(paths))
}

/// Write `files`, in this order, and read everything back: only what the identity's current
/// Homeserver gives back is written. `false` where it takes no history file as large as the one
/// among them.
pub(super) async fn write(
    homeserver: &dyn HistoryHomeserver,
    identity: [u8; 32],
    place: &Place,
    files: &[(StoredKind, &Stored)],
) -> Result<bool, TransportError> {
    let path = |(kind, file): &(StoredKind, &Stored)| kind.path(&place.folder, &file.name);
    let mut writing = None;
    let written = async {
        for file in files {
            writing = Some(file.0);
            homeserver
                .put(identity, path(file), file.1.bytes.clone())
                .await?;
        }
        writing = None;
        for part in files.chunks(READS_AT_ONCE) {
            let paths = part.iter().map(path).collect();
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
    match written {
        // Another file may be smaller. A page or a root that is too large fails the move, since no
        // file is listed without them.
        Err(TransportError::TooLarge(_)) if writing == Some(StoredKind::File) => Ok(false),
        written => written.map(|()| true),
    }
}

impl App {
    /// After a provider loss, before the first history record, or where the app can't go by the
    /// one there is: name the files of every root the Homeserver has in one index. An app may have
    /// written one that the history record, brought back by another app's upload, doesn't name.
    /// Where the app moves records (`moving`), the files of a lost part are looked for in the
    /// folder ([`find_unlisted`]). Otherwise a root or page that can't be read leaves the history
    /// as it is, or its files would read as if they had never been written. So does a key the app
    /// has yet to get ([`App::can_seal`]).
    pub(super) async fn join_indexes(
        &mut self,
        place: &Place,
        at: &mut At,
        moving: bool,
    ) -> Result<Step, AppError> {
        if !self.can_seal(place) {
            return Ok(Step::Done);
        }
        let over = self.history_base(place).await?;
        // An app that may not write the history record leaves the joining to one that may, if the
        // identity has one. Without a history record it looks for a root first.
        let may_write = self.may_name_index(place).await?;
        if over.is_some() && !may_write {
            self.note_withheld(place, at.asked.as_ref(), self.unusable(None), Rests::All);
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
                        let answer = self.unusable(Some(why));
                        self.note_withheld(place, at.asked.as_ref(), answer, Rests::All);
                        return Ok(Step::Done);
                    }
                    Opened::Gone => return Ok(Step::Done),
                }
            }
        }
        let Some(listed) = at.listed.get(&StoredKind::Root) else {
            return Ok(Step::Task(Work::List(StoredKind::Root)));
        };
        let mut roots = listed.clone();
        roots.extend(named);
        if roots.is_empty()
            && over.is_none()
            && !self.knows_an_index(place)?
            && let Some(lost) = self.state.own_doc.body().recovery_from
        {
            self.keep_no_root(place, lost).await?;
            self.note_given(place);
            return Ok(Step::Again);
        }
        // Without a root, the one that the history record or the device's index was written for is
        // lost.
        if (roots.is_empty() && !moving) || !may_write {
            let rests = if may_write {
                Rests::Reading
            } else {
                Rests::All
            };
            self.note_withheld(place, at.asked.as_ref(), self.unusable(None), rests);
            return Ok(Step::Done);
        }
        // The device may have a page that the Homeserver lost, which the joined index would name.
        if let Some(work) = unread(&roots, at, |page| at.seen.contains(page)) {
            return Ok(Step::Task(work));
        }
        if let Some(step) = at.without(&at.gone_of(&roots), moving) {
            // One that moves records goes on without a lost part. Where another app replaced one
            // meanwhile, the next run lists the folder again.
            if matches!(step, Step::Done) && !moving {
                let answer = self.unusable(None);
                self.note_withheld(place, at.asked.as_ref(), answer, Rests::Reading);
            }
            return Ok(step);
        }
        // The device keeps the pages of all of them, each once, so they name every file there is.
        let kept = self.kept_pages(place)?;
        let whole = |name: &[u8; 32]| {
            let root = at.roots.get(name);
            root.is_some_and(|root| root.pages().iter().all(|page| kept.contains_key(page)))
        };
        let opened = roots.iter().filter_map(|name| at.roots.get(name));
        let mut lost_before = opened.filter_map(IndexRoot::lost_before).max();
        lost_before = lost_before.max(self.kept_lost_before(place)?);
        if roots.is_empty() || !roots.iter().all(whole) {
            if let Some(work) = find_unlisted(&kept, at) {
                return Ok(Step::Task(work));
            }
            if let Some(why) = at.lost.closed {
                let answer = self.unusable(Some(why));
                self.note_withheld(place, at.asked.as_ref(), answer, Rests::All);
                return Ok(Step::Done);
            }
            let now = self.highest_service_time();
            if now.is_none() {
                return Ok(Step::Done);
            }
            lost_before = lost_before.max(now);
        }
        // The run's own file goes in too, so that the batch that writes the history record deletes
        // its first records: an account at its limits has no room for another record otherwise.
        let mut found = at.lost.files();
        found.extend(at.moving.new_file().cloned());
        if kept.is_empty() && found.is_empty() {
            at.lost.everything = lost_before;
            return Ok(Step::Again);
        }
        // An app that wrote a root and then found another history record than the one to replace
        // removes that root, with its pages. So the joined index has pages and a root of its own,
        // apart from two roots that nobody removes before this app's write of the history record:
        // the one this app wrote for the same write, and the one that write replaces.
        let named = |name: &[u8; 32]| at.roots.get(name).filter(|_| roots.contains(name));
        // The current one first: of a member that two give different values, its value counts.
        let first = current.as_ref().and_then(named);
        let all: Vec<_> = first
            .into_iter()
            .chain(roots.iter().filter_map(named))
            .collect();
        let first_pages = first.into_iter().flat_map(IndexRoot::pages);
        let first_pages = first_pages.filter_map(|page| kept.get(page));
        let files: Vec<_> = first_pages
            .chain(kept.values())
            .flat_map(IndexPage::files)
            .chain(&found)
            .collect();
        let own = self.histories.joined_roots.get(place, &over);
        let is_there = |name: &[u8; 32]| !at.lost.parts.contains(name);
        for name in own.iter().chain(&current) {
            let Some(root) = named(name)
                .filter(|root| is_there(name) && whole(name) && root.pages().iter().all(is_there))
            else {
                continue;
            };
            let pages = root.pages().iter().filter_map(|page| kept.get(page));
            let index = Index::new(root.clone(), pages.cloned().collect())?;
            if index.has_all(&all, &files, lost_before) {
                let asked = at.asked.as_ref();
                return self.name_index(place, over, *name, root, asked).await;
            }
        }
        let Ok(update) = Index::joined(&all, &files, lost_before) else {
            self.note_withheld(place, at.asked.as_ref(), self.unusable(None), Rests::All);
            return Ok(Step::Done);
        };
        // Nobody removes an index that was joined and not named. So an app that moves records first
        // asks whether another one began the history by now.
        if moving
            && over.is_none()
            && !std::mem::replace(&mut at.asked_first, true)
            && let Some(step) = self.another_write(place).await?
        {
            return Ok(step);
        }
        let new = self.seal_index(place, over, &update)?;
        self.write_noted(place, Box::new(new), Vec::new(), at).await
    }

    /// Whether the history record could be written now, as far as the app itself knows. It
    /// couldn't after a provider loss until the app's evidence is uploaded, behind a batch kept
    /// from an earlier call, or while the app holds back its own writes. It isn't while the effect
    /// of a message has no answer either, since that may be about a record that would move.
    pub(super) async fn may_write_now(&self) -> Result<bool, AppError> {
        if self.may_write_own().is_err()
            || self.state.pending_effect.is_some()
            || self.kept_ahead().await?.is_some()
        {
            return Ok(false);
        }
        match self.refuse_before_upload().await {
            Err(AppError::Refused(_)) => Ok(false),
            answered => answered.map(|()| true),
        }
    }

    /// Whether the app may name an index it wrote. Other calls of it may have come in since: it
    /// goes on in a later run where one leaves it unable to write now, or to say how the history
    /// stands.
    pub(super) async fn may_write_index(&self, place: &Place) -> Result<bool, AppError> {
        let (standing, _) = standing(&self.history_view(), place)?;
        let is_known = !matches!(
            standing,
            Standing::Left | Standing::Unreadable | Standing::Unknown(_)
        );
        Ok(is_known
            && self.can_seal(place)
            && self.may_name_index(place).await?
            && self.may_write_now().await?)
    }

    /// Whether the app has the key of the current data epoch: without it, it can write neither a
    /// history file, nor an index, nor the history record.
    pub(super) fn can_seal(&self, place: &Place) -> bool {
        let epoch = self.state.own_doc.data_epoch();
        let keys = &self.state.scope_keys;
        keys.get(epoch, place.read_scope()).is_some()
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

    /// The index that names, beside the files of `root`, every one the device knows of and
    /// `more`, for a history record written over `base`. The pages of `root` stay as they are,
    /// but for the last one and those the Homeserver lost.
    pub(super) fn plan_index(
        &self,
        place: &Place,
        base: HistoryBase,
        root: Option<&IndexRoot>,
        more: &[ListedFile],
        lost_before: Option<u64>,
        at: &At,
    ) -> Result<Plan, AppError> {
        let kept = self.kept_pages(place)?;
        let index = match root {
            Some(root) => at.lost.remaining(root, &kept)?,
            None => None,
        };
        let lost_before = lost_before
            .max(root.and_then(IndexRoot::lost_before))
            .max(self.kept_lost_before(place)?);
        let files = kept.values().flat_map(IndexPage::files).chain(more);
        if let Some(update) = Index::with_files(index.as_ref(), files, lost_before)? {
            if let Some(work) = read_missing(Reads::Pages, at.unseen(&update.kept), at) {
                return Ok(Plan::Read(work));
            }
            let new = self.seal_index(place, base, &update)?;
            return Ok(Plan::Write(Box::new(new)));
        }
        // Without the pages that are lost, whose files the others name.
        let remains = index.filter(|index| root.is_some_and(|root| root != index.root()));
        let Some(root) = remains.map(|index| index.root().clone()) else {
            return Ok(Plan::Same);
        };
        let stored = self.seal_history(place, StoredKind::Root, &root.to_json()?)?;
        Ok(Plan::Write(Box::new(NewIndex {
            base,
            file: None,
            pages: Vec::new(),
            root: (stored, root),
        })))
    }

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
            file: None,
            pages,
            root: (stored, root),
        })
    }

    pub(super) fn seal_history(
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
    /// write's index may name files that this one doesn't. `asked` is what the roots were read for.
    pub(super) async fn name_index(
        &mut self,
        place: &Place,
        base: HistoryBase,
        name: [u8; 32],
        root: &IndexRoot,
        asked: Option<&Wants>,
    ) -> Result<Step, AppError> {
        if self.history_base(place).await? != base {
            return Ok(Step::Again);
        }
        if !self.may_write_index(place).await? {
            return Ok(Step::Done);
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
            Err(error) => {
                self.rest_without_room(place, asked, &error);
                Err(error)
            }
        }
    }

    /// After a refused write of the history record: where the account has no room for it, no run
    /// reads the indexes to write it again.
    pub(super) fn rest_without_room(
        &mut self,
        place: &Place,
        asked: Option<&Wants>,
        refused: &AppError,
    ) {
        if refused.code() == Some(ErrorCode::QuotaExceeded) {
            self.note_withheld(place, asked, self.unusable(None), Rests::All);
        }
    }
}
