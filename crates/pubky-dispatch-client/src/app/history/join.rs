//! Writing the index of a history, and joining the indexes there are after a provider loss
//! (Dispatch spec 10.4).

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::Error;
use pubky_dispatch_core::history::{
    HistoryPointer, Index, IndexPage, IndexRoot, IndexUpdate, ListedFile, Stored, StoredKind,
};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::ScopeKeys;
use pubky_dispatch_core::ops::{OpKind, SignedOp};
use pubky_dispatch_core::sealed::RecordValue;
use pubky_dispatch_core::shared::ApplicationRef;

use super::super::records::RecordAnswer;
use super::super::{App, AppError, Refusal};
use super::files::{Closed, Opened, READS_AT_ONCE, Unusable, current, read_all};
use super::index::{
    HistoryIndexReader, Rests, Standing, Wants, WithheldIndexes, note_given, note_withheld,
    pointer, standing,
};
use super::index_sync::{persist_write, plan_keep_no_root, plan_keep_root};
use super::lost::find_unlisted;
use super::run::{At, HistoryBase, Outcome, Reads, Step, Work, read_missing, unread};
use super::{HistoryHomeserver, HistoryRunnerState, Place};
use crate::error::TransportError;

/// Narrow identity, scope-key, and epoch inputs for sealing history files and indexes without
/// borrowing [`App`].
#[derive(Clone, Copy)]
pub(super) struct SealContext<'a> {
    pub(super) identity: &'a [u8; 32],
    pub(super) scope_keys: &'a ScopeKeys,
    pub(super) data_epoch: u64,
}

impl<'a> SealContext<'a> {
    /// Whether the app has the key of the current data epoch: without it, it can write neither a
    /// history file, nor an index, nor the history record.
    pub(super) fn can_seal(&self, place: &Place) -> bool {
        self.scope_keys
            .get(self.data_epoch, place.read_scope())
            .is_some()
    }

    /// Seal a stored history artifact (`file`, `page`, or `root`) for `place`.
    pub(super) fn seal_history(
        &self,
        place: &Place,
        kind: StoredKind,
        json: &[u8],
    ) -> Result<Stored, AppError> {
        Ok(place
            .binding(self.identity)
            .seal(kind, self.scope_keys, self.data_epoch, json)?)
    }

    /// Seal every new page and the root of `update` for `place`.
    pub(super) fn seal_index(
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
}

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
    pub(super) fn get(&self, place: &Place, base: &HistoryBase) -> Option<[u8; 32]> {
        let over = base.as_ref().map(|(_, over)| *over);
        let joined = self.0.get(&place.key).filter(|joined| joined.0 == over);
        joined.map(|(_, root)| *root)
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.0.len()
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

/// What it takes to have an index at the Homeserver ([`plan_index`]).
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

/// Outcome of deciding how to join the discovered roots and lost parts of a history.
enum JoinDecision {
    /// Proceed with this step without withholding.
    Step(Step),
    /// Withhold this history (`Rests::All`) with an optional `Closed` cause.
    WithholdAll(Option<Closed>),
    /// An already-written root covers every file and watermark; name it directly.
    NameExisting([u8; 32], IndexRoot),
    /// Seal and write a new joined index update.
    WriteJoined(IndexUpdate),
}

/// Reconcile opened roots, local pages, lost parts, and any pending move file into a concrete
/// [`JoinDecision`] using only [`HistoryIndexReader`] and `&mut At`.
fn plan_join_roots(
    reader: HistoryIndexReader<'_>,
    place: &Place,
    roots: &BTreeSet<[u8; 32]>,
    current: Option<[u8; 32]>,
    own_joined: Option<[u8; 32]>,
    highest_service_time: Option<u64>,
    at: &mut At,
) -> Result<JoinDecision, AppError> {
    // The device keeps the pages of all of them, each once, so they name every file there is.
    let kept = reader.pages(place)?;
    let whole = |name: &[u8; 32]| {
        let root = at.roots.get(name);
        root.is_some_and(|root| root.pages().iter().all(|page| kept.contains_key(page)))
    };
    let opened = roots.iter().filter_map(|name| at.roots.get(name));
    let mut lost_before = opened.filter_map(IndexRoot::lost_before).max();
    lost_before = lost_before.max(reader.kept_lost_before(place)?);
    if roots.is_empty() || !roots.iter().all(whole) {
        if let Some(work) = find_unlisted(&kept, at) {
            return Ok(JoinDecision::Step(Step::Task(work)));
        }
        if let Some(why) = at.lost.closed {
            return Ok(JoinDecision::WithholdAll(Some(why)));
        }
        if highest_service_time.is_none() {
            return Ok(JoinDecision::Step(Step::Done));
        }
        lost_before = lost_before.max(highest_service_time);
    }
    // The run's own file goes in too, so that the batch that writes the history record deletes
    // its first records: an account at its limits has no room for another record otherwise.
    let mut found = at.lost.files();
    found.extend(at.moving.new_file().cloned());
    if kept.is_empty() && found.is_empty() {
        at.lost.everything = lost_before;
        return Ok(JoinDecision::Step(Step::Again));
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
    let is_there = |name: &[u8; 32]| !at.lost.parts.contains(name);
    for name in own_joined.iter().chain(&current) {
        let Some(root) = named(name)
            .filter(|root| is_there(name) && whole(name) && root.pages().iter().all(is_there))
        else {
            continue;
        };
        let pages = root.pages().iter().filter_map(|page| kept.get(page));
        let index = Index::new(root.clone(), pages.cloned().collect())?;
        if index.has_all(&all, &files, lost_before) {
            return Ok(JoinDecision::NameExisting(*name, root.clone()));
        }
    }
    let Ok(update) = Index::joined(&all, &files, lost_before) else {
        return Ok(JoinDecision::WithholdAll(None));
    };
    Ok(JoinDecision::WriteJoined(update))
}

/// Extract the root pointer from a refused history record write answer without borrowing [`App`].
fn decode_refused_root(
    answer: &RecordAnswer,
    place: &Place,
    current: ApplicationRef,
    identity: &[u8; 32],
    keys: &ScopeKeys,
) -> Result<Opened<Option<[u8; 32]>>, AppError> {
    let RecordAnswer::View(answer) = answer else {
        return Ok(Opened::Gone);
    };
    let shown = &answer.view;
    let is_current = answer.covers_uploads && shown.key == place.key && shown.revision == current;
    let Some(op) = SignedOp::peek(&shown.op).ok().filter(|_| is_current) else {
        return Ok(Opened::Gone);
    };
    let OpKind::RecordPut(put) = &op.body().kind else {
        return Ok(Opened::Gone);
    };
    if put.key != place.key || op.item_hash()? != current.item_hash {
        return Ok(Opened::Gone);
    }
    let sealed = &put.value_sealed;
    let mut root = None;
    // A value sealed for another scope isn't the history record's.
    if sealed.scope == place.read_scope() {
        if keys.get(sealed.data_epoch, &sealed.scope).is_none() {
            return Ok(Opened::Closed(Closed::Key(sealed.data_epoch)));
        }
        let value = sealed.open_with(keys, identity, &place.key);
        if let Ok(RecordValue::Json(json)) = value {
            root = match HistoryPointer::read(&json) {
                Ok(pointer) => Some(pointer.index),
                Err(Error::LaterVersion(_)) => return Ok(Opened::Closed(Closed::Version)),
                Err(_) => None,
            };
        }
    }
    Ok(Opened::File(root))
}

/// Inputs describing the existing root, newly listed files, and lost-part watermark for
/// [`plan_index`].
pub(super) struct IndexInputs<'a> {
    pub(super) root: Option<&'a IndexRoot>,
    pub(super) more: &'a [ListedFile],
    pub(super) lost_before: Option<u64>,
}

/// The index that names, beside the files of `inputs.root`, every one the device knows of and
/// `inputs.more`, for a history record written over `base`. Computed strictly from
/// [`HistoryIndexReader`] and [`SealContext`] without borrowing [`App`].
pub(super) fn plan_index(
    reader: HistoryIndexReader<'_>,
    seal: &SealContext<'_>,
    place: &Place,
    base: HistoryBase,
    inputs: IndexInputs<'_>,
    at: &At,
) -> Result<Plan, AppError> {
    let kept = reader.pages(place)?;
    let index = match inputs.root {
        Some(root) => at.lost.remaining(root, &kept)?,
        None => None,
    };
    let lost_before = inputs
        .lost_before
        .max(inputs.root.and_then(IndexRoot::lost_before))
        .max(reader.kept_lost_before(place)?);
    let files = kept.values().flat_map(IndexPage::files).chain(inputs.more);
    if let Some(update) = Index::with_files(index.as_ref(), files, lost_before)? {
        if let Some(work) = read_missing(Reads::Pages, at.unseen(&update.kept), at) {
            return Ok(Plan::Read(work));
        }
        let new = seal.seal_index(place, base, &update)?;
        return Ok(Plan::Write(Box::new(new)));
    }
    // Without the pages that are lost, whose files the others name.
    let remains = index.filter(|index| inputs.root.is_some_and(|root| root != index.root()));
    let Some(root) = remains.map(|index| index.root().clone()) else {
        return Ok(Plan::Same);
    };
    let stored = seal.seal_history(place, StoredKind::Root, &root.to_json()?)?;
    Ok(Plan::Write(Box::new(NewIndex {
        base,
        file: None,
        pages: Vec::new(),
        root: (stored, root),
    })))
}

/// After a refused write of the history record: where the account has no room for it, no run
/// reads the indexes to write it again.
pub(super) fn rest_without_room(
    withheld: &mut WithheldIndexes,
    runner: &mut HistoryRunnerState,
    recovery_from: Option<u64>,
    certificate: [u8; 32],
    place: &Place,
    asked: Option<&Wants>,
    refused: &AppError,
) {
    if refused.code() == Some(ErrorCode::QuotaExceeded) {
        let answer = Unusable::new(certificate, None);
        note_withheld(
            withheld,
            runner,
            recovery_from,
            place,
            asked,
            answer,
            Rests::All,
        );
    }
}

impl App {
    /// After a provider loss, before the first history record, or where the app can't go by the
    /// one there is: name the files of every root the Homeserver has in one index. An app may have
    /// written one that the history record, brought back by another app's upload, doesn't name.
    /// Where the app moves records (`moving`), the files of a lost part are looked for in the
    /// folder ([`find_unlisted`]). Otherwise a root or page that can't be read leaves the history
    /// as it is, or its files would read as if they had never been written. So does a key the app
    /// has yet to get ([`SealContext::can_seal`]).
    pub(super) async fn join_indexes(
        &mut self,
        place: &Place,
        at: &mut At,
        moving: bool,
    ) -> Result<Step, AppError> {
        if !self.seal_ctx().can_seal(place) {
            return Ok(Step::Done);
        }
        let over = self.history_base(place).await?;
        // An app that may not write the history record leaves the joining to one that may, if the
        // identity has one. Without a history record it looks for a root first.
        let may_write = self.may_name_index(place).await?;
        if over.is_some() && !may_write {
            let answer = Unusable::new(self.state.cert.hash(), None);
            self.withhold(place, at.asked.as_ref(), answer, Rests::All);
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
                && !(refuses && self.history_index_reader().keeps_root(place, &root)?)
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
                        let answer = Unusable::new(self.state.cert.hash(), Some(why));
                        self.withhold(place, at.asked.as_ref(), answer, Rests::All);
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
            && !self.history_index_reader().knows_an_index(place)?
            && let Some(lost) = self.state.own_doc.body().recovery_from
        {
            let write = plan_keep_no_root(self.history_index_reader(), place, lost)?;
            let open = self.state.history.open_indexes.clone();
            persist_write(&mut self.commit_writer(), &open, &place.key, &[write]).await?;
            note_given(
                &mut self.state.history.withheld_indexes,
                &mut self.history_runner,
                place,
            );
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
            let answer = Unusable::new(self.state.cert.hash(), None);
            self.withhold(place, at.asked.as_ref(), answer, rests);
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
                let answer = Unusable::new(self.state.cert.hash(), None);
                self.withhold(place, at.asked.as_ref(), answer, Rests::Reading);
            }
            return Ok(step);
        }
        let own = self.history_runner.joined_roots.get(place, &over);
        let decision = plan_join_roots(
            self.history_index_reader(),
            place,
            &roots,
            current,
            own,
            self.highest_service_time(),
            at,
        )?;
        match decision {
            JoinDecision::Step(step) => Ok(step),
            JoinDecision::WithholdAll(why) => {
                let answer = Unusable::new(self.state.cert.hash(), why);
                self.withhold(place, at.asked.as_ref(), answer, Rests::All);
                Ok(Step::Done)
            }
            JoinDecision::NameExisting(name, root) => {
                let asked = at.asked.as_ref();
                self.name_index(place, over, name, &root, asked).await
            }
            JoinDecision::WriteJoined(update) => {
                // Nobody removes an index that was joined and not named. So an app that moves
                // records first asks whether another one began the history by now.
                if moving
                    && over.is_none()
                    && !std::mem::replace(&mut at.asked_first, true)
                    && let Some(step) = self.another_write(place).await?
                {
                    return Ok(step);
                }
                let new = self.seal_ctx().seal_index(place, over, &update)?;
                super::moving::write_noted(
                    place,
                    Box::new(new),
                    Vec::new(),
                    at,
                    &mut self.commit_writer(),
                )
                .await
            }
        }
    }

    /// Whether the history record could be written now, as far as the app itself knows. It
    /// couldn't after a provider loss until the app's evidence is uploaded, behind a batch kept
    /// from an earlier call, or while the app holds back its own writes. It isn't while the effect
    /// of a message has no answer either, since that may be about a record that would move.
    pub(super) async fn may_write_now(&self) -> Result<bool, AppError> {
        let reader = self.reader();
        if self.may_write_own().is_err()
            || self.state.feed.has_pending_effect()
            || !super::super::batch::read_kept_batches(&reader, &self.state.meta, &self.state.cert)
                .await?
                .is_empty()
        {
            return Ok(false);
        }
        match super::super::batch::refuse_before_upload(&reader, None).await {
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
            && self.seal_ctx().can_seal(place)
            && self.may_name_index(place).await?
            && self.may_write_now().await?)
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
        let uploads = self
            .records()
            .record_uploads(&place.key, collection)
            .await?;
        let answer = self.record_answer(&place.key, uploads).await?;
        let opened = decode_refused_root(
            &answer,
            place,
            current,
            &self.state.meta.identity,
            &self.state.scope_keys,
        )?;
        if let Opened::File(root) = opened {
            at.refused = Some((current, root));
        }
        Ok(opened)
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
                let writes = plan_keep_root(self.history_index_reader(), place, name, root)?;
                let open = self.state.history.open_indexes.clone();
                persist_write(&mut self.commit_writer(), &open, &place.key, &writes).await?;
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
                let recovery_from = self.state.own_doc.body().recovery_from;
                let certificate = self.state.cert.hash();
                rest_without_room(
                    &mut self.state.history.withheld_indexes,
                    &mut self.history_runner,
                    recovery_from,
                    certificate,
                    place,
                    asked,
                    &error,
                );
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pubky_dispatch_core::ident::Policy;
    use pubky_dispatch_core::keys::ScopeKey;

    use super::*;
    use crate::app::history::index::{IndexRow, index_key, page_key};
    use crate::app::records::{Collection, RecordTarget};
    use crate::app::state::encode;
    use crate::error::StoreError;
    use crate::store::{MemoryStore, ReadOnly, StateStore, WriteBatch};

    const TEST_NS: &str = "client/detached-join";

    fn fixture_place() -> Place {
        let policy = Policy::new("tasks", &["tasks"]).permanent(None);
        Place {
            target: RecordTarget::new(Collection::new("tasks.history", policy), b"h"),
            key: [0x11; 32],
            folder: "/priv/tasks/history/".into(),
        }
    }

    fn fixture_keys(epoch: u64) -> ScopeKeys {
        ScopeKeys {
            keys: vec![ScopeKey {
                data_epoch: epoch,
                scope: "tasks".into(),
                key: [0x22; 32],
            }],
        }
    }

    fn put_page(store: &MemoryStore, place: &Place, name: [u8; 32], page: &IndexPage) {
        let mut batch = WriteBatch::new();
        let json = String::from_utf8(page.to_json().unwrap()).unwrap();
        batch
            .put(
                TEST_NS,
                page_key(&place.key, &name).into_bytes(),
                encode(&json).unwrap(),
            )
            .unwrap();
        store.commit(batch).unwrap();
    }

    #[test]
    fn test_plan_index_covers_same_extend_unseen_lost_prune_and_corrupt_page() {
        let place = fixture_place();
        let keys = fixture_keys(1);
        let identity = [0x33; 32];
        let seal = SealContext {
            identity: &identity,
            scope_keys: &keys,
            data_epoch: 1,
        };
        assert!(seal.can_seal(&place));

        let store = Arc::new(MemoryStore::new());
        let f1 = ListedFile::new([1; 32], [&[0xA1; 32]]).unwrap();
        let f2 = ListedFile::new([2; 32], [&[0xB2; 32]]).unwrap();
        let update1 = Index::with_files(None, [&f1], None).unwrap().unwrap();
        let page1 = update1.pages[0].clone();
        let p1_name = [0x51; 32];
        let root1 = update1.root(&[p1_name]).unwrap();
        put_page(&store, &place, p1_name, &page1);

        let reader = HistoryIndexReader::new(ReadOnly::new(store.as_ref()), TEST_NS);
        let at = At::default();
        // No new files and no lost pages -> reuse the existing root.
        assert!(matches!(
            plan_index(
                reader,
                &seal,
                &place,
                None,
                IndexInputs {
                    root: Some(&root1),
                    more: &[],
                    lost_before: None,
                },
                &at,
            )
            .unwrap(),
            Plan::Same
        ));

        // Extending with `f2` seals a new page and root.
        let Plan::Write(new) = plan_index(
            reader,
            &seal,
            &place,
            None,
            IndexInputs {
                root: Some(&root1),
                more: std::slice::from_ref(&f2),
                lost_before: Some(500),
            },
            &at,
        )
        .unwrap() else {
            panic!("expected Plan::Write");
        };
        assert_eq!(new.root.1.lost_before(), Some(500));
        assert!(!new.pages.is_empty());

        // Non-view answers (`Inconclusive`) decode as `Opened::Gone`.
        let rev = ApplicationRef {
            generation: 1,
            seq: 1,
            item_hash: [0xAB; 32],
        };
        assert!(matches!(
            decode_refused_root(&RecordAnswer::Inconclusive, &place, rev, &identity, &keys)
                .unwrap(),
            Opened::Gone
        ));

        // Marking a corrupt page fails closed with `StoreError::Corrupt`.
        let mut bad = WriteBatch::new();
        bad.put(
            TEST_NS,
            page_key(&place.key, &[0xEE; 32]).into_bytes(),
            b"corrupt".to_vec(),
        )
        .unwrap();
        store.commit(bad).unwrap();
        let bad_reader = HistoryIndexReader::new(ReadOnly::new(store.as_ref()), TEST_NS);
        assert_eq!(
            plan_index(
                bad_reader,
                &seal,
                &place,
                None,
                IndexInputs {
                    root: Some(&root1),
                    more: &[],
                    lost_before: None,
                },
                &at,
            )
            .err(),
            Some(AppError::Store(StoreError::Corrupt))
        );
    }

    #[test]
    fn test_plan_join_roots_reuses_covering_root_merges_disjoint_and_records_total_loss() {
        let place = fixture_place();
        let store = Arc::new(MemoryStore::new());
        let f1 = ListedFile::new([1; 32], [&[0xA1; 32]]).unwrap();
        let f2 = ListedFile::new([2; 32], [&[0xB2; 32]]).unwrap();

        let u1 = Index::with_files(None, [&f1], None).unwrap().unwrap();
        let p1 = [0x61; 32];
        let r1 = u1.root(&[p1]).unwrap();
        put_page(&store, &place, p1, &u1.pages[0]);

        let u2 = Index::with_files(None, [&f2], None).unwrap().unwrap();
        let p2 = [0x62; 32];
        let r2 = u2.root(&[p2]).unwrap();
        put_page(&store, &place, p2, &u2.pages[0]);

        let u_both = Index::with_files(None, [&f1, &f2], Some(900))
            .unwrap()
            .unwrap();
        let p_both = [0x63; 32];
        let r_both = u_both.root(&[p_both]).unwrap();
        put_page(&store, &place, p_both, &u_both.pages[0]);

        let reader = HistoryIndexReader::new(ReadOnly::new(store.as_ref()), TEST_NS);

        // Disjoint roots (`r1` + `r2`) produce `WriteJoined` covering both files.
        let r1_name = [0x71; 32];
        let r2_name = [0x72; 32];
        let mut at = At::default();
        at.roots.insert(r1_name, r1.clone());
        at.roots.insert(r2_name, r2.clone());
        let roots = BTreeSet::from([r1_name, r2_name]);
        assert!(matches!(
            plan_join_roots(
                reader,
                &place,
                &roots,
                Some(r1_name),
                None,
                Some(1_000),
                &mut at
            )
            .unwrap(),
            JoinDecision::WriteJoined(_)
        ));

        // When `own_joined` (`r_both`) already covers every file + watermark, reuse it directly.
        let r_both_name = [0x73; 32];
        at.roots.insert(r_both_name, r_both.clone());
        let all_roots = BTreeSet::from([r1_name, r2_name, r_both_name]);
        assert!(matches!(
            plan_join_roots(
                reader,
                &place,
                &all_roots,
                Some(r1_name),
                Some(r_both_name),
                Some(1_000),
                &mut at,
            )
            .unwrap(),
            JoinDecision::NameExisting(name, _) if name == r_both_name
        ));

        // Empty store with no roots and all listings present records `at.lost.everything` once
        // service time is available, and stops with `Step::Done` when service time is unknown.
        let empty_store = Arc::new(MemoryStore::new());
        let mut row_batch = WriteBatch::new();
        row_batch
            .put(
                TEST_NS,
                index_key(&place.key).into_bytes(),
                encode(&IndexRow {
                    root: None,
                    lost_before: Some(400),
                    none_after: None,
                })
                .unwrap(),
            )
            .unwrap();
        empty_store.commit(row_batch).unwrap();
        let empty_reader = HistoryIndexReader::new(ReadOnly::new(empty_store.as_ref()), TEST_NS);
        let mut lost_at = At::default();
        lost_at.listed.insert(StoredKind::Page, BTreeSet::new());
        lost_at.listed.insert(StoredKind::File, BTreeSet::new());
        assert!(matches!(
            plan_join_roots(
                empty_reader,
                &place,
                &BTreeSet::new(),
                None,
                None,
                None,
                &mut lost_at
            )
            .unwrap(),
            JoinDecision::Step(Step::Done)
        ));
        assert!(matches!(
            plan_join_roots(
                empty_reader,
                &place,
                &BTreeSet::new(),
                None,
                None,
                Some(1_200),
                &mut lost_at,
            )
            .unwrap(),
            JoinDecision::Step(Step::Again)
        ));
        assert_eq!(lost_at.lost.everything, Some(1_200));
    }

    #[test]
    fn test_rest_without_room_and_plan_keep_no_root_work_without_app_state() {
        use super::super::files::FileAccess;
        use super::super::index_sync::IndexWrite;
        use crate::error::ClientError;

        let place = fixture_place();
        let keys = fixture_keys(1);
        let cert = [0xAA; 32];
        let access = FileAccess::for_place(cert, &keys, &place);
        let mut withheld = WithheldIndexes::default();
        let mut runner = HistoryRunnerState::default();
        runner.wanted.want(&place);

        // Non-quota error leaves withheld indexes and runner untouched.
        rest_without_room(
            &mut withheld,
            &mut runner,
            Some(4),
            cert,
            &place,
            None,
            &AppError::Store(StoreError::Unavailable),
        );
        assert!(runner.wanted.is_asked(&place));
        assert_eq!(withheld.rests(&access, Some(4), &place, None), None);

        // `QuotaExceeded` withholds with `Rests::All` and marks runner answered.
        let quota = AppError::Dispatch(ClientError::Dispatch {
            status: 507,
            code: ErrorCode::QuotaExceeded,
            message: "full".into(),
            current: serde_json::Value::Null,
            known_version: None,
            retry_after: None,
            head_present: false,
        });
        rest_without_room(
            &mut withheld,
            &mut runner,
            Some(4),
            cert,
            &place,
            None,
            &quota,
        );
        assert!(!runner.wanted.is_asked(&place));
        assert_eq!(
            withheld.rests(&access, Some(4), &place, None),
            Some(Rests::All)
        );

        // `plan_keep_no_root` records `none_after` while preserving existing `lost_before`.
        let store = Arc::new(MemoryStore::new());
        let mut batch = WriteBatch::new();
        batch
            .put(
                TEST_NS,
                index_key(&place.key).into_bytes(),
                encode(&IndexRow {
                    root: None,
                    lost_before: Some(250),
                    none_after: None,
                })
                .unwrap(),
            )
            .unwrap();
        store.commit(batch).unwrap();
        let reader = HistoryIndexReader::new(ReadOnly::new(store.as_ref()), TEST_NS);
        assert_eq!(
            plan_keep_no_root(reader, &place, 4).unwrap(),
            IndexWrite::PutIndex {
                history_key: place.key,
                row: IndexRow {
                    root: None,
                    lost_before: Some(250),
                    none_after: Some(4),
                },
            }
        );
    }
}
