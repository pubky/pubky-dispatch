//! The background work of a history: reading its index, joining indexes after a provider loss,
//! and letting copies go that a history file accounts for (Dispatch spec 10.4).
//!
//! Each step is a [`HistoryTask`]: the app says what to do at the Homeserver, the host's handles
//! do it without the app, and the app takes the answer. The state is on the device and at the
//! Dispatch, so a run that ends anywhere loses nothing, and the next one goes on.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Weak};

use pubky_dispatch_core::Error;
use pubky_dispatch_core::enc::unb64_array;
use pubky_dispatch_core::history::{
    HistoryPointer, Index, IndexPage, IndexRoot, ListedFile, Stored, StoredKind, stored_epoch,
    stored_name,
};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ident::Policy;
use pubky_dispatch_core::ops::{OpKind, RecordVersion, SignedOp};
use pubky_dispatch_core::scopes::split;
use pubky_dispatch_core::sealed::RecordValue;
use pubky_dispatch_core::shared::ApplicationRef;

use super::super::records::{Collection, PolicyFamily, RecordAnswer, refuse_unmarkable};
use super::super::{App, AppError, SharedRecord, WriteBase};
use super::index::{KeptIndex, Standing, pointer, standing};
use super::look_up::{FileRead, READS_AT_ONCE, read_all};
use super::{HistoryHomeserver, Place};
use crate::error::TransportError;

/// One run of the background work, for one time the host is idle ([`App::next_history_task`]).
///
/// One run at a time: from its first task until it has none left or is dropped, another run of
/// the same app finds nothing to do.
#[derive(Default)]
pub struct HistoryRun {
    /// Held by the run while it exists ([`App::begins`]).
    alive: Arc<()>,
    /// Whether a task is out whose answer isn't in.
    out: bool,
    /// Whether the run is over: the Homeserver or the Dispatch failed, or nothing is left.
    ended: bool,
    /// The histories still to go through, found when the run began.
    places: Option<VecDeque<Place>>,
    /// What the run knows of the first of them.
    at: At,
}

/// What a run knows of the history it is at.
#[derive(Default)]
struct At {
    /// The roots opened, by name.
    roots: BTreeMap<[u8; 32], IndexRoot>,
    /// The names of the roots the Homeserver has, once listed.
    listed: Option<BTreeSet<[u8; 32]>>,
    /// Whether it listed them again.
    listed_again: bool,
    /// The write of the history record the app doesn't take, once read, with the root it names.
    refused: Option<(ApplicationRef, Option<[u8; 32]>)>,
    /// The history files whose records were compared with the copies.
    compared: BTreeSet<[u8; 32]>,
}

impl At {
    /// Whether to list the roots again, since a root or page of the listing is gone: an app that
    /// replaced a root after it has removed that root and its last page. Once in each history and
    /// run, so that a Homeserver that names other files each time can't keep a run going.
    fn list_again(&mut self) -> bool {
        self.listed.take().is_some() && !std::mem::replace(&mut self.listed_again, true)
    }
}

/// The roots and pages of a read that the app can't go by.
#[derive(Default)]
struct Unread {
    /// The names of those that aren't there, or are other files than their name says.
    gone: Vec<[u8; 32]>,
    /// Whether one is there that this app can't read: of a later version, or sealed under a key it
    /// lacks.
    closed: bool,
}

impl HistoryRun {
    /// A run that keeps the index on the device current, joins what a provider loss took apart
    /// and lets copies go. It moves no record.
    pub fn reading() -> Self {
        Self::default()
    }

    /// Leave the history the run is at, for the next one.
    fn leave(&mut self) {
        self.at = At::default();
        if let Some(places) = &mut self.places {
            places.pop_front();
        }
    }
}

/// One thing to do at the identity's Homeserver ([`HistoryTask::run`]).
pub struct HistoryTask {
    identity: [u8; 32],
    place: Place,
    work: Work,
}

enum Work {
    /// List the roots.
    List,
    /// Read these files of one kind.
    Read(StoredKind, Vec<[u8; 32]>),
    /// Write these files, in this order, and read them back.
    Write(Box<NewIndex>),
}

/// The history record as the app holds it, with the write that the next one goes over, `None`
/// where it holds none.
type HistoryBase = Option<(SharedRecord, ApplicationRef)>;

/// An index this app writes, sealed: its new pages, then its root.
struct NewIndex {
    /// What the app held of the history record when it made the index.
    base: HistoryBase,
    pages: Vec<(Stored, IndexPage)>,
    root: (Stored, IndexRoot),
}

/// What came of a [`HistoryTask`], for [`App::finish_history_task`].
pub struct HistoryAnswer {
    place: Place,
    outcome: Outcome,
}

enum Outcome {
    /// The names in the folder of roots of the identity's current Homeserver.
    Listed(Vec<String>),
    /// What each file read gave.
    Read(StoredKind, Vec<([u8; 32], FileRead)>),
    /// The identity's current Homeserver gives back what was written.
    Written(Box<NewIndex>),
    /// The Homeserver failed, or isn't the identity's any more.
    Failed(TransportError),
}

impl HistoryTask {
    /// Do it at `homeserver`. It needs no app, so the app's other calls go on meanwhile.
    pub async fn run(self, homeserver: &dyn HistoryHomeserver) -> HistoryAnswer {
        let Self {
            identity,
            place,
            work,
        } = self;
        let outcome = match work {
            Work::List => list(homeserver, identity, &place).await,
            Work::Read(kind, names) => {
                let paths = names
                    .iter()
                    .map(|name| kind.path(&place.folder, name))
                    .collect();
                let files = read_all(homeserver, identity, paths).await;
                let read = Outcome::Read(kind, names.into_iter().zip(files).collect());
                // Asked last: what was read is at the Homeserver the user has now, or says nothing.
                current(homeserver, identity).await.map(|()| read)
            }
            Work::Write(new) => write(homeserver, identity, &place, new).await,
        };
        HistoryAnswer {
            place,
            outcome: outcome.unwrap_or_else(Outcome::Failed),
        }
    }
}

async fn list(
    homeserver: &dyn HistoryHomeserver,
    identity: [u8; 32],
    place: &Place,
) -> Result<Outcome, TransportError> {
    let names = homeserver
        .list(identity, StoredKind::Root.folder(&place.folder))
        .await?;
    current(homeserver, identity).await?;
    Ok(Outcome::Listed(names))
}

/// Write the pages, then the root that names them, and read everything back: only what the
/// identity's current Homeserver gives back is written.
async fn write(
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
    current(homeserver, identity).await?;
    Ok(Outcome::Written(new))
}

async fn current(
    homeserver: &dyn HistoryHomeserver,
    identity: [u8; 32],
) -> Result<(), TransportError> {
    if homeserver.is_current(identity).await? {
        Ok(())
    } else {
        Err(TransportError::Other(
            "the identity names another Homeserver now".into(),
        ))
    }
}

/// What a step of a run came to.
enum Step {
    /// Do this at the Homeserver.
    Task(Work),
    /// Something changed on the device: look again.
    Again,
    /// Nothing is left to do for this history in this run.
    Done,
}

impl App {
    /// The next thing to do at the Homeserver in this run, `None` when nothing is left. The host
    /// runs it when idle, in a loop, and other calls of the app may go in between:
    ///
    /// ```ignore
    /// let mut run = HistoryRun::reading();
    /// while let Some(task) = app.next_history_task(&mut run).await? {
    ///     let answer = task.run(&homeserver).await;
    ///     app.finish_history_task(&mut run, answer).await?;
    /// }
    /// ```
    ///
    /// With no history record at the Dispatch, and no provider lost, it is `None` at once.
    ///
    /// # Errors
    ///
    /// A store failure, or the refusal or failure of a write at the Dispatch. Nothing is lost by
    /// one: a later run goes on.
    pub async fn next_history_task(
        &mut self,
        run: &mut HistoryRun,
    ) -> Result<Option<HistoryTask>, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            if run.out || run.ended || !self.begins(run) {
                return Ok(None);
            }
            if run.places.is_none() {
                run.places = Some(self.history_places().await?);
            }
            while let Some(place) = run
                .places
                .as_ref()
                .and_then(|places| places.front())
                .cloned()
            {
                match self.history_step(&place, &mut run.at).await {
                    Ok(Step::Task(work)) => {
                        run.out = true;
                        return Ok(Some(HistoryTask {
                            identity: self.state.meta.identity,
                            place,
                            work,
                        }));
                    }
                    Ok(Step::Again) => {}
                    Ok(Step::Done) => run.leave(),
                    Err(error) => {
                        self.end(run);
                        return Err(error);
                    }
                }
            }
            self.end(run);
            Ok(None)
        })
        .await
    }

    /// Take what came of a task, with at most one write at the Dispatch.
    ///
    /// # Errors
    ///
    /// As [`App::next_history_task`]. A Homeserver that fails isn't one: the run ends, and the
    /// next one goes on.
    pub async fn finish_history_task(
        &mut self,
        run: &mut HistoryRun,
        answer: HistoryAnswer,
    ) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            if !std::mem::take(&mut run.out) || !self.begins(run) {
                return Ok(());
            }
            let taken = self.take_history_answer(run, answer).await;
            if taken.is_err() || run.ended {
                self.end(run);
            }
            taken
        })
        .await
    }

    /// End `run`, so that the next one may begin.
    fn end(&mut self, run: &mut HistoryRun) {
        run.ended = true;
        self.history_run = Weak::new();
    }

    /// Whether `run` is this app's one run now: it began, or no other that did is under way.
    fn begins(&mut self, run: &HistoryRun) -> bool {
        match self.history_run.upgrade() {
            Some(current) => Arc::ptr_eq(&current, &run.alive),
            None => {
                self.history_run = Arc::downgrade(&run.alive);
                true
            }
        }
    }

    /// The histories this app reads: those of its collections, with each sub-scope of a family
    /// that a certificate of an own app or a record it holds names. After a provider loss a
    /// history of a sub-scope may have no record any more, so there the records that belong to it
    /// count too.
    async fn history_places(&self) -> Result<VecDeque<Place>, AppError> {
        let scopes: BTreeSet<String> = self
            .own_certs()
            .await?
            .iter()
            .chain([&self.state.cert])
            .flat_map(|cert| cert.scopes().iter().cloned())
            .collect();
        let histories = self.protocols.history_collections();
        let lost = self.state.own_doc.body().recovery_from.is_some();
        let mut members = Vec::new();
        for collection in self.protocols.collections() {
            for scope in &scopes {
                if let Some((name, Some(sub))) = split(scope)
                    && name == collection.policy.read_scope
                    && let Ok(member) = collection.sub_scope(sub)
                {
                    members.push(member);
                }
            }
            if collection.family == PolicyFamily::SubScopes
                && (lost || histories.contains(&collection.name))
            {
                for record in self.records_of(&collection.name).await? {
                    members.push(Collection::new(&collection.name, record.policy));
                }
            }
            for record in self.records_needing_care(&collection.name).await? {
                members.push(Collection::new(&collection.name, record.policy));
            }
            members.push(collection);
        }
        let mut places = BTreeMap::new();
        for member in members {
            if let Some(place) = self.place_of(&member.name, &member.policy)?
                && self.state.cert.holds_scope(place.read_scope())
            {
                places.entry(place.key).or_insert(place);
            }
        }
        Ok(places.into_values().collect())
    }

    /// The history the records of `collection` under `policy` belong to.
    pub(super) fn place_of(
        &self,
        collection: &str,
        policy: &Policy,
    ) -> Result<Option<Place>, AppError> {
        Place::of(&self.protocols, &self.state, collection, policy)
    }

    async fn history_step(&mut self, place: &Place, at: &mut At) -> Result<Step, AppError> {
        let (standing, _) = standing(&self.history_view(), place)?;
        match standing {
            Standing::None | Standing::Unreadable => Ok(Step::Done),
            Standing::Behind(root) => self.read_index(place, root, at).await,
            Standing::Unjoined => self.join_indexes(place, at).await,
            Standing::Whole(index) => self.compare_copies(place, &index, at).await,
        }
    }

    /// Read `root` and the pages the device lacks, then note that it has them all.
    async fn read_index(
        &mut self,
        place: &Place,
        root: [u8; 32],
        at: &At,
    ) -> Result<Step, AppError> {
        if let Some(work) = self.unread(place, &BTreeSet::from([root]), at)? {
            return Ok(Step::Task(work));
        }
        let Some(opened) = at.roots.get(&root) else {
            return Ok(Step::Done);
        };
        self.keep_root(place, root, opened).await?;
        Ok(Step::Again)
    }

    /// What is still to read of these roots and their pages, [`READS_AT_ONCE`] files at most.
    fn unread(
        &self,
        place: &Place,
        roots: &BTreeSet<[u8; 32]>,
        at: &At,
    ) -> Result<Option<Work>, AppError> {
        let missing: Vec<_> = roots
            .iter()
            .filter(|root| !at.roots.contains_key(*root))
            .take(READS_AT_ONCE)
            .copied()
            .collect();
        if !missing.is_empty() {
            return Ok(Some(Work::Read(StoredKind::Root, missing)));
        }
        let kept = self.kept_pages(place)?;
        let pages: BTreeSet<_> = roots
            .iter()
            .filter_map(|root| at.roots.get(root))
            .flat_map(|root| root.pages())
            .filter(|page| !kept.contains_key(*page))
            .copied()
            .collect();
        let missing: Vec<_> = pages.into_iter().take(READS_AT_ONCE).collect();
        Ok((!missing.is_empty()).then_some(Work::Read(StoredKind::Page, missing)))
    }

    /// After a provider loss, name the files of every root the Homeserver has in one index: an
    /// app may have written one that the history record, brought back by another app's upload,
    /// doesn't name. Any of them that can't be read leaves the history as it is, or its files
    /// would read as if they had never been written.
    async fn join_indexes(&mut self, place: &Place, at: &mut At) -> Result<Step, AppError> {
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
            return Ok(Step::Done);
        }
        // An app that may not write the history record waits until another one joined them.
        let policy = &place.target.collection.policy;
        let version = over
            .as_ref()
            .map_or(RecordVersion::NONE, |(record, _)| record.version);
        if !policy.allows_write(version, false, &self.state.cert) {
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

    /// The history record of `place` as the app holds it.
    async fn history_base(&self, place: &Place) -> Result<HistoryBase, AppError> {
        let current = self.held_record(&place.key).await?;
        let current = current.map(|held| held.base_application());
        Ok(self.shared_record(&place.key).await?.zip(current))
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
    async fn name_index(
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

    /// Go on from the history record as the app holds it, where that is another than `before`.
    async fn changed_since(&self, place: &Place, before: &HistoryBase) -> Result<Step, AppError> {
        let changed = self.history_base(place).await? != *before;
        Ok(if changed { Step::Again } else { Step::Done })
    }

    /// Read the history record from the Dispatch: whether there is another one to go on from.
    async fn read_again(&mut self, place: &Place) -> Result<Step, AppError> {
        let before = self.history_base(place).await?;
        self.read_record(&place.target).await?;
        self.changed_since(place, &before).await
    }

    /// Read the history files of the copies kept over a delete.
    async fn compare_copies(
        &mut self,
        place: &Place,
        index: &KeptIndex,
        at: &At,
    ) -> Result<Step, AppError> {
        let mut files = BTreeSet::new();
        for copy in self.kept_copies(place).await? {
            files.extend(index.files_of(&copy.key));
        }
        let files: Vec<_> = files
            .into_iter()
            .filter(|file| !at.compared.contains(file))
            .take(READS_AT_ONCE)
            .collect();
        Ok(if files.is_empty() {
            Step::Done
        } else {
            Step::Task(Work::Read(StoredKind::File, files))
        })
    }

    /// The copies this app keeps over a delete, of records of the history `place`.
    async fn kept_copies(&self, place: &Place) -> Result<Vec<SharedRecord>, AppError> {
        let mut copies = Vec::new();
        let names: BTreeSet<_> = self
            .protocols
            .collections()
            .into_iter()
            .map(|c| c.name)
            .collect();
        for name in names {
            for record in self.records_needing_care(&name).await? {
                if !record.deleted || record.key == place.key {
                    continue;
                }
                let member = Collection::new(&record.collection, record.policy.clone());
                if self
                    .place_of(&member.name, &member.policy)?
                    .is_some_and(|p| p.key == place.key)
                {
                    copies.push(record);
                }
            }
        }
        Ok(copies)
    }

    async fn take_history_answer(
        &mut self,
        run: &mut HistoryRun,
        answer: HistoryAnswer,
    ) -> Result<(), AppError> {
        let HistoryAnswer { place, outcome } = answer;
        match outcome {
            // A name that doesn't read may stand for a root, so the listing says nothing.
            Outcome::Listed(names) => match names.iter().map(|name| unb64_array(name)).collect() {
                Ok(names) => run.at.listed = Some(names),
                Err(_) => run.leave(),
            },
            Outcome::Read(kind, files) => {
                let mut opened = Vec::with_capacity(files.len());
                let mut failed = None;
                for (name, bytes) in files {
                    match bytes {
                        Ok(bytes) => opened.push((name, bytes)),
                        Err(error) => failed = Some(error),
                    }
                }
                let unread = if kind == StoredKind::File {
                    // A file that can't be read leaves its copies, and the others go on.
                    self.let_copies_go(&place, opened, &mut run.at).await?;
                    Unread::default()
                } else {
                    self.take_index_files(&place, kind, opened, &mut run.at)
                        .await?
                };
                if let Some(error) = failed {
                    stop(run, &error);
                } else if unread.closed || !unread.gone.is_empty() {
                    // Another app's index may have taken the place of the one just read.
                    match self.read_again(&place).await? {
                        Step::Done if !unread.closed && run.at.list_again() => {}
                        Step::Done => run.leave(),
                        _ => {
                            run.at = At {
                                listed_again: run.at.listed_again,
                                ..At::default()
                            }
                        }
                    }
                }
            }
            Outcome::Written(new) => {
                let NewIndex { base, pages, root } = *new;
                let pages = pages.into_iter().map(|(stored, page)| (stored.name, page));
                self.keep_pages(&place, pages.collect()).await?;
                let step = self.name_index(&place, base, root.0.name, &root.1).await?;
                if matches!(step, Step::Done) {
                    run.leave();
                }
            }
            Outcome::Failed(error) => stop(run, &error),
        }
        Ok(())
    }

    /// Keep the roots and pages read, and say which ones the app can't go by.
    async fn take_index_files(
        &mut self,
        place: &Place,
        kind: StoredKind,
        files: Vec<([u8; 32], Option<Vec<u8>>)>,
        at: &mut At,
    ) -> Result<Unread, AppError> {
        let mut unread = Unread::default();
        let mut pages = Vec::new();
        for (name, bytes) in files {
            let Some(bytes) = bytes else {
                unread.gone.push(name);
                continue;
            };
            if self.lacks_key(place, &name, &bytes) {
                unread.closed = true;
                continue;
            }
            let taken = place
                .binding(&self.state.meta.identity)
                .open(kind, &self.state.scope_keys, &name, &bytes)
                .and_then(|json| {
                    if kind == StoredKind::Root {
                        at.roots.insert(name, IndexRoot::read(&json)?);
                    } else {
                        pages.push((name, IndexPage::read(&json)?));
                    }
                    Ok(())
                });
            match taken {
                Ok(()) => {}
                Err(Error::LaterVersion(_)) => unread.closed = true,
                Err(_) => unread.gone.push(name),
            }
        }
        self.keep_pages(place, pages).await?;
        Ok(unread)
    }

    /// Whether these are the bytes of the file `name`, sealed at a data epoch whose key the app
    /// doesn't hold.
    fn lacks_key(&self, place: &Place, name: &[u8; 32], bytes: &[u8]) -> bool {
        let keys = &self.state.scope_keys;
        stored_name(bytes) == *name
            && stored_epoch(bytes).is_ok_and(|epoch| keys.get(epoch, place.read_scope()).is_none())
    }

    /// Let each copy go that one of these files accounts for: its value there goes back on
    /// nothing the app has seen of the record.
    async fn let_copies_go(
        &mut self,
        place: &Place,
        files: Vec<([u8; 32], Option<Vec<u8>>)>,
        at: &mut At,
    ) -> Result<(), AppError> {
        let mut opened = Vec::with_capacity(files.len());
        for (name, bytes) in files {
            at.compared.insert(name);
            opened.extend(bytes.and_then(|bytes| self.open_history_file(place, &name, &bytes)));
        }
        for copy in self.kept_copies(place).await? {
            for file in &opened {
                if let Some(filed) = file.record(&copy.key)
                    && filed.collection == copy.collection
                    && self.accounts_for(&copy, filed.value()).await?
                {
                    self.let_copy_go(&copy).await?;
                    break;
                }
            }
        }
        Ok(())
    }

    /// Whether `value`, of a history file, goes back on nothing the app has seen of `copy`, by
    /// the rules the protocol has for a write of another app that builds on nothing held
    /// (Dispatch spec 8.2).
    async fn accounts_for(&self, copy: &SharedRecord, value: &[u8]) -> Result<bool, AppError> {
        if copy.divergent || copy.content.value().is_none() {
            return Ok(false);
        }
        if copy.content.value() == Some(value) {
            return Ok(true);
        }
        let collection = &copy.collection;
        // The copy itself is what the app has seen where the protocol's mark wasn't kept.
        let seen = match self.record_seen(&copy.key).await? {
            Some(seen) => Some(seen),
            None => self
                .protocols
                .record_seen(collection, None, copy.content.value()),
        };
        let Some(seen) = seen else {
            return Ok(false);
        };
        let member = Collection::new(collection, copy.policy.clone());
        let marked = refuse_unmarkable(
            &self.protocols,
            &self.state,
            copy.key,
            &member,
            value,
            Some(&seen),
        );
        if marked.is_err() {
            return Ok(false);
        }
        let base = WriteBase {
            repair: None,
            expected_version: RecordVersion::NONE,
            held: false,
            conditions: Vec::new(),
            written_at_ms: None,
        };
        let regression =
            self.protocols
                .record_regression(collection, Some(&seen), Some(value), base);
        Ok(regression.is_none())
    }
}

/// End the run where the Homeserver may not answer at all, or leave the history where it
/// answers and gives nothing, as to an app without access to the folder.
fn stop(run: &mut HistoryRun, error: &TransportError) {
    match error {
        TransportError::Refused(_) | TransportError::TooLarge(_) => run.leave(),
        _ => run.ended = true,
    }
}
