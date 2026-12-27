//! The background work of a history: reading its index, joining indexes after a provider loss,
//! moving finished records, and letting copies go that a history file accounts for (Dispatch
//! spec 10.4).
//!
//! Each step is a [`HistoryTask`]: the app says what to do at the Homeserver, the host's handles
//! do it without the app, and the app takes the answer. The state is on the device and at the
//! Dispatch, so a run that ends anywhere loses nothing, and the next one goes on.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Weak};

use pubky_dispatch_core::enc::unb64_array;
use pubky_dispatch_core::history::{IndexPage, IndexRoot, MAX_STORED_LEN, Stored, StoredKind};
use pubky_dispatch_core::ident::Policy;
use pubky_dispatch_core::ops::RecordVersion;
use pubky_dispatch_core::shared::ApplicationRef;

use super::super::records::{Collection, Fetched, PolicyFamily, WriteRead};
use super::super::send::is_local;
use super::super::{App, AppError, FeedPosition, SharedRecord};
use super::files::{Closed, FileRead, Opened, READS_AT_ONCE, Unusable, current, read_all};
use super::index::{Judge, Rests, Standing, Wants, standing};
use super::join::{NewIndex, list, remove, write};
use super::lost::Lost;
use super::moving::{Finished, Moving};
use super::{HistoryHomeserver, Place, Wanted};
use crate::error::TransportError;

/// One run of the background work, for one time the host is idle ([`App::next_history_task`]).
///
/// One run at a time: from its first task until it has none left or is dropped, another run of
/// the same app finds nothing to do. Only a run of [`HistoryRun::index_of`] goes beside one.
#[derive(Default)]
pub struct HistoryRun {
    /// Held by the run while it exists ([`App::begins`]).
    alive: Arc<()>,
    /// The identity and app it began for.
    app: Option<([u8; 32], [u8; 16])>,
    /// The records whose current index is all it reads ([`HistoryRun::index_of`]).
    index_of: Option<Vec<Wanted>>,
    /// The records it moves ([`HistoryRun::moving`]).
    finished: Option<Vec<Finished>>,
    /// Whether a task is out whose answer isn't in.
    out: bool,
    /// Whether the run is over: the Homeserver or the Dispatch failed, or nothing is left.
    ended: bool,
    /// The provider's generation when the run began.
    generation: u64,
    /// The histories still to go through, found when the run began.
    places: Option<VecDeque<Place>>,
    /// What the run knows of the first of them.
    at: At,
    /// What the first history that failed failed with, which the run ends with.
    failed: Option<AppError>,
}

/// What a run knows of the history it is at.
#[derive(Default)]
pub(super) struct At {
    /// The Dispatch's write of the history record at the last step.
    pub(super) over: Option<ApplicationRef>,
    /// Whether a run that moves records only reads at the Homeserver, since that refused the app
    /// something in this folder before.
    pub(super) only_reads: Option<bool>,
    /// Whether a run that moves records read the history record again before it joined the first
    /// index.
    pub(super) asked_first: bool,
    /// What the last task is for.
    pub(super) asked: Option<Wants>,
    /// The roots opened, by name, each since the last listing: an app that replaced a root has
    /// removed it, with the pages that only it named.
    pub(super) roots: BTreeMap<[u8; 32], IndexRoot>,
    /// The names of the files the Homeserver has of a kind, once listed.
    pub(super) listed: BTreeMap<StoredKind, BTreeSet<[u8; 32]>>,
    /// Whether it listed them again.
    listed_again: bool,
    /// The roots and pages that were gone when they were read, and that the device lacks.
    pub(super) gone: BTreeSet<[u8; 32]>,
    /// Those that were so before the folder was listed again.
    missed: BTreeSet<[u8; 32]>,
    /// The pages the Homeserver gave in this run, or was given.
    pub(super) seen: BTreeSet<[u8; 32]>,
    /// What this run found of an index the Homeserver lost a part of.
    pub(super) lost: Lost,
    /// The write of the history record the app doesn't take, once read, with the root it names.
    pub(super) refused: Option<(ApplicationRef, Option<[u8; 32]>)>,
    pub(super) moving: Moving,
}

impl At {
    /// Forget what the run found in the folder: it is listed again, each root is read again, and
    /// what was lost is looked for again. Another write of the history record comes with another
    /// index, whose app removes the root it replaced. This run's own writes change the folder too.
    pub(super) fn list_anew(&mut self) {
        self.listed.clear();
        self.roots.clear();
        self.gone.clear();
        self.missed.clear();
        self.lost = Lost::default();
    }

    /// How the run goes on without the roots and pages of `gone`, once all others are read. An
    /// app that replaced a root after the folder was listed has removed that root and its last
    /// page, so the folder is listed again, once in each history and run: a Homeserver that names
    /// other files each time can't keep a run going. What is gone again is lost, and a run that
    /// moves records goes on without it: then this is `None`.
    pub(super) fn without(&mut self, gone: &BTreeSet<[u8; 32]>, moving: bool) -> Option<Step> {
        if gone.is_empty() {
            return None;
        }
        let listed = !self.listed.is_empty();
        if listed && !std::mem::replace(&mut self.listed_again, true) {
            let missed = std::mem::take(&mut self.gone);
            self.list_anew();
            self.missed = missed;
            return Some(Step::Again);
        }
        if !moving || (listed && !gone.is_subset(&self.missed)) {
            return Some(Step::Done);
        }
        self.lost.parts.extend(gone);
        None
    }

    /// Those of `roots`, and of the pages of the ones opened, that are gone.
    pub(super) fn gone_of(&self, roots: &BTreeSet<[u8; 32]>) -> BTreeSet<[u8; 32]> {
        let opened = roots.iter().filter_map(|root| self.roots.get(root));
        let pages = opened.flat_map(IndexRoot::pages);
        let gone = roots
            .iter()
            .chain(pages)
            .filter(|name| self.gone.contains(*name) && !self.lost.parts.contains(*name));
        gone.copied().collect()
    }

    /// Those of `pages` that the Homeserver didn't give in this run.
    pub(super) fn unseen<'a>(&self, pages: &'a [[u8; 32]]) -> impl Iterator<Item = &'a [u8; 32]> {
        pages.iter().filter(|page| !self.seen.contains(*page))
    }
}

impl HistoryRun {
    /// A run that keeps the index on the device current, joins what a provider loss took apart
    /// and lets copies go. It moves no record.
    ///
    /// What the Homeserver answered for and didn't give, or gave in a form this app can't read
    /// yet, it doesn't ask for again, nor what it would join to a history record that the account
    /// had no room for, so an idle app has nothing to do. It does after a restart,
    /// for another index or write of the history record, under a new certificate, once the key it
    /// lacked is there, or after a run of [`HistoryRun::index_of`] that found the indexes not
    /// joined.
    pub fn reading() -> Self {
        Self::default()
    }

    /// A run that does all of [`HistoryRun::reading`], and reads each listed history file the
    /// device has nothing of, one in each task, the latest first ([`App::filed_records`]). Then it
    /// moves those of `finished` to history files that have nothing open about them, once 30 days
    /// and 10 minutes have passed since each was over and since its last write, by the service's
    /// clock (Dispatch spec 10.4 "Moving records"). It moves whole files only, so records that don't
    /// fill one stay at the Dispatch. Records of a collection without a history, or that this app
    /// may not delete, stay too.
    ///
    /// A run that moved records then lists the history files at the Homeserver, and writes each one
    /// again that is missing there and that the device has all of: the same bytes under the same
    /// name, one file in each task.
    ///
    /// Where the Homeserver refuses the app access to the folder, it writes and removes nothing
    /// there until the app takes a renewed certificate or is loaded again. It then only deletes
    /// records that it reads in a listed file.
    ///
    /// Make the list when the run begins, from the records as the app holds them then.
    pub fn moving(finished: Vec<Finished>) -> Self {
        Self {
            finished: Some(finished),
            ..Self::default()
        }
    }

    /// A run for records somebody waits for: it reads the current index of their histories where
    /// the device hasn't all of it, whatever came of it before. Where the app found a record gone
    /// by a read ahead of the feed, it first reads the history record from the Dispatch, which may
    /// be from before the move otherwise. It does nothing else: any other reason why
    /// [`App::moved`] can't tell ends it at once. It may run beside another run.
    pub fn index_of(records: &[Wanted]) -> Self {
        Self {
            index_of: Some(records.to_vec()),
            ..Self::default()
        }
    }

    /// Leave the history the run is at, for the next one.
    fn leave(&mut self) {
        self.at = At::default();
        if let Some(places) = &mut self.places {
            places.pop_front();
        }
    }
}

/// The histories somebody waits for whose indexes have to be joined first, by their record's key:
/// after a provider loss, nothing the app holds may name one of a sub-scope. Each with whether
/// background work is still to ask the Homeserver for it, whatever that answered before. In memory
/// only.
#[derive(Clone, Debug, Default)]
pub(in crate::app) struct WantedHistories(BTreeMap<[u8; 32], (Place, bool)>);

impl WantedHistories {
    fn want(&mut self, place: &Place) {
        self.0.insert(place.key, (place.clone(), true));
    }

    fn is_asked(&self, place: &Place) -> bool {
        self.0.get(&place.key).is_some_and(|(_, ask)| *ask)
    }

    /// The Homeserver answered.
    pub(super) fn answered(&mut self, place: &Place) {
        if let Some((_, ask)) = self.0.get_mut(&place.key) {
            *ask = false;
        }
    }

    pub(super) fn remove(&mut self, place: &Place) {
        self.0.remove(&place.key);
    }
}

/// The read scopes of the records the app holds, by collection, for each collection whose records
/// were gone through. A write adds its own ([`App::commit`]), so no run goes through them again. One
/// that no record has any more may stay: its history has nothing to do. In memory only.
#[derive(Clone, Debug, Default)]
pub(in crate::app) struct SubScopes(BTreeMap<String, BTreeSet<String>>);

impl SubScopes {
    /// Take the collection and read scope of each record of a commit.
    pub(in crate::app) fn note(&mut self, written: Vec<(String, String)>) {
        for (collection, scope) in written {
            if let Some(scopes) = self.0.get_mut(&collection) {
                scopes.insert(scope);
            }
        }
    }
}

/// One thing to do at the identity's Homeserver ([`HistoryTask::run`]).
pub struct HistoryTask {
    asked: AskedBy,
    identity: [u8; 32],
    place: Place,
    work: Work,
}

/// Who asked for a task.
struct AskedBy {
    /// [`HistoryRun::alive`] of the run, which this doesn't keep alive.
    run: Weak<()>,
    /// The app's certificate then: another one says nothing of the answer.
    certificate: [u8; 32],
}

pub(super) enum Work {
    /// List the files of a kind.
    List(StoredKind),
    /// Delete the files at these paths, in this order.
    Remove(Vec<String>),
    /// Read these files.
    Read(Reads, Vec<[u8; 32]>),
    /// Write these files, in this order, and read them back.
    Write(Box<NewIndex>),
    /// The same with a history file that the Homeserver lost.
    WriteAgain(Stored),
    /// Nothing: after a batch at the Dispatch the app's other calls get their turn.
    Pause,
}

/// What a read is of and for: its answer goes to what asked for it.
#[derive(Clone, Copy)]
pub(super) enum Reads {
    Roots,
    Pages,
    Files(FilesFor),
}

/// What history files are read for.
#[derive(Clone, Copy)]
pub(super) enum FilesFor {
    /// The records the app holds something of that the index lists in them.
    Listed,
    /// The file the app noted before it wrote it, which no index lists.
    Noted,
    /// Files that no page lists, after a part of the index was lost.
    Unlisted,
}

/// The files to examine, in request order. A missing file has no bytes.
type FileContents = Vec<([u8; 32], Option<Vec<u8>>)>;

impl Reads {
    fn kind(self) -> StoredKind {
        match self {
            Self::Roots => StoredKind::Root,
            Self::Pages => StoredKind::Page,
            Self::Files(_) => StoredKind::File,
        }
    }

    /// Keep the usable answers even when another read fails (Dispatch spec 10.4).
    /// A reader can count a refused history file as missing. An app moving
    /// records must keep the distinction, as must any app reading an index.
    fn classify(
        self,
        files: Vec<([u8; 32], FileRead)>,
        reading: bool,
    ) -> (FileContents, Option<TransportError>) {
        let reading_files = reading && matches!(self, Self::Files(_));
        let mut opened = Vec::with_capacity(files.len());
        let mut failed = None;
        for (name, bytes) in files {
            match bytes {
                Ok(bytes) => opened.push((name, bytes)),
                // No app writes one this large: it isn't the file of its name.
                Err(TransportError::TooLarge(most)) if most >= MAX_STORED_LEN as u64 => {
                    opened.push((name, None));
                }
                Err(error) if reading_files && is_refusal(&error) => opened.push((name, None)),
                // The first failure that may pass takes precedence over any refusal.
                Err(error) if failed.as_ref().is_none_or(is_refusal) => failed = Some(error),
                Err(_) => {}
            }
        }
        (opened, failed)
    }
}

/// The history record as the app holds it, and the Dispatch's write of it that the next one goes
/// over; `None` where it holds none.
pub(super) type HistoryBase = Option<(SharedRecord, ApplicationRef)>;

/// What came of a [`HistoryTask`], for [`App::finish_history_task`].
pub struct HistoryAnswer {
    asked: AskedBy,
    place: Place,
    outcome: Outcome,
}

pub(super) enum Outcome {
    /// The names in the folder of a kind at the identity's current Homeserver.
    Listed(StoredKind, Vec<String>),
    /// What each file read gave.
    Read(Reads, Vec<([u8; 32], FileRead)>),
    /// The identity's current Homeserver gives back what was written.
    Written(Box<NewIndex>),
    /// The Homeserver takes no history file as large as the one to write.
    TooLarge,
    /// The history file of this name is there again, or, with `false`, it is too large for that.
    WrittenAgain([u8; 32], bool),
    /// The files at these paths are gone.
    Removed(Vec<String>),
    /// There was nothing to do.
    Paused,
    /// It failed at the Homeserver, or that isn't the identity's any more.
    Failed(TransportError),
}

impl HistoryTask {
    /// Do it at `homeserver`. It needs no app, so the app's other calls go on meanwhile.
    pub async fn run(self, homeserver: &dyn HistoryHomeserver) -> HistoryAnswer {
        let Self {
            asked,
            identity,
            place,
            work,
        } = self;
        let outcome = match work {
            Work::List(kind) => list(homeserver, identity, &place, kind).await,
            Work::Remove(paths) => remove(homeserver, identity, paths).await,
            Work::Read(reads, names) => {
                let paths = names
                    .iter()
                    .map(|name| reads.kind().path(&place.folder, name))
                    .collect();
                let files = read_all(homeserver, identity, paths).await;
                let read = Outcome::Read(reads, names.into_iter().zip(files).collect());
                // Asked last: what was read is at the Homeserver the user has now, or says nothing.
                current(homeserver, identity).await.map(|()| read)
            }
            Work::Write(new) => {
                let is_taken = write(homeserver, identity, &place, &new.files()).await;
                is_taken.map(|taken| match taken {
                    true => Outcome::Written(new),
                    false => Outcome::TooLarge,
                })
            }
            Work::WriteAgain(file) => {
                let files = [(StoredKind::File, &file)];
                let is_taken = write(homeserver, identity, &place, &files).await;
                is_taken.map(|taken| Outcome::WrittenAgain(file.name, taken))
            }
            Work::Pause => Ok(Outcome::Paused),
        };
        HistoryAnswer {
            asked,
            place,
            outcome: outcome.unwrap_or_else(Outcome::Failed),
        }
    }
}

/// The roots and pages of a read that the app can't go by.
#[derive(Default)]
struct Unread {
    /// The names of those that aren't there, or are other files than their name says.
    gone: Vec<[u8; 32]>,
    /// Why the app can't read one that is there.
    closed: Option<Closed>,
}

/// What a read of the history record says of the write that is at the Dispatch now
/// ([`App::read_history_record`]).
enum Current {
    /// The app holds it, or there is no record.
    Held,
    /// The app doesn't take it.
    NotTaken,
    /// Nothing: the answer is older than the newest one the app had, for one.
    Unsaid,
}

/// What a step of a run came to.
pub(super) enum Step {
    /// Do this at the Homeserver.
    Task(Work),
    /// Something changed on the device: look again.
    Again,
    /// Nothing is left to do for this history in this run.
    Done,
}

impl Step {
    /// This step after a batch at the Dispatch, with [`Work::Pause`] before the run goes on.
    pub(super) fn after_a_batch(self) -> Self {
        match self {
            Self::Again => Self::Task(Work::Pause),
            step => step,
        }
    }
}

impl App {
    /// The next thing to do at the Homeserver in this run, `None` when nothing is left. The host
    /// runs it when idle, in a loop, and other calls of the app may go in between. After each batch
    /// that deletes moved records at the Dispatch comes a task with nothing to do, so that those
    /// calls don't wait for all batches of a file:
    ///
    /// ```ignore
    /// let mut run = HistoryRun::reading();
    /// while let Some(task) = app.next_history_task(&mut run).await? {
    ///     let answer = task.run(&homeserver).await;
    ///     app.finish_history_task(&mut run, answer).await?;
    /// }
    /// ```
    ///
    /// With no history record at the Dispatch, no index on the device and no provider lost, it is
    /// `None` at once. It also is while the app has still to follow its identity to another
    /// service.
    ///
    /// # Errors
    ///
    /// A store failure or a stopped app, at once. What goes wrong with one history, as a write
    /// that the Dispatch refuses or fails, leaves that history as it is and the run goes on with
    /// the next: the first such error comes instead of the `None` at the end. Nothing is lost by
    /// one: a later run goes on.
    pub async fn next_history_task(
        &mut self,
        run: &mut HistoryRun,
    ) -> Result<Option<HistoryTask>, AppError> {
        Box::pin(async move {
            if run.out {
                return Ok(None);
            }
            let next = if run.ended {
                Ok(None)
            } else {
                self.next_task(run).await
            };
            if matches!(next, Ok(Some(_))) {
                run.out = true;
            } else {
                self.end(run);
            }
            match next {
                Ok(None) => run.failed.take().map_or(Ok(None), Err),
                next => next,
            }
        })
        .await
    }

    async fn next_task(&mut self, run: &mut HistoryRun) -> Result<Option<HistoryTask>, AppError> {
        self.ready_local().await?;
        self.refuse_when_stopped()?;
        run.app.get_or_insert(self.identity_and_app());
        if self.not_current_here().is_some() || !self.begins(run) || self.outlived_provider(run) {
            return Ok(None);
        }
        if run.places.is_none() {
            run.generation = self.state.meta.generation;
            let failed = &mut run.failed;
            run.places = Some(match &run.index_of {
                Some(records) => self.places_of(records, failed).await?,
                None => {
                    let finished = run.finished.as_deref().unwrap_or_default();
                    self.history_places(finished, failed).await?
                }
            });
        }
        while let Some(place) = run.places.as_ref().and_then(VecDeque::front).cloned() {
            match self.history_step(&place, run).await {
                Ok(Step::Task(work)) => {
                    return Ok(Some(HistoryTask {
                        asked: AskedBy {
                            run: Arc::downgrade(&run.alive),
                            certificate: self.state.cert.hash(),
                        },
                        identity: self.state.meta.identity,
                        place,
                        work,
                    }));
                }
                Ok(Step::Again) => {}
                Ok(Step::Done) => run.leave(),
                Err(error) => {
                    self.set_aside(&mut run.failed, error)?;
                    run.leave();
                }
            }
        }
        Ok(None)
    }

    /// Keep `error`, of one history, for the end of the run, which goes on with the others.
    ///
    /// # Errors
    ///
    /// `error`, where it isn't of one history alone: the store failed, or the app has stopped.
    fn set_aside(&self, failed: &mut Option<AppError>, error: AppError) -> Result<(), AppError> {
        if self.needs_reload() || is_local(&error) || self.refuse_when_stopped().is_err() {
            return Err(error);
        }
        failed.get_or_insert(error);
        Ok(())
    }

    /// Take what came of a task, with at most one write at the Dispatch. An answer to another run,
    /// or for another app, changes nothing.
    ///
    /// # Errors
    ///
    /// A store failure or a stopped app. What goes wrong with this one history comes at the end of
    /// the run ([`App::next_history_task`]). A Homeserver that fails is no error: the run ends, and
    /// the next one goes on.
    pub async fn finish_history_task(
        &mut self,
        run: &mut HistoryRun,
        answer: HistoryAnswer,
    ) -> Result<(), AppError> {
        Box::pin(async move {
            let is_asked = Weak::ptr_eq(&answer.asked.run, &Arc::downgrade(&run.alive));
            if !run.out || !is_asked || !self.is_under_way(run) {
                return Ok(());
            }
            run.out = false;
            if self.outlived_provider(run) {
                self.end(run);
                return Ok(());
            }
            let mut taken = self.take_history_answer(run, answer).await;
            if let Err(error) = taken {
                taken = self.set_aside(&mut run.failed, error);
                run.leave();
            }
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
        if self.is_the_one_run(run) {
            self.history_run = Weak::new();
        }
    }

    /// Whether the provider changed since `run` began. After a loss a root the run listed, joined
    /// or wrote doesn't stand for those the lost service alone knew of (Dispatch spec 10.4 "After
    /// a provider loss"), so the next run begins anew.
    fn outlived_provider(&self, run: &HistoryRun) -> bool {
        run.places.is_some() && run.generation != self.state.meta.generation
    }

    fn is_the_one_run(&self, run: &HistoryRun) -> bool {
        Weak::ptr_eq(&self.history_run, &Arc::downgrade(&run.alive))
    }

    fn identity_and_app(&self) -> ([u8; 32], [u8; 16]) {
        (self.state.meta.identity, self.app_id())
    }

    fn is_of_this_app(&self, run: &HistoryRun) -> bool {
        run.app == Some(self.identity_and_app())
    }

    /// Whether `run` began here ([`App::begins`]) and hasn't ended.
    fn is_under_way(&self, run: &HistoryRun) -> bool {
        let began = run.index_of.is_some() || self.is_the_one_run(run);
        !run.ended && began && self.is_of_this_app(run)
    }

    /// Whether `run` may go on: it is this app's one run now, since it began or no other that did
    /// is under way, or it only reads an index. Reading one twice does no harm: what the app
    /// keeps of it is the same.
    fn begins(&mut self, run: &HistoryRun) -> bool {
        if !self.is_of_this_app(run) {
            return false;
        }
        if run.index_of.is_some() {
            return true;
        }
        match self.history_run.upgrade() {
            Some(current) => Arc::ptr_eq(&current, &run.alive),
            None => {
                self.history_run = Arc::downgrade(&run.alive);
                true
            }
        }
    }

    /// The scopes that the certificates of the own apps name.
    pub(super) async fn own_scopes(&self) -> Result<BTreeSet<String>, AppError> {
        let certs = self.own_certs().await?;
        let certs = certs.iter().chain([&self.state.cert]);
        let scopes = certs.flat_map(|cert| cert.scopes().iter().cloned());
        Ok(scopes.collect())
    }

    /// The histories this app reads: those of its collections, with each sub-scope of a family
    /// that a certificate of an own app, a history record it holds or one of the `finished` records
    /// names, or that somebody waits for. After a provider loss a history of a sub-scope may have
    /// no record any more, so there the records that belong to it count too. One that the protocol
    /// can't have is `failed` and left out.
    async fn history_places(
        &mut self,
        finished: &[Finished],
        failed: &mut Option<AppError>,
    ) -> Result<VecDeque<Place>, AppError> {
        let mut scopes = self.own_scopes().await?;
        // Records of a sub-scope may move before its history has a record.
        for record in finished {
            let held = self.shared_record(&record.key).await?;
            scopes.extend(held.map(|held| held.policy.read_scope));
        }
        let histories = self.protocols.history_collections();
        let lost = self.state.own_doc.body().recovery_from.is_some();
        let collections = self.protocols.collections();
        for collection in &collections {
            if collection.family == PolicyFamily::SubScopes
                && (lost || histories.contains(&collection.name))
            {
                let held = match self.sub_scopes.0.get(&collection.name) {
                    Some(held) => held.clone(),
                    None => self.read_scopes_of(&collection.name).await?,
                };
                scopes.extend(held.iter().cloned());
                self.sub_scopes.0.insert(collection.name.clone(), held);
            }
        }
        let mut members = Vec::new();
        for collection in collections {
            members.extend(scopes.iter().filter_map(|scope| collection.at_scope(scope)));
            for (record, _) in self.records_listed_for_care(&collection.name).await? {
                members.push(Collection::new(&collection.name, record.policy));
            }
            members.push(collection);
        }
        let mut places = BTreeMap::new();
        for member in members {
            match self.place_of(&member.name, &member.policy) {
                Ok(Some(place)) => _ = places.entry(place.key).or_insert(place),
                Ok(None) => {}
                Err(error) => self.set_aside(failed, error)?,
            }
        }
        for (key, (place, _)) in &self.wanted_histories.0 {
            places.entry(*key).or_insert_with(|| place.clone());
        }
        places.retain(|_, place| self.state.cert.holds_scope(place.read_scope()));
        Ok(places.into_values().collect())
    }

    /// The histories of `records`. Where a record was found gone later than the app knows its
    /// history record, and nothing else keeps it from telling, this reads that one again. A
    /// Dispatch that doesn't answer leaves it as it is. A history that one of the two fails for is
    /// `failed` and left out.
    async fn places_of(
        &mut self,
        records: &[Wanted],
        failed: &mut Option<AppError>,
    ) -> Result<VecDeque<Place>, AppError> {
        let mut places = BTreeMap::new();
        let mut behind = BTreeMap::new();
        {
            let view = self.history_view();
            let mut judge = Judge::new(&view);
            for record in records {
                let place = match self.place_of(&record.collection, &record.policy) {
                    Ok(Some(place)) => place,
                    Ok(None) => continue,
                    Err(error) => {
                        self.set_aside(failed, error)?;
                        continue;
                    }
                };
                if judge.needs_the_record(&place, &record.collection, &record.key)? {
                    behind.insert(place.key, place.target.clone());
                }
                places.entry(place.key).or_insert(place);
            }
        }
        for (key, history) in &behind {
            if let Err(error) = self.read_record_fresh(history).await {
                self.set_aside(failed, error)?;
                places.remove(key);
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

    /// Whether the record at `key` under `policy` is the history record of the records that one of
    /// the registered collections has at its read scope.
    pub(in crate::app) fn is_history_record(&self, key: &[u8; 32], policy: &Policy) -> bool {
        let collections = self.protocols.collections().into_iter();
        let mut members = collections.filter_map(|c| c.at_scope(&policy.read_scope));
        members.any(|member| {
            let history = self.place_of(&member.name, &member.policy);
            matches!(history, Ok(Some(history)) if history.key == *key)
        })
    }

    /// The next step for `place`, only towards its current index in a run of
    /// [`HistoryRun::index_of`].
    async fn history_step(
        &mut self,
        place: &Place,
        run: &mut HistoryRun,
    ) -> Result<Step, AppError> {
        let index_only = run.index_of.is_some();
        let refused = || self.is_refused_folder(place);
        let only_reads = *run.at.only_reads.get_or_insert_with(refused);
        let (at, finished) = (&mut run.at, run.finished.as_deref());
        // Another app may have written the history record since the last step.
        let held = self.held_record(&place.key).await?;
        let over = held.map(|held| held.base_application());
        if std::mem::replace(&mut at.over, over) != over {
            at.list_anew();
        }
        if at.moving.to_name() {
            return self.name_written(place, at).await;
        }
        // One that can't write at the Dispatch now lists no lost part again either.
        let moving = finished.is_some() && !only_reads && self.may_write_now().await?;
        let (standing, known) = standing(&self.history_view(), place)?;
        match standing {
            Standing::Whole(_) => self.note_given(place),
            Standing::None => self.wanted_histories.remove(place),
            _ => {}
        }
        at.asked = standing.wants();
        if !index_only
            && !self.wanted_histories.is_asked(place)
            && let Some(rests) = self.withheld(place, at.asked.as_ref())
        {
            let goes_on = match rests {
                Rests::All => false,
                Rests::Reading => moving,
                Rests::UntilAFile => {
                    let finished = finished.filter(|_| moving).unwrap_or_default();
                    self.find_due(place, &mut at.moving, finished).await?;
                    self.full_file(at).await?.is_some()
                }
            };
            if !goes_on {
                return Ok(Step::Done);
            }
        }
        let index = match standing {
            Standing::Left | Standing::Unreadable => return Ok(Step::Done),
            // The run for a record somebody waits for has read it as it began.
            Standing::Unknown(_) if index_only => return Ok(Step::Done),
            Standing::Unknown(_) => return self.read_unknown(place).await,
            // Nothing is left of the index, so that the next file begins another one.
            Standing::Behind(_) | Standing::Unjoined { .. } if at.lost.everything.is_some() => None,
            Standing::Behind(root) if at.lost.parts.is_empty() => {
                return self.read_index(place, root, at, moving).await;
            }
            _ if index_only => {
                if at.asked.is_some() {
                    self.wanted_histories.want(place);
                }
                return Ok(Step::Done);
            }
            Standing::Behind(_) | Standing::Unjoined { .. } => {
                return self.join_indexes(place, at, moving).await;
            }
            Standing::None => None,
            Standing::Whole(index) => Some(index),
        };
        if let Some(finished) = finished {
            self.find_due(place, &mut at.moving, finished).await?;
        }
        if let Some(index) = &index {
            let step = self.compare_copies(place, index, known).await?;
            if !matches!(step, Step::Done) {
                return Ok(step);
            }
        }
        if finished.is_some() {
            // First, so that what moved is there to show also where nothing more can move.
            if let Some(index) = &index
                && let Some(work) = self.next_file(place, index)?
            {
                return Ok(Step::Task(work));
            }
            return self.move_records(place, index.as_deref(), at).await;
        }
        Ok(Step::Done)
    }

    /// Read `root` and the pages the device lacks, then note that it has them all.
    async fn read_index(
        &mut self,
        place: &Place,
        root: [u8; 32],
        at: &mut At,
        moving: bool,
    ) -> Result<Step, AppError> {
        let kept = self.kept_page_names(place)?;
        let have = |page: &[u8; 32]| kept.contains(page);
        let roots = BTreeSet::from([root]);
        if let Some(work) = unread(&roots, at, have) {
            return Ok(Step::Task(work));
        }
        if let Some(step) = at.without(&at.gone_of(&roots), moving) {
            if matches!(step, Step::Done) && !moving {
                let answer = self.unusable(None);
                self.note_withheld(place, at.asked.as_ref(), answer, Rests::Reading);
            }
            return Ok(step);
        }
        let Some(opened) = at.roots.get(&root).filter(|_| at.lost.parts.is_empty()) else {
            return Ok(Step::Again);
        };
        self.keep_root(place, root, opened).await?;
        Ok(Step::Again)
    }

    /// The history record of `place` as the app holds it.
    pub(super) async fn history_base(&self, place: &Place) -> Result<HistoryBase, AppError> {
        let current = self.held_record(&place.key).await?;
        let current = current.map(|held| held.base_application());
        Ok(self.shared_record(&place.key).await?.zip(current))
    }

    /// Go on from the history record as the app holds it, where that is another than `before`.
    pub(super) async fn changed_since(
        &self,
        place: &Place,
        before: &HistoryBase,
    ) -> Result<Step, AppError> {
        let changed = self.history_base(place).await? != *before;
        Ok(if changed { Step::Again } else { Step::Done })
    }

    /// Read the history record from the Dispatch, and what the app holds of the write that is there
    /// now. An answer that says nothing of the record now is no reason to remove a part of an
    /// index, nor to take one for lost.
    ///
    /// # Errors
    ///
    /// A failed call, which one to a Dispatch that doesn't host the identity is too.
    async fn read_history_record(&mut self, place: &Place) -> Result<Current, AppError> {
        self.ready_local().await?;
        self.refuse_when_stopped()?;
        let seen = self.state.chain.as_ref().and_then(|chain| chain.newest);
        let target = &place.target;
        let natural_key = Some(target.natural_key.as_slice());
        let read = self.fetch_record_application(&place.key, &target.collection, natural_key);
        let (read, shown) = Box::pin(read).await?;
        let head = match read {
            Fetched::Absent(head) => Some(head),
            _ => shown.map(|(_, _, head)| head),
        };
        // An older answer may leave out a write that is there by now.
        let is_older = seen.is_some_and(|seen| {
            let seen = FeedPosition {
                generation: seen.generation,
                seq: seen.seq,
            };
            head.is_none_or(|head| !self.covers(head, seen))
        });
        Ok(match read {
            Fetched::NotHosted(error) => return Err(AppError::Dispatch(*error)),
            _ if is_older => Current::Unsaid,
            Fetched::Absent(_) | Fetched::Read(WriteRead::Taken | WriteRead::Equal) => {
                Current::Held
            }
            Fetched::Read(read) if read.says_of_now() => Current::NotTaken,
            Fetched::Read(_) => Current::Unsaid,
        })
    }

    /// Read the history record again after a part of the index that was `asked` for is missing:
    /// `None` where nothing else is there to go on from. The app may have taken another write
    /// since it asked.
    async fn read_record_again(
        &mut self,
        place: &Place,
        asked: Option<&Wants>,
    ) -> Result<Option<Step>, AppError> {
        let current = self.read_history_record(place).await?;
        let (standing, _) = standing(&self.history_view(), place)?;
        if standing.wants().as_ref() != asked {
            return Ok(Some(Step::Again));
        }
        Ok(matches!(current, Current::Unsaid).then_some(Step::Done))
    }

    /// Read the history record from the Dispatch before a step that another write of it changes:
    /// `None` where the app holds the current one, as before. There is nothing to go on from yet in
    /// one that the app can't take, or without an answer about it.
    pub(super) async fn another_write(&mut self, place: &Place) -> Result<Option<Step>, AppError> {
        let before = self.history_base(place).await?;
        let current = self.read_history_record(place).await?;
        if matches!(self.changed_since(place, &before).await?, Step::Again) {
            return Ok(Some(Step::Again));
        }
        Ok((!matches!(current, Current::Held)).then_some(Step::Done))
    }

    /// Read the history record of which the app didn't take a write ([`Standing::Unknown`]). It
    /// isn't asked for again in every run, unless what kept the app from taking it may pass: the
    /// directory of the identity's apps couldn't be read, or the Dispatch said nothing of it.
    async fn read_unknown(&mut self, place: &Place) -> Result<Step, AppError> {
        // The read may bring another certificate of this app.
        let answer = self.unusable(None);
        let current = self.read_history_record(place).await?;
        let (standing, _) = standing(&self.history_view(), place)?;
        if !matches!(standing, Standing::Unknown(_)) {
            return Ok(Step::Again);
        }
        if self.directory_failed_ms.is_none() && !matches!(current, Current::Unsaid) {
            self.note_withheld(place, standing.wants().as_ref(), answer, Rests::All);
        }
        Ok(Step::Done)
    }

    async fn take_history_answer(
        &mut self,
        run: &mut HistoryRun,
        answer: HistoryAnswer,
    ) -> Result<(), AppError> {
        self.ready_local().await?;
        self.refuse_when_stopped()?;
        // Nothing goes to a service the identity has left.
        if self.not_current_here().is_some() {
            run.ended = true;
            return Ok(());
        }
        let HistoryAnswer {
            asked,
            place,
            outcome,
        } = answer;
        let unusable = |closed| Unusable::new(asked.certificate, closed);
        match outcome {
            // A name that doesn't read may stand for a root, so the listing says nothing.
            Outcome::Listed(kind, names) => match names.iter().map(|n| unb64_array(n)).collect() {
                Ok(names) => _ = run.at.listed.insert(kind, names),
                Err(_) => {
                    let asked = run.at.asked.as_ref();
                    self.note_withheld(&place, asked, unusable(None), Rests::All);
                    run.leave();
                }
            },
            Outcome::Read(reads, files) => {
                let reading = run.finished.is_none() || run.at.only_reads == Some(true);
                let (opened, failed) = reads.classify(files, reading);
                let unread = if let Reads::Files(wanted) = reads {
                    let (certificate, moving) = (asked.certificate, &mut run.at.moving);
                    let mut files = BTreeMap::new();
                    for (name, bytes) in opened {
                        let file = self.take_file(&place, certificate, &name, bytes.as_deref());
                        files.insert(name, file.await?);
                    }
                    match wanted {
                        FilesFor::Listed => {
                            self.take_history_files(&place, certificate, &files, moving)
                                .await?;
                            self.let_copies_go(&place, certificate, &files).await?;
                        }
                        FilesFor::Noted => {
                            self.take_noted(&place, certificate, files, moving).await?;
                        }
                        FilesFor::Unlisted => run.at.lost.take_unlisted(files),
                    }
                    Unread::default()
                } else {
                    self.take_index_files(&place, reads.kind(), opened, &mut run.at)
                        .await?
                };
                if let Some(error) = failed {
                    self.stop(run, &place, &error, unusable(None));
                } else if unread.closed.is_some() || !unread.gone.is_empty() {
                    // Another app's index may have taken the place of the one just read.
                    let asked = run.at.asked.clone();
                    match self.read_record_again(&place, asked.as_ref()).await? {
                        None if unread.closed.is_some() => {
                            let answer = unusable(unread.closed);
                            self.note_withheld(&place, asked.as_ref(), answer, Rests::All);
                            run.leave();
                        }
                        None => self.miss(&place, unread.gone, &mut run.at)?,
                        Some(Step::Done) => run.leave(),
                        // The next step goes by that one.
                        Some(_) => {}
                    }
                }
            }
            Outcome::Written(new) => {
                let names = new.pages.iter().map(|(page, _)| page.name);
                run.at.seen.extend(names);
                run.at.list_anew();
                // The device keeps an index that a move wrote once the history record names it: the
                // app removes one that none comes to name. It keeps the file's records before that:
                // the app's own deletes replace the values it holds. Where the call is dropped
                // first, the history record doesn't name this index: the run writes another.
                if let Some((name, file, sealing)) = run.at.moving.content() {
                    self.keep_file(&place, &name, file, sealing).await?;
                }
                if let Err(new) = run.at.moving.written(new) {
                    let NewIndex {
                        base, pages, root, ..
                    } = *new;
                    let pages = pages.into_iter().map(|(stored, page)| (stored.name, page));
                    self.keep_pages(&place, pages.collect()).await?;
                    self.joined_roots.note(&place, &base, root.0.name);
                    let asked = run.at.asked.as_ref();
                    let step = self.name_index(&place, base, root.0.name, &root.1, asked);
                    let step = step.await?;
                    if matches!(step, Step::Done) {
                        run.leave();
                    }
                }
            }
            Outcome::TooLarge => {
                self.leave_too_large(&run.at.moving, unusable(None));
                run.leave();
            }
            Outcome::WrittenAgain(name, is_taken) => {
                if !is_taken {
                    let too_large = &mut self.state.compared_copies.too_large;
                    too_large.insert((name, RecordVersion::NONE), unusable(None));
                }
            }
            Outcome::Removed(paths) => self.note_removed(&place, &paths).await?,
            Outcome::Paused => {}
            Outcome::Failed(error) => self.stop(run, &place, &error, unusable(None)),
        }
        Ok(())
    }

    /// Keep the roots and pages read, and say whether there are any the app can't go by.
    async fn take_index_files(
        &mut self,
        place: &Place,
        kind: StoredKind,
        files: FileContents,
        at: &mut At,
    ) -> Result<Unread, AppError> {
        let mut unread = Unread::default();
        let mut pages = Vec::new();
        let mut lost_before = None;
        for (name, bytes) in files {
            let bytes = bytes.as_deref();
            let taken = if kind == StoredKind::Root {
                let root = self.open_stored(place, kind, &name, bytes, IndexRoot::read);
                root.map(|root| {
                    lost_before = lost_before.max(root.lost_before());
                    at.roots.insert(name, root);
                })
            } else {
                let page = self.open_stored(place, kind, &name, bytes, IndexPage::read);
                page.map(|page| pages.push((name, page)))
            };
            match taken {
                Opened::File(()) => {}
                Opened::Closed(why) => unread.closed = unread.closed.or(Some(why)),
                Opened::Gone => unread.gone.push(name),
            }
        }
        at.seen.extend(pages.iter().map(|(name, _)| *name));
        self.keep_lost_before(place, lost_before).await?;
        self.keep_pages(place, pages).await?;
        Ok(unread)
    }

    /// End the run where the Homeserver may not answer at all, or leave the history where it
    /// answers and doesn't give the index, as to an app without access to the folder, or where all
    /// that could moved: the other histories come first then. `refused` is what a refusal comes to.
    fn stop(
        &mut self,
        run: &mut HistoryRun,
        place: &Place,
        error: &TransportError,
        refused: Unusable,
    ) {
        if is_refusal(error) {
            self.note_withheld(place, run.at.asked.as_ref(), refused, Rests::All);
            self.note_refused_folder(place, refused);
            run.leave();
        } else if run.at.moving.is_over {
            run.leave();
        } else {
            run.ended = true;
        }
    }
}

/// Whether the Homeserver answered, and asking the same again gives nothing else.
pub(super) fn is_refusal(error: &TransportError) -> bool {
    matches!(
        error,
        TransportError::Refused(_) | TransportError::TooLarge(_)
    )
}

/// What is still to read of these roots and of their pages, those left out that the app has by
/// `have` or that are lost, [`READS_AT_ONCE`] files at most.
pub(super) fn unread(
    roots: &BTreeSet<[u8; 32]>,
    at: &At,
    have: impl Fn(&[u8; 32]) -> bool,
) -> Option<Work> {
    let missing = roots.iter().filter(|root| !at.roots.contains_key(*root));
    if let Some(work) = read_missing(Reads::Roots, missing, at) {
        return Some(work);
    }
    let pages: BTreeSet<_> = roots
        .iter()
        .filter_map(|root| at.roots.get(root))
        .flat_map(IndexRoot::pages)
        .filter(|page| !have(page))
        .collect();
    read_missing(Reads::Pages, pages, at)
}

/// Read the first [`READS_AT_ONCE`] of `names` that aren't gone or lost, `None` for none.
pub(super) fn read_missing<'a>(
    reads: Reads,
    names: impl IntoIterator<Item = &'a [u8; 32]>,
    at: &At,
) -> Option<Work> {
    let names = names.into_iter();
    let names: Vec<_> = names
        .filter(|name| !at.gone.contains(*name) && !at.lost.parts.contains(*name))
        .take(READS_AT_ONCE)
        .copied()
        .collect();
    (!names.is_empty()).then_some(Work::Read(reads, names))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_history_read_refusals_depend_on_the_work_and_the_file_kind() {
        let refused = TransportError::Refused("folder".into());
        let files = || vec![([1; 32], Err(refused.clone()))];
        let read = Reads::Files(FilesFor::Listed);
        assert_eq!(read.classify(files(), true), (vec![([1; 32], None)], None));
        for (reads, reading) in [(read, false), (Reads::Pages, true), (Reads::Roots, true)] {
            let (opened, failed) = reads.classify(files(), reading);
            assert!(opened.is_empty());
            assert_eq!(failed.as_ref(), Some(&refused));
        }
    }

    #[test]
    fn test_history_mixed_answers_keep_file_order_and_the_first_temporary_failure() {
        let limit = MAX_STORED_LEN as u64;
        let files = vec![
            ([1; 32], Err(TransportError::TooLarge(limit - 1))),
            ([2; 32], Ok(Some(vec![7]))),
            ([3; 32], Err(TransportError::Timeout)),
            ([4; 32], Err(TransportError::TooLarge(limit))),
            ([5; 32], Err(TransportError::Refused("folder".into()))),
            ([6; 32], Err(TransportError::GaveWay)),
            ([7; 32], Ok(None)),
        ];
        let (opened, failed) = Reads::Files(FilesFor::Noted).classify(files, false);
        assert_eq!(
            opened,
            [([2; 32], Some(vec![7])), ([4; 32], None), ([7; 32], None)]
        );
        assert_eq!(failed, Some(TransportError::Timeout));
    }
}
