//! The background work of a history: reading its index, joining indexes after a provider loss,
//! and letting copies go that a history file accounts for (Dispatch spec 10.4).
//!
//! Each step is a [`HistoryTask`]: the app says what to do at the Homeserver, the host's handles
//! do it without the app, and the app takes the answer. The state is on the device and at the
//! Dispatch, so a run that ends anywhere loses nothing, and the next one goes on.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Weak};

use pubky_dispatch_core::enc::unb64_array;
use pubky_dispatch_core::history::{IndexPage, IndexRoot, StoredKind};
use pubky_dispatch_core::ident::Policy;
use pubky_dispatch_core::scopes::split;
use pubky_dispatch_core::shared::ApplicationRef;

use super::super::records::{Collection, PolicyFamily};
use super::super::{App, AppError, SharedRecord};
use super::files::{FileRead, Opened, READS_AT_ONCE, current, read_all};
use super::index::{Standing, standing};
use super::join::{NewIndex, list, write};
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
    /// The records whose current index is all it reads ([`HistoryRun::index_of`]).
    index_of: Option<Vec<Wanted>>,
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
pub(super) struct At {
    /// The root whose index the last task is for, `None` where it is for every root.
    asked: Option<[u8; 32]>,
    /// The roots opened, by name.
    pub(super) roots: BTreeMap<[u8; 32], IndexRoot>,
    /// The names of the roots the Homeserver has, once listed.
    pub(super) listed: Option<BTreeSet<[u8; 32]>>,
    /// Whether it listed them again.
    listed_again: bool,
    /// The write of the history record the app doesn't take, once read, with the root it names.
    pub(super) refused: Option<(ApplicationRef, Option<[u8; 32]>)>,
    /// The history files whose records were compared with the copies.
    pub(super) compared: BTreeSet<[u8; 32]>,
}

impl At {
    /// Whether to list the roots again, since a root or page of the listing is gone: an app that
    /// replaced a root after it has removed that root and its last page. Once in each history and
    /// run, so that a Homeserver that names other files each time can't keep a run going.
    fn list_again(&mut self) -> bool {
        self.listed.take().is_some() && !std::mem::replace(&mut self.listed_again, true)
    }
}

impl HistoryRun {
    /// A run that keeps the index on the device current, joins what a provider loss took apart
    /// and lets copies go. It moves no record.
    pub fn reading() -> Self {
        Self::default()
    }

    /// A run for records somebody waits for: it reads the current index of their histories where
    /// the device hasn't all of it, and does nothing else. Any other reason why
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

/// One thing to do at the identity's Homeserver ([`HistoryTask::run`]).
pub struct HistoryTask {
    identity: [u8; 32],
    place: Place,
    work: Work,
}

pub(super) enum Work {
    /// List the roots.
    List,
    /// Read these files of one kind.
    Read(StoredKind, Vec<[u8; 32]>),
    /// Write these files, in this order, and read them back.
    Write(Box<NewIndex>),
}

/// The history record as the app holds it, and the Dispatch's write of it that the next one goes
/// over; `None` where it holds none.
pub(super) type HistoryBase = Option<(SharedRecord, ApplicationRef)>;

/// What came of a [`HistoryTask`], for [`App::finish_history_task`].
pub struct HistoryAnswer {
    place: Place,
    outcome: Outcome,
}

pub(super) enum Outcome {
    /// The names in the folder of roots of the identity's current Homeserver.
    Listed(Vec<String>),
    /// What each file read gave.
    Read(StoredKind, Vec<([u8; 32], FileRead)>),
    /// The identity's current Homeserver gives back what was written.
    Written(Box<NewIndex>),
    /// A read or a listing failed at the Homeserver, or it isn't the identity's any more.
    Failed(TransportError),
    /// A write failed there.
    NotWritten(TransportError),
}

impl HistoryTask {
    /// Do it at `homeserver`. It needs no app, so the app's other calls go on meanwhile.
    pub async fn run(self, homeserver: &dyn HistoryHomeserver) -> HistoryAnswer {
        let Self {
            identity,
            place,
            work,
        } = self;
        let failed = match work {
            Work::Write(_) => Outcome::NotWritten,
            Work::List | Work::Read(..) => Outcome::Failed,
        };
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
            outcome: outcome.unwrap_or_else(failed),
        }
    }
}

/// The roots and pages of a read that the app can't go by.
#[derive(Default)]
struct Unread {
    /// Whether one isn't there, or is another file than its name says.
    gone: bool,
    /// Whether one is there that this app can't read: of a later version, or sealed under a key it
    /// lacks.
    closed: bool,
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
                run.places = Some(match &run.index_of {
                    Some(records) => self.places_of(records)?,
                    None => self.history_places().await?,
                });
            }
            while let Some(place) = run
                .places
                .as_ref()
                .and_then(|places| places.front())
                .cloned()
            {
                let index_only = run.index_of.is_some();
                match self.history_step(&place, &mut run.at, index_only).await {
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
        if run.index_of.is_none() {
            self.history_run = Weak::new();
        }
    }

    /// Whether `run` may go on: it is this app's one run now, since it began or no other that did
    /// is under way, or it only reads an index. Reading one twice does no harm: what the app
    /// keeps of it is the same.
    fn begins(&mut self, run: &HistoryRun) -> bool {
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

    /// The histories of `records`.
    fn places_of(&self, records: &[Wanted]) -> Result<VecDeque<Place>, AppError> {
        let mut places = BTreeMap::new();
        for record in records {
            if let Some(place) = self.place_of(&record.collection, &record.policy)? {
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

    /// The next step for `place`, only towards its current index where `index_only`.
    async fn history_step(
        &mut self,
        place: &Place,
        at: &mut At,
        index_only: bool,
    ) -> Result<Step, AppError> {
        let (standing, _) = standing(&self.history_view(), place)?;
        if matches!(standing, Standing::None | Standing::Whole(_)) {
            self.note_given(place);
        }
        at.asked = standing.wants();
        match standing {
            Standing::None | Standing::Unreadable => Ok(Step::Done),
            Standing::Behind(root) => self.read_index(place, root, at).await,
            _ if index_only => Ok(Step::Done),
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
    pub(super) fn unread(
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

    /// Read the history record from the Dispatch: whether there is another one to go on from.
    async fn read_again(&mut self, place: &Place) -> Result<Step, AppError> {
        let before = self.history_base(place).await?;
        self.read_record(&place.target).await?;
        self.changed_since(place, &before).await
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
                    self.stop(run, &place, kind != StoredKind::File, &error);
                } else if unread.closed || unread.gone {
                    // Another app's index may have taken the place of the one just read.
                    match self.read_again(&place).await? {
                        Step::Done if !unread.closed && run.at.list_again() => {}
                        Step::Done => {
                            if !unread.closed {
                                self.note_withheld(&place, run.at.asked);
                            }
                            run.leave();
                        }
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
            Outcome::Failed(error) => self.stop(run, &place, true, &error),
            Outcome::NotWritten(error) => self.stop(run, &place, false, &error),
        }
        Ok(())
    }

    /// Keep the roots and pages read, and say whether there are any the app can't go by.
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
            let bytes = bytes.as_deref();
            let taken = if kind == StoredKind::Root {
                let root = self.open_stored(place, kind, &name, bytes, IndexRoot::read);
                root.map(|root| _ = at.roots.insert(name, root))
            } else {
                let page = self.open_stored(place, kind, &name, bytes, IndexPage::read);
                page.map(|page| pages.push((name, page)))
            };
            match taken {
                Opened::File(()) => {}
                Opened::Closed => unread.closed = true,
                Opened::Gone => unread.gone = true,
            }
        }
        self.keep_pages(place, pages).await?;
        Ok(unread)
    }

    /// End the run where the Homeserver may not answer at all, or leave the history where it
    /// answers and gives nothing, as to an app without access to the folder. `index`: whether it
    /// was asked for a root or a page.
    fn stop(&mut self, run: &mut HistoryRun, place: &Place, index: bool, error: &TransportError) {
        match error {
            TransportError::Refused(_) | TransportError::TooLarge(_) => {
                if index {
                    self.note_withheld(place, run.at.asked);
                }
                run.leave();
            }
            _ => run.ended = true,
        }
    }
}
