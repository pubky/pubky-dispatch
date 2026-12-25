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
use super::super::send::is_local;
use super::super::{App, AppError, SharedRecord};
use super::files::{Closed, FileRead, Opened, READS_AT_ONCE, Unusable, current, read_all};
use super::index::{Judge, Standing, Wants, standing};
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
    /// The identity and app it began for.
    app: Option<([u8; 32], [u8; 16])>,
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
    /// What the first history that failed failed with, which the run ends with.
    failed: Option<AppError>,
}

/// What a run knows of the history it is at.
#[derive(Default)]
pub(super) struct At {
    /// What the last task is for.
    pub(super) asked: Option<Wants>,
    /// The roots opened, by name, each since the last listing: an app that replaced a root has
    /// removed it, with the pages that only it named.
    pub(super) roots: BTreeMap<[u8; 32], IndexRoot>,
    /// The names of the roots the Homeserver has, once listed.
    pub(super) listed: Option<BTreeSet<[u8; 32]>>,
    /// Whether it listed them again.
    listed_again: bool,
    /// The write of the history record the app doesn't take, once read, with the root it names.
    pub(super) refused: Option<(ApplicationRef, Option<[u8; 32]>)>,
}

impl At {
    /// Start the listing anew: the roots are listed again, and each is read again.
    pub(super) fn list_anew(&mut self) {
        self.listed = None;
        self.roots.clear();
    }

    /// Whether to list the roots again, since a root or page of the listing is gone: an app that
    /// replaced a root after it has removed that root and its last page. Once in each history and
    /// run, so that a Homeserver that names other files each time can't keep a run going.
    fn list_again(&mut self) -> bool {
        let was_listed = self.listed.is_some();
        self.list_anew();
        was_listed && !std::mem::replace(&mut self.listed_again, true)
    }
}

impl HistoryRun {
    /// A run that keeps the index on the device current, joins what a provider loss took apart
    /// and lets copies go. It moves no record.
    ///
    /// What the Homeserver answered for and didn't give, or gave in a form this app can't read
    /// yet, it doesn't ask for again, so an idle app has nothing to do. It does after a restart,
    /// for another index or write of the history record, under a new certificate, once the key it
    /// lacked is there, or after a run of [`HistoryRun::index_of`] that found the indexes not
    /// joined.
    pub fn reading() -> Self {
        Self::default()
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
    asked: AskedBy,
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
            asked,
            place,
            outcome: outcome.unwrap_or_else(Outcome::Failed),
        }
    }
}

/// The roots and pages of a read that the app can't go by.
#[derive(Default)]
struct Unread {
    /// Whether one isn't there, or is another file than its name says.
    gone: bool,
    /// Why the app can't read one that is there.
    closed: Option<Closed>,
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
        if self.not_current_here().is_some() || !self.begins(run) {
            return Ok(None);
        }
        if run.places.is_none() {
            let failed = &mut run.failed;
            run.places = Some(match &run.index_of {
                Some(records) => self.places_of(records, failed).await?,
                None => self.history_places(failed).await?,
            });
        }
        let index_only = run.index_of.is_some();
        while let Some(place) = run.places.as_ref().and_then(VecDeque::front).cloned() {
            match self.history_step(&place, &mut run.at, index_only).await {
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
        if self.reload || is_local(&error) || self.refuse_when_stopped().is_err() {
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

    /// The histories this app reads: those of its collections, with each sub-scope of a family
    /// that a certificate of an own app or a history record it holds names, or that somebody waits
    /// for. After a provider loss a history of a sub-scope may have no record any more, so there
    /// the records that belong to it count too. One that the protocol can't have is `failed` and
    /// left out.
    async fn history_places(
        &mut self,
        failed: &mut Option<AppError>,
    ) -> Result<VecDeque<Place>, AppError> {
        let mut scopes: BTreeSet<String> = self
            .own_certs()
            .await?
            .iter()
            .chain([&self.state.cert])
            .flat_map(|cert| cert.scopes().iter().cloned())
            .collect();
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
            for scope in &scopes {
                if let Some((name, Some(sub))) = split(scope)
                    && name == collection.policy.read_scope
                    && let Ok(member) = collection.sub_scope(sub)
                {
                    members.push(member);
                }
            }
            for record in self.records_needing_care(&collection.name).await? {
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

    /// The next step for `place`, only towards its current index where `index_only`.
    async fn history_step(
        &mut self,
        place: &Place,
        at: &mut At,
        index_only: bool,
    ) -> Result<Step, AppError> {
        let (standing, known) = standing(&self.history_view(), place)?;
        if matches!(standing, Standing::None | Standing::Whole(_)) {
            self.note_given(place);
        }
        at.asked = standing.wants();
        if let Some(wants) = &at.asked
            && !index_only
            && !self.wanted_histories.is_asked(place)
            && self.is_withheld(place, wants)
        {
            return Ok(Step::Done);
        }
        match standing {
            Standing::None | Standing::Left | Standing::Unreadable => Ok(Step::Done),
            // The run for a record somebody waits for has read it as it began.
            Standing::Unknown(_) if index_only => Ok(Step::Done),
            Standing::Unknown(_) => self.read_unknown(place).await,
            Standing::Behind(root) => self.read_index(place, root, at).await,
            Standing::Unjoined { .. } if index_only => {
                self.wanted_histories.want(place);
                Ok(Step::Done)
            }
            Standing::Whole(_) if index_only => Ok(Step::Done),
            Standing::Unjoined { .. } => self.join_indexes(place, at).await,
            Standing::Whole(index) => self.compare_copies(place, &index, known).await,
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
        let kept = self.kept_page_names(place)?;
        let pages: BTreeSet<_> = roots
            .iter()
            .filter_map(|root| at.roots.get(root))
            .flat_map(|root| root.pages())
            .filter(|page| !kept.contains(*page))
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

    /// Read the history record from the Dispatch: whether there is something else to go on from
    /// than what was `asked` for. The app may have taken another write since it asked.
    async fn read_record_again(
        &mut self,
        place: &Place,
        asked: Option<&Wants>,
    ) -> Result<Step, AppError> {
        self.read_record(&place.target).await?;
        let (standing, _) = standing(&self.history_view(), place)?;
        let same = standing.wants().as_ref() == asked;
        Ok(if same { Step::Done } else { Step::Again })
    }

    /// Read the history record of which the app didn't take a write ([`Standing::Unknown`]). It
    /// isn't asked for again in every run, unless what kept the app from taking it may pass: the
    /// directory of the identity's apps couldn't be read.
    async fn read_unknown(&mut self, place: &Place) -> Result<Step, AppError> {
        // The read may bring another certificate of this app.
        let answer = self.unusable(None);
        self.read_record(&place.target).await?;
        let (standing, _) = standing(&self.history_view(), place)?;
        if !matches!(standing, Standing::Unknown(_)) {
            return Ok(Step::Again);
        }
        if self.directory_failed_ms.is_none() {
            self.note_withheld(place, standing.wants().as_ref(), answer);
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
            Outcome::Listed(names) => match names.iter().map(|name| unb64_array(name)).collect() {
                Ok(names) => run.at.listed = Some(names),
                Err(_) => {
                    self.note_withheld(&place, run.at.asked.as_ref(), unusable(None));
                    run.leave();
                }
            },
            Outcome::Read(kind, files) => {
                let mut opened = Vec::with_capacity(files.len());
                let mut failed = None;
                for (name, bytes) in files {
                    match bytes {
                        Ok(bytes) => opened.push((name, bytes)),
                        // A history file the app can't have accounts for no copy.
                        Err(error) if kind == StoredKind::File && is_refusal(&error) => {
                            opened.push((name, None));
                        }
                        // One that passes says that the others may come yet, too.
                        Err(error) => {
                            if failed.as_ref().is_none_or(is_refusal) {
                                failed = Some(error);
                            }
                        }
                    }
                }
                let unread = if kind == StoredKind::File {
                    self.let_copies_go(&place, asked.certificate, opened)
                        .await?;
                    Unread::default()
                } else {
                    self.take_index_files(&place, kind, opened, &mut run.at)
                        .await?
                };
                if let Some(error) = failed {
                    self.stop(run, &place, &error, unusable(None));
                } else if unread.closed.is_some() || unread.gone {
                    // Another app's index may have taken the place of the one just read.
                    let asked = run.at.asked.clone();
                    match self.read_record_again(&place, asked.as_ref()).await? {
                        Step::Done if unread.closed.is_none() && run.at.list_again() => {}
                        Step::Done => {
                            let answer = unusable(unread.closed);
                            self.note_withheld(&place, run.at.asked.as_ref(), answer);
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
                self.joined_roots.note(&place, &base, root.0.name);
                let step = self.name_index(&place, base, root.0.name, &root.1).await?;
                if matches!(step, Step::Done) {
                    run.leave();
                }
                // Another app may have written the history record, and its root since the listing.
                run.at.list_anew();
            }
            Outcome::Failed(error) => self.stop(run, &place, &error, unusable(None)),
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
        let mut lost_before = None;
        for (name, bytes) in files {
            let bytes = bytes.as_deref();
            let taken = if kind == StoredKind::Root {
                let root = self
                    .state
                    .open_stored(place, kind, &name, bytes, IndexRoot::read);
                root.map(|root| {
                    lost_before = lost_before.max(root.lost_before());
                    at.roots.insert(name, root);
                })
            } else {
                let page = self
                    .state
                    .open_stored(place, kind, &name, bytes, IndexPage::read);
                page.map(|page| pages.push((name, page)))
            };
            match taken {
                Opened::File(()) => {}
                Opened::Closed(why) => unread.closed = unread.closed.or(Some(why)),
                Opened::Gone => unread.gone = true,
            }
        }
        self.keep_lost_before(place, lost_before).await?;
        self.keep_pages(place, pages).await?;
        Ok(unread)
    }

    /// End the run where the Homeserver may not answer at all, or leave the history where it
    /// answers and doesn't give the index, as to an app without access to the folder.
    /// `refused` is what a refusal comes to.
    fn stop(
        &mut self,
        run: &mut HistoryRun,
        place: &Place,
        error: &TransportError,
        refused: Unusable,
    ) {
        if is_refusal(error) {
            self.note_withheld(place, run.at.asked.as_ref(), refused);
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
