//! The background work of a history: reading its index and letting copies go (Dispatch spec 10.4).
//!
//! Each step is a [`HistoryTask`]: the app says what to do at the Homeserver, the host's handles
//! do it without the app, and the app takes the answer. The state is on the device and at the
//! Dispatch, so a run that ends anywhere loses nothing, and the next one goes on.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Weak};

use pubky_dispatch_core::history::{IndexPage, IndexRoot, StoredKind};
use pubky_dispatch_core::ident::Policy;
use pubky_dispatch_core::shared::ApplicationRef;

use super::super::{App, AppError, Collection, SharedRecord};
use super::files::{FileRead, Opened, READS_AT_ONCE, current, read_all};
use super::index::{Standing, standing};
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
    /// The root whose index the last task is for.
    asked: Option<[u8; 32]>,
    /// The roots opened, by name.
    roots: BTreeMap<[u8; 32], IndexRoot>,
    /// The history files whose records were compared with the copies.
    pub(super) compared: BTreeSet<[u8; 32]>,
}

impl HistoryRun {
    /// A run that keeps the index on the device current and lets copies go.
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

/// One thing to do at the identity's Homeserver ([`HistoryTask::run`]): read these files of one
/// kind.
pub struct HistoryTask {
    identity: [u8; 32],
    place: Place,
    kind: StoredKind,
    names: Vec<[u8; 32]>,
}

/// The history record as the app holds it, and the Dispatch's write of it that the app knows of;
/// `None` where it holds none.
type HistoryBase = Option<(SharedRecord, ApplicationRef)>;

/// What came of a [`HistoryTask`], for [`App::finish_history_task`].
pub struct HistoryAnswer {
    place: Place,
    kind: StoredKind,
    /// What each file read gave, or that this isn't the identity's Homeserver any more.
    read: Result<Vec<([u8; 32], FileRead)>, TransportError>,
}

impl HistoryTask {
    /// Do it at `homeserver`. It needs no app, so the app's other calls go on meanwhile.
    pub async fn run(self, homeserver: &dyn HistoryHomeserver) -> HistoryAnswer {
        let Self {
            identity,
            place,
            kind,
            names,
        } = self;
        let paths = names
            .iter()
            .map(|name| kind.path(&place.folder, name))
            .collect();
        let files = read_all(homeserver, identity, paths).await;
        // Asked last: what was read is at the Homeserver the user has now, or says nothing.
        let read = current(homeserver, identity).await;
        HistoryAnswer {
            place,
            kind,
            read: read.map(|()| names.into_iter().zip(files).collect()),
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
    /// Read these files of one kind.
    Read(StoredKind, Vec<[u8; 32]>),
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
    /// With no history record at the Dispatch it is `None` at once.
    ///
    /// # Errors
    ///
    /// A store failure, or a failure of a read at the Dispatch. Nothing is lost by one: a later run
    /// goes on.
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
                    Ok(Step::Read(kind, names)) => {
                        run.out = true;
                        return Ok(Some(HistoryTask {
                            identity: self.state.meta.identity,
                            place,
                            kind,
                            names,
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

    /// Take what came of a task.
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
    /// that a history record or a copy kept over a delete names.
    async fn history_places(&self) -> Result<VecDeque<Place>, AppError> {
        let histories = self.protocols.history_collections();
        let mut members = self.protocols.collections();
        for name in self.protocols.collection_names() {
            let records = if histories.contains(&name) {
                self.records_of(&name).await?
            } else {
                self.records_needing_care(&name).await?
            };
            for record in records {
                members.push(Collection::new(&name, record.policy));
            }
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
        match standing {
            Standing::None | Standing::Unreadable => Ok(Step::Done),
            Standing::Behind(root) => self.read_index(place, root, at).await,
            Standing::Whole(_) if index_only => Ok(Step::Done),
            Standing::Whole(index) => self.compare_copies(place, &index, at).await,
        }
    }

    /// Read the root `name` and the pages the device lacks, [`READS_AT_ONCE`] files at most, then
    /// note that it has them all.
    async fn read_index(
        &mut self,
        place: &Place,
        name: [u8; 32],
        at: &mut At,
    ) -> Result<Step, AppError> {
        at.asked = Some(name);
        let Some(root) = at.roots.get(&name) else {
            return Ok(Step::Read(StoredKind::Root, vec![name]));
        };
        let kept = self.kept_pages(place)?;
        let missing = root.pages().iter().filter(|page| !kept.contains_key(*page));
        let missing: Vec<_> = missing.take(READS_AT_ONCE).copied().collect();
        if !missing.is_empty() {
            return Ok(Step::Read(StoredKind::Page, missing));
        }
        self.keep_root(place, name, root).await?;
        Ok(Step::Again)
    }

    /// The history record of `place` as the app holds it.
    async fn history_base(&self, place: &Place) -> Result<HistoryBase, AppError> {
        let current = self.held_record(&place.key).await?;
        let current = current.map(|held| held.base_application());
        Ok(self.shared_record(&place.key).await?.zip(current))
    }

    /// Read the history record from the Dispatch: whether it is another one than the app held.
    async fn read_again(&mut self, place: &Place) -> Result<bool, AppError> {
        let before = self.history_base(place).await?;
        self.read_record(&place.target).await?;
        Ok(self.history_base(place).await? != before)
    }

    async fn take_history_answer(
        &mut self,
        run: &mut HistoryRun,
        answer: HistoryAnswer,
    ) -> Result<(), AppError> {
        let HistoryAnswer { place, kind, read } = answer;
        let files = match read {
            Ok(files) => files,
            Err(error) => {
                self.stop(run, &place, kind, &error);
                return Ok(());
            }
        };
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
            self.stop(run, &place, kind, &error);
        } else if unread.closed || unread.gone {
            // Another app's index may have taken the place of the one just read.
            if self.read_again(&place).await? {
                run.at = At::default();
            } else {
                if !unread.closed {
                    self.note_withheld(&place, run.at.asked);
                }
                run.leave();
            }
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
    /// answers and gives nothing, as to an app without access to the folder.
    fn stop(
        &mut self,
        run: &mut HistoryRun,
        place: &Place,
        kind: StoredKind,
        error: &TransportError,
    ) {
        match error {
            TransportError::Refused(_) | TransportError::TooLarge(_) => {
                if kind != StoredKind::File {
                    self.note_withheld(place, run.at.asked);
                }
                run.leave();
            }
            _ => run.ended = true,
        }
    }
}
