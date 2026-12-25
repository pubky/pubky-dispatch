//! The background work of a history: reading its index, joining indexes after a provider loss,
//! letting copies go that a history file accounts for, and moving finished records (Dispatch
//! spec 10.4).
//!
//! Each step is a [`HistoryTask`]: the app says what to do at the Homeserver, the host's handles
//! do it without the app, and the app takes the answer. The state is on the device and at the
//! Dispatch, so a run that ends anywhere loses nothing, and the next one goes on.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Weak};

use pubky_dispatch_core::Error;
use pubky_dispatch_core::enc::unb64_array;
use pubky_dispatch_core::history::{
    HistoryPointer, Index, IndexPage, IndexRoot, ListedFile, MAX_STORED_LEN, Stored, StoredKind,
    stored_epoch, stored_name,
};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ident::Policy;
use pubky_dispatch_core::ops::{OpKind, RecordVersion, SignedOp};
use pubky_dispatch_core::scopes::split;
use pubky_dispatch_core::sealed::RecordValue;
use pubky_dispatch_core::shared::ApplicationRef;

use super::super::records::{Collection, PolicyFamily, RecordAnswer, refuse_unmarkable};
use super::super::{App, AppError, RecordContent, SharedRecord, WriteBase};
use super::index::{KeptIndex, Standing, pointer, standing};
use super::look_up::{FileRead, READS_AT_ONCE, read_all};
use super::lost::{Lost, find_unlisted};
use super::moving::{Finished, Moving};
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
    /// The provider's generation when the run began.
    generation: u64,
    /// The histories still to go through, found when the run began.
    places: Option<VecDeque<Place>>,
    /// What the run knows of the first of them.
    at: At,
    /// The records to move, `None` for a run that moves none.
    finished: Option<Vec<Finished>>,
}

/// What a run knows of the history it is at.
#[derive(Default)]
pub(super) struct At {
    /// The roots opened, by name.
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
    refused: Option<(ApplicationRef, Option<[u8; 32]>)>,
    /// The history files whose records were compared with what the app holds.
    pub(super) compared: BTreeSet<[u8; 32]>,
    pub(super) moving: Moving,
}

impl At {
    /// How the run goes on without the roots and pages of `gone`, once all others are read. An
    /// app that replaced a root after the folder was listed has removed that root and its last
    /// page, so the folder is listed again, once in each history and run: a Homeserver that names
    /// other files each time can't keep a run going. What is gone again is lost, and a run that
    /// moves records goes on without it: then this is `None`.
    fn without(&mut self, gone: &BTreeSet<[u8; 32]>, moving: bool) -> Option<Step> {
        if gone.is_empty() {
            return None;
        }
        let listed = !self.listed.is_empty();
        if listed && !std::mem::replace(&mut self.listed_again, true) {
            self.listed.clear();
            self.missed = std::mem::take(&mut self.gone);
            return Some(Step::Again);
        }
        if !moving || (listed && !gone.is_subset(&self.missed)) {
            return Some(Step::Done);
        }
        self.lost.parts.extend(gone);
        None
    }

    /// Those of `roots`, and of the pages of the ones opened, that are gone.
    fn gone_of(&self, roots: &BTreeSet<[u8; 32]>) -> BTreeSet<[u8; 32]> {
        let opened = roots.iter().filter_map(|root| self.roots.get(root));
        let pages = opened.flat_map(IndexRoot::pages);
        let gone = roots
            .iter()
            .chain(pages)
            .filter(|name| self.gone.contains(*name) && !self.lost.parts.contains(*name));
        gone.copied().collect()
    }

    /// Those of `pages` that the Homeserver didn't give in this run.
    fn unseen<'a>(&self, pages: &'a [[u8; 32]]) -> impl Iterator<Item = &'a [u8; 32]> {
        pages.iter().filter(|page| !self.seen.contains(*page))
    }

    /// The history record names another index now.
    pub(super) fn named(&mut self) {
        self.listed.clear();
        self.gone.clear();
        self.missed.clear();
        self.lost = Lost::default();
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

    /// A run that does all of [`HistoryRun::reading`], and moves those of `finished` to history
    /// files that have nothing open about them, once 30 days and 10 minutes have passed since each
    /// was over and since its last write, by the service's clock (Dispatch spec 10.4 "Moving
    /// records"). It moves whole files only, so records that don't fill one stay at the Dispatch.
    /// Records of a collection without a history, or that this app may not delete, stay too.
    ///
    /// Make the list when the run begins, from the records as the app holds them then.
    pub fn moving(finished: Vec<Finished>) -> Self {
        Self {
            finished: Some(finished),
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
    /// List the files of a kind.
    List(StoredKind),
    /// Delete the files at these paths, in this order.
    Remove(Vec<String>),
    /// Read these files of one kind.
    Read(StoredKind, Vec<[u8; 32]>),
    /// Write these files, in this order, and read them back.
    Write(Box<NewIndex>),
}

/// The history record as the app holds it, with the write that the next one goes over, `None`
/// where it holds none.
pub(super) type HistoryBase = Option<(SharedRecord, ApplicationRef)>;

/// An index this app writes, sealed: the history file it adds, if it isn't there yet, its new
/// pages, then its root.
pub(super) struct NewIndex {
    /// What the app held of the history record when it made the index.
    pub(super) base: HistoryBase,
    pub(super) file: Option<Stored>,
    pub(super) pages: Vec<(Stored, IndexPage)>,
    pub(super) root: (Stored, IndexRoot),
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

/// What came of a [`HistoryTask`], for [`App::finish_history_task`].
pub struct HistoryAnswer {
    place: Place,
    outcome: Outcome,
}

enum Outcome {
    /// The names in the folder of a kind at the identity's current Homeserver.
    Listed(StoredKind, Vec<String>),
    /// What each file read gave.
    Read(StoredKind, Vec<([u8; 32], FileRead)>),
    /// The identity's current Homeserver gives back what was written.
    Written(Box<NewIndex>),
    /// The files at these paths are gone.
    Removed(Vec<String>),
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
            Work::List(kind) => list(homeserver, identity, &place, kind).await,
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
            Work::Remove(paths) => remove(homeserver, identity, paths).await,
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
    kind: StoredKind,
) -> Result<Outcome, TransportError> {
    let names = homeserver
        .list(identity, kind.folder(&place.folder))
        .await?;
    current(homeserver, identity).await?;
    Ok(Outcome::Listed(kind, names))
}

async fn remove(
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

/// Write the history file, the pages, then the root that names them, and read everything back:
/// only what the identity's current Homeserver gives back is written.
async fn write(
    homeserver: &dyn HistoryHomeserver,
    identity: [u8; 32],
    place: &Place,
    new: Box<NewIndex>,
) -> Result<Outcome, TransportError> {
    let file = new.file.iter();
    let pages = new.pages.iter();
    let files: Vec<(String, &Stored)> = file
        .map(|file| (StoredKind::File.path(&place.folder, &file.name), file))
        .chain(pages.map(|(page, _)| (StoredKind::Page.path(&place.folder, &page.name), page)))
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
            if run.out || run.ended || !self.begins(run) || self.outlived_provider(run) {
                return Ok(None);
            }
            if run.places.is_none() {
                run.generation = self.state.meta.generation;
                run.places = Some(self.history_places().await?);
            }
            while let Some(place) = run
                .places
                .as_ref()
                .and_then(|places| places.front())
                .cloned()
            {
                let step = self
                    .history_step(&place, &mut run.at, run.finished.as_deref())
                    .await;
                match step {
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

    /// Take what came of a task. It makes at most one write at the Dispatch.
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
            if !std::mem::take(&mut run.out) || !self.begins(run) || self.outlived_provider(run) {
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

    /// End `run` where the provider changed since it began: whether it did. After a loss a root the
    /// run listed, joined or wrote doesn't stand for those the lost service alone knew of (Dispatch
    /// spec 10.4 "After a provider loss"), so the next run begins anew.
    fn outlived_provider(&mut self, run: &mut HistoryRun) -> bool {
        let outlived = run.places.is_some() && run.generation != self.state.meta.generation;
        if outlived {
            self.end(run);
        }
        outlived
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

    async fn history_step(
        &mut self,
        place: &Place,
        at: &mut At,
        finished: Option<&[Finished]>,
    ) -> Result<Step, AppError> {
        if at.moving.to_name() {
            return self.name_written(place, at).await;
        }
        let (standing, _) = standing(&self.history_view(), place)?;
        let index = match standing {
            Standing::Unreadable => return Ok(Step::Done),
            // Nothing is left of the index, so that the next file begins another one.
            Standing::Behind(_) | Standing::Unjoined if at.lost.everything.is_some() => None,
            Standing::Behind(root) if at.lost.parts.is_empty() => {
                return self.read_index(place, root, at, finished.is_some()).await;
            }
            Standing::Behind(_) | Standing::Unjoined => {
                return self.join_indexes(place, at, finished.is_some()).await;
            }
            Standing::None => None,
            Standing::Whole(index) => Some(index),
        };
        if let Some(finished) = finished {
            self.find_due(place, &mut at.moving, finished).await?;
        }
        if let Some(index) = &index {
            let step = self.compare_copies(place, index, at).await?;
            if !matches!(step, Step::Done) {
                return Ok(step);
            }
        }
        if finished.is_some() {
            let step = self.move_records(place, index.as_deref(), at).await?;
            if !matches!(step, Step::Done) {
                return Ok(step);
            }
        }
        if let Some(index) = &index {
            self.drop_deletes(place, index).await?;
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
        let kept = self.kept_pages(place)?;
        let have = |page: &[u8; 32]| kept.contains_key(page);
        let roots = BTreeSet::from([root]);
        if let Some(work) = unread(&roots, at, have) {
            return Ok(Step::Task(work));
        }
        if let Some(step) = at.without(&at.gone_of(&roots), moving) {
            return Ok(step);
        }
        let Some(opened) = at.roots.get(&root).filter(|_| at.lost.parts.is_empty()) else {
            return Ok(Step::Again);
        };
        self.keep_root(place, root, opened).await?;
        Ok(Step::Again)
    }

    /// After a provider loss, before the first history record, or where the app can't go by the
    /// one there is: name the files of every root the Homeserver has in one index. An app may have
    /// written one that the history record, brought back by another app's upload, doesn't name.
    /// The files of a lost part are looked for in the folder ([`App::find_unlisted`]).
    pub(super) async fn join_indexes(
        &mut self,
        place: &Place,
        at: &mut At,
        moving: bool,
    ) -> Result<Step, AppError> {
        let Some(listed) = at.listed.get(&StoredKind::Root) else {
            return Ok(Step::Task(Work::List(StoredKind::Root)));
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
            // A history record that names no root an app reads was written for one all the same.
            if over.is_some() && moving {
                at.lost.everything = self.highest_service_time();
            }
            return Ok(if at.lost.everything.is_some() {
                Step::Again
            } else {
                Step::Done
            });
        }
        // An app that may not write the history record waits until another one joined them.
        let policy = &place.target.collection.policy;
        let version = over
            .as_ref()
            .map_or(RecordVersion::NONE, |(record, _)| record.version);
        if !policy.allows_write(version, false, &self.state.cert) {
            return Ok(Step::Done);
        }
        // The device may have a page that the Homeserver lost, which the joined index would name.
        if let Some(work) = unread(&roots, at, |page| at.seen.contains(page)) {
            return Ok(Step::Task(work));
        }
        if let Some(step) = at.without(&at.gone_of(&roots), moving) {
            return Ok(step);
        }
        let kept = self.kept_pages(place)?;
        let whole = roots.iter().all(|name| {
            let root = at.roots.get(name);
            root.is_some_and(|root| root.pages().iter().all(|page| kept.contains_key(page)))
        });
        let opened = roots.iter().filter_map(|name| at.roots.get(name));
        let mut lost_before = opened.filter_map(IndexRoot::lost_before).max();
        if !whole {
            if let Some(work) = find_unlisted(&kept, at) {
                return Ok(Step::Task(work));
            }
            let now = self.highest_service_time();
            if now.is_none() {
                return Ok(Step::Done);
            }
            lost_before = lost_before.max(now);
        }
        let files = at.lost.files();
        if kept.is_empty() && files.is_empty() {
            at.lost.everything = lost_before;
            return Ok(Step::Again);
        }
        let mut stored = roots.iter().filter(|name| !at.lost.parts.contains(*name));
        let base = stored.find_map(|name| Some((*name, at.roots.get(name)?.clone())));
        let root = base.as_ref().map(|(_, root)| root);
        match self.plan_index(place, over.clone(), root, &files, lost_before, at)? {
            Plan::Read(work) => Ok(Step::Task(work)),
            Plan::Write(new) => Ok(Step::Task(Work::Write(new))),
            Plan::Same => {
                let Some((name, root)) = &base else {
                    return Ok(Step::Done);
                };
                let step = self.name_index(place, over, *name, root).await?;
                at.named();
                Ok(step)
            }
        }
    }

    /// The history record of `place` as the app holds it.
    pub(super) async fn history_base(&self, place: &Place) -> Result<HistoryBase, AppError> {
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
        let mut pages = Vec::new();
        let new = match (
            Index::with_files(index.as_ref(), files, lost_before)?,
            &index,
        ) {
            (Some(update), _) => {
                if let Some(work) = read_missing(StoredKind::Page, at.unseen(&update.kept), at) {
                    return Ok(Plan::Read(work));
                }
                for page in &update.pages {
                    let stored = self.seal_history(place, StoredKind::Page, &page.to_json()?)?;
                    pages.push((stored, page.clone()));
                }
                let names: Vec<_> = pages.iter().map(|(stored, _)| stored.name).collect();
                update.root(&names)?
            }
            // Without the pages that are lost, whose files the others name.
            (None, Some(index)) if root.is_some_and(|root| root != index.root()) => {
                index.root().clone()
            }
            (None, _) => return Ok(Plan::Same),
        };
        let stored = self.seal_history(place, StoredKind::Root, &new.to_json()?)?;
        Ok(Plan::Write(Box::new(NewIndex {
            base,
            file: None,
            pages,
            root: (stored, new),
        })))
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
    pub(super) async fn read_again(&mut self, place: &Place) -> Result<Step, AppError> {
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
            // A name that doesn't read may stand for a file, so the listing says nothing.
            Outcome::Listed(kind, names) => {
                match names.iter().map(|name| unb64_array(name)).collect() {
                    Ok(names) => {
                        run.at.listed.insert(kind, names);
                    }
                    Err(_) => run.leave(),
                }
            }
            Outcome::Read(kind, files) => {
                let mut opened = Vec::with_capacity(files.len());
                let mut failed = None;
                for (name, bytes) in files {
                    match bytes {
                        Ok(bytes) => opened.push((name, bytes)),
                        // No app writes one this large: it isn't the file of its name.
                        Err(TransportError::TooLarge(most)) if most >= MAX_STORED_LEN as u64 => {
                            opened.push((name, None));
                        }
                        Err(error) => failed = Some(error),
                    }
                }
                let unread = if kind == StoredKind::File && run.at.listed.contains_key(&kind) {
                    self.take_unlisted(&place, opened, &mut run.at.lost);
                    Unread::default()
                } else if kind == StoredKind::File {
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
                        Step::Done if unread.closed => run.leave(),
                        Step::Done => self.miss(&place, unread.gone, &mut run.at)?,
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
                let pages = new.pages.iter();
                let pages: Vec<_> = pages
                    .map(|(stored, page)| (stored.name, page.clone()))
                    .collect();
                run.at.seen.extend(pages.iter().map(|(name, _)| *name));
                self.keep_pages(&place, pages).await?;
                if let Err(new) = run.at.moving.written(new) {
                    let (root, content) = &new.root;
                    let step = self
                        .name_index(&place, new.base, root.name, content)
                        .await?;
                    if matches!(step, Step::Done) {
                        run.leave();
                    } else {
                        run.at.named();
                    }
                }
            }
            Outcome::Removed(paths) => self.note_removed(&place, &paths).await?,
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
        at.seen.extend(pages.iter().map(|(name, _)| *name));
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
            let file = bytes.and_then(|bytes| self.open_history_file(place, &name, &bytes));
            if let Some(file) = file {
                self.take_history_file(name, &file, &mut at.moving).await?;
                opened.push(file);
            }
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

    /// Drop what the app keeps of the deletes of records the index names: from now on it is as an
    /// app that joined after they moved, and looks them up like one.
    async fn drop_deletes(&mut self, place: &Place, index: &KeptIndex) -> Result<(), AppError> {
        let names: BTreeSet<_> = self
            .protocols
            .collections()
            .into_iter()
            .map(|c| c.name)
            .collect();
        for name in names {
            for key in self.deleted_keys(&name).await? {
                if index.files_of(&key).is_empty() {
                    continue;
                }
                let Some(record) = self.shared_record(&key).await? else {
                    continue;
                };
                let open = record.flagged || record.not_taken || record.divergent;
                if record.content == RecordContent::Deleted
                    && !open
                    && self
                        .place_of(&record.collection, &record.policy)?
                        .is_some_and(|of| of.key == place.key)
                {
                    self.let_copy_go(&record).await?;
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

/// What is still to read of these roots and of their pages, those left out that the app has by
/// `have` or that are lost, [`READS_AT_ONCE`] files at most.
fn unread(roots: &BTreeSet<[u8; 32]>, at: &At, have: impl Fn(&[u8; 32]) -> bool) -> Option<Work> {
    let missing = roots.iter().filter(|root| !at.roots.contains_key(*root));
    if let Some(work) = read_missing(StoredKind::Root, missing, at) {
        return Some(work);
    }
    let pages: BTreeSet<_> = roots
        .iter()
        .filter_map(|root| at.roots.get(root))
        .flat_map(IndexRoot::pages)
        .filter(|page| !have(page))
        .collect();
    read_missing(StoredKind::Page, pages, at)
}

/// Read the first [`READS_AT_ONCE`] of `names` that aren't gone or lost, `None` for none.
pub(super) fn read_missing<'a>(
    kind: StoredKind,
    names: impl IntoIterator<Item = &'a [u8; 32]>,
    at: &At,
) -> Option<Work> {
    let names = names.into_iter();
    let names: Vec<_> = names
        .filter(|name| !at.gone.contains(*name) && !at.lost.parts.contains(*name))
        .take(READS_AT_ONCE)
        .copied()
        .collect();
    (!names.is_empty()).then_some(Work::Read(kind, names))
}

/// End the run where the Homeserver may not answer at all, or leave the history where it
/// answers and gives nothing, as to an app without access to the folder.
fn stop(run: &mut HistoryRun, error: &TransportError) {
    match error {
        TransportError::Refused(_) | TransportError::TooLarge(_) => run.leave(),
        _ => run.ended = true,
    }
}
