//! Requests to other people's servers, made without the app.
//!
//! A counterparty's server may be slow, silent or gone, and that delays only what concerns
//! that counterparty. So such a request is a value: a call on the app gives a [`PeerAsk`],
//! the host makes it while the app is free for its other calls, and a later call takes the
//! [`PeerAnswer`]. Two kinds of values make them:
//!
//! - **A read** ([`PeerAsk`]) is of a counterparty's `identity.json`, from its Homeserver or
//!   its Dispatch (Dispatch spec 4.3), of its directory, or of another file on its Homeserver.
//! - **A step** ([`StepAsk`]) goes on with work of the app: a sender's check, which reads the
//!   sender's `identity.json`, or a counterparty's lane, which sends the messages queued for it
//!   (`lane.rs`).
//!
//! At most one read of a kind is under way for a counterparty: whoever wants the same
//! meanwhile gets the same one ([`App::share_ask`]). The app knows a request only for as long
//! as somebody holds the ask or its answer, so a host that drops one never keeps the
//! counterparty from being asked again. Nothing of a request is stored.
//!
//! **Who is asked, and when.** An action on a counterparty's public app records asks for that
//! counterparty ([`App::begin_identity_lookup`], [`App::ask_file`]), and so does a protocol
//! that is to know its apps ([`App::ask_peer_directory`]). For the app's own work,
//! [`App::work_due`] lists the counterparties with something to do, [`App::peer_step`] gives
//! the ask for one and takes its answer, [`drive_peers`] does both for all of them. A lane is
//! due once a call of the host asked to send. A sender is due once a read of the feed can't
//! judge an entry of it by the copy held. An answer a waiting entry can be judged by ends the
//! waits for the feed ([`super::FeedWait`]), and the next read judges the entry (Dispatch
//! spec 8.2), from the page the last one got if nothing else changed
//! ([`ReceiveReport::page_kept`]). An answer that brings none does nothing: the next read that
//! meets the entry notes its sender again.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::ops::Bound;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::task::Poll;

use futures_util::future::{Either, Shared, WeakShared, poll_fn, select};
use futures_util::lock::Mutex as TurnLock;
use futures_util::stream::FuturesUnordered;
use futures_util::task::AtomicWaker;
use futures_util::{FutureExt, StreamExt};
use pubky_dispatch_core::ops::Position;
use pubky_dispatch_core::records::IdentityDoc;

use super::admission::observations::verified_row;
use super::chain::PageCheck;
use super::directory::{AskedDirectory, DispatchAnswer, HomeserverCopy};
use super::events::ParkReason;
use super::feed::{ReadCoverage, SENDER_REREAD_MS};
use super::lane::{Lane, LaneAnswer, LaneRequest};
use super::turns::{Mark, READ_LIMIT_MS, TURN_MS, Turn, Waiting, Work};
use super::{
    App, AppError, AppEvent, PARKED_RETRIES_PER_READ, ReceiveReport, Refusal, ServiceTimeSample,
    identity,
};
use crate::client::answers::FeedPage;
use crate::error::TransportError;
use crate::transport::BoxFuture;

type SharedRead = Shared<BoxFuture<'static, PeerRead>>;

/// A read from a counterparty's server ([`App::begin_identity_lookup`],
/// [`App::ask_peer_directory`], [`App::ask_file`]): owned, `Send` and `'static`, so the app
/// stays free for other calls while [`PeerAsk::ask`] waits for a server that doesn't answer. It
/// holds the host's reader and whom to ask. One of a directory, which the app signs, also holds
/// its signing key, as the app does, and never shows it. Dropping it changes nothing: the app
/// asks again when the answer is still wanted. A clone is the same request.
#[derive(Clone)]
pub struct PeerAsk {
    read: SharedRead,
    /// What the lookup this ask was handed out for found at the Homeserver: others that share
    /// the request may have found something else.
    pub(super) homeserver: HomeserverCopy,
}

impl std::fmt::Debug for PeerAsk {
    // Not whom the user writes to.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PeerAsk")
    }
}

impl PeerAsk {
    fn new(read: SharedRead) -> Self {
        let homeserver = HomeserverCopy::Held;
        Self { read, homeserver }
    }

    /// Make the request, which takes as long as the host's reader allows. Two asks for the
    /// same make it once, and both get its answer.
    pub async fn ask(self) -> PeerAnswer {
        let read = self.read.clone().await;
        PeerAnswer {
            read,
            homeserver: self.homeserver,
            _open: self.read,
        }
    }

    /// The answer if it has come: this neither makes the request nor waits.
    #[must_use]
    pub fn answered(&self) -> Option<PeerAnswer> {
        Some(PeerAnswer {
            read: self.read.peek()?.clone(),
            homeserver: self.homeserver,
            _open: self.read.clone(),
        })
    }
}

/// Equal when they are one request.
impl PartialEq for PeerAsk {
    fn eq(&self, other: &Self) -> bool {
        self.read.ptr_eq(&other.read)
    }
}

impl Eq for PeerAsk {}

/// What a [`PeerAsk`] came to, for the app to take ([`App::continue_identity_lookup`],
/// [`App::take_peer_directory`]): a document or a directory verified with its identity's key,
/// which still goes through the version floor and the equivocation check there, a file as it
/// was served, or that it couldn't be read.
pub struct PeerAnswer {
    pub(super) read: PeerRead,
    /// As in the [`PeerAsk`].
    pub(super) homeserver: HomeserverCopy,
    /// Keeps the request known to the app until the answer is taken.
    _open: SharedRead,
}

impl PeerAnswer {
    /// What the counterparty's Dispatch answered, for an ask of its copy of the document.
    #[must_use]
    pub fn dispatch(&self) -> Option<&DispatchAnswer> {
        match &self.read {
            PeerRead::Dispatch(answer) => Some(answer),
            _ => None,
        }
    }

    /// The file, for an ask of [`App::ask_file`].
    #[must_use]
    pub fn file(&self) -> Option<&FileRead> {
        match &self.read {
            PeerRead::File(file) => Some(file),
            _ => None,
        }
    }

    /// The Homeserver's `identity.json`, for an ask of it.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for the answer to another ask.
    pub(super) fn identity(&self) -> Result<&IdentityRead, AppError> {
        match &self.read {
            PeerRead::Identity(read) => Ok(read),
            _ => Err(another_ask()),
        }
    }

    /// The directory, for an ask of it.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for the answer to another ask.
    pub(super) fn directory(&self) -> Result<&AskedDirectory, AppError> {
        match &self.read {
            PeerRead::Directory(asked) => Ok(asked),
            _ => Err(another_ask()),
        }
    }
}

impl std::fmt::Debug for PeerAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PeerAnswer")
    }
}

fn another_ask() -> AppError {
    Refusal::Usage("the answer is to another ask".into()).into()
}

/// The answer to one request.
#[derive(Clone)]
pub(super) enum PeerRead {
    Identity(Box<IdentityRead>),
    Dispatch(DispatchAnswer),
    Directory(Box<AskedDirectory>),
    File(FileRead),
}

/// What is asked of a counterparty, for whoever wants the same to share it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) enum Asked {
    /// `identity.json` on its Homeserver.
    Identity,
    /// The copy of it at the Dispatch with this address and service key, for this version of
    /// the document.
    Dispatch(String, [u8; 32], u64),
    /// The directory there, under the same, asked for under this authority of the app
    /// ([`App::authority`]).
    Directory(String, [u8; 32], u64, [[u8; 32]; 2]),
    /// Another file on its Homeserver.
    File(String),
}

/// A request made, while somebody holds it.
struct OpenAsk {
    read: WeakShared<BoxFuture<'static, PeerRead>>,
    /// When the app first gave it out, app clock.
    began_ms: u64,
    /// When it was first polled, app clock: nothing is asked before.
    polled_ms: Arc<OnceLock<u64>>,
    /// It may have to end before a server that is only slow answers ([`IdentityRead::cut`]).
    is_short: bool,
}

/// A read of a directory that is out, or whose answer a try keeps.
struct OpenDirectory {
    of: [u8; 32],
    mark: Weak<()>,
    /// The newest version of that directory another answer showed since: one older than that isn't
    /// kept.
    shown: u64,
}

/// One read of a file on a counterparty's Homeserver ([`App::ask_file`]), as served: nothing
/// of it was checked.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct FileRead {
    /// When the request began, app clock.
    pub began_ms: u64,
    /// When it ended, app clock.
    pub ended_ms: u64,
    /// The bytes, `None` when there is no such file.
    pub bytes: Result<Option<Vec<u8>>, TransportError>,
}

/// One read of a counterparty's `identity.json` from its Homeserver.
#[derive(Clone)]
pub(super) struct IdentityRead {
    pub(super) pubky: [u8; 32],
    pub(super) began: ReadBegan,
    /// `None` when it couldn't be read or there is none.
    pub(super) copy: Option<IdentityDoc>,
    /// It had to end with the turn it was made in, before a server that is only slow could have
    /// answered: nothing is known of its document.
    pub(super) cut: bool,
}

/// The place of a read of a counterparty's `identity.json` among all of them.
#[derive(Clone, Debug)]
pub(super) struct ReadBegan {
    /// Its number, one higher for each read ([`PeerRequests::reads`]).
    pub(super) number: u64,
    /// The app value that asked, whose number it is.
    pub(super) load: Weak<()>,
    /// When it began, app clock: how old its copy is.
    pub(super) at_ms: u64,
}

/// A request that goes on with work of the app ([`App::peer_step`]): owned, `Send` and
/// `'static`, so the app stays free for other calls while [`StepAsk::ask`] waits for a server
/// that doesn't answer. One that sends a message holds the app's signing key, as the app does,
/// and never shows it. Dropping it changes nothing in the app, which asks again when the
/// answer is still wanted; a request already made may still have reached the server.
pub struct StepAsk {
    kind: StepKind,
}

enum StepKind {
    /// A read of an `identity.json`, for a sender's check, with its place.
    Sender(PeerAsk, Arc<Mark>),
    /// The next request of a lane, which goes along with it.
    Lane(Box<Lane>, LaneRequest),
}

impl std::fmt::Debug for StepAsk {
    // Not whom the user writes to.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StepAsk")
    }
}

impl StepAsk {
    pub(super) fn of_lane(lane: Box<Lane>, request: LaneRequest) -> Self {
        Self {
            kind: StepKind::Lane(lane, request),
        }
    }

    /// Make the request, which takes as long as the host's reader or transport allows. It ends
    /// sooner, by itself, once others wait and the counterparty's turn is over: the next
    /// [`App::peer_step`] then puts what is left back in the line. Two asks for the same
    /// `identity.json` read it once, and both get the answer.
    pub async fn ask(self) -> StepAnswer {
        let kind = match self.kind {
            StepKind::Sender(read, mark) => Stepped::Sender(Box::new(read.ask().await), mark),
            StepKind::Lane(lane, request) => Stepped::Lane(lane, request.answer().await),
        };
        StepAnswer { kind }
    }
}

/// What a [`StepAsk`] came to, for the app to take ([`App::peer_step`]). A document in it is
/// verified with its identity's key, and still goes through the version floor and the
/// equivocation check there.
pub struct StepAnswer {
    kind: Stepped,
}

enum Stepped {
    Sender(Box<PeerAnswer>, Arc<Mark>),
    Lane(Box<Lane>, LaneAnswer),
}

impl std::fmt::Debug for StepAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StepAnswer")
    }
}

/// A counterparty the app needs something of ([`App::work_due`]).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PeerWork {
    kind: WorkKind,
    contact: [u8; 32],
    unreached: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum WorkKind {
    Sender,
    Lane,
}

impl std::fmt::Debug for PeerWork {
    // Not who writes to the user, nor whom the user writes to.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PeerWork")
    }
}

impl PeerWork {
    /// Whose server is to be asked.
    #[must_use]
    pub fn contact(&self) -> [u8; 32] {
        self.contact
    }

    /// Whether the last request to them failed.
    #[must_use]
    pub fn unreached(&self) -> bool {
        self.unreached
    }

    /// Whether it looks the counterparty up for an entry of theirs that waits to be judged,
    /// and sends nothing. A host that may send nothing now goes on with these.
    #[must_use]
    pub fn looks_up(&self) -> bool {
        self.kind == WorkKind::Sender
    }
}

/// What the app keeps in memory of its requests to others.
#[derive(Default)]
pub(super) struct PeerRequests {
    /// How many reads were asked for. An entry is met at this count, so a read asked for since
    /// has a higher number, whatever the clock shows at either.
    pub(super) reads: u64,
    /// The count at which this app value first met each entry held on the feed, by `seq`.
    met: BTreeMap<u64, u64>,
    /// The last request of each kind made of each counterparty.
    open: HashMap<([u8; 32], Asked), OpenAsk>,
    /// The reads of counterparties' directories that are out, or whose answer a try keeps, as long
    /// as the app learnt nothing else of that directory.
    directory_reads: Vec<OpenDirectory>,
    /// Marks the requests this app value made.
    pub(super) load: Arc<()>,
    /// How each counterparty's last read ended, for as long as its copy counts, or a sender
    /// asked in vain is awaited.
    ended: HashMap<[u8; 32], EndedRead>,
    /// The senders whose entries wait for a copy to be judged by.
    awaited: BTreeMap<[u8; 32], AwaitedSender>,
    /// The entries stored locally that wait for one, by local ID.
    stored: BTreeMap<u64, AwaitingEntry>,
    /// The last sender noted for an entry stored locally ([`App::await_stored_senders`]).
    stored_noted: [u8; 32],
    /// A copy came that the next read can judge an entry by, or none is to come any more that
    /// a restored app waits for.
    to_judge: bool,
    /// The same for copies that came before the walk of the feed under way began, by one read or
    /// several that go on from each other. It meets every entry they may judge by its end, and
    /// they count until then.
    walk_judges: bool,
    /// The waits for the feed handed out ([`super::FeedWait`]).
    waits: Mutex<Vec<Weak<WaitEnd>>>,
    /// What the last read left of its page, for the next one.
    pub(super) page: Option<KeptPage>,
}

/// A page of the feed that the next read takes in place of a new request: the only page of a
/// read that left an entry waiting for its sender, which is judged again once the sender's
/// document came, or the rest of a page that a read stopped inside, which goes on. In memory
/// alone.
pub(super) struct KeptPage {
    pub(super) page: FeedPage,
    pub(super) source: PageSource,
    /// What the checks of the whole page found when it came, for the rest of one; `None` for a
    /// page to judge again.
    pub(super) rest: Option<PageCheck>,
    /// Where the walk goes on.
    after: u64,
    /// The cursor after it.
    cursor: Position,
    /// The number of its read (`App::feed.reads_begun()`).
    read: u64,
    /// What that read covered, noted once the next begins.
    coverage: Option<Arc<ReadCoverage>>,
}

/// What a page of the feed was asked for under, noted before any of its items: one of them may
/// change it. An item that moves the generation the app follows changes the document with it.
pub(super) struct PageSource {
    /// The version of the own `identity.json`.
    identity: u64,
    /// The hash of the certificate, which decides what the page shows.
    cert: [u8; 32],
    /// The answers so far whose head contradicts an earlier one ([`OwnReads::contradictions`]).
    ///
    /// [`OwnReads::contradictions`]: crate::client::own::OwnReads::contradictions
    contradictions: u64,
    /// The service time the page brought.
    pub(super) time: Option<ServiceTimeSample>,
}

/// What a read of a counterparty's `identity.json` brought.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadEnd {
    /// No copy that could be taken.
    Failed,
    /// A copy older than the one held, by its version or its generation, and that one isn't
    /// fresh: no entry can be judged by either.
    Older,
    /// The newest copy there is, taken so long after it was asked for that it isn't fresh any
    /// more, as when the device slept. The sender is asked again at once. Each such round takes
    /// as long as a copy counts as fresh ([`super::DOC_CACHE_MS`]).
    Aged,
    /// The newest copy there is.
    Taken,
}

struct EndedRead {
    began: ReadBegan,
    end: ReadEnd,
    /// When the last read that also looked for a certificate the fresh copy didn't list
    /// began.
    again_ms: Option<u64>,
}

struct AwaitedSender {
    /// Each waiting entry was tried by the fresh copy held, which doesn't list its certificate.
    /// `None` where one wasn't, so any fresh copy helps, also the one held.
    unlisted: Option<Unlisted>,
    due: Due,
    /// Its number in the line, once it is due.
    came: u64,
    /// The app doesn't keep it as a peer, and gave it no reply grant, so its look-ups are later
    /// work from the start ([`super::turns`]).
    is_stranger: bool,
    /// Its last read was cut short ([`Turn::is_long`]).
    is_long: bool,
}

/// When a sender is to be asked for.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Due {
    /// Once a read of the feed that meets the entry says so.
    #[default]
    No,
    Now,
    /// Still, but only after a read of the feed that meets the entry ([`App::put_off`]).
    AfterRead,
}

/// What helps an entry whose certificate the fresh copy held doesn't list: a newer copy, wherever
/// it came from, or the answer to a read asked for since, by which alone it may be dropped.
#[derive(Clone, Copy)]
struct Unlisted {
    /// The version of that copy.
    version: u64,
    /// The count of reads then ([`PeerRequests::reads`]).
    asked: u64,
}

struct AwaitingEntry {
    /// The count at which this app value met it.
    met: u64,
    turn: StoredTurn,
}

/// When the reads try an entry stored locally again.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum StoredTurn {
    /// In the round of them all.
    Round,
    /// At the next read, before the round: its sender's document came.
    First,
    /// In the round, but not judged by that document yet: no try since was committed.
    Again,
    /// Not before its sender's document comes. So the entries of senders who don't answer use
    /// up no turn of another's.
    Waits,
}

/// Ends one wait for the feed from outside it.
#[derive(Default)]
pub(super) struct WaitEnd {
    ended: AtomicBool,
    waker: AtomicWaker,
}

impl WaitEnd {
    pub(super) async fn ended(&self) {
        poll_fn(|cx| {
            // Release and acquire are enough: `register` and `wake` change one atomic of the
            // waker, so either `wake` finds this waker or the load sees what came before it.
            self.waker.register(cx.waker());
            if self.ended.load(Ordering::Acquire) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

impl PeerRequests {
    /// `pubky`'s directory is asked for, or was just read for a try that keeps it. Returns the
    /// mark of that read.
    pub(super) fn directory_read(&mut self, pubky: &[u8; 32]) -> Arc<()> {
        let mark = Arc::new(());
        let reads = &mut self.directory_reads;
        reads.retain(|read| read.mark.strong_count() > 0);
        reads.push(OpenDirectory {
            of: *pubky,
            mark: Arc::downgrade(&mark),
            shown: 0,
        });
        mark
    }

    /// Whether the directory at `version`, which the read `mark` stands for brought, is the newest
    /// the app knows of: it learnt nothing else of that directory since the read was asked for,
    /// and no answer showed a newer one.
    pub(super) fn shows_newest(&self, mark: &Arc<()>, version: u64) -> bool {
        let mut reads = self.directory_reads.iter();
        reads.any(|read| {
            std::ptr::eq(read.mark.as_ptr(), Arc::as_ptr(mark)) && version >= read.shown
        })
    }

    /// An answer showed `pubky`'s directory at `version`.
    pub(super) fn directory_shown(&mut self, pubky: &[u8; 32], version: u64) {
        let reads = self.directory_reads.iter_mut();
        for read in reads.filter(|read| read.of == *pubky) {
            read.shown = read.shown.max(version);
        }
    }

    /// The app learnt of `pubky`'s directory: what a read that is still out brings may be older,
    /// whatever its version.
    pub(super) fn directory_learnt(&mut self, pubky: &[u8; 32]) {
        self.directory_reads.retain(|read| read.of != *pubky);
        self.ask_directory_anew(pubky);
    }

    /// Share no request for `pubky`'s directory that is out with a later ask.
    pub(super) fn ask_directory_anew(&mut self, pubky: &[u8; 32]) {
        let open = &mut self.open;
        open.retain(|(of, asked), _| of != pubky || !matches!(asked, Asked::Directory(..)));
    }

    /// The entry at `seq` is met on the feed for the first time.
    pub(super) fn entry_met(&mut self, seq: u64) {
        self.met.insert(seq, self.reads);
    }

    /// The count at which the entry at `seq` was met: now, unless it is known already.
    pub(super) fn met(&mut self, seq: u64) -> u64 {
        *self.met.entry(seq).or_insert(self.reads)
    }

    /// The count at which the entry stored at `id` was met: now, unless it is known already.
    pub(super) fn stored_met(&mut self, id: u64) -> u64 {
        self.store_met(id, self.reads)
    }

    /// The entry stored at `id` was met at the count `met`, unless that is known already.
    pub(super) fn store_met(&mut self, id: u64, met: u64) -> u64 {
        let turn = StoredTurn::Round;
        let entry = AwaitingEntry { met, turn };
        self.stored.entry(id).or_insert(entry).met
    }

    /// Whether a read of `pubky`'s document asked for since the count `met` was answered. The
    /// answer may be a copy older than the one held, which then stays the newest there is.
    pub(super) fn answered_since(&self, pubky: &[u8; 32], met: u64) -> bool {
        self.ended
            .get(pubky)
            .is_some_and(|read| read.end != ReadEnd::Failed && read.began.number > met)
    }

    pub(super) fn turn_of(&self, id: u64) -> StoredTurn {
        self.stored.get(&id).map_or(StoredTurn::Round, |e| e.turn)
    }

    pub(super) fn set_turn(&mut self, id: u64, turn: StoredTurn) {
        if let Some(entry) = self.stored.get_mut(&id) {
            entry.turn = turn;
        }
    }

    /// The entry stored at `id` is tried. One whose turn was first isn't again if that fails,
    /// so it doesn't end every read at the same place, but it counts until a try is committed.
    pub(super) fn try_begins(&mut self, id: u64) {
        let turn = match self.turn_of(id) {
            StoredTurn::First | StoredTurn::Again => StoredTurn::Again,
            StoredTurn::Round | StoredTurn::Waits => StoredTurn::Round,
        };
        self.set_turn(id, turn);
    }

    /// That try was committed, or the entry isn't tried any more.
    pub(super) fn try_ended(&mut self, id: u64) {
        if self.turn_of(id) == StoredTurn::Again {
            self.set_turn(id, StoredTurn::Round);
        }
    }

    /// Forget the entries stored locally that `tried` doesn't hold.
    pub(super) fn keep_stored(&mut self, tried: impl Fn(u64) -> bool) {
        self.stored.retain(|id, _| tried(*id));
    }

    /// A read begins.
    pub(super) fn read_begins(&mut self, last_read: Option<Arc<ReadCoverage>>) {
        if let Some(kept) = &mut self.page {
            kept.coverage = last_read;
        }
    }

    /// The read gets to the entries, from the first one on. It judges what it meets by the
    /// copies that came until now, so they don't end the next wait for the feed again.
    pub(super) fn walk_begins(&mut self) {
        self.walk_judges |= std::mem::take(&mut self.to_judge);
    }

    /// The walk met every entry. One that stops before goes on or begins anew with a later
    /// read, and what it judges by counts on.
    pub(super) fn walk_ends(&mut self) {
        self.walk_judges = false;
    }

    /// The read tried entries stored locally, and left some whose turn is first.
    pub(super) fn stored_tried(&mut self) {
        self.to_judge |= self.stored.values().any(|e| e.turn == StoredTurn::First);
    }

    /// The page kept no longer counts.
    pub(super) fn forget_page(&mut self) {
        self.page = None;
    }

    /// The rest of a page no longer counts (Dispatch wire 7.4.4): the app made a listing, or
    /// what it would judge the rest by is gone.
    pub(super) fn forget_rest(&mut self) {
        self.page.take_if(|page| page.rest.is_some());
    }

    /// Whether the next read judges an entry by a copy that came since the last.
    pub(super) fn to_judge(&self) -> bool {
        self.to_judge
    }

    /// Whether a copy came that no read has judged every entry by yet.
    fn answers_count(&self) -> bool {
        self.to_judge || self.walk_judges
    }

    /// What ends one wait for the feed.
    pub(super) fn new_wait(&self) -> Arc<WaitEnd> {
        let end = Arc::new(WaitEnd::default());
        let mut waits = self.waits.lock().unwrap_or_else(PoisonError::into_inner);
        waits.retain(|wait| wait.strong_count() > 0);
        waits.push(Arc::downgrade(&end));
        end
    }

    fn end_waits(&self) {
        let mut waits = self.waits.lock().unwrap_or_else(PoisonError::into_inner);
        for end in waits.drain(..).filter_map(|wait| wait.upgrade()) {
            end.ended.store(true, Ordering::Release);
            end.waker.wake();
        }
    }

    /// Note how a read of `pubky`'s document ended, once for each read, and once the copy it
    /// brought is committed. A sender whom it could help isn't asked again before a read of
    /// the feed says so, unless the copy aged on the way. The end of a read that began before
    /// the last one noted says nothing new.
    fn note_ended(&mut self, pubky: &[u8; 32], began: ReadBegan, end: ReadEnd, now: u64) {
        self.forget_ended(now);
        let last = self.ended.get(pubky);
        if last.is_some_and(|last| last.began.number >= began.number) {
            return;
        }
        let mut sender = self.awaited.get_mut(pubky);
        let again = sender
            .as_ref()
            .and_then(|sender| Some(sender.unlisted?.asked));
        let again_ms = again
            .filter(|since| began.number > *since)
            .map(|_| began.at_ms)
            .or(last.and_then(|last| last.again_ms));
        if let Some(sender) = &mut sender
            && end != ReadEnd::Aged
            && again.is_none_or(|since| began.number > since)
        {
            sender.due = Due::No;
        }
        let ended = EndedRead {
            began,
            end,
            again_ms,
        };
        self.ended.insert(*pubky, ended);
    }

    /// How many senders are awaited, entries stored locally and held on the feed are known, and
    /// ends of reads are kept.
    #[cfg(test)]
    pub(super) fn sizes(&self) -> [usize; 4] {
        [
            self.awaited.len(),
            self.stored.len(),
            self.met.len(),
            self.ended.len(),
        ]
    }

    fn forget_ended(&mut self, now: u64) {
        let awaited = &self.awaited;
        self.ended.retain(|pubky, read| {
            now.saturating_sub(read.began.at_ms) < super::DOC_CACHE_MS
                || (read.end != ReadEnd::Taken && awaited.contains_key(pubky))
        });
    }

    /// The senders to be asked now that aren't being asked already.
    pub(super) fn waiting(&self) -> impl Iterator<Item = Waiting> {
        let is_asked = |pubky: &[u8; 32]| {
            let open = self.open.get(&(*pubky, Asked::Identity));
            open.is_some_and(|ask| ask.read.upgrade().is_some())
        };
        let awaited = self.awaited.iter();
        let due = awaited.filter(move |(pubky, sender)| sender.due == Due::Now && !is_asked(pubky));
        due.map(|(pubky, sender)| Waiting {
            turn: self.look_up_turn(pubky, sender),
            came: sender.came,
        })
    }

    /// What the look-up of `sender` goes by. Its server isn't known: it is the host that finds
    /// somebody's Homeserver.
    fn look_up_turn(&self, pubky: &[u8; 32], sender: &AwaitedSender) -> Turn {
        Turn {
            work: (WorkKind::Sender, *pubky),
            server: None,
            later: sender.is_stranger || sender.is_long || self.failed_last(pubky),
            turn_ms: TURN_MS,
            is_long: sender.is_long,
            at_once: false,
        }
    }

    /// Whether the last read of `pubky`'s document failed.
    fn failed_last(&self, pubky: &[u8; 32]) -> bool {
        let last = self.ended.get(pubky);
        last.is_some_and(|read| read.end == ReadEnd::Failed)
    }

    /// Whether `pubky` is a sender to be asked now, or being asked.
    fn is_due(&self, pubky: &[u8; 32]) -> bool {
        let sender = self.awaited.get(pubky);
        sender.is_some_and(|sender| sender.due == Due::Now)
    }

    /// Whether an entry stored locally is still to be judged by its sender's document, which
    /// came: the try that went first for it failed.
    fn tries_again(&self) -> bool {
        self.stored.values().any(|e| e.turn == StoredTurn::Again)
    }

    /// Whether a sender is to be asked, or being asked, whose last read wasn't in vain.
    fn asks_first(&self) -> bool {
        let last = |pubky| self.ended.get(pubky).map(|read| read.end);
        let in_vain = |pubky| matches!(last(pubky), Some(ReadEnd::Failed | ReadEnd::Older));
        let mut awaited = self.awaited.iter();
        awaited.any(|(pubky, sender)| sender.due != Due::No && !in_vain(pubky))
    }

    /// Whether `sender`'s entries can be tried by the fresh copy held, of `version`.
    fn helps(&self, pubky: &[u8; 32], sender: &AwaitedSender, version: u64) -> bool {
        sender.unlisted.is_none_or(|unlisted| {
            version > unlisted.version || self.answered_since(pubky, unlisted.asked)
        })
    }
}

/// One turn of [`drive_peers`] with the app.
#[must_use = "the answers it carries are lost unless it is run"]
#[derive(Default)]
pub struct PeerTurn {
    answers: Vec<(PeerWork, StepAnswer)>,
}

impl std::fmt::Debug for PeerTurn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PeerTurn({} answers)", self.answers.len())
    }
}

impl PeerTurn {
    /// Take the answers that came, and give what to ask next. Each step takes its work off the
    /// list, for a request or for good, so the turn ends once none is left to begin. A request's
    /// time runs only from its first poll, so none of those the turn gave can be late yet.
    ///
    /// # Errors
    ///
    /// As [`App::peer_step`]. An answer not taken is asked for again.
    pub async fn run(self, app: &mut App) -> Result<Vec<(PeerWork, StepAsk)>, AppError> {
        let mut asks = Vec::new();
        for (work, answer) in self.answers {
            let next = app.peer_step(&work, Some(answer)).await?;
            asks.extend(next.map(|ask| (work, ask)));
        }
        // Some need no request any more and leave their places to others.
        loop {
            let due = app.work_due();
            if due.is_empty() {
                return Ok(asks);
            }
            for work in due {
                let first = app.peer_step(&work, None).await?;
                asks.extend(first.map(|ask| (work, ask)));
            }
        }
    }
}

/// Ask other people's servers for everything the app needs of them now, as many at the same
/// time as [`App::work_due`] allows, and take the answers as they come. It ends when nothing
/// is left to ask, so with the slowest answer.
///
/// `run` gives a turn the app: it locks the app, or sends the turn to the task that owns it,
/// and runs it there with [`PeerTurn::run`]. The app is free between the turns. The function
/// starts no task and holds no timer: the host runs it beside its other work, best in a task
/// of its own, after each [`App::receive`] that leaves [`App::work_due`] something,
/// and after each [`App::flush_outbox_apart`] and [`App::flush_message_apart`]. Another one
/// may still run then: no counterparty is asked twice at the same time, and what is due to one
/// that is being asked goes with that.
///
/// ```text
/// drive_peers(|turn| async { turn.run(&mut *app.lock().await).await }).await?;
/// ```
///
/// # Errors
///
/// Those of `run`. What was being asked is dropped, and due again.
pub async fn drive_peers<F, Fut>(mut run: F) -> Result<(), AppError>
where
    F: FnMut(PeerTurn) -> Fut,
    Fut: Future<Output = Result<Vec<(PeerWork, StepAsk)>, AppError>>,
{
    let mut asked = FuturesUnordered::new();
    let mut turn = PeerTurn::default();
    loop {
        let mut running = pin!(run(turn));
        turn = PeerTurn::default();
        // The requests go on while the turn waits for the app.
        let asks = loop {
            match select(running.as_mut(), asked.next()).await {
                Either::Left((asks, _)) => break asks?,
                Either::Right((Some(answer), _)) => turn.answers.push(answer),
                Either::Right((None, running)) => break running.await?,
            }
        };
        asked.extend(
            asks.into_iter()
                .map(|(work, ask)| async move { (work, ask.ask().await) }),
        );
        if turn.answers.is_empty() {
            match asked.next().await {
                Some(answer) => turn.answers.push(answer),
                None => return Ok(()),
            }
        }
    }
}

impl App {
    /// Keep the only page the read under way got, if a sender is awaited: what lies past the
    /// cursor, as a new request would show it now.
    pub(super) fn keep_page(&mut self, page: FeedPage, source: PageSource) {
        if self.peer_requests.awaited.is_empty() {
            return;
        }
        self.keep_past(page, source, None, self.cursor().seq);
    }

    /// What a page asked for now is asked for under, its service time aside.
    pub(super) fn page_source(&self) -> PageSource {
        PageSource {
            identity: self.state.own_doc.version(),
            cert: self.state.cert.hash(),
            contradictions: self.contradictions(),
            time: None,
        }
    }

    fn contradictions(&self) -> u64 {
        let reads = self.client.own_reads.as_ref();
        reads.map_or(0, |reads| reads.contradictions())
    }

    /// Keep what the read under way leaves of the page it stops inside, past the position
    /// `after`, with what the checks of the page found. The feed isn't read to its end with it,
    /// whatever the page said (Dispatch wire 7.4.4).
    pub(super) fn keep_rest(
        &mut self,
        mut page: FeedPage,
        source: PageSource,
        checked: PageCheck,
        after: u64,
    ) {
        page.more = true;
        // The gap was told, and what it owes noted, when the page came.
        let checked = PageCheck {
            gap: None,
            ..checked
        };
        self.keep_past(page, source, Some(checked), after);
    }

    fn keep_past(
        &mut self,
        mut page: FeedPage,
        source: PageSource,
        rest: Option<PageCheck>,
        after: u64,
    ) {
        page.items.retain(|item| item.seq() > after);
        self.peer_requests.page = Some(KeptPage {
            page,
            source,
            rest,
            after,
            cursor: self.cursor(),
            read: self.feed.reads_begun(),
            coverage: None,
        });
    }

    /// The page the read before this one kept, for this read alone, whose walk goes on after
    /// `after`: if the walk and the cursor stand where that read left them and the page's
    /// service time still counts as fresh. The page brings that time with it, as old as it is
    /// ([`App::fresh_service_time`]), and what that read covered.
    ///
    /// - **A page to judge again:** only if a copy came to judge an entry by, and the service's
    ///   head the app knows didn't move since.
    /// - **The rest of a page:** only under the own `identity.json` and certificate the page was
    ///   asked for under, and with no listing owed. One made since dropped it
    ///   ([`PeerRequests::forget_rest`]). The app's own writes since don't count against it: a
    ///   write between two items of one page doesn't either, and each item is judged against
    ///   what the app holds by then. An honest one lies past the page. After an own-write
    ///   proof for a position the page covers or a head there it showed no item for, the app
    ///   asks: the checks of the new page tell a rollback before anything more is handled
    ///   (Dispatch wire 7.4.4).
    /// - **Either:** only while no answer to any request of the app since, a refusal or one
    ///   beside the feed too, carried a head older than the newest one seen, or a later one
    ///   where the page showed no chain item.
    ///
    /// A restore, until its check of the held cursor is settled and the feed was read to its
    /// end after a cursor move (Dispatch wire 7.4.4), and an app whose devices share its cursor
    /// always ask. A page to judge again isn't taken by a restored app at all.
    pub(super) async fn take_page(&mut self, after: u64) -> Result<Option<KeptPage>, AppError> {
        let Some(kept) = self.peer_requests.page.take() else {
            return Ok(None);
        };
        let Some(chain) = self.state.chain.as_ref() else {
            return Ok(None);
        };
        let check = self.state.restore_cursor;
        let stands = match &kept.rest {
            None => {
                self.peer_requests.answers_count()
                    && chain.newest == Some(kept.page.head)
                    && check.is_none()
            }
            Some(_) => {
                kept.source.identity == self.state.own_doc.version()
                    && kept.source.cert == self.state.cert.hash()
                    && !chain.may_contradict(kept.page.scanned_through)
                    && check.is_none_or(|check| check.verdict.is_some())
                    && !self.listing_owed().await?
            }
        };
        let usable = stands
            && kept.source.contradictions == self.contradictions()
            && self.is_fresh(kept.source.time.as_ref())
            && kept.read.wrapping_add(1) == self.feed.reads_begun()
            && kept.after == after
            && kept.cursor == self.cursor()
            && chain.restore.is_none()
            && !self.state.restore_page_owed
            && !self.state.device.multi_device;
        if !usable {
            return Ok(None);
        }
        self.time_fresh_at = self
            .time_fresh_at
            .take()
            .or_else(|| kept.source.time.clone());
        self.last_collection_read.clone_from(&kept.coverage);
        Ok(Some(kept))
    }

    /// The request for `asked` of `pubky` under way, with when it was made: now for one that
    /// nobody polled yet. One that has its answer, or was given out over 10 minutes ago, isn't
    /// under way: what it brings may be too old (Dispatch spec 4.3).
    pub(super) fn open_ask(&self, pubky: &[u8; 32], asked: &Asked) -> Option<(PeerAsk, u64)> {
        let open = self.peer_requests.open.get(&(*pubky, asked.clone()))?;
        let read = open.read.upgrade()?;
        let age = self.now().checked_sub(open.began_ms)?;
        let under_way = read.peek().is_none() && age < identity::DOC_CACHE_MS;
        let made_ms = open.polled_ms.get().copied();
        under_way.then(|| (PeerAsk::new(read), made_ms.unwrap_or_else(|| self.now())))
    }

    /// Share no request for `pubky`'s `identity.json` that began before now, at its Homeserver
    /// or its Dispatch, with a later ask. Those who hold one still get its answer. The
    /// request for another file stays shared, and so does the one for the directory, which is
    /// asked for under the version of the document held.
    pub(super) fn ask_identity_anew(&mut self, pubky: &[u8; 32]) {
        let open = &mut self.peer_requests.open;
        let other = |asked: &Asked| matches!(asked, Asked::File(_) | Asked::Directory(..));
        open.retain(|(of, asked), _| of != pubky || other(asked));
    }

    /// The request for `asked` of `pubky`: the one under way, or else `request`, a new one, which
    /// ends with a first turn if it `is_short`. The app asks a counterparty's Homeserver or
    /// Dispatch for a document nowhere else.
    pub(super) fn share_ask(
        &mut self,
        pubky: &[u8; 32],
        asked: Asked,
        request: BoxFuture<'static, PeerRead>,
        is_short: bool,
    ) -> PeerAsk {
        if let Some((ask, _)) = self.open_ask(pubky, &asked) {
            return ask;
        }
        let began_ms = self.now();
        let polled_ms = Arc::new(OnceLock::new());
        let (clock, polled) = (Arc::clone(&self.env.clock), Arc::clone(&polled_ms));
        let request: BoxFuture<'static, PeerRead> = Box::pin(async move {
            polled.get_or_init(|| clock.now_ms());
            request.await
        });
        let read = request.shared();
        let open = &mut self.peer_requests.open;
        open.retain(|_, ask| ask.read.upgrade().is_some());
        if let Some(weak) = read.downgrade() {
            let ask = OpenAsk {
                read: weak,
                began_ms,
                polled_ms,
                is_short,
            };
            open.insert((*pubky, asked), ask);
        }
        PeerAsk::new(read)
    }

    /// The read of `pubky`'s `identity.json` from its Homeserver, which ends after `limit_ms`.
    pub(super) fn ask_identity(&mut self, pubky: &[u8; 32], limit_ms: Option<u64>) -> PeerAsk {
        let homeserver = Arc::clone(&self.env.homeserver);
        let clock = Arc::clone(&self.env.clock);
        let load = Arc::downgrade(&self.peer_requests.load);
        self.peer_requests.reads += 1;
        let number = self.peer_requests.reads;
        let of = *pubky;
        let is_short = limit_ms.is_some_and(|limit_ms| limit_ms < READ_LIMIT_MS);
        let request = async move {
            let at_ms = clock.now_ms();
            let read = identity::read_homeserver(homeserver.as_ref(), &of, limit_ms).await;
            let timed_out = matches!(read, Err(AppError::Transport(TransportError::Timeout)));
            PeerRead::Identity(Box::new(IdentityRead {
                pubky: of,
                began: ReadBegan {
                    number,
                    load,
                    at_ms,
                },
                copy: read.ok().flatten(),
                cut: is_short && timed_out,
            }))
        };
        // A whole read shares none that ends with a turn.
        if !is_short {
            let open = &mut self.peer_requests.open;
            open.retain(|(of, asked), ask| {
                of != pubky || *asked != Asked::Identity || !ask.is_short
            });
        }
        self.share_ask(pubky, Asked::Identity, Box::pin(request), is_short)
    }

    /// The read of the file at `path` on `pubky`'s Homeserver, such as an app record (Dispatch
    /// spec 4.2), as a request that runs without the app ([`PeerAnswer::file`]). The caller
    /// checks what it brings.
    pub fn ask_file(&mut self, pubky: &[u8; 32], path: String) -> PeerAsk {
        let homeserver = Arc::clone(&self.env.homeserver);
        let clock = Arc::clone(&self.env.clock);
        let (of, asked) = (*pubky, Asked::File(path.clone()));
        let request = async move {
            let began_ms = clock.now_ms();
            let bytes = homeserver.get(of, path, None).await;
            PeerRead::File(FileRead {
                began_ms,
                ended_ms: clock.now_ms(),
                bytes,
            })
        };
        self.share_ask(pubky, asked, Box::pin(request), false)
    }

    /// The counterparties whose servers are to be asked for something now, from memory alone:
    /// each sender a read of the feed, or the load, found an entry waiting for, and each
    /// recipient a call asked to send to, unless it is being asked already. A request to a
    /// recipient's Dispatch that is older than the transport lets one get
    /// ([`crate::transport::Transport::limit_ms`]), as after the device slept, doesn't count:
    /// its answer, should it still come, is as good as lost once another is made. Empty for an
    /// app that is stopped. The host takes them up with [`App::peer_step`], one by one and
    /// independent of each other, or has [`drive_peers`] do it.
    ///
    /// No more are listed than makes [`PEERS_ASKED_AT_ONCE`] with those being asked, at most
    /// half of them at one Dispatch, but for a recipient the host sends to at once
    /// ([`App::flush_message_at_once`]). The rest wait for their turn: the host looks again after
    /// each answer. While somebody waits, whoever is asked longer than their turn lasts gives way,
    /// so a crowd of servers that never answer holds nobody up for long. This call decides who,
    /// so a host that has work due calls it, also when it starts nothing now.
    ///
    /// Whoever is listed keeps their place in the list until the host takes them up, and may keep
    /// others off it. So a host that leaves somebody out, as by a rule of its own, calls
    /// [`App::put_off`] for them, and then this again.
    ///
    /// [`PEERS_ASKED_AT_ONCE`]: super::PEERS_ASKED_AT_ONCE
    #[must_use]
    pub fn work_due(&self) -> Vec<PeerWork> {
        if self.refuse_when_stopped().is_err() {
            return Vec::new();
        }
        let work = |(kind, contact): Work| PeerWork {
            kind,
            contact,
            unreached: match kind {
                WorkKind::Sender => self.peer_requests.failed_last(&contact),
                WorkKind::Lane => self.lanes.unreached(&contact),
            },
        };
        self.next_turns().into_iter().map(work).collect()
    }

    /// One step of `work`: with no `answer`, what to ask for it, and with the answer to that,
    /// take it. `None` when nothing is left to ask. No step makes a request to a
    /// counterparty's server: the host makes it with [`StepAsk::ask`] while the app is free,
    /// and gives the answer to the next step. One that never gives it, dropped ask included,
    /// finds the work due again.
    ///
    /// # Errors
    ///
    /// An alarm, a refusal of a stopped app or a store failure. The work is put off then
    /// ([`App::put_off`]).
    pub async fn peer_step(
        &mut self,
        work: &PeerWork,
        answer: Option<StepAnswer>,
    ) -> Result<Option<StepAsk>, AppError> {
        Box::pin(async move {
            let step = self.take_step(work, answer).await;
            if step.is_err() {
                self.put_off(work);
            }
            step
        })
        .await
    }

    async fn take_step(
        &mut self,
        work: &PeerWork,
        answer: Option<StepAnswer>,
    ) -> Result<Option<StepAsk>, AppError> {
        self.ready_local().await?;
        self.refuse_when_stopped()?;
        match answer.map(|answer| answer.kind) {
            Some(Stepped::Sender(answer, _mark)) => {
                let read = answer.identity()?;
                if read.cut {
                    self.sender_gave_way(&work.contact);
                }
                self.take_identity(read).await?;
                Ok(None)
            }
            Some(Stepped::Lane(lane, answer)) => self.lane_turn(lane, answer).await,
            None => match work.kind {
                WorkKind::Sender => self.ask_sender(&work.contact).await,
                WorkKind::Lane => self.open_lane(&work.contact).await,
            },
        }
    }

    /// Leave `work` for later, whatever the clock says: its messages stay in the outbox, and
    /// the next [`App::flush_outbox`] or [`App::flush_outbox_apart`] makes them due again, as
    /// does the first one after a load; a sender is due again once a read of the feed meets an
    /// entry of theirs, and after a load, and until then counts as still to be asked
    /// ([`App::awaits_first_answers`]). Its place is free for others at once. An answer still
    /// under way for its lane counts for nothing any more. For a host that can't go on with it
    /// now, or doesn't take it up, since [`App::work_due`] would list it again at once.
    pub fn put_off(&mut self, work: &PeerWork) {
        self.places.leave((work.kind, work.contact));
        match work.kind {
            WorkKind::Lane => self.lanes.close(&work.contact),
            WorkKind::Sender => {
                if let Some(sender) = self.peer_requests.awaited.get_mut(&work.contact)
                    && sender.due == Due::Now
                {
                    sender.due = Due::AfterRead;
                }
            }
        }
    }

    /// The messages a call asked to send whose try hasn't ended yet, from memory alone. A host
    /// that waits for some of them looks after each step. Empty for an app that is stopped.
    #[must_use]
    pub fn messages_to_send(&self) -> BTreeSet<String> {
        if self.refuse_when_stopped().is_err() {
            return BTreeSet::new();
        }
        self.lanes.messages().map(str::to_owned).collect()
    }

    /// [`App::receive`] for a host that makes no request to others itself: it asks for the
    /// senders the read awaits with [`drive_peers`], and reads once more if an entry can then
    /// be judged. After a read that stopped ([`ReceiveReport::stopped`]) it asks them too, but
    /// leaves their entries to the next read. After one with more to do at once
    /// ([`ReceiveReport::more`]), stopped or not, it asks nobody: the host calls it again
    /// without waiting, and they are asked then. It holds the app until the last of them answered
    /// or failed, so a host that uses the app for anything else meanwhile calls
    /// [`App::receive`] and [`drive_peers`].
    /// The report is that of both reads: the events of both, an entry the second met again
    /// told once, the worse of what they said of the held cursor, and where the second ended.
    ///
    /// # Errors
    ///
    /// As [`App::receive`]. The events of a first read that went well stay queued
    /// ([`App::take_events`]).
    pub async fn receive_and_look_up(
        &mut self,
        wait: Option<u32>,
    ) -> Result<ReceiveReport, AppError> {
        Box::pin(async move {
            let mut report = self.read_into_queue(wait, None).await?;
            report.more |= report.page_kept;
            if report.senders_awaited == 0 || report.more {
                report.events = self.take_events();
                return Ok(report);
            }
            self.drive_held(WorkKind::Sender).await?;
            // A read that stopped stops there again, whatever the senders answered. The next
            // one judges their entries, each in its place on the feed.
            if self.peer_requests.to_judge() && !report.stopped {
                // The second read tells again what it still holds. If it fails, the events of
                // the first stay queued as they are.
                let told = self.events.pending().len();
                let mut both = self.read_feed(None, None).await?.after(&report);
                let mut index = 0;
                both.events.retain(|event| {
                    index += 1;
                    index > told || !matches!(event, AppEvent::Held { .. })
                });
                return Ok(both);
            }
            report.senders_awaited = self.senders_awaited();
            report.events = self.take_events();
            Ok(report)
        })
        .await
    }

    /// Go on with the lane to `to` with this app held, until the try of `msg_id` ended, somebody
    /// else has the lane, or its next turn can't begin yet. What is still due there then waits for
    /// [`drive_peers`] or the next flush.
    pub(super) async fn drive_message(
        &mut self,
        to: [u8; 32],
        msg_id: &str,
    ) -> Result<(), AppError> {
        let work = PeerWork {
            kind: WorkKind::Lane,
            contact: to,
            unreached: false,
        };
        if self.places.is_open((WorkKind::Lane, to), self.now()) {
            return Ok(());
        }
        let mut answer = None;
        while self.lanes.messages().any(|id| id == msg_id) {
            let begins = answer.is_none();
            answer = match self.peer_step(&work, answer).await? {
                Some(ask) => Some(ask.ask().await),
                None if begins => break,
                None => None,
            };
        }
        Ok(())
    }

    /// Whether an entry may still be judged once its sender answers: a sender is to be asked, or
    /// being asked, and wasn't asked in vain the last time, or an answer came that the next
    /// read judges by, or a stored entry's first try by one failed and none was committed since.
    /// After a restore a host is caught up only once a read reached the end of the feed and this
    /// is `false`: until then such an entry may be the very one the restored protocol has to
    /// know of before it goes on (Dispatch spec 12.4).
    ///
    /// A sender who can't be read, or whose server gives an older copy than the one held, holds
    /// this up for that one request, and once more after a load, though
    /// [`ReceiveReport::senders_awaited`] goes on to count them. In reconcile mode the end of the
    /// last such request ends the wait for the feed too ([`super::Woken::Ready`]), so the next
    /// read comes at once. A dropped [`StepAsk`] is due again, as after any read. A sender is
    /// asked at most once a minute for a certificate their fresh copy doesn't list, and doesn't
    /// count here in between, not for a newer message either. `false` for an app that is stopped.
    /// From memory alone.
    #[must_use]
    pub fn awaits_first_answers(&self) -> bool {
        let requests = &self.peer_requests;
        self.refuse_when_stopped().is_ok()
            && (requests.answers_count() || requests.tries_again() || requests.asks_first())
    }

    /// [`PeerRequests::note_ended`]. The last of those a restored app waits for has the next
    /// read come at once, also without an answer. The end of a read another app value asked for is
    /// never noted: its number says nothing of what this one met, so it judges no entry, nor
    /// does it stand for asking the sender once.
    pub(super) fn peer_read_ended(&mut self, pubky: &[u8; 32], began: ReadBegan, end: ReadEnd) {
        if !self.asked_here(&began.load) {
            return;
        }
        let waited = self.peer_requests.asks_first();
        let now = self.now();
        let requests = &mut self.peer_requests;
        requests.note_ended(pubky, began, end, now);
        if waited && !requests.asks_first() && self.reconcile_mode() {
            self.peer_requests.to_judge = true;
            self.peer_requests.end_waits();
        }
    }

    /// How many senders are to be asked, or being asked: none for an app that is stopped
    /// ([`App::work_due`]).
    pub(super) fn senders_awaited(&self) -> usize {
        if self.refuse_when_stopped().is_err() {
            return 0;
        }
        let awaited = self.peer_requests.awaited.values();
        awaited.filter(|sender| sender.due != Due::No).count()
    }

    /// Forget what no entry waits for any more, however the entries left: an awaited sender
    /// has one held on the feed or stored locally. Nothing after a call that failed: the
    /// entries it took out in memory alone are there again once the state is loaded.
    pub(super) fn forget_unawaited(&mut self) {
        if self.needs_reload() {
            return;
        }
        let now = self.now();
        let state = &self.state;
        let requests = &mut self.peer_requests;
        requests.met.retain(|seq, _| state.held.contains_key(seq));
        requests.keep_stored(|id| state.parked.contains_key(&id));
        let held = state.held.iter();
        let held = held.filter(|(seq, _)| !state.seen.contains(seq));
        let stored = requests.stored.iter();
        let stored = stored.filter(|(_, entry)| entry.turn == StoredTurn::Waits);
        let senders: BTreeSet<[u8; 32]> = held
            .map(|(_, held)| held.sender)
            .chain(stored.filter_map(|(id, _)| Some(state.parked.get(id)?.sender)))
            .collect();
        requests.awaited.retain(|pubky, _| senders.contains(pubky));
        requests.forget_ended(now);
        let judged = requests.awaited.is_empty() && !requests.to_judge;
        if judged && requests.page.as_ref().is_some_and(|p| p.rest.is_none()) {
            requests.forget_page();
        }
    }

    /// [`drive_peers`] for one kind of work with this app held, so no other call goes on
    /// meanwhile. Boxed where it is made, as `receive_inner` says.
    pub(super) fn drive_held(&mut self, only: WorkKind) -> BoxFuture<'_, Result<(), AppError>> {
        /// The app of a call, which the host may drop.
        struct Held<'a>(&'a mut App);
        impl Drop for Held<'_> {
            fn drop(&mut self) {
                self.0.places.only = None;
            }
        }
        Box::pin(async move {
            self.places.only = Some(only);
            let app = &TurnLock::new(Held(self));
            drive_peers(|turn| async move { turn.run(&mut *app.lock().await.0).await }).await
        })
    }

    /// The ask for the sender `pubky`, whose entries wait. None for one there is no copy to
    /// take of, one just looked up, and one a copy came of since.
    async fn ask_sender(&mut self, pubky: &[u8; 32]) -> Result<Option<StepAsk>, AppError> {
        let requests = &self.peer_requests;
        let sender = requests.awaited.get(pubky);
        let Some(sender) = sender.filter(|sender| sender.due == Due::Now) else {
            return Ok(None);
        };
        let turn = requests.look_up_turn(pubky, sender);
        if !self.stays_unchecked(pubky).await? {
            let fresh = self.fresh_sender_doc(pubky).await?;
            let fresh = fresh.map(|doc| doc.version());
            let helped = fresh.is_some_and(|version| requests.helps(pubky, sender, version));
            if !helped && self.just_looked_up(pubky, self.now()) != Some(true) {
                if !self.may_start(turn.work) {
                    return Ok(None);
                }
                if let Some(sender) = self.peer_requests.awaited.get_mut(pubky) {
                    sender.is_long = false;
                }
                let mark = self.places.take(turn, self.now());
                let limit_ms = self.read_limit_ms(&mark);
                let kind = StepKind::Sender(self.ask_identity(pubky, Some(limit_ms)), mark);
                return Ok(Some(StepAsk { kind }));
            }
            self.sender_read(pubky, fresh, false);
        }
        if let Some(sender) = self.peer_requests.awaited.get_mut(pubky) {
            sender.due = Due::No;
        }
        Ok(None)
    }

    /// The look-up of `pubky` had to end with its turn. A sender still awaited is due again, behind
    /// those that wait and for a whole read.
    fn sender_gave_way(&mut self, pubky: &[u8; 32]) {
        let came = self.lanes.comes();
        if let Some(sender) = self.peer_requests.awaited.get_mut(pubky) {
            (sender.came, sender.is_long) = (came, true);
        }
    }

    /// The entries stored locally at `ids` still wait for their senders: note those senders for
    /// this read, at most [`PARKED_RETRIES_PER_READ`] besides those still to be asked. The next
    /// read goes on after the last one and round again, so senders who don't answer aren't all
    /// asked again at every read.
    pub(super) async fn await_stored_senders(&mut self, ids: &[u64]) -> Result<(), AppError> {
        let requests = &self.peer_requests;
        let stored = ids.iter().filter_map(|id| self.state.parked.get(id));
        let senders: BTreeSet<[u8; 32]> = stored
            .map(|entry| entry.sender)
            .filter(|sender| !requests.is_due(sender))
            .collect();
        let last = requests.stored_noted;
        let turn: Vec<[u8; 32]> = senders
            .range((Bound::Excluded(last), Bound::Unbounded))
            .chain(senders.range(..=last))
            .take(PARKED_RETRIES_PER_READ)
            .copied()
            .collect();
        for sender in turn {
            self.peer_requests.stored_noted = sender;
            let awaited = self.peer_requests.awaited.get(&sender);
            let unlisted = awaited.and_then(|sender| Some(sender.unlisted?.version));
            self.await_sender(&sender, unlisted).await?;
        }
        Ok(())
    }

    /// Whether the app keeps `pubky` as a peer, or gave them a reply grant (Dispatch spec 7). A
    /// restored row nothing verified since doesn't count (Dispatch spec 12.4).
    pub(super) async fn knows(&self, pubky: &[u8; 32]) -> Result<bool, AppError> {
        let reader = self.reader();
        Ok(
            verified_row(&reader, false, pubky).await?
                || verified_row(&reader, true, pubky).await?,
        )
    }

    /// Whether no look-up is due for the entries of `pubky`: it was seen equivocating, and was
    /// looked up as lately as any copy is used without another read (Dispatch spec 11).
    async fn stays_unchecked(&self, pubky: &[u8; 32]) -> Result<bool, AppError> {
        Ok(self.has_equivocated(pubky).await? && !self.read_is_due(pubky).await?)
    }

    /// Note that an entry waits for `pubky`'s document (Dispatch spec 8.2): one with no fresh
    /// copy is asked for at once, and one whose fresh copy doesn't list the entry's certificate
    /// (`unlisted`, that copy's version) at most once per [`SENDER_REREAD_MS`].
    pub(super) async fn await_sender(
        &mut self,
        pubky: &[u8; 32],
        unlisted: Option<u64>,
    ) -> Result<(), AppError> {
        if self.stays_unchecked(pubky).await? {
            self.peer_requests.awaited.remove(pubky);
            return Ok(());
        }
        let now = self.now();
        let lately = |read: &EndedRead| {
            read.again_ms
                .and_then(|began| now.checked_sub(began))
                .is_some_and(|age| age < SENDER_REREAD_MS)
        };
        let due = if unlisted.is_some() {
            !self.peer_requests.ended.get(pubky).is_some_and(lately)
        } else {
            self.just_looked_up(pubky, now) != Some(true)
        };
        let asked = self.peer_requests.reads;
        let unlisted = unlisted.map(|version| Unlisted { version, asked });
        if !self.peer_requests.awaited.contains_key(pubky) {
            let new = AwaitedSender {
                unlisted,
                due: Due::No,
                came: 0,
                is_stranger: !self.knows(pubky).await?,
                is_long: false,
            };
            self.peer_requests.awaited.insert(*pubky, new);
        }
        let came = self.lanes.comes();
        let Some(sender) = self.peer_requests.awaited.get_mut(pubky) else {
            return Ok(());
        };
        if due && sender.due != Due::Now {
            (sender.due, sender.came) = (Due::Now, came);
        }
        // Another entry may still wait for any fresh copy, as after a load.
        sender.unlisted = unlisted.and(sender.unlisted);
        Ok(())
    }

    /// Note the senders of the entries an earlier run left waiting, once the app is loaded or
    /// restored.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub(super) async fn await_waiting_senders(&mut self) -> Result<(), AppError> {
        let requests = &mut self.peer_requests;
        let mut senders: BTreeSet<[u8; 32]> = BTreeSet::new();
        for (seq, held) in &self.state.held {
            requests.entry_met(*seq);
            if !self.state.seen.contains(seq) {
                senders.insert(held.sender);
            }
        }
        for (id, entry) in &self.state.parked {
            if entry.reason == ParkReason::Unverifiable {
                senders.insert(entry.sender);
                requests.stored_met(*id);
                requests.set_turn(*id, StoredTurn::Waits);
            }
        }
        senders.remove(&self.state.meta.identity);
        for pubky in senders {
            if !self.stays_unchecked(&pubky).await? {
                let sender = AwaitedSender {
                    unlisted: None,
                    due: Due::Now,
                    came: self.lanes.comes(),
                    is_stranger: !self.knows(&pubky).await?,
                    is_long: false,
                };
                self.peer_requests.awaited.insert(pubky, sender);
            }
        }
        Ok(())
    }

    /// `pubky`'s document was read, or is fresh all the same, of the version `fresh`: if its
    /// waiting entries can be tried by it, the next read does, and the waits for the feed end.
    /// `equivocated` until this document: such a sender's entries wait though the sender isn't
    /// awaited ([`App::stays_unchecked`]).
    pub(super) fn sender_read(&mut self, pubky: &[u8; 32], fresh: Option<u64>, equivocated: bool) {
        let requests = &mut self.peer_requests;
        let Some(version) = fresh else { return };
        let waiting = requests.awaited.get(pubky);
        if waiting.is_some_and(|sender| !requests.helps(pubky, sender, version)) {
            return;
        }
        let mut judges = (requests.awaited.remove(pubky).is_some() || equivocated)
            && self
                .state
                .held
                .iter()
                .any(|(seq, held)| held.sender == *pubky && !self.state.seen.contains(seq));
        for (id, entry) in &mut requests.stored {
            let stored = self.state.parked.get(id);
            if entry.turn == StoredTurn::Waits && stored.is_some_and(|e| e.sender == *pubky) {
                entry.turn = StoredTurn::First;
                judges = true;
            }
        }
        if judges {
            requests.to_judge = true;
            requests.end_waits();
        }
    }
}
