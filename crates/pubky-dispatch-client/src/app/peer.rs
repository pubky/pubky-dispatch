//! Requests to other people's servers, made without the app.
//!
//! A counterparty's server may be slow, silent or gone, and that delays only what concerns
//! that counterparty. So such a request is a value: a call on the app gives a [`PeerAsk`],
//! the host makes it while the app is free for its other calls, and a later call takes the
//! [`PeerAnswer`]. Two kinds of work make them:
//!
//! - **A sender's check** reads the sender's `identity.json` from its Homeserver (Dispatch
//!   spec 4.3).
//! - **A counterparty's lane** sends the messages queued for it (`lane.rs`).
//!
//! At most one read of a counterparty's `identity.json` is under way: whoever wants it
//! meanwhile gets the same one ([`App::ask_identity`]). The app knows a request only for as
//! long as somebody holds the ask or its answer, so a host that drops one never keeps the
//! counterparty from being asked again. Nothing of a request is stored.
//!
//! **Who is asked, and when.** [`App::work_due`] lists the counterparties with work to do,
//! [`App::peer_step`] gives the ask for one and takes its answer, [`drive_peers`] does both
//! for all of them. A lane is due once a call of the host asked to send. A sender is due once
//! a read of the feed can't judge an entry of it by the copy held. An answer a waiting entry
//! can be judged by ends the waits for the feed ([`super::FeedWait`]), and the next read
//! judges the entry (Dispatch spec 8.2), from the page the last one got if nothing else
//! changed ([`ReceiveReport::page_kept`]). An answer that brings none does nothing: the next
//! read that meets the entry notes its sender again.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::Poll;

use futures_util::future::{Either, Shared, WeakShared, poll_fn, select};
use futures_util::lock::Mutex as TurnLock;
use futures_util::stream::FuturesUnordered;
use futures_util::task::AtomicWaker;
use futures_util::{FutureExt, StreamExt};
use pubky_dispatch_core::ops::Position;
use pubky_dispatch_core::records::IdentityDoc;

use super::events::ParkReason;
use super::feed::{ReadCoverage, SENDER_REREAD_MS};
use super::lane::{Lane, LaneAnswer, LaneRequest};
use super::{App, AppError, AppEvent, ReceiveReport, ServiceTimeSample, identity};
use crate::client::answers::FeedPage;
use crate::transport::BoxFuture;

type SharedRead = Shared<BoxFuture<'static, IdentityRead>>;

/// How many counterparties [`App::work_due`] lets be asked at the same time, for each kind of
/// work. Those whose last request failed have as many places of their own, so they never take
/// the others'.
pub const PEERS_ASKED_AT_ONCE: usize = 32;

/// A request to a counterparty's server ([`App::peer_step`]): owned, `Send` and `'static`, so
/// the app stays free for other calls while [`PeerAsk::ask`] waits for a server that doesn't
/// answer. One that sends a message holds the app's signing key, as the app does, and never
/// shows it. Dropping it changes nothing in the app, which asks again when the answer is still
/// wanted; a request already made may still have reached the server.
pub struct PeerAsk {
    kind: Asked,
}

enum Asked {
    /// A read of an `identity.json`, for a sender's check.
    Sender(SharedRead),
    /// The next request of a lane, which goes along with it.
    Lane(Box<Lane>, LaneRequest),
}

impl std::fmt::Debug for PeerAsk {
    // Not whom the user writes to.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PeerAsk")
    }
}

impl PeerAsk {
    pub(super) fn of_lane(lane: Box<Lane>, request: LaneRequest) -> Self {
        Self {
            kind: Asked::Lane(lane, request),
        }
    }

    /// Make the request, which takes as long as the host's reader or transport allows. Two
    /// asks for the same `identity.json` read it once, and both get the answer.
    pub async fn ask(self) -> PeerAnswer {
        let kind = match self.kind {
            Asked::Sender(read) => Answered::Sender(read_of(read).await),
            Asked::Lane(lane, request) => Answered::Lane(lane, request.answer().await),
        };
        PeerAnswer { kind }
    }
}

/// What a [`PeerAsk`] came to, for the app to take ([`App::peer_step`]). A document in it is
/// verified with its identity's key, and still goes through the version floor and the
/// equivocation check there.
pub struct PeerAnswer {
    kind: Answered,
}

enum Answered {
    Sender(Box<IdentityAnswer>),
    Lane(Box<Lane>, LaneAnswer),
}

/// What a read of an `identity.json` gave whoever waited for it.
pub(super) struct IdentityAnswer {
    pub(super) read: IdentityRead,
    /// Keeps the read known to the app until the answer is taken.
    _open: SharedRead,
}

/// Wait for `read`.
pub(super) async fn read_of(read: SharedRead) -> Box<IdentityAnswer> {
    Box::new(IdentityAnswer {
        read: read.clone().await,
        _open: read,
    })
}

impl std::fmt::Debug for PeerAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PeerAnswer")
    }
}

/// One read of a counterparty's `identity.json` from its Homeserver.
#[derive(Clone)]
pub(super) struct IdentityRead {
    pub(super) pubky: [u8; 32],
    /// When the read began, app clock.
    pub(super) began_ms: u64,
    /// `None` when it couldn't be read or there is none.
    pub(super) copy: Option<IdentityDoc>,
}

/// A counterparty the app needs something of ([`App::work_due`]).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PeerWork {
    kind: WorkKind,
    contact: [u8; 32],
    unreached: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum WorkKind {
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

    /// Whether the last request to them failed. A host that limits its requests gives these
    /// places of their own, so they never hold up the others.
    #[must_use]
    pub fn unreached(&self) -> bool {
        self.unreached
    }
}

/// What the app keeps in memory of its requests to others.
#[derive(Default)]
pub(super) struct PeerRequests {
    /// The last read of each counterparty's `identity.json` made, while somebody holds it.
    open: HashMap<[u8; 32], WeakShared<BoxFuture<'static, IdentityRead>>>,
    /// How each counterparty's last read ended, for as long as its copy counts, or a sender
    /// who couldn't be read is awaited.
    ended: HashMap<[u8; 32], EndedRead>,
    /// The senders whose entries wait for a copy to be judged by.
    awaited: BTreeMap<[u8; 32], AwaitedSender>,
    /// The entries stored locally that wait for one, by local ID.
    stored: BTreeMap<u64, AwaitingEntry>,
    /// A copy came that the next read can judge an entry by.
    to_judge: bool,
    /// What `to_judge` was as the last read began.
    read_judges: bool,
    /// The waits for the feed handed out ([`super::FeedWait`]).
    waits: Mutex<Vec<Weak<WaitEnd>>>,
    /// The one page of the last read, when a sender is awaited.
    pub(super) page: Option<KeptPage>,
}

/// The page of the feed that left an entry waiting for its sender. The next read judges it
/// again in place of a new request, once the sender's document came.
pub(super) struct KeptPage {
    page: FeedPage,
    /// The cursor after it.
    cursor: Position,
    /// The number of its read ([`App::reads_begun`]).
    read: u64,
    /// The service time it brought.
    time: Option<ServiceTimeSample>,
    /// What that read covered, noted once the next begins.
    coverage: Option<Arc<ReadCoverage>>,
}

#[derive(Clone, Copy)]
struct EndedRead {
    began_ms: u64,
    answered: bool,
    /// When the last read that also looked for a certificate the fresh copy didn't list
    /// began.
    again_ms: Option<u64>,
}

#[derive(Default)]
struct AwaitedSender {
    /// The copy held is fresh but doesn't list an entry's certificate: only a read begun since
    /// then helps. `None` where any fresh copy does.
    begun_since_ms: Option<u64>,
    /// To be asked for now. Otherwise the next read of the feed that meets the entry says so.
    due: bool,
}

struct AwaitingEntry {
    /// Since when it waits, as far as this app value knows.
    since_ms: u64,
    turn: StoredTurn,
}

/// When the reads try an entry stored locally again.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum StoredTurn {
    /// In the round of them all.
    Round,
    /// At the next read, before the round: its sender's document came.
    First,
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
    /// An entry of `pubky` is met for the first time at `now`: a read that ended by then began
    /// before it, also one of the same millisecond.
    pub(super) fn entry_met(&mut self, pubky: &[u8; 32], now: u64) {
        if let Some(read) = self.ended.get_mut(pubky) {
            read.began_ms = read.began_ms.min(now.saturating_sub(1));
        }
    }

    /// Whether a read of `pubky`'s document begun from `since_ms` to `now` was answered: one
    /// begun later was timed before the device clock was set back, and tells nothing. The
    /// answer may be a copy older than the one held, which then stays the newest there is.
    pub(super) fn answered_since(&self, pubky: &[u8; 32], since_ms: u64, now: u64) -> bool {
        self.ended
            .get(pubky)
            .is_some_and(|read| read.answered && (since_ms..=now).contains(&read.began_ms))
    }

    /// Since when the entry stored at `id` waits for its sender's check: `since_ms`, unless it
    /// is known already.
    pub(super) fn stored_since(&mut self, id: u64, since_ms: u64) -> u64 {
        let turn = StoredTurn::Round;
        let entry = AwaitingEntry { since_ms, turn };
        self.stored.entry(id).or_insert(entry).since_ms
    }

    pub(super) fn turn_of(&self, id: u64) -> StoredTurn {
        self.stored.get(&id).map_or(StoredTurn::Round, |e| e.turn)
    }

    pub(super) fn set_turn(&mut self, id: u64, turn: StoredTurn) {
        if let Some(entry) = self.stored.get_mut(&id) {
            entry.turn = turn;
        }
    }

    /// Forget the entries stored locally that `tried` doesn't hold.
    pub(super) fn keep_stored(&mut self, tried: impl Fn(u64) -> bool) {
        self.stored.retain(|id, _| tried(*id));
    }

    /// A read begins. It judges what it meets by the copies that came until now, so only a
    /// part it leaves out keeps the next wait for the feed from waiting: a read that can't
    /// reach the entries doesn't make the host read again at once, over and over.
    pub(super) fn read_begins(&mut self, last_read: Option<Arc<ReadCoverage>>) {
        self.read_judges = std::mem::take(&mut self.to_judge);
        if let Some(kept) = &mut self.page {
            kept.coverage = last_read;
        }
    }

    /// The read goes on where an earlier one stopped, past the entries held before it.
    pub(super) fn read_resumes(&mut self) {
        self.to_judge |= self.read_judges;
    }

    /// The read tried entries stored locally, and left some whose turn is first.
    pub(super) fn stored_tried(&mut self) {
        self.to_judge |= self.stored.values().any(|e| e.turn == StoredTurn::First);
    }

    /// The page kept no longer counts.
    pub(super) fn forget_page(&mut self) {
        self.page = None;
    }

    /// Whether the next read judges an entry by a copy that came since the last.
    pub(super) fn to_judge(&self) -> bool {
        self.to_judge
    }

    /// How many senders are to be asked, or being asked.
    pub(super) fn senders_awaited(&self) -> usize {
        self.awaited.values().filter(|sender| sender.due).count()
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

    /// Note how a read ended, before its copy is taken. The sender isn't asked again before
    /// a read of the feed says so.
    pub(super) fn note_ended(&mut self, read: &IdentityRead, now: u64) {
        let awaited = &self.awaited;
        self.ended.retain(|pubky, read| {
            now.saturating_sub(read.began_ms) < super::DOC_CACHE_MS
                || (!read.answered && awaited.contains_key(pubky))
        });
        let newer = self.ended.get(&read.pubky);
        let again = awaited
            .get(&read.pubky)
            .and_then(|sender| sender.begun_since_ms);
        let again_ms = again
            .filter(|since| *since <= read.began_ms)
            .map(|_| read.began_ms)
            .or(newer.and_then(|newer| newer.again_ms));
        if newer.is_none_or(|newer| newer.began_ms <= read.began_ms) {
            let ended = EndedRead {
                began_ms: read.began_ms,
                answered: read.copy.is_some(),
                again_ms,
            };
            self.ended.insert(read.pubky, ended);
        }
        if let Some(sender) = self.awaited.get_mut(&read.pubky) {
            sender.due = false;
        }
    }

    /// Whether `sender`'s entries can be judged by the fresh copy held.
    fn helps(&self, pubky: &[u8; 32], sender: &AwaitedSender, now: u64) -> bool {
        sender
            .begun_since_ms
            .is_none_or(|since_ms| self.answered_since(pubky, since_ms, now))
    }
}

/// One turn of [`drive_peers`] with the app.
#[must_use = "the answers it carries are lost unless it is run"]
#[derive(Default)]
pub struct PeerTurn {
    part: Part,
    answers: Vec<(PeerWork, PeerAnswer)>,
}

/// Which of the work due a driver takes up.
#[derive(Clone, Copy, Default)]
pub(super) enum Part {
    #[default]
    All,
    /// The checks of senders.
    Senders,
    /// Every lane.
    Lanes,
}

impl Part {
    fn takes(self, work: &PeerWork) -> bool {
        match self {
            Self::All => true,
            Self::Senders => work.kind == WorkKind::Sender,
            Self::Lanes => work.kind == WorkKind::Lane,
        }
    }
}

impl std::fmt::Debug for PeerTurn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PeerTurn({} answers)", self.answers.len())
    }
}

impl PeerTurn {
    /// Take the answers that came, and give what to ask next.
    ///
    /// # Errors
    ///
    /// As [`App::peer_step`]. An answer not taken is asked for again.
    pub async fn run(self, app: &mut App) -> Result<Vec<(PeerWork, PeerAsk)>, AppError> {
        let mut asks = Vec::new();
        for (work, answer) in self.answers {
            let next = app.peer_step(&work, Some(answer)).await?;
            asks.extend(next.map(|ask| (work, ask)));
        }
        // A step that asks for nothing leaves its place to another.
        loop {
            let mut due = app.work_due();
            due.retain(|work| self.part.takes(work));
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
/// of its own, after each [`App::receive`] whose [`ReceiveReport::senders_awaited`] isn't 0,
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
pub async fn drive_peers<F, Fut>(run: F) -> Result<(), AppError>
where
    F: FnMut(PeerTurn) -> Fut,
    Fut: Future<Output = Result<Vec<(PeerWork, PeerAsk)>, AppError>>,
{
    drive(Part::All, run).await
}

async fn drive<F, Fut>(part: Part, mut run: F) -> Result<(), AppError>
where
    F: FnMut(PeerTurn) -> Fut,
    Fut: Future<Output = Result<Vec<(PeerWork, PeerAsk)>, AppError>>,
{
    let new_turn = || PeerTurn {
        part,
        answers: Vec::new(),
    };
    let mut asked = FuturesUnordered::new();
    let mut turn = new_turn();
    loop {
        let mut running = pin!(run(turn));
        turn = new_turn();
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
    pub(super) fn keep_page(&mut self, mut page: FeedPage) {
        if self.peer_requests.awaited.is_empty() {
            return;
        }
        let cursor = self.cursor();
        page.items.retain(|item| item.seq() > cursor.seq);
        self.peer_requests.page = Some(KeptPage {
            page,
            cursor,
            read: self.reads_begun,
            time: self.time_fresh_at.clone(),
            coverage: None,
        });
    }

    /// The page the read before this one kept, for this read alone: if a copy came to judge an
    /// entry by, the page's service time still counts as fresh, and neither the cursor nor the
    /// service's head the app knows moved since. The page brings that time with it, as old as
    /// it is ([`App::fresh_service_time`]), and what that read covered. A restore and an app
    /// whose devices share its cursor always ask.
    pub(super) fn take_page(&mut self) -> Option<FeedPage> {
        let kept = self.peer_requests.page.take()?;
        let chain = self.state.chain.as_ref()?;
        let usable = self.peer_requests.read_judges
            && self.is_fresh(kept.time.as_ref())
            && kept.read.wrapping_add(1) == self.reads_begun
            && kept.cursor == self.cursor()
            && chain.newest == Some(kept.page.head)
            && self.state.restore_cursor.is_none()
            && !self.state.restore_page_owed
            && !self.state.device.multi_device;
        if !usable {
            return None;
        }
        self.time_fresh_at = self.time_fresh_at.take().or(kept.time);
        self.last_collection_read = kept.coverage;
        Some(kept.page)
    }

    /// The read of `pubky`'s `identity.json`, the one place the app asks for one: that under
    /// way, or a new one.
    pub(super) fn ask_identity(&mut self, pubky: &[u8; 32]) -> SharedRead {
        let open = &mut self.peer_requests.open;
        open.retain(|_, read| read.upgrade().is_some());
        // An answer that came and wasn't taken yet may be of any age.
        if let Some(read) = open.get(pubky).and_then(WeakShared::upgrade)
            && read.peek().is_none()
        {
            return read;
        }
        let homeserver = Arc::clone(&self.env.homeserver);
        let clock = Arc::clone(&self.env.clock);
        let pubky = *pubky;
        let read: BoxFuture<'static, IdentityRead> = Box::pin(async move {
            let began_ms = clock.now_ms();
            let read = identity::read_homeserver(homeserver.as_ref(), &pubky).await;
            IdentityRead {
                pubky,
                began_ms,
                copy: read.ok().flatten(),
            }
        });
        let read = read.shared();
        open.extend(read.downgrade().map(|weak| (pubky, weak)));
        read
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
    /// Anyone who may write to the user can do so under many identities, so no more senders
    /// are listed than makes [`PEERS_ASKED_AT_ONCE`] with those being asked, and as many of
    /// those whose last request failed. The recipients of the messages a flush sends have the
    /// same places of their own. One the host sends a message to by itself
    /// ([`App::flush_message_apart`]) is listed at once. The rest are listed as answers are
    /// taken: the host looks again after each.
    #[must_use]
    pub fn work_due(&self) -> Vec<PeerWork> {
        if self.refuse_when_stopped().is_err() {
            return Vec::new();
        }
        let requests = &self.peer_requests;
        let work = |pubky: &[u8; 32]| PeerWork {
            kind: WorkKind::Sender,
            contact: *pubky,
            unreached: requests.ended.get(pubky).is_some_and(|r| !r.answered),
        };
        let is_due = |pubky| requests.awaited.get(pubky).is_some_and(|sender| sender.due);
        let open = requests.open.iter();
        let asked: BTreeMap<_, _> = open
            .filter(|(pubky, read)| is_due(*pubky) && read.upgrade().is_some())
            .map(|(pubky, _)| (*pubky, work(pubky)))
            .collect();
        let places = |unreached| {
            let taken = asked.values().filter(|work| work.unreached == unreached);
            PEERS_ASKED_AT_ONCE.saturating_sub(taken.count())
        };
        let (mut others, mut unreached) = (places(false), places(true));
        let due = requests.awaited.iter();
        let senders = due
            .filter(|(pubky, sender)| sender.due && !asked.contains_key(*pubky))
            .map(|(pubky, _)| work(pubky))
            .filter(|work| {
                let places = if work.unreached {
                    &mut unreached
                } else {
                    &mut others
                };
                let free = *places > 0;
                *places = places.saturating_sub(1);
                free
            });
        let lanes = self.lanes.to_open(self.now()).into_iter();
        let lanes = lanes.map(|(contact, unreached)| PeerWork {
            kind: WorkKind::Lane,
            contact,
            unreached,
        });
        senders.chain(lanes).collect()
    }

    /// One step of `work`: with no `answer`, what to ask for it, and with the answer to that,
    /// take it. `None` when nothing is left to ask. No step makes a request to a
    /// counterparty's server: the host makes it with [`PeerAsk::ask`] while the app is free,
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
        answer: Option<PeerAnswer>,
    ) -> Result<Option<PeerAsk>, AppError> {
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
        answer: Option<PeerAnswer>,
    ) -> Result<Option<PeerAsk>, AppError> {
        self.ready_local().await?;
        self.refuse_when_stopped()?;
        match answer.map(|answer| answer.kind) {
            Some(Answered::Sender(answer)) => {
                self.take_identity(&answer.read).await?;
                Ok(None)
            }
            Some(Answered::Lane(lane, answer)) => self.lane_turn(lane, answer).await,
            None => match work.kind {
                WorkKind::Sender => self.ask_sender(&work.contact).await,
                WorkKind::Lane => self.open_lane(&work.contact).await,
            },
        }
    }

    /// Leave `work` for later, whatever the clock says: its messages stay in the outbox, and
    /// the next [`App::flush_outbox`] or [`App::flush_outbox_apart`] makes them due again, as
    /// does the first one after a load; a sender is due again once a read of the feed meets an
    /// entry of theirs, and after a load. An answer still under way for its lane counts for
    /// nothing any more. For a host that can't go on with it now, since [`App::work_due`] would
    /// list it again at once.
    pub fn put_off(&mut self, work: &PeerWork) {
        match work.kind {
            WorkKind::Lane => self.lanes.close(&work.contact),
            WorkKind::Sender => {
                if let Some(sender) = self.peer_requests.awaited.get_mut(&work.contact) {
                    sender.due = false;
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
    /// be judged. It holds the app until the last of them answered or failed, so a host that
    /// uses the app for anything else meanwhile calls [`App::receive`] and [`drive_peers`].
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
            let mut report = self.receive(wait).await?;
            if report.senders_awaited == 0 || report.more {
                return Ok(report);
            }
            self.events = std::mem::take(&mut report.events);
            self.drive_held(Part::Senders).await?;
            if self.peer_requests.to_judge() {
                self.events
                    .retain(|event| !matches!(event, AppEvent::Held { .. }));
                return Ok(self.read_feed(None).await?.after(&report));
            }
            report.senders_awaited = self.peer_requests.senders_awaited();
            report.events = self.take_events();
            Ok(report)
        })
        .await
    }

    /// Go on with the lane to `to` with this app held, until the try of `msg_id` ended or somebody
    /// else has the lane. What else is due there waits for [`drive_peers`] or the next flush.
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
        let mut next = self.peer_step(&work, None).await?;
        while let Some(ask) = next
            && self.lanes.messages().any(|id| id == msg_id)
        {
            let answer = ask.ask().await;
            next = self.peer_step(&work, Some(answer)).await?;
        }
        Ok(())
    }

    /// [`drive_peers`] for `part` of the work with this app held, so no other call goes on
    /// meanwhile. Boxed where it is made, as `receive_inner` says.
    pub(super) fn drive_held(&mut self, part: Part) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            let app = &TurnLock::new(self);
            let run = |turn: PeerTurn| async move { turn.run(&mut **app.lock().await).await };
            drive(part, run).await
        })
    }

    /// The ask for the sender `pubky`, whose entries wait. None for one there is no copy to
    /// take of, one just looked up, and one a copy came of since.
    async fn ask_sender(&mut self, pubky: &[u8; 32]) -> Result<Option<PeerAsk>, AppError> {
        let requests = &self.peer_requests;
        let Some(sender) = requests.awaited.get(pubky).filter(|sender| sender.due) else {
            return Ok(None);
        };
        let helps = requests.helps(pubky, sender, self.now());
        if !self.has_equivocated(pubky).await? {
            let fresh = !self.read_is_due(pubky).await?;
            if !(fresh && helps) && self.just_looked_up(pubky, self.now()) != Some(true) {
                let kind = Asked::Sender(self.ask_identity(pubky));
                return Ok(Some(PeerAsk { kind }));
            }
            self.sender_read(pubky, fresh);
        }
        if let Some(sender) = self.peer_requests.awaited.get_mut(pubky) {
            sender.due = false;
        }
        Ok(None)
    }

    /// The entries stored locally at `ids` still wait for their senders: note those senders for
    /// this read.
    pub(super) async fn await_stored_senders(&mut self, ids: &[u64]) -> Result<(), AppError> {
        let stored = ids.iter().filter_map(|id| self.state.parked.get(id));
        let senders: BTreeSet<[u8; 32]> = stored.map(|entry| entry.sender).collect();
        for sender in senders {
            let awaited = self.peer_requests.awaited.get(&sender);
            let unlisted = awaited.is_some_and(|sender| sender.begun_since_ms.is_some());
            self.await_sender(&sender, unlisted).await?;
        }
        Ok(())
    }

    /// Note that an entry waits for `pubky`'s document (Dispatch spec 8.2): one with no fresh
    /// copy is asked for at once, and one whose fresh copy doesn't list the entry's certificate
    /// (`unlisted`) at most once per [`SENDER_REREAD_MS`].
    pub(super) async fn await_sender(
        &mut self,
        pubky: &[u8; 32],
        unlisted: bool,
    ) -> Result<(), AppError> {
        if self.has_equivocated(pubky).await? {
            self.peer_requests.awaited.remove(pubky);
            return Ok(());
        }
        let now = self.now();
        let lately = |read: &EndedRead| {
            read.again_ms
                .and_then(|began| now.checked_sub(began))
                .is_some_and(|age| age < SENDER_REREAD_MS)
        };
        let due = if unlisted {
            !self.peer_requests.ended.get(pubky).is_some_and(lately)
        } else {
            self.just_looked_up(pubky, now) != Some(true)
        };
        let sender = self.peer_requests.awaited.entry(*pubky).or_default();
        sender.due |= due;
        if unlisted {
            sender.begun_since_ms.get_or_insert(now);
        }
        Ok(())
    }

    /// Note the senders of the entries an earlier run left waiting, once the app is loaded or
    /// restored.
    pub(super) fn await_waiting_senders(&mut self) {
        let now = self.now();
        let requests = &mut self.peer_requests;
        let mut senders: Vec<[u8; 32]> = Vec::new();
        for (seq, held) in &self.state.held {
            if !self.state.seen.contains(seq) {
                senders.push(held.sender);
            }
        }
        for (id, entry) in &self.state.parked {
            if entry.reason == ParkReason::Unverifiable {
                senders.push(entry.sender);
                requests.stored_since(*id, now);
                requests.set_turn(*id, StoredTurn::Waits);
            }
        }
        for pubky in senders {
            let sender = AwaitedSender {
                begun_since_ms: None,
                due: true,
            };
            requests.awaited.insert(pubky, sender);
        }
    }

    /// `pubky`'s document was read, or is `fresh` all the same: if its waiting entries can be
    /// judged by it, the next read does, and the waits for the feed end.
    pub(super) fn sender_read(&mut self, pubky: &[u8; 32], fresh: bool) {
        let now = self.now();
        let requests = &mut self.peer_requests;
        let waiting = requests.awaited.get(pubky);
        if !fresh || waiting.is_some_and(|sender| !requests.helps(pubky, sender, now)) {
            return;
        }
        let mut judges = requests.awaited.remove(pubky).is_some()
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
