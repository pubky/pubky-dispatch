//! Sending to other people without holding the app.
//!
//! What goes to a counterparty's Dispatch in an order goes through its *lane*: the own
//! `identity.json` it needs, the read of its directory, and the messages themselves
//! (Dispatch spec 8.1, 8.2). Each counterparty has at most one lane, all of them go at the
//! same time, and each is a chain of turns with the app and requests without it, as
//! `peer.rs` describes: a turn takes the answer of the last request and gives the next one.
//! So a counterparty whose server is slow, silent or gone delays only its own messages.
//!
//! A turn reads the store again, and what it finds missing there decides the next request.
//! Nothing learned before the request counts any more, so a message withdrawn, held or
//! replaced meanwhile isn't sent. Nor does a refusal of a request made under what has changed
//! since: what it was for is asked anew ([`Called`]). What a try keeps from one turn to the
//! next is in its [`Trying`], which goes along with the request.
//!
//! An answer that puts the copy held of the counterparty's `identity.json` in doubt gives back the
//! place, and the lane goes on with a whole read of it once it has a place for that. This happens
//! once until nothing is due there any more: another such answer meanwhile counts for nothing.
//!
//! The reply grant of a first message goes to the own Dispatch before the counterparty's
//! servers are asked anything, so it waits for none of their answers, and the turns after it
//! find it held. For everything else a turn asks the counterparty's servers first and the own
//! Dispatch after that, so one that runs again repeats no request to the own Dispatch.
//!
//! A message a call sends by itself goes next in its counterparty's lane, before those of a
//! flush, which may be hundreds after a restore. The lane stops for a moment after it, so the
//! call that waits for it can return, and what else is due there goes on without the call.
//!
//! The app knows a lane by its mark alone, for as long as somebody holds its request or the
//! answer. An answer counts only for the lane that is open: one of a lane that was dropped, or
//! of another [`App`] value, is as good as lost, and the message goes again under its
//! `msg_id`.
//!
//! What is due is kept in memory: the messages a call of the host asked to send, and the
//! Dispatches owed the own `identity.json`. After a load nothing is due until the host
//! flushes the outbox.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};

use futures_util::future::{Either, select};
use pubky_dispatch_core::records::IdentityDoc;

use super::directory::{
    Address, DirectoryRead, HandedOver, read_has_equivocated, read_is_at, refuse_equivocated,
};
use super::identity;
use super::peer::{IdentityRead, PeerAnswer, StepAsk, WorkKind, waiting_work};
use super::send::{
    Place, Trying, UNDELIVERABLE_QUICK_MS, UNDELIVERABLE_RETRY_MS, diagnostic, is_local, is_within,
};
use super::state::{Reader, SourceReads};
use super::turns::{Ended, Mark, OutSince, TURN_MS, Turn, Waiting};
use super::{App, AppError, Refusal, ServiceTimeSample};
use crate::client::StartedCall;
use crate::client::answers::AppendAnswer;
use crate::clock::Clock;
use crate::error::{ClientError, StoreError};
use crate::transport::{BoxFuture, TimeoutClass, Transport};

/// A request of a lane, made without the app.
pub(super) struct LaneRequest {
    call: BoxFuture<'static, LaneAnswer>,
    /// The longest it takes before the transport gives it up, if that is known.
    limit_ms: Option<u64>,
    /// Whether it may be given up for others that wait ([`super::turns`]).
    can_go: bool,
}

impl LaneRequest {
    /// Nothing is asked of a Dispatch. A read by the host's reader may go on once it is dropped,
    /// so it isn't given up, and has a limit instead ([`super::turns::Places::read_limit_ms`]).
    fn apart(call: impl Future<Output = LaneAnswer> + Send + 'static) -> Self {
        Self {
            call: Box::pin(call),
            limit_ms: None,
            can_go: false,
        }
    }

    pub(super) async fn answer(self) -> LaneAnswer {
        self.call.await
    }

    /// The same request, which ends without an answer once `mark` says that its lane is to give
    /// way, and notes while it is out if the longest it takes is known.
    fn in_turn(
        self,
        mark: &Arc<Mark>,
        clock: &Arc<dyn Clock>,
        transport: &Arc<dyn Transport>,
    ) -> (Self, Option<OutSince>) {
        let Self {
            call,
            limit_ms,
            can_go,
        } = self;
        let since_ms = Arc::new(Mutex::new(None));
        let out = limit_ms.map(|limit_ms| OutSince {
            since_ms: Arc::clone(&since_ms),
            limit_ms,
        });
        let (mark, clock) = (Arc::clone(mark), Arc::clone(clock));
        let transport = Arc::clone(transport);
        let note = move |since| *since_ms.lock().unwrap_or_else(PoisonError::into_inner) = since;
        let call = Box::pin(async move {
            note(Some(clock.now_ms()));
            let answer = if can_go {
                let gives_way = pin!(mark.reached(clock.as_ref(), transport.as_ref()));
                match select(call, gives_way).await {
                    Either::Left((answer, _)) => answer,
                    Either::Right(((), _)) => LaneAnswer::GaveWay,
                }
            } else {
                call.await
            };
            note(None);
            answer
        });
        let request = Self {
            call,
            limit_ms,
            can_go,
        };
        (request, out)
    }
}

/// What a request of a lane came to.
pub(super) enum LaneAnswer {
    /// The counterparty's `identity.json`, by a read whoever else wants it shares. The read
    /// presents nothing of the app's.
    Identity(Box<PeerAnswer>),
    /// A request to its Dispatch came to an end.
    Called(Box<Called>),
    /// Nothing was asked: the app was only free for its other calls in between.
    Nothing,
    /// The request was given up for others that wait. The Dispatch may have got it.
    GaveWay,
}

impl LaneAnswer {
    /// Whether the request is to be made once more ([`Corrected`]).
    fn is_repeated(&self) -> bool {
        matches!(self, Self::Called(called) if matches!(called.came, Came::Corrected(_)))
    }
}

/// What a request to a counterparty's Dispatch came to, with what it was made under. That may
/// have changed while it was out: the counterparty moved, or was seen equivocating, or the app
/// acts by another certificate or document. Whether the answer still counts is decided in one
/// place, for every request ([`App::take_called`]).
pub(super) struct Called {
    at: Address,
    /// The authority it presented ([`App::authority`]).
    authority: [[u8; 32]; 2],
    came: Came,
}

/// What a request to a counterparty's Dispatch came to.
pub(super) enum Came {
    /// The own `identity.json`, delivered there.
    HandedOver(Box<HandedOver>),
    /// The directory.
    Directory(Box<DirectoryRead>),
    /// A message, appended to the inbox.
    Appended(Result<AppendAnswer, AppError>),
    /// Refused for its timestamp by a verified answer.
    Corrected(Corrected),
}

impl Came {
    /// Whether the answer shows what stays true at that Dispatch whatever changed since the
    /// request went: that the inbox accepted the message, or which own `identity.json` the
    /// Dispatch holds, which may be another one signed at the same version. That it gave no
    /// answer at all does too.
    fn shows_by_itself(&self) -> bool {
        let unanswered = |error| matches!(error, Some(&ClientError::Transport(_)));
        match self {
            Self::HandedOver(handed) => {
                handed.shows_own() || unanswered(handed.result.as_ref().err())
            }
            Self::Directory(read) => unanswered(read.result.as_ref().err()),
            Self::Appended(result) => result.as_ref().map_or_else(no_answer, |_| true),
            Self::Corrected(_) => false,
        }
    }
}

/// A request to a counterparty's Dispatch signed once more, under the time its refusal named,
/// and not made yet.
pub(super) struct Corrected {
    /// Whether it appends a message, which is judged again before it goes.
    pub(super) appends: bool,
    pub(super) request: LaneRequest,
}

/// The lane of one counterparty, which goes along with its request.
pub(super) struct Lane {
    pub(super) to: [u8; 32],
    pub(super) mark: Arc<Mark>,
    /// The try of a message, once it asked for something.
    trying: Option<Trying>,
    /// How the request this try asked for failed.
    pub(super) failed: Option<AppError>,
    /// What the append this try asked for came to.
    pub(super) appended: Option<Result<AppendAnswer, AppError>>,
    /// The request to make once more, if what it was for is still wanted.
    pub(super) corrected: Option<Corrected>,
    /// Why its Dispatch gave no answer to the last request, or none the app can go on with:
    /// nothing after it in the lane asks that Dispatch again, which would take as long for each
    /// message.
    pub(super) silent: Option<String>,
    /// Its `identity.json` was read again after an answer that puts the copy held in doubt, once
    /// while anything is due to it, or its directory after one that isn't of that copy or wasn't
    /// kept, once a lane.
    pub(super) reread: bool,
}

impl Lane {
    pub(super) fn new(to: [u8; 32], mark: Arc<Mark>, trying: Option<Trying>, reread: bool) -> Self {
        Self {
            to,
            mark,
            trying,
            failed: None,
            appended: None,
            corrected: None,
            silent: None,
            reread,
        }
    }
}

/// What is to be sent. In memory only.
#[derive(Default)]
pub(super) struct Lanes {
    due: BTreeMap<[u8; 32], Due>,
    /// The counterparties whom nothing is sent for now, as their Dispatch asked for it.
    limited: BTreeMap<[u8; 32], Limited>,
    /// The number of the last work that came to wait for its turn.
    came: u64,
    /// The service time the last turn of a lane went by, which the next goes by too while it
    /// is fresh ([`App::fresh_service_time`]).
    time: Option<ServiceTimeSample>,
    /// The own generation the app's own entry was looked at under, since a call last asked to
    /// send, and why the own Dispatch gave no answer, if it didn't ([`App::may_ask_others`]).
    own_entry: Option<(u64, Option<String>)>,
    /// Why the own Dispatch couldn't be asked what a message needs, since a call last asked to
    /// send: no other message asks it, as the app would be held for each.
    own_silent: Option<String>,
    /// The last message a call sent by itself whose try ended, and whether it went at once, for
    /// [`App::flush_message_first`].
    ended: Option<(String, bool)>,
    /// Messages whose last try was refused as not admitted or not current, mapped to
    /// `(recipient, refused_at_ms)` on the app clock for [`UNDELIVERABLE_RETRY_MS`].
    refused: HashMap<String, ([u8; 32], u64)>,
}

/// The wait a counterparty's Dispatch asked for with a refusal ([`AppError::asked_wait`]). Whatever
/// the clock says, it ends with a flush or a read alone ([`Lanes::end_waits`]), which notes what
/// waited.
struct Limited {
    wait: Range<u64>,
    /// The Dispatch that asked for it: another one may take the messages.
    at: Address,
}

/// What a read of a counterparty's `identity.json` for its lane brought.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Brought {
    /// The copy of this hash, in the read of this number ([`super::peer::ReadBegan::number`]). The
    /// app may hold a newer one.
    Copy(u64, [u8; 32]),
    /// None, as it failed.
    Nothing,
    /// None in the time of a turn. The lane goes by the copy held, and whoever else needs the
    /// document reads it for themselves.
    Cut,
}

/// What is due to one counterparty.
struct Due {
    /// The message whose try gave way: the next turn begins with it.
    first: Option<String>,
    /// That try, if the lane gave back its place for another: the next turn goes on with it. After
    /// an answer that put the copy held of its `identity.json` in doubt it begins with a whole
    /// read of that.
    trying: Option<Trying>,
    /// [`Lane::reread`], for the turns that follow such a read.
    reread: bool,
    /// The messages a call sends by themselves, in the order of the calls, and whether each goes
    /// at once ([`Turn::at_once`]). They go before the others, and so do those of a flush whose
    /// time is over, as they ask nobody anything.
    now: Vec<(String, bool)>,
    /// The messages of a flush.
    messages: BTreeSet<Place>,
    /// Its Dispatch is owed the own `identity.json`.
    identity: bool,
    /// Its servers gave no answer in the last try of a message.
    unreached: bool,
    /// The last read of its `identity.json` made for the lane, and what it brought. The lane
    /// makes no other while a copy read then would be fresh.
    read: Option<(SourceReads, Brought)>,
    /// The last turn of its lane ended by itself, so the next goes by what it read.
    goes_on: bool,
    /// Its number in the line.
    came: u64,
    /// It is later work, as no answer ended a try in its last turn ([`super::turns`]).
    later: bool,
    /// How long its next turn as later work is.
    later_ms: u64,
    /// [`Turn::is_long`].
    is_long: bool,
    /// The origin of its Dispatch, as the lane last read it.
    server: Option<Arc<str>>,
}

impl Due {
    fn new(came: u64) -> Self {
        Self {
            first: None,
            trying: None,
            reread: false,
            now: Vec::new(),
            messages: BTreeSet::new(),
            identity: false,
            unreached: false,
            read: None,
            goes_on: false,
            came,
            later: false,
            later_ms: TURN_MS,
            is_long: false,
            server: None,
        }
    }

    /// What its lane to `to` goes by, for an app of `own`.
    fn turn(&self, to: &[u8; 32], own: &[u8; 32]) -> Turn {
        Turn {
            work: (WorkKind::Lane, *to),
            server: self.server.clone(),
            later: self.later || self.unreached,
            turn_ms: if self.later { self.later_ms } else { TURN_MS },
            is_long: self.is_long,
            at_once: self.now.iter().any(|(_, at_once)| *at_once) || to == own,
        }
    }

    /// It waits for its next turn, with the number `came` unless the last one was cut short.
    /// `limit_ms` is the longest a request takes. Turns get longer than two of them: a server that
    /// never answers is known as silent in the end, and one that only takes long has time for a
    /// request and its repeat under the time it named, which starts anew in the next turn.
    fn waits_again(&mut self, last: Ended, came: u64, limit_ms: Option<u64>) {
        if last == Ended::CutShort {
            return;
        }
        (self.came, self.later) = (came, last == Ended::Unserved);
        if !self.later {
            self.later_ms = TURN_MS;
        } else if limit_ms.is_none_or(|limit_ms| self.later_ms / 2 <= limit_ms) {
            self.later_ms = self.later_ms.saturating_mul(2);
        }
    }
}

impl Lanes {
    /// A call asks to send.
    pub(super) fn asked_to_send(&mut self) {
        self.own_entry = None;
        self.own_silent = None;
    }

    /// The app has to look at its own entry again ([`App::uncheck_own_key`]).
    pub(super) fn own_entry_unchecked(&mut self) {
        self.own_entry = None;
    }

    /// The number of work that comes to wait for its turn now.
    pub(super) fn comes(&mut self) -> u64 {
        self.came = self.came.saturating_add(1);
        self.came
    }

    fn due_to(&mut self, to: [u8; 32]) -> &mut Due {
        let came = self.comes();
        self.due.entry(to).or_insert_with(|| Due::new(came))
    }

    /// The message at `place` in the outbox is to be sent to `to` with the others due there.
    pub(super) fn message_due(&mut self, to: [u8; 32], place: Place, unreached: bool) {
        let due = self.due_to(to);
        due.unreached |= unreached;
        due.messages.insert(place);
    }

    /// A call sends `msg_id` to `to` by itself: right after the message being tried, if there is
    /// one, and those of earlier such calls.
    pub(super) fn send_now(&mut self, to: [u8; 32], msg_id: &str, unreached: bool, at_once: bool) {
        let due = self.due_to(to);
        due.unreached |= unreached;
        match due.now.iter_mut().find(|(id, _)| id == msg_id) {
            Some((_, goes)) => *goes |= at_once,
            None => due.now.push((msg_id.to_owned(), at_once)),
        }
    }

    /// Whether `msg_id` went at once in the try that ended last.
    pub(super) fn went_at_once(&self, msg_id: &str) -> bool {
        let ended = self.ended.as_ref();
        ended.is_some_and(|(id, at_once)| *at_once && id == msg_id)
    }

    /// `msg_id` goes before the others that calls send to `to` by themselves, which keep their
    /// order.
    pub(super) fn put_first(&mut self, to: &[u8; 32], msg_id: &str) {
        if let Some(due) = self.due.get_mut(to) {
            due.now.sort_by_key(|(id, _)| id != msg_id);
        }
    }

    /// End the waits that are over at `now`.
    pub(super) fn end_waits(&mut self, now: u64) {
        self.limited
            .retain(|_, limited| limited.wait.contains(&now));
    }

    /// Whose waits are over at `later`.
    pub(super) fn waits_over(&self, later: u64) -> BTreeSet<[u8; 32]> {
        let limited = self.limited.iter();
        let over = limited.filter(|(_, limited)| !limited.wait.contains(&later));
        over.map(|(to, _)| *to).collect()
    }

    /// `to`'s Dispatch is owed the own `identity.json`.
    pub(super) fn identity_due(&mut self, to: [u8; 32]) {
        self.due_to(to).identity = true;
    }

    /// The lanes due, those that have a place included.
    pub(super) fn waiting(&self, own: &[u8; 32]) -> impl Iterator<Item = Waiting> {
        self.due.iter().map(move |(to, due)| Waiting {
            turn: due.turn(to, own),
            came: due.came,
        })
    }

    /// Whether what is due to `to` next goes at once.
    pub(super) fn is_at_once(&self, to: &[u8; 32], own: &[u8; 32]) -> bool {
        let due = self.due.get(to);
        due.is_some_and(|due| due.turn(to, own).at_once)
    }

    /// Whether the servers of `to` gave no answer last.
    pub(super) fn unreached(&self, to: &[u8; 32]) -> bool {
        self.due.get(to).is_some_and(|due| due.unreached)
    }

    /// `lane` gives its place to others. It goes on with the message it was at, once its next
    /// turn comes, and if it gave the place back by itself (`gives_back`) with the same try: what
    /// that learnt would else be asked for again in each turn that ends like this one.
    pub(super) fn gave_way(
        &mut self,
        lane: Lane,
        gives_back: bool,
        last: Ended,
        limit_ms: Option<u64>,
    ) {
        let came = self.comes();
        if let Some(due) = self.due.get_mut(&lane.to) {
            due.first = lane.trying.as_ref().map(|trying| trying.msg_id.clone());
            due.goes_on = true;
            let keeps = |trying: &Trying| gives_back || trying.rereads();
            due.trying = lane.trying.filter(keeps);
            if due.trying.as_ref().is_some_and(Trying::rereads) {
                (due.read, due.is_long, due.reread) = (None, true, true);
            }
            due.waits_again(last, came, limit_ms);
        }
    }

    /// The messages due, those being tried included.
    pub(super) fn messages(&self) -> impl Iterator<Item = &str> {
        self.due.values().flat_map(|due| {
            let flushed = due.messages.iter().map(|place| place.msg_id.as_str());
            due.now.iter().map(|(id, _)| id.as_str()).chain(flushed)
        })
    }

    /// Nothing is due to `to` any more.
    pub(super) fn close(&mut self, to: &[u8; 32]) {
        self.due.remove(to);
    }

    /// Whether the lane to `to` read its `identity.json` so lately that a copy read then would be
    /// fresh at `now`, and then what that brought.
    pub(super) fn just_read(&self, to: &[u8; 32], now: u64) -> Option<Brought> {
        let read = self.due.get(to)?.read;
        let (_, brought) = read.filter(|(read, _)| read.is_fresh(now))?;
        Some(brought)
    }

    pub(super) fn next_message(&self, to: &[u8; 32]) -> Option<&str> {
        let due = self.due.get(to)?;
        let flushed = due.messages.first().map(|place| &place.msg_id);
        let now = due.now.first().map(|(id, _)| id);
        let next = due.first.as_ref().or(now).or(flushed);
        next.map(String::as_str)
    }

    /// `trying`, the try of a message to `to`, ended. Returns whether a call sent it by itself
    /// and something else is due there.
    pub(super) fn message_tried(&mut self, to: &[u8; 32], trying: &Trying) -> bool {
        let Some(due) = self.due.get_mut(to) else {
            return false;
        };
        due.first = None;
        due.messages.retain(|place| place.msg_id != trying.msg_id);
        due.unreached = trying.unreached;
        let Some(at) = due.now.iter().position(|(id, _)| *id == trying.msg_id) else {
            return false;
        };
        self.ended = Some(due.now.remove(at));
        due.identity || !due.now.is_empty() || !due.messages.is_empty()
    }

    /// Whether `to`'s Dispatch is owed the own `identity.json`.
    pub(super) fn owes_identity(&self, to: &[u8; 32]) -> bool {
        self.due.get(to).is_some_and(|due| due.identity)
    }

    /// `to`'s Dispatch answered to the own `identity.json`, or the request failed: it is asked
    /// once.
    pub(super) fn identity_answered(&mut self, to: &[u8; 32]) {
        if let Some(due) = self.due.get_mut(to) {
            due.identity = false;
        }
    }

    /// Prepare opening a lane to `to`, clearing dropped-lane residue and returning the turn
    /// description along with any resumed `Trying` and `reread` flag.
    pub(super) fn prepare_open(
        &mut self,
        to: &[u8; 32],
        own: &[u8; 32],
    ) -> Option<(Turn, Option<Trying>, bool)> {
        let due = self.due.get_mut(to)?;
        // One the host dropped leaves nothing behind.
        if !std::mem::take(&mut due.goes_on) {
            (due.read, due.reread) = (None, false);
        }
        let turn = due.turn(to, own);
        due.is_long = false;
        Some((turn, due.trying.take(), due.reread))
    }

    pub(super) fn take_time(&mut self) -> Option<ServiceTimeSample> {
        self.time.take()
    }

    pub(super) fn set_time(&mut self, time: Option<ServiceTimeSample>) {
        self.time = time;
    }

    pub(super) fn limited_at(&self, now: u64) -> Vec<([u8; 32], Address)> {
        self.limited
            .iter()
            .filter(|(_, limited)| limited.wait.contains(&now))
            .map(|(to, limited)| (*to, limited.at.clone()))
            .collect()
    }

    pub(super) fn limited_address_if_waiting(
        &self,
        to: &[u8; 32],
        msg_id: Option<&str>,
    ) -> Option<&Address> {
        let at_once = |due: &Due| {
            let mut now = due.now.iter();
            now.any(|(id, at_once)| *at_once && Some(id.as_str()) == msg_id)
        };
        self.limited
            .get(to)
            .filter(|_| !self.due.get(to).is_some_and(at_once))
            .map(|limited| &limited.at)
    }

    pub(super) fn cached_own_entry(&self, generation: u64) -> Option<Option<String>> {
        self.own_entry
            .as_ref()
            .filter(|(under, _)| *under == generation)
            .map(|(_, failed)| failed.clone())
    }

    pub(super) fn note_own_entry(&mut self, generation: u64, failed: Option<String>) {
        self.own_entry = Some((generation, failed));
    }

    pub(super) fn note_read_cut(&mut self, to: &[u8; 32], began_at_ms: u64, goes_on: bool) {
        if let Some(due) = self.due.get_mut(to) {
            due.is_long = !goes_on;
            if goes_on {
                let reads = SourceReads::of_homeserver(began_at_ms);
                due.read = Some((reads, Brought::Cut));
            }
        }
    }

    pub(super) fn note_identity_read(
        &mut self,
        to: &[u8; 32],
        read: SourceReads,
        brought: Brought,
    ) {
        if let Some(due) = self.due.get_mut(to) {
            due.read = Some((read, brought));
        }
    }

    pub(super) fn note_rate_limit(&mut self, to: [u8; 32], wait: Range<u64>, at: Address) {
        self.limited.insert(to, Limited { wait, at });
        // What a flush noted waits in the outbox.
        if let Some(due) = self.due.get_mut(&to) {
            due.messages.clear();
        }
    }

    pub(super) fn set_server(&mut self, to: &[u8; 32], server: Arc<str>) {
        if let Some(due) = self.due.get_mut(to) {
            due.server = Some(server);
        }
    }

    pub(super) fn set_is_long(&mut self, to: &[u8; 32], is_long: bool) {
        if let Some(due) = self.due.get_mut(to) {
            due.is_long = is_long;
        }
    }

    pub(super) fn own_silent(&self) -> Option<&str> {
        self.own_silent.as_deref()
    }

    pub(super) fn note_own_silent(&mut self, error: &AppError) {
        if no_answer(error) {
            self.own_silent = Some(diagnostic(error));
        }
    }

    /// Clear all in-memory outbound lane and refusal state when keys are destroyed on leave.
    pub(super) fn clear_on_leave(&mut self) {
        *self = Self::default();
    }

    /// Clear all per-message refusal rest windows (for example after adopting a renewed
    /// certificate).
    pub(super) fn clear_refused(&mut self) {
        self.refused.clear();
    }

    /// Whether flushes leave a message out for now while its refusal rest window runs.
    /// Evaluates `is_too_old` lazily before checking the rest window.
    pub(super) fn is_refusal_resting(
        &self,
        msg_id: &str,
        undeliverable_ms: Option<u64>,
        now: u64,
        is_too_old: impl FnOnce() -> bool,
    ) -> bool {
        let last = self.refused.get(msg_id).map(|(_, at)| *at);
        !is_too_old()
            && last.is_some_and(|last| is_within(now, last, UNDELIVERABLE_RETRY_MS))
            && undeliverable_ms.is_some_and(|since| !is_within(now, since, UNDELIVERABLE_QUICK_MS))
    }

    /// Note that `msg_id` to `to` was refused at `now` in a way that may lift, pruning
    /// expired entries.
    pub(super) fn note_refused(&mut self, msg_id: &str, to: [u8; 32], now: u64) {
        self.refused
            .retain(|_, (_, at)| is_within(now, *at, UNDELIVERABLE_RETRY_MS));
        self.refused.insert(msg_id.to_owned(), (to, now));
    }

    /// Clear refusal rest windows for `peer` so the next flush tries its messages again.
    pub(super) fn retry_refused_by(&mut self, peer: &[u8; 32]) {
        self.refused.retain(|_, (to, _)| to != peer);
    }

    /// Message IDs currently resting after refusal by `peer`.
    pub(super) fn refused_for_peer(&self, peer: &[u8; 32]) -> Vec<String> {
        self.refused
            .iter()
            .filter(|(_, (to, _))| to == peer)
            .map(|(msg_id, _)| msg_id.clone())
            .collect()
    }

    #[cfg(test)]
    pub(super) fn refused_at(&self, msg_id: &str) -> Option<u64> {
        self.refused.get(msg_id).map(|(_, at)| *at)
    }

    /// Record the outcome of an `IdentityRead` received on `to`'s lane.
    pub(super) fn record_identity_answer(&mut self, to: &[u8; 32], read: &IdentityRead) {
        let source = SourceReads::of_homeserver(read.began.at_ms);
        let brought = read.copy.as_ref().map_or(Brought::Nothing, |copy| {
            Brought::Copy(read.began.number, copy.hash())
        });
        self.note_identity_read(to, source, brought);
    }

    /// Whether `msg_id` is still queued in any lane.
    pub(super) fn has_queued_message(&self, msg_id: &str) -> bool {
        self.messages().any(|id| id == msg_id)
    }

    /// All message IDs currently queued in outbound lanes.
    pub(super) fn messages_to_send(&self) -> BTreeSet<String> {
        self.messages().map(str::to_owned).collect()
    }
}

/// How far a lane, or the try of a message, is.
pub(super) enum Step {
    /// It goes on with the answer to this request.
    Ask(LaneRequest),
    /// It goes on at once.
    Again,
    /// Its turn is over, and somebody waits for its place.
    GivesWay,
    /// It gives back a place that is of no use for what it asks next: the Dispatch has its part of
    /// the places, or the request ends only by itself, as a read of the `identity.json` that an
    /// answer put in doubt. It keeps its number in the line if nothing was done in its turn.
    GivesBack,
    /// It ended, whatever became of the message.
    Over,
}

/// Who is sent nothing at `now` yet, as their Dispatch asked for it.
pub(super) async fn limited_recipients(
    reader: &Reader,
    lanes: &Lanes,
    now: u64,
) -> Result<BTreeSet<[u8; 32]>, AppError> {
    let mut limited = BTreeSet::new();
    for (to, at) in lanes.limited_at(now) {
        if read_is_at(reader, &to, &at).await? {
            limited.insert(to);
        }
    }
    Ok(limited)
}

/// Whether the message `msg_id` to `to` waits, or without one the own `identity.json` owed
/// there, as `to`'s Dispatch asked for it. A message a call sends at once doesn't.
pub(super) async fn is_recipient_limited(
    reader: &Reader,
    lanes: &Lanes,
    to: &[u8; 32],
    msg_id: Option<&str>,
) -> Result<bool, AppError> {
    let Some(at) = lanes.limited_address_if_waiting(to, msg_id) else {
        return Ok(false);
    };
    read_is_at(reader, to, at).await
}

/// The read of the `identity.json` for a lane had to end with its turn. With a copy held that
/// counts the next turn goes on by that, as after a read that failed. Without one, also for a
/// counterparty seen equivocating, it makes a whole read.
async fn note_lane_read_cut(
    reader: &Reader,
    lanes: &mut Lanes,
    read: &IdentityRead,
) -> Result<(), AppError> {
    let to = &read.pubky;
    let held = identity::held_copy(reader, to).await?;
    let goes_on = held.is_some() && !read_has_equivocated(reader, to).await?;
    lanes.note_read_cut(to, read.began.at_ms, goes_on);
    Ok(())
}

/// Whether what a request to `to`'s Dispatch was made under still stands: `to`'s document
/// names that Dispatch, `to` wasn't seen equivocating (Dispatch spec 4.3), and the app acts
/// by the same document and certificate.
pub(super) async fn still_stands(
    reader: &Reader,
    current_authority: [[u8; 32]; 2],
    to: &[u8; 32],
    at: &Address,
    authority: &[[u8; 32]; 2],
) -> Result<bool, AppError> {
    Ok(*authority == current_authority
        && read_is_at(reader, to, at).await?
        && !read_has_equivocated(reader, to).await?)
}

/// Extract a Dispatch `retry_after` wait range from a failed lane call or append answer.
fn rate_limit_wait(
    taken: &Result<(), AppError>,
    appended: &Option<Result<AppendAnswer, AppError>>,
    now: u64,
) -> Option<Range<u64>> {
    match (taken, appended) {
        (Err(error), _) | (_, Some(Err(error))) => error.asked_wait(now),
        (Ok(()), Some(Ok(_)) | None) => None,
    }
}

/// The copy of `to`'s `identity.json` its lane goes by: the one held while it is fresh, or
/// once the lane read it, whatever that gave. `None` when it is to be read first
/// ([`App::ask_lane_doc`]).
///
/// # Errors
///
/// As [`App::peer_identity`].
pub(super) async fn lane_doc(
    reader: &Reader,
    lanes: &Lanes,
    own_identity: [u8; 32],
    own_doc: &IdentityDoc,
    now: u64,
    to: &[u8; 32],
) -> Result<Option<IdentityDoc>, AppError> {
    if *to == own_identity {
        return Ok(Some(own_doc.clone()));
    }
    let was_read = lanes.just_read(to, now).is_some();
    match identity::held_copy(reader, to).await? {
        Some((doc, reads)) if was_read || reads.is_fresh(now) => {
            refuse_equivocated(reader, to).await?;
            Ok(Some(doc))
        }
        None if was_read => Err(Refusal::NotNow(
            "Dispatch spec 4.3: no identity.json of the counterparty can be read".into(),
        )
        .into()),
        Some(_) | None => Ok(None),
    }
}

/// Build a [`LaneRequest`] wrapping `start` and `finish` with the transport's bulk timeout
/// and the app's current `authority`, surfacing timestamp-corrected retries as [`Came::Corrected`].
pub(super) fn lane_request<F>(
    transport: &dyn crate::transport::Transport,
    authority: [[u8; 32]; 2],
    at: Address,
    appends: bool,
    redeems: bool,
    start: impl Future<Output = Result<StartedCall, ClientError>> + Send + 'static,
    finish: impl FnOnce(Result<StartedCall, ClientError>) -> F + Send + 'static,
) -> LaneRequest
where
    F: Future<Output = Came> + Send + 'static,
{
    let limit_ms = transport.limit_ms(TimeoutClass::Bulk);
    let request = move |call| LaneRequest {
        call,
        limit_ms,
        can_go: !redeems,
    };
    let called = move |came| {
        LaneAnswer::Called(Box::new(Called {
            at,
            authority,
            came,
        }))
    };
    let call = Box::pin(async move {
        let started = start.await;
        let corrected = started.as_ref().is_ok_and(StartedCall::needs_retry);
        let finish = finish(started);
        if !corrected {
            return called(finish.await);
        }
        let again = called.clone();
        called(Came::Corrected(Corrected {
            appends,
            request: request(Box::pin(async move { again(finish.await) })),
        }))
    });
    request(call)
}

impl App {
    /// Whether `lane`'s place is still allowed to run before its next request.
    pub(super) fn lane_turn_is_over(&self, mark: &Arc<Mark>) -> bool {
        let own = self.state.meta.identity;
        let due = waiting_work(&self.lanes, &self.peer_requests, &own);
        self.places.turn_is_over(
            mark,
            due,
            |to| self.lanes.is_at_once(to, &own),
            || self.env.clock.now_ms(),
        )
    }

    /// Record `lane`'s target server origin and return whether that server has a place at `now`.
    pub(super) fn lane_fits_at(&mut self, lane: &Lane, server: &str) -> bool {
        let origin: Arc<str> = server.into();
        self.lanes.set_server(&lane.to, Arc::clone(&origin));
        self.places
            .fits_at(&lane.mark, &origin, self.env.clock.now_ms())
    }

    /// Return whether `lane` may hold a place for a request that ends only by itself.
    pub(super) fn lane_may_stay(&mut self, lane: &Lane) -> bool {
        let own = self.state.meta.identity;
        let due = waiting_work(&self.lanes, &self.peer_requests, &own);
        let may_stay = self
            .places
            .may_stay(&lane.mark, due, self.env.clock.now_ms());
        self.lanes.set_is_long(&lane.to, !may_stay);
        may_stay
    }

    /// The first request of a new lane to `to`; `None` when nothing is left to ask, its lane is
    /// open already, or its turn hasn't come.
    pub(super) async fn open_lane(&mut self, to: &[u8; 32]) -> Result<Option<StepAsk>, AppError> {
        let own = self.state.meta.identity;
        let work = (WorkKind::Lane, *to);
        let due = waiting_work(&self.lanes, &self.peer_requests, &own);
        if !self.places.may_start(work, due, self.env.clock.now_ms()) {
            return Ok(None);
        }
        let Some((turn, trying, reread)) = self.lanes.prepare_open(to, &own) else {
            return Ok(None);
        };
        let mark = self.places.take(turn, self.env.clock.now_ms());
        let lane = Lane::new(*to, mark, trying, reread);
        self.lane_turn(Box::new(lane), LaneAnswer::Nothing).await
    }

    /// One turn of `lane` with the app: take `answer` and give its next request, `None` when it is
    /// done or gave way. A lane that isn't open any more, or never was in this app value, changes
    /// nothing. One whose turn fails is closed, and its messages stay in the outbox for the next
    /// flush.
    pub(super) async fn lane_turn(
        &mut self,
        mut lane: Box<Lane>,
        answer: LaneAnswer,
    ) -> Result<Option<StepAsk>, AppError> {
        if !self.places.holds(&lane.mark) {
            return Ok(None);
        }
        let step = if matches!(answer, LaneAnswer::GaveWay) {
            Ok(Step::GivesWay)
        } else {
            let time = self.lanes.take_time();
            let time = time.filter(|time| self.is_fresh(Some(time)));
            self.time_fresh_at.clone_from(&time);
            let step = Box::pin(self.lane_step(&mut lane, answer)).await;
            // A call the step made may have dropped it, and what is out was judged by it.
            self.lanes.set_time(self.time_fresh_at.clone().or(time));
            step
        };
        match step {
            Ok(Step::Ask(request)) => {
                let can_go = request.can_go;
                let env = &self.env;
                let (request, out) = request.in_turn(&lane.mark, &env.clock, &env.transport);
                self.places.asks(&lane.mark, out, can_go);
                return Ok(Some(StepAsk::of_lane(lane, request)));
            }
            Ok(step @ (Step::GivesWay | Step::GivesBack)) => {
                let gives_back = matches!(step, Step::GivesBack);
                let now = self.now();
                let limit_ms = self.env.transport.limit_ms(TimeoutClass::Bulk);
                let last = self.places.ended(&lane.mark, now, gives_back);
                self.lanes.gave_way(*lane, gives_back, last, limit_ms);
            }
            Ok(Step::Again | Step::Over) => self.lanes.close(&lane.to),
            Err(error) => {
                self.lanes.close(&lane.to);
                return Err(error);
            }
        }
        Ok(None)
    }

    async fn lane_step(&mut self, lane: &mut Lane, answer: LaneAnswer) -> Result<Step, AppError> {
        if !matches!(answer, LaneAnswer::Nothing) {
            lane.silent = None;
            // The repeat of a request is to the others the same request.
            if !answer.is_repeated() {
                self.places.answered(&lane.mark);
            }
        }
        if let LaneAnswer::Identity(answer) = &answer
            && let read = answer.identity()?
            && read.cut
        {
            let read = read.clone();
            let reader = self.reader();
            note_lane_read_cut(&reader, &mut self.lanes, &read).await?;
            return Ok(Step::GivesWay);
        }
        lane.failed = self.take_lane_answer(lane, answer).await?;
        if lane.trying.is_none() {
            // The delivery that was owed after the messages: how it went is no message's.
            lane.failed = None;
            if let Some(corrected) = lane.corrected.take()
                && self.may_ask_others().await?.is_ok()
            {
                return Ok(Step::Ask(corrected.request));
            }
        }
        loop {
            let next = || self.lanes.next_message(&lane.to).map(Trying::of);
            let Some(mut trying) = lane.trying.take().or_else(next) else {
                break;
            };
            match self.flush_item(lane, &mut trying).await? {
                Step::Over => {}
                step => {
                    lane.trying = Some(trying);
                    return Ok(step);
                }
            }
            // A message to the own apps goes within a turn: the app is free for its other calls
            // between two of them.
            if lane.silent.is_none() && !trying.unreached {
                self.places.is_served(&lane.mark);
            }
            let call_waits = self.lanes.message_tried(&lane.to, &trying);
            if call_waits
                || (lane.to == self.state.meta.identity
                    && self.lanes.next_message(&lane.to).is_some())
            {
                let nothing = LaneRequest::apart(async { LaneAnswer::Nothing });
                return Ok(Step::Ask(nothing));
            }
        }
        self.hand_over_owed(lane).await
    }

    /// Whether the app looked at its own entry, as it does before the first write after a load
    /// or a provider loss ([`App::check_own_key`]): once for all lanes, since a call last asked
    /// to send. When the own Dispatch gives no answer, `Err` says why, and nobody else is asked
    /// anything: every message due stays queued, untried, and the next flush begins with the
    /// own entry again. So it is while a restored app may hold an earlier certificate than the
    /// one listed ([`App::restored_cert_in_doubt`]): the first flush after its first read sends
    /// them.
    pub(super) async fn may_ask_others(&mut self) -> Result<Result<(), String>, AppError> {
        if self.restored_cert_in_doubt() {
            return Ok(Err(
                "Dispatch spec 12.4: after a restore the app first reads \
                           (receive) which certificate is listed for it, then sends"
                    .into(),
            ));
        }
        let generation = self.state.own_doc.generation();
        let failed = match self.lanes.cached_own_entry(generation) {
            Some(failed) => failed,
            None => match self.check_own_key().await {
                Ok(_) => None,
                Err(error) if is_local(&error) => return Err(error),
                Err(error) => Some(diagnostic(&error)),
            },
        };
        self.lanes.note_own_entry(generation, failed.clone());
        Ok(failed.map_or(Ok(()), Err))
    }

    /// Take the answer to the last request of `lane`. Returns how the request failed, if it did.
    async fn take_lane_answer(
        &mut self,
        lane: &mut Lane,
        answer: LaneAnswer,
    ) -> Result<Option<AppError>, AppError> {
        let taken = match answer {
            LaneAnswer::Nothing | LaneAnswer::GaveWay => return Ok(None),
            LaneAnswer::Identity(answer) => {
                let answer = answer.identity()?;
                self.lanes.record_identity_answer(&lane.to, answer);
                self.take_identity(answer).await
            }
            LaneAnswer::Called(called) => {
                let at = called.at.clone();
                let taken = self.take_called(lane, *called).await;
                // Noted whatever became of the message meanwhile.
                if let Some(wait) = rate_limit_wait(&taken, &lane.appended, self.now()) {
                    self.lanes.note_rate_limit(lane.to, wait, at);
                }
                taken
            }
        };
        match taken {
            Ok(()) => Ok(None),
            // What the store can't take isn't noted. Only a message's own size gives it up
            // ([`App::flush_item`]), so this one stays queued.
            Err(error @ AppError::Store(StoreError::TooLarge { .. })) => {
                self.reload_now().await?;
                Ok(Some(Refusal::NotNow(diagnostic(&error)).into()))
            }
            Err(error) if is_local(&error) => Err(error),
            Err(error) => {
                lane.silent = no_answer(&error).then(|| diagnostic(&error));
                Ok(Some(error))
            }
        }
    }

    /// Take what a request to the Dispatch of `lane`'s counterparty came to, if it still counts.
    ///
    /// It does while all the request was made under stands: the counterparty's document names
    /// that Dispatch, the counterparty wasn't seen equivocating (Dispatch spec 4.3), and the app
    /// acts by the same document and certificate. Once any of it changed, a refusal says nothing
    /// about the message as it would go now: nothing of it is taken, and the lane asks anew for
    /// what it still needs. Only what an answer from the Dispatch still named shows by itself
    /// counts then too ([`Came::shows_by_itself`]), and the counterparty's own document in a
    /// directory ([`App::see_identity_alone`]). An append whose answer doesn't count may have
    /// been accepted.
    ///
    /// # Errors
    ///
    /// How the request failed; a store failure.
    async fn take_called(&mut self, lane: &mut Lane, called: Called) -> Result<(), AppError> {
        let Called {
            at,
            authority,
            came,
        } = called;
        let reader = self.reader();
        let counts = if came.shows_by_itself() {
            read_is_at(&reader, &lane.to, &at).await?
        } else {
            still_stands(&reader, self.authority(), &lane.to, &at, &authority).await?
        };
        if !counts {
            if let (Came::Appended(_), Some(trying)) = (&came, &mut lane.trying) {
                trying.answer_lost();
            }
            if let Came::Directory(read) = &came {
                self.see_identity_alone(&lane.to, read).await?;
            }
            return Ok(());
        }
        match came {
            Came::HandedOver(handed) => {
                self.lanes.identity_answered(&lane.to);
                self.take_handed_over(&lane.to, *handed).await?;
                if let Some(trying) = &mut lane.trying {
                    trying.handed_over();
                }
            }
            Came::Directory(read) => {
                let directory = self.take_directory_read(&lane.to, *read).await?;
                let mark = self.peer_requests.directory_read(&lane.to);
                if let Some(trying) = &mut lane.trying {
                    trying.directory_came(directory, mark);
                }
            }
            Came::Appended(result) => {
                let failed = result.as_ref().err();
                lane.silent = failed.filter(|error| no_answer(error)).map(diagnostic);
                lane.appended = Some(result);
            }
            Came::Corrected(corrected) => lane.corrected = Some(corrected),
        }
        Ok(())
    }

    /// The read of the counterparty's `identity.json`, for `lane`. `None` if its turn has no time
    /// left for it.
    pub(super) fn ask_lane_doc(&mut self, lane: &Lane) -> Option<LaneRequest> {
        let own = self.state.meta.identity;
        let limit_ms = {
            let due = waiting_work(&self.lanes, &self.peer_requests, &own);
            self.places
                .read_limit_ms(&lane.mark, due, || self.env.clock.now_ms())
        };
        if limit_ms == 0 {
            return None;
        }
        let read = self.peer_requests.ask_identity(
            &lane.to,
            Some(limit_ms),
            &self.env.homeserver,
            &self.env.clock,
        );
        let read = async move { LaneAnswer::Identity(Box::new(read.ask().await)) };
        Some(LaneRequest::apart(read))
    }

    /// The delivery of the own `identity.json` that `lane` still owes once its messages went. It
    /// is due until its answer is taken, so a request the host drops is made again. When there is
    /// none to make the lane ends, and the next message to the counterparty brings it. It waits as
    /// the messages do ([`is_recipient_limited`]).
    async fn hand_over_owed(&mut self, lane: &mut Lane) -> Result<Step, AppError> {
        let to = &lane.to;
        if !self.lanes.owes_identity(to)
            || lane.silent.is_some()
            || is_recipient_limited(&self.reader(), &self.lanes, to, None).await?
            || !self.owes_identity(to).await?
            || self.may_ask_others().await?.is_err()
        {
            return Ok(Step::Over);
        }
        if self.lane_turn_is_over(&lane.mark) {
            return Ok(Step::GivesWay);
        }
        let own = self.state.meta.identity;
        let doc_result = lane_doc(
            &self.reader(),
            &self.lanes,
            own,
            &self.state.own_doc,
            self.now(),
            to,
        )
        .await;
        let request = match doc_result {
            Ok(Some(doc)) if !self.lane_fits_at(lane, &doc.inbox().url) => {
                return Ok(Step::GivesBack);
            }
            Ok(Some(doc)) => self.ask_hand_over(to, &doc, None),
            Ok(None) => match self.ask_lane_doc(lane) {
                Some(request) => Ok(request),
                None => return Ok(Step::GivesWay),
            },
            Err(error) => Err(error),
        };
        match request {
            Ok(request) => Ok(Step::Ask(request)),
            Err(error) if is_local(&error) => Err(error),
            Err(_) => Ok(Step::Over),
        }
    }
}

/// Whether `error` says a server gave no answer at all. A request the app ended itself says
/// nothing of the server.
pub(super) fn no_answer(error: &AppError) -> bool {
    error.unkept().failed_on_the_way()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server that gave no answer is silent. One whose request the app ended itself isn't, also
    /// when that request was for a kept batch.
    #[test]
    fn test_lanes_request_that_gave_way_shows_no_silence() {
        use crate::error::TransportError;
        for (error, silent) in [
            (TransportError::Timeout, true),
            (TransportError::GaveWay, false),
        ] {
            let kept = AppError::Kept {
                batch_id: [1; 16],
                error: Box::new(error.clone().into()),
            };
            assert_eq!(no_answer(&error.into()), silent);
            assert_eq!(no_answer(&kept), silent);
        }
    }

    /// Each turn that ended no try makes the next one twice as long and puts the counterparty
    /// behind the others, until a turn is longer than two requests take. One cut short does
    /// neither, and an answer that ended a try makes it new work again.
    #[test]
    fn test_lanes_next_turn_goes_by_the_last_one() {
        let limit_ms = Some(20 * TURN_MS);
        let next = |due: &Due| {
            let turn = due.turn(&[1; 32], &[2; 32]);
            (due.came, turn.later, turn.turn_ms)
        };
        let mut due = Due::new(1);
        assert_eq!(next(&due), (1, false, TURN_MS));
        for (came, times) in [(2, 2), (3, 4), (4, 8), (5, 16), (6, 32), (7, 64), (8, 64)] {
            due.waits_again(Ended::Unserved, came, limit_ms);
            assert_eq!(next(&due), (came, true, times * TURN_MS));
            due.waits_again(Ended::CutShort, 100, limit_ms);
            assert_eq!(next(&due), (came, true, times * TURN_MS));
        }
        due.waits_again(Ended::Served, 9, limit_ms);
        assert_eq!(next(&due), (9, false, TURN_MS));
        due.waits_again(Ended::Unserved, 10, limit_ms);
        assert_eq!(next(&due), (10, true, 2 * TURN_MS));
    }

    fn peer_doc(
        key: &pubky_dispatch_core::keys::IdentityKey,
        version: u64,
        origin: &str,
    ) -> IdentityDoc {
        use pubky_dispatch_core::records::{IdentityBody, IdentityPolicy, Inbox};
        let mut body = IdentityBody::first(
            key.public(),
            [0; 16],
            Inbox::new(origin, [9; 32]),
            IdentityPolicy::default(),
        );
        body.version = version;
        IdentityDoc::sign(key, body).unwrap()
    }

    #[tokio::test]
    async fn test_lane_doc_and_still_stands_enforce_freshness_equivocation_and_authority() {
        use crate::app::state::Tx;
        use crate::store::{MemoryStore, StoreHandle};
        use pubky_dispatch_core::keys::IdentityKey;

        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/lane-test", store.clone());
        let own_key = IdentityKey::from_secret([61; 32]);
        let peer_key = IdentityKey::from_secret([62; 32]);
        let own_doc = peer_doc(&own_key, 1, "https://own.example");
        let peer = peer_doc(&peer_key, 1, "https://peer.example");
        let peer_id = peer_key.public();
        let auth = [own_doc.hash(), [4; 32]];

        // Store a fresh copy of `peer` read at t = 1_000.
        let mut tx = Tx::new("client/lane-test");
        identity::take_peer_read(
            &mut tx,
            peer.clone(),
            None,
            false,
            SourceReads::of_homeserver(1_000),
            1_000,
        )
        .unwrap();
        tx.commit(&store).await.unwrap();

        let mut lanes = Lanes::default();
        // Own identity returns own_doc immediately without touching store.
        let own_resolved = lane_doc(
            &reader,
            &lanes,
            own_key.public(),
            &own_doc,
            1_500,
            &own_key.public(),
        )
        .await
        .unwrap();
        assert_eq!(own_resolved.unwrap().hash(), own_doc.hash());

        // Fresh copy of peer is returned; stale copy without lane read returns None.
        let fresh = lane_doc(&reader, &lanes, own_key.public(), &own_doc, 1_500, &peer_id)
            .await
            .unwrap();
        assert_eq!(fresh.unwrap().hash(), peer.hash());
        let stale_now = 1_000 + identity::DOC_CACHE_MS + 1;
        assert!(
            lane_doc(
                &reader,
                &lanes,
                own_key.public(),
                &own_doc,
                stale_now,
                &peer_id
            )
            .await
            .unwrap()
            .is_none()
        );

        // A recent lane read with no held copy for an unknown peer returns NotNow.
        let missing_peer = [63; 32];
        lanes.identity_due(missing_peer);
        lanes.record_identity_answer(
            &missing_peer,
            &IdentityRead {
                pubky: missing_peer,
                began: crate::app::peer::ReadBegan {
                    number: 1,
                    load: std::sync::Weak::new(),
                    at_ms: 1_500,
                },
                copy: None,
                cut: false,
            },
        );
        assert!(matches!(
            lane_doc(
                &reader,
                &lanes,
                own_key.public(),
                &own_doc,
                1_600,
                &missing_peer
            )
            .await,
            Err(AppError::Refused(Refusal::NotNow(_)))
        ));

        // still_stands checks authority, address, and absence of equivocation mark.
        let addr = Address::of(&peer);
        assert!(
            still_stands(&reader, auth, &peer_id, &addr, &auth)
                .await
                .unwrap()
        );
        assert!(
            !still_stands(&reader, auth, &peer_id, &addr, &[[0; 32]; 2])
                .await
                .unwrap()
        );

        let mut tx = Tx::new("client/lane-test");
        tx.put(&super::super::state::key::ident_equivocated(&peer_id), &())
            .unwrap();
        tx.commit(&store).await.unwrap();
        assert!(
            !still_stands(&reader, auth, &peer_id, &addr, &auth)
                .await
                .unwrap()
        );
        assert!(matches!(
            lane_doc(&reader, &lanes, own_key.public(), &own_doc, 1_500, &peer_id).await,
            Err(AppError::Refused(Refusal::NotNow(_)))
        ));
    }

    #[tokio::test]
    async fn test_limited_recipients_and_read_cut_coordinate_store_and_lanes() {
        use crate::app::peer::ReadBegan;
        use crate::app::state::Tx;
        use crate::store::{MemoryStore, StoreHandle};
        use pubky_dispatch_core::keys::IdentityKey;

        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/lane-test2", store.clone());
        let peer_key = IdentityKey::from_secret([64; 32]);
        let peer = peer_doc(&peer_key, 1, "https://peer-a.example");
        let moved = peer_doc(&peer_key, 2, "https://peer-b.example");
        let peer_id = peer_key.public();

        let mut tx = Tx::new("client/lane-test2");
        identity::take_peer_read(
            &mut tx,
            peer.clone(),
            None,
            false,
            SourceReads::of_homeserver(1_000),
            1_000,
        )
        .unwrap();
        tx.commit(&store).await.unwrap();

        let mut lanes = Lanes::default();
        lanes.note_rate_limit(peer_id, 1_000..5_000, Address::of(&peer));

        assert!(
            limited_recipients(&reader, &lanes, 2_000)
                .await
                .unwrap()
                .contains(&peer_id)
        );
        assert!(
            is_recipient_limited(&reader, &lanes, &peer_id, Some("m1"))
                .await
                .unwrap()
        );

        // Once the peer moves to another Dispatch address, the old address limit no longer applies.
        let held = identity::held_copy(&reader, &peer_id).await.unwrap();
        let mut tx = Tx::new("client/lane-test2");
        identity::take_peer_read(
            &mut tx,
            moved,
            held,
            false,
            SourceReads::of_homeserver(2_500),
            2_500,
        )
        .unwrap();
        tx.commit(&store).await.unwrap();
        assert!(
            !limited_recipients(&reader, &lanes, 3_000)
                .await
                .unwrap()
                .contains(&peer_id)
        );
        assert!(
            !is_recipient_limited(&reader, &lanes, &peer_id, Some("m1"))
                .await
                .unwrap()
        );

        // note_lane_read_cut records Brought::Cut when a non-equivocated copy is held.
        lanes.identity_due(peer_id);
        let cut_read = IdentityRead {
            pubky: peer_id,
            began: ReadBegan {
                number: 1,
                load: std::sync::Weak::new(),
                at_ms: 3_000,
            },
            copy: None,
            cut: true,
        };
        note_lane_read_cut(&reader, &mut lanes, &cut_read)
            .await
            .unwrap();
        assert!(matches!(
            lanes.just_read(&peer_id, 3_001),
            Some(Brought::Cut)
        ));
    }

    #[test]
    fn test_rate_limit_wait_and_record_lane_identity_answer_without_app() {
        use crate::app::peer::ReadBegan;
        use pubky_dispatch_core::http::ErrorCode;
        use pubky_dispatch_core::keys::IdentityKey;

        let limited_err = AppError::Dispatch(ClientError::Dispatch {
            status: 429,
            code: ErrorCode::RateLimited,
            message: "slow".into(),
            current: serde_json::Value::Null,
            known_version: None,
            retry_after: Some(5),
            head_present: false,
        });
        assert_eq!(rate_limit_wait(&Ok(()), &None, 1_000), None);
        assert_eq!(
            rate_limit_wait(&Err(limited_err), &None, 1_000),
            Some(1_000..6_000)
        );
        let append_limited = AppError::Dispatch(ClientError::Dispatch {
            status: 429,
            code: ErrorCode::RateLimited,
            message: "slow".into(),
            current: serde_json::Value::Null,
            known_version: None,
            retry_after: Some(3),
            head_present: false,
        });
        assert_eq!(
            rate_limit_wait(&Ok(()), &Some(Err(append_limited)), 2_000),
            Some(2_000..5_000)
        );

        let peer_key = IdentityKey::from_secret([65; 32]);
        let doc = peer_doc(&peer_key, 1, "https://peer-c.example");
        let peer_id = peer_key.public();
        let mut lanes = Lanes::default();
        lanes.identity_due(peer_id);
        let read_none = IdentityRead {
            pubky: peer_id,
            began: ReadBegan {
                number: 1,
                load: std::sync::Weak::new(),
                at_ms: 1_000,
            },
            copy: None,
            cut: false,
        };
        lanes.record_identity_answer(&peer_id, &read_none);
        assert!(matches!(
            lanes.just_read(&peer_id, 1_005),
            Some(Brought::Nothing)
        ));
        let read_copy = IdentityRead {
            copy: Some(doc.clone()),
            ..read_none
        };
        lanes.record_identity_answer(&peer_id, &read_copy);
        assert!(matches!(
            lanes.just_read(&peer_id, 1_005),
            Some(Brought::Copy(1, h)) if h == doc.hash()
        ));
    }

    #[test]
    fn test_lanes_refusal_rest_window_and_peer_clearance() {
        let mut lanes = Lanes::default();
        let bob = [2; 32];
        let carol = [3; 32];
        let first_refusal = 10_000;
        let past_quick = first_refusal + UNDELIVERABLE_QUICK_MS;

        lanes.note_refused("m1", bob, past_quick);
        lanes.note_refused("m2", carol, past_quick);

        assert!(!lanes.is_refusal_resting(
            "m1",
            Some(first_refusal),
            first_refusal + UNDELIVERABLE_QUICK_MS - 1,
            || false,
        ));
        assert!(lanes.is_refusal_resting("m1", Some(first_refusal), past_quick, || false));
        assert!(lanes.is_refusal_resting(
            "m1",
            Some(first_refusal),
            past_quick + UNDELIVERABLE_RETRY_MS - 1,
            || false,
        ));
        assert!(!lanes.is_refusal_resting(
            "m1",
            Some(first_refusal),
            past_quick + UNDELIVERABLE_RETRY_MS,
            || false,
        ));
        assert!(!lanes.is_refusal_resting("m1", Some(first_refusal), past_quick, || true));

        assert_eq!(lanes.refused_for_peer(&bob), vec!["m1".to_owned()]);
        lanes.retry_refused_by(&bob);
        assert!(lanes.refused_for_peer(&bob).is_empty());
        assert_eq!(lanes.refused_for_peer(&carol), vec!["m2".to_owned()]);

        lanes.note_refused("m3", bob, past_quick + UNDELIVERABLE_RETRY_MS);
        assert!(lanes.refused_at("m2").is_none());
        assert!(lanes.refused_at("m3").is_some());

        lanes.clear_refused();
        assert!(lanes.refused_at("m3").is_none());
    }

    #[test]
    fn test_lanes_place_rate_limit_and_put_off_lifecycle() {
        use crate::app::turns::Places;

        let mut lanes = Lanes::default();
        let mut places = Places::default();
        let own = [1; 32];
        let bob = [9; 32];
        let address = Address {
            origin: "https://bob.example".into(),
            generation: 1,
        };

        lanes.message_due(bob, Place::new(false, 200, "flushed"), false);
        lanes.send_now(bob, "second", false, false);
        lanes.send_now(bob, "first", false, true);
        lanes.put_first(&bob, "first");
        assert_eq!(
            lanes.messages_to_send(),
            BTreeSet::from([
                "first".to_owned(),
                "second".to_owned(),
                "flushed".to_owned()
            ])
        );

        let started = places.next_turns(lanes.waiting(&own), 1_000);
        assert_eq!(started, vec![(WorkKind::Lane, bob)]);

        let (turn, trying, reread) = lanes.prepare_open(&bob, &own).unwrap();
        let mark = places.take(turn, 1_000);
        let lane = Lane::new(bob, mark, trying, reread);
        assert!(places.is_open((WorkKind::Lane, bob), 1_000));
        let origin: Arc<str> = "https://bob.example".into();
        lanes.set_server(&lane.to, Arc::clone(&origin));
        assert!(places.fits_at(&lane.mark, &origin, 1_000));
        assert!(places.may_stay(&lane.mark, lanes.waiting(&own), 1_000));

        let first = Trying::of(lanes.next_message(&bob).unwrap());
        assert_eq!(first.msg_id, "first");
        places.is_served(&lane.mark);
        assert!(lanes.message_tried(&lane.to, &first));
        assert!(lanes.went_at_once("first"));

        lanes.note_rate_limit(bob, 1_000..6_000, address.clone());
        assert_eq!(lanes.limited_at(2_000), vec![(bob, address.clone())]);
        assert_eq!(
            lanes.limited_address_if_waiting(&bob, Some("second")),
            Some(&address)
        );
        lanes.send_now(bob, "urgent", false, true);
        assert_eq!(lanes.limited_address_if_waiting(&bob, Some("urgent")), None);
        assert!(lanes.waits_over(5_999).is_empty());
        assert!(!lanes.waits_over(6_000).is_empty());
        lanes.end_waits(6_000);
        assert!(lanes.limited_at(6_000).is_empty());

        places.leave((WorkKind::Lane, bob));
        lanes.close(&bob);
        assert!(!places.is_open((WorkKind::Lane, bob), 6_000));
        assert!(lanes.messages_to_send().is_empty());
    }
}
