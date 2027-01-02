//! Whose turn it is to ask another person's servers, for the messages to send and the senders to
//! look up alike.
//!
//! A server that accepts a request and never answers it holds it for as long as the transport
//! allows. So that such servers hold up nobody else, a counterparty asks in turns:
//!
//! - **A place** is what a counterparty's lane or the look-up of a sender needs to ask
//!   anything, and it keeps it until its request has ended. There are [`PEERS_ASKED_AT_ONCE`],
//!   and those at one Dispatch have at most half of them. The app knows the Dispatch of a
//!   counterparty by the `identity.json` it holds, and no Homeserver: a sender's look-up, and a
//!   lane that has no copy yet, count for no server.
//! - **New and later work:** a counterparty is new work again once what it was due for ended with
//!   an answer: the try of a message, or the look-up. Until then it is later work after a turn,
//!   and so is a sender the app knows nothing of. Each kind has half of the places for
//!   itself, of all and of each server's, and uses what the other leaves free, but new work gets
//!   back what it lent after [`TURN_MS`]. Within a kind, first come first served.
//! - **A turn** covers all requests of a lane and lasts [`TURN_MS`], for later work twice as long
//!   each time, until it is longer than two requests take. Then the lane gives way to work that
//!   waits and can take its place, and goes on later. If none waits, nothing is cut. Later work
//!   that has to go sooner, from a place it was lent, keeps its number in the line and the length
//!   of its turn, so it comes to a turn it can use.
//! - **What ends only by itself** has at most as many places as later work has for itself, and
//!   counts among these meanwhile, so all the others change hands when they are to
//!   ([`Places::may_stay`]). It is a read by the host, for which others get [`READ_LIMIT_MS`] or, with
//!   no such place left, what remains of a first turn, and the append that uses up an invite code.
//!   Work that can't go on without such a place waits for one.
//! - **What the user waits for** goes at once, whoever has places, and keeps its own until it is
//!   done ([`Turn::at_once`]). It counts as one of those that end only by themselves. What else is
//!   due to the same counterparty waits for a turn like any other work.
//! - **While a call holds the app** ([`App::drive_held`]) nobody gives way: its own requests end
//!   with an answer or by their time limits, and what other drivers' lanes were told stands. A
//!   read by the host that can't have [`READ_LIMIT_MS`] still ends with a first turn.
//!
//! [`turns`] decides it, a pure function of the places taken and the work that waits.
//! [`super::App::work_due`] asks it what may start, and tells the others by their [`Mark`] when to give
//! way, which ends their request by itself ([`super::StepAsk::ask`]).

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::Poll;

use futures_util::FutureExt;
use futures_util::future::poll_fn;
use futures_util::task::AtomicWaker;

use super::peer::WorkKind;
use crate::clock::Clock;
use crate::transport::{BoxFuture, Transport};

/// How many counterparties are asked at the same time: each lane, and each look-up of a sender,
/// counts as one. An open request takes a file, of which some phones give an app only 256; with
/// fewer places everybody waits longer for theirs.
pub const PEERS_ASKED_AT_ONCE: usize = 64;

pub(crate) use crate::transport::TURN_MS;

/// The longest read of an `identity.json`: as long as an ordinary call to a Dispatch
/// has by default ([`crate::transport::TimeoutClass::Ordinary`]).
pub(super) const READ_LIMIT_MS: u64 = 10_000;

/// What a counterparty needs a place for.
pub(super) type Work = (WorkKind, [u8; 32]);

/// How many places there are, and how long a first turn is.
#[derive(Clone, Copy)]
pub(super) struct Limits {
    places: usize,
    turn_ms: u64,
}

const LIMITS: Limits = Limits {
    places: PEERS_ASKED_AT_ONCE,
    turn_ms: TURN_MS,
};

/// Whose turn it is, and how it counts.
#[derive(Clone)]
pub(super) struct Turn {
    pub(super) work: Work,
    /// The origin of the counterparty's Dispatch, once it is known.
    pub(super) server: Option<Arc<str>>,
    pub(super) later: bool,
    pub(super) turn_ms: u64,
    /// What it asks next ends only by itself: only a place it can keep that long is of use.
    pub(super) is_long: bool,
    /// It waits for no place, takes one more than there are if it has to, and keeps it until what
    /// goes at once is done: the user waits for it, a call holds the app for it, or it asks the own
    /// Dispatch.
    pub(super) at_once: bool,
}

/// A place taken.
#[derive(Clone)]
struct Place {
    turn: Turn,
    since_ms: u64,
    /// Whether its request may be given up for others.
    can_go: bool,
    /// It may be taken for a request that ends only by itself.
    is_long: bool,
}

impl Place {
    /// The place `turn` takes at `now`. Its first request isn't out yet.
    fn of(turn: Turn, now: u64) -> Self {
        Self {
            is_long: turn.is_long || turn.at_once,
            turn,
            since_ms: now,
            can_go: false,
        }
    }

    /// Whether it is one of later work's places, as each is that others can't get back.
    fn is_later(&self) -> bool {
        self.turn.later || self.is_long
    }

    /// When its turn is over.
    fn ends_ms(&self) -> u64 {
        self.since_ms.saturating_add(self.turn.turn_ms)
    }
}

/// Work that waits for a place.
#[derive(Clone)]
pub(super) struct Waiting {
    pub(super) turn: Turn,
    /// Its number in the line ([`super::lane::Lanes::comes`]).
    pub(super) came: u64,
}

/// What [`turns`] decides.
#[derive(Default, Debug, PartialEq, Eq)]
struct Turns {
    /// Whom to start.
    start: Vec<Work>,
    /// Who gives way, and when.
    give_way: Vec<(Work, u64)>,
}

/// All places, or those of one server.
#[derive(Clone, Copy)]
struct Scope<'a> {
    server: Option<&'a str>,
    places: usize,
}

impl Scope<'_> {
    fn holds(&self, turn: &Turn) -> bool {
        self.server.is_none() || self.server == turn.server.as_deref()
    }

    /// How many places are taken, and how many of them by this kind.
    fn taken(&self, taken: &[Place], later: bool) -> (usize, usize) {
        let here = taken.iter().filter(|place| self.holds(&place.turn));
        here.fold((0, 0), |(all, own), place| {
            (all + 1, own + usize::from(place.is_later() == later))
        })
    }

    /// How many of the places each kind has for itself.
    fn share(&self) -> usize {
        self.places / 2
    }
}

impl Limits {
    fn at_server(self) -> usize {
        self.places / 2
    }

    /// The places `turn` has to find one free in: those of its server first, then all.
    fn scopes(self, turn: &Turn) -> impl Iterator<Item = Scope<'_>> {
        let server = turn.server.as_deref();
        let at_server = server.map(|server| Scope {
            server: Some(server),
            places: self.at_server(),
        });
        let all = Scope {
            server: None,
            places: self.places,
        };
        at_server.into_iter().chain([all])
    }

    /// When a place that is lent goes back.
    fn back_ms(self, place: &Place) -> u64 {
        place.since_ms.saturating_add(self.turn_ms)
    }

    /// Whether one more place that `turn` could have may be taken for a request that ends only by
    /// itself. No more are than later work has for itself, so the others change hands after a first
    /// turn.
    fn takes_long(self, taken: &[Place], turn: &Turn) -> bool {
        self.scopes(turn).all(|scope| {
            let long = taken.iter().filter(|place| place.is_long);
            long.filter(|place| scope.holds(&place.turn)).count() < scope.share()
        })
    }

    /// Who gives way so that `next` can start, and when. Empty if nobody can yet.
    /// `wants` says at which servers, or where at all (`None`), later work waits or new work does.
    fn give_way(
        self,
        taken: &[Place],
        next: &Turn,
        wants: &BTreeSet<(Option<&str>, bool)>,
    ) -> Vec<(Work, u64)> {
        let mut going: Vec<(&Place, u64)> = Vec::new();
        if next.is_long && !self.takes_long(taken, next) {
            return Vec::new();
        }
        for scope in self.scopes(next) {
            let (all, own) = scope.taken(taken, next.later);
            if all < scope.places {
                continue;
            }
            let has_share = own < scope.share();
            let may_go_beyond = has_share || !wants.contains(&(scope.server, !next.later));
            // Whoever gives way at the server leaves one of all the places too.
            if let [(place, _)] = going[..]
                && (may_go_beyond || place.is_later() == next.later)
            {
                continue;
            }
            // If its kind has its share, one of the same kind gives way after its turn, or one of
            // the other if its own all end only by themselves and none of the other waits. If not,
            // the other kind has more than its own, and those taken last are lent: they go back
            // after a first turn. Those that end only by themselves are among its own, and nobody
            // waits for them.
            let of = |later: bool| {
                let here = taken.iter();
                here.filter(move |place| scope.holds(&place.turn) && place.is_later() == later)
            };
            let all_stay = of(next.later).all(|place| place.is_long);
            let is_other = has_share || (all_stay && may_go_beyond);
            let (long, here): (Vec<&Place>, Vec<_>) =
                of(next.later != is_other).partition(|place| place.is_long);
            let kept = if has_share {
                scope.share().saturating_sub(long.len())
            } else {
                0
            };
            let until = |place: &Place| {
                if has_share {
                    self.back_ms(place)
                } else {
                    place.ends_ms()
                }
            };
            let could = here.into_iter().skip(kept).filter(|place| place.can_go);
            let Some(place) = could.min_by_key(|place| until(place)) else {
                return Vec::new();
            };
            going.push((place, until(place)));
        }
        let Some(at) = going.iter().map(|(_, at)| *at).max() else {
            return Vec::new();
        };
        going
            .iter()
            .map(|(place, _)| (place.turn.work, at))
            .collect()
    }
}

/// Whom of the `waiting` to start, and which of the `places` are to be given up when. The places
/// are in the order they were taken.
fn turns(limits: Limits, places: &[Place], mut waiting: Vec<Waiting>, now: u64) -> Turns {
    waiting.sort_unstable_by_key(|w| (w.turn.later, w.came));
    let mut taken = places.to_vec();
    let mut turns = Turns::default();
    // First what each kind has for itself, then what the other leaves free.
    for beyond in [false, true] {
        waiting.retain(|w| {
            let is_free = |scope: Scope<'_>| {
                let (all, own) = scope.taken(&taken, w.turn.later);
                all < scope.places && (beyond || own < scope.share())
            };
            let starts = taken.len() < limits.places
                && limits.scopes(&w.turn).all(is_free)
                && (!w.turn.is_long || limits.takes_long(&taken, &w.turn));
            if starts {
                turns.start.push(w.turn.work);
                taken.push(Place::of(w.turn.clone(), now));
            }
            !starts
        });
    }
    let wants: BTreeSet<_> = waiting
        .iter()
        .flat_map(|w| [None, w.turn.server.as_deref()].map(|server| (server, w.turn.later)))
        .collect();
    for next in &waiting {
        if !taken.iter().any(|place| place.can_go) {
            break;
        }
        let going = limits.give_way(&taken, &next.turn, &wants);
        if !going.is_empty() {
            taken.retain(|place| going.iter().all(|(work, _)| *work != place.turn.work));
            taken.push(Place::of(next.turn.clone(), now));
            turns.give_way.extend(going);
        }
    }
    turns
}

/// Tells the holder of a place when to give way.
pub(super) struct Mark {
    /// App clock; [`u64::MAX`] while nobody waits for the place.
    gives_way_ms: AtomicU64,
    waker: AtomicWaker,
}

impl Mark {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            gives_way_ms: AtomicU64::new(u64::MAX),
            waker: AtomicWaker::new(),
        })
    }

    fn at(&self) -> u64 {
        self.gives_way_ms.load(Ordering::Acquire)
    }

    fn set(&self, gives_way_ms: u64) {
        if self.gives_way_ms.swap(gives_way_ms, Ordering::AcqRel) != gives_way_ms {
            self.waker.wake();
        }
    }

    /// Wait until the holder is to give way.
    pub(super) async fn reached(&self, clock: &dyn Clock, transport: &dyn Transport) {
        let mut timer: Option<(u64, BoxFuture<'static, ()>)> = None;
        poll_fn(|cx| {
            // As in `WaitEnd::ended`: either `wake` finds this waker or the load sees the mark.
            self.waker.register(cx.waker());
            let at = self.at();
            let left_ms = at.saturating_sub(clock.now_ms());
            if left_ms == 0 {
                return Poll::Ready(());
            }
            if at == u64::MAX {
                timer = None;
            } else if timer.as_ref().is_none_or(|(set, _)| *set != at) {
                timer = Some((at, transport.sleep(left_ms)));
            }
            timer
                .as_mut()
                .map_or(Poll::Pending, |(_, timer)| timer.poll_unpin(cx))
        })
        .await;
    }
}

/// How long a request is out at most.
pub(super) struct OutSince {
    /// When it was first polled, app clock, until its answer came: nothing is asked before,
    /// however long the turn that gave it goes on, and an answer may wait for its turn.
    pub(super) since_ms: Arc<Mutex<Option<u64>>>,
    pub(super) limit_ms: u64,
}

impl OutSince {
    /// Whether the request is older than it can get while the device is awake: the timers of a
    /// transport can stand still while the device sleeps, and the connection is dead then.
    fn is_late(&self, now: u64) -> bool {
        let since_ms = *self.since_ms.lock().unwrap_or_else(PoisonError::into_inner);
        since_ms.is_some_and(|since| now.saturating_sub(since) > self.limit_ms)
    }
}

/// How a turn came to its end for others.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Ended {
    /// An answer ended what the counterparty was due for, or a part of it.
    Served,
    /// It had its time, without such an answer.
    Unserved,
    /// It had to give a place back that it was lent, before its time was over, or one that was of
    /// no use to it.
    CutShort,
}

struct Taken {
    /// The place is free again once nobody holds the request or its answer.
    mark: Weak<Mark>,
    place: Place,
    /// Its request, if the longest it takes is known.
    out: Option<OutSince>,
    /// [`Ended::Served`].
    is_served: bool,
}

impl Taken {
    /// Whether it still stands in the way of another.
    fn is_open(&self, now: u64) -> bool {
        self.mark.strong_count() > 0 && !self.out.as_ref().is_some_and(|out| out.is_late(now))
    }

    fn is_of(&self, mark: &Arc<Mark>) -> bool {
        std::ptr::eq(self.mark.as_ptr(), Arc::as_ptr(mark))
    }
}

/// The places taken, in the order they were taken. In memory only.
#[derive(Default)]
pub(super) struct Places {
    taken: Vec<Taken>,
    /// The only kind of work the driver under way does, which holds the app: nobody else gets a
    /// place meanwhile ([`super::App::drive_held`]).
    only: Option<WorkKind>,
    /// How many turns there were.
    #[cfg(test)]
    turns: usize,
}

impl Places {
    /// Restrict new places to `only` while a held driver runs, or `None` to allow all work.
    pub(super) fn set_only(&mut self, only: Option<WorkKind>) {
        self.only = only;
    }

    #[cfg(test)]
    pub(super) fn only(&self) -> Option<WorkKind> {
        self.only
    }

    #[cfg(test)]
    pub(super) fn turns(&self) -> usize {
        self.turns
    }
    /// Whether `work` has a place at `now`.
    pub(super) fn is_open(&self, work: Work, now: u64) -> bool {
        let mut taken = self.taken.iter();
        taken.any(|taken| taken.place.turn.work == work && taken.is_open(now))
    }

    /// Take a place for `turn`.
    pub(super) fn take(&mut self, turn: Turn, now: u64) -> Arc<Mark> {
        self.taken
            .retain(|taken| taken.mark.strong_count() > 0 && taken.place.turn.work != turn.work);
        #[cfg(test)]
        {
            self.turns += 1;
        }
        let mark = Mark::new();
        self.taken.push(Taken {
            mark: Arc::downgrade(&mark),
            place: Place::of(turn, now),
            out: None,
            is_served: false,
        });
        mark
    }

    /// The place of `work` is free, whoever still holds its request.
    pub(super) fn leave(&mut self, work: Work) {
        self.taken.retain(|taken| taken.place.turn.work != work);
    }

    /// The holder of `mark` is about to ask the Dispatch at `server`. Returns whether it may: not
    /// if others have the part of the places there that one server gets, unless it went at once.
    pub(super) fn fits_at(&mut self, mark: &Arc<Mark>, server: &Arc<str>, now: u64) -> bool {
        let open = self.taken.iter().filter(|taken| taken.is_open(now));
        let there = open.filter(|taken| taken.place.turn.server.as_ref() == Some(server));
        let others = there.filter(|taken| !taken.is_of(mark)).count();
        let Some(taken) = self.entry(mark) else {
            return false;
        };
        let turn = &mut taken.place.turn;
        turn.server.as_ref() == Some(server) || {
            turn.server = Some(Arc::clone(server));
            turn.at_once || others < LIMITS.at_server()
        }
    }

    fn entry(&mut self, mark: &Arc<Mark>) -> Option<&mut Taken> {
        self.taken.iter_mut().find(|taken| taken.is_of(mark))
    }

    /// Whether `mark` is of a place still taken.
    pub(super) fn holds(&self, mark: &Arc<Mark>) -> bool {
        self.taken.iter().any(|taken| taken.is_of(mark))
    }

    /// The next request of a turn goes out, which may be given up for others or not (`can_go`).
    pub(super) fn asks(&mut self, mark: &Arc<Mark>, out: Option<OutSince>, can_go: bool) {
        if let Some(taken) = self.entry(mark) {
            taken.out = out;
            taken.place.can_go = can_go && !taken.place.turn.at_once;
            if taken.place.can_go {
                taken.place.is_long = false;
                // Until [`Places::next_turns`] finds who wants the place.
                mark.set(u64::MAX);
            }
        }
    }

    /// The last request of `mark` ended. Until the next one goes out nothing keeps its place.
    pub(super) fn answered(&mut self, mark: &Arc<Mark>) {
        if let Some(taken) = self.entry(mark) {
            taken.place.can_go = !taken.place.turn.at_once;
            taken.place.is_long = taken.place.turn.at_once;
        }
    }

    /// An answer ended what the turn of `mark` was for, or a part of it.
    pub(super) fn is_served(&mut self, mark: &Arc<Mark>) {
        if let Some(taken) = self.entry(mark) {
            taken.is_served = true;
        }
    }

    /// How the turn of `mark` ended, which gives way at `now`, or gives back a place that is of no
    /// use to it (`gives_back`).
    pub(super) fn ended(&self, mark: &Arc<Mark>, now: u64, gives_back: bool) -> Ended {
        let Some(taken) = self.taken.iter().find(|taken| taken.is_of(mark)) else {
            return Ended::Unserved;
        };
        let ends_ms = taken.place.ends_ms();
        if taken.is_served {
            Ended::Served
        } else if gives_back || now < ends_ms && mark.at() < ends_ms {
            Ended::CutShort
        } else {
            // Also when the timer of its end was early by the clock.
            Ended::Unserved
        }
    }

    /// Whom to start, first those that wait for no place, and who gives way when: nobody while a
    /// call holds the app.
    fn turns_now(&self, due: impl Iterator<Item = Waiting>, now: u64) -> Turns {
        let (mut at_once, places, waiting) = self.line(due, now);
        let mut turns = turns(LIMITS, &places, waiting, now);
        at_once.append(&mut turns.start);
        turns.start = at_once;
        if self.only.is_some() {
            turns.give_way.clear();
        }
        turns
    }

    /// Whom to start at once, the places taken then, and who waits for one.
    fn line(
        &self,
        due: impl Iterator<Item = Waiting>,
        now: u64,
    ) -> (Vec<Work>, Vec<Place>, Vec<Waiting>) {
        let open = self.taken.iter().filter(|taken| taken.is_open(now));
        let mut places: Vec<Place> = open.map(|taken| taken.place.clone()).collect();
        let mut at_once = Vec::new();
        let mut waiting = Vec::new();
        let only = self.only;
        let due = due.filter(|next| !self.is_open(next.turn.work, now));
        for next in due.filter(|next| only.is_none_or(|only| next.turn.work.0 == only)) {
            if next.turn.at_once {
                at_once.push(next.turn.work);
                places.push(Place::of(next.turn, now));
            } else {
                waiting.push(next);
            }
        }
        (at_once, places, waiting)
    }

    /// Whom to start now. Those that are to give way for others hear when, but not from a call that
    /// holds the app: what another driver's lanes were told stands.
    pub(super) fn next_turns(&self, due: impl Iterator<Item = Waiting>, now: u64) -> Vec<Work> {
        let turns = self.turns_now(due, now);
        if self.only.is_some() {
            return turns.start;
        }
        for taken in &self.taken {
            let mut going = turns.give_way.iter();
            let at = going.find(|(work, _)| *work == taken.place.turn.work);
            // What ends only by itself was told when ([`Places::read_limit_ms`]).
            if let Some(mark) = taken.mark.upgrade().filter(|_| taken.place.can_go) {
                mark.set(at.map_or(u64::MAX, |(_, at)| *at));
            }
        }
        turns.start
    }

    /// Whether `work` may start now.
    pub(super) fn may_start(
        &self,
        work: Work,
        due: impl Iterator<Item = Waiting>,
        now: u64,
    ) -> bool {
        self.turns_now(due, now).start.contains(&work)
    }

    /// Whether the turn of `mark` may ask for something now that ends only by itself: its place is
    /// one for that, or can be, as nobody waits for one, not even somebody who couldn't have this
    /// one.
    pub(super) fn may_stay(
        &mut self,
        mark: &Arc<Mark>,
        due: impl Iterator<Item = Waiting>,
        now: u64,
    ) -> bool {
        let (_, places, waiting) = self.line(due, now);
        let is_wanted = waiting.iter().any(|next| next.turn.is_long);
        self.entry(mark).is_some_and(|own| {
            let place = &mut own.place;
            place.is_long |= !is_wanted && LIMITS.takes_long(&places, &place.turn);
            place.is_long
        })
    }

    /// How long the read may take that the host is about to make in the turn of `mark`, as nothing
    /// else ends it: [`READ_LIMIT_MS`] if [`Places::may_stay`], else until a first turn is over.
    pub(super) fn read_limit_ms(
        &mut self,
        mark: &Arc<Mark>,
        due: impl Iterator<Item = Waiting>,
        mut now: impl FnMut() -> u64,
    ) -> u64 {
        if self.may_stay(mark, due, now()) {
            return READ_LIMIT_MS;
        }
        let now = now();
        self.entry(mark).map_or(0, |own| {
            let ends_ms = LIMITS.back_ms(&own.place);
            mark.set(ends_ms);
            ends_ms.saturating_sub(now)
        })
    }

    /// Whether the turn of `mark` is over, right before its next request: somebody waits for its
    /// place, or what went at once is done.
    pub(super) fn turn_is_over(
        &self,
        mark: &Arc<Mark>,
        due: impl Iterator<Item = Waiting>,
        is_at_once: impl FnOnce(&[u8; 32]) -> bool,
        mut now: impl FnMut() -> u64,
    ) -> bool {
        let current = now();
        let mut taken = self.taken.iter();
        let Some(own) = taken.find(|taken| taken.is_of(mark)) else {
            return true;
        };
        let work = own.place.turn.work;
        if own.place.turn.at_once && !is_at_once(&work.1) {
            return true;
        }
        if current < LIMITS.back_ms(&own.place) {
            return false;
        }
        let turns = self.turns_now(due, now());
        let mut going = turns.give_way.iter();
        let at = going.find(|(gone, at)| *gone == work && *at <= current);
        if let Some((_, at)) = at {
            mark.set(*at);
        }
        at.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn work(n: usize) -> Work {
        let mut contact = [0; 32];
        contact[..8].copy_from_slice(&n.to_le_bytes());
        (WorkKind::Lane, contact)
    }

    fn turn(n: usize, server: Option<&str>, later: bool) -> Turn {
        Turn {
            work: work(n),
            server: server.map(Into::into),
            later,
            turn_ms: TURN_MS,
            is_long: false,
            at_once: false,
        }
    }

    /// Contacts whose servers never answer, but for the `healthy`, whose requests end at once.
    struct Phone {
        limits: Limits,
        places: Vec<Place>,
        waiting: Vec<Waiting>,
        came: u64,
        now: u64,
    }

    impl Phone {
        fn new(places: usize) -> Self {
            Self {
                limits: Limits {
                    places,
                    turn_ms: TURN_MS,
                },
                places: Vec::new(),
                waiting: Vec::new(),
                came: 0,
                now: 0,
            }
        }

        fn comes(&mut self, turn: Turn) {
            self.came += 1;
            self.waiting.push(Waiting {
                turn,
                came: self.came,
            });
        }

        fn count(&self, matches: impl Fn(&Turn) -> bool) -> usize {
            let taken = self.places.iter();
            taken.filter(|place| matches(&place.turn)).count()
        }

        /// Start whom it is the turn of. Returns when the first of the others gives way.
        fn starts(&mut self) -> Option<u64> {
            let turns = turns(self.limits, &self.places, self.waiting.clone(), self.now);
            for work in turns.start {
                let mut waiting = self.waiting.iter();
                let at = waiting.position(|w| w.turn.work == work).unwrap();
                let turn = self.waiting.remove(at).turn;
                let mut place = Place::of(turn, self.now);
                place.can_go = !place.is_long;
                self.places.push(place);
            }
            assert!(self.places.len() <= self.limits.places);
            for place in &self.places {
                let server = &place.turn.server;
                let there = self.count(|turn| turn.server.is_some() && turn.server == *server);
                assert!(there <= self.limits.at_server());
            }
            let after = super::turns(self.limits, &self.places, self.waiting.clone(), self.now);
            assert!(after.start.is_empty());
            after.give_way.into_iter().map(|(_, at)| at).min()
        }

        /// Go on until `healthy` has its place. Returns when that is.
        fn until_asked(&mut self, healthy: Work) -> u64 {
            loop {
                let next = self.starts();
                if self.places.iter().any(|p| p.turn.work == healthy) {
                    return self.now;
                }
                self.now = self.now.max(next.expect("somebody gives way"));
                let waiting = self.waiting.clone();
                let turns = turns(self.limits, &self.places, waiting, self.now);
                for (work, at) in turns.give_way {
                    if at > self.now {
                        continue;
                    }
                    let mut places = self.places.iter();
                    let place = places.position(|p| p.turn.work == work).unwrap();
                    let mut turn = self.places.remove(place).turn;
                    turn.turn_ms = if turn.later {
                        turn.turn_ms * 2
                    } else {
                        TURN_MS * 2
                    };
                    turn.later = true;
                    self.comes(turn);
                }
            }
        }
    }

    /// However many silent contacts came before, new work starts within its bound, with few
    /// places as with many: each turn half of them get to others.
    #[test]
    fn test_turns_new_work_starts_within_its_bound() {
        for places in [8, 16, 64, 128] {
            for others in [places, places + 1, 3 * places, 10 * places] {
                for at_one_server in [0, others / 2, others] {
                    let mut phone = Phone::new(places);
                    for n in 0..others {
                        phone.comes(turn(n, (n < at_one_server).then_some("one"), false));
                    }
                    phone.comes(turn(others, Some("healthy"), false));
                    let turns = (2 * (others + 1)).div_ceil(places);
                    let bound = u64::try_from(turns).unwrap() * TURN_MS;
                    let took = phone.until_asked(work(others));
                    assert!(
                        took <= bound,
                        "{places} places, {others} others, {at_one_server} at one server: {took}"
                    );
                }
            }
        }
    }

    /// Later work goes on behind an endless line of new work, and new work behind one of later
    /// work, however long the turns of that are by now.
    #[test]
    fn test_turns_no_kind_holds_up_the_other() {
        for later in [false, true] {
            let mut phone = Phone::new(PEERS_ASKED_AT_ONCE);
            for n in 0..PEERS_ASKED_AT_ONCE {
                let mut other = turn(n, None, !later);
                other.turn_ms = if later { TURN_MS } else { 32 * TURN_MS };
                phone.comes(other);
            }
            phone.starts();
            for n in 0..PEERS_ASKED_AT_ONCE {
                phone.comes(turn(1_000 + n, None, !later));
            }
            phone.comes(turn(9_999, None, later));
            assert_eq!(phone.until_asked(work(9_999)), TURN_MS, "later: {later}");
        }
    }

    /// Later work has half of the places while new work waits too, all of them if none does, and
    /// what it has beyond its half goes back after one short turn.
    #[test]
    fn test_turns_later_work_has_half() {
        let half = PEERS_ASKED_AT_ONCE / 2;
        let mut phone = Phone::new(PEERS_ASKED_AT_ONCE);
        for n in 0..PEERS_ASKED_AT_ONCE {
            let mut later = turn(n, None, true);
            later.turn_ms = 32 * TURN_MS;
            phone.comes(later);
        }
        assert_eq!(phone.starts(), None);
        assert_eq!(phone.count(|turn| turn.later), PEERS_ASKED_AT_ONCE);
        for n in 0..PEERS_ASKED_AT_ONCE {
            phone.comes(turn(1_000 + n, None, false));
        }
        assert_eq!(phone.starts(), Some(TURN_MS));
        phone.until_asked(work(1_000));
        assert_eq!(phone.count(|turn| turn.later), half);
        assert_eq!(phone.now, TURN_MS);

        let mut phone = Phone::new(PEERS_ASKED_AT_ONCE);
        for n in 0..PEERS_ASKED_AT_ONCE {
            phone.comes(turn(n, None, true));
            phone.comes(turn(1_000 + n, None, false));
        }
        phone.starts();
        assert_eq!(phone.count(|turn| turn.later), half);

        // New work that fits its server only beyond its half there still comes before later work
        // beyond its own.
        let mut phone = Phone::new(PEERS_ASKED_AT_ONCE);
        for n in 0..PEERS_ASKED_AT_ONCE {
            phone.comes(turn(n, None, true));
            phone.comes(turn(1_000 + n, Some("one"), false));
        }
        phone.starts();
        assert_eq!(phone.count(|turn| turn.later), half);
    }

    /// Nobody gives way while nobody waits, nor for work that couldn't take the place: the
    /// server it goes to has its half, and only one of its own makes room there.
    #[test]
    fn test_turns_place_is_given_up_only_for_who_can_take_it() {
        let half = PEERS_ASKED_AT_ONCE / 2;
        let mut phone = Phone::new(PEERS_ASKED_AT_ONCE);
        for n in 0..PEERS_ASKED_AT_ONCE {
            phone.comes(turn(n, (n < half).then_some("one"), false));
        }
        phone.starts();
        phone.now = 100 * TURN_MS;
        assert_eq!(phone.starts(), None);
        phone.comes(turn(1_000, Some("one"), false));
        phone.starts();
        let waiting = phone.waiting.clone();
        let going = turns(phone.limits, &phone.places, waiting, phone.now).give_way;
        assert_eq!(going, [(work(0), TURN_MS)]);

        // A request that ends only by itself isn't waited for by others.
        for place in &mut phone.places {
            place.can_go = place.turn.server.is_none();
        }
        let waiting = phone.waiting.clone();
        let going = turns(phone.limits, &phone.places, waiting, phone.now).give_way;
        assert_eq!(going, []);
    }

    /// Whole reads, which nobody can end, get no more places than later work has for itself, also
    /// while the others are free, and half as many at one server as this has. They count among
    /// these, new work's too, so new work gets back what it lent after a first turn.
    #[test]
    fn test_turns_whole_reads_have_half() {
        let half = PEERS_ASKED_AT_ONCE / 2;
        for (server, reads_later) in [
            (None, true),
            (None, false),
            (Some("one"), true),
            (Some("one"), false),
        ] {
            let most = if server.is_some() { half / 2 } else { half };
            let mut phone = Phone::new(PEERS_ASKED_AT_ONCE);
            for n in 0..2 * half {
                let mut read = turn(n, server, reads_later);
                read.is_long = true;
                phone.comes(read);
            }
            assert_eq!(phone.starts(), None);
            assert_eq!(phone.count(|turn| turn.is_long), most);
            for n in 0..PEERS_ASKED_AT_ONCE {
                let mut later = turn(1_000 + n, None, true);
                later.turn_ms = 32 * TURN_MS;
                phone.comes(later);
            }
            phone.starts();
            assert_eq!(phone.places.len(), PEERS_ASKED_AT_ONCE);
            for n in 0..half {
                phone.comes(turn(2_000 + n, None, false));
            }
            assert_eq!(phone.until_asked(work(2_000 + half - 1)), TURN_MS);
            assert_eq!(phone.count(|turn| turn.is_long), most);
            assert_eq!(phone.count(|turn| !turn.later && !turn.is_long), half);
        }
    }

    /// Requests that nobody can give up have all of later work's places. One that waits then has
    /// the place of new work after a first turn, unless more new work waits.
    #[test]
    fn test_turns_later_work_waits_for_no_request_that_stays() {
        let half = PEERS_ASKED_AT_ONCE / 2;
        for more_waits in [false, true] {
            let mut phone = Phone::new(PEERS_ASKED_AT_ONCE);
            for n in 0..half {
                let mut stays = turn(n, None, false);
                stays.is_long = true;
                phone.comes(stays);
                phone.comes(turn(1_000 + n, None, false));
            }
            phone.comes(turn(9_999, None, true));
            if more_waits {
                phone.comes(turn(2_000, None, false));
            }
            assert_eq!(phone.starts(), Some(TURN_MS));
            assert_eq!(phone.places.len(), 2 * half);
            let first = if more_waits { 2_000 } else { 9_999 };
            assert_eq!(phone.until_asked(work(first)), TURN_MS);
            assert_eq!(phone.count(|turn| turn.later), usize::from(!more_waits));
        }
    }

    /// Work that gives a place back that it was lent, or that is of no use to it, had no turn of
    /// its own, unless something was done in it.
    #[test]
    fn test_turns_lent_place_given_back_is_no_turn() {
        let mut places = Places::default();
        let mut later = turn(1, None, true);
        later.turn_ms = 8 * TURN_MS;
        let mark = places.take(later, 0);
        mark.set(TURN_MS);
        let ended = |places: &Places, now| places.ended(&mark, now, false);
        assert_eq!(ended(&places, TURN_MS), Ended::CutShort);
        // It was over by itself before the lane heard of it, or its timer was early.
        assert_eq!(ended(&places, 8 * TURN_MS), Ended::Unserved);
        mark.set(8 * TURN_MS);
        assert_eq!(ended(&places, 8 * TURN_MS - 1), Ended::Unserved);
        assert_eq!(places.ended(&mark, 8 * TURN_MS, true), Ended::CutShort);
        places.is_served(&mark);
        assert_eq!(ended(&places, TURN_MS), Ended::Served);
        assert_eq!(places.ended(&mark, TURN_MS, true), Ended::Served);
    }

    /// Releasing a held driver's `only` restriction (including via drop/cancellation) allows
    /// the opposite work kind to start and restores give-way fairness when a stalled sender or
    /// lane turn is cancelled.
    #[test]
    fn test_turns_exclusive_only_release_and_fairness_after_cancellation() {
        let lane_turn = |n: u8| Turn {
            work: (WorkKind::Lane, [n; 32]),
            server: None,
            later: false,
            turn_ms: TURN_MS,
            is_long: false,
            at_once: false,
        };
        let sender_turn = |n: u8| Turn {
            work: (WorkKind::Sender, [n; 32]),
            server: None,
            later: false,
            turn_ms: TURN_MS,
            is_long: false,
            at_once: false,
        };

        // 1. Stalled sender under `only = Some(Sender)` blocks lanes and suppresses give-way
        // deadlines; dropping the held guard and cancelling the stalled sender lets lanes run.
        let mut places = Places::default();
        let lane_waiting = Waiting {
            turn: lane_turn(1),
            came: 1,
        };
        let sender_waiting = Waiting {
            turn: sender_turn(2),
            came: 2,
        };
        let stalled_sender = places.take(sender_turn(99), 0);
        places.asks(&stalled_sender, None, true);

        places.set_only(Some(WorkKind::Sender));
        let due_sender = [lane_waiting.clone(), sender_waiting.clone()];
        let started = places.next_turns(due_sender.iter().cloned(), 0);
        assert_eq!(started, vec![(WorkKind::Sender, [2; 32])]);
        assert!(!places.may_start((WorkKind::Lane, [1; 32]), due_sender.iter().cloned(), 0));
        // While `only` is active, `next_turns` does not set a give-way deadline on existing marks.
        assert_eq!(stalled_sender.at(), u64::MAX);

        // Simulate held driver drop + cancelling the stalled sender turn.
        places.set_only(None);
        drop(stalled_sender);
        let started_after = places.next_turns(due_sender.iter().cloned(), TURN_MS);
        assert!(started_after.contains(&(WorkKind::Lane, [1; 32])));
        assert!(started_after.contains(&(WorkKind::Sender, [2; 32])));

        // 2. Fill all places with lanes under `only = Some(Lane)`, then release `only` and
        // verify give-way fairness wakes waiting sender work, and cancelling a stalled lane
        // frees a slot immediately for sender work.
        let mut places = Places::default();
        let mut lane_marks = Vec::new();
        for n in 0..PEERS_ASKED_AT_ONCE {
            let mut t = lane_turn(u8::try_from(n).unwrap());
            t.later = n >= PEERS_ASKED_AT_ONCE / 2;
            let mark = places.take(t, 0);
            places.asks(&mark, None, true);
            lane_marks.push(mark);
        }
        let waiting_sender = Waiting {
            turn: sender_turn(200),
            came: 1,
        };
        places.set_only(Some(WorkKind::Lane));
        assert!(
            places
                .next_turns([waiting_sender.clone()].into_iter(), 0)
                .is_empty()
        );
        assert!(lane_marks.iter().all(|m| m.at() == u64::MAX));

        // Release `only`: fairness schedules give-way at `TURN_MS` on occupied lanes.
        places.set_only(None);
        assert!(
            places
                .next_turns([waiting_sender.clone()].into_iter(), 0)
                .is_empty()
        );
        assert!(lane_marks.iter().any(|m| m.at() == TURN_MS));

        // Cancelling (dropping) one stalled lane frees a slot immediately for the waiting sender.
        drop(lane_marks.pop());
        assert_eq!(
            places.next_turns([waiting_sender].into_iter(), 100),
            vec![(WorkKind::Sender, [200; 32])]
        );
    }
}
