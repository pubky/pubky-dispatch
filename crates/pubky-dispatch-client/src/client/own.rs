//! Order verified own-account recovery observations at request handoff (Dispatch wire 7.6).

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, PoisonError};

use pubky_dispatch_core::chain::SignedHead;
use pubky_dispatch_core::http::NoticeReason;
use serde::{Deserialize, Serialize};

use super::{CallError, CheckedResponse, OwnAnswer};

/// A recovery notice verified by this app (Dispatch spec 12.6, Dispatch wire 7.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryNotice {
    /// The generation the app holds the notice for.
    pub generation: u64,
    /// Why the service stopped, when all the signed notice's members were understood.
    pub reason: Option<NoticeReason>,
    /// Whether the service has retired this generation.
    pub permanent: bool,
    /// Device-clock time of the first notice for this generation, in Unix milliseconds.
    pub first_seen_ms: u64,
    /// The notice's signed service time, in Unix milliseconds.
    pub service_time_ms: u64,
}

/// A change for the single foreground store owner, in the order it was learned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    Notice(Option<RecoveryNotice>),
    Rollback,
}

/// Shared only by clients for the same installation, account, origin, key and generation.
/// A detached handle never has access to the app store. Its verified answer reaches the
/// same owner even if the foreground operation following the wake cannot reach the service.
pub(crate) struct OwnReads {
    pub(super) generation: u64,
    state: Mutex<Ordered>,
}

struct Ordered {
    issued: u64,
    active: usize,
    display: bool,
    headed: u64,
    cleared: u64,
    notice: Option<(u64, RecoveryNotice)>,
    rollback: bool,
    pending: VecDeque<Decision>,
    /// The `seq` and chain hash of the newest head an answer carried.
    newest: Option<(u64, [u8; 32])>,
    /// See [`OwnReads::read_through`].
    read_through: u64,
    /// See [`OwnReads::contradictions`].
    contradictions: u64,
}

impl OwnReads {
    pub(crate) fn new(generation: u64, notice: Option<RecoveryNotice>) -> Self {
        Self {
            generation,
            state: Mutex::new(Ordered {
                issued: 0,
                active: 0,
                display: false,
                headed: 0,
                cleared: 0,
                notice: notice.map(|notice| (0, notice)),
                rollback: false,
                pending: VecDeque::new(),
                newest: None,
                read_through: 0,
                contradictions: 0,
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, Ordered> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn issue(&self) -> Result<RequestOrder<'_>, super::ClientError> {
        let mut state = self.state();
        if state.display {
            return Err(super::ClientError::DisplayReadPending);
        }
        state.issued = state
            .issued
            .checked_add(1)
            .ok_or_else(|| super::ClientError::Usage("own request order exhausted".into()))?;
        state.active += 1;
        Ok(RequestOrder {
            reads: self,
            order: state.issued,
        })
    }

    pub(crate) fn reserve_display(&self) -> bool {
        let mut state = self.state();
        if state.active != 0 || state.display || !state.pending.is_empty() {
            return false;
        }
        state.display = true;
        true
    }

    /// A reserved transport owns the next observation exclusively. Release its
    /// place only when the store owner knows the terminal decision is durable.
    pub(crate) fn stored_display(&self, pending: bool, notice: Option<RecoveryNotice>) {
        let mut state = self.state();
        if state.display && !pending {
            // No other request could be in flight across this handoff. All subsequent
            // requests follow the notice (including a repeated temporary notice).
            state.notice = notice.map(|n| (state.issued, n));
        }
        state.display = pending;
    }

    pub(crate) fn display_pending(&self) -> bool {
        self.state().display
    }

    pub(crate) fn notice(&self) -> Option<RecoveryNotice> {
        let s = self.state();
        s.notice.map(|(_, n)| n).or_else(|| {
            s.pending.iter().find_map(|decision| match decision {
                Decision::Notice(notice) => *notice,
                Decision::Rollback => None,
            })
        })
    }

    pub(crate) fn rollback(&self) -> bool {
        self.state().rollback
    }

    pub(crate) fn held_generation(&self) -> Option<u64> {
        (self.rollback() || self.notice().is_some()).then_some(self.generation)
    }

    pub(crate) fn first(&self) -> Option<Decision> {
        self.state().pending.front().copied()
    }

    /// Only the state owner consumes changes, after its commit has been confirmed.
    pub(crate) fn committed(&self) {
        self.state().pending.pop_front();
    }

    /// Note the head a `checked` answer carried, a refusal too.
    pub(crate) fn note_answer_head(&self, checked: &Result<CheckedResponse, CallError>) {
        let head = match checked {
            Ok(answer) => answer.head.as_ref(),
            Err(refused) => refused.head.as_deref(),
        };
        if let Some(head) = head {
            self.note_head(head);
        }
    }

    /// Note a verified head an answer carried in its header or its body.
    pub(crate) fn note_head(&self, head: &SignedHead) {
        if head.generation != self.generation {
            return;
        }
        let mut s = self.state();
        let head = (head.seq, head.chain_hash);
        let newest = s.newest.unwrap_or_default();
        if head.0 < newest.0 || (head.0 == newest.0 && s.newest.is_some_and(|held| held != head)) {
            s.contradictions += 1;
            return;
        }
        if head.0 > newest.0 && head.0 <= s.read_through {
            s.contradictions += 1;
        }
        s.newest = Some(head);
    }

    /// Note that the feed was read through `seq` by the answer that carried `head`: every chain
    /// item there is at or before that head. If another answer showed a later head by now, a
    /// chain item may lie between the two, so that counts as a contradiction as well.
    pub(crate) fn read_through(&self, seq: u64, head: &SignedHead) {
        if head.generation != self.generation {
            return;
        }
        let mut s = self.state();
        s.read_through = seq;
        if head.seq < seq && s.newest.is_some_and(|newest| newest.0 > head.seq) {
            s.contradictions += 1;
        }
    }

    /// How many answers so far carried a head older than the newest one, another one at its
    /// `seq`, or a later one where the last feed page showed no chain item
    /// ([`Self::read_through`]). No service that kept its feed shows one, except in an answer that
    /// was overtaken. Each is counted as its answer comes, whatever becomes of the call.
    pub(crate) fn contradictions(&self) -> u64 {
        self.state().contradictions
    }

    pub(crate) fn observe(&self, order: u64, answer: OwnAnswer, observed_ms: u64) {
        let mut s = self.state();
        if s.rollback {
            return;
        }
        match answer {
            OwnAnswer::Notice { notice, time_ms } => {
                if order <= s.cleared
                    || notice.is_some_and(|n| {
                        n.generation > self.generation
                            || (n.generation < self.generation
                                && n.reason != NoticeReason::MarkLost)
                    })
                {
                    return;
                }
                let permanent = notice.is_some_and(|n| n.permanent);
                if s.headed > order {
                    if permanent {
                        s.rollback = true;
                        s.pending.push_back(Decision::Rollback);
                    } else {
                        s.cleared = s.cleared.max(s.headed);
                    }
                    return;
                }
                if let Some((held_order, old)) = s.notice
                    && (old.permanent || !permanent)
                {
                    // A repeated permanent notice lowers the rollback bound; a repeated
                    // temporary notice still requires a success from a later request.
                    if old.permanent {
                        if permanent {
                            s.notice = Some((held_order.min(order), old));
                        }
                    } else {
                        s.notice = Some((held_order.max(order), old));
                    }
                    return;
                }
                let n = RecoveryNotice {
                    generation: self.generation,
                    reason: notice.map(|n| n.reason),
                    permanent,
                    first_seen_ms: s.notice.map_or(observed_ms, |(_, n)| n.first_seen_ms),
                    service_time_ms: time_ms,
                };
                s.notice = Some((order, n));
                s.pending.push_back(Decision::Notice(Some(n)));
            }
            OwnAnswer::Success(Some(generation)) if generation == self.generation => {
                s.headed = s.headed.max(order);
                if let Some((issued, held)) = s.notice
                    && order > issued
                {
                    if held.permanent {
                        s.rollback = true;
                        s.pending.push_back(Decision::Rollback);
                    } else {
                        s.notice = None;
                        s.cleared = order;
                        s.pending.push_back(Decision::Notice(None));
                    }
                }
            }
            _ => {}
        }
    }
}

/// Dropping a completed or cancelled network call releases its place before a portable display read.
pub(super) struct RequestOrder<'a> {
    reads: &'a OwnReads,
    pub(super) order: u64,
}
impl Drop for RequestOrder<'_> {
    fn drop(&mut self) {
        self.reads.state().active -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pubky_dispatch_core::http::RecoveryNotice as WireNotice;

    fn notice(permanent: bool) -> OwnAnswer {
        OwnAnswer::Notice {
            notice: Some(WireNotice {
                generation: 1,
                reason: NoticeReason::Behind,
                permanent,
            }),
            time_ms: 1_000,
        }
    }

    fn decisions(reads: &OwnReads) -> Vec<Decision> {
        let mut out = Vec::new();
        while let Some(decision) = reads.first() {
            out.push(decision);
            reads.committed();
        }
        out
    }

    /// Ignored, permanent or not: it answers a request sent before the one that cleared the
    /// last notice (Dispatch spec 12.6).
    #[test]
    fn test_own_reads_late_notice_after_a_cleared_one_is_ignored() {
        for permanent in [false, true] {
            let reads = OwnReads::new(1, None);
            reads.observe(2, notice(false), 1_000);
            reads.observe(3, OwnAnswer::Success(Some(1)), 1_001);
            assert_eq!(decisions(&reads).len(), 2);
            reads.observe(1, notice(permanent), 1_002);
            assert!(!reads.rollback());
            assert!(reads.notice().is_none());
            assert!(decisions(&reads).is_empty());
        }
    }

    #[test]
    fn test_own_reads_earlier_permanent_notice_lowers_rollback_bound() {
        let reads = OwnReads::new(1, None);
        reads.observe(3, notice(true), 1_000);
        reads.observe(1, notice(true), 1_001);
        assert_eq!(decisions(&reads).len(), 1);

        reads.observe(2, OwnAnswer::Success(Some(1)), 1_002);
        assert!(reads.rollback());
        assert_eq!(decisions(&reads), vec![Decision::Rollback]);
    }

    #[test]
    fn test_own_reads_temporary_notice_does_not_lower_permanent_bound_or_clear_early() {
        let reads = OwnReads::new(1, None);
        reads.observe(3, notice(true), 1_000);
        reads.observe(1, notice(false), 1_001);
        assert_eq!(decisions(&reads).len(), 1);

        reads.observe(2, OwnAnswer::Success(Some(1)), 1_002);
        assert!(!reads.rollback());
        assert!(reads.notice().is_some_and(|n| n.permanent));
        assert!(decisions(&reads).is_empty());

        reads.observe(4, OwnAnswer::Success(Some(1)), 1_003);
        assert!(reads.rollback());
        assert_eq!(decisions(&reads), vec![Decision::Rollback]);

        let reads = OwnReads::new(1, None);
        reads.observe(1, notice(false), 1_000);
        reads.observe(3, notice(false), 1_001);
        assert_eq!(decisions(&reads).len(), 1);

        reads.observe(2, OwnAnswer::Success(Some(1)), 1_002);
        assert!(!reads.rollback());
        assert!(reads.notice().is_some_and(|n| !n.permanent));
        assert!(decisions(&reads).is_empty());

        reads.observe(4, OwnAnswer::Success(Some(1)), 1_003);
        assert!(!reads.rollback());
        assert!(reads.notice().is_none());
        assert_eq!(decisions(&reads), vec![Decision::Notice(None)]);

        reads.observe(1, notice(false), 1_004);
        assert!(!reads.rollback());
        assert!(reads.notice().is_none());
        assert!(decisions(&reads).is_empty());
    }

    fn head(seq: u64, chain_hash: u8) -> SignedHead {
        SignedHead {
            chain_version: 1,
            generation: 1,
            seq,
            chain_hash: [chain_hash; 32],
            sig: [0; 64],
        }
    }

    /// What `reads` counted after each of `heads`, by `seq` and chain hash.
    fn counted<const N: usize>(reads: &OwnReads, heads: [(u64, u8); N]) -> [u64; N] {
        heads.map(|(seq, chain_hash)| {
            reads.note_head(&head(seq, chain_hash));
            reads.contradictions()
        })
    }

    /// A later one counts from the newest seen, also after one that went back.
    #[test]
    fn test_own_reads_count_each_head_that_isnt_the_newest_seen_or_a_later_one() {
        let reads = OwnReads::new(1, None);
        let heads = [(5, 0), (5, 0), (7, 0), (6, 0), (7, 0), (7, 1), (8, 1)];
        assert_eq!(counted(&reads, heads), [0, 0, 0, 1, 1, 2, 2]);
    }

    /// The feed was read through 7 with the head at 5: no chain item is at 6 or 7. Two answers
    /// under way at the same time show a head there in either order.
    #[test]
    fn test_own_reads_count_a_later_head_inside_the_feed_read() {
        for (heads, contradictions) in [
            ([(5, 0), (8, 0)], [0, 0]),
            ([(7, 0), (8, 0)], [1, 1]),
            ([(8, 0), (7, 0)], [0, 1]),
        ] {
            let reads = OwnReads::new(1, None);
            counted(&reads, [(5, 0)]);
            reads.read_through(7, &head(5, 0));
            assert_eq!(counted(&reads, heads), contradictions, "{heads:?}");
        }
    }

    /// Another answer shows a later head after the page's own and before the page is noted.
    /// Past the page it may have skipped one inside, unless the page ends at its head.
    #[test]
    fn test_own_reads_count_a_later_head_seen_before_the_feed_read_is_noted() {
        for (newest, through, contradictions) in [(5, 7, 0), (7, 7, 1), (8, 7, 1), (8, 5, 0)] {
            let reads = OwnReads::new(1, None);
            assert_eq!(counted(&reads, [(5, 0), (newest, 0)]), [0, 0]);
            reads.read_through(through, &head(5, 0));
            assert_eq!(reads.contradictions(), contradictions, "{newest} {through}");
        }
    }
}
