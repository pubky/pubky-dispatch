//! Delivery to one running host. The store decides which duties and recipients
//! remain. Only delivery to this host sets the acknowledgement limit.

use std::collections::BTreeMap;

use super::state::DutyEpoch;
use super::{AppError, AppEvent, EventId, Refusal};

/// Duty numbering, recipient routing, and reports staged inside one transaction.
///
/// Applied to in-memory numbering and [`EventDelivery`] only once that transaction commits.
#[derive(Debug, Default)]
pub(crate) struct StagedDuties {
    next_duty: Option<u64>,
    owners: Vec<(u64, Vec<String>)>,
    reports: Vec<AppEvent>,
}

impl StagedDuties {
    pub(crate) fn next_duty(&self, base: u64) -> u64 {
        self.next_duty.unwrap_or(base)
    }

    pub(crate) fn staged_next_duty(&self) -> Option<u64> {
        self.next_duty
    }

    /// Reserve the next duty counter without mutating staged state until writes succeed.
    pub(crate) fn reserve(
        &self,
        base: u64,
        epoch: DutyEpoch,
    ) -> Result<(u64, u64, EventId), AppError> {
        let n = self.next_duty(base);
        let next = n.checked_add(1).ok_or_else(super::corrupt)?;
        Ok((n, next, EventId::new(epoch.epoch, n)))
    }

    /// Record a duty whose store writes succeeded in this transaction.
    pub(crate) fn record(&mut self, n: u64, next: u64, owners: Vec<String>, event: AppEvent) {
        self.next_duty = Some(next);
        self.owners.push((n, owners));
        self.reports.push(event);
    }

    /// Stage an informational event in arrival order with this transaction's duties.
    pub(crate) fn report(&mut self, event: AppEvent) {
        self.reports.push(event);
    }

    /// Verify that a sub-transaction's staged duty IDs do not overlap this transaction's.
    pub(crate) fn check_extend(&self, other: &Self) -> Result<(), AppError> {
        if let Some(current) = self.next_duty
            && other.owners.iter().any(|(n, _)| *n < current)
        {
            return Err(super::corrupt());
        }
        Ok(())
    }

    /// Merge staged duties from a sub-transaction appended into this one.
    pub(crate) fn extend(&mut self, other: Self) -> Result<(), AppError> {
        self.check_extend(&other)?;
        if let Some(next) = other.next_duty {
            self.next_duty = Some(self.next_duty.map_or(next, |current| current.max(next)));
        }
        self.owners.extend(other.owners);
        self.reports.extend(other.reports);
        Ok(())
    }

    fn apply_counter(&self, next_duty: &mut u64) {
        if let Some(next) = self.next_duty {
            *next_duty = next;
        }
    }

    /// Apply staged numbering and recipients after a direct restore commit without queueing
    /// immediate reports on the restored app.
    pub(super) fn apply_without_reports(self, next_duty: &mut u64, events: &mut EventDelivery) {
        self.apply_counter(next_duty);
        events.note(self.owners);
    }

    /// Apply staged numbering, recipients, and reports after a confirmed commit.
    pub(super) fn apply(self, next_duty: &mut u64, events: &mut EventDelivery) {
        self.apply_counter(next_duty);
        events.note(self.owners);
        events.queue(self.reports);
    }
}

/// Survives a reload after an interrupted save. A newly loaded or restored app
/// starts over, even if the store kept the same event epoch.
#[derive(Default)]
pub(super) struct EventDelivery {
    /// The next report mixes informational events with duties, in arrival order.
    pending: Vec<AppEvent>,
    /// Duties through this counter have already been queued for a report.
    queued: u64,
    /// Duties through this counter have been handed out by a report or listing.
    handed: u64,
    /// Recipients for routing events. Presence here never authorizes an ack.
    owners: BTreeMap<u64, Vec<String>>,
}

impl EventDelivery {
    pub(super) fn pending(&self) -> &[AppEvent] {
        &self.pending
    }

    /// Informational events have no durable ID. Duties come from the store or a commit.
    pub(super) fn push(&mut self, event: AppEvent) {
        self.pending.push(event);
    }

    /// A provider change reports the carried batches without handing out a duty.
    pub(super) fn extend(&mut self, notices: Vec<AppEvent>) {
        self.pending.extend(notices);
    }

    pub(super) fn push_once(&mut self, event: AppEvent) {
        if !self.pending.contains(&event) {
            self.push(event);
        }
    }

    /// A failed read withdraws only its own transient waits. Earlier events and
    /// duties from already committed steps stay in order for the next report.
    pub(super) fn read_failed(&mut self, start: usize) {
        let mut index = 0;
        self.pending.retain(|event| {
            index += 1;
            index <= start
                || !matches!(
                    event,
                    AppEvent::KeptBatchesWaiting { .. } | AppEvent::ProtocolDeferred { .. }
                )
        });
    }

    pub(super) fn queue(&mut self, events: Vec<AppEvent>) {
        self.queued = furthest(self.queued, &events);
        self.pending.extend(events);
    }

    /// An applied commit whose answer was lost may have left new reports owed.
    pub(super) fn replay(&mut self, mut kept: Vec<AppEvent>) {
        kept.retain(|event| event.id().is_some_and(|id| id.counter() > self.queued));
        self.queue(kept);
    }

    pub(super) fn take_report(&mut self) -> Vec<AppEvent> {
        self.handed = furthest(self.handed, &self.pending);
        std::mem::take(&mut self.pending)
    }

    /// A listing replaces delivery of the same duties in the next report.
    /// Informational events stay queued.
    pub(super) fn hand_listing(&mut self, kept: &[AppEvent]) {
        self.handed = furthest(self.handed, kept);
        self.pending
            .retain(|event| event.id().is_none_or(|id| id.counter() > self.handed));
    }

    pub(super) fn note(&mut self, owners: impl IntoIterator<Item = (u64, Vec<String>)>) {
        self.owners.extend(owners);
    }

    pub(super) fn owners(&self, epoch: DutyEpoch, id: EventId) -> Option<&[String]> {
        if id.epoch() != epoch.epoch {
            return None;
        }
        self.owners.get(&id.counter()).map(Vec::as_slice)
    }

    /// Clamp range acknowledgements to delivery in this store. An exact
    /// acknowledgement must also check its ID against the returned limit.
    pub(super) fn ack_limit(&self, epoch: DutyEpoch, up_to: EventId) -> Result<u64, AppError> {
        if up_to.epoch() != epoch.epoch {
            return Err(Refusal::Usage(
                "an event ID of another store: nothing acknowledged".into(),
            )
            .into());
        }
        Ok(up_to.counter().min(self.handed))
    }

    pub(super) fn acknowledged_through(&mut self, through: u64) {
        self.owners.retain(|n, _| *n > through);
    }

    /// The commit that changed these recipients succeeded.
    pub(super) fn acknowledged(&mut self, n: u64, remaining: Vec<String>) {
        if remaining.is_empty() {
            self.owners.remove(&n);
        } else {
            self.owners.insert(n, remaining);
        }
    }

    #[cfg(test)]
    pub(super) fn handed(&self) -> u64 {
        self.handed
    }
}

fn furthest(previous: u64, events: &[AppEvent]) -> u64 {
    events
        .iter()
        .filter_map(AppEvent::id)
        .fold(previous, |last, id| last.max(id.counter()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::events::EPOCH_LEN;

    fn duty(counter: u64) -> AppEvent {
        AppEvent::RecoveryNoticeCleared {
            id: EventId::new([1; EPOCH_LEN], counter),
            generation: 1,
        }
    }

    #[test]
    fn test_event_delivery_filters_only_waits_from_the_failed_read() {
        let mut events = EventDelivery::default();
        let wait = AppEvent::KeptBatchesWaiting {
            kept: 1,
            code: None,
        };
        events.push(wait.clone());
        let start = events.pending().len();
        events.push(wait.clone());
        events.queue(vec![duty(1)]);
        events.push(AppEvent::ProtocolDeferred {
            seq: 3,
            stored_id: None,
            protocol: "tasks".into(),
            reason: "busy",
        });
        events.push_once(AppEvent::Removed);
        events.read_failed(start);
        events.push_once(AppEvent::Removed);
        events.replay(vec![duty(1), duty(2)]);
        assert_eq!(events.handed(), 0);
        assert_eq!(
            events.take_report(),
            vec![wait, duty(1), AppEvent::Removed, duty(2)]
        );
        assert_eq!(events.handed(), 2);
        events.replay(vec![duty(1), duty(2)]);
        assert!(events.take_report().is_empty());
    }

    #[test]
    fn test_event_delivery_listing_does_not_hand_out_a_later_duty() {
        let mut events = EventDelivery::default();
        events.queue(vec![duty(1)]);
        events.push(AppEvent::PushRemoved);
        events.queue(vec![duty(2)]);
        events.hand_listing(&[duty(1)]);
        assert_eq!(events.handed(), 1);
        assert_eq!(events.take_report(), vec![AppEvent::PushRemoved, duty(2)]);
        assert_eq!(events.handed(), 2);
    }

    #[test]
    fn test_staged_duties_allocate_merge_and_apply_only_after_commit() {
        let epoch = DutyEpoch {
            epoch: [1; EPOCH_LEN],
        };
        let mut next_duty = 4;
        let mut events = EventDelivery::default();

        // Dropping staged duties without applying leaves numbering and recipients untouched.
        {
            let mut aborted = StagedDuties::default();
            let (n, next, id) = aborted.reserve(next_duty, epoch).unwrap();
            assert_eq!((n, next, id.counter()), (4, 5, 4));
            aborted.record(n, next, vec!["tasks".into()], duty(n));
        }
        assert_eq!(next_duty, 4);
        assert!(events.owners(epoch, EventId::new(epoch.epoch, 4)).is_none());
        assert!(events.pending().is_empty());

        // Staging across a parent and appended sub-transaction preserves order, IDs and owners.
        let mut staged = StagedDuties::default();
        let (n1, next1, id1) = staged.reserve(next_duty, epoch).unwrap();
        assert_eq!((n1, next1), (4, 5));
        staged.record(n1, next1, vec!["tasks".into()], duty(n1));
        staged.report(AppEvent::PushRemoved);

        let mut child = StagedDuties::default();
        let (n2, next2, id2) = child.reserve(staged.next_duty(next_duty), epoch).unwrap();
        assert_eq!((n2, next2), (5, 6));
        child.record(n2, next2, vec!["chat".into()], duty(n2));
        staged.extend(child).unwrap();

        // Overlapping child duty IDs fail in both debug and release builds without mutating parent.
        let mut stale_child = StagedDuties::default();
        let (stale_n, stale_next, _) = stale_child.reserve(next_duty, epoch).unwrap();
        stale_child.record(stale_n, stale_next, vec!["dup".into()], duty(stale_n));
        assert!(matches!(
            staged.extend(stale_child),
            Err(AppError::Store(crate::StoreError::Corrupt))
        ));
        assert_eq!(staged.staged_next_duty(), Some(6));

        // Overflow refuses cleanly without mutating an already-staged instance's counter or owners.
        let mut near_max = StagedDuties::default();
        let (nm, next_max, id_max) = near_max.reserve(u64::MAX - 1, epoch).unwrap();
        assert_eq!((nm, next_max), (u64::MAX - 1, u64::MAX));
        near_max.record(nm, next_max, vec!["tasks".into()], duty(nm));
        let overflow = near_max.reserve(u64::MAX - 1, epoch).unwrap_err();
        assert!(matches!(
            overflow,
            AppError::Store(crate::StoreError::Corrupt)
        ));
        assert_eq!(near_max.staged_next_duty(), Some(u64::MAX));
        let mut restore_next = u64::MAX - 1;
        let mut restore_events = EventDelivery::default();
        near_max.apply_without_reports(&mut restore_next, &mut restore_events);
        assert_eq!(restore_next, u64::MAX);
        assert_eq!(
            restore_events.owners(epoch, id_max),
            Some(&["tasks".to_string()][..])
        );
        assert!(restore_events.pending().is_empty());

        // A staged counter supersedes the caller's base counter.
        assert_eq!(staged.next_duty(u64::MAX), 6);

        staged.apply(&mut next_duty, &mut events);
        assert_eq!(next_duty, 6);
        assert_eq!(events.owners(epoch, id1), Some(&["tasks".to_string()][..]));
        assert_eq!(events.owners(epoch, id2), Some(&["chat".to_string()][..]));
        assert_eq!(
            events.take_report(),
            vec![duty(4), AppEvent::PushRemoved, duty(5)]
        );
    }
}
