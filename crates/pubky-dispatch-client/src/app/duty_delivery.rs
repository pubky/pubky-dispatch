//! Delivery to one running host. The store decides which duties and recipients
//! remain. Only delivery to this host sets the acknowledgement limit.

use std::collections::BTreeMap;

use super::state::DutyEpoch;
use super::{AppError, AppEvent, EventId, Refusal};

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
}
