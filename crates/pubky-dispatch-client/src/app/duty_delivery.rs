//! Delivery to one running host. The store decides which duties and recipients
//! remain. Only delivery to this host sets the acknowledgement limit.

use std::collections::BTreeMap;

use super::state::DutyEpoch;
use super::{AppError, AppEvent, EventId, Refusal};

/// Survives a reload after an interrupted save. A newly loaded or restored app
/// starts over, even if the store kept the same event epoch.
#[derive(Default)]
pub(super) struct DutyDelivery {
    /// Duties through this counter have already been queued for a report.
    queued: u64,
    /// Duties through this counter have been handed out by a report or listing.
    handed: u64,
    /// Recipients for routing events. Presence here never authorizes an ack.
    owners: BTreeMap<u64, Vec<String>>,
}

impl DutyDelivery {
    pub(super) fn queue(&mut self, events: &mut Vec<AppEvent>, duties: Vec<AppEvent>) {
        self.queued = furthest(self.queued, &duties);
        events.extend(duties);
    }

    /// An applied commit whose answer was lost may have left new reports owed.
    pub(super) fn replay(&mut self, events: &mut Vec<AppEvent>, mut kept: Vec<AppEvent>) {
        kept.retain(|event| event.id().is_some_and(|id| id.counter() > self.queued));
        self.queue(events, kept);
    }

    pub(super) fn take_report(&mut self, events: &mut Vec<AppEvent>) -> Vec<AppEvent> {
        self.handed = furthest(self.handed, events);
        std::mem::take(events)
    }

    /// A listing replaces delivery of the same duties in the next report.
    /// Informational events stay queued.
    pub(super) fn hand_listing(&mut self, events: &mut Vec<AppEvent>, kept: &[AppEvent]) {
        self.handed = furthest(self.handed, kept);
        events.retain(|event| event.id().is_none_or(|id| id.counter() > self.handed));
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
