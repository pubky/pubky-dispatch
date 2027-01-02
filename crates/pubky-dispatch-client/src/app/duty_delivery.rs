//! Delivery to one running host. The store decides which duties and recipients
//! remain. Only delivery to this host sets the acknowledgement limit.

use std::collections::BTreeMap;

use super::events::{Duty, KeptDuty};
use super::protocols::ProtocolSet;
use super::state::{DutyEpoch, Reader, encode, key};
use super::{AppError, AppEvent, EventId, Refusal};

#[derive(Debug)]
enum StagedReport {
    Info(AppEvent),
    Duty {
        n: u64,
        owners: Vec<String>,
        duty: Duty,
    },
}

/// Duty numbering, recipient routing, and reports staged inside one transaction.
///
/// Applied to in-memory numbering and [`EventDelivery`] only once that transaction commits.
#[derive(Debug, Default)]
pub(crate) struct StagedDuties {
    next_duty: Option<u64>,
    epoch: Option<DutyEpoch>,
    reports: Vec<StagedReport>,
}

/// Rewritten duty records and updated `DUTY_NEXT` payload produced when staged duties are
/// shifted above a newer counter.
pub(crate) struct ReboundDuties {
    /// Original duty key -> `(rebound_key, rebound_kept_duty_bytes)`.
    pub(crate) replacements: BTreeMap<Vec<u8>, (Vec<u8>, Vec<u8>)>,
    /// Encoded `DUTY_NEXT` counter value after the last rebound duty.
    pub(crate) next_value: Vec<u8>,
}

impl StagedDuties {
    pub(crate) fn next_duty(&self, base: u64) -> u64 {
        self.next_duty.unwrap_or(base)
    }

    pub(crate) fn staged_next_duty(&self) -> Option<u64> {
        self.next_duty
    }

    pub(crate) fn epoch(&self) -> Option<DutyEpoch> {
        self.epoch
    }

    fn first_duty(&self) -> Option<u64> {
        self.reports
            .iter()
            .filter_map(|report| match report {
                StagedReport::Info(_) => None,
                StagedReport::Duty { n, .. } => Some(*n),
            })
            .min()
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
    pub(crate) fn record(
        &mut self,
        n: u64,
        next: u64,
        epoch: DutyEpoch,
        owners: Vec<String>,
        duty: Duty,
    ) {
        self.next_duty = Some(next);
        self.epoch = Some(epoch);
        self.reports.push(StagedReport::Duty { n, owners, duty });
    }

    /// Stage an informational event in arrival order with this transaction's duties.
    pub(crate) fn report(&mut self, event: AppEvent) {
        self.reports.push(StagedReport::Info(event));
    }

    /// Whether any informational or duty event is staged for post-commit delivery.
    pub(crate) fn has_reports(&self) -> bool {
        !self.reports.is_empty()
    }

    /// Verify that a sub-transaction's staged duty IDs do not overlap this transaction's.
    pub(crate) fn check_extend(&self, other: &Self) -> Result<(), AppError> {
        if let Some(current) = self.next_duty
            && other.reports.iter().any(|report| match report {
                StagedReport::Info(_) => false,
                StagedReport::Duty { n, .. } => *n < current,
            })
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
        if self.epoch.is_none() {
            self.epoch = other.epoch;
        }
        self.reports.extend(other.reports);
        Ok(())
    }

    /// Reassign staged duties above `base` when an interleaved commit or parent transaction
    /// advanced `next_duty` while this transaction was open. Returns `None` when no staged
    /// duty conflicts with `base`, or `Some(ReboundDuties)` with every rewritten duty entry
    /// and the new `DUTY_NEXT` value. After rebind, this transaction's duties receive IDs
    /// above the interleaved commit's duties so every committed duty keeps a distinct ID.
    pub(crate) fn rebind(
        &mut self,
        base: u64,
        epoch: DutyEpoch,
    ) -> Result<Option<ReboundDuties>, AppError> {
        if self.first_duty().is_none_or(|first| first >= base) {
            return Ok(None);
        }
        let mut next = base;
        let mut replacements = BTreeMap::new();
        for report in &mut self.reports {
            if let StagedReport::Duty { n, owners, duty } = report {
                let new_n = next;
                next = new_n.checked_add(1).ok_or_else(super::corrupt)?;
                let id = EventId::new(epoch.epoch, new_n);
                if let Duty::StoredEntryDropped { notice_id, .. } = duty {
                    *notice_id = id;
                }
                let kept = KeptDuty {
                    to: owners.clone(),
                    duty: duty.clone(),
                };
                let encoded = encode(&kept)?;
                replacements.insert(
                    key::duty(*n).into_bytes(),
                    (key::duty(new_n).into_bytes(), encoded),
                );
                *n = new_n;
            }
        }
        self.next_duty = Some(next);
        self.epoch = Some(epoch);
        let next_value = encode(&next)?;
        Ok(Some(ReboundDuties {
            replacements,
            next_value,
        }))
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
        let owners = self.reports.into_iter().filter_map(|report| match report {
            StagedReport::Info(_) => None,
            StagedReport::Duty { n, owners, .. } => Some((n, owners)),
        });
        events.note(owners);
    }

    /// Apply staged numbering, recipients, and reports after a confirmed commit.
    pub(super) fn apply(self, next_duty: &mut u64, epoch: DutyEpoch, events: &mut EventDelivery) {
        self.apply_counter(next_duty);
        let mut owners = Vec::new();
        let mut reports = Vec::with_capacity(self.reports.len());
        for report in self.reports {
            match report {
                StagedReport::Info(event) => reports.push(event),
                StagedReport::Duty {
                    n,
                    owners: to,
                    duty,
                } => {
                    owners.push((n, to));
                    reports.push(duty.event(EventId::new(epoch.epoch, n)));
                }
            }
        }
        events.note(owners);
        events.queue(reports);
    }
}

/// Validate one persisted [`KeptDuty`]: every duty names registered protocols and
/// `StoredEntryDropped` carries a valid notice ID.
pub(crate) fn check_kept_duty_owned(
    kept: &KeptDuty,
    protocols: &ProtocolSet,
) -> Result<(), AppError> {
    if matches!(kept.duty, Duty::StoredEntryDropped { .. }) {
        super::unverified::notice_id(&kept.duty)?;
    }
    kept.check_owners(protocols)
}

/// Load and validate all persisted duties from `reader` without mutating in-memory
/// [`EventDelivery`] routing state.
pub(crate) async fn read_checked_duties(
    reader: &Reader,
    protocols: &ProtocolSet,
) -> Result<BTreeMap<u64, KeptDuty>, AppError> {
    let kept = reader.scan_numbered::<KeptDuty>(key::DUTY_PREFIX).await?;
    for duty in kept.values() {
        check_kept_duty_owned(duty, protocols)?;
    }
    Ok(kept)
}

/// Load and validate persisted duty events from `reader` under `duty_epoch`.
pub(crate) async fn read_kept_duties(
    reader: &Reader,
    protocols: &ProtocolSet,
    duty_epoch: DutyEpoch,
) -> Result<Vec<AppEvent>, AppError> {
    Ok(read_checked_duties(reader, protocols)
        .await?
        .into_iter()
        .map(|(n, kept)| kept.duty.event(EventId::new(duty_epoch.epoch, n)))
        .collect())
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
        let raw_duty = |n: u64| Duty::MessageUndelivered {
            msg_id: format!("m-{n}"),
            resend: false,
        };
        let mut next_duty = 4;
        let mut events = EventDelivery::default();

        // Dropping staged duties without applying leaves numbering and recipients untouched.
        {
            let mut aborted = StagedDuties::default();
            let (n, next, id) = aborted.reserve(next_duty, epoch).unwrap();
            assert_eq!((n, next, id.counter()), (4, 5, 4));
            aborted.record(n, next, epoch, vec!["tasks".into()], raw_duty(n));
        }
        assert_eq!(next_duty, 4);
        assert!(events.owners(epoch, EventId::new(epoch.epoch, 4)).is_none());
        assert!(events.pending().is_empty());

        // Staging across a parent and appended sub-transaction preserves order, IDs and owners.
        let mut staged = StagedDuties::default();
        let (n1, next1, id1) = staged.reserve(next_duty, epoch).unwrap();
        assert_eq!((n1, next1), (4, 5));
        staged.record(n1, next1, epoch, vec!["tasks".into()], raw_duty(n1));
        staged.report(AppEvent::PushRemoved);

        let mut child = StagedDuties::default();
        let (n2, next2, id2) = child.reserve(staged.next_duty(next_duty), epoch).unwrap();
        assert_eq!((n2, next2), (5, 6));
        child.record(n2, next2, epoch, vec!["chat".into()], raw_duty(n2));
        staged.extend(child).unwrap();

        // Overlapping child duty IDs fail in both debug and release builds without mutating parent.
        let mut stale_child = StagedDuties::default();
        let (stale_n, stale_next, _) = stale_child.reserve(next_duty, epoch).unwrap();
        stale_child.record(
            stale_n,
            stale_next,
            epoch,
            vec!["dup".into()],
            raw_duty(stale_n),
        );
        assert!(matches!(
            staged.extend(stale_child),
            Err(AppError::Store(crate::StoreError::Corrupt))
        ));
        assert_eq!(staged.staged_next_duty(), Some(6));

        // Overflow refuses cleanly without mutating an already-staged instance's counter or owners.
        let mut near_max = StagedDuties::default();
        let (nm, next_max, id_max) = near_max.reserve(u64::MAX - 1, epoch).unwrap();
        assert_eq!((nm, next_max), (u64::MAX - 1, u64::MAX));
        near_max.record(nm, next_max, epoch, vec!["tasks".into()], raw_duty(nm));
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

        staged.apply(&mut next_duty, epoch, &mut events);
        assert_eq!(next_duty, 6);
        assert_eq!(events.owners(epoch, id1), Some(&["tasks".to_string()][..]));
        assert_eq!(events.owners(epoch, id2), Some(&["chat".to_string()][..]));
        assert_eq!(
            events.take_report(),
            vec![
                raw_duty(4).event(id1),
                AppEvent::PushRemoved,
                raw_duty(5).event(id2)
            ]
        );
    }

    #[test]
    fn test_rebind_shifts_staged_duties_and_stored_entry_notice_id_after_interleaved_commit() {
        use crate::app::events::{DropReason, StoredMessageIdentity, WaitingReason};
        use crate::app::protocol::EntryReceipt;
        use crate::app::state::{Tx, decode};
        use crate::store::Write;

        let epoch = DutyEpoch {
            epoch: [7; EPOCH_LEN],
        };
        let mut tx = Tx::new("ns");
        tx.put("other", &42u64).unwrap();
        tx.report(AppEvent::PushRemoved);
        tx.stage_duty_with(1, epoch, true, |notice_id| {
            Ok((
                vec!["tasks".into()],
                Duty::StoredEntryDropped {
                    stored_id: 9,
                    seq: 3,
                    generation: 1,
                    sender: [2; 32],
                    accepted_at_ms: 100,
                    reason: DropReason::Total,
                    waiting: WaitingReason::Sender,
                    message: Box::new(StoredMessageIdentity {
                        app_id: [5; 16],
                        msg_id: "m-dropped".into(),
                        kind: "tasks/item".into(),
                        hash: [4; 32],
                        certificate_hash: [6; 32],
                    }),
                    sender_verified: false,
                    receipt: EntryReceipt {
                        entry_id: [3; 16],
                        invite_code_hash: None,
                        service_key: [8; 32],
                        read_at_ms: 101,
                    },
                    notice_id,
                },
            ))
        })
        .unwrap();
        tx.stage_duty(
            1,
            epoch,
            vec!["chat".into()],
            Duty::MessageUndelivered {
                msg_id: "m".into(),
                resend: false,
            },
        )
        .unwrap();

        // No-op when committed counter has not overtaken staged IDs.
        let before = tx.pending_writes().to_vec();
        tx.rebind_duties(1, epoch).unwrap();
        assert_eq!(tx.pending_writes(), before);

        // Interleaved commits consumed IDs 1 and 2, advancing next_duty to 3.
        tx.rebind_duties(3, epoch).unwrap();
        let writes = tx.pending_writes();
        assert!(!writes.iter().any(|w| matches!(
            w,
            Write::Put { key, .. } if key == key::duty(1).as_bytes() || key == key::duty(2).as_bytes()
        )));
        let stored_3: KeptDuty = writes
            .iter()
            .find_map(|w| match w {
                Write::Put { key, value, .. } if key == key::duty(3).as_bytes() => {
                    Some(decode(value).unwrap())
                }
                _ => None,
            })
            .expect("rebound duty 3");
        let id3 = EventId::new(epoch.epoch, 3);
        assert!(matches!(
            stored_3.duty,
            Duty::StoredEntryDropped { notice_id, .. } if notice_id == id3
        ));
        let stored_4: KeptDuty = writes
            .iter()
            .find_map(|w| match w {
                Write::Put { key, value, .. } if key == key::duty(4).as_bytes() => {
                    Some(decode(value).unwrap())
                }
                _ => None,
            })
            .expect("rebound duty 4");
        assert_eq!(stored_4.to, vec!["chat".to_string()]);
        let saved_next: u64 = writes
            .iter()
            .rev()
            .find_map(|w| match w {
                Write::Put { key, value, .. } if key == key::DUTY_NEXT.as_bytes() => {
                    Some(decode(value).unwrap())
                }
                _ => None,
            })
            .expect("rebound DUTY_NEXT");
        assert_eq!(saved_next, 5);

        let duties = tx.take_duties();
        let mut next_duty = 3;
        let mut events = EventDelivery::default();
        duties.apply(&mut next_duty, epoch, &mut events);
        assert_eq!(next_duty, 5);
        assert_eq!(events.owners(epoch, id3), Some(&["tasks".to_string()][..]));
        assert_eq!(
            events.owners(epoch, EventId::new(epoch.epoch, 4)),
            Some(&["chat".to_string()][..])
        );
        let report = events.take_report();
        assert_eq!(report.len(), 3);
        assert_eq!(report[0], AppEvent::PushRemoved);
        assert_eq!(report[1].id(), Some(id3));
        assert_eq!(report[2].id(), Some(EventId::new(epoch.epoch, 4)));
    }

    #[test]
    fn test_tx_append_rebinds_overlapping_child_duties_without_corruption() {
        use crate::app::state::{Tx, decode};
        use crate::store::Write;

        let epoch = DutyEpoch {
            epoch: [9; EPOCH_LEN],
        };
        let mut parent = Tx::new("ns");
        parent
            .stage_duty(
                4,
                epoch,
                vec!["tasks".into()],
                Duty::MessageUndelivered {
                    msg_id: "parent".into(),
                    resend: false,
                },
            )
            .unwrap();
        // Child built from the same uncommitted base counter `4` (as in listing sub-txs).
        let mut child = Tx::new("ns");
        child
            .stage_duty(
                4,
                epoch,
                vec!["chat".into()],
                Duty::MessageUndelivered {
                    msg_id: "child".into(),
                    resend: false,
                },
            )
            .unwrap();
        parent.append(child).unwrap();
        let writes = parent.pending_writes();
        let saved_4: KeptDuty = writes
            .iter()
            .find_map(|w| match w {
                Write::Put { key, value, .. } if key == key::duty(4).as_bytes() => {
                    Some(decode(value).unwrap())
                }
                _ => None,
            })
            .expect("parent duty 4");
        let saved_5: KeptDuty = writes
            .iter()
            .find_map(|w| match w {
                Write::Put { key, value, .. } if key == key::duty(5).as_bytes() => {
                    Some(decode(value).unwrap())
                }
                _ => None,
            })
            .expect("rebound child duty 5");
        assert_eq!(saved_4.to, vec!["tasks".to_string()]);
        assert_eq!(saved_5.to, vec!["chat".to_string()]);
        let saved_next: u64 = writes
            .iter()
            .rev()
            .find_map(|w| match w {
                Write::Put { key, value, .. } if key == key::DUTY_NEXT.as_bytes() => {
                    Some(decode(value).unwrap())
                }
                _ => None,
            })
            .expect("appended DUTY_NEXT");
        assert_eq!(saved_next, 6);

        let duties = parent.take_duties();
        let mut next_duty = 4;
        let mut events = EventDelivery::default();
        duties.apply(&mut next_duty, epoch, &mut events);
        assert_eq!(next_duty, 6);
        let report = events.take_report();
        assert_eq!(report.len(), 2);
        assert_eq!(report[0].id(), Some(EventId::new(epoch.epoch, 4)));
        assert_eq!(report[1].id(), Some(EventId::new(epoch.epoch, 5)));
    }
}
