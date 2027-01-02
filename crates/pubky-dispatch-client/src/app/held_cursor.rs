//! The cursor the service holds for the app (Dispatch spec 8.3, 12.4; Dispatch wire 7.4.4).
//!
//! Every feed page carries `cursor`, the `seq` of the cursor the service holds for the
//! app, 0 before its first move. The page's response signature covers it. The app compares
//! it with its own position:
//!
//! - **At every page** with the furthest position it committed or sent: its committed
//!   cursor, or a move in a batch it keeps to send again, whose answer it may not have had.
//!   Every move is recorded with its batch before it is sent: a cursor-only move sends the
//!   cursor a page already committed, and a batch with operations is kept, its move inside
//!   it, before its first send. So the furthest position sent survives a crash.
//! - **At a restore**, once, at the first page read after it, with the backup's committed
//!   position: the restore is [`HeldCursor::Clean`] only when every condition of Dispatch spec
//!   12.4 "The held cursor" that the client can check holds (`App::restore_held_cursor`).
//!
//! Only a position of the current sequence compares: one whose generation is above the
//! newest own `identity.json`'s `recovery_from`, or any while that is null. Every page
//! carries `cursor`: one without it is malformed, and the read fails.
//!
//! - **`hcur`**: the restore's check, the backup's position and, once the first page was
//!   read, its verdict, kept until the next restore. An app whose devices don't share its
//!   cursor ends a clean verdict when a later page reports a cursor ahead of the furthest
//!   position it committed or sent.
//!
//! What the app does with ahead is the host's and the protocol's: the client reports it
//! ([`super::AppEvent::HeldCursorAhead`]) and never leaves on the service's word.

use pubky_dispatch_core::records::IdentityDoc;
use serde::{Deserialize, Serialize};

use super::duty_delivery::EventDelivery;
use super::feed::FeedRuntime;
use super::state::{Cursor, Reader, Tx};
use super::{App, AppError, AppEvent};
use crate::client::Batch;

/// What the cursor the service holds says beside the app's own position (Dispatch spec 8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum HeldCursor {
    /// At or behind the app's position: no device of the app passed an entry after it, so
    /// every entry after it is still at the service, but for those a `missed` item shows
    /// deleted and those sealed to a receive key the app doesn't hold. At a restore: every
    /// condition the client checks held as well ([`App::restore_held_cursor`]).
    Clean,
    /// Ahead of the app's position: an instance of the app passed entries after it that
    /// the app's state doesn't hold, and the service may have deleted them since. It is the
    /// service's word only: the app asks its user, and leaves on its own only on evidence
    /// the service can't make up (Dispatch spec 8.3).
    Ahead {
        /// The `seq` the service reports.
        held: u64,
        /// The `seq` of the app's position it was compared with.
        position: u64,
    },
    /// Nothing to tell: a position a provider loss ended, an app whose devices
    /// share its cursor reported ahead, or, at a restore, a condition the client checks
    /// that didn't hold.
    Unknown,
}

impl HeldCursor {
    /// The worse of two: ahead over unknown over clean.
    pub(crate) fn worse(self, other: Self) -> Self {
        match (self, other) {
            (Self::Ahead { .. }, _) => self,
            (_, Self::Ahead { .. }) => other,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => Self::Clean,
        }
    }
}

/// `hcur`: a restore's check of the held cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RestoreCursor {
    /// The backup's committed position.
    pub(crate) generation: u64,
    pub(crate) seq: u64,
    /// When the restore ran, app clock: only a page read once the own `identity.json` was
    /// confirmed after it settles the verdict.
    pub(crate) restored_at_ms: u64,
    /// `None` until a page settled it.
    pub(crate) verdict: Option<HeldCursor>,
}

/// `hgap`: the gap ahead last handed to the protocol as a `missed` item, by sequence (the
/// generation `recovery_from` names, 0 before any loss) and held `seq`, so each occurrence
/// is handed once, across loads and the generations a sequence continues through.
pub(super) const GAP_HANDED: &str = "hgap";

/// What comparing a page's `cursor` came to ([`compare_held_cursor_in`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Compared {
    /// This page's contribution to [`super::ReceiveReport::held_cursor`].
    pub(crate) verdict: HeldCursor,
    /// A gap ahead to hand to the protocol as a `missed` item, not handed before: the
    /// `seq` reported and the position compared, which the event names. Handing it, in the page's transaction,
    /// owes a listing before the page's items (Dispatch spec 8.3 "Ahead").
    pub(crate) gap: Option<(u64, u64)>,
    /// The restore's check, settled or changed by this page: committed and taken before any
    /// item of the page is handled.
    pub(crate) restore: Option<RestoreCursor>,
}

/// Whether a position of `generation` is of the current sequence (Dispatch spec 8.3).
pub(crate) fn is_current_sequence(own_doc: &IdentityDoc, generation: u64) -> bool {
    own_doc
        .body()
        .recovery_from
        .is_none_or(|lost| generation > lost)
}

/// The current sequence, as the generation the newest own `identity.json`'s `recovery_from`
/// names, 0 before any provider loss (Dispatch spec 8.3).
pub(crate) fn sequence_of(own_doc: &IdentityDoc) -> u64 {
    own_doc.body().recovery_from.unwrap_or(0)
}

/// Resolve the held-cursor verdict for a restore check against `own_doc`.
pub(crate) fn restore_verdict(
    restore_cursor: Option<RestoreCursor>,
    own_doc: &IdentityDoc,
) -> Option<HeldCursor> {
    let check = restore_cursor?;
    let verdict = check.verdict?;
    Some(if is_current_sequence(own_doc, check.generation) {
        verdict
    } else {
        HeldCursor::Unknown
    })
}

/// Compute the furthest position of the current sequence the app committed or sent a move to.
pub(super) async fn furthest_sent_in(
    cursor: Cursor,
    own_doc: &IdentityDoc,
    put_back_holds: impl IntoIterator<Item = (Option<u64>, u64)>,
    reader: &Reader,
) -> Result<u64, AppError> {
    let held = put_back_holds
        .into_iter()
        .filter(|(generation, _)| {
            generation.is_some_and(|generation| is_current_sequence(own_doc, generation))
        })
        .map(|(_, seq)| seq)
        .max()
        .unwrap_or(0);
    let kept = reader
        .scan::<u64>(super::batch::MOVE_PREFIX)
        .await?
        .into_iter()
        .map(|(_, seq)| seq)
        .max()
        .unwrap_or(0);
    // A move it may have made counts no further than one past the committed cursor:
    // where it was sent from. After a restore in place of an older backup, the cursor
    // is the backup's, and a move sent from further on is a gap to tell (Dispatch spec 8.3,
    // 12.4).
    let speculative = cursor
        .sent
        .max(held)
        .max(kept)
        .min(cursor.seq.saturating_add(1));
    Ok(cursor.seq.max(cursor.at_service).max(speculative))
}

/// Narrow inputs to [`compare_held_cursor_in`] and [`evaluate_held_cursor`].
pub(crate) struct CompareHeldCursorInput<'a> {
    pub(crate) reported: u64,
    pub(crate) cursor: Cursor,
    pub(crate) own_doc: &'a IdentityDoc,
    pub(crate) multi_device: bool,
    pub(crate) restore_cursor: Option<RestoreCursor>,
    pub(crate) identity_confirmed_at: Option<u64>,
    pub(crate) restore_key_current: bool,
}

impl<'a> CompareHeldCursorInput<'a> {
    /// Project the read-only durable state needed to compare `reported` against the app's
    /// furthest committed or sent cursor position (Dispatch spec 8.3, 12.4).
    pub(crate) fn from_state(
        reported: u64,
        state: &'a super::AppState,
        identity_confirmed_at: Option<u64>,
    ) -> Self {
        Self {
            reported,
            cursor: state.cursor,
            own_doc: &state.own_doc,
            multi_device: state.device.multi_device,
            restore_cursor: state.restore_cursor,
            identity_confirmed_at,
            restore_key_current: state
                .restore
                .as_ref()
                .is_some_and(|restore| restore.key_current),
        }
    }
}

struct PreliminaryComparison {
    verdict: HeldCursor,
    restore: Option<RestoreCursor>,
    settles: bool,
    restoring: bool,
}

fn judge_held_cursor(
    input: &CompareHeldCursorInput<'_>,
    furthest_sent: u64,
) -> PreliminaryComparison {
    let shared = input.multi_device;
    let judge = |held: u64, position: u64, current: bool| match held {
        _ if !current => HeldCursor::Unknown,
        held if held <= position => HeldCursor::Clean,
        // Another device's move is ordinary for an app whose devices share its cursor.
        _ if shared => HeldCursor::Unknown,
        held => HeldCursor::Ahead { held, position },
    };
    let current = is_current_sequence(input.own_doc, input.cursor.generation);
    // A restore whose verdict isn't settled: the host knows of it, so ahead isn't told.
    let restoring = input
        .restore_cursor
        .is_some_and(|check| check.verdict.is_none());
    let verdict = judge(input.reported, furthest_sent, current);
    // The restore's check: settled at the first page read once the newest own
    // `identity.json` was confirmed after the restore; a later ahead ends a clean one.
    let mut restore = None;
    let mut settles = false;
    if let Some(mut check) = input.restore_cursor {
        let confirmed = input
            .identity_confirmed_at
            .is_some_and(|at| at >= check.restored_at_ms);
        match check.verdict {
            None if confirmed => {
                let current = is_current_sequence(input.own_doc, check.generation);
                check.verdict = Some(match judge(input.reported, check.seq, current) {
                    HeldCursor::Clean if !input.restore_key_current => HeldCursor::Unknown,
                    other => other,
                });
                settles = true;
                restore = Some(check);
            }
            Some(HeldCursor::Clean) if matches!(verdict, HeldCursor::Ahead { .. }) => {
                check.verdict = Some(verdict);
                restore = Some(check);
            }
            _ => {}
        }
    }
    PreliminaryComparison {
        verdict,
        restore,
        settles,
        restoring,
    }
}

fn record_held_ahead_notice(
    preliminary: &PreliminaryComparison,
    sequence: u64,
    feed: &mut FeedRuntime,
    events: &mut EventDelivery,
) -> Option<(u64, u64)> {
    let HeldCursor::Ahead { held, position } = preliminary.verdict else {
        feed.clear_held_ahead_told();
        return None;
    };
    let told = feed.held_ahead_already_told(sequence, held);
    if !told {
        if preliminary.settles {
            feed.note_held_ahead_told(sequence, held);
        } else if !preliminary.restoring {
            feed.note_held_ahead_told(sequence, held);
            events.push(AppEvent::HeldCursorAhead { held, position });
        }
    }
    Some((held, position))
}

#[cfg(test)]
fn finish_held_cursor_evaluation(
    preliminary: PreliminaryComparison,
    sequence: u64,
    last_gap_handed: Option<(u64, u64)>,
    feed: &mut FeedRuntime,
    events: &mut EventDelivery,
) -> Compared {
    let gap = record_held_ahead_notice(&preliminary, sequence, feed, events).and_then(
        |(held, position)| {
            last_gap_handed
                .is_none_or(|(s, last)| s != sequence || held > last)
                .then_some((held, position))
        },
    );
    Compared {
        verdict: preliminary.verdict,
        gap,
        restore: preliminary.restore,
    }
}

/// Pure sync evaluation of a page's held cursor report against `furthest_sent` and
/// `last_gap_handed`, updating [`FeedRuntime`] dedup state and [`EventDelivery`].
#[cfg(test)]
pub(crate) fn evaluate_held_cursor(
    input: &CompareHeldCursorInput<'_>,
    furthest_sent: u64,
    last_gap_handed: Option<(u64, u64)>,
    feed: &mut FeedRuntime,
    events: &mut EventDelivery,
) -> Compared {
    let preliminary = judge_held_cursor(input, furthest_sent);
    finish_held_cursor_evaluation(
        preliminary,
        sequence_of(input.own_doc),
        last_gap_handed,
        feed,
        events,
    )
}

/// Compare a page's reported `cursor` against durable state using only narrow borrows
/// (`Reader`, `FeedRuntime`, `EventDelivery`), recording any `HeldCursorAhead` alert before
/// reading `GAP_HANDED` so a failed gap read preserves the alert without duplicating on retry.
pub(crate) async fn compare_held_cursor_in(
    input: CompareHeldCursorInput<'_>,
    put_back_holds: impl IntoIterator<Item = (Option<u64>, u64)>,
    reader: &Reader,
    feed: &mut FeedRuntime,
    events: &mut EventDelivery,
) -> Result<Compared, AppError> {
    let furthest_sent =
        furthest_sent_in(input.cursor, input.own_doc, put_back_holds, reader).await?;
    let preliminary = judge_held_cursor(&input, furthest_sent);
    let sequence = sequence_of(input.own_doc);
    let gap = match record_held_ahead_notice(&preliminary, sequence, feed, events) {
        Some((held, position)) => {
            let handed = reader.get::<(u64, u64)>(GAP_HANDED).await?;
            handed
                .is_none_or(|(s, last)| s != sequence || held > last)
                .then_some((held, position))
        }
        None => None,
    };
    Ok(Compared {
        verdict: preliminary.verdict,
        gap,
        restore: preliminary.restore,
    })
}

/// Stage recording that a held-cursor gap at `held` in `own_doc`'s current sequence was handed.
pub(crate) fn stage_gap_handed(
    own_doc: &IdentityDoc,
    held: u64,
    tx: &mut Tx,
) -> Result<(), AppError> {
    tx.put(GAP_HANDED, &(sequence_of(own_doc), held))
}

/// Decide whether sending `batch` invalidates an unsettled restore held-cursor check to
/// [`HeldCursor::Unknown`] (Dispatch spec 12.4 condition 1).
pub(crate) fn plan_cursor_sent(
    restore_cursor: Option<RestoreCursor>,
    own_doc: &IdentityDoc,
    batch: &Batch,
) -> Option<RestoreCursor> {
    let (mut check, position) = (restore_cursor?, batch.cursor()?);
    let hides_nothing = position.seq <= check.seq
        && is_current_sequence(own_doc, position.generation)
        && is_current_sequence(own_doc, check.generation);
    if check.verdict.is_some() || hides_nothing {
        return None;
    }
    check.verdict = Some(HeldCursor::Unknown);
    Some(check)
}

impl App {
    /// Compare a verified feed page's reported `cursor` against durable state and update
    /// held-cursor reporting deduplication (Dispatch spec 8.3, 12.4).
    pub(super) async fn compare_page_held_cursor(
        &mut self,
        reported: u64,
    ) -> Result<Compared, AppError> {
        let reader = self.reader();
        let identity_confirmed_at = self.identity_confirmed_at();
        compare_held_cursor_in(
            CompareHeldCursorInput::from_state(reported, &self.state, identity_confirmed_at),
            self.state
                .holds
                .put_backs()
                .map(|hold| (hold.cursor_generation, hold.observation.seq)),
            &reader,
            &mut self.feed,
            &mut self.events,
        )
        .await
    }

    /// The held cursor's verdict on the last restore (Dispatch spec 12.4 "The held cursor"):
    /// `None` without a restore in reconcile mode, or before a page settled it.
    ///
    /// The verdict settles at the first feed page read once the app confirmed its newest
    /// own `identity.json` after the restore ([`App::refresh_identity`]): the host refreshes
    /// it after a restore and before the first [`App::receive`]. A read before that may pass
    /// entries after the backup's position and send a cursor move there, which leaves the
    /// verdict [`HeldCursor::Unknown`]. Before that the app may be reading an old service that
    /// still answers, so a page settles nothing, and the verdict is `None`, never
    /// [`HeldCursor::Clean`].
    ///
    /// [`HeldCursor::Clean`] needs, of the eight conditions, the ones the client checks: the
    /// first page from the current service, read once the newest `identity.json` was
    /// confirmed and the app followed it, not a frozen service's, was read whole under a
    /// verified response signature (a page without `cursor` is refused, and the read
    /// fails), before the app sent a cursor move past the backup's position (1); the
    /// backup's position is of the current sequence, judged again at every call, so a loss
    /// followed later reads [`HeldCursor::Unknown`] (2); the position compared is the
    /// backup's committed one (3, by construction); the report is at or behind it (4); the
    /// restored receive key was the current one (6). A `missed` item after the position (5)
    /// goes to the protocol as always, and the verdict holds outside what it covers. That
    /// no other copy of the restored state moves the cursor after the restore (7) is seen at
    /// later reads: an app whose devices don't share its cursor ends a clean verdict at a
    /// later report ahead of it, and for one whose devices share it another device's later
    /// move is ordinary. A copy can run without moving the cursor, so the verdict says
    /// nothing of that; the app makes sure only one copy carries out a given attempt
    /// (Dispatch spec 3.1, Several devices).
    /// Every other step of the restore runs whatever the verdict (8).
    ///
    /// A protocol may resume after a clean restore without asking its user about messages
    /// that may be lost; whether it does is the protocol's. The verdict goes when the
    /// restore's reconcile mode ends with its checks done.
    pub fn restore_held_cursor(&self) -> Option<HeldCursor> {
        restore_verdict(self.state.restore_cursor, &self.state.own_doc)
    }

    /// The furthest position of the current sequence the app committed or sent a move
    /// to. No move goes past the committed cursor: a cursor-only move sends the cursor a
    /// page committed, and a batch with operations carries that same cursor, kept with it
    /// before its first send. So it is the committed cursor, but for a record replacement's
    /// first send, its answer unknown: kept with its hold while the hold stands, with its
    /// kept batch while that is kept ([`super::batch::PendingBatch::cursor_seq`]), and with
    /// the cursor once that batch ended applied or of unknown outcome
    /// ([`super::state::Cursor::sent`]).
    #[cfg(test)]
    pub(super) async fn furthest_sent(&self) -> Result<u64, AppError> {
        let holds = self
            .state
            .holds
            .put_backs()
            .map(|hold| (hold.cursor_generation, hold.observation.seq));
        furthest_sent_in(
            self.state.cursor,
            &self.state.own_doc,
            holds,
            &self.reader(),
        )
        .await
    }

    /// Whether a position of `generation` is of the current sequence (Dispatch spec 8.3).
    pub(crate) fn current_sequence(&self, generation: u64) -> bool {
        is_current_sequence(&self.state.own_doc, generation)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pubky_dispatch_core::keys::IdentityKey;
    use pubky_dispatch_core::ops::Position;
    use pubky_dispatch_core::records::{IdentityBody, IdentityPolicy, Inbox};

    use super::*;
    use crate::store::{MemoryStore, StateStore, StoreHandle};

    fn own_doc(generation: u64, recovery_from: Option<u64>) -> IdentityDoc {
        let id = IdentityKey::from_secret([60; 32]);
        let mut body = IdentityBody::first(
            id.public(),
            [1; 16],
            Inbox::new("https://dispatch.example", [2; 32]),
            IdentityPolicy::default(),
        );
        body.generation = generation;
        body.recovery_from = recovery_from;
        IdentityDoc::sign(&id, body).unwrap()
    }

    #[test]
    fn test_evaluate_held_cursor_and_plan_cursor_sent_without_app() {
        let doc = own_doc(4, Some(2));
        let mut feed = FeedRuntime::default();
        let mut events = EventDelivery::default();
        let base_cursor = Cursor {
            generation: 4,
            seq: 10,
            ..Cursor::default()
        };

        // Ahead report emits HeldCursorAhead once, suppresses lower/equal reports, and clears on clean.
        let ahead = evaluate_held_cursor(
            &CompareHeldCursorInput {
                reported: 15,
                cursor: base_cursor,
                own_doc: &doc,
                multi_device: false,
                restore_cursor: None,
                identity_confirmed_at: None,
                restore_key_current: false,
            },
            10,
            None,
            &mut feed,
            &mut events,
        );
        assert_eq!(
            ahead,
            Compared {
                verdict: HeldCursor::Ahead {
                    held: 15,
                    position: 10,
                },
                gap: Some((15, 10)),
                restore: None,
            }
        );
        assert_eq!(
            events.take_report(),
            vec![AppEvent::HeldCursorAhead {
                held: 15,
                position: 10,
            }]
        );

        // Repeat at 15 with gap already handed emits no duplicate event and no gap.
        let repeat = evaluate_held_cursor(
            &CompareHeldCursorInput {
                reported: 15,
                cursor: base_cursor,
                own_doc: &doc,
                multi_device: false,
                restore_cursor: None,
                identity_confirmed_at: None,
                restore_key_current: false,
            },
            10,
            Some((2, 15)),
            &mut feed,
            &mut events,
        );
        assert_eq!(repeat.gap, None);
        assert!(events.take_report().is_empty());

        // Multi-device ahead yields Unknown and resets ahead dedup state.
        let multi = evaluate_held_cursor(
            &CompareHeldCursorInput {
                reported: 15,
                cursor: base_cursor,
                own_doc: &doc,
                multi_device: true,
                restore_cursor: None,
                identity_confirmed_at: None,
                restore_key_current: false,
            },
            10,
            None,
            &mut feed,
            &mut events,
        );
        assert_eq!(multi.verdict, HeldCursor::Unknown);
        assert_eq!(multi.gap, None);

        // Settling restore check requires identity confirmation after restore and current key.
        let restore_check = RestoreCursor {
            generation: 3,
            seq: 10,
            restored_at_ms: 5_000,
            verdict: None,
        };
        let unconfirmed = evaluate_held_cursor(
            &CompareHeldCursorInput {
                reported: 10,
                cursor: base_cursor,
                own_doc: &doc,
                multi_device: false,
                restore_cursor: Some(restore_check),
                identity_confirmed_at: Some(4_999),
                restore_key_current: true,
            },
            10,
            None,
            &mut feed,
            &mut events,
        );
        assert_eq!(unconfirmed.restore, None);

        let non_current_key = evaluate_held_cursor(
            &CompareHeldCursorInput {
                reported: 10,
                cursor: base_cursor,
                own_doc: &doc,
                multi_device: false,
                restore_cursor: Some(restore_check),
                identity_confirmed_at: Some(5_000),
                restore_key_current: false,
            },
            10,
            None,
            &mut feed,
            &mut events,
        );
        assert_eq!(
            non_current_key.restore.and_then(|r| r.verdict),
            Some(HeldCursor::Unknown)
        );

        let settled_clean = evaluate_held_cursor(
            &CompareHeldCursorInput {
                reported: 10,
                cursor: base_cursor,
                own_doc: &doc,
                multi_device: false,
                restore_cursor: Some(restore_check),
                identity_confirmed_at: Some(5_000),
                restore_key_current: true,
            },
            10,
            None,
            &mut feed,
            &mut events,
        );
        let clean = settled_clean.restore.unwrap();
        assert_eq!(clean.verdict, Some(HeldCursor::Clean));
        assert_eq!(restore_verdict(Some(clean), &doc), Some(HeldCursor::Clean));

        // Later ahead invalidates a clean restore verdict.
        let invalidated = evaluate_held_cursor(
            &CompareHeldCursorInput {
                reported: 14,
                cursor: base_cursor,
                own_doc: &doc,
                multi_device: false,
                restore_cursor: Some(clean),
                identity_confirmed_at: Some(5_000),
                restore_key_current: true,
            },
            10,
            None,
            &mut feed,
            &mut events,
        );
        assert_eq!(
            invalidated.restore.and_then(|r| r.verdict),
            Some(HeldCursor::Ahead {
                held: 14,
                position: 10,
            })
        );

        // Sending a cursor move at or behind restore check hides nothing; past it forces Unknown.
        let behind_batch = Batch::cursor_only(Position {
            generation: 4,
            seq: 10,
        });
        assert_eq!(
            plan_cursor_sent(Some(restore_check), &doc, &behind_batch),
            None
        );
        let past_batch = Batch::cursor_only(Position {
            generation: 4,
            seq: 11,
        });
        assert_eq!(
            plan_cursor_sent(Some(restore_check), &doc, &past_batch).and_then(|c| c.verdict),
            Some(HeldCursor::Unknown)
        );
    }

    #[tokio::test]
    async fn test_compare_held_cursor_in_and_stage_gap_handed_with_store() {
        let ns = "client/detached-held-cursor";
        let memory = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&memory) as Arc<dyn StateStore>);
        let reader = Reader::new(ns, handle.clone());
        let doc = own_doc(4, Some(2));
        let cursor = Cursor {
            generation: 4,
            seq: 10,
            at_service: 10,
            deferred_since_ms: None,
            time_ms: 1_000,
            sent: 10,
        };
        let mut feed = FeedRuntime::default();
        let mut events = EventDelivery::default();

        // A failed GAP_HANDED lookup still queues HeldCursorAhead once before propagating
        // the store error; retrying after recovery emits no duplicate and still reports the gap.
        let fault = Arc::new(crate::store::FaultStore::new(
            Arc::clone(&memory) as Arc<dyn StateStore>,
            crate::store::Fault::None,
        ));
        fault.fail_get(GAP_HANDED.as_bytes(), 0);
        let failing_reader = Reader::new(
            ns,
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
        );
        let err = compare_held_cursor_in(
            CompareHeldCursorInput {
                reported: 12,
                cursor,
                own_doc: &doc,
                multi_device: false,
                restore_cursor: None,
                identity_confirmed_at: None,
                restore_key_current: false,
            },
            [(Some(4), 15)],
            &failing_reader,
            &mut feed,
            &mut events,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            AppError::Store(crate::error::StoreError::Unavailable)
        ));
        assert_eq!(
            events.take_report(),
            vec![AppEvent::HeldCursorAhead {
                held: 12,
                position: 11,
            }]
        );

        // Retrying at the same position once GAP_HANDED is readable succeeds with the gap
        // handoff and does not emit a duplicate HeldCursorAhead alert.
        let compared = compare_held_cursor_in(
            CompareHeldCursorInput {
                reported: 12,
                cursor,
                own_doc: &doc,
                multi_device: false,
                restore_cursor: None,
                identity_confirmed_at: None,
                restore_key_current: false,
            },
            [(Some(4), 15)],
            &reader,
            &mut feed,
            &mut events,
        )
        .await
        .unwrap();
        assert_eq!(
            compared.verdict,
            HeldCursor::Ahead {
                held: 12,
                position: 11,
            }
        );
        assert_eq!(compared.gap, Some((12, 11)));
        assert!(events.take_report().is_empty());

        // Staging GAP_HANDED suppresses subsequent gap reports at or below 12 in sequence 2.
        let mut tx = Tx::new(ns);
        stage_gap_handed(&doc, 12, &mut tx).unwrap();
        tx.commit(&handle).await.unwrap();
        let again = compare_held_cursor_in(
            CompareHeldCursorInput {
                reported: 12,
                cursor,
                own_doc: &doc,
                multi_device: false,
                restore_cursor: None,
                identity_confirmed_at: None,
                restore_key_current: false,
            },
            [(Some(4), 15)],
            &reader,
            &mut feed,
            &mut events,
        )
        .await
        .unwrap();
        assert_eq!(again.gap, None);
    }
}
