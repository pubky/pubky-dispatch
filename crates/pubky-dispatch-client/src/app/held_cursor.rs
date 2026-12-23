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

use serde::{Deserialize, Serialize};

use super::state::{Tx, key};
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

/// What comparing a page's `cursor` came to ([`App::compare_held_cursor`]).
pub(crate) struct Compared {
    /// A gap ahead to hand to the protocol as a `missed` item, not handed before: the
    /// `seq` reported and the position compared, which the event names. Handing it, in the page's transaction,
    /// owes a listing before the page's items (Dispatch spec 8.3 "Ahead").
    pub(crate) gap: Option<(u64, u64)>,
    /// The restore's check, settled or changed by this page: committed and taken before any
    /// item of the page is handled.
    pub(crate) restore: Option<RestoreCursor>,
}

impl App {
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
        let check = self.state.restore_cursor?;
        let verdict = check.verdict?;
        Some(if self.current_sequence(check.generation) {
            verdict
        } else {
            HeldCursor::Unknown
        })
    }

    /// The furthest position of the current sequence the app committed or sent a move
    /// to. No move goes past the committed cursor: a cursor-only move sends the cursor a
    /// page committed, and a batch with operations carries that same cursor, kept with it
    /// before its first send. So it is the committed cursor, but for a record replacement's
    /// first send, its answer unknown: kept with its hold while the hold stands, with its
    /// kept batch while that is kept ([`super::batch::PendingBatch::cursor_seq`]), and with
    /// the cursor once that batch ended applied or of unknown outcome
    /// ([`super::state::Cursor::sent`]).
    pub(super) async fn furthest_sent(&self) -> Result<u64, AppError> {
        let cursor = self.state.cursor;
        let held = self
            .state
            .put_backs
            .values()
            .filter(|hold| {
                hold.cursor_generation
                    .is_some_and(|generation| self.current_sequence(generation))
            })
            .map(|hold| hold.observation.seq)
            .max()
            .unwrap_or(0);
        let kept = self
            .reader()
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

    /// Whether a position of `generation` is of the current sequence (Dispatch spec 8.3).
    pub(crate) fn current_sequence(&self, generation: u64) -> bool {
        self.state
            .own_doc
            .body()
            .recovery_from
            .is_none_or(|lost| generation > lost)
    }

    /// Compare a page's `cursor` with the app's position: the page's verdict, folded into
    /// the read's ([`super::ReceiveReport::held_cursor`]), a gap ahead to hand over, and
    /// the restore's check as the page settles it.
    pub(crate) async fn compare_held_cursor(
        &mut self,
        reported: u64,
    ) -> Result<Compared, AppError> {
        let shared = self.state.device.multi_device;
        let judge = |held: u64, position: u64, current: bool| match held {
            _ if !current => HeldCursor::Unknown,
            held if held <= position => HeldCursor::Clean,
            // Another device's move is ordinary for an app whose devices share its cursor.
            _ if shared => HeldCursor::Unknown,
            held => HeldCursor::Ahead { held, position },
        };
        let generation = self.state.cursor.generation;
        let current = self.current_sequence(generation);
        // A restore whose verdict isn't settled: the host knows of it, so ahead isn't told.
        let restoring = self
            .state
            .restore_cursor
            .is_some_and(|check| check.verdict.is_none());
        let verdict = judge(reported, self.furthest_sent().await?, current);
        self.held_cursor_read = Some(
            self.held_cursor_read
                .map_or(verdict, |earlier| earlier.worse(verdict)),
        );
        // The restore's check: settled at the first page read once the newest own
        // `identity.json` was confirmed after the restore; a later ahead ends a clean one.
        let mut restore = None;
        let mut settles = false;
        if let Some(mut check) = self.state.restore_cursor {
            let confirmed = self
                .identity_confirmed_at()
                .is_some_and(|at| at >= check.restored_at_ms);
            match check.verdict {
                None if confirmed => {
                    let key_current = self
                        .state
                        .restore
                        .as_ref()
                        .is_some_and(|restore| restore.key_current == Some(true));
                    let current = self.current_sequence(check.generation);
                    check.verdict = Some(match judge(reported, check.seq, current) {
                        HeldCursor::Clean if !key_current => HeldCursor::Unknown,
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
        let HeldCursor::Ahead { held, position } = verdict else {
            self.held_ahead_told = None;
            return Ok(Compared { gap: None, restore });
        };
        // Told once for each higher report in a sequence while the app runs. A cooperative
        // move or a key change in place continues the sequence, so only a provider loss
        // starts the count again. The restore's own ahead isn't told: the host knows of the
        // restore (Dispatch spec 8.3, "at a read other than a restore's"). While its verdict is
        // open nothing is told or marked, so a report seen then is told once it settles.
        let sequence = self.sequence();
        let told = self
            .held_ahead_told
            .is_some_and(|(s, told)| s == sequence && told >= held);
        if !told {
            if settles {
                self.held_ahead_told = Some((sequence, held));
            } else if !restoring {
                self.held_ahead_told = Some((sequence, held));
                self.events
                    .push(AppEvent::HeldCursorAhead { held, position });
            }
        }
        let handed: Option<(u64, u64)> = self.reader().get(GAP_HANDED).await?;
        let gap = handed
            .is_none_or(|(s, last)| s != sequence || held > last)
            .then_some((held, position));
        Ok(Compared { gap, restore })
    }

    /// The current sequence, as the generation the newest own `identity.json`'s
    /// `recovery_from` names, 0 before any provider loss (Dispatch spec 8.3): a cooperative
    /// move or a key change in place continues it.
    fn sequence(&self) -> u64 {
        self.state.own_doc.body().recovery_from.unwrap_or(0)
    }

    /// Note a gap ahead handed to the protocol, in `tx`.
    pub(crate) fn gap_handed(&self, held: u64, tx: &mut Tx) -> Result<(), AppError> {
        tx.put(GAP_HANDED, &(self.sequence(), held))
    }

    /// `batch` is about to be sent. A cursor move in it past the backup's position leaves a
    /// restore whose verdict isn't settled yet unknown: the service's report can't tell it
    /// from an earlier instance's. One at or behind that position, both of the current
    /// sequence, leaves the verdict to the first page: the service's cursor only moves
    /// forward (Dispatch wire 6.2), so the page still reports an instance that went further
    /// (Dispatch spec 12.4 "The held cursor" condition 1).
    pub(crate) async fn note_cursor_sent(&mut self, batch: &Batch) -> Result<(), AppError> {
        let (Some(mut check), Some(position)) = (self.state.restore_cursor, batch.cursor()) else {
            return Ok(());
        };
        let hides_nothing = position.seq <= check.seq
            && self.current_sequence(position.generation)
            && self.current_sequence(check.generation);
        if check.verdict.is_some() || hides_nothing {
            return Ok(());
        }
        check.verdict = Some(HeldCursor::Unknown);
        let mut tx = self.tx()?;
        tx.put(key::RESTORE_CURSOR, &check)?;
        self.commit(tx).await?;
        self.state.restore_cursor = Some(check);
        Ok(())
    }
}
