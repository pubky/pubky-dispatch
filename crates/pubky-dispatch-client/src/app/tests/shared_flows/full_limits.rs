//! A batch refused because a limit of the identity is full (`429 quota_exceeded`, Dispatch
//! spec 6.4 "Full limits", Dispatch wire 6.4 step 9, 9.3): over with the answer, so no write
//! waits behind it, the one that frees the limit least of all; and an applied batch sent again
//! gets its own answer however full the limit is.

use pubky_dispatch_core::ops::{InviteCodePut, Limits, MAX_DENY};

use super::*;
use crate::app::{KEPT_BATCH_ANSWER_MS, KeptBatchDrop, KeptBatchStatus, SignedMessage};
use crate::error::ClientError;

/// The limits a batch can find full (Dispatch wire 9.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Full {
    Storage,
    RecordKeys,
    KeptPeers,
    ReplyPeers,
    Deny,
    InviteCodes,
    Claims,
    ClaimShare,
    OpenAttempts,
    Attempts,
}

/// An empty batch of the sample protocol.
fn writes() -> OpBatch {
    OpBatch::for_protocol("sample")
}

/// Whether the local write of [`with_note`] was made.
async fn marked(app: &App) -> bool {
    app.protocol_get("sample", b"marked")
        .await
        .unwrap()
        .is_some()
}

/// A claim key or a public key no other of these tests' writes names.
fn nth(n: u8) -> [u8; 32] {
    [0x60 + n; 32]
}

/// The attempt [`Full::takes`] opens.
fn nth_attempt(n: u8) -> [u8; 16] {
    [0x60 + n; 16]
}

impl Full {
    const ALL: [Self; 10] = [
        Self::Storage,
        Self::RecordKeys,
        Self::KeptPeers,
        Self::ReplyPeers,
        Self::Deny,
        Self::InviteCodes,
        Self::Claims,
        Self::ClaimShare,
        Self::OpenAttempts,
        Self::Attempts,
    ];

    /// `current.limit` (Dispatch wire 9.3).
    fn name(self) -> &'static str {
        match self {
            Self::Storage => "storage",
            Self::RecordKeys => "record_keys",
            Self::KeptPeers => "kept_peers",
            Self::ReplyPeers => "reply_peers",
            Self::Deny => "deny",
            Self::InviteCodes => "invite_codes",
            Self::Claims => "claims",
            Self::ClaimShare => "claim_share",
            Self::OpenAttempts => "open_attempts",
            Self::Attempts => "attempts",
        }
    }

    /// The `n`th write that takes a place under the limit. The attempts of
    /// [`Full::Attempts`] are all on one claim.
    async fn takes(self, s: &Setup, app: &mut App, n: u8) -> OpBatch {
        match self {
            Self::Storage | Self::RecordKeys => {
                let name = format!("full-{n}");
                let write = app
                    .record_op(&s.target(&name), Some(&value(&[&name])), vec![])
                    .await
                    .unwrap();
                writes().entry(write)
            }
            Self::KeptPeers | Self::ReplyPeers => writes().op(OpKind::AllowPut {
                pubky: nth(n),
                reason: self.reason(),
            }),
            Self::Deny => writes().op(OpKind::DenyPut { pubky: nth(n) }),
            Self::InviteCodes => writes().op(OpKind::InviteCodePut(InviteCodePut {
                code_hash: nth(n),
                expires_at: s.w.clock.now_ms() + 60 * DAY_MS,
                max_uses: 1,
            })),
            Self::Claims | Self::ClaimShare | Self::OpenAttempts => {
                writes().op(ClaimOp::attempt(nth(n), 0, nth_attempt(n), 3600, None).kind())
            }
            Self::Attempts => {
                let step = match app.claim_evidence(&nth(1)).await.unwrap() {
                    Some(evidence) => evidence.view.step,
                    None => 0,
                };
                writes().op(ClaimOp::attempt(nth(1), step, nth_attempt(n), 3600, None).kind())
            }
        }
    }

    /// The write that frees the first one's place. A claim holds its place, and an attempt its
    /// place on its claim, whatever the app writes.
    async fn frees(self, s: &Setup, app: &mut App) -> Option<OpBatch> {
        let batch = writes();
        Some(match self {
            Self::Storage | Self::RecordKeys => batch.entry(
                app.record_op(&s.target("full-1"), None, vec![])
                    .await
                    .unwrap(),
            ),
            Self::KeptPeers | Self::ReplyPeers => batch.op(OpKind::AllowDelete {
                pubky: nth(1),
                reason: self.reason(),
            }),
            Self::Deny => batch.op(OpKind::DenyDelete { pubky: nth(1) }),
            Self::InviteCodes => batch.op(OpKind::InviteCodeDelete { code_hash: nth(1) }),
            Self::OpenAttempts => {
                let step = app
                    .claim_evidence(&nth(1))
                    .await
                    .unwrap()
                    .unwrap()
                    .view
                    .step;
                batch.op(ClaimOp::failed(nth(1), step, nth_attempt(1)).kind())
            }
            Self::Claims | Self::ClaimShare | Self::Attempts => return None,
        })
    }

    fn reason(self) -> PeerReason {
        if self == Self::KeptPeers {
            PeerReason::Kept
        } else {
            PeerReason::Reply
        }
    }

    /// Lower the limit to what the identity holds, one place of it taken by
    /// [`Full::takes`]'s first write. The deny list's is fixed (Dispatch wire 9.2): it is
    /// filled instead.
    fn close(self, s: &Setup) {
        let mut inner = s.w.dispatch.lock();
        let mut limits = Limits::default();
        match self {
            Self::Storage => {
                limits.record_quota_bytes =
                    inner.shared.records.values().map(|r| r.value_bytes).sum();
            }
            Self::RecordKeys => limits.max_record_keys = 1,
            Self::KeptPeers => limits.max_kept_peers = 1,
            Self::ReplyPeers => limits.max_reply_peers = 1,
            Self::Deny => {
                for n in 0.. {
                    if inner.shared.deny.len() as u64 >= MAX_DENY {
                        break;
                    }
                    let mut key = [0; 32];
                    key[..8].copy_from_slice(&u64::to_be_bytes(n));
                    inner.shared.deny.insert(key);
                }
            }
            Self::InviteCodes => limits.max_invite_codes = 1,
            Self::Claims => {
                limits.claims.max_claims = 1;
                limits.claims.claim_share_percent = 100;
            }
            Self::ClaimShare => {
                limits.claims.max_claims = 2;
                limits.claims.claim_share_percent = 50;
            }
            Self::OpenAttempts => limits.claims.open_attempts_per_app = 1,
            Self::Attempts => limits.claims.max_attempts_per_claim = 1,
        }
        inner.ops_limits = limits;
    }

    /// A write no limit of these holds: of another list than the full one.
    fn other(self, n: u8) -> OpBatch {
        let pubky = [0xa0 + n; 32];
        writes().op(if self == Self::Deny {
            OpKind::AllowPut {
                pubky,
                reason: PeerReason::Kept,
            }
        } else {
            OpKind::DenyPut { pubky }
        })
    }

    /// An app with the limit's one place taken by its first write, and the limit full.
    async fn filled(self, s: &Setup) -> App {
        let mut app = s.join("wallet").await;
        let first = self.takes(s, &mut app, 1).await;
        app.submit_batch(first).await.unwrap();
        if self == Self::Attempts {
            let failed = ClaimOp::failed(nth(1), 1, nth_attempt(1));
            app.submit_batch(writes().op(failed.kind())).await.unwrap();
        }
        self.close(s);
        app
    }
}

/// `current.limit` of a full limit's refusal.
fn full_limit(error: &AppError) -> Option<String> {
    match error.unkept() {
        AppError::Dispatch(ClientError::Dispatch {
            code: ErrorCode::QuotaExceeded,
            current,
            ..
        }) => current["limit"].as_str().map(str::to_owned),
        _ => None,
    }
}

fn applied(s: &Setup) -> usize {
    s.w.dispatch.applied().len()
}

/// The batches sent to the own Dispatch so far.
fn batches_sent(s: &Setup) -> usize {
    s.log()
        .iter()
        .filter(|line| line.starts_with(&format!("POST {ORIGIN}")) && line.contains("/ops"))
        .count()
}

fn refused_for_the_quota(status: &Option<KeptBatchStatus>) -> bool {
    matches!(
        status,
        Some(KeptBatchStatus::Dropped {
            reason: KeptBatchDrop::Refused { code },
            ..
        }) if code == "quota_exceeded"
    )
}

/// The batch IDs [`AppEvent::BatchRefused`] names in `events` for a full limit.
fn told_refused(events: &[AppEvent]) -> Vec<[u8; 16]> {
    events
        .iter()
        .filter_map(|e| match e {
            AppEvent::BatchRefused { batch_id, code, .. } if code == "quota_exceeded" => {
                Some(*batch_id)
            }
            _ => None,
        })
        .collect()
}

/// `batch` with a note to bob to queue and a local write, both for its outcome.
fn with_note(s: &Setup, app: &App, batch: OpBatch) -> (OpBatch, SignedMessage) {
    let note = app.sign_message(s.note("with the batch")).unwrap();
    let batch = batch.queue(note.clone()).local(LocalWrite::Put {
        key: b"marked".to_vec(),
        value: b"1".to_vec(),
    });
    (batch, note)
}

/// Whichever limit is full, the write refused for it holds no later one: neither the write
/// that frees the limit nor one that has nothing to do with it.
#[tokio::test]
async fn test_full_limit_never_holds_the_write_that_frees_it() {
    let mut held = Vec::new();
    for full in Full::ALL {
        let s = Setup::new();
        let mut app = full.filled(&s).await;
        let second = full.takes(&s, &mut app, 2).await;
        let refused = app.submit_batch(second).await.unwrap_err();
        assert_eq!(full_limit(&refused).as_deref(), Some(full.name()));
        if let Some(frees) = full.frees(&s, &mut app).await
            && let Err(error) = app.submit_batch(frees).await
        {
            held.push((full.name(), "the write that frees it", error));
        }
        if let Err(error) = app.submit_batch(full.other(1)).await {
            held.push((full.name(), "another write", error));
        }
    }
    assert!(held.is_empty(), "{held:#?}");
}

/// The refusal is the call's own, with the limit it names; nothing of the batch is kept,
/// queued or written, and the same write built again passes once there is room, applied once.
#[tokio::test]
async fn test_full_limit_refuses_the_batch_and_the_write_built_again_applies_once() {
    for full in Full::ALL {
        let s = Setup::new();
        let mut app = full.filled(&s).await;
        let before = applied(&s);
        let second = full.takes(&s, &mut app, 2).await;
        let (batch, note) = with_note(&s, &app, second);
        let refused = app.submit_batch(batch).await.unwrap_err();
        assert_eq!(full_limit(&refused).as_deref(), Some(full.name()));
        assert_eq!(refused.kept_batch(), None, "{full:?}: {refused:?}");
        assert!(app.kept_batches().await.unwrap().is_empty(), "{full:?}");
        assert_eq!(applied(&s), before, "{full:?}");
        assert!(!marked(&app).await, "{full:?}");
        assert!(
            matches!(
                app.delivery(note.msg_id()).await.unwrap(),
                Some(Delivery::Failed { .. })
            ),
            "{full:?}"
        );
        // The refusal was the call's: nothing more is told of it.
        assert!(told_refused(&app.take_events()).is_empty(), "{full:?}");
        match full.frees(&s, &mut app).await {
            Some(frees) => {
                app.submit_batch(frees).await.unwrap();
            }
            // Room only the service makes, or its operator.
            None => s.w.dispatch.set_ops_limits(Limits::default()),
        }
        let before = applied(&s);
        let again = full.takes(&s, &mut app, 2).await;
        app.submit_batch(again).await.unwrap();
        assert_eq!(applied(&s), before + 1, "{full:?}");
        app.receive_known(None).await.unwrap();
        assert_eq!(applied(&s), before + 1, "{full:?}");
        assert!(s.peer.received().is_empty(), "{full:?}");
    }
}

/// After the refusal the device's next writes go in order, and the refused batch isn't sent
/// again: not before them, not by a read, and not after a restart.
#[tokio::test]
async fn test_full_limit_refused_batch_never_goes_again_and_later_writes_go_in_order() {
    let full = Full::KeptPeers;
    let s = Setup::new();
    let mut app = full.filled(&s).await;
    let second = full.takes(&s, &mut app, 2).await;
    app.submit_batch(second).await.unwrap_err();
    let (sent, before) = (batches_sent(&s), applied(&s));
    app.submit_batch(full.other(1)).await.unwrap();
    app.submit_batch(full.other(2)).await.unwrap();
    // There is room for the refused batch from here on, and it still isn't sent.
    s.w.dispatch.set_ops_limits(Limits::default());
    let me = app.app_id();
    drop(app);
    let mut app = App::load(s.env(), s.protocol.clone(), World::config(), me)
        .await
        .unwrap();
    assert!(app.kept_batches().await.unwrap().is_empty());
    app.submit_batch(full.other(3)).await.unwrap();
    app.flush_outbox().await.unwrap();
    app.receive_known(None).await.unwrap();
    assert_eq!(batches_sent(&s), sent + 3);
    let written: Vec<_> = s.w.dispatch.applied()[before..]
        .iter()
        .map(|op| op.body().kind.clone())
        .collect();
    let expected: Vec<_> = [1, 2, 3]
        .map(|n| OpKind::DenyPut {
            pubky: [0xa0 + n; 32],
        })
        .into();
    assert_eq!(written, expected);
}

/// A batch kept without an answer, never applied, finds the limit full when it is sent again:
/// dropped and told as refused, and the write it stood before goes in the same call. A restart
/// changes nothing of it.
#[tokio::test]
async fn test_full_limit_at_the_resend_drops_the_kept_batch_and_the_queue_goes_on() {
    for full in Full::ALL {
        let s = Setup::new();
        let mut app = s.join("wallet").await;
        let first = full.takes(&s, &mut app, 1).await;
        app.submit_batch(first).await.unwrap();
        if full == Full::Attempts {
            let failed = ClaimOp::failed(nth(1), 1, nth_attempt(1));
            app.submit_batch(writes().op(failed.kind())).await.unwrap();
        }
        s.w.dispatch.fail_next(Fault::Unanswered {
            path: "/ops".into(),
            after: 0,
        });
        let second = full.takes(&s, &mut app, 2).await;
        let (batch, note) = with_note(&s, &app, second);
        let kept = app.submit_batch(batch).await.unwrap_err();
        let id = kept.kept_batch().unwrap();
        // Another own app takes the last place meanwhile.
        full.close(&s);
        let before = applied(&s);
        app.submit_batch(full.other(1)).await.unwrap();
        assert_eq!(applied(&s), before + 1, "{full:?}");
        assert!(app.kept_batches().await.unwrap().is_empty(), "{full:?}");
        assert!(refused_for_the_quota(&app.kept_batch(id).await.unwrap()));
        assert_eq!(told_refused(&app.take_events()), [id], "{full:?}");
        let me = app.app_id();
        drop(app);
        s.w.dispatch.set_ops_limits(Limits::default());
        if full == Full::Deny {
            s.w.dispatch.lock().shared.deny.clear();
        }
        let sent = batches_sent(&s);
        let mut app = App::load(s.env(), s.protocol.clone(), World::config(), me)
            .await
            .unwrap();
        // Told until it is acknowledged, and never sent again, though there is room now.
        assert_eq!(told_refused(&app.take_events()), [id], "{full:?}");
        app.submit_batch(full.other(2)).await.unwrap();
        app.receive_known(None).await.unwrap();
        assert_eq!(batches_sent(&s), sent + 1, "{full:?}");
        assert_eq!(applied(&s), before + 2, "{full:?}");
        assert!(!marked(&app).await, "{full:?}");
        assert!(matches!(
            app.delivery(note.msg_id()).await.unwrap(),
            Some(Delivery::Failed { .. })
        ));
        assert!(s.peer.received().is_empty(), "{full:?}");
    }
}

/// An applied batch whose answer was lost, sent again with the limit full, by its own write or
/// by others since: the service answers its batch ID before it looks at any limit (Dispatch
/// wire 6.4 step 5), with the proofs it gave, at once and at the end of the time the app may
/// send it again. Applied once, its messages and local writes made, nothing told as refused.
#[tokio::test]
async fn test_full_limit_never_refuses_an_applied_batch_sent_again() {
    for full in Full::ALL {
        for wait_ms in [0, KEPT_BATCH_ANSWER_MS - 1] {
            let s = Setup::new();
            let mut app = s.join("wallet").await;
            let first = full.takes(&s, &mut app, 1).await;
            let (batch, _) = with_note(&s, &app, first);
            let before = applied(&s);
            s.w.dispatch.fail_next(Fault::LoseAnswer {
                path: "/ops".into(),
            });
            let lost = app.submit_batch(batch).await.unwrap_err();
            let id = lost.kept_batch().unwrap();
            assert_eq!(applied(&s), before + 1, "{full:?}");
            full.close(&s);
            s.w.clock.advance_ms(wait_ms);
            let before = applied(&s);
            app.receive_known(None).await.unwrap();
            assert!(
                matches!(
                    app.kept_batch(id).await.unwrap(),
                    Some(KeptBatchStatus::Applied { .. })
                ),
                "{full:?} after {wait_ms} ms"
            );
            assert!(told_refused(&app.take_events()).is_empty(), "{full:?}");
            assert!(marked(&app).await, "{full:?}");
            let again = s.w.dispatch.applied()[before..]
                .iter()
                .filter(|op| op.body().batch.id == id)
                .count();
            assert_eq!(again, 0, "{full:?}: applied once");
            // The limit was full all the while: the next write that takes a place is refused.
            let second = full.takes(&s, &mut app, 2).await;
            let refused = app.submit_batch(second).await.unwrap_err();
            assert_eq!(full_limit(&refused).as_deref(), Some(full.name()));
        }
    }
}

/// A message whose reply grant finds the list full waits in the outbox by itself: other writes
/// and other messages go, and it goes once a place is free.
#[tokio::test]
async fn test_full_limit_on_reply_grants_holds_only_the_message_that_needs_one() {
    let full = Full::ReplyPeers;
    let s = Setup::new();
    let mut app = full.filled(&s).await;
    let bob = s.w.bob.public();
    let note = app.sign_message(s.note("waits for a place")).unwrap();
    app.queue_signed(note.clone()).await.unwrap();
    let _ = app.flush_outbox().await;
    assert_eq!(s.reply_grants(&bob), 0);
    assert!(s.peer.received().is_empty());
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert!(
        matches!(
            app.delivery(note.msg_id()).await.unwrap(),
            Some(Delivery::Queued { .. })
        ),
        "still to be delivered"
    );
    app.submit_batch(full.other(1)).await.unwrap();
    let mut asks = s.note("needs no grant");
    asks.kind = "sample.resend".into();
    let (first, delivery) = app.send(asks).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    let frees = full.frees(&s, &mut app).await.unwrap();
    app.submit_batch(frees).await.unwrap();
    s.w.clock.advance_ms(HOUR);
    app.flush_outbox().await.unwrap();
    assert_eq!(s.reply_grants(&bob), 1);
    assert_eq!(
        s.peer.received(),
        vec![first, note.msg_id().to_owned()],
        "sent once"
    );
}
