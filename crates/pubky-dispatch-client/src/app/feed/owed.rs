//! Retained protocol calls, deny-list gaps, and deny-op verification (Dispatch spec 8.3).

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::ops::{OpBody, OpKind, SignedOp};
use pubky_dispatch_core::records::{AppCert, IdentityDoc, Standing};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;

use super::super::FeedPosition;
use super::super::events::{AppEvent, KeptRefusal, RefusedCall};
use super::super::list_settlement::{ListKey, ListPlacement, apply_list_change};
use super::super::order::{FeedEpoch, FeedOrder, Kept, KeptAhead, OwedStep, ProtocolOrder};
use super::super::protocol::{
    DenyListChange, DenyListGap, LocalWrite, MissedEntries, Protocol, ResendNeeded, ResendReason,
    StoreFailure,
};
use super::super::protocols::ProtocolSet;
use super::super::state::{self, Cursor, Reader, Tx, key};
use super::custody::DutyTarget;
use super::state::{FeedRuntime, FeedState};
use super::{App, AppError, DENY_GAP, DenyCheck, OwedGap, Read, may_pass_unchanged};
use crate::error::ClientError;

/// `owed/<generation>/<seq>`: a protocol call about a feed item (`Protocol::resend_needed`,
/// `Protocol::missed`, `Protocol::deny_list_changed`), kept for the protocols that couldn't
/// answer it, or whose position was behind its item when it came, each until it answers.
/// Every writer names them; one that answers is taken out in the commit of its writes and
/// of its position, so no protocol is handed the call twice.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Owed {
    /// The protocols it is owed to, in registration order, each once.
    pub(crate) to: Vec<String>,
    /// The call.
    pub(crate) call: OwedCall,
}

impl Owed {
    /// Each remaining owner receives the observation kept with its installed state.
    pub(crate) fn missed_owners(reads: Vec<(String, MissedEntries)>) -> Option<Self> {
        let (_, first) = reads.first()?;
        let notice = first.clone();
        let mut to = Vec::with_capacity(reads.len());
        let mut other_reads = BTreeMap::new();
        for (name, read) in reads {
            if read != notice {
                other_reads.insert(name.clone(), read);
            }
            to.push(name);
        }
        Some(Self {
            to,
            call: OwedCall::Missed {
                notice,
                other_reads,
            },
        })
    }

    pub(crate) fn check_place(&self, rest: &str) -> Result<(u64, u64), AppError> {
        let (generation, seq) = owed_place(rest)?;
        if self.call.stored_at(generation, seq) != format!("{}{rest}", key::OWED_PREFIX) {
            return Err(super::super::corrupt());
        }
        if let OwedCall::Missed {
            notice,
            other_reads,
        } = &self.call
            && other_reads.iter().any(|(name, other)| {
                !self.to.contains(name)
                    || other.seq != notice.seq
                    || other.entries != notice.entries
            })
        {
            return Err(super::super::corrupt());
        }
        Ok((generation, seq))
    }

    /// A remaining-owner set is nonempty, unique and registered. Completed owners may
    /// be absent: their effects and removal committed together (Dispatch spec 8.3).
    pub(crate) fn check_owners(&self, protocols: &ProtocolSet) -> Result<(), AppError> {
        let mut names = BTreeSet::new();
        if self.to.is_empty()
            || self
                .to
                .iter()
                .any(|name| !protocols.contains(name) || !names.insert(name))
        {
            return Err(AppError::Store(crate::error::StoreError::Corrupt));
        }
        Ok(())
    }
}

/// A call about a feed item, as [`Owed`] keeps it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum OwedCall {
    Resend {
        #[serde(with = "pubky_dispatch_core::enc::serde_b64")]
        sender: [u8; 32],
        accepted_from_ms: u64,
        accepted_until_ms: u64,
        /// Whether the entry was one a departed own app left unread, rather than one
        /// wrapped to a key the app doesn't hold.
        unreadable: bool,
    },
    Missed {
        #[serde(flatten)]
        notice: MissedEntries,
        /// A restore can combine recipients whose calls came from different reads.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        other_reads: BTreeMap<String, MissedEntries>,
    },
    /// A deny list change, owed in feed order: the calls behind it wait for it.
    Deny {
        generation: u64,
        seq: u64,
        #[serde(with = "pubky_dispatch_core::enc::serde_b64")]
        pubky: [u8; 32],
        added: bool,
        at_ms: u64,
    },
    /// A deny list change whose writer's certificate couldn't be looked up yet, the
    /// directory read failing: verified again, and handed or refused, at a later read.
    DenyUnverified {
        generation: u64,
        seq: u64,
        #[serde(with = "pubky_dispatch_core::enc::serde_b64")]
        pubky: [u8; 32],
        added: bool,
        at_ms: u64,
        /// The operation, as the feed showed it.
        op: SignedDoc,
    },
}

impl From<MissedEntries> for OwedCall {
    fn from(notice: MissedEntries) -> Self {
        Self::Missed {
            notice,
            other_reads: BTreeMap::new(),
        }
    }
}

impl From<&ResendNeeded> for OwedCall {
    fn from(needed: &ResendNeeded) -> Self {
        Self::Resend {
            sender: needed.sender,
            accepted_from_ms: needed.accepted_from_ms,
            accepted_until_ms: needed.accepted_until_ms,
            unreadable: needed.reason == ResendReason::Unreadable,
        }
    }
}

impl From<&DenyListChange> for OwedCall {
    fn from(change: &DenyListChange) -> Self {
        Self::Deny {
            generation: change.generation,
            seq: change.seq,
            pubky: change.pubky,
            added: change.added,
            at_ms: change.at_ms,
        }
    }
}

/// The feed position an owed call's key names (`owed/<generation>/<seq>`, given without
/// its prefix). Every call is keyed so: a key that names none has no place in feed order,
/// and the store is corrupt.
pub(crate) fn owed_place(rest: &str) -> Result<(u64, u64), AppError> {
    let (generation, seq) = rest
        .split_once('/')
        .ok_or(AppError::Store(crate::error::StoreError::Corrupt))?;
    let (seq, gap) = seq
        .split_once('/')
        .map_or((seq, None), |(seq, gap)| (seq, Some(gap)));
    let seq = state::parse_num(seq)?;
    if gap
        .map(state::parse_num)
        .transpose()?
        .is_some_and(|held| held <= seq)
    {
        return Err(super::super::corrupt());
    }
    Ok((state::parse_num(generation)?, seq))
}

impl OwedCall {
    pub(crate) fn missed_for(&self, name: &str) -> Option<&MissedEntries> {
        match self {
            Self::Missed {
                notice,
                other_reads,
            } => Some(other_reads.get(name).unwrap_or(notice)),
            _ => None,
        }
    }

    fn for_owner(&self, name: &str) -> std::borrow::Cow<'_, Self> {
        if let Self::Missed {
            notice,
            other_reads,
        } = self
            && !other_reads.is_empty()
        {
            return std::borrow::Cow::Owned(Self::from(
                other_reads.get(name).unwrap_or(notice).clone(),
            ));
        }
        std::borrow::Cow::Borrowed(self)
    }

    pub(crate) fn retain_owners(&mut self, to: &[String]) {
        if let Self::Missed { other_reads, .. } = self {
            other_reads.retain(|name, _| to.contains(name));
        }
    }

    pub(crate) fn held_gap(&self, position: u64) -> Option<u64> {
        match self {
            Self::Missed { notice, .. } if notice.entries == 0 && notice.seq > position => {
                Some(notice.seq)
            }
            _ => None,
        }
    }

    pub(crate) fn stored_at(&self, generation: u64, position: u64) -> String {
        let at = key::owed(generation, position);
        match self.held_gap(position) {
            Some(held) => format!("{at}/{}", key::num(held)),
            None => at,
        }
    }

    /// The operation a deny list change not checked yet keeps, as the feed showed it, read
    /// for its check; `None` for any other call. The change kept beside it is read from that
    /// operation: one that doesn't parse, or isn't that change, is a corrupt store.
    pub(crate) fn kept_op_body(&self) -> Result<Option<OpBody>, AppError> {
        let Self::DenyUnverified {
            pubky, added, op, ..
        } = self
        else {
            return Ok(None);
        };
        let body = SignedOp::peek(op)
            .map_err(|_| AppError::Store(crate::error::StoreError::Corrupt))?
            .body()
            .clone();
        let kept = match body.kind {
            OpKind::DenyPut { pubky } => Some((pubky, true)),
            OpKind::DenyDelete { pubky } => Some((pubky, false)),
            _ => None,
        };
        if kept != Some((*pubky, *added)) {
            return Err(AppError::Store(crate::error::StoreError::Corrupt));
        }
        Ok(Some(body))
    }

    /// Whether it is a deny list change, which every protocol must take before anything
    /// later is handed to any (Dispatch spec 8.3).
    pub(crate) fn is_deny(&self) -> bool {
        matches!(self, Self::Deny { .. } | Self::DenyUnverified { .. })
    }

    /// The call, made.
    pub(super) fn make(&self, protocol: &dyn Protocol) -> Result<Vec<LocalWrite>, StoreFailure> {
        match self.refused(0) {
            RefusedCall::ResendNeeded { needed, .. } => protocol.resend_needed(&needed),
            RefusedCall::Missed(missed) => protocol.missed(&missed),
            RefusedCall::DenyListChanged(change) => protocol.deny_list_changed(&change),
            _ => Ok(Vec::new()),
        }
    }

    /// The call as the protocol is handed it, about the feed item at `seq`.
    pub(crate) fn refused(&self, seq: u64) -> RefusedCall {
        match *self {
            Self::Resend {
                sender,
                accepted_from_ms,
                accepted_until_ms,
                unreadable,
            } => RefusedCall::ResendNeeded {
                seq,
                needed: ResendNeeded {
                    sender,
                    accepted_from_ms,
                    accepted_until_ms,
                    reason: if unreadable {
                        ResendReason::Unreadable
                    } else {
                        ResendReason::Unopenable
                    },
                },
            },
            Self::Missed { ref notice, .. } => RefusedCall::Missed(notice.clone()),
            Self::Deny {
                generation,
                seq,
                pubky,
                added,
                at_ms,
            }
            | Self::DenyUnverified {
                generation,
                seq,
                pubky,
                added,
                at_ms,
                ..
            } => RefusedCall::DenyListChanged(DenyListChange {
                generation,
                seq,
                pubky,
                added,
                at_ms,
            }),
        }
    }
}

/// The next step for a retained deny list change (Dispatch spec 8.3).
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum DenyRetry {
    Wait,
    Refuse(&'static str),
    GapAtCursor,
    GapBeforeChange,
    CopyOnly,
    Deliver,
}

impl DenyCheck {
    /// A restore or provider loss can put a change behind the cursor. Replaying
    /// it there would overwrite a newer list. Check its writer before deciding
    /// on a gap, even when a renewal has removed the reader's permission.
    fn retry(self, behind: bool, lists_read: bool) -> DenyRetry {
        match self {
            Self::NotYet => DenyRetry::Wait,
            Self::NotGenuine(reason) => DenyRetry::Refuse(reason),
            Self::Genuine | Self::Unverifiable if behind => DenyRetry::GapAtCursor,
            Self::Unverifiable => DenyRetry::GapBeforeChange,
            Self::Genuine if !lists_read => DenyRetry::CopyOnly,
            Self::Genuine => DenyRetry::Deliver,
        }
    }
}

/// Classification of an error returned by `GET /allow` while telling an owed deny-list gap.
pub(super) enum DenyGapFetchError {
    /// Verified unreadable answer or unknown refusal code: tell the gap with `list_read = false`.
    WithoutList,
    /// Transient failure that may pass later unchanged: mark read short and leave gap owed.
    RetryLater,
    /// Error that must propagate out of the read (revocation, move, erasure, alarm, store).
    Propagate(AppError),
}

/// Classify an error from `GET /allow` while telling an owed deny-list gap (Dispatch spec
/// 8.3, Dispatch wire 7.6).
pub(super) fn classify_deny_gap_fetch_error(error: AppError) -> DenyGapFetchError {
    match error {
        AppError::Dispatch(ClientError::InvalidResponse(_)) | AppError::InvalidData(_) => {
            DenyGapFetchError::WithoutList
        }
        AppError::Dispatch(ref answer) if answer.unknown_refusal().is_some() => {
            DenyGapFetchError::WithoutList
        }
        error if may_pass_unchanged(&error) => DenyGapFetchError::RetryLater,
        error => DenyGapFetchError::Propagate(error),
    }
}

/// Stage a deny-list history gap into `tx` if the app holds `lists.read`, preserving the
/// earliest owed gap position and clearing `lc/lists_at` (Dispatch spec 8.3).
pub(crate) async fn stage_deny_gap(
    reader: &Reader,
    protocols: &ProtocolSet,
    lists_read: bool,
    generation: u64,
    seq: u64,
    tx: &mut Tx,
) -> Result<bool, AppError> {
    if !lists_read {
        return Ok(false);
    }
    let at = match reader.get::<OwedGap>(DENY_GAP).await? {
        Some(owed) => (owed.generation, owed.seq).min((generation, seq)),
        None => (generation, seq),
    };
    let owed = OwedGap {
        generation: at.0,
        seq: at.1,
        to: protocols.names(),
    };
    tx.put(DENY_GAP, &owed)?;
    tx.delete(super::super::admission::LISTS_AT)?;
    Ok(true)
}

/// Verify that `owed.to` contains every registered protocol once (fail closed on corruption).
pub(super) fn validate_deny_gap_owners(
    owed: &OwedGap,
    protocols: &ProtocolSet,
) -> Result<(), AppError> {
    let owners = protocols.names();
    if owed.to.len() != owners.len() || owners.iter().any(|name| !owed.to.contains(name)) {
        return Err(AppError::Store(crate::error::StoreError::Corrupt));
    }
    Ok(())
}

/// Assemble the [`DenyListGap`] payload delivered to every protocol, folding in any own
/// contributed denies while a provider-loss list upload is still owed (Dispatch spec 8.3,
/// 12.6 step 2).
pub(super) fn build_deny_list_gap(
    generation: u64,
    seq: u64,
    own: Option<Vec<[u8; 32]>>,
    fetched_deny: Option<&[[u8; 32]]>,
    extra_contributed: Option<BTreeSet<[u8; 32]>>,
) -> DenyListGap {
    let list_read = own.is_some() || fetched_deny.is_some();
    let mut denied = own
        .or_else(|| fetched_deny.map(<[[u8; 32]]>::to_vec))
        .unwrap_or_default();
    if let Some(extra) = extra_contributed {
        denied.extend(extra);
        denied.sort_unstable();
        denied.dedup();
    }
    DenyListGap {
        generation,
        seq,
        denied,
        list_read,
    }
}

/// Stage the final transaction writes of a deny-list gap delivery pass and return whether
/// the gap remains owed (Dispatch spec 8.3).
pub(super) fn stage_deny_gap_outcome(
    generation: u64,
    seq: u64,
    original_to: Vec<String>,
    failed_any: bool,
    from_own: bool,
    has_list: bool,
    tx: &mut Tx,
) -> Result<bool, AppError> {
    if failed_any {
        tx.put(
            DENY_GAP,
            &OwedGap {
                generation,
                seq,
                to: original_to,
            },
        )?;
        return Ok(true);
    }
    tx.delete(DENY_GAP)?;
    if !from_own {
        tx.delete(super::super::admission::LISTS_AT)?;
        if !has_list {
            tx.delete(super::super::admission::LISTS_TOO_LARGE)?;
        }
    }
    Ok(false)
}

/// Check the own-identity and app-signer header fields of a deny-list operation before
/// looking up writer certificates (Dispatch wire 6.2).
pub(super) fn check_deny_op_header(
    body: &OpBody,
    own_identity: [u8; 32],
) -> Result<[u8; 16], &'static str> {
    if body.identity != own_identity {
        return Err("Dispatch wire 6.2: another identity's");
    }
    body.app_id.ok_or("Dispatch wire 6.2: no app signed it")
}

/// Verify a deny-list operation against candidate writer certificates and `own_doc` standing
/// (Dispatch wire 6.2, Dispatch spec 12.2).
pub(super) fn verify_deny_op_certs(
    doc: &SignedDoc,
    writer: [u8; 16],
    own_identity: [u8; 32],
    at_ms: u64,
    certs: &[AppCert],
    own_doc: &IdentityDoc,
) -> DenyCheck {
    let verifies = |cert: &&AppCert| {
        cert.app_id() == writer
            && SignedOp::verify(doc, &cert.signing_key(), &own_identity, Some(&writer)).is_ok()
    };
    let Some(signer) = certs
        .iter()
        .filter(verifies)
        .find(|cert| cert.has_permission(Permission::ListsManage))
    else {
        if certs.iter().any(|cert| verifies(&cert)) {
            return DenyCheck::Unverifiable;
        }
        return DenyCheck::NotGenuine("Dispatch wire 6.2: not signed by an app of the identity");
    };
    if let Standing::Removed { distrust_from, .. } = own_doc.standing(&writer, &signer.hash())
        && at_ms > distrust_from
    {
        return DenyCheck::NotGenuine(
            "Dispatch spec 12.2: a removed app's change after distrust_from",
        );
    }
    DenyCheck::Genuine
}

/// One protocol can fail a call without stopping delivery to the others.
pub(super) struct RetryStatus {
    pub(super) failed_any: bool,
    pub(super) blocks_feed: bool,
    /// Calls and listings kept past the cursor in its sequence, which a move or
    /// key change in place continues under the next generation (Dispatch spec 8.3).
    pub(super) ahead: BTreeMap<u64, KeptAhead>,
}

/// One retained protocol call ordered for retry by feed order and held-gap tie-breaker.
pub(super) struct QueuedOwed {
    pub(super) order: FeedOrder,
    pub(super) generation: u64,
    pub(super) seq: u64,
    pub(super) rest: String,
    pub(super) owed: Owed,
}

/// Order validated retained calls alongside outstanding listings and deletion holds
/// without [`App`] (Dispatch spec 8.3).
pub(super) fn build_owed_queue(
    epoch: FeedEpoch,
    owed: Vec<(String, Owed)>,
    due: &super::super::records::ListDue,
    holds: &super::super::records::DeletionHolds,
) -> Result<(Vec<QueuedOwed>, Vec<Kept>), AppError> {
    let mut queue = owed
        .into_iter()
        .map(|(rest, owed)| {
            let (generation, seq) = owed_place(&rest)?;
            let order = epoch.order(generation, seq);
            Ok(QueuedOwed {
                order,
                generation,
                seq,
                rest,
                owed,
            })
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    queue.sort_by_key(|item| (item.order, item.owed.call.held_gap(item.seq)));
    let mut kept = due.kept();
    kept.extend(super::super::deletion::deletion_positions(holds));
    kept.extend(queue.iter().map(|item| Kept {
        generation: item.generation,
        seq: item.seq,
        names: item.owed.to.clone(),
        call: true,
        held_gap: item.owed.call.held_gap(item.seq),
        deny: item.owed.call.is_deny(),
    }));
    kept.sort_by_key(|item| epoch.order(item.generation, item.seq));
    Ok((queue, kept))
}

/// Stage an owed protocol call for `to` into `read.tx`, updating `feed` owed-hold tracking,
/// `order` pending calls, `read.left`, and `read.held_after` without `&App` (Dispatch spec 8.3).
pub(super) fn stage_owe(
    feed: &mut FeedRuntime,
    order: &mut ProtocolOrder,
    generation: u64,
    seq: u64,
    to: Vec<String>,
    call: OwedCall,
    read: &mut Read,
) -> Result<(), AppError> {
    feed.note_call_owed();
    read.left.extend(to.iter().cloned());
    order.note_pending_call(Kept {
        generation,
        seq,
        names: to.clone(),
        call: true,
        held_gap: call.held_gap(seq),
        deny: call.is_deny(),
    });
    if call.is_deny() {
        read.held_after = true;
    }
    read.tx
        .put(&call.stored_at(generation, seq), &Owed { to, call })
}

/// Immutable store/feed position for one retained call (`owed/<generation>/<seq>`), shared
/// across retry resolution and both owner-delivery staging sites.
#[derive(Clone, Copy)]
pub(super) struct OwedPosition<'a> {
    pub(super) reader: &'a Reader,
    pub(super) epoch: FeedEpoch,
    pub(super) cursor: Cursor,
    pub(super) at: &'a str,
    pub(super) position: (u64, u64),
}

/// Immutable context for staging one owed-call delivery to a single protocol owner.
#[derive(Clone, Copy)]
pub(super) struct OwedDelivery<'a> {
    pub(super) place: OwedPosition<'a>,
    pub(super) duty: DutyTarget<'a>,
    pub(super) lists_manage: bool,
    pub(super) call: &'a OwedCall,
}

/// Deliver one owed call to `owner`, staging its local writes (or oversize refusal), updating
/// remaining owners or retiring the call (and applying a `Deny` list change on the final
/// owner), and staging updated protocol progress into `tx`.
///
/// Returns `Ok(false)` without mutating `left`, `order`, `retry`, or `tx` if the protocol
/// returns [`StoreFailure`].
pub(super) async fn stage_owed_owner(
    delivery: OwedDelivery<'_>,
    owner: (&str, &dyn Protocol),
    left: &mut Vec<String>,
    order: &mut ProtocolOrder,
    update_told: bool,
    retry: Option<(&mut FeedState, &mut Vec<Kept>, bool)>,
    tx: &mut Tx,
) -> Result<bool, AppError> {
    let (owner_name, protocol) = owner;
    let (generation, seq) = delivery.place.position;
    let original = delivery.call.for_owner(owner_name);
    let Ok(writes) = original.make(protocol) else {
        return Ok(false);
    };
    delivery.duty.stage_protocol_writes_or_refuse(
        owner_name.to_owned(),
        writes,
        || KeptRefusal::Owed {
            seq,
            call: original.into_owned(),
        },
        tx,
    )?;
    left.retain(|name| name != owner_name);
    if left.is_empty() {
        if let OwedCall::Deny { pubky, added, .. } = delivery.call {
            apply_list_change(
                delivery.place.reader,
                delivery.place.epoch,
                delivery.lists_manage,
                ListKey::Deny(pubky),
                *added,
                ListPlacement::At(FeedPosition { generation, seq }),
                tx,
            )
            .await?;
        }
        if let Some((feed, kept, ahead)) = retry {
            feed.stage_kept_gone(
                delivery.place.at,
                (generation, seq),
                ahead,
                matches!(delivery.call, OwedCall::Missed { .. }),
                kept,
                tx,
            )?;
        } else {
            tx.delete(delivery.place.at)?;
        }
    } else {
        let kept = match retry {
            Some((_, kept, _)) => kept.as_mut_slice(),
            None => &mut [],
        };
        stage_owed_remaining(
            delivery.place.at,
            (generation, seq),
            delivery.call,
            left,
            kept,
            tx,
        )?;
    }
    if update_told {
        order.told_through(
            delivery.place.epoch,
            delivery.place.cursor,
            owner_name,
            generation,
            seq,
        );
    }
    order.stage(tx)?;
    Ok(true)
}

/// Update `kept` and stage the updated [`Owed`] row when some protocols still owe `call`.
pub(super) fn stage_owed_remaining(
    at: &str,
    (generation, seq): (u64, u64),
    call: &OwedCall,
    left: &[String],
    kept: &mut [Kept],
    tx: &mut Tx,
) -> Result<(), AppError> {
    let held_gap = call.held_gap(seq);
    for item in kept {
        if item.call && (item.generation, item.seq, item.held_gap) == (generation, seq, held_gap) {
            item.names.clear();
            item.names.extend(left.iter().cloned());
        }
    }
    let mut remaining = call.clone();
    remaining.retain_owners(left);
    tx.put(
        at,
        &Owed {
            to: left.to_vec(),
            call: remaining,
        },
    )
}

/// Collect all calls and listings kept ahead of `cursor` in `cursor.generation`'s sequence
/// into a `seq -> KeptAhead` map without `&App` (Dispatch spec 8.3).
pub(super) fn collect_kept_ahead(
    kept: &[Kept],
    epoch: FeedEpoch,
    cursor: Cursor,
) -> BTreeMap<u64, KeptAhead> {
    let cursor_at = epoch.order(cursor.generation, cursor.seq);
    let mut kept_ahead = BTreeMap::<u64, KeptAhead>::new();
    for thing in kept {
        if epoch.order(thing.generation, thing.seq) > cursor_at
            && epoch.same_sequence(thing.generation, cursor.generation)
        {
            let ahead = kept_ahead.entry(thing.seq).or_default();
            for name in &thing.names {
                if !ahead.names.contains(name) {
                    ahead.names.push(name.clone());
                }
            }
            ahead.call |= thing.call;
            ahead.deny |= thing.deny;
        }
    }
    kept_ahead
}

/// Read and validate the complete retained-call set (`owed/`) before it supplies ordering,
/// readiness, or callbacks. Valid remaining owners need not include completed ones.
pub(crate) async fn owed_calls_in(
    reader: &Reader,
    protocols: &ProtocolSet,
) -> Result<Vec<(String, Owed)>, AppError> {
    let owed = reader.scan::<Owed>(key::OWED_PREFIX).await?;
    for (rest, call) in &owed {
        call.check_place(rest)?;
        call.check_owners(protocols)?;
        call.call.kept_op_body()?;
    }
    Ok(owed)
}

/// Whether the owed call stored under `stored` (`owed/<generation>/<seq>`) is at a position past
/// `cursor` in feed order; a key of no other form isn't.
pub(crate) fn owed_after(
    known: u64,
    recovery_from: Option<u64>,
    stored: &str,
    cursor: Cursor,
) -> bool {
    stored
        .strip_prefix(key::OWED_PREFIX)
        .and_then(|rest| owed_place(rest).ok())
        .is_some_and(|(generation, seq)| {
            FeedOrder::new(known, recovery_from, generation, seq)
                > FeedOrder::new(known, recovery_from, cursor.generation, cursor.seq)
        })
}

/// Outcome of resolving one retained deny-list change before owner delivery.
enum DenyResolution {
    /// Directory verification is pending transiently; hold the feed and retry later.
    Wait,
    /// Retired (refused, turned into a deny gap, or applied copy-only) and committed.
    Retired,
    /// Ready to deliver to the remaining protocol owners.
    Deliver(OwedCall),
}

/// Outcome of delivering one retained call to its ready protocol owners.
struct OwedDeliverOutcome {
    failed_any: bool,
    held: bool,
}

impl App {
    /// Verify and resolve a retained deny-list call before owner delivery, re-reading
    /// `lists.read` and `lists.manage` from `self.state.cert` after `check_deny_op` (which
    /// can adopt a renewed certificate mid-retry; Dispatch spec 8.3).
    async fn retry_deny_call(
        &mut self,
        place: OwedPosition<'_>,
        (behind, ahead): (bool, bool),
        call: OwedCall,
        kept_body: Option<OpBody>,
        kept: &mut Vec<Kept>,
        directory_answer: &mut Option<bool>,
    ) -> Result<DenyResolution, AppError> {
        let (OwedCall::Deny {
            generation: source,
            seq: item,
            pubky,
            added,
            at_ms,
        }
        | OwedCall::DenyUnverified {
            generation: source,
            seq: item,
            pubky,
            added,
            at_ms,
            ..
        }) = call
        else {
            return Ok(DenyResolution::Deliver(call));
        };
        let mut tx = self.tx()?;
        let (check, change_at) = if let OwedCall::DenyUnverified { op, .. } = &call {
            let Some(body) = kept_body else {
                return Err(AppError::Store(crate::error::StoreError::Corrupt));
            };
            let check = self
                .check_deny_op(op, &body, at_ms, &tx, directory_answer)
                .await?;
            (check, (source, item))
        } else {
            (DenyCheck::Genuine, place.position)
        };
        // Re-read after `check_deny_op`, which can adopt a renewed certificate via
        // `refresh_own_apps` -> `take_own_copy` mid-retry (Dispatch spec 8.3).
        let lists_read = self.state.cert.has_permission(Permission::ListsRead);
        let retired_at = match check.retry(behind, lists_read) {
            DenyRetry::Wait => {
                self.feed.note_read_short();
                return Ok(DenyResolution::Wait);
            }
            DenyRetry::Refuse(reason) => {
                self.events.push(AppEvent::DenyListChangeRefused {
                    generation: source,
                    seq: item,
                    reason: reason.into(),
                });
                change_at
            }
            DenyRetry::GapAtCursor => {
                self.note_deny_gap(place.cursor.generation, place.cursor.seq, &mut tx)
                    .await?;
                place.position
            }
            DenyRetry::GapBeforeChange => {
                self.note_deny_gap(source, item.saturating_sub(1), &mut tx)
                    .await?;
                change_at
            }
            DenyRetry::CopyOnly => {
                let lists_manage = self.state.cert.has_permission(Permission::ListsManage);
                apply_list_change(
                    place.reader,
                    place.epoch,
                    lists_manage,
                    ListKey::Deny(&pubky),
                    added,
                    ListPlacement::At(FeedPosition {
                        generation: change_at.0,
                        seq: change_at.1,
                    }),
                    &mut tx,
                )
                .await?;
                change_at
            }
            DenyRetry::Deliver => {
                return Ok(DenyResolution::Deliver(OwedCall::Deny {
                    generation: source,
                    seq: item,
                    pubky,
                    added,
                    at_ms,
                }));
            }
        };
        self.state
            .feed
            .stage_kept_gone(place.at, retired_at, ahead, false, kept, &mut tx)?;
        self.commit(tx).await?;
        Ok(DenyResolution::Retired)
    }

    /// Deliver one retained call to each ready owner in `to`, committing each owner's
    /// local writes, remaining owners, and protocol progress atomically (Dispatch spec 8.3).
    async fn deliver_owed_owners(
        &mut self,
        place: OwedPosition<'_>,
        ahead: bool,
        to: Vec<String>,
        ready: &[String],
        call: &OwedCall,
        kept: &mut Vec<Kept>,
    ) -> Result<OwedDeliverOutcome, AppError> {
        let mut left = to.clone();
        let mut failed_any = false;
        for name in to {
            if !ready.contains(&name) {
                continue;
            }
            let lists_manage = self.state.cert.has_permission(Permission::ListsManage);
            let mut tx = self.tx()?;
            let Some(protocol) = self.protocols.get(&name) else {
                return Err(AppError::Store(crate::error::StoreError::Corrupt));
            };
            let duty = self.state.commit.duty_target(&self.protocols);
            let staged = stage_owed_owner(
                OwedDelivery {
                    place,
                    duty,
                    lists_manage,
                    call,
                },
                (&name, protocol.as_ref()),
                &mut left,
                &mut self.order,
                true,
                Some((&mut self.state.feed, kept, ahead)),
                &mut tx,
            )
            .await?;
            if !staged {
                failed_any = true;
                continue;
            }
            self.commit(tx).await?;
        }
        Ok(OwedDeliverOutcome {
            failed_any,
            held: call.is_deny() && !left.is_empty(),
        })
    }

    /// The calls kept for protocols, made again in feed order ([`App::feed_order`]), each
    /// for the protocols it names whose position has reached it: those told through
    /// everything before its item, and owed no listing at or before it. Each goes in one
    /// commit with their writes, their names taken out and their positions, so none is
    /// handed a call twice. A protocol that fails one stays right before it, and is handed
    /// nothing later; a deny list change a protocol fails, or can't take yet behind an
    /// earlier call, holds every later call of every protocol, and the read hands nothing
    /// after it (Dispatch spec 8.3). A deny list change kept for its check is checked again
    /// first: handed, refused with an event, kept still, or noted as a gap. A deny list
    /// change behind the cursor is noted as a gap at the cursor instead.
    ///
    /// A call past the cursor, as a restore in place carries one, waits until the read
    /// reaches its item: the protocols it names are told the items before it first, and
    /// are told it at the start of the read after, whether or not the cursor got there.
    pub(super) async fn retry_owed(
        &mut self,
        directory_answer: &mut Option<bool>,
    ) -> Result<RetryStatus, AppError> {
        let reader = self.reader();
        let owed = owed_calls_in(&reader, &self.protocols).await?;
        let due: super::super::records::ListDue = reader
            .get(super::super::records::LIST_DUE)
            .await?
            .unwrap_or_default();
        let epoch = self.state.feed_epoch();
        let cursor = self.state.cursor;
        let (queue, mut kept) = build_owed_queue(epoch, owed, &due, &self.state.holds)?;
        let mut held = false;
        let mut failed_any = false;
        for QueuedOwed {
            generation,
            seq,
            rest,
            owed: Owed { to, call },
            ..
        } in queue
        {
            let (ready, behind, ahead) = match self.order.plan_owed_call(
                epoch,
                cursor,
                &self.state.holds,
                &self.protocols,
                &kept,
                (generation, seq),
                call.is_deny(),
                call.held_gap(seq),
                &to,
            ) {
                OwedStep::HoldFeed => {
                    held = true;
                    break;
                }
                OwedStep::Skip => continue,
                OwedStep::Run {
                    ready,
                    behind,
                    ahead,
                } => (ready, behind, ahead),
            };
            let at = format!("{}{rest}", key::OWED_PREFIX);
            let place = OwedPosition {
                reader: &reader,
                epoch,
                cursor,
                at: &at,
                position: (generation, seq),
            };
            let kept_body = call.kept_op_body()?;
            let call = match self
                .retry_deny_call(
                    place,
                    (behind, ahead),
                    call,
                    kept_body,
                    &mut kept,
                    directory_answer,
                )
                .await?
            {
                DenyResolution::Wait => {
                    held = true;
                    break;
                }
                DenyResolution::Retired => continue,
                DenyResolution::Deliver(call) => call,
            };
            let outcome = self
                .deliver_owed_owners(place, ahead, to, &ready, &call, &mut kept)
                .await?;
            failed_any |= outcome.failed_any;
            if outcome.held {
                held = true;
                break;
            }
        }
        let every_stuck = self
            .order
            .every_protocol_stuck(epoch, cursor, &self.protocols, &kept);
        Ok(RetryStatus {
            failed_any,
            blocks_feed: held || every_stuck,
            ahead: collect_kept_ahead(&kept, epoch, cursor),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
    use pubky_dispatch_core::ops::BatchRef;
    use pubky_dispatch_core::records::{
        AppCertBody, IdentityBody, IdentityPolicy, Inbox, RemovedApp,
    };

    use super::*;
    use crate::error::{StoreError, TransportError};
    use crate::store::{MemoryStore, StateStore, StoreHandle};
    use crate::testing::{ProtocolSpec, TestProtocol};

    const NS: &str = "client/detached-owed";

    fn protocols() -> ProtocolSet {
        let tasks = Arc::new(TestProtocol::new(ProtocolSpec {
            name: "tasks".into(),
            ..ProtocolSpec::default()
        }));
        let chat = Arc::new(TestProtocol::new(ProtocolSpec {
            name: "chat".into(),
            ..ProtocolSpec::default()
        }));
        ProtocolSet::new(vec![tasks as Arc<dyn Protocol>, chat]).unwrap()
    }

    #[test]
    fn test_deny_retry_checks_the_writer_before_replacing_an_old_change_with_a_gap() {
        for lists_read in [false, true] {
            for behind in [false, true] {
                assert_eq!(DenyCheck::NotYet.retry(behind, lists_read), DenyRetry::Wait);
                assert_eq!(
                    DenyCheck::NotGenuine("wrong writer").retry(behind, lists_read),
                    DenyRetry::Refuse("wrong writer")
                );
            }
            for check in [DenyCheck::Genuine, DenyCheck::Unverifiable] {
                assert_eq!(check.retry(true, lists_read), DenyRetry::GapAtCursor);
            }
            assert_eq!(
                DenyCheck::Unverifiable.retry(false, lists_read),
                DenyRetry::GapBeforeChange
            );
        }
        assert_eq!(DenyCheck::Genuine.retry(false, false), DenyRetry::CopyOnly);
        assert_eq!(DenyCheck::Genuine.retry(false, true), DenyRetry::Deliver);
    }

    #[test]
    fn test_classify_deny_gap_fetch_error() {
        assert!(matches!(
            classify_deny_gap_fetch_error(AppError::Dispatch(ClientError::InvalidResponse(
                "malformed".into()
            ))),
            DenyGapFetchError::WithoutList
        ));
        assert!(matches!(
            classify_deny_gap_fetch_error(AppError::Dispatch(ClientError::UnknownCode {
                status: 422,
                code: "future_code".into(),
                retry_after: None,
            })),
            DenyGapFetchError::WithoutList
        ));
        assert!(matches!(
            classify_deny_gap_fetch_error(AppError::Transport(TransportError::Timeout)),
            DenyGapFetchError::RetryLater
        ));
        assert!(matches!(
            classify_deny_gap_fetch_error(AppError::Transport(TransportError::GaveWay)),
            DenyGapFetchError::Propagate(AppError::Transport(TransportError::GaveWay))
        ));
    }

    #[tokio::test]
    async fn test_stage_deny_gap_verify_deny_op_and_outcome_without_app() {
        let memory = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&memory) as Arc<dyn StateStore>);
        let reader = Reader::new(NS, handle.clone());
        let protocols = protocols();

        // Without lists.read permission, stage_deny_gap is a no-op.
        let mut tx = Tx::new(NS);
        assert!(
            !stage_deny_gap(&reader, &protocols, false, 2, 12, &mut tx)
                .await
                .unwrap()
        );
        assert!(tx.is_empty());

        // With lists.read, records earliest gap and clears LISTS_AT.
        {
            let mut seed = Tx::new(NS);
            seed.put(crate::app::admission::LISTS_AT, &100_u64).unwrap();
            seed.commit(&handle).await.unwrap();
        }
        assert!(
            stage_deny_gap(&reader, &protocols, true, 2, 12, &mut tx)
                .await
                .unwrap()
        );
        tx.commit(&handle).await.unwrap();
        assert!(
            !reader
                .exists(crate::app::admission::LISTS_AT)
                .await
                .unwrap()
        );
        assert_eq!(
            reader.get::<OwedGap>(DENY_GAP).await.unwrap(),
            Some(OwedGap {
                generation: 2,
                seq: 12,
                to: vec!["tasks".into(), "chat".into()],
            })
        );
        // Later gap preserves earlier position; earlier gap lowers it.
        let mut tx2 = Tx::new(NS);
        stage_deny_gap(&reader, &protocols, true, 2, 20, &mut tx2)
            .await
            .unwrap();
        tx2.commit(&handle).await.unwrap();
        assert_eq!(
            reader
                .get::<OwedGap>(DENY_GAP)
                .await
                .unwrap()
                .map(|g| g.seq),
            Some(12)
        );
        let mut tx3 = Tx::new(NS);
        stage_deny_gap(&reader, &protocols, true, 2, 9, &mut tx3)
            .await
            .unwrap();
        tx3.commit(&handle).await.unwrap();
        assert_eq!(
            reader
                .get::<OwedGap>(DENY_GAP)
                .await
                .unwrap()
                .map(|g| g.seq),
            Some(9)
        );

        // Deny-op header, signature, ListsManage permission, and distrust_from checks.
        let id = IdentityKey::from_secret([21; 32]);
        let own = id.public();
        let writer_keys = AppKeys::from_secrets([22; 32], [23; 32]);
        let writer = writer_keys.app_id_bytes();
        let cert_manage = AppCert::issue(
            &id,
            AppCertBody::new(
                own,
                writer_keys.signing_public(),
                writer_keys.bundle_public(),
                vec!["tasks".into()],
                &[Permission::ListsManage],
                100,
                10_000,
            ),
        )
        .unwrap();
        let cert_no_manage = AppCert::issue(
            &id,
            AppCertBody::new(
                own,
                writer_keys.signing_public(),
                writer_keys.bundle_public(),
                vec!["tasks".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let mut id_body = IdentityBody::first(
            own,
            [1; 16],
            Inbox::new("https://dispatch.example", [2; 32]),
            IdentityPolicy::default(),
        );
        id_body.removed.push(RemovedApp {
            app_id: writer,
            distrust_from: 5_000,
        });
        let doc_with_removed = IdentityDoc::sign(&id, id_body).unwrap();
        let op_body = OpBody {
            identity: own,
            app_id: Some(writer),
            generation: 1,
            batch: BatchRef {
                id: [4; 16],
                count: 1,
            },
            conditions: Vec::new(),
            kind: OpKind::DenyPut { pubky: [9; 32] },
        };
        assert_eq!(check_deny_op_header(&op_body, own), Ok(writer));
        assert!(check_deny_op_header(&op_body, [77; 32]).is_err());

        let signed = SignedOp::sign(&writer_keys, op_body).unwrap();
        assert_eq!(
            verify_deny_op_certs(
                signed.signed(),
                writer,
                own,
                5_000,
                std::slice::from_ref(&cert_manage),
                &doc_with_removed,
            ),
            DenyCheck::Genuine
        );
        assert!(matches!(
            verify_deny_op_certs(
                signed.signed(),
                writer,
                own,
                5_001,
                &[cert_manage],
                &doc_with_removed,
            ),
            DenyCheck::NotGenuine(_)
        ));
        assert_eq!(
            verify_deny_op_certs(
                signed.signed(),
                writer,
                own,
                4_000,
                &[cert_no_manage],
                &doc_with_removed,
            ),
            DenyCheck::Unverifiable
        );

        // validate_deny_gap_owners rejects incomplete owner sets.
        assert!(
            validate_deny_gap_owners(
                &OwedGap {
                    generation: 2,
                    seq: 5,
                    to: vec!["tasks".into(), "chat".into()],
                },
                &protocols,
            )
            .is_ok()
        );
        assert_eq!(
            validate_deny_gap_owners(
                &OwedGap {
                    generation: 2,
                    seq: 5,
                    to: vec!["tasks".into()],
                },
                &protocols,
            ),
            Err(AppError::Store(StoreError::Corrupt))
        );

        // build_deny_list_gap merges & dedups contributed denies.
        let gap = build_deny_list_gap(
            2,
            5,
            None,
            Some(&[[3; 32], [1; 32]]),
            Some(BTreeSet::from([[2; 32], [1; 32]])),
        );
        assert!(gap.list_read);
        assert_eq!(gap.denied, vec![[1; 32], [2; 32], [3; 32]]);

        // stage_deny_gap_outcome: failed pass rewrites DENY_GAP; succeeded non-own pass without
        // readable list deletes DENY_GAP, LISTS_AT, and LISTS_TOO_LARGE.
        {
            let mut seed = Tx::new(NS);
            seed.put(crate::app::admission::LISTS_AT, &1_u64).unwrap();
            seed.put(crate::app::admission::LISTS_TOO_LARGE, &2_u64)
                .unwrap();
            seed.commit(&handle).await.unwrap();
        }
        let mut fail_tx = Tx::new(NS);
        assert!(
            stage_deny_gap_outcome(
                2,
                5,
                vec!["tasks".into(), "chat".into()],
                true,
                false,
                false,
                &mut fail_tx,
            )
            .unwrap()
        );
        fail_tx.commit(&handle).await.unwrap();
        assert!(reader.exists(DENY_GAP).await.unwrap());
        assert!(
            reader
                .exists(crate::app::admission::LISTS_AT)
                .await
                .unwrap()
        );

        let mut ok_tx = Tx::new(NS);
        assert!(
            !stage_deny_gap_outcome(
                2,
                5,
                vec!["tasks".into(), "chat".into()],
                false,
                false,
                false,
                &mut ok_tx,
            )
            .unwrap()
        );
        ok_tx.commit(&handle).await.unwrap();
        assert!(!reader.exists(DENY_GAP).await.unwrap());
        assert!(
            !reader
                .exists(crate::app::admission::LISTS_AT)
                .await
                .unwrap()
        );
        assert!(
            !reader
                .exists(crate::app::admission::LISTS_TOO_LARGE)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_stage_owed_remaining_and_collect_kept_ahead_without_app() {
        let memory = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&memory) as Arc<dyn StateStore>);
        let reader = Reader::new(NS, handle.clone());

        let notice = MissedEntries {
            read_at_ms: 1_000,
            seq: 12,
            entries: 2,
            accepted_from_ms: 500,
            accepted_until_ms: 900,
        };
        let alt = MissedEntries {
            read_at_ms: 1_200,
            ..notice.clone()
        };
        let call = OwedCall::Missed {
            notice,
            other_reads: BTreeMap::from([("chat".into(), alt)]),
        };
        let at = call.stored_at(3, 12);
        let mut kept = vec![
            Kept {
                generation: 3,
                seq: 12,
                names: vec!["tasks".into(), "chat".into()],
                call: true,
                held_gap: None,
                deny: false,
            },
            Kept {
                generation: 3,
                seq: 12,
                names: vec!["chat".into()],
                call: false,
                held_gap: None,
                deny: true,
            },
            Kept {
                generation: 1,
                seq: 99,
                names: vec!["tasks".into()],
                call: true,
                held_gap: None,
                deny: false,
            },
        ];

        // Completing `chat` narrows both `kept` and persisted `Owed` (pruning `other_reads`).
        let mut tx = Tx::new(NS);
        let remaining_owners = vec!["tasks".to_owned()];
        stage_owed_remaining(&at, (3, 12), &call, &remaining_owners, &mut kept, &mut tx).unwrap();
        tx.commit(&handle).await.unwrap();
        assert_eq!(kept[0].names, vec!["tasks".to_owned()]);
        let saved: Owed = reader.get(&at).await.unwrap().unwrap();
        assert_eq!(saved.to, vec!["tasks".to_owned()]);
        assert!(matches!(
            saved.call,
            OwedCall::Missed { ref other_reads, .. } if other_reads.is_empty()
        ));

        // collect_kept_ahead merges names & flags at seq 12 in the current sequence and ignores
        // generation 1 (separated by recovery_from = 2).
        let id = IdentityKey::from_secret([55; 32]);
        let mut body = IdentityBody::first(
            id.public(),
            [1; 16],
            Inbox::new("https://dispatch.example", [2; 32]),
            IdentityPolicy::default(),
        );
        body.generation = 4;
        body.recovery_from = Some(2);
        let own_doc = IdentityDoc::sign(&id, body).unwrap();
        let ahead = collect_kept_ahead(
            &kept,
            FeedEpoch::from_doc(&own_doc),
            Cursor {
                generation: 3,
                seq: 10,
                at_service: 10,
                deferred_since_ms: None,
                time_ms: 0,
                sent: 10,
            },
        );
        assert_eq!(ahead.len(), 1);
        let entry = ahead.get(&12).unwrap();
        assert_eq!(entry.names, vec!["tasks".to_owned(), "chat".to_owned()]);
        assert!(entry.call);
        assert!(entry.deny);
    }

    #[tokio::test]
    async fn test_stage_owed_owner_deny_last_owner_store_failure_and_update_told_without_app() {
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

        use crate::app::events::EPOCH_LEN;
        use crate::app::state::DutyEpoch;

        struct DenyProto {
            name: &'static str,
            fail: bool,
            key: &'static [u8],
        }

        impl Protocol for DenyProto {
            fn name(&self) -> String {
                self.name.into()
            }
            fn has_keys(&self, _: &str) -> bool {
                false
            }
            fn sent_between_own_apps(&self, _: &str) -> bool {
                false
            }
            fn check_scopes(
                &self,
                _: &pubky_dispatch_core::message::Message,
                _: &AppCert,
                _: &AppCert,
            ) -> Result<(), String> {
                Ok(())
            }
            fn accepts(&self, _: &AppCert) -> Vec<String> {
                Vec::new()
            }
            fn check_body(&self, _: &crate::app::ReceivedMessage) -> Result<(), String> {
                Ok(())
            }
            fn resend_needed(&self, _: &ResendNeeded) -> Result<Vec<LocalWrite>, StoreFailure> {
                Ok(Vec::new())
            }
            fn missed(&self, _: &MissedEntries) -> Result<Vec<LocalWrite>, StoreFailure> {
                Ok(Vec::new())
            }
            fn deny_list_changed(
                &self,
                _: &DenyListChange,
            ) -> Result<Vec<LocalWrite>, StoreFailure> {
                if self.fail {
                    return Err(StoreFailure::unavailable(StoreError::Unavailable));
                }
                Ok(vec![LocalWrite::Put {
                    key: self.key.to_vec(),
                    value: b"ok".to_vec(),
                }])
            }
        }

        let memory = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&memory) as Arc<dyn StateStore>);
        let reader = Reader::new(NS, handle.clone());
        let epoch = FeedEpoch::new(3, None);
        let cursor = Cursor {
            generation: 3,
            seq: 10,
            ..Cursor::default()
        };
        let duty_epoch = DutyEpoch {
            epoch: [18; EPOCH_LEN],
        };
        let pubky = [42; 32];
        let deny_store_key = crate::app::admission::deny_key(&pubky);
        let call = OwedCall::Deny {
            generation: 3,
            seq: 14,
            pubky,
            added: true,
            at_ms: 9_000,
        };
        let at = call.stored_at(3, 14);

        let tasks_ok = Arc::new(DenyProto {
            name: "tasks",
            fail: false,
            key: b"deny",
        });
        let chat_ok = Arc::new(DenyProto {
            name: "chat",
            fail: false,
            key: b"deny",
        });
        let tasks_fail = DenyProto {
            name: "tasks",
            fail: true,
            key: b"fail",
        };
        let protos = ProtocolSet::new(vec![
            Arc::clone(&tasks_ok) as Arc<dyn Protocol>,
            Arc::clone(&chat_ok) as Arc<dyn Protocol>,
        ])
        .unwrap();
        let duty = DutyTarget::new(&protos, 1, duty_epoch);
        let delivery = OwedDelivery {
            place: OwedPosition {
                reader: &reader,
                epoch,
                cursor,
                at: &at,
                position: (3, 14),
            },
            duty,
            lists_manage: true,
            call: &call,
        };

        // 1. StoreFailure leaves `left`, `tx`, `order`, and `kept` completely untouched.
        let mut left = vec!["tasks".into(), "chat".into()];
        let mut order = ProtocolOrder::default();
        order.set_position("tasks", (3, 10));
        order.set_position("chat", (3, 10));
        let mut feed = FeedState::for_join();
        let mut kept = vec![Kept {
            generation: 3,
            seq: 14,
            names: left.clone(),
            call: true,
            held_gap: None,
            deny: true,
        }];
        let mut tx = Tx::new(NS);
        let staged = stage_owed_owner(
            delivery,
            ("tasks", &tasks_fail),
            &mut left,
            &mut order,
            true,
            Some((&mut feed, &mut kept, true)),
            &mut tx,
        )
        .await
        .unwrap();
        assert!(!staged);
        assert_eq!(left, vec!["tasks".to_owned(), "chat".to_owned()]);
        assert!(tx.is_empty());
        assert_eq!(order.positions().at(Some("tasks"), &cursor), (3, 10));
        assert_eq!(kept[0].names, vec!["tasks".to_owned(), "chat".to_owned()]);

        // 2. First of two owners stages its writes and narrows `owed/` without touching `lc/deny/`.
        let mut tx = Tx::new(NS);
        assert!(
            stage_owed_owner(
                delivery,
                ("tasks", tasks_ok.as_ref()),
                &mut left,
                &mut order,
                false,
                Some((&mut feed, &mut kept, true)),
                &mut tx,
            )
            .await
            .unwrap()
        );
        tx.commit(&handle).await.unwrap();
        assert_eq!(left, vec!["chat".to_owned()]);
        // update_told = false preserves prior position for `tasks`.
        assert_eq!(order.positions().at(Some("tasks"), &cursor), (3, 10));
        assert!(!reader.exists(&deny_store_key).await.unwrap());
        assert_eq!(
            reader.get_raw(b"p/tasks/deny").await.unwrap(),
            Some(b"ok".to_vec())
        );
        assert_eq!(
            reader.get::<Owed>(&at).await.unwrap().unwrap().to,
            vec!["chat".to_owned()]
        );

        // 3. Final owner applies `lc/deny/` atomically, deletes `owed/`, retires `kept`,
        // advances `order`, and arms reload via `stage_kept_gone` if dropped before commit.
        let reload = Arc::new(AtomicBool::new(false));
        {
            let mut dropped_tx = Tx::new_with_reload(NS, Arc::clone(&reload));
            let mut drop_left = left.clone();
            let mut drop_order = ProtocolOrder::default();
            drop_order.set_position("chat", (3, 10));
            let mut drop_feed = FeedState::for_join();
            let mut drop_kept = kept.clone();
            assert!(
                stage_owed_owner(
                    delivery,
                    ("chat", chat_ok.as_ref()),
                    &mut drop_left,
                    &mut drop_order,
                    true,
                    Some((&mut drop_feed, &mut drop_kept, true)),
                    &mut dropped_tx,
                )
                .await
                .unwrap()
            );
            assert!(drop_left.is_empty());
            assert!(drop_kept.is_empty());
            assert_eq!(drop_order.positions().at(Some("chat"), &cursor), (3, 14));
        }
        assert!(reload.load(AtomicOrdering::Acquire));

        let mut tx = Tx::new(NS);
        assert!(
            stage_owed_owner(
                delivery,
                ("chat", chat_ok.as_ref()),
                &mut left,
                &mut order,
                true,
                Some((&mut feed, &mut kept, true)),
                &mut tx,
            )
            .await
            .unwrap()
        );
        tx.commit(&handle).await.unwrap();
        assert!(left.is_empty());
        assert!(kept.is_empty());
        assert_eq!(order.positions().at(Some("chat"), &cursor), (3, 14));
        assert!(reader.exists(&deny_store_key).await.unwrap());
        assert!(!reader.exists(&at).await.unwrap());
        assert_eq!(
            reader.get_raw(b"p/chat/deny").await.unwrap(),
            Some(b"ok".to_vec())
        );
    }

    #[test]
    fn test_build_owed_queue_and_plan_owed_call_without_app() {
        use super::super::super::records::{DeletionHolds, ListDue};

        let protos = protocols();
        let epoch = FeedEpoch::new(2, None);
        let cursor = Cursor {
            generation: 2,
            seq: 8,
            at_service: 8,
            deferred_since_ms: None,
            time_ms: 0,
            sent: 8,
        };
        let holds = DeletionHolds::default();
        let due = ListDue::default();

        // Build queue with out-of-order keys including a same-position held-gap call (higher
        // held_gap runs after the ordinary item at the same seq) and a later deny at seq 10.
        let gap_call = OwedCall::from(MissedEntries {
            read_at_ms: 100,
            seq: 12,
            entries: 0,
            accepted_from_ms: 0,
            accepted_until_ms: u64::MAX,
        });
        let deny_at_8 = OwedCall::Deny {
            generation: 2,
            seq: 8,
            pubky: [1; 32],
            added: false,
            at_ms: 100,
        };
        let deny_at_10 = OwedCall::Deny {
            generation: 2,
            seq: 10,
            pubky: [2; 32],
            added: true,
            at_ms: 200,
        };
        let owed = vec![
            (
                "00000000000000000002/00000000000000000010".into(),
                Owed {
                    to: vec!["tasks".into(), "chat".into()],
                    call: deny_at_10,
                },
            ),
            (
                "00000000000000000002/00000000000000000008/00000000000000000012".into(),
                Owed {
                    to: vec!["tasks".into()],
                    call: gap_call,
                },
            ),
            (
                "00000000000000000002/00000000000000000008".into(),
                Owed {
                    to: vec!["tasks".into(), "chat".into()],
                    call: deny_at_8,
                },
            ),
        ];
        let (queue, kept) = build_owed_queue(epoch, owed, &due, &holds).unwrap();
        assert_eq!(
            queue
                .iter()
                .map(|q| (q.seq, q.owed.call.held_gap(q.seq)))
                .collect::<Vec<_>>(),
            vec![(8, None), (8, Some(12)), (10, None)]
        );

        let mut order = ProtocolOrder::default();
        // 1. At seq 8 == cursor.seq, deny_at_8 is classified behind=false, ahead=false;
        // both owners are ready.
        assert_eq!(
            order.plan_owed_call(
                epoch,
                cursor,
                &holds,
                &protos,
                &kept,
                (2, 8),
                true,
                None,
                &queue[0].owed.to,
            ),
            OwedStep::Run {
                ready: vec!["tasks".into(), "chat".into()],
                behind: false,
                ahead: false,
            }
        );
        // 2. Same-seq held_gap call is skipped while the ordinary call at seq 8 is still in kept.
        assert_eq!(
            order.plan_owed_call(
                epoch,
                cursor,
                &holds,
                &protos,
                &kept,
                (2, 8),
                false,
                Some(12),
                &queue[1].owed.to,
            ),
            OwedStep::Skip
        );
        // 3. Ahead deny at seq 10 skips (does not HoldFeed) while owners are behind seq 9.
        assert_eq!(
            order.plan_owed_call(
                epoch,
                cursor,
                &holds,
                &protos,
                &kept,
                (2, 10),
                true,
                None,
                &queue[2].owed.to,
            ),
            OwedStep::Skip
        );
        // 4. While seq 8 is in kept for both owners, every registered protocol is stuck.
        assert!(order.every_protocol_stuck(epoch, cursor, &protos, &kept));

        // 5. A deny at or before cursor whose second owner is blocked on an earlier listing
        // returns HoldFeed.
        let mut due_listing = ListDue::default();
        due_listing.to.push(("chat".into(), Some((2, 7))));
        order.set_listings(due_listing);
        assert_eq!(
            order.plan_owed_call(
                epoch,
                cursor,
                &holds,
                &protos,
                &kept,
                (2, 8),
                true,
                None,
                &queue[0].owed.to,
            ),
            OwedStep::HoldFeed
        );
    }
}
