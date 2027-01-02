//! Admission at the own Dispatch, the app's side (Dispatch spec 7; Dispatch wire 6.2, 7.4.6,
//! 7.4.7).
//!
//! - **Kept peers and the deny list** (`allow.put`, `allow.delete`, `deny.put`,
//!   `deny.delete`), with `lists.manage`.
//! - **Reply grants**: an invite is a reply grant before any message
//!   (`reply.add`); a first message adds one itself ([`super::send`]).
//! - **Invite codes**: the app makes a code of 32 random bytes, registers its hash with an
//!   expiry and a maximum number of uses (`invite_code.put`), shows it as
//!   `pubky://<id>?dispatch=invite&code=<code>`, and may withdraw it.
//! - **Connect requests**: asking a stranger's Dispatch to be invited, and listing, allowing
//!   (an invite) and declining the requests at the own Dispatch.
//!
//! The app keeps what it knows of the lists from its own writes and, with `lists.read`,
//! from the feed, in the copy of the lists under `lc/` (`lc/kept/`, `lc/r/`,
//! `lc/deny/`, `lc/code/`), and the codes themselves
//! it registered, `invite/<code_hash>`. A send consults them to skip a reply grant
//! the identity already holds. The flagged senders (`lc/flag/`), which no feed item
//! carries, come only from `GET /allow` ([`App::allow_list`]), which also keeps when the
//! copy was last replaced (`lc/lists_at`); a protocol's receive step reads both, with the
//! deny list, as a [`SenderDisposition`].

use std::collections::BTreeSet;

use pubky_dispatch_core::admission::PeerReason;
use pubky_dispatch_core::enc::{b64, pubky_id, random_bytes, serde_b64};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ident::{invite_code_hash, invite_code_uri};
use pubky_dispatch_core::ops::{InviteCodePut, OpKind, Position};
use pubky_dispatch_core::records::AppCert;
use pubky_dispatch_core::scopes::Permission;
use serde::{Deserialize, Serialize};

use super::batch::OpBatch;
use super::chain::ChainView;
use super::error::Refusal;
use super::feed::DENY_GAP;
use super::protocols::ProtocolSet;
use super::session::CommitWriter;
use super::state::{Cursor, Reader, Tx};
use super::{App, AppError, FeedPosition};
use crate::client::answers::{AllowList, ConnectList, ObservedAllowList};
use crate::error::{ClientError, StoreError};

/// The random bytes in an invite code the app makes (Dispatch spec 7: at least 16).
pub const INVITE_CODE_BYTES: usize = 32;

const INVITE_PREFIX: &str = "invite/";

/// Remove bearer invite codes when the app destroys its keys.
pub(super) fn clear_on_leave(tx: &mut Tx) -> Result<(), AppError> {
    tx.delete_prefix(INVITE_PREFIX)
}

pub(super) mod observations;

pub(crate) fn allow_key(reason: PeerReason, pubky: &[u8; 32]) -> String {
    match reason {
        PeerReason::Kept => format!("lc/kept/{}", pubky_id(pubky)),
        PeerReason::Reply => observations::reply_key(pubky),
    }
}

pub(crate) fn deny_key(pubky: &[u8; 32]) -> String {
    format!("lc/deny/{}", pubky_id(pubky))
}

/// A flagged sender in the copy of the lists, from `GET /allow` only (Dispatch wire 7.4.6).
/// The flagged senders are kept whole, bounded by the transport and batch caps as the
/// other lists are, and never cut: a cut list would read a flagged sender as not flagged.
pub(crate) fn flag_key(pubky: &[u8; 32]) -> String {
    format!("lc/flag/{}", pubky_id(pubky))
}

/// When [`App::allow_list`] last replaced the copy of the lists: the service time of its
/// answer, Unix milliseconds. Absent until the first.
pub(crate) const LISTS_AT: &str = "lc/lists_at";

/// Signed head of the last complete list applied to the account copy.
pub(super) const LIST_POSITION: &str = "lc/list_position";

/// `lc/too_large`: the service time of the last `GET /allow` answer whose lists didn't fit
/// one commit. While it is less than [`LISTS_TOO_LARGE_RETRY_MS`] old, a read doesn't
/// refresh the copy it owes; [`App::allow_list`] still does. A refresh that fits, a
/// provider change and a restore remove it.
pub(crate) const LISTS_TOO_LARGE: &str = "lc/too_large";

/// What the app keeps in memory of the answer to its own list read ([`App::allow_list`]),
/// until a read tells the gap that call noted ([`take_own_lists`]).
pub(super) struct OwnLists {
    deny: Vec<[u8; 32]>,
    position: Position,
    at_ms: u64,
}

impl OwnLists {
    pub(super) fn new(deny: Vec<[u8; 32]>, position: Position, at_ms: u64) -> Self {
        Self {
            deny,
            position,
            at_ms,
        }
    }

    /// Whether this snapshot still matches `lists_at`, `cursor_generation`, and is at or past
    /// the newest observed or verified head `seen_seq`.
    pub(super) fn stands_at(
        &self,
        lists_at: Option<u64>,
        cursor_generation: u64,
        seen_seq: Option<u64>,
    ) -> bool {
        lists_at == Some(self.at_ms)
            && self.position.generation == cursor_generation
            && seen_seq.is_some_and(|seen| self.position.seq >= seen)
    }

    /// Return the snapshot's deny list when it equals `stored_deny` (already sorted).
    pub(super) fn into_matching_deny(self, stored_deny: &[[u8; 32]]) -> Option<Vec<[u8; 32]>> {
        let mut read = self.deny.clone();
        read.sort_unstable();
        (stored_deny == read.as_slice()).then_some(self.deny)
    }
}

/// How long a read waits, in service time, before it tries again a refresh of the lists
/// whose answer didn't fit one commit: a day. The answer of such lists is 16 MB or more, so
/// a read that retried it at every long poll would download and parse it every time.
pub const LISTS_TOO_LARGE_RETRY_MS: u64 = pubky_dispatch_core::records::DAY_MS;

/// What the app knows of a sender's standing in the own identity's lists, for a protocol's
/// receive step ([`super::ReceiveContext::sender_disposition`]), such as to keep only a
/// count of messages from a sender the user blocked or the service flagged (Dispatch spec 7
/// "Spam").
///
/// Both values are as fresh as the app's copy of the lists. `blocked` follows the app's own
/// deny and undeny, the deny list changes the feed shows an app with `lists.read`, and the
/// last [`App::allow_list`]. `flagged` follows only the last [`App::allow_list`]: no feed
/// item carries the flags, so it is `false` for every sender until the app first refreshes
/// its lists. [`SenderDisposition::lists_as_of_ms`] is `None` while the copy isn't known to
/// be complete, and both values then say nothing.
///
/// It has no `Default`: a disposition that defaulted to neither blocked nor flagged would
/// be the unsafe answer to a failed read.
///
/// The service refuses a denied sender at the inbox (Dispatch spec 7), so `blocked` reaches a
/// protocol only for a message accepted before the block, or after a deny that another app
/// made and this one hasn't seen yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SenderDisposition {
    /// The sender is on the app's copy of the deny list.
    pub blocked: bool,
    /// The sender was among the flagged senders of the last [`App::allow_list`] (Dispatch
    /// wire 7.4.6): it hit the rate limits at least 3 times.
    pub flagged: bool,
    /// The service time, Unix milliseconds, of the `GET /allow` answer the copy of the
    /// lists was last replaced from, to compare with
    /// [`super::ReceiveContext::highest_service_time`] when deciding to refresh.
    ///
    /// `None` when the copy isn't known to be complete: the app never refreshed its lists
    /// (as an app without `lists.read`), was restored from a backup, which requires a new signed read,
    /// or followed a provider loss since. `blocked` and `flagged` then say nothing of the
    /// sender: a `false` may be a deny or a flag the app never saw, such as another app's deny
    /// made after the backup. A protocol must not read `None` as neither blocked nor flagged,
    /// unless the protocol states its own rule for an unknown sender. An
    /// app with `lists.read` refreshes a copy in that state at its next
    /// [`App::receive`](super::App::receive), before it hands any entry over, when it can.
    pub lists_as_of_ms: Option<u64>,
}

/// An invite code this app registered, in the copy of the lists.
pub(crate) fn code_key(code_hash: &[u8; 32]) -> String {
    format!("lc/code/{}", b64(code_hash))
}

/// The code itself, which only this app holds, to show it again.
pub(crate) fn invite_key(code_hash: &[u8; 32]) -> String {
    format!("{INVITE_PREFIX}{}", b64(code_hash))
}

/// An invite code the app registered. Its `Debug` shows only the hash: the code is a
/// bearer secret (Dispatch spec 7).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteCode {
    /// The code, base64url.
    pub code: String,
    /// `hash(code bytes)`.
    #[serde(with = "serde_b64")]
    pub code_hash: [u8; 32],
    /// When it expires, Unix milliseconds.
    pub expires_at: u64,
    /// How many appends it admits.
    pub max_uses: u64,
}

impl std::fmt::Debug for InviteCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "InviteCode({})", b64(&self.code_hash))
    }
}

/// Keep a registered code once the Dispatch took it.
pub(crate) fn keep_invite(tx: &mut Tx, put: &InviteCodePut, code: &str) -> Result<(), AppError> {
    tx.put(&code_key(&put.code_hash), &())?;
    tx.put(
        &invite_key(&put.code_hash),
        &InviteCode {
            code: code.to_owned(),
            code_hash: put.code_hash,
            expires_at: put.expires_at,
            max_uses: put.max_uses,
        },
    )
}

impl InviteCode {
    /// The link that shows it: `pubky://<identity>?dispatch=invite&code=<code>` (Dispatch spec
    /// 7).
    pub fn uri(&self, identity: &[u8; 32]) -> String {
        invite_code_uri(identity, &self.code)
    }
}

/// Whether the app's copy of the lists denies `pubky`. A provider loss's own deny entries
/// deny until a list read after their upload.
async fn read_is_denied(reader: &Reader, pubky: &[u8; 32]) -> Result<bool, AppError> {
    Ok(reader.exists(&deny_key(pubky)).await?
        || super::recovery::lists::read_owed_contributed_denies(reader)
            .await?
            .contains(pubky))
}

/// The deny list of the app's own list read, for the gap that read noted, while it still
/// stands: the gap is told from it and the lists aren't read again (Dispatch spec 8.3). Taken
/// once, so a tell that doesn't complete reads the lists anew.
pub(super) async fn take_own_lists(
    own_lists: &mut Option<Box<OwnLists>>,
    chain: Option<&ChainView>,
    cursor_generation: u64,
    reader: &Reader,
) -> Result<Option<Vec<[u8; 32]>>, AppError> {
    let Some(own) = own_lists.take() else {
        return Ok(None);
    };
    let seen = chain.map(|chain| {
        let newest = chain.newest.map_or(0, |head| head.seq);
        newest.max(chain.verified_seq())
    });
    let lists_at = reader.get::<u64>(LISTS_AT).await?;
    if !own.stands_at(lists_at, cursor_generation, seen) {
        return Ok(None);
    }
    let stored_deny = super::provider::read_lists_copy(reader).await?.deny;
    Ok(own.into_matching_deny(&stored_deny))
}

/// Stage and commit a deny-list history gap when the copy of the lists isn't known to be
/// complete (`lc/lists_at` absent) and the app holds `lists.read` (Dispatch spec 8.3).
pub(crate) async fn refresh_lists_if_owed(
    cert: &AppCert,
    cursor: Cursor,
    protocols: &ProtocolSet,
    highest_service_time: Option<u64>,
    writer: &mut CommitWriter<'_>,
) -> Result<(), AppError> {
    let has_lists_read = cert.has_permission(Permission::ListsRead);
    if !has_lists_read {
        return Ok(());
    }
    let reader = writer.reader();
    if !lists_refresh_owed(&reader, has_lists_read, highest_service_time).await? {
        return Ok(());
    }
    let mut tx = writer.tx();
    super::feed::stage_deny_gap(
        &reader,
        protocols,
        true,
        cursor.generation,
        cursor.seq,
        &mut tx,
    )
    .await?;
    writer.commit(tx).await
}

/// Replace the copy of the lists from `list` in one commit through `writer`; if the commit
/// exceeds batch size limits, record `lc/too_large` in its own commit and return the error.
pub(crate) async fn commit_take_lists(
    app_id: [u8; 16],
    list: &ObservedAllowList,
    writer: &mut CommitWriter<'_>,
) -> Result<(), AppError> {
    let reader = writer.reader();
    let replaced = async {
        let mut tx = writer.tx();
        stage_lists(list, app_id, &mut tx)?;
        tx.delete_prefix(super::recovery::lists::HELD)?;
        let owed_denies = super::recovery::lists::read_owed_contributed_denies(&reader).await?;
        stage_preserved_owed_denies(list, &owed_denies, &mut tx)?;
        super::recovery::lists::list_read_after_upload(&reader, &mut tx).await?;
        writer.commit(tx).await
    }
    .await;
    match replaced {
        Ok(()) => Ok(()),
        Err(error @ AppError::Store(StoreError::TooLarge { .. })) => {
            let mut tx = writer.tx();
            tx.put(LISTS_TOO_LARGE, &list.at_ms)?;
            writer.commit(tx).await?;
            Err(error)
        }
        Err(error) => Err(error),
    }
}

impl App {
    pub(super) async fn need(&mut self, permission: Permission) -> Result<(), AppError> {
        self.reload_if_needed().await?;
        if self.state.cert.has_permission(permission) {
            Ok(())
        } else {
            Err(Refusal::Usage(format!(
                "Dispatch spec 3.2: the certificate lacks {}",
                permission.as_str()
            ))
            .into())
        }
    }

    // ---------------------------------------------------------------------------------
    // Kept peers, reply grants and the deny list

    /// Keep `pubky` explicitly (`allow.put` with reason `kept`, `lists.manage`).
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] without the permission; as [`App::submit_batch`].
    pub async fn keep_peer(&mut self, pubky: &[u8; 32]) -> Result<(), AppError> {
        Box::pin(async move {
            self.need(Permission::ListsManage).await?;
            self.list_op(OpKind::AllowPut {
                pubky: *pubky,
                reason: PeerReason::Kept,
            })
            .await
        })
        .await
    }

    /// Remove the kept reason of `pubky` (`allow.delete` with reason `kept`, `lists.manage`).
    /// A reply grant the peer holds stays. While a provider loss's list upload still carries
    /// the peer as kept in a page no answer has confirmed, it is first left out of that upload,
    /// so the upload doesn't keep the peer again (Dispatch wire 7.4.14 "Lists"). That is done in
    /// the commit that settles the removal at the service, so a removal refused changes
    /// nothing, and the upload waits while a removal is not yet answered.
    ///
    /// # Errors
    ///
    /// As [`App::keep_peer`].
    pub async fn remove_kept_peer(&mut self, pubky: &[u8; 32]) -> Result<(), AppError> {
        Box::pin(async move {
            self.need(Permission::ListsManage).await?;
            self.own_write_checks().await?;
            self.list_op(OpKind::AllowDelete {
                pubky: *pubky,
                reason: PeerReason::Kept,
            })
            .await
        })
        .await
    }

    /// Invite `pubky`: a reply grant before any message, so it can write first
    /// (`allow.put` with reason `reply`, `reply.add`). It also allows a pending connect
    /// request from it (Dispatch wire 6.2).
    ///
    /// # Errors
    ///
    /// As [`App::keep_peer`], with `reply.add`.
    pub async fn invite(&mut self, pubky: &[u8; 32]) -> Result<(), AppError> {
        Box::pin(async move {
            self.need(Permission::ReplyAdd).await?;
            self.list_op(OpKind::AllowPut {
                pubky: *pubky,
                reason: PeerReason::Reply,
            })
            .await
        })
        .await
    }

    /// Remove the reply grant of `pubky` (`allow.delete` with reason `reply`, `lists.manage`),
    /// as when pruning idle grants (Dispatch spec 7). A kept reason the peer holds stays.
    ///
    /// # Errors
    ///
    /// As [`App::keep_peer`].
    pub async fn remove_reply(&mut self, pubky: &[u8; 32]) -> Result<(), AppError> {
        Box::pin(async move {
            self.need(Permission::ListsManage).await?;
            self.list_op(OpKind::AllowDelete {
                pubky: *pubky,
                reason: PeerReason::Reply,
            })
            .await
        })
        .await
    }

    /// Block `pubky`: the deny list overrides every entry, and removes a pending connect
    /// request from it (`deny.put`, `lists.manage`).
    ///
    /// # Errors
    ///
    /// As [`App::keep_peer`].
    pub async fn deny(&mut self, pubky: &[u8; 32]) -> Result<(), AppError> {
        Box::pin(async move {
            self.need(Permission::ListsManage).await?;
            self.list_op(OpKind::DenyPut { pubky: *pubky }).await
        })
        .await
    }

    /// Unblock `pubky` (`deny.delete`, `lists.manage`).
    ///
    /// While a provider loss's list upload still carries `pubky` as a deny entry in a page no
    /// answer has confirmed ([`App::recovery_deny_entries`]), it is left out of that upload,
    /// so the upload doesn't deny it again; a kept entry for the same peer stays. This is the
    /// user's way to make room when the upload doesn't fit ([`Refusal::DenyListFull`]). With
    /// `lists.manage`, the entry is left out in the commit that settles the removal at the
    /// service, so a removal refused or not yet answered leaves the upload denying the peer,
    /// which only narrows admission. An app with `lists.read` alone may do only the leaving
    /// out, which sends nothing (Dispatch wire 7.4.14 "Lists").
    ///
    /// # Errors
    ///
    /// As [`App::keep_peer`].
    pub async fn undeny(&mut self, pubky: &[u8; 32]) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            if self.state.cert.has_permission(Permission::ListsManage) {
                self.own_write_checks().await?;
                return self.list_op(OpKind::DenyDelete { pubky: *pubky }).await;
            }
            self.need(Permission::ListsRead).await?;
            let list = super::recovery::lists::List::Deny;
            let reader = self.reader();
            if super::recovery::lists::upload_still_carries(&reader, false, list, pubky).await? {
                let mut tx = self.tx()?;
                if super::recovery::lists::stage_leave_out(&reader, &mut tx, list, pubky).await? {
                    let cursor = self.state.cursor;
                    self.note_deny_gap(cursor.generation, cursor.seq, &mut tx)
                        .await?;
                }
                self.commit(tx).await?;
            } else {
                // Nothing to leave out, and no permission to remove it at the service.
                self.need(Permission::ListsManage).await?;
            }
            Ok(())
        })
        .await
    }

    /// The local checks an own write passes before it is sent, run before anything of it is
    /// written: the store read again after a failed commit, a stopped app, a write the
    /// account's state doesn't allow now, and a write before the loss's evidence upload.
    async fn own_write_checks(&mut self) -> Result<(), AppError> {
        self.ready_local().await?;
        self.refuse_when_stopped()?;
        self.may_write_own()?;
        super::batch::refuse_before_upload(&self.reader(), None).await
    }

    async fn list_op(&mut self, kind: OpKind) -> Result<(), AppError> {
        self.submit_batch(OpBatch::new().op(kind)).await?;
        Ok(())
    }

    /// Whether the app knows `pubky` to be kept or to hold a reply grant.
    ///
    /// A kept or reply row a restore brought back admits only once something verifies it: a
    /// complete list read, or a change to that peer's row in the feed or by this app. Until
    /// then it may be one the user removed after the backup, and for an app without
    /// `lists.read` only its own write on the peer verifies it (Dispatch spec 7, 12.4).
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn admits(&self, pubky: &[u8; 32]) -> Result<bool, AppError> {
        let reader = self.reader();
        Ok(!read_is_denied(&reader, pubky).await?
            && (observations::verified_row(&reader, true, pubky).await?
                || observations::verified_row(&reader, false, pubky).await?))
    }

    /// Whether the app knows `pubky` to be kept ([`App::keep_peer`]) and not denied, by its own
    /// copy of the lists: it asks the Dispatch nothing.
    ///
    /// [`App::admits`] says whether `pubky` may write, which a reply grant allows too, and a
    /// protocol may add one for any message it takes. So that one can stay true after
    /// [`App::remove_kept_peer`], and this one doesn't. A kept row a restore brought back
    /// counts only once something verifies it, as there.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn is_kept_peer(&self, pubky: &[u8; 32]) -> Result<bool, AppError> {
        let reader = self.reader();
        Ok(!read_is_denied(&reader, pubky).await?
            && observations::verified_row(&reader, true, pubky).await?)
    }

    /// What the app knows `pubky` to be on the allow list for, by its own copy of the lists, also
    /// while `pubky` is denied. It asks the Dispatch nothing. A row a restore brought back counts
    /// only once something verifies it, as for [`App::admits`].
    ///
    /// Right after [`App::allow_list`] this is what the Dispatch holds, unless a batch of an
    /// earlier call is kept ([`App::keeps_batches`]).
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn allow_reasons(&self, pubky: &[u8; 32]) -> Result<Vec<PeerReason>, AppError> {
        read_allow_reasons(&self.reader(), pubky).await
    }

    /// The signed `GET /allow` lists (`lists.read`, Dispatch wire 7.4.6). Each peer has a
    /// kept flag and an optional reply grant with its original writer and times. The other
    /// lists hold denied senders, flagged senders and live invitation codes. One commit
    /// replaces local membership, denials, flags and the app's invitation-code hashes
    /// along with the signed service position and time ([`SenderDisposition::lists_as_of_ms`]).
    ///
    /// The copy is taken whole, so the protocol is given the same list (Dispatch spec 8.3):
    /// once the answer is read, a deny list gap at the cursor is committed first, on its own,
    /// and the copy replaced after it. The next read tells that gap after the owed calls
    /// ([`super::Protocol::deny_list_gap`]), from this answer and with no request of its own
    /// while the answer still stands. It reads the lists again, and takes the copy again from
    /// what it reads, when a gap was owed before this call, another gap or a deny list change
    /// came since, a protocol failed the gap, or the app was loaded again. A crash between the
    /// two commits, or lists too large for one, leaves the gap owed, and the copy and the
    /// protocol end set from one list.
    /// The gap is told by a read, not by this call, so it comes after what the protocol is
    /// owed, in feed order.
    ///
    /// Each list is kept whole, as the answer holds it, the flagged senders included. The
    /// copy is bounded as the other lists are: by the transport's cap on an answer's size
    /// and the store's batch size. At the default limits the flagged senders are at most
    /// `max_flags`, 1,000 (Dispatch wire 9.2). The list isn't cut to a count of its own: a
    /// cut list would read a flagged sender as not flagged.
    ///
    /// The whole copy is replaced in one commit, which must fit the store's batch size,
    /// [`crate::store::MAX_BATCH_BYTES`]. Lists that don't fit, as they may at raised
    /// limits, fail this call with [`StoreError::TooLarge`], the gap committed: the copy's
    /// lists stay as they were, not known complete, so
    /// [`SenderDisposition::lists_as_of_ms`] is `None`, and such an app can't refresh its
    /// copy today. The refusal is kept with the answer's service time. The gap's read still
    /// tells the protocol the list and tries the copy once more; after that, the reads go
    /// on and don't fetch the lists again for the refresh they owe until
    /// [`LISTS_TOO_LARGE_RETRY_MS`] later, a provider change, a restore or a renewal that
    /// adds `lists.read`. This call always fetches them.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] without `lists.read`; a failed call or commit;
    /// [`StoreError::TooLarge`] for lists too large for one commit.
    pub async fn allow_list(&mut self) -> Result<AllowList, AppError> {
        Ok(self.allow_list_with_head().await?.0)
    }

    /// [`Self::allow_list`], with the position of the signed head the answer was verified
    /// at (Dispatch wire 6.7, 7.1): its `generation` and `seq`. An app compares the positions
    /// of two reads with [`Self::received_order`] (Dispatch spec 8.3) to tell whether one
    /// reflects an earlier state than the other, and reads again. `None` only for an answer
    /// that carried no `Dispatch-Head`, which an own app's answer always carries (Dispatch
    /// wire 7.1).
    ///
    /// # Errors
    ///
    /// As [`Self::allow_list`].
    pub async fn allow_list_with_head(
        &mut self,
    ) -> Result<(AllowList, Option<FeedPosition>), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.need(Permission::ListsRead).await?;
            let answer = self.client.observed_allow().await;
            self.take_allow_list(answer).await
        })
        .await
    }

    /// Take `answer`, the Dispatch's to `GET /allow` ([`Self::allow_list_with_head`]).
    pub(super) async fn take_allow_list(
        &mut self,
        answer: Result<ObservedAllowList, ClientError>,
    ) -> Result<(AllowList, Option<FeedPosition>), AppError> {
        Box::pin(async move {
            let list = self.take(answer).await?;
            self.own_lists = None;
            // A gap owed already has its lists read by the read that tells it.
            let gap_owed = self.reader().exists(DENY_GAP).await?;
            // The gap before the copy, each in its own commit: whatever stops between them,
            // the protocol is owed the list the copy is then taken from (Dispatch spec 8.3).
            // The gap deletes `lc/lists_at`, which the copy's commit writes again.
            let cursor = self.state.cursor;
            let mut tx = self.tx()?;
            self.note_deny_gap(cursor.generation, cursor.seq, &mut tx)
                .await?;
            self.commit(tx).await?;
            let head = list.position.map(|at| FeedPosition {
                generation: at.generation,
                seq: at.seq,
            });
            let app_id = self.state.meta.app_id;
            let mut writer = self.commit_writer();
            commit_take_lists(app_id, &list, &mut writer).await?;
            if !gap_owed {
                self.own_lists = list.position.map(|position| {
                    Box::new(OwnLists::new(list.list.deny.clone(), position, list.at_ms))
                });
            }
            Ok((list.list, head))
        })
        .await
    }

    // ---------------------------------------------------------------------------------
    // Invite codes

    /// Make and register an invite code (`invite_code.put`, `reply.add`): 32 random
    /// bytes, its hash, `expires_at` and `max_uses` (Dispatch spec 7). The app keeps the
    /// code to show it again ([`InviteCode::uri`]).
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] without the permission or for `max_uses` 0; a failing random
    /// generator; as [`App::submit_batch`].
    pub async fn register_invite_code(
        &mut self,
        expires_at: u64,
        max_uses: u64,
    ) -> Result<InviteCode, AppError> {
        Box::pin(async move {
            self.need(Permission::ReplyAdd).await?;
            if max_uses == 0 {
                return Err(
                    Refusal::Usage("Dispatch wire 6.2: max_uses is at least 1".into()).into(),
                );
            }
            let code = b64(&random_bytes::<INVITE_CODE_BYTES>()?);
            let code_hash = invite_code_hash(&code)?;
            let put = InviteCodePut {
                code_hash,
                expires_at,
                max_uses,
            };
            self.submit_batch(
                OpBatch::new()
                    .op(OpKind::InviteCodePut(put))
                    .invite(&code_hash, &code),
            )
            .await?;
            Ok(InviteCode {
                code,
                code_hash,
                expires_at,
                max_uses,
            })
        })
        .await
    }

    /// Withdraw an invite code (`invite_code.delete`, `reply.add`). A code that
    /// expired or ran out is deleted by the Dispatch's own sweep at a later request (Dispatch
    /// wire 9.1): withdrawing it then is `404`, and the next refresh of the lists
    /// ([`App::allow_list`]) drops it from what the app holds.
    ///
    /// # Errors
    ///
    /// As [`App::register_invite_code`]; `404` for a code the Dispatch doesn't hold, a swept
    /// one included.
    pub async fn withdraw_invite_code(&mut self, code_hash: &[u8; 32]) -> Result<(), AppError> {
        Box::pin(async move {
            self.need(Permission::ReplyAdd).await?;
            self.list_op(OpKind::InviteCodeDelete {
                code_hash: *code_hash,
            })
            .await
        })
        .await
    }

    /// The invite codes the app registered and hasn't withdrawn.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn invite_codes(&self) -> Result<Vec<InviteCode>, AppError> {
        read_invite_codes(&self.reader()).await
    }

    // ---------------------------------------------------------------------------------
    // Connect requests

    /// Ask `pubky`'s Dispatch to be invited (`POST /connect`, Dispatch wire 7.4.7), delivering the
    /// own `identity.json` there first when its Dispatch doesn't hold it. Returns whether the
    /// request is pending.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for the app's own identity; `403 not_admitted` where the identity
    /// takes no connect requests; `429` when its list is full; a failed call.
    pub async fn ask_to_connect(&mut self, pubky: &[u8; 32]) -> Result<bool, AppError> {
        Box::pin(async move {
            let _reads = self.peer_requests.begin_reads();
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            if *pubky == self.state.meta.identity {
                return Err(
                    Refusal::Usage("the app's own identity needs no invitation".into()).into(),
                );
            }
            self.check_own_key().await?;
            let mut delivered = false;
            loop {
                let doc = self.peer_identity(pubky, false).await?;
                let client = self.peer_client(pubky, &doc)?;
                match client.connect().await {
                    Ok(answer) => {
                        self.note_known_version(pubky, answer.known_version).await?;
                        return Ok(answer.pending);
                    }
                    Err(ClientError::Dispatch {
                        code: ErrorCode::IdentityNeeded,
                        ..
                    }) if !delivered => {
                        delivered = true;
                        self.deliver_own_identity(pubky, &doc).await?;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        })
        .await
    }

    /// The connect requests pending at the own Dispatch (`GET /connect`, `lists.read`).
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] without the permission; a failed call.
    pub async fn connect_requests(&mut self) -> Result<ConnectList, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.need(Permission::ListsRead).await?;
            let result = self.client.connect_requests().await;
            self.take(result).await
        })
        .await
    }

    /// Allow a connect request: an invite, which removes it (Dispatch spec 7).
    ///
    /// # Errors
    ///
    /// As [`App::invite`].
    pub async fn allow_connect(&mut self, pubky: &[u8; 32]) -> Result<(), AppError> {
        Box::pin(async move { self.invite(pubky).await }).await
    }

    /// Decline a connect request (`DELETE /connect/{pubky}`, `reply.add`).
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] without the permission; `404` when none is pending from it.
    pub async fn decline_connect(&mut self, pubky: &[u8; 32]) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.may_write_own()?;
            self.need(Permission::ReplyAdd).await?;
            self.check_own_key().await?;
            let result = self.client.decline_connect(pubky).await;
            self.take(result).await?;
            Ok(())
        })
        .await
    }
}

/// Verified allow-list reasons kept locally for `pubky`, including while denied.
async fn read_allow_reasons(
    reader: &Reader,
    pubky: &[u8; 32],
) -> Result<Vec<PeerReason>, AppError> {
    let mut reasons = Vec::new();
    for (kept, reason) in [(true, PeerReason::Kept), (false, PeerReason::Reply)] {
        if observations::verified_row(reader, kept, pubky).await? {
            reasons.push(reason);
        }
    }
    Ok(reasons)
}

/// Invite codes registered by this app and not yet withdrawn.
async fn read_invite_codes(reader: &Reader) -> Result<Vec<InviteCode>, AppError> {
    Ok(reader
        .scan::<InviteCode>(INVITE_PREFIX)
        .await?
        .into_iter()
        .map(|(_, code)| code)
        .collect())
}

/// Decide whether a feed read owes scheduling a deny-list refresh gap from the current local
/// store markers and verified service time.
async fn lists_refresh_owed(
    reader: &Reader,
    has_lists_read: bool,
    highest_service_time: Option<u64>,
) -> Result<bool, AppError> {
    if !has_lists_read {
        return Ok(false);
    }
    if reader.exists(LISTS_AT).await?
        || reader.exists(DENY_GAP).await?
        || reader.exists(super::provider::keys::MOVE).await?
        || super::recovery::LossRecord::load(reader)
            .await?
            .is_some_and(|loss| !loss.done())
    {
        return Ok(false);
    }
    // Lists too large for one commit are tried again a day later, not at every read.
    // The day is judged on the highest service time verified, which every read's page
    // moves on: at most one read later than a fresh time would, and no request of its
    // own.
    if let Some(at) = reader.get::<u64>(LISTS_TOO_LARGE).await?
        && highest_service_time.is_none_or(|now| now < at.saturating_add(LISTS_TOO_LARGE_RETRY_MS))
    {
        return Ok(false);
    }
    Ok(true)
}

/// Stage preserving contributed deny entries still owed to a provider-loss list upload
/// alongside the replaced list copy (Dispatch spec 12.6 step 2).
fn stage_preserved_owed_denies(
    observed: &ObservedAllowList,
    owed_denies: &BTreeSet<[u8; 32]>,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let read: BTreeSet<_> = observed.list.deny.iter().collect();
    for pubky in owed_denies {
        if !read.contains(pubky) {
            let row = deny_key(pubky);
            tx.put(&format!("{}{row}", super::recovery::lists::HELD), &())?;
            tx.put_raw(&row, Vec::new())?;
        }
    }
    Ok(())
}

/// Stage the membership rows and the signed position of their complete read.
fn stage_lists(observed: &ObservedAllowList, me: [u8; 16], tx: &mut Tx) -> Result<(), AppError> {
    let list = &observed.list;
    for prefix in ["lc/kept/", "lc/r/", "lc/deny/", "lc/flag/", "lc/code/"] {
        tx.delete_prefix(prefix)?;
    }
    tx.delete(LISTS_TOO_LARGE)?;
    for peer in &list.peers {
        if peer.kept {
            tx.put_raw(&allow_key(PeerReason::Kept, &peer.pubky), Vec::new())?;
        }
        if let Some(grant) = peer.reply {
            let observed = observations::ReplyObservation::Observed {
                grant,
                as_of_ms: observed.at_ms,
            };
            tx.put_raw(&observations::reply_key(&peer.pubky), observed.bytes())?;
        }
    }
    for pubky in &list.deny {
        tx.put_raw(&deny_key(pubky), Vec::new())?;
    }
    for flagged in &list.flagged {
        tx.put(&flag_key(&flagged.pubky), &())?;
    }
    tx.put(LISTS_AT, &observed.at_ms)?;
    let position = observed.position.map(|head| super::FeedPosition {
        generation: head.generation,
        seq: head.seq,
    });
    tx.put(LIST_POSITION, &position)?;
    for code in list.invite_codes.iter().filter(|c| c.written_by == me) {
        tx.put(&code_key(&code.code_hash), &())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_admission_keys_name_the_list() {
        assert!(allow_key(PeerReason::Kept, &[1; 32]).starts_with("lc/kept/"));
        assert!(allow_key(PeerReason::Reply, &[1; 32]).starts_with("lc/r/"));
        assert!(deny_key(&[1; 32]).starts_with("lc/deny/"));
        assert!(flag_key(&[1; 32]).starts_with("lc/flag/"));
        assert!(code_key(&[1; 32]).starts_with("lc/code/"));
    }

    #[test]
    fn test_default_peer_list_fits_the_wire_and_one_complete_store_replacement() {
        use crate::client::answers::{Flagged, InviteCodeStatus};
        use crate::store::{MAX_BATCH_BYTES, client_namespace};
        use pubky_dispatch_core::admission::{PeerEntry, ReplyGrant, ReplyOrigin};
        use pubky_dispatch_core::ops::{Limits, Position};
        use pubky_dispatch_core::time::{MAX_TIME_MS, rfc3339};

        let limits = Limits::default();
        let me = [1; 16];
        let key = |n: u64| {
            let mut id = [1; 32];
            id[..8].copy_from_slice(&n.to_be_bytes());
            id
        };
        let kept = PeerEntry {
            pubky: key(0),
            kept: true,
            reply: None,
        };
        let grant = ReplyGrant {
            origin: ReplyOrigin::Invite([2; 32]),
            at: MAX_TIME_MS - 1,
            last_used: Some(MAX_TIME_MS),
        };
        let reply = PeerEntry {
            pubky: key(1),
            kept: false,
            reply: Some(grant),
        };
        let peers = (0..limits.max_kept_peers)
            .map(|n| PeerEntry {
                pubky: key(n),
                ..kept
            })
            .chain((0..limits.max_reply_peers).map(|n| PeerEntry {
                pubky: key(n + limits.max_kept_peers),
                ..reply
            }))
            .collect();
        let list = AllowList {
            peers,
            deny: (0..pubky_dispatch_core::ops::MAX_DENY).map(key).collect(),
            flagged: (0..1000)
                .map(|n| Flagged {
                    pubky: key(n),
                    hits: u64::MAX,
                })
                .collect(),
            invite_codes: (0..limits.max_invite_codes)
                .map(|n| InviteCodeStatus {
                    code_hash: key(n),
                    expires_at: MAX_TIME_MS,
                    max_uses: limits.max_invite_uses,
                    uses: limits.max_invite_uses - 1,
                    written_by: me,
                })
                .collect(),
        };
        let flag = serde_json::json!({"pubky":pubky_id(&key(0)), "hits":u64::MAX});
        let code = serde_json::json!({"code_hash":b64(&key(0)), "expires_at":rfc3339(MAX_TIME_MS),
            "max_uses":limits.max_invite_uses,"uses":limits.max_invite_uses-1,"written_by":pubky_dispatch_core::enc::zbase32_encode(&me)});
        let wire = br#"{"peers":[],"deny":[],"flagged":[],"invite_codes":[]}"#.len()
            + (kept.to_json().unwrap().len() + 1) * limits.max_kept_peers as usize
            + (reply.to_json().unwrap().len() + 1) * limits.max_reply_peers as usize
            + (serde_json::to_vec(&pubky_id(&key(0))).unwrap().len() + 1) * list.deny.len()
            + (serde_json::to_vec(&flag).unwrap().len() + 1) * list.flagged.len()
            + (serde_json::to_vec(&code).unwrap().len() + 1) * list.invite_codes.len()
            - 4;
        let ns = client_namespace(&me);
        let mut tx = Tx::new(&ns);
        let observed = ObservedAllowList {
            list,
            position: Some(Position {
                generation: u64::MAX,
                seq: u64::MAX,
            }),
            at_ms: MAX_TIME_MS,
        };
        stage_lists(&observed, me, &mut tx).unwrap();
        let owned = tx.size() + ns.len() as u64 + 32;
        assert!(wire > 32 << 20 && wire <= 33 << 20, "{wire} response bytes");
        assert!(owned <= MAX_BATCH_BYTES, "{owned} owned replacement bytes");
    }

    #[test]
    fn test_admission_invite_code_debug_hides_the_code() {
        let code = InviteCode {
            code: "secret-code".into(),
            code_hash: [1; 32],
            expires_at: 1,
            max_uses: 1,
        };
        assert!(!format!("{code:?}").contains("secret"));
        assert!(
            code.uri(&[2; 32])
                .contains("dispatch=invite&code=secret-code")
        );
    }

    #[tokio::test]
    async fn test_lists_refresh_owed_gates_on_permission_markers_loss_and_too_large_backoff() {
        use super::super::recovery::{LossRecord, RecoveryStep, keys as recovery_keys};
        use crate::store::{MemoryStore, StoreHandle};
        use std::sync::Arc;

        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/adm", store.clone());

        // Without lists.read permission, no refresh is owed.
        assert!(
            !lists_refresh_owed(&reader, false, Some(10_000))
                .await
                .unwrap()
        );

        // During an in-progress loss, no refresh is owed.
        let active_loss = LossRecord {
            lost_generation: 1,
            generation: 2,
            step: RecoveryStep::Lists,
            newest_head: None,
            cursor_time_ms: 0,
            declared_at_ms: Some(1_000),
            key_n: 1,
            batch: Vec::new(),
            reply_peers: Vec::new(),
            reply_peers_left_out: 0,
            claim_entries_left_out: 0,
            unverified: 0,
            evidence_sent: None,
            callback_owners: Vec::new(),
            answered: 0,
        };
        let mut tx = Tx::new("client/adm");
        tx.put(recovery_keys::LOSS, &active_loss).unwrap();
        tx.commit(&store).await.unwrap();
        assert!(
            !lists_refresh_owed(&reader, true, Some(10_000))
                .await
                .unwrap()
        );

        // Once loss finishes or is absent, refresh is owed.
        let mut tx = Tx::new("client/adm");
        tx.delete(recovery_keys::LOSS).unwrap();
        tx.commit(&store).await.unwrap();
        assert!(
            lists_refresh_owed(&reader, true, Some(10_000))
                .await
                .unwrap()
        );

        // `LISTS_TOO_LARGE` suppresses refresh until LISTS_TOO_LARGE_RETRY_MS has elapsed.
        let mut tx = Tx::new("client/adm");
        tx.put(LISTS_TOO_LARGE, &1_000u64).unwrap();
        tx.commit(&store).await.unwrap();
        assert!(!lists_refresh_owed(&reader, true, None).await.unwrap());
        assert!(
            !lists_refresh_owed(&reader, true, Some(1_000 + LISTS_TOO_LARGE_RETRY_MS - 1))
                .await
                .unwrap()
        );
        assert!(
            lists_refresh_owed(&reader, true, Some(1_000 + LISTS_TOO_LARGE_RETRY_MS))
                .await
                .unwrap()
        );

        // Once LISTS_AT is present, refresh is no longer owed.
        let mut tx = Tx::new("client/adm");
        tx.put(LISTS_AT, &2_000u64).unwrap();
        tx.commit(&store).await.unwrap();
        assert!(
            !lists_refresh_owed(&reader, true, Some(1_000 + LISTS_TOO_LARGE_RETRY_MS))
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_lists_refresh_owed_short_circuits_before_reading_loss_record() {
        use super::super::recovery::keys as recovery_keys;
        use crate::error::StoreError;
        use crate::store::{Fault as StoreFault, FaultStore, MemoryStore, StateStore, StoreHandle};
        use std::sync::Arc;

        let ns = "client/adm-short";
        let backing = Arc::new(MemoryStore::new());
        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            StoreFault::None,
        ));
        let handle = StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>);
        let reader = Reader::new(ns, handle.clone());

        // 1. `!has_lists_read` short-circuits before reading LOSS.
        fault.fail_get(recovery_keys::LOSS.as_bytes(), 0);
        assert!(
            !lists_refresh_owed(&reader, false, Some(10_000))
                .await
                .unwrap()
        );
        assert!(fault.withdraw_failing_get());

        // 2. Each marker (`LISTS_AT`, `DENY_GAP`, `provider::keys::MOVE`) short-circuits before LOSS.
        for marker in [LISTS_AT, DENY_GAP, super::super::provider::keys::MOVE] {
            let mut seed = Tx::new(ns);
            seed.put_raw(marker, Vec::new()).unwrap();
            seed.commit(&handle).await.unwrap();

            fault.fail_get(recovery_keys::LOSS.as_bytes(), 0);
            assert!(
                !lists_refresh_owed(&reader, true, Some(10_000))
                    .await
                    .unwrap()
            );
            assert!(
                fault.withdraw_failing_get(),
                "expected LOSS read to be skipped when {marker} is present"
            );

            let mut clear = Tx::new(ns);
            clear.delete(marker).unwrap();
            clear.commit(&handle).await.unwrap();
        }

        // 3. When none of the short-circuit markers are set, LOSS IS read.
        fault.fail_get(recovery_keys::LOSS.as_bytes(), 0);
        let err = lists_refresh_owed(&reader, true, Some(10_000))
            .await
            .unwrap_err();
        assert_eq!(err, AppError::Store(StoreError::Unavailable));
        assert!(!fault.withdraw_failing_get());
    }

    #[tokio::test]
    async fn test_stage_replace_lists_preserves_owed_contributed_denies_as_held() {
        use crate::store::{MemoryStore, StoreHandle};
        use std::sync::Arc;

        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/adm2", store.clone());
        let observed_peer = [1; 32];
        let owed_only = [2; 32];
        let stale_held = [3; 32];

        let mut tx = Tx::new("client/adm2");
        tx.put(
            &format!(
                "{}{}",
                super::super::recovery::lists::HELD,
                deny_key(&stale_held)
            ),
            &(),
        )
        .unwrap();
        tx.commit(&store).await.unwrap();

        let observed = ObservedAllowList {
            list: AllowList {
                peers: Vec::new(),
                deny: vec![observed_peer],
                flagged: Vec::new(),
                invite_codes: Vec::new(),
            },
            position: Some(Position {
                generation: 2,
                seq: 10,
            }),
            at_ms: 5_000,
        };
        let mut tx = Tx::new("client/adm2");
        let owed = BTreeSet::from([observed_peer, owed_only]);
        stage_lists(&observed, [9; 16], &mut tx).unwrap();
        tx.delete_prefix(super::super::recovery::lists::HELD)
            .unwrap();
        stage_preserved_owed_denies(&observed, &owed, &mut tx).unwrap();
        tx.commit(&store).await.unwrap();

        assert!(reader.exists(&deny_key(&observed_peer)).await.unwrap());
        assert!(reader.exists(&deny_key(&owed_only)).await.unwrap());
        assert!(
            !reader
                .exists(&format!(
                    "{}{}",
                    super::super::recovery::lists::HELD,
                    deny_key(&observed_peer)
                ))
                .await
                .unwrap()
        );
        assert!(
            reader
                .exists(&format!(
                    "{}{}",
                    super::super::recovery::lists::HELD,
                    deny_key(&owed_only)
                ))
                .await
                .unwrap()
        );
        assert!(
            !reader
                .exists(&format!(
                    "{}{}",
                    super::super::recovery::lists::HELD,
                    deny_key(&stale_held)
                ))
                .await
                .unwrap()
        );
        assert_eq!(reader.get::<u64>(LISTS_AT).await.unwrap(), Some(5_000));
    }

    #[tokio::test]
    async fn test_commit_take_lists_refresh_lists_if_owed_and_take_own_lists_without_app() {
        use std::sync::Arc;

        use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
        use pubky_dispatch_core::records::AppCertBody;

        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::EPOCH_LEN;
        use crate::app::feed::OwedGap;
        use crate::app::order::FeedEpoch;
        use crate::app::session::StoreSession;
        use crate::app::state::DutyEpoch;
        use crate::store::{Fault, FaultStore, MemoryStore, StateStore, StoreHandle};
        use crate::testing::{ProtocolSpec, TestProtocol};

        let ns = "client/adm-detached";
        let backing = Arc::new(MemoryStore::new());
        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::None,
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            ns.to_owned(),
        );
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [5; EPOCH_LEN],
        };
        let app_id = [9; 16];
        let peer_a = [11; 32];
        let peer_b = [12; 32];

        // 1. `commit_take_lists` commits lc/* and LISTS_AT on happy path.
        let list_a = ObservedAllowList {
            list: AllowList {
                peers: Vec::new(),
                deny: vec![peer_a],
                flagged: Vec::new(),
                invite_codes: Vec::new(),
            },
            position: Some(Position {
                generation: 2,
                seq: 10,
            }),
            at_ms: 4_000,
        };
        {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_take_lists(app_id, &list_a, &mut writer)
                .await
                .unwrap();
        }
        assert!(session.reader().exists(&deny_key(&peer_a)).await.unwrap());
        assert_eq!(
            session.reader().get::<u64>(LISTS_AT).await.unwrap(),
            Some(4_000)
        );

        // 2. `take_own_lists` returns the cached deny list only when chain, LISTS_AT,
        // generation, and stored deny rows match, and consumes it once.
        let chain = ChainView::anchored(2, 10, [0; 32]);
        let mut no_chain = Some(Box::new(OwnLists::new(
            vec![peer_a],
            Position {
                generation: 2,
                seq: 10,
            },
            4_000,
        )));
        assert_eq!(
            take_own_lists(&mut no_chain, None, 2, &session.reader())
                .await
                .unwrap(),
            None
        );

        let mut own_lists = Some(Box::new(OwnLists::new(
            vec![peer_a],
            Position {
                generation: 2,
                seq: 10,
            },
            4_000,
        )));
        assert_eq!(
            take_own_lists(&mut own_lists, Some(&chain), 2, &session.reader())
                .await
                .unwrap(),
            Some(vec![peer_a])
        );
        assert_eq!(
            take_own_lists(&mut own_lists, Some(&chain), 2, &session.reader())
                .await
                .unwrap(),
            None
        );

        // Wrong generation rejects the cached own list.
        let mut own_lists = Some(Box::new(OwnLists::new(
            vec![peer_a],
            Position {
                generation: 2,
                seq: 10,
            },
            4_000,
        )));
        assert_eq!(
            take_own_lists(&mut own_lists, Some(&chain), 3, &session.reader())
                .await
                .unwrap(),
            None
        );

        // 3. `commit_take_lists` hitting TooLarge records `LISTS_TOO_LARGE` while preserving
        // `LISTS_AT` and `lc/*`; only a separate gap clearing `LISTS_AT` invalidates cached
        // `OwnLists` for `at_ms = 4_000`.
        let list_b = ObservedAllowList {
            list: AllowList {
                peers: Vec::new(),
                deny: vec![peer_b],
                flagged: Vec::new(),
                invite_codes: Vec::new(),
            },
            position: Some(Position {
                generation: 2,
                seq: 15,
            }),
            at_ms: 6_000,
        };
        fault.refuse_puts_as_too_large_once(b"lc/");
        let err = {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_take_lists(app_id, &list_b, &mut writer)
                .await
                .unwrap_err()
        };
        assert!(matches!(err, AppError::Store(StoreError::TooLarge { .. })));
        assert!(session.reader().exists(&deny_key(&peer_a)).await.unwrap());
        assert!(!session.reader().exists(&deny_key(&peer_b)).await.unwrap());
        assert_eq!(
            session.reader().get::<u64>(LISTS_AT).await.unwrap(),
            Some(4_000)
        );
        assert_eq!(
            session.reader().get::<u64>(LISTS_TOO_LARGE).await.unwrap(),
            Some(6_000)
        );
        session.clear_reloaded();

        // Preserved `LISTS_AT = 4_000` still admits a matching `OwnLists`, while mismatched
        // `at_ms = 6_000` is rejected.
        let mut preserved_own_lists = Some(Box::new(OwnLists::new(
            vec![peer_a],
            Position {
                generation: 2,
                seq: 10,
            },
            4_000,
        )));
        assert_eq!(
            take_own_lists(&mut preserved_own_lists, Some(&chain), 2, &session.reader())
                .await
                .unwrap(),
            Some(vec![peer_a])
        );
        let mut mismatched_own_lists = Some(Box::new(OwnLists::new(
            vec![peer_a],
            Position {
                generation: 2,
                seq: 10,
            },
            6_000,
        )));
        assert_eq!(
            take_own_lists(
                &mut mismatched_own_lists,
                Some(&chain),
                2,
                &session.reader()
            )
            .await
            .unwrap(),
            None
        );

        // Clearing `LISTS_AT` (as a deny-gap commit does) invalidates even the `4_000` cache.
        let mut gap_tx = session.tx();
        gap_tx.delete(LISTS_AT).unwrap();
        session
            .test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(gap_tx)
            .await
            .unwrap();
        let mut invalidated_own_lists = Some(Box::new(OwnLists::new(
            vec![peer_a],
            Position {
                generation: 2,
                seq: 10,
            },
            4_000,
        )));
        assert_eq!(
            take_own_lists(
                &mut invalidated_own_lists,
                Some(&chain),
                2,
                &session.reader()
            )
            .await
            .unwrap(),
            None
        );

        // OwnLists validation boundaries.
        let pos = Position {
            generation: 2,
            seq: 10,
        };
        let lists = OwnLists::new(vec![peer_b, peer_a], pos, 5_000);
        assert!(lists.stands_at(Some(5_000), 2, Some(10)));
        assert!(lists.stands_at(Some(5_000), 2, Some(9)));
        assert!(!lists.stands_at(Some(4_999), 2, Some(10)));
        assert!(!lists.stands_at(None, 2, Some(10)));
        assert!(!lists.stands_at(Some(5_000), 3, Some(10)));
        assert!(!lists.stands_at(Some(5_000), 2, Some(11)));
        assert!(!lists.stands_at(Some(5_000), 2, None));
        assert_eq!(
            lists.into_matching_deny(&[peer_a, peer_b]),
            Some(vec![peer_b, peer_a])
        );
        assert_eq!(
            OwnLists::new(vec![peer_b, peer_a], pos, 5_000).into_matching_deny(&[peer_a]),
            None
        );

        // 4. `refresh_lists_if_owed` stages DENY_GAP and deletes LISTS_AT when baseline is absent.
        let id_key = IdentityKey::from_secret([81; 32]);
        let keys = AppKeys::from_secrets([82; 32], [83; 32]);
        let cert_no_read = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                keys.signing_public(),
                keys.bundle_public(),
                vec!["tasks".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let cert_read = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                keys.signing_public(),
                keys.bundle_public(),
                vec!["tasks".into()],
                &[Permission::ListsRead],
                100,
                10_000,
            ),
        )
        .unwrap();
        let proto = Arc::new(TestProtocol::new(ProtocolSpec {
            name: "tasks".into(),
            accepts: vec!["tasks.note".into()],
            ..ProtocolSpec::default()
        }));
        let protocols = ProtocolSet::from(proto);
        let cursor = Cursor {
            generation: 2,
            seq: 12,
            ..Cursor::default()
        };

        // Clear LISTS_AT and LISTS_TOO_LARGE so a refresh is owed.
        let mut clear_tx = session.tx();
        clear_tx.delete(LISTS_AT).unwrap();
        clear_tx.delete(LISTS_TOO_LARGE).unwrap();
        session
            .test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(clear_tx)
            .await
            .unwrap();

        // Without ListsRead permission: no-op.
        {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            refresh_lists_if_owed(&cert_no_read, cursor, &protocols, Some(10_000), &mut writer)
                .await
                .unwrap();
        }
        assert!(!session.reader().exists(DENY_GAP).await.unwrap());

        // With ListsRead permission: commits DENY_GAP at cursor and leaves LISTS_AT deleted.
        {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            refresh_lists_if_owed(&cert_read, cursor, &protocols, Some(10_000), &mut writer)
                .await
                .unwrap();
        }
        assert_eq!(
            session.reader().get::<OwedGap>(DENY_GAP).await.unwrap(),
            Some(OwedGap {
                generation: 2,
                seq: 12,
                to: vec!["tasks".into()],
            })
        );
        assert!(!session.reader().exists(LISTS_AT).await.unwrap());
    }

    #[tokio::test]
    async fn test_commit_take_lists_catches_too_large_before_owed_denies_read() {
        use std::sync::Arc;

        use crate::app::duty_delivery::EventDelivery;
        use crate::app::order::FeedEpoch;
        use crate::app::session::StoreSession;
        use crate::app::state::DutyEpoch;
        use crate::store::{Fault, FaultStore, MemoryStore, StateStore, StoreHandle};
        use pubky_dispatch_core::ops::Position;

        // If staging `list` exceeds batch size limits, `commit_take_lists` must catch
        // `TooLarge` inside the fallback and record `LISTS_TOO_LARGE` without first failing
        // on the owed-denies lookup (`loss`).
        let backing = Arc::new(MemoryStore::new());
        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::None,
        ));
        fault.fail_get(super::super::recovery::keys::LOSS.as_bytes(), 0);
        let ns = format!("client/{}", "a".repeat(65_536));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            ns,
        );
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [13; crate::app::events::EPOCH_LEN],
        };
        let mut events = EventDelivery::default();
        // 600 entries under a 64 KiB namespace exceed MAX_BATCH_BYTES inside `stage_lists`.
        let deny: Vec<[u8; 32]> = (0..600u32)
            .map(|i| {
                let mut k = [0u8; 32];
                k[..4].copy_from_slice(&i.to_le_bytes());
                k
            })
            .collect();
        let observed = ObservedAllowList {
            list: AllowList {
                peers: Vec::new(),
                deny,
                flagged: Vec::new(),
                invite_codes: Vec::new(),
            },
            position: Some(Position {
                generation: 2,
                seq: 10,
            }),
            at_ms: 9_000,
        };
        let err = {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_take_lists([9; 16], &observed, &mut writer)
                .await
                .unwrap_err()
        };
        assert!(
            matches!(err, AppError::Store(StoreError::TooLarge { .. })),
            "expected TooLarge from stage_lists before owed-denies lookup, got {err:?}"
        );
        assert_eq!(
            session.reader().get::<u64>(LISTS_TOO_LARGE).await.unwrap(),
            Some(9_000)
        );
    }
}
