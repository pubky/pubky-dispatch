//! Certificate renewal, the app's side (Dispatch spec 3.2 steps 3 and 4; Dispatch wire 3.8).
//!
//! The signer stores the app's renewed certificate at the service (`cert.put`, in the
//! feed), then delivers an `identity.json` listing its hash. The app keeps the certificate
//! from `cert.put` and takes it once its own `identity.json` lists it: it presents it from
//! then on, and delivers its record carrying it (`app.put`), signed once and kept before it
//! is sent. An app without the `cert.put`, such as one restored from a backup older than
//! the renewal, or one that was offline while another device of the app took the renewal
//! and put its record (the feed then shows the `cert.put` only as a stub), takes the
//! listed certificate from its own record in its directory, under the checks of Dispatch
//! spec 3.2 step 3: after a restore, and at a read's start while its own `identity.json`
//! lists another certificate (Dispatch wire 7.2 "How an own app reads it").

use std::collections::BTreeMap;

use pubky_dispatch_core::chain::SignedHead;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::ops::{Condition, OpKind};
use pubky_dispatch_core::records::{
    AppCert, AppRecord, AppRecordBody, IdentityDoc, RecordOrder, is_renewal,
};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::batch::KeptDropContext;
use super::deletion;
use super::duty_delivery::EventDelivery;
use super::events::{AppEvent, Duty, RecordBaseCause};
use super::next_body::{CertBody, NextBody};
use super::own_record::{
    RecordExpiries, RecordExpiry, RecordPublication, RenewalBase, read_record_expiries,
};
use super::protocols::ProtocolSet;
use super::put_back::{DisplacementCtx, stage_put_backs_after_renewal};
use super::record_members::{
    HeldEdits, HeldRecordEdit, RecordEdits, RecordMembers, read_record_members,
    stage_held_record_edits_duty,
};
use super::records::DeletionHolds;
use super::records::store::DutyCursor;
use super::state::{
    BundleState, Cursor, Meta, PendingRecord, Reader, Rotation, Tx, UnreadEntry, key,
};
use super::{App, AppError, CallBudget, Publication};
use crate::client::Batch;
use crate::client::answers::{Directory, OwnDirectory, OwnEntry};
use crate::clock::Clock;
use crate::error::ClientError;

/// Permission and put-back changes staged with a renewed certificate and applied to memory
/// only after the commit succeeds.
#[derive(Debug, Default)]
pub(in crate::app) struct RenewalChanges {
    removed: Vec<deletion::Id>,
    receipts: deletion::Receipts,
    cursor: Cursor,
}

impl RenewalChanges {
    pub(in crate::app) fn new(cursor: Cursor) -> Self {
        Self {
            removed: Vec::new(),
            receipts: deletion::Receipts::default(),
            cursor,
        }
    }

    pub(in crate::app) fn cursor_mut(&mut self) -> &mut Cursor {
        &mut self.cursor
    }

    pub(in crate::app) fn insert_receipt(&mut self, key: deletion::Id, receipt: deletion::Receipt) {
        self.receipts.insert(key, receipt);
    }

    pub(in crate::app) fn remove_put_back(&mut self, key: deletion::Id) {
        self.removed.push(key);
    }

    pub(in crate::app) fn apply(self, cursor: &mut Cursor, holds: &mut DeletionHolds) {
        *cursor = self.cursor;
        holds.apply_renewal_changes(self.removed, self.receipts);
    }
}

/// The signed renewal and the feed position at which its widening belongs. Its
/// listing can come later than the certificate itself (Dispatch spec 3.2, 8.3).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct KeptRenewal<C> {
    pub(crate) cert: C,
    pub(crate) at: (u64, u64),
}

impl KeptRenewal<AppCert> {
    pub(super) fn keep(&self, tx: &mut Tx) -> Result<(), AppError> {
        tx.put(
            key::CERT_RENEWAL,
            &KeptRenewal {
                cert: self.cert.signed(),
                at: self.at,
            },
        )
    }

    /// Verify a `cert.put` from the feed and return it if it renews `current` and is newer than
    /// any `kept` renewal.
    pub(crate) fn from_feed(
        identity: &[u8; 32],
        current: &AppCert,
        kept: Option<&AppCert>,
        signed: &SignedDoc,
    ) -> Option<AppCert> {
        let cert = AppCert::verify(signed, identity).ok()?;
        let newer_than_kept = kept.is_none_or(|held| cert.issued_at() > held.issued_at());
        (is_renewal(current, &cert) && newer_than_kept).then_some(cert)
    }

    /// Record a `cert.put` for this app from the feed into `slot` and `tx` when it renews
    /// `current` and is newer than any held renewal, arming reload and deferring
    /// [`AppEvent::RenewalSeen`] until commit.
    pub(super) fn note_from_feed(
        slot: &mut Option<Self>,
        identity: &[u8; 32],
        current: &AppCert,
        signed: &SignedDoc,
        at: (u64, u64),
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let kept = slot.as_ref().map(|r| &r.cert);
        if let Some(cert) = Self::from_feed(identity, current, kept, signed) {
            let renewal = KeptRenewal { cert, at };
            renewal.keep(tx)?;
            tx.arm_reload();
            *slot = Some(renewal);
            tx.report(AppEvent::RenewalSeen);
        }
        Ok(())
    }
}

/// A different listed certificate makes record work wait (Dispatch spec 4.2).
/// An absent listing is not a renewal. A different hash alone does not prove one.
pub(super) fn other_listed_cert(
    own_doc: &IdentityDoc,
    app_id: &[u8; 16],
    cert: &AppCert,
) -> Option<[u8; 32]> {
    own_doc
        .listed_cert(app_id)
        .filter(|listed| *listed != cert.hash())
}

/// A record from another device must renew the certificate presented here
/// and match the keys this installation actually holds (Dispatch wire 3.8).
fn renews_own_cert(keys: &AppKeys, current: &AppCert, cert: &AppCert) -> bool {
    cert.signing_key() == keys.signing_public()
        && cert.bundle_key() == keys.bundle_public()
        && is_renewal(current, cert)
}

/// Registered protocols whose member is new, changed, or gone between `held` and `taken`.
fn changed_protocols(
    protocols: &ProtocolSet,
    held: &AppRecordBody,
    taken: &AppRecordBody,
) -> Vec<String> {
    protocols
        .names()
        .into_iter()
        .filter(|name| held.protocols.get(name) != taken.protocols.get(name))
        .collect()
}

/// Stage [`Duty::MemberChanged`] for each protocol in `changed` into `tx`.
pub(super) fn stage_member_changed(
    duty: DutyCursor,
    changed: Vec<String>,
    tx: &mut Tx,
) -> Result<(), AppError> {
    for name in changed {
        let event = Duty::MemberChanged {
            protocol: name.clone(),
        };
        tx.stage_duty(duty.next, duty.epoch, vec![name], event)?;
    }
    Ok(())
}

/// Read the member changes the read after a load took and owes (`mchgo`), filtered to
/// currently registered protocols without duplicates.
pub(crate) async fn read_owed_member_changes(
    reader: &Reader,
    protocols: &ProtocolSet,
) -> Result<Option<OwedMemberChanges>, AppError> {
    let Some(owed) = reader
        .get::<OwedMemberChanges>(key::MEMBER_CHANGES_OWED)
        .await?
    else {
        return Ok(None);
    };
    let registered = protocols.names();
    let mut names: Vec<String> = Vec::new();
    for name in owed.names {
        if registered.contains(&name) && !names.contains(&name) {
            names.push(name);
        }
    }
    Ok(Some(OwedMemberChanges {
        record: owed.record,
        names,
    }))
}

/// Stage the expiry-policy pruning and member-change notifications (immediate or owed in
/// `key::MEMBER_CHANGES_OWED`) when adopting a record `signed` put by another device.
#[allow(clippy::too_many_arguments)]
pub(super) async fn stage_record_taken_elsewhere(
    reader: &Reader,
    identity: &[u8; 32],
    held_record: &SignedDoc,
    protocols: &ProtocolSet,
    duty: DutyCursor,
    mut asks: RecordExpiries,
    edits: &RecordEdits,
    signed: &SignedDoc,
    hold: bool,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let held = AppRecord::verify(held_record, identity)?;
    let taken = AppRecord::verify(signed, identity)?;
    if keep_asks(&mut asks, held.body(), taken.body(), &edits.members) {
        tx.put(key::RECORD_EXPIRIES, &asks)?;
    }
    let changed = changed_protocols(protocols, held.body(), taken.body());
    if !hold {
        return stage_member_changed(duty, changed, tx);
    }
    // One name a protocol, at the record now taken: a name owed from an earlier take
    // stays owed, told with this record (Dispatch spec 4.2, "The base after a load").
    let mut names = match read_owed_member_changes(reader, protocols).await? {
        Some(owed) => owed.names,
        None => Vec::new(),
    };
    for name in changed {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    if !names.is_empty() {
        let owed = OwedMemberChanges {
            record: signed.clone(),
            names,
        };
        tx.put(key::MEMBER_CHANGES_OWED, &owed)?;
    }
    Ok(())
}

/// Tell owed member changes for `record` at its feed item in `tx` once every affected
/// protocol can receive them; returns `true` when the feed item must wait.
pub(crate) async fn stage_owed_member_changes_at(
    reader: &Reader,
    protocols: &ProtocolSet,
    may_tell: impl Fn(&str) -> bool,
    duty: DutyCursor,
    record: &SignedDoc,
    tx: &mut Tx,
) -> Result<bool, AppError> {
    let Some(owed) = read_owed_member_changes(reader, protocols).await? else {
        return Ok(false);
    };
    if &owed.record != record {
        return Ok(false);
    }
    if !owed.names.iter().all(|name| may_tell(name)) {
        return Ok(true);
    }
    stage_member_changed(duty, owed.names, tx)?;
    tx.delete(key::MEMBER_CHANGES_OWED)?;
    Ok(false)
}

/// Pure side-effect flags derived from adopting a renewed certificate `next` over `current`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RenewalPlan {
    keep_renewal: bool,
    widened: bool,
    scope_reduced: bool,
    lists_read_added: bool,
}

impl RenewalPlan {
    fn compute(
        current: &AppCert,
        next: &AppCert,
        kept_renewal: Option<&AppCert>,
        protocols: &ProtocolSet,
    ) -> Self {
        let keep_renewal = kept_renewal.is_some_and(|held| is_renewal(next, held));
        let widened = protocols
            .collections()
            .iter()
            .any(|collection| collection.any_read_scope(next, |scope| !current.holds_scope(scope)));
        let scope_reduced =
            pubky_dispatch_core::records::reduction_cuts_receive_keys(current, next);
        let lists_read_added = next.has_permission(Permission::ListsRead)
            && !current.has_permission(Permission::ListsRead);
        Self {
            keep_renewal,
            widened,
            scope_reduced,
            lists_read_added,
        }
    }
}

/// Pure next `(base_unread, unread_entry)` state after observing directory entry `shown`.
fn next_base_state(
    current_cert: &AppCert,
    shown: &OwnEntry,
    current_kid: Option<[u8; 8]>,
    prior_unread_entry: Option<UnreadEntry>,
    refused_cert: impl Fn(&AppCert) -> bool,
) -> (Option<RecordBaseCause>, Option<UnreadEntry>) {
    let cause = base_cause(current_cert, shown, refused_cert);
    let entry = match prior_unread_entry {
        None if !shown.verifies() => Some(UnreadEntry {
            kid: current_kid,
            went_on: false,
        }),
        kept => kept.filter(|kept| {
            !shown.verifies() || (kept.went_on && shown.record.verified().is_none())
        }),
    };
    (cause, entry)
}

/// Narrow read-only snapshot needed by [`stage_take_cert`] without borrowing [`App`].
struct TakeCertInput<'a> {
    meta: &'a Meta,
    current_cert: &'a AppCert,
    kept_renewal: Option<&'a AppCert>,
    current_record: &'a SignedDoc,
    cursor: Cursor,
    recovery_from: Option<u64>,
    holds: &'a DeletionHolds,
    publication: &'a RecordPublication,
    bundle: &'a BundleState,
    rotation: Rotation,
    protocols: &'a ProtocolSet,
    clock: &'a dyn Clock,
    verified_service_ms: u64,
    duty: DutyCursor,
}

/// Certificate and record update passed into [`stage_take_cert`].
struct TakeCertUpdate {
    cert: AppCert,
    taken: Taken,
    accepted: Option<SignedDoc>,
    at: Option<(u64, u64)>,
}

/// Post-commit state updates and events staged by [`stage_take_cert`].
struct StagedCertTake {
    cert: AppCert,
    issued_at: u64,
    record: SignedDoc,
    keep_renewal: bool,
    renewal_changes: RenewalChanges,
    bundle: BundleState,
    next_rotation: Rotation,
    pending: Option<PendingRecord>,
    publication: Option<RecordPublication>,
    dropped: Vec<String>,
}

/// Target state fields updated strictly after [`stage_take_cert`]'s commit succeeds.
struct CertTakeTarget<'a> {
    cursor: &'a mut Cursor,
    holds: &'a mut DeletionHolds,
    cert: &'a mut AppCert,
    bundle: &'a mut BundleState,
    rotation: &'a mut Rotation,
    cert_refused: &'a mut Option<String>,
    pending_record: &'a mut Option<PendingRecord>,
    record: &'a mut SignedDoc,
    renewal: &'a mut Option<KeptRenewal<AppCert>>,
    publication: &'a mut RecordPublication,
    events: &'a mut EventDelivery,
}

impl StagedCertTake {
    fn apply(self, target: CertTakeTarget<'_>) {
        self.renewal_changes.apply(target.cursor, target.holds);
        *target.cert = self.cert;
        *target.bundle = self.bundle;
        *target.rotation = self.next_rotation;
        *target.cert_refused = None;
        if let Some(pending) = self.pending {
            *target.pending_record = Some(pending);
        }
        *target.record = self.record;
        if !self.keep_renewal {
            *target.renewal = None;
        }
        if let Some(publication) = self.publication {
            *target.publication = publication;
        }
        target.events.push(AppEvent::CertificateTaken {
            issued_at: self.issued_at,
        });
        for protocol in self.dropped {
            target.events.push(AppEvent::MemberDropped {
                issued_at: self.issued_at,
                protocol,
            });
        }
    }
}

/// Stage adopting a renewed certificate and its record into `tx` over narrow borrowed inputs
/// without mutating in-memory state or borrowing [`App`].
async fn stage_take_cert(
    reader: &Reader,
    input: TakeCertInput<'_>,
    update: TakeCertUpdate,
    may_tell: impl Fn(&str) -> bool,
    tx: &mut Tx,
) -> Result<StagedCertTake, AppError> {
    let TakeCertUpdate {
        cert,
        taken,
        accepted,
        at,
    } = update;
    let issued_at = cert.issued_at();
    let plan = RenewalPlan::compute(
        input.current_cert,
        &cert,
        input.kept_renewal,
        input.protocols,
    );
    if plan.widened {
        // Every protocol is owed the listing: outside the feed, made before the next
        // read hands anything, but for a protocol behind the feed item that lists the
        // certificate, which is owed it at that item, after what it is told first
        // (Dispatch spec 8.3, `order` module).
        let mut due = super::records::list_due_in(reader, tx).await?;
        for name in input.protocols.names() {
            let place = at.filter(|_| !may_tell(&name));
            due.owe(name, place);
        }
        super::records::put_list_due(tx, &due)?;
    }
    if plan.lists_read_added {
        tx.delete(super::admission::LISTS_AT)?;
        tx.delete(super::admission::LISTS_TOO_LARGE)?;
    }
    // A renewal may give a permission the owed list upload was refused for.
    tx.delete(super::recovery::lists::WAITS)?;
    let (record, judged) = match taken {
        Taken::Judged(judged) => (judged.record.clone(), Some(judged)),
        Taken::AsIs(record) => (record, None),
    };
    super::writer_certs::retain_replaced_own_cert(
        reader,
        &input.meta.identity,
        input.current_cert,
        tx,
    )
    .await?;
    tx.put(key::CERT, cert.signed())?;
    let mut renewal_changes = RenewalChanges::new(input.cursor);
    let displacement_ctx = DisplacementCtx {
        drop: KeptDropContext {
            meta: input.meta,
            cert: input.current_cert,
            protocols: input.protocols,
            recovery_from: input.recovery_from,
            clock: input.clock,
        },
        verified_service_ms: input.verified_service_ms,
        duty: input.duty,
    };
    Box::pin(stage_put_backs_after_renewal(
        reader,
        displacement_ctx,
        input.holds,
        &cert,
        &mut renewal_changes,
        tx,
    ))
    .await?;
    tx.put(key::RECORD, &record)?;
    tx.delete(key::CERT_REFUSED)?;
    if !plan.keep_renewal {
        tx.delete(key::CERT_RENEWAL)?;
    }
    let publication = accepted
        .map(|record| input.publication.adopt(record, tx))
        .transpose()?;
    // A full bundle asked for under the earlier certificate: the parts made for this one
    // are fetched first (`keys.rs`).
    let mut bundle = input.bundle.clone();
    if bundle.full_requested_ms.take().is_some() {
        tx.put(key::BUNDLE, &bundle)?;
    }
    let mut next_rotation = input.rotation;
    if plan.scope_reduced {
        next_rotation.due_now = true;
        tx.put(key::ROTATION, &next_rotation)?;
    }
    let (pending, dropped) = match judged {
        Some(judged) => {
            tx.put(key::PENDING_RECORD, &judged.pending)?;
            tx.put(key::RECORD_EXPIRIES, &judged.asks)?;
            tx.delete(key::RECORD_MEMBERS)?;
            stage_member_changed(input.duty, judged.changed, tx)?;
            judged.held_edits.put(tx)?;
            stage_held_record_edits_duty(input.duty, input.protocols, tx, &judged.held_edits)?;
            (Some(judged.pending), judged.dropped)
        }
        None => {
            let asks = Box::pin(read_record_expiries(reader, input.protocols)).await?;
            let edits = Box::pin(read_record_members(reader, input.protocols)).await?;
            Box::pin(stage_record_taken_elsewhere(
                reader,
                &input.meta.identity,
                input.current_record,
                input.protocols,
                input.duty,
                asks,
                &edits,
                &record,
                false,
                tx,
            ))
            .await?;
            (None, Vec::new())
        }
    };
    Ok(StagedCertTake {
        cert,
        issued_at,
        record,
        keep_renewal: plan.keep_renewal,
        renewal_changes,
        bundle,
        next_rotation,
        pending,
        publication,
        dropped,
    })
}

impl App {
    pub(super) fn kept_renewal(&self) -> Option<&AppCert> {
        self.state.renewal.as_ref().map(|kept| &kept.cert)
    }

    /// Take the kept renewal once the own `identity.json` lists it, and deliver the record
    /// carrying it. Returns whether the certificate changed.
    pub(crate) fn adopt_renewal(
        &mut self,
        at: Option<(u64, u64)>,
    ) -> crate::transport::BoxFuture<'_, Result<bool, AppError>> {
        // Boxed, as `App::receive_inner` says: every read awaits it.
        Box::pin(async move {
            let Some(renewal) = self.state.renewal.clone() else {
                return Ok(false);
            };
            self.take_listed_renewal(renewal.cert, at.unwrap_or(renewal.at))
                .await
        })
    }

    /// [`App::take_if_listed`], then deliver the record built for the renewal.
    pub(super) async fn take_listed_renewal(
        &mut self,
        renewal: AppCert,
        at: (u64, u64),
    ) -> Result<bool, AppError> {
        let took = self.take_if_listed(renewal, at).await?;
        if took {
            self.deliver_record().await?;
        }
        Ok(took)
    }

    /// The kept renewal taken before the app registers at the service it follows, whose
    /// registration carries the record built for it.
    pub(super) async fn take_renewal_to_register(&mut self) -> Result<(), AppError> {
        if let Some(renewal) = self.state.renewal.clone() {
            self.take_if_listed(renewal.cert, renewal.at).await?;
        }
        Ok(())
    }

    /// Take `renewal` once the own `identity.json` lists it, with a record built for it and
    /// kept. Returns whether the certificate changed.
    async fn take_if_listed(&mut self, renewal: AppCert, at: (u64, u64)) -> Result<bool, AppError> {
        let me = self.state.meta.app_id;
        if self.state.own_doc.listed_cert(&me) != Some(renewal.hash()) {
            return Ok(false);
        }
        // One the protocols can't run with is refused before anything is built for it.
        if let Some(refusal) = self.protocols.certificate_refusal(&renewal) {
            self.refuse_cert(&renewal, refusal).await?;
            return Ok(false);
        }
        let over = match self.record_base().renewal() {
            RenewalBase::Wait => return Ok(false),
            RenewalBase::Held => None,
            // A record under a renewal of the certificate presented, with its keys, holds
            // the app's own content: one its protocols refuse, or one they accept now and
            // no longer listed. This renewal's record is built over it.
            RenewalBase::CheckShown => {
                // Boxed, as in `App::take_directory_cert`.
                match Box::pin(self.read_own_directory())
                    .await?
                    .entry
                    .record
                    .into_verified()
                {
                    Some(shown) if builds_over(&self.state.cert, &shown, &renewal) => {
                        Some(Box::new(shown))
                    }
                    _ => return Ok(false),
                }
            }
        };
        // Another device may have taken it first: its record is built on, not over.
        let later = match self.state.device.multi_device {
            true => Box::pin(self.later_under(&renewal)).await?,
            false => None,
        };
        match (later, over) {
            (Some(later), _) => Box::pin(self.take_later(renewal, later, Some(at), true)).await,
            (None, Some(shown)) => {
                let previous = AppRecord::verify(&self.state.record, &self.state.meta.identity)?
                    .updated_at()
                    .max(shown.updated_at());
                let judged =
                    Box::pin(self.judge_for_cert(&renewal, previous, Some(&shown))).await?;
                let accepted = Some(shown.signed().clone());
                Box::pin(self.take_cert(renewal, Taken::Judged(judged), accepted, Some(at))).await
            }
            (None, None) => {
                let old = AppRecord::verify(&self.state.record, &self.state.meta.identity)?;
                let judged =
                    Box::pin(self.judge_for_cert(&renewal, old.updated_at(), None)).await?;
                Box::pin(self.take_cert(renewal, Taken::Judged(judged), None, Some(at))).await
            }
        }
    }

    /// The own record the Dispatch's directory holds when it carries `cert`.
    async fn later_under(&mut self, cert: &AppCert) -> Result<Option<AppRecord>, AppError> {
        match self.read_own_directory().await {
            Ok(own) => Ok(own
                .entry
                .record
                .into_verified()
                .filter(|record| record.cert().hash() == cert.hash())),
            // Before the registration at a new service.
            Err(error) if self.holds_no_record(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Take `cert` with `later`, the record of the app the Dispatch holds under it, another
    /// device's: as it is ([`stage_record_taken_elsewhere`]), or, with a record change kept here,
    /// signed anew over it, later than both ([`NextBody::over`]). `accepted` is false for one
    /// read on the Homeserver: the service followed may never have seen it.
    async fn take_later(
        &mut self,
        cert: AppCert,
        later: AppRecord,
        at: Option<(u64, u64)>,
        accepted: bool,
    ) -> Result<bool, AppError> {
        if let Some(refusal) = self.protocols.certificate_refusal(&cert) {
            self.refuse_cert(&cert, refusal).await?;
            return Ok(false);
        }
        let taken = later.signed().clone();
        let record = if self.state.pending_record.is_some()
            || !read_record_members(&self.reader(), &self.protocols)
                .await?
                .is_empty()
        {
            let old = AppRecord::verify(&self.state.record, &self.state.meta.identity)?;
            let previous = old.updated_at().max(later.updated_at());
            Taken::Judged(self.judge_for_cert(&cert, previous, Some(&later)).await?)
        } else {
            Taken::AsIs(taken.clone())
        };
        self.take_cert(cert, record, accepted.then_some(taken), at)
            .await
    }

    /// The record held, signed once under `cert`, a renewal about to be taken, later than
    /// `previous`, from the protocols' answers for it ([`CertBody::judged`]), with its
    /// `app.put`; nothing is kept here. A record whose `app.put` is over the operation size
    /// is an error, before anything changes.
    /// Built `over` a later record under `cert` when given, whose other members were given
    /// for `cert` already.
    pub(super) async fn judge_for_cert(
        &mut self,
        cert: &AppCert,
        previous: u64,
        over: Option<&AppRecord>,
    ) -> Result<Judged, AppError> {
        // Built on the record held only on a base known; over a later record, that record
        // is the base.
        if over.is_none() {
            self.record_base().for_signature()?;
        }
        let asks = self.record_expiries().await?;
        let edits = read_record_members(&self.reader(), &self.protocols).await?;
        let updated_at = self.next_record_time(previous).await?;
        let max_age = self.state.own_doc.record_max_age_ms();
        let held = NextBody::held(&self.state.record, &self.state.meta.identity)?;
        let accepted = self
            .state
            .publication
            .verified_accepted(&self.state.meta.identity)?;
        let asks_before = asks.clone();
        let mut asks = asks;
        let (mut held, changed, held_edits) = match over {
            Some(later) => {
                let accepted = accepted.as_ref().map(AppRecord::body);
                let before = held.body().clone();
                let built = held.over(accepted, later, &self.protocols);
                let held_edits = self
                    .hold_displaced(&built.displaced, None, &asks_before, &edits)
                    .await?;
                keep_asks(&mut asks, &before, built.body.body(), &edits.members);
                (built.body, built.changed, held_edits)
            }
            None => (held, Vec::new(), HeldEdits::default()),
        };
        edits.apply(&mut held);
        let judging = CertBody::judged(held, cert, &self.protocols, &asks, |ask| {
            ask.at(updated_at, max_age).is_some()
        });
        let expires_at =
            super::own_record::resolve_record_expiries(&judging.asks, updated_at, max_age)?;
        let record = judging
            .body
            .sign(&self.state.keys, updated_at, expires_at)?;
        let record = super::own_record::read_back(&self.state.meta.identity, &record)?;
        let batch = self.record_batch(record.signed())?;
        Ok(Judged {
            record: record.signed().clone(),
            pending: PendingRecord {
                body: batch.body().to_vec(),
            },
            asks: judging.asks,
            dropped: judging.dropped,
            changed,
            held_edits,
        })
    }

    /// After a restore, take `published`, the record the Dispatch holds for the app, as the
    /// base the next record builds on when it is newer than the one held (the later
    /// `updated_at` wins, Dispatch spec 4.2), or another body at the same time, and verifies
    /// under the certificate the app presents, each protocol whose member it changes told.
    /// One under another certificate is the renewal checks' to
    /// take; an older one changes nothing.
    ///
    /// With `aside`, as after a load, the answer came out of the feed's order: a kept record
    /// is judged against the record it was built over, and the member changes are told in
    /// that order. `accepted` as in [`App::take_later`].
    async fn take_published_base(
        &mut self,
        published: &AppRecord,
        aside: bool,
        accepted: bool,
    ) -> Result<(), AppError> {
        let held = AppRecord::verify(&self.state.record, &self.state.meta.identity)?;
        if self.state.pending_record.is_some() {
            if aside {
                return Box::pin(self.take_published_over_kept(published, accepted)).await;
            }
            return Ok(());
        }
        // The held record itself: the Dispatch accepted it, as the store it came from knew
        // or not.
        if published.signed() == &self.state.record {
            return self.held_is_accepted(accepted).await;
        }
        // A later one, or another body at the same time: the Dispatch's is the base, and no
        // record is signed over a body the app didn't take. A record more than the clock
        // tolerance ahead of the device clock isn't used at all (Dispatch spec 4.2).
        if published.cert().hash() != self.state.cert.hash()
            || published.is_ahead(self.now())
            || published.updated_at() < held.updated_at()
        {
            return Ok(());
        }
        let later = published.signed().clone();
        let asks = self.record_expiries().await?;
        let edits = read_record_members(&self.reader(), &self.protocols).await?;
        let mut tx = self.tx()?;
        stage_record_taken_elsewhere(
            &self.reader(),
            &self.state.meta.identity,
            &self.state.record,
            &self.protocols,
            self.duty_cursor(),
            asks,
            &edits,
            &later,
            aside,
            &mut tx,
        )
        .await?;
        self.commit_base(tx, later, accepted).await
    }

    /// Commit `tx` with `later` as the record held, the newest the Dispatch accepted too when
    /// `accepted`.
    async fn commit_base(
        &mut self,
        mut tx: Tx,
        later: SignedDoc,
        accepted: bool,
    ) -> Result<(), AppError> {
        tx.put(key::RECORD, &later)?;
        let publication = accepted
            .then(|| self.state.publication.adopt(later.clone(), &mut tx))
            .transpose()?;
        self.commit(tx).await?;
        if let Some(publication) = publication {
            self.state.publication = publication;
        }
        self.state.record = later;
        self.state.publication.clear_published_check();
        Ok(())
    }

    /// The record held was read back: when `accepted`, from the Dispatch, which so accepted it.
    async fn held_is_accepted(&mut self, accepted: bool) -> Result<(), AppError> {
        if accepted && self.state.publication.accepted() != Some(&self.state.record) {
            let record = self.state.record.clone();
            let mut tx = self.tx()?;
            let accepted = self.note_accepted(record, &mut tx)?;
            self.commit(tx).await?;
            accepted.apply(&mut self.state.pending_record, &mut self.state.publication);
        }
        Ok(())
    }

    /// Take `copy`, the app's own record on its Homeserver, as [`App::take_published_base`]
    /// takes the directory's, with a renewal it carries that the own `identity.json` lists.
    pub(super) async fn take_published_record(&mut self, copy: &AppRecord) -> Result<(), AppError> {
        self.take_published_base(copy, true, false).await?;
        Box::pin(self.take_entry_cert(copy, None, false)).await
    }

    /// After a load, with a record kept from an earlier run: that record was built over the
    /// record the Dispatch last accepted from the app (Dispatch spec 4.2, "The base after a
    /// load"). The Dispatch decides an `app.put` by time alone (Dispatch wire 6.2), so the
    /// two are compared by what they are, not by when. `published` the kept record itself:
    /// it was accepted. `published` the accepted record: the kept one goes out by the
    /// ordinary delivery. Any other record under the certificate presented, another device
    /// delivered it, which the kept one wasn't built over: the kept record is dropped, its
    /// changes against the accepted record are held aside for their owners and told, and
    /// `published` is the base, in one commit. One under another certificate, ahead of the
    /// clock or older than the accepted record is left as the restore's classification
    /// makes it.
    async fn take_published_over_kept(
        &mut self,
        published: &AppRecord,
        noted: bool,
    ) -> Result<(), AppError> {
        let identity = self.state.meta.identity;
        if published.signed() == &self.state.record {
            return self.held_is_accepted(noted).await;
        }
        let accepted = self.state.publication.verified_accepted(&identity)?;
        if accepted
            .as_ref()
            .is_some_and(|accepted| accepted.signed() == published.signed())
        {
            return Ok(());
        }
        if published.cert().hash() != self.state.cert.hash()
            || published.is_ahead(self.now())
            || accepted
                .as_ref()
                .is_some_and(|accepted| published.updated_at() < accepted.updated_at())
        {
            return Ok(());
        }
        let kept = AppRecord::verify(&self.state.record, &identity)?;
        let mut displaced = BTreeMap::new();
        for name in self.protocols.names() {
            let mine = kept.body().protocols.get(&name);
            let base = accepted
                .as_ref()
                .and_then(|accepted| accepted.body().protocols.get(&name));
            if mine != base {
                displaced.insert(name, mine.cloned());
            }
        }
        let asks = Box::pin(self.record_expiries()).await?;
        let reader = self.reader();
        let edits = Box::pin(read_record_members(&reader, &self.protocols)).await?;
        let base_accepts = match &accepted {
            Some(accepted) => &accepted.body().accepts,
            None => &published.body().accepts,
        };
        let accepts = (&kept.body().accepts != base_accepts).then(|| kept.body().accepts.clone());
        let held = Box::pin(self.hold_displaced(&displaced, accepts, &asks, &edits)).await?;
        let later = published.signed().clone();
        let mut tx = self.tx()?;
        tx.delete(key::PENDING_RECORD)?;
        stage_record_taken_elsewhere(
            &reader,
            &identity,
            &self.state.record,
            &self.protocols,
            self.duty_cursor(),
            asks,
            &edits,
            &later,
            true,
            &mut tx,
        )
        .await?;
        held.put(&mut tx)?;
        stage_held_record_edits_duty(self.duty_cursor(), &self.protocols, &mut tx, &held)?;
        self.commit_base(tx, later, noted).await?;
        self.state.pending_record = None;
        Ok(())
    }

    /// Take `later`, a record of the app another device signed under the certificate the
    /// app presents and later than the one it holds, as it is,
    /// in `tx`, as the feed or the published copy shows it. Not while a change is kept
    /// here: its delivery meets `later` and goes over it. Returns whether it waits for a
    /// protocol it changes that the read can't tell yet (`order` module).
    pub(crate) async fn take_own_later(
        &mut self,
        later: &SignedDoc,
        tx: &mut Tx,
    ) -> Result<bool, AppError> {
        let identity = self.state.meta.identity;
        let held = AppRecord::verify(&self.state.record, &identity)?;
        let Ok(record) = AppRecord::verify(later, &identity) else {
            return Ok(false);
        };
        if self.state.pending_record.is_some() {
            return Ok(false);
        }
        let edits = read_record_members(&self.reader(), &self.protocols).await?;
        if !edits.is_empty()
            || record.cert().hash() != self.state.cert.hash()
            || record.is_ahead(self.now())
            || record.updated_at() <= held.updated_at()
        {
            return Ok(false);
        }
        let changed = changed_protocols(&self.protocols, held.body(), record.body());
        if !changed.iter().all(|name| self.may_tell(name)) {
            return Ok(true);
        }
        let asks = self.record_expiries().await?;
        stage_record_taken_elsewhere(
            &self.reader(),
            &identity,
            &self.state.record,
            &self.protocols,
            self.duty_cursor(),
            asks,
            &edits,
            later,
            false,
            tx,
        )
        .await?;
        tx.put(key::RECORD, later)?;
        let publication = self.state.publication.adopt(later.clone(), tx)?;
        tx.arm_reload();
        self.state.record = later.clone();
        self.state.publication = publication;
        Ok(false)
    }

    /// Tell the member changes the read after a load took and owes, each to a protocol that
    /// can take it now (`order` module), once a read's walk reached the feed's end without
    /// meeting the item that delivered their record; the others stay owed (Dispatch spec
    /// 4.2, "The base after a load"; 8.3).
    pub(crate) async fn tell_owed_member_changes(&mut self) -> Result<(), AppError> {
        let Some(owed) = read_owed_member_changes(&self.reader(), &self.protocols).await? else {
            return Ok(());
        };
        let (now, later): (Vec<String>, Vec<String>) =
            owed.names.into_iter().partition(|name| self.may_tell(name));
        let mut tx = self.tx()?;
        stage_member_changed(self.duty_cursor(), now, &mut tx)?;
        if later.is_empty() {
            tx.delete(key::MEMBER_CHANGES_OWED)?;
        } else {
            let owed = OwedMemberChanges {
                record: owed.record,
                names: later,
            };
            tx.put(key::MEMBER_CHANGES_OWED, &owed)?;
        }
        self.commit(tx).await
    }

    /// Present `cert` from now on, with the record `taken`: one signed here is kept with its
    /// `app.put` and asks, each member it dropped told ([`AppEvent::MemberDropped`]).
    /// If the certificate can read a collection member the earlier certificate couldn't,
    /// the same commit schedules a listing for the next read. Earlier writes to that
    /// member appeared as stubs in the feed (Dispatch spec 8.3, Dispatch wire 7.4.9).
    ///
    /// With `accepted`, a record the Dispatch holds that carries `cert`, that record is noted
    /// as the newest the Dispatch accepted, in the same commit, and the published copy is
    /// checked against it at the next publication check.
    ///
    /// A certificate the app's protocols can't run with, one holding a scope root no
    /// registered protocol owns or one a protocol refuses, as a join or a load would, isn't
    /// taken: the app would never load again with it ([`App::refuse_cert`]). Returns
    /// whether `cert` was taken.
    async fn take_cert(
        &mut self,
        cert: AppCert,
        taken: Taken,
        accepted: Option<SignedDoc>,
        at: Option<(u64, u64)>,
    ) -> Result<bool, AppError> {
        if let Some(refusal) = self.protocols.certificate_refusal(&cert) {
            self.refuse_cert(&cert, refusal).await?;
            return Ok(false);
        }
        let client = self.own_read_client_for(&cert)?;
        let reader = self.reader();
        let mut tx = self.tx()?;
        let staged = Box::pin(stage_take_cert(
            &reader,
            TakeCertInput {
                meta: &self.state.meta,
                current_cert: &self.state.cert,
                kept_renewal: self.kept_renewal(),
                current_record: &self.state.record,
                cursor: self.state.cursor,
                recovery_from: self.state.own_doc.body().recovery_from,
                holds: &self.state.holds,
                publication: &self.state.publication,
                bundle: &self.state.bundle,
                rotation: self.state.receive.rotation,
                protocols: &self.protocols,
                clock: self.env.clock.as_ref(),
                verified_service_ms: self.state.commit.highest_service_ms(),
                duty: self.duty_cursor(),
            },
            TakeCertUpdate {
                cert,
                taken,
                accepted,
                at,
            },
            |name| self.may_tell(name),
            &mut tx,
        ))
        .await?;
        self.commit(tx).await?;
        let state = &mut *self.state;
        staged.apply(CertTakeTarget {
            cursor: &mut state.cursor,
            holds: &mut state.holds,
            cert: &mut state.cert,
            bundle: &mut state.bundle,
            rotation: &mut state.receive.rotation,
            cert_refused: &mut state.cert_refused,
            pending_record: &mut state.pending_record,
            record: &mut state.record,
            renewal: &mut state.renewal,
            publication: &mut state.publication,
            events: &mut self.events,
        });
        self.renewed_since_base = true;
        // What a Dispatch refused under the earlier certificate goes again in the next flush.
        self.lanes.clear_refused();
        self.time_fresh_at = None;
        self.install_client(client);
        Ok(true)
    }

    /// Refuse a renewed certificate the app's protocols can't run with: the app keeps the
    /// certificate it presents, and a renewal held from `cert.put` that is `cert` goes, so
    /// no read takes it. The host is told once, by a duty event for every protocol, in the
    /// same commit as `cert/refused`, which names the certificate: a read that finds it
    /// again, listed in the own record another device put, refuses it with no second
    /// event. A later renewal is checked on its own.
    async fn refuse_cert(
        &mut self,
        cert: &AppCert,
        refusal: super::events::CertificateRefusal,
    ) -> Result<(), AppError> {
        let hash = pubky_dispatch_core::enc::b64(&cert.hash());
        let told = self.state.cert_refused.as_deref() == Some(hash.as_str());
        let held = self
            .kept_renewal()
            .is_some_and(|renewal| renewal.hash() == cert.hash());
        if told && !held {
            return Ok(());
        }
        let mut tx = self.tx()?;
        if held {
            tx.delete(key::CERT_RENEWAL)?;
        }
        if !told {
            tx.put(key::CERT_REFUSED, &hash)?;
            self.keep_duty(
                &mut tx,
                Duty::CertificateRefused {
                    issued_at: cert.issued_at(),
                    refusal,
                },
            )?;
        }
        self.commit(tx).await?;
        if held {
            self.state.renewal = None;
        }
        if !told {
            self.state.cert_refused = Some(hash);
        }
        Ok(())
    }

    /// The `app.put` batch. It is kept and may be sent again after the cursor moved on: a
    /// cursor move in it could take the service's cursor back, so it carries none (Dispatch
    /// spec 8.2).
    pub(crate) fn record_batch(&self, record: &SignedDoc) -> Result<Batch, AppError> {
        self.sign_ops(
            vec![(
                Vec::<Condition>::new(),
                OpKind::AppPut {
                    record: record.clone(),
                },
            )],
            None,
        )
    }

    /// Deliver what is owed of the record, then publish it (`own_record.rs`).
    pub(crate) async fn deliver_record(&mut self) -> Result<Publication, AppError> {
        let accepted = self.deliver_pending_record().await?;
        self.publish_owed(false, accepted).await
    }

    /// Send the kept `app.put` until answered; returns whether the Dispatch accepted a record
    /// in this call. A `409 conflict` naming a record of this app with an `updated_at` at or
    /// after this one's (another device's) is written again once, later than the held one
    /// (Dispatch spec 4.2). One naming no record that verifies answers a re-send of a batch
    /// the Dispatch applied and holds without its proofs (Dispatch wire 6.4 step 5), so the
    /// Dispatch's directory decides it: a directory that shows this very record makes it
    /// delivered; one that shows a later record of the app, which another device put after
    /// it, makes it superseded (Dispatch spec 4.2 "The later `updated_at` wins"). The kept
    /// record is then dropped, and the later record taken in the same commit as the newest
    /// the Dispatch accepted, and as the record the app presents when it carries the
    /// certificate the app presents: the app's next record builds on it, so this older body
    /// is never signed again over it. A later record carrying a renewal another device
    /// took is presented with that renewal when the newest `identity.json` lists it, and
    /// one under any other certificate is never taken ([`App::take_superseding`]).
    /// Otherwise it is refused, and nothing is noted or published. Once the Dispatch holds the record, an app that publishes owes it to the
    /// Homeserver, in the commit that records the answer.
    pub(crate) async fn deliver_pending_record(&mut self) -> Result<bool, AppError> {
        // What the send gate refuses waits, a kept record and this run's unsigned edits
        // alike: on a base left unread, or under a listed renewal the app refused, where
        // it is refused, and the read with it. A renewal the app takes builds it anew.
        if self.record_send_gate().is_err() {
            return Ok(false);
        }
        // Nor while the newest `identity.json` lists another certificate than the one the
        // app presents, which a kept record carries too, since a renewal taken signs it
        // anew: the Dispatch refuses it, and the renewal builds it anew (Dispatch spec 4.2,
        // "A kept record waits for its certificate").
        if other_listed_cert(
            &self.state.own_doc,
            &self.state.meta.app_id,
            &self.state.cert,
        )
        .is_some()
        {
            return Ok(false);
        }
        Box::pin(self.prepare_pending_members()).await?;
        let Some(pending) = self.state.pending_record.clone() else {
            return Ok(false);
        };
        let mut batch = Batch::from_body(pending.body)?;
        let result = self.submit(&batch).await;
        let held = match result {
            Ok(_) => None,
            Err(error) if error.code() == Some(ErrorCode::Conflict) => {
                // Before the base after a load is read nothing is built or dropped on a
                // conflict: its error is returned, and the batch stays kept as it is
                // (Dispatch spec 4.2, "The base after a load").
                if self.load_read_due() {
                    return Err(error);
                }
                let named = match &error {
                    AppError::Dispatch(ClientError::Dispatch { current, .. }) => current
                        .get("record")
                        .and_then(|value| SignedDoc::from_strict_value(value).ok())
                        .and_then(|doc| AppRecord::verify(&doc, &self.state.meta.identity).ok())
                        .filter(|record| !record.is_ahead(self.now())),
                    _ => None,
                };
                // Boxed: the directory read is rare, and would otherwise widen every future
                // that delivers a record.
                if named.is_none() {
                    match Box::pin(self.dispatch_holds(&batch)).await? {
                        Held::This => {}
                        Held::Later(later) => {
                            let (later, identity) = *later;
                            Box::pin(self.take_superseding(later, identity)).await?;
                            return Ok(false);
                        }
                        Held::Conflict(updated_at) => {
                            self.events.push(AppEvent::OwnRecordConflict { updated_at });
                            return Err(error);
                        }
                        Held::Other => return Err(error),
                    }
                }
                named
            }
            Err(error) => return Err(error),
        };
        if let Some(held) = held {
            let mine = AppRecord::verify(&self.state.record, &self.state.meta.identity)?;
            if held.cert().app_id() != self.state.meta.app_id {
                return Err(AppError::InvalidData(
                    "Dispatch wire 6.2: an app.put conflict naming another app's record".into(),
                ));
            }
            // Another device's record under this certificate: its members are built on.
            let mut body = NextBody::held(&self.state.record, &self.state.meta.identity)?;
            let mut changed = Vec::new();
            let mut displaced = BTreeMap::new();
            if held.cert().hash() == self.state.cert.hash() {
                let accepted = self
                    .state
                    .publication
                    .verified_accepted(&self.state.meta.identity)?;
                let accepted = accepted.as_ref().map(AppRecord::body);
                let built = body.over(accepted, &held, &self.protocols);
                body = built.body;
                changed = built.changed;
                displaced = built.displaced;
            }
            // The asks of members gone from it go before it is signed.
            let mut asks = Box::pin(self.record_expiries()).await?;
            let reader = self.reader();
            let edits = Box::pin(read_record_members(&reader, &self.protocols)).await?;
            let held_edits = Box::pin(self.hold_displaced(&displaced, None, &asks, &edits)).await?;
            let cleared = keep_asks(&mut asks, mine.body(), body.body(), &edits.members);
            edits.apply(&mut body);
            let previous = held.updated_at().max(mine.updated_at());
            let updated_at = Box::pin(self.next_record_time(previous)).await?;
            let record = self.sign_record_at(body, &asks, updated_at)?;
            batch = self.record_batch(record.signed())?;
            let mut tx = self.tx()?;
            if cleared {
                tx.put(key::RECORD_EXPIRIES, &asks)?;
            }
            stage_member_changed(self.duty_cursor(), changed, &mut tx)?;
            held_edits.put(&mut tx)?;
            stage_held_record_edits_duty(
                self.duty_cursor(),
                &self.protocols,
                &mut tx,
                &held_edits,
            )?;
            tx.delete(key::RECORD_MEMBERS)?;
            tx.put(key::RECORD, record.signed())?;
            let pending = PendingRecord {
                body: batch.body().to_vec(),
            };
            tx.put(key::PENDING_RECORD, &pending)?;
            self.commit(tx).await?;
            self.state.record = record.signed().clone();
            self.state.pending_record = Some(pending);
            self.submit(&batch).await?;
        }
        let delivered = delivered_record(&batch)?;
        let mut tx = self.tx()?;
        tx.put(key::CURSOR, &self.state.cursor)?;
        let accepted = self.note_accepted(delivered, &mut tx)?;
        self.commit(tx).await?;
        accepted.apply(&mut self.state.pending_record, &mut self.state.publication);
        Ok(true)
    }

    /// Drop the kept record that `later`, a record of the app the Dispatch holds, superseded,
    /// and take `later` in the same commit, as the newest record the Dispatch accepted and
    /// as the record the app presents, when it carries the certificate the app presents.
    /// Nothing is owed to the Homeserver for it: the device that put it publishes it, and
    /// the next check compares the copy with it.
    ///
    /// A `later` carrying a renewal another device took, whose `cert.put` the feed shows
    /// only as a stub once the record carries it, is taken with that certificate first, as
    /// after a restore (Dispatch spec 3.2 step 3): when `identity`, the own `identity.json`
    /// the same directory answer carried, or the newer one held, lists it, and it renews
    /// the certificate held under the app's own keys. It is presented as it is, so nothing
    /// is signed over it, also when the app already holds that renewal's `cert.put`.
    ///
    /// A `later` under any other certificate, which only a faulty Dispatch shows, is never
    /// taken: the kept record is dropped alone, nothing is noted as accepted, and nothing
    /// of it is published.
    async fn take_superseding(
        &mut self,
        later: AppRecord,
        identity: IdentityDoc,
    ) -> Result<(), AppError> {
        let me = self.state.meta.app_id;
        let newer = identity.version() > self.state.own_doc.version();
        let listed = if newer {
            identity.listed_cert(&me)
        } else {
            self.state.own_doc.listed_cert(&me)
        };
        let cert = later.cert();
        if cert.hash() != self.state.cert.hash()
            && listed == Some(cert.hash())
            && renews_own_cert(&self.state.keys, &self.state.cert, cert)
        {
            if !read_record_members(&self.reader(), &self.protocols)
                .await?
                .is_empty()
            {
                // Unsigned edits still belong to the certificate they were given for.
                // Judge them for this renewal before any signature can carry them.
                self.take_later(cert.clone(), later, None, true).await?;
                if newer {
                    self.take_own_copy(identity).await?;
                }
                return Ok(());
            }
            // Before the newer document is taken, which would sign a renewal the app holds
            // into the dropped body; and before the drop, so a crash between the two leaves
            // the kept record, whose re-send then finds the later record under the
            // certificate presented.
            self.take_cert(
                cert.clone(),
                Taken::AsIs(later.signed().clone()),
                None,
                None,
            )
            .await?;
        }
        if newer {
            self.take_own_copy(identity).await?;
        }
        let taken = later.cert().hash() == self.state.cert.hash();
        let signed = later.signed().clone();
        let (asks, edits) = if taken {
            (
                Some(self.record_expiries().await?),
                Some(read_record_members(&self.reader(), &self.protocols).await?),
            )
        } else {
            (None, None)
        };
        let mut tx = self.tx()?;
        tx.delete(key::PENDING_RECORD)?;
        let publication = if let (Some(asks), Some(edits)) = (asks, edits) {
            stage_record_taken_elsewhere(
                &self.reader(),
                &self.state.meta.identity,
                &self.state.record,
                &self.protocols,
                self.duty_cursor(),
                asks,
                &edits,
                &signed,
                false,
                &mut tx,
            )
            .await?;
            let publication = self.state.publication.adopt(signed.clone(), &mut tx)?;
            tx.put(key::RECORD, &signed)?;
            Some(publication)
        } else {
            None
        };
        self.commit(tx).await?;
        self.state.pending_record = None;
        if let Some(publication) = publication {
            self.state.record = signed;
            self.state.publication = publication;
        }
        Ok(())
    }

    /// Take a renewal another device of the app took (Dispatch wire 7.2 "How an own app reads
    /// it", spec 3.2 step 3): the own `identity.json` lists another certificate than the
    /// one the app presents, and the app holds no `cert.put` for it, which the feed showed
    /// only as a stub once that device's record carried it. Without it every write is
    /// refused `403 not_current`. Taken from the own record in the directory, as after a
    /// restore ([`App::take_listed_cert`]). Only a directory read tells whether that record
    /// carries it yet, so a look that doesn't find it, or fails, is made again at most every
    /// [`super::DOC_CACHE_MS`] while the listing lasts, and the read goes on; a refusal of
    /// the app's record write under the earlier certificate makes the next read look at
    /// once. `None` when no look was due or it failed.
    pub(crate) async fn take_renewal_listed_elsewhere(
        &mut self,
    ) -> Result<Option<Listed>, AppError> {
        let Some(listed) = other_listed_cert(
            &self.state.own_doc,
            &self.state.meta.app_id,
            &self.state.cert,
        ) else {
            return Ok(None);
        };
        let held = self.kept_renewal().is_some_and(|r| r.hash() == listed);
        if held || self.state.own_doc.lists_removed(&self.state.meta.app_id) {
            return Ok(None);
        }
        let now = self.now();
        if self
            .renewal_looked_ms
            .is_some_and(|at| now >= at && now - at < super::DOC_CACHE_MS)
        {
            return Ok(None);
        }
        // A look that fails, on the network or with an answer the app won't read, is paced
        // as one that found nothing, and the read goes on: only a record write is refused
        // under the earlier certificate, and the next look may find it.
        let found = match Box::pin(self.take_listed_cert()).await {
            Ok(found) => found,
            Err(error)
                if error.refused_or_failed() || matches!(error, AppError::InvalidData(_)) =>
            {
                self.renewal_looked_ms = Some(now);
                // The look may have failed after it took a newer own document, such as at
                // the key fetch an epoch rise makes while that document names another
                // service: the read stops at that document all the same.
                if self.not_current_here().is_some() {
                    return Ok(Some(Listed::NotCurrentHere));
                }
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        // Taking the directory can change both the listing and the certificate.
        self.renewal_looked_ms = other_listed_cert(
            &self.state.own_doc,
            &self.state.meta.app_id,
            &self.state.cert,
        )
        .map(|_| now);
        Ok(Some(found))
    }

    /// Deliver a record under the certificate the own `identity.json` lists, before the
    /// app's feed is read: after a restore whose key the service takes only then (Dispatch
    /// spec 3.2, 12.4; Dispatch wire 6.2). The service knows of a renewal before the
    /// Homeserver shows it (Dispatch wire 3.8), so its directory is read again first. The app
    /// may present the listed certificate already, its record not delivered when the backup
    /// was taken: that record goes as it is. An entry that doesn't verify is gone on over here,
    /// since the feed waits for the key ([`App::go_on_from_held_record`]). Otherwise the feed is
    /// looked through for the certificate's `cert.put` ([`App::look_at_next_page`]):
    /// nothing is passed or handed over. A look `budget` doesn't allow to finish goes on at the
    /// next read.
    pub(super) async fn take_listed_cert_ahead(
        &mut self,
        budget: &CallBudget,
    ) -> Result<Look, AppError> {
        let current = match self.base_unread_now() {
            Some(RecordBaseCause::EntryUnverified) => {
                Box::pin(self.go_on_from_held_record()).await?
            }
            _ => matches!(self.take_listed_cert().await?, Listed::Entry(_)),
        };
        if !current {
            return Ok(Look::NotCurrent);
        }
        if self.holds_listed_cert() {
            self.deliver_held_record().await?;
            return Ok(Look::Taken);
        }
        while self.may_read_page(budget) {
            if let Some(look) = self.look_at_next_page().await? {
                return Ok(look);
            }
        }
        Ok(Look::More)
    }

    /// [`App::take_listed_cert_ahead`] for a listing that waits for a scope key while the own
    /// `identity.json` lists another certificate than the one presented: the parts with the
    /// key may be made for that one, and no read reaches its `cert.put` before the listing
    /// (Dispatch wire 3.8 step 3). A look that ended without it, as for a renewal the
    /// protocols refuse, is made again after [`super::DOC_CACHE_MS`]; one with more to look
    /// through or that failed, at the next read.
    ///
    /// With `unknown_parts` the service holds parts for a certificate or a data epoch that the
    /// `identity.json` held doesn't name. The feed that brings a newer one waits as well, so the
    /// directory is read for it, as often ([`Look::More`] when it shows one). A directory read
    /// that failed is made again at the next read: no message comes in before the key.
    pub(super) async fn take_listed_cert_to_list(
        &mut self,
        unknown_parts: bool,
        budget: &CallBudget,
    ) -> Result<Look, AppError> {
        let now = self.now();
        if other_listed_cert(
            &self.state.own_doc,
            &self.state.meta.app_id,
            &self.state.cert,
        )
        .is_none()
        {
            let looked = self
                .renewal_looked_ms
                .is_some_and(|at| now >= at && now - at < super::DOC_CACHE_MS);
            if !unknown_parts || looked {
                return Ok(Look::NotThere);
            }
            let held = self.state.own_doc.version();
            if matches!(self.take_listed_cert().await?, Listed::NotCurrentHere) {
                return Ok(Look::NotCurrent);
            }
            self.renewal_looked_ms = Some(now);
            return Ok(if self.state.own_doc.version() > held {
                Look::More
            } else {
                Look::NotThere
            });
        }
        if self
            .renewal_sought_ms
            .is_some_and(|at| now >= at && now - at < super::DOC_CACHE_MS)
        {
            return Ok(Look::NotThere);
        }
        let look = Box::pin(self.take_listed_cert_ahead(budget)).await?;
        if look == Look::NotThere {
            self.renewal_sought_ms = Some(now);
        }
        Ok(look)
    }

    pub(super) fn holds_listed_cert(&self) -> bool {
        let listed = self.state.own_doc.listed_cert(&self.state.meta.app_id);
        listed == Some(self.state.cert.hash())
    }

    /// Deliver the record held as it is signed, once the base it builds on is known.
    async fn deliver_held_record(&mut self) -> Result<(), AppError> {
        self.record_base_known()?;
        if self.state.pending_record.is_none() {
            let record = AppRecord::verify(&self.state.record, &self.state.meta.identity)?;
            let mut tx = self.tx()?;
            let pending = self.stage_own_record(&record, &mut tx)?;
            self.commit(tx).await?;
            self.state.pending_record = Some(pending);
        }
        self.deliver_record().await?;
        Ok(())
    }

    /// What the Dispatch's directory shows it holds for this app, beside the record `batch`
    /// delivers (Dispatch spec 4.2): a record more than the clock tolerance ahead of the
    /// device clock is ignored, and a different body at the same `updated_at` is a conflict.
    async fn dispatch_holds(&mut self, batch: &Batch) -> Result<Held, AppError> {
        let record = delivered_record(batch)?;
        let mine = AppRecord::verify(&record, &self.state.meta.identity)?;
        let own = self.read_own_directory().await?;
        let Some(shown) = own.entry.record.into_verified() else {
            return Ok(Held::Other);
        };
        if shown.is_ahead(self.now()) {
            return Ok(Held::Other);
        }
        Ok(if shown.signed() == &record {
            Held::This
        } else {
            match shown.order(&mine) {
                RecordOrder::Later => Held::Later(Box::new((shown, own.directory.identity))),
                RecordOrder::Conflict => Held::Conflict(mine.updated_at()),
                RecordOrder::Same | RecordOrder::Earlier => Held::Other,
            }
        })
    }

    /// Build [`HeldEdits`] for what a record of the app displaced: the local members of
    /// `displaced`, when building over a service record without an accepted local base
    /// (Dispatch spec 4.2, 12.4), and `accepts`, the accepted kinds of a kept record that is
    /// dropped. One already held aside in the store, or with an unsigned edit in `pending`,
    /// is skipped: that edit is the newer one, and stays.
    async fn hold_displaced(
        &self,
        displaced: &BTreeMap<String, Option<Map<String, Value>>>,
        accepts: Option<Vec<String>>,
        asks: &RecordExpiries,
        pending: &RecordEdits,
    ) -> Result<HeldEdits, AppError> {
        if displaced.is_empty() && accepts.is_none() {
            return Ok(HeldEdits::default());
        }
        let (before, _) = HeldEdits::read(&self.reader(), &self.protocols).await?;
        let mut held = HeldEdits::default();
        for (name, member) in displaced {
            if pending.members.contains_key(name) || before.members.contains_key(name) {
                continue;
            }
            held.members.insert(
                name.clone(),
                HeldRecordEdit {
                    member: member.clone(),
                    expiry: asks.get(name).copied().unwrap_or(RecordExpiry::Never),
                    asked_renewal: false,
                },
            );
        }
        if before.accepts.is_none() && pending.changes.accepts.is_none() {
            held.accepts = accepts;
        }
        let (fit, _) = held.fit(&self.protocols);
        Ok(fit)
    }

    /// The listed certificate from the own record in the directory, when the own
    /// `identity.json` lists another certificate than the one the app presents and it holds
    /// no `cert.put` for it (Dispatch spec 3.2 step 3): taken only if the record is signed
    /// with the app's own signing key, and its certificate renews the one held and has the
    /// listed hash. The service holds that record, so nothing is delivered.
    ///
    /// It runs after a restore, whose own `identity.json` is the backup's: a renewal that
    /// another device of the app took since is listed only in a later one, and its
    /// `cert.put` shows as a stub once the record carries it. So the directory's own
    /// `identity.json` is taken first when it is newer, and the certificate it lists is the
    /// one checked (Dispatch spec 12.4 step 1 "Certificate"). A newer document that removes
    /// the app or names another generation is taken and nothing more is done here
    /// ([`Listed::NotCurrentHere`]): the read stops, or follows the provider change, and
    /// registers nothing at this Dispatch. Otherwise it returns the own entry the same directory
    /// shows ([`Listed::Entry`]).
    pub(crate) fn take_listed_cert(
        &mut self,
    ) -> crate::transport::BoxFuture<'_, Result<Listed, AppError>> {
        // Boxed, as `App::receive_inner` says: a read awaits it after a restore.
        Box::pin(async move {
            let own = self.read_own_directory().await?;
            self.take_directory_cert(own).await
        })
    }

    /// A directory can carry the newer identity-signed document that its head sends us
    /// to (Dispatch wire 7.1, 7.4.10). Both certificate readers stop at that document.
    pub(super) async fn read_own_directory(&mut self) -> Result<OwnDirectory, AppError> {
        let result = self.client.own_directory(&self.state.cert).await;
        let later = Box::pin(self.observe_own_answer()).await?;
        let own = self.take_answer(result, true).await?;
        if later.is_some_and(|generation| own.directory.identity.generation() != generation) {
            return Err(Self::later_generation_answer());
        }
        // Whichever step reads it first after a load, the key it shows is judged.
        self.check_shown_key(&own).await?;
        Ok(own)
    }

    /// Take a directory answer for the app's own entry: the newer own `identity.json` it
    /// carries, the base it settles and the certificate it lists ([`App::take_listed_cert`]).
    /// Whichever step read it, a load's own read, a restore's or a cause's re-read, a
    /// registration's or a renewal's look, an answer taken and classified resolves the base
    /// after a load, but for an entry that doesn't verify ([`App::base_after_load_taken`]; Dispatch spec 4.2, "The
    /// base after a load"), and its receive key is compared after a restore, unless it is there
    /// and doesn't verify ([`App::check_key_after_restore`]). One that names a change at the
    /// Dispatch resolves nothing.
    pub(super) async fn take_directory_cert(
        &mut self,
        own: OwnDirectory,
    ) -> Result<Listed, AppError> {
        let listed = self.take_directory_entry(own).await?;
        if let Listed::Entry(entry) = &listed {
            // The key first: until it is compared, the restore's rule holds the base.
            if !entry.receive_key.is_unreadable() {
                self.check_key_after_restore(entry.receive_key.verified())
                    .await?;
            }
            if self.base_after_load_taken().renewal_due {
                Box::pin(self.adopt_renewal(None)).await?;
            }
        }
        Ok(listed)
    }

    /// Take the newer own `identity.json` a directory answer carries. Whether the app is still
    /// current at this service.
    pub(super) async fn take_directory_identity(
        &mut self,
        directory: &Directory,
        head: &SignedHead,
    ) -> Result<bool, AppError> {
        let at = (head.generation == directory.identity.generation())
            .then_some((head.generation, head.seq));
        if directory.identity.version() > self.state.own_doc.version() {
            self.take_own_copy_with(
                directory.identity.clone(),
                at,
                Some(head.generation),
                |_| Ok(()),
            )
            .await?;
        }
        if self.not_current_here().is_some() {
            return Ok(false);
        }
        if head.generation > self.state.meta.generation {
            // The directory's document did not advance the held identity.
            return Err(Self::later_generation_answer());
        }
        Ok(true)
    }

    async fn take_directory_entry(
        &mut self,
        OwnDirectory {
            directory,
            head,
            entry,
        }: OwnDirectory,
    ) -> Result<Listed, AppError> {
        // Whether this answer settles the base, decided before anything it brings is taken.
        let settling = self.base_unsettled();
        if !self.take_directory_identity(&directory, &head).await? {
            return Ok(Listed::NotCurrentHere);
        }
        // Without one, the held record is the base.
        if let Some(shown) = entry.record.verified() {
            // Each answer while the base is unsettled, a retry's too.
            if settling {
                let aside = self.load_read_due();
                self.take_published_base(shown, aside, true).await?;
            }
            let at = (head.generation == directory.identity.generation())
                .then_some((head.generation, head.seq));
            Box::pin(self.take_entry_cert(shown, at, true)).await?;
        }
        // What the answer settles of the base, once any renewal its record carries is taken.
        if settling {
            Box::pin(self.settle_base(&entry)).await?;
        }
        Ok(Listed::Entry(entry))
    }

    /// Take the certificate the own `identity.json` lists for the app, from a kept renewal or
    /// from `shown`, the app's record in the same directory answer. `accepted` as in
    /// [`App::take_later`].
    async fn take_entry_cert(
        &mut self,
        shown: &AppRecord,
        at: Option<(u64, u64)>,
        accepted: bool,
    ) -> Result<(), AppError> {
        let Some(listed) = other_listed_cert(
            &self.state.own_doc,
            &self.state.meta.app_id,
            &self.state.cert,
        ) else {
            return Ok(());
        };
        let cert = shown.cert();
        let shown_carries_it =
            renews_own_cert(&self.state.keys, &self.state.cert, cert) && cert.hash() == listed;
        // A kept renewal not taken, as on a base left unread, may still be the one the
        // Dispatch's record carries; that record, when the answer shows it, goes first.
        if !shown_carries_it
            && self.kept_renewal().is_some_and(|r| r.hash() == listed)
            && self.adopt_renewal(at).await?
        {
            return Ok(());
        }
        if shown_carries_it {
            // The Dispatch holds that record: it is the newest it accepted, and the published
            // copy is checked against it. A record change kept under the earlier certificate
            // is signed anew under this one, later than both records, and delivered by the
            // read, as `adopt_renewal` builds on a kept one: sent as it is, it would be
            // refused for its certificate, and read as the app not current.
            // One the protocols can't run with is refused, and the app goes on with the
            // certificate it presents.
            Box::pin(self.take_later(cert.clone(), shown.clone(), at, accepted)).await?;
        }
        Ok(())
    }

    /// Whether the backup of a restore may hold an earlier certificate than the own
    /// `identity.json` lists. The app presents none to a counterparty until it knows (Dispatch
    /// spec 12.4 "Certificate"): from the restore's first read, which takes the listed one, or
    /// from the Homeserver, where the newest document lists the one held
    /// ([`App::refresh_identity`]). So an own Dispatch that gives no answer holds up nothing
    /// that is sent to others under a certificate still listed.
    pub(super) fn restored_cert_in_doubt(&self) -> bool {
        let confirmed = |read: &super::identity::Confirmed| {
            read.version == self.state.own_doc.version() && self.holds_listed_cert()
        };
        self.restore_read_due() && !self.identity.confirmed.as_ref().is_some_and(confirmed)
    }

    /// After a restore, settle from a directory answer whether the record the Dispatch holds
    /// for the app is a base the next record builds on (Dispatch spec 4.2). It is when the
    /// answer has no entry of the app, the held record being the base, or a record that carries
    /// the certificate the app presents, its own or an earlier one, compared with the held one
    /// already ([`App::take_published_base`]). It isn't for an entry that doesn't verify, for a
    /// record under a renewal the app refused, or for one under any other certificate: the
    /// cause is kept (`rbase`) and told once ([`AppEvent::RecordBaseUnread`]), in one commit,
    /// and no change of the record is signed or sent until an answer settles it
    /// ([`App::record_base_known`]) or the app goes on over an entry that doesn't verify
    /// ([`App::go_on_from_held_record`]). A cause that changes is told again. That the app went
    /// on is kept until an entry that verifies is read (`rentry`), so an answer without one, or
    /// with another that doesn't verify, doesn't make it go on again.
    ///
    /// The caller asks before the answer's other steps whether the base is to be settled
    /// ([`App::base_unsettled`]).
    pub(super) async fn settle_base(&mut self, shown: &OwnEntry) -> Result<(), AppError> {
        let protocols = &self.protocols;
        let (cause, entry) = next_base_state(
            &self.state.cert,
            shown,
            self.current_kid(),
            self.state.unread_entry,
            |cert| protocols.certificate_refusal(cert).is_some(),
        );
        self.renewed_since_base = false;
        if cause == self.state.base_unread && entry == self.state.unread_entry {
            return Ok(());
        }
        let mut tx = self.tx()?;
        match cause {
            Some(cause) => {
                tx.put(key::RECORD_BASE, &cause)?;
                if self.state.base_unread != Some(cause) {
                    self.keep_duty(&mut tx, Duty::RecordBaseUnread { cause })?;
                }
            }
            None => tx.delete(key::RECORD_BASE)?,
        }
        match &entry {
            Some(entry) => tx.put(key::UNREAD_ENTRY, entry)?,
            None => tx.delete(key::UNREAD_ENTRY)?,
        }
        self.commit(tx).await?;
        self.state.base_unread = cause;
        self.state.unread_entry = entry;
        Ok(())
    }
}

/// What a directory answer after a restore settles of the base (`STATE.md`, "The restored
/// base"): `shown`, the app's entry in the answer; `presented`, the certificate the app
/// presents; `refused`, whether the protocols refuse a certificate now. No entry, or a
/// record that carries the certificate presented (it or an earlier one with its keys) in an
/// entry that verifies, leaves no cause. A renewal of the presented certificate, with its
/// keys, that the protocols refuse is judged from that certificate at every answer.
pub(super) fn base_cause(
    presented: &AppCert,
    shown: &OwnEntry,
    refused: impl Fn(&AppCert) -> bool,
) -> Option<RecordBaseCause> {
    match shown.record.verified() {
        Some(record) if record.carries(presented) => {}
        Some(record) if is_renewal(presented, record.cert()) && refused(record.cert()) => {
            return Some(RecordBaseCause::CertificateRefused);
        }
        Some(_) => return Some(RecordBaseCause::OtherCertificate),
        None => {}
    }
    (!shown.verifies()).then_some(RecordBaseCause::EntryUnverified)
}

/// Whether a renewal `renewal` of the certificate presented is built over `shown`, the
/// app's record at the Dispatch, while the base is unread (`STATE.md`, "The restored
/// base"): its content is the app's own, under a later certificate with its keys, and it
/// carries `renewal`, so the record built for `renewal` settles the base at the next
/// read. Over one under a later certificate than `renewal` it would stay unread, and the
/// record built would never go: nothing is built.
pub(super) fn builds_over(presented: &AppCert, shown: &AppRecord, renewal: &AppCert) -> bool {
    is_renewal(presented, shown.cert()) && shown.carries(renewal)
}

/// What the Dispatch's directory shows for the app, beside a kept `app.put`'s record.
enum Held {
    /// That very record, byte for byte.
    This,
    /// A record of the app with a later `updated_at`, verified for the identity and the
    /// App ID as every directory entry is, with the own `identity.json` the same answer
    /// carried.
    Later(Box<(AppRecord, IdentityDoc)>),
    /// A different record of the app with the same `updated_at` (Dispatch spec 4.2).
    Conflict(u64),
    /// Another record, one ahead of the clock tolerance, or none.
    Other,
}

/// What [`App::take_listed_cert`] found.
pub(crate) enum Listed {
    /// The app is current here, with its own entry: both parts are missing while the service
    /// has none.
    Entry(Box<OwnEntry>),
    /// The newest own `identity.json` removes the app or names another generation.
    NotCurrentHere,
}

/// How a look for the certificate the own `identity.json` lists for the app ended
/// ([`App::take_listed_cert_ahead`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Look {
    /// The app holds it, and delivered its record under it.
    Taken,
    /// The feed shows none that the app can take.
    NotThere,
    /// The next read has more to look through, or begins anew with what this one was shown.
    More,
    /// The newest own `identity.json` removes the app or names another generation.
    NotCurrent,
}

/// The record a kept `app.put` batch delivers.
pub(crate) fn delivered_record(batch: &Batch) -> Result<SignedDoc, AppError> {
    batch
        .ops()
        .iter()
        .find_map(|op| match &op.body().kind {
            OpKind::AppPut { record } => Some(record.clone()),
            _ => None,
        })
        .ok_or_else(|| AppError::InvalidData("a kept app.put batch carries no record".into()))
}

/// The record [`App::take_cert`] presents with the certificate it takes.
enum Taken {
    /// The record held, signed here under that certificate ([`App::judge_for_cert`]).
    Judged(Judged),
    /// One another device signed, presented as it is: that device's protocols gave its
    /// members ([`stage_record_taken_elsewhere`]).
    AsIs(SignedDoc),
}

/// [`App::judge_for_cert`]: the record, its `app.put`, the asks it was signed with, and the
/// protocols whose member it dropped.
pub(super) struct Judged {
    record: SignedDoc,
    pending: PendingRecord,
    asks: RecordExpiries,
    dropped: Vec<String>,
    /// The registered protocols whose member held is another, gone or new in it.
    changed: Vec<String>,
    /// Local members displaced without an accepted base, held aside for their owners.
    held_edits: HeldEdits,
}

/// Keep in `asks` only those of members `built` carries, and those whose member `held`
/// lacked already, plus the asks paired with unsigned edits; returns whether any went.
fn keep_asks(
    asks: &mut RecordExpiries,
    held: &AppRecordBody,
    built: &AppRecordBody,
    members: &RecordMembers,
) -> bool {
    let before = asks.len();
    asks.retain(|name, _| {
        members.contains_key(name)
            || built.protocols.contains_key(name)
            || !held.protocols.contains_key(name)
    });
    asks.len() != before
}

/// The member changes the read after a load took out of the feed's order (`mchgo`): told at
/// the feed item that delivered `record`, or once a read reaches the feed's end without
/// meeting it (Dispatch spec 4.2, "The base after a load"; 8.3).
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct OwedMemberChanges {
    /// The record taken.
    pub(crate) record: SignedDoc,
    /// The protocols owed its change, each once.
    pub(crate) names: Vec<String>,
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pubky_dispatch_core::ident::Policy;
    use pubky_dispatch_core::keys::IdentityKey;
    use pubky_dispatch_core::message::Message;
    use pubky_dispatch_core::records::AppCertBody;

    use super::*;
    use crate::app::events::EPOCH_LEN;
    use crate::app::order::FeedEpoch;
    use crate::app::protocol::{
        LocalWrite, MissedEntries, Protocol, ReceivedMessage, ResendNeeded, StoreFailure,
    };
    use crate::app::records::Collection;
    use crate::app::session::StoreSession;
    use crate::app::state::DutyEpoch;
    use crate::client::answers::EntryPart;
    use crate::clock::TestClock;
    use crate::error::StoreError;
    use crate::store::{Fault, FaultStore, MemoryStore, StateStore, StoreHandle};

    struct RenewProto(Collection);
    impl Protocol for RenewProto {
        fn name(&self) -> String {
            "sample".into()
        }
        fn has_keys(&self, _: &str) -> bool {
            true
        }
        fn sent_between_own_apps(&self, _: &str) -> bool {
            false
        }
        fn check_scopes(&self, _: &Message, _: &AppCert, _: &AppCert) -> Result<(), String> {
            Ok(())
        }
        fn accepts(&self, _: &AppCert) -> Vec<String> {
            Vec::new()
        }
        fn check_body(&self, _: &ReceivedMessage) -> Result<(), String> {
            Ok(())
        }
        fn resend_needed(&self, _: &ResendNeeded) -> Result<Vec<LocalWrite>, StoreFailure> {
            Ok(Vec::new())
        }
        fn missed(&self, _: &MissedEntries) -> Result<Vec<LocalWrite>, StoreFailure> {
            Ok(Vec::new())
        }
        fn collections(&self) -> Vec<Collection> {
            vec![self.0.clone()]
        }
    }

    #[tokio::test]
    async fn test_renewal_note_from_feed_plan_and_settle_base_decision() {
        let id_key = IdentityKey::from_secret([61; 32]);
        let app_keys = AppKeys::from_secrets([62; 32], [63; 32]);
        let c1 = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample-a".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let c2 = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample-b".into()],
                &[Permission::ListsRead],
                200,
                20_000,
            ),
        )
        .unwrap();
        let c3 = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample-b".into()],
                &[Permission::ListsRead],
                300,
                30_000,
            ),
        )
        .unwrap();

        // 1. `KeptRenewal::note_from_feed`: ignores non-renewal c1, arms reload and defers
        // `RenewalSeen` via `tx.report` so dropped or failed commits emit nothing and force
        // reload, then keeps c2, ignores duplicate c2, and upgrades to c3 on commit.
        let backing = Arc::new(MemoryStore::new());
        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            "client/rn".to_owned(),
        );
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [6; EPOCH_LEN],
        };
        let mut slot = None;

        // Non-renewal leaves slot, tx, reload, and events untouched.
        let mut tx = session.tx();
        KeptRenewal::note_from_feed(
            &mut slot,
            &id_key.public(),
            &c1,
            c1.signed(),
            (1, 1),
            &mut tx,
        )
        .unwrap();
        assert!(slot.is_none());
        assert!(tx.is_empty());
        assert!(tx.reports_is_empty());
        drop(tx);
        assert!(!session.needs_reload());
        assert!(events.pending().is_empty());

        // Dropped uncommitted tx arms reload and emits no `RenewalSeen`.
        let mut dropped_tx = session.tx();
        KeptRenewal::note_from_feed(
            &mut slot,
            &id_key.public(),
            &c1,
            c2.signed(),
            (1, 2),
            &mut dropped_tx,
        )
        .unwrap();
        assert_eq!(slot.as_ref().unwrap().cert.hash(), c2.hash());
        drop(dropped_tx);
        assert!(session.needs_reload());
        assert!(events.pending().is_empty());
        assert!(!session.reader().exists(key::CERT_RENEWAL).await.unwrap());

        // Failed commit also leaves reload armed, store clean, and emits no `RenewalSeen`.
        slot = None;
        session.clear_reloaded();
        let mut fail_tx = session.tx();
        KeptRenewal::note_from_feed(
            &mut slot,
            &id_key.public(),
            &c1,
            c2.signed(),
            (1, 2),
            &mut fail_tx,
        )
        .unwrap();
        let err = session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(fail_tx)
            .await
            .unwrap_err();
        assert_eq!(err, AppError::Store(StoreError::Unavailable));
        assert!(session.needs_reload());
        assert!(events.pending().is_empty());
        assert!(!session.reader().exists(key::CERT_RENEWAL).await.unwrap());

        // Reload + healthy commit persists `CERT_RENEWAL` and delivers `RenewalSeen` once.
        slot = None;
        session.clear_reloaded();
        let mut ok_tx = session.tx();
        KeptRenewal::note_from_feed(
            &mut slot,
            &id_key.public(),
            &c1,
            c2.signed(),
            (1, 2),
            &mut ok_tx,
        )
        .unwrap();
        session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(ok_tx)
            .await
            .unwrap();
        assert!(!session.needs_reload());
        assert_eq!(slot.as_ref().unwrap().cert.hash(), c2.hash());
        assert!(session.reader().exists(key::CERT_RENEWAL).await.unwrap());
        assert_eq!(events.take_report(), vec![AppEvent::RenewalSeen]);

        // Duplicate c2 is ignored; newer c3 upgrades and reports once committed.
        let mut tx_dup = session.tx();
        KeptRenewal::note_from_feed(
            &mut slot,
            &id_key.public(),
            &c1,
            c2.signed(),
            (1, 3),
            &mut tx_dup,
        )
        .unwrap();
        assert!(tx_dup.is_empty());
        assert!(tx_dup.reports_is_empty());
        KeptRenewal::note_from_feed(
            &mut slot,
            &id_key.public(),
            &c1,
            c3.signed(),
            (1, 4),
            &mut tx_dup,
        )
        .unwrap();
        assert_eq!(slot.as_ref().unwrap().cert.hash(), c3.hash());
        session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(tx_dup)
            .await
            .unwrap();
        assert_eq!(events.take_report(), vec![AppEvent::RenewalSeen]);

        // 2. `RenewalPlan::compute`: c1 -> c2 widens `sample-b`, reduces `sample-a`, adds ListsRead, keeps c3.
        let coll = Collection::new("sample", Policy::new("sample-b", &["sample-b"]));
        let protocols = ProtocolSet::new(vec![Arc::new(RenewProto(coll))]).unwrap();
        let plan = RenewalPlan::compute(&c1, &c2, Some(&c3), &protocols);
        assert!(plan.widened);
        assert!(plan.scope_reduced);
        assert!(plan.lists_read_added);
        assert!(plan.keep_renewal);

        // 3. `stage_record_taken_elsewhere` (hold=true) + `stage_owed_member_changes_at` wait/release.
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/rn", store.clone());
        let duty = DutyCursor::new(
            1,
            DutyEpoch {
                epoch: [6; EPOCH_LEN],
            },
        );
        let mut r1_body = AppRecordBody::new(&c1, Vec::new(), 1_000);
        r1_body.protocols.insert("sample".into(), Map::new());
        let r1 = AppRecord::sign(&app_keys, r1_body).unwrap();
        let r2 = AppRecord::sign(&app_keys, AppRecordBody::new(&c1, Vec::new(), 2_000)).unwrap();
        let mut asks = RecordExpiries::new();
        asks.insert("sample".into(), RecordExpiry::At(9_000));
        let mut tx = Tx::new("client/rn");
        stage_record_taken_elsewhere(
            &reader,
            &id_key.public(),
            r1.signed(),
            &protocols,
            duty,
            asks,
            &RecordEdits::default(),
            r2.signed(),
            true,
            &mut tx,
        )
        .await
        .unwrap();
        assert_eq!(tx.pending_state(key::RECORD_EXPIRIES), Some(true));
        assert_eq!(tx.pending_state(key::MEMBER_CHANGES_OWED), Some(true));
        tx.commit(&store).await.unwrap();

        let mut tx = Tx::new("client/rn");
        assert!(
            stage_owed_member_changes_at(
                &reader,
                &protocols,
                |_| false,
                duty,
                r2.signed(),
                &mut tx
            )
            .await
            .unwrap()
        );
        assert!(tx.is_empty());
        assert!(
            !stage_owed_member_changes_at(
                &reader,
                &protocols,
                |_| true,
                duty,
                r2.signed(),
                &mut tx
            )
            .await
            .unwrap()
        );
        assert_eq!(tx.pending_state(key::MEMBER_CHANGES_OWED), Some(false));
        assert!(tx.staged_next_duty().is_some());

        // 4. `next_base_state`: unverified entry records UnreadEntry, verified clears both.
        let unverified = OwnEntry {
            record: EntryPart::Unreadable,
            record_ms: None,
            receive_key: EntryPart::Missing,
            key_n: None,
        };
        let (cause, entry) = next_base_state(&c1, &unverified, Some([1; 8]), None, |_| false);
        assert_eq!(cause, Some(RecordBaseCause::EntryUnverified));
        assert_eq!(
            entry,
            Some(UnreadEntry {
                kid: Some([1; 8]),
                went_on: false
            })
        );
        let verified = OwnEntry {
            record: EntryPart::Verified(r1),
            record_ms: Some(1_000),
            receive_key: EntryPart::Missing,
            key_n: None,
        };
        let (cause2, entry2) = next_base_state(&c1, &verified, Some([1; 8]), entry, |_| false);
        assert_eq!(cause2, None);
        assert_eq!(entry2, None);
    }

    #[tokio::test]
    async fn test_stage_take_cert_failed_commit_and_apply_without_app() {
        let id_key = IdentityKey::from_secret([81; 32]);
        let app_keys = AppKeys::from_secrets([82; 32], [83; 32]);
        let c1 = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample-a".into()],
                &[Permission::ClaimsWrite],
                100,
                10_000,
            ),
        )
        .unwrap();
        let c2 = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample-b".into()],
                &[Permission::ListsRead],
                200,
                20_000,
            ),
        )
        .unwrap();
        let coll = Collection::new("sample", Policy::new("sample-b", &["sample-b"]));
        let protocols = ProtocolSet::new(vec![Arc::new(RenewProto(coll))]).unwrap();
        let meta = Meta {
            identity: id_key.public(),
            app_id: c1.app_id(),
            origin: "https://own.example".into(),
            service_key: [84; 32],
            generation: 1,
        };
        let r1 = AppRecord::sign(&app_keys, AppRecordBody::new(&c1, Vec::new(), 1_000)).unwrap();
        let r2 = AppRecord::sign(&app_keys, AppRecordBody::new(&c2, Vec::new(), 2_000)).unwrap();

        let mut cursor = Cursor {
            generation: 1,
            seq: 4,
            ..Cursor::default()
        };
        let mut holds = DeletionHolds::default();
        let mut cert = c1.clone();
        let mut bundle = BundleState {
            full_requested_ms: Some(1_500),
            ..BundleState::default()
        };
        let mut rotation = Rotation::default();
        let mut cert_refused = Some("old-refused".to_owned());
        let mut pending_record = None;
        let mut record = r1.signed().clone();
        let mut renewal = Some(KeptRenewal {
            cert: c2.clone(),
            at: (1, 9),
        });
        let mut publication = RecordPublication::default();

        let ns = "client/take-cert";
        let seed_backing = || {
            let mut seed = Tx::new(ns);
            seed.put(key::CERT, c1.signed()).unwrap();
            seed.put(key::RECORD, r1.signed()).unwrap();
            seed.put(key::BUNDLE, &bundle).unwrap();
            seed.put(key::ROTATION, &rotation).unwrap();
            seed.put(key::CERT_REFUSED, &"old-refused").unwrap();
            renewal.as_ref().unwrap().keep(&mut seed).unwrap();
            seed.put(super::super::admission::LISTS_AT, &10u64).unwrap();
            seed.put(super::super::recovery::lists::WAITS, &10u64)
                .unwrap();
            seed
        };
        let backing = Arc::new(MemoryStore::new());
        seed_backing()
            .commit(&StoreHandle::inline(
                Arc::clone(&backing) as Arc<dyn StateStore>
            ))
            .await
            .unwrap();

        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            ns.to_owned(),
        );
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [18; EPOCH_LEN],
        };
        let clock = TestClock::new(5_000);

        let make_judged = || {
            Taken::Judged(Judged {
                record: r2.signed().clone(),
                pending: PendingRecord {
                    body: b"app-put".to_vec(),
                },
                asks: RecordExpiries::new(),
                dropped: vec!["sample".into()],
                changed: vec!["sample".into()],
                held_edits: HeldEdits::default(),
            })
        };

        // 1. Failed commit (`FailBefore`) arms reload and leaves memory, events, and backing
        // store unchanged.
        let mut fail_tx = session.tx();
        let _staged = stage_take_cert(
            &session.reader(),
            TakeCertInput {
                meta: &meta,
                current_cert: &cert,
                kept_renewal: renewal.as_ref().map(|r| &r.cert),
                current_record: &record,
                cursor,
                recovery_from: None,
                holds: &holds,
                publication: &publication,
                bundle: &bundle,
                rotation,
                protocols: &protocols,
                clock: &clock,
                verified_service_ms: 4_000,
                duty: DutyCursor::new(next_duty, duty_epoch),
            },
            TakeCertUpdate {
                cert: c2.clone(),
                taken: make_judged(),
                accepted: Some(r2.signed().clone()),
                at: Some((1, 9)),
            },
            |_| false,
            &mut fail_tx,
        )
        .await
        .unwrap();
        let err = session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(fail_tx)
            .await
            .unwrap_err();
        assert_eq!(err, AppError::Store(StoreError::Unavailable));
        assert!(session.needs_reload());
        assert_eq!(cert.hash(), c1.hash());
        assert_eq!(bundle.full_requested_ms, Some(1_500));
        assert!(!rotation.due_now);
        assert!(cert_refused.is_some());
        assert!(pending_record.is_none());
        assert!(renewal.is_some());
        assert!(events.pending().is_empty());
        assert_eq!(
            session
                .reader()
                .get::<SignedDoc>(key::CERT)
                .await
                .unwrap()
                .as_ref(),
            Some(c1.signed())
        );
        assert!(session.reader().exists(key::CERT_REFUSED).await.unwrap());
        assert!(
            !session
                .reader()
                .exists(super::super::writer_certs::REPLACED_CERT)
                .await
                .unwrap()
        );

        // 2. Lost-ack commit (`FailAfter(1)` -> `StoreError::Unknown`) on an independent seeded
        // FaultStore arms reload without mutating memory or delivering events, while persisting
        // every staged update atomically for a fresh durable reload.
        let lost_backing = Arc::new(MemoryStore::new());
        seed_backing()
            .commit(&StoreHandle::inline(
                Arc::clone(&lost_backing) as Arc<dyn StateStore>
            ))
            .await
            .unwrap();
        let lost_fault = Arc::new(FaultStore::new(
            Arc::clone(&lost_backing) as Arc<dyn StateStore>,
            Fault::FailAfter(1),
        ));
        let mut lost_session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&lost_fault) as Arc<dyn StateStore>),
            ns.to_owned(),
        );
        let mut lost_events = EventDelivery::default();
        let mut lost_next_duty = 1u64;
        let mut lost_tx = lost_session.tx();
        let _staged = stage_take_cert(
            &lost_session.reader(),
            TakeCertInput {
                meta: &meta,
                current_cert: &cert,
                kept_renewal: renewal.as_ref().map(|r| &r.cert),
                current_record: &record,
                cursor,
                recovery_from: None,
                holds: &holds,
                publication: &publication,
                bundle: &bundle,
                rotation,
                protocols: &protocols,
                clock: &clock,
                verified_service_ms: 4_000,
                duty: DutyCursor::new(lost_next_duty, duty_epoch),
            },
            TakeCertUpdate {
                cert: c2.clone(),
                taken: make_judged(),
                accepted: Some(r2.signed().clone()),
                at: Some((1, 9)),
            },
            |_| false,
            &mut lost_tx,
        )
        .await
        .unwrap();
        let err = lost_session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut lost_next_duty,
                duty_epoch,
                &mut lost_events,
            )
            .commit(lost_tx)
            .await
            .unwrap_err();
        assert_eq!(err, AppError::Store(StoreError::Unknown));
        assert!(lost_session.needs_reload());
        assert_eq!(cert.hash(), c1.hash());
        assert!(pending_record.is_none());
        assert!(lost_events.pending().is_empty());
        assert_eq!(
            lost_session
                .reader()
                .get::<SignedDoc>(key::CERT)
                .await
                .unwrap()
                .as_ref(),
            Some(c2.signed())
        );
        assert_eq!(
            lost_session
                .reader()
                .get::<SignedDoc>(key::RECORD)
                .await
                .unwrap()
                .as_ref(),
            Some(r2.signed())
        );
        assert_eq!(
            lost_session
                .reader()
                .get::<BundleState>(key::BUNDLE)
                .await
                .unwrap()
                .unwrap()
                .full_requested_ms,
            None
        );
        assert!(
            lost_session
                .reader()
                .get::<Rotation>(key::ROTATION)
                .await
                .unwrap()
                .unwrap()
                .due_now
        );
        assert!(
            lost_session
                .reader()
                .get::<PendingRecord>(key::PENDING_RECORD)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            lost_session
                .reader()
                .get::<u64>(key::DUTY_NEXT)
                .await
                .unwrap(),
            Some(2)
        );
        assert!(
            !lost_session
                .reader()
                .exists(key::CERT_RENEWAL)
                .await
                .unwrap()
        );

        // 3. Healthy retry on the untouched `FailBefore` backing store commits once with
        // `next_duty = 1`, updates memory via `apply`, and emits `MemberChanged` followed by
        // `CertificateTaken` and `MemberDropped`.
        session.clear_reloaded();
        let mut ok_tx = session.tx();
        let staged = stage_take_cert(
            &session.reader(),
            TakeCertInput {
                meta: &meta,
                current_cert: &cert,
                kept_renewal: renewal.as_ref().map(|r| &r.cert),
                current_record: &record,
                cursor,
                recovery_from: None,
                holds: &holds,
                publication: &publication,
                bundle: &bundle,
                rotation,
                protocols: &protocols,
                clock: &clock,
                verified_service_ms: 4_000,
                duty: DutyCursor::new(next_duty, duty_epoch),
            },
            TakeCertUpdate {
                cert: c2.clone(),
                taken: make_judged(),
                accepted: Some(r2.signed().clone()),
                at: Some((1, 9)),
            },
            |_| false,
            &mut ok_tx,
        )
        .await
        .unwrap();
        session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(ok_tx)
            .await
            .unwrap();
        staged.apply(CertTakeTarget {
            cursor: &mut cursor,
            holds: &mut holds,
            cert: &mut cert,
            bundle: &mut bundle,
            rotation: &mut rotation,
            cert_refused: &mut cert_refused,
            pending_record: &mut pending_record,
            record: &mut record,
            renewal: &mut renewal,
            publication: &mut publication,
            events: &mut events,
        });

        assert_eq!(cert.hash(), c2.hash());
        assert_eq!(record, *r2.signed());
        assert_eq!(bundle.full_requested_ms, None);
        assert!(rotation.due_now);
        assert_eq!(cert_refused, None);
        assert!(pending_record.is_some());
        assert!(renewal.is_none());
        assert_eq!(publication.accepted(), Some(r2.signed()));
        assert!(!session.reader().exists(key::CERT_REFUSED).await.unwrap());
        assert!(
            !session
                .reader()
                .exists(super::super::admission::LISTS_AT)
                .await
                .unwrap()
        );
        assert!(
            !session
                .reader()
                .exists(super::super::recovery::lists::WAITS)
                .await
                .unwrap()
        );
        assert!(
            session
                .reader()
                .exists(super::super::writer_certs::REPLACED_CERT)
                .await
                .unwrap()
        );
        let due = super::super::records::list_due_in(&session.reader(), &Tx::new(ns))
            .await
            .unwrap();
        assert_eq!(due.at("sample"), Some(Some((1, 9))));
        let delivered = events.take_report();
        assert_eq!(delivered.len(), 3);
        assert!(matches!(
            &delivered[0],
            AppEvent::MemberChanged { protocol, .. } if protocol == "sample"
        ));
        assert_eq!(delivered[1], AppEvent::CertificateTaken { issued_at: 200 });
        assert_eq!(
            delivered[2],
            AppEvent::MemberDropped {
                issued_at: 200,
                protocol: "sample".into(),
            }
        );
    }
}
