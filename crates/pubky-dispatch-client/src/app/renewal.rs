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
use pubky_dispatch_core::ops::{Condition, OpKind};
use pubky_dispatch_core::records::{
    AppCert, AppRecord, AppRecordBody, IdentityDoc, RecordOrder, is_renewal,
};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::events::{AppEvent, Duty, RecordBaseCause};
use super::next_body::{CertBody, NextBody};
use super::own_record::{RecordExpiries, RecordExpiry};
use super::record_members::{HeldEdits, HeldRecordEdit, RecordEdits, RecordMembers};
use super::state::{PendingRecord, Tx, UnreadEntry, key};
use super::{App, AppError, CallBudget, Publication};
use crate::client::Batch;
use crate::client::answers::{Directory, OwnDirectory, OwnEntry};
use crate::error::ClientError;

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
}

impl super::AppState {
    /// A different listed certificate makes record work wait (Dispatch spec 4.2).
    /// An absent listing is not a renewal. A different hash alone does not prove one.
    pub(super) fn other_listed_cert(&self) -> Option<[u8; 32]> {
        self.own_doc
            .listed_cert(&self.meta.app_id)
            .filter(|listed| *listed != self.cert.hash())
    }

    /// A record from another device must renew the certificate presented here
    /// and match the keys this installation actually holds (Dispatch wire 3.8).
    fn renews_own_cert(&self, cert: &AppCert) -> bool {
        cert.signing_key() == self.keys.signing_public()
            && cert.bundle_key() == self.keys.bundle_public()
            && is_renewal(&self.cert, cert)
    }
}

impl App {
    pub(super) fn kept_renewal(&self) -> Option<&AppCert> {
        self.state.renewal.as_ref().map(|kept| &kept.cert)
    }

    /// A `cert.put` for this app seen in the feed: kept if it renews the certificate the
    /// app presents (the same App ID, signing key and bundle key, a later `issued_at`).
    pub(crate) fn note_renewal(
        &mut self,
        signed: &SignedDoc,
        at: (u64, u64),
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        if let Some(cert) = self.renewal_from_feed(signed) {
            let renewal = KeptRenewal { cert, at };
            renewal.keep(tx)?;
            self.state.renewal = Some(renewal);
            self.events.push(AppEvent::RenewalSeen);
        }
        Ok(())
    }

    pub(super) fn renewal_from_feed(&self, signed: &SignedDoc) -> Option<AppCert> {
        let cert = AppCert::verify(signed, &self.state.meta.identity).ok()?;
        let newer_than_kept = self
            .kept_renewal()
            .is_none_or(|kept| cert.issued_at() > kept.issued_at());
        (is_renewal(&self.state.cert, &cert) && newer_than_kept).then_some(cert)
    }

    /// Take the kept renewal once the own `identity.json` lists it, and deliver the record
    /// carrying it. Returns whether the certificate changed.
    pub(crate) fn adopt_renewal(
        &mut self,
        at: Option<(u64, u64)>,
    ) -> crate::transport::BoxFuture<'_, Result<bool, AppError>> {
        // Boxed, as `App::receive_inner` says: every read awaits it.
        Box::pin(self.adopt_renewal_body(at))
    }

    async fn adopt_renewal_body(&mut self, at: Option<(u64, u64)>) -> Result<bool, AppError> {
        let Some(renewal) = self.state.renewal.clone() else {
            return Ok(false);
        };
        self.take_listed_renewal(renewal.cert, at.unwrap_or(renewal.at))
            .await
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
        // After a restore nothing is built for it before the read's check. On a base a read
        // left unread nothing is built either, but for a record under a renewal the app
        // refused: what it holds is read, only its certificate isn't one the app can
        // present, so the record for this renewal is built over it, which settles the
        // base at the next read. Any other cause waits for the read that settles it.
        if self.restore_read_due() {
            return Ok(false);
        }
        // Nor after a load before its base is resolved: the next record builds on the record
        // the Dispatch holds, which isn't read yet (Dispatch spec 4.2, "The base after a
        // load"); it is taken once that answer is ([`App::base_after_load_taken`]).
        if self.load_read_due() {
            return Ok(false);
        }
        let over = match self.base_unread_now() {
            None => None,
            // A record under a renewal of the certificate presented, with its keys, holds
            // the app's own content: one its protocols refuse, or one they accept now and
            // no longer listed. This renewal's record is built over it.
            Some(RecordBaseCause::CertificateRefused | RecordBaseCause::OtherCertificate) => {
                // Boxed, as in `App::take_directory_cert`.
                match Box::pin(self.shown_record()).await? {
                    Some(shown) if builds_over(&self.state.cert, &shown, &renewal) => {
                        Some(Box::new(shown))
                    }
                    _ => return Ok(false),
                }
            }
            Some(RecordBaseCause::EntryUnverified) => return Ok(false),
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
        match self.shown_record().await {
            Ok(shown) => Ok(shown.filter(|record| record.cert().hash() == cert.hash())),
            // Before the registration at a new service.
            Err(error) if self.holds_no_record(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The own record the Dispatch's directory holds, when it verifies.
    async fn shown_record(&mut self) -> Result<Option<AppRecord>, AppError> {
        let own = self.read_own_directory().await?;
        Ok(own.entry.record.into_verified())
    }

    /// Take `cert` with `later`, the record of the app the Dispatch holds under it, another
    /// device's: as it is ([`App::took_elsewhere`]), or, with a record change kept here,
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
        let record =
            if self.state.pending_record.is_some() || !self.record_members().await?.is_empty() {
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
            self.record_base_known()?;
            self.load_base_known()?;
        }
        let asks = self.record_expiries().await?;
        let edits = self.record_members().await?;
        let updated_at = self.next_record_time(previous).await?;
        let max_age = self.state.own_doc.record_max_age_ms();
        let held = NextBody::held(&self.state)?;
        let accepted = self.state.verified_accepted_record()?;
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
        let expires_at = self.resolve_record_expiries(&judging.asks, updated_at)?;
        let record = judging
            .body
            .sign(&self.state.keys, updated_at, expires_at)?;
        let record = self.read_back(&record)?;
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

    /// `taken`, a record of the app another device signed, replaces the one held, in `tx`:
    /// each registered protocol whose member changed, is gone or is new is told
    /// ([`AppEvent::MemberChanged`]); an ask goes with its member, and one whose member was
    /// absent already stays ([`keep_asks`]).
    async fn took_elsewhere(&mut self, tx: &mut Tx, taken: &SignedDoc) -> Result<(), AppError> {
        self.took_elsewhere_holding(tx, taken, false).await
    }

    /// [`App::took_elsewhere`]; with `hold`, the member changes aren't told now but owed,
    /// each told in feed order once its protocol can take it
    /// ([`App::tell_owed_member_changes`]): the read after a load takes the record out of
    /// the feed's order (Dispatch spec 4.2, "The base after a load"; 8.3).
    async fn took_elsewhere_holding(
        &mut self,
        tx: &mut Tx,
        signed: &SignedDoc,
        hold: bool,
    ) -> Result<(), AppError> {
        let identity = self.state.meta.identity;
        let held = AppRecord::verify(&self.state.record, &identity)?;
        let taken = AppRecord::verify(signed, &identity)?;
        let mut asks = self.record_expiries().await?;
        let edits = self.record_members().await?;
        if keep_asks(&mut asks, held.body(), taken.body(), &edits.members) {
            tx.put(key::RECORD_EXPIRIES, &asks)?;
        }
        let changed = self.changed_from(held.body(), taken.body());
        if !hold {
            return self.tell_changed(tx, changed);
        }
        // One name a protocol, at the record now taken: a name owed from an earlier take
        // stays owed, told with this record (Dispatch spec 4.2, "The base after a load").
        let mut names = match self.owed_member_changes().await? {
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

    /// The member changes the read after a load took and owes (`mchgo`), as only registered
    /// protocols can be told them, each once.
    pub(crate) async fn owed_member_changes(&self) -> Result<Option<OwedMemberChanges>, AppError> {
        let Some(owed) = self
            .reader()
            .get::<OwedMemberChanges>(key::MEMBER_CHANGES_OWED)
            .await?
        else {
            return Ok(None);
        };
        let registered = self.protocols.names();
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

    /// At the feed item that delivered `record`, the record the read after a load took, which
    /// the app holds or signed a record over since: tell the member changes owed for it, in
    /// `tx`, when every protocol they are for can take them now;
    /// otherwise the item waits, as for a record taken here (`order` module). Returns
    /// whether it waits.
    pub(crate) async fn tell_owed_member_changes_at(
        &mut self,
        record: &SignedDoc,
        tx: &mut Tx,
    ) -> Result<bool, AppError> {
        let Some(owed) = self.owed_member_changes().await? else {
            return Ok(false);
        };
        if &owed.record != record {
            return Ok(false);
        }
        if !owed.names.iter().all(|name| self.may_tell(name)) {
            return Ok(true);
        }
        self.tell_changed(tx, owed.names)?;
        tx.delete(key::MEMBER_CHANGES_OWED)?;
        Ok(false)
    }

    /// After a restore, take `published`, the record the Dispatch holds for the app, as the
    /// base the next record builds on when it is newer than the one held (the later
    /// `updated_at` wins, Dispatch spec 4.2), or another body at the same time, and verifies
    /// under the certificate the app presents, each protocol whose member it changes told
    /// ([`App::took_elsewhere`]). One under another certificate is the renewal checks' to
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
        let mut tx = self.tx()?;
        self.took_elsewhere_holding(&mut tx, &later, aside).await?;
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
        self.published_check = None;
        Ok(())
    }

    /// The record held was read back: when `accepted`, from the Dispatch, which so accepted it.
    async fn held_is_accepted(&mut self, accepted: bool) -> Result<(), AppError> {
        if accepted && self.state.publication.accepted() != Some(&self.state.record) {
            let record = self.state.record.clone();
            let mut tx = self.tx()?;
            let accepted = self.note_accepted(record, &mut tx)?;
            self.commit(tx).await?;
            accepted.apply(&mut self.state);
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
        let accepted = self.state.verified_accepted_record()?;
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
        let edits = Box::pin(self.record_members()).await?;
        let base_accepts = match &accepted {
            Some(accepted) => &accepted.body().accepts,
            None => &published.body().accepts,
        };
        let accepts = (&kept.body().accepts != base_accepts).then(|| kept.body().accepts.clone());
        let held = Box::pin(self.hold_displaced(&displaced, accepts, &asks, &edits)).await?;
        let later = published.signed().clone();
        let mut tx = self.tx()?;
        tx.delete(key::PENDING_RECORD)?;
        self.took_elsewhere_holding(&mut tx, &later, true).await?;
        held.put(&mut tx)?;
        self.tell_held_record_edits(&mut tx, &held)?;
        self.commit_base(tx, later, noted).await?;
        self.state.pending_record = None;
        Ok(())
    }

    /// The registered protocols whose member is new, changed or gone from `held` to `taken`.
    fn changed_from(&self, held: &AppRecordBody, taken: &AppRecordBody) -> Vec<String> {
        self.protocols
            .names()
            .into_iter()
            .filter(|name| held.protocols.get(name) != taken.protocols.get(name))
            .collect()
    }

    /// Take `later`, a record of the app another device signed under the certificate the
    /// app presents and later than the one it holds, as it is ([`App::took_elsewhere`]),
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
        if self.state.pending_record.is_some()
            || !self.record_members().await?.is_empty()
            || record.cert().hash() != self.state.cert.hash()
            || record.is_ahead(self.now())
            || record.updated_at() <= held.updated_at()
        {
            return Ok(false);
        }
        let changed = self.changed_from(held.body(), record.body());
        if !changed.iter().all(|name| self.may_tell(name)) {
            return Ok(true);
        }
        self.took_elsewhere(tx, later).await?;
        tx.put(key::RECORD, later)?;
        let publication = self.state.publication.adopt(later.clone(), tx)?;
        self.state.record = later.clone();
        self.state.publication = publication;
        self.published_check = None;
        Ok(false)
    }

    /// Tell the member changes the read after a load took and owes, each to a protocol that
    /// can take it now (`order` module), once a read's walk reached the feed's end without
    /// meeting the item that delivered their record; the others stay owed (Dispatch spec
    /// 4.2, "The base after a load"; 8.3).
    pub(crate) async fn tell_owed_member_changes(&mut self) -> Result<(), AppError> {
        let Some(owed) = self.owed_member_changes().await? else {
            return Ok(());
        };
        let (now, later): (Vec<String>, Vec<String>) =
            owed.names.into_iter().partition(|name| self.may_tell(name));
        let mut tx = self.tx()?;
        self.tell_changed(&mut tx, now)?;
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

    /// Tell each protocol of `changed` its member is new, changed or gone, in `tx`
    /// ([`AppEvent::MemberChanged`]).
    fn tell_changed(&mut self, tx: &mut Tx, changed: Vec<String>) -> Result<(), AppError> {
        for name in changed {
            let duty = Duty::MemberChanged {
                protocol: name.clone(),
            };
            self.keep_duty_for(tx, vec![name], duty)?;
        }
        Ok(())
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
        let issued_at = cert.issued_at();
        // A later renewal the app holds, of the certificate taken, stays held: it is taken
        // in turn once its listing comes (`adopt_renewal`).
        let keep_renewal = self
            .kept_renewal()
            .is_some_and(|held| is_renewal(&cert, held));
        // Only newly accessible collection members need the renewal listing
        // (Dispatch spec 3.3, 8.3).
        let widened = self.protocols.collections().iter().any(|collection| {
            collection.any_read_scope(&cert, |scope| !self.state.cert.holds_scope(scope))
        });
        // A renewal that removes any scope cuts off earlier receive keys and requires an
        // immediate rotation once the updated app record is delivered (Dispatch spec 3.2, 3.6;
        // wire 3.8).
        let scope_reduced =
            pubky_dispatch_core::records::reduction_cuts_receive_keys(&self.state.cert, &cert);
        // A certificate that adds `lists.read`: the feed showed the deny list's changes
        // before it as stubs, so neither the copy of the lists nor the protocol follows
        // from them. The copy is marked not complete, in the same commit, and the next
        // read tells the protocol a deny list gap with the list it takes the copy from
        // (`App::refresh_lists_if_owed`, Dispatch spec 8.3). A refusal of lists too large is
        // removed with it, so that read doesn't wait out its day for the baseline.
        let lists_read_added = cert.has_permission(Permission::ListsRead)
            && !self.state.cert.has_permission(Permission::ListsRead);
        let client = self.own_read_client_for(&cert)?;
        let mut tx = self.tx()?;
        if widened {
            // Every protocol is owed the listing: outside the feed, made before the next
            // read hands anything, but for a protocol behind the feed item that lists the
            // certificate, which is owed it at that item, after what it is told first
            // (Dispatch spec 8.3, `order` module).
            let mut due = super::records::list_due_in(&self.reader(), &tx).await?;
            for name in self.protocols.names() {
                let place = at.filter(|_| !self.may_tell(&name));
                due.owe(name, place);
            }
            super::records::put_list_due(&mut tx, &due)?;
        }
        if lists_read_added {
            tx.delete(super::admission::LISTS_AT)?;
            tx.delete(super::admission::LISTS_TOO_LARGE)?;
        }
        // A renewal may give a permission the owed list upload was refused for.
        tx.delete(super::recovery::lists::WAITS)?;
        let (record, judged) = match taken {
            Taken::Judged(judged) => (judged.record.clone(), Some(judged)),
            Taken::AsIs(record) => (record, None),
        };
        self.retain_replaced_own_cert(&mut tx).await?;
        tx.put(key::CERT, cert.signed())?;
        tx.renewal = Some(Box::new(super::RenewalChanges {
            cursor: self.state.cursor,
            next_duty: self.state.next_duty,
            ..Default::default()
        }));
        // Keep put-back cleanup off the receive stack while the new client waits for the save.
        Box::pin(self.put_backs_after_renewal(&cert, &mut tx)).await?;
        tx.put(key::RECORD, &record)?;
        tx.delete(key::CERT_REFUSED)?;
        if !keep_renewal {
            tx.delete(key::CERT_RENEWAL)?;
        }
        let publication = accepted
            .map(|record| self.state.publication.adopt(record, &mut tx))
            .transpose()?;
        // A full bundle asked for under the earlier certificate: the parts made for this one
        // are fetched first (`keys.rs`).
        let mut bundle = self.state.bundle.clone();
        if bundle.full_requested_ms.take().is_some() {
            tx.put(key::BUNDLE, &bundle)?;
        }
        let mut next_rotation = self.state.rotation;
        if scope_reduced {
            next_rotation.due_now = true;
            tx.put(key::ROTATION, &next_rotation)?;
        }
        let (pending, dropped) = match judged {
            Some(judged) => {
                tx.put(key::PENDING_RECORD, &judged.pending)?;
                tx.put(key::RECORD_EXPIRIES, &judged.asks)?;
                tx.delete(key::RECORD_MEMBERS)?;
                self.tell_changed(&mut tx, judged.changed)?;
                judged.held_edits.put(&mut tx)?;
                self.tell_held_record_edits(&mut tx, &judged.held_edits)?;
                (Some(judged.pending), judged.dropped)
            }
            None => {
                Box::pin(self.took_elsewhere(&mut tx, &record)).await?;
                (None, Vec::new())
            }
        };
        self.commit(tx).await?;
        self.state.cert = cert;
        self.renewed_since_base = true;
        // What a Dispatch refused under the earlier certificate goes again in the next flush.
        self.refused.clear();
        self.state.bundle = bundle;
        self.state.rotation = next_rotation;
        self.state.cert_refused = None;
        self.time_fresh_at = None;
        self.install_client(client);
        if let Some(pending) = pending {
            self.state.pending_record = Some(pending);
        }
        self.state.record = record;
        if !keep_renewal {
            self.state.renewal = None;
        }
        if let Some(publication) = publication {
            self.state.publication = publication;
            self.published_check = None;
        }
        self.events.push(AppEvent::CertificateTaken { issued_at });
        for protocol in dropped {
            self.events.push(AppEvent::MemberDropped {
                issued_at,
                protocol,
            });
        }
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
        if self.state.other_listed_cert().is_some() {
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
            let mut body = NextBody::held(&self.state)?;
            let mut changed = Vec::new();
            let mut displaced = BTreeMap::new();
            if held.cert().hash() == self.state.cert.hash() {
                let accepted = self.state.verified_accepted_record()?;
                let accepted = accepted.as_ref().map(AppRecord::body);
                let built = body.over(accepted, &held, &self.protocols);
                body = built.body;
                changed = built.changed;
                displaced = built.displaced;
            }
            // The asks of members gone from it go before it is signed.
            let mut asks = Box::pin(self.record_expiries()).await?;
            let edits = Box::pin(self.record_members()).await?;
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
            self.tell_changed(&mut tx, changed)?;
            held_edits.put(&mut tx)?;
            self.tell_held_record_edits(&mut tx, &held_edits)?;
            tx.delete(key::RECORD_MEMBERS)?;
            tx.put(key::RECORD, record.signed())?;
            let pending = PendingRecord {
                body: batch.body().to_vec(),
            };
            tx.put(key::PENDING_RECORD, &pending)?;
            self.state.record = record.signed().clone();
            self.state.pending_record = Some(pending);
            self.commit(tx).await?;
            self.submit(&batch).await?;
        }
        let delivered = delivered_record(&batch)?;
        let mut tx = self.tx()?;
        tx.put(key::CURSOR, &self.state.cursor)?;
        let accepted = self.note_accepted(delivered, &mut tx)?;
        self.commit(tx).await?;
        accepted.apply(&mut self.state);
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
            && self.state.renews_own_cert(cert)
        {
            if !self.record_members().await?.is_empty() {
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
        let mut tx = self.tx()?;
        tx.delete(key::PENDING_RECORD)?;
        let publication = if taken {
            self.took_elsewhere(&mut tx, &signed).await?;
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
            self.published_check = None;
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
        let Some(listed) = self.state.other_listed_cert() else {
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
        self.renewal_looked_ms = self.state.other_listed_cert().map(|_| now);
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
        if self.state.other_listed_cert().is_none() {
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
            Box::pin(self.base_after_load_taken()).await?;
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
        let Some(listed) = self.state.other_listed_cert() else {
            return Ok(());
        };
        let cert = shown.cert();
        let shown_carries_it = self.state.renews_own_cert(cert) && cert.hash() == listed;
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

    /// Whether the base a record of the app builds on is still to be read, after a restore
    /// or a load, or was left unread: each directory answer then settles it again
    /// ([`App::settle_base`]).
    pub(crate) fn base_unsettled(&self) -> bool {
        self.restore_base_unsettled() || self.load_read_due()
    }

    /// [`App::base_unsettled`] for a restore's first read or a cause a read left: each read
    /// reads the entry again while it holds.
    pub(crate) fn restore_base_unsettled(&self) -> bool {
        self.state
            .restore
            .as_ref()
            .is_some_and(|restore| !restore.key_checked)
            || self.state.base_unread.is_some()
    }

    /// Whether a restore's first read is still to come. One that read an entry that doesn't
    /// verify is over, though it compares the receive key only once that verifies.
    pub(super) fn restore_read_due(&self) -> bool {
        self.state.base_unread.is_none() && self.restore_base_unsettled()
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
        self.restore_read_due() && !self.identity_confirmed.as_ref().is_some_and(confirmed)
    }

    /// Whether the base after a load is still to be read: no directory answer this run took
    /// the app's entry, and no restore's own first read is due, whose rule holds instead
    /// ([`App::record_base_known`]).
    pub(crate) fn load_read_due(&self) -> bool {
        !self.base_read && !self.restore_read_due()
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
        let cause = base_cause(&self.state.cert, shown, |cert| {
            protocols.certificate_refusal(cert).is_some()
        });
        self.renewed_since_base = false;
        let entry = match self.state.unread_entry {
            None if !shown.verifies() => Some(UnreadEntry {
                kid: self.current_kid(),
                went_on: false,
            }),
            kept => kept.filter(|kept| {
                !shown.verifies() || (kept.went_on && shown.record.verified().is_none())
            }),
        };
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
    /// members ([`App::took_elsewhere`]).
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
