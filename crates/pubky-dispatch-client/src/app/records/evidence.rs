//! The next-write base and the observation that selected its application (Dispatch spec 10.3).

use pubky_dispatch_core::recovery::UploadVersion;
use pubky_dispatch_core::shared::date_write;

use super::*;

/// How a write shown compares with the write held ([`compare_with_held`], Dispatch spec 10.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Order {
    /// Newer: it replaces the write held ([`WriteVersion::replaces`]), or nothing is held.
    Newer,
    /// The same write, by its item hash.
    Equal,
    /// Older, or not shown newer, by an answer current past the write held.
    Older(ShownWrite),
    /// Older, by an answer current at the version given, before the write held: overtaken.
    Overtaken(ShownWrite, RecordVersion),
}

/// The one comparison of a write shown with the write held, for every path that reads one
/// (Dispatch spec 10.1, 10.3): the same write by its item hash; newer by
/// [`WriteVersion::replaces`]; otherwise older. An older write is a rollback, `Err` with the
/// rule, when both versions are authenticated and the answer is current at or past the
/// held version, which also makes another write at the held version one. It was
/// overtaken when the answer is current before the held write: before its version, or,
/// for one held with the service's word only, at or before the version it was built on.
pub(super) fn compare_with_held(
    shown: &WriteVersion,
    (item_hash, writer): ([u8; 32], [u8; 16]),
    held: &WriteVersion,
    held_hash: [u8; 32],
    at: CurrentAt,
) -> Result<Order, String> {
    if held_hash == item_hash {
        return Ok(Order::Equal);
    }
    if shown.replaces(held) {
        return Ok(Order::Newer);
    }
    let write = ShownWrite {
        version: shown.version,
        authenticated: shown.authenticated,
        item_hash,
        writer,
    };
    let current_at = match at {
        CurrentAt::Local => return Ok(Order::Overtaken(write, shown.version)),
        CurrentAt::Itself => shown.version,
        CurrentAt::Answer(version)
        | CurrentAt::Listing(version)
        | CurrentAt::BeforeUpload(version)
        | CurrentAt::KeyAtKnownTip(version, _) => version,
    };
    let before_held = if held.authenticated {
        current_at < held.version
    } else {
        current_at <= held.expected_version
    };
    if before_held {
        return Ok(Order::Overtaken(write, current_at));
    }
    if shown.authenticated && held.authenticated {
        return Err(
            "Dispatch spec 10.1, 10.3: an answer current at or past the record write held \
             shows an older one, or another at its version, both versions authenticated"
                .into(),
        );
    }
    Ok(Order::Older(write))
}

/// One write followed alongside the content the app took. The application carries its
/// signed operation's item hash. A verified feed stub can authenticate a version without
/// providing a transition proof that can be passed on.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(Debug))]
pub(super) struct FollowedWrite {
    #[serde(with = "write_version_serde")]
    pub(super) version: WriteVersion,
    #[serde(with = "revision_serde")]
    pub(super) applied: ApplicationRef,
    pub(super) proof: Option<SignedDoc>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub(super) written_at_ms: Option<u64>,
    pub(super) deleted: bool,
    pub(super) named: bool,
    /// The delete itself, of a record that belongs to a history ([`HeldRecord::followed_delete`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) delete: Option<SignedDelete>,
}

/// A signed delete, or what may be one, with the certificate it was checked with.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(Debug))]
pub(super) struct SignedDelete {
    #[serde(with = "stored_doc")]
    pub(super) op: SignedDoc,
    pub(super) cert: SignedDoc,
    pub(super) state: DeleteState,
}

/// What the checks of "Accepting a write" say of a delete whose certificate grants it (Dispatch
/// wire 6.2), the least certain first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum DeleteState {
    /// The app doesn't hold its key yet. Its size alone says it is a delete, which proves
    /// nothing (step 7).
    Unopened,
    /// It opened, but nothing shows that its certificate was in force when it was made (step 4).
    /// The record isn't deleted by it.
    NotTaken,
    /// It passed every check: the record is deleted.
    Taken,
}

mod write_version_serde {
    use super::*;
    use serde::{Deserializer, Serializer};

    #[derive(Serialize, Deserialize)]
    struct Version {
        #[serde(with = "version_serde")]
        version: RecordVersion,
        authenticated: bool,
        #[serde(with = "version_serde")]
        expected: RecordVersion,
    }

    pub(super) fn serialize<S: Serializer>(v: &WriteVersion, s: S) -> Result<S::Ok, S::Error> {
        Version {
            version: v.version,
            authenticated: v.authenticated,
            expected: v.expected_version,
        }
        .serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<WriteVersion, D::Error> {
        let v = Version::deserialize(d)?;
        Ok(WriteVersion {
            version: v.version,
            authenticated: v.authenticated,
            expected_version: v.expected,
        })
    }
}

pub(super) fn position(generation: u64, seq: u64) -> FeedPosition {
    FeedPosition { generation, seq }
}

/// The two independent comparisons, made with the verified operation and the answer that
/// showed it. A local reopening supplies no new observation of the service.
#[derive(Clone, Copy)]
pub(super) struct Placement {
    pub(super) content: Order,
    pub(super) base: Order,
    /// The application the response selects if its observation is current.
    pub(super) selects_base: bool,
    pub(super) at: Option<FeedPosition>,
    pub(super) historical: Option<Historical>,
    /// The version number the service installed in the uploaded operation's generation.
    pub(super) upload_version: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Historical {
    Overtaken(ShownWrite, RecordVersion),
    Unordered,
}

impl Historical {
    pub(super) fn read(self) -> WriteRead {
        match self {
            Self::Overtaken(write, at) => WriteRead::Overtaken(write, at),
            Self::Unordered => WriteRead::Unordered,
        }
    }
}

pub(super) fn place_write(
    records: &super::store::RecordStore<'_>,
    write: &FollowedWrite,
    writer: [u8; 16],
    evidence: &Evidence<'_>,
    held: Option<&HeldRecord>,
) -> Result<Placement, String> {
    let item = write.applied.item_hash;
    let version = write.version;
    let current_at = evidence.current_at;
    let at = match current_at {
        CurrentAt::Answer(v)
        | CurrentAt::Listing(v)
        | CurrentAt::BeforeUpload(v)
        | CurrentAt::KeyAtKnownTip(v, _) => Some(position(v.generation, v.version)),
        CurrentAt::Itself => Some(position(
            version.version.generation,
            version.version.version,
        )),
        CurrentAt::Local => None,
    };
    let bounds = Some((
        records.meta.generation,
        records.own_doc.body().recovery_from,
    ));
    let upload_version = evidence
        .view_version
        .zip(at)
        .filter(|(v, at)| is_upload_version(*v, write.applied, version, at.generation, bounds))
        .map(|(v, _)| v.version);
    // A record deleted before a provider loss can come back without anything going back on
    // the delete: the new service may not have it, and an own app that never read it uploads
    // the record as it holds it (Dispatch spec 8.2, 12.6).
    let put_back = upload_version.is_some()
        && !write.deleted
        && held.is_some_and(|h| {
            let (version, applied, _) = h.base_write();
            // A record only found gone went after the application last seen.
            let deleted_after = if h.gone {
                applied.generation
            } else {
                version.generation
            };
            h.deleted_in_history(records.protocols) && deleted_after < write.applied.generation
        });
    let shown = ShownWrite {
        version: version.version,
        authenticated: version.authenticated,
        item_hash: item,
        writer,
    };
    let compare = |v: &WriteVersion, prior: ApplicationRef| match compare_with_held(
        &version,
        (item, writer),
        v,
        prior.item_hash,
        current_at,
    ) {
        Err(_) if put_back => Ok(Order::Older(shown)),
        order => order,
    };
    let mut content = match held {
        Some(h) => compare(&h.write_version(), h.applied)?,
        None => Order::Newer,
    };
    let mut base = match held.and_then(|h| h.follow.as_ref()) {
        Some(f) => compare(&f.version, f.applied)?,
        None => content,
    };
    let applied = position(write.applied.generation, write.applied.seq);
    let installed = upload_version.is_some()
        || evidence
            .view_version
            .is_some_and(|v| v == version.version && write.applied == applied_at(v, item));
    if let Some((at, h)) = at.zip(held)
        && installed
        && matches!(
            current_at,
            CurrentAt::Answer(_) | CurrentAt::KeyAtKnownTip(..) | CurrentAt::Listing(_)
        )
        && records.covers_record_base(h, at)
        && records.covers(at, applied)
    {
        // A new installation can reinstate the parent of a provisional child
        // (Dispatch spec 12.6). Other promotions select only the conditional base.
        let reinstated = upload_version.is_some()
            && !h.authenticated
            && h.expected == version.version
            && h.version.generation < h.applied.generation
            && h.applied.generation == write.applied.generation
            && h.applied.seq < write.applied.seq;
        // A copy newer than the record put back stays.
        if matches!(content, Order::Older(_)) && (reinstated || (put_back && !h.holds_copy())) {
            content = Order::Newer;
        }
        let selected = h.base_write().1;
        if matches!(base, Order::Older(_))
            && records.covers(applied, position(selected.generation, selected.seq))
            && (reinstated || put_back || !matches!(current_at, CurrentAt::Listing(_)))
        {
            base = Order::Newer;
        }
    }
    // A first write held only until its writer's standing can be checked was never taken. So it
    // holds nothing back from another upload at its version (Dispatch spec 12.6 step 3) that is
    // the record's current write. An authenticated version stays the newest one known.
    if matches!(content, Order::Older(_))
        && matches!(base, Order::Newer | Order::Equal)
        && matches!(
            current_at,
            CurrentAt::Answer(_) | CurrentAt::KeyAtKnownTip(..) | CurrentAt::Listing(_)
        )
        && held.is_some_and(|h| {
            h.content == RecordContent::Unreadable(Unopened::Unconfirmed)
                && !h.authenticated
                && h.version == version.version
        })
    {
        content = Order::Newer;
    }
    let selects_base = matches!(base, Order::Newer | Order::Equal)
        || (current_at.viewed() && held.is_some_and(|h| version.version == h.base_write().0));
    let historical = match (base, content) {
        (Order::Overtaken(w, at), _) | (_, Order::Overtaken(w, at)) => {
            Some(Historical::Overtaken(w, at))
        }
        _ => at.zip(held).and_then(|(at, h)| {
            let (_, prior, _) = h.base_write();
            let selected = position(prior.generation, prior.seq);
            let observation_order = records.received_order(at, h.observed);
            let application_order = if selects_base {
                records.received_order(applied, selected)
            } else {
                Some(std::cmp::Ordering::Equal)
            };
            match (observation_order, application_order) {
                (Some(std::cmp::Ordering::Less), _) | (_, Some(std::cmp::Ordering::Less)) => Some(
                    Historical::Overtaken(shown, RecordVersion::new(at.generation, at.seq)),
                ),
                (None, _) | (_, None) => Some(Historical::Unordered),
                _ => None,
            }
        }),
    };
    Ok(Placement {
        content,
        base,
        selects_base,
        at,
        historical,
        upload_version,
    })
}

/// Check a reported installation against the write and the newest permitted generation.
/// A stored record is checked against the current identity again before use.
fn is_upload_version(
    installed: RecordVersion,
    applied: ApplicationRef,
    write: WriteVersion,
    generation: u64,
    bounds: Option<(u64, Option<u64>)>,
) -> bool {
    let Some(bound) = UploadVersion::bound(write.version.generation, write.expected_version) else {
        return false;
    };
    // A receipt for the lost generation can replace an unproved lower bound.
    let can_date = !write.authenticated
        && write.version == bound.version
        && bounds.is_none_or(|(_, recovery_from)| recovery_from == Some(installed.generation));
    installed.generation < applied.generation
        && applied.generation <= generation
        && bounds.is_none_or(|(meta_generation, recovery_from)| {
            applied.generation <= meta_generation
                && recovery_from.is_some_and(|lost| installed.generation <= lost)
        })
        && installed.generation == write.version.generation
        && installed > write.expected_version
        && (1..=pubky_dispatch_core::json::MAX_INT).contains(&installed.version)
        && (installed == write.version || installed == bound.version || can_date)
}

impl HeldRecord {
    /// A matching observation can strengthen the evidence without selecting
    /// a different application for the next write (Dispatch spec 10.3).
    pub(super) fn retain_equal_evidence(&mut self, accepted: &Accepted, confirms: bool) {
        let write = &accepted.write;
        self.version = write.version.version;
        self.authenticated = write.version.authenticated;
        self.proof = write.proof.clone();
        if let Some(time) = accepted.time {
            self.cert = accepted.cert.signed().clone();
            self.doubtful = accepted.doubtful;
            self.written_at_ms = Some(time);
        }
        if let Some(follow) = &mut self.follow
            && follow.applied.item_hash == write.applied.item_hash
        {
            follow.retain(write.version, write.proof.as_ref());
            follow.written_at_ms = accepted.time.or(follow.written_at_ms);
        }
        if confirms && self.upload_version.is_none() {
            self.upload_version = accepted.placement.upload_version;
        }
    }

    /// Only an observation that selects the base advances its position.
    /// A refused value still follows the selected write for repair (Dispatch spec 8.2).
    pub(super) fn select_equal_write(
        &mut self,
        mut write: FollowedWrite,
        observed: FeedPosition,
        upload_version: Option<u64>,
        generation: u64,
    ) {
        self.upload_version = upload_version;
        self.live_in = self.content.live_in(&self.policy, self.live_in, generation);
        self.observed = observed;
        self.gone = false;
        self.applied = write.applied;
        self.follow = match self.content {
            RecordContent::Unreadable(Unopened::Refused) => {
                write.named = true;
                Some(write)
            }
            RecordContent::Unreadable(Unopened::Unconfirmed) => {
                write.named = false;
                Some(write)
            }
            _ => None,
        };
    }

    /// The installed version the stored write and its observation allow.
    pub(super) fn installed_version(
        &self,
        bounds: Option<(u64, Option<u64>)>,
    ) -> Option<RecordVersion> {
        let seq = self.upload_version?;
        let (write, applied) = match &self.follow {
            Some(f) => (f.version, f.applied),
            None => (self.write_version(), self.applied),
        };
        let installed = RecordVersion::new(write.version.generation, seq);
        is_upload_version(installed, applied, write, self.observed.generation, bounds)
            .then_some(installed)
    }
}

impl FollowedWrite {
    /// Only a plausible version can become a base for the next write (Dispatch wire 6.2
    /// step 6). A verified stub or proof takes precedence over the service's version.
    pub(super) fn from_evidence(
        evidence: &Evidence<'_>,
        date: &WriteDate<'_>,
        put: &RecordPut,
        generation: u64,
        item_hash: [u8; 32],
    ) -> Option<Self> {
        let version = WriteVersion {
            version: date.proven.or(evidence.view_version)?,
            authenticated: date.proven.is_some(),
            expected_version: put.expected_version,
        };
        if !version.plausible(generation) {
            return None;
        }
        Some(Self {
            version,
            applied: evidence
                .view_revision
                .unwrap_or(applied_at(version.version, item_hash)),
            proof: date.proof.cloned(),
            written_at_ms: date.time,
            deleted: put.value_sealed.looks_like_delete(),
            named: false,
            delete: None,
        })
    }

    /// Keep earlier evidence for the same verified operation, including a feed stub.
    /// Consult the content before the version followed alongside it (Dispatch spec 10.3).
    pub(super) fn retain_held(
        &mut self,
        item: [u8; 32],
        held: &HeldRecord,
        op: &SignedOp,
        doc: &IdentityDoc,
    ) {
        let mut keep = |version: WriteVersion, proof: Option<&SignedDoc>, time| {
            // Between two service claims, keep the version already held.
            if !self.version.authenticated && !version.authenticated {
                self.version = version;
            }
            self.retain(version, proof);
            self.written_at_ms = self.written_at_ms.or(time);
        };
        if held.item_hash == item {
            keep(
                held.write_version(),
                held.proof.as_ref(),
                held.written_at_ms,
            );
        }
        if let Some(f) = held.follow.as_ref().filter(|f| f.applied.item_hash == item) {
            keep(f.version, f.proof.as_ref(), f.written_at_ms);
            self.written_at_ms = self.written_at_ms.or_else(|| {
                f.proof
                    .as_ref()
                    .and_then(|p| date_write(p, op, doc).ok())
                    .map(|d| d.time)
            });
        }
    }

    /// Retain the strongest evidence for this same operation across another observation.
    pub(super) fn retain(&mut self, version: WriteVersion, proof: Option<&SignedDoc>) {
        if version.authenticated && !self.version.authenticated {
            self.version = version;
            self.proof = proof
                .cloned()
                .or_else(|| self.proof.take().filter(|p| proof_at(p, version.version)));
        } else if self.proof.is_none() {
            self.proof = proof
                .filter(|p| !self.version.authenticated || proof_at(p, self.version.version))
                .cloned();
        }
    }
}

pub(super) fn proof_at(proof: &SignedDoc, version: RecordVersion) -> bool {
    TransitionProof::peek(proof).is_ok_and(|p| {
        let e = p.envelope();
        (e.generation, e.seq) == (version.generation, version.version)
    })
}

/// Check the local fields together on every read, including the scope-limited previous
/// installation reader. Only the original verification can establish authentication.
impl<'de> Deserialize<'de> for HeldRecord {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let mut held = Self::deserialize(d)?;
        held.applied.check().map_err(D::Error::custom)?;
        if held.applied.item_hash != held.item_hash || held.observed.generation == 0 {
            return Err(D::Error::custom("invalid held record application"));
        }
        if held.installed_version(None).is_none() {
            held.upload_version = None;
        }
        let Some(f) = &held.follow else {
            return Ok(held);
        };
        f.applied.check().map_err(D::Error::custom)?;
        let v = f.version.version;
        let expected = f.version.expected_version;
        let valid = |x: RecordVersion| applied_at(x, f.applied.item_hash).check().is_ok();
        if !valid(v) || !(expected.is_none() || valid(expected)) || v <= expected {
            return Err(D::Error::custom("invalid followed record version"));
        }
        if f.applied.item_hash == held.item_hash
            && (expected != held.expected
                || (f.version.authenticated && held.authenticated && v != held.version))
        {
            return Err(D::Error::custom(
                "followed write disagrees with the held record",
            ));
        }
        if let Some(doc) = &f.proof {
            let proof = TransitionProof::peek(doc).map_err(D::Error::custom)?;
            let envelope = proof.envelope();
            if envelope.item_hash != f.applied.item_hash
                || envelope.generation != v.generation
                || (f.version.authenticated
                    && (envelope.seq != v.version
                        || !SignedOp::peek(&held.op).is_ok_and(|op| {
                            matches!(&op.body().kind,
                        OpKind::RecordPut(put) if proof.body().object == b64(&put.key))
                        })))
            {
                return Err(D::Error::custom("proof does not match the followed record"));
            }
        }
        Ok(held)
    }
}

impl Serialize for HeldRecord {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Self::serialize(self, s)
    }
}
