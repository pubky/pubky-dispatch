//! What a recovery upload changed, the app's side (Dispatch wire 7.4.14, Dispatch spec 12.6
//! step 3).
//!
//! An upload merges evidence into the Dispatch's state without a chain item for what it
//! changed: a record taken from it has no `record.put` at the service, and a claim it
//! rebuilt or made divergent no entry. Its `upload` transition lists the keys, as the
//! uploader's answer does: every app, the uploader included, reads the transition in its
//! feed and marks keys to read again, in the commit that passes the transition, so a crash
//! loses no mark:
//!
//! - **claims it holds** (`clread/<claim_key>`, as after a stub), by an app with
//!   `claims.read`: read again by [`super::App::reread_claims`], which raises
//!   [`super::AppEvent::ClaimChanged`] for a held view the read changed. A divergent claim is
//!   doubtful, so no automatic attempt relies on it ([`super::App::claim_doubt`]). A claim the
//!   app doesn't hold isn't marked: it reads it when it first attempts on it. So the claim marks
//!   are bounded by the claims the app holds, whatever the Dispatch lists.
//! - **records** (`rcread/<key>`): read again by [`super::App::reread_records`] with `GET /records/{key}`,
//!   and taken as any read write is, after the checks of Dispatch spec 10.3: its version is the
//!   service's word, since no proof dates it. At most [`MAX_RECORD_MARKS`] are kept: an upload
//!   past it drops them and owes a listing of the protocol's collections instead (`list_due`);
//!   the marks of records the app holds outside those collections, which no listing reads, stay.
//!
//! A record the app holds whose latest view shows `divergent` is held so (`rcdiv/<key>`,
//! [`SharedRecord::divergent`]): uploads conflict with its current write, which the app
//! still takes as it would any other. It stays so until a view shows it isn't, until the
//! app takes a newer write at the service, its own or one from the feed, which clears the
//! Dispatch's divergent uploads (Dispatch wire 7.4.14), or until a provider loss, whose new
//! service holds none of them. What to do about it, such as writing the record again, is
//! the protocol's.
//!
//! [`SharedRecord::divergent`]: super::records::SharedRecord::divergent

use std::collections::BTreeMap;

use pubky_dispatch_core::enc::{b64, unb64_array};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::AppCert;
use pubky_dispatch_core::scopes::Permission;

use super::claims::{claim_key_of, reread_key};
use super::events::Duty;
use super::order::FeedOrder;
use super::records::store::{self, DutyCursor, RecordStore};
use super::records::{ObservedView, RecordAnswer, WriteRead, record_key_of};
use super::state::{Reader, Tx};
use super::{AppError, FeedPosition};
use crate::client::answers::SharedRecordView;
use crate::error::{ClientError, StoreError};

/// A record the app reads again after an upload listed it (`rcread/<key>`), with when it
/// was marked, device time: the oldest marks go first.
const RECORD_REREAD_PREFIX: &str = "rcread/";
/// A record whose latest view the app read shows divergent uploads (`rcdiv/<key>`).
pub(super) const DIVERGENT_PREFIX: &str = "rcdiv/";

/// The most records one read reads again after an upload listed them. Each is a request of
/// its own (`GET /records/{key}`), so the bound keeps a read's cost and time bounded after
/// an upload that changed many records, as [`super::claims::CLAIM_REREADS_PER_READ`] does
/// for claims. The records past it stay marked, oldest mark first, for the next read.
pub const RECORD_REREADS_PER_READ: usize = 16;

/// The most records the app keeps marked to read again. Each is a request of its own, 16 a
/// read; past 1,000, a listing of the collections, a request per 1,000 records, reads them
/// in fewer requests, and it bounds what a Dispatch that chains uploads of fresh keys can
/// make the app store. An upload that would mark past it drops the marks and owes the
/// listing of the registered collections instead.
pub const MAX_RECORD_MARKS: usize = 1_000;

/// The most keys of each kind, records and claims, the app marks for one upload: an
/// `upload` transition names at most 14,742 keys (Dispatch wire 10.3, the `chain` part's
/// size). A list longer than that comes from no service that keeps the wire's caps, and
/// the keys past it are left unmarked.
const MAX_MARKED_KEYS: usize = 14_742;

/// What one mark takes in a commit, at most: its namespace, key and value.
const MARK_BYTES: u64 = 256;

// The marks of one upload fit the room a feed item has in its read's commit.
const _: () = assert!(2 * (MAX_MARKED_KEYS as u64) * MARK_BYTES <= super::feed::ITEM_ROOM_BYTES);

pub(super) fn record_reread_key(key: &[u8; 32]) -> String {
    format!("{RECORD_REREAD_PREFIX}{}", b64(key))
}

pub(super) fn divergent_key(key: &[u8; 32]) -> String {
    format!("{DIVERGENT_PREFIX}{}", b64(key))
}

/// The device time orders work. The verified feed position determines which answers
/// can fulfill the upload's read (Dispatch wire 7.4.14).
#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
pub(crate) struct RecordReread {
    pub(crate) marked_ms: u64,
    pub(crate) upload: FeedPosition,
}

/// An upload's mark on a key whose collection is unknown can belong to any
/// readable collection until its current view arrives.
pub(crate) async fn collection_reread_pending(
    records: &RecordStore<'_>,
    collection: &super::Collection,
) -> Result<bool, AppError> {
    for (key, _) in records
        .reader
        .scan::<RecordReread>(RECORD_REREAD_PREFIX)
        .await?
    {
        let key = unb64_array::<32>(&key).map_err(|_| AppError::Store(StoreError::Corrupt))?;
        if records
            .held_collection(&key)
            .await?
            .is_none_or(|held| held.name == collection.name)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// An outstanding upload read may still need the owner to judge the record.
pub(crate) async fn owes_record_reread(
    records: &RecordStore<'_>,
    protocol: &str,
) -> Result<bool, AppError> {
    for (key, _) in records
        .reader
        .scan::<RecordReread>(RECORD_REREAD_PREFIX)
        .await?
    {
        let key = unb64_array(&key).map_err(|_| AppError::Store(StoreError::Corrupt))?;
        if records
            .record_protocol(&key)
            .await?
            .is_none_or(|owner| owner == protocol)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) async fn record_upload(
    reader: &Reader,
    key: &[u8; 32],
) -> Result<Option<FeedPosition>, AppError> {
    Ok(reader
        .get::<RecordReread>(&record_reread_key(key))
        .await?
        .map(|mark| mark.upload))
}

/// The upload owed for this key after the earlier items in this transaction.
pub(crate) async fn record_upload_in(
    reader: &Reader,
    key: &[u8; 32],
    tx: &Tx,
) -> Result<Option<FeedPosition>, AppError> {
    Ok(reader
        .get_in_tx::<RecordReread>(&record_reread_key(key), tx)
        .await?
        .map(|mark| mark.upload))
}

/// Mark record `key` for reading again once an answer covers `at`, in `tx`: a listing
/// left it out, and its delete may never come in the feed.
pub(crate) async fn mark_unlisted(
    reader: &Reader,
    doc_gen: u64,
    recovery_from: Option<u64>,
    marked_ms: impl FnOnce() -> u64,
    key: &[u8; 32],
    at: FeedPosition,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let upload = match record_upload_in(reader, key, tx).await? {
        Some(prior) => latest_upload(doc_gen, recovery_from, at, prior)?,
        None => at,
    };
    let marked_ms = marked_ms();
    tx.put(&record_reread_key(key), &RecordReread { marked_ms, upload })
}

/// A replay before the cursor can revisit an earlier upload. Retain the higher
/// verified position when individual obligations or listings are combined.
pub(crate) fn latest_upload(
    doc_gen: u64,
    recovery_from: Option<u64>,
    a: FeedPosition,
    b: FeedPosition,
) -> Result<FeedPosition, AppError> {
    let order = FeedOrder::new(doc_gen, recovery_from, a.generation, a.seq)
        .received_order(FeedOrder::new(doc_gen, recovery_from, b.generation, b.seq));
    match order {
        Some(std::cmp::Ordering::Less) => Ok(b),
        Some(std::cmp::Ordering::Equal | std::cmp::Ordering::Greater) => Ok(a),
        None => Err(super::Refusal::NotNow(
            "the outstanding upload positions cannot be ordered".into(),
        )
        .into()),
    }
}

/// Mark for reading again the records an upload changed or made divergent, and the
/// claims among those it lists that the app holds, from its `upload` transition in the
/// feed (Dispatch wire 7.4.14), in `tx`. Returns the newest upload a collection listing
/// must cover when record marks overflow [`MAX_RECORD_MARKS`].
pub(crate) async fn mark_uploaded(
    reader: &Reader,
    cert: &AppCert,
    epoch: super::order::FeedEpoch,
    mark: RecordReread,
    mut records: Vec<[u8; 32]>,
    mut claims: Vec<[u8; 32]>,
    tx: &mut Tx,
) -> Result<Option<FeedPosition>, AppError> {
    let mut listing = None;
    records.truncate(MAX_MARKED_KEYS);
    claims.truncate(MAX_MARKED_KEYS);
    if !records.is_empty() {
        let dropped = tx.pending_state(&format!("{RECORD_REREAD_PREFIX}~")) == Some(false);
        let mut held: BTreeMap<String, RecordReread> = if dropped {
            BTreeMap::new()
        } else {
            reader
                .scan(RECORD_REREAD_PREFIX)
                .await?
                .into_iter()
                .collect()
        };
        let staged = tx.pending_put_keys(RECORD_REREAD_PREFIX);
        let capped = held
            .len()
            .saturating_add(staged.len())
            .saturating_add(records.len())
            > MAX_RECORD_MARKS;
        for rest in staged {
            let entry = format!("{RECORD_REREAD_PREFIX}{rest}");
            let prior = tx
                .pending_get::<RecordReread>(&entry)?
                .flatten()
                .ok_or(StoreError::Corrupt)?;
            held.insert(rest, prior);
        }
        for key in records {
            let rest = b64(&key);
            let mut next = mark;
            if let Some(prior) = held.get(&rest) {
                next.upload =
                    latest_upload(epoch.known, epoch.recovery_from, mark.upload, prior.upload)?;
            }
            if capped {
                held.insert(rest, next);
            } else {
                tx.put(&record_reread_key(&key), &next)?;
            }
        }
        if capped {
            let mut minimum = mark.upload;
            for (rest, held_mark) in held {
                unb64_array::<32>(&rest).map_err(|_| StoreError::Corrupt)?;
                minimum =
                    latest_upload(epoch.known, epoch.recovery_from, minimum, held_mark.upload)?;
            }
            tx.delete_prefix(RECORD_REREAD_PREFIX)?;
            listing = Some(minimum);
        }
    }
    if cert.has_permission(Permission::ClaimsRead) {
        for claim_key in &claims {
            let held = claim_key_of(claim_key);
            let holds = match tx.pending_state(&held) {
                Some(held) => held,
                None => reader.exists(&held).await?,
            };
            if holds {
                tx.put(&reread_key(claim_key), &mark.marked_ms)?;
            }
        }
    }
    Ok(listing)
}

/// Hold what a view of record `key` says of divergent uploads, once its write is judged
/// (Dispatch wire 7.4.9, 7.4.14): only while the app holds a record there, `tx`'s writes
/// included; otherwise no flag stays.
pub(crate) async fn note_view_divergence(
    records: &RecordStore<'_>,
    duty: DutyCursor,
    key: &[u8; 32],
    divergent: bool,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let record = record_key_of(key);
    let held = match tx.pending_state(&record) {
        Some(held) => held,
        None => records.reader.exists(&record).await?,
    };
    note_divergent(records, duty, key, divergent && held, tx).await
}

/// Hold the divergent uploads of record `key`, `tx`'s writes included:
/// [`super::AppEvent::RecordDivergent`] once the record becomes divergent, not again while it
/// stays so, a duty event kept in `tx` beside the mark.
pub(crate) async fn note_divergent(
    records: &RecordStore<'_>,
    duty: DutyCursor,
    key: &[u8; 32],
    divergent: bool,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let mark = divergent_key(key);
    let held = match tx.pending_state(&mark) {
        Some(held) => held,
        None => records.reader.exists(&mark).await?,
    };
    if divergent && !held {
        tx.put(&mark, &())?;
        if let Some(record) = records.held_in(key, tx).await? {
            let collection_id = records.collection_id(&record.collection);
            store::set_care(records.reader, &collection_id, key, true, tx).await?;
        }
        let to = match records.record_protocol_in(key, tx).await? {
            Some(name) => vec![name],
            None => records.protocols.names(),
        };
        tx.stage_duty(
            duty.next,
            duty.epoch,
            to,
            Duty::RecordDivergent { key: *key },
        )?;
    } else if !divergent && held {
        tx.delete(&mark)?;
    }
    Ok(())
}

/// Whether the latest view the app read of record `key` shows divergent uploads, not
/// cleared since.
pub(crate) async fn is_divergent(reader: &Reader, key: &[u8; 32]) -> Result<bool, AppError> {
    reader.exists(&divergent_key(key)).await
}

/// Outcome of classifying one `GET /records/{key}` answer during [`super::App::reread_records`].
pub(in crate::app) enum RereadOutcome {
    /// A covering view for the requested key; take it before deciding whether to clear the mark.
    View(Box<ObservedView>),
    /// Record absent or permission missing; clear the reread mark immediately.
    Clear,
    /// Inconclusive, not hosted, or transient failure; keep the mark and stop this pass.
    Stop,
}

/// Scan `rcread/` marks oldest-first, filtering by `may_tell` and capping at
/// [`RECORD_REREADS_PER_READ`]. Returns `(due_keys, more_remain)`.
pub(in crate::app) async fn due_rereads(
    records: &RecordStore<'_>,
    mut may_tell: impl FnMut(Option<&str>) -> bool,
) -> Result<(Vec<([u8; 32], FeedPosition)>, bool), AppError> {
    let mut due = Vec::new();
    let mut left = false;
    let mut marks = records
        .reader
        .scan::<RecordReread>(RECORD_REREAD_PREFIX)
        .await?;
    marks.sort_by(|(a, x), (b, y)| x.marked_ms.cmp(&y.marked_ms).then(a.cmp(b)));
    for (rest, mark) in marks {
        let key = unb64_array::<32>(&rest).map_err(|_| AppError::Store(StoreError::Corrupt))?;
        let protocol = records.record_protocol(&key).await?;
        if !may_tell(protocol.as_deref()) {
            continue;
        }
        if due.len() == RECORD_REREADS_PER_READ {
            left = true;
            break;
        }
        due.push((key, mark.upload));
    }
    Ok((due, left))
}

/// Classify a fetched `GET /records/{key}` answer for an upload reread mark.
pub(in crate::app) fn classify_reread_answer(
    key: &[u8; 32],
    answer: Result<RecordAnswer, AppError>,
) -> Result<RereadOutcome, AppError> {
    match answer {
        Ok(RecordAnswer::View(record)) if record.view.key == *key && record.covers_uploads => {
            Ok(RereadOutcome::View(record))
        }
        Ok(RecordAnswer::Absent(_)) => Ok(RereadOutcome::Clear),
        Ok(RecordAnswer::Inconclusive | RecordAnswer::NotHosted(_) | RecordAnswer::View(_)) => {
            Ok(RereadOutcome::Stop)
        }
        Err(AppError::Dispatch(ClientError::Dispatch {
            code: ErrorCode::PermissionMissing,
            ..
        })) => Ok(RereadOutcome::Clear),
        Err(error) if error.refused_or_failed() => Ok(RereadOutcome::Stop),
        Err(error) => Err(error),
    }
}

/// Whether taking `view` still leaves the upload reread mark waiting rather than cleared.
pub(in crate::app) async fn reread_waiting(
    records: &RecordStore<'_>,
    view: &SharedRecordView,
    upload: FeedPosition,
    read: WriteRead,
    tx: &Tx,
) -> Result<bool, AppError> {
    match read {
        WriteRead::Overtaken(..) => Ok(!records.upload_view_already_held(view, upload, tx).await?),
        WriteRead::Unordered | WriteRead::NoWrite | WriteRead::Waits => Ok(true),
        WriteRead::Taken
        | WriteRead::Equal
        | WriteRead::Refused
        | WriteRead::Older(_)
        | WriteRead::KeptCopy => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
    use pubky_dispatch_core::records::{
        AppCertBody, IdentityBody, IdentityDoc, IdentityPolicy, Inbox,
    };

    use super::*;
    use crate::app::checked::CheckedWrites;
    use crate::app::state::Meta;
    use crate::app::tests::SampleProtocol;
    use crate::app::{ProtocolSet, Refusal};
    use crate::store::{MemoryStore, StoreHandle};

    #[tokio::test]
    async fn test_uploaded_latest_upload_failure_and_mark_overflow() {
        // Unordered lost generations cannot be combined -> Refusal::NotNow.
        let a = FeedPosition {
            generation: 1,
            seq: 10,
        };
        let b = FeedPosition {
            generation: 2,
            seq: 5,
        };
        assert!(matches!(
            latest_upload(3, Some(2), a, b),
            Err(AppError::Refused(Refusal::NotNow(_)))
        ));
        assert_eq!(
            latest_upload(
                2,
                None,
                FeedPosition {
                    generation: 2,
                    seq: 4
                },
                FeedPosition {
                    generation: 2,
                    seq: 9
                }
            )
            .unwrap(),
            FeedPosition {
                generation: 2,
                seq: 9
            }
        );

        // Overflowing MAX_RECORD_MARKS drops per-key marks and returns the combined listing floor.
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/u", store.clone());
        let id_key = IdentityKey::from_secret([21; 32]);
        let app_keys = AppKeys::from_secrets([22; 32], [23; 32]);
        let cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();

        let mut tx = Tx::new("client/u");
        let keys: Vec<[u8; 32]> = (0..=MAX_RECORD_MARKS)
            .map(|i| {
                let mut k = [0u8; 32];
                k[..8].copy_from_slice(&(i as u64).to_le_bytes());
                k
            })
            .collect();
        let floor = mark_uploaded(
            &reader,
            &cert,
            crate::app::order::FeedEpoch::new(2, None),
            RecordReread {
                marked_ms: 500,
                upload: FeedPosition {
                    generation: 2,
                    seq: 42,
                },
            },
            keys,
            vec![],
            &mut tx,
        )
        .await
        .unwrap();
        assert_eq!(
            floor,
            Some(FeedPosition {
                generation: 2,
                seq: 42
            })
        );
        tx.commit(&store).await.unwrap();
        assert!(
            reader
                .scan::<RecordReread>(RECORD_REREAD_PREFIX)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn test_uploaded_due_rereads_classify_and_waiting_without_host() {
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let id_key = IdentityKey::from_secret([24; 32]);
        let app_keys = AppKeys::from_secrets([25; 32], [26; 32]);
        let cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let doc = IdentityDoc::sign(
            &id_key,
            IdentityBody::first(
                id_key.public(),
                [0; 16],
                Inbox::new("https://dispatch.example", [9; 32]),
                IdentityPolicy::default(),
            ),
        )
        .unwrap();
        let k1 = [1; 32];
        let k2 = [2; 32];
        let up = FeedPosition {
            generation: 1,
            seq: 5,
        };
        let mut tx = Tx::new("client/ur");
        tx.put(
            &record_reread_key(&k2),
            &RecordReread {
                marked_ms: 200,
                upload: up,
            },
        )
        .unwrap();
        tx.put(
            &record_reread_key(&k1),
            &RecordReread {
                marked_ms: 100,
                upload: up,
            },
        )
        .unwrap();
        tx.commit(&store).await.unwrap();

        let meta = Meta {
            identity: id_key.public(),
            app_id: cert.app_id(),
            origin: "https://dispatch.example".into(),
            service_key: [9; 32],
            generation: 1,
        };
        let naming = id_key.naming_key();
        let checked = CheckedWrites::default();
        let protocols = ProtocolSet::new(vec![Arc::new(SampleProtocol::default())]).unwrap();
        let reader = Reader::new("client/ur", store);
        let records = RecordStore::new(&reader, &meta, &doc, &naming, &cert, &checked, &protocols);

        // Oldest mark comes first; filtering out all marks returns empty.
        let (due, left) = due_rereads(&records, |_| true).await.unwrap();
        assert!(!left);
        assert_eq!(due, vec![(k1, up), (k2, up)]);
        let (filtered, _) = due_rereads(&records, |_| false).await.unwrap();
        assert!(filtered.is_empty());

        // Absent and PermissionMissing clear; Inconclusive stops.
        assert!(matches!(
            classify_reread_answer(&k1, Ok(RecordAnswer::Absent(up))).unwrap(),
            RereadOutcome::Clear
        ));
        assert!(matches!(
            classify_reread_answer(
                &k1,
                Err(AppError::Dispatch(ClientError::Dispatch {
                    status: 403,
                    code: ErrorCode::PermissionMissing,
                    message: "denied".into(),
                    current: serde_json::Value::Null,
                    known_version: None,
                    retry_after: None,
                    head_present: false,
                }))
            )
            .unwrap(),
            RereadOutcome::Clear
        ));
        assert!(matches!(
            classify_reread_answer(&k2, Ok(RecordAnswer::Inconclusive)).unwrap(),
            RereadOutcome::Stop
        ));
    }
}
